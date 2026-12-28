package guardedbeaconproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/Rocket-Rescue-Node/guarded-beacon-proxy/ssz"
)

// HTTPAuthenticator is a function type which can authenticate HTTP requests.
// For example, by checking the contents of the BasicAuth header.
//
// Returning an AuthenticationStatus other than Allowed will prevent the request
// from being proxied. You may optionally return a Context, which will be passed
// to the guard functions provided.
// In particular, conext.WithValue allows the authentication method to share state
// with the guard methods.
//
// Any error returned will be sent back to the client, so do not encode sensitive
// information.
type HTTPAuthenticator func(*http.Request) (AuthenticationStatus, context.Context, error)

// HTTPRequestGuard is a function that validates whether or not an HTTP request should be proxied. The request's Context
// is whatever was returned by the authenticator.
//
// It's called with every request that the other guards don't get. Any changes it makes to the request also apply to what
// gets proxied, so if it reads the body, it must replace it. MaxRequestBodySize doesn't apply to these requests.
//
// The upstream may not read a request as the guard did, e.g., if it has the same query parameter twice, so the guard
// should refuse or change anything ambiguous.
type HTTPRequestGuard func(*http.Request) (AuthenticationStatus, error)

var errContentEncoding = errors.New("content encoding is not supported")

// If true is returned, the upstream will proxy the request.
type httpGuard func(w http.ResponseWriter, r *http.Request) bool

func (gbp *GuardedBeaconProxy) authenticationMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status, context, err := gbp.HTTPAuthenticator(r)

		if status == Allowed {
			if context != nil {
				next.ServeHTTP(w, r.WithContext(context))
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		gbp.httpError(w, status.httpStatus(), err)
	})
}

// hopByHopMiddleware drops headers which only apply to the client's connection to the proxy.
//
// httputil.ReverseProxy also does this, but only after the guards have run, so a client could have it
// drop a header that a guard checked or set. It would also let the client and upstream switch protocols,
// after which it blindly copies bytes between them, and nothing the client sends is guarded.
func hopByHopMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, value := range r.Header.Values("Connection") {
			for _, name := range strings.Split(value, ",") {
				r.Header.Del(strings.TrimSpace(name))
			}
		}
		r.Header.Del("Connection")
		r.Header.Del("Upgrade")

		next.ServeHTTP(w, r)
	})
}

func cloneRequestBody(r *http.Request) (io.ReadCloser, error) {
	// Use an io.TeeReader to return a reader that re-writes the body to the original request body.
	buf := bytes.NewBuffer(nil)
	tee := io.TeeReader(r.Body, buf)
	out := io.NopCloser(tee)
	r.Body = io.NopCloser(buf)

	return out, nil
}

// replaceRequestBody replaces the body with the JSON encoding of v.
//
// The upstream may not parse the client's bytes as we did, e.g., if they contain duplicate keys,
// keys which differ only by case, or trailing data. Proxying a body made from the guarded values
// ensures that the upstream sees what the guard saw.
func replaceRequestBody(r *http.Request, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}

	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.TransferEncoding = nil
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	r.Header.Set("Content-Type", "application/json")
	return nil
}

// hasContentEncoding returns true if the client claims the body is compressed.
// Guards inspect the body as-is, so the upstream mustn't be told to decode it.
func hasContentEncoding(r *http.Request) bool {
	for _, encoding := range r.Header.Values("Content-Encoding") {
		if encoding != "" && !strings.EqualFold(encoding, "identity") {
			return true
		}
	}
	return false
}

func (gbp *GuardedBeaconProxy) httpError(w http.ResponseWriter, code int, err error) {
	w.WriteHeader(code)
	if err != nil {
		escaped, _ := json.Marshal(err.Error())
		fmt.Fprintf(w, "{\"error\":%s}\n", escaped)
	}
}

func (gbp *GuardedBeaconProxy) guardHTTPRequest(w http.ResponseWriter, r *http.Request) bool {
	status, err := gbp.HTTPRequestGuard(r)
	if status != Allowed {
		gbp.httpError(w, status.httpStatus(), err)
		return false
	}

	return true
}

func (gbp *GuardedBeaconProxy) prepareBeaconProposer(w http.ResponseWriter, r *http.Request) bool {
	if hasContentEncoding(r) {
		gbp.httpError(w, http.StatusUnsupportedMediaType, errContentEncoding)
		return false
	}

	var proposers PrepareBeaconProposerRequest
	if err := json.NewDecoder(r.Body).Decode(&proposers); err != nil {
		gbp.httpError(w, http.StatusBadRequest, nil)
		return false
	}

	status, err := gbp.PrepareBeaconProposerGuard(proposers, r.Context())
	if status != Allowed {
		gbp.httpError(w, status.httpStatus(), err)
		return false
	}

	if err := replaceRequestBody(r, proposers); err != nil {
		gbp.httpError(w, http.StatusInternalServerError, nil)
		return false
	}

	return true
}

func (gbp *GuardedBeaconProxy) registerValidator(w http.ResponseWriter, r *http.Request) bool {
	if hasContentEncoding(r) {
		gbp.httpError(w, http.StatusUnsupportedMediaType, errContentEncoding)
		return false
	}

	// Check the content-type header
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		gbp.httpError(w, http.StatusUnsupportedMediaType, err)
		return false
	}

	var validators RegisterValidatorRequest
	switch contentType {
	case "application/json":
		if err := json.NewDecoder(r.Body).Decode(&validators); err != nil {
			gbp.httpError(w, http.StatusBadRequest, err)
			return false
		}
	case "application/octet-stream":
		// SSZ registrations are fixed-size, so the original bytes are unambiguous and can be proxied.
		reader, err := cloneRequestBody(r)
		if err != nil {
			gbp.httpError(w, http.StatusInternalServerError, nil)
			return false
		}
		if err, status := ssz.ToRegisterValidatorRequest(&validators, reader, gbp.MaxRequestBodySize); err != nil {
			gbp.httpError(w, status, err)
			return false
		}
	default:
		gbp.httpError(w, http.StatusUnsupportedMediaType, fmt.Errorf("unsupported content type: %s", contentType))
		return false
	}

	status, err := gbp.RegisterValidatorGuard(validators, r.Context())
	if status != Allowed {
		gbp.httpError(w, status.httpStatus(), err)
		return false
	}

	if contentType == "application/json" {
		if err := replaceRequestBody(r, validators); err != nil {
			gbp.httpError(w, http.StatusInternalServerError, nil)
			return false
		}
	} else {
		// Drop any additional Content-Type headers, which the upstream could prefer to the one we used.
		r.Header.Set("Content-Type", contentType)
	}

	return true
}
