package guardedbeaconproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	ethpbv1alpha1 "github.com/prysmaticlabs/prysm/v4/proto/prysm/v1alpha1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"gotest.tools/assert"

	empty "google.golang.org/protobuf/types/known/emptypb"
)

const goodRecipientHex = "0xabcf8e0d4e9587369b2301d0790347320302cc09"
const badRecipientHex = "0x6666666666666666666666666666666666666666"

type recordedRequest struct {
	uri           string
	header        http.Header
	contentLength int64
	body          []byte
}

// recorder is an upstream beacon node which records every request that reaches it
type recorder struct {
	sync.Mutex
	requests []recordedRequest
}

func (rec *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	rec.Lock()
	defer rec.Unlock()
	rec.requests = append(rec.requests, recordedRequest{r.RequestURI, r.Header.Clone(), r.ContentLength, body})
	fmt.Fprint(w, okBody)
}

// take returns the requests recorded since the last call
func (rec *recorder) take() []recordedRequest {
	rec.Lock()
	defer rec.Unlock()
	out := rec.requests
	rec.requests = nil
	return out
}

func setStrictGuards(gbp *GuardedBeaconProxy) {
	gbp.PrepareBeaconProposerGuard = func(r PrepareBeaconProposerRequest, _ context.Context) (AuthenticationStatus, error) {
		for _, m := range r {
			if !feeRecipientShouldOK(m.FeeRecipient) {
				return Conflict, fmt.Errorf("incorrect fee recipient")
			}
		}
		return Allowed, nil
	}
	gbp.RegisterValidatorGuard = func(r RegisterValidatorRequest, _ context.Context) (AuthenticationStatus, error) {
		for _, m := range r {
			if !feeRecipientShouldOK(m.Message.FeeRecipient) {
				return Conflict, fmt.Errorf("incorrect fee recipient")
			}
		}
		return Allowed, nil
	}
}

func startRecorded(t *testing.T) (string, *recorder) {
	rec := &recorder{}
	ts := httptest.NewServer(rec)
	t.Cleanup(ts.Close)
	gbp, start, stop := newGbp(t, ts)
	setStrictGuards(gbp)
	go start(t)
	t.Cleanup(stop)
	return "http://" + gbp.Addr, rec
}

func post(t *testing.T, url string, body string, headers http.Header) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	assert.NilError(t, err)
	req.Header = headers
	res, err := http.DefaultClient.Do(req)
	assert.NilError(t, err)
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	return res.StatusCode
}

func jsonHeaders() http.Header {
	return http.Header{"Content-Type": {"application/json"}}
}

func TestAlternatePathsNotProxied(t *testing.T) {
	base, rec := startRecorded(t)

	for _, path := range []string{
		pbpPath + "/",
		pbpPath + "%2F",
		pbpPath + "%2f",
		pbpPath + "/?a=b",
		pbpPath + ";a=b",
		"/eth/v1/validator/PREPARE_beacon_proposer",
		"/eth/v1/validator/%70repare_beacon_proposer/",
		"//eth/v1/validator/prepare_beacon_proposer/",
		"/eth/v1alpha1/validator/prepare_beacon_proposer",
		rvPath + "/",
		rvPath + "%2F",
		rvPath + ";a=b",
		"/eth/v1alpha1/validator/registration",
		"/eth/v1alpha1/validator/registration/",
	} {
		t.Run(path, func(t *testing.T) {
			code := post(t, base+path, "[]", jsonHeaders())
			assert.Equal(t, code, http.StatusNotFound)
			assert.Equal(t, len(rec.take()), 0)
		})
	}

	// Unrelated validator endpoints still pass
	assert.Equal(t, post(t, base+"/eth/v1/validator/duties/attester/1", "[]", jsonHeaders()), http.StatusOK)
	assert.Equal(t, len(rec.take()), 1)
}

func TestAlternatePathsProxiedWithoutGuards(t *testing.T) {
	rec := &recorder{}
	ts := httptest.NewServer(rec)
	defer ts.Close()
	gbp, start, stop := newGbp(t, ts)
	go start(t)
	defer stop()

	assert.Equal(t, post(t, "http://"+gbp.Addr+pbpPath+"/", "[]", jsonHeaders()), http.StatusOK)
	assert.Equal(t, len(rec.take()), 1)
}

func TestOnlyCheckedJSONIsProxied(t *testing.T) {
	base, rec := startRecorded(t)

	pbp := `[{"validator_index":"1","fee_recipient":"%s","%s":"%s"}]%s`
	rv := `[{"message":{"fee_recipient":"%s","%s":"%s","gas_limit":"1","timestamp":"2","pubkey":"0x03"},"signature":"0x04"}]%s`
	wantPBP := `[{"validator_index":"1","fee_recipient":"` + goodRecipientHex + `"}]`
	wantRV := `[{"message":{"fee_recipient":"` + goodRecipientHex + `","gas_limit":"1","timestamp":"2","pubkey":"0x03"},"signature":"0x04"}]`

	for _, ep := range []struct{ path, tmpl, want string }{
		{pbpPath, pbp, wantPBP},
		{rvPath, rv, wantRV},
	} {
		for name, body := range map[string]string{
			"case":      fmt.Sprintf(ep.tmpl, badRecipientHex, "FEE_RECIPIENT", goodRecipientHex, ""),
			"duplicate": fmt.Sprintf(ep.tmpl, badRecipientHex, "fee_recipient", goodRecipientHex, ""),
			"unknown":   fmt.Sprintf(ep.tmpl, goodRecipientHex, "feeRecipient", badRecipientHex, ""),
			"trailing":  fmt.Sprintf(ep.tmpl, goodRecipientHex, "x", "y", `[{"fee_recipient":"`+badRecipientHex+`"}]`),
		} {
			t.Run(ep.path+"/"+name, func(t *testing.T) {
				assert.Equal(t, post(t, base+ep.path, body, jsonHeaders()), http.StatusOK)
				got := rec.take()
				assert.Equal(t, len(got), 1)
				assert.Equal(t, string(got[0].body), ep.want)
				assert.Equal(t, got[0].contentLength, int64(len(ep.want)))
				assert.Assert(t, json.Valid(got[0].body))
			})
		}

		// The plain attack is still refused
		body := fmt.Sprintf(ep.tmpl, badRecipientHex, "x", "y", "")
		assert.Equal(t, post(t, base+ep.path, body, jsonHeaders()), http.StatusConflict)
		assert.Equal(t, len(rec.take()), 0)
	}
}

func TestAmbiguousBodyHeaders(t *testing.T) {
	base, rec := startRecorded(t)

	// The upstream only sees the content type which the guard used
	for _, path := range []string{pbpPath, rvPath} {
		h := http.Header{"Content-Type": {"application/json", "application/octet-stream"}}
		assert.Equal(t, post(t, base+path, "[]", h), http.StatusOK)
		got := rec.take()
		assert.Equal(t, len(got), 1)
		assert.DeepEqual(t, got[0].header.Values("Content-Type"), []string{"application/json"})

		h = jsonHeaders()
		h.Set("Content-Encoding", "gzip")
		assert.Equal(t, post(t, base+path, "[]", h), http.StatusUnsupportedMediaType)
		assert.Equal(t, len(rec.take()), 0)
	}
}

func TestHopByHopHeaders(t *testing.T) {
	base, rec := startRecorded(t)

	// If the upstream switched protocols, the client could send it unguarded requests
	h := http.Header{"Connection": {"Upgrade, HTTP2-Settings"}, "Upgrade": {"h2c"}, "Http2-Settings": {"AAMAAABk"}}
	assert.Equal(t, post(t, base+"/eth/v1/node/version", "", h), http.StatusOK)
	got := rec.take()
	assert.Equal(t, len(got), 1)
	for _, name := range []string{"Connection", "Upgrade", "Http2-Settings"} {
		assert.Equal(t, len(got[0].header.Values(name)), 0, name)
	}

	// The guard sets Content-Type, and the client can't have it dropped afterwards
	h = jsonHeaders()
	h.Set("Connection", "Content-Type")
	assert.Equal(t, post(t, base+pbpPath, "[]", h), http.StatusOK)
	got = rec.take()
	assert.Equal(t, len(got), 1)
	assert.DeepEqual(t, got[0].header.Values("Content-Type"), []string{"application/json"})

	// The guard needs Content-Type, and doesn't see it if the upstream won't
	assert.Equal(t, post(t, base+rvPath, "[]", h), http.StatusUnsupportedMediaType)
	assert.Equal(t, len(rec.take()), 0)
}

// recordingGRPC records the requests, fee recipients and metadata which reach the upstream
func TestHTTPRequestGuard(t *testing.T) {
	type contextKey struct{}
	rec := &recorder{}
	ts := httptest.NewServer(rec)
	defer ts.Close()
	gbp, start, stop := newGbp(t, ts)
	setStrictGuards(gbp)
	// Smaller than the bodies below, as it only applies to the other guards
	gbp.MaxRequestBodySize = 4
	gbp.HTTPAuthenticator = func(r *http.Request) (AuthenticationStatus, context.Context, error) {
		if r.URL.Path == "/unauthorized" {
			return Unauthorized, nil, nil
		}
		return Allowed, context.WithValue(r.Context(), contextKey{}, "bob"), nil
	}
	var paths []string
	gbp.HTTPRequestGuard = func(r *http.Request) (AuthenticationStatus, error) {
		paths = append(paths, r.URL.Path)
		if r.Context().Value(contextKey{}) != "bob" {
			t.Error("expected the authenticator's context")
		}
		switch r.URL.Path {
		case "/changed":
			r.URL.RawQuery = "a=1"
			r.Body = io.NopCloser(strings.NewReader("HELLO"))
		case "/refused":
			return Forbidden, fmt.Errorf("wrong path")
		}
		return Allowed, nil
	}
	go start(t)
	defer stop()
	base := "http://" + gbp.Addr

	for _, tc := range []struct {
		uri, body string
		code      int
		// Empty if it shouldn't be proxied
		proxiedURI, proxiedBody string
	}{
		{"/unchanged?a=1&a=2", "hello", http.StatusOK, "/unchanged?a=1&a=2", "hello"},
		{"/changed?a=1&a=2", "hello", http.StatusOK, "/changed?a=1", "HELLO"},

		// These don't get to the guard
		{"/unauthorized", "hello", http.StatusUnauthorized, "", ""},
		{pbpPath, "[]", http.StatusOK, pbpPath, "[]"},
		{pbpPath + "/", "[]", http.StatusNotFound, "", ""},
		{rvPath, "[]", http.StatusOK, rvPath, "[]"},
	} {
		assert.Equal(t, post(t, base+tc.uri, tc.body, jsonHeaders()), tc.code, tc.uri)
		requests := rec.take()
		if tc.proxiedURI == "" {
			assert.Equal(t, len(requests), 0, tc.uri)
			continue
		}
		assert.Equal(t, len(requests), 1, tc.uri)
		assert.Equal(t, requests[0].uri, tc.proxiedURI)
		assert.Equal(t, string(requests[0].body), tc.proxiedBody, tc.uri)
	}

	res, err := http.Get(base + "/refused")
	assert.NilError(t, err)
	assertResp(t, res, `{"error":"wrong path"}`, http.StatusForbidden)
	assert.NilError(t, res.Body.Close())
	assert.Equal(t, len(rec.take()), 0)
	assert.DeepEqual(t, paths, []string{"/unchanged", "/changed", "/refused"})
}

type recordingGRPC struct {
	mockServer
	sync.Mutex
	requests []proto.Message
	seen     [][]byte
	metadata metadata.MD
}

func (m *recordingGRPC) PrepareBeaconProposer(ctx context.Context, req *ethpbv1alpha1.PrepareBeaconProposerRequest) (*empty.Empty, error) {
	m.Lock()
	defer m.Unlock()
	m.metadata, _ = metadata.FromIncomingContext(ctx)
	m.requests = append(m.requests, req)
	for _, r := range req.Recipients {
		m.seen = append(m.seen, r.FeeRecipient)
	}
	return &empty.Empty{}, nil
}

func (m *recordingGRPC) DomainData(_ context.Context, req *ethpbv1alpha1.DomainRequest) (*ethpbv1alpha1.DomainResponse, error) {
	m.Lock()
	defer m.Unlock()
	m.requests = append(m.requests, req)
	return &ethpbv1alpha1.DomainResponse{}, nil
}

func (m *recordingGRPC) SubmitValidatorRegistrations(_ context.Context, req *ethpbv1alpha1.SignedValidatorRegistrationsV1) (*empty.Empty, error) {
	m.Lock()
	defer m.Unlock()
	m.requests = append(m.requests, req)
	for _, r := range req.Messages {
		m.seen = append(m.seen, r.GetMessage().GetFeeRecipient())
	}
	return &empty.Empty{}, nil
}

func TestGRPCGuardRunsBeforeProxying(t *testing.T) {
	rec := &recordingGRPC{}
	gbp, start, stop := preWithServer(t, rec)
	setStrictGuards(gbp)
	client := start()

	bad := bytes.Repeat([]byte{0x66}, 20)
	// Truncates to the good recipient, but isn't an address
	long := append(append([]byte{}, bad...), goodRecipient...)

	for i := 0; i < 200; i++ {
		for _, recipient := range [][]byte{bad, long, {}} {
			assert.Assert(t, prepareBeaconProposer(client, recipient) != nil)
			assert.Assert(t, registerValidator(client, recipient) != nil)
		}
	}

	// A registration without a message must not crash the proxy
	_, err := client.SubmitValidatorRegistrations(context.Background(), &ethpbv1alpha1.SignedValidatorRegistrationsV1{
		Messages: []*ethpbv1alpha1.SignedValidatorRegistrationV1{{}},
	})
	assert.Assert(t, err != nil)

	assert.NilError(t, prepareBeaconProposer(client, goodRecipient))
	assert.NilError(t, registerValidator(client, goodRecipient))

	// Stop the servers so that any straggling handlers finish
	assert.NilError(t, stop(t))
	rec.Lock()
	defer rec.Unlock()
	assert.DeepEqual(t, rec.seen, [][]byte{goodRecipient, goodRecipient})
}

func TestGRPCUnknownFieldsNotProxied(t *testing.T) {
	rec := &recordingGRPC{}
	gbp, start, stop := preWithServer(t, rec)
	setStrictGuards(gbp)
	client := start()

	pbp := &ethpbv1alpha1.PrepareBeaconProposerRequest{
		Recipients: []*ethpbv1alpha1.PrepareBeaconProposerRequest_FeeRecipientContainer{{
			FeeRecipient:   goodRecipient,
			ValidatorIndex: 100,
		}},
	}
	svr := &ethpbv1alpha1.SignedValidatorRegistrationsV1{
		Messages: []*ethpbv1alpha1.SignedValidatorRegistrationV1{{
			Message: &ethpbv1alpha1.ValidatorRegistrationV1{
				FeeRecipient: goodRecipient,
				GasLimit:     60000000,
				Timestamp:    1766620800,
				Pubkey:       bytes.Repeat([]byte{0xab}, 48),
			},
			Signature: bytes.Repeat([]byte{0xcd}, 96),
		}},
	}
	expected := []proto.Message{proto.Clone(pbp), proto.Clone(svr)}

	// A newer upstream could know what this field means
	field := protowire.AppendString(protowire.AppendTag(nil, 1000, protowire.BytesType), badRecipientHex)
	for _, m := range []proto.Message{pbp, pbp.Recipients[0], svr, svr.Messages[0], svr.Messages[0].Message} {
		m.ProtoReflect().SetUnknown(field)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := client.PrepareBeaconProposer(ctx, pbp)
	assert.NilError(t, err)
	_, err = client.SubmitValidatorRegistrations(ctx, svr)
	assert.NilError(t, err)

	// Stop the servers so that any straggling handlers finish
	assert.NilError(t, stop(t))
	rec.Lock()
	defer rec.Unlock()
	assert.Equal(t, len(rec.requests), len(expected))
	for i := range expected {
		assert.Assert(t, proto.Equal(rec.requests[i], expected[i]), "got %v", rec.requests[i])
	}
}

func TestGRPCMessageGuard(t *testing.T) {
	type contextKey struct{}
	rec := &recordingGRPC{}
	gbp, start, stop := preWithServer(t, rec)
	setStrictGuards(gbp)
	gbp.GRPCAuthenticator = func(ctx context.Context, _ string, _ metadata.MD) (AuthenticationStatus, context.Context, error) {
		return Allowed, context.WithValue(ctx, contextKey{}, "bob"), nil
	}
	var methods []string
	gbp.GRPCMessageGuard = func(method string, message []byte, ctx context.Context) (AuthenticationStatus, error) {
		methods = append(methods, method)
		if ctx.Value(contextKey{}) != "bob" {
			t.Error("expected the authenticator's context")
		}
		req := &ethpbv1alpha1.DomainRequest{}
		if err := proto.Unmarshal(message, req); err != nil {
			return BadRequest, err
		}
		switch req.Epoch {
		case 1:
			return Allowed, nil
		case 2:
			panic("epoch 2")
		}
		return Forbidden, fmt.Errorf("wrong epoch")
	}
	client := start()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	allowed := &ethpbv1alpha1.DomainRequest{Epoch: 1, Domain: []byte("hello")}
	// Unlike the other guards, this one doesn't know the message's type, so it can't drop unknown fields
	allowed.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 1000, protowire.VarintType), 1))
	expected := proto.Clone(allowed)
	_, err := client.DomainData(ctx, allowed)
	assert.NilError(t, err)
	for _, refused := range []*ethpbv1alpha1.DomainRequest{{}, {Epoch: 2}, {Epoch: 3}} {
		_, err := client.DomainData(ctx, refused)
		assert.Assert(t, err != nil, refused)
	}

	// Methods with guards of their own don't use it
	assert.NilError(t, prepareBeaconProposer(client, goodRecipient))
	assert.NilError(t, registerValidator(client, goodRecipient))

	assert.NilError(t, stop(t))
	const method = "/ethereum.eth.v1alpha1.BeaconNodeValidator/DomainData"
	assert.DeepEqual(t, methods, []string{method, method, method, method})
	rec.Lock()
	defer rec.Unlock()
	assert.Equal(t, len(rec.requests), 3)
	assert.Assert(t, proto.Equal(rec.requests[0], expected), rec.requests[0])
}

// Without PrepareBeaconProposerGuard and RegisterValidatorGuard, HTTPRequestGuard and GRPCMessageGuard guard everything
func TestOtherGuardsUnset(t *testing.T) {
	gbp, start, stop := pre(t)
	var guarded []string
	gbp.HTTPRequestGuard = func(r *http.Request) (AuthenticationStatus, error) {
		guarded = append(guarded, r.URL.Path)
		return Forbidden, nil
	}
	gbp.GRPCMessageGuard = func(method string, _ []byte, _ context.Context) (AuthenticationStatus, error) {
		guarded = append(guarded, method)
		return Forbidden, nil
	}
	client := start()

	for _, path := range []string{pbpPath, pbpPath + "/", rvPath} {
		assert.Equal(t, post(t, "http://"+gbp.Addr+path, "[]", jsonHeaders()), http.StatusForbidden)
	}
	assert.Assert(t, prepareBeaconProposer(client, goodRecipient) != nil)
	assert.Assert(t, registerValidator(client, goodRecipient) != nil)

	assert.NilError(t, stop(t))
	const service = "/ethereum.eth.v1alpha1.BeaconNodeValidator/"
	assert.DeepEqual(t, guarded, []string{pbpPath, pbpPath + "/", rvPath, service + "PrepareBeaconProposer", service + "SubmitValidatorRegistrations"})
}

func TestGRPCMalformedMethod(t *testing.T) {
	gbp, start, stop := pre(t)
	setStrictGuards(gbp)
	_ = start()
	conn, err := dial(t, gbp.GRPCAddr)
	assert.NilError(t, err)
	defer conn.Close()

	for _, method := range []string{
		"a/ethereum.eth.v1alpha1.Node",
		"/a/ethereum.eth.v1alpha1.BeaconNodeValidator/PrepareBeaconProposer",
		"/ethereum.eth.v1alpha1.BeaconNodeValidator/PrepareBeaconProposer/",
		"/ethereum.eth.v1alpha1.BeaconNodeValidator/x/PrepareBeaconProposer",
		"//ethereum.eth.v1alpha1.BeaconNodeValidator",
	} {
		err := conn.Invoke(context.Background(), method, &empty.Empty{}, &empty.Empty{})
		assert.Equal(t, status.Code(err), codes.Unimplemented, method)
	}
	assert.NilError(t, stop(t))
}

func TestGRPCPanicsRecovered(t *testing.T) {
	var logs bytes.Buffer
	gbp, start, stop := pre(t)
	gbp.ErrorLog = log.New(&logs, "", 0)
	gbp.GRPCAuthenticator = func(_ context.Context, _ string, md metadata.MD) (AuthenticationStatus, context.Context, error) {
		if len(md.Get("panic")) > 0 {
			panic("authenticator panicked")
		}
		return Allowed, nil, nil
	}
	gbp.PrepareBeaconProposerGuard = func(PrepareBeaconProposerRequest, context.Context) (AuthenticationStatus, error) {
		panic("pbp guard panicked")
	}
	gbp.RegisterValidatorGuard = func(RegisterValidatorRequest, context.Context) (AuthenticationStatus, error) {
		panic("rv guard panicked")
	}
	client := start()

	for _, err := range []error{
		prepareBeaconProposer(client, goodRecipient, "panic", "true"),
		prepareBeaconProposer(client, goodRecipient),
		registerValidator(client, goodRecipient),
	} {
		assert.Equal(t, status.Code(err), codes.Internal)
		// The client doesn't get to see why
		assert.Assert(t, !strings.Contains(err.Error(), "panicked"), err.Error())
	}

	assert.NilError(t, stop(t))
	for _, msg := range []string{"authenticator panicked", "pbp guard panicked", "rv guard panicked"} {
		assert.Assert(t, strings.Contains(logs.String(), msg), msg)
	}
}

func TestGRPCAuthenticatorMethod(t *testing.T) {
	rec := &recordingGRPC{}
	gbp, start, stop := preWithServer(t, rec)
	gbp.GRPCAuthenticator = func(_ context.Context, method string, md metadata.MD) (AuthenticationStatus, context.Context, error) {
		if method != "/ethereum.eth.v1alpha1.BeaconNodeValidator/PrepareBeaconProposer" {
			return NotFound, nil, fmt.Errorf("unknown method")
		}
		md.Delete("Dropped")
		return Allowed, nil, nil
	}
	client := start()

	assert.Equal(t, status.Code(registerValidator(client, goodRecipient)), codes.Unimplemented)
	assert.NilError(t, prepareBeaconProposer(client, goodRecipient, "Dropped", "a", "Kept", "b"))

	assert.NilError(t, stop(t))
	rec.Lock()
	defer rec.Unlock()
	assert.DeepEqual(t, rec.seen, [][]byte{goodRecipient})
	assert.Equal(t, len(rec.metadata.Get("Dropped")), 0)
	assert.DeepEqual(t, rec.metadata.Get("Kept"), []string{"b"})
}

func TestGRPCGuardSeesDisconnect(t *testing.T) {
	for name, authenticator := range map[string]GRPCAuthenticator{
		"NoAuthenticator": nil,
		"NoContext": func(context.Context, string, metadata.MD) (AuthenticationStatus, context.Context, error) {
			return Allowed, nil, nil
		},
		"DerivedContext": func(ctx context.Context, _ string, _ metadata.MD) (AuthenticationStatus, context.Context, error) {
			return Allowed, context.WithValue(ctx, testkey, "testvalue"), nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			gbp, start, stop := pre(t)
			gbp.GRPCAuthenticator = authenticator
			guarding, disconnected := make(chan struct{}), make(chan bool, 1)
			gbp.PrepareBeaconProposerGuard = func(_ PrepareBeaconProposerRequest, ctx context.Context) (AuthenticationStatus, error) {
				close(guarding)
				select {
				case <-ctx.Done():
					disconnected <- true
				case <-time.After(5 * time.Second):
					disconnected <- false
				}
				return Allowed, nil
			}
			client := start()

			ctx, cancel := context.WithCancel(context.Background())
			go func() {
				<-guarding
				cancel()
			}()
			_, err := client.PrepareBeaconProposer(ctx, &ethpbv1alpha1.PrepareBeaconProposerRequest{})
			assert.Equal(t, status.Code(err), codes.Canceled)
			assert.Assert(t, <-disconnected)
			assert.NilError(t, stop(t))
		})
	}
}

func TestNotFoundStatus(t *testing.T) {
	rec := &recorder{}
	ts := httptest.NewServer(rec)
	defer ts.Close()
	gbp, start, stop := newGbp(t, ts)
	gbp.HTTPAuthenticator = func(*http.Request) (AuthenticationStatus, context.Context, error) {
		return NotFound, nil, fmt.Errorf("unknown endpoint")
	}
	go start(t)
	defer stop()

	assert.Equal(t, post(t, "http://"+gbp.Addr+"/lighthouse/finalize", "{}", jsonHeaders()), http.StatusNotFound)
	assert.Equal(t, len(rec.take()), 0)
	assert.Equal(t, NotFound.grpcStatus(), codes.Unimplemented)
}
