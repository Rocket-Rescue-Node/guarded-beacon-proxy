package guardedbeaconproxy

import (
	"context"
	"encoding/hex"
	"log"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/mwitkow/grpc-proxy/proxy"
	prysmpb "github.com/prysmaticlabs/prysm/v4/proto/prysm/v1alpha1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// GRPCAuthenticator is a function type that authenticates gRPC traffic.
// The authentication method must be based on gRPC Metadata, as gRPC does not
// support BasicAuth out of box.
//
// The method is the full name of what's being called, such as "/ethereum.eth.v1alpha1.Node/GetHealth".
// As with the headers of the request passed to HTTPAuthenticator, any changes to the Metadata also apply
// to what gets proxied.
//
// Returning an AuthenticationStatus other than Allowed will prevent the request
// from being proxied. You may optionally return a Context, which will be passed
// to the PrepareBeaconProposerGuard/RegisterValidatorGuard functions provided.
// In particular, context.WithValue allows the authentication method to share state
// with the guard methods. It should be derived from the Context provided, which is
// canceled when the client disconnects.
//
// Any error returned will be sent back to the client, so do not encode sensitive
// information.
type GRPCAuthenticator func(ctx context.Context, method string, md metadata.MD) (AuthenticationStatus, context.Context, error)

// GRPCMessageGuard is a function that validates whether or not a message from a client should be proxied. The provided
// Context is whatever was returned by the authenticator.
//
// It's called with every message that the other guards don't get. The method is its full name, such as
// "/ethereum.eth.v1alpha1.BeaconNodeValidator/DomainData", and the message is encoded, so it's up to the guard to decode
// the ones it's interested in. It mustn't modify the message, which is proxied as it is, even if it has fields that the
// guard doesn't know about.
type GRPCMessageGuard func(method string, message []byte, ctx context.Context) (AuthenticationStatus, error)

// Fee recipients of any other length would be truncated or padded before being guarded,
// and the upstream may not do so in the same way.
var errInvalidFeeRecipient = status.Error(codes.InvalidArgument, "invalid fee recipient length")

// recoverPanic converts a panic into an error, and must be deferred wherever an authenticator or guard
// is called. Unlike net/http, grpc-go doesn't recover from panics, so one would crash the whole process.
//
// Recovering in the interceptor isn't enough, as the proxy receives messages in a separate goroutine.
func (gbp *GuardedBeaconProxy) recoverPanic(err *error) {
	r := recover()
	if r == nil {
		return
	}

	printf := log.Printf
	if gbp.ErrorLog != nil {
		printf = gbp.ErrorLog.Printf
	}
	printf("panic serving gRPC: %v\n%s", r, debug.Stack())
	*err = status.Error(codes.Internal, "internal error")
}

// streamWithContext replaces the context of a stream
type streamWithContext struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *streamWithContext) Context() context.Context {
	return s.ctx
}

// replaceMessage replaces what the proxy forwards with the encoding of v.
//
// As with replaceRequestBody, this ensures that the upstream sees what the guard saw. The client's bytes
// could contain fields that the upstream knows but we don't, so v must have been parsed without them.
func replaceMessage(m proto.Message, v proto.Message) error {
	body, err := proto.Marshal(v)
	if err != nil {
		return status.Error(codes.Internal, "internal error")
	}

	m.ProtoReflect().SetUnknown(body)
	return nil
}

type prepareBeaconProposerStreamGuard struct {
	grpc.ServerStream
	gbp *GuardedBeaconProxy
	ctx context.Context
}

func (g *prepareBeaconProposerStreamGuard) SendMsg(m interface{}) error {
	return g.ServerStream.SendMsg(m)
}

func (g *prepareBeaconProposerStreamGuard) RecvMsg(m interface{}) (err error) {
	defer g.gbp.recoverPanic(&err)

	// Receive the message before inspecting it. The proxy only forwards m if we return nil.
	if err := g.ServerStream.RecvMsg(m); err != nil {
		return err
	}

	pbMsg, ok := m.(proto.Message)
	if !ok {
		return status.Error(codes.Internal, "invalid request")
	}

	pbp := &prysmpb.PrepareBeaconProposerRequest{}

	unknown := []byte(pbMsg.ProtoReflect().GetUnknown())
	err = proto.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(unknown, pbp)
	if err != nil {
		return status.Error(codes.Internal, "internal error")
	}

	normalized := make(PrepareBeaconProposerRequest, len(pbp.Recipients))
	for i, recipient := range pbp.Recipients {
		if len(recipient.FeeRecipient) != common.AddressLength {
			return errInvalidFeeRecipient
		}
		normalized[i].ValidatorIndex = strconv.FormatUint(uint64(recipient.ValidatorIndex), 10)
		normalized[i].FeeRecipient = common.BytesToAddress(recipient.FeeRecipient).String()
	}

	s, err := g.gbp.PrepareBeaconProposerGuard(normalized, g.ctx)
	if s == Allowed {
		return replaceMessage(pbMsg, pbp)
	}

	msg := ""
	if err != nil {
		msg = err.Error()
	}

	return status.Error(s.grpcStatus(), msg)
}

type submitValidatorRegistrationsStreamGuard prepareBeaconProposerStreamGuard

func (g *submitValidatorRegistrationsStreamGuard) SendMsg(m interface{}) error {
	return g.ServerStream.SendMsg(m)
}

func (g *submitValidatorRegistrationsStreamGuard) RecvMsg(m interface{}) (err error) {
	defer g.gbp.recoverPanic(&err)

	// Receive the message before inspecting it. The proxy only forwards m if we return nil.
	if err := g.ServerStream.RecvMsg(m); err != nil {
		return err
	}

	pbMsg, ok := m.(proto.Message)
	if !ok {
		return status.Error(codes.Internal, "invalid request")
	}

	svr := &prysmpb.SignedValidatorRegistrationsV1{}

	unknown := []byte(pbMsg.ProtoReflect().GetUnknown())
	err = proto.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(unknown, svr)
	if err != nil {
		return status.Error(codes.Internal, "internal error")
	}

	normalized := make(RegisterValidatorRequest, len(svr.Messages))
	for i, message := range svr.Messages {
		if message.Message == nil {
			return status.Error(codes.InvalidArgument, "missing registration message")
		}
		if len(message.Message.FeeRecipient) != common.AddressLength {
			return errInvalidFeeRecipient
		}
		normalized[i].Signature = "0x" + hex.EncodeToString(message.Signature)
		normalized[i].Message.FeeRecipient = common.BytesToAddress(message.Message.FeeRecipient).String()
		normalized[i].Message.GasLimit = strconv.FormatUint(uint64(message.Message.GasLimit), 10)
		normalized[i].Message.Timestamp = strconv.FormatUint(uint64(message.Message.Timestamp), 10)
		normalized[i].Message.Pubkey = "0x" + hex.EncodeToString(message.Message.Pubkey)
	}

	s, err := g.gbp.RegisterValidatorGuard(normalized, g.ctx)
	if s == Allowed {
		return replaceMessage(pbMsg, svr)
	}

	msg := ""
	if err != nil {
		msg = err.Error()
	}

	return status.Error(s.grpcStatus(), msg)
}

type messageStreamGuard struct {
	grpc.ServerStream
	gbp    *GuardedBeaconProxy
	method string
	ctx    context.Context
}

func (g *messageStreamGuard) RecvMsg(m interface{}) (err error) {
	defer g.gbp.recoverPanic(&err)

	// Receive the message before inspecting it. The proxy only forwards m if we return nil.
	if err := g.ServerStream.RecvMsg(m); err != nil {
		return err
	}

	pbMsg, ok := m.(proto.Message)
	if !ok {
		return status.Error(codes.Internal, "invalid request")
	}

	s, err := g.gbp.GRPCMessageGuard(g.method, pbMsg.ProtoReflect().GetUnknown(), g.ctx)
	if s == Allowed {
		return nil
	}

	msg := ""
	if err != nil {
		msg = err.Error()
	}

	return status.Error(s.grpcStatus(), msg)
}

func (gbp *GuardedBeaconProxy) payloadInterceptor() grpc.StreamServerInterceptor {
	services := map[string]any{
		"ethereum.eth.v1alpha1.BeaconChain":         struct{}{},
		"ethereum.eth.v1alpha1.BeaconNodeValidator": struct{}{},
		"ethereum.eth.v1alpha1.Node":                struct{}{},
	}

	return func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
		defer gbp.recoverPanic(&err)

		// Only accept exactly "/service/method"
		method := strings.Split(info.FullMethod, "/")
		if len(method) != 3 || method[0] != "" {
			return status.Errorf(codes.Unimplemented, "malformed method name %q", info.FullMethod)
		}
		_, matched := services[method[1]]
		if !matched {
			return status.Errorf(codes.Unimplemented, "unknown service %s", method[1])
		}

		authCtx := stream.Context()

		if gbp.GRPCAuthenticator != nil {
			md, exists := metadata.FromIncomingContext(authCtx)
			if !exists {
				return status.Error(codes.Unauthenticated, "no metadata on inbound request")
			}

			s, ctx, err := gbp.GRPCAuthenticator(authCtx, info.FullMethod, md)
			if s != Allowed {
				msg := ""
				if err != nil {
					msg = err.Error()
				}
				return status.Error(s.grpcStatus(), msg)
			}
			if ctx != nil {
				authCtx = ctx
			}

			// The proxy gets the metadata from the stream, so pass on any changes the authenticator made to it
			stream = &streamWithContext{
				ServerStream: stream,
				ctx:          metadata.NewIncomingContext(stream.Context(), md),
			}
		}

		if method[2] == "PrepareBeaconProposer" && gbp.PrepareBeaconProposerGuard != nil {
			wrapper := &prepareBeaconProposerStreamGuard{
				ServerStream: stream,
				gbp:          gbp,
				ctx:          authCtx,
			}

			return handler(srv, wrapper)
		} else if method[2] == "SubmitValidatorRegistrations" && gbp.RegisterValidatorGuard != nil {
			wrapper := &submitValidatorRegistrationsStreamGuard{
				ServerStream: stream,
				gbp:          gbp,
				ctx:          authCtx,
			}

			return handler(srv, wrapper)
		} else if gbp.GRPCMessageGuard != nil {
			wrapper := &messageStreamGuard{
				ServerStream: stream,
				gbp:          gbp,
				method:       info.FullMethod,
				ctx:          authCtx,
			}

			return handler(srv, wrapper)
		}
		return handler(srv, stream)
	}
}

func (gbp *GuardedBeaconProxy) director() proxy.StreamDirector {
	return func(ctx context.Context, fullMethodName string) (context.Context, *grpc.ClientConn, error) {

		return ctx, nil, status.Error(codes.Internal, "director should not be invoked")
	}
}

func (gbp *GuardedBeaconProxy) transportCredentials() (credentials.TransportCredentials, error) {
	if gbp.TLS.CertFile == "" {
		return insecure.NewCredentials(), nil
	}

	return credentials.NewServerTLSFromFile(gbp.TLS.CertFile, gbp.TLS.KeyFile)
}
