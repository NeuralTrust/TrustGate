// Copyright 2026 NeuralTrust
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package sagemaker is the native Amazon SageMaker provider. The gateway speaks
// OpenAI Chat Completions to it, and the client sends each call to a
// SageMaker real-time endpoint with SigV4-signed InvokeEndpoint requests. The
// endpoint must serve an OpenAI-compatible chat container.
package sagemaker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/provider"
	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/awsauth"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/ratelimit"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/sagemakerruntime"
	"github.com/aws/aws-sdk-go-v2/service/sagemakerruntime/schemas"
	"github.com/aws/smithy-go/transport/http/protocol/restjson1"
)

// sessionName is the RoleSessionName SageMaker clients use when they assume a
// role.
const sessionName = "SageMakerClientSession"

const notSentRetryBackoff = 250 * time.Millisecond

const (
	jsonContentType        = "application/json"
	eventStreamContentType = "text/event-stream"
)

// unsupportedPayloadMessage is the error a caller gets when the endpoint
// answers with something other than an OpenAI chat completion.
const unsupportedPayloadMessage = "sagemaker: the endpoint returned an unsupported payload format; an OpenAI-compatible chat container (LMI, vLLM or TGI Messages API) is required"

var errCredentialsRequired = errors.New("sagemaker: aws credentials are required")

var _ providers.Client = (*client)(nil)

type runtimeAPI interface {
	InvokeEndpoint(
		ctx context.Context,
		params *sagemakerruntime.InvokeEndpointInput,
		optFns ...func(*sagemakerruntime.Options),
	) (*sagemakerruntime.InvokeEndpointOutput, error)
	InvokeEndpointStream(ctx context.Context, params *sagemakerruntime.InvokeEndpointWithResponseStreamInput) (eventStream, error)
}

type sdkRuntime struct {
	*sagemakerruntime.Client
}

func (r sdkRuntime) InvokeEndpointStream(
	ctx context.Context,
	params *sagemakerruntime.InvokeEndpointWithResponseStreamInput,
) (eventStream, error) {
	out, err := r.InvokeEndpointWithResponseStream(ctx, params, ownProtocol)
	if err != nil {
		return nil, err
	}
	return out.GetStream(), nil
}

// ownProtocol gives a stream its own protocol. The client's protocol holds
// one event-stream codec whose buffer every stream's reader goroutine writes,
// a data race between concurrent streams on one pooled client.
func ownProtocol(o *sagemakerruntime.Options) {
	o.Protocol = restjson1.New(schemas.AmazonSageMakerRuntime)
}

// pooledClient is a pooled runtime client with the secrets it was built
// from. The pool is keyed by what identifies the credentials, never by a
// secret or a digest of one, so a request whose secrets differ (a rotated
// secret key or session token) gets a new client that replaces this one.
type pooledClient struct {
	runtime      *sagemakerruntime.Client
	secretKey    string
	sessionToken string
}

func (p *pooledClient) builtFrom(a *providers.AwsBedrock) bool {
	return p.secretKey == a.SecretKey && p.sessionToken == a.SessionToken
}

type client struct {
	clientPool sync.Map
	buildMu    sync.Mutex
	runtimeFor func(ctx context.Context, credentials providers.Credentials) (runtimeAPI, error)

	// probeRuntimeForTest, when set, replaces the throwaway runtime client a
	// connection test invokes the endpoint with. Only tests set it.
	probeRuntimeForTest runtimeAPI
}

// NewSageMakerClient returns the Amazon SageMaker client.
func NewSageMakerClient() providers.Client {
	c := &client{}
	c.runtimeFor = func(ctx context.Context, credentials providers.Credentials) (runtimeAPI, error) {
		cl, err := c.getOrCreateClient(ctx, credentials)
		if err != nil {
			return nil, err
		}
		return sdkRuntime{Client: cl}, nil
	}
	return c
}

func (c *client) Completions(
	ctx context.Context,
	cfg *providers.Config,
	reqBody []byte,
) ([]byte, error) {
	opts, body, rename, err := prepare(cfg, reqBody)
	if err != nil {
		return nil, err
	}
	rt, err := c.runtimeFor(ctx, cfg.Credentials)
	if err != nil {
		return nil, err
	}

	out, err := rt.InvokeEndpoint(ctx, invokeInput(opts, body))
	if err != nil {
		return nil, backendError(err)
	}
	if !isChatCompletion(out.Body) {
		return nil, registry.NewBackendHTTPError(
			http.StatusBadGateway,
			adapter.EncodeOpenAIGatewayError(http.StatusBadGateway, "unsupported_payload_format", unsupportedPayloadMessage),
			nil,
		)
	}
	return rename.apply(out.Body), nil
}

func (c *client) CompletionsStream(
	ctx context.Context,
	cfg *providers.Config,
	reqBody []byte,
) (iter.Seq2[[]byte, error], error) {
	opts, body, rename, err := prepare(cfg, reqBody)
	if err != nil {
		return nil, err
	}
	rt, err := c.runtimeFor(ctx, cfg.Credentials)
	if err != nil {
		return nil, err
	}

	es, err := rt.InvokeEndpointStream(ctx, streamInput(opts, body))
	if err != nil {
		return nil, backendError(err)
	}
	return normalizeStream(providers.StreamResponse(ctx, payloadBody(ctx, es)), rename), nil
}

func prepare(cfg *providers.Config, reqBody []byte) (providers.SageMakerOptions, []byte, *modelRename, error) {
	opts, err := providers.DecodeSageMakerOptions(cfg.Options)
	if err != nil {
		return providers.SageMakerOptions{}, nil, nil, err
	}
	if err := checkCredentials(cfg.Credentials); err != nil {
		return providers.SageMakerOptions{}, nil, nil, err
	}
	body, err := withServedModel(reqBody, opts.ServedModelName)
	if err != nil {
		return providers.SageMakerOptions{}, nil, nil, err
	}
	return opts, body, renameFor(reqBody, opts.ServedModelName), nil
}

// modelRename puts the model the caller asked for back in the container's
// answers, which name the served model the request was sent with instead. The
// gateway records the answer's model on traces and in the activity log, where
// a served name such as "lmi" means nothing to the caller. Both names are
// JSON strings, quotes included.
type modelRename struct {
	served, requested []byte
}

// renameFor is the rename for a request sent with the served model name in
// place of its own, or nil when nothing was replaced.
func renameFor(reqBody []byte, served string) *modelRename {
	if served == "" {
		return nil
	}
	var probe struct {
		Model string `json:"model"`
	}
	if json.Unmarshal(reqBody, &probe) != nil || probe.Model == "" || probe.Model == served {
		return nil
	}
	from, err := json.Marshal(served)
	if err != nil {
		return nil
	}
	to, err := json.Marshal(probe.Model)
	if err != nil {
		return nil
	}
	return &modelRename{served: from, requested: to}
}

var modelKey = []byte(`"model"`)

// apply replaces the served model with the requested one in the first
// "model" member whose value is the served name. A quote inside a JSON string
// is escaped, so that byte sequence only occurs as a member. b is not
// modified; it is returned as is when there is nothing to replace.
func (r *modelRename) apply(b []byte) []byte {
	if r == nil {
		return b
	}
	for from := 0; ; {
		k := bytes.Index(b[from:], modelKey)
		if k < 0 {
			return b
		}
		next := from + k + len(modelKey)
		at := skipJSONSpace(b, next)
		if at < len(b) && b[at] == ':' {
			at = skipJSONSpace(b, at+1)
			if bytes.HasPrefix(b[at:], r.served) {
				return slices.Concat(b[:at], r.requested, b[at+len(r.served):])
			}
		}
		from = next
	}
}

func skipJSONSpace(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	return i
}

func checkCredentials(credentials providers.Credentials) error {
	if credentials.AwsBedrock == nil {
		return errCredentialsRequired
	}
	if !provider.ValidAWSRegion(credentials.AwsBedrock.Region) {
		return fmt.Errorf("sagemaker: %q is not an AWS region", credentials.AwsBedrock.Region)
	}
	return nil
}

func withServedModel(body []byte, served string) ([]byte, error) {
	if served == "" {
		return body, nil
	}
	name, err := json.Marshal(served)
	if err != nil {
		return nil, err
	}
	out, err := adapter.PatchExactTopLevelFields(body, map[string]json.RawMessage{"model": name}, nil, nil)
	if err != nil {
		return nil, &adapter.RequestDecodeError{Format: adapter.FormatOpenAI, Cause: err}
	}
	return out, nil
}

// routing holds the request fields both invocations take from the options,
// so a new routing option reaches streamed and buffered calls alike.
type routing struct {
	endpoint, component, variant *string
}

func routingOf(opts providers.SageMakerOptions) routing {
	return routing{
		endpoint:  aws.String(opts.EndpointName),
		component: optional(opts.InferenceComponent),
		variant:   optional(opts.TargetVariant),
	}
}

func optional(v string) *string {
	if v == "" {
		return nil
	}
	return aws.String(v)
}

func invokeInput(opts providers.SageMakerOptions, body []byte) *sagemakerruntime.InvokeEndpointInput {
	r := routingOf(opts)
	return &sagemakerruntime.InvokeEndpointInput{
		EndpointName:           r.endpoint,
		InferenceComponentName: r.component,
		TargetVariant:          r.variant,
		Body:                   body,
		ContentType:            aws.String(jsonContentType),
		Accept:                 aws.String(jsonContentType),
	}
}

func streamInput(opts providers.SageMakerOptions, body []byte) *sagemakerruntime.InvokeEndpointWithResponseStreamInput {
	r := routingOf(opts)
	return &sagemakerruntime.InvokeEndpointWithResponseStreamInput{
		EndpointName:           r.endpoint,
		InferenceComponentName: r.component,
		TargetVariant:          r.variant,
		Body:                   body,
		ContentType:            aws.String(jsonContentType),
		Accept:                 aws.String(eventStreamContentType),
	}
}

// isChatCompletion reports whether body has the shape OpenAI SDKs read: a JSON
// object whose "choices" is an array that is empty or whose first choice
// carries a "message". A text completion (choices[].text) or a stream chunk
// (choices[].delta) has choices too, but nothing for the caller's SDK to read.
// The shape decides, not the "object" label, which some OpenAI-compatible
// servers (older TGI Messages API) set to "text_completion" on chat answers.
// It stops at the first choice's "message" key, so the generated content,
// usually most of the body, is not scanned: a full decode costs about a
// millisecond per MiB.
func isChatCompletion(body []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	var skip json.RawMessage
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return false
		}
		if key == "choices" {
			if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
				return false
			}
			tok, err := dec.Token()
			if err != nil {
				return false
			}
			if tok == json.Delim(']') {
				return true
			}
			return tok == json.Delim('{') && hasKey(dec, "message")
		}
		if err := dec.Decode(&skip); err != nil {
			return false
		}
	}
	return false
}

// hasKey reports whether the object dec is inside has key at its top level,
// stopping as soon as it reads the key, before its value.
func hasKey(dec *json.Decoder, key string) bool {
	var skip json.RawMessage
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return false
		}
		if k == key {
			return true
		}
		if err := dec.Decode(&skip); err != nil {
			return false
		}
	}
	return false
}

// loadClient returns the pooled client for key when it was built from the
// same secrets as credentials.
func (c *client) loadClient(key string, credentials providers.Credentials) (*sagemakerruntime.Client, bool) {
	v, ok := c.clientPool.Load(key)
	if !ok {
		return nil, false
	}
	p, ok := v.(*pooledClient)
	if !ok || !p.builtFrom(credentials.AwsBedrock) {
		return nil, false
	}
	return p.runtime, true
}

func (c *client) getOrCreateClient(ctx context.Context, credentials providers.Credentials) (*sagemakerruntime.Client, error) {
	if credentials.AwsBedrock == nil {
		return nil, errCredentialsRequired
	}
	key := clientKey(credentials)
	if cl, ok := c.loadClient(key, credentials); ok {
		return cl, nil
	}
	// Only a client about to be built needs the region checked again;
	// prepare has already checked it for every request.
	if err := checkCredentials(credentials); err != nil {
		return nil, err
	}

	c.buildMu.Lock()
	defer c.buildMu.Unlock()
	if cl, ok := c.loadClient(key, credentials); ok {
		return cl, nil
	}

	cfg, err := awsConfig(ctx, credentials)
	if err != nil {
		return nil, fmt.Errorf("sagemaker: loading AWS config: %w", err)
	}
	cl := sagemakerruntime.NewFromConfig(cfg, retryUnsentOnce)
	c.storeClient(key, credentials, cl)
	return cl, nil
}

// retryUnsentOnce limits the SDK to one retry of a request that never reached
// SageMaker. The gateway decides whether a failed call is retried or fails
// over (PROVIDER_MAX_RETRIES and the consumer's fallback), and an SDK retry of
// anything SageMaker received would repeat a request the endpoint may bill and
// delay that decision. A request lost before it was sent costs nothing to
// resend, and net/http does not resend a POST on its own.
func retryUnsentOnce(o *sagemakerruntime.Options) {
	o.Retryer = retry.NewStandard(func(so *retry.StandardOptions) {
		so.MaxAttempts = 2
		so.MaxBackoff = notSentRetryBackoff
		so.RateLimiter = ratelimit.None
		so.Retryables = []retry.IsErrorRetryable{retry.IsErrorRetryableFunc(notSent)}
	})
}

// notSent reports whether err means the request never reached SageMaker and
// failed fast: the connection was refused, the name did not resolve for a
// transient reason other than a timeout, or the server had already closed the
// pooled connection it was written to. Timeouts are not retried, since a
// second attempt would double the wait before the gateway can fail over.
func notSent(err error) aws.Ternary {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return aws.BoolTernary(dnsErr.IsTemporary && !dnsErr.IsNotFound && !dnsErr.IsTimeout)
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" && !opErr.Timeout() {
		return aws.TrueTernary
	}
	if errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(err.Error(), serverClosedIdle) {
		return aws.TrueTernary
	}
	return aws.FalseTernary
}

// serverClosedIdle is the text of net/http's unexported errServerClosedIdle,
// returned for a POST written to a pooled connection the server had closed.
const serverClosedIdle = "http: server closed idle connection"

// storeClient pools cl, replacing a client of the same key built from other
// secrets. A client built from referenced credentials also replaces every
// earlier one of the same registry, so rotating a referenced value never
// grows the pool.
func (c *client) storeClient(key string, credentials providers.Credentials, cl *sagemakerruntime.Client) {
	if credentials.PoolKey != "" {
		prefix := providers.RefPoolKeyPrefix(credentials.PoolKey)
		c.clientPool.Range(func(k, _ any) bool {
			if s, ok := k.(string); ok && s != key && strings.HasPrefix(s, prefix) {
				c.clientPool.Delete(k)
			}
			return true
		})
	}
	a := credentials.AwsBedrock
	c.clientPool.Store(key, &pooledClient{runtime: cl, secretKey: a.SecretKey, sessionToken: a.SessionToken})
}

// runtimeHTTPClient is the one HTTP client every SageMaker config uses, so
// registries in a region share warm connections to its runtime host. The SDK
// default keeps 10 idle connections per host and builds a pool per
// credentials; past 10 requests in flight, every burst would pay new TCP and
// TLS handshakes. It is built on first use so a response-header timeout set
// at startup applies.
//
// The client is frozen: given a BuildableClient, the SDK clones its transport
// per client in any defaults mode other than legacy (AWS_DEFAULTS_MODE), which
// would quietly end the sharing.
var runtimeHTTPClient = sync.OnceValue(func() aws.HTTPClient {
	return awshttp.NewBuildableClient().WithTransportOptions(tuneTransport).Freeze()
})

func tuneTransport(tr *http.Transport) {
	tr.MaxIdleConns = maxIdleConns
	tr.MaxIdleConnsPerHost = maxIdleConns
	tr.IdleConnTimeout = idleConnTimeout
	tr.ResponseHeaderTimeout = responseHeaderTimeout(providers.DefaultResponseHeaderTimeout)
}

const (
	maxIdleConns    = 100
	idleConnTimeout = 90 * time.Second
	// invocationLimit is how long SageMaker lets a real-time invocation run.
	invocationLimit = 60 * time.Second
	// minHeaderTimeout leaves SageMaker time to report its own timeout, a 408
	// on a connection that stays open, before the gateway's timer fires.
	minHeaderTimeout = invocationLimit + 5*time.Second
)

// responseHeaderTimeout is the gateway's timeout, raised to minHeaderTimeout
// when it would expire with SageMaker's own limit. A timeout an operator set
// below the limit is kept.
func responseHeaderTimeout(configured time.Duration) time.Duration {
	if configured >= invocationLimit && configured < minHeaderTimeout {
		return minHeaderTimeout
	}
	return configured
}

func awsConfig(ctx context.Context, credentials providers.Credentials) (aws.Config, error) {
	a := credentials.AwsBedrock
	roleARN := ""
	if a.UseRole {
		roleARN = a.RoleARN
	}
	return awsauth.LoadConfig(ctx, awsauth.Settings{
		Region:          a.Region,
		AccessKeyID:     a.AccessKey,
		SecretAccessKey: a.SecretKey,
		SessionToken:    a.SessionToken,
		RoleARN:         roleARN,
		SessionName:     sessionName,
		HTTPClient:      runtimeHTTPClient(),
	})
}

// clientKey keys the pool by what identifies the credentials: the region, the
// role, the access key ID and, for referenced credentials, their PoolKey. The
// secret key and the session token are not part of it: the pooled client
// holds them and is rebuilt when they differ (see pooledClient).
func clientKey(credentials providers.Credentials) string {
	a := credentials.AwsBedrock
	key := a.Region + "\x00" + strconv.FormatBool(a.UseRole) + "\x00" + a.RoleARN + "\x00" + a.AccessKey
	if credentials.PoolKey != "" {
		return credentials.PoolKey + ":" + key
	}
	return key
}
