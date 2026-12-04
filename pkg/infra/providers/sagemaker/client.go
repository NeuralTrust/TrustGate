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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net"
	"net/http"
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
	"github.com/aws/aws-sdk-go-v2/service/sagemakerruntime"
)

// SessionName is the RoleSessionName SageMaker clients use when they assume a
// role.
const SessionName = "SageMakerClientSession"

const notSentRetryBackoff = 250 * time.Millisecond

const (
	jsonContentType        = "application/json"
	eventStreamContentType = "text/event-stream"
)

// UnsupportedPayloadMessage is the error a caller gets when the endpoint
// answers with something other than an OpenAI chat completion.
const UnsupportedPayloadMessage = "sagemaker: the endpoint returned an unsupported payload format; an OpenAI-compatible chat container (LMI, vLLM or TGI Messages API) is required"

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
	out, err := r.InvokeEndpointWithResponseStream(ctx, params)
	if err != nil {
		return nil, err
	}
	return out.GetStream(), nil
}

type client struct {
	clientPool sync.Map
	buildMu    sync.Mutex
	runtimeFor func(ctx context.Context, credentials providers.Credentials) (runtimeAPI, error)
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
	opts, body, err := prepare(cfg, reqBody)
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
			adapter.EncodeOpenAIGatewayError(http.StatusBadGateway, "unsupported_payload_format", UnsupportedPayloadMessage),
			nil,
		)
	}
	return out.Body, nil
}

func (c *client) CompletionsStream(
	ctx context.Context,
	cfg *providers.Config,
	reqBody []byte,
) (iter.Seq2[[]byte, error], error) {
	opts, body, err := prepare(cfg, reqBody)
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
	return normalizeStream(providers.StreamResponse(ctx, payloadBody(ctx, es))), nil
}

func prepare(cfg *providers.Config, reqBody []byte) (providers.SageMakerOptions, []byte, error) {
	opts, err := providers.DecodeSageMakerOptions(cfg.Options)
	if err != nil {
		return providers.SageMakerOptions{}, nil, err
	}
	if err := checkCredentials(cfg.Credentials); err != nil {
		return providers.SageMakerOptions{}, nil, err
	}
	body, err := withServedModel(reqBody, opts.ServedModelName)
	if err != nil {
		return providers.SageMakerOptions{}, nil, err
	}
	return opts, body, nil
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

func invokeInput(opts providers.SageMakerOptions, body []byte) *sagemakerruntime.InvokeEndpointInput {
	in := &sagemakerruntime.InvokeEndpointInput{
		EndpointName: aws.String(opts.EndpointName),
		Body:         body,
		ContentType:  aws.String(jsonContentType),
		Accept:       aws.String(jsonContentType),
	}
	if opts.InferenceComponent != "" {
		in.InferenceComponentName = aws.String(opts.InferenceComponent)
	}
	if opts.TargetVariant != "" {
		in.TargetVariant = aws.String(opts.TargetVariant)
	}
	return in
}

func streamInput(opts providers.SageMakerOptions, body []byte) *sagemakerruntime.InvokeEndpointWithResponseStreamInput {
	in := &sagemakerruntime.InvokeEndpointWithResponseStreamInput{
		EndpointName: aws.String(opts.EndpointName),
		Body:         body,
		ContentType:  aws.String(jsonContentType),
		Accept:       aws.String(eventStreamContentType),
	}
	if opts.InferenceComponent != "" {
		in.InferenceComponentName = aws.String(opts.InferenceComponent)
	}
	if opts.TargetVariant != "" {
		in.TargetVariant = aws.String(opts.TargetVariant)
	}
	return in
}

func isChatCompletion(body []byte) bool {
	var probe struct {
		Choices []struct{} `json:"choices"`
	}
	return json.Unmarshal(body, &probe) == nil && probe.Choices != nil
}

func (c *client) loadClient(key string) (*sagemakerruntime.Client, bool) {
	v, ok := c.clientPool.Load(key)
	if !ok {
		return nil, false
	}
	cl, ok := v.(*sagemakerruntime.Client)
	return cl, ok
}

func (c *client) getOrCreateClient(ctx context.Context, credentials providers.Credentials) (*sagemakerruntime.Client, error) {
	if err := checkCredentials(credentials); err != nil {
		return nil, err
	}
	key := clientKey(credentials)
	if cl, ok := c.loadClient(key); ok {
		return cl, nil
	}

	c.buildMu.Lock()
	defer c.buildMu.Unlock()
	if cl, ok := c.loadClient(key); ok {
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

// storeClient pools cl. A client built from referenced credentials replaces
// every earlier one of the same registry, so rotating a referenced value
// never grows the pool.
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
	c.clientPool.Store(key, cl)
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
		SessionName:     SessionName,
	})
}

// clientKey identifies the pooled client for credentials. Every field that
// changes how requests are signed is part of it, hashed so that no secret is
// kept as a map key.
func clientKey(credentials providers.Credentials) string {
	a := credentials.AwsBedrock
	h := sha256.New()
	for _, part := range []string{a.Region, strconv.FormatBool(a.UseRole), a.RoleARN, a.AccessKey, a.SecretKey, a.SessionToken} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if credentials.PoolKey != "" {
		return credentials.PoolKey + ":" + digest
	}
	return digest
}
