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

package proxy_test

import (
	"context"
	"errors"
	"iter"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	appproxy "github.com/NeuralTrust/TrustGate/pkg/app/proxy"
	proxymocks "github.com/NeuralTrust/TrustGate/pkg/app/proxy/mocks"
	approuting "github.com/NeuralTrust/TrustGate/pkg/app/routing"
	"github.com/NeuralTrust/TrustGate/pkg/common/requestmeta"
	"github.com/NeuralTrust/TrustGate/pkg/domain/identity"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type stubPlugin struct {
	name   string
	stages []policy.Stage
	result *appplugins.Result
	err    error
	ran    chan policy.Stage
	seen   chan appplugins.ExecInput
}

func (s *stubPlugin) Name() string                    { return s.name }
func (s *stubPlugin) MandatoryStages() []policy.Stage { return s.stages }
func (s *stubPlugin) SupportedStages() []policy.Stage { return s.stages }
func (s *stubPlugin) SupportedModes() []policy.Mode   { return []policy.Mode{policy.ModeEnforce} }
func (s *stubPlugin) SupportedProtocols() []appplugins.Protocol {
	return []appplugins.Protocol{appplugins.ProtocolLLM}
}
func (s *stubPlugin) ValidateConfig(map[string]any) error { return nil }
func (s *stubPlugin) MutatesRequestBody() bool            { return false }
func (s *stubPlugin) MutatesResponseBody() bool           { return false }
func (s *stubPlugin) MutatesMetadata() bool               { return false }
func (s *stubPlugin) Execute(_ context.Context, in appplugins.ExecInput) (*appplugins.Result, error) {
	if s.ran != nil {
		s.ran <- in.Stage
	}
	if s.seen != nil {
		s.seen <- in
	}
	return s.result, s.err
}

// maskStubPlugin is a stubPlugin that declares it masks text, as the real masking
// plugins do.
type maskStubPlugin struct{ *stubPlugin }

func (maskStubPlugin) BedrockNative() appplugins.BedrockNativeBehavior {
	return appplugins.BedrockNativeMasks
}

func forwarderWithPlugin(
	t *testing.T,
	invoker appproxy.ProviderInvoker,
	p appplugins.Plugin,
	opts ...appproxy.ForwarderOption,
) appproxy.Forwarder {
	t.Helper()
	reg := appplugins.NewRegistry()
	require.NoError(t, reg.Register(p))
	exec := appplugins.NewExecutor(reg, newTestLogger())
	mgr := cache.NewTTLMapManager(time.Minute)
	return appproxy.NewForwarder(
		loadbalancer.NewBaseFactory(nil, nil, nil, nil, nil),
		newPermissiveCache(t), mgr, invoker, exec, nil, approuting.NewResolver(), nil, nil, nil, newTestLogger(),
		opts...,
	)
}

func TestForward_PreRequestPluginErrorShortCircuits(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	bk := backendFor(gatewayID, "openai")
	rc := routableConsumerWith(gatewayID, bk)
	rc.Policies = []*policy.Policy{{
		ID:       ids.New[ids.PolicyKind](),
		Name:     "pol",
		Slug:     "rate_limiter",
		Enabled:  true,
		Priority: 1,
	}}

	invoker := proxymocks.NewProviderInvoker(t)
	// Invoke must never be called on a rejection.

	p := &stubPlugin{
		name:   "rate_limiter",
		stages: []policy.Stage{policy.StagePreRequest},
		err:    &appplugins.PluginError{StatusCode: 429, Message: "too many", Headers: map[string][]string{"Retry-After": {"60"}}},
	}
	fwd := forwarderWithPlugin(t, invoker, p)

	res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID,
		Consumer:  rc,
		Request:   &infracontext.RequestContext{},
	})
	require.NoError(t, err)
	assert.Equal(t, 429, res.StatusCode)
	assert.Equal(t, []string{"60"}, res.Headers["Retry-After"])
	assert.Contains(t, string(res.Body), "too many")
}

func TestForward_PreRequestStopUpstreamServesCache(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	bk := backendFor(gatewayID, "openai")
	rc := routableConsumerWith(gatewayID, bk)
	rc.Policies = []*policy.Policy{{
		ID:       ids.New[ids.PolicyKind](),
		Name:     "pol",
		Slug:     "semantic_cache",
		Enabled:  true,
		Priority: 1,
	}}

	invoker := proxymocks.NewProviderInvoker(t)

	p := &stubPlugin{
		name:   "semantic_cache",
		stages: []policy.Stage{policy.StagePreRequest},
		result: &appplugins.Result{StatusCode: 200, Body: []byte("cached"), StopUpstream: true, Headers: map[string][]string{"X-Cache-Status": {"HIT"}}},
	}
	fwd := forwarderWithPlugin(t, invoker, p)

	res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID,
		Consumer:  rc,
		Request:   &infracontext.RequestContext{},
	})
	require.NoError(t, err)
	assert.Equal(t, 200, res.StatusCode)
	assert.Equal(t, "cached", string(res.Body))
	assert.Equal(t, []string{"HIT"}, res.Headers["X-Cache-Status"])
}

func TestForward_PreRequestSeesResolvedProvider(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	bk := backendFor(gatewayID, "openai")
	rc := routableConsumerWith(gatewayID, bk)
	rc.Policies = []*policy.Policy{{
		ID:       ids.New[ids.PolicyKind](),
		Name:     "pol",
		Slug:     "token_rate_limiter",
		Enabled:  true,
		Priority: 1,
		Stages:   []policy.Stage{policy.StagePreRequest},
	}}

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().
		Invoke(mock.Anything, mock.Anything, mock.Anything).
		Return(&appproxy.ProviderResponse{StatusCode: 200, Body: []byte("ok")}, nil).
		Once()

	seen := make(chan appplugins.ExecInput, 1)
	p := &stubPlugin{
		name:   "token_rate_limiter",
		stages: []policy.Stage{policy.StagePreRequest},
		result: &appplugins.Result{StatusCode: 200},
		seen:   seen,
	}
	fwd := forwarderWithPlugin(t, invoker, p)

	res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID,
		Consumer:  rc,
		Request:   &infracontext.RequestContext{},
	})
	require.NoError(t, err)
	assert.Equal(t, 200, res.StatusCode)

	select {
	case in := <-seen:
		require.NotNil(t, in.Request)
		assert.Equal(t, "openai", in.Request.Provider)
	case <-time.After(2 * time.Second):
		t.Fatal("pre_request plugin did not run")
	}
}

func TestForward_PreResponsePluginRejectsStream(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	bk := backendFor(gatewayID, "openai")
	rc := routableConsumerWith(gatewayID, bk)
	rc.Policies = []*policy.Policy{{
		ID:       ids.New[ids.PolicyKind](),
		Name:     "pol",
		Slug:     "guardrail",
		Enabled:  true,
		Priority: 1,
	}}

	// The stream is drained internally for cleanup, so guard the shared flag and
	// only assert that no bytes are surfaced to the client (res.Stream is nil).
	stream := func(yield func([]byte, error) bool) {
		yield([]byte("data: leak"), nil)
	}
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().
		InvokeStream(mock.Anything, mock.Anything, mock.Anything).
		Return(&appproxy.ProviderResponse{StatusCode: 200, Stream: stream}, nil).
		Once()

	p := &stubPlugin{
		name:   "guardrail",
		stages: []policy.Stage{policy.StagePreResponse},
		err:    &appplugins.PluginError{StatusCode: 451, Message: "blocked"},
	}
	fwd := forwarderWithPlugin(t, invoker, p)

	req := &infracontext.RequestContext{Body: []byte(`{"stream":true}`)}
	res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID,
		Consumer:  rc,
		Request:   req,
	})
	require.NoError(t, err)
	// A pre_response rejection must short-circuit the streaming success path:
	// the client receives the rejection body, not the upstream stream.
	assert.Nil(t, res.Stream, "rejected stream must not be relayed to the client")
	assert.Equal(t, 451, res.StatusCode)
	assert.Contains(t, string(res.Body), "blocked")
}

// streamInspectorPlugin is a plugin that opted into per-segment inspection and
// answers StreamSettings from the policy, which is what makes StreamPlan yield
// a head gate.
type streamInspectorPlugin struct {
	stubPlugin
	verdict *appplugins.SegmentVerdict
	// blockSeq places the verdict on one block rather than on every one, which
	// is what tells the two cut regimes apart: block 1 is the head.
	blockSeq int
	options  appplugins.StreamOptions
	postSeen chan appplugins.ExecInput
	// segErr, when set, makes every InspectSegment call fail, which under
	// fail_open degrades the stream without cutting it.
	segErr error
}

func (s *streamInspectorPlugin) Execute(
	ctx context.Context,
	in appplugins.ExecInput,
) (*appplugins.Result, error) {
	if in.Stage == policy.StagePostResponse && s.postSeen != nil {
		s.postSeen <- in
	}
	return s.stubPlugin.Execute(ctx, in)
}

func (s *streamInspectorPlugin) InspectSegment(
	_ context.Context,
	_ appplugins.ExecInput,
	seg appplugins.StreamSegment,
) (*appplugins.SegmentVerdict, error) {
	if s.segErr != nil {
		return nil, s.segErr
	}
	if s.blockSeq > 0 && seg.Seq != s.blockSeq {
		return &appplugins.SegmentVerdict{}, nil
	}
	return s.verdict, nil
}

func (s *streamInspectorPlugin) StreamSettings(settings map[string]any) (bool, appplugins.StreamOptions) {
	enabled, _ := settings["enabled"].(bool)
	return enabled, s.options
}

// streamingPolicy wires a consumer with the precompiled plan the forwarder
// reads. StreamPlan is a plan predicate, and the consumer plan is never nil in
// production (app/consumer/consumer_data.go).
func streamingPolicy(t *testing.T, gatewayID ids.GatewayID, p appplugins.Plugin) *appconsumer.RoutableConsumer {
	t.Helper()
	rc := routableConsumerWith(gatewayID, backendFor(gatewayID, "openai"))
	rc.Policies = []*policy.Policy{{
		ID:       ids.New[ids.PolicyKind](),
		Name:     "pol",
		Slug:     p.Name(),
		Enabled:  true,
		Priority: 1,
		Settings: map[string]any{"enabled": true},
	}}
	reg := appplugins.NewRegistry()
	require.NoError(t, reg.Register(p))
	rc.PolicyPlan = appplugins.NewStagePlan(reg, rc.Policies, newTestLogger())
	return rc
}

func sseLinesStream(lines [][]byte) iter.Seq2[[]byte, error] {
	return func(yield func([]byte, error) bool) {
		for _, l := range lines {
			if !yield(l, nil) {
				return
			}
		}
	}
}

// TestForward_HeadBlockIsCutInStream: the head verdict lands before
// finalizeStream returns, and a policy block there ends the stream the way a
// block on any later block does. The response is the provider's 200, not one
// byte of the upstream text is relayed, and since the status has not gone out
// yet the direction header still rides it.
func TestForward_HeadBlockIsCutInStream(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()

	lines := [][]byte{
		[]byte(`data: {"id":"c","choices":[{"index":0,"delta":{"content":"secret"}}]}`), {},
		[]byte("data: [DONE]"), {},
	}
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().
		InvokeStream(mock.Anything, mock.Anything, mock.Anything).
		Return(&appproxy.ProviderResponse{StatusCode: 200, Stream: sseLinesStream(lines)}, nil).
		Once()

	p := &streamInspectorPlugin{
		stubPlugin: stubPlugin{
			name:   "guardrail",
			stages: []policy.Stage{policy.StagePreResponse},
			result: &appplugins.Result{StatusCode: 200},
		},
		verdict: &appplugins.SegmentVerdict{Block: true, Type: "guardrail_violation", Message: "blocked in the head"},
	}
	rc := streamingPolicy(t, gatewayID, p)
	fwd := forwarderWithPlugin(t, invoker, p, appproxy.WithStreamCodec(adapter.NewRegistry()))

	res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID,
		Consumer:  rc,
		Request:   &infracontext.RequestContext{Body: []byte(`{"stream":true}`)},
	})
	require.NoError(t, err)
	assert.Equal(t, 200, res.StatusCode)
	assert.Nil(t, res.Body)
	assert.Equal(t, []string{appplugins.BlockDirectionOutput}, res.Headers[appplugins.BlockDirectionHeader])
	got := strings.Join(collectStream(t, res.Stream), "\n")
	assert.NotContains(t, got, "secret", "a head block must relay none of the text")
	assert.Contains(t, got, `"finish_reason":"content_filter"`)
	assert.Contains(t, got, `"message":"blocked in the head","type":"content_filter","direction":"output"`)
	assert.True(t, strings.HasSuffix(got, "data: [DONE]\n"))
}

// TestForward_PreResponseShortCircuitStopsAStream pins the half of
// runPreResponseGated the buffered leg never needed. applyResults writes a
// StopUpstream result onto the ResponseContext, and finalizeBodyGated renders
// from exactly that, so on a buffered response the short circuit lands without
// anyone reading the stage outcome. finalizeStream renders from the provider
// response and hands the upstream iterator on, so there the same result reached
// nothing at all: the plugin's status and body were dropped and the stream it
// asked to stop was relayed under the provider's own 200.
//
// What replaces the stream is a buffered response, and it has to be one
// throughout. The headers were cloned from a streaming provider response, so
// text/event-stream in front of the plugin's body announces a stream that is
// not there and an SSE client waits for events that never come. The two tails
// the buffered leg runs after its own short circuit run here too: without them
// a plugin-stopped streamed response is invisible to post_response auditing
// while the identical buffered response is not.
func TestForward_PreResponseShortCircuitStopsAStream(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()

	lines := [][]byte{
		[]byte(`data: {"id":"c","choices":[{"index":0,"delta":{"content":"secret"}}]}`), {},
		[]byte("data: [DONE]"), {},
	}
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().
		InvokeStream(mock.Anything, mock.Anything, mock.Anything).
		Return(&appproxy.ProviderResponse{
			StatusCode: 200,
			Headers: map[string][]string{
				"Content-Type":      {"text/event-stream"},
				"Transfer-Encoding": {"chunked"},
			},
			Stream: sseLinesStream(lines),
		}, nil).
		Once()

	ran := make(chan policy.Stage, 4)
	p := &stubPlugin{
		name:   "guardrail",
		stages: []policy.Stage{policy.StagePreResponse, policy.StagePostResponse},
		result: &appplugins.Result{
			StopUpstream: true,
			StatusCode:   451,
			Body:         []byte(`{"error":"stopped at pre_response"}`),
		},
		ran: ran,
	}
	rc := streamingPolicy(t, gatewayID, p)
	fwd := forwarderWithPlugin(t, invoker, p, appproxy.WithStreamCodec(adapter.NewRegistry()))

	res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID,
		Consumer:  rc,
		Request:   &infracontext.RequestContext{Body: []byte(`{"stream":true}`)},
	})
	require.NoError(t, err)
	assert.Nil(t, res.Stream, "a stopped upstream must not be relayed")
	assert.Equal(t, 451, res.StatusCode)
	assert.Equal(t, `{"error":"stopped at pre_response"}`, string(res.Body))

	assert.Equal(t, []string{"application/json"}, res.Headers["Content-Type"],
		"the body that replaced the stream is not an event stream")
	assert.NotContains(t, res.Headers, "Transfer-Encoding",
		"the streaming framing described a response that is no longer sent")

	assert.Contains(t, collectStages(t, ran, 2), policy.StagePostResponse,
		"a stopped streamed response is audited like a stopped buffered one")
}

// TestForward_StreamIsUntouchedWithoutAnInspector is the wiring AC. A policy
// that never opted in must see the stream it sees today, byte for byte.
func TestForward_StreamIsUntouchedWithoutAnInspector(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()

	lines := [][]byte{
		[]byte(`data: {"id":"c","choices":[{"index":0,"delta":{"content":"hi"}}]}`), {},
		[]byte("data: [DONE]"), {},
	}
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().
		InvokeStream(mock.Anything, mock.Anything, mock.Anything).
		Return(&appproxy.ProviderResponse{StatusCode: 200, Stream: sseLinesStream(lines)}, nil).
		Once()

	p := &stubPlugin{
		name:   "guardrail",
		stages: []policy.Stage{policy.StagePreResponse},
		result: &appplugins.Result{StatusCode: 200},
	}
	rc := streamingPolicy(t, gatewayID, p)
	fwd := forwarderWithPlugin(t, invoker, p, appproxy.WithStreamCodec(adapter.NewRegistry()))

	res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID,
		Consumer:  rc,
		Request:   &infracontext.RequestContext{Body: []byte(`{"stream":true}`)},
	})
	require.NoError(t, err)
	require.NotNil(t, res.Stream)

	var got [][]byte
	for line, lineErr := range res.Stream {
		require.NoError(t, lineErr)
		got = append(got, line)
	}
	assert.Equal(t, lines, got)
}

func TestForward_PreResponseInfrastructureErrorBlocksEnforce(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	bk := backendFor(gatewayID, "openai")
	rc := routableConsumerWith(gatewayID, bk)
	rc.Policies = []*policy.Policy{{
		ID:       ids.New[ids.PolicyKind](),
		Name:     "pol",
		Slug:     "guardrail",
		Enabled:  true,
		Priority: 1,
		Stages:   []policy.Stage{policy.StagePreResponse},
		Mode:     policy.ModeEnforce,
	}}

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().
		Invoke(mock.Anything, mock.Anything, mock.Anything).
		Return(&appproxy.ProviderResponse{StatusCode: 200, Body: []byte("unsafe upstream body")}, nil).
		Once()

	p := &stubPlugin{
		name:   "guardrail",
		stages: []policy.Stage{policy.StagePreResponse},
		err:    errors.New("provider policy backend down"),
	}
	fwd := forwarderWithPlugin(t, invoker, p)

	res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID,
		Consumer:  rc,
		Request:   &infracontext.RequestContext{},
	})
	require.NoError(t, err)
	assert.Equal(t, 502, res.StatusCode)
	assert.NotContains(t, string(res.Body), "unsafe upstream body")
	assert.Contains(t, string(res.Body), "pre_response plugin stage failed")
}

func TestForward_PostResponseRunsAfterSyncInvoke(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	bk := backendFor(gatewayID, "openai")
	rc := routableConsumerWith(gatewayID, bk)
	rc.Policies = []*policy.Policy{{
		ID:       ids.New[ids.PolicyKind](),
		Name:     "pol",
		Slug:     "token_rate_limiter",
		Enabled:  true,
		Priority: 1,
	}}

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().
		Invoke(mock.Anything, mock.Anything, mock.Anything).
		Return(&appproxy.ProviderResponse{StatusCode: 200, Body: []byte("ok")}, nil).
		Once()

	ran := make(chan policy.Stage, 4)
	p := &stubPlugin{
		name:   "token_rate_limiter",
		stages: []policy.Stage{policy.StagePreRequest, policy.StagePostResponse},
		result: &appplugins.Result{StatusCode: 200},
		ran:    ran,
	}
	fwd := forwarderWithPlugin(t, invoker, p)

	res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID,
		Consumer:  rc,
		Request:   &infracontext.RequestContext{},
	})
	require.NoError(t, err)
	assert.Equal(t, 200, res.StatusCode)

	stages := collectStages(t, ran, 2)
	assert.Contains(t, stages, policy.StagePreRequest)
	assert.Contains(t, stages, policy.StagePostResponse)
}

// capturePlugin records the ExecInput it observed for a given stage so tests can
// assert what PostResponse saw (accumulated body, usage metadata).
type capturePlugin struct {
	name    string
	stages  []policy.Stage
	seen    chan appplugins.ExecInput
	observe func(context.Context)
}

func (c *capturePlugin) Name() string                    { return c.name }
func (c *capturePlugin) MandatoryStages() []policy.Stage { return c.stages }
func (c *capturePlugin) SupportedStages() []policy.Stage { return c.stages }
func (c *capturePlugin) SupportedModes() []policy.Mode   { return []policy.Mode{policy.ModeEnforce} }
func (c *capturePlugin) SupportedProtocols() []appplugins.Protocol {
	return []appplugins.Protocol{appplugins.ProtocolLLM}
}
func (c *capturePlugin) ValidateConfig(map[string]any) error { return nil }
func (c *capturePlugin) MutatesRequestBody() bool            { return false }
func (c *capturePlugin) MutatesResponseBody() bool           { return false }
func (c *capturePlugin) MutatesMetadata() bool               { return false }
func (c *capturePlugin) Execute(ctx context.Context, in appplugins.ExecInput) (*appplugins.Result, error) {
	if in.Stage == policy.StagePostResponse && c.seen != nil {
		if c.observe != nil {
			c.observe(ctx)
		}
		c.seen <- in
	}
	return &appplugins.Result{StatusCode: 200}, nil
}

func TestForward_PostResponseRunsAfterStreamDrained(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	bk := backendFor(gatewayID, "openai")
	rc := routableConsumerWith(gatewayID, bk)
	rc.Policies = []*policy.Policy{{
		ID:       ids.New[ids.PolicyKind](),
		Name:     "pol",
		Slug:     "token_rate_limiter",
		Enabled:  true,
		Priority: 1,
	}}

	streamLines := [][]byte{[]byte("data: {\"a\":1}"), {}, []byte("data: {\"b\":2}")}
	stream := func(yield func([]byte, error) bool) {
		for _, l := range streamLines {
			if !yield(l, nil) {
				return
			}
		}
	}

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().
		InvokeStream(mock.Anything, mock.Anything, mock.Anything).
		Return(&appproxy.ProviderResponse{StatusCode: 200, Stream: stream}, nil).
		Once()

	ctx := requestmeta.NewContext(context.Background(), "203.0.113.42", map[string][]string{"User-Agent": {"client/1.0"}})
	principal := &identity.Principal{Subject: "end-user", Claims: map[string]any{"email": "user@example.test"}}
	ctx, cancel := context.WithCancel(identity.WithPrincipal(ctx, principal))
	defer cancel()
	seen := make(chan appplugins.ExecInput, 1)
	p := &capturePlugin{
		name:   "token_rate_limiter",
		stages: []policy.Stage{policy.StagePreRequest, policy.StagePostResponse},
		seen:   seen,
		observe: func(postCtx context.Context) {
			assert.NoError(t, postCtx.Err())
			_, bounded := postCtx.Deadline()
			assert.True(t, bounded)
			assert.Equal(t, principal, identity.PrincipalFromContext(postCtx))
			assert.Equal(t, requestmeta.FromContext(ctx), requestmeta.FromContext(postCtx))
		},
	}
	fwd := forwarderWithPlugin(t, invoker, p)

	req := &infracontext.RequestContext{Body: []byte(`{"stream":true}`)}
	res, err := fwd.Forward(ctx, appproxy.ForwardInput{
		GatewayID: gatewayID,
		Consumer:  rc,
		Request:   req,
	})
	require.NoError(t, err)
	require.NotNil(t, res.Stream)

	// PostResponse must not fire until the consumer drains the stream.
	select {
	case <-seen:
		t.Fatal("PostResponse fired before the stream was drained")
	case <-time.After(50 * time.Millisecond):
	}

	cancel()
	var relayed []string
	for line, lineErr := range res.Stream {
		require.NoError(t, lineErr)
		relayed = append(relayed, string(line))
	}
	assert.Equal(t, []string{"data: {\"a\":1}", "", "data: {\"b\":2}"}, relayed,
		"every upstream line (including the blank separator) must reach the client verbatim")

	select {
	case in := <-seen:
		assert.Equal(t, []byte("data: {\"a\":1}\ndata: {\"b\":2}\n"), in.Response.Body,
			"PostResponse should observe the accumulated body without blank separators")
	case <-time.After(2 * time.Second):
		t.Fatal("PostResponse never ran after the stream drained")
	}
}

// abortChargingPlugin is a capturePlugin that charges a stream ended early.
type abortChargingPlugin struct{ *capturePlugin }

func (abortChargingPlugin) ChargesAbortedStreams() bool { return true }

func forwardAbortedStream(t *testing.T, p appplugins.Plugin, upstreamErr error) {
	t.Helper()
	gatewayID := ids.New[ids.GatewayKind]()
	bk := backendFor(gatewayID, "openai")
	rc := routableConsumerWith(gatewayID, bk)
	rc.Policies = []*policy.Policy{{
		ID:       ids.New[ids.PolicyKind](),
		Name:     "pol",
		Slug:     "token_rate_limiter",
		Enabled:  true,
		Priority: 1,
	}}

	stream := func(yield func([]byte, error) bool) {
		for i := 0; i < 5; i++ {
			if upstreamErr != nil && i == 2 {
				yield(nil, upstreamErr)
				return
			}
			if !yield([]byte("data: chunk-"+strconv.Itoa(i)), nil) {
				return
			}
		}
	}

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().
		InvokeStream(mock.Anything, mock.Anything, mock.Anything).
		Return(&appproxy.ProviderResponse{StatusCode: 200, Stream: stream}, nil).
		Once()
	fwd := forwarderWithPlugin(t, invoker, p)

	req := &infracontext.RequestContext{Body: []byte(`{"stream":true}`)}
	res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID,
		Consumer:  rc,
		Request:   req,
	})
	require.NoError(t, err)
	require.NotNil(t, res.Stream)

	read := 0
	for _, lineErr := range res.Stream {
		if lineErr != nil {
			break
		}
		read++
		if upstreamErr == nil && read == 2 {
			break
		}
	}
}

func TestForward_AbortedStreamSkipsPluginsThatDoNotChargeIt(t *testing.T) {
	seen := make(chan appplugins.ExecInput, 1)
	forwardAbortedStream(t, &capturePlugin{
		name:   "token_rate_limiter",
		stages: []policy.Stage{policy.StagePreRequest, policy.StagePostResponse},
		seen:   seen,
	}, nil)

	select {
	case <-seen:
		t.Fatal("a plugin that does not charge an aborted stream must not read its partial body")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestForward_AbortedStreamIsChargedWithWhatWasSent(t *testing.T) {
	tests := []struct {
		name        string
		upstreamErr error
	}{
		{name: "the client leaves"},
		{name: "the upstream fails mid-answer", upstreamErr: errors.New("upstream reset")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seen := make(chan appplugins.ExecInput, 1)
			forwardAbortedStream(t, abortChargingPlugin{&capturePlugin{
				name:   "token_rate_limiter",
				stages: []policy.Stage{policy.StagePreRequest, policy.StagePostResponse},
				seen:   seen,
			}}, tt.upstreamErr)

			select {
			case in := <-seen:
				assert.True(t, in.Response.StreamAborted)
				assert.Equal(t, []byte("data: chunk-0\ndata: chunk-1\n"), in.Response.Body,
					"post_response reads the events the client was sent")
			case <-time.After(2 * time.Second):
				t.Fatal("post_response never charged the aborted stream")
			}
		})
	}
}

func TestForward_CompletedStreamIsNotMarkedAborted(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	bk := backendFor(gatewayID, "openai")
	rc := routableConsumerWith(gatewayID, bk)
	rc.Policies = []*policy.Policy{{
		ID:       ids.New[ids.PolicyKind](),
		Name:     "pol",
		Slug:     "token_rate_limiter",
		Enabled:  true,
		Priority: 1,
	}}
	stream := func(yield func([]byte, error) bool) {
		yield([]byte("data: chunk"), nil)
	}
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().
		InvokeStream(mock.Anything, mock.Anything, mock.Anything).
		Return(&appproxy.ProviderResponse{StatusCode: 200, Stream: stream}, nil).
		Once()
	seen := make(chan appplugins.ExecInput, 1)
	fwd := forwarderWithPlugin(t, invoker, abortChargingPlugin{&capturePlugin{
		name:   "token_rate_limiter",
		stages: []policy.Stage{policy.StagePreRequest, policy.StagePostResponse},
		seen:   seen,
	}})
	res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID,
		Consumer:  rc,
		Request:   &infracontext.RequestContext{Body: []byte(`{"stream":true}`)},
	})
	require.NoError(t, err)
	for range res.Stream {
	}

	select {
	case in := <-seen:
		assert.False(t, in.Response.StreamAborted)
	case <-time.After(2 * time.Second):
		t.Fatal("post_response never ran")
	}
}

func collectStages(t *testing.T, ch chan policy.Stage, n int) []policy.Stage {
	t.Helper()
	var out []policy.Stage
	timeout := time.After(2 * time.Second)
	for i := 0; i < n; i++ {
		select {
		case s := <-ch:
			out = append(out, s)
		case <-timeout:
			t.Fatalf("timed out waiting for stage %d/%d", i+1, n)
		}
	}
	return out
}

// TestForward_MidStreamCutEndsOnATerminatorAndDrainsTheUpstream is the other
// regime end to end. Past the head the status is committed, so the rejection is
// a 200 that ends on a content-filter terminator — and the upstream it
// abandoned is still read to the end in the background, because usage rides the
// last chunk and observeChunk sees it when the line is read, not when it is
// released. Without that wiring a cut stream is charged nothing at all.
func TestForward_MidStreamCutEndsOnATerminatorAndDrainsTheUpstream(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()

	lines := [][]byte{
		[]byte(`data: {"id":"c","choices":[{"index":0,"delta":{"content":"one"}}]}`), {},
		[]byte(`data: {"id":"c","choices":[{"index":0,"delta":{"content":"two"}}]}`), {},
		[]byte(`data: {"id":"c","choices":[{"index":0,"delta":{"content":"three"}}]}`), {},
		[]byte(`data: {"id":"c","choices":[],"usage":{"prompt_tokens":1,"completion_tokens":2,"total_tokens":3}}`), {},
		[]byte("data: [DONE]"), {},
	}
	var pulled atomic.Int64
	counted := func(yield func([]byte, error) bool) {
		for _, l := range lines {
			pulled.Add(1)
			if !yield(l, nil) {
				return
			}
		}
	}

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().
		InvokeStream(mock.Anything, mock.Anything, mock.Anything).
		Return(&appproxy.ProviderResponse{StatusCode: 200, Stream: counted}, nil).
		Once()

	p := &streamInspectorPlugin{
		stubPlugin: stubPlugin{
			name:   "guardrail",
			stages: []policy.Stage{policy.StagePreResponse},
			result: &appplugins.Result{StatusCode: 200},
		},
		verdict:  &appplugins.SegmentVerdict{Block: true, Type: "guardrail_violation", Message: "blocked mid-stream"},
		blockSeq: 2,
		options:  appplugins.StreamOptions{HeadChars: 1, MinCharsBetweenEvals: 1},
	}
	rc := streamingPolicy(t, gatewayID, p)
	fwd := forwarderWithPlugin(t, invoker, p, appproxy.WithStreamCodec(adapter.NewRegistry()))

	res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID,
		Consumer:  rc,
		Request:   &infracontext.RequestContext{Body: []byte(`{"stream":true}`)},
	})
	require.NoError(t, err)
	require.NotNil(t, res.Stream)
	assert.Equal(t, 200, res.StatusCode, "the status went out with the head block")

	var got []string
	for line, lineErr := range res.Stream {
		require.NoError(t, lineErr)
		got = append(got, string(line))
	}
	assert.Equal(t, []string{string(lines[0]), ""}, got[:2], "only the block the head cleared is relayed")
	assert.NotContains(t, got, string(lines[2]), "the block the verdict was about is never written")
	assert.Equal(t, []string{
		`data: {"id":"c","object":"chat.completion.chunk","choices":` +
			`[{"index":0,"delta":{},"finish_reason":"content_filter"}]}`, "",
		`data: {"error":{"message":"blocked mid-stream","type":"content_filter","direction":"output"}}`, "",
		"data: [DONE]", "",
	}, got[2:])

	require.Eventually(t, func() bool {
		return pulled.Load() == int64(len(lines))
	}, time.Second, 5*time.Millisecond,
		"the cut must leave the rest of the upstream to the background drain, usage chunk included")
}

// TestForward_PostResponseWaitsForTheCutDrain is the ordering B8.4's acceptance
// criterion actually needs. Usage rides the last chunk, and on a cut that chunk
// is still upstream when the terminator reaches the client: a post_response that
// fired on the next statement would hand token_rate_limiter a req.Metadata the
// drain had not written yet, charging a blocked stream nothing — and it would
// read that map while the drain's goroutine was writing it, which is a fatal
// concurrent map access rather than a stale number.
//
// The client is not what waits. Its whole body is collected below before the
// drain is released, so the terminator reached it while the upstream was still
// being read.
func TestForward_PostResponseWaitsForTheCutDrain(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()

	lines := [][]byte{
		[]byte(`data: {"id":"c","choices":[{"index":0,"delta":{"content":"one"}}]}`), {},
		[]byte(`data: {"id":"c","choices":[{"index":0,"delta":{"content":"two"}}]}`), {},
		[]byte(`data: {"id":"c","choices":[],"usage":{"prompt_tokens":1,"completion_tokens":2,"total_tokens":3}}`), {},
	}
	release := make(chan struct{})
	var pulled atomic.Int64
	held := func(yield func([]byte, error) bool) {
		for i, l := range lines {
			// The usage chunk is where the drain earns its keep, so it is the
			// one the upstream withholds.
			if i == len(lines)-2 {
				<-release
			}
			pulled.Add(1)
			if !yield(l, nil) {
				return
			}
		}
	}

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().
		InvokeStream(mock.Anything, mock.Anything, mock.Anything).
		Return(&appproxy.ProviderResponse{StatusCode: 200, Stream: held}, nil).
		Once()

	seen := make(chan appplugins.ExecInput, 2)
	p := &streamInspectorPlugin{
		stubPlugin: stubPlugin{
			name:   "guardrail",
			stages: []policy.Stage{policy.StagePreResponse, policy.StagePostResponse},
			result: &appplugins.Result{StatusCode: 200},
		},
		verdict:  &appplugins.SegmentVerdict{Block: true, Type: "guardrail_violation", Message: "blocked mid-stream"},
		blockSeq: 2,
		options:  appplugins.StreamOptions{HeadChars: 1, MinCharsBetweenEvals: 1},
		postSeen: seen,
	}
	rc := streamingPolicy(t, gatewayID, p)
	fwd := forwarderWithPlugin(t, invoker, p, appproxy.WithStreamCodec(adapter.NewRegistry()))

	res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID,
		Consumer:  rc,
		Request:   &infracontext.RequestContext{Body: []byte(`{"stream":true}`)},
	})
	require.NoError(t, err)
	require.NotNil(t, res.Stream)

	for line, lineErr := range res.Stream {
		require.NoError(t, lineErr)
		_ = line
	}

	select {
	case in := <-seen:
		t.Fatalf("post_response ran at stage %s while the drain was still reading", in.Stage)
	case <-time.After(100 * time.Millisecond):
	}

	close(release)
	select {
	case in := <-seen:
		assert.Equal(t, policy.StagePostResponse, in.Stage)
	case <-time.After(2 * time.Second):
		t.Fatal("post_response never ran after the drain finished")
	}
	assert.Equal(t, int64(len(lines)), pulled.Load(),
		"the drain reached the usage chunk before post_response read the request")
}

// postResponseStreamCut drives one streamed response through the stream guard
// and returns what the post_response leg saw. It is the proxy half of RUN-1759:
// the plugin skips a cut stream only because the proxy says the stream was cut.
func postResponseStreamCut(t *testing.T, p *streamInspectorPlugin, lines [][]byte, drained <-chan appplugins.ExecInput) bool {
	t.Helper()
	return postResponseContext(t, p, lines, drained).StreamCut
}

// postResponseContext is the same drive, returning the whole response context
// post_response saw so a test can read any flag the proxy stamps on it.
func postResponseContext(t *testing.T, p *streamInspectorPlugin, lines [][]byte, drained <-chan appplugins.ExecInput) *infracontext.ResponseContext {
	t.Helper()
	gatewayID := ids.New[ids.GatewayKind]()
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().
		InvokeStream(mock.Anything, mock.Anything, mock.Anything).
		Return(&appproxy.ProviderResponse{StatusCode: 200, Stream: sseLinesStream(lines)}, nil).
		Once()
	rc := streamingPolicy(t, gatewayID, p)
	fwd := forwarderWithPlugin(t, invoker, p, appproxy.WithStreamCodec(adapter.NewRegistry()))

	res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID,
		Consumer:  rc,
		Request:   &infracontext.RequestContext{Body: []byte(`{"stream":true}`)},
	})
	require.NoError(t, err)
	require.NotNil(t, res.Stream)
	for _, lineErr := range res.Stream {
		require.NoError(t, lineErr)
	}
	select {
	case in := <-drained:
		require.Equal(t, policy.StagePostResponse, in.Stage)
		require.NotNil(t, in.Response)
		return in.Response
	case <-time.After(2 * time.Second):
		t.Fatal("post_response never ran")
	}
	return nil
}

func streamCutTestLines() [][]byte {
	return [][]byte{
		[]byte(`data: {"id":"c","choices":[{"index":0,"delta":{"content":"one"}}]}`), {},
		[]byte(`data: {"id":"c","choices":[{"index":0,"delta":{"content":"two"}}]}`), {},
		[]byte(`data: {"id":"c","choices":[{"index":0,"delta":{"content":"three"}}]}`), {},
		[]byte(`data: [DONE]`), {},
	}
}

func newStreamCutPlugin(seen chan appplugins.ExecInput) *streamInspectorPlugin {
	return &streamInspectorPlugin{
		stubPlugin: stubPlugin{
			name:   "guardrail",
			stages: []policy.Stage{policy.StagePreResponse, policy.StagePostResponse},
			result: &appplugins.Result{StatusCode: 200},
		},
		verdict:  &appplugins.SegmentVerdict{},
		options:  appplugins.StreamOptions{HeadChars: 1, MinCharsBetweenEvals: 1},
		postSeen: seen,
	}
}

func TestForward_PostResponseSeesWhetherTheStreamWasCut(t *testing.T) {
	t.Run("a block verdict after the head is a cut", func(t *testing.T) {
		seen := make(chan appplugins.ExecInput, 1)
		p := newStreamCutPlugin(seen)
		p.verdict = &appplugins.SegmentVerdict{Block: true, Type: "guardrail_violation", Message: "blocked mid-stream"}
		p.blockSeq = 2
		assert.True(t, postResponseStreamCut(t, p, streamCutTestLines(), seen))
	})
	t.Run("a stream that completes is not a cut", func(t *testing.T) {
		seen := make(chan appplugins.ExecInput, 1)
		p := newStreamCutPlugin(seen)
		assert.False(t, postResponseStreamCut(t, p, streamCutTestLines(), seen))
	})
	t.Run("a degraded fail_open stream that was not cut is not a cut", func(t *testing.T) {
		seen := make(chan appplugins.ExecInput, 1)
		p := newStreamCutPlugin(seen)
		p.segErr = errors.New("guard unavailable")
		assert.False(t, postResponseStreamCut(t, p, streamCutTestLines(), seen))
	})
}

// ENG-1738: post_response skips its own full-text pass only because the proxy
// says the stream guard already evaluated the final block in full. Anything
// less than that must leave the flag false so the audit stays the only pass.
func TestForward_PostResponseSeesWhetherTheFinalBlockWasInspected(t *testing.T) {
	t.Run("a completed stream whose final block was evaluated", func(t *testing.T) {
		seen := make(chan appplugins.ExecInput, 1)
		p := newStreamCutPlugin(seen)
		assert.True(t, postResponseContext(t, p, streamCutTestLines(), seen).StreamFinalInspected)
	})
	t.Run("a degraded fail_open stream never had a final block evaluated", func(t *testing.T) {
		seen := make(chan appplugins.ExecInput, 1)
		p := newStreamCutPlugin(seen)
		p.segErr = errors.New("guard unavailable")
		assert.False(t, postResponseContext(t, p, streamCutTestLines(), seen).StreamFinalInspected)
	})
	t.Run("a cut stream is not final inspected", func(t *testing.T) {
		seen := make(chan appplugins.ExecInput, 1)
		p := newStreamCutPlugin(seen)
		p.verdict = &appplugins.SegmentVerdict{Block: true, Type: "guardrail_violation", Message: "blocked mid-stream"}
		p.blockSeq = 2
		assert.False(t, postResponseContext(t, p, streamCutTestLines(), seen).StreamFinalInspected)
	})
}
