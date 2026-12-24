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

package trace_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNew_GeneratesTraceIDWhenEmpty(t *testing.T) {
	rt := trace.New("", trace.Metadata{GatewayID: "gw"})
	assert.NotEmpty(t, rt.TraceID())
	assert.Equal(t, "gw", rt.Metadata().GatewayID)
}

func TestNew_KeepsProvidedTraceID(t *testing.T) {
	rt := trace.New("trace-123", trace.Metadata{})
	assert.Equal(t, "trace-123", rt.TraceID())
}

func TestSetConsumer_StampsMetadata(t *testing.T) {
	rt := trace.New("t", trace.Metadata{GatewayID: "gw"})
	rt.SetConsumer("consumer-1", "support-bot-eu")
	meta := rt.Metadata()
	assert.Equal(t, "consumer-1", meta.ConsumerID)
	assert.Equal(t, "support-bot-eu", meta.ConsumerName)
	assert.Equal(t, "gw", meta.GatewayID)
}

func TestSetSessionID_StampsMetadata(t *testing.T) {
	rt := trace.New("t", trace.Metadata{GatewayID: "gw"})
	rt.SetSessionID("conversation-1")
	rt.SetSessionID("")
	assert.Equal(t, "conversation-1", rt.Metadata().SessionID, "an empty id does not clear it")
	assert.Equal(t, "gw", rt.Metadata().GatewayID)
}

func TestSetPrincipal_StampsMetadata(t *testing.T) {
	rt := trace.New("t", trace.Metadata{GatewayID: "gw"})
	rt.SetPrincipal("alice")
	assert.Equal(t, "alice", rt.Metadata().PrincipalSubject)
}

func TestSetPrincipalIdentity_StampsSubjectMethodAndEmail(t *testing.T) {
	rt := trace.New("t", trace.Metadata{GatewayID: "gw"})
	rt.SetPrincipalIdentity("alice", "jwt", "ada@example.com")
	meta := rt.Metadata()
	assert.Equal(t, "alice", meta.PrincipalSubject)
	assert.Equal(t, "jwt", meta.PrincipalMethod)
	assert.Equal(t, "ada@example.com", meta.PrincipalEmail)
}

func TestSetPrincipalIdentity_DoesNotClearExistingFields(t *testing.T) {
	rt := trace.New("t", trace.Metadata{GatewayID: "gw"})
	rt.SetPrincipalIdentity("alice", "api_key", "")
	rt.SetPrincipalIdentity("", "", "ada@example.com")
	meta := rt.Metadata()
	assert.Equal(t, "alice", meta.PrincipalSubject)
	assert.Equal(t, "api_key", meta.PrincipalMethod)
	assert.Equal(t, "ada@example.com", meta.PrincipalEmail)
}

func TestSetAuthID_IgnoresAnEmptyID(t *testing.T) {
	rt := trace.New("t", trace.Metadata{GatewayID: "gw"})
	rt.SetAuthID("")
	assert.Empty(t, rt.Metadata().AuthID)
	rt.SetAuthID("auth-1")
	rt.SetAuthID("")
	assert.Equal(t, "auth-1", rt.Metadata().AuthID)
}

func TestStartSpan_RecordsTypedSpansInOrder(t *testing.T) {
	rt := trace.New("t", trace.Metadata{})
	llm := rt.StartSpan(trace.SpanLLM, "openai")
	mcp := rt.StartSpan(trace.SpanMCP, "tool")

	spans := rt.Spans()
	require.Len(t, spans, 2)
	assert.Same(t, llm, spans[0])
	assert.Same(t, mcp, spans[1])
	assert.Equal(t, trace.SpanLLM, spans[0].Type)
	assert.Equal(t, trace.SpanMCP, spans[1].Type)
	assert.NotEmpty(t, spans[0].ID)
	assert.NotEqual(t, spans[0].ID, spans[1].ID)
}

func TestLLMUsage_ReturnsSpanUsageNotSum(t *testing.T) {
	rt := trace.New("t", trace.Metadata{})
	first := rt.StartSpan(trace.SpanLLM, "openai")
	first.ObserveUsage(&adapter.CanonicalUsage{InputTokens: 5, OutputTokens: 5, TotalTokens: 10})
	first.End()

	served := rt.StartSpan(trace.SpanLLM, "openai")
	served.ObserveUsage(&adapter.CanonicalUsage{InputTokens: 7, OutputTokens: 3, TotalTokens: 10})
	served.End()

	usage := rt.LLMUsage()
	require.NotNil(t, usage)
	assert.Equal(t, 10, usage.TotalTokens, "must return the served span usage, not 20")
	assert.Equal(t, 7, usage.InputTokens)
}

func TestObserveLLMUsage_TargetsMostRecentLLMSpan(t *testing.T) {
	rt := trace.New("t", trace.Metadata{})
	rt.StartSpan(trace.SpanLLM, "openai").End()
	_ = rt.StartSpan(trace.SpanLLM, "openai")

	rt.ObserveLLMUsage(&adapter.CanonicalUsage{InputTokens: 3, OutputTokens: 4, TotalTokens: 7})

	usage := rt.LLMUsage()
	require.NotNil(t, usage)
	assert.Equal(t, 7, usage.TotalTokens)
	assert.Nil(t, rt.Spans()[0].Usage())
	assert.NotNil(t, rt.Spans()[1].Usage())
}

func TestObserveLLMResult_TargetsMostRecentLLMSpanAndAccumulates(t *testing.T) {
	rt := trace.New("t", trace.Metadata{})
	rt.StartSpan(trace.SpanLLM, "openai").End()
	_ = rt.StartSpan(trace.SpanLLM, "openai")

	rt.ObserveLLMResult("gpt-4o-2024-08-06", "")
	rt.ObserveLLMResult("", "stop")

	served, ok := rt.Spans()[1].LLMAttrsCopy()
	require.True(t, ok)
	assert.Equal(t, "gpt-4o-2024-08-06", served.Model)
	assert.Equal(t, "stop", served.FinishReason)

	first, ok := rt.Spans()[0].LLMAttrsCopy()
	require.True(t, ok)
	assert.Empty(t, first.Model)
	assert.Empty(t, first.FinishReason)
}

func TestObserveLLMResult_NoopWithoutLLMSpanOrEmpty(t *testing.T) {
	rt := trace.New("t", trace.Metadata{})
	_ = rt.StartSpan(trace.SpanMCP, "tool")
	rt.ObserveLLMResult("gpt-4o", "stop")
	rt.ObserveLLMResult("", "")
	_, ok := rt.Spans()[0].LLMAttrsCopy()
	assert.False(t, ok)
}

func TestSpan_SetLLMResultIgnoresEmptyValues(t *testing.T) {
	rt := trace.New("t", trace.Metadata{})
	span := rt.StartSpan(trace.SpanLLM, "openai")
	span.SetLLMResult("claude-3-5-sonnet", "tool_calls")
	span.SetLLMResult("", "")
	attrs, ok := span.LLMAttrsCopy()
	require.True(t, ok)
	assert.Equal(t, "claude-3-5-sonnet", attrs.Model)
	assert.Equal(t, "tool_calls", attrs.FinishReason)
}

func TestSpan_SetScore(t *testing.T) {
	rt := trace.New("t", trace.Metadata{})
	span := rt.StartSpan(trace.SpanPlugin, "prompt_guard")
	span.SetScore(0.93, "prompt-injection")
	attrs := span.PluginAttrsCopy()
	require.NotNil(t, attrs.Score)
	assert.InDelta(t, 0.93, *attrs.Score, 1e-9)
	assert.Equal(t, "prompt-injection", attrs.ScoreLabel)
}

func TestObserveLLMUsage_NoopWithoutLLMSpanOrNil(t *testing.T) {
	rt := trace.New("t", trace.Metadata{})
	_ = rt.StartSpan(trace.SpanMCP, "tool")
	rt.ObserveLLMUsage(&adapter.CanonicalUsage{TotalTokens: 9})
	rt.ObserveLLMUsage(nil)
	assert.Nil(t, rt.LLMUsage())
}

func TestLLMUsage_NilWithoutLLMSpan(t *testing.T) {
	rt := trace.New("t", trace.Metadata{})
	mcp := rt.StartSpan(trace.SpanMCP, "tool")
	mcp.End()
	assert.Nil(t, rt.LLMUsage(), "MCP-only request has no token usage")
}

func TestSpan_ObserveUsageAccumulatesAndIgnoresNil(t *testing.T) {
	rt := trace.New("t", trace.Metadata{})
	span := rt.StartSpan(trace.SpanLLM, "anthropic")
	span.ObserveUsage(&adapter.CanonicalUsage{OutputTokens: 1, TotalTokens: 1})
	span.ObserveUsage(&adapter.CanonicalUsage{OutputTokens: 4, TotalTokens: 4})
	span.ObserveUsage(nil)
	require.NotNil(t, span.Usage())
	assert.Equal(t, 4, span.Usage().TotalTokens)
}

func TestSpan_LatencyZeroUntilEnded(t *testing.T) {
	rt := trace.New("t", trace.Metadata{})
	span := rt.StartSpan(trace.SpanLLM, "openai")
	assert.Zero(t, span.Latency())
	span.End()
	assert.GreaterOrEqual(t, span.Latency().Nanoseconds(), int64(0))
	assert.False(t, span.EndedAt().IsZero())
}

func TestDone_FiresOnCompleteOnlyAfterAsyncWorkFinishes(t *testing.T) {
	rt := trace.New("t", trace.Metadata{})
	var fired int32
	rt.OnComplete(func() { atomic.AddInt32(&fired, 1) })

	rt.AddAsync() // post_response registered before the request hold is released

	rt.Done() // request hold released, but async still pending
	assert.Equal(t, int32(0), atomic.LoadInt32(&fired), "must not fire while async work is pending")

	rt.Done() // async finished
	assert.Equal(t, int32(1), atomic.LoadInt32(&fired), "fires once both request and async are done")
}

func TestDone_FiresOnceWithoutAsyncWork(t *testing.T) {
	rt := trace.New("t", trace.Metadata{})
	var fired int32
	rt.OnComplete(func() { atomic.AddInt32(&fired, 1) })

	rt.Done()
	rt.Done() // extra Done must not double-fire
	assert.Equal(t, int32(1), atomic.LoadInt32(&fired))
}

func TestContext_RoundTrip(t *testing.T) {
	rt := trace.New("t", trace.Metadata{})
	ctx := trace.NewContext(context.Background(), rt)
	assert.Same(t, rt, trace.FromContext(ctx))
}

func TestFromContext_NilSafe(t *testing.T) {
	var nilCtx context.Context
	assert.Nil(t, trace.FromContext(nilCtx))
	assert.Nil(t, trace.FromContext(context.Background()))
}

func TestRequestTrace_ConcurrentSpanRecording(t *testing.T) {
	rt := trace.New("t", trace.Metadata{})
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := rt.StartSpan(trace.SpanLLM, "openai")
			s.ObserveUsage(&adapter.CanonicalUsage{TotalTokens: 1})
			s.End()
		}()
	}
	wg.Wait()
	assert.Len(t, rt.Spans(), 50)
}

// Streaming providers report usage across several events and do not all repeat
// every field. The span has to accumulate, because whichever event happens to
// arrive last would otherwise define the whole request.
func TestObserveUsage_MergesAcrossEventsInsteadOfOverwriting(t *testing.T) {
	rt := trace.New("t-merge", trace.Metadata{})
	span := rt.StartSpan(trace.SpanLLM, "anthropic")

	// message_start: the whole prompt, both cache buckets, the TTL split.
	span.ObserveUsage(&adapter.CanonicalUsage{
		InputTokens: 6732, OutputTokens: 1, TotalTokens: 6733,
		CacheWriteInputTokens: 6723, CacheWrite1hInputTokens: 6723,
	})
	// message_delta: the completion, and no TTL split.
	span.ObserveUsage(&adapter.CanonicalUsage{
		InputTokens: 6732, OutputTokens: 5, TotalTokens: 6737,
		CacheWriteInputTokens: 6723,
	})

	got := span.Usage()
	require.NotNil(t, got)
	assert.Equal(t, 6732, got.InputTokens)
	assert.Equal(t, 5, got.OutputTokens, "the completion advances")
	assert.Equal(t, 6723, got.CacheWriteInputTokens)
	assert.Equal(t, 6723, got.CacheWrite1hInputTokens,
		"the premium share must survive the event that omits it")
}

// The documented Anthropic delta carries only output_tokens, which would zero the
// prompt under an overwrite.
func TestObserveUsage_OutputOnlyEventCannotZeroThePrompt(t *testing.T) {
	rt := trace.New("t-zero", trace.Metadata{})
	span := rt.StartSpan(trace.SpanLLM, "anthropic")

	span.ObserveUsage(&adapter.CanonicalUsage{
		InputTokens: 8416, OutputTokens: 1, TotalTokens: 8417, CachedInputTokens: 8403,
	})
	span.ObserveUsage(&adapter.CanonicalUsage{OutputTokens: 15})

	got := span.Usage()
	require.NotNil(t, got)
	assert.Equal(t, 8416, got.InputTokens, "a prompt billed at zero is the failure this prevents")
	assert.Equal(t, 8403, got.CachedInputTokens)
	assert.Equal(t, 15, got.OutputTokens)
	assert.Equal(t, 8431, got.TotalTokens)
}

func TestSpan_SetMCPPolicyScopeRoundTripsACopy(t *testing.T) {
	rt := trace.New("trace-scope", trace.Metadata{})
	span := rt.StartSpan(trace.SpanMCP, "tools/call")
	span.SetMCPUpstream("asana", "reg-7", "mcp.asana.com", "com.asana/mcp", "streamable-http", "search")

	matched := []string{"pol-a"}
	skipped := []trace.MCPSkippedPolicy{{ID: "pol-b", Name: "B", Reason: "destination"}}
	span.SetMCPPolicyScope(trace.MCPPolicyScope{Evaluated: 2, Matched: matched, Skipped: skipped})
	matched[0] = "mutated"
	skipped[0].Reason = "mutated"

	attrs, ok := span.MCPAttrsCopy()
	require.True(t, ok)
	require.NotNil(t, attrs.PolicyScope)
	assert.Equal(t, 2, attrs.PolicyScope.Evaluated)
	assert.Equal(t, []string{"pol-a"}, attrs.PolicyScope.Matched, "the span owns its copy of Matched")
	assert.Equal(t, []trace.MCPSkippedPolicy{{ID: "pol-b", Name: "B", Reason: "destination"}}, attrs.PolicyScope.Skipped,
		"the span owns its copy of Skipped")
	assert.Equal(t, "asana", attrs.ServerName, "stamping the scope keeps the upstream")
	assert.Equal(t, "search", attrs.UpstreamTool)
}

func TestSpan_MCPPolicyScopeAbsentUntilStamped(t *testing.T) {
	rt := trace.New("trace-scope-absent", trace.Metadata{})
	span := rt.StartSpan(trace.SpanMCP, "tools/list")
	span.SetMCPTargets(2)

	attrs, ok := span.MCPAttrsCopy()
	require.True(t, ok)
	assert.Nil(t, attrs.PolicyScope)

	span.SetMCPPolicyScope(trace.MCPPolicyScope{})
	attrs, _ = span.MCPAttrsCopy()
	require.NotNil(t, attrs.PolicyScope)
	assert.Equal(t, trace.MCPPolicyScope{}, *attrs.PolicyScope,
		"an empty decision is still a decision: zero scoped policies were evaluated")
}

func TestRequestTrace_ObserversWriteTheServedAttempt(t *testing.T) {
	rt := trace.New("t", trace.Metadata{})
	relayed := rt.StartSpan(trace.SpanLLM, "west")
	relayed.LLM.RegistryID = "west"
	relayed.MarkRelayed()
	later := rt.StartSpan(trace.SpanLLM, "central")
	later.LLM.RegistryID = "central"

	rt.ObserveLLMUsage(&adapter.CanonicalUsage{TotalTokens: 7})
	rt.ObserveLLMResult("model-west", "stop")
	rt.ObserveLLMTurnID("turn-1")

	served, ok := rt.ServedLLMAttrs()
	require.True(t, ok)
	assert.Equal(t, "west", served.RegistryID)
	require.NotNil(t, served.Usage)
	assert.Equal(t, 7, served.Usage.TotalTokens)
	assert.Equal(t, "model-west", served.Model)
	assert.Equal(t, "stop", served.FinishReason)
	assert.Equal(t, "turn-1", served.TurnID)

	untouched, _ := later.LLMAttrsCopy()
	assert.Nil(t, untouched.Usage, "the later attempt is not the one reported")
	assert.Empty(t, untouched.TurnID)
}

func TestRequestTrace_ObserversWriteTheLastAttemptWithoutARelay(t *testing.T) {
	rt := trace.New("t", trace.Metadata{})
	rt.StartSpan(trace.SpanLLM, "first").LLM.RegistryID = "first"
	rt.StartSpan(trace.SpanLLM, "last").LLM.RegistryID = "last"
	rt.ObserveLLMTurnID("turn-1")

	served, ok := rt.ServedLLMAttrs()
	require.True(t, ok)
	assert.Equal(t, "last", served.RegistryID)
	assert.Equal(t, "turn-1", served.TurnID)
}
