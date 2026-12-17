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

package otlp

import (
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics/events"
	"github.com/NeuralTrust/TrustGate/pkg/metrics"
	"github.com/stretchr/testify/assert"
	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
)

func strptr(s string) *string { return &s }

func i64ptr(v int64) *int64 { return &v }

func attrsOf(rec otellog.Record) map[string]attribute.Value {
	m := make(map[string]attribute.Value, rec.AttributesLen())
	rec.WalkAttributes(func(kv attribute.KeyValue) bool {
		m[string(kv.Key)] = kv.Value
		return true
	})
	return m
}

var savingsUsd = events.DecimalFloat(0.02)

func fullEvent() *events.Event {
	return &events.Event{
		SchemaVersion:    events.SchemaVersion,
		TraceID:          "trace-123",
		GatewayID:        "gw-1",
		TenantID:         "team-1",
		OccurredOn:       1_700_000_000_000,
		Consumer:         events.Consumer{ID: "c-1", Name: "alice"},
		PrincipalSubject: "user-42",
		PrincipalMethod:  "jwt",
		PrincipalEmail:   "ada@example.com",
		SessionID:        "sess-1",
		Status:           events.Status{Code: 200},
		Request: events.Request{
			Method:         "POST",
			Path:           "/v1/chat/completions",
			Provider:       "openai",
			Model:          "gpt-4o",
			RequestedModel: "gpt-4o-mini",
			ModelLabel:     "default",
			Stream:         false,
			Body:           "request-body",
		},
		Response: events.Response{
			StatusCode:   200,
			FinishReason: "stop",
			Body:         strptr("hello world"),
		},
		Usage: &events.Usage{
			PromptTokens:            10,
			CompletionTokens:        5,
			TotalTokens:             15,
			CachedInputTokens:       2,
			CacheWriteInputTokens:   3,
			CacheWrite1hInputTokens: 4,
			ToolUseInputTokens:      6,
			ReasoningOutputTokens:   1,
		},
		Cost:    &events.Cost{PromptUsd: events.DecimalFloat(0.002), CompletionUsd: events.DecimalFloat(0.008), TotalUsd: events.DecimalFloat(0.01), SavingsUsd: &savingsUsd, Currency: "USD"},
		Latency: events.Latency{TotalMs: 120, ProviderMs: i64ptr(100), PoliciesMs: 14, RoutingMs: 4, GatewayMs: 2},
		Attempts: []events.Attempt{
			{Provider: "openai", Attempt: 1, StatusCode: 200},
		},
		PolicyChain: []events.PolicyEntry{
			{Name: "rate-limit", Stage: "pre", Decision: "allow"},
		},
	}
}

func TestEventToRecord_StandardAndProprietaryCoexist(t *testing.T) {
	t.Parallel()
	rec := eventToRecord(fullEvent())

	assert.Equal(t, eventName(events.SchemaVersion, metrics.Metadata), rec.EventName())
	assert.Equal(t, otellog.SeverityInfo, rec.Severity())

	attrs := attrsOf(rec)

	assert.Equal(t, "openai", attrs["gen_ai.provider.name"].AsString())
	assert.Equal(t, "gpt-4o", attrs["gen_ai.request.model"].AsString())
	assert.Equal(t, int64(10), attrs["gen_ai.usage.input_tokens"].AsInt64())
	assert.Equal(t, int64(5), attrs["gen_ai.usage.output_tokens"].AsInt64())
	assert.Equal(t, "POST", attrs["http.request.method"].AsString())
	assert.Equal(t, int64(200), attrs["http.response.status_code"].AsInt64())
	assert.Equal(t, "/v1/chat/completions", attrs["url.path"].AsString())

	finish := attrs["gen_ai.response.finish_reasons"].AsStringSlice()
	assert.Equal(t, []string{"stop"}, finish)

	assert.Equal(t, int64(events.SchemaVersion), attrs["trustgate.schema_version"].AsInt64())
	assert.Equal(t, "trace-123", attrs["trustgate.trace_id"].AsString())
	assert.Equal(t, "gw-1", attrs["trustgate.gateway_id"].AsString())
	assert.Equal(t, "team-1", attrs["trustgate.tenant_id"].AsString())
	assert.Equal(t, "c-1", attrs["trustgate.consumer.id"].AsString())
	assert.Equal(t, "alice", attrs["trustgate.consumer.name"].AsString())
	assert.Equal(t, "user-42", attrs["trustgate.principal.subject"].AsString())
	assert.Equal(t, "jwt", attrs["trustgate.principal.method"].AsString())
	assert.Equal(t, "ada@example.com", attrs["trustgate.principal.email"].AsString())
	assert.InDelta(t, 0.01, attrs["trustgate.cost.total_usd"].AsFloat64(), 1e-9)
	assert.Equal(t, "USD", attrs["trustgate.cost.currency"].AsString())
	assert.InDelta(t, 0.02, attrs["trustgate.cost.savings_usd"].AsFloat64(), 1e-9)
	assert.Equal(t, int64(15), attrs["trustgate.usage.total_tokens"].AsInt64())
	assert.Equal(t, int64(2), attrs["trustgate.usage.cached_input_tokens"].AsInt64())
	assert.Equal(t, int64(3), attrs["trustgate.usage.cache_write_input_tokens"].AsInt64())
	assert.Equal(t, int64(4), attrs["trustgate.usage.cache_write_1h_input_tokens"].AsInt64())
	assert.Equal(t, int64(6), attrs["trustgate.usage.tool_use_input_tokens"].AsInt64())
	assert.Equal(t, int64(1), attrs["trustgate.usage.reasoning_output_tokens"].AsInt64())
	assert.Equal(t, int64(120), attrs["trustgate.latency.total_ms"].AsInt64())
	assert.Equal(t, int64(100), attrs["trustgate.latency.provider_ms"].AsInt64())
	assert.Equal(t, int64(14), attrs["trustgate.latency.policies_ms"].AsInt64())
	assert.Equal(t, int64(4), attrs["trustgate.latency.routing_ms"].AsInt64())
	assert.Equal(t, int64(2), attrs["trustgate.latency.gateway_ms"].AsInt64())
	assert.Equal(t,
		attrs["trustgate.latency.total_ms"].AsInt64(),
		attrs["trustgate.latency.provider_ms"].AsInt64()+
			attrs["trustgate.latency.policies_ms"].AsInt64()+
			attrs["trustgate.latency.routing_ms"].AsInt64()+
			attrs["trustgate.latency.gateway_ms"].AsInt64(),
		"the buckets reconcile against total_ms; the exporter must not break the split the builder made")

	assert.Contains(t, attrs["trustgate.policy_chain"].AsString(), "rate-limit")
	assert.Equal(t, int64(1), attrs["trustgate.attempts.count"].AsInt64())
	assert.Contains(t, attrs["trustgate.attempts"].AsString(), "openai")
}

func TestEventToRecord_EmitsTheAuthIDOnlyWhenPresent(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"application key on a consumer": "auth-1",
		"no auth id":                    "",
	}
	for name, authID := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			evt := fullEvent()
			evt.AuthID = authID

			got, present := attrsOf(eventToRecord(evt))["trustgate.auth.id"]

			assert.Equal(t, authID != "", present)
			if present {
				assert.Equal(t, authID, got.AsString())
			}
		})
	}
}

func TestEventToRecord_EmitsTheModelDisplayNameOnlyWhenPresent(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"labelled inference profile": "Claude Sonnet (prod)",
		"no label":                   "",
	}
	for name, displayName := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			evt := fullEvent()
			evt.Request.ModelDisplayName = displayName

			attrs := attrsOf(eventToRecord(evt))
			got, present := attrs["trustgate.model_display_name"]

			assert.Equal(t, displayName != "", present)
			if present {
				assert.Equal(t, displayName, got.AsString())
			}
			assert.Equal(t, "default", attrs["trustgate.model_label"].AsString())
		})
	}
}

func TestEventToRecord_EmitsTheKeyKindAndGroup(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		kind, groupID string
	}{
		"a group key":             {kind: "personal", groupID: "g-eng"},
		"a personal key":          {kind: "personal"},
		"an application key":      {kind: "application"},
		"a credential, not a key": {},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			evt := fullEvent()
			evt.AuthKind, evt.AuthGroupID = tc.kind, tc.groupID

			attrs := attrsOf(eventToRecord(evt))

			kind, present := attrs["trustgate.auth.kind"]
			assert.Equal(t, tc.kind != "", present)
			if present {
				assert.Equal(t, tc.kind, kind.AsString())
			}
			group, present := attrs["trustgate.auth.group_id"]
			assert.Equal(t, tc.groupID != "", present, "only a group key names a group")
			if present {
				assert.Equal(t, tc.groupID, group.AsString())
			}
		})
	}
}

func TestEventToRecord_OmitsBodies(t *testing.T) {
	t.Parallel()
	evt := fullEvent()
	evt.Request.Body = "request-body"
	evt.Response.Body = strptr("hello world")

	rec := eventToRecord(evt)
	attrs := attrsOf(rec)

	assert.Empty(t, rec.Body().AsString())
	_, hasRequestBody := attrs["trustgate.request.body"]
	assert.False(t, hasRequestBody)
}

func TestEventToRecord_SecurityUsesJSONString(t *testing.T) {
	t.Parallel()
	evt := fullEvent()
	evt.Security = []string{"code_injection", "prompt_injection"}
	security := attrsOf(eventToRecord(evt))[attrSecurity]
	assert.Equal(t, attribute.STRING, security.Type())
	assert.JSONEq(t, `["code_injection","prompt_injection"]`, security.AsString())
	evt.Security = nil
	_, exists := attrsOf(eventToRecord(evt))[attrSecurity]
	assert.False(t, exists)
}

func TestEventToRecord_Severity(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		code int
		want otellog.Severity
	}{
		{"informational", 200, otellog.SeverityInfo},
		{"missing status", 0, otellog.SeverityInfo},
		{"client error", 429, otellog.SeverityWarn},
		{"server error", 500, otellog.SeverityError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			evt := fullEvent()
			evt.Status.Code = tc.code
			rec := eventToRecord(evt)
			assert.Equal(t, tc.want, rec.Severity())
		})
	}
}

func TestEventToRecord_StatusFields(t *testing.T) {
	t.Parallel()
	evt := fullEvent()
	evt.Status = events.Status{Code: 504, IsTimeout: true, Outcome: "timeout", Reason: "upstream deadline"}
	rec := eventToRecord(evt)
	attrs := attrsOf(rec)

	assert.Equal(t, "timeout", attrs["trustgate.status.outcome"].AsString())
	assert.Equal(t, "upstream deadline", attrs["trustgate.status.reason"].AsString())
	assert.True(t, attrs["trustgate.status.is_timeout"].AsBool())
}

func TestEventToRecord_StatusTimeoutOmittedWhenFalse(t *testing.T) {
	t.Parallel()
	rec := eventToRecord(fullEvent())
	attrs := attrsOf(rec)
	_, ok := attrs["trustgate.status.is_timeout"]
	assert.False(t, ok)
}

func TestEventToRecord_BodyOmittedIsMarkedOnTheMetadataRecord(t *testing.T) {
	t.Parallel()
	_, ok := attrsOf(eventToRecord(fullEvent()))["trustgate.request_body_omitted"]
	assert.False(t, ok, "omitted when the body was carried")

	evt := fullEvent()
	evt.Request.Body, evt.Request.Preview, evt.Request.BodyOmitted = "", "", true
	assert.True(t, attrsOf(eventToRecord(evt))["trustgate.request_body_omitted"].AsBool())
	_, onRaw := attrsOf(rawEventToRecord(evt))["trustgate.request_body_omitted"]
	assert.False(t, onRaw, "the raw record carries bodies and join keys only")
}

func TestEventToRecord_NoUsage(t *testing.T) {
	t.Parallel()
	evt := fullEvent()
	evt.Usage = nil
	evt.Cost = nil
	rec := eventToRecord(evt)
	attrs := attrsOf(rec)

	_, hasInput := attrs["gen_ai.usage.input_tokens"]
	assert.False(t, hasInput)
	_, hasTotal := attrs["trustgate.usage.total_tokens"]
	assert.False(t, hasTotal)
	_, hasCost := attrs["trustgate.cost.total_usd"]
	assert.False(t, hasCost)
}

func TestEventToRecord_Streaming(t *testing.T) {
	t.Parallel()
	evt := fullEvent()
	evt.Request.Stream = true
	rec := eventToRecord(evt)
	attrs := attrsOf(rec)
	assert.True(t, attrs["gen_ai.request.stream"].AsBool())
}

func TestEventToRecord_EmptyTrace(t *testing.T) {
	t.Parallel()
	evt := fullEvent()
	evt.TraceID = ""
	rec := eventToRecord(evt)
	attrs := attrsOf(rec)
	_, ok := attrs["trustgate.trace_id"]
	assert.False(t, ok)
	assert.Equal(t, eventName(events.SchemaVersion, metrics.Metadata), rec.EventName())
}

func TestEventToRecord_Nil(t *testing.T) {
	t.Parallel()
	rec := eventToRecord(nil)
	assert.Equal(t, "", rec.EventName())
}

func TestEventToRecord_OmitsProviderMsWhenNoAttempt(t *testing.T) {
	t.Parallel()
	evt := fullEvent()
	evt.Latency.ProviderMs = nil
	evt.Attempts = nil

	attrs := attrsOf(eventToRecord(evt))

	_, ok := attrs["trustgate.latency.provider_ms"]
	assert.False(t, ok, "a request that never called the provider must not emit provider_ms")
	assert.Equal(t, int64(120), attrs["trustgate.latency.total_ms"].AsInt64())
	assert.Equal(t, int64(14), attrs["trustgate.latency.policies_ms"].AsInt64())
}

func TestEventToRecord_EmitsZeroProviderMsForFastAttempt(t *testing.T) {
	t.Parallel()
	evt := fullEvent()
	zero := int64(0)
	evt.Latency.ProviderMs = &zero

	attrs := attrsOf(eventToRecord(evt))

	assert.Equal(t, int64(0), attrs["trustgate.latency.provider_ms"].AsInt64())
}

func TestEventToRecord_OmitsSavingsWhenAbsent(t *testing.T) {
	t.Parallel()
	evt := fullEvent()
	evt.Cost.SavingsUsd = nil

	attrs := attrsOf(eventToRecord(evt))

	_, hasSavings := attrs["trustgate.cost.savings_usd"]
	assert.False(t, hasSavings)
	_, hasCost := attrs["trustgate.cost.total_usd"]
	assert.True(t, hasCost)
}

func TestEventToRecord_EmitsSourceSavingsWhenSet(t *testing.T) {
	t.Parallel()
	evt := fullEvent()
	compression := events.DecimalFloat(0.00075)
	cache := events.DecimalFloat(0)
	evt.Cost.CompressionSavingsUsd = &compression
	evt.Cost.CacheSavingsUsd = &cache

	attrs := attrsOf(eventToRecord(evt))

	assert.InDelta(t, 0.00075, attrs["trustgate.cost.compression_savings_usd"].AsFloat64(), 1e-12)
	cacheAttr, hasCache := attrs["trustgate.cost.cache_savings_usd"]
	assert.True(t, hasCache, "a zero saving is an answer and must be emitted")
	assert.InDelta(t, 0, cacheAttr.AsFloat64(), 1e-12)
}

func TestEventToRecord_OmitsSourceSavingsWhenAbsent(t *testing.T) {
	t.Parallel()
	evt := fullEvent()
	evt.Cost.CompressionSavingsUsd = nil
	evt.Cost.CacheSavingsUsd = nil

	attrs := attrsOf(eventToRecord(evt))

	_, hasCompression := attrs["trustgate.cost.compression_savings_usd"]
	_, hasCache := attrs["trustgate.cost.cache_savings_usd"]
	assert.False(t, hasCompression)
	assert.False(t, hasCache)
}

func TestEventToRecord_EmitsRetentionExpiry(t *testing.T) {
	evt := fullEvent()
	evt.Retention = &events.Retention{Plan: "standard", ExpiresAt: 1_702_592_000_000}

	attrs := attrsOf(eventToRecord(evt))

	assert.Equal(t, int64(1_702_592_000_000), attrs["trustgate.retention.expires_at"].AsInt64())
	assert.Equal(t, "standard", attrs["trustgate.retention.plan"].AsString())
}

// The raw stream lands in its own table, which needs the same expiry to key a TTL on.
func TestRawEventToRecord_EmitsRetentionExpiry(t *testing.T) {
	evt := fullEvent()
	evt.Retention = &events.Retention{Plan: "free", ExpiresAt: 1_700_604_800_000}

	attrs := attrsOf(rawEventToRecord(evt))

	assert.Equal(t, int64(1_700_604_800_000), attrs["trustgate.retention.expires_at"].AsInt64())
	assert.Equal(t, "free", attrs["trustgate.retention.plan"].AsString())
}

// An unstamped gateway must emit nothing rather than an expiry nobody set: the
// sink's own fallback is the correct authority, and a zero would read as expired.
func TestEventToRecord_OmitsRetentionWhenUnstamped(t *testing.T) {
	for name, retention := range map[string]*events.Retention{
		"absent":      nil,
		"zero expiry": {Plan: "free", ExpiresAt: 0},
	} {
		t.Run(name, func(t *testing.T) {
			evt := fullEvent()
			evt.Retention = retention

			for class, attrs := range map[string]map[string]attribute.Value{
				"metadata": attrsOf(eventToRecord(evt)),
				"raw":      attrsOf(rawEventToRecord(evt)),
			} {
				_, hasExpiry := attrs["trustgate.retention.expires_at"]
				assert.False(t, hasExpiry, "%s class must not carry an expiry", class)
				_, hasPlan := attrs["trustgate.retention.plan"]
				assert.False(t, hasPlan, "%s class must not carry a plan", class)
			}
		})
	}
}

func TestRequestPreview_OnlyOnTheRawRecord(t *testing.T) {
	evt := fullEvent()
	evt.Request.Preview = "start of the prompt"

	raw := attrsOf(rawEventToRecord(evt))
	assert.Equal(t, "start of the prompt", raw["trustgate.request.preview"].AsString())

	metadata := evt.MetadataView()
	_, leaked := attrsOf(eventToRecord(&metadata))["trustgate.request.preview"]
	assert.False(t, leaked, "metadata record must not carry the request preview")
}

// SensibleView whitelists fields by hand, so retention has to be named there or the
// raw stream silently loses it.
func TestSensibleView_CarriesRetention(t *testing.T) {
	evt := fullEvent()
	evt.Retention = &events.Retention{Plan: "enterprise", ExpiresAt: 1_731_536_000_000}

	assert.Equal(t, evt.Retention, evt.SensibleView().Retention)
}

// TestEventToRecord_PrincipalMethodPassesThroughVerbatim pins the RUN-1501
// principal-method values on the wire. The attribute is a low-cardinality
// string with no mapping table on either side, so whatever the gateway stamps
// is exactly what an operator reads.
func TestEventToRecord_PrincipalMethodPassesThroughVerbatim(t *testing.T) {
	t.Parallel()
	for _, method := range []string{"oauth", "external_jwt", "api_key", "mtls", "introspection", "jwt"} {
		t.Run(method, func(t *testing.T) {
			rec := eventToRecord(&events.Event{
				SchemaVersion:   events.SchemaVersion,
				Kind:            events.KindLLM,
				TraceID:         "trace-1",
				GatewayID:       "gw-1",
				PrincipalMethod: method,
			})
			assert.Equal(t, method, attrsOf(rec)[attrPrincipalMethod].AsString())
		})
	}
}

// RUN-1710: a streamed external guardrail entry carries failure_reason and
// failure_detail inside the policy-chain JSON, next to a failed_closed or
// failed_open decision. The keys are not new attributes: they ride in the
// existing trustgate.policy_chain string, so the mapping must pass them through
// untouched (and the extras sanitizer must not mistake them for credentials).
func TestEventToRecord_StreamedFailureReasonTravelsInThePolicyChain(t *testing.T) {
	t.Parallel()
	for _, decision := range []string{"failed_closed", "failed_open"} {
		t.Run(decision, func(t *testing.T) {
			t.Parallel()
			ev := fullEvent()
			ev.PolicyChain = []events.PolicyEntry{{
				Name:     "bedrock_guardrail",
				Stage:    "pre_response",
				Decision: decision,
				Extras: events.SanitizeExtras(map[string]any{
					"decision":       decision,
					"failure_reason": "transport",
					"failure_detail": "throttled",
					"streaming":      map[string]any{"enabled": true, "evals_total": 3},
				}),
			}}

			attrs := attrsOf(eventToRecord(ev))

			chain := attrs["trustgate.policy_chain"].AsString()
			assert.Contains(t, chain, `"decision":"`+decision+`"`)
			assert.Contains(t, chain, `"failure_reason":"transport"`)
			assert.Contains(t, chain, `"failure_detail":"throttled"`)
		})
	}
}

func TestCorrelationIDs_OnlyOnTheRawRecord(t *testing.T) {
	evt := fullEvent()
	evt.ClientTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	evt.MCPSessionID = "mcp-sess-1"

	raw := evt.SensibleView()
	rawAttrs := attrsOf(rawEventToRecord(&raw))
	assert.Equal(t, "4bf92f3577b34da6a3ce929d0e0e4736", rawAttrs["trustgate.client_trace_id"].AsString())
	assert.Equal(t, "mcp-sess-1", rawAttrs["trustgate.mcp_session_id"].AsString())

	metadata := evt.MetadataView()
	metaAttrs := attrsOf(eventToRecord(&metadata))
	_, leakedTrace := metaAttrs["trustgate.client_trace_id"]
	_, leakedSession := metaAttrs["trustgate.mcp_session_id"]
	assert.False(t, leakedTrace, "metadata record must not carry the client trace id")
	assert.False(t, leakedSession, "metadata record must not carry the MCP session id")
}

func TestRawEventToRecord_OmitsAbsentCorrelationIDs(t *testing.T) {
	raw := fullEvent().SensibleView()
	attrs := attrsOf(rawEventToRecord(&raw))

	_, hasTrace := attrs["trustgate.client_trace_id"]
	_, hasSession := attrs["trustgate.mcp_session_id"]
	assert.False(t, hasTrace)
	assert.False(t, hasSession)
}

func TestEventToRecord_EmitsTheGatewayMCPHostOnlyWhenPresent(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"resolved gateway":    "default-70293662.mcp.dev.neuraltrust.ai",
		"host not computable": "",
	}
	for name, host := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			evt := fullEvent()
			evt.GatewayMCPHost = host

			got, present := attrsOf(eventToRecord(evt))["trustgate.gateway.mcp_host"]

			assert.Equal(t, host != "", present)
			if present {
				assert.Equal(t, host, got.AsString())
			}
		})
	}
}

// The hybrid raw table reads the key kind and group of the same event, so an MCP
// record must carry them for both stores to agree.
func TestEventToRecord_EmitsTheKeyKindOfAnMCPRequest(t *testing.T) {
	t.Parallel()
	evt := fullEvent()
	evt.Kind = events.KindMCP
	evt.AuthKind = "personal"
	evt.AuthGroupID = "g-data"

	attrs := attrsOf(eventToRecord(evt))

	assert.Equal(t, "personal", attrs["trustgate.auth.kind"].AsString())
	assert.Equal(t, "g-data", attrs["trustgate.auth.group_id"].AsString())
	assert.Equal(t, evt.AuthKind, evt.SensibleView().AuthKind, "the hybrid row reads the same value")
}

// The sensible view carries the request metadata for the hybrid raw table; the
// raw OTLP record must still carry none of it, so trustgate_raw is unchanged.
func TestRawEventToRecord_EmitsNoRequestMetadata(t *testing.T) {
	t.Parallel()
	evt := fullEvent()
	evt.GatewayMCPHost = "default-70293662.mcp.dev.neuraltrust.ai"
	evt.AuthKind = "personal"
	evt.Request.Path = "/store/mcp"
	evt.Response.StatusCode = 403
	raw := evt.SensibleView()

	attrs := attrsOf(rawEventToRecord(&raw))

	for _, key := range []string{
		"trustgate.gateway.mcp_host", "url.path", "trustgate.consumer.id", "trustgate.consumer.name",
		"trustgate.principal.method", "trustgate.auth.kind", "http.response.status_code",
	} {
		_, present := attrs[key]
		assert.False(t, present, "raw record must not carry %s", key)
	}
}
