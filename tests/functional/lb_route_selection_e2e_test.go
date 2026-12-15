//go:build functional

package functional_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newDelayedChatUpstream answers a chat call after delay, as an SSE stream when
// the request asks for one and as a JSON body otherwise.
func newDelayedChatUpstream(t *testing.T, marker string, delay time.Duration) *fakeUpstream {
	t.Helper()
	u := &fakeUpstream{}
	u.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		u.record(r)
		time.Sleep(delay)
		var probe struct {
			Stream bool `json:"stream"`
		}
		_ = json.Unmarshal(body, &probe)
		if probe.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":%q}}]}\n\n", marker)
			_, _ = io.WriteString(w, "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w,
			`{"id":"chatcmpl-test","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":%q},"finish_reason":"stop"}]}`,
			marker,
		)
	}))
	t.Cleanup(u.server.Close)
	return u
}

func otlpExporterGateway(receiver *otlpReceiver) map[string]any {
	return map[string]any{
		"slug": uniqueName("lbsel-gw"),
		"telemetry": map[string]any{"exporters": []map[string]any{{
			"name": "selection-collector", "type": "otlp",
			"settings": map[string]any{"endpoint": receiver.server.URL, "protocol": "http/protobuf", "insecure": true, "compression": "none"},
		}}},
	}
}

func lowestLatencyConsumerOn(t *testing.T, gatewayID string, fast, slow *fakeUpstream, latency map[string]any) (string, string) {
	t.Helper()
	fastID := CreateRegistry(t, gatewayID, openaiBackendPayload(uniqueName("be-fast"), fast.URL()))
	slowID := CreateRegistry(t, gatewayID, openaiCompatibleBackendPayload(uniqueName("be-slow"), slow.URL()))
	lb := map[string]any{
		"enabled":   true,
		"algorithm": "lowest-latency",
		"members":   []map[string]any{{"registry_id": fastID}, {"registry_id": slowID}},
	}
	if latency != nil {
		lb["latency"] = latency
	}
	coID := CreateConsumer(t, gatewayID, map[string]any{
		"name": uniqueName("lbsel-cons"),
		"registries": []map[string]any{
			{"id": fastID, "model_policies": map[string]any{"allowed": []string{firstPoolModel}, "default": firstPoolModel}},
			{"id": slowID, "model_policies": map[string]any{"allowed": []string{secondPoolModel}, "default": secondPoolModel}},
		},
		"lb_config": lb,
	})
	return createAndAttachAPIKey(t, gatewayID, coID), chatCompletionsPath(t, coID)
}

func TestLBStrategy_LowestLatencyExplainsEachRoute(t *testing.T) {
	defer Track(t, "LBStrategies")()

	receiver := newOTLPReceiver(t)
	gatewayID := CreateGateway(t, otlpExporterGateway(receiver))
	fast := newDelayedChatUpstream(t, "fast-served", 0)
	slow := newDelayedChatUpstream(t, "slow-served", 150*time.Millisecond)
	apiKey, path := lowestLatencyConsumerOn(t, gatewayID, fast, slow, nil)

	known := map[string]bool{"warmup": true, "fastest": true, "exploration": true}
	reasons := map[string]int{}
	for i := 0; i < 20; i++ {
		status, headers, body := proxyPost(t, apiKey, path, chatRequestModel("auto"))
		require.Equal(t, http.StatusOK, status, "request %d body: %s", i, body)
		reason := headers.Get("X-Selected-Reason")
		assert.True(t, known[reason], "request %d: unexpected reason %q", i, reason)
		assert.NotEmpty(t, headers.Get("X-Selected-Provider"))
		assert.NotEmpty(t, headers.Get("X-Selected-Model"))
		reasons[reason]++
	}
	assert.Positive(t, reasons["fastest"], "once both members are measured the fastest band is used: %v", reasons)

	streamed := chatRequestModel("auto")
	streamed["stream"] = true
	status, headers, body := proxyPost(t, apiKey, path, streamed)
	require.Equal(t, http.StatusOK, status, "body: %s", body)
	assert.Contains(t, string(body), "[DONE]")
	assert.True(t, known[headers.Get("X-Selected-Reason")], "a streamed answer carries the reason too: %q", headers.Get("X-Selected-Reason"))

	require.Eventually(t, func() bool {
		return receiver.contains(`"selection":"fastest"`) && receiver.contains(`"estimate_metric":"e2e"`) && receiver.contains(`"served":true`) && receiver.contains(`"sent_model":"`+firstPoolModel+`"`)
	}, 30*time.Second, 250*time.Millisecond, "trustgate.attempts carries the selection reason, its estimate, the served attempt and the model it sent")
	assert.True(t, receiver.contains(`"selection":"warmup"`), "the first requests rotate while nothing is measured")
}

func TestLBStrategy_LowestLatencyRouteHeaderCanBeSwitchedOff(t *testing.T) {
	defer Track(t, "LBStrategies")()

	gatewayID := CreateGateway(t, map[string]any{"slug": uniqueName("lbsel-off-gw")})
	fast := newDelayedChatUpstream(t, "fast-served", 0)
	slow := newDelayedChatUpstream(t, "slow-served", 0)
	apiKey, path := lowestLatencyConsumerOn(t, gatewayID, fast, slow, map[string]any{"expose_route_header": false})

	for _, stream := range []bool{false, true} {
		req := chatRequestModel("auto")
		req["stream"] = stream
		status, headers, body := proxyPost(t, apiKey, path, req)
		require.Equal(t, http.StatusOK, status, "body: %s", body)
		assert.Empty(t, headers.Values("X-Selected-Reason"), "stream=%v", stream)
		assert.Empty(t, headers.Values("X-Selected-Provider"), "stream=%v", stream)
		assert.Empty(t, headers.Values("X-Selected-Model"), "stream=%v", stream)
	}
}

func TestLBStrategy_RoundRobinSendsNoRouteReason(t *testing.T) {
	defer Track(t, "LBStrategies")()

	first := newJSONUpstream(t, "first-served")
	second := newJSONUpstream(t, "second-served")
	apiKey, path := setupStrategyPool(t, "round-robin", first, second, nil, nil)

	status, headers, body := proxyPost(t, apiKey, path, chatRequestModel("auto"))
	require.Equal(t, http.StatusOK, status, "body: %s", body)
	assert.Empty(t, headers.Values("X-Selected-Reason"))
	assert.NotEmpty(t, headers.Get("X-Selected-Provider"), "the provider header is unchanged for other algorithms")
}

func TestLBStrategy_RoundRobinAttemptsCarryNoSelectionFields(t *testing.T) {
	defer Track(t, "LBStrategies")()

	receiver := newOTLPReceiver(t)
	gatewayID := CreateGateway(t, otlpExporterGateway(receiver))
	first := newDelayedChatUpstream(t, "rr-first", 0)
	second := newDelayedChatUpstream(t, "rr-second", 0)
	firstID := CreateRegistry(t, gatewayID, openaiBackendPayload(uniqueName("be-rr1"), first.URL()))
	secondID := CreateRegistry(t, gatewayID, openaiCompatibleBackendPayload(uniqueName("be-rr2"), second.URL()))
	coID := CreateConsumer(t, gatewayID, map[string]any{
		"name": uniqueName("lbsel-rr"),
		"registries": []map[string]any{
			{"id": firstID, "model_policies": map[string]any{"allowed": []string{firstPoolModel}, "default": firstPoolModel}},
			{"id": secondID, "model_policies": map[string]any{"allowed": []string{secondPoolModel}, "default": secondPoolModel}},
		},
		"lb_config": map[string]any{"enabled": true, "algorithm": "round-robin", "members": []map[string]any{{"registry_id": firstID}, {"registry_id": secondID}}},
	})
	apiKey, path := createAndAttachAPIKey(t, gatewayID, coID), chatCompletionsPath(t, coID)

	status, _, body := proxyPost(t, apiKey, path, chatRequestModel("auto"))
	require.Equal(t, http.StatusOK, status, "body: %s", body)
	require.Eventually(t, func() bool { return receiver.contains(`"registry_id"`) }, 30*time.Second, 250*time.Millisecond,
		"the usage event is exported")
	for _, field := range []string{`"selection"`, `"estimate"`, `"served"`, `"sent_model"`} {
		assert.False(t, receiver.contains(field), "round-robin attempts carry no %s", field)
	}
}
