//go:build functional

package functional_test

import (
	"fmt"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type latencyPoolFixture struct {
	gatewayID  string
	consumerID string
	firstID    string
	secondID   string
}

func latencyPoolMembers(f latencyPoolFixture) []map[string]any {
	return []map[string]any{{"registry_id": f.firstID}, {"registry_id": f.secondID}}
}

func latencyLBConfig(f latencyPoolFixture, algorithm string, settings map[string]any) map[string]any {
	lb := map[string]any{"enabled": true, "algorithm": algorithm, "members": latencyPoolMembers(f)}
	if settings != nil {
		lb["latency"] = settings
	}
	return lb
}

func newLatencyPoolFixture(t *testing.T, gateway map[string]any, first, second string) latencyPoolFixture {
	t.Helper()
	f := latencyPoolFixture{gatewayID: CreateGateway(t, gateway)}
	f.firstID = CreateRegistry(t, f.gatewayID, openaiBackendPayload(uniqueName("lat-first"), first))
	f.secondID = CreateRegistry(t, f.gatewayID, openaiCompatibleBackendPayload(uniqueName("lat-second"), second))
	return f
}

func latencyConsumerPayload(f latencyPoolFixture, lb map[string]any) map[string]any {
	return map[string]any{
		"name": uniqueName("lat-cons"),
		"registries": []map[string]any{
			{"id": f.firstID, "model_policies": map[string]any{"allowed": []string{firstPoolModel}, "default": firstPoolModel}},
			{"id": f.secondID, "model_policies": map[string]any{"allowed": []string{secondPoolModel}, "default": secondPoolModel}},
		},
		"lb_config": lb,
	}
}

func consumerLatency(t *testing.T, gatewayID, consumerID string) map[string]any {
	t.Helper()
	body := getConsumer(t, gatewayID, consumerID)
	lb, ok := body["lb_config"].(map[string]any)
	require.True(t, ok, "consumer has no lb_config: %v", body)
	settings, ok := lb["latency"].(map[string]any)
	require.True(t, ok, "lb_config has no latency block: %v", lb)
	return settings
}

func TestConsumerLatencySettings_DefaultsAndRoundTrip(t *testing.T) {
	defer Track(t, "LatencySettings")()

	f := newLatencyPoolFixture(t, map[string]any{"slug": uniqueName("lat-gw")}, "http://127.0.0.1:1", "http://127.0.0.1:2")
	f.consumerID = CreateConsumer(t, f.gatewayID, latencyConsumerPayload(f, latencyLBConfig(f, "lowest-latency", nil)))

	assert.Equal(t, map[string]any{
		"metric":              "e2e",
		"window_seconds":      float64(300),
		"tolerance_pct":       float64(20),
		"exploration_pct":     float64(2),
		"prefer_cheaper":      false,
		"expose_route_header": true,
	}, consumerLatency(t, f.gatewayID, f.consumerID), "an omitted block stores the defaults")

	UpdateConsumer(t, f.gatewayID, f.consumerID, map[string]any{
		"lb_config": latencyLBConfig(f, "lowest-latency", map[string]any{
			"metric":              "ttfb",
			"tolerance_pct":       0,
			"exploration_pct":     0,
			"prefer_cheaper":      true,
			"expose_route_header": false,
		}),
	})
	assert.Equal(t, map[string]any{
		"metric":              "ttfb",
		"window_seconds":      float64(300),
		"tolerance_pct":       float64(0),
		"exploration_pct":     float64(0),
		"prefer_cheaper":      true,
		"expose_route_header": false,
	}, consumerLatency(t, f.gatewayID, f.consumerID), "explicit zero and false values survive, omitted ones take defaults")
	tuned := consumerLatency(t, f.gatewayID, f.consumerID)

	UpdateConsumer(t, f.gatewayID, f.consumerID, map[string]any{"lb_config": latencyLBConfig(f, "lowest-latency", nil)})
	assert.Equal(t, tuned, consumerLatency(t, f.gatewayID, f.consumerID), "an update that omits the block keeps the stored settings")

	UpdateConsumer(t, f.gatewayID, f.consumerID, map[string]any{"lb_config": latencyLBConfig(f, "lowest-latency", map[string]any{})})
	assert.Equal(t, float64(20), consumerLatency(t, f.gatewayID, f.consumerID)["tolerance_pct"], "an empty block resets to the defaults")

	UpdateConsumer(t, f.gatewayID, f.consumerID, map[string]any{"lb_config": latencyLBConfig(f, "round-robin", nil)})
	lb, ok := getConsumer(t, f.gatewayID, f.consumerID)["lb_config"].(map[string]any)
	require.True(t, ok)
	assert.NotContains(t, lb, "latency", "leaving lowest-latency drops its settings")
}

func TestConsumerLatencySettings_RejectsInvalidBlocks(t *testing.T) {
	defer Track(t, "LatencySettings")()

	f := newLatencyPoolFixture(t, map[string]any{"slug": uniqueName("lat-invalid-gw")}, "http://127.0.0.1:1", "http://127.0.0.1:2")
	url := fmt.Sprintf("%s/v1/gateways/%s/consumers", AdminURL, f.gatewayID)
	embedding := latencyLBConfig(f, "lowest-latency", nil)
	embedding["embedding_config"] = map[string]any{"provider": "openai", "model": "text-embedding-3-small"}
	tests := []struct {
		name string
		lb   map[string]any
	}{
		{name: "unknown metric", lb: latencyLBConfig(f, "lowest-latency", map[string]any{"metric": "p99"})},
		{name: "window too short", lb: latencyLBConfig(f, "lowest-latency", map[string]any{"window_seconds": 5})},
		{name: "window too long", lb: latencyLBConfig(f, "lowest-latency", map[string]any{"window_seconds": 3601})},
		{name: "negative tolerance", lb: latencyLBConfig(f, "lowest-latency", map[string]any{"tolerance_pct": -1})},
		{name: "exploration too high", lb: latencyLBConfig(f, "lowest-latency", map[string]any{"exploration_pct": 51})},
		{name: "latency on round robin", lb: latencyLBConfig(f, "round-robin", map[string]any{"metric": "e2e"})},
		{name: "embedding config on lowest-latency", lb: embedding},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			status, body := sendRequest(t, http.MethodPost, url, nil, latencyConsumerPayload(f, tc.lb))
			require.Equal(t, http.StatusUnprocessableEntity, status, "body=%v", body)
			assert.Equal(t, "validation_failed", body["error"])
		})
	}
}

func TestLBStrategy_LowestLatencyHonoursStoredExploration(t *testing.T) {
	defer Track(t, "LBStrategies")()

	const total = 40
	fast := newDelayedJSONUpstream(t, "fast-served", 0)
	slow := newDelayedJSONUpstream(t, "slow-served", 150*time.Millisecond)
	apiKey, path := setupStrategyPool(t, "lowest-latency", fast, slow, nil, map[string]any{
		"latency": map[string]any{"tolerance_pct": 0, "exploration_pct": 50},
	})

	fastHits, slowHits := drivePool(t, apiKey, path, fast, slow, total)

	assert.Equal(t, total, fastHits+slowHits, "every request must reach exactly one member")
	assert.GreaterOrEqual(t, slowHits, total/4,
		"with half of the traffic exploring, the slower member keeps far more than the default 2% share")
	assert.GreaterOrEqual(t, fastHits, total/4, "the faster member still serves the requests that do not explore")
}

func TestConsumerLatencySettings_HybridDataPlaneGate(t *testing.T) {
	defer Track(t, "LatencySettings")()

	plan := functionalSuitePlan()
	plan["data_plane"] = "hybrid"
	f := newLatencyPoolFixture(t, map[string]any{"slug": uniqueName("lat-hybrid-gw"), "entitlements": plan},
		"http://127.0.0.1:1", "http://127.0.0.1:2")
	f.consumerID = CreateConsumer(t, f.gatewayID, latencyConsumerPayload(f, latencyLBConfig(f, "lowest-latency", nil)))

	port := GlobalConfig.Server.ProxyPort + 150
	overrides := append(dblessOverrides(filepath.Join(t.TempDir(), "snapshot.lkg"), mintConfigSyncScopedToken(t, f.gatewayID), uniqueName("lat-dp"), port),
		"CONFIG_SYNC_HEARTBEAT_INTERVAL=1s",
		"APPLICATION_VERSION=v1.4.0",
	)
	startDBLessProxyPlane(t, port, overrides)

	url := fmt.Sprintf("%s/v1/gateways/%s/consumers/%s", AdminURL, f.gatewayID, f.consumerID)
	var status int
	var body map[string]any
	require.Eventually(t, func() bool {
		status, body = sendRequest(t, http.MethodPut, url, nil, map[string]any{"lb_config": latencyLBConfig(f, "lowest-latency", nil)})
		return status == http.StatusUnprocessableEntity
	}, 30*time.Second, 500*time.Millisecond, "an outdated data plane never blocked lowest-latency: %d %v", status, body)
	assert.Equal(t, "data_plane_too_old", body["error"])
	assert.Contains(t, body["message"], "v1.5.0")
	assert.Contains(t, body["message"], "v1.4.0")

	status, body = sendRequest(t, http.MethodPut, url, nil, map[string]any{"lb_config": latencyLBConfig(f, "round-robin", nil)})
	require.Equal(t, http.StatusOK, status, "leaving lowest-latency is always allowed: %v", body)
}
