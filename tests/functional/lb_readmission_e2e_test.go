//go:build functional

package functional_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const readmissionIntervalSeconds = 10

func setupReadmissionPool(t *testing.T, flaky *switchableUpstream, steady *fakeUpstream, threshold int) (string, string, string) {
	t.Helper()
	gatewayID := CreateGateway(t, map[string]any{"slug": uniqueName("readmit-gw")})
	flakyPayload := openaiBackendPayload(uniqueName("be-flaky"), flaky.URL())
	flakyPayload["health_checks"] = map[string]any{
		"passive":   true,
		"threshold": threshold,
		"interval":  readmissionIntervalSeconds,
	}
	flakyID := CreateRegistry(t, gatewayID, flakyPayload)
	steadyID := CreateRegistry(t, gatewayID, openaiCompatibleBackendPayload(uniqueName("be-steady"), steady.URL()))

	coID := CreateConsumer(t, gatewayID, map[string]any{
		"name": uniqueName("readmit-cons"),
		"registries": []map[string]any{
			{"id": flakyID, "model_policies": map[string]any{"allowed": []string{firstPoolModel}, "default": firstPoolModel}},
			{"id": steadyID, "model_policies": map[string]any{"allowed": []string{secondPoolModel}, "default": secondPoolModel}},
		},
		"lb_config": map[string]any{
			"enabled":   true,
			"algorithm": "round-robin",
			"members":   []map[string]any{{"registry_id": flakyID}, {"registry_id": steadyID}},
		},
	})
	return createAndAttachAPIKey(t, gatewayID, coID), chatCompletionsPath(t, coID), flakyID
}

func sendPoolRequests(t *testing.T, apiKey, path string, total int) {
	t.Helper()
	for i := 0; i < total; i++ {
		status, _, body := proxyPost(t, apiKey, path, chatRequestModel("auto"))
		require.Equal(t, http.StatusOK, status, "request %d body: %s", i, body)
	}
}

func ejectFlaky(t *testing.T, apiKey, path string, flaky *switchableUpstream, threshold int) {
	t.Helper()
	flaky.failing.Store(true)
	for i := 0; flaky.Hits() < threshold; i++ {
		require.Less(t, i, 4*threshold, "round robin must keep trying the failing member until its threshold")
		sendPoolRequests(t, apiKey, path, 1)
	}
}

func registryHealthy(t *testing.T, registryID string) bool {
	t.Helper()
	raw, err := redisDB.Get(context.Background(), "lb:health:"+registryID).Result()
	require.NoError(t, err)
	var status struct{ Healthy bool }
	require.NoError(t, json.Unmarshal([]byte(raw), &status))
	return status.Healthy
}

func awaitFlakyHit(t *testing.T, apiKey, path string, flaky *switchableUpstream, since int) {
	t.Helper()
	deadline := time.Now().Add(5 * readmissionIntervalSeconds * time.Second)
	for flaky.Hits() <= since {
		require.True(t, time.Now().Before(deadline),
			"a member marked down must get a request again once its interval has passed")
		sendPoolRequests(t, apiKey, path, 1)
		time.Sleep(200 * time.Millisecond)
	}
}

func TestLBReadmission_RoundRobinRecoveredMemberRejoinsAfterTheInterval(t *testing.T) {
	defer Track(t, "LBStrategies")()

	flaky := newSwitchableUpstream(t, "flaky-served")
	steady := newJSONUpstream(t, "steady-served")
	apiKey, path, flakyID := setupReadmissionPool(t, flaky, steady, 1)

	ejectFlaky(t, apiKey, path, flaky, 1)
	require.False(t, registryHealthy(t, flakyID), "a failure at threshold 1 marks the member down")
	downHits := flaky.Hits()
	sendPoolRequests(t, apiKey, path, 4)
	assert.Equal(t, downHits, flaky.Hits(), "a member marked down gets no traffic inside its interval")

	flaky.failing.Store(false)
	awaitFlakyHit(t, apiKey, path, flaky, downHits)

	deadline := time.Now().Add(5 * time.Second)
	for !registryHealthy(t, flakyID) {
		require.True(t, time.Now().Before(deadline), "the success after readmission marks the member healthy")
		time.Sleep(100 * time.Millisecond)
	}

	recoveredHits := flaky.Hits()
	sendPoolRequests(t, apiKey, path, 4)
	assert.Equal(t, recoveredHits+2, flaky.Hits(), "after a success the member is back in the rotation")
}

func TestLBReadmission_RoundRobinFailingMemberStaysOutAfterItsProbe(t *testing.T) {
	defer Track(t, "LBStrategies")()

	const threshold = 4
	flaky := newSwitchableUpstream(t, "flaky-served")
	steady := newJSONUpstream(t, "steady-served")
	apiKey, path, flakyID := setupReadmissionPool(t, flaky, steady, threshold)

	ejectFlaky(t, apiKey, path, flaky, threshold)
	awaitFlakyHit(t, apiKey, path, flaky, flaky.Hits())

	require.False(t, registryHealthy(t, flakyID), "the failed request after readmission keeps the member down")
	probedHits := flaky.Hits()
	sendPoolRequests(t, apiKey, path, 4)
	assert.Equal(t, probedHits, flaky.Hits(), "one failed request after readmission puts the member out again, whatever its threshold")
}

func newHangingUpstream(t *testing.T) (*switchableUpstream, *atomic.Bool, chan struct{}) {
	t.Helper()
	hang := &atomic.Bool{}
	release := make(chan struct{})
	u := &switchableUpstream{fakeUpstream: &fakeUpstream{}}
	u.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.record(r)
		if hang.Load() {
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"error":{"message":"upstream failure","type":"server_error"}}`)
	}))
	t.Cleanup(u.server.Close)
	return u, hang, release
}

func TestLBReadmission_RoundRobinHungMemberGetsOneProbe(t *testing.T) {
	defer Track(t, "LBStrategies")()

	const concurrent = 20
	hung, hang, release := newHangingUpstream(t)
	steady := newJSONUpstream(t, "steady-served")
	apiKey, path, hungID := setupReadmissionPool(t, hung, steady, 1)
	var released sync.Once
	t.Cleanup(func() { released.Do(func() { close(release) }) })

	ejectFlaky(t, apiKey, path, hung, 1)
	require.False(t, registryHealthy(t, hungID), "a failure at threshold 1 marks the member down")
	downHits := hung.Hits()

	hang.Store(true)
	time.Sleep((readmissionIntervalSeconds + 1) * time.Second)

	var done atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < concurrent; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, _, body := proxyPost(t, apiKey, path, chatRequestModel("auto"))
			assert.Equal(t, http.StatusOK, status, "body: %s", body)
			done.Add(1)
		}()
	}
	require.Eventually(t, func() bool { return done.Load() == concurrent-1 && hung.Hits() == downHits+1 }, 30*time.Second, 50*time.Millisecond,
		"every request but the probe is served by the other member while the probe hangs")
	assert.Never(t, func() bool { return hung.Hits() > downHits+1 }, time.Second, 50*time.Millisecond,
		"the hung member past its window gets exactly one probe")

	hang.Store(false)
	released.Do(func() { close(release) })
	wg.Wait()
	require.False(t, registryHealthy(t, hungID), "the failed probe keeps the member down")
	probedHits := hung.Hits()
	sendPoolRequests(t, apiKey, path, 4)
	assert.Equal(t, probedHits, hung.Hits(), "after the failed probe no request reaches the member inside its new window")
}
