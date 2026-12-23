//go:build functional

package functional_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const breakerFailureThreshold = 3

type upstreamMode int32

const (
	upstreamOK upstreamMode = iota
	upstreamServerError
	upstreamRateLimited
)

type flakyUpstream struct {
	*fakeUpstream
	mode atomic.Int32
}

func (u *flakyUpstream) set(mode upstreamMode) { u.mode.Store(int32(mode)) }

// newFlakyUpstream answers like newJSONUpstream while its mode is OK, with a
// 500 in server-error mode, and with a 429 carrying Retry-After: 3 in
// rate-limited mode.
func newFlakyUpstream(t *testing.T, marker string, mode upstreamMode) *flakyUpstream {
	t.Helper()
	u := &flakyUpstream{fakeUpstream: &fakeUpstream{}}
	u.set(mode)
	u.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.record(r)
		w.Header().Set("Content-Type", "application/json")
		switch upstreamMode(u.mode.Load()) {
		case upstreamServerError:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = fmt.Fprint(w, `{"error":{"message":"boom","type":"server_error"}}`)
		case upstreamRateLimited:
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = fmt.Fprint(w, `{"error":{"message":"slow down","type":"rate_limit_error"}}`)
		default:
			_, _ = fmt.Fprintf(w,
				`{"id":"chatcmpl-test","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":%q},"finish_reason":"stop"}]}`,
				marker,
			)
		}
	}))
	t.Cleanup(u.server.Close)
	return u
}

func sendAuto(t *testing.T, apiKey, path string, n int) {
	t.Helper()
	for i := range n {
		status, _, body := proxyPost(t, apiKey, path, chatRequestModel("auto"))
		require.Equal(t, http.StatusOK, status, "request %d body: %s", i, body)
	}
}

func TestLBStrategy_LowestLatencyEjectsAFastFailingMember(t *testing.T) {
	defer Track(t, "LBStrategies")()

	failing := newFlakyUpstream(t, "failing-served", upstreamServerError)
	healthy := newJSONUpstream(t, "healthy-served")
	apiKey, path := setupStrategyPool(t, "lowest-latency", failing.fakeUpstream, healthy, nil, nil)

	sendAuto(t, apiKey, path, 20)
	ejectedAfter := failing.Hits()
	require.GreaterOrEqual(t, ejectedAfter, breakerFailureThreshold,
		"the failing member is tried until it fails often enough to be ejected")

	sendAuto(t, apiKey, path, 20)

	assert.Equal(t, ejectedAfter, failing.Hits(),
		"with no fallback triggers configured, the member answering 500s is ejected and gets no more traffic")
	assert.Equal(t, 40, healthy.Hits(), "every request is served by the healthy member")
}

func TestLBStrategy_LowestLatencyRateLimitedMemberRejoins(t *testing.T) {
	defer Track(t, "LBStrategies")()

	limited := newFlakyUpstream(t, "limited-served", upstreamRateLimited)
	healthy := newFlakyUpstream(t, "healthy-served", upstreamOK)
	apiKey, path := setupStrategyPool(t, "lowest-latency", limited.fakeUpstream, healthy.fakeUpstream, nil, nil)

	for i := 0; limited.Hits() == 0; i++ {
		require.Less(t, i, 10, "the rate-limited member must be tried during warmup")
		sendAuto(t, apiKey, path, 1)
	}
	limited.set(upstreamOK)

	sendAuto(t, apiKey, path, 5)
	assert.Equal(t, 1, limited.Hits(), "one 429 with Retry-After ejects the member at once, for that long")

	time.Sleep(3200 * time.Millisecond)
	sendAuto(t, apiKey, path, 1)
	assert.Equal(t, 2, limited.Hits(), "once Retry-After has passed, the next request is the member's probe")

	healthy.set(upstreamServerError)
	sendAuto(t, apiKey, path, 5)
	assert.Greater(t, limited.Hits(), 2,
		"a successful probe readmits the member, which serves once the other one fails")
}

func TestLBGroups_FailingMemberLeavesTheGroup(t *testing.T) {
	defer Track(t, "LBGroupsRouting")()
	stub := newBedrockRuntimeStub(t)
	stub.failModel("route-east", http.StatusServiceUnavailable)
	apiKey, slug := setupGroupRoute(t)
	send := func(n int) {
		for range n {
			status, _, raw := proxyRequest(t, http.MethodPost, apiKey, nativeGroupPath(slug, "converse"), nativeHeaders(), []byte(bedrockNativeBody))
			require.Equal(t, http.StatusOK, status, "body: %s", raw)
		}
	}

	// The breaker counts one failure a request, however many times the request
	// retries the member, and which member a request tries first is random.
	for sent, failed := 0, 0; failed < breakerFailureThreshold; sent++ {
		require.Less(t, sent, 100, "the failing member is tried until it is ejected")
		stub.reset()
		send(1)
		east, _, other := countByMember(stub.paths())
		require.Zero(t, other)
		if east > 0 {
			failed++
		}
	}

	stub.reset()
	send(10)
	east, west, _ := countByMember(stub.paths())
	assert.Zero(t, east, "the ejected member gets no traffic while it is out")
	assert.Equal(t, 10, west, "the other member serves the group with its own ARN")
}
