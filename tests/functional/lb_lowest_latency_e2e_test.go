//go:build functional

package functional_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func newDelayedJSONUpstream(t *testing.T, marker string, delay time.Duration) *fakeUpstream {
	t.Helper()
	u := &fakeUpstream{}
	u.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.record(r)
		time.Sleep(delay)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w,
			`{"id":"chatcmpl-test","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":%q},"finish_reason":"stop"}]}`,
			marker,
		)
	}))
	t.Cleanup(u.server.Close)
	return u
}

func TestLBStrategy_LowestLatencySendsTrafficToTheFasterMember(t *testing.T) {
	defer Track(t, "LBStrategies")()

	const total = 40
	fast := newDelayedJSONUpstream(t, "fast-served", 0)
	slow := newDelayedJSONUpstream(t, "slow-served", 150*time.Millisecond)
	apiKey, path := setupStrategyPool(t, "lowest-latency", fast, slow, nil, nil)

	fastHits, slowHits := drivePool(t, apiKey, path, fast, slow, total)

	assert.Equal(t, total, fastHits+slowHits, "every request must reach exactly one member")
	assert.GreaterOrEqual(t, fastHits, total-8, "once measured, the slower member leaves the band of the fastest")
	assert.GreaterOrEqual(t, slowHits, 1, "the slower member is measured during warmup or exploration")
}
