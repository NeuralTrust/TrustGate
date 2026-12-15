// Copyright 2026 NeuralTrust
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package bedrockguardrail

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/pluginutil/textchunk"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

// latencyGuardrail answers after a real delay and gives up when its context
// ends, as a network call does: it is what shows how long a request's own
// chunks take, which a fake that answers at once cannot.
type latencyGuardrail struct {
	delay  time.Duration
	hang   string
	block  string
	calls  atomic.Int32
	answer func() (*bedrockruntime.ApplyGuardrailOutput, error)
}

func (g *latencyGuardrail) ApplyGuardrail(
	ctx context.Context,
	in *bedrockruntime.ApplyGuardrailInput,
	_ ...func(*bedrockruntime.Options),
) (*bedrockruntime.ApplyGuardrailOutput, error) {
	g.calls.Add(1)
	text := textOf(in)
	if g.hang != "" && strings.Contains(text, g.hang) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	select {
	case <-time.After(g.delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if g.answer != nil {
		return g.answer()
	}
	if g.block != "" && strings.Contains(text, g.block) {
		return topicBlockedOutput(), nil
	}
	return allowOutput(), nil
}

// quotaGuardrail records each call against the documented floor of the
// smallest-quota regions, 25 text units a second with a burst of 25, and
// overQuota checks them once the request is done.
//
// It does not throttle a call as it arrives. The spacer releases a call the
// moment its units have refilled, and the call reaches the guardrail some time
// later; a bucket charged at arrival moves its clock to a late call, then sees
// the next, punctual one as early. Counting every call's units from a moment
// before the request started has no such skew: a late arrival only has more
// refill behind it, and a spacer that sends a chunk before its units refill
// still shows.
type quotaGuardrail struct {
	latencyGuardrail
	mu       sync.Mutex
	arrivals []quotaArrival
}

type quotaArrival struct {
	at    time.Time
	units int
}

func (g *quotaGuardrail) ApplyGuardrail(
	ctx context.Context,
	in *bedrockruntime.ApplyGuardrailInput,
	opts ...func(*bedrockruntime.Options),
) (*bedrockruntime.ApplyGuardrailOutput, error) {
	g.mu.Lock()
	g.arrivals = append(g.arrivals, quotaArrival{at: time.Now(), units: min(textUnits(len(textOf(in))), defaultFloor.burst)})
	g.mu.Unlock()
	return g.latencyGuardrail.ApplyGuardrail(ctx, in, opts...)
}

// quotaClockSlack covers the spacer's waits, which are whole nanoseconds and can
// end a hair before the units are back.
const quotaClockSlack = time.Millisecond

// overQuota returns the calls that arrived before the floor, full at start, had
// refilled the units they and every earlier call used.
func (g *quotaGuardrail) overQuota(start time.Time) []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var over []string
	used := 0
	for i, a := range g.arrivals {
		used += a.units
		allowed := float64(defaultFloor.burst) + a.at.Sub(start).Seconds()*float64(defaultFloor.unitsPerSecond) + quotaClockSlack.Seconds()*float64(defaultFloor.unitsPerSecond)
		if float64(used) > allowed {
			over = append(over, fmt.Sprintf("call %d at %v: %d units used, %.1f available", i+1, a.at.Sub(start), used, allowed))
		}
	}
	return over
}

func pluginOver(g guardrailClient) *Plugin {
	p := New(adapter.NewRegistry(), nil)
	p.guardrails = &cachedGuardrailClient{cache: &clientCache{
		build: func(context.Context, awsCredentials) (guardrailClient, error) { return g, nil },
	}}
	return p
}

// A legitimate message of about 60 KB in the region with the smallest quota is
// sent one chunk at a time, spaced under the floor, and is judged: it is never
// refused as oversize and its own calls never throttle it.
func TestALegitimateLongMessageInASmallQuotaRegionPasses(t *testing.T) {
	g := &quotaGuardrail{latencyGuardrail: latencyGuardrail{delay: 500 * time.Millisecond}}
	p := pluginOver(g)
	event, span := eventFor(t)
	in := execInput(policy.StagePreRequest, policy.ModeEnforce, settingsIn("eu-west-3"), chatRequestOf(t, benignWords(60000)), nil)
	in.Event = event

	started := time.Now()
	res, err := p.Execute(context.Background(), in)

	assertPassThrough(t, res, err)
	extras, ok := span.PluginAttrsCopy().Extras.(*Data)
	require.True(t, ok)
	assert.Equal(t, "allowed", extras.Decision)
	assert.Empty(t, g.overQuota(started), "the request's own calls never exceed the floor")
	assert.Greater(t, extras.ChunkCount, 1)
	assert.Equal(t, extras.ChunkCount, int(g.calls.Load()))
	assert.Less(t, time.Since(started), p.evaluationBudget())
}

// A message above what half of the budget admits is refused before any call, so a
// client cannot pad it until its last chunk is paced to the deadline and fails
// open, even when its harmful part is in that last chunk.
func TestAMessageAboveTheAdmissionCeilingIsRefusedBeforeAnyCall(t *testing.T) {
	t.Parallel()
	text := benignWords(100000) + " HARMFUL-TAIL"
	g := &latencyGuardrail{delay: 500 * time.Millisecond, block: "HARMFUL-TAIL"}
	p := pluginOver(g)
	p.budget = 3 * time.Second
	event, span := eventFor(t)
	in := execInput(policy.StagePreRequest, policy.ModeEnforce, settingsIn("eu-west-3"), chatRequestOf(t, text), nil)
	in.Event = event

	res, err := p.Execute(context.Background(), in)

	pe, ok := appplugins.AsPluginError(err)
	require.True(t, ok, "must be refused, never failed open: res=%v err=%v", res, err)
	assert.Equal(t, http.StatusForbidden, pe.StatusCode)
	assert.Zero(t, g.calls.Load())
	extras, ok := span.PluginAttrsCopy().Extras.(*Data)
	require.True(t, ok)
	assert.Equal(t, "input", extras.FailureClass)
	assert.Equal(t, appplugins.DetailChunkLimit, extras.FailureDetail)
}

// A text whose quota waits push its estimate over half of the budget, though it
// is within the chunk ceiling, is refused as chunk_budget before any call.
func TestAMessageWhoseQuotaWaitsExceedHalfTheBudgetIsRefusedBeforeAnyCall(t *testing.T) {
	t.Parallel()
	g := &latencyGuardrail{delay: time.Millisecond}
	p := pluginOver(g)
	p.budget, p.reserve = time.Second, 100*time.Millisecond
	text := benignWords(50000)
	require.Equal(t, 3, textchunk.Count(text, chunkSpec))
	require.LessOrEqual(t, 3, p.maxChunks())
	event, span := eventFor(t)
	in := execInput(policy.StagePreRequest, policy.ModeEnforce, settingsIn("eu-west-3"), chatRequestOf(t, text), nil)
	in.Event = event

	_, err := p.Execute(context.Background(), in)

	_, ok := appplugins.AsPluginError(err)
	require.True(t, ok, "got %v", err)
	assert.Zero(t, g.calls.Load())
	extras, ok := span.PluginAttrsCopy().Extras.(*Data)
	require.True(t, ok)
	assert.Equal(t, appplugins.DetailChunkBudget, extras.FailureDetail)
}

// At the ceiling, a provider that answers each call in less than twice the
// reserve but more than the reserve never runs the budget out: the harmful tail is
// reached and blocked instead of the request failing open.
func TestACeilingTextWithSlowishCallsStillBlocksItsHarmfulTail(t *testing.T) {
	t.Parallel()
	g := &latencyGuardrail{delay: 800 * time.Millisecond, block: "HARMFUL-TAIL"}
	p := pluginOver(g)
	p.budget, p.reserve = 5*time.Second, 500*time.Millisecond
	require.Equal(t, 5, p.maxChunks())
	atCeiling := chunkBytes + (p.maxChunks()-2)*(chunkBytes-chunkOverlap)
	text := benignWords(atCeiling+19000) + " HARMFUL-TAIL"
	require.Equal(t, 5, textchunk.Count(text, chunkSpec))
	in := execInput(policy.StagePreRequest, policy.ModeEnforce, settingsIn("us-east-1"), chatRequestOf(t, text), nil)

	res, err := p.Execute(context.Background(), in)

	pe, ok := appplugins.AsPluginError(err)
	require.True(t, ok, "must block, never fail open: res=%v err=%v", res, err)
	assert.Equal(t, http.StatusForbidden, pe.StatusCode)
	assert.EqualValues(t, 5, g.calls.Load())
}

// The request's own calls are spaced under the floor, so a throttle AWS still
// returns on a request of several chunks is other traffic: availability.
func TestAThrottleOnASpacedMultiChunkRequestIsAvailability(t *testing.T) {
	t.Parallel()
	throttled := throttlingError(t)
	p := pluginOver(guardrailFunc(func(context.Context) error { return throttled }))
	event, span := eventFor(t)
	in := execInput(policy.StagePreRequest, policy.ModeEnforce, settingsIn("eu-west-3"), chatRequestOf(t, benignWords(60000)), nil)
	in.Event = event

	res, err := p.Execute(context.Background(), in)

	assertPassThrough(t, res, err)
	extras, ok := span.PluginAttrsCopy().Extras.(*Data)
	require.True(t, ok)
	assert.Greater(t, extras.ChunkCount, 1)
	assert.Equal(t, "availability", extras.FailureClass)
	assert.Equal(t, appplugins.DetailThrottled, extras.FailureDetail)
	assert.Equal(t, appplugins.DecisionFailedOpen, extras.Decision)
}

func TestTheLargestUSRegionsUseTheirLargerFloor(t *testing.T) {
	t.Parallel()
	text := benignWords(100000)
	chunks := textchunk.Split(text, chunkSpec)
	assert.Equal(t, regionQuota{50, 200}, floorFor("us-east-1"))
	assert.Equal(t, regionQuota{50, 200}, floorFor("us-west-2"))
	assert.Equal(t, regionQuota{25, 25}, floorFor("eu-west-3"))
	assert.Equal(t, regionQuota{50, 200}, floorFor(""))
	small, large := estimateDuration(chunks, floorFor("eu-west-3"), callReserve), estimateDuration(chunks, floorFor("us-east-1"), callReserve)
	assert.Equal(t, time.Duration(len(chunks))*callReserve, large, "105 units fit the 200-unit burst, so there is no wait")
	assert.Equal(t, large, small, "the quota refills more than a chunk uses while a call runs, so the floor adds no wait")

	g := &latencyGuardrail{delay: 20 * time.Millisecond}
	p := pluginOver(g)
	started := time.Now()
	res, err := p.Execute(context.Background(), execInput(policy.StagePreRequest, policy.ModeEnforce, settingsIn("us-east-1"), chatRequestOf(t, text), nil))
	assertPassThrough(t, res, err)
	assert.Less(t, time.Since(started), time.Second, "no spacing inside the burst")
}

// The estimate admitted the request, so a chunk that hangs after the first one is
// the provider being slower than that estimate: availability, never input.
func TestAChunkOfAnAdmittedRequestThatHangsFailsOpen(t *testing.T) {
	t.Parallel()
	// The marker sits in the second chunk, which waits behind the first.
	words := benignWords(40000)
	text := words[:30000] + " HANG-HERE " + words[30000:]
	g := &latencyGuardrail{delay: 10 * time.Millisecond, hang: "HANG-HERE"}
	p := pluginOver(g)
	p.budget = 4 * time.Second
	event, span := eventFor(t)
	in := execInput(policy.StagePreRequest, policy.ModeEnforce, settingsIn("us-east-1"), chatRequestOf(t, text), nil)
	in.Event = event

	res, err := p.Execute(context.Background(), in)

	assertPassThrough(t, res, err)
	extras, ok := span.PluginAttrsCopy().Extras.(*Data)
	require.True(t, ok)
	assert.Equal(t, "availability", extras.FailureClass)
	assert.Equal(t, appplugins.DecisionFailedOpen, extras.Decision)
	assert.NotEqual(t, appplugins.DetailChunkBudget, extras.FailureDetail)
}

// The provider being slow on a chunk of the first round is its own doing.
func TestASlowChunkOfTheFirstRoundIsAvailability(t *testing.T) {
	t.Parallel()
	text := "HANG-HERE " + benignWords(15000)
	g := &latencyGuardrail{delay: 10 * time.Millisecond, hang: "HANG-HERE"}
	p := pluginOver(g)
	p.budget = 2 * time.Second
	event, span := eventFor(t)
	in := execInput(policy.StagePreRequest, policy.ModeEnforce, settingsIn("eu-west-3"), chatRequestOf(t, text), nil)
	in.Event = event

	res, err := p.Execute(context.Background(), in)

	assertPassThrough(t, res, err)
	extras, ok := span.PluginAttrsCopy().Extras.(*Data)
	require.True(t, ok)
	assert.Equal(t, "availability", extras.FailureClass)
	assert.Equal(t, appplugins.DecisionFailedOpen, extras.Decision)
}

// The first chunk of an admitted two-chunk request takes nearly the whole budget,
// so the second is not started for lack of reserve. The provider was slower than
// the estimate, which is not the request's doing.
func TestASlowFirstChunkOfAnAdmittedRequestFailsOpen(t *testing.T) {
	t.Parallel()
	g := &latencyGuardrail{delay: 2850 * time.Millisecond}
	p := pluginOver(g)
	p.budget = 3 * time.Second
	text := benignWords(30000)
	require.Equal(t, 2, textchunk.Count(text, chunkSpec))
	require.LessOrEqual(t, estimateDuration(textchunk.Split(text, chunkSpec), floorFor("eu-west-3"), p.callReserveFor()), p.budget/2)
	event, span := eventFor(t)
	in := execInput(policy.StagePreRequest, policy.ModeEnforce, settingsIn("eu-west-3"), chatRequestOf(t, text), nil)
	in.Event = event

	res, err := p.Execute(context.Background(), in)

	assertPassThrough(t, res, err)
	extras, ok := span.PluginAttrsCopy().Extras.(*Data)
	require.True(t, ok)
	assert.Equal(t, "availability", extras.FailureClass)
	assert.Equal(t, appplugins.DecisionFailedOpen, extras.Decision)
	assert.EqualValues(t, 1, g.calls.Load(), "the second chunk was never started")
}

// A provider that hangs on the third chunk of an admitted request fails open.
func TestAHangOnTheThirdChunkOfAnAdmittedRequestFailsOpen(t *testing.T) {
	t.Parallel()
	words := benignWords(60000)
	text := words[:50000] + " HANG-HERE " + words[50000:]
	require.Equal(t, 3, textchunk.Count(text, chunkSpec))
	g := &latencyGuardrail{delay: 10 * time.Millisecond, hang: "HANG-HERE"}
	p := pluginOver(g)
	p.budget, p.reserve = 3*time.Second, 300*time.Millisecond
	event, span := eventFor(t)
	in := execInput(policy.StagePreRequest, policy.ModeEnforce, settingsIn("us-east-1"), chatRequestOf(t, text), nil)
	in.Event = event

	res, err := p.Execute(context.Background(), in)

	assertPassThrough(t, res, err)
	extras, ok := span.PluginAttrsCopy().Extras.(*Data)
	require.True(t, ok)
	assert.Equal(t, "availability", extras.FailureClass)
	assert.Equal(t, appplugins.DecisionFailedOpen, extras.Decision)
}

// A legitimate message of 84 KB and one of 100 KB, in the region with the
// smallest quota, are judged and never refused. The budget is far above what the
// spaced calls need, so a slow runner cannot cut a chunk.
func TestLongLegitimateMessagesInASmallQuotaRegionPassInEnforce(t *testing.T) {
	for _, size := range []int{84000, 100000} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			g := &quotaGuardrail{latencyGuardrail: latencyGuardrail{delay: 100 * time.Millisecond}}
			p := pluginOver(g)
			p.budget = time.Minute
			event, span := eventFor(t)
			in := execInput(policy.StagePreRequest, policy.ModeEnforce, settingsIn("eu-west-3"), chatRequestOf(t, benignWords(size)), nil)
			in.Event = event

			started := time.Now()
			res, err := p.Execute(context.Background(), in)

			assertPassThrough(t, res, err)
			extras, ok := span.PluginAttrsCopy().Extras.(*Data)
			require.True(t, ok)
			assert.Equal(t, "allowed", extras.Decision)
			assert.Empty(t, g.overQuota(started))
			assert.Equal(t, extras.ChunkCount, int(g.calls.Load()))
		})
	}
}

// The ceiling is the same in every region, and the estimate never exceeds the
// headroom up to it: a text of maxBufferedChunks chunks (203,136 bytes) is judged,
// one byte more is refused as chunk_limit before any call.
func TestTheCeilingIsTheSameInEveryRegion(t *testing.T) {
	t.Parallel()
	atCeiling := chunkBytes + (maxBufferedChunks-1)*(chunkBytes-chunkOverlap)
	require.Equal(t, 10, maxBufferedChunks)
	require.Equal(t, maxBufferedChunks, textchunk.Count(strings.Repeat("a", atCeiling), chunkSpec))
	require.Equal(t, maxBufferedChunks+1, textchunk.Count(strings.Repeat("a", atCeiling+1), chunkSpec))
	for _, region := range []string{"", "eu-west-3", "us-east-1", "us-west-2"} {
		t.Run(region, func(t *testing.T) {
			t.Parallel()
			chunks := textchunk.Split(strings.Repeat("a", atCeiling), chunkSpec)
			assert.Equal(t, bufferedBudget/2, estimateDuration(chunks, floorFor(region), callReserve), "the largest text just fits half of the budget")

			g := &latencyGuardrail{delay: time.Millisecond}
			full := pluginOver(&latencyGuardrail{delay: time.Millisecond})
			res, err := full.Execute(context.Background(), execInput(policy.StagePreRequest, policy.ModeEnforce,
				settingsIn(regionOrDefault(region)), chatRequestOf(t, strings.Repeat("a", atCeiling)), nil))
			assertPassThrough(t, res, err)

			p := pluginOver(g)
			event, span := eventFor(t)
			in := execInput(policy.StagePreRequest, policy.ModeEnforce, settingsIn(regionOrDefault(region)), chatRequestOf(t, strings.Repeat("a", atCeiling+1)), nil)
			in.Event = event
			_, err = p.Execute(context.Background(), in)

			pe, ok := appplugins.AsPluginError(err)
			require.True(t, ok, "got %v", err)
			assert.Equal(t, appplugins.TypeGuardrailInputUninspectable, pe.Type)
			assert.Zero(t, g.calls.Load(), "refused before any call")
			extras, ok := span.PluginAttrsCopy().Extras.(*Data)
			require.True(t, ok)
			assert.Equal(t, appplugins.DetailChunkLimit, extras.FailureDetail)
		})
	}
}

func regionOrDefault(region string) string {
	if region == "" {
		return defaultRegion
	}
	return region
}

// A provider that hangs is found on the first chunk: no other chunk starts after
// its call timed out, so the request fails open after about one call however many
// chunks the text has.
func TestAHangStopsTheEvaluationAfterTheFirstCallTimesOut(t *testing.T) {
	t.Parallel()
	g := &latencyGuardrail{delay: 10 * time.Millisecond, hang: "HANG-HERE"}
	p := pluginOver(g)
	const timeout = 500 * time.Millisecond
	p.callTimeout = timeout
	require.Equal(t, bufferedBudget, p.evaluationBudget())
	text := "HANG-HERE " + strings.ReplaceAll(benignWords(60000), " ", " HANG-HERE ")
	require.GreaterOrEqual(t, textchunk.Count(text, chunkSpec), 3)
	event, span := eventFor(t)
	in := execInput(policy.StagePreRequest, policy.ModeEnforce, settingsIn("eu-west-3"), chatRequestOf(t, text), nil)
	in.Event = event

	started := time.Now()
	res, err := p.Execute(context.Background(), in)
	took := time.Since(started)

	assertPassThrough(t, res, err)
	assert.Less(t, took, timeout*3/2)
	assert.EqualValues(t, 1, g.calls.Load(), "no chunk starts after the first call timed out")
	extras, ok := span.PluginAttrsCopy().Extras.(*Data)
	require.True(t, ok)
	assert.Equal(t, appplugins.DecisionFailedOpen, extras.Decision)
	assert.Equal(t, "availability", extras.FailureClass)
}
