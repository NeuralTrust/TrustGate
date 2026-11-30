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

package tokenratelimit

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	legacyGlobal = "trl:tk-1:global:gw-1"
	tokensGlobal = "trl:tk-1:tokens:total:global:gw-1:w:600"
)

func TestLegacyCounter_ReadCarriesTheTotalOver(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	p, mr := newClockedPlugin(t, &now)
	require.NoError(t, mr.Set(legacyGlobal, "250"))
	mr.SetTTL(legacyGlobal, 5*time.Minute)
	settings := tokenPolicy(300, "10m")

	got := preRequestHeaders(t, p, settings, aliceScope)
	assert.Equal(t, []string{"50"}, got["X-Ratelimit-Remaining-Tokens"])
	assert.Equal(t, []string{"300s"}, got["X-Ratelimit-Reset-Tokens"], "the window keeps the time it had left")
	mr.CheckGet(t, tokensGlobal, "250")
	assert.Equal(t, 5*time.Minute, mr.TTL(tokensGlobal))
	mr.CheckGet(t, legacyGlobal, "250")
	assert.True(t, mr.Exists(legacyGlobal+legacyCarriedSuffix))

	spend(t, p, settings, aliceScope, llmRequest("", nil), 60)
	mr.CheckGet(t, tokensGlobal, "310")
	mr.CheckGet(t, legacyGlobal, "250")
	assert.Equal(t, http.StatusTooManyRequests, admit(p, settings, aliceScope, llmRequest("", nil)))
}

func TestLegacyCounter_WriteBeforeAnyReadCarriesTheTotalOver(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	p, mr := newClockedPlugin(t, &now)
	require.NoError(t, mr.Set(legacyGlobal, "250"))
	mr.SetTTL(legacyGlobal, 5*time.Minute)

	spend(t, p, tokenPolicy(300, "10m"), aliceScope, llmRequest("", nil), 10)

	mr.CheckGet(t, tokensGlobal, "260")
	assert.Equal(t, 5*time.Minute, mr.TTL(tokensGlobal))
	mr.CheckGet(t, legacyGlobal, "250")
	assert.True(t, mr.Exists(legacyGlobal+legacyCarriedSuffix))
}

func TestLegacyCounter_CarriedOnce(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	p, mr := newClockedPlugin(t, &now)
	require.NoError(t, mr.Set(legacyGlobal, "250"))
	mr.SetTTL(legacyGlobal, 5*time.Minute)
	settings := tokenPolicy(1000, "10m")

	require.Equal(t, http.StatusOK, admit(p, settings, aliceScope, llmRequest("", nil)))
	spend(t, p, settings, aliceScope, llmRequest("", nil), 10)
	require.Equal(t, http.StatusOK, admit(p, settings, aliceScope, llmRequest("", nil)))
	spend(t, p, settings, aliceScope, llmRequest("", nil), 10)

	mr.CheckGet(t, tokensGlobal, "270")
}

func TestLegacyCounter_NeverOutlivesTheWindow(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	p, mr := newClockedPlugin(t, &now)
	require.NoError(t, mr.Set(legacyGlobal, "250"))
	mr.SetTTL(legacyGlobal, time.Hour)

	require.Equal(t, http.StatusOK, admit(p, tokenPolicy(300, "10m"), aliceScope, llmRequest("", nil)))

	assert.Equal(t, 10*time.Minute, mr.TTL(tokensGlobal))
}

func TestLegacyCounter_NoneLeavesAFreshCounter(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	p, mr := newClockedPlugin(t, &now)
	settings := tokenPolicy(300, "10m")

	require.Equal(t, http.StatusOK, admit(p, settings, aliceScope, llmRequest("", nil)))
	assert.Empty(t, mr.Keys(), "a read creates no counter")
	spend(t, p, settings, aliceScope, llmRequest("", nil), 10)

	mr.CheckGet(t, tokensGlobal, "10")
	assert.Equal(t, 10*time.Minute, mr.TTL(tokensGlobal))
	assert.Equal(t, []string{tokensGlobal}, mr.Keys())
}

func TestLegacyCounter_CalendarDollarBudget(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	p, mr := newClockedPlugin(t, &now)
	legacy := "trl:tk-1:key:owner:alice:p:2026-10"
	require.NoError(t, mr.Set(legacy, "4000"))
	mr.SetTTL(legacy, 29*24*time.Hour+12*time.Hour)
	settings := map[string]any{"partition": "key", "unit": "dollars", "aggregate": map[string]any{"max": 0.005, "time_window": windowCalendarMonth}}

	spend(t, p, settings, aliceScope, registryPriced("gpt-4o-mini"), 1)

	mr.CheckGet(t, "trl:tk-1:dollars:key:owner:alice:p:2026-10", "5000")
	assert.Equal(t, http.StatusTooManyRequests, admit(p, settings, aliceScope, registryPriced("gpt-4o-mini")), "a month's spend survives the release")
}

func TestLegacyCounter_UnitSwitchAfterTheCarryStartsFromZero(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	p, mr := newClockedPlugin(t, &now)
	legacy := "trl:tk-1:key:owner:alice:p:2026-10"
	require.NoError(t, mr.Set(legacy, "800000"))
	mr.SetTTL(legacy, 29*24*time.Hour)
	tokens := keyBudget(windowCalendarMonth, 1000000)
	require.Equal(t, http.StatusOK, admit(p, tokens, aliceScope, llmRequest("", nil)))
	mr.CheckGet(t, "trl:tk-1:tokens:total:key:owner:alice:p:2026-10", "800000")

	dollars := map[string]any{"partition": "key", "unit": "dollars", "aggregate": map[string]any{"max": 0.5, "time_window": windowCalendarMonth}}
	assert.Equal(t, http.StatusOK, admit(p, dollars, aliceScope, registryPriced("gpt-4o-mini")))
	assert.False(t, mr.Exists("trl:tk-1:dollars:key:owner:alice:p:2026-10"), "800000 tokens are not carried in as dollars")
}

func TestLegacyCounter_NotCarriedAgainWhenTheWindowEnds(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	p, mr := newClockedPlugin(t, &now)
	require.NoError(t, mr.Set(legacyGlobal, "900"))
	mr.SetTTL(legacyGlobal, 20*time.Hour)
	settings := tokenPolicy(1000, "1h")

	assert.Equal(t, []string{"100"}, preRequestHeaders(t, p, settings, aliceScope)["X-Ratelimit-Remaining-Tokens"])
	mr.FastForward(61 * time.Minute)

	assert.Equal(t, []string{"1000"}, preRequestHeaders(t, p, settings, aliceScope)["X-Ratelimit-Remaining-Tokens"])
}

func TestLegacyCounter_SeedAddsToACounterAWriteCreatedFirst(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	p, mr := newClockedPlugin(t, &now)
	require.NoError(t, mr.Set(legacyGlobal, "250"))
	mr.SetTTL(legacyGlobal, 5*time.Minute)
	require.NoError(t, mr.Set(tokensGlobal, "10"))
	mr.SetTTL(tokensGlobal, 10*time.Minute)

	total, err := p.seedFromLegacy(context.Background(), budgetWindow{key: tokensGlobal, legacyKey: legacyGlobal, windowSec: 600})

	require.NoError(t, err)
	assert.Equal(t, int64(260), total)
	mr.CheckGet(t, tokensGlobal, "260")
}

func TestLegacyCounter_IgnoredAfterTheCarryOverEnds(t *testing.T) {
	now := legacyCarryOverEnd
	p, mr := newClockedPlugin(t, &now)
	require.NoError(t, mr.Set(legacyGlobal, "250"))
	mr.SetTTL(legacyGlobal, 5*time.Minute)

	assert.Equal(t, []string{"300"}, preRequestHeaders(t, p, tokenPolicy(300, "10m"), aliceScope)["X-Ratelimit-Remaining-Tokens"])
	assert.True(t, mr.Exists(legacyGlobal))
}

func TestLegacyCounter_ClaimLostReadsTheCarriedCounter(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	p, mr := newClockedPlugin(t, &now)
	require.NoError(t, mr.Set(legacyGlobal, "250"))
	require.NoError(t, mr.Set(legacyGlobal+legacyCarriedSuffix, "1"))
	require.NoError(t, mr.Set(tokensGlobal, "500"))

	consumed, err := p.seedFromLegacy(context.Background(), budgetWindow{key: tokensGlobal, legacyKey: legacyGlobal, windowSec: 600})

	require.NoError(t, err)
	assert.Equal(t, int64(500), consumed)
	mr.CheckGet(t, tokensGlobal, "500")
}

func TestLegacyCounter_SeedGivesACounterWithoutTTLTheLegacyOne(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	p, mr := newClockedPlugin(t, &now)
	require.NoError(t, mr.Set(legacyGlobal, "250"))
	mr.SetTTL(legacyGlobal, 5*time.Minute)
	require.NoError(t, mr.Set(tokensGlobal, "10"))

	total, err := p.seedFromLegacy(context.Background(), budgetWindow{key: tokensGlobal, legacyKey: legacyGlobal, windowSec: 600})

	require.NoError(t, err)
	assert.Equal(t, int64(260), total)
	assert.Equal(t, 5*time.Minute, mr.TTL(tokensGlobal))
}

type replyError string

func (e replyError) Error() string { return string(e) }

func (replyError) RedisError() {}

type failScripts struct {
	cancel context.CancelFunc
	onKey  string
	err    error
	times  *int
}

func (failScripts) DialHook(next redis.DialHook) redis.DialHook { return next }

func (f failScripts) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if !strings.HasPrefix(cmd.Name(), "eval") || !f.matches(cmd) {
			return next(ctx, cmd)
		}
		if f.times != nil {
			*f.times--
		}
		err := f.err
		if err == nil {
			err = errors.New("scripts unavailable")
		}
		if f.cancel != nil {
			f.cancel()
			err = context.Canceled
		}
		cmd.SetErr(err)
		return err
	}
}

func (f failScripts) matches(cmd redis.Cmder) bool {
	if f.times != nil && *f.times <= 0 {
		return false
	}
	if f.onKey == "" {
		return true
	}
	for _, arg := range cmd.Args() {
		if arg == f.onKey {
			return true
		}
	}
	return false
}

func (failScripts) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func newFailingScriptsPlugin(t *testing.T, hook failScripts) (*Plugin, *miniredis.Miniredis) {
	t.Helper()
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	rdb.AddHook(hook)
	p := New(rdb, adapter.NewRegistry(), nil)
	p.now = func() time.Time { return now }
	return p, mr
}

func TestLegacyCounter_FailedCarryFailsAHardLimitClosed(t *testing.T) {
	p, mr := newFailingScriptsPlugin(t, failScripts{})
	require.NoError(t, mr.Set("trl:tk-1:key:owner:alice:p:2026-10", "10"))

	assert.Equal(t, http.StatusServiceUnavailable, admit(p, keyBudget(windowCalendarMonth, 1000), aliceScope, llmRequest("", nil)))
}

func TestLegacyCounter_FailedCarryDoesNotBlockTheDefaultPartition(t *testing.T) {
	p, mr := newFailingScriptsPlugin(t, failScripts{})
	require.NoError(t, mr.Set(legacyGlobal, "10"))

	assert.Equal(t, http.StatusOK, admit(p, tokenPolicy(300, "10m"), aliceScope, llmRequest("", nil)))
}

func TestLegacyCounter_CallerCancelDuringTheCarryIsReturned(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p, mr := newFailingScriptsPlugin(t, failScripts{cancel: cancel})
	require.NoError(t, mr.Set(legacyGlobal, "10"))

	_, err := p.readOrSeedCounter(ctx, budgetWindow{key: tokensGlobal, legacyKey: legacyGlobal, windowSec: 600}, false)
	assert.ErrorIs(t, err, context.Canceled)
}

func TestLegacyCounter_CarryOutlivesTheCaller(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	p, mr := newClockedPlugin(t, &now)
	require.NoError(t, mr.Set(legacyGlobal, "250"))
	mr.SetTTL(legacyGlobal, 5*time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	total, claim, err := p.carryLegacy(ctx, budgetWindow{key: tokensGlobal, legacyKey: legacyGlobal, windowSec: 600})

	require.NoError(t, err)
	assert.Equal(t, legacyWon, claim)
	assert.Equal(t, int64(250), total)
	mr.CheckGet(t, tokensGlobal, "250")
}

func TestLegacyCounter_RefusedAddLetsALaterRequestCarry(t *testing.T) {
	once := 1
	p, mr := newFailingScriptsPlugin(t, failScripts{onKey: tokensGlobal, err: replyError("OOM command not allowed"), times: &once})
	require.NoError(t, mr.Set(legacyGlobal, "250"))
	mr.SetTTL(legacyGlobal, 5*time.Minute)
	settings := tokenPolicy(300, "10m")

	require.Equal(t, http.StatusOK, admit(p, settings, aliceScope, llmRequest("", nil)))
	assert.False(t, mr.Exists(legacyGlobal+legacyCarriedSuffix), "a refused add releases the claim")

	assert.Equal(t, []string{"50"}, preRequestHeaders(t, p, settings, aliceScope)["X-Ratelimit-Remaining-Tokens"])
	mr.CheckGet(t, tokensGlobal, "250")
}

func TestLegacyCounter_AddTimeoutKeepsTheClaim(t *testing.T) {
	once := 1
	p, mr := newFailingScriptsPlugin(t, failScripts{onKey: tokensGlobal, err: context.DeadlineExceeded, times: &once})
	require.NoError(t, mr.Set(legacyGlobal, "250"))
	mr.SetTTL(legacyGlobal, 5*time.Minute)

	require.Equal(t, http.StatusOK, admit(p, tokenPolicy(300, "10m"), aliceScope, llmRequest("", nil)))
	assert.True(t, mr.Exists(legacyGlobal+legacyCarriedSuffix), "the add may have run, so it is not carried twice")
}

func TestLegacyCounter_IdleCounterNotCarriedAfterAUnitEdit(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	p, mr := newClockedPlugin(t, &now)
	bobScope := aliceScope
	bobScope.OwnerID = "bob"
	for owner, used := range map[string]string{"alice": "800000", "bob": "4000000"} {
		legacy := "trl:tk-1:key:owner:" + owner + ":p:2026-10"
		require.NoError(t, mr.Set(legacy, used))
		mr.SetTTL(legacy, 29*24*time.Hour)
	}
	require.Equal(t, http.StatusOK, admit(p, keyBudget(windowCalendarMonth, 1000000), aliceScope, llmRequest("", nil)))
	mr.CheckGet(t, "trl:tk-1"+legacyMeasureSuffix, measureTokensTotal)

	dollars := map[string]any{"partition": "key", "unit": "dollars", "aggregate": map[string]any{"max": 0.5, "time_window": windowCalendarMonth}}
	assert.Equal(t, http.StatusOK, admit(p, dollars, bobScope, registryPriced("gpt-4o-mini")))
	assert.False(t, mr.Exists("trl:tk-1:dollars:key:owner:bob:p:2026-10"), "bob's tokens are not carried in as dollars")
	assert.True(t, mr.Exists("trl:tk-1:key:owner:bob:p:2026-10"), "the legacy counter stays for the previous release")
}

func TestLegacyCounter_LastMillisecondBeforeTheCutoffIsNotCarried(t *testing.T) {
	now := legacyCarryOverEnd.Add(-time.Microsecond)
	p, mr := newClockedPlugin(t, &now)
	legacy := "trl:tk-1:key:owner:alice:p:2027-01"
	require.NoError(t, mr.Set(legacy, "10"))

	assert.Equal(t, http.StatusOK, admit(p, keyBudget(windowCalendarMonth, 1000), aliceScope, llmRequest("", nil)))
	assert.False(t, mr.Exists("trl:tk-1"+legacyMeasureSuffix))
}
