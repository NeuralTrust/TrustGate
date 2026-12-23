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

package middleware

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func testHS256Logger() (*hs256Logger, *time.Time) {
	now := time.Unix(1_000_000, 0)
	l := newHS256Logger()
	l.now = func() time.Time { return now }
	return l, &now
}

func TestHS256Logger_RejectedFloodDoesNotStarveAccepted(t *testing.T) {
	l, _ := testHS256Logger()
	for i := 0; i < hs256LogMaxRejected; i++ {
		require.True(t, l.allow(false, fmt.Sprintf("forged-%d", i)))
	}
	require.False(t, l.allow(false, "forged-extra"))
	require.True(t, l.allow(true, "legit"))
}

func TestHS256Logger_CapPerBudget(t *testing.T) {
	l, _ := testHS256Logger()
	for i := 0; i < hs256LogMaxAccepted; i++ {
		require.True(t, l.allow(true, fmt.Sprintf("k-%d", i)))
	}
	require.False(t, l.allow(true, "overflow"))
	require.False(t, l.allow(true, "k-0"))
}

func TestHS256Logger_WindowExpiry(t *testing.T) {
	l, now := testHS256Logger()
	require.True(t, l.allow(true, "a"))
	*now = now.Add(hs256LogWindow - time.Second)
	require.False(t, l.allow(true, "a"))
	*now = now.Add(time.Second)
	require.True(t, l.allow(true, "a"))
}

func TestHS256Logger_FullMapSweepsAtMostOncePerWindow(t *testing.T) {
	l, now := testHS256Logger()
	for i := 0; i < hs256LogMaxRejected; i++ {
		require.True(t, l.allow(false, fmt.Sprintf("k-%d", i)))
	}
	// Full and no sweep due yet in this window: new key is skipped.
	*now = now.Add(hs256LogWindow)
	require.True(t, l.allow(false, "after-expiry"), "first sweep frees expired entries")
	sweptAt := l.rejected.lastSweep
	require.Equal(t, *now, sweptAt)

	for i := 0; len(l.rejected.seen) < hs256LogMaxRejected; i++ {
		require.True(t, l.allow(false, fmt.Sprintf("fill-%d", i)))
	}
	*now = now.Add(time.Minute)
	require.False(t, l.allow(false, "blocked"))
	require.Equal(t, sweptAt, l.rejected.lastSweep, "no second sweep inside the window")
}

func TestClaimString_Numbers(t *testing.T) {
	require.Equal(t, "42", claimString(map[string]any{"sub": float64(42)}, "sub"))
	require.Equal(t, "1.5", claimString(map[string]any{"sub": 1.5}, "sub"))
	require.Empty(t, claimString(map[string]any{"sub": true}, "sub"))
	require.Empty(t, claimString(map[string]any{"sub": map[string]any{}}, "sub"))
}
