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

package proxy

import (
	"context"
	"iter"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

func frames(items ...[]byte) iter.Seq2[[]byte, error] {
	return func(yield func([]byte, error) bool) {
		for _, item := range items {
			if !yield(item, nil) {
				return
			}
		}
	}
}

func TestMeasureStream_LeavesOutTimeSpentDownstream(t *testing.T) {
	t.Parallel()
	var got time.Duration
	measured := measureStream(frames([]byte("a"), []byte("b")), false, time.Now(),
		func(total time.Duration) { got = total }, func() {})

	for range measured {
		time.Sleep(50 * time.Millisecond)
	}

	require.NotZero(t, got)
	assert.Less(t, got, 40*time.Millisecond, "a slow consumer does not count as provider time")
}

func TestMeasureStream_BedrockExceptionFrameIsAFailure(t *testing.T) {
	t.Parallel()
	recorded, timedOut := false, false
	measured := measureStream(
		frames(adapter.BedrockExceptionFrame("throttlingException", "slow down")), true, time.Now(),
		func(time.Duration) { recorded = true }, func() { timedOut = true })

	for range measured {
	}

	assert.False(t, recorded)
	assert.False(t, timedOut)
}

func TestMeasureStream_TimeoutAfterASlowClientIsNotPenalised(t *testing.T) {
	t.Parallel()
	timedOut := false
	stream := func(yield func([]byte, error) bool) {
		if !yield([]byte("a"), nil) {
			return
		}
		yield(nil, context.DeadlineExceeded)
	}
	measured := measureStream(stream, false, time.Now(), func(time.Duration) {}, func() { timedOut = true })

	for _, err := range measured {
		if err == nil {
			time.Sleep(30 * time.Millisecond)
		}
	}

	assert.False(t, timedOut, "the deadline was spent on the client, not the provider")
}

func TestMeasureStream_Allocations(t *testing.T) {
	stream := frames([]byte("a"), []byte("b"), []byte("c"))
	allocs := testing.AllocsPerRun(100, func() {
		for range measureStream(stream, false, time.Now(), func(time.Duration) {}, func() {}) {
		}
	})
	assert.LessOrEqual(t, allocs, 3.0)
}
