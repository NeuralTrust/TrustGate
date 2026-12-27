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

package plugins

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type chargerPlugin struct{ *fakePlugin }

func (chargerPlugin) ChargesAbortedStreams() bool { return true }

func TestExecutor_AbortedStreamRunsOnlyThePluginsThatChargeIt(t *testing.T) {
	postResp := []policy.Stage{policy.StagePostResponse}
	var cacheCalls, budgetCalls, guardCalls, groupCalls int32
	reg := newRegistry(t,
		&fakePlugin{name: "a_cache", stages: postResp, result: &Result{}, calls: &cacheCalls, mutMeta: true},
		chargerPlugin{&fakePlugin{name: "b_budget", stages: postResp, result: &Result{}, calls: &budgetCalls}},
		&fakePlugin{name: "c_guard", stages: postResp, result: &Result{}, calls: &guardCalls},
		chargerPlugin{&fakePlugin{name: "d_group", stages: postResp, result: &Result{}, calls: &groupCalls}},
	)
	pols := policies(t,
		polSpec{slug: "a_cache", enabled: true, parallel: true},
		polSpec{slug: "b_budget", enabled: true, parallel: true},
		polSpec{slug: "c_guard", enabled: true, parallel: true},
		polSpec{slug: "d_group", enabled: true, priority: 1},
	)
	exec := NewExecutor(reg, nil)

	tests := []struct {
		name    string
		plan    *StagePlan
		aborted bool
		want    [4]int32
	}{
		{name: "aborted, planned", plan: NewInertStagePlan(reg, pols, nil), aborted: true, want: [4]int32{0, 1, 0, 1}},
		{name: "aborted, resolved per call", aborted: true, want: [4]int32{0, 1, 0, 1}},
		{name: "completed", plan: NewInertStagePlan(reg, pols, nil), want: [4]int32{1, 1, 1, 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, c := range []*int32{&cacheCalls, &budgetCalls, &guardCalls, &groupCalls} {
				atomic.StoreInt32(c, 0)
			}
			_, err := exec.RunStage(context.Background(), StageInput{
				Stage:    policy.StagePostResponse,
				Policies: pols,
				Plan:     tt.plan,
				Request:  &infracontext.RequestContext{},
				Response: &infracontext.ResponseContext{StatusCode: 200, Streaming: true, StreamAborted: tt.aborted},
			})
			require.NoError(t, err)
			got := [4]int32{atomic.LoadInt32(&cacheCalls), atomic.LoadInt32(&budgetCalls), atomic.LoadInt32(&guardCalls), atomic.LoadInt32(&groupCalls)}
			assert.Equal(t, tt.want, got, "calls of cache, budget, guard and group budget")
		})
	}
}
