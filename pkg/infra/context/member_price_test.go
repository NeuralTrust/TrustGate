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

package context

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMemberPriceGuards(t *testing.T) {
	var none *MemberPriceGuards
	none.Add(func(context.Context, *RequestContext) error { return errors.New("refused") })
	assert.True(t, none.Empty())
	assert.NoError(t, none.Check(context.Background(), &RequestContext{}), "a request with no set refuses nothing")

	first, second := errors.New("first"), errors.New("second")
	guards := &MemberPriceGuards{}
	assert.True(t, guards.Empty())
	guards.Add(func(_ context.Context, req *RequestContext) error {
		if req.UpstreamModel == "unpriced" {
			return first
		}
		return nil
	})
	guards.Add(func(context.Context, *RequestContext) error { return second })
	assert.False(t, guards.Empty())
	assert.ErrorIs(t, guards.Check(context.Background(), &RequestContext{UpstreamModel: "unpriced"}), first, "the first refusal is returned")
	assert.ErrorIs(t, guards.Check(context.Background(), &RequestContext{UpstreamModel: "priced"}), second)
}

func TestMemberPriceGuards_SharedByIsolatedCopies(t *testing.T) {
	req := &RequestContext{MemberPriceGuards: &MemberPriceGuards{}}
	var wg sync.WaitGroup
	for range 8 {
		clone := *req
		wg.Add(1)
		go func() {
			defer wg.Done()
			clone.MemberPriceGuards.Add(func(context.Context, *RequestContext) error { return nil })
		}()
	}
	wg.Wait()
	assert.Len(t, req.MemberPriceGuards.guards, 8, "plugins running in parallel on copies of the request add to one set")
}
