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
	"sync"
)

// MemberPriceGuard refuses, with the error the client gets, a call whose
// equivalence-group member sends a model the guard's budget cannot price. It
// returns nil for a call that sends the client's own model.
type MemberPriceGuard func(ctx context.Context, req *RequestContext) error

// MemberPriceGuards collects the guards the pre_request plugins leave for the
// group members routing may choose after them: a blocking budget refuses an
// unpriced model, but which member serves is only known once the plugins have
// run. Isolated copies of a request share it, and it is safe for concurrent
// use. A nil set takes no guard and refuses nothing.
type MemberPriceGuards struct {
	mu     sync.Mutex
	guards []MemberPriceGuard
}

// Add keeps guard for every later call of the request.
func (g *MemberPriceGuards) Add(guard MemberPriceGuard) {
	if g == nil || guard == nil {
		return
	}
	g.mu.Lock()
	g.guards = append(g.guards, guard)
	g.mu.Unlock()
}

// Check runs the guards in the order they were added and returns the first
// refusal.
func (g *MemberPriceGuards) Check(ctx context.Context, req *RequestContext) error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	guards := g.guards
	g.mu.Unlock()
	for _, guard := range guards {
		if err := guard(ctx, req); err != nil {
			return err
		}
	}
	return nil
}

// Empty reports whether no guard was added.
func (g *MemberPriceGuards) Empty() bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.guards) == 0
}
