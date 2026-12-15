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
	"log/slog"
	"sync"
	"time"

	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
)

// memberUnpricedEvery spaces the warning for one unpriced group member: the
// state lasts until an admin prices the model, and the span flag already
// records every call.
const memberUnpricedEvery = 10 * time.Minute

// memberUnpricedMaxKeys bounds the members remembered; past it the memory is
// cleared, which costs at most one extra warning per member.
const memberUnpricedMaxKeys = 1024

type memberUnpricedKey struct {
	registryID string
	model      string
}

type memberUnpricedLog struct {
	mu   sync.Mutex
	last map[memberUnpricedKey]time.Time
}

func newMemberUnpricedLog() *memberUnpricedLog {
	return &memberUnpricedLog{last: make(map[memberUnpricedKey]time.Time)}
}

// note warns that a group member's call was charged at another model's price,
// at most once per registry and member model every memberUnpricedEvery.
func (l *memberUnpricedLog) note(ctx context.Context, logger *slog.Logger, plugin string, req *infracontext.RequestContext, now time.Time) {
	key := memberUnpricedKey{registryID: req.RegistryID, model: req.UpstreamModel}
	l.mu.Lock()
	if seen, ok := l.last[key]; ok && now.Sub(seen) < memberUnpricedEvery {
		l.mu.Unlock()
		return
	}
	if len(l.last) >= memberUnpricedMaxKeys {
		clear(l.last)
	}
	l.last[key] = now
	l.mu.Unlock()
	logger.LogAttrs(ctx, slog.LevelWarn, plugin+": group member's model unpriced, priced by the request's other model names",
		slog.String("provider", req.Provider),
		slog.String("registry_id", req.RegistryID),
		slog.String("member_model", req.UpstreamModel),
		slog.String("resolved_model", req.ResolvedModel),
		slog.Duration("next_warning_after", memberUnpricedEvery))
}
