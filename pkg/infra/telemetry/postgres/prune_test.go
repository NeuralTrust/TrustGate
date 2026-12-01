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

package postgres

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPruneScopedSQLIsParameterizedAndOwnerFiltered(t *testing.T) {
	t.Parallel()
	assert.Contains(t, pruneScopedSQL, "tenant_id = $3")
	assert.Contains(t, pruneScopedSQL, "gateway_id = $4")
	assert.NotContains(t, pruneSQL, "tenant_id")
}

func TestScopedPruneBelowTheSharedMinimumNeverTouchesTheDatabase(t *testing.T) {
	t.Parallel()
	// A nil pool would panic if the prune got as far as opening a connection.
	p := newPruner(nil, slog.New(slog.DiscardHandler), time.Minute)
	p.floor = minSharedRetention
	p.scopes = func() []pruneScope { return []pruneScope{{tenantID: "tenant-a", gatewayID: "gw-1"}} }

	n, err := p.prune(context.Background())

	require.NoError(t, err)
	assert.Zero(t, n)
}

func TestScopedPruneWithoutOwnersNeverTouchesTheDatabase(t *testing.T) {
	t.Parallel()
	p := newPruner(nil, slog.New(slog.DiscardHandler), 48*time.Hour)
	p.scopes = func() []pruneScope { return nil }

	n, err := p.prune(context.Background())

	require.NoError(t, err)
	assert.Zero(t, n)
}

func TestScopeOfAnIncompleteOwnerIsEmpty(t *testing.T) {
	t.Parallel()
	assert.Empty(t, scopeOf(pruneScope{}))
	assert.Empty(t, scopeOf(pruneScope{tenantID: "tenant-a"}))
	assert.Empty(t, scopeOf(pruneScope{gatewayID: "gw-1"}))
	assert.Equal(t, []pruneScope{{tenantID: "tenant-a", gatewayID: "gw-1"}}, scopeOf(pruneScope{tenantID: "tenant-a", gatewayID: "gw-1"}))
}
