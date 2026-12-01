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
	"fmt"
	"log/slog"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/metrics"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// pruneLockKey keeps one replica pruning at a time.
const pruneLockKey int64 = 942_031

// pruneIndex is the created_at index the prune deletes by (migration 0004).
// Until the background build has made it valid the prune waits: without it
// every batch would scan the whole table.
const pruneIndex = "idx_trustgate_data_created"

const (
	// pruneFirstRun lets a starting replica settle before its first prune.
	pruneFirstRun = time.Minute
	// pruneEvery is how often the expired records are pruned.
	pruneEvery = time.Hour
	// pruneBatch bounds the rows one DELETE removes, and so its locks and WAL.
	pruneBatch = 5000
	// prunePause spaces the batches so the first prune of a large table does
	// not saturate the database.
	prunePause = 200 * time.Millisecond
	// pruneMaxRows caps one run; a backlog is worked off over several runs.
	pruneMaxRows = 500_000
)

// minSharedRetention is the shortest retention a tenant exporter may set while
// it writes to the shared table: that table also holds the operator's and
// other tenants' records, so a tenant does not get to age it out quickly.
const minSharedRetention = 24 * time.Hour

// pruneSQL deletes up to $2 records created before $1, found through the
// created_at index. It has no owner filter, so only an exporter the operator
// configured runs it.
var pruneSQL = "DELETE FROM " + metrics.TableName + " WHERE ctid = ANY(ARRAY(SELECT ctid FROM " +
	metrics.TableName + " WHERE " + metrics.ColumnCreatedAt + " < $1 LIMIT $2))"

// pruneScopedSQL is pruneSQL restricted to one tenant's records of one
// gateway ($3, $4), the only rows a tenant exporter may delete.
var pruneScopedSQL = "DELETE FROM " + metrics.TableName + " WHERE ctid = ANY(ARRAY(SELECT ctid FROM " +
	metrics.TableName + " WHERE " + metrics.ColumnCreatedAt + " < $1 AND " + metrics.ColumnTenantID +
	" = $3 AND " + metrics.ColumnGatewayID + " = $4 LIMIT $2))"

// pruneScope is the owner of the records a tenant exporter may prune.
type pruneScope struct {
	tenantID  string
	gatewayID string
}

// scopeOf is the scope of an owner, or none when the owner is incomplete: a
// prune that cannot say whose records it may delete deletes nothing.
func scopeOf(s pruneScope) []pruneScope {
	if s.tenantID == "" || s.gatewayID == "" {
		return nil
	}
	return []pruneScope{s}
}

// pruner deletes the records older than retention, in batches, on a
// connection of its own.
type pruner struct {
	pool      *pgxpool.Pool
	logger    *slog.Logger
	retention time.Duration
	first     time.Duration
	every     time.Duration
	batch     int64
	pause     time.Duration
	maxRows   int64
	// scopes, when set, limits the prune to the records of the scopes it
	// returns. A nil scopes prunes the whole table.
	scopes func() []pruneScope
	// floor is the shortest retention this pruner honours.
	floor time.Duration
}

func newPruner(pool *pgxpool.Pool, logger *slog.Logger, retention time.Duration) *pruner {
	return &pruner{
		pool:      pool,
		logger:    logger,
		retention: retention,
		first:     pruneFirstRun,
		every:     pruneEvery,
		batch:     pruneBatch,
		pause:     prunePause,
		maxRows:   pruneMaxRows,
	}
}

// run prunes after first, then every interval, until ctx is done.
func (p *pruner) run(ctx context.Context) {
	timer := time.NewTimer(p.first)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if _, err := p.prune(ctx); err != nil && ctx.Err() == nil {
			p.logger.Warn("postgres: prune failed", slog.String("error", err.Error()))
		}
		timer.Reset(p.every)
	}
}

// prune deletes up to maxRows expired records and returns how many it
// deleted. A replica that does not get pruneLockKey skips the run.
func (p *pruner) prune(ctx context.Context) (int64, error) {
	if p.retention <= 0 {
		return 0, nil
	}
	if p.retention < p.floor {
		p.logger.Warn("postgres: retention is below the minimum; not pruning",
			slog.Duration("retention", p.retention), slog.Duration("minimum", p.floor))
		return 0, nil
	}
	var scopes []pruneScope
	if p.scopes != nil {
		if scopes = p.scopes(); len(scopes) == 0 {
			return 0, nil
		}
	}
	conn, err := dedicatedConn(ctx, p.pool)
	if err != nil {
		return 0, err
	}
	defer closeConn(conn, p.logger)

	var locked bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", pruneLockKey).Scan(&locked); err != nil {
		return 0, fmt.Errorf("postgres: try prune lock: %w", err)
	}
	if !locked {
		return 0, nil
	}
	var ready bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (
    SELECT 1 FROM pg_index i
    JOIN pg_class c ON c.oid = i.indexrelid
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relname = $1 AND n.nspname = current_schema() AND i.indisvalid)`, pruneIndex).Scan(&ready); err != nil {
		return 0, fmt.Errorf("postgres: check prune index: %w", err)
	}
	if !ready {
		return 0, nil
	}
	cutoff := time.Now().Add(-p.retention)
	var total int64
	if p.scopes == nil {
		total, err = p.deleteExpired(ctx, conn, cutoff, 0, pruneSQL)
		if err != nil {
			return total, err
		}
	}
	for _, scope := range scopes {
		if total >= p.maxRows {
			break
		}
		n, err := p.deleteExpired(ctx, conn, cutoff, total, pruneScopedSQL, scope.tenantID, scope.gatewayID)
		total += n
		if err != nil {
			return total, err
		}
	}
	if total > 0 {
		p.logger.Info("postgres: pruned expired records",
			slog.String("table", metrics.TableName), slog.Int64("rows", total), slog.Time("before", cutoff))
	}
	return total, nil
}

// deleteExpired runs sql in batches until the records it matches are gone or
// the run's cap, counting done rows already deleted, is reached. args follow
// the cutoff and the batch limit.
func (p *pruner) deleteExpired(ctx context.Context, conn *pgx.Conn, cutoff time.Time, done int64, sql string, args ...any) (int64, error) {
	var total int64
	for done+total < p.maxRows {
		limit := min(p.batch, p.maxRows-done-total)
		tag, err := conn.Exec(ctx, sql, append([]any{cutoff, limit}, args...)...)
		if err != nil {
			return total, fmt.Errorf("postgres: prune %s: %w", metrics.TableName, err)
		}
		total += tag.RowsAffected()
		if tag.RowsAffected() < limit {
			break
		}
		select {
		case <-ctx.Done():
			return total, ctx.Err()
		case <-time.After(p.pause):
		}
	}
	return total, nil
}
