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

// pruneSQL deletes up to $2 records created before $1, found through the
// created_at index.
var pruneSQL = "DELETE FROM " + metrics.TableName + " WHERE ctid = ANY(ARRAY(SELECT ctid FROM " +
	metrics.TableName + " WHERE " + metrics.ColumnCreatedAt + " < $1 LIMIT $2))"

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
	for total < p.maxRows {
		limit := min(p.batch, p.maxRows-total)
		tag, err := conn.Exec(ctx, pruneSQL, cutoff, limit)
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
	if total > 0 {
		p.logger.Info("postgres: pruned expired records",
			slog.String("table", metrics.TableName), slog.Int64("rows", total), slog.Time("before", cutoff))
	}
	return total, nil
}
