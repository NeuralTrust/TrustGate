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
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/metrics"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const unlockTimeout = 5 * time.Second

// advisoryLockKey serializes first-time DDL across replicas that enable the
// exporter concurrently. The value is arbitrary but must stay stable (ENG-1020).
const advisoryLockKey int64 = 942_020

// indexLockKey lets exporter startup proceed while a replica builds concurrent indexes.
const indexLockKey int64 = 942_030

const (
	initialIndexRetry = 15 * time.Second
	maxIndexRetry     = time.Minute
)

var errIndexBuildInProgress = errors.New("postgres: another session is building concurrent indexes")

// legacyVersionTableName is the shared tracking table used before it was
// namespaced per service; kept only to migrate existing deployments.
const legacyVersionTableName = "migration_versions"

func runMigrations(ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger) error {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("postgres: acquire migration connection: %w", err)
	}

	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", advisoryLockKey); err != nil {
		conn.Release()
		return fmt.Errorf("postgres: acquire advisory lock: %w", err)
	}
	defer func() {
		// Release on a fresh context so cleanup is not tied to a possibly-expired
		// build deadline. If unlock fails, drop the connection so the pool never
		// hands back one that still holds the session lock.
		cleanupCtx, cancel := context.WithTimeout(context.Background(), unlockTimeout)
		defer cancel()
		if _, unlockErr := conn.Exec(cleanupCtx, "SELECT pg_advisory_unlock($1)", advisoryLockKey); unlockErr != nil {
			logger.Warn("postgres: release advisory lock failed", slog.String("error", unlockErr.Error()))
			if closeErr := conn.Conn().Close(cleanupCtx); closeErr != nil {
				logger.Warn("postgres: discard locked connection failed", slog.String("error", closeErr.Error()))
			}
		}
		conn.Release()
	}()

	// Must run before ensuring the namespaced table: otherwise the CREATE below
	// would leave an empty ledger and force every migration to re-run.
	if err := renameLegacyVersionTable(ctx, conn); err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, metrics.MigrationVersionTableDDL); err != nil {
		return fmt.Errorf("postgres: ensure %s: %w", metrics.MigrationVersionTable, err)
	}
	applied, err := appliedMigrations(ctx, conn)
	if err != nil {
		return err
	}
	for _, m := range metrics.Migrations() {
		if applied[m.ID] || m.Concurrent {
			continue
		}
		if err := applyMigration(ctx, conn, m); err != nil {
			return fmt.Errorf("postgres: apply migration %q: %w", m.ID, err)
		}
	}
	return nil
}

func renameLegacyVersionTable(ctx context.Context, conn *pgxpool.Conn) error {
	if legacyVersionTableName == metrics.MigrationVersionTable {
		return nil
	}
	sql := fmt.Sprintf(`DO $$
BEGIN
    IF to_regclass('%[1]s') IS NOT NULL AND to_regclass('%[2]s') IS NULL THEN
        ALTER TABLE %[1]s RENAME TO %[2]s;
    END IF;
END $$;`, legacyVersionTableName, metrics.MigrationVersionTable)
	if _, err := conn.Exec(ctx, sql); err != nil {
		return fmt.Errorf("postgres: rename legacy %s to %s: %w", legacyVersionTableName, metrics.MigrationVersionTable, err)
	}
	return nil
}

// querier is a pooled or a dedicated connection.
type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func appliedMigrations(ctx context.Context, conn querier) (map[string]bool, error) {
	rows, err := conn.Query(ctx, "SELECT id FROM "+metrics.MigrationVersionTable)
	if err != nil {
		return nil, fmt.Errorf("postgres: load applied migrations: %w", err)
	}
	defer rows.Close()

	applied := make(map[string]bool)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("postgres: scan migration id: %w", err)
		}
		applied[id] = true
	}
	return applied, rows.Err()
}

func applyMigration(ctx context.Context, conn *pgxpool.Conn, m metrics.Migration) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, m.UpSQL); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "INSERT INTO "+metrics.MigrationVersionTable+" (id, name) VALUES ($1, $2)", m.ID, m.Name); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func buildIndexesUntilReady(ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger, retry time.Duration) {
	for ctx.Err() == nil {
		err := buildIndexes(ctx, pool, logger)
		if err == nil || ctx.Err() != nil {
			return
		}
		wait := retry/2 + rand.N(retry/2) // #nosec G404 -- spreads retry attempts across exporters
		if !errors.Is(err, errIndexBuildInProgress) {
			logger.Warn("postgres: retrying concurrent indexes",
				slog.String("error", err.Error()), slog.Duration("retry_in", wait))
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		retry = min(retry*2, maxIndexRetry)
	}
}

func buildIndexes(ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger) error {
	conn, err := dedicatedConn(ctx, pool)
	if err != nil {
		return err
	}
	defer closeConn(conn, logger)

	if _, err := conn.Exec(ctx, "SET statement_timeout = 0"); err != nil {
		return fmt.Errorf("postgres: lift statement timeout: %w", err)
	}
	var locked bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", indexLockKey).Scan(&locked); err != nil {
		return fmt.Errorf("postgres: try index build lock: %w", err)
	}
	if !locked {
		return errIndexBuildInProgress
	}
	applied, err := appliedMigrations(ctx, conn)
	if err != nil {
		return err
	}
	for _, m := range metrics.Migrations() {
		if !m.Concurrent || applied[m.ID] {
			continue
		}
		start := time.Now()
		logger.Info("postgres: building index", slog.String("migration", m.ID), slog.String("index", m.Index))
		if err := buildIndex(ctx, conn, m); err != nil {
			return fmt.Errorf("postgres: build index %s (migration %s): %w", m.Index, m.ID, err)
		}
		logger.Info("postgres: index built",
			slog.String("migration", m.ID), slog.String("index", m.Index), slog.Duration("took", time.Since(start)))
	}
	return nil
}

// buildIndex drops the index when a failed build left it invalid, builds it,
// and records the migration. Each statement runs alone: a multi-statement
// string is one implicit transaction, where a concurrent build cannot run.
func buildIndex(ctx context.Context, conn *pgx.Conn, m metrics.Migration) error {
	var invalid bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (
    SELECT 1 FROM pg_index i
    JOIN pg_class c ON c.oid = i.indexrelid
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relname = $1 AND n.nspname = current_schema() AND NOT i.indisvalid)`, m.Index).Scan(&invalid); err != nil {
		return fmt.Errorf("check index: %w", err)
	}
	if invalid {
		if _, err := conn.Exec(ctx, "DROP INDEX CONCURRENTLY IF EXISTS "+pgx.Identifier{m.Index}.Sanitize()); err != nil {
			return fmt.Errorf("drop invalid index: %w", err)
		}
	}
	if _, err := conn.Exec(ctx, m.UpSQL); err != nil {
		return err
	}
	_, err := conn.Exec(ctx, "INSERT INTO "+metrics.MigrationVersionTable+" (id, name) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING", m.ID, m.Name)
	return err
}

// dedicatedConn takes a connection out of the pool. It is opened by the pool,
// so the pool's connect hooks (an IAM token, the dialer) apply, and hijacked:
// the pool opens another on demand, so long work on it never holds one of the
// few connections the inserts use, and a session setting or lock on it ends
// when it is closed.
func dedicatedConn(ctx context.Context, pool *pgxpool.Pool) (*pgx.Conn, error) {
	pooled, err := pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("postgres: acquire dedicated connection: %w", err)
	}
	return pooled.Hijack(), nil
}

func closeConn(conn *pgx.Conn, logger *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), unlockTimeout)
	defer cancel()
	if err := conn.Close(ctx); err != nil {
		logger.Warn("postgres: close dedicated connection failed", slog.String("error", err.Error()))
	}
}
