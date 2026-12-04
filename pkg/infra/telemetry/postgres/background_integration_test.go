//go:build integration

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
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/metrics"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// freshStore drops the sensible table and the ledger and applies the
// synchronous migrations, as a first start does.
func freshStore(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, integrationDSN(t))
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	_, err = pool.Exec(ctx, "DROP TABLE IF EXISTS "+metrics.TableName+", "+metrics.MigrationVersionTable)
	require.NoError(t, err)
	require.NoError(t, runMigrations(ctx, pool, discardLogger()))
	return pool
}

func concurrentMigrations(t *testing.T) []metrics.Migration {
	t.Helper()
	var out []metrics.Migration
	for _, m := range metrics.Migrations() {
		if m.Concurrent {
			out = append(out, m)
		}
	}
	require.NotEmpty(t, out)
	return out
}

func recorded(t *testing.T, pool *pgxpool.Pool, id string) bool {
	t.Helper()
	var ok bool
	require.NoError(t, pool.QueryRow(context.Background(),
		"SELECT EXISTS (SELECT 1 FROM "+metrics.MigrationVersionTable+" WHERE id = $1)", id).Scan(&ok))
	return ok
}

// indexState is whether the index exists and whether it is valid.
func indexState(t *testing.T, pool *pgxpool.Pool, name string) (bool, bool) {
	t.Helper()
	var valid *bool
	err := pool.QueryRow(context.Background(), `SELECT i.indisvalid FROM pg_index i
    JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = $1`, name).Scan(&valid)
	if err != nil {
		return false, false
	}
	return true, valid != nil && *valid
}

func TestStartupLeavesConcurrentIndexesToTheBackgroundBuild(t *testing.T) {
	pool := freshStore(t)
	for _, m := range concurrentMigrations(t) {
		require.False(t, recorded(t, pool, m.ID), "migration %s recorded by the startup path", m.ID)
		exists, _ := indexState(t, pool, m.Index)
		require.False(t, exists, "index %s built by the startup path", m.Index)
	}

	require.NoError(t, buildIndexes(context.Background(), pool, discardLogger()))

	for _, m := range concurrentMigrations(t) {
		require.True(t, recorded(t, pool, m.ID), "migration %s not recorded", m.ID)
		exists, valid := indexState(t, pool, m.Index)
		require.True(t, exists && valid, "index %s exists=%v valid=%v", m.Index, exists, valid)
	}
	require.NoError(t, buildIndexes(context.Background(), pool, discardLogger()), "a second build is a no-op")
}

func TestBuildIndexesRebuildsAnIndexAFailedBuildLeftInvalid(t *testing.T) {
	pool := freshStore(t)
	ctx := context.Background()
	m := concurrentMigrations(t)[0]
	_, err := pool.Exec(ctx, m.UpSQL)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "UPDATE pg_index SET indisvalid = false WHERE indexrelid = $1::regclass", m.Index)
	require.NoError(t, err, "marking an index invalid needs a superuser")
	exists, valid := indexState(t, pool, m.Index)
	require.True(t, exists && !valid)

	require.NoError(t, buildIndexes(ctx, pool, discardLogger()))

	exists, valid = indexState(t, pool, m.Index)
	require.True(t, exists && valid, "index %s exists=%v valid=%v", m.Index, exists, valid)
	require.True(t, recorded(t, pool, m.ID))
}

func TestBuildIndexesLeavesTheBuildToTheReplicaHoldingTheLock(t *testing.T) {
	pool := freshStore(t)
	ctx := context.Background()
	holder, err := pool.Acquire(ctx)
	require.NoError(t, err)
	_, err = holder.Exec(ctx, "SELECT pg_advisory_lock($1)", indexLockKey)
	require.NoError(t, err)
	defer func() {
		_, _ = holder.Exec(ctx, "SELECT pg_advisory_unlock($1)", indexLockKey)
		holder.Release()
	}()

	require.ErrorIs(t, buildIndexes(ctx, pool, discardLogger()), errIndexBuildInProgress)

	for _, m := range concurrentMigrations(t) {
		require.False(t, recorded(t, pool, m.ID), "migration %s built without the lock", m.ID)
	}
}

func TestIndexBuildRetriesAfterTheLockHolderLeaves(t *testing.T) {
	pool := freshStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	holder, err := dedicatedConn(ctx, pool)
	require.NoError(t, err)
	t.Cleanup(func() { closeConn(holder, discardLogger()) })
	_, err = holder.Exec(ctx, "SELECT pg_advisory_lock($1)", indexLockKey)
	require.NoError(t, err)

	acquiredWhileIdle := pool.Stat().AcquireCount()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buildIndexesUntilReady(ctx, pool, discardLogger(), 20*time.Millisecond)
	}()
	defer func() {
		cancel()
		<-done
	}()
	require.Eventually(t, func() bool {
		return pool.Stat().AcquireCount() >= acquiredWhileIdle+2
	}, 5*time.Second, 10*time.Millisecond)
	require.NoError(t, holder.Close(ctx))

	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("index builds did not finish after releasing the lock")
	}
	for _, m := range concurrentMigrations(t) {
		require.True(t, recorded(t, pool, m.ID), "migration %s was not retried", m.ID)
	}
}

// seed inserts n records created age ago, under prefix.
func seed(t *testing.T, pool *pgxpool.Pool, prefix string, n int, age time.Duration) {
	t.Helper()
	for i := range n {
		_, err := pool.Exec(context.Background(), "INSERT INTO "+metrics.TableName+
			" (trace_id, gateway_id, occurred_on, schema_version, created_at) VALUES ($1, 'g', 1, 1, $2)",
			fmt.Sprintf("%s-%d", prefix, i), time.Now().Add(-age))
		require.NoError(t, err)
	}
}

func countPrefix(t *testing.T, pool *pgxpool.Pool, prefix string) int {
	t.Helper()
	var n int
	require.NoError(t, pool.QueryRow(context.Background(),
		"SELECT count(*) FROM "+metrics.TableName+" WHERE trace_id LIKE $1", prefix+"-%").Scan(&n))
	return n
}

func TestPrunerDeletesOnlyExpiredRecordsInBatches(t *testing.T) {
	pool := freshStore(t)
	require.NoError(t, buildIndexes(context.Background(), pool, discardLogger()))
	seed(t, pool, "old", 7, 48*time.Hour)
	seed(t, pool, "new", 3, time.Hour)

	p := newPruner(pool, discardLogger(), 24*time.Hour)
	p.batch, p.pause = 2, 0
	n, err := p.prune(context.Background())
	require.NoError(t, err)

	require.EqualValues(t, 7, n)
	require.Zero(t, countPrefix(t, pool, "old"))
	require.Equal(t, 3, countPrefix(t, pool, "new"))
}

func TestPrunerStopsAtItsCapPerRun(t *testing.T) {
	pool := freshStore(t)
	require.NoError(t, buildIndexes(context.Background(), pool, discardLogger()))
	seed(t, pool, "old", 5, 48*time.Hour)

	p := newPruner(pool, discardLogger(), 24*time.Hour)
	p.batch, p.pause, p.maxRows = 2, 0, 3
	n, err := p.prune(context.Background())
	require.NoError(t, err)

	require.EqualValues(t, 3, n)
	require.Equal(t, 2, countPrefix(t, pool, "old"))
}

func TestPrunerWaitsForItsIndex(t *testing.T) {
	pool := freshStore(t)
	seed(t, pool, "old", 3, 48*time.Hour)

	n, err := newPruner(pool, discardLogger(), 24*time.Hour).prune(context.Background())
	require.NoError(t, err)
	require.Zero(t, n, "no prune before the created_at index is built")
	require.Equal(t, 3, countPrefix(t, pool, "old"))

	require.NoError(t, buildIndexes(context.Background(), pool, discardLogger()))
	n, err = newPruner(pool, discardLogger(), 24*time.Hour).prune(context.Background())
	require.NoError(t, err)
	require.EqualValues(t, 3, n)
}

func TestPrunerKeepsEverythingWithoutRetention(t *testing.T) {
	pool := freshStore(t)
	seed(t, pool, "old", 3, 48*time.Hour)

	n, err := newPruner(pool, discardLogger(), 0).prune(context.Background())
	require.NoError(t, err)

	require.Zero(t, n)
	require.Equal(t, 3, countPrefix(t, pool, "old"))
}

func TestCloseStopsTheBackgroundWork(t *testing.T) {
	pool, err := pgxpool.New(context.Background(), integrationDSN(t))
	require.NoError(t, err)
	_, err = pool.Exec(context.Background(), "DROP TABLE IF EXISTS "+metrics.TableName+", "+metrics.MigrationVersionTable)
	require.NoError(t, err)
	require.NoError(t, runMigrations(context.Background(), pool, discardLogger()))

	e := newExporter(pool, metrics.TableName, discardLogger())
	e.startBackground(time.Hour)

	done := make(chan struct{})
	go func() {
		e.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("Close did not stop the background work")
	}
}

func TestDedicatedConnKeepsThePoolHooksAndFreesItsSlot(t *testing.T) {
	ctx := context.Background()
	conf, err := pgxpool.ParseConfig(integrationDSN(t))
	require.NoError(t, err)
	conf.MaxConns = 1
	conf.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET application_name = 'hooked'")
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, conf)
	require.NoError(t, err)
	defer pool.Close()

	conn, err := dedicatedConn(ctx, pool)
	require.NoError(t, err)
	defer closeConn(conn, discardLogger())

	var name string
	require.NoError(t, conn.QueryRow(ctx, "SELECT current_setting('application_name')").Scan(&name))
	require.Equal(t, "hooked", name, "the dedicated connection skipped the pool's connect hooks")

	acquireCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	pooled, err := pool.Acquire(acquireCtx)
	require.NoError(t, err, "the dedicated connection still holds the pool's only slot")
	pooled.Release()
}
