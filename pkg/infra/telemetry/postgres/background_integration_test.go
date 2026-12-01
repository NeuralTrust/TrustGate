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

	appmetrics "github.com/NeuralTrust/TrustGate/pkg/app/metrics"
	telemetrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/telemetry"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics/events"
	"github.com/NeuralTrust/TrustGate/pkg/infra/netguard/netguardtest"
	infratelemetry "github.com/NeuralTrust/TrustGate/pkg/infra/telemetry"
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

	require.NoError(t, buildIndexes(ctx, pool, discardLogger()))

	for _, m := range concurrentMigrations(t) {
		require.False(t, recorded(t, pool, m.ID), "migration %s built without the lock", m.ID)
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

// seedOwned inserts n records created age ago for tenant and gateway, under prefix.
func seedOwned(t *testing.T, pool *pgxpool.Pool, prefix, tenant, gateway string, n int, age time.Duration) {
	t.Helper()
	for i := range n {
		_, err := pool.Exec(context.Background(), "INSERT INTO "+metrics.TableName+
			" (trace_id, gateway_id, tenant_id, occurred_on, schema_version, created_at) VALUES ($1, $2, $3, 1, 1, $4)",
			fmt.Sprintf("%s-%d", prefix, i), gateway, tenant, time.Now().Add(-age))
		require.NoError(t, err)
	}
}

func TestScopedPrunerLeavesOtherTenantsAndGatewaysUntouched(t *testing.T) {
	pool := freshStore(t)
	require.NoError(t, buildIndexes(context.Background(), pool, discardLogger()))
	old := 72 * time.Hour
	seedOwned(t, pool, "a-g1", "tenant-a", "gw-1", 3, old)
	seedOwned(t, pool, "a-g2", "tenant-a", "gw-2", 2, old)
	seedOwned(t, pool, "b-g1", "tenant-b", "gw-1", 4, old)
	seed(t, pool, "operator", 5, old)
	seedOwned(t, pool, "a-new", "tenant-a", "gw-1", 2, time.Hour)

	p := newPruner(pool, discardLogger(), 24*time.Hour)
	p.batch, p.pause = 2, 0
	p.scopes = func() []pruneScope { return []pruneScope{{tenantID: "tenant-a", gatewayID: "gw-1"}} }
	n, err := p.prune(context.Background())
	require.NoError(t, err)

	require.EqualValues(t, 3, n)
	require.Zero(t, countPrefix(t, pool, "a-g1"))
	require.Equal(t, 2, countPrefix(t, pool, "a-g2"), "another gateway of the same tenant")
	require.Equal(t, 4, countPrefix(t, pool, "b-g1"), "another tenant")
	require.Equal(t, 5, countPrefix(t, pool, "operator"), "records with no tenant")
	require.Equal(t, 2, countPrefix(t, pool, "a-new"), "records inside the retention")
}

func TestScopedPrunerWithoutOwnersDeletesNothing(t *testing.T) {
	pool := freshStore(t)
	require.NoError(t, buildIndexes(context.Background(), pool, discardLogger()))
	seedOwned(t, pool, "b", "tenant-b", "gw-1", 3, 72*time.Hour)

	p := newPruner(pool, discardLogger(), 24*time.Hour)
	p.scopes = func() []pruneScope { return nil }
	n, err := p.prune(context.Background())
	require.NoError(t, err)

	require.Zero(t, n)
	require.Equal(t, 3, countPrefix(t, pool, "b"))
}

// builtExporter builds an exporter through the template, on the integration
// database, and waits for the background index build the prune needs.
func builtExporter(t *testing.T, build func(*Template) (appmetrics.Exporter, error)) *Exporter {
	t.Helper()
	t.Setenv(defaultDSNEnv, integrationDSN(t))
	exp, err := build(NewTemplate(discardLogger(), nil))
	require.NoError(t, err)
	e, ok := exp.(*Exporter)
	require.True(t, ok)
	t.Cleanup(e.Close)
	require.Eventually(t, func() bool {
		_, valid := indexState(t, e.pool, pruneIndex)
		return valid
	}, 30*time.Second, 50*time.Millisecond, "the prune index was not built")
	return e
}

func tenantExporter(t *testing.T, owner telemetrydomain.ExporterOwner, settings map[string]interface{}) *Exporter {
	t.Helper()
	locator := infratelemetry.NewExporterLocator(infratelemetry.WithExporter(ExporterName, NewTemplate(discardLogger(), nil)))
	return builtExporter(t, func(*Template) (appmetrics.Exporter, error) {
		return locator.BuildTenant(telemetrydomain.ExporterConfig{Name: ExporterName, Settings: settings, Owner: owner})
	})
}

var ownerA = telemetrydomain.ExporterOwner{TenantID: "tenant-a", GatewayID: "gw-1"}

func TestTenantExporterOnTheSharedTableNeverDeletesTheOperatorsRecords(t *testing.T) {
	freshStore(t)
	e := tenantExporter(t, ownerA, map[string]interface{}{"retention": "24h"})
	old := 72 * time.Hour
	seedOwned(t, e.pool, "a", "tenant-a", "gw-1", 3, old)
	seedOwned(t, e.pool, "b", "tenant-b", "gw-1", 4, old)
	seed(t, e.pool, "operator", 5, old)

	if e.pruner != nil {
		_, err := e.pruner.prune(context.Background())
		require.NoError(t, err)
	}

	require.Equal(t, 3, countPrefix(t, e.pool, "a"), "older than the tenant's retention, inside the operator's")
	require.Equal(t, 4, countPrefix(t, e.pool, "b"), "another tenant")
	require.Equal(t, 5, countPrefix(t, e.pool, "operator"), "records with no tenant")
	require.Nil(t, e.pruner, "a tenant exporter does not prune the shared table")
}

func TestTenantExporterWithoutDSNUsesTheTelemetryConnectionBudget(t *testing.T) {
	freshStore(t)
	e := tenantExporter(t, ownerA, nil)

	require.LessOrEqual(t, e.pool.Config().MaxConns, telemetryMaxConns)
}

func TestStoredNoDSNTenantConfigWithShortRetentionStillBuilds(t *testing.T) {
	freshStore(t)
	settings := map[string]interface{}{"retention": "1m"}

	e := tenantExporter(t, ownerA, settings)

	require.Nil(t, e.pruner, "the retention is ignored on the shared table")
	require.NoError(t, e.Publish(context.Background(), &events.Event{TraceID: "stored-0", GatewayID: "gw-1", TenantID: "tenant-a"}))
	require.Equal(t, 1, countPrefix(t, e.pool, "stored"))
}

func TestTenantExporterOnItsOwnDatabasePrunesOnlyItsOwnRecords(t *testing.T) {
	netguardtest.Allow(t)
	freshStore(t)
	e := tenantExporter(t, ownerA, map[string]interface{}{"dsn": integrationDSN(t), "retention": "1h"})
	old := 72 * time.Hour
	seedOwned(t, e.pool, "a", "tenant-a", "gw-1", 3, old)
	seedOwned(t, e.pool, "a2", "tenant-a", "gw-2", 2, old)
	seedOwned(t, e.pool, "b", "tenant-b", "gw-1", 4, old)
	seed(t, e.pool, "operator", 5, old)
	seedOwned(t, e.pool, "live-a", "tenant-a", "gw-1", 1, 10*time.Minute)

	require.NotNil(t, e.pruner)
	n, err := e.pruner.prune(context.Background())
	require.NoError(t, err)

	require.EqualValues(t, 3, n)
	require.Zero(t, countPrefix(t, e.pool, "a"))
	require.Equal(t, 2, countPrefix(t, e.pool, "a2"), "another gateway of the same tenant")
	require.Equal(t, 4, countPrefix(t, e.pool, "b"), "another tenant")
	require.Equal(t, 5, countPrefix(t, e.pool, "operator"), "records with no tenant")
	require.Equal(t, 1, countPrefix(t, e.pool, "live-a"), "records inside the retention")
}

func TestTenantExporterWithoutAnOwnerPrunesNothing(t *testing.T) {
	netguardtest.Allow(t)
	freshStore(t)
	e := tenantExporter(t, telemetrydomain.ExporterOwner{}, map[string]interface{}{"dsn": integrationDSN(t), "retention": "1h"})
	seedOwned(t, e.pool, "b", "tenant-b", "gw-1", 4, 72*time.Hour)
	seed(t, e.pool, "operator", 5, 72*time.Hour)

	require.NotNil(t, e.pruner)
	n, err := e.pruner.prune(context.Background())
	require.NoError(t, err)

	require.Zero(t, n)
	require.Equal(t, 4, countPrefix(t, e.pool, "b"))
	require.Equal(t, 5, countPrefix(t, e.pool, "operator"))
}

func TestOperatorExporterPrunesRecordsBeyondItsOwnRetention(t *testing.T) {
	freshStore(t)
	e := builtExporter(t, func(tpl *Template) (appmetrics.Exporter, error) {
		return tpl.WithSettings(nil)
	})
	require.NotNil(t, e.pruner)
	seedOwned(t, e.pool, "expired-a", "tenant-a", "gw-1", 3, 100*24*time.Hour)
	seed(t, e.pool, "expired-operator", 2, 100*24*time.Hour)
	seedOwned(t, e.pool, "kept-a", "tenant-a", "gw-1", 4, 72*time.Hour)

	n, err := e.pruner.prune(context.Background())
	require.NoError(t, err)

	require.EqualValues(t, 5, n, "the default retention is 90 days")
	require.Equal(t, 4, countPrefix(t, e.pool, "kept-a"), "inside the operator's retention")
}

func TestOperatorExporterPrunesTheWholeTable(t *testing.T) {
	freshStore(t)
	e := builtExporter(t, func(tpl *Template) (appmetrics.Exporter, error) {
		return tpl.WithSettings(map[string]interface{}{"retention": "24h"})
	})
	require.NotNil(t, e.pruner)
	old := 72 * time.Hour
	seedOwned(t, e.pool, "a", "tenant-a", "gw-1", 3, old)
	seedOwned(t, e.pool, "b", "tenant-b", "gw-2", 4, old)
	seed(t, e.pool, "operator", 5, old)
	seedOwned(t, e.pool, "fresh", "tenant-a", "gw-1", 2, time.Hour)

	n, err := e.pruner.prune(context.Background())
	require.NoError(t, err)

	require.EqualValues(t, 12, n)
	require.Equal(t, 2, countPrefix(t, e.pool, "fresh"))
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
	e.startBackground(time.Hour, nil)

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
