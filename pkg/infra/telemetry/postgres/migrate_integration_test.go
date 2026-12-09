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
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics/events"
	"github.com/NeuralTrust/TrustGate/pkg/metrics"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// integrationDSN returns the DSN for the sensible-store test database, or skips
// the test when it is not configured so unit CI stays offline.
func integrationDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("SENSIBLE_PG_TEST_DSN")
	if dsn == "" {
		t.Skip("SENSIBLE_PG_TEST_DSN not set; skipping postgres integration test")
	}
	return dsn
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestRunMigrationsIsIdempotent(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, integrationDSN(t))
	require.NoError(t, err)
	defer pool.Close()

	require.NoError(t, runMigrations(ctx, pool, discardLogger()))
	require.NoError(t, runMigrations(ctx, pool, discardLogger()))

	var count, concurrent int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM "+metrics.MigrationVersionTable).Scan(&count))
	for _, m := range metrics.Migrations() {
		if m.Concurrent {
			concurrent++
		}
	}
	require.Equal(t, len(metrics.Migrations())-concurrent, count, "concurrent migrations are left to the background build")
}

func TestRunMigrationsRenamesLegacyVersionTable(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, integrationDSN(t))
	require.NoError(t, err)
	defer pool.Close()

	_, err = pool.Exec(ctx, "DROP TABLE IF EXISTS "+metrics.MigrationVersionTable+", "+legacyVersionTableName)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DROP TABLE IF EXISTS "+legacyVersionTableName)
	})

	_, err = pool.Exec(ctx, "CREATE TABLE "+legacyVersionTableName+` (
    id         TEXT        PRIMARY KEY,
    name       TEXT        NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);`)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "INSERT INTO "+legacyVersionTableName+" (id, name) VALUES ('0001', 'create_trustgate_data')")
	require.NoError(t, err)

	require.NoError(t, runMigrations(ctx, pool, discardLogger()))

	var legacy *string
	require.NoError(t, pool.QueryRow(ctx, "SELECT to_regclass('"+legacyVersionTableName+"')::text").Scan(&legacy))
	require.Nil(t, legacy)

	var count, concurrent int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM "+metrics.MigrationVersionTable).Scan(&count))
	for _, m := range metrics.Migrations() {
		if m.Concurrent {
			concurrent++
		}
	}
	require.Equal(t, len(metrics.Migrations())-concurrent, count, "concurrent migrations are left to the background build")
}

func TestExporterInsertsSensibleRowIdempotently(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, integrationDSN(t))
	require.NoError(t, err)
	require.NoError(t, runMigrations(ctx, pool, discardLogger()))

	e := newExporter(pool, metrics.TableName, discardLogger())
	defer e.Close()

	resp := "hello-resp"
	trace := "trace-" + time.Now().Format("150405.000000000")
	evt := &events.Event{
		TraceID:    trace,
		GatewayID:  "g",
		TenantID:   "tm",
		OccurredOn: time.Now().UnixMilli(),
		Request:    events.Request{Body: "hello-req"},
		Response:   events.Response{Body: &resp},

		ClientTraceID: "4bf92f3577b34da6a3ce929d0e0e4736",
		MCPSessionID:  "mcp-sess-1",
	}

	require.NoError(t, e.Publish(ctx, evt))
	require.NoError(t, e.Publish(ctx, evt))

	var reqBody string
	var respBody *string
	var schemaVer int
	var clientTraceID, mcpSessionID *string
	require.NoError(t, pool.QueryRow(ctx,
		"SELECT request_body, response_body, schema_version, client_trace_id, mcp_session_id FROM "+metrics.TableName+" WHERE trace_id=$1", trace,
	).Scan(&reqBody, &respBody, &schemaVer, &clientTraceID, &mcpSessionID))
	require.Equal(t, "hello-req", reqBody)
	require.NotNil(t, respBody)
	require.Equal(t, "hello-resp", *respBody)
	require.Equal(t, metrics.SchemaVersion, schemaVer)
	require.NotNil(t, clientTraceID)
	require.Equal(t, "4bf92f3577b34da6a3ce929d0e0e4736", *clientTraceID)
	require.NotNil(t, mcpSessionID)
	require.Equal(t, "mcp-sess-1", *mcpSessionID)

	_, err = pool.Exec(ctx, "DELETE FROM "+metrics.TableName+" WHERE trace_id=$1", trace)
	require.NoError(t, err)
}

// The pipeline hands a raw exporter the sensible view of the event, so the
// request metadata has to survive that view to reach its columns.
func TestExporterStoresTheRequestMetadataOfTheSensibleView(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, integrationDSN(t))
	require.NoError(t, err)
	require.NoError(t, runMigrations(ctx, pool, discardLogger()))

	e := newExporter(pool, metrics.TableName, discardLogger())
	defer e.Close()

	trace := "meta-" + time.Now().Format("150405.000000000")
	full := events.Event{
		TraceID:         trace,
		GatewayID:       "279dc1eb-3141-41a4-8cb1-2f352cdf3e0b",
		TenantID:        "tm",
		OccurredOn:      time.Now().UnixMilli(),
		GatewayMCPHost:  "default-70293662.mcp.dev.neuraltrust.ai",
		Consumer:        events.Consumer{ID: "570e570e-5701-4570-8570-e570e570e570", Name: "MCP Store"},
		PrincipalMethod: "api_key",
		AuthKind:        "personal",
		IP:              "10.0.0.1",
		Request:         events.Request{Body: "{}", Path: "/store/mcp", Method: "POST"},
		Response:        events.Response{StatusCode: 403},
	}
	view := full.SensibleView()
	require.NoError(t, e.Publish(ctx, &view))

	var host, path, consumerID, consumerName, method, keyKind string
	var status int
	require.NoError(t, pool.QueryRow(ctx,
		"SELECT gateway_mcp_host, url_path, consumer_id, consumer_name, principal_method, key_kind, http_status FROM "+
			metrics.TableName+" WHERE trace_id=$1", trace,
	).Scan(&host, &path, &consumerID, &consumerName, &method, &keyKind, &status))
	require.Equal(t, "default-70293662.mcp.dev.neuraltrust.ai", host)
	require.Equal(t, "/store/mcp", path)
	require.Equal(t, "570e570e-5701-4570-8570-e570e570e570", consumerID)
	require.Equal(t, "MCP Store", consumerName)
	require.Equal(t, "api_key", method)
	require.Equal(t, "personal", keyKind)
	require.Equal(t, 403, status)

	bare := "bare-" + trace
	require.NoError(t, e.Publish(ctx, &events.Event{TraceID: bare, GatewayID: "g", Request: events.Request{Body: "b"}}))
	require.NoError(t, pool.QueryRow(ctx,
		"SELECT gateway_mcp_host, url_path, consumer_id, consumer_name, principal_method, key_kind, http_status FROM "+
			metrics.TableName+" WHERE trace_id=$1", bare,
	).Scan(&host, &path, &consumerID, &consumerName, &method, &keyKind, &status))
	require.Equal(t, []string{"", "", "", "", "", ""}, []string{host, path, consumerID, consumerName, method, keyKind})
	require.Zero(t, status)

	_, err = pool.Exec(ctx, "DELETE FROM "+metrics.TableName+" WHERE trace_id = ANY($1)", []string{trace, bare})
	require.NoError(t, err)
}

func TestExporterStoresTheMetaToolMarkOfTheSensibleView(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, integrationDSN(t))
	require.NoError(t, err)
	require.NoError(t, runMigrations(ctx, pool, discardLogger()))

	e := newExporter(pool, metrics.TableName, discardLogger())
	defer e.Close()

	stamp := time.Now().Format("150405.000000000")
	meta, catalog := "metatool-"+stamp, "catalog-"+stamp
	for trace, mcp := range map[string]*events.MCP{
		meta:    {Method: "tools/call", Tool: "trustgate_search", MetaTool: true},
		catalog: {Method: "tools/call", Tool: "microsoft_learn_microsoft_docs_search"},
	} {
		view := events.Event{TraceID: trace, GatewayID: "g", MCP: mcp, Request: events.Request{Body: "{}"}}.SensibleView()
		require.NoError(t, e.Publish(ctx, &view))
	}

	for trace, want := range map[string]bool{meta: true, catalog: false} {
		var got bool
		require.NoError(t, pool.QueryRow(ctx,
			"SELECT mcp_meta_tool FROM "+metrics.TableName+" WHERE trace_id=$1", trace,
		).Scan(&got))
		require.Equal(t, want, got, trace)
	}

	_, err = pool.Exec(ctx, "DELETE FROM "+metrics.TableName+" WHERE trace_id = ANY($1)", []string{meta, catalog})
	require.NoError(t, err)
}

func TestRunMigrationsUpgradesAnExistingTableAndOldRowsReadNull(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, integrationDSN(t))
	require.NoError(t, err)
	defer pool.Close()

	_, err = pool.Exec(ctx, "DROP TABLE IF EXISTS "+metrics.TableName+", "+metrics.MigrationVersionTable)
	require.NoError(t, err)
	first := metrics.Migrations()[0]
	_, err = pool.Exec(ctx, first.UpSQL)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, metrics.MigrationVersionTableDDL)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "INSERT INTO "+metrics.MigrationVersionTable+" (id, name) VALUES ($1, $2)", first.ID, first.Name)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "INSERT INTO "+metrics.TableName+
		" (trace_id, gateway_id, occurred_on, schema_version, request_body) VALUES ('old-row', 'g', 1, 2, 'b')")
	require.NoError(t, err)

	require.NoError(t, runMigrations(ctx, pool, discardLogger()))

	var clientTraceID, mcpSessionID *string
	require.NoError(t, pool.QueryRow(ctx,
		"SELECT client_trace_id, mcp_session_id FROM "+metrics.TableName+" WHERE trace_id='old-row'",
	).Scan(&clientTraceID, &mcpSessionID))
	require.Nil(t, clientTraceID)
	require.Nil(t, mcpSessionID)

	var host, path, consumerID, consumerName, method, keyKind string
	var status int
	require.NoError(t, pool.QueryRow(ctx,
		"SELECT gateway_mcp_host, url_path, consumer_id, consumer_name, principal_method, key_kind, http_status FROM "+
			metrics.TableName+" WHERE trace_id='old-row'",
	).Scan(&host, &path, &consumerID, &consumerName, &method, &keyKind, &status))
	require.Equal(t, []string{"", "", "", "", "", ""}, []string{host, path, consumerID, consumerName, method, keyKind})
	require.Zero(t, status, "a row written before the status column reads 0, unknown")

	_, err = pool.Exec(ctx, "DELETE FROM "+metrics.TableName+" WHERE trace_id='old-row'")
	require.NoError(t, err)
}
