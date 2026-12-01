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
	"strings"
	"sync"
	"sync/atomic"
	"time"

	appmetrics "github.com/NeuralTrust/TrustGate/pkg/app/metrics"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics/events"
	infratelemetry "github.com/NeuralTrust/TrustGate/pkg/infra/telemetry"
	"github.com/NeuralTrust/TrustGate/pkg/metrics"
	"github.com/jackc/pgx/v5/pgxpool"
)

var _ appmetrics.Exporter = (*Exporter)(nil)

var errExporterClosed = errors.New("postgres: exporter is closed")

// writeTimeout bounds a single insert so a slow or hung sensible DB cannot stall
// the metrics worker goroutine that drives Publish.
const writeTimeout = 10 * time.Second

// Exporter persists the sensible view of an event (request and response bodies
// only) into the owner-controlled Postgres store. It is sensible-only and can
// never be reused as a metadata sink.
type Exporter struct {
	pool      *pgxpool.Pool
	insertSQL string
	logger    *slog.Logger
	closed    atomic.Bool

	// stop ends the background index build and prune; Close waits on
	// background until both are done before it closes the pool.
	stop       context.CancelFunc
	background sync.WaitGroup

	// pruner is the background prune, nil when retention keeps everything.
	pruner *pruner
}

func newExporter(pool *pgxpool.Pool, logger *slog.Logger) *Exporter {
	if logger == nil {
		logger = slog.Default()
	}
	return &Exporter{
		pool:      pool,
		insertSQL: buildInsertSQL(),
		logger:    logger,
	}
}

func (e *Exporter) Name() string {
	return ExporterName
}

// DataClass fixes this exporter to the sensible class; the pipeline uses it to
// route only the sensible view here (ENG-1021).
func (e *Exporter) DataClass() metrics.DataClass {
	return metrics.Raw
}

// Publish writes the sensible projection of the event as one row. The write is
// idempotent on trace_id so a retried event does not duplicate a row.
func (e *Exporter) Publish(ctx context.Context, evt *events.Event) error {
	if evt == nil {
		return nil
	}
	if e.closed.Load() {
		return errExporterClosed
	}
	raw := evt.SensibleView()
	rec := toRecord(raw)
	ctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	if _, err := e.pool.Exec(ctx, e.insertSQL,
		rec.TraceID,
		rec.GatewayID,
		rec.TenantID,
		rec.OccurredOn,
		rec.SchemaVersion,
		rec.RequestBody,
		rec.ResponseBody,
		rec.ClientTraceID,
		rec.MCPSessionID,
	); err != nil {
		return fmt.Errorf("postgres: insert sensible record: %w", err)
	}
	infratelemetry.LogPublish(e.logger, ExporterName, metrics.Raw, &raw)
	return nil
}

// startBackground builds the pending concurrent indexes and, when retention
// is set, prunes the expired records, until Close. Neither is on the path that
// builds the exporter. A non-nil scope limits the prune to the records of
// that tenant and gateway, as a tenant exporter must.
func (e *Exporter) startBackground(retention time.Duration, scope *pruneScope) {
	ctx, stop := context.WithCancel(context.Background())
	e.stop = stop
	e.background.Add(1)
	go func() {
		defer e.background.Done()
		if err := buildIndexes(ctx, e.pool, e.logger); err != nil && ctx.Err() == nil {
			e.logger.Warn("postgres: concurrent indexes not built; retried on next start", slog.String("error", err.Error()))
		}
	}()
	if retention <= 0 {
		return
	}
	p := newPruner(e.pool, e.logger, retention)
	if scope != nil {
		p.scopes = func() []pruneScope { return scopeOf(*scope) }
	}
	e.pruner = p
	e.background.Add(1)
	go func() {
		defer e.background.Done()
		p.run(ctx)
	}()
}

// Close stops the background work and releases the connection pool exactly
// once; further Publish calls fail fast rather than touching a closed pool.
func (e *Exporter) Close() {
	if e.pool == nil || !e.closed.CompareAndSwap(false, true) {
		return
	}
	if e.stop != nil {
		e.stop()
	}
	e.background.Wait()
	e.pool.Close()
}

func toRecord(view events.Event) metrics.SensibleRecord {
	rec := metrics.SensibleRecord{
		TraceID:       view.TraceID,
		GatewayID:     view.GatewayID,
		OccurredOn:    view.OccurredOn,
		SchemaVersion: metrics.SchemaVersion,
		RequestBody:   view.Request.Body,
		ResponseBody:  view.Response.Body,
	}
	if team := strings.TrimSpace(view.TenantID); team != "" {
		rec.TenantID = &team
	}
	if view.ClientTraceID != "" {
		rec.ClientTraceID = &view.ClientTraceID
	}
	if view.MCPSessionID != "" {
		rec.MCPSessionID = &view.MCPSessionID
	}
	return rec
}

// buildInsertSQL always targets the module-owned table: no value from the
// settings, which a tenant writes, ever becomes part of the statement.
func buildInsertSQL() string {
	cols := metrics.InsertColumns()
	placeholders := make([]string, len(cols))
	for i := range cols {
		placeholders[i] = fmt.Sprintf("$%d", i+1)
	}
	return fmt.Sprintf(
		"INSERT INTO %s (%s) VALUES (%s) ON CONFLICT (%s) DO NOTHING",
		metrics.TableName,
		strings.Join(cols, ", "),
		strings.Join(placeholders, ", "),
		metrics.ColumnTraceID,
	)
}
