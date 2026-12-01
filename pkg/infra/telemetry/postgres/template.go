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

	appmetrics "github.com/NeuralTrust/TrustGate/pkg/app/metrics"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	telemetrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/telemetry"
	"github.com/NeuralTrust/TrustGate/pkg/infra/database"
	infratelemetry "github.com/NeuralTrust/TrustGate/pkg/infra/telemetry"
	"github.com/jackc/pgx/v5/pgxpool"
)

var _ infratelemetry.ExporterTemplate = (*Template)(nil)

// buildTimeout bounds pool creation plus first-build migrations so an
// unreachable sensible DB cannot block the pipeline's ExporterCache indefinitely.
const buildTimeout = 30 * time.Second

// Telemetry sinks share the service DatabaseConfig for host/auth but must not
// inherit the app pool's connection budget — that would double pressure on
// Postgres. Keep the sink pool small.
const (
	telemetryMaxConns = int32(2)
	telemetryMinConns = int32(0)
)

// Template builds postgres.Exporter instances and runs the sensible-store
// migrations the first time the exporter is built.
type Template struct {
	logger *slog.Logger
	dbCfg  *config.DatabaseConfig
}

// NewTemplate returns a postgres ExporterTemplate bound to the given logger
// and the service's DatabaseConfig (used when settings name neither dsn nor
// dsn_env).
func NewTemplate(logger *slog.Logger, dbCfg *config.DatabaseConfig) *Template {
	return &Template{logger: logger, dbCfg: dbCfg}
}

func (t *Template) Name() string {
	return ExporterName
}

// ValidateConfig performs structural validation only; it never opens a
// connection or resolves the DSN env var.
func (t *Template) ValidateConfig(settings map[string]interface{}) error {
	s, err := parseSettings(settings)
	if err != nil {
		return err
	}
	return s.validate()
}

// WithSettings validates the settings, opens a dedicated pool, and applies the
// schema migrations (advisory-locked) before returning the exporter.
//
// Connection precedence: literal dsn > dsn_env > SENSIBLE_PG_DSN > service DatabaseConfig.
func (t *Template) WithSettings(settings map[string]interface{}) (appmetrics.Exporter, error) {
	return t.withSettings(settings, false, telemetrydomain.ExporterOwner{})
}

func (t *Template) withSettings(settings map[string]interface{}, tenant bool, owner telemetrydomain.ExporterOwner) (appmetrics.Exporter, error) {
	s, err := parseSettings(settings)
	if err != nil {
		return nil, err
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	if tenant {
		if err := s.validateTenant(); err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), buildTimeout)
	defer cancel()

	pool, err := t.openPool(ctx, s, tenant)
	if err != nil {
		return nil, err
	}
	if err := runMigrations(ctx, pool, t.logger); err != nil {
		pool.Close()
		return nil, err
	}
	retention, err := s.retention(s.tenantChosen(tenant))
	if err != nil {
		pool.Close()
		return nil, err
	}
	e := newExporter(pool, s.Table, t.logger)
	var scope *pruneScope
	if tenant {
		scope = &pruneScope{tenantID: owner.TenantID, gatewayID: owner.GatewayID}
		if !s.tenantChosen(tenant) && retention > 0 {
			// The shared table also holds the operator's copy of each record, which a
			// tenant's retention must not shorten.
			t.logger.Info("postgres: tenant retention is not applied to the shared table",
				slog.String("retention", s.Retention))
			retention = 0
		}
	}
	e.startBackground(retention, scope)
	return e, nil
}

func (t *Template) openPool(ctx context.Context, s Settings, tenant bool) (*pgxpool.Pool, error) {
	dsn, err := s.resolveDSN()
	if err == nil {
		// Only a DSN the tenant wrote is a tenant-chosen destination. A tenant
		// exporter with no dsn of its own resolves to the operator's
		// SENSIBLE_PG_DSN (existing behaviour) and stays on the operator path.
		if s.tenantChosen(tenant) {
			return openGuardedPool(ctx, dsn)
		}
		conf, err := operatorPoolConfig(dsn, tenant)
		if err != nil {
			return nil, fmt.Errorf("postgres: open pool: %w", err)
		}
		pool, err := pgxpool.NewWithConfig(ctx, conf)
		if err != nil {
			return nil, fmt.Errorf("postgres: open pool: %w", err)
		}
		return pool, nil
	}
	if s.hasDSNSource() {
		return nil, err
	}
	conf, err := t.fallbackPoolConfig(ctx)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, conf)
	if err != nil {
		return nil, fmt.Errorf("postgres: open pool from service database settings: %w", err)
	}
	return pool, nil
}

// operatorPoolConfig parses an operator DSN. A tenant exporter that reaches
// the operator's database, with no dsn of its own, gets the telemetry
// connection budget, as it does on the service database fallback.
func operatorPoolConfig(dsn string, tenant bool) (*pgxpool.Config, error) {
	conf, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	if tenant && conf.MaxConns > telemetryMaxConns {
		conf.MaxConns = telemetryMaxConns
	}
	return conf, nil
}

// fallbackPoolConfig builds a pool config from the service DatabaseConfig,
// capped to the telemetry sink's connection budget. Exported only for tests
// via the package-private method.
func (t *Template) fallbackPoolConfig(ctx context.Context) (*pgxpool.Config, error) {
	if t.dbCfg == nil {
		return nil, fmt.Errorf("postgres: no dsn/dsn_env configured and no service DatabaseConfig available")
	}
	conf, err := database.NewPoolConfig(ctx, t.dbCfg)
	if err != nil {
		return nil, fmt.Errorf("postgres: build pool config from service database settings: %w", err)
	}
	conf.MaxConns = telemetryMaxConns
	conf.MinConns = telemetryMinConns
	return conf, nil
}
