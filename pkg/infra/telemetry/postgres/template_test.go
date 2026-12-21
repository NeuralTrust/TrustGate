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
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestFallbackPoolConfig_UsesServiceDatabaseConfig(t *testing.T) {
	t.Setenv("AWS_REGION", "us-east-1")

	dbCfg := &config.DatabaseConfig{
		Login:    "default",
		Host:     "db.example.com",
		Port:     5432,
		User:     "agentgateway",
		Password: "s3cret",
		Name:     "agentgateway",
		SSLMode:  "require",
		MaxConns: 20,
		MinConns: 5,
	}
	tpl := NewTemplate(testLogger(), dbCfg)

	conf, err := tpl.fallbackPoolConfig(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "db.example.com", conf.ConnConfig.Host)
	assert.Equal(t, "agentgateway", conf.ConnConfig.User)
	assert.Equal(t, "agentgateway", conf.ConnConfig.Database)
	assert.Equal(t, "s3cret", conf.ConnConfig.Password)
	// Telemetry sink must not inherit the app pool budget.
	assert.Equal(t, telemetryMaxConns, conf.MaxConns)
	assert.Equal(t, telemetryMinConns, conf.MinConns)
}

func TestFallbackPoolConfig_RunsAsSessionRole(t *testing.T) {
	dbCfg := &config.DatabaseConfig{
		Login:   "default",
		Role:    "agentgateway",
		Host:    "db.example.com",
		Port:    5432,
		User:    "agentgateway_login",
		Name:    "agentgateway",
		SSLMode: "require",
	}
	conf, err := NewTemplate(testLogger(), dbCfg).fallbackPoolConfig(context.Background())
	require.NoError(t, err)
	// The fallback sink writes to the service's own database as the same login,
	// so its tables must belong to POSTGRES_ROLE like the main pool's.
	assert.Equal(t, "agentgateway", conf.ConnConfig.RuntimeParams["role"])
}

func TestFallbackPoolConfig_IAMAuthStrategy(t *testing.T) {
	t.Setenv("AWS_REGION", "eu-west-1")

	dbCfg := &config.DatabaseConfig{
		Login:    "aws",
		Host:     "db.example.com",
		Port:     5432,
		User:     "agentgateway_iam",
		Password: "",
		Name:     "agentgateway",
		SSLMode:  "require",
	}
	tpl := NewTemplate(testLogger(), dbCfg)

	conf, err := tpl.fallbackPoolConfig(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "agentgateway", conf.ConnConfig.Database)
	assert.Empty(t, conf.ConnConfig.Password)
	assert.NotNil(t, conf.BeforeConnect)
}

func TestFallbackPoolConfig_RequiresDatabaseConfig(t *testing.T) {
	tpl := NewTemplate(testLogger(), nil)
	_, err := tpl.fallbackPoolConfig(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "DatabaseConfig")
}

func TestValidateConfig_AllowsEmptySettings(t *testing.T) {
	tpl := NewTemplate(testLogger(), &config.DatabaseConfig{Host: "localhost"})
	require.NoError(t, tpl.ValidateConfig(nil))
	require.NoError(t, tpl.ValidateConfig(map[string]interface{}{}))
}

func TestOperatorPoolConfig_CapsATenantExporterAtTheTelemetryBudget(t *testing.T) {
	t.Parallel()
	const dsn = "postgres://operator@db.example.com:5432/app?pool_max_conns=10"

	tenant, err := operatorPoolConfig(dsn, true)
	require.NoError(t, err)
	assert.EqualValues(t, telemetryMaxConns, tenant.MaxConns)

	unset, err := operatorPoolConfig("postgres://operator@db.example.com:5432/app", true)
	require.NoError(t, err)
	assert.LessOrEqual(t, unset.MaxConns, telemetryMaxConns, "the default pool size is capped too")

	operator, err := operatorPoolConfig(dsn, false)
	require.NoError(t, err)
	assert.EqualValues(t, 10, operator.MaxConns, "an operator exporter keeps the pool it configured")

	warm, err := operatorPoolConfig(dsn+"&pool_min_conns=5", true)
	require.NoError(t, err)
	assert.EqualValues(t, telemetryMinConns, warm.MinConns, "a tenant pool keeps no idle connections above its budget")
}

func TestOpenPool_CapsATenantExporterOnTheOperatorDatabase(t *testing.T) {
	t.Setenv(defaultDSNEnv, "postgres://operator@db.example.com:5432/app?pool_max_conns=10&pool_min_conns=5")
	tpl := NewTemplate(testLogger(), nil)

	tenant, err := tpl.openPool(context.Background(), Settings{}, true)
	require.NoError(t, err)
	t.Cleanup(tenant.Close)
	assert.EqualValues(t, telemetryMaxConns, tenant.Config().MaxConns)
	assert.EqualValues(t, telemetryMinConns, tenant.Config().MinConns)

	t.Setenv(defaultDSNEnv, "postgres://operator@db.example.com:5432/app?pool_max_conns=10")
	operator, err := tpl.openPool(context.Background(), Settings{}, false)
	require.NoError(t, err)
	t.Cleanup(operator.Close)
	assert.EqualValues(t, 10, operator.Config().MaxConns)
}

// A table other than the module-owned one is refused while the exporter is
// built, before a connection is opened or any SQL runs. With no dsn and no
// service database, a build that got past the check would fail differently.
func TestBuildRefusesATableOtherThanTheOwnedOne(t *testing.T) {
	t.Setenv(defaultDSNEnv, "")
	tpl := NewTemplate(testLogger(), nil)

	for _, table := range []string{
		"trustgate_data; DROP TABLE x",
		"other_table",
		`"trustgate_data"`,
		"public.trustgate_data",
		"TRUSTGATE_DATA",
	} {
		settings := map[string]interface{}{"table": table}
		t.Run(table, func(t *testing.T) {
			_, err := tpl.WithSettings(settings)
			require.ErrorContains(t, err, "is not the owned sensible table")

			_, err = tpl.WithTenantSettings(settings)
			require.ErrorContains(t, err, "is not the owned sensible table")
		})
	}
}
