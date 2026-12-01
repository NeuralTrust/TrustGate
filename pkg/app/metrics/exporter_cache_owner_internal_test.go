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

package metrics

import (
	"testing"

	telemetrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/telemetry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// postgresConfig is a postgres exporter config on a database the tenant chose.
func postgresConfig(retention string) telemetrydomain.ExporterConfig {
	return telemetrydomain.ExporterConfig{
		Name:     telemetrydomain.ExporterTypePostgres,
		Settings: map[string]interface{}{"dsn": "postgres://tenant.example.com/db", "retention": retention},
	}
}

// sharedPostgresConfig is one with no dsn, which writes to the operator's table.
func sharedPostgresConfig(retention string) telemetrydomain.ExporterConfig {
	return telemetrydomain.ExporterConfig{
		Name:     telemetrydomain.ExporterTypePostgres,
		Settings: map[string]interface{}{"retention": retention},
	}
}

func isClosed(e Exporter) bool {
	f := e.(*fakeExporter)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func newOwnerPipeline() (*Pipeline, *fakeFactory) {
	factory := &fakeFactory{}
	return NewPipeline(nil, NewExporterCache(factory, internalTestLogger()), nil, internalTestLogger()), factory
}

func resolveOne(t *testing.T, p *Pipeline, gatewayID, tenantID string, cfg telemetrydomain.ExporterConfig) Exporter {
	t.Helper()
	targets := p.resolveTargets(gatewayID, tenantID, []telemetrydomain.ExporterConfig{cfg})
	require.Len(t, targets, 1)
	return targets[0]
}

func TestExporterCache_IdenticalOwnDSNPostgresConfigsOfTwoGatewaysAreSeparateExporters(t *testing.T) {
	t.Parallel()
	p, factory := newOwnerPipeline()

	first := resolveOne(t, p, "gw-1", "tenant-a", postgresConfig("24h"))
	second := resolveOne(t, p, "gw-2", "tenant-a", postgresConfig("24h"))
	otherTenant := resolveOne(t, p, "gw-3", "tenant-b", postgresConfig("24h"))

	assert.NotSame(t, first, second, "two gateways of one tenant")
	assert.NotSame(t, first, otherTenant, "two tenants")
	assert.Same(t, first, resolveOne(t, p, "gw-1", "tenant-a", postgresConfig("24h")), "one gateway keeps its exporter")
	owners := map[telemetrydomain.ExporterOwner]bool{}
	for _, cfg := range factory.builtConfigs() {
		owners[cfg.Owner] = true
	}
	assert.Equal(t, map[telemetrydomain.ExporterOwner]bool{
		{TenantID: "tenant-a", GatewayID: "gw-1"}: true,
		{TenantID: "tenant-a", GatewayID: "gw-2"}: true,
		{TenantID: "tenant-b", GatewayID: "gw-3"}: true,
	}, owners, "each exporter is built for its own tenant and gateway")
}

func TestExporterCache_IdenticalNoDSNPostgresConfigsShareOneExporter(t *testing.T) {
	t.Parallel()
	p, factory := newOwnerPipeline()

	first := resolveOne(t, p, "gw-1", "tenant-a", sharedPostgresConfig("24h"))
	second := resolveOne(t, p, "gw-2", "tenant-a", sharedPostgresConfig("24h"))
	otherTenant := resolveOne(t, p, "gw-3", "tenant-b", sharedPostgresConfig("24h"))

	assert.Same(t, first, second, "two gateways of one tenant")
	assert.Same(t, first, otherTenant, "two tenants")
	assert.Equal(t, 1, factory.buildCount())
}

func TestExporterCache_NoDSNExporterOutlivesOneOfItsGatewaysMovingOff(t *testing.T) {
	t.Parallel()
	p, _ := newOwnerPipeline()
	shared := resolveOne(t, p, "gw-1", "tenant-a", sharedPostgresConfig("24h"))
	assert.Same(t, shared, resolveOne(t, p, "gw-2", "tenant-a", sharedPostgresConfig("24h")))

	resolveOne(t, p, "gw-1", "tenant-a", sharedPostgresConfig("48h"))

	assert.False(t, isClosed(shared), "gw-2 still uses it")
}

func TestExporterCache_DSNKeyCasingDoesNotHideAnOwnDSN(t *testing.T) {
	t.Parallel()
	p, _ := newOwnerPipeline()
	cfg := telemetrydomain.ExporterConfig{
		Name:     telemetrydomain.ExporterTypePostgres,
		Settings: map[string]interface{}{"DSN": "postgres://tenant.example.com/db"},
	}

	assert.NotSame(t, resolveOne(t, p, "gw-1", "tenant-a", cfg), resolveOne(t, p, "gw-2", "tenant-a", cfg))
}

func TestExporterCache_OtherTenantExportersStillShareAcrossGateways(t *testing.T) {
	t.Parallel()
	p, _ := newOwnerPipeline()
	cfg := telemetrydomain.ExporterConfig{Name: "otlp", Settings: map[string]interface{}{"endpoint": "collector:4317"}}

	assert.Same(t, resolveOne(t, p, "gw-1", "tenant-a", cfg), resolveOne(t, p, "gw-2", "tenant-a", cfg))
}

func TestExporterCache_ChangedPostgresConfigClosesOnlyThatGatewaysExporter(t *testing.T) {
	t.Parallel()
	p, _ := newOwnerPipeline()
	old := resolveOne(t, p, "gw-1", "tenant-a", postgresConfig("24h"))
	other := resolveOne(t, p, "gw-2", "tenant-a", postgresConfig("24h"))

	updated := resolveOne(t, p, "gw-1", "tenant-a", postgresConfig("720h"))

	assert.NotSame(t, old, updated)
	assert.True(t, isClosed(old), "the exporter the gateway moved off no longer runs")
	assert.False(t, isClosed(other), "another gateway's exporter is untouched")
	assert.False(t, isClosed(updated))
}

func TestExporterCache_RemovedPostgresConfigClosesItsExporter(t *testing.T) {
	t.Parallel()
	p, _ := newOwnerPipeline()
	old := resolveOne(t, p, "gw-1", "tenant-a", postgresConfig("24h"))
	other := resolveOne(t, p, "gw-2", "tenant-a", postgresConfig("24h"))

	assert.Empty(t, p.resolveTargets("gw-1", "tenant-a", nil))

	assert.True(t, isClosed(old))
	assert.False(t, isClosed(other))
}
