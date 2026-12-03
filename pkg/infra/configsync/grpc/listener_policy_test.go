// Copyright 2026 NeuralTrust
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package grpc

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/domain/configsyncrevocation"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestListenerDecisionsAndMetricDimensions(t *testing.T) {
	t.Parallel()
	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { require.NoError(t, meter.Shutdown(context.Background())) })
	counter, err := meter.Meter("configsync").Int64Counter(listenerAdmissionsMetric)
	require.NoError(t, err)
	const gateway = "87002660-ee3f-4dc9-9b99-93c0a55d4d7f"
	type labels struct{ listener, class, decision, group string }
	want := map[labels]int64{}
	for _, tc := range []struct {
		id    configsyncrevocation.Identity
		class string
	}{
		{configsyncrevocation.Identity{}, "shared"},
		{configsyncrevocation.Identity{Signed: true, Scope: gateway, JTI: "unique-id"}, "legacy_scoped_jwt"},
		{configsyncrevocation.Identity{Signed: true, Scope: "team"}, "legacy_scoped_jwt"},
		{configsyncrevocation.Identity{Signed: true, InstanceScoped: true, Scope: gateway, Product: "trustgate"}, "scoped_jwt"},
		{configsyncrevocation.Identity{Signed: true, InstanceScoped: true, Scope: gateway}, "unbound_product_jwt"},
		{configsyncrevocation.Identity{Signed: true, InstanceScoped: true, Scope: gateway, Product: "trustguard"}, "other_product_jwt"},
		{configsyncrevocation.Identity{Signed: true, InstanceScoped: true, Scope: gateway, Product: "TrustGate"}, "other_product_jwt"},
		{configsyncrevocation.Identity{Signed: true, InstanceScoped: true, Scope: "00000000-0000-0000-0000-000000000000"}, "unscoped_jwt"},
		{configsyncrevocation.Identity{Signed: true, InstanceScoped: true, Scope: strings.ToUpper(gateway)}, "unscoped_jwt"},
		{configsyncrevocation.Identity{Signed: true, InstanceScoped: true, Scope: "team"}, "unscoped_jwt"},
		{configsyncrevocation.Identity{Signed: true, Scope: " Global "}, "unscoped_jwt"},
		{configsyncrevocation.Identity{Signed: true, Scope: "*"}, "unscoped_jwt"},
		{configsyncrevocation.Identity{Signed: true}, "unscoped_jwt"},
	} {
		for _, mode := range []string{"", config.ConfigSyncPublicObserve, config.ConfigSyncPublicEnforce} {
			p := listenerPolicy{mode: mode, counter: counter}
			decision, code := "allow", codes.OK
			if mode != "" && tc.class != "scoped_jwt" {
				decision = "would_deny"
				if mode == config.ConfigSyncPublicEnforce {
					decision, code = "deny", codes.PermissionDenied
				}
			}
			for _, group := range []string{"sync", "other"} {
				require.Equal(t, code, status.Code(p.admit(t.Context(), tc.id, group == "sync")), "mode=%s class=%s", mode, tc.class)
				listener := "public"
				if mode == "" {
					listener = "private"
				}
				want[labels{listener, tc.class, decision, group}]++
			}
		}
	}
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(t.Context(), &rm))
	require.Len(t, rm.ScopeMetrics, 1)
	require.Len(t, rm.ScopeMetrics[0].Metrics, 1)
	sum := rm.ScopeMetrics[0].Metrics[0].Data.(metricdata.Sum[int64])
	got := map[labels]int64{}
	for _, dp := range sum.DataPoints {
		attrs := map[string]string{}
		for _, kv := range dp.Attributes.ToSlice() {
			attrs[string(kv.Key)] = kv.Value.AsString()
		}
		require.Len(t, attrs, 4)
		got[labels{attrs["listener"], attrs["credential_class"], attrs["decision"], attrs["rpc_group"]}] = dp.Value
	}
	require.Equal(t, want, got)
}

func dualListenerConfig(t *testing.T) config.ConfigSyncConfig {
	t.Helper()
	cfg := newSignedTestConfig(t)
	dir := t.TempDir()
	cfg.GRPCTLSCertPath, cfg.GRPCTLSKeyPath = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writeSelfSigned(t, cfg.GRPCTLSCertPath, cfg.GRPCTLSKeyPath, "configsync", 1)
	cfg.GRPCListenAddr, cfg.GRPCPublicListenAddr = "127.0.0.1:0", "127.0.0.1:0"
	return cfg
}

func makeDualListenerServer(t *testing.T, cfg config.ConfigSyncConfig) (*Server, error) {
	t.Helper()
	auth, err := NewAuthInterceptor(&config.Config{ConfigSync: cfg}, discardLogger(), nil)
	require.NoError(t, err)
	svc := NewService(NewHub(discardLogger(), nil), &fakeSource{}, discardLogger(), nil)
	return NewServer(cfg, svc, nil, auth, discardLogger())
}

func TestPublicListenerValidatesModeAndTransport(t *testing.T) {
	t.Parallel()
	base := dualListenerConfig(t)
	for _, tc := range []struct {
		name, want string
		configure  func(*config.ConfigSyncConfig)
	}{
		{"cleartext", "public listener requires", func(c *config.ConfigSyncConfig) { c.GRPCTLSCertPath, c.GRPCTLSKeyPath = "", "" }},
		{"unknown mode", "must be observe or enforce", func(c *config.ConfigSyncConfig) { c.GRPCPublicMode = "off" }},
		{"enforce is default", "requires signed or composite", func(c *config.ConfigSyncConfig) { c.AuthMode = config.ConfigSyncAuthModeShared }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.configure(&cfg)
			server, err := makeDualListenerServer(t, cfg)
			require.ErrorContains(t, err, tc.want)
			require.Nil(t, server)
		})
	}
}

func TestBothListenerSocketsReleasedWithoutServing(t *testing.T) {
	t.Parallel()
	cfg := dualListenerConfig(t)
	s, err := makeDualListenerServer(t, cfg)
	require.NoError(t, err)
	private, public := s.lis.Addr().String(), s.public.lis.Addr().String()
	require.NoError(t, s.Shutdown())
	require.NoError(t, s.Run())
	cfg.GRPCListenAddr, cfg.GRPCPublicListenAddr = private, private
	server, err := makeDualListenerServer(t, cfg)
	require.ErrorContains(t, err, "public socket")
	require.Nil(t, server)
	for _, addr := range []string{private, public} {
		lis, err := net.Listen("tcp", addr)
		require.NoError(t, err)
		require.NoError(t, lis.Close())
	}
}

func TestPublicServeFailureStopsSibling(t *testing.T) {
	t.Parallel()
	s, err := makeDualListenerServer(t, dualListenerConfig(t))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Shutdown()) })
	require.NoError(t, s.public.lis.Close())
	done := make(chan error, 1)
	go func() { done <- s.Run() }()
	select {
	case err := <-done:
		require.ErrorContains(t, err, "serve public")
	case <-time.After(5 * time.Second):
		t.Fatal("private socket did not stop")
	}
	lis, err := net.Listen("tcp", s.lis.Addr().String())
	require.NoError(t, err)
	require.NoError(t, lis.Close())
}
