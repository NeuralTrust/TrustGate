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

package middleware_test

import (
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	"github.com/NeuralTrust/TrustGate/pkg/api/resolver"
	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appgatewaymocks "github.com/NeuralTrust/TrustGate/pkg/app/gateway/mocks"
	appmetricsmocks "github.com/NeuralTrust/TrustGate/pkg/app/metrics/mocks"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

const testMCPBaseDomain = "mcp.dev.neuraltrust.ai"

// mcpHostApp resolves the gateway the way the planes' auth does (the slug
// header first, then the Host) and records the gateway MCP host the metrics
// middleware stamps on the request's trace.
func mcpHostApp(t *testing.T, plane string, baseDomain string, gateways ...*gatewaydomain.Gateway) (*fiber.App, func() []string) {
	t.Helper()
	finder := appgatewaymocks.NewFinder(t)
	for _, gw := range gateways {
		finder.EXPECT().FindBySlug(mock.Anything, gw.Slug).Return(gw, nil).Maybe()
	}
	resolve := resolver.NewGatewayResolver(finder, baseDomain)

	var (
		mu    sync.Mutex
		hosts []string
	)
	worker := appmetricsmocks.NewWorker(t)
	worker.On("Process", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			rt, _ := args.Get(0).(*trace.RequestTrace)
			mu.Lock()
			defer mu.Unlock()
			hosts = append(hosts, rt.Metadata().GatewayMCPHost)
		}).Return().Maybe()

	cfg := &config.Config{}
	cfg.Telemetry.Enabled = true
	cfg.Server.MCPBaseDomain = baseDomain

	var mw fiber.Handler
	if plane == "mcp" {
		mw = middleware.NewMCPMetricsMiddleware(worker, nil, cfg).Middleware()
	} else {
		mw = middleware.NewMetricsMiddleware(worker, nil, cfg).Middleware()
	}

	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		c.SetUserContext(appconsumer.WithGatewayID(resolver.WithResolvedGateway(c, resolve), ids.New[ids.GatewayKind]()))
		return c.Next()
	})
	app.Use(mw)
	app.Post("/*", func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })
	return app, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), hosts...)
	}
}

func TestMetricsMiddlewares_StampTheResolvedGatewayMCPHost(t *testing.T) {
	ours := &gatewaydomain.Gateway{Slug: "default-70293662"}
	other := &gatewaydomain.Gateway{Slug: "gw-othergateway"}

	tests := []struct {
		name       string
		baseDomain string
		host       string
		slugHeader string
		want       string
	}{
		{
			name:       "the slug header wins over the Host of another gateway",
			baseDomain: testMCPBaseDomain,
			host:       "gw-othergateway.mcp.dev.neuraltrust.ai",
			slugHeader: "default-70293662",
			want:       "default-70293662.mcp.dev.neuraltrust.ai",
		},
		{
			name:       "the Host resolves the gateway when there is no header",
			baseDomain: testMCPBaseDomain,
			host:       "DEFAULT-70293662.mcp.dev.neuraltrust.ai:443",
			want:       "default-70293662.mcp.dev.neuraltrust.ai",
		},
		{
			name:       "no resolved gateway leaves it empty, never the client Host",
			baseDomain: testMCPBaseDomain,
			host:       "unknown.example.test",
			want:       "",
		},
		{
			name:       "no MCP base domain leaves it empty",
			baseDomain: "",
			host:       "gw-othergateway.mcp.dev.neuraltrust.ai",
			slugHeader: "default-70293662",
			want:       "",
		},
	}
	for _, plane := range []string{"llm", "mcp"} {
		for _, tt := range tests {
			t.Run(plane+"/"+tt.name, func(t *testing.T) {
				app, hosts := mcpHostApp(t, plane, tt.baseDomain, ours, other)
				req := httptest.NewRequest(fiber.MethodPost, "/store/mcp", nil)
				req.Host = tt.host
				if tt.slugHeader != "" {
					req.Header.Set(resolver.HeaderGatewaySlug, tt.slugHeader)
				}

				_, err := app.Test(req)
				require.NoError(t, err)

				got := hosts()
				require.Len(t, got, 1)
				assert.Equal(t, tt.want, got[0])
			})
		}
	}
}
