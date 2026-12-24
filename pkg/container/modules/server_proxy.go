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

package modules

import (
	"fmt"
	"log/slog"

	apihandler "github.com/NeuralTrust/TrustGate/pkg/api/handler/http"
	diagnosticshttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/diagnostics"
	proxyhttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/proxy"
	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	appgateway "github.com/NeuralTrust/TrustGate/pkg/app/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/container"
	"github.com/NeuralTrust/TrustGate/pkg/infra/o11y"
	"github.com/NeuralTrust/TrustGate/pkg/server"
	"github.com/NeuralTrust/TrustGate/pkg/server/router"
	"github.com/gofiber/fiber/v2"
	"go.uber.org/dig"
)

type proxyMiddlewares struct {
	dig.In
	PanicRecover       *middleware.PanicRecoverMiddleware
	AccessLog          *middleware.AccessLogMiddleware
	TraceID            *middleware.TraceIDMiddleware
	SecurityHeaders    *middleware.SecurityHeadersMiddleware
	Session            *middleware.SessionMiddleware
	Auth               *middleware.AuthMiddleware
	HybridGatewayGuard *middleware.HybridGatewayGuardMiddleware
	Metrics            *middleware.MetricsMiddleware
	UsageGuard         *middleware.UsageGuardMiddleware
	TrafficLabels      *middleware.TrafficLabelsMiddleware
}

func proxyTransport(m proxyMiddlewares) *middleware.Transport {
	// HybridGatewayGuard sits right after Auth (which resolves the gateway) and
	// before Metrics so a refused hybrid gateway emits no telemetry event and no
	return middleware.NewTransport(
		m.SecurityHeaders,
		m.PanicRecover,
		m.AccessLog,
		m.TraceID,
		m.Auth,
		m.HybridGatewayGuard,
		server.NewDeferredBodyMiddleware(bodyTenant),
		m.Session,
		m.Metrics,
		m.UsageGuard,
		m.TrafficLabels,
	)
}

// bodyTenant names who owns an authenticated proxy request for the body
// budget: its gateway's tenant, or the gateway itself when it has none.
func bodyTenant(c *fiber.Ctx) string {
	gw, ok := appgateway.FromContext(c.UserContext())
	if !ok || gw == nil {
		return ""
	}
	if tenant := gw.TenantID(); tenant != "" {
		return tenant
	}
	return "gateway:" + gw.ID.String()
}

type proxyRouterParams struct {
	dig.In
	Cfg            *config.Config
	Transport      *middleware.Transport `name:"proxy"`
	HealthHandler  *apihandler.HealthHandler
	ProxyHandler   *proxyhttp.ForwardedHandler
	Diagnostics    *diagnosticshttp.TestConnectionHandler
	RegistryModels *diagnosticshttp.ListRegistryModelsHandler
	SecretTest     *diagnosticshttp.TestSecretHandler
	PolicyTest     *diagnosticshttp.TestPolicyConnectionHandler
	OpsMetrics     *o11y.Provider
}

type proxyServerParams struct {
	dig.In
	Cfg    *config.Config
	Logger *slog.Logger
	Router router.ServerRouter `name:"proxy"`
}

func ServerProxy(c *container.Container) error {
	if err := c.Provide(proxyTransport, dig.Name("proxy")); err != nil {
		return err
	}
	if err := c.Provide(
		func(p proxyRouterParams) router.ServerRouter {
			ops := middleware.NewOpsMetricsMiddleware(p.OpsMetrics, o11y.PlaneProxy, middleware.WithSpanClientIP(p.Cfg.ClientIP))
			return router.NewProxyRouter(
				p.Transport, p.HealthHandler, p.ProxyHandler, ops, p.Diagnostics, p.RegistryModels, p.SecretTest, p.PolicyTest)
		},
		dig.Name("proxy"),
	); err != nil {
		return err
	}
	return c.Provide(
		func(p proxyServerParams) server.Server {
			addr := fmt.Sprintf(":%d", p.Cfg.Server.ProxyPort)
			return server.NewHTTPServer(server.ProxyServerName, addr, p.Cfg.Server, p.Logger, []router.ServerRouter{p.Router})
		},
		dig.Name("proxy"),
	)
}
