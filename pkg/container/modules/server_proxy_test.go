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
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	appgateway "github.com/NeuralTrust/TrustGate/pkg/app/gateway"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/server"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestProxyTransport_ReadsALargeBodyOnceTheRequestIsAuthenticated(t *testing.T) {
	m := proxyMiddlewares{
		Auth:               &middleware.AuthMiddleware{},
		HybridGatewayGuard: &middleware.HybridGatewayGuardMiddleware{},
		Session:            &middleware.SessionMiddleware{},
	}
	got := proxyTransport(m).Middlewares
	index := func(want middleware.Middleware) int {
		for i, mw := range got {
			if mw == want {
				return i
			}
		}
		t.Fatalf("%T is not in the proxy transport", want)
		return -1
	}
	deferred := slices.IndexFunc(got, func(mw middleware.Middleware) bool {
		_, ok := mw.(*server.DeferredBodyMiddleware)
		return ok
	})
	require.GreaterOrEqual(t, deferred, 0, "the deferred body reader is in the proxy transport")
	require.Equal(t, index(m.HybridGatewayGuard)+1, deferred, "the body is read once the request is authenticated and its gateway admitted")
	require.Equal(t, deferred+1, index(m.Session), "and before the first middleware that reads it")
	require.Less(t, index(m.Auth), deferred)
}

func TestProxyTransport_GivesTheTraceIDBeforeAuthenticating(t *testing.T) {
	m := proxyMiddlewares{
		TraceID: &middleware.TraceIDMiddleware{},
		Auth:    &middleware.AuthMiddleware{},
		Metrics: &middleware.MetricsMiddleware{},
	}
	got := proxyTransport(m).Middlewares
	traceID := slices.Index(got, middleware.Middleware(m.TraceID))
	require.GreaterOrEqual(t, traceID, 0, "the trace id middleware is in the proxy transport")
	require.Less(t, traceID, slices.Index(got, middleware.Middleware(m.Auth)))
	require.Less(t, traceID, slices.Index(got, middleware.Middleware(m.Metrics)))
}

func TestBodyTenant_IsTheGatewaysTenantOrTheGatewayItself(t *testing.T) {
	id := ids.From[ids.GatewayKind](uuid.MustParse("01a27e95-2d1e-7000-8000-000000000001"))
	app := fiber.New()
	var got []string
	app.Get("/*", func(c *fiber.Ctx) error {
		got = append(got, bodyTenant(c))
		c.SetUserContext(appgateway.WithGateway(c.UserContext(), &domain.Gateway{ID: id, Metadata: map[string]string{domain.MetadataTenantIDKey: "tenant-a"}}))
		got = append(got, bodyTenant(c))
		c.SetUserContext(appgateway.WithGateway(c.UserContext(), &domain.Gateway{ID: id}))
		got = append(got, bodyTenant(c))
		return nil
	})
	_, err := app.Test(httptest.NewRequest(fiber.MethodGet, "/", nil))
	require.NoError(t, err)
	require.Equal(t, []string{"", "tenant-a", "gateway:" + id.String()}, got)
}
