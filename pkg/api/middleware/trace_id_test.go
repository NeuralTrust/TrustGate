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
	"log/slog"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	"github.com/NeuralTrust/TrustGate/pkg/api/resolver"
	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appmetricsmocks "github.com/NeuralTrust/TrustGate/pkg/app/metrics/mocks"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	telemetrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/telemetry"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestTraceIDMiddleware_AnswersARefusedRequestWithATraceID(t *testing.T) {
	t.Parallel()
	f := newStoreFixture(t)
	f.data = appconsumer.NewData(f.gw.ID, f.consumers)
	auth := middleware.NewAuthMiddleware(
		resolver.NewIdentityResolver(nil, resolver.NewAPIKeyIdentityResolver(authTestClock), nil, nil),
		fakeDataFinder{data: f.data},
		fakeGatewayResolver{gateway: f.gw},
		f.storeKeys,
		slog.Default(),
		authTestClock,
	)
	app := fiber.New()
	app.Use(middleware.NewTraceIDMiddleware().Middleware(), auth.Middleware())
	app.Post("/*", func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })

	cases := map[string]struct{ path, key string }{
		"store without a key":        {path: storeChatPath},
		"store with a revoked key":   {path: storeChatPath, key: "ag_revoked"},
		"store with an app key":      {path: storeChatPath, key: f.appKey},
		"app without a key":          {path: "/cons1234/v1/chat/completions"},
		"app with an unknown key":    {path: "/cons1234/v1/chat/completions", key: "ag_unknown"},
		"app with a personal key":    {path: "/cons1234/v1/chat/completions", key: "ag_alice"},
		"store models without a key": {path: "/store/v1/models"},
	}
	seen := map[string]bool{}
	for name, tc := range cases {
		req := httptest.NewRequest(fiber.MethodPost, tc.path, nil)
		if tc.key != "" {
			req.Header.Set(resolver.HeaderAPIKey, tc.key)
		}
		resp, err := app.Test(req)
		require.NoError(t, err, name)
		require.Equal(t, fiber.StatusUnauthorized, resp.StatusCode, name)
		id := resp.Header.Get(middleware.HeaderTraceID)
		_, err = uuid.Parse(id)
		require.NoError(t, err, "%s: trace id %q", name, id)
		require.False(t, seen[id], "%s: every request gets its own trace id", name)
		seen[id] = true
	}
}

func TestTraceIDMiddleware_MetricsKeysTheTraceByTheAnsweredID(t *testing.T) {
	t.Parallel()
	worker := appmetricsmocks.NewWorker(t)
	var (
		mu      sync.Mutex
		traceID string
	)
	worker.EXPECT().
		Process(mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Run(func(rt *trace.RequestTrace, _ *infracontext.RequestContext, _ *infracontext.ResponseContext, _ time.Time, _ time.Time, _ []telemetrydomain.ExporterConfig) {
			mu.Lock()
			defer mu.Unlock()
			traceID = rt.TraceID()
		}).
		Return().
		Once()
	cfg := &config.Config{}
	cfg.Telemetry.Enabled = true
	metrics := middleware.NewMetricsMiddleware(worker, nil, cfg)

	app := fiber.New()
	app.Use(middleware.NewTraceIDMiddleware().Middleware(), func(c *fiber.Ctx) error {
		c.SetUserContext(appconsumer.WithGatewayID(c.UserContext(), ids.New[ids.GatewayKind]()))
		return c.Next()
	}, metrics.Middleware())
	app.Post("/*", func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })

	resp, err := app.Test(httptest.NewRequest(fiber.MethodPost, "/cons1234/v1/chat/completions", nil))
	require.NoError(t, err)
	require.Equal(t, fiber.StatusOK, resp.StatusCode)
	require.Len(t, resp.Header.Values(middleware.HeaderTraceID), 1)
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, resp.Header.Get(middleware.HeaderTraceID), traceID)
}
