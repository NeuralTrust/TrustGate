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
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPanicRecover_CodeOnlyOnProxyRoutes(t *testing.T) {
	tests := []struct {
		name string
		path string
		code string
	}{
		{"LLM proxy route", "/cons1234/v1/chat/completions", "trustgate_internal_error"},
		{"admin route", "/v1/gateways", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app := fiber.New()
			app.Use(middleware.NewPanicRecoverMiddleware(slog.New(slog.DiscardHandler)).Middleware())
			app.All("/*", func(*fiber.Ctx) error { panic("boom") })

			resp, err := app.Test(httptest.NewRequest(http.MethodPost, tt.path, nil))
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			require.Equal(t, fiber.StatusInternalServerError, resp.StatusCode)
			var body map[string]any
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
			assert.Equal(t, "Internal server error", body["error"])
			assert.Equal(t, tt.code, resp.Header.Get("X-NeuralTrust-Error-Code"))
			if tt.code == "" {
				assert.NotContains(t, body, "code")
			} else {
				assert.Equal(t, tt.code, body["code"])
			}
		})
	}
}
