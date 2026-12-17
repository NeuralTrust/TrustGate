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

package server

import (
	"log/slog"
	"net"
	"strings"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
	"github.com/valyala/fasthttp/fasthttputil"
)

func TestAdminServerAcceptsA32KiBBearerToken(t *testing.T) {
	for plane, want := range map[string]int{"admin": fiber.StatusOK, "proxy": fiber.StatusRequestHeaderFieldsTooLarge} {
		t.Run(plane, func(t *testing.T) {
			app := NewBaseServer(plane, ":0", config.ServerConfig{}, slog.New(slog.DiscardHandler)).Router
			app.Get("/", func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })
			ln := fasthttputil.NewInmemoryListener()
			go func() { _ = app.Listener(ln) }()
			t.Cleanup(func() { _ = app.Shutdown() })

			req := fasthttp.AcquireRequest()
			resp := fasthttp.AcquireResponse()
			req.SetRequestURI("http://x/")
			req.Header.Set("Authorization", "Bearer "+strings.Repeat("a", 32*1024))
			c := &fasthttp.Client{Dial: func(string) (net.Conn, error) { return ln.Dial() }}
			require.NoError(t, c.Do(req, resp))
			require.Equal(t, want, resp.StatusCode())
		})
	}
}
