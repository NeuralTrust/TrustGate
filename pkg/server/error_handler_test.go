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
	"bufio"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
	"github.com/valyala/fasthttp/fasthttputil"
)

// The listener's refusals are checked through NewBaseServer, the way the proxy
// module builds it, so the name that turns the codes on is covered too.
func TestProxyListenerRefusalsCarryTheStableCode(t *testing.T) {
	t.Parallel()

	var oversized []byte
	tests := []struct {
		name     string
		server   string
		body     []byte
		encoding string
		status   int
		code     string
		limit    int
		cfg      config.ServerConfig
	}{
		{"proxy: body over the limit", ProxyServerName, oversized, "", http.StatusRequestEntityTooLarge, "trustgate_request_too_large", config.ProxyRequestBodyLimit, config.ServerConfig{}},
		{"proxy: corrupt gzip body", ProxyServerName, []byte("not gzip"), "gzip", http.StatusBadRequest, "trustgate_invalid_request_body", config.ProxyRequestBodyLimit, config.ServerConfig{}},
		{"admin: body over the limit keeps fiber's answer", "admin", oversized, "", http.StatusRequestEntityTooLarge, "", defaultBodyLimit, config.ServerConfig{}},
		{"proxy: body over a lowered limit", ProxyServerName, oversized, "", http.StatusRequestEntityTooLarge, "trustgate_request_too_large", 8 << 20, config.ServerConfig{ProxyBodyLimitMiB: 8}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			app := NewBaseServer(tt.server, ":0", tt.cfg, slog.New(slog.DiscardHandler)).Router
			app.Post("/*", func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })
			ln := fasthttputil.NewInmemoryListener()
			go func() { _ = app.Listener(ln) }()
			t.Cleanup(func() { _ = app.Shutdown() })
			client := fasthttp.Client{Dial: func(string) (net.Conn, error) { return ln.Dial() }}
			t.Cleanup(client.CloseIdleConnections)

			if tt.body == nil {
				// An oversized request is refused from its Content-Length, before
				// the body is read. fasthttp hands a streamed body to the handler
				// once its first 8 KiB arrive, so only those follow the head.
				conn, err := ln.Dial()
				require.NoError(t, err)
				t.Cleanup(func() { _ = conn.Close() })
				_, err = fmt.Fprintf(conn, "POST /cons1234/v1/chat/completions HTTP/1.1\r\nHost: gateway.test\r\nContent-Length: %d\r\n\r\n%s", tt.limit+1, strings.Repeat("a", 8<<10))
				require.NoError(t, err)
				resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
				require.NoError(t, err)
				defer func() { _ = resp.Body.Close() }()
				require.Equal(t, tt.status, resp.StatusCode)
				require.Equal(t, tt.code, resp.Header.Get("X-NeuralTrust-Error-Code"))
				if tt.code != "" {
					var body map[string]any
					require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
					require.Equal(t, tt.code, body["code"])
					require.Equal(t, fmt.Sprintf("request body too large (max %d MiB)", tt.limit>>20), body["message"])
					require.True(t, resp.Close, "the connection is closed after the answer")
				}
				return
			}

			var req fasthttp.Request
			var resp fasthttp.Response
			req.SetRequestURI("http://gateway.test/cons1234/v1/chat/completions")
			req.Header.SetMethod(http.MethodPost)
			req.SetBody(tt.body)
			if tt.encoding != "" {
				req.Header.SetContentEncoding(tt.encoding)
			}
			require.NoError(t, client.Do(&req, &resp))

			require.Equal(t, tt.status, resp.StatusCode())
			require.Equal(t, tt.code, string(resp.Header.Peek("X-NeuralTrust-Error-Code")))
			if tt.code == "" {
				return
			}
			var body map[string]any
			require.NoError(t, json.Unmarshal(resp.Body(), &body), string(resp.Body()))
			require.Equal(t, tt.code, body["code"])
		})
	}
}

func TestLegacyErrorName(t *testing.T) {
	t.Parallel()
	for status, want := range map[int]string{
		http.StatusRequestEntityTooLarge:       "request_too_large",
		http.StatusRequestHeaderFieldsTooLarge: "request_header_fields_too_large",
		http.StatusRequestTimeout:              "request_timeout",
		http.StatusBadRequest:                  "bad_request",
		http.StatusInternalServerError:         "internal_error",
		http.StatusGatewayTimeout:              "gateway_timeout",
		599:                                    "error",
	} {
		require.Equal(t, want, legacyErrorName(status), status)
	}
}

// The table spells each name as the status text would, apart from the two the
// listener's other bodies name differently.
func TestLegacyErrorNamesMatchStatusText(t *testing.T) {
	t.Parallel()
	for status, name := range legacyErrorNames {
		if status == http.StatusRequestEntityTooLarge || status == http.StatusInternalServerError {
			continue
		}
		require.Equal(t, strings.ReplaceAll(strings.ToLower(http.StatusText(status)), " ", "_"), name, status)
	}
}
