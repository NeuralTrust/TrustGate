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

package mcp

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	appmcp "github.com/NeuralTrust/TrustGate/pkg/app/mcp"
	"github.com/gofiber/fiber/v2"
)

// ClickHouse Cloud's firewall answered a tools/call with 403 and the client
// was told "internal error". The answer now names the server and the status,
// and keeps the transport's words, which can carry an upstream URL, out.
func TestWriteAppError_NamesTheUpstreamsHTTPError(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		err  *appmcp.UpstreamStatusError
		want string
	}{
		{
			&appmcp.UpstreamStatusError{Server: "ClickHouse", Status: http.StatusForbidden,
				Err: errors.New(`sending "tools/call" to https://mcp.clickhouse.example/mcp?token=SECRET: Forbidden`)},
			"ClickHouse refused the call (HTTP 403 Forbidden)",
		},
		{
			// The SDK reports a 5xx as a JSON-RPC "rejected by transport".
			&appmcp.UpstreamStatusError{Server: "ClickHouse", Status: http.StatusBadGateway,
				Err: &appmcp.RPCError{Code: appmcp.CodeUpstreamError, Message: "rejected by transport"}},
			"ClickHouse failed the call (HTTP 502 Bad Gateway)",
		},
	} {
		app := fiber.New()
		app.Post("/", func(c *fiber.Ctx) error {
			return writeAppError(c, json.RawMessage(`1`), tc.err)
		})
		resp, err := app.Test(httptest.NewRequest(fiber.MethodPost, "/", nil))
		if err != nil {
			t.Fatalf("app.Test: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		var got rpcResponse
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("decode %s: %v", body, err)
		}
		if got.Error == nil || got.Error.Code != codeInternalError || got.Error.Message != tc.want {
			t.Fatalf("error = %+v, want code %d %q", got.Error, codeInternalError, tc.want)
		}
		if strings.Contains(string(body), "SECRET") || strings.Contains(string(body), "rejected by transport") {
			t.Fatalf("the answer carries the transport's words: %s", body)
		}
	}
}
