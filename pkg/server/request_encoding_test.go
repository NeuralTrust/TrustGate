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
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/api/handler/http/httpio"
	appoauth "github.com/NeuralTrust/TrustGate/pkg/app/oauth"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
	"github.com/valyala/fasthttp/fasthttputil"
)

func gzipBytes(t *testing.T, p []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	require.NoError(t, err)
	_, err = zw.Write(p)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func deflateBytes(t *testing.T, p []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, err := zw.Write(p)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

type echoPayload struct {
	Name string `json:"name"`
}

func newEncodingTestApp(t *testing.T) *fiber.App {
	t.Helper()
	app := NewBaseServer("test", ":0", config.ServerConfig{}, slog.New(slog.DiscardHandler)).Router
	echo := func(c *fiber.Ctx) error {
		var p echoPayload
		if err := c.BodyParser(&p); err != nil {
			return c.Status(fiber.StatusUnprocessableEntity).SendString(err.Error())
		}
		c.Set("X-Body-Len", strconv.Itoa(len(c.Body())))
		c.Set("X-Content-Encoding", c.Get(fiber.HeaderContentEncoding))
		c.Set("X-Content-Length", c.Get(fiber.HeaderContentLength))
		c.Set("X-Transfer-Encoding", c.Get(fiber.HeaderTransferEncoding))
		return c.SendString(p.Name)
	}
	app.Post("/echo", echo)
	app.Group("/g").All("/x", echo)
	return app
}

func doEncoded(t *testing.T, app *fiber.App, body []byte, encodings ...string) *http.Response {
	t.Helper()
	return doEncodedPath(t, app, "/echo", body, encodings...)
}

func doEncodedPath(t *testing.T, app *fiber.App, path string, body []byte, encodings ...string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	for _, e := range encodings {
		req.Header.Add(fiber.HeaderContentEncoding, e)
	}
	resp, err := app.Test(req, -1)
	require.NoError(t, err)
	return resp
}

func TestDecodeRequestBody(t *testing.T) {
	t.Parallel()
	payload := []byte(`{"name":"alice"}`)
	oversized := append(append([]byte(`{"name":"`), bytes.Repeat([]byte("a"), bodyLimit)...), []byte(`"}`)...)

	tests := []struct {
		name       string
		body       []byte
		encodings  []string
		wantStatus int
		wantBody   string
	}{
		{name: "plain", body: payload, wantStatus: fiber.StatusOK, wantBody: "alice"},
		{name: "identity", body: payload, encodings: []string{"identity"}, wantStatus: fiber.StatusOK, wantBody: "alice"},
		{name: "gzip", body: gzipBytes(t, payload), encodings: []string{"gzip"}, wantStatus: fiber.StatusOK, wantBody: "alice"},
		{name: "gzip mixed case", body: gzipBytes(t, payload), encodings: []string{"GZip"}, wantStatus: fiber.StatusOK, wantBody: "alice"},
		{name: "x-gzip", body: gzipBytes(t, payload), encodings: []string{"x-gzip"}, wantStatus: fiber.StatusOK, wantBody: "alice"},
		{name: "deflate", body: deflateBytes(t, payload), encodings: []string{"deflate"}, wantStatus: fiber.StatusOK, wantBody: "alice"},
		{name: "empty body with a coding", body: nil, encodings: []string{"gzip"}, wantStatus: fiber.StatusUnprocessableEntity},
		{name: "identity on separate line", body: gzipBytes(t, payload), encodings: []string{"gzip", "identity"}, wantStatus: fiber.StatusOK, wantBody: "alice"},
		{name: "gzip with identity", body: gzipBytes(t, payload), encodings: []string{"identity, gzip"}, wantStatus: fiber.StatusOK, wantBody: "alice"},
		{name: "chained in one header", body: gzipBytes(t, gzipBytes(t, payload)), encodings: []string{"gzip, gzip"}, wantStatus: fiber.StatusUnsupportedMediaType},
		{name: "chained across headers", body: gzipBytes(t, gzipBytes(t, payload)), encodings: []string{"gzip", "gzip"}, wantStatus: fiber.StatusUnsupportedMediaType},
		{name: "unknown coding", body: payload, encodings: []string{"compress"}, wantStatus: fiber.StatusUnsupportedMediaType},
		{name: "zstd rejected", body: fasthttp.AppendZstdBytes(nil, payload), encodings: []string{"zstd"}, wantStatus: fiber.StatusUnsupportedMediaType},
		{name: "brotli rejected", body: fasthttp.AppendBrotliBytes(nil, payload), encodings: []string{"br"}, wantStatus: fiber.StatusUnsupportedMediaType},
		{name: "corrupt gzip", body: []byte("not gzip"), encodings: []string{"gzip"}, wantStatus: fiber.StatusBadRequest},
		{name: "gzip past body limit", body: gzipBytes(t, oversized), encodings: []string{"gzip"}, wantStatus: fiber.StatusRequestEntityTooLarge},
		{name: "deflate past body limit", body: deflateBytes(t, oversized), encodings: []string{"deflate"}, wantStatus: fiber.StatusRequestEntityTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			resp := doEncoded(t, newEncodingTestApp(t), tt.body, tt.encodings...)
			defer func() { _ = resp.Body.Close() }()
			require.Equal(t, tt.wantStatus, resp.StatusCode)
			if tt.wantStatus != fiber.StatusOK {
				return
			}
			got, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, tt.wantBody, string(got))
			require.Equal(t, strconv.Itoa(len(payload)), resp.Header.Get("X-Body-Len"))
			require.Equal(t, strconv.Itoa(len(payload)), resp.Header.Get("X-Content-Length"))
			require.Empty(t, resp.Header.Get("X-Content-Encoding"))
			require.Empty(t, resp.Header.Get("X-Transfer-Encoding"))
		})
	}
}

func TestDecodeRequestBody_RunsBeforeEveryRoute(t *testing.T) {
	t.Parallel()
	chained := gzipBytes(t, gzipBytes(t, []byte(`{"name":"alice"}`)))

	for _, path := range []string{"/g/x", "/does-not-exist"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			resp := doEncodedPath(t, newEncodingTestApp(t), path, chained, "gzip, gzip")
			defer func() { _ = resp.Body.Close() }()
			require.Equal(t, fiber.StatusUnsupportedMediaType, resp.StatusCode)
		})
	}
}

func TestDecodeRequestBody_Chunked(t *testing.T) {
	t.Parallel()
	payload := []byte(`{"name":"alice"}`)
	compressed := gzipBytes(t, payload)

	app := newEncodingTestApp(t)
	ln := fasthttputil.NewInmemoryListener()
	go func() { _ = app.Listener(ln) }()
	t.Cleanup(func() { _ = app.Shutdown() })

	conn, err := ln.Dial()
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	var raw strings.Builder
	raw.WriteString("POST /echo HTTP/1.1\r\nHost: test\r\nContent-Type: application/json\r\n")
	raw.WriteString("Content-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n")
	raw.WriteString(strconv.FormatInt(int64(len(compressed)), 16) + "\r\n" + string(compressed) + "\r\n0\r\n\r\n")
	_, err = conn.Write([]byte(raw.String()))
	require.NoError(t, err)

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, fiber.StatusOK, resp.StatusCode)
	require.Equal(t, strconv.Itoa(len(payload)), resp.Header.Get("X-Content-Length"))
	require.Empty(t, resp.Header.Get("X-Transfer-Encoding"))
}

func TestDecodeRequestBody_RejectsWhenDecoderSlotsAreTaken(t *testing.T) {
	t.Parallel()
	app := fiber.New()
	app.Use(decodeRequestBody(bodyLimit, 0, slog.New(slog.DiscardHandler), false, false))
	app.Post("/echo", func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })

	resp := doEncoded(t, app, gzipBytes(t, []byte(`{"name":"alice"}`)), "gzip")
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, fiber.StatusServiceUnavailable, resp.StatusCode)
	require.Equal(t, "1", resp.Header.Get(fiber.HeaderRetryAfter))
	require.Empty(t, resp.Header.Get("X-NeuralTrust-Error-Code"), "only the proxy listener adds the code")
}

func TestDecodeRequestBody_ProxyRefusalsCarryTheStableCode(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		limit    int
		slots    int
		body     []byte
		encoding string
		status   int
		code     string
	}{
		{"unsupported encoding", bodyLimit, 1, []byte("x"), "br", fiber.StatusUnsupportedMediaType, "trustgate_unsupported_content_encoding"},
		{"decoder busy", bodyLimit, 0, gzipBytes(t, []byte(`{}`)), "gzip", fiber.StatusServiceUnavailable, "trustgate_service_unavailable"},
		{"decoded too large", 4, 1, gzipBytes(t, []byte(`{"name":"alice"}`)), "gzip", fiber.StatusRequestEntityTooLarge, "trustgate_request_too_large"},
		{"corrupt body", bodyLimit, 1, []byte("not gzip"), "gzip", fiber.StatusBadRequest, "trustgate_invalid_request_body"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			app := fiber.New()
			app.Use(decodeRequestBody(tt.limit, tt.slots, slog.New(slog.DiscardHandler), false, true))
			app.Post("/echo", func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })

			resp := doEncoded(t, app, tt.body, tt.encoding)
			defer func() { _ = resp.Body.Close() }()
			require.Equal(t, tt.status, resp.StatusCode)
			require.Equal(t, tt.code, resp.Header.Get("X-NeuralTrust-Error-Code"))
			var body map[string]any
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
			require.Equal(t, tt.code, body["code"])
		})
	}
}

func TestDecodeRequestBody_ErrorBodyCarriesACode(t *testing.T) {
	t.Parallel()
	resp := doEncoded(t, newEncodingTestApp(t), []byte(`{"name":"alice"}`), "compress")
	defer func() { _ = resp.Body.Close() }()
	var body httpio.ErrorBody
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	require.Equal(t, "unsupported_content_encoding", body.Error)
	require.NotEmpty(t, body.Message)
}

func TestDecodeBody_HoldsAtMostTheLimit(t *testing.T) {
	const limit = 1 << 20
	raw := gzipBytes(t, bytes.Repeat([]byte("a"), 64<<20))

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := decodeBody(raw, decoders["gzip"], limit)
	runtime.ReadMemStats(&after)

	require.ErrorIs(t, err, errDecodedTooLarge)
	require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(4*limit), "decoding must stop near the limit, not inflate the whole input")
}

// roundTripAllowingEarlyClose sends req on its own connection and reads the
// response even when the server answers and closes before reading the whole
// body, as fasthttp does for a Content-Length over the limit; fasthttp.Client
// would fail on the write instead.
func roundTripAllowingEarlyClose(t *testing.T, ln *fasthttputil.InmemoryListener, req *fasthttp.Request) *fasthttp.Response {
	t.Helper()
	conn, err := ln.Dial()
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	written := make(chan struct{})
	go func() {
		defer close(written)
		w := bufio.NewWriter(conn)
		if req.Write(w) == nil {
			_ = w.Flush()
		}
	}()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(10*time.Second)))
	res := &fasthttp.Response{}
	err = res.Read(bufio.NewReader(conn))
	_ = conn.Close()
	<-written
	require.NoError(t, err, "%s %s", req.Header.Method(), req.URI().PathOriginal())
	return res
}

func TestMCPRegistrationBodyLimit(t *testing.T) {
	t.Parallel()
	for _, plane := range []string{"mcp", "proxy"} {
		t.Run(plane, func(t *testing.T) {
			t.Parallel()
			app := NewBaseServer(plane, ":0", config.ServerConfig{}, slog.New(slog.DiscardHandler)).Router
			app.Use(func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusNoContent) })
			ln := fasthttputil.NewInmemoryListener()
			go func() { _ = app.Listener(ln) }()
			t.Cleanup(func() { _ = app.Shutdown() })
			payload := bytes.Repeat([]byte("x"), appoauth.MaxRegistrationBodyBytes+1)
			for _, tc := range []struct {
				method, path            string
				body                    []byte
				compressed, rejectOnMCP bool
			}{
				{http.MethodPost, "/oauth/register", payload[:appoauth.MaxRegistrationBodyBytes], false, false},
				{http.MethodPost, "/OAuth/Register/?v=1", payload, false, true},
				{http.MethodPut, "/oauth/register/client-1", payload, false, true},
				{http.MethodPost, "/oauth/register", gzipBytes(t, payload), true, true},
				{http.MethodPut, "/OAUTH/register/client-1/", gzipBytes(t, payload), true, true},
				{http.MethodPost, "/oauth/register-other", payload, false, false},
				{http.MethodPut, "/oauth/register/extra/path", payload, false, false},
			} {
				var req fasthttp.Request
				req.SetRequestURI("http://gateway.test" + tc.path)
				req.Header.SetMethod(tc.method)
				req.SetBody(tc.body)
				if tc.compressed {
					req.Header.SetContentEncoding("gzip")
				}
				res := roundTripAllowingEarlyClose(t, ln, &req)
				wantStatus := fiber.StatusNoContent
				if plane == "mcp" && tc.rejectOnMCP {
					wantStatus = fiber.StatusRequestEntityTooLarge
				}
				require.Equal(t, wantStatus, res.StatusCode(), "%s %s", tc.method, tc.path)
			}
		})
	}
}
