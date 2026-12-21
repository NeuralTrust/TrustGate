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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
	"github.com/valyala/fasthttp/fasthttputil"
)

func TestBodyLimitFor(t *testing.T) {
	t.Parallel()
	require.Equal(t, 128<<20, config.ProxyRequestBodyLimit)
	require.Equal(t, 8<<20, defaultBodyLimit)
	require.Equal(t, config.ProxyRequestBodyLimit, bodyLimitFor(ProxyServerName, config.ServerConfig{}))
	require.Equal(t, 8<<20, bodyLimitFor(ProxyServerName, config.ServerConfig{ProxyBodyLimitMiB: 8}), "the proxy limit can be set back to 8 MiB")
	for _, name := range []string{"admin", "mcp", "agent", ""} {
		require.Equal(t, defaultBodyLimit, bodyLimitFor(name, config.ServerConfig{ProxyBodyLimitMiB: 64}), name)
	}
}

func TestTooLargeMessage(t *testing.T) {
	t.Parallel()
	require.Equal(t, "request body too large (max 128 MiB)", tooLargeMessage(128<<20))
	require.Equal(t, "request body too large (max 64 KiB)", tooLargeMessage(64<<10))
	require.Equal(t, "request body too large (max 1000 bytes)", tooLargeMessage(1000))
}

func TestNewBaseServer_WiresTheProxyBodyReader(t *testing.T) {
	t.Parallel()
	logger := slog.New(slog.DiscardHandler)
	cfg := config.ServerConfig{ProxyBodyBudgetMiB: 300, ReadTimeout: 7 * time.Second}
	srv := NewBaseServer(ProxyServerName, ":0", cfg, logger)
	p := srv.body
	require.NotNil(t, p)
	require.True(t, srv.Router.Config().StreamRequestBody)
	require.True(t, srv.Router.Config().DisablePreParseMultipartForm)
	require.NotNil(t, srv.Router.Server().ExpectHandler, "a body over the limit is refused before 100 Continue")
	require.Equal(t, config.ProxyRequestBodyLimit, p.limit)
	require.Equal(t, 8<<20, p.free, "bodies up to the old limit are read before authentication and never wait")
	require.Equal(t, int64(300<<20), p.budget.available())
	require.Equal(t, 5*time.Second, p.budget.wait)
	require.Equal(t, 10*time.Second, p.grace)
	require.Equal(t, int64(256<<10), p.rate)
	require.Equal(t, maxConcurrentDecodes, cap(p.slots))
	lowered := NewBaseServer(ProxyServerName, ":0", config.ServerConfig{ProxyBodyLimitMiB: 8}, logger)
	require.Equal(t, 8<<20, lowered.body.limit, "SERVER_PROXY_BODY_LIMIT_MIB sets the proxy limit")
	require.Equal(t, 8<<20, lowered.Router.Config().BodyLimit)
	require.Equal(t, 8<<20, lowered.body.free)
	for _, name := range []string{"admin", "mcp", "agent"} {
		other := NewBaseServer(name, ":0", cfg, logger)
		require.Nil(t, other.body, name)
		require.False(t, other.Router.Config().StreamRequestBody, name)
		require.Nil(t, other.Router.Server().ExpectHandler, name)
	}
}

func TestBodyBudget_AdmitsWhatFitsAheadOfALargerWaiter(t *testing.T) {
	t.Parallel()
	budget := newBodyBudget(100, 2*time.Second)
	require.True(t, budget.take(context.Background(), "", 90, 0, false))
	waiting := make(chan bool, 1)
	go func() { waiting <- budget.take(context.Background(), "", 50, 0, true) }()
	time.Sleep(20 * time.Millisecond)
	require.True(t, budget.take(context.Background(), "", 10, 0, true), "a body that fits is not held back by a larger one waiting")
	require.False(t, budget.take(context.Background(), "", 1, 0, false))

	budget.give("", 60)
	require.True(t, <-waiting, "the larger body gets its turn once there is room")
	require.Equal(t, int64(10), budget.available())
}

func TestBodyBudget_WaitEndsWithItsContextOrItsTimeout(t *testing.T) {
	t.Parallel()
	budget := newBodyBudget(10, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool, 1)
	go func() { done <- budget.take(ctx, "", 11, 0, true) }()
	cancel()
	require.False(t, <-done)

	budget = newBodyBudget(10, 30*time.Millisecond)
	start := time.Now()
	require.False(t, budget.take(context.Background(), "", 11, 0, true))
	require.Less(t, time.Since(start), time.Second)
	require.Equal(t, int64(10), budget.available())
}

type trickleReader struct {
	data  []byte
	chunk int
}

func (r *trickleReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p[:min(len(p), r.chunk)], r.data)
	r.data = r.data[n:]
	return n, nil
}

func TestReadTail_KeepsExactlyTheBody(t *testing.T) {
	t.Parallel()
	head := []byte("head-")
	tail := bytes.Repeat([]byte("t"), 3*tailBlock+17)
	var charged []int
	grow := func(n int) error {
		charged = append(charged, n)
		return nil
	}
	got, err := readTail(&trickleReader{data: tail, chunk: 4093}, head, len(head)+len(tail), grow, nil)
	require.NoError(t, err)
	require.Equal(t, append(append([]byte{}, head...), tail...), got)
	require.Equal(t, len(got), cap(got), "what is kept is the body's length")
	require.Equal(t, []int{tailBlock, tailBlock, tailBlock, 14, 2*len(tail) - (3*tailBlock + 14)}, charged, "each block is charged before it is read, no more than the limit allows, then their copy: one byte read past each full block belongs to the next")

	_, err = readTail(&trickleReader{data: tail, chunk: 4093}, head, len(head)+len(tail)-1, grow, nil)
	require.ErrorIs(t, err, errBodyTooLarge)

	reads := 0
	_, err = readTail(readerFunc(func(p []byte) (int, error) { reads++; return len(p), nil }), head, 10*tailBlock, func(int) error { return errBodyBudget }, nil)
	require.ErrorIs(t, err, errBodyBudget)
	require.Zero(t, reads, "nothing is read past what was charged")
}

type closeRecorder struct {
	io.ReadCloser
	closed *bool
}

func (c closeRecorder) Close() error {
	*c.closed = true
	return c.ReadCloser.Close()
}

func TestDropCompressed_LetsGoOfTheBodyAndWhatItWasCharged(t *testing.T) {
	t.Parallel()
	const free = 64 << 10
	p := newTestProxyBody(1<<20, free, 1<<20)
	for _, tt := range []struct {
		name       string
		raw        int
		wantRefund int64
	}{
		{name: "past the free part", raw: free + 300, wantRefund: 300},
		{name: "within it", raw: free - 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body := &requestBody{owner: p}
			require.True(t, body.charge(context.Background(), tt.wantRefund+5, false))
			var req fasthttp.Request
			req.SetBodyRaw(make([]byte, tt.raw))
			p.dropCompressed(&req, body, tt.raw)
			require.Empty(t, req.Body())
			require.Equal(t, int64(5), body.held, "what the decoding was charged stays")
			body.refund(body.held)
		})
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestDecodeBody_ChargesOnlyPastTheFreePart(t *testing.T) {
	t.Parallel()
	var charged []int
	grow := func(n int) error {
		charged = append(charged, n)
		return nil
	}
	got, err := decodeBody(gzipBytes(t, bytes.Repeat([]byte("s"), 90)), decoders["gzip"], 1000, 100, grow, nil)
	require.NoError(t, err)
	require.Len(t, got, 90)
	require.Empty(t, charged)

	big := gzipBytes(t, bytes.Repeat([]byte("b"), 2*tailBlock+5))
	closed := false
	open := func(r io.Reader) (io.ReadCloser, error) {
		rc, err := decoders["gzip"](r)
		return closeRecorder{rc, &closed}, err
	}
	release := func() {
		require.True(t, closed, "the decoder lets go of the compressed body before the caller does")
		charged = append(charged, -1)
	}
	got, err = decodeBody(big, open, 4*tailBlock, 100, grow, release)
	require.NoError(t, err)
	require.Len(t, got, 2*tailBlock+5)
	require.Equal(t, len(got), cap(got))
	require.Equal(t, []int{tailBlock, tailBlock, -1, 2*(2*tailBlock+5-101) - 2*tailBlock}, charged, "the decoding is charged block by block as it grows, the compressed body is let go once decoded, then the copy is charged")

	_, err = decodeBody(big, decoders["gzip"], 4*tailBlock, 100, decodeLater, nil)
	require.ErrorIs(t, err, errDecodeLater)
	_, err = decodeBody(big, decoders["gzip"], 2*tailBlock, 100, grow, nil)
	require.ErrorIs(t, err, errBodyTooLarge)
}

func TestPacedReader_AStalledBodyIsReportedAsStalled(t *testing.T) {
	t.Parallel()
	server, client := net.Pipe()
	t.Cleanup(func() { _ = server.Close(); _ = client.Close() })
	go func() {
		for range 4 {
			_, _ = client.Write(make([]byte, 64))
			time.Sleep(40 * time.Millisecond)
		}
	}()
	r := &pacedReader{r: server, conn: server, start: time.Now(), grace: 200 * time.Millisecond, rate: 1 << 10}
	got, err := io.ReadAll(io.LimitReader(r, 256))
	require.NoError(t, err, "a body that keeps arriving at the rate is read")
	require.Len(t, got, 256)

	_, err = r.Read(make([]byte, 1))
	require.ErrorIs(t, err, errBodyStalled)
	require.Greater(t, time.Since(r.start), 200*time.Millisecond+250*time.Millisecond-50*time.Millisecond, "each byte read extends the deadline")
}

type bodyTestApp struct {
	ln   *fasthttputil.InmemoryListener
	app  *fiber.App
	body *proxyBody
}

// holdGates holds an /echo answer whose X-Gate names a gate until the test
// closes it.
var holdGates sync.Map

// newTestProxyBody is a proxy body reader with test timings: a 50 ms budget
// wait and a 2 s grace at 1 MiB/s, unless opts say otherwise.
func newTestProxyBody(limit, free int, budget int64, opts ...proxyBodyOption) *proxyBody {
	defaults := []proxyBodyOption{withUnbudgeted(free), withBudgetWait(50 * time.Millisecond), withPace(2*time.Second, 1<<20)}
	return newProxyBody(limit, budget, slog.New(slog.DiscardHandler), append(defaults, opts...)...)
}

// buildBodyTestApp serves a proxy body reader the way the proxy listener does:
// a route that runs before authentication, the authentication middleware,
// DeferredBody right after it, then the routes that read the body.
func buildBodyTestApp(t *testing.T, p *proxyBody) *fiber.App {
	t.Helper()
	app := fiber.New(fiber.Config{
		ErrorHandler:                 proxyErrorHandler(p.limit),
		BodyLimit:                    p.limit,
		StreamRequestBody:            true,
		DisablePreParseMultipartForm: true,
		ReduceMemoryUsage:            true,
	})
	app.Server().ExpectHandler = refuseOversizedExpect(p.limit)
	app.Use(p.admit())
	app.Post("/diagnostics", func(c *fiber.Ctx) error {
		if !json.Valid(c.Body()) {
			return c.SendStatus(fiber.StatusBadRequest)
		}
		return c.SendString(strconv.Itoa(len(c.Body())))
	})
	app.Use(func(c *fiber.Ctx) error {
		if c.Get("X-Auth") == "no" {
			return fiber.ErrUnauthorized
		}
		return c.Next()
	})
	app.Use(NewDeferredBodyMiddleware(func(c *fiber.Ctx) string { return c.Get("X-Tenant") }).Middleware())
	app.All("/echo", func(c *fiber.Ctx) error {
		if d, err := time.ParseDuration(c.Get("X-Hold")); err == nil {
			time.Sleep(d)
		}
		if gate, ok := holdGates.Load(c.Get("X-Gate")); ok {
			<-gate.(chan struct{})
		}
		c.Set("X-Content-Length", strconv.Itoa(c.Request().Header.ContentLength()))
		c.Set("X-Content-Encoding", c.Get(fiber.HeaderContentEncoding))
		c.Set("X-Budget-Available", strconv.FormatInt(p.budget.available(), 10))
		if body, ok := c.Context().UserValue(requestBodyKey{}).(*requestBody); ok {
			c.Set("X-Head-Held", strconv.FormatBool(body.head != nil))
		}
		return c.Send(c.Body())
	})
	t.Cleanup(func() { _ = app.Shutdown() })
	return app
}

func newBodyTestApp(t *testing.T, p *proxyBody) *bodyTestApp {
	t.Helper()
	app := buildBodyTestApp(t, p)
	ln := fasthttputil.NewInmemoryListener()
	go func() { _ = app.Listener(ln) }()
	return &bodyTestApp{ln: ln, app: app, body: p}
}

// tcpBodyApp serves a proxy body reader on a real TCP listener, where closing a
// connection with unread data makes the kernel reset it.
func tcpBodyApp(t *testing.T, p *proxyBody) string {
	t.Helper()
	app := buildBodyTestApp(t, p)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = app.Listener(ln) }()
	return ln.Addr().String()
}

func (a *bodyTestApp) send(t *testing.T, raw string) *http.Response {
	t.Helper()
	conn, err := a.ln.Dial()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	go func() { _, _ = io.WriteString(conn, raw) }()
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func post(body string, headers ...string) string {
	return postTo("/echo", body, headers...)
}

func postTo(path, body string, headers ...string) string {
	return "POST " + path + " HTTP/1.1\r\nHost: gateway.test\r\n" + strings.Join(headers, "") +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
}

func chunked(body string, headers ...string) string {
	return "POST /echo HTTP/1.1\r\nHost: gateway.test\r\n" + strings.Join(headers, "") +
		"Transfer-Encoding: chunked\r\n\r\n" + fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(body), body)
}

func errorBody(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	return body
}

func requireRetryAfterTheWait(t *testing.T, resp *http.Response) {
	t.Helper()
	after, err := strconv.Atoi(resp.Header.Get(fiber.HeaderRetryAfter))
	require.NoError(t, err)
	require.GreaterOrEqual(t, after, int(bodyBudgetWait/time.Second), "a retry comes no sooner than the wait the request already had")
	require.Less(t, after, 2*int(bodyBudgetWait/time.Second))
}

func readAll(t *testing.T, resp *http.Response) string {
	t.Helper()
	got, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return string(got)
}

func TestProxyBody(t *testing.T) {
	t.Parallel()
	const (
		limit = 1 << 20
		free  = 64 << 10
	)
	atLimit := strings.Repeat("x", limit)
	atFree := strings.Repeat("f", free)
	tests := []struct {
		name        string
		raw         string
		budget      int64
		wantStatus  int
		wantBody    string
		wantCode    string
		wantMessage string
		wantCharged int64
		wantClose   bool
		wantRetry   bool
		untouched   bool
	}{
		{name: "empty", raw: post(""), budget: 1, wantStatus: http.StatusOK},
		{name: "small", raw: post(`{"a":1}`), budget: 1, wantStatus: http.StatusOK, wantBody: `{"a":1}`},
		{name: "the free part is never charged", raw: post(atFree), budget: 1, wantStatus: http.StatusOK, wantBody: atFree},
		{name: "exactly the limit", raw: post(atLimit), budget: limit, wantStatus: http.StatusOK, wantBody: atLimit, wantCharged: limit - free},
		{name: "chunked within the free part", raw: chunked(`{"a":1}`), budget: 1, wantStatus: http.StatusOK, wantBody: `{"a":1}`},
		{name: "chunked at the limit", raw: chunked(atLimit), budget: 2 * limit, wantStatus: http.StatusOK, wantBody: atLimit, wantCharged: limit - free},
		{name: "chunked is charged its blocks and their copy while assembled", raw: chunked(atLimit), budget: limit, wantStatus: http.StatusServiceUnavailable, wantCode: "trustgate_service_unavailable", wantRetry: true},
		{name: "chunked keeps charged only what it holds", raw: chunked(atLimit[:limit/2]), budget: limit, wantStatus: http.StatusOK, wantBody: atLimit[:limit/2], wantCharged: limit/2 - free},
		{name: "declared over the limit", raw: post(atLimit + "a"), budget: limit, wantStatus: http.StatusRequestEntityTooLarge, wantCode: "trustgate_request_too_large", wantMessage: "request body too large (max 1 MiB)", wantClose: true, untouched: true},
		{name: "chunked over the limit", raw: chunked(atLimit + "a"), budget: limit, wantStatus: http.StatusRequestEntityTooLarge, wantCode: "trustgate_request_too_large", wantClose: true},
		{name: "budget cannot hold it", raw: post(atLimit), budget: limit / 2, wantStatus: http.StatusServiceUnavailable, wantCode: "trustgate_service_unavailable", wantClose: true, wantRetry: true},
		{name: "unsupported encoding is refused before the body is read", raw: post(atLimit, "Content-Encoding: br\r\n"), budget: limit, wantStatus: http.StatusUnsupportedMediaType, wantCode: "trustgate_unsupported_content_encoding", wantClose: true, untouched: true},
		{name: "unauthenticated small body", raw: post(`{"a":1}`, "X-Auth: no\r\n"), budget: 1, wantStatus: http.StatusUnauthorized},
		{name: "unauthenticated large body is never charged", raw: post(atLimit, "X-Auth: no\r\n"), budget: limit, wantStatus: http.StatusUnauthorized, wantClose: true, untouched: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			app := newBodyTestApp(t, newTestProxyBody(limit, free, tt.budget))
			resp := app.send(t, tt.raw)
			require.Equal(t, tt.wantStatus, resp.StatusCode)
			require.Equal(t, tt.wantClose, resp.Close)
			if tt.untouched {
				require.Equal(t, tt.budget, app.body.budget.available())
			}
			if tt.wantRetry {
				requireRetryAfterTheWait(t, resp)
			}
			if tt.wantCode != "" {
				body := errorBody(t, resp)
				require.Equal(t, tt.wantCode, body["code"])
				if tt.wantMessage != "" {
					require.Equal(t, tt.wantMessage, body["message"])
				}
			}
			if tt.wantStatus == http.StatusOK {
				require.Equal(t, tt.wantBody, readAll(t, resp))
				require.Equal(t, strconv.FormatInt(tt.budget-tt.wantCharged, 10), resp.Header.Get("X-Budget-Available"))
			}
			require.Eventually(t, func() bool { return app.body.budget.available() == tt.budget }, 2*time.Second, 5*time.Millisecond, "every charged byte is returned")
		})
	}
}

func TestProxyBody_EmptyChunkedBodyHasZeroLength(t *testing.T) {
	t.Parallel()
	app := newBodyTestApp(t, newTestProxyBody(1<<20, 64<<10, 1<<20))
	resp := app.send(t, "POST /echo HTTP/1.1\r\nHost: gateway.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "0", resp.Header.Get("X-Content-Length"))
}

func TestProxyBody_RoutesWithoutDeferredBodyCannotReadALargeBody(t *testing.T) {
	t.Parallel()
	app := newBodyTestApp(t, newTestProxyBody(1<<20, 64<<10, 1<<20))
	resp := app.send(t, postTo("/diagnostics", `{"ok":true}`))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "11", readAll(t, resp))

	large := `{"pad":"` + strings.Repeat("p", 100<<10) + `"}`
	resp = app.send(t, postTo("/diagnostics", large))
	require.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode, "the handler never reads a part of the body")
	require.True(t, resp.Close)
	body := errorBody(t, resp)
	require.Equal(t, "trustgate_request_too_large", body["code"])
	require.Equal(t, "request body too large (max 64 KiB)", body["message"])
	require.Equal(t, int64(1<<20), app.body.budget.available())

	atFree := `{"pad":"` + strings.Repeat("p", 64<<10-10) + `"}`
	resp = app.send(t, postTo("/diagnostics", atFree))
	require.Equal(t, http.StatusOK, resp.StatusCode, "a body of exactly the free part is read before authentication")
	require.Equal(t, strconv.Itoa(64<<10), readAll(t, resp))

	compressed := string(gzipBytes(t, []byte(large)))
	require.Less(t, len(compressed), 64<<10)
	resp = app.send(t, postTo("/diagnostics", compressed, "Content-Encoding: gzip\r\n"))
	require.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode, "nor a body whose decoding is left for later")
	require.Equal(t, "request body too large (max 64 KiB)", errorBody(t, resp)["message"])
	require.Equal(t, int64(1<<20), app.body.budget.available())
}

func TestProxyBody_ConcurrentBodiesTakeTurnsInsteadOfStarving(t *testing.T) {
	t.Parallel()
	const limit = 1 << 20
	p := newTestProxyBody(limit, 64<<10, limit, withBudgetWait(5*time.Second))
	app := newBodyTestApp(t, p)
	body := strings.Repeat("c", limit/2)
	const clients = 12
	statuses := make(chan int, clients)
	for i := range clients {
		go func() {
			conn, err := app.ln.Dial()
			if err != nil {
				statuses <- -1
				return
			}
			defer func() { _ = conn.Close() }()
			raw := post(body, "X-Hold: 50ms\r\n")
			if i%3 == 0 {
				raw = chunked(body, "X-Hold: 50ms\r\n")
			}
			go func() { _, _ = io.WriteString(conn, raw) }()
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				statuses <- -1
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			statuses <- resp.StatusCode
		}()
	}
	for range clients {
		require.Equal(t, http.StatusOK, <-statuses)
	}
}

func TestProxyBody_OneTenantCannotTakeTheBudgetFromOthers(t *testing.T) {
	t.Parallel()
	const limit = 1 << 20
	p := newTestProxyBody(limit, 64<<10, limit)
	app := newBodyTestApp(t, p)
	body := strings.Repeat("t", limit/2)
	gate := make(chan struct{})
	var release sync.Once
	open := func() { release.Do(func() { close(gate) }) }
	holdGates.Store(t.Name(), gate)
	t.Cleanup(func() { holdGates.Delete(t.Name()) })
	t.Cleanup(open)
	send := func(tenant, headers string) chan int {
		status := make(chan int, 1)
		go func() {
			conn, err := app.ln.Dial()
			if err != nil {
				status <- -1
				return
			}
			defer func() { _ = conn.Close() }()
			go func() {
				_, _ = io.WriteString(conn, post(body, "X-Tenant: "+tenant+"\r\n"+headers))
			}()
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				status <- -1
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			status <- resp.StatusCode
		}()
		return status
	}
	first := send("a", "X-Gate: "+t.Name()+"\r\n")
	require.Eventually(t, func() bool {
		p.budget.mu.Lock()
		defer p.budget.mu.Unlock()
		return p.budget.byOwner["a"] > 0
	}, time.Second, time.Millisecond)
	require.Equal(t, http.StatusServiceUnavailable, <-send("a", ""), "a second body of the same tenant would take it past half the budget")
	require.Equal(t, http.StatusOK, <-send("b", ""), "while another tenant's body still fits")
	open()
	require.Equal(t, http.StatusOK, <-first)
	require.Eventually(t, func() bool {
		p.budget.mu.Lock()
		defer p.budget.mu.Unlock()
		return len(p.budget.byOwner) == 0 && p.budget.used == 0
	}, time.Second, time.Millisecond, "every tenant's share is given back")
}

func TestProxyBody_CompressedBodies(t *testing.T) {
	t.Parallel()
	const (
		limit = 1 << 20
		free  = 64 << 10
	)
	decoded := bytes.Repeat([]byte("d"), 200<<10)
	small := string(gzipBytes(t, decoded))
	noise := make([]byte, 100<<10)
	rng := rand.New(rand.NewPCG(1, 2))
	for i := range noise {
		noise[i] = byte(rng.Uint32())
	}
	large := string(gzipBytes(t, noise))
	require.Greater(t, len(large), free)
	require.Less(t, len(small), free)
	nearLimit := make([]byte, limit-4<<10)
	for i := range nearLimit {
		nearLimit[i] = byte(rng.Uint32())
	}
	nearLimitRaw := string(gzipBytes(t, nearLimit))
	require.Less(t, len(nearLimitRaw), limit)

	tests := []struct {
		name        string
		raw         string
		want        []byte
		budget      int64
		wantStatus  int
		wantCharged int64
	}{
		{name: "small raw decoding past the free part", raw: post(small, "Content-Encoding: gzip\r\n"), want: decoded, budget: limit, wantStatus: http.StatusOK, wantCharged: int64(len(decoded) - free)},
		{name: "large raw", raw: post(large, "Content-Encoding: gzip\r\n"), want: noise, budget: 2 * limit, wantStatus: http.StatusOK, wantCharged: int64(len(noise) - free)},
		{name: "large raw chunked", raw: chunked(large, "Content-Encoding: gzip\r\n"), want: noise, budget: 2 * limit, wantStatus: http.StatusOK, wantCharged: int64(len(noise) - free)},
		{name: "incompressible body near the limit fits a budget of twice the limit", raw: post(nearLimitRaw, "Content-Encoding: gzip\r\n"), want: nearLimit, budget: 2 * limit, wantStatus: http.StatusOK, wantCharged: int64(len(nearLimit) - free)},
		{name: "decoding is not charged before authentication", raw: post(small, "Content-Encoding: gzip\r\n", "X-Auth: no\r\n"), budget: free, wantStatus: http.StatusUnauthorized},
		{name: "decoding the budget cannot hold", raw: post(small, "Content-Encoding: gzip\r\n"), budget: free, wantStatus: http.StatusServiceUnavailable},
		{name: "decoding past the limit", raw: post(string(gzipBytes(t, make([]byte, limit+1))), "Content-Encoding: gzip\r\n"), budget: 2 * limit, wantStatus: http.StatusRequestEntityTooLarge},
		{name: "corrupt compressed body", raw: post("not gzip", "Content-Encoding: gzip\r\n"), budget: limit, wantStatus: http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			app := newBodyTestApp(t, newTestProxyBody(limit, free, tt.budget))
			resp := app.send(t, tt.raw)
			require.Equal(t, tt.wantStatus, resp.StatusCode)
			switch tt.wantStatus {
			case http.StatusOK:
				require.Equal(t, string(tt.want), readAll(t, resp))
				require.Empty(t, resp.Header.Get("X-Content-Encoding"))
				require.Equal(t, strconv.Itoa(len(tt.want)), resp.Header.Get("X-Content-Length"))
				require.Equal(t, strconv.FormatInt(tt.budget-tt.wantCharged, 10), resp.Header.Get("X-Budget-Available"), "only the decoded body past the free part stays charged")
			case http.StatusServiceUnavailable:
				requireRetryAfterTheWait(t, resp)
				require.Equal(t, "trustgate_service_unavailable", errorBody(t, resp)["code"])
			case http.StatusRequestEntityTooLarge:
				body := errorBody(t, resp)
				require.Equal(t, "trustgate_request_too_large", body["code"])
				require.Equal(t, "request body too large (max 1 MiB)", body["message"])
			case http.StatusBadRequest:
				require.Equal(t, "trustgate_invalid_request_body", errorBody(t, resp)["code"])
			}
			require.Eventually(t, func() bool { return app.body.budget.available() == tt.budget }, 2*time.Second, 5*time.Millisecond)
		})
	}
}

func TestProxyBody_KeepsMultipartBytesAsSent(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, err := w.CreateFormFile("file", "a.bin")
	require.NoError(t, err)
	_, err = part.Write(bytes.Repeat([]byte{0, 1, 2}, 100<<10))
	require.NoError(t, err)
	require.NoError(t, w.Close())

	app := newBodyTestApp(t, newTestProxyBody(1<<20, 64<<10, 1<<20))
	resp := app.send(t, post(buf.String(), "Content-Type: "+w.FormDataContentType()+"\r\n"))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, buf.String(), readAll(t, resp))
}

func TestProxyBody_StalledBodiesTimeOut(t *testing.T) {
	t.Parallel()
	const free = 64 << 10
	tests := []struct {
		name string
		sent int
	}{
		{name: "within the free part", sent: free / 2},
		{name: "past the free part, holding the budget", sent: free + 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newTestProxyBody(1<<20, free, 1<<20, withPace(200*time.Millisecond, 0))
			app := buildBodyTestApp(t, p)
			app.Server().ReadTimeout = 200 * time.Millisecond
			ln := fasthttputil.NewInmemoryListener()
			go func() { _ = app.Listener(ln) }()
			conn, err := ln.Dial()
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })
			_, err = fmt.Fprintf(conn, "POST /echo HTTP/1.1\r\nHost: gateway.test\r\nContent-Length: %d\r\n\r\n%s", 1<<20, strings.Repeat("s", tt.sent))
			require.NoError(t, err)
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			require.NoError(t, err)
			require.Equal(t, http.StatusRequestTimeout, resp.StatusCode)
			require.True(t, resp.Close)
			body := errorBody(t, resp)
			require.Equal(t, "trustgate_request_timeout", body["code"])
			require.Equal(t, "request body not received in time", body["message"])
			require.Eventually(t, func() bool { return p.budget.available() == 1<<20 }, 2*time.Second, 5*time.Millisecond, "a stalled body gives its reservation back")
		})
	}
}

func TestProxyBody_SlowSteadyUploadOutlivesTheGracePeriod(t *testing.T) {
	t.Parallel()
	const (
		free = 16 << 10
		size = free + 48<<10
	)
	p := newTestProxyBody(1<<20, free, 1<<20, withPace(150*time.Millisecond, 64<<10))
	app := newBodyTestApp(t, p)
	conn, err := app.ln.Dial()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		_, _ = fmt.Fprintf(conn, "POST /echo HTTP/1.1\r\nHost: gateway.test\r\nContent-Length: %d\r\n\r\n", size)
		chunk := strings.Repeat("u", 8<<10)
		for sent := 0; sent < size; sent += len(chunk) {
			_, _ = io.WriteString(conn, chunk)
			time.Sleep(50 * time.Millisecond)
		}
	}()
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, "an upload well past the grace period is accepted while it keeps the rate")
	require.Len(t, readAll(t, resp), size)
}

func TestProxyListener_AcceptsABodyAtTheLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("sends a 128 MiB body")
	}
	s := NewBaseServer(ProxyServerName, ":0", config.ServerConfig{ProxyBodyBudgetMiB: 256}, slog.New(slog.DiscardHandler))
	app := s.Router
	app.Use(NewDeferredBodyMiddleware(nil).Middleware())
	app.Post("/*", func(c *fiber.Ctx) error {
		c.Set("X-Budget-Available", strconv.FormatInt(s.body.budget.available(), 10))
		return c.SendString(strconv.Itoa(len(c.Body())))
	})
	ln := fasthttputil.NewInmemoryListener()
	go func() { _ = app.Listener(ln) }()
	t.Cleanup(func() { _ = app.Shutdown() })

	for _, size := range []int{config.ProxyRequestBodyLimit, config.ProxyRequestBodyLimit + 1} {
		conn, err := ln.Dial()
		require.NoError(t, err)
		go func() {
			_, _ = fmt.Fprintf(conn, "POST /v1/chat/completions HTTP/1.1\r\nHost: gateway.test\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n", size)
			chunk := bytes.Repeat([]byte("a"), 1<<20)
			for left := size; left > 0; left -= len(chunk) {
				if _, err := conn.Write(chunk[:min(left, len(chunk))]); err != nil {
					return
				}
			}
			_, _ = io.WriteString(conn, "\r\n0\r\n\r\n")
		}()
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(60*time.Second)))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, err)
		got := readAll(t, resp)
		_ = resp.Body.Close()
		_ = conn.Close()
		if size == config.ProxyRequestBodyLimit {
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.Equal(t, strconv.Itoa(size), got)
			require.Equal(t, strconv.Itoa(256<<20-(size-defaultBodyLimit)), resp.Header.Get("X-Budget-Available"), "the listener charges the configured budget")
			continue
		}
		require.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
		require.Contains(t, got, "max 128 MiB")
	}
}

func TestProxyBody_BudgetIsHeldUntilAStreamedResponseIsWritten(t *testing.T) {
	t.Parallel()
	const (
		limit = 1 << 20
		free  = 64 << 10
	)
	p := newTestProxyBody(limit, free, limit)
	app := fiber.New(fiber.Config{StreamRequestBody: true, DisablePreParseMultipartForm: true, BodyLimit: limit})
	app.Use(p.admit(), NewDeferredBodyMiddleware(nil).Middleware())
	release := make(chan struct{})
	app.Post("/stream", func(c *fiber.Ctx) error {
		body := c.Body()
		c.Context().SetBodyStreamWriter(func(w *bufio.Writer) {
			<-release
			_, _ = fmt.Fprintf(w, "%d", len(body))
		})
		return nil
	})
	ln := fasthttputil.NewInmemoryListener()
	go func() { _ = app.Listener(ln) }()
	t.Cleanup(func() { _ = app.Shutdown() })

	conn, err := ln.Dial()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		_, _ = io.WriteString(conn, "POST /stream HTTP/1.1\r\nHost: gateway.test\r\nContent-Length: "+strconv.Itoa(limit)+"\r\n\r\n"+strings.Repeat("a", limit))
	}()
	const left = int64(free)
	require.Eventually(t, func() bool { return p.budget.available() == left }, 2*time.Second, 5*time.Millisecond, "the body is charged")
	time.Sleep(50 * time.Millisecond)
	require.Equal(t, left, p.budget.available(), "the handler returned but the response stream still holds the body")

	close(release)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	require.Equal(t, strconv.Itoa(limit), readAll(t, resp))
	require.Eventually(t, func() bool { return p.budget.available() == limit }, 2*time.Second, 5*time.Millisecond, "the budget is returned once the response is written")
}

func TestProxyBody_KeepsTheConnectionForTheNextRequest(t *testing.T) {
	t.Parallel()
	app := newBodyTestApp(t, newTestProxyBody(1<<20, 64<<10, 1<<20))
	conn, err := app.ln.Dial()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	big := strings.Repeat("b", 512<<10)
	go func() {
		_, _ = io.WriteString(conn, post(big)+chunked(big)+chunked(`{"second":true}`)+post(`{"third":true}`))
	}()
	br := bufio.NewReader(conn)
	for _, want := range []string{big, big, `{"second":true}`, `{"third":true}`} {
		resp, err := http.ReadResponse(br, nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Equal(t, want, readAll(t, resp))
		_ = resp.Body.Close()
	}
}

func TestProxyBody_ExpectContinueOverTheLimitIsRefusedUpFront(t *testing.T) {
	t.Parallel()
	app := newBodyTestApp(t, newTestProxyBody(64<<10, 16<<10, 1<<20))
	conn, err := app.ln.Dial()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = fmt.Fprintf(conn, "POST /echo HTTP/1.1\r\nHost: gateway.test\r\nExpect: 100-continue\r\nContent-Length: %d\r\n\r\n", 64<<10+1)
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode, "no 100 Continue invites the body")
	require.Equal(t, "trustgate_request_too_large", errorBody(t, resp)["code"])
}

func TestProxyBody_ExpectContinueWithinTheLimitIsRead(t *testing.T) {
	t.Parallel()
	app := newBodyTestApp(t, newTestProxyBody(64<<10, 16<<10, 1<<20))
	conn, err := app.ln.Dial()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	body := strings.Repeat("e", 64<<10)
	_, err = fmt.Fprintf(conn, "POST /echo HTTP/1.1\r\nHost: gateway.test\r\nExpect: 100-continue\r\nContent-Length: %d\r\n\r\n", len(body))
	require.NoError(t, err)
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, line, "100 Continue")
	_, err = br.ReadString('\n')
	require.NoError(t, err)
	_, err = io.WriteString(conn, body)
	require.NoError(t, err)
	resp, err := http.ReadResponse(br, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, body, readAll(t, resp))
}

func TestProxyBody_ChunkedBodyWithoutItsLastChunkIsRefused(t *testing.T) {
	t.Parallel()
	for _, size := range []int{1 << 10, 200 << 10} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			t.Parallel()
			addr := tcpBodyApp(t, newTestProxyBody(1<<20, 64<<10, 1<<20))
			conn, err := net.Dial("tcp", addr)
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })
			_, err = fmt.Fprintf(conn, "POST /echo HTTP/1.1\r\nHost: gateway.test\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", size, strings.Repeat("c", size))
			require.NoError(t, err)
			tcp, ok := conn.(*net.TCPConn)
			require.True(t, ok)
			require.NoError(t, tcp.CloseWrite())
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				require.True(t, errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF), err)
				return
			}
			require.Equal(t, http.StatusBadRequest, resp.StatusCode, "a body without its last chunk never reaches a handler")
		})
	}
}

func BenchmarkProxyBody(b *testing.B) {
	for _, size := range []int{4 << 10, 2 << 20} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			p := newProxyBody(config.ProxyRequestBodyLimit, 256<<20, slog.New(slog.DiscardHandler))
			app := fiber.New(fiber.Config{StreamRequestBody: true, DisablePreParseMultipartForm: true, BodyLimit: p.limit})
			app.Use(p.admit(), NewDeferredBodyMiddleware(nil).Middleware())
			app.Post("/echo", func(c *fiber.Ctx) error { return c.SendStatus(len(c.Body())%2 + fiber.StatusOK) })
			ln := fasthttputil.NewInmemoryListener()
			go func() { _ = app.Listener(ln) }()
			b.Cleanup(func() { _ = app.Shutdown() })
			conn, err := ln.Dial()
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { _ = conn.Close() })
			raw := []byte(post(strings.Repeat("a", size)))
			br := bufio.NewReader(conn)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if _, err := conn.Write(raw); err != nil {
					b.Fatal(err)
				}
				resp, err := http.ReadResponse(br, nil)
				if err != nil {
					b.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
		})
	}
}

func TestProxyBody_RequestsWithoutABodyKeepTheEncodingCheck(t *testing.T) {
	t.Parallel()
	app := newBodyTestApp(t, newTestProxyBody(1<<20, 64<<10, 1<<20))
	resp := app.send(t, "GET /echo HTTP/1.1\r\nHost: gateway.test\r\nContent-Encoding: br\r\n\r\n")
	require.Equal(t, http.StatusUnsupportedMediaType, resp.StatusCode)
	require.Equal(t, "trustgate_unsupported_content_encoding", errorBody(t, resp)["code"])

	resp = app.send(t, "GET /echo HTTP/1.1\r\nHost: gateway.test\r\nContent-Encoding: gzip\r\n\r\n")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Empty(t, resp.Header.Get("X-Content-Encoding"), "an empty body forwards no Content-Encoding")

	for _, body := range []string{"small", strings.Repeat("d", 100<<10)} {
		resp = app.send(t, post(body, "Content-Encoding: identity, identity\r\n"))
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Equal(t, body, readAll(t, resp), "an identity-only Content-Encoding is dropped, so the body reads as sent")
		require.Empty(t, resp.Header.Get("X-Content-Encoding"))
	}
}

func TestProxyBody_ChunkedBodyRefusedOnceReadIsNotDrained(t *testing.T) {
	t.Parallel()
	const (
		limit = 1 << 20
		free  = 64 << 10
	)
	p := newTestProxyBody(limit, free, limit, withPace(5*time.Second, 0))
	conn, err := net.Dial("tcp", tcpBodyApp(t, p))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = io.WriteString(conn, chunked(strings.Repeat("c", 900<<10)))
	require.NoError(t, err)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, "the blocks fit the budget, their copy does not")
	_, _ = io.Copy(io.Discard, resp.Body)
	require.False(t, resp.Close, "a body read to its end leaves nothing to drain")
	_, err = io.WriteString(conn, post("next"))
	require.NoError(t, err)
	resp, err = http.ReadResponse(br, nil)
	require.NoError(t, err)
	require.Equal(t, "next", readAll(t, resp))
}

func TestProxyBody_DecoderSlots(t *testing.T) {
	t.Parallel()
	const (
		limit = 1 << 20
		free  = 64 << 10
	)
	p := newTestProxyBody(limit, free, 2*limit, withBudgetWait(2*time.Second), withDecodeSlots(1))
	app := newBodyTestApp(t, p)
	p.slots <- struct{}{}

	start := time.Now()
	resp := app.send(t, post(string(gzipBytes(t, []byte(`{"tiny":true}`))), "Content-Encoding: gzip\r\n"))
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	require.Less(t, time.Since(start), p.budget.wait/2, "before authentication a request never waits for a decoder")
	require.Equal(t, "1", resp.Header.Get(fiber.HeaderRetryAfter))

	decoded := make([]byte, 2*free)
	rng := rand.New(rand.NewPCG(3, 4))
	for i := range decoded {
		decoded[i] = byte(rng.Uint32())
	}
	raw := gzipBytes(t, decoded)
	require.Greater(t, len(raw), free, "read, and so decoded, once the request is authenticated")
	resp = app.send(t, post(string(raw), "Content-Encoding: gzip\r\n"))
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, "nor after it")
	require.Eventually(t, func() bool { return p.budget.available() == 2*limit }, 2*time.Second, 5*time.Millisecond, "and what its body was charged is given back")

	<-p.slots
	resp = app.send(t, post(string(raw), "Content-Encoding: gzip\r\n"))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, string(decoded), readAll(t, resp))
}

// halfClosed sends raw on a TCP connection to addr and closes its write side,
// as a client whose body ends early does.
func halfClosed(t *testing.T, addr, raw string) *http.Response {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = io.WriteString(conn, raw)
	require.NoError(t, err)
	require.NoError(t, conn.(*net.TCPConn).CloseWrite())
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func TestProxyBody_BodyShorterThanItsContentLengthIsRefused(t *testing.T) {
	t.Parallel()
	const (
		limit = 1 << 20
		free  = 64 << 10
	)
	head := func(declared int) string {
		return "POST /echo HTTP/1.1\r\nHost: gateway.test\r\nContent-Length: " + strconv.Itoa(declared) + "\r\n\r\n"
	}
	for _, tt := range []struct {
		name string
		raw  string
	}{
		{name: "within the free part", raw: head(free/2) + strings.Repeat("s", free/4)},
		{name: "past the free part", raw: head(limit) + strings.Repeat("s", free+1<<10)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newTestProxyBody(limit, free, limit)
			resp := halfClosed(t, tcpBodyApp(t, p), tt.raw)
			require.Equal(t, http.StatusBadRequest, resp.StatusCode)
			require.Equal(t, "trustgate_invalid_request_body", errorBody(t, resp)["code"])
			require.True(t, resp.Close)
			require.Eventually(t, func() bool { return p.budget.available() == limit }, 2*time.Second, 5*time.Millisecond)
		})
	}
}

func TestRetryAfter_IsSpread(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for range 200 {
		after := retryAfter()
		n, err := strconv.Atoi(after)
		require.NoError(t, err)
		require.GreaterOrEqual(t, n, int(bodyBudgetWait/time.Second))
		require.Less(t, n, 2*int(bodyBudgetWait/time.Second))
		seen[after] = true
	}
	require.Greater(t, len(seen), 1, "refused clients do not all retry at once")
}

func TestProxyErrorHandler_TooLargeNamesTheProxyLimit(t *testing.T) {
	t.Parallel()
	for limit, want := range map[int]string{config.ProxyRequestBodyLimit: "request body too large (max 128 MiB)", 8 << 20: "request body too large (max 8 MiB)"} {
		app := fiber.New(fiber.Config{ErrorHandler: proxyErrorHandler(limit)})
		app.Get("/", func(*fiber.Ctx) error { return fiber.ErrRequestEntityTooLarge })
		resp, err := app.Test(httptest.NewRequest(fiber.MethodGet, "/", nil))
		require.NoError(t, err)
		require.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
		require.Equal(t, want, errorBody(t, resp)["message"])
	}
}

func TestProxyBody_ChunkedBodyEndingAtTheFreePartIsReadBeforeAuthentication(t *testing.T) {
	t.Parallel()
	const free = 16 << 10
	app := newBodyTestApp(t, newTestProxyBody(64<<10, free, 1))
	body := `"` + strings.Repeat("x", free-2) + `"`
	raw := "POST /diagnostics HTTP/1.1\r\nHost: gateway.test\r\nTransfer-Encoding: chunked\r\n\r\n" + fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(body), body)
	resp := app.send(t, raw)
	require.Equal(t, http.StatusOK, resp.StatusCode, "a body that ends exactly at the free part is not taken for a larger one")
	require.Equal(t, strconv.Itoa(free), readAll(t, resp))
}

func TestProxyBody_AdmitRefusesABodyThatEndsBeforeItsLength(t *testing.T) {
	t.Parallel()
	p := newTestProxyBody(1<<20, 64<<10, 1<<20)
	app := fiber.New(fiber.Config{ErrorHandler: proxyErrorHandler(p.limit)})
	app.Use(func(c *fiber.Ctx) error {
		c.Request().SetBodyStream(strings.NewReader("short"), 10)
		return c.Next()
	})
	app.Use(p.admit())
	app.Post("/", func(c *fiber.Ctx) error { return c.Send(c.Body()) })
	resp, err := app.Test(httptest.NewRequest(fiber.MethodPost, "/", strings.NewReader("ignored")))
	require.NoError(t, err)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "a stream that ends cleanly but short is not a whole body")
}

func TestProxyBody_DecodingNeverWaitsInsideADecoderSlot(t *testing.T) {
	t.Parallel()
	const (
		limit = 1 << 20
		free  = 64 << 10
	)
	p := newTestProxyBody(limit, free, limit, withBudgetWait(5*time.Second), withDecodeSlots(1))
	app := newBodyTestApp(t, p)
	require.True(t, p.budget.take(context.Background(), "", limit, 0, false))

	conn, err := app.ln.Dial()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = io.WriteString(conn, post(string(gzipBytes(t, bytes.Repeat([]byte("w"), 2*free))), "Content-Encoding: gzip\r\n"))
	require.NoError(t, err)
	time.Sleep(100 * time.Millisecond)

	resp := app.send(t, post(string(gzipBytes(t, []byte(`{"tiny":true}`))), "Content-Encoding: gzip\r\n"))
	require.Equal(t, http.StatusOK, resp.StatusCode, "a body waiting for the budget holds no decoder slot")
	require.Equal(t, `{"tiny":true}`, readAll(t, resp))

	p.budget.give("", limit)
	waited, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, waited.StatusCode)
	require.Len(t, readAll(t, waited), 2*free)
}

func TestBodyBudget_RefusesAtOnceWhenOnlyWaitersHoldIt(t *testing.T) {
	t.Parallel()
	budget := newBodyBudget(100, 2*time.Second)
	require.True(t, budget.take(context.Background(), "", 50, 0, false))
	require.True(t, budget.take(context.Background(), "", 50, 0, false))
	first := make(chan bool, 1)
	go func() { first <- budget.take(context.Background(), "", 10, 50, true) }()
	require.Eventually(t, func() bool {
		budget.mu.Lock()
		defer budget.mu.Unlock()
		return budget.waitingHeld == 50
	}, time.Second, time.Millisecond)
	start := time.Now()
	require.False(t, budget.take(context.Background(), "", 10, 50, true), "the second of two bodies that hold the whole budget would wait on each other")
	require.Less(t, time.Since(start), 100*time.Millisecond)
	budget.give("", 50)
	require.True(t, <-first, "the other goes on once the refused one gave its part back")
}

func TestBodyBudget_RefusesAtOnceWhenARefundLeavesOnlyWaiters(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	budget := newBodyBudget(256, 2*time.Second)
	require.True(t, budget.take(ctx, "", 120, 0, false))
	require.True(t, budget.take(ctx, "", 120, 0, false))
	require.True(t, budget.take(ctx, "", 16, 0, false))
	results := make(chan bool, 2)
	for range 2 {
		go func() { results <- budget.take(ctx, "", 120, 120, true) }()
	}
	require.Eventually(t, func() bool {
		budget.mu.Lock()
		defer budget.mu.Unlock()
		return budget.waitingHeld == 240
	}, time.Second, time.Millisecond, "both wait, while a third body still holds part of the budget")
	start := time.Now()
	budget.give("", 16)
	select {
	case ok := <-results:
		require.False(t, ok, "once only the waiters hold the budget one of them is refused")
	case <-time.After(time.Second):
		t.Fatal("the waiters were left waiting on each other")
	}
	require.Less(t, time.Since(start), time.Second)
	budget.give("", 120)
	require.True(t, <-results, "the other goes on once the refused one gave its part back")
}

func TestBodyBudget_RefusesAtOnceWhenATenantsWaitersHoldItsShare(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	budget := newBodyBudget(256, 2*time.Second)
	require.True(t, budget.take(ctx, "b", 100, 0, false), "another tenant holds part of the budget without waiting")
	require.True(t, budget.take(ctx, "a", 64, 0, false))
	require.True(t, budget.take(ctx, "a", 64, 0, false))
	first := make(chan bool, 1)
	go func() { first <- budget.take(ctx, "a", 1, 64, true) }()
	require.Eventually(t, func() bool {
		budget.mu.Lock()
		defer budget.mu.Unlock()
		return budget.waitingByOwner["a"] == 64
	}, time.Second, time.Millisecond)
	start := time.Now()
	require.False(t, budget.take(ctx, "a", 1, 64, true), "the tenant's two bodies would wait on each other although the pod has room")
	require.Less(t, time.Since(start), 100*time.Millisecond)
	budget.give("a", 64)
	require.True(t, <-first, "the other goes on once the refused one gave its part back")
	budget.mu.Lock()
	defer budget.mu.Unlock()
	require.Zero(t, budget.waitingHeld)
	require.Empty(t, budget.waitingByOwner)
}

func TestBodyBudget_CircleLooksAtTheOtherWaiters(t *testing.T) {
	t.Parallel()
	budget := newBodyBudget(100, time.Second)
	budget.used, budget.waitingHeld = 80, 80
	x := &bodyWaiter{n: 30, held: 40}
	y := &bodyWaiter{n: 10, held: 40}
	budget.waiters[x], budget.waiters[y] = struct{}{}, struct{}{}
	require.False(t, budget.circle(x, true), "y fits, so x has a body to wait on")
	y.n = 30
	require.True(t, budget.circle(x, true), "no waiter can go on")
}

func TestBodyBudget_ALeavingWaiterWakesTheOthers(t *testing.T) {
	t.Parallel()
	budget := newBodyBudget(100, 2*time.Second)
	require.True(t, budget.take(context.Background(), "", 60, 0, false))
	require.True(t, budget.take(context.Background(), "", 40, 0, false))
	stays := make(chan bool, 1)
	go func() { stays <- budget.take(context.Background(), "", 30, 40, true) }()
	ctx, cancel := context.WithCancel(context.Background())
	left := make(chan bool, 1)
	go func() { left <- budget.take(ctx, "", 10, 0, true) }()
	require.Eventually(t, func() bool {
		budget.mu.Lock()
		defer budget.mu.Unlock()
		return len(budget.waiters) == 2
	}, time.Second, time.Millisecond)
	budget.mu.Lock()
	freed := budget.freed
	budget.mu.Unlock()
	cancel()
	require.False(t, <-left)
	select {
	case <-freed:
	case <-time.After(time.Second):
		t.Fatal("a waiter that gives up must wake the others, which may have counted on it")
	}
	budget.give("", 60)
	require.True(t, <-stays)
}

func TestBodyBudget_DoesNotRefuseAWaiterAnotherWokenWaiterWillUnblock(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for range 50 {
		budget := newBodyBudget(100, 2*time.Second)
		require.True(t, budget.take(ctx, "", 40, 0, false))
		require.True(t, budget.take(ctx, "", 40, 0, false))
		require.True(t, budget.take(ctx, "", 20, 0, false))
		x := make(chan bool, 1)
		y := make(chan bool, 1)
		go func() { x <- budget.take(ctx, "", 30, 40, true) }()
		go func() { y <- budget.take(ctx, "", 10, 40, true) }()
		require.Eventually(t, func() bool {
			budget.mu.Lock()
			defer budget.mu.Unlock()
			return budget.waitingHeld == 80
		}, time.Second, time.Millisecond)
		budget.give("", 20)
		require.True(t, <-y, "the smaller body fits once the third one is done")
		budget.give("", 50)
		require.True(t, <-x, "and the larger one is not refused while the smaller one could still finish")
	}
}

func TestBodyBudget_OneTenantHoldsAtMostHalfForSeveralBodies(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	budget := newBodyBudget(100, 2*time.Second)
	require.True(t, budget.take(ctx, "a", 60, 0, false), "a tenant's first body may take more than half")
	require.True(t, budget.take(ctx, "a", 40, 60, false), "and grow to all of it")
	budget.give("a", 40)
	require.False(t, budget.take(ctx, "a", 10, 0, false), "a second body of the same tenant would take it past half")
	require.True(t, budget.take(ctx, "b", 30, 0, false), "another tenant still gets the rest")
	require.True(t, budget.take(ctx, "", 5, 0, false), "and a request with no tenant is not capped")

	waited := make(chan bool, 1)
	go func() { waited <- budget.take(ctx, "a", 10, 0, true) }()
	time.Sleep(50 * time.Millisecond)
	select {
	case <-waited:
		t.Fatal("the second body must wait for the tenant's first one")
	default:
	}
	budget.give("a", 60)
	require.True(t, <-waited, "it goes on once the tenant's first body is done")
	budget.mu.Lock()
	defer budget.mu.Unlock()
	require.Equal(t, map[string]int64{"a": 10, "b": 30}, budget.byOwner)
}

func TestProxyBody_BudgetWaitDoesNotCountAgainstThePace(t *testing.T) {
	t.Parallel()
	const (
		limit = 1 << 20
		free  = 64 << 10
	)
	p := newTestProxyBody(limit, free, 2*limit, withPace(300*time.Millisecond, 0), withBudgetWait(2*time.Second))
	app := newBodyTestApp(t, p)
	require.True(t, p.budget.take(context.Background(), "", 2*limit, 0, false))
	time.AfterFunc(400*time.Millisecond, func() { p.budget.give("", 2*limit) })
	body := strings.Repeat("w", 2*free)
	conn, err := app.ln.Dial()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = fmt.Fprintf(conn, "POST /echo HTTP/1.1\r\nHost: gateway.test\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s", len(body), body[:free+1])
	require.NoError(t, err)
	time.AfterFunc(500*time.Millisecond, func() { _, _ = io.WriteString(conn, body[free+1:]+"\r\n0\r\n\r\n") })
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, "a body that waited longer than its grace for budget is not timed out for it")
	require.Equal(t, body, readAll(t, resp))
}

func TestProxyBody_LingeredAnswerCarriesWhatOuterMiddlewareAdds(t *testing.T) {
	t.Parallel()
	const (
		limit = 1 << 20
		free  = 64 << 10
	)
	p := newTestProxyBody(limit, free, 1, withBudgetWait(10*time.Millisecond))
	app := fiber.New(fiber.Config{ErrorHandler: proxyErrorHandler(limit), BodyLimit: limit, StreamRequestBody: true})
	app.Use(p.admit())
	app.Use(func(c *fiber.Ctx) error {
		err := c.Next()
		c.Set("X-Outer", "set")
		return err
	})
	app.Use(NewDeferredBodyMiddleware(nil).Middleware())
	app.Post("/echo", func(c *fiber.Ctx) error { return c.Send(c.Body()) })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = app.Listener(ln) }()
	t.Cleanup(func() { _ = app.Shutdown() })
	conn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = io.WriteString(conn, post(strings.Repeat("o", limit)))
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	require.Equal(t, "set", resp.Header.Get("X-Outer"))
}

func closedWithin(conn net.Conn, br *bufio.Reader, d time.Duration) bool {
	_ = conn.SetReadDeadline(time.Now().Add(d))
	_, err := br.ReadByte()
	var netErr net.Error
	return err != nil && (!errors.As(err, &netErr) || !netErr.Timeout())
}

func TestProxyBody_AuthenticatedClientStillUploadingGetsTheAnswer(t *testing.T) {
	t.Parallel()
	const (
		limit = 4 << 20
		free  = 64 << 10
	)
	tests := []struct {
		name       string
		head       string
		size       int
		chunked    bool
		budget     int64
		wantStatus int
	}{
		{name: "chunked over the limit", head: "Transfer-Encoding: chunked\r\n", size: 16 << 20, chunked: true, budget: limit, wantStatus: http.StatusRequestEntityTooLarge},
		{name: "budget exhausted", head: "Content-Length: " + strconv.Itoa(limit) + "\r\n", size: limit, budget: 1, wantStatus: http.StatusServiceUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			addr := tcpBodyApp(t, newTestProxyBody(limit, free, tt.budget))
			conn, err := net.Dial("tcp", addr)
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })
			_, err = io.WriteString(conn, "POST /echo HTTP/1.1\r\nHost: gateway.test\r\n"+tt.head+"\r\n")
			require.NoError(t, err)
			chunk := bytes.Repeat([]byte("u"), 64<<10)
			for left := tt.size; left > 0; left -= len(chunk) {
				if tt.chunked {
					_, err = fmt.Fprintf(conn, "%x\r\n%s\r\n", len(chunk), chunk)
				} else {
					_, err = conn.Write(chunk[:min(left, len(chunk))])
				}
				require.NoError(t, err, "the client finishes its upload before it reads")
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			require.NoError(t, err, "the answer reaches a client that sent everything first")
			require.Equal(t, tt.wantStatus, resp.StatusCode)
			require.True(t, resp.Close)
		})
	}
}

func TestProxyBody_LingerIsBounded(t *testing.T) {
	t.Parallel()
	const (
		limit = 1 << 20
		free  = 64 << 10
	)
	for _, tt := range []struct {
		name       string
		head       string
		budget     int64
		opts       []proxyBodyOption
		wantStatus int
		wantLinger bool
	}{
		{name: "an authenticated refusal drains what the client still sends", head: "Content-Length: " + strconv.Itoa(limit) + "\r\n", budget: 1, wantStatus: http.StatusServiceUnavailable, wantLinger: true},
		{name: "no lingering connection left", head: "Content-Length: " + strconv.Itoa(limit) + "\r\n", budget: 1, opts: []proxyBodyOption{withNoLingering()}, wantStatus: http.StatusServiceUnavailable},
		{name: "a request not authenticated is closed, as a body over the limit was", head: "X-Auth: no\r\nContent-Length: " + strconv.Itoa(limit) + "\r\n", wantStatus: http.StatusUnauthorized},
		{name: "even with little of its body left", head: "X-Auth: no\r\nContent-Length: " + strconv.Itoa(free+1024) + "\r\n", wantStatus: http.StatusUnauthorized},
		{name: "a body declared over the limit is closed before it is read", head: "Content-Length: " + strconv.Itoa(limit+1) + "\r\n", wantStatus: http.StatusRequestEntityTooLarge},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			budget := int64(limit)
			if tt.budget > 0 {
				budget = tt.budget
			}
			p := newTestProxyBody(limit, free, budget, append([]proxyBodyOption{withPace(5*time.Second, 0), withBudgetWait(10 * time.Millisecond)}, tt.opts...)...)
			conn, err := net.Dial("tcp", tcpBodyApp(t, p))
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })
			_, err = io.WriteString(conn, "POST /echo HTTP/1.1\r\nHost: gateway.test\r\n"+tt.head+"\r\n"+strings.Repeat("l", free))
			require.NoError(t, err)
			br := bufio.NewReader(conn)
			resp, err := http.ReadResponse(br, nil)
			require.NoError(t, err)
			require.Equal(t, tt.wantStatus, resp.StatusCode)
			require.True(t, resp.Close)
			_, _ = io.Copy(io.Discard, resp.Body)
			require.Equal(t, !tt.wantLinger, closedWithin(conn, br, 500*time.Millisecond))
		})
	}
}
