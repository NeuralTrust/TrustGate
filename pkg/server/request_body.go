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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/api/handler/http/httpio"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
	"github.com/gofiber/fiber/v2"
	"github.com/valyala/fasthttp"
)

const (
	defaultBodyLimit = 8 << 20

	// The part of a proxy request body read before the request is
	// authenticated. It is never charged to the budget.
	unbudgetedBodyBytes = defaultBodyLimit

	bodyBudgetWait = 5 * time.Second

	// Past its unbudgeted part a body must keep arriving, within bodyGrace and
	// then at minBodyRate (about 2 Mbit/s) on average, or it is refused and its
	// reservation returned: a client that stalls cannot sit on the budget.
	bodyGrace   = 10 * time.Second
	minBodyRate = 256 << 10

	// A body of unknown length, and a decoding, are read and charged in blocks
	// of this size.
	tailBlock = 1 << 20

	// A refusal sent to an authenticated request whose client is still
	// uploading is followed by draining the rest of the body, at the body pace
	// and up to lingerBytes, on at most maxLingering connections: closing on
	// unread data makes the kernel reset the connection, and a client that
	// uploads before it reads would lose the answer.
	maxLingering = 192
	lingerBytes  = 2 * config.ProxyRequestBodyLimit
)

var (
	errBodyTooLarge  = errors.New("request body exceeds the limit")
	errBodyBudget    = errors.New("request body budget exhausted")
	errBodyTruncated = errors.New("request body shorter than its Content-Length")
	errBodyStalled   = errors.New("request body not received in time")
	errBodyUnread    = errors.New("request body is read once the request is authenticated")
	errDecodeLater   = errors.New("decoded body is decoded once the request is authenticated")
)

func bodyLimitFor(name string, cfg config.ServerConfig) int {
	if name == ProxyServerName {
		return cfg.ProxyBodyLimitBytes()
	}
	return defaultBodyLimit
}

func tooLargeMessage(limit int) string {
	switch {
	case limit >= 1<<20 && limit%(1<<20) == 0:
		return fmt.Sprintf("request body too large (max %d MiB)", limit>>20)
	case limit >= 1<<10 && limit%(1<<10) == 0:
		return fmt.Sprintf("request body too large (max %d KiB)", limit>>10)
	default:
		return fmt.Sprintf("request body too large (max %d bytes)", limit)
	}
}

// bodyBudget bounds the memory large request bodies hold at once. It admits by
// size rather than in arrival order, so a large body waiting for room never
// holds back a smaller one that fits. A body read in blocks waits holding what
// it was charged for its earlier ones; when every byte in use is held by such
// waiters none of them can finish, so one of them is refused at once instead,
// whenever that happens. An owner (a tenant) holding budget for one body may
// hold at most half of it for all of its bodies, so no single owner can take
// all of it from the others; its first body may still use all of it.
type bodyBudget struct {
	mu          sync.Mutex
	size        int64
	used        int64
	waitingHeld int64
	byOwner     map[string]int64
	// waitingByOwner is the part of waitingHeld each owner's waiting bodies
	// hold.
	waitingByOwner map[string]int64
	// waiters are the bodies waiting, so a woken one that now fits, and has
	// not yet taken its bytes, is not counted as stuck.
	waiters map[*bodyWaiter]struct{}
	freed   chan struct{}
	wait    time.Duration
}

// bodyWaiter is a body waiting for n more bytes while it holds held.
type bodyWaiter struct {
	owner   string
	n, held int64
}

func newBodyBudget(size int64, wait time.Duration) *bodyBudget {
	return &bodyBudget{
		size:           size,
		byOwner:        make(map[string]int64),
		waitingByOwner: make(map[string]int64),
		waiters:        make(map[*bodyWaiter]struct{}),
		freed:          make(chan struct{}),
		wait:           wait,
	}
}

// fits reports whether n more bytes can be charged to a body of owner that
// already holds held. Called with mu held.
func (b *bodyBudget) fits(owner string, n, held int64) bool {
	if b.used+n > b.size {
		return false
	}
	if owner == "" {
		return true
	}
	mine := b.byOwner[owner]
	return mine == held || mine+n <= b.size/2
}

// take charges n bytes to a body of owner that already holds held, waiting a
// bounded time for them when wait is set.
func (b *bodyBudget) take(ctx context.Context, owner string, n, held int64, wait bool) bool {
	if n <= 0 {
		return true
	}
	var timeout <-chan time.Time
	me := &bodyWaiter{owner: owner, n: n, held: held}
	registered := false
	defer func() {
		if registered {
			b.mu.Lock()
			b.unregister(me)
			// Other waiters may have kept waiting on this one going on; they
			// look again now that it has taken its bytes or given up.
			if len(b.waiters) > 0 {
				b.wake()
			}
			b.mu.Unlock()
		}
	}()
	for {
		b.mu.Lock()
		if b.fits(owner, n, held) {
			b.used += n
			if owner != "" {
				b.byOwner[owner] += n
			}
			b.mu.Unlock()
			return true
		}
		freed := b.freed
		if !wait || b.wait <= 0 {
			b.mu.Unlock()
			return false
		}
		if b.circle(me, registered) {
			if registered {
				b.unregister(me)
				registered = false
			}
			b.mu.Unlock()
			return false
		}
		if !registered {
			b.waitingHeld += held
			if owner != "" {
				b.waitingByOwner[owner] += held
			}
			b.waiters[me] = struct{}{}
			registered = true
			timer := time.NewTimer(b.wait)
			defer timer.Stop()
			timeout = timer.C
		}
		b.mu.Unlock()
		select {
		case <-freed:
		case <-timeout:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

// circle reports whether body w can only get its bytes from bodies that are
// themselves waiting: all the budget in use, or, when only its owner's share
// stands in the way, all its owner's share, is held by waiters, and no other
// waiter can go on. Called with mu held.
func (b *bodyBudget) circle(w *bodyWaiter, registered bool) bool {
	if w.held <= 0 {
		return false
	}
	extra := w.held
	if registered {
		extra = 0
	}
	stuck := b.waitingHeld+extra >= b.used ||
		w.owner != "" && b.used+w.n <= b.size && b.waitingByOwner[w.owner]+extra >= b.byOwner[w.owner]
	if !stuck {
		return false
	}
	for other := range b.waiters {
		if other != w && b.fits(other.owner, other.n, other.held) {
			return false
		}
	}
	return true
}

// unregister undoes a waiting body's registration. Called with mu held.
func (b *bodyBudget) unregister(w *bodyWaiter) {
	delete(b.waiters, w)
	b.waitingHeld -= w.held
	if w.owner != "" {
		b.waitingByOwner[w.owner] -= w.held
		if b.waitingByOwner[w.owner] <= 0 {
			delete(b.waitingByOwner, w.owner)
		}
	}
}

func (b *bodyBudget) give(owner string, n int64) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	b.used -= n
	if owner != "" {
		b.byOwner[owner] -= n
		if b.byOwner[owner] <= 0 {
			delete(b.byOwner, owner)
		}
	}
	b.wake()
	b.mu.Unlock()
}

// wake wakes every waiting body. Called with mu held.
func (b *bodyBudget) wake() {
	close(b.freed)
	b.freed = make(chan struct{})
}

func (b *bodyBudget) available() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.size - b.used
}

// proxyBody reads the request bodies of the LLM proxy listener, which streams
// them: up to unbudgetedBodyBytes before the request is authenticated, and the
// rest once DeferredBody runs after it.
type proxyBody struct {
	limit     int
	free      int
	grace     time.Duration
	rate      int64
	wait      time.Duration
	budget    *bodyBudget
	slots     chan struct{}
	lingering chan struct{}
	logger    *slog.Logger
}

// proxyBodyOption overrides one of a proxyBody's defaults. An option given a
// value that is not positive keeps the default.
type proxyBodyOption func(*proxyBody)

// withUnbudgeted sets how much of a body is read before authentication.
func withUnbudgeted(n int) proxyBodyOption {
	return func(p *proxyBody) {
		if n > 0 {
			p.free = n
		}
	}
}

// withPace sets the grace a body has before it must keep arriving at rate
// bytes a second.
func withPace(grace time.Duration, rate int64) proxyBodyOption {
	return func(p *proxyBody) {
		if grace > 0 {
			p.grace = grace
		}
		if rate > 0 {
			p.rate = rate
		}
	}
}

// withBudgetWait sets how long a body waits for the budget before a 503.
func withBudgetWait(d time.Duration) proxyBodyOption {
	return func(p *proxyBody) {
		if d > 0 {
			p.wait = d
		}
	}
}

// withDecodeSlots sets how many decodings run at once.
func withDecodeSlots(n int) proxyBodyOption {
	return func(p *proxyBody) {
		if n > 0 {
			p.slots = make(chan struct{}, n)
		}
	}
}

// withNoLingering drains no refused connection: each is closed at once.
func withNoLingering() proxyBodyOption {
	return func(p *proxyBody) { p.lingering = make(chan struct{}) }
}

func newProxyBody(limit int, budgetBytes int64, logger *slog.Logger, opts ...proxyBodyOption) *proxyBody {
	p := &proxyBody{
		limit:     limit,
		free:      min(unbudgetedBodyBytes, limit),
		grace:     bodyGrace,
		rate:      minBodyRate,
		wait:      bodyBudgetWait,
		slots:     make(chan struct{}, maxConcurrentDecodes),
		lingering: make(chan struct{}, maxLingering),
		logger:    logger,
	}
	for _, opt := range opts {
		opt(p)
	}
	p.budget = newBodyBudget(budgetBytes, p.wait)
	return p
}

// requestBody is what one proxy request holds: its body's first bytes and its
// share of the budget. It is registered as a user value, which fasthttp closes
// when it resets the request, once the response is written.
type requestBody struct {
	owner         *proxyBody
	head          []byte
	held          int64
	declared      int
	coding        string
	authenticated bool
	// tenant owns the budget the body holds; it is set once the request is
	// authenticated, before anything is charged.
	tenant string

	// stream is the part of the body not yet read; pace counts what was read
	// of it past head.
	stream io.Reader
	pace   pacedReader

	// placeholder is the request's body while DeferredBody has not read it.
	placeholder unreadBody
	decodeLater bool
}

type requestBodyKey struct{}

func (b *requestBody) charge(ctx context.Context, n int64, wait bool) bool {
	if !b.owner.budget.take(ctx, b.tenant, n, b.held, wait) {
		return false
	}
	b.held += n
	return true
}

// grow charges n more bytes of a body being read, waiting a bounded time for
// them. The wait does not count against the pace the body must keep.
func (b *requestBody) grow(ctx context.Context, n int) error {
	start := time.Now()
	ok := b.charge(ctx, int64(n), true)
	b.pace.start = b.pace.start.Add(time.Since(start))
	if !ok {
		return errBodyBudget
	}
	return nil
}

func (b *requestBody) refund(n int64) {
	n = min(n, b.held)
	if n > 0 {
		b.owner.budget.give(b.tenant, n)
		b.held -= n
	}
}

func (b *requestBody) trimTo(n int64) {
	b.refund(b.held - max(0, n))
}

func (b *requestBody) Close() error {
	b.refund(b.held)
	return nil
}

type readDeadliner interface {
	SetReadDeadline(time.Time) error
}

// pacedReader moves the read deadline as a body arrives: grace from start,
// plus the time minimum-rate transfer of what was read so far would take.
type pacedReader struct {
	r        io.Reader
	conn     readDeadliner
	start    time.Time
	grace    time.Duration
	rate     int64
	read     int64
	deadline time.Time
}

func (p *pacedReader) Read(b []byte) (int, error) {
	p.deadline = p.start.Add(p.grace + time.Duration(p.read*int64(time.Second)/p.rate))
	if err := p.conn.SetReadDeadline(p.deadline); err != nil {
		return 0, err
	}
	n, err := p.r.Read(b)
	p.read += int64(n)
	if err != nil && !errors.Is(err, io.EOF) && !time.Now().Before(p.deadline) {
		err = errBodyStalled
	}
	return n, err
}

// readPast appends what r sends to buf until r ends or buf holds more than n
// bytes, which over reports. Reading one byte past n is what tells a body that
// ends exactly at n from a larger one. buf grows only as bytes arrive.
func readPast(r io.Reader, buf []byte, n int) (out []byte, over bool, err error) {
	for len(buf) <= n {
		if len(buf) == cap(buf) {
			grown := make([]byte, len(buf), min(n+1, max(2*cap(buf), 4<<10)))
			copy(grown, buf)
			buf = grown
		}
		m, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+m]
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return buf, false, err
		}
	}
	return buf, len(buf) > n, nil
}

// readTail reads the rest of a body whose first bytes are head, refusing more
// than limit in all. It reads into blocks, each charged through grow before it
// is read, and copies them once into a body of exact length. The copy is
// charged too, as it is held alongside the blocks: what was charged in all is
// twice the tail read. The caller trims the charge once the blocks are
// dropped. release, when not nil, runs once r has ended and before the copy.
func readTail(r io.Reader, head []byte, limit int, grow func(int) error, release func()) ([]byte, error) {
	total, charged := len(head), 0
	if total > limit {
		return nil, errBodyTooLarge
	}
	var blocks [][]byte
	for {
		size := min(tailBlock, limit-total)
		if err := grow(size); err != nil {
			return nil, err
		}
		charged += size
		block, over, err := readPast(r, make([]byte, 0, size+1), size)
		if err != nil {
			return nil, err
		}
		blocks = append(blocks, block)
		total += len(block)
		if total > limit {
			return nil, errBodyTooLarge
		}
		if !over {
			break
		}
	}
	if release != nil {
		release()
	}
	if copied := 2*(total-len(head)) - charged; copied > 0 {
		if err := grow(copied); err != nil {
			return nil, err
		}
	}
	body := make([]byte, 0, total)
	body = append(body, head...)
	for i, block := range blocks {
		body = append(body, block...)
		blocks[i] = nil
	}
	return body, nil
}

// admit reads a proxy request body before anything else runs. A body that fits
// the unbudgeted part is read whole, as the listener read every body before; a
// larger one is left for DeferredBody, and is unreadable to any handler that
// runs without it.
func (p *proxyBody) admit() fiber.Handler {
	return func(c *fiber.Ctx) error {
		req := c.Request()
		if !req.IsBodyStream() {
			return p.admitWithoutBody(c)
		}
		body := &requestBody{owner: p, declared: req.Header.ContentLength(), stream: req.BodyStream()}
		c.Context().SetUserValue(requestBodyKey{}, body)
		if body.declared > p.limit {
			return p.refuse(c, body, errBodyTooLarge)
		}
		coding, err := requestContentCoding(&req.Header)
		if err != nil {
			c.Context().SetConnectionClose()
			return p.reject(c, fiber.StatusUnsupportedMediaType, "unsupported_content_encoding", errcode.UnsupportedEncoding, err.Error(), coding)
		}
		body.coding = coding
		if coding == "" {
			req.Header.Del(fiber.HeaderContentEncoding)
		}

		var buf []byte
		over := body.declared > p.free
		if body.declared >= 0 {
			buf = make([]byte, min(body.declared, p.free))
			if _, err = io.ReadFull(body.stream, buf); errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
				err = errBodyTruncated
			}
		} else {
			buf, over, err = readPast(body.stream, nil, p.free)
		}
		body.head = buf
		if err != nil {
			return p.refuse(c, body, err)
		}

		if over {
			req.SetBodyStream(&body.placeholder, body.declared)
			return p.afterDeferred(c, body, c.Next())
		}
		body.stream = nil
		req.SetBodyRaw(buf)
		if body.declared < 0 && len(buf) == 0 {
			req.Header.SetContentLength(0)
		}
		if coding != "" {
			if answered, err := p.decode(c, body, false); answered {
				return err
			}
			if body.decodeLater {
				return p.afterDeferred(c, body, c.Next())
			}
		}
		return c.Next()
	}
}

// admitWithoutBody checks the Content-Encoding of a request fasthttp did not
// stream, which it does only for one without a body.
func (p *proxyBody) admitWithoutBody(c *fiber.Ctx) error {
	req := c.Request()
	coding, err := requestContentCoding(&req.Header)
	if err != nil {
		return p.reject(c, fiber.StatusUnsupportedMediaType, "unsupported_content_encoding", errcode.UnsupportedEncoding, err.Error(), coding)
	}
	req.Header.Del(fiber.HeaderContentEncoding)
	return c.Next()
}

// unreadBody is a request's body while DeferredBody has not read it: reading
// it fails, and is recorded, so a handler that runs without DeferredBody never
// reads part of a body and its request gets the 413 the body would.
type unreadBody struct {
	read bool
}

func (u *unreadBody) Read([]byte) (int, error) {
	u.read = true
	return 0, errBodyUnread
}

// DeferredBodyMiddleware reads, once the request is authenticated, the rest of
// a proxy request body too large to read before, against the listener's
// budget, and decodes a compressed one. It goes right after the middleware
// that authenticates the request and before the first one that reads the body.
// It lives here rather than in pkg/api/middleware because it shares the state
// the listener's body reader keeps for the request.
type DeferredBodyMiddleware struct {
	tenant func(*fiber.Ctx) string
}

// NewDeferredBodyMiddleware returns the middleware; tenant names who owns an
// authenticated request, for the share of the budget one owner may hold. A nil
// tenant, or an empty name, leaves the request without a share.
func NewDeferredBodyMiddleware(tenant func(*fiber.Ctx) string) *DeferredBodyMiddleware {
	return &DeferredBodyMiddleware{tenant: tenant}
}

func (m *DeferredBodyMiddleware) Middleware() fiber.Handler {
	return func(c *fiber.Ctx) error {
		body, ok := c.Context().UserValue(requestBodyKey{}).(*requestBody)
		if !ok {
			return c.Next()
		}
		body.authenticated = true
		if m.tenant != nil {
			body.tenant = m.tenant(c)
		}
		p := body.owner
		switch {
		case body.stream != nil:
			if answered, err := p.readRest(c, body); answered {
				return err
			}
		case body.decodeLater:
			body.decodeLater = false
			c.Request().SetBodyRaw(body.head)
			if answered, err := p.decode(c, body, true); answered {
				return err
			}
		}
		return c.Next()
	}
}

// readRest reads the rest of a body. One of known length reserves all of it
// before reading, waiting a bounded time, since that is what it allocates; one
// sent chunked is charged block by block as it arrives.
func (p *proxyBody) readRest(c *fiber.Ctx, body *requestBody) (bool, error) {
	if body.declared >= 0 && !body.charge(c.Context(), int64(body.declared-p.free), true) {
		return true, p.refuse(c, body, errBodyBudget)
	}
	body.pace = pacedReader{r: body.stream, conn: c.Context(), start: time.Now(), grace: p.grace, rate: p.rate}
	r := &body.pace
	var data []byte
	var err error
	if body.declared >= 0 {
		data = make([]byte, body.declared)
		n := copy(data, body.head)
		if _, err = io.ReadFull(r, data[n:]); errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			err = errBodyTruncated
		}
	} else {
		grow := func(n int) error { return body.grow(c.Context(), n) }
		data, err = readTail(r, body.head, p.limit, grow, func() { body.stream = nil })
	}
	if err != nil {
		return true, p.refuse(c, body, err)
	}
	body.stream, body.head = nil, nil
	body.trimTo(int64(len(data) - p.free))
	c.Request().SetBodyRaw(data)
	if body.coding == "" {
		return false, nil
	}
	return p.decode(c, body, true)
}

// decode replaces a compressed body with its decoding. The decoding's first
// free bytes cost nothing. Past them, before the request is authenticated, the
// body is left for DeferredBody; after, each block is charged to the budget.
func (p *proxyBody) decode(c *fiber.Ctx, body *requestBody, authenticated bool) (bool, error) {
	req := c.Request()
	raw := req.Body()
	if len(raw) == 0 {
		req.Header.Del(fiber.HeaderContentEncoding)
		return false, nil
	}
	select {
	case p.slots <- struct{}{}:
	default:
		c.Set(fiber.HeaderRetryAfter, "1")
		return true, p.reject(c, fiber.StatusServiceUnavailable, "decoder_busy", errcode.ServiceUnavailable, "too many compressed requests in flight", body.coding)
	}
	rawLen := len(raw)
	grow, release := decodeLater, func() {}
	if authenticated {
		grow = func(n int) error { return p.growDecoding(c.Context(), body, n) }
		release = func() { p.dropCompressed(req, body, rawLen) }
	}
	decoded, err := decodeBody(raw, decoders[body.coding], p.limit, p.free, grow, release)
	<-p.slots
	switch {
	case errors.Is(err, errDecodeLater):
		body.decodeLater = true
		req.SetBodyStream(&body.placeholder, rawLen)
		return false, nil
	case errors.Is(err, errBodyTooLarge), errors.Is(err, errBodyBudget):
		return true, p.refuse(c, body, err)
	case err != nil:
		return true, p.reject(c, fiber.StatusBadRequest, "invalid_compressed_body", errcode.InvalidRequestBody, "invalid compressed request body", body.coding, slog.String("cause", err.Error()))
	}
	body.trimTo(int64(len(decoded) - p.free))
	body.head = nil
	req.SetBodyRaw(decoded)
	req.Header.Del(fiber.HeaderContentEncoding)
	req.Header.SetContentLength(len(decoded))
	return false, nil
}

// growDecoding charges a block of a decoding. It waits for the budget without
// its decoder slot, so a decoding waiting for memory never holds one back.
// Taking the slot back blocks without a bound, but briefly: a slot holder
// never waits.
func (p *proxyBody) growDecoding(ctx context.Context, body *requestBody, n int) error {
	if body.charge(ctx, int64(n), false) {
		return nil
	}
	<-p.slots
	err := body.grow(ctx, n)
	p.slots <- struct{}{}
	return err
}

// decodeLater stops a decoding before authentication once it passes the free
// part. What was decoded is dropped and decoded again after authentication:
// nothing is held for a request that may still be refused.
func decodeLater(int) error { return errDecodeLater }

// dropCompressed lets go of a compressed body of rawLen bytes once it is
// decoded, with what it was charged past the free part, before the decoding
// is copied: a body's peak charge is then what a raw body of its decoded size
// costs.
func (p *proxyBody) dropCompressed(req *fasthttp.Request, body *requestBody, rawLen int) {
	req.ResetBody()
	body.refund(int64(max(0, rawLen-p.free)))
}

// afterDeferred finishes a request whose body was left for DeferredBody. When a
// handler that ran without it tried to read the body, the request gets the 413
// a body over the unbudgeted part gets on a route that reads it before
// authentication. A body still unread closes the connection.
func (p *proxyBody) afterDeferred(c *fiber.Ctx, body *requestBody, err error) error {
	if body.stream == nil && !body.decodeLater {
		return err
	}
	body.decodeLater = false
	if body.stream != nil {
		c.Context().SetConnectionClose()
	}
	if body.placeholder.read {
		return p.reject(c, fiber.StatusRequestEntityTooLarge, errTooLargeName, errcode.RequestTooLarge, tooLargeMessage(p.free), body.coding)
	}
	return err
}

func (p *proxyBody) reject(c *fiber.Ctx, status int, legacy string, code errcode.Code, message, coding string, attrs ...any) error {
	return rejectBody(c, p.logger, status, legacy, code, message, coding, attrs...)
}

// refuse answers a body that cannot be read.
func (p *proxyBody) refuse(c *fiber.Ctx, body *requestBody, err error) error {
	body.refund(body.held)
	cause := slog.String("cause", err.Error())
	var netErr net.Error
	switch {
	case errors.Is(err, errBodyTooLarge):
		return p.answer(c, body, p.reject(c, fiber.StatusRequestEntityTooLarge, errTooLargeName, errcode.RequestTooLarge, tooLargeMessage(p.limit), body.coding, cause))
	case errors.Is(err, errBodyBudget):
		c.Set(fiber.HeaderRetryAfter, retryAfter())
		return p.answer(c, body, p.reject(c, fiber.StatusServiceUnavailable, "body_budget_exhausted", errcode.ServiceUnavailable, "too many large request bodies in flight", body.coding, cause))
	}
	if body.stream != nil {
		c.Context().SetConnectionClose()
		body.stream = nil
	}
	if errors.Is(err, errBodyStalled) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return p.reject(c, fiber.StatusRequestTimeout, "request_timeout", errcode.RequestTimeout, "request body not received in time", body.coding, cause)
	}
	return p.reject(c, fiber.StatusBadRequest, "invalid_request_body", errcode.InvalidRequestBody, "request body could not be read", body.coding, cause)
}

// answer returns err for the error handler to answer, or, when there is none,
// lingers on a body the client may still be sending.
func (p *proxyBody) answer(c *fiber.Ctx, body *requestBody, err error) error {
	if err != nil {
		return err
	}
	return p.linger(c, body)
}

// linger closes the connection of a refused request whose body is not read
// whole. For an authenticated one it first sends the answer already written
// to c from the hijacked connection, then reads and discards what the client
// still sends, at the pace a body must keep. A request not authenticated, a
// body larger than lingerBytes or a streamed answer gets the connection closed
// at once instead, as the listener closed it for a body over its limit, and so
// does an answer sent once maxLingering connections already drain.
func (p *proxyBody) linger(c *fiber.Ctx, body *requestBody) error {
	if body.stream == nil {
		return nil
	}
	body.stream = nil
	c.Context().SetConnectionClose()
	unread := lingerBytes
	if body.declared >= 0 {
		unread = body.declared - len(body.head) - int(body.pace.read)
	}
	if !body.authenticated || unread <= 0 || unread > lingerBytes || c.Response().IsBodyStream() {
		return nil
	}
	grace, rate, slots := p.grace, p.rate, p.lingering
	ctx := c.Context()
	ctx.HijackSetNoResponse(true)
	// The answer is written once the handler chain has returned, so it carries
	// what the middleware outside this one adds to it.
	ctx.Hijack(func(conn net.Conn) {
		if conn.SetWriteDeadline(time.Now().Add(grace)) != nil {
			return
		}
		ctx.Response.SetConnectionClose()
		w := bufio.NewWriter(conn)
		if ctx.Response.Write(w) != nil || w.Flush() != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			return
		}
		drain := &pacedReader{r: conn, conn: conn, start: time.Now(), grace: grace, rate: rate}
		// Best effort: a client that stops sending or a read error ends the
		// drain, and fasthttp then closes the connection.
		_, _ = io.CopyN(io.Discard, drain, int64(unread))
	})
	return nil
}

// retryAfter is the Retry-After of a request refused for want of budget: at
// least bodyBudgetWait, jittered up to twice that so retries do not arrive
// together.
func retryAfter() string {
	wait := int(bodyBudgetWait / time.Second)
	return strconv.Itoa(wait + rand.IntN(wait)) // #nosec G404 -- spreads retries, not a secret
}

// refuseOversizedExpect answers an Expect: 100-continue request whose
// Content-Length is over limit with the 413 the body would get, so the client
// is never invited to send it.
func refuseOversizedExpect(limit int) func(*fasthttp.RequestCtx) int {
	body, _ := json.Marshal(httpio.ErrorBody{Error: errTooLargeName, Message: tooLargeMessage(limit), Code: string(errcode.RequestTooLarge)}) // a struct of strings: it cannot fail
	return func(ctx *fasthttp.RequestCtx) int {
		if ctx.Request.Header.ContentLength() <= limit {
			return fasthttp.StatusContinue
		}
		ctx.Response.Header.SetContentType(fiber.MIMEApplicationJSON)
		ctx.Response.Header.Set(errcode.Header, string(errcode.RequestTooLarge))
		ctx.Response.SetBody(body)
		return fasthttp.StatusRequestEntityTooLarge
	}
}
