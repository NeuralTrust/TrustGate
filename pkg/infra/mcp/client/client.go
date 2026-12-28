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

package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	appmcp "github.com/NeuralTrust/TrustGate/pkg/app/mcp"
	"github.com/NeuralTrust/TrustGate/pkg/infra/netguard"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	clientName    = "trustgate"
	clientVersion = "1.0"

	responseHeaderTimeout = 30 * time.Second
)

// legacyProtocolVersions are offered, newest first, when an upstream rejects
// the initialize handshake with HTTP 400. The SDK only ever offers 2025-11-25
// on its own legacy path, so that revision is already covered by the first
// attempt and is absent here.
var legacyProtocolVersions = []string{
	"2025-06-18",
	"2025-03-26",
	"2024-11-05",
}

// upstreamTransport serves fixed registry URLs. They are set by a tenant admin,
// so they go through the shared outbound guard and reach private addresses only
// where OUTBOUND_ALLOW_PRIVATE_NETWORKS allows it.
var upstreamTransport = newUpstreamTransport(netguard.Shared().DialContext, false)

// restrictedUpstreamTransport serves targets whose URL came out of per-user
// variable substitution (Target.RestrictPrivateNetwork). Its dialer resolves the
// host itself and refuses every non-public address, then connects to the very
// address it checked — so neither an IP literal that slipped past validation
// nor a hostname that rebinds to a private address between check and dial can reach the
// gateway's network. Restricted targets always dial directly, never through an
// environment proxy.
var restrictedUpstreamTransport = newUpstreamTransport(dialPublicOnly, true)

func newUpstreamTransport(dial func(context.Context, string, string) (net.Conn, error), direct bool) http.RoundTripper {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return http.DefaultTransport
	}
	cloned := t.Clone()
	cloned.ResponseHeaderTimeout = responseHeaderTimeout
	if dial != nil {
		cloned.DialContext = dial
	}
	if direct {
		cloned.Proxy = nil
	}
	return cloned
}

func transportFor(target appmcp.Target) http.RoundTripper {
	if target.RestrictPrivateNetwork {
		return restrictedUpstreamTransport
	}
	return upstreamTransport
}

// errPrivateUpstreamAddress is the dial-time refusal for a restricted target.
// It names the host but never the resolved address, which would map the
// gateway's own network for the caller.
var errPrivateUpstreamAddress = errors.New("upstream host resolves to a private, loopback, link-local or otherwise non-public address")

// publicDialer mirrors http.DefaultTransport's dialer settings.
var publicDialer = &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}

// dialPublicOnly is the DialContext of restrictedUpstreamTransport. Every
// address the host resolves to must be public unicast — one private answer in a
// mixed set refuses the whole dial, since an attacker controls the answer set —
// and the connection is made to a checked address, never to the name again.
func dialPublicOnly(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := resolveHost(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if !isPublicUnicast(ip) {
			return nil, fmt.Errorf("%w: %s", errPrivateUpstreamAddress, host)
		}
	}
	var lastErr error
	for _, ip := range ips {
		conn, dialErr := publicDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func resolveHost(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no addresses found for %s", host)
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// isPublicUnicast reports whether ip is an address a per-user upstream may
// legitimately live at: globally routable unicast, nothing else.
func isPublicUnicast(ip net.IP) bool { return netguard.IsPublicUnicast(ip) }

type Client struct{}

func New() *Client { return &Client{} }

type Session struct {
	cs            *sdk.ClientSession
	connection    sdk.Connection
	url           string
	mu            sync.RWMutex
	closed        bool
	nextOperation uint64
	operations    map[uint64]context.CancelCauseFunc
	closeDone     chan struct{}
}

var errSessionClosed = errors.New("mcp client session is closed")

var _ appmcp.Upstream = (*Session)(nil)

func (c *Client) Connect(ctx context.Context, target appmcp.Target) (*Session, error) {
	cs, attempt, err := c.connect(ctx, target, false, "")
	if err == nil {
		return cs, nil
	}
	if ctx.Err() != nil ||
		!attempt.discoverLegacyCandidate.Load() ||
		!attempt.initializeBadRequest.Load() {
		return nil, wrapUnreachable(target.URL, err)
	}

	legacyErr := err
	for _, protocolVersion := range legacyProtocolVersions {
		cs, attempt, err = c.connect(ctx, target, true, protocolVersion)
		if err == nil {
			return cs, nil
		}
		legacyErr = fmt.Errorf("legacy handshake fallback (protocolVersion %s): %w", protocolVersion, err)
		if ctx.Err() != nil || !attempt.initializeBadRequest.Load() {
			break
		}
	}
	return nil, wrapUnreachable(target.URL, legacyErr)
}

func (c *Client) connect(
	ctx context.Context,
	target appmcp.Target,
	legacyFallback bool,
	protocolVersion string,
) (*Session, *handshakeRoundTripper, error) {
	callerCtx := ctx
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	ctx = context.WithValue(ctx, responseCancelKey{}, cancel)
	attempt := &handshakeRoundTripper{
		headers:         target.Headers,
		transport:       transportFor(target),
		legacyFallback:  legacyFallback,
		protocolVersion: protocolVersion,
	}
	transport := &sdk.StreamableClientTransport{
		Endpoint: target.URL,
		HTTPClient: &http.Client{
			Transport:     attempt,
			CheckRedirect: rejectRedirect,
		},
		DisableStandaloneSSE: true,
	}
	cli := sdk.NewClient(
		&sdk.Implementation{Name: clientName, Version: clientVersion},
		&sdk.ClientOptions{},
	)
	captured := &capturedTransport{Transport: transport}
	defer func() {
		if captured.stopClose != nil {
			captured.stopClose()
		}
	}()
	cs, err := cli.Connect(ctx, captured, nil)
	if err != nil {
		if errors.Is(context.Cause(ctx), ErrResponseTooLarge) {
			err = ErrResponseTooLarge
		}
		if attempt.unauthorizedResponses.Load() > 0 {
			err = fmt.Errorf("%w: %w", appmcp.ErrUpstreamUnauthorized, err)
		}
		err = attachNotedFailure(attempt, err)
		err = attachCallerCancellation(callerCtx, err)
		return nil, attempt, err
	}
	return &Session{cs: cs, connection: captured.connection, url: redactURL(target.URL)}, attempt, nil
}

type capturedTransport struct {
	sdk.Transport
	connection sdk.Connection
	stopClose  func() bool
}

// attachNotedFailure puts the classified dial failure back on the chain when
// the SDK's error dropped it. A failure already in the chain is left as it is.
func attachNotedFailure(attempt *handshakeRoundTripper, err error) error {
	if attempt == nil || err == nil {
		return err
	}
	noted := attempt.notedFailure.Load()
	if noted == nil {
		return err
	}
	var already *appmcp.UpstreamFailure
	if errors.As(err, &already) {
		return err
	}
	return fmt.Errorf("%w: %w", noted, err)
}

// attachCallerCancellation puts the caller's cancellation or deadline back on
// the chain when the SDK's error dropped it: closing the connection of an ended
// handshake can surface as a bare EOF, which reads as an upstream that failed.
// An answer the upstream did give keeps its own classification.
func attachCallerCancellation(ctx context.Context, err error) error {
	ctxErr := ctx.Err()
	if ctxErr == nil || errors.Is(err, ctxErr) ||
		errors.Is(err, appmcp.ErrUpstreamUnauthorized) || errors.Is(err, ErrResponseTooLarge) {
		return err
	}
	return fmt.Errorf("%w: %w", ctxErr, err)
}

func (t *capturedTransport) Connect(ctx context.Context) (sdk.Connection, error) {
	conn, err := t.Transport.Connect(ctx)
	if err == nil {
		t.connection = conn
		t.stopClose = context.AfterFunc(ctx, func() {
			// A failed handshake must not get stuck in the SDK's graceful close.
			_ = conn.Close()
		})
	}
	return conn, err
}

func (s *Session) capabilities() *sdk.ServerCapabilities {
	if res := s.cs.InitializeResult(); res != nil && res.Capabilities != nil {
		return res.Capabilities
	}
	return &sdk.ServerCapabilities{}
}

func (s *Session) SupportsResources() bool {
	if err := s.lock(); err != nil {
		return false
	}
	defer s.mu.RUnlock()
	return s.capabilities().Resources != nil
}

func (s *Session) SupportsPrompts() bool {
	if err := s.lock(); err != nil {
		return false
	}
	defer s.mu.RUnlock()
	return s.capabilities().Prompts != nil
}

func (s *Session) ListTools(ctx context.Context) ([]appmcp.Tool, error) {
	ctx, done, err := s.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	ctx, unauthorized := trackUnauthorized(ctx)
	items, err := collectPages(ctx, func(cursor string) ([]*sdk.Tool, string, error) {
		page, err := s.cs.ListTools(ctx, &sdk.ListToolsParams{Cursor: cursor})
		if err != nil {
			return nil, "", mapSessionError(ctx, err, unauthorized)
		}
		return page.Tools, page.NextCursor, nil
	})
	if err != nil {
		return nil, fmt.Errorf("mcp client: tools/list: %w", err)
	}
	return mapItems[appmcp.Tool]("tools/list", items)
}

func (s *Session) CallTool(ctx context.Context, name string, arguments json.RawMessage) (json.RawMessage, error) {
	ctx, done, err := s.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	ctx, unauthorized := trackUnauthorized(ctx)
	params := &sdk.CallToolParams{Name: name}
	if len(arguments) > 0 {
		params.Arguments = arguments
	}
	res, err := s.cs.CallTool(ctx, params)
	if err != nil {
		return nil, mapSessionError(ctx, err, unauthorized)
	}
	return marshalResult("tools/call", res)
}

func (s *Session) ListResources(ctx context.Context) ([]appmcp.Resource, error) {
	ctx, done, err := s.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	if s.capabilities().Resources == nil {
		return nil, nil
	}
	ctx, unauthorized := trackUnauthorized(ctx)
	items, err := collectPages(ctx, func(cursor string) ([]*sdk.Resource, string, error) {
		page, err := s.cs.ListResources(ctx, &sdk.ListResourcesParams{Cursor: cursor})
		if err != nil {
			return nil, "", mapSessionError(ctx, err, unauthorized)
		}
		return page.Resources, page.NextCursor, nil
	})
	if err != nil {
		return nil, fmt.Errorf("mcp client: resources/list: %w", err)
	}
	return mapItems[appmcp.Resource]("resources/list", items)
}

func (s *Session) ListResourceTemplates(ctx context.Context) ([]appmcp.ResourceTemplate, error) {
	ctx, done, err := s.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	if s.capabilities().Resources == nil {
		return nil, nil
	}
	ctx, unauthorized := trackUnauthorized(ctx)
	items, err := collectPages(ctx, func(cursor string) ([]*sdk.ResourceTemplate, string, error) {
		page, err := s.cs.ListResourceTemplates(ctx, &sdk.ListResourceTemplatesParams{Cursor: cursor})
		if err != nil {
			return nil, "", mapSessionError(ctx, err, unauthorized)
		}
		return page.ResourceTemplates, page.NextCursor, nil
	})
	if err != nil {
		return nil, fmt.Errorf("mcp client: resources/templates/list: %w", err)
	}
	return mapItems[appmcp.ResourceTemplate]("resources/templates/list", items)
}

func (s *Session) ReadResource(ctx context.Context, uri string) (json.RawMessage, error) {
	ctx, done, err := s.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	if s.capabilities().Resources == nil {
		return nil, fmt.Errorf("%w: resources/read: %s", appmcp.ErrNotSupported, s.url)
	}
	ctx, unauthorized := trackUnauthorized(ctx)
	res, err := s.cs.ReadResource(ctx, &sdk.ReadResourceParams{URI: uri})
	if err != nil {
		return nil, mapSessionError(ctx, err, unauthorized)
	}
	return marshalResult("resources/read", res)
}

func (s *Session) ListPrompts(ctx context.Context) ([]appmcp.Prompt, error) {
	ctx, done, err := s.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	if s.capabilities().Prompts == nil {
		return nil, nil
	}
	ctx, unauthorized := trackUnauthorized(ctx)
	items, err := collectPages(ctx, func(cursor string) ([]*sdk.Prompt, string, error) {
		page, err := s.cs.ListPrompts(ctx, &sdk.ListPromptsParams{Cursor: cursor})
		if err != nil {
			return nil, "", mapSessionError(ctx, err, unauthorized)
		}
		return page.Prompts, page.NextCursor, nil
	})
	if err != nil {
		return nil, fmt.Errorf("mcp client: prompts/list: %w", err)
	}
	return mapItems[appmcp.Prompt]("prompts/list", items)
}

func (s *Session) GetPrompt(ctx context.Context, name string, arguments map[string]string) (json.RawMessage, error) {
	ctx, done, err := s.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	if s.capabilities().Prompts == nil {
		return nil, fmt.Errorf("%w: prompts/get: %s", appmcp.ErrNotSupported, s.url)
	}
	ctx, unauthorized := trackUnauthorized(ctx)
	res, err := s.cs.GetPrompt(ctx, &sdk.GetPromptParams{Name: name, Arguments: arguments})
	if err != nil {
		return nil, mapSessionError(ctx, err, unauthorized)
	}
	return marshalResult("prompts/get", res)
}

func (s *Session) Ping(ctx context.Context) error {
	ctx, done, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer done()
	ctx, unauthorized := trackUnauthorized(ctx)
	return mapSessionError(ctx, s.cs.Ping(ctx, nil), unauthorized)
}

type unauthorizedTrackerKey struct{}

type refusalTrackerKey struct{}

type refusalTracker struct {
	mu     sync.Mutex
	status int
}

func (t *refusalTracker) record(status int) {
	t.mu.Lock()
	t.status = status
	t.mu.Unlock()
}

func (t *refusalTracker) recorded() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.status
}

func trackUnauthorized(ctx context.Context) (context.Context, *atomic.Bool) {
	tracker := &atomic.Bool{}
	ctx = context.WithValue(ctx, refusalTrackerKey{}, &refusalTracker{})
	return context.WithValue(ctx, unauthorizedTrackerKey{}, tracker), tracker
}

func mapSessionError(ctx context.Context, err error, unauthorized *atomic.Bool) error {
	if err != nil && errors.Is(context.Cause(ctx), ErrResponseTooLarge) {
		return ErrResponseTooLarge
	}
	if err != nil && unauthorized.Load() {
		return fmt.Errorf("%w: %w", appmcp.ErrUpstreamUnauthorized, err)
	}
	mapped := mapRPCError(err)
	if mapped == nil || (appmcp.IsRPCError(mapped) && !isTransportRejection(err)) {
		return mapped
	}
	// The SDK reduces an HTTP error status with no JSON-RPC error to the
	// status text, or to "rejected by transport" for 429 and 5xx. A 404 on a
	// known session is an expired session, not a refusal.
	if errors.Is(err, sdk.ErrSessionMissing) {
		return mapped
	}
	if tracker, ok := ctx.Value(refusalTrackerKey{}).(*refusalTracker); ok {
		if status := tracker.recorded(); status != 0 {
			return &appmcp.UpstreamStatusError{Status: status, Err: mapped}
		}
	}
	return mapped
}

func (s *Session) lock() error {
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return errSessionClosed
	}
	return nil
}

func (s *Session) begin(ctx context.Context) (context.Context, func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, nil, errSessionClosed
	}
	ctx, cancel := context.WithCancelCause(ctx)
	ctx = context.WithValue(ctx, responseCancelKey{}, cancel)
	if s.operations == nil {
		s.operations = make(map[uint64]context.CancelCauseFunc)
	}
	s.nextOperation++
	id := s.nextOperation
	s.operations[id] = cancel
	return ctx, func() {
		cancel(nil)
		s.mu.Lock()
		delete(s.operations, id)
		s.mu.Unlock()
	}, nil
}

func (s *Session) Close(ctx context.Context) {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		s.closeDone = make(chan struct{})
		for _, cancel := range s.operations {
			cancel(errSessionClosed)
		}
		go func() {
			// Close the transport first: the SDK graceful close otherwise waits for peers that ignore cancellation.
			_ = s.connection.Close()
			// The public Upstream close port cannot return the SDK teardown error.
			_ = s.cs.Close()
			close(s.closeDone)
		}()
	}
	done := s.closeDone
	s.mu.Unlock()
	timer := time.NewTimer(sessionCloseTimeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-ctx.Done():
	case <-timer.C:
	}
}

func marshalResult(method string, res any) (json.RawMessage, error) {
	raw, err := json.Marshal(res)
	if err != nil {
		return nil, fmt.Errorf("mcp client: %s: encode result: %w", method, err)
	}
	return raw, nil
}
