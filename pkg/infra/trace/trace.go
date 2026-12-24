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

package trace

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/google/uuid"
)

type Metadata struct {
	GatewayID string
	// GatewayMCPHost is the host the resolved gateway's MCP plane is published
	// on (Gateway.MCPHost under MCP_BASE_DOMAIN), never the Host the client
	// sent; empty when it cannot be computed.
	GatewayMCPHost string
	TenantID       string
	ConsumerID     string
	ConsumerName   string
	AuthID         string
	Path           string
	Method         string
	IP             string
	SessionID      string
	Kind           string
	// ClientTraceID is the trace-id of the client's traceparent and
	// MCPSessionID the Mcp-Session-Id of an MCP request; empty when the client
	// sent none or sent an invalid one.
	ClientTraceID string
	MCPSessionID  string
	// AuthKind is what kind of key AuthID is: AuthKindPersonal for a key a
	// user owns, AuthKindApplication for any other api key; empty for any
	// other credential.
	AuthKind string
	// AuthGroupID is the directory group a group key is held for, which the
	// request's spend is attributed to. Empty for every other auth.
	AuthGroupID string
	// RetentionWindow is the plan's trace-retention window, zero when the
	// gateway carries no stamp. The window travels rather than a computed
	// expiry so the builder derives the expiry from the same timestamp it
	// records as the event's, keeping the two from drifting apart.
	RetentionWindow  time.Duration
	RetentionPlan    string
	PrincipalSubject string
	PrincipalMethod  string
	PrincipalEmail   string
	// EndUser is the person a client application says it was serving, read
	// from the headers that application forwards. It is telemetry only and
	// deliberately separate from the Principal* fields above: the principal is
	// who the gateway authenticated and is what authorizes the request, while
	// this is an unverified claim by whoever holds the credential. Attributing
	// a request to it is useful; deciding anything with it is not.
	EndUser *EndUser
}

// EndUser is a client-declared end user. Every field is optional — front-ends
// forward different subsets — and none of them is verified.
type EndUser struct {
	ID    string
	Email string
	Name  string
	Role  string
	// Source names the convention the values were read from (e.g. "open_webui").
	Source string
}

type RequestTrace struct {
	traceID   string
	meta      Metadata
	startedAt time.Time

	requestTracesEnabled atomic.Bool
	pluginTracesEnabled  atomic.Bool

	pending  int64
	emitOnce sync.Once
	metaTool atomic.Bool
	models   atomic.Bool

	mu           sync.Mutex
	endedAt      time.Time
	spans        []*Span
	emitFn       func()
	statusReason string
}

func New(traceID string, meta Metadata) *RequestTrace {
	if traceID == "" {
		traceID = uuid.New().String()
	}
	t := &RequestTrace{
		traceID:   traceID,
		meta:      meta,
		startedAt: time.Now(),
		pending:   1,
	}
	t.requestTracesEnabled.Store(true)
	t.pluginTracesEnabled.Store(true)
	return t
}

// OnComplete registers the callback fired once the request and all of its
// asynchronous spans (e.g. post_response plugins) have finished. It must be set
// before the request hold is released via Done.
func (t *RequestTrace) OnComplete(fn func()) {
	t.mu.Lock()
	t.emitFn = fn
	t.mu.Unlock()
}

// AddAsync registers asynchronous work (a detached span) that must complete
// before the trace is published. Pair every AddAsync with a Done.
func (t *RequestTrace) AddAsync() {
	atomic.AddInt64(&t.pending, 1)
}

// Done releases one unit of outstanding work (the request hold or an async
// span). The last Done fires OnComplete exactly once.
func (t *RequestTrace) Done() {
	if atomic.AddInt64(&t.pending, -1) != 0 {
		return
	}
	t.mu.Lock()
	fn := t.emitFn
	t.mu.Unlock()
	t.emitOnce.Do(func() {
		t.End()
		if fn != nil {
			fn()
		}
	})
}

func (t *RequestTrace) TraceID() string { return t.traceID }

// MarkMetaTool records that the request was a call to one of the gateway's own
// tools, answered without reaching any upstream server.
func (t *RequestTrace) MarkMetaTool() { t.metaTool.Store(true) }

// IsMetaTool reports whether MarkMetaTool was called.
func (t *RequestTrace) IsMetaTool() bool { return t.metaTool.Load() }

// MarkModelsListing records that the request listed or described models,
// answered by the gateway without reaching any provider.
func (t *RequestTrace) MarkModelsListing() { t.models.Store(true) }

// IsModelsListing reports whether MarkModelsListing was called.
func (t *RequestTrace) IsModelsListing() bool { return t.models.Load() }

func (t *RequestTrace) Metadata() Metadata {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.meta
}

func (t *RequestTrace) SetConsumer(id, name string) {
	t.mu.Lock()
	t.meta.ConsumerID = id
	t.meta.ConsumerName = name
	t.mu.Unlock()
}

// SetSessionID records the conversation the client named. The id is cloned:
// the trace is read after the request that carried it is over.
func (t *RequestTrace) SetSessionID(id string) {
	if id == "" {
		return
	}
	t.mu.Lock()
	t.meta.SessionID = strings.Clone(id)
	t.mu.Unlock()
}

// AuthKindPersonal and AuthKindApplication are the kinds of api key a request
// is attributed to: one a user owns (their personal key or a group key), and
// one an application holds.
const (
	AuthKindPersonal    = "personal"
	AuthKindApplication = "application"
)

// SetAuthID records the auth that authenticated the request.
func (t *RequestTrace) SetAuthID(id string) {
	if id == "" {
		return
	}
	t.mu.Lock()
	t.meta.AuthID = id
	t.mu.Unlock()
}

// SetAuthKey records what kind of api key authenticated the request and, for
// a group key, the group its spend is attributed to.
func (t *RequestTrace) SetAuthKey(kind, groupID string) {
	if kind == "" && groupID == "" {
		return
	}
	t.mu.Lock()
	t.meta.AuthKind = kind
	t.meta.AuthGroupID = groupID
	t.mu.Unlock()
}

func (t *RequestTrace) SetPrincipal(subject string) {
	t.SetPrincipalIdentity(subject, "", "")
}

func (t *RequestTrace) SetPrincipalIdentity(subject, method, email string) {
	if subject == "" && method == "" && email == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if subject != "" {
		t.meta.PrincipalSubject = subject
	}
	if method != "" {
		t.meta.PrincipalMethod = method
	}
	if email != "" {
		t.meta.PrincipalEmail = email
	}
}

// EndUserSourceNeuralTrust marks an end user taken from the
// X-NeuralTrust-End-User header (see SetEndUser). It matches
// events.EndUserSourceNeuralTrust; events imports this package, not the reverse.
const EndUserSourceNeuralTrust = "neuraltrust"

// SetEndUser records the end-user id the application forwarded in
// X-NeuralTrust-End-User. The handler validates that value and uses it to pick
// the end user's own MCP connections, so it replaces whatever the metrics
// middleware detected from a front-end's headers: attribution must name the
// same person the request was served for.
func (t *RequestTrace) SetEndUser(id string) {
	if id == "" {
		return
	}
	t.mu.Lock()
	t.meta.EndUser = &EndUser{ID: strings.Clone(id), Source: EndUserSourceNeuralTrust}
	t.mu.Unlock()
}

func (t *RequestTrace) StartedAt() time.Time { return t.startedAt }

func (t *RequestTrace) SetStatusReason(reason string) {
	if reason == "" {
		return
	}
	t.mu.Lock()
	t.statusReason = reason
	t.mu.Unlock()
}

func (t *RequestTrace) StatusReason() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.statusReason
}

func (t *RequestTrace) SetGating(requestTraces, pluginTraces bool) {
	t.requestTracesEnabled.Store(requestTraces)
	t.pluginTracesEnabled.Store(pluginTraces)
}

func (t *RequestTrace) RequestTracesEnabled() bool { return t.requestTracesEnabled.Load() }

func (t *RequestTrace) PluginTracesEnabled() bool { return t.pluginTracesEnabled.Load() }

func (t *RequestTrace) StartSpan(spanType SpanType, name string) *Span {
	s := newSpan(spanType, name)
	t.mu.Lock()
	t.spans = append(t.spans, s)
	t.mu.Unlock()
	return s
}

func (t *RequestTrace) AddSpan(s *Span) *Span {
	if s == nil {
		return nil
	}
	if s.ID == "" {
		s.ID = uuid.New().String()
	}
	t.mu.Lock()
	t.spans = append(t.spans, s)
	t.mu.Unlock()
	return s
}

func (t *RequestTrace) Spans() []*Span {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]*Span, len(t.spans))
	copy(out, t.spans)
	return out
}

// ServedLLMAttrs is the LLM attempt whose answer the client got: the one
// marked Relayed, else the last. A relayed earlier answer, such as a
// plugin-rejected one kept while a later member missed, is billed and reported
// as that attempt.
func (t *RequestTrace) ServedLLMAttrs() (LLMAttrs, bool) {
	t.mu.Lock()
	span := t.servedLLMSpanLocked()
	t.mu.Unlock()
	if span == nil {
		return LLMAttrs{}, false
	}
	return span.LLMAttrsCopy()
}

// servedLLMSpanLocked is the span ServedLLMAttrs reads and the ObserveLLM*
// methods write, so a result observed after the call lands on the attempt
// the request is reported as.
func (t *RequestTrace) servedLLMSpanLocked() *Span {
	var last *Span
	for _, span := range t.spans {
		if span.Type != SpanLLM {
			continue
		}
		present, relayed := span.llmRelayed()
		if !present {
			continue
		}
		if relayed {
			return span
		}
		last = span
	}
	return last
}

func (t *RequestTrace) End() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.endedAt.IsZero() {
		t.endedAt = time.Now()
	}
}

func (t *RequestTrace) EndedAt() time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.endedAt
}

func (t *RequestTrace) ObserveLLMUsage(u *adapter.CanonicalUsage) {
	if u == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if span := t.servedLLMSpanLocked(); span != nil {
		span.ObserveUsage(u)
	}
}

func (t *RequestTrace) ObserveLLMResult(model, finishReason string) {
	if model == "" && finishReason == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if span := t.servedLLMSpanLocked(); span != nil {
		span.SetLLMResult(model, finishReason)
	}
}

func (t *RequestTrace) ObserveLLMTurnID(turnID string) {
	if turnID == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if span := t.servedLLMSpanLocked(); span != nil {
		span.SetTurnID(turnID)
	}
}

func (t *RequestTrace) LLMUsage() *adapter.CanonicalUsage {
	t.mu.Lock()
	defer t.mu.Unlock()
	if span := t.servedLLMSpanLocked(); span != nil {
		return span.Usage()
	}
	return nil
}
