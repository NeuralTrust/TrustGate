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

package context

import (
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	authdomain "github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	"github.com/NeuralTrust/TrustGate/pkg/domain/bedrocknative"
	keygroupdomain "github.com/NeuralTrust/TrustGate/pkg/domain/keygroup"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
)

// Metadata keys the MCP tools/call path sets on RequestContext once the tool
// has been bound to its upstream. Body.name stays the exposed (possibly
// federated) name; these describe the native binding for plugins that only
// read metadata, and for telemetry. They are advisory: the executor merges
// metadata back out of isolated requests, so a plugin can overwrite them. A
// plugin that gates the call must read RequestContext.MCPTool instead.
const (
	// MetadataMCPTool is the upstream-native tool name.
	MetadataMCPTool = "mcp.tool"
	// MetadataMCPRegistryID is the id of the registry that owns the tool.
	MetadataMCPRegistryID = "mcp.registry_id"
	// MetadataMCPRegistryName is the display name of the registry that owns the tool.
	MetadataMCPRegistryName = "mcp.registry_name"
	// MetadataMCPExposedTool is the name the caller used, as listed by tools/list.
	MetadataMCPExposedTool = "mcp.exposed_tool"
)

type Attachment struct {
	Filename    string
	ContentType string
	Data        []byte
}

// RoutingDecision is what smart routing decided for the route it returned:
// whether its tier table chose that route, and the tier it was chosen from.
type RoutingDecision struct {
	TierApplied bool
	Tier        routingdomain.TierChoice
}

// BedrockNativeTarget is the Bedrock Runtime operation and model a native
// request addressed in its path.
type BedrockNativeTarget struct {
	Op         bedrocknative.Op
	ModelID    string
	RawModelID string
}

// IsStream reports whether the operation answers with an event stream.
func (t *BedrockNativeTarget) IsStream() bool {
	return t != nil && t.Op.IsStream()
}

// NativeMaskSource is a policy whose change to a native Bedrock call is a mask:
// the plugin declared it masks text, and the change is carried onto the bytes the
// client sent.
type NativeMaskSource struct {
	Plugin string
	Stage  policy.Stage
}

// NativeMaskLog collects the masks the plugins of a native call made, per stage.
// A request context is copied for parallel plugins and the log is shared by every
// copy, so it is safe for concurrent use.
type NativeMaskLog struct {
	mu      sync.Mutex
	sources []NativeMaskSource
	base    []byte
}

// Rebase records the body a policy that injects content wrote onto a native call.
// It is relayed as written, so the masks that follow are carried onto it rather
// than onto the bytes the client sent.
func (l *NativeMaskLog) Rebase(body []byte) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.base = body
	l.mu.Unlock()
}

// Base returns the body the last Rebase recorded, or nil when no policy injected.
func (l *NativeMaskLog) Base() []byte {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.base
}

// Add records a mask.
func (l *NativeMaskLog) Add(s NativeMaskSource) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.sources = append(l.sources, s)
	l.mu.Unlock()
}

// Reset forgets the masks recorded for a stage.
func (l *NativeMaskLog) Reset(stage policy.Stage) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sources = slices.DeleteFunc(l.sources, func(s NativeMaskSource) bool { return s.Stage == stage })
}

// Sources returns the masks recorded for a stage.
func (l *NativeMaskLog) Sources(stage policy.Stage) []NativeMaskSource {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []NativeMaskSource
	for _, s := range l.sources {
		if s.Stage == stage {
			out = append(out, s)
		}
	}
	return out
}

type RequestContext struct {
	GatewayID  string
	ConsumerID string
	// ConsumerName is the consumer's name, for the places an id alone reads as
	// nothing: a guard that shows the application a request came from.
	ConsumerName string
	// ConsumerAudience is who the consumer serves, application or personal (an
	// LLM Store key), and ConsumerSynthetic marks a consumer that is never
	// persisted, the MCP Store's. TrustGuard v2 inventories neither as an
	// application.
	ConsumerAudience  string
	ConsumerSynthetic bool
	AuthID            string
	OwnerID           string
	ConsumerType      string
	RegistryID        string
	RegistryPricing   *domain.Pricing
	// RegistryModelLabels maps a model id or ARN to the display name of the
	// registry currently targeted.
	RegistryModelLabels map[string]string
	Headers             map[string][]string
	Method              string
	Path                string
	Query               url.Values
	Body                []byte
	Messages            []string
	Attachments         []Attachment
	Metadata            map[string]interface{}
	ProcessAt           *time.Time
	IP                  string
	SessionID           string
	// SessionGenerated is true when the gateway minted SessionID for a request
	// that named no conversation, as it does for every Responses call. Such a
	// request is not pinned to the registry of an earlier turn.
	SessionGenerated   bool
	PreviousResponseID string
	Provider           string
	SourceFormat       string
	TargetFormat       string
	ProxyCapability    string
	// BedrockNative is set when the client called a Bedrock Runtime operation
	// directly; the body is then relayed to Bedrock as received.
	BedrockNative *BedrockNativeTarget
	// NativeMask records the masks plugins made on a native call. The forwarder
	// sets it before the first stage; it is nil on every other request.
	NativeMask *NativeMaskLog
	// ResolvedModel is the model behind an identifier that names it only
	// indirectly, such as an application inference profile ARN, once known. It
	// is for pricing and the span; RequestedModel keeps what the client sent.
	ResolvedModel string
	// SentModel is the model sent upstream on the current provider attempt.
	SentModel string
	// UpstreamModel is the model the current attempt sends instead of the
	// client's, set by routing when it chose a member of an equivalence group.
	// Empty sends the client's model. The client's body and native model ID
	// stay as received.
	UpstreamModel string
	// MemberPriceGuards holds what the pre_request budgets refuse in the model
	// a group member sends. The forwarder sets it before the first stage on a
	// request that may be routed within a group; it is nil on any other.
	MemberPriceGuards *MemberPriceGuards
	AllowedModels     []string
	DefaultModel      string
	RequestedModel    string
	RoutingDecision   *RoutingDecision
	// FallbackLeg is true while the gateway calls a registry it reached
	// through the consumer's fallback rather than through routing.
	FallbackLeg bool
	// MCP marks a native MCP tools/call payload so protocol-aware plugins
	// inspect it via the MCP text path instead of the LLM canonical decoders.
	MCP bool
	// PlaygroundVerified is true only when the playground identity resolver
	// verified this request's X-AG-Playground-Token JWT. It is set by the
	// gateway from the resolved AuthContext, never from a header, so the
	// playground trace store can trust it where it cannot trust the raw header
	// (MCP clients can send any header value and no resolver checks it there).
	PlaygroundVerified bool
	// KeyBudget is the spending limit of the personal key that authenticated
	// the request, nil when it has none. The gateway sets it from the resolved
	// key, never from a header; plugins read it and never modify it.
	KeyBudget *authdomain.KeyBudget
	// KeyGroupID is the directory group of the group key that authenticated
	// the request, empty for any other credential. KeyGroupBudget is that
	// group's budget, nil when it has none. The gateway sets both from the
	// resolved key and the gateway's data, never from a header; plugins read
	// them and never modify them.
	KeyGroupID     string
	KeyGroupBudget *keygroupdomain.Budget
	// CallerSubject is who the request counts as for a limit split per caller
	// (group_by subject) and CallerClaims the verified token claims a limit
	// split per claim reads. The gateway sets them with SetCaller from the
	// resolved identity, never from a header the client could choose freely:
	// a token's subject, a personal key's owner, app:<consumer>:<end user>
	// for an end user an application's credential named, key:<auth id> for
	// an application's key naming no one, or a client certificate's subject
	// (consumer.CallerSubject). Read
	// them, never modify them.
	CallerSubject string
	CallerClaims  map[string]any
	// MCPTool is the upstream-native tool name a resolved tools/call is bound
	// to, "" on any other request. A plugin deciding whether to allow the call
	// must read it here and not from MetadataMCPTool: Metadata is a channel
	// plugins write to and the executor merges back, so an earlier plugin in
	// the chain could name a different tool there. Scalar fields are never
	// merged out of an isolated request, so this one is the binding the
	// dispatcher fixed.
	MCPTool string
	// Only the resolved server tool supplies these hints. Nil means undeclared.
	MCPReadOnlyHint    *bool
	MCPDestructiveHint *bool
	// MCPIsToolCall identifies a dispatched tools/call independently of its registry or correlation ID.
	MCPIsToolCall bool
	// MCPToolCallID is the LLM tool_call_id a client volunteered for a
	// tools/call, "" when it sent none. It correlates one tool execution seen
	// on the MCP path with the `role: tool` message the same execution produces
	// on the LLM path, so a plugin counting executions can recognise the two
	// observations as one (ENG-1579). It is a caller hint, not an identity:
	// nothing stops a client from repeating or inventing one, so it may only
	// suppress a duplicate count, never a charge no other path makes.
	MCPToolCallID string
	// MCPDerivedToolCallID correlates the host hook with this MCP call when the
	// client supplies no usable call ID. Model messages can carry a different ID.
	MCPDerivedToolCallID string
	// MCPServerID is the stored registry a resolved tools/call goes to: the
	// shelf registry for a Store instance, whose own id is per install. Empty
	// on any other request.
	MCPServerID string
	// MCPServerCode is that registry's MCP catalog code, empty when it was
	// added by URL rather than from the catalog.
	MCPServerCode string
	// MCPServerName is the persisted server name, without Store instance labels.
	MCPServerName string
	// A2A marks a call on the agent plane. Body is then the normalised A2A
	// body (method, agent and parts), not the JSON-RPC request.
	A2A bool
	// A2AMethod is the JSON-RPC method of an A2A call.
	A2AMethod string
	// A2ATaskID is the task an A2A call names, "" when it names none.
	A2ATaskID string
	// A2ABody is the caller's JSON-RPC body as it is sent to the agent, for
	// the policies that measure the request rather than read its content.
	A2ABody []byte
	// BodyOmitted is set when Body was left empty because the body is over
	// what a telemetry event carries.
	BodyOmitted bool
}

// HeaderValue returns the first non-empty value of the named header, matched
// case-insensitively. It returns "" when the header is absent or empty.
func (r *RequestContext) HeaderValue(name string) string {
	if r == nil || name == "" || len(r.Headers) == 0 {
		return ""
	}
	if values, ok := r.Headers[name]; ok && len(values) > 0 && values[0] != "" {
		return values[0]
	}
	for headerName, values := range r.Headers {
		if strings.EqualFold(headerName, name) && len(values) > 0 && values[0] != "" {
			return values[0]
		}
	}
	return ""
}

// SetCaller records who the request counts as for a per-caller limit and the
// verified claims a per-claim limit reads.
func (r *RequestContext) SetCaller(subject string, claims map[string]any) {
	if r == nil {
		return
	}
	r.CallerSubject = subject
	r.CallerClaims = claims
}

// IsBedrockNative reports whether the client called a Bedrock Runtime operation
// directly. It is the one answer to that question: every place that treats a
// native call differently asks here.
func (r *RequestContext) IsBedrockNative() bool { return r != nil && r.BedrockNative != nil }
