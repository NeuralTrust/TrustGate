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

package adapter

import (
	"encoding/json"
	"strings"
)

// MetadataUsageKey is the RequestContext.Metadata key under which the streaming
// usage observer records the latest *CanonicalUsage. The metrics pipeline reads
// it back from the same key when building the exchange.
const MetadataUsageKey = "usage"

// CanonicalRequest is the internal neutral representation of any AI provider
type CanonicalRequest struct {
	Model             string                     `json:"model,omitempty"`
	System            string                     `json:"system,omitempty"`
	SystemCache       *CanonicalCacheBreakpoint  `json:"system_cache,omitempty"`
	Messages          []CanonicalMessage         `json:"messages,omitempty"`
	Tools             []CanonicalTool            `json:"tools,omitempty"`
	ToolChoice        *CanonicalToolChoice       `json:"tool_choice,omitempty"`
	MaxTokens         int                        `json:"max_tokens,omitempty"`
	Temperature       *float64                   `json:"temperature,omitempty"`
	TopP              *float64                   `json:"top_p,omitempty"`
	TopK              *int                       `json:"top_k,omitempty"`
	Stop              []string                   `json:"stop,omitempty"`
	Stream            bool                       `json:"stream,omitempty"`
	Seed              *int64                     `json:"seed,omitempty"`
	ParallelToolCalls *bool                      `json:"parallel_tool_calls,omitempty"`
	ResponseFormat    *CanonicalRespFormat       `json:"response_format,omitempty"`
	Metadata          map[string]interface{}     `json:"metadata,omitempty"`
	CacheOptions      *CanonicalCacheOptions     `json:"cache_options,omitempty"`
	RequestExtensions map[string]json.RawMessage `json:"request_extensions,omitempty"`
	// Anthropic is set by the Anthropic decoder alone. Encoders that map these
	// options do it only when it is set, so another source keeps the meaning
	// its own fields of the same name have.
	Anthropic *CanonicalAnthropicOptions `json:"anthropic,omitempty"`
	// DroppedInputItems counts the input items a decoder left out because it
	// could not read them; callers that inspect the request log it.
	DroppedInputItems int `json:"-"`
}

// CanonicalImage is one image attached to a message. Exactly one of Data or
// URL is set; Data is standard base64 and requires MediaType.
type CanonicalImage struct {
	MediaType string `json:"media_type,omitempty"`
	Data      string `json:"data,omitempty"`
	URL       string `json:"url,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// CanonicalDocument is one non-image file attached to a message: a PDF, a text
// file, an office document or anything else the client sent. Exactly one of
// Data, URL or FileID is set; Data is standard base64. FileOwner is the format
// whose files API issued FileID, the only target able to resolve it. The
// gateway forwards every document whatever its type and leaves acceptance to
// the upstream.
type CanonicalDocument struct {
	MediaType string `json:"media_type,omitempty"`
	Data      string `json:"data,omitempty"`
	URL       string `json:"url,omitempty"`
	FileID    string `json:"file_id,omitempty"`
	FileOwner Format `json:"file_owner,omitempty"`
	Name      string `json:"name,omitempty"`
}

// toolErrorPrefix starts the text of a failed tool result, for the dialects
// that cannot carry the failure apart from it.
const toolErrorPrefix = "error: "

// CanonicalMessage represents a single turn in the conversation.
type CanonicalMessage struct {
	Role      string              `json:"role"`
	Content   string              `json:"content"`
	Images    []CanonicalImage    `json:"images,omitempty"`
	Documents []CanonicalDocument `json:"documents,omitempty"`
	// DocumentsFirst keeps the client's order of documents and text: some
	// models only read a text document that follows the question.
	DocumentsFirst bool                `json:"documents_first,omitempty"`
	ToolCalls      []CanonicalToolCall `json:"tool_calls,omitempty"`
	ToolCallID     string              `json:"tool_call_id,omitempty"`
	// ToolError marks a tool result the client reported as failed. OpenAI's and
	// Cohere's dialects have no way to report it, so false is not a success.
	// Encoders do not write it.
	ToolError bool                      `json:"tool_error,omitempty"`
	Cache     *CanonicalCacheBreakpoint `json:"cache,omitempty"`
	// Thinking is an assistant turn's reasoning, in order, sent back ahead
	// of its text and tool calls. Only the Anthropic decoder sets it.
	Thinking []CanonicalThinkingBlock `json:"thinking,omitempty"`
	// AddedByGateway marks the message a native Bedrock request gets for the
	// strings no decoder models: the client did not send it as a message, and
	// the model never receives it. No client field sets it and no encoder
	// writes it.
	AddedByGateway bool `json:"-"`
}

// CanonicalThinkingBlock is one block of a model's reasoning. Signature and
// Redacted are opaque and must come back unmodified; a redacted block has
// no Text.
type CanonicalThinkingBlock struct {
	Text      string `json:"text,omitempty"`
	Signature string `json:"signature,omitempty"`
	Redacted  []byte `json:"redacted,omitempty"`
}

// CanonicalToolKind distinguishes the tool shapes the gateway can represent.
// The zero value is ToolKindFunction so tools built before custom tools existed
// keep their meaning.
type CanonicalToolKind string

const (
	// ToolKindFunction is a JSON-schema tool (OpenAI "function", Anthropic tool).
	ToolKindFunction CanonicalToolKind = ""
	// ToolKindCustom is a freeform tool that takes raw text instead of a JSON
	// schema (OpenAI "custom" tools, introduced with GPT-5).
	ToolKindCustom CanonicalToolKind = "custom"
)

// CanonicalTool represents a tool/function the model can call.
type CanonicalTool struct {
	Kind        CanonicalToolKind      `json:"kind,omitempty"`
	Name        string                 `json:"name"`
	Description string                 `json:"description,omitempty"`
	Schema      map[string]interface{} `json:"schema,omitempty"`
	// Format carries the grammar/format payload of a ToolKindCustom tool
	// verbatim. It is nil for function tools.
	Format json.RawMessage           `json:"format,omitempty"`
	Cache  *CanonicalCacheBreakpoint `json:"cache,omitempty"`
	// Strict asks the provider to hold the call's arguments to Schema. Only
	// the Anthropic decoder sets it.
	Strict *bool `json:"strict,omitempty"`
}

// CanonicalToolChoice controls how the model selects tools.
type CanonicalToolChoice struct {
	// Type: "auto", "none", "any", "tool"
	Type string `json:"type"`
	// Name is only set when Type == "tool"
	Name string `json:"name,omitempty"`
}

// CanonicalToolCall represents a tool invocation by the model.
type CanonicalToolCall struct {
	ID   string            `json:"id"`
	Kind CanonicalToolKind `json:"kind,omitempty"`
	Name string            `json:"name"`
	// Arguments holds a raw JSON string for function calls and the freeform
	// text input for ToolKindCustom calls.
	Arguments string `json:"arguments"`
}

// CanonicalAnthropicOptions holds the Anthropic Messages options that have no
// neutral field. OutputFormat and Thinking are the client's
// output_config.format and thinking objects, verbatim; Effort is
// output_config.effort.
type CanonicalAnthropicOptions struct {
	OutputFormat json.RawMessage `json:"output_format,omitempty"`
	Thinking     json.RawMessage `json:"thinking,omitempty"`
	Effort       string          `json:"effort,omitempty"`
}

// CanonicalRespFormat controls the response format.
type CanonicalRespFormat struct {
	Type string `json:"type"` // "json_object", "text"
	// JSONSchema is the OpenAI Chat json_schema object (name, schema,
	// strict) of a "json_schema" format, kept verbatim.
	JSONSchema json.RawMessage `json:"json_schema,omitempty"`
}

// CanonicalResponse is the internal neutral representation of a provider
// response.
type CanonicalResponse struct {
	ID    string `json:"id,omitempty"`
	Model string `json:"model,omitempty"`
	// Created is the upstream unix-second timestamp: Chat Completions "created"
	// or Responses "created_at". Zero means the upstream did not report one.
	Created            int64                      `json:"created,omitempty"`
	Content            string                     `json:"content,omitempty"`
	Role               string                     `json:"role,omitempty"`
	ToolCalls          []CanonicalToolCall        `json:"tool_calls,omitempty"`
	FinishReason       string                     `json:"finish_reason,omitempty"` // "stop", "length", "tool_calls"
	Usage              *CanonicalUsage            `json:"usage,omitempty"`
	Reasoning          *CanonicalReasoning        `json:"reasoning,omitempty"` // e.g. OpenAI reasoning / thinking
	ProviderExtensions map[string]json.RawMessage `json:"provider_extensions,omitempty"`
}

// CanonicalReasoning holds optional reasoning/thinking metadata from the model.
// OpenAI uses Effort/Summary; Anthropic/Gemini use ThinkingText (raw thinking content).
type CanonicalReasoning struct {
	Effort       []byte  `json:"effort,omitempty"`        // OpenAI: provider-specific (e.g. JSON)
	Summary      *string `json:"summary,omitempty"`       // OpenAI: summary
	ThinkingText string  `json:"thinking_text,omitempty"` // Anthropic/Gemini: raw thinking blocks concatenated
	// Blocks keeps each reasoning block with its signature, for the decoders
	// whose upstream signs them (Anthropic, Converse).
	Blocks []CanonicalThinkingBlock `json:"blocks,omitempty"`
}

// CanonicalUsage holds token counts in a provider-neutral split: Input / Output / Total.
// InputTokens and OutputTokens are the whole prompt and the whole completion as
// the provider bills them, whatever rate each token falls under. Every other
// count names a sub-population of one of those two that bills at a different
// rate, and is always a strict subset of its parent: providers that report a
// count beside its parent rather than inside it are folded in by their adapter,
// so one pricing expression is correct everywhere. CachedInputTokens and
// CacheWriteInputTokens are also disjoint from each other. The nil-on-absence
// and total-synthesis contracts live in newCanonicalUsage.
type CanonicalUsage struct {
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
	TotalTokens  int `json:"total_tokens"`

	CachedInputTokens     int `json:"cached_input_tokens,omitempty"`
	CacheWriteInputTokens int `json:"cache_write_input_tokens,omitempty"`
	ToolUseInputTokens    int `json:"tool_use_input_tokens,omitempty"`
	ReasoningOutputTokens int `json:"reasoning_output_tokens,omitempty"`

	// CacheWrite1hInputTokens is the share of CacheWriteInputTokens written with a
	// one-hour TTL rather than the five-minute default: Anthropic reports it as
	// ephemeral_1h_input_tokens and Bedrock Converse as the cacheDetails entry
	// whose ttl is 1h. It is never larger than CacheWriteInputTokens.
	CacheWrite1hInputTokens int `json:"cache_write_1h_input_tokens,omitempty"`

	ServiceTier string `json:"service_tier,omitempty"`

	cacheTTLKnown bool
}

// PlainInputTokens is the share of the prompt that bills at the plain input
// rate, once the sub-populations with their own rates are removed.
func (u *CanonicalUsage) PlainInputTokens() int {
	if u == nil {
		return 0
	}
	return max(0, u.InputTokens-u.CachedInputTokens-u.CacheWriteInputTokens)
}

func (u *CanonicalUsage) hasCacheTTLBreakdown() bool {
	return u.cacheTTLKnown || u.CacheWrite1hInputTokens > 0
}

func (u *CanonicalUsage) setCache(read, write, write1h int) {
	u.CachedInputTokens, u.CacheWriteInputTokens = read, write
	u.CacheWrite1hInputTokens = min(write1h, write)
	u.TotalTokens = max(u.TotalTokens, u.InputTokens+u.OutputTokens)
}

// MergeUsage folds a later usage report into an earlier one, keeping the larger
// of every count. Providers stream usage in pieces and do not all repeat every
// field: Anthropic reports the prompt and both cache buckets on message_start
// and the completion on message_delta, so a later event that omits a field must
// not erase what an earlier one established. Token counts within a request only
// ever grow, which is what makes the larger value the right one to keep.
func MergeUsage(prev, next *CanonicalUsage) *CanonicalUsage {
	if prev == nil {
		return next
	}
	if next == nil {
		return prev
	}
	out := *prev
	out.InputTokens = maxTokens(prev.InputTokens, next.InputTokens)
	out.OutputTokens = maxTokens(prev.OutputTokens, next.OutputTokens)
	out.TotalTokens = maxTokens(prev.TotalTokens, next.TotalTokens)
	out.CachedInputTokens = maxTokens(prev.CachedInputTokens, next.CachedInputTokens)
	out.CacheWriteInputTokens = maxTokens(prev.CacheWriteInputTokens, next.CacheWriteInputTokens)
	out.CacheWrite1hInputTokens = maxTokens(prev.CacheWrite1hInputTokens, next.CacheWrite1hInputTokens)
	out.ToolUseInputTokens = maxTokens(prev.ToolUseInputTokens, next.ToolUseInputTokens)
	out.ReasoningOutputTokens = maxTokens(prev.ReasoningOutputTokens, next.ReasoningOutputTokens)
	out.cacheTTLKnown = prev.cacheTTLKnown || next.cacheTTLKnown
	if next.ServiceTier != "" {
		out.ServiceTier = next.ServiceTier
	}
	if sum := out.InputTokens + out.OutputTokens; out.TotalTokens < sum {
		out.TotalTokens = sum
	}
	return &out
}

func maxTokens(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// newCanonicalUsage returns the canonical usage view, or nil when no tokens are
// reported. When the provider does not emit a total, it is synthesized as in+out.
//
// Adapters MUST funnel their wire-struct decode through this factory so the
// "nil-on-absence" contract on CanonicalUsage is enforced in code, not prose.
func newCanonicalUsage(in, out, total int) *CanonicalUsage {
	if in == 0 && out == 0 && total == 0 {
		return nil
	}
	if total == 0 {
		total = in + out
	}
	return &CanonicalUsage{
		InputTokens:  in,
		OutputTokens: out,
		TotalTokens:  total,
	}
}

// StreamToolCallDelta is one tool-call delta in a streamed response (OpenAI
// streams tool_calls with incremental arguments; Anthropic uses input_json_delta).
type StreamToolCallDelta struct {
	Index int               `json:"index"`
	ID    string            `json:"id,omitempty"`
	Kind  CanonicalToolKind `json:"kind,omitempty"`
	Name  string            `json:"name,omitempty"`
	// ArgumentsDelta is an incremental piece of the JSON arguments, or of the
	// freeform text input when Kind is ToolKindCustom.
	ArgumentsDelta string `json:"arguments_delta,omitempty"`
	// ArgumentsSnapshot is the full arguments a boundary event claims. It is
	// not another incremental piece: a call with no arguments yet adopts it,
	// and a call that already holds different arguments disagrees with it.
	ArgumentsSnapshot    string `json:"arguments_snapshot,omitempty"`
	HasArgumentsSnapshot bool   `json:"has_arguments_snapshot,omitempty"`
	// ServerSide marks a call the provider runs itself, such as Anthropic's
	// server_tool_use. The stream guard reads it; a client never declared the
	// tool, so cross-format encoders must not emit it.
	ServerSide bool `json:"server_side,omitempty"`
	// Restated marks a boundary event that repeats a call already opened,
	// carrying its name, id and ArgumentsSnapshot for the stream guard. The
	// call reached the client on its start and argument deltas, so encoders
	// must not emit it again.
	Restated bool `json:"restated,omitempty"`
}

// streamToolInputStart is the initial input a tool call's start event carries.
// Anthropic and the Responses API send an empty object or an empty string as a
// placeholder before the argument deltas; passing "{}" on as the first delta
// makes a client that concatenates the deltas produce invalid JSON, and makes
// the stream guard treat the call as already complete. Any other input is the
// start of the call's arguments.
func streamToolInputStart(input string) string {
	input = strings.TrimSpace(input)
	if input == "{}" {
		return ""
	}
	return input
}

// DropGuardOnlyToolCalls removes the ServerSide and Restated tool-call deltas
// before c is encoded for a client in another format. It reports whether c
// held nothing else, in which case there is nothing to encode.
func (c *CanonicalStreamChunk) DropGuardOnlyToolCalls() bool {
	if c == nil || len(c.ToolCallDeltas) == 0 {
		return false
	}
	kept := make([]StreamToolCallDelta, 0, len(c.ToolCallDeltas))
	for _, tc := range c.ToolCallDeltas {
		if !tc.ServerSide && !tc.Restated {
			kept = append(kept, tc)
		}
	}
	if len(kept) == len(c.ToolCallDeltas) {
		return false
	}
	if len(kept) == 0 {
		kept = nil
	}
	c.ToolCallDeltas = kept
	return len(kept) == 0 && c.Role == "" && c.Delta == "" && c.ReasoningDelta == "" &&
		c.ReasoningSignature == "" && len(c.RedactedReasoning) == 0 && c.FinishReason == "" &&
		c.Usage == nil && len(c.ProviderExtensions) == 0 && c.UpstreamError == nil && !c.StreamEnd
}

// CanonicalStreamChunk is one piece of a streamed response.
type CanonicalStreamChunk struct {
	ID    string `json:"id,omitempty"`
	Model string `json:"model,omitempty"`
	// Created is the upstream unix-second timestamp (Chat Completions "created").
	// Zero means the chunk did not report one.
	Created        int64  `json:"created,omitempty"`
	Role           string `json:"role,omitempty"`  // only on first chunk
	Delta          string `json:"delta,omitempty"` // text content delta
	ReasoningDelta string `json:"reasoning_delta,omitempty"`
	// ReasoningSignature closes the reasoning block in progress.
	ReasoningSignature string `json:"reasoning_signature,omitempty"`
	// RedactedReasoning is a whole redacted reasoning block.
	RedactedReasoning  []byte                     `json:"redacted_reasoning,omitempty"`
	FinishReason       string                     `json:"finish_reason,omitempty"`
	ToolCallDeltas     []StreamToolCallDelta      `json:"tool_call_deltas,omitempty"`
	Usage              *CanonicalUsage            `json:"usage,omitempty"` // present in the final chunk of some providers
	ProviderExtensions map[string]json.RawMessage `json:"provider_extensions,omitempty"`
	// StreamEnd reports an explicit terminal event decoded from the upstream wire.
	StreamEnd bool `json:"-"`
	// UpstreamError is the error object the upstream sent in this chunk's
	// payload, if any.
	UpstreamError *UpstreamStreamError `json:"-"`
	// PromptBlocked is why the upstream refused the prompt itself and answered
	// nothing, such as Gemini's promptFeedback blockReason. Encoders do not
	// read it: it tells the gateway the upstream ended its answer on purpose.
	PromptBlocked string `json:"-"`
	// ContentBlockIndex is the index of the content block this chunk belongs
	// to, for the dialects that number blocks on the wire. Only Anthropic does;
	// every other encoder ignores it. The zero value is the first block, so a
	// caller that does not track blocks keeps the single-block shape.
	//
	// Decoders leave it alone: it describes the block of the stream being
	// written, which is the upstream's numbering only when that stream is
	// passed through unchanged. A caller synthesising a terminator sets it to
	// the block it last saw on the wire.
	ContentBlockIndex int `json:"content_block_index,omitempty"`
	// ContentBlockClosed says the wire has no content block open any more, so a
	// synthesised terminator must not emit a content_block_stop of its own. It
	// is inverted on purpose: the zero value keeps the shape every existing
	// caller relies on, where a finish reason closes the block the encoder
	// itself opened. Only a caller that tracks what the client actually saw —
	// the stream guard's cut — can know the other case, which is a stream whose
	// last released event was already a content_block_stop. Closing it twice
	// asks the SDK to apply a stop it has no open block left for.
	ContentBlockClosed bool `json:"content_block_closed,omitempty"`
	// OpenItem names the output item this chunk belongs to or interrupts, for
	// the dialects that number and type the items of one response. Only
	// Responses does; every other encoder ignores it. It carries a delta as
	// well as a terminator, because a delta written into a stream someone else
	// opened has the same problem a terminator has: it belongs to an item the
	// encoder did not add. nil means nothing is known to be open,
	// which is not the same as item 0: a message item and a function_call item
	// both open at output index 0, so a terminator that closed index 0 blind
	// would leave the real item unterminated and close one that was never
	// added.
	//
	// Decoders leave it alone, as they do ContentBlockIndex: it describes the
	// stream being written, and only the caller synthesising a terminator
	// knows which item the wire still has open.
	OpenItem *StreamOpenItem `json:"open_item,omitempty"`
}

// SignalOnly reports whether c carries only the stream identity or the
// explicit end marker: nothing a stateless re-encode can put on the wire.
func (c *CanonicalStreamChunk) SignalOnly() bool {
	return c != nil && (c.StreamEnd || c.ID != "" || c.Model != "") && c.Role == "" &&
		c.Delta == "" && c.ReasoningDelta == "" && c.FinishReason == "" &&
		len(c.ToolCallDeltas) == 0 && c.Usage == nil && len(c.ProviderExtensions) == 0 &&
		c.UpstreamError == nil && c.OpenItem == nil
}

// StreamOpenItem is one output item a synthesised terminator has to close. It
// carries the identity fields as well as the index, because the SDK types a
// close event decodes into are strict: ResponseOutputMessage requires an id and
// ResponseFunctionToolCall requires a call_id and a name, so a close built from
// the index alone raises a validation error instead of delivering the refusal.
type StreamOpenItem struct {
	Index  int    `json:"index"`
	Kind   string `json:"kind"`
	ID     string `json:"id,omitempty"`
	CallID string `json:"call_id,omitempty"`
	Name   string `json:"name,omitempty"`
}
