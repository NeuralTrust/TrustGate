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
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"regexp"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
)

// The gateway envelopes end with an optional top-level code: the stable
// trustgate_* code of an error the gateway answers itself, set only by the
// *WithCode encoders.

type anthropicErrorEnvelope struct {
	Type  string             `json:"type"`
	Error anthropicErrorBody `json:"error"`
	Code  string             `json:"code,omitempty"`
}

type anthropicErrorBody struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

type geminiErrorEnvelope struct {
	Error geminiErrorBody `json:"error"`
	Code  string          `json:"code,omitempty"`
}

type geminiErrorBody struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Status  string `json:"status"`
	// Details is set only on a guardrail cut, with one google.rpc.ErrorInfo.
	Details []geminiErrorInfo `json:"details,omitempty"`
}

// geminiErrorInfo is google.rpc.ErrorInfo, the detail google.rpc.Status keeps
// for machine-readable context: a reason, the domain that owns it and a flat
// string map. It is where Gemini's error object can carry what the other
// dialects carry as members of theirs.
type geminiErrorInfo struct {
	Type     string            `json:"@type"`
	Reason   string            `json:"reason"`
	Domain   string            `json:"domain"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

const (
	geminiErrorInfoType = "type.googleapis.com/google.rpc.ErrorInfo"
	// geminiErrorInfoDomain owns the reasons the gateway puts in an ErrorInfo.
	geminiErrorInfoDomain = "trustgate"
)

type cohereErrorEnvelope struct {
	Message string `json:"message"`
	Code    string `json:"code,omitempty"`
}

type bedrockErrorEnvelope struct {
	Type    string `json:"__type"`
	Message string `json:"message"`
	Code    string `json:"code,omitempty"`
}

type openaiGatewayErrorEnvelope struct {
	Error openaiGatewayErrorBody `json:"error"`
	Code  string                 `json:"code,omitempty"`
}

type defaultGatewayErrorEnvelope struct {
	Error map[string]string `json:"error"`
	Code  string            `json:"code,omitempty"`
}

type openaiGatewayErrorBody struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	Code    string `json:"code,omitempty"`
}

type openaiStreamErrorEnvelope struct {
	Error openaiStreamErrorBody `json:"error"`
}

type openaiStreamErrorBody struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	// Direction and the block details are set only on a guardrail cut. They
	// are additive members of the error object, so a client that reads message
	// and type is unaffected.
	Direction string `json:"direction,omitempty"`
	*StreamBlockDetails
}

type responsesStreamErrorEvent struct {
	Type    string  `json:"type"`
	Code    string  `json:"code"`
	Message string  `json:"message"`
	Param   *string `json:"param"`
	// Direction and the block details are set only on a guardrail cut; see
	// openaiStreamErrorBody.
	Direction string `json:"direction,omitempty"`
	*StreamBlockDetails
}

// StreamBlockDetails are the policy fields a blocked event carries beside its
// message: the ones a guardrail's refusal body names the finding with. They are
// what an integrator correlates a block with (the detector, the guard's trace),
// and a block reaches the client in-stream wherever in the response it falls,
// so the event is the one place they can travel. Every field is optional, and
// none of them is a dialect field a client shows to its end user.
type StreamBlockDetails struct {
	Reason       string `json:"reason,omitempty"`
	Plugin       string `json:"plugin,omitempty"`
	DetectorName string `json:"detector_name,omitempty"`
	GateName     string `json:"gate_name,omitempty"`
	TraceID      string `json:"trace_id,omitempty"`
	RequestID    string `json:"request_id,omitempty"`
}

// StreamBlockDetailsFromBody reads the details out of a guardrail's refusal
// body, the JSON object its buffered leg answers with. Only the fields of
// StreamBlockDetails are read, each when it is a non-empty string, so nothing
// else a body carries reaches the stream. It returns nil when there are none.
func StreamBlockDetailsFromBody(body []byte) *StreamBlockDetails {
	if len(body) == 0 {
		return nil
	}
	var fields map[string]any
	if json.Unmarshal(body, &fields) != nil {
		return nil
	}
	str := func(key string) string {
		v, _ := fields[key].(string)
		return strings.TrimSpace(v)
	}
	d := StreamBlockDetails{
		Reason:       str("reason"),
		Plugin:       str("plugin"),
		DetectorName: str("detector_name"),
		GateName:     str("gate_name"),
		TraceID:      str("trace_id"),
		RequestID:    str("request_id"),
	}
	if d == (StreamBlockDetails{}) {
		return nil
	}
	return &d
}

func (d *StreamBlockDetails) metadata(direction string) map[string]string {
	m := map[string]string{}
	add := func(key, value string) {
		if value != "" {
			m[key] = value
		}
	}
	add("direction", direction)
	if d != nil {
		add("reason", d.Reason)
		add("plugin", d.Plugin)
		add("detector_name", d.DetectorName)
		add("gate_name", d.GateName)
		add("trace_id", d.TraceID)
		add("request_id", d.RequestID)
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

const (
	// StreamErrorTypeUpstream and StreamErrorMessageUpstreamTerminated are the
	// wire values the proxy has always emitted when an upstream stream dies
	// mid-flight; they are exported so the call site keeps dialect strings out
	// of the HTTP handler.
	StreamErrorTypeUpstream              = "upstream_error"
	StreamErrorMessageUpstreamTerminated = "upstream stream terminated unexpectedly"
)

const (
	defaultStreamBlockedReason  = "content_filter"
	defaultStreamBlockedMessage = "response blocked by content filter"
)

// streamBlockedReason keeps caller-supplied reasons out of the dialect fields
// that clients surface to end users. A plugin name, detector id or TrustGuard
// category would otherwise land verbatim in OpenAI's error.type.
func streamBlockedReason(reason string) string {
	switch reason {
	case defaultStreamBlockedReason:
		return reason
	default:
		return defaultStreamBlockedReason
	}
}

// UpstreamAuthFailedMessage replaces the provider's own text when it rejects
// the credentials stored in the registry. That text is about the tenant's key,
// not the caller's, and OpenAI's echoes the key's prefix and last characters.
const UpstreamAuthFailedMessage = "upstream provider authentication failed"

const (
	// UpstreamTimeoutCode and UpstreamTimeoutMessage replace an upstream
	// timeout body. Provider gateways answer slow non-streaming completions
	// with 504 and plain text such as "stream timeout" or "upstream request
	// timeout", neither of which is an ingress error envelope.
	UpstreamTimeoutCode    = "upstream_timeout"
	UpstreamTimeoutMessage = "upstream request timed out"
)

var upstreamTimeoutTexts = [][]byte{
	[]byte("stream timeout"),
	[]byte("upstream request timeout"),
}

const redactedCredential = "[REDACTED]"

// credentialPattern matches provider API keys as providers echo them in error
// messages, masked or not: OpenAI and Anthropic `sk-…` keys (OpenAI masks the
// middle with asterisks and keeps the prefix and last characters) and Google
// `AIza…` keys.
var credentialPattern = regexp.MustCompile(`\b(?:sk|rk)-[A-Za-z0-9_*.\-]{6,}|\bAIza[0-9A-Za-z_\-]{20,}`)

// ClientErrorBody is the upstream error the client receives, and so the one
// Activity records. A 401 says only that the provider refused the gateway's
// credentials. Any other error keeps the provider's message, rewritten into
// the client's dialect when the provider speaks another one, with anything
// shaped like a provider key masked out. Vertex AI answers platform errors
// (quota, permissions, unknown model) to an Anthropic Messages call in Google's
// envelope, so an Anthropic body passes through only when it is Anthropic's.
func ClientErrorBody(body []byte, status int, source, target Format) []byte {
	dialect := errorDialect(source)
	if status == http.StatusUnauthorized {
		return EncodeErrorBody(dialect, status, UpstreamAuthFailedMessage)
	}
	if upstreamTimedOut(status, body) {
		return EncodeUpstreamTimeout(dialect)
	}
	if dialect == errorDialect(target) && (dialect != FormatAnthropic || isAnthropicErrorEnvelope(body)) {
		return credentialPattern.ReplaceAll(body, []byte(redactedCredential))
	}
	msg := credentialPattern.ReplaceAllString(ProviderErrorMessage(body), redactedCredential)
	if msg == "" {
		msg = http.StatusText(status)
	}
	return EncodeErrorBody(dialect, status, msg)
}

func isAnthropicErrorEnvelope(body []byte) bool {
	var env anthropicErrorEnvelope
	return json.Unmarshal(body, &env) == nil && env.Type == "error"
}

// errorDialect is coarser than the request format: every OpenAI-compatible
// surface shares OpenAI's error envelope.
func errorDialect(f Format) Format {
	switch normalizeFormat(f) {
	case FormatAnthropic:
		return FormatAnthropic
	case FormatGemini, FormatVertexEmbed, FormatVertexPredictEmbed, FormatGeminiEmbed, FormatGeminiBatchEmbed:
		return FormatGemini
	case FormatCohere, FormatCohereEmbed, FormatCohereRerank:
		return FormatCohere
	case FormatBedrock, FormatBedrockTitanEmbed:
		return FormatBedrock
	default:
		return FormatOpenAI
	}
}

// OpenAIErrorDialect reports whether gateway-generated errors for format use
// OpenAI's error envelope. Chat completions, responses, embeddings, files,
// images and audio do. Anthropic, Gemini, Cohere and Bedrock do not.
func OpenAIErrorDialect(format Format) bool {
	return errorDialect(format) == FormatOpenAI
}

// gatewayErrorDialect is narrower than errorDialect on purpose: rerank and the
// other embedding sources have always answered gateway errors in OpenAI's
// envelope, and only the native Google embeddings routes move to Google's.
func gatewayErrorDialect(source Format) Format {
	switch source {
	case FormatVertexPredictEmbed, FormatGeminiEmbed, FormatGeminiBatchEmbed:
		return FormatGemini
	default:
		return normalizeFormat(source)
	}
}

// EncodeErrorBody encodes a gateway-originated error in the client's dialect.
func EncodeErrorBody(source Format, status int, message string) []byte {
	return EncodeErrorBodyWithCode(source, status, message, "")
}

// EncodeErrorBodyWithCode is EncodeErrorBody with stable, when set, as the
// envelope's top-level code member.
func EncodeErrorBodyWithCode(source Format, status int, message, stable string) []byte {
	if message == "" {
		message = http.StatusText(status)
	}
	switch gatewayErrorDialect(source) {
	case FormatAnthropic:
		out, _ := json.Marshal(anthropicErrorEnvelope{
			Type: "error",
			Error: anthropicErrorBody{
				Type:    anthropicErrorType(status),
				Message: message,
			},
			Code: stable,
		})
		return out
	case FormatGemini:
		out, _ := json.Marshal(geminiErrorEnvelope{
			Error: geminiErrorBody{
				Code:    status,
				Message: message,
				Status:  geminiRPCStatus(status),
			},
			Code: stable,
		})
		return out
	case FormatCohere:
		out, _ := json.Marshal(cohereErrorEnvelope{Message: message, Code: stable})
		return out
	case FormatBedrock:
		out, _ := json.Marshal(bedrockErrorEnvelope{Type: BedrockErrorType(status), Message: message, Code: stable})
		return out
	default:
		out, _ := json.Marshal(defaultGatewayErrorEnvelope{
			Error: map[string]string{
				"type":    "invalid_request_error",
				"message": message,
			},
			Code: stable,
		})
		return out
	}
}

// AddErrorEnvelope adds to body, a policy block's own JSON object, the members
// source's SDKs read an error from, so that they show message instead of a bare
// status. message replaces body's own; an empty one keeps it, and falls back to
// the status text. The other members of body are kept, with one exception:
// Anthropic's envelope is identified by a top-level type of "error", which
// replaces body's.
// OpenAI's SDKs expose the error object alone, so theirs repeats the members of
// body and carries code. Cohere's error is the top-level message. A body that is
// not a JSON object, or that already has an error member, is returned unchanged.
func AddErrorEnvelope(source Format, status int, message string, code errcode.Code, body []byte) []byte {
	var members map[string]any
	if json.Unmarshal(body, &members) != nil || members == nil {
		return body
	}
	if _, ok := members["error"]; ok {
		return body
	}
	if message == "" {
		message, _ = members["message"].(string)
	}
	if message == "" {
		message = http.StatusText(status)
	}
	members["message"] = message
	switch gatewayErrorDialect(source) {
	case FormatAnthropic:
		members["type"] = "error"
		members["error"] = anthropicErrorBody{Type: anthropicErrorType(status), Message: message}
	case FormatGemini:
		members["error"] = geminiErrorBody{Code: status, Message: message, Status: geminiRPCStatus(status)}
	case FormatCohere:
	case FormatBedrock:
		members["__type"] = BedrockErrorType(status)
	default:
		nested := maps.Clone(members)
		if code != "" {
			nested["code"] = code
		}
		members["error"] = nested
	}
	out, err := json.Marshal(members)
	if err != nil {
		return body
	}
	return out
}

// EncodeOpenAIGatewayError encodes a gateway-generated error in OpenAI's
// envelope. code is the gateway's stable error code, such as model_not_allowed,
// and type follows status. An empty message becomes the status text so an
// internal error string is not substituted for a message the gateway withheld.
func EncodeOpenAIGatewayError(status int, code, message string) []byte {
	return EncodeOpenAIGatewayErrorWithCode(status, code, message, "")
}

// EncodeOpenAIGatewayErrorWithCode is EncodeOpenAIGatewayError with stable,
// when set, as the envelope's top-level code member; error.code stays code.
func EncodeOpenAIGatewayErrorWithCode(status int, code, message, stable string) []byte {
	if message == "" {
		message = http.StatusText(status)
	}
	if message == "" {
		message = http.StatusText(http.StatusInternalServerError)
	}
	out, _ := json.Marshal(openaiGatewayErrorEnvelope{
		Error: openaiGatewayErrorBody{
			Message: message,
			Type:    openaiErrorType(status),
			Code:    code,
		},
		Code: stable,
	})
	return out
}

// EncodeUpstreamTimeout is the 504 a caller sees when the upstream did not
// answer in time, in the ingress dialect. The message does not say "stream":
// the same timeout fires for a non-streaming completion and for a stream that
// has not sent headers yet.
func EncodeUpstreamTimeout(source Format) []byte {
	if OpenAIErrorDialect(source) {
		return EncodeOpenAIGatewayError(http.StatusGatewayTimeout, UpstreamTimeoutCode, UpstreamTimeoutMessage)
	}
	return EncodeErrorBody(source, http.StatusGatewayTimeout, UpstreamTimeoutMessage)
}

// upstreamTimedOut reports a response whose body must not be relayed: a 504,
// or one of the plain timeout texts provider gateways write for a slow
// completion.
func upstreamTimedOut(status int, body []byte) bool {
	if status == http.StatusGatewayTimeout {
		return true
	}
	text := bytes.TrimSpace(body)
	if message := ProviderErrorMessage(body); message != "" {
		text = bytes.TrimSpace([]byte(message))
	}
	for _, timeoutText := range upstreamTimeoutTexts {
		if bytes.EqualFold(text, timeoutText) {
			return true
		}
	}
	return false
}

func openaiErrorType(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return "authentication_error"
	case http.StatusForbidden:
		return "permission_error"
	case http.StatusNotFound:
		return "not_found_error"
	case http.StatusTooManyRequests:
		return "rate_limit_error"
	case http.StatusGatewayTimeout:
		return "timeout_error"
	}
	if status >= http.StatusInternalServerError {
		return "server_error"
	}
	return "invalid_request_error"
}

// StreamErrorEvent encodes a mid-stream error as SSE in the client's dialect.
// status drives the Anthropic and Gemini error taxonomies; errType is the
// OpenAI-family error type, which the other dialects have no slot for.
func StreamErrorEvent(source Format, status int, errType, message string) []byte {
	if status == 0 {
		status = http.StatusInternalServerError
	}
	if errType == "" {
		errType = StreamErrorTypeUpstream
	}
	if message == "" {
		message = StreamErrorMessageUpstreamTerminated
	}
	switch normalizeFormat(source) {
	case FormatAnthropic:
		event := append([]byte("event: error\ndata: "), EncodeErrorBody(FormatAnthropic, status, message)...)
		return append(event, '\n')
	case FormatGemini:
		event := append([]byte("data: "), EncodeErrorBody(FormatGemini, status, message)...)
		return append(event, '\n')
	default:
		data, _ := json.Marshal(openaiStreamErrorEnvelope{
			Error: openaiStreamErrorBody{
				Message: message,
				Type:    errType,
			},
		})
		return append([]byte("data: "), data...)
	}
}

// StreamBlockedEvent encodes the error-envelope channel for a guardrail block
// on an in-flight stream. It is the secondary signal: the primary one is the
// finish-reason terminator each dialect carries on its own stream chunks,
// synthesised through EncodeStreamChunkFor. A blocked stream emits the
// finish-reason terminator first and this event after it, never this event
// alone — emitting it alone leaves a Responses output_item unterminated, which
// is the failure the terminators exist to avoid.
//
// Two dialects carry their block on the terminator alone, for the same reason
// in two strengths: their SDKs cannot read this channel as a block.
//
//   - Anthropic returns nothing at all, because its SDK does not ignore the
//     event, it raises on it. anthropic-sdk-python raises unconditionally on
//     an SSE whose event is "error" (_streaming.py), and _make_status_error
//     dispatches on response.status_code. Our SSE rides a 200, so it falls
//     past every branch to the base APIStatusError with status_code 200: an
//     `except anthropic.PermissionDeniedError` does not catch it despite the
//     "permission_error" type we put in the body, and the TS SDK is worse
//     still, raising a base APIError with status undefined. MessageStream has
//     no try/except around the iteration, so get_final_message() raises and
//     finalMessage() rejects on a message that is otherwise complete, leaving
//     it reachable only through current_message_snapshot. The terminator
//     (content_block_stop, message_delta with stop_reason "refusal",
//     message_stop) carries the whole signal and is the one the SDK surfaces:
//     the accumulator assigns "refusal" straight onto the final Message, and
//     has done since 0.50.0.
//   - Cohere has no error member in its streamed-response union, so it falls
//     through to the default rather than emit a discriminant its SDK skips
//     silently; its block travels as ERROR plus delta.error on the message-end
//     terminator.
//
// Each element is one SSE line and every dialect that emits one ends with the
// same empty-line separator, so callers frame them identically; a nil return
// means this dialect has nothing to add and the caller appends nothing.
//
// reason reaches the wire only where the dialect has a free-form slot
// (OpenAI-chat "type", Responses "code") and is constrained to the closed set
// streamBlockedReason allows; the rest carry the block through their own
// permission-denied taxonomy.
//
// direction ("input" or "output"; a stream is only ever cut on output) and
// details are added to the error object of the two dialects whose error object
// is free to carry them, the OpenAI-chat default and Responses. Gemini's error
// object is the google.rpc.Status shape, so they travel there as the metadata
// of one google.rpc.ErrorInfo detail, and the dialects above carry no event at
// all.
func StreamBlockedEvent(source Format, reason, message, direction string, details *StreamBlockDetails) [][]byte {
	reason = streamBlockedReason(reason)
	if message == "" {
		message = defaultStreamBlockedMessage
	}
	switch normalizeFormat(source) {
	case FormatAnthropic:
		return nil
	case FormatGemini:
		data, _ := json.Marshal(geminiErrorEnvelope{
			Error: geminiErrorBody{
				Code:    http.StatusForbidden,
				Message: message,
				Status:  geminiRPCStatus(http.StatusForbidden),
				Details: []geminiErrorInfo{{
					Type:     geminiErrorInfoType,
					Reason:   strings.ToUpper(reason),
					Domain:   geminiErrorInfoDomain,
					Metadata: details.metadata(direction),
				}},
			},
		})
		return SSEData(data)
	case FormatOpenAIResponses:
		data, _ := json.Marshal(responsesStreamErrorEvent{
			Type:               "error",
			Code:               reason,
			Message:            message,
			Direction:          direction,
			StreamBlockDetails: details,
		})
		return SSEEvent("error", data)
	default:
		data, _ := json.Marshal(openaiStreamErrorEnvelope{
			Error: openaiStreamErrorBody{
				Message:            message,
				Type:               reason,
				Direction:          direction,
				StreamBlockDetails: details,
			},
		})
		return SSEData(data)
	}
}

func NeedsAdaptedError(source Format) bool {
	switch gatewayErrorDialect(source) {
	case FormatAnthropic, FormatGemini, FormatCohere, FormatBedrock:
		return true
	default:
		return false
	}
}

func anthropicErrorType(status int) string {
	switch status {
	case http.StatusBadRequest, http.StatusMethodNotAllowed, http.StatusRequestEntityTooLarge,
		http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity:
		return "invalid_request_error"
	case http.StatusUnauthorized:
		return "authentication_error"
	case http.StatusForbidden:
		return "permission_error"
	case http.StatusNotFound:
		return "not_found_error"
	case http.StatusTooManyRequests:
		return "rate_limit_error"
	case http.StatusGatewayTimeout:
		return "timeout_error"
	case http.StatusServiceUnavailable, 529:
		return "overloaded_error"
	default:
		return "api_error"
	}
}

func geminiRPCStatus(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "INVALID_ARGUMENT"
	case http.StatusUnauthorized:
		return "UNAUTHENTICATED"
	case http.StatusForbidden:
		return "PERMISSION_DENIED"
	case http.StatusNotFound:
		return "NOT_FOUND"
	case http.StatusTooManyRequests:
		return "RESOURCE_EXHAUSTED"
	case http.StatusInternalServerError:
		return "INTERNAL"
	case http.StatusBadGateway, http.StatusServiceUnavailable:
		return "UNAVAILABLE"
	case http.StatusGatewayTimeout:
		return "DEADLINE_EXCEEDED"
	default:
		return "UNKNOWN"
	}
}

// HeaderAmznErrorType carries the exception name of an AWS error. SDKs read it
// before the body, so a client cannot classify an error without it.
const HeaderAmznErrorType = "X-Amzn-Errortype"

// BedrockErrorType names the Bedrock Runtime exception for an HTTP status.
// Every name is modelled in the bedrock-runtime API, so SDKs raise a typed
// error. A policy block is a 403 and therefore AccessDeniedException; the
// "error" key of the body tells it from an IAM denial.
func BedrockErrorType(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return "UnrecognizedClientException"
	case http.StatusForbidden:
		return "AccessDeniedException"
	case http.StatusNotFound:
		return "ResourceNotFoundException"
	case http.StatusRequestTimeout:
		return "ModelTimeoutException"
	case http.StatusFailedDependency:
		return "ModelErrorException"
	case http.StatusTooManyRequests:
		return "ThrottlingException"
	case http.StatusServiceUnavailable:
		return "ServiceUnavailableException"
	}
	switch {
	case status >= 400 && status < 500:
		return "ValidationException"
	default:
		return "InternalServerException"
	}
}

// BedrockErrorEnvelope turns a gateway error body into an AWS-compatible one:
// __type and message are merged into the gateway's own object, which keeps its
// error, type and policy fields, so a client that knows the gateway shape
// still reads it. It returns the headers to send with it. A body that is not a
// JSON object is wrapped, with its text as the message.
func BedrockErrorEnvelope(status int, body []byte) (map[string][]string, []byte) {
	name := BedrockErrorType(status)
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(body, &fields); err != nil || fields == nil {
		fields = map[string]json.RawMessage{}
		if text := string(bytes.TrimSpace(body)); text != "" && !json.Valid(body) {
			raw, _ := json.Marshal(text)
			fields["message"] = raw
		}
	}
	if !isJSONString(fields["message"]) {
		msg := nestedErrorMessage(fields["error"])
		if msg == "" {
			msg = http.StatusText(status)
		}
		fields["message"], _ = json.Marshal(msg)
	}
	fields["__type"], _ = json.Marshal(name)
	out, err := json.Marshal(fields)
	if err != nil {
		out = EncodeErrorBody(FormatBedrock, status, "")
	}
	return map[string][]string{
		"Content-Type":      {"application/json"},
		HeaderAmznErrorType: {name},
	}, out
}

func isJSONString(raw json.RawMessage) bool {
	return len(raw) > 0 && raw[0] == '"'
}

func nestedErrorMessage(raw json.RawMessage) string {
	var nested struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(raw, &nested) != nil {
		return ""
	}
	return nested.Message
}
