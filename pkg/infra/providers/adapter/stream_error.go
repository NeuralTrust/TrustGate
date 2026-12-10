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
	"strings"
)

// UpstreamStreamError is the error object an upstream sent as a stream
// payload, as OpenAI-wire providers do when they fail after the response has
// started. A decoder reports it on CanonicalStreamChunk.UpstreamError.
//
// Cause is what the upstream's own error said about itself in structured
// fields, its type, code and status joined, and empty when it named itself
// only in prose. It is kept apart from the fields a decoder fills with its own
// wording, so a reader can tell an overloaded upstream from a rejected request
// whatever the client is told.
type UpstreamStreamError struct {
	Type           string
	Code           string
	Message        string
	Cause          string `json:"-"`
	decoderFailure bool
}

// DecoderFailure reports whether the decoder could not read an upstream event.
func (e *UpstreamStreamError) DecoderFailure() bool {
	return e != nil && e.decoderFailure
}

func (e *UpstreamStreamError) Error() string {
	if e.Message == "" {
		return "upstream sent a stream error: code " + e.Code
	}
	return "upstream sent a stream error: " + e.Message
}

// UpstreamErrorOnly reports whether c carries an upstream error and nothing
// else, the chunk a decoder returns for an error payload with no content,
// finish or usage.
func (c *CanonicalStreamChunk) UpstreamErrorOnly() bool {
	return c.UpstreamError != nil &&
		c.ID == "" && c.Model == "" && c.Role == "" && c.Delta == "" &&
		c.ReasoningDelta == "" && c.FinishReason == "" &&
		len(c.ToolCallDeltas) == 0 && c.Usage == nil && len(c.ProviderExtensions) == 0
}

type streamErrorBody struct {
	Type    string          `json:"type"`
	Code    json.RawMessage `json:"code"`
	Status  string          `json:"status"`
	Message string          `json:"message"`
}

// decodeStreamError returns the upstream error carried by raw, the value of a
// payload's top-level "error" key, or nil when raw is absent or carries no
// error: null, false, 0, an empty string, or an object with neither a message
// nor a code.
func decodeStreamError(raw json.RawMessage) *UpstreamStreamError {
	raw = bytes.TrimSpace(raw)
	switch string(raw) {
	case "", "null", "false", "0", `""`:
		return nil
	}
	var message string
	if json.Unmarshal(raw, &message) == nil {
		if message == "" {
			return nil
		}
		return &UpstreamStreamError{Message: message}
	}
	var body streamErrorBody
	if json.Unmarshal(raw, &body) != nil {
		return &UpstreamStreamError{Message: string(raw)}
	}
	code := errorCode(body.Code)
	if body.Message == "" && code == "" {
		return nil
	}
	return &UpstreamStreamError{
		Type:    body.Type,
		Code:    code,
		Message: body.Message,
		Cause:   errorCause(body.Type, code, body.Status),
	}
}

// errorCode returns an error's code as text, whether the upstream sent it as
// a string or a number, and empty for null, 0 or false.
func errorCode(raw json.RawMessage) string {
	code := string(bytes.Trim(bytes.TrimSpace(raw), `"`))
	switch code {
	case "null", "0", "false":
		return ""
	}
	return code
}

// errorCause is the cause of an upstream error: the structured fields that
// name it, such as its type, code and status, joined. It never falls back to
// the error's message, whose text may quote the caller's own input, so an
// error that names itself only in prose has no cause.
func errorCause(fields ...string) string {
	var parts []string
	for _, f := range fields {
		if f != "" {
			parts = append(parts, f)
		}
	}
	return strings.Join(parts, " ")
}

// ErrorBodyCause returns the cause of the error under the top-level "error"
// key of a provider's JSON body, read the way the stream decoders read an
// in-band error, so a buffered answer and a stream that carry the same error
// get the same cause. ok is false when body carries no such error.
func ErrorBodyCause(body []byte) (cause string, ok bool) {
	var envelope struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &envelope) != nil {
		return "", false
	}
	e := decodeStreamError(envelope.Error)
	if e == nil {
		return "", false
	}
	return e.Cause, true
}

// streamErrorCause returns the cause of the error object under raw's "error"
// key, empty when there is none.
func streamErrorCause(raw json.RawMessage) string {
	if e := decodeStreamError(raw); e != nil {
		return e.Cause
	}
	return ""
}

// HasStreamError reports whether a chunk's top-level "error" value carries an
// error by the rules the adapters decode it with: null, false, 0, an empty
// string and an object with neither a message nor a code carry none.
func HasStreamError(raw json.RawMessage) bool {
	return decodeStreamError(raw) != nil
}

// FinishFailure returns a client-facing message when finishReason reports that
// the upstream failed to produce a usable message rather than completing one:
// OpenRouter's "error" and Gemini's function call failures.
func FinishFailure(finishReason string) (string, bool) {
	switch finishReason {
	case "error":
		return "upstream reported an error while generating the message", true
	case "MALFORMED_FUNCTION_CALL":
		return "upstream generated a malformed tool call", true
	case "UNEXPECTED_TOOL_CALL":
		return "upstream called a tool that was not declared", true
	case "TOO_MANY_TOOL_CALLS":
		return "upstream made too many tool calls", true
	default:
		return "", false
	}
}

// truncatedFinish reports whether finishReason says the output was cut at a
// token limit, the output budget or the context window, so a tool call in
// flight may have lost the end of its arguments.
func truncatedFinish(finishReason string) bool {
	return finishReason == "length" || finishReason == "model_context_window_exceeded"
}
