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

// Package errcode is the closed set of codes the gateway puts on the errors it
// answers itself, so that a client can tell why a request was refused, and tell
// a gateway error from a provider error the gateway relayed, without parsing
// free text.
//
// A code rides on the error twice: as the `code` member of the JSON body (see
// Inject) and as the Header response header. The header is the one place every
// provider SDK exposes whatever the body looks like; the body member is what a
// client reading raw HTTP, or the Anthropic SDK's error body, sees.
//
// Every code starts with Prefix, which no provider uses, so a code can never be
// mistaken for one a provider sent. The set is closed: a new code is added here
// with its Dictionary entry and to docs/error-codes.md, and a code, once
// published, is never renamed or given another meaning.
package errcode

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
)

// Code is a stable, machine-readable identifier of why the gateway answered
// an error.
type Code string

// Header carries the code of a gateway-originated error. It follows the
// X-NeuralTrust-* naming of the gateway's other response headers. A response
// relayed from a provider never carries it.
const Header = "X-NeuralTrust-Error-Code"

// Prefix starts every code.
const Prefix = "trustgate_"

// Policy blocks (403).
const (
	PromptInjection      Code = "trustgate_prompt_injection"
	PIIDetected          Code = "trustgate_pii_detected"
	SecretDetected       Code = "trustgate_secret_detected"
	ToxicContent         Code = "trustgate_toxic_content"
	DeniedTopic          Code = "trustgate_denied_topic"
	DeniedWord           Code = "trustgate_denied_word"
	MaliciousURL         Code = "trustgate_malicious_url"
	PolicyBlocked        Code = "trustgate_policy_blocked"
	ContentUninspectable Code = "trustgate_content_uninspectable"
	MaskUnsupported      Code = "trustgate_mask_unsupported"
	ModelNotAllowed      Code = "trustgate_model_not_allowed"
	ToolNotAllowed       Code = "trustgate_tool_not_allowed"
	CostCapExceeded      Code = "trustgate_cost_cap_exceeded"
	ModelUnpriced        Code = "trustgate_model_unpriced"
	NoModelAccess        Code = "trustgate_no_model_access"
	Forbidden            Code = "trustgate_forbidden"
)

// Rate limits (429).
const (
	PlanRateLimited    Code = "trustgate_plan_rate_limited"
	GuardRateLimited   Code = "trustgate_guard_rate_limited"
	RateLimited        Code = "trustgate_rate_limited"
	ConcurrencyLimited Code = "trustgate_concurrency_limited"
	TokenLimitReached  Code = "trustgate_token_limit_reached"
	ToolRateLimited    Code = "trustgate_tool_rate_limited"
)

// Request errors (4xx).
const (
	Unauthenticated           Code = "trustgate_unauthenticated"
	InvalidProviderCredential Code = "trustgate_invalid_provider_credential"
	ManagedLimit              Code = "trustgate_managed_limit"
	PlanLimitReached          Code = "trustgate_plan_limit_reached"
	InsufficientFunds         Code = "trustgate_insufficient_funds"
	NotFound                  Code = "trustgate_not_found"
	ModelNotSupported         Code = "trustgate_model_not_supported"
	MethodNotAllowed          Code = "trustgate_method_not_allowed"
	InvalidRequest            Code = "trustgate_invalid_request"
	InvalidRequestBody        Code = "trustgate_invalid_request_body"
	InvalidModel              Code = "trustgate_invalid_model"
	ModelNotChatCapable       Code = "trustgate_model_not_chat_capable"
	ContextLengthExceeded     Code = "trustgate_context_length_exceeded"
	ToolNameReserved          Code = "trustgate_tool_name_reserved"
	TemplateError             Code = "trustgate_template_error"
	LengthRequired            Code = "trustgate_length_required"
	RequestTooLarge           Code = "trustgate_request_too_large"
	UnsupportedEncoding       Code = "trustgate_unsupported_content_encoding"
	WrongDataPlane            Code = "trustgate_wrong_data_plane"
	RequestTimeout            Code = "trustgate_request_timeout"
	HeadersTooLarge           Code = "trustgate_request_headers_too_large"
)

// Gateway and upstream failures (5xx).
const (
	InternalError           Code = "trustgate_internal_error"
	GuardFailed             Code = "trustgate_guard_failed"
	BackendError            Code = "trustgate_backend_error"
	ProviderCredentialError Code = "trustgate_provider_credential_error" // #nosec G101 -- error code name, not a credential
	NoBackendAvailable      Code = "trustgate_no_backend_available"
	ServiceUnavailable      Code = "trustgate_service_unavailable"
	RateLimitUnavailable    Code = "trustgate_rate_limit_unavailable"
	BudgetUnavailable       Code = "trustgate_budget_unavailable"
	SecretUnavailable       Code = "trustgate_secret_unavailable"
	UpstreamTimeout         Code = "trustgate_upstream_timeout"
)

// Entry documents one code: the HTTP status it is answered with and what it
// means to the caller.
type Entry struct {
	Code        Code
	Status      int
	Description string
}

var dictionary = []Entry{
	{PromptInjection, http.StatusForbidden, "A policy detected a prompt injection or jailbreak attempt."},
	{PIIDetected, http.StatusForbidden, "A policy detected personal data."},
	{SecretDetected, http.StatusForbidden, "A policy detected a credential or other secret."},
	{ToxicContent, http.StatusForbidden, "A policy detected hateful, violent, sexual, self-harm or harassing content."},
	{DeniedTopic, http.StatusForbidden, "The content is about a topic a policy denies."},
	{DeniedWord, http.StatusForbidden, "The content contains a word or phrase a policy denies."},
	{MaliciousURL, http.StatusForbidden, "A policy detected a malicious URL."},
	{PolicyBlocked, http.StatusForbidden, "A policy blocked the request or response and no more specific code applies."},
	{ContentUninspectable, http.StatusForbidden, "Blocked because a policy could not inspect the content (fail-closed)."},
	{MaskUnsupported, http.StatusForbidden, "A policy required masking that cannot be applied on this protocol."},
	{ModelNotAllowed, http.StatusForbidden, "The requested model is not allowed for this caller or route."},
	{ToolNotAllowed, http.StatusForbidden, "The request uses a tool that a policy does not allow."},
	{CostCapExceeded, http.StatusForbidden, "The requested model's price exceeds a cost cap policy."},
	{ModelUnpriced, http.StatusForbidden, "The model has no price, so a budget policy cannot be enforced on it."},
	{NoModelAccess, http.StatusForbidden, "The key has no access to any model on this gateway."},
	{Forbidden, http.StatusForbidden, "The caller is not allowed on this route."},

	{PlanRateLimited, http.StatusTooManyRequests, "The tenant's gateway plan limit was reached."},
	{GuardRateLimited, http.StatusTooManyRequests, "The tenant's TrustGuard plan limit was reached."},
	{RateLimited, http.StatusTooManyRequests, "A rate_limiter policy limit was reached."},
	{ConcurrencyLimited, http.StatusTooManyRequests, "Too many requests are in flight for this policy."},
	{TokenLimitReached, http.StatusTooManyRequests, "A token or budget limit was reached."},
	{ToolRateLimited, http.StatusTooManyRequests, "A per-tool rate limit was reached."},

	{Unauthenticated, http.StatusUnauthorized, "The gateway credential is missing or invalid."},
	{InvalidProviderCredential, http.StatusUnauthorized, "The provider credential sent by the caller was rejected."},
	{ManagedLimit, http.StatusPaymentRequired, "The organization reached its monthly limit for NeuralTrust-provided models."},
	{PlanLimitReached, http.StatusPaymentRequired, "The organization's free plan reached its monthly limit."},
	{InsufficientFunds, http.StatusPaymentRequired, "The organization's prepaid balance is exhausted."},
	{NotFound, http.StatusNotFound, "No route, resource or model matched the request."},
	{ModelNotSupported, http.StatusNotFound, "No registry serves the requested model."},
	{MethodNotAllowed, http.StatusMethodNotAllowed, "The route does not accept this HTTP method."},
	{InvalidRequest, http.StatusBadRequest, "The request is not valid for this route."},
	{InvalidRequestBody, http.StatusBadRequest, "The request body could not be decoded."},
	{InvalidModel, http.StatusBadRequest, "The model reference is malformed."},
	{ModelNotChatCapable, http.StatusBadRequest, "The model does not support chat."},
	{ContextLengthExceeded, http.StatusBadRequest, "The request exceeds the model's context window."},
	{ToolNameReserved, http.StatusBadRequest, "The request defines a tool whose name the gateway reserves."},
	{TemplateError, http.StatusBadRequest, "The request does not fit its prompt template; `type` names the reason."},
	{LengthRequired, http.StatusLengthRequired, "A request size policy requires a Content-Length."},
	{RequestTooLarge, http.StatusRequestEntityTooLarge, "The request body exceeds the gateway's size limit or a request size policy."},
	{UnsupportedEncoding, http.StatusUnsupportedMediaType, "The request body uses a Content-Encoding the gateway does not decode."},
	{WrongDataPlane, http.StatusMisdirectedRequest, "The gateway is served by its own data plane; send the request to that data plane's proxy."},
	{RequestTimeout, http.StatusRequestTimeout, "The client did not send the whole request in time."},
	{HeadersTooLarge, http.StatusRequestHeaderFieldsTooLarge, "The request headers exceed the gateway's limit."},

	{InternalError, http.StatusInternalServerError, "The gateway failed unexpectedly."},
	{GuardFailed, http.StatusBadGateway, "A blocking response policy failed."},
	{BackendError, http.StatusBadGateway, "The upstream call failed."},
	{ProviderCredentialError, http.StatusBadGateway, "The gateway could not obtain the provider credential."},
	{NoBackendAvailable, http.StatusServiceUnavailable, "No healthy backend can serve the model."},
	{ServiceUnavailable, http.StatusServiceUnavailable, "A dependency of the gateway is unavailable."},
	{RateLimitUnavailable, http.StatusServiceUnavailable, "The rate-limit store is unavailable and the limit fails closed."},
	{BudgetUnavailable, http.StatusServiceUnavailable, "The token budget store is unavailable and the limit fails closed."},
	{SecretUnavailable, http.StatusServiceUnavailable, "A secret the route needs could not be resolved."},
	{UpstreamTimeout, http.StatusGatewayTimeout, "The upstream did not answer in time."},
}

// Dictionary returns every code with its status and meaning, in documentation
// order. The caller may modify the returned slice.
func Dictionary() []Entry {
	return append([]Entry(nil), dictionary...)
}

var known = func() map[Code]struct{} {
	m := make(map[Code]struct{}, len(dictionary))
	for _, e := range dictionary {
		m[e.Code] = struct{}{}
	}
	return m
}()

// Known reports whether c is in the dictionary.
func Known(c Code) bool {
	_, ok := known[c]
	return ok
}

// ForStatus is the code of a gateway error that names no more specific one,
// chosen by its HTTP status. It returns "" for a status below 400.
func ForStatus(status int) Code {
	switch status {
	case http.StatusBadRequest:
		return InvalidRequest
	case http.StatusUnauthorized:
		return Unauthenticated
	case http.StatusPaymentRequired:
		return ManagedLimit
	case http.StatusForbidden:
		return PolicyBlocked
	case http.StatusNotFound:
		return NotFound
	case http.StatusMethodNotAllowed:
		return MethodNotAllowed
	case http.StatusLengthRequired:
		return LengthRequired
	case http.StatusRequestEntityTooLarge:
		return RequestTooLarge
	case http.StatusUnsupportedMediaType:
		return UnsupportedEncoding
	case http.StatusMisdirectedRequest:
		return WrongDataPlane
	case http.StatusRequestTimeout:
		return RequestTimeout
	case http.StatusRequestHeaderFieldsTooLarge:
		return HeadersTooLarge
	case http.StatusTooManyRequests:
		return RateLimited
	case http.StatusBadGateway:
		return BackendError
	case http.StatusServiceUnavailable:
		return ServiceUnavailable
	case http.StatusGatewayTimeout:
		return UpstreamTimeout
	}
	switch {
	case status >= http.StatusInternalServerError:
		return InternalError
	case status >= http.StatusBadRequest:
		return InvalidRequest
	default:
		return ""
	}
}

// Or returns c, or fallback when c is empty.
func (c Code) Or(fallback Code) Code {
	if c == "" {
		return fallback
	}
	return c
}

// Inject adds code to a JSON error body as a top-level "code" member, without
// changing anything else in it.
//
// Nested members are never touched: an "error" object keeps its own members,
// "code" included or absent, because integrations read error.code and fall
// back to error.type, and a new value there would change what they match on.
// A top-level "code" that is already present is left as it is. The member is
// appended, so the existing bytes keep their order. A body that is not a JSON
// object is returned unchanged, as is every body when code is empty.
func Inject(body []byte, code Code) []byte {
	if code == "" || !json.Valid(body) {
		return body
	}
	closing, members, hasCode, ok := topObject(body)
	if !ok || hasCode {
		return body
	}
	var escaped []byte
	if !Known(code) {
		// A dictionary code is plain ASCII and is quoted as it is; anything
		// else goes through encoding/json.
		var err error
		if escaped, err = json.Marshal(string(code)); err != nil {
			return body
		}
	}
	out := make([]byte, 0, len(body)+len(code)+len(`,"code":""`)+len(escaped))
	out = append(out, body[:closing]...)
	if members > 0 {
		out = append(out, ',')
	}
	out = append(out, `"code":`...)
	if escaped != nil {
		out = append(out, escaped...)
	} else {
		out = append(append(append(out, '"'), code...), '"')
	}
	return append(out, body[closing:]...)
}

// topObject reads the top-level members of body, which json.Valid has already
// accepted, without decoding any value. It returns the index of the closing
// brace, the member count and whether one of the members is "code"; ok is
// false when body is not a JSON object.
func topObject(body []byte) (closing, members int, hasCode, ok bool) {
	i := skipSpace(body, 0)
	if i >= len(body) || body[i] != '{' {
		return 0, 0, false, false
	}
	i = skipSpace(body, i+1)
	if i < len(body) && body[i] == '}' {
		return i, 0, false, true
	}
	for i < len(body) {
		keyEnd := skipString(body, i)
		if keyIs(body[i+1:keyEnd-1], "code") {
			hasCode = true
		}
		// Past the colon to the value, then past the value.
		i = skipSpace(body, skipSpace(body, keyEnd)+1)
		i = skipSpace(body, skipValue(body, i))
		members++
		if i >= len(body) {
			break
		}
		if body[i] == '}' {
			return i, members, hasCode, true
		}
		i = skipSpace(body, i+1)
	}
	return 0, 0, false, false
}

// keyIs compares a raw JSON key with name, decoding it when it has escapes.
func keyIs(raw []byte, name string) bool {
	if bytes.IndexByte(raw, '\\') < 0 {
		return string(raw) == name
	}
	var decoded string
	quoted := make([]byte, 0, len(raw)+2)
	quoted = append(append(append(quoted, '"'), raw...), '"')
	return json.Unmarshal(quoted, &decoded) == nil && decoded == name
}

func skipSpace(body []byte, i int) int {
	for i < len(body) && (body[i] == ' ' || body[i] == '\t' || body[i] == '\n' || body[i] == '\r') {
		i++
	}
	return i
}

// skipString returns the offset just past the string opening at body[i].
func skipString(body []byte, i int) int {
	for j := i + 1; j < len(body); j++ {
		switch body[j] {
		case '\\':
			j++
		case '"':
			return j + 1
		}
	}
	return len(body)
}

// skipValue returns the offset just past the value starting at body[i].
func skipValue(body []byte, i int) int {
	switch body[i] {
	case '"':
		return skipString(body, i)
	case '{', '[':
		depth := 0
		for j := i; j < len(body); j++ {
			switch body[j] {
			case '"':
				j = skipString(body, j) - 1
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return j + 1
				}
			}
		}
		return len(body)
	default:
		j := i
		for j < len(body) && !strings.ContainsRune(",}] \t\n\r", rune(body[j])) {
			j++
		}
		return j
	}
}
