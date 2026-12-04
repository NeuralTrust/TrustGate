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

package trustguard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	ratelimitapp "github.com/NeuralTrust/TrustGate/pkg/app/ratelimit"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
)

// signalCodes maps the TrustGuard signal types with a specific client-facing
// code. Any other signal, and a gate decision with no signal, falls back to
// errcode.PolicyBlocked; the raw type still travels in the body's reason.
var signalCodes = map[string]errcode.Code{
	"prompt_injection": errcode.PromptInjection,
	"jailbreak":        errcode.PromptInjection,
	"pii":              errcode.PIIDetected,
	"secret":           errcode.SecretDetected,
	"toxicity":         errcode.ToxicContent,
}

// blockErrorCode is the code of a block: the one the primary finding's signal
// names, the same finding the body's reason comes from.
func blockErrorCode(resp *GuardResponse) errcode.Code {
	if resp == nil {
		return errcode.PolicyBlocked
	}
	finding := selectPrimaryFinding(resp.Findings)
	if finding == nil || finding.Signal == nil {
		return errcode.PolicyBlocked
	}
	if code, ok := signalCodes[strings.ToLower(strings.TrimSpace(finding.Signal.Type))]; ok {
		return code
	}
	return errcode.PolicyBlocked
}

const typeBlocked = "trustguard_blocked"
const typeRateLimited = "trustguard_rate_limited"

const blockMessage = "request blocked due to a policy infraction"
const rateLimitMessage = "rate limit exceeded"

// blockError renders a TrustGuard block. direction ("input" or "output") says
// which leg of the exchange was blocked; it travels in the body so an
// integrator can tell a blocked prompt from a blocked completion.
func blockError(resp *GuardResponse, direction string) *appplugins.PluginError {
	message := clientBlockMessage(resp)
	return &appplugins.PluginError{
		StatusCode: http.StatusForbidden,
		Type:       typeBlocked,
		Message:    message,
		Body:       blockBody(resp, message, direction),
		ErrorCode:  blockErrorCode(resp),
	}
}

func rateLimitError(err *rateLimitedError) *appplugins.PluginError {
	return &appplugins.PluginError{
		StatusCode: http.StatusTooManyRequests,
		Type:       typeRateLimited,
		Message:    rateLimitMessage,
		Headers:    err.headers,
		Body:       rateLimitBody(err.body),
		ErrorCode:  errcode.GuardRateLimited,
	}
}

// rateLimitBody is TrustGuard's 429 body with source set to TrustGuard, so the
// proxy tells the client it was TrustGuard's plan that was reached and not the
// gateway's. A body that is not a JSON object is replaced.
func rateLimitBody(raw []byte) []byte {
	var payload map[string]any
	if json.Unmarshal(raw, &payload) != nil || payload == nil {
		payload = map[string]any{
			"error":   rateLimitMessage,
			"message": "Request blocked: rate limit exceeded.",
		}
	}
	payload["source"] = ratelimitapp.SourceTrustGuard
	body, err := json.Marshal(payload)
	if err != nil {
		return raw
	}
	return body
}

func blockBody(resp *GuardResponse, message, direction string) []byte {
	if message == "" {
		message = blockMessage
	}
	body := struct {
		Status       string `json:"status"`
		Message      string `json:"message"`
		Type         string `json:"type,omitempty"`
		Direction    string `json:"direction,omitempty"`
		Reason       string `json:"reason,omitempty"`
		Plugin       string `json:"plugin,omitempty"`
		DetectorName string `json:"detector_name,omitempty"`
		GateName     string `json:"gate_name,omitempty"`
		TraceID      string `json:"trace_id,omitempty"`
		RequestID    string `json:"request_id,omitempty"`
	}{
		Status:    statusBlock,
		Message:   message,
		Type:      typeBlocked,
		Direction: direction,
	}
	if resp != nil {
		// An unrecognized status is fail-closed as a block. The client body
		// keeps "block" or "ask"; the raw token stays in the warn log.
		if resp.Status == statusBlock || resp.Status == statusAsk {
			body.Status = resp.Status
		}
		body.TraceID = resp.TraceID
		body.RequestID = resp.RequestID
		if finding := selectPrimaryFinding(resp.Findings); finding != nil {
			if finding.Signal != nil {
				body.Reason = finding.Signal.Type
			}
			if finding.Source != nil {
				body.Plugin = finding.Source.Plugin
				body.DetectorName = finding.Source.DetectorName
				body.GateName = finding.Source.GateName
			}
		}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return []byte(`{"status":"block","message":"request blocked due to a policy infraction","type":"trustguard_blocked"}`)
	}
	return raw
}

func clientBlockMessage(resp *GuardResponse) string {
	if resp == nil {
		return blockMessage
	}
	finding := selectPrimaryFinding(resp.Findings)
	if finding == nil {
		return blockMessage
	}
	reason := ""
	if finding.Signal != nil {
		reason = strings.TrimSpace(finding.Signal.Type)
	}
	name := ""
	if finding.Source != nil {
		name = strings.TrimSpace(finding.Source.DetectorName)
		if name == "" {
			name = strings.TrimSpace(finding.Source.GateName)
		}
	}
	switch {
	case reason != "" && name != "":
		return fmt.Sprintf("Request blocked by security policy: %s (%s).", reason, name)
	case reason != "":
		return fmt.Sprintf("Request blocked by security policy: %s.", reason)
	case name != "":
		return fmt.Sprintf("Request blocked by security policy (%s).", name)
	default:
		return blockMessage
	}
}
