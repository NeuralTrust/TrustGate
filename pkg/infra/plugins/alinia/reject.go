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

package alinia

import (
	"encoding/json"
	"net/http"
	"strings"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
)

// blockErrorCode is the client-facing code of an Alinia block. Alinia's
// flagged categories follow the guardrails a configuration enables, not a
// closed list, so they are not mapped to a specific code; the categories stay
// in the body.
const blockErrorCode = errcode.PolicyBlocked

const typeContentFlagged = "content_flagged"

func blockMessage(message string) string {
	if strings.TrimSpace(message) == "" {
		return appplugins.DefaultBlockMessage
	}
	return message
}

// blockError is the 403 a flagged evaluation answers in a mode that blocks. It
// names the policy that blocked and the categories Alinia flagged, never the
// scores or Alinia's own ids, which stay on the trace.
func blockError(message, policyName string, categories []string) *appplugins.PluginError {
	message = blockMessage(message)
	return &appplugins.PluginError{
		StatusCode: http.StatusForbidden,
		Type:       typeContentFlagged,
		Message:    message,
		Headers:    map[string][]string{"Content-Type": {"application/json"}},
		Body:       blockBody(message, policyName, categories),
		ErrorCode:  blockErrorCode,
	}
}

func blockBody(message, policyName string, categories []string) []byte {
	body := struct {
		Error struct {
			Type       string   `json:"type"`
			Message    string   `json:"message"`
			Policy     string   `json:"policy,omitempty"`
			Categories []string `json:"categories,omitempty"`
		} `json:"error"`
	}{}
	body.Error.Type = typeContentFlagged
	body.Error.Message = message
	body.Error.Policy = policyName
	body.Error.Categories = categories
	raw, err := json.Marshal(body)
	if err != nil {
		return []byte(`{"error":{"type":"content_flagged"}}`)
	}
	return raw
}
