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

package googlemodelarmor

import (
	"encoding/json"
	"net/http"
	"strings"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
)

const typeModelArmorBlocked = "model_armor_blocked"

// errorCode is the client-facing code of the Model Armor filter that matched.
// Sensitive Data Protection finds personal and other sensitive data; RAI and
// CSAM find harmful content.
func (f finding) errorCode() errcode.Code {
	switch f.filter {
	case filterPIAndJailbreak:
		return errcode.PromptInjection
	case filterSDP:
		return errcode.PIIDetected
	case filterRAI, filterCSAM:
		return errcode.ToxicContent
	case filterMaliciousURIs:
		return errcode.MaliciousURL
	default:
		return errcode.PolicyBlocked
	}
}

func blockError(message string, f finding) *appplugins.PluginError {
	msg := strings.TrimSpace(message)
	if msg == "" {
		msg = appplugins.DefaultBlockMessage
	}
	return &appplugins.PluginError{
		StatusCode: http.StatusForbidden,
		Type:       typeModelArmorBlocked,
		Message:    msg,
		Headers:    map[string][]string{"Content-Type": {"application/json"}},
		Body:       blockBody(msg, f),
		ErrorCode:  f.errorCode(),
	}
}

func blockBody(message string, f finding) []byte {
	body := struct {
		Error struct {
			Type      string   `json:"type"`
			Message   string   `json:"message"`
			Filter    string   `json:"filter"`
			InfoTypes []string `json:"info_types,omitempty"`
		} `json:"error"`
	}{}
	body.Error.Type = typeModelArmorBlocked
	body.Error.Message = message
	body.Error.Filter = f.filter
	body.Error.InfoTypes = f.infoTypes
	raw, err := json.Marshal(body)
	if err != nil {
		return []byte(`{"error":{"type":"model_armor_blocked"}}`)
	}
	return raw
}
