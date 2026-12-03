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

package bedrockguardrail

import (
	"encoding/json"
	"net/http"
	"strings"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"

	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
)

const typeGuardrailBlocked = "guardrail_blocked"

// credentialEntities are the sensitive-information entity types that are
// credentials rather than personal data, so a block on them is a secret.
var credentialEntities = map[string]struct{}{
	string(types.GuardrailPiiEntityTypeAwsAccessKey): {},
	string(types.GuardrailPiiEntityTypeAwsSecretKey): {},
	string(types.GuardrailPiiEntityTypePassword):     {},
	string(types.GuardrailPiiEntityTypePin):          {},
}

// errorCode is the client-facing code of the policy that blocked: a denied
// topic or word, a prompt attack or a harmful-content filter, a credential or a
// PII entity. A custom regex can match anything, so it gets the generic code,
// as does contextual grounding.
func (f finding) errorCode() errcode.Code {
	switch f.policy {
	case policyTopic:
		return errcode.DeniedTopic
	case policyWord:
		return errcode.DeniedWord
	case policyContent:
		if f.matchType == string(types.GuardrailContentFilterTypePromptAttack) {
			return errcode.PromptInjection
		}
		return errcode.ToxicContent
	case policySensitiveInformation:
		if f.matchType == matchTypeRegex {
			return errcode.PolicyBlocked
		}
		if _, ok := credentialEntities[f.matchType]; ok {
			return errcode.SecretDetected
		}
		return errcode.PIIDetected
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
		Type:       typeGuardrailBlocked,
		Message:    msg,
		Headers:    map[string][]string{"Content-Type": {"application/json"}},
		Body:       blockBody(msg, f),
		ErrorCode:  f.errorCode(),
	}
}

func blockBody(message string, f finding) []byte {
	body := struct {
		Error struct {
			Type    string `json:"type"`
			Message string `json:"message"`
			Policy  string `json:"policy"`
			Name    string `json:"name,omitempty"`
		} `json:"error"`
	}{}
	body.Error.Type = typeGuardrailBlocked
	body.Error.Message = message
	body.Error.Policy = f.policy
	body.Error.Name = f.name
	raw, err := json.Marshal(body)
	if err != nil {
		return []byte(`{"error":{"type":"guardrail_blocked"}}`)
	}
	return raw
}
