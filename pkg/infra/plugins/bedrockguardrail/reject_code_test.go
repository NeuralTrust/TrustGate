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
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
)

func TestFindingErrorCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		f    finding
		want errcode.Code
	}{
		{"denied topic", finding{policy: policyTopic}, errcode.DeniedTopic},
		{"denied word", finding{policy: policyWord}, errcode.DeniedWord},
		{"prompt attack", finding{policy: policyContent, matchType: "PROMPT_ATTACK"}, errcode.PromptInjection},
		{"hate", finding{policy: policyContent, matchType: "HATE"}, errcode.ToxicContent},
		{"pii entity", finding{policy: policySensitiveInformation, matchType: "EMAIL"}, errcode.PIIDetected},
		{"aws secret key", finding{policy: policySensitiveInformation, matchType: "AWS_SECRET_KEY"}, errcode.SecretDetected},
		{"password", finding{policy: policySensitiveInformation, matchType: "PASSWORD"}, errcode.SecretDetected},
		{"custom regex", finding{policy: policySensitiveInformation, matchType: matchTypeRegex}, errcode.PolicyBlocked},
		{"contextual grounding", finding{policy: policyContextualGrounding}, errcode.PolicyBlocked},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.f.errorCode(); got != tt.want {
				t.Fatalf("errorCode() = %q, want %q", got, tt.want)
			}
			if pe := blockError("", tt.f); pe.ErrorCode != tt.want {
				t.Fatalf("blockError().ErrorCode = %q, want %q", pe.ErrorCode, tt.want)
			}
		})
	}
}
