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
	"net/http"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
)

func TestBlockErrorCodeFollowsThePrimaryFinding(t *testing.T) {
	t.Parallel()

	finding := func(signal string, confidence float64, enforced bool) GuardFinding {
		f := GuardFinding{Signal: &GuardFindingSignal{Type: signal, Confidence: confidence}}
		if enforced {
			f.Outcome = &GuardFindingOutcome{Action: "block"}
		}
		return f
	}
	tests := []struct {
		name string
		resp *GuardResponse
		want errcode.Code
	}{
		{"nil response", nil, errcode.PolicyBlocked},
		{"no findings", &GuardResponse{Status: statusBlock}, errcode.PolicyBlocked},
		{"prompt injection", &GuardResponse{Findings: []GuardFinding{finding("prompt_injection", 0.9, true)}}, errcode.PromptInjection},
		{"jailbreak", &GuardResponse{Findings: []GuardFinding{finding("jailbreak", 0.9, true)}}, errcode.PromptInjection},
		{"pii", &GuardResponse{Findings: []GuardFinding{finding("pii", 0.9, true)}}, errcode.PIIDetected},
		{"secret", &GuardResponse{Findings: []GuardFinding{finding("secret", 0.9, true)}}, errcode.SecretDetected},
		{"toxicity", &GuardResponse{Findings: []GuardFinding{finding("toxicity", 0.9, true)}}, errcode.ToxicContent},
		{"case and spaces", &GuardResponse{Findings: []GuardFinding{finding(" PII ", 0.9, true)}}, errcode.PIIDetected},
		{"unknown signal falls back", &GuardResponse{Findings: []GuardFinding{finding("gate_block", 0.9, true)}}, errcode.PolicyBlocked},
		{
			"the enforced finding wins over a stronger signal",
			&GuardResponse{Findings: []GuardFinding{finding("toxicity", 0.99, false), finding("pii", 0.6, true)}},
			errcode.PIIDetected,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := blockErrorCode(tt.resp); got != tt.want {
				t.Fatalf("blockErrorCode() = %q, want %q", got, tt.want)
			}
			if pe := blockError(tt.resp, "input"); pe.ErrorCode != tt.want {
				t.Fatalf("blockError().ErrorCode = %q, want %q", pe.ErrorCode, tt.want)
			}
		})
	}
}

func TestRateLimitErrorIsTheGuardPlanCode(t *testing.T) {
	t.Parallel()

	pe := rateLimitError(&rateLimitedError{})
	if pe.StatusCode != http.StatusTooManyRequests || pe.ErrorCode != errcode.GuardRateLimited {
		t.Fatalf("rateLimitError() = %d %q, want 429 %q", pe.StatusCode, pe.ErrorCode, errcode.GuardRateLimited)
	}
}
