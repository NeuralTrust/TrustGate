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

package proxy

import (
	"net/http"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
)

func TestRewritePlanRateLimitCodesOnlyGatewayResults(t *testing.T) {
	t.Parallel()

	flat := func(source string) []byte {
		body := `{"error":"rate limit exceeded","reason":"burst","limit":10,"retry_after_seconds":5`
		if source != "" {
			body += `,"source":"` + source + `"`
		}
		return []byte(body + "}")
	}
	tests := []struct {
		name string
		in   errcode.Code
		body []byte
		want errcode.Code
	}{
		{"provider 429 shaped like a plan body keeps no code", "", flat(""), ""},
		{"gateway 429 is named as the gateway plan", errcode.RateLimited, flat(""), errcode.PlanRateLimited},
		{"TrustGuard 429 is named as TrustGuard's plan", errcode.GuardRateLimited, flat("trustguard"), errcode.GuardRateLimited},
		{"policy limit keeps its code", errcode.RateLimited, []byte(`{"error":"rate limit exceeded","reason":"consumer"}`), errcode.RateLimited},
	}
	req := &infracontext.RequestContext{SourceFormat: "openai"}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := &ForwardResult{StatusCode: http.StatusTooManyRequests, Body: tt.body, ErrorCode: tt.in}
			RewritePlanRateLimit(req, result)
			if result.ErrorCode != tt.want {
				t.Fatalf("ErrorCode = %q, want %q", result.ErrorCode, tt.want)
			}
		})
	}
}
