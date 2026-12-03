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

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
)

func TestResponseErrorCode(t *testing.T) {
	t.Parallel()

	provider429 := &ProviderResponse{StatusCode: http.StatusTooManyRequests}
	tests := []struct {
		name     string
		outcome  *appplugins.StageOutcome
		provider *ProviderResponse
		want     errcode.Code
	}{
		{"provider answer, no plugin", nil, provider429, ""},
		{"plugin passed it through", &appplugins.StageOutcome{}, provider429, ""},
		{
			"rewrite keeping the provider's status stays the provider's",
			&appplugins.StageOutcome{ShortCircuit: true, StatusCode: http.StatusTooManyRequests},
			provider429, "",
		},
		{
			"plugin refusal with a status of its own",
			&appplugins.StageOutcome{ShortCircuit: true, StatusCode: http.StatusForbidden},
			&ProviderResponse{StatusCode: http.StatusOK}, errcode.PolicyBlocked,
		},
		{
			"plugin refusal naming its code keeps it",
			&appplugins.StageOutcome{ShortCircuit: true, StatusCode: http.StatusTooManyRequests, ErrorCode: errcode.ToolRateLimited},
			provider429, errcode.ToolRateLimited,
		},
		{
			"gateway answer in the provider's place",
			nil, &ProviderResponse{StatusCode: http.StatusBadRequest, ErrorCode: errcode.InvalidRequest}, errcode.InvalidRequest,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := responseErrorCode(tt.outcome, tt.provider); got != tt.want {
				t.Fatalf("responseErrorCode() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestResponsesStateRejectionIsTheGateways(t *testing.T) {
	t.Parallel()

	resp, ok := responsesStateRejection(&registry.Registry{}, &responsesStateError{params: []string{fieldStore}})
	if !ok {
		t.Fatal("responsesStateRejection did not answer a state error")
	}
	if resp.StatusCode != http.StatusBadRequest || resp.ErrorCode != errcode.InvalidRequest {
		t.Fatalf("got %d %q, want 400 %q", resp.StatusCode, resp.ErrorCode, errcode.InvalidRequest)
	}
}
