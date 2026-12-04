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

package plugins

import (
	"net/http"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
)

func TestErrorCodeOf(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pe   *PluginError
		want errcode.Code
	}{
		{"nil", nil, ""},
		{"own code wins", &PluginError{StatusCode: http.StatusForbidden, Type: TypeMaskUnsupported, ErrorCode: errcode.PIIDetected}, errcode.PIIDetected},
		{"type names it", &PluginError{StatusCode: http.StatusForbidden, Type: TypeGuardrailInputUninspectable}, errcode.ContentUninspectable},
		{"mask unsupported", &PluginError{StatusCode: http.StatusForbidden, Type: TypeMaskUnsupported}, errcode.MaskUnsupported},
		{"native passthrough", &PluginError{StatusCode: http.StatusForbidden, Type: BedrockNativePassthrough}, errcode.PolicyBlocked},
		{"undecodable body", UndecodableRequestError("p"), errcode.InvalidRequestBody},
		{"uninspectable", UninspectableError(""), errcode.ContentUninspectable},
		{"status fallback", &PluginError{StatusCode: http.StatusTooManyRequests}, errcode.RateLimited},
	}
	for _, tt := range tests {
		if got := ErrorCodeOf(tt.pe); got != tt.want {
			t.Errorf("%s: ErrorCodeOf() = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestShortCircuitErrorCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		outcome *StageOutcome
		want    errcode.Code
	}{
		{"nil", nil, ""},
		{"no short circuit", &StageOutcome{StatusCode: http.StatusForbidden}, ""},
		{"success short circuit (a cache hit)", &StageOutcome{ShortCircuit: true, StatusCode: http.StatusOK}, ""},
		{"result's own code", &StageOutcome{ShortCircuit: true, StatusCode: http.StatusForbidden, ErrorCode: errcode.ToolNotAllowed}, errcode.ToolNotAllowed},
		{"status fallback", &StageOutcome{ShortCircuit: true, StatusCode: http.StatusForbidden}, errcode.PolicyBlocked},
	}
	for _, tt := range tests {
		if got := tt.outcome.ShortCircuitErrorCode(); got != tt.want {
			t.Errorf("%s: ShortCircuitErrorCode() = %q, want %q", tt.name, got, tt.want)
		}
	}
}
