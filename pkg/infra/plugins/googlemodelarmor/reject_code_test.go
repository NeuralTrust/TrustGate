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
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
)

func TestFindingErrorCode(t *testing.T) {
	t.Parallel()

	tests := map[string]errcode.Code{
		filterPIAndJailbreak: errcode.PromptInjection,
		filterSDP:            errcode.PIIDetected,
		filterRAI:            errcode.ToxicContent,
		filterCSAM:           errcode.ToxicContent,
		filterMaliciousURIs:  errcode.MaliciousURL,
		"something_new":      errcode.PolicyBlocked,
	}
	for filter, want := range tests {
		f := finding{filter: filter}
		if got := f.errorCode(); got != want {
			t.Errorf("errorCode(%q) = %q, want %q", filter, got, want)
		}
		if pe := blockError("", f); pe.ErrorCode != want {
			t.Errorf("blockError(%q).ErrorCode = %q, want %q", filter, pe.ErrorCode, want)
		}
	}
}
