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

package azurecontentsafety

import (
	"net/http"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
)

func TestBlockErrorCode(t *testing.T) {
	t.Parallel()

	pe := blockError("", []breachedCategory{{Category: "Hate", Severity: 4, Threshold: 2}})
	if pe.StatusCode != http.StatusForbidden || pe.ErrorCode != errcode.ToxicContent {
		t.Fatalf("got %d %q, want 403 %q", pe.StatusCode, pe.ErrorCode, errcode.ToxicContent)
	}
}
