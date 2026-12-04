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

package modelallowlist

import (
	"net/http"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
)

func TestRejectResultCode(t *testing.T) {
	t.Parallel()

	res, err := newRejectResult("other-model", []string{"fake-model"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.StopUpstream || res.StatusCode != http.StatusForbidden || res.ErrorCode != errcode.ModelNotAllowed {
		t.Fatalf("got stop=%v %d %q, want 403 %q", res.StopUpstream, res.StatusCode, res.ErrorCode, errcode.ModelNotAllowed)
	}
}
