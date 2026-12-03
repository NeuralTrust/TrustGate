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

package toolallowlist

import (
	"net/http"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
)

func TestRejectResultCodes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		status int
		kind   string
		want   errcode.Code
	}{
		{http.StatusBadRequest, errInvalidToolsField, errcode.InvalidRequestBody},
		{http.StatusForbidden, errNoToolsAllowed, errcode.ToolNotAllowed},
		{http.StatusForbidden, errToolDenied, errcode.ToolNotAllowed},
	}
	for _, tt := range tests {
		res, err := newRejectResult(tt.status, tt.kind, []string{"t"})
		if err != nil {
			t.Fatalf("%s: %v", tt.kind, err)
		}
		if !res.StopUpstream || res.StatusCode != tt.status || res.ErrorCode != tt.want {
			t.Errorf("%s: got stop=%v %d %q, want %d %q", tt.kind, res.StopUpstream, res.StatusCode, res.ErrorCode, tt.status, tt.want)
		}
	}
}
