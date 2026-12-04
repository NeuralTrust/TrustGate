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

package prompttemplate

import (
	"net/http"
	"testing"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
)

func TestRejectCodeFollowsWhoseFaultItIs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		status int
		want   errcode.Code
	}{
		{http.StatusBadRequest, errcode.TemplateError},
		{http.StatusInternalServerError, errcode.InternalError},
	}
	for _, tt := range tests {
		pe, ok := appplugins.AsPluginError(reject(tt.status, typeRenderFailed, "m"))
		if !ok {
			t.Fatalf("reject(%d) is not a PluginError", tt.status)
		}
		if pe.ErrorCode != tt.want {
			t.Errorf("reject(%d).ErrorCode = %q, want %q", tt.status, pe.ErrorCode, tt.want)
		}
	}
}
