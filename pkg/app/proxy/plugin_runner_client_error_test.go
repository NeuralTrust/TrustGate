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

	"github.com/stretchr/testify/assert"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

func TestClientErrorResultWithoutABody(t *testing.T) {
	t.Parallel()

	tests := map[adapter.Format]string{
		adapter.FormatOpenAI:    `{"error":{"type":"invalid_request_error","message":"stop"}}`,
		adapter.FormatAnthropic: `{"type":"error","error":{"type":"permission_error","message":"stop"}}`,
		adapter.FormatGemini:    `{"error":{"code":403,"message":"stop","status":"PERMISSION_DENIED"}}`,
	}
	for source, want := range tests {
		t.Run(string(source), func(t *testing.T) {
			t.Parallel()
			got := clientErrorResult(&infracontext.RequestContext{SourceFormat: string(source)},
				&appplugins.PluginError{StatusCode: http.StatusForbidden, Message: "stop", ClientEnvelope: true})
			assert.JSONEq(t, want, string(got.Body))
		})
	}
}

// TestClientErrorResultKeepsANativeBedrockBodyFlat: the handler wraps it in the
// AWS envelope, and another dialect's error object would travel inside.
func TestClientErrorResultKeepsANativeBedrockBodyFlat(t *testing.T) {
	t.Parallel()

	const flat = `{"status":"block","message":"stop"}`
	req := &infracontext.RequestContext{SourceFormat: string(adapter.FormatBedrockNative), BedrockNative: &infracontext.BedrockNativeTarget{}}
	got := clientErrorResult(req, &appplugins.PluginError{
		StatusCode: http.StatusForbidden, Message: "stop", Body: []byte(flat), ClientEnvelope: true,
	})
	assert.Equal(t, flat, string(got.Body))
}
