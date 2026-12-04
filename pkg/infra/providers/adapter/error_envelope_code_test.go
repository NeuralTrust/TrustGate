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

package adapter

import (
	"net/http"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
	"github.com/stretchr/testify/assert"
)

// The *WithCode encoders build in one pass the bytes errcode.Inject gives for
// the plain envelope, and without a code they are the plain encoders.
func TestEncodersWithCodeMatchInject(t *testing.T) {
	t.Parallel()

	const stable = errcode.ModelNotAllowed
	for _, source := range []Format{FormatOpenAI, FormatAnthropic, FormatGemini, FormatCohere, FormatBedrock, FormatVertexPredictEmbed, Format("unknown")} {
		plain := EncodeErrorBody(source, http.StatusForbidden, "denied")
		assert.Equal(t, string(errcode.Inject(plain, stable)),
			string(EncodeErrorBodyWithCode(source, http.StatusForbidden, "denied", string(stable))), "source %s", source)
		assert.Equal(t, string(plain), string(EncodeErrorBodyWithCode(source, http.StatusForbidden, "denied", "")), "source %s", source)
	}

	plain := EncodeOpenAIGatewayError(http.StatusForbidden, "model_not_allowed", "denied")
	assert.Equal(t, string(errcode.Inject(plain, stable)),
		string(EncodeOpenAIGatewayErrorWithCode(http.StatusForbidden, "model_not_allowed", "denied", string(stable))))
	assert.Equal(t, string(plain), string(EncodeOpenAIGatewayErrorWithCode(http.StatusForbidden, "model_not_allowed", "denied", "")))
}
