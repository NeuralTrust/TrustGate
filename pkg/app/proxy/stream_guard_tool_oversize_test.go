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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

// A tool call larger than the inspection budget is cut, wherever the secret
// sits, instead of being released after only its tail was read.
func TestChatToolCallOverBudgetIsCutWhateverTheSecretPosition(t *testing.T) {
	t.Parallel()
	const secret = "SECRET-MARKER"
	const budget = 4 << 10
	pad := strings.Repeat("a", 3*budget)
	positions := map[string]string{
		"start":  `{"k":"` + secret + pad + `"}`,
		"middle": `{"k":"` + pad[:len(pad)/2] + secret + pad[len(pad)/2:] + `"}`,
		"end":    `{"k":"` + pad + secret + `"}`,
	}
	for name, args := range positions {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runner := &toolGuardStub{pattern: secret}
			g := chatToolGuard(runner, adapter.FormatOpenAI, streamGuardConfig{
				headChars: 5, minChars: 1 << 20, maxAccumBytes: budget,
				onError: streamFailOpen, holdChatTools: true,
			})
			run := runChatToolGuard(t, g, chatToolStream(singleCallDeltas(t, args)...), nil)

			require.Nil(t, run.pe)
			assert.True(t, g.wasCut(), "an oversized call is not released")
			assert.Zero(t, run.argLines, "no fragment of the call reaches the client")
			assert.NotContains(t, strings.Join(run.out, "\n"), secret)
		})
	}
}

func TestChatToolCallWithinBudgetIsReleased(t *testing.T) {
	t.Parallel()
	g := chatToolGuard(&toolGuardStub{pattern: "SECRET-MARKER"}, adapter.FormatOpenAI, streamGuardConfig{
		headChars: 5, minChars: 1 << 20, maxAccumBytes: 4 << 10,
		onError: streamFailOpen, holdChatTools: true,
	})
	run := runChatToolGuard(t, g, chatToolStream(singleCallDeltas(t, `{"k":"small"}`)...), nil)

	require.Nil(t, run.pe)
	assert.False(t, g.wasCut())
	assert.Empty(t, g.degradedReason)
	assert.Positive(t, run.argLines)
}
