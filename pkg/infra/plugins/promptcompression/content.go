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

package promptcompression

import (
	"encoding/json"

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

// contentChars measures the prompt text the provider tokenizes, on the
// canonical request rather than the encoded body, so JSON framing and escaping
// never count as compressible content.
func contentChars(creq *adapter.CanonicalRequest) int {
	if creq == nil {
		return 0
	}
	total := len(creq.System)
	for i := range creq.Messages {
		msg := &creq.Messages[i]
		total += len(msg.Content)
		for j := range msg.ToolCalls {
			total += len(msg.ToolCalls[j].Name) + len(msg.ToolCalls[j].Arguments)
		}
	}
	for i := range creq.Tools {
		total += toolChars(&creq.Tools[i])
	}
	return total
}

func toolChars(tool *adapter.CanonicalTool) int {
	total := len(tool.Name) + len(tool.Description) + len(tool.Format)
	if len(tool.Schema) > 0 {
		if raw, err := json.Marshal(tool.Schema); err == nil {
			total += len(raw)
		}
	}
	return total
}
