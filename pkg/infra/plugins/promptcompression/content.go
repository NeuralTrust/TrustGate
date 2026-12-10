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
	"unicode"

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

// contentChars measures the prompt text the provider tokenizes, on the
// canonical request rather than the encoded body, so JSON framing and escaping
// never count as compressible content. A run of whitespace counts as one
// character, as it tokenizes as roughly one token: otherwise padding the
// compressor strips would read as a saving many times the billed prompt.
func contentChars(creq *adapter.CanonicalRequest) int {
	if creq == nil {
		return 0
	}
	total := textChars(creq.System)
	for i := range creq.Messages {
		msg := &creq.Messages[i]
		total += textChars(msg.Content)
		for j := range msg.ToolCalls {
			total += textChars(msg.ToolCalls[j].Name) + textChars(msg.ToolCalls[j].Arguments)
		}
	}
	for i := range creq.Tools {
		total += toolChars(&creq.Tools[i])
	}
	return total
}

func toolChars(tool *adapter.CanonicalTool) int {
	total := textChars(tool.Name) + textChars(tool.Description) + textChars(string(tool.Format))
	if len(tool.Schema) > 0 {
		if raw, err := json.Marshal(tool.Schema); err == nil {
			total += textChars(string(raw))
		}
	}
	return total
}

func textChars(s string) int {
	n := 0
	inSpace := false
	for _, r := range s {
		if unicode.IsSpace(r) {
			if !inSpace {
				n++
			}
			inSpace = true
			continue
		}
		inSpace = false
		n++
	}
	return n
}
