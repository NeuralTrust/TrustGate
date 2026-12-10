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

import "github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"

type rewriteResult struct {
	Body     []byte
	Changed  bool
	CharsIn  int
	CharsOut int
}

// rewriteRequest compresses the canonical request in place and grafts the
// change onto the original body.
// Because every transform is deterministic and applied uniformly to the whole
// conversation, a message compresses to the same bytes on every turn, so
// provider prompt-cache prefixes stay stable across requests.
func rewriteRequest(reg *adapter.Registry, format adapter.Format, original []byte, creq *adapter.CanonicalRequest, cfg Settings) (rewriteResult, error) {
	adp, err := reg.GetAdapter(format)
	if err != nil {
		return rewriteResult{}, err
	}
	baseline := creq.Clone()
	changed := false
	if creq.System != "" && cfg.appliesToRole("system") {
		if out, did := compressContent(creq.System, cfg); did {
			creq.System = out
			changed = true
		}
	}
	for i := range creq.Messages {
		msg := &creq.Messages[i]
		if !cfg.appliesToRole(msg.Role) {
			continue
		}
		if msg.Content != "" {
			if out, did := compressContent(msg.Content, cfg); did {
				msg.Content = out
				changed = true
			}
		}
		if cfg.CompressJSON {
			for j := range msg.ToolCalls {
				args := msg.ToolCalls[j].Arguments
				if args == "" || len(args) < cfg.MinLength {
					continue
				}
				if out := compactJSON(args); out != args {
					msg.ToolCalls[j].Arguments = out
					changed = true
				}
			}
		}
	}
	charsIn := contentChars(baseline)
	if !changed {
		return rewriteResult{CharsIn: charsIn, CharsOut: charsIn}, nil
	}
	body, err := adapter.GraftChangedFields(adp, original, baseline, creq)
	if err != nil {
		return rewriteResult{}, err
	}
	return rewriteResult{Body: body, Changed: true, CharsIn: charsIn, CharsOut: contentChars(creq)}, nil
}
