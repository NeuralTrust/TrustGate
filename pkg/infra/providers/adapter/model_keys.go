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
	"bytes"
	"strings"
)

// HasAmbiguousModelKey reports a JSON object body whose top-level model field
// is not spelled one way: a key that is "model" or "modelId" but for case, or
// either repeated. The gateway reads the model both with case-insensitive
// struct decoding and by exact key, and the upstream by exact key, so such a
// body could be routed, limited and priced as one model and served as another.
// A body that opens a JSON object but is not valid JSON, or starts with a byte
// order mark, reports true as well: the gateway would read no model from it.
// A body that is not a JSON object reports false.
func HasAmbiguousModelKey(b []byte) bool {
	if looksLikeJSONObject(b) && !decodableBody(b) {
		return true
	}
	return HasAmbiguousModelKeyIn(b)
}

// HasAmbiguousModelKeyIn is HasAmbiguousModelKey for a body the caller has
// already found decodable, as HasAmbiguousKeys does for a chat body: it only
// scans the top-level keys.
func HasAmbiguousModelKeyIn(b []byte) bool {
	depth := 0
	atKey := false
	var seen modelKeysSeen
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case ' ', '\t', '\n', '\r':
		case '{', '[':
			if depth == 0 && b[i] != '{' {
				return false
			}
			depth++
			atKey = depth == 1
		case '}', ']':
			depth--
			if depth <= 0 {
				return false
			}
		case ',':
			if depth == 1 {
				atKey = true
			}
		case '"':
			if depth == 0 {
				return false
			}
			end, err := rawStringEnd(b, i)
			if err != nil {
				return false
			}
			if depth == 1 && atKey {
				key, ok := rawString(b, rawSpan{i, end})
				if !ok {
					return false
				}
				if seen.ambiguous(key) {
					return true
				}
				atKey = false
			}
			i = end - 1
		default:
			if depth == 0 {
				return false
			}
		}
	}
	return false
}

type modelKeysSeen struct{ model, modelID bool }

func (s *modelKeysSeen) ambiguous(key string) bool {
	switch {
	case strings.EqualFold(key, modelKey):
		if key != modelKey || s.model {
			return true
		}
		s.model = true
	case strings.EqualFold(key, modelIDKey):
		if key != modelIDKey || s.modelID {
			return true
		}
		s.modelID = true
	}
	return false
}

// looksLikeJSONObject reports a body that opens a JSON object, with or
// without a byte order mark, so a malformed one is refused rather than read
// as having no model.
func looksLikeJSONObject(b []byte) bool {
	b = bytes.TrimPrefix(b, utf8BOM)
	b = bytes.TrimLeft(b, " \t\r\n")
	return len(b) > 0 && b[0] == '{'
}
