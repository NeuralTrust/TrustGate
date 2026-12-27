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
	"encoding/json"
	"testing"
)

func TestOverrideModel(t *testing.T) {
	t.Parallel()

	decode := func(t *testing.T, body []byte) map[string]json.RawMessage {
		t.Helper()
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(body, &raw); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return raw
	}

	t.Run("rewrites the model field", func(t *testing.T) {
		t.Parallel()
		out := OverrideModel([]byte(`{"model":"openai/gpt-5","x":1}`), "gpt-5")
		raw := decode(t, out)
		if string(raw["model"]) != `"gpt-5"` {
			t.Fatalf("model = %s", raw["model"])
		}
	})

	t.Run("body with only modelId keeps using modelId", func(t *testing.T) {
		t.Parallel()
		out := OverrideModel([]byte(`{"modelId":"old"}`), "new")
		raw := decode(t, out)
		if string(raw["modelId"]) != `"new"` {
			t.Fatalf("modelId = %s", raw["modelId"])
		}
		if _, ok := raw["model"]; ok {
			t.Fatal("model key must not be introduced for modelId-only bodies")
		}
	})

	t.Run("empty model is a no-op", func(t *testing.T) {
		t.Parallel()
		body := []byte(`{"model":"keep"}`)
		out := OverrideModel(body, "")
		if string(out) != string(body) {
			t.Fatalf("body changed: %s", out)
		}
	})
}

func TestCarryModel(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		src  string
		dst  string
		want string
	}{
		{
			name: "copies the requested model onto a body that dropped it",
			src:  `{"model":"eu.anthropic.claude-opus-5","messages":[]}`,
			dst:  `{"messages":[]}`,
			want: `"eu.anthropic.claude-opus-5"`,
		},
		{
			name: "keeps the model the adapted body already names",
			src:  `{"model":"claude-opus-5"}`,
			dst:  `{"model":"claude-sonnet-4-5"}`,
			want: `"claude-sonnet-4-5"`,
		},
		{
			name: "source without a model leaves the body model-less",
			src:  `{"messages":[]}`,
			dst:  `{"messages":[]}`,
		},
		{
			name: "unparseable source leaves the body untouched",
			src:  `not json`,
			dst:  `{"messages":[]}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			out := CarryModel([]byte(tt.src), []byte(tt.dst))
			var raw map[string]json.RawMessage
			if err := json.Unmarshal(out, &raw); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if got := string(raw["model"]); got != tt.want {
				t.Fatalf("model = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestStripModel(t *testing.T) {
	t.Parallel()

	t.Run("removes both model keys", func(t *testing.T) {
		t.Parallel()
		out := StripModel([]byte(`{"model":"pool:x","modelId":"y","z":1}`))
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(out, &raw); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if _, ok := raw["model"]; ok {
			t.Fatal("model not stripped")
		}
		if _, ok := raw["modelId"]; ok {
			t.Fatal("modelId not stripped")
		}
		if _, ok := raw["z"]; !ok {
			t.Fatal("unrelated field lost")
		}
	})

	t.Run("body without model keys is untouched", func(t *testing.T) {
		t.Parallel()
		body := []byte(`{"messages":[]}`)
		if out := StripModel(body); string(out) != string(body) {
			t.Fatalf("body changed: %s", out)
		}
	})
}

func TestStripBlankModel(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
		want string
	}{
		{name: "empty model is removed", body: `{"model":"","messages":[]}`, want: `{"messages":[]}`},
		{name: "blank model is removed", body: `{"model":" \t","messages":[]}`, want: `{"messages":[]}`},
		{name: "named model is kept", body: `{"model":"gpt-4o","messages":[]}`, want: `{"model":"gpt-4o","messages":[]}`},
		{name: "omitted model is untouched", body: `{"messages":[]}`, want: `{"messages":[]}`},
		{name: "null model is kept", body: `{"model":null,"messages":[]}`, want: `{"model":null,"messages":[]}`},
		{name: "non-string model is kept", body: `{"model":5,"messages":[]}`, want: `{"model":5,"messages":[]}`},
		{name: "other spelling is untouched", body: `{"Model":"","messages":[]}`, want: `{"Model":"","messages":[]}`},
		{name: "modelId is untouched", body: `{"model":"","modelId":"x"}`, want: `{"modelId":"x"}`},
		{name: "not an object", body: `[]`, want: `[]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := string(StripBlankModel([]byte(tt.body))); got != tt.want {
				t.Fatalf("StripBlankModel(%s) = %s, want %s", tt.body, got, tt.want)
			}
		})
	}
}
