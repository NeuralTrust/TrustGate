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
	"strings"
	"testing"
)

func TestHasAmbiguousModelKey(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		{"one model key", `{"model":"gpt-4o","messages":[]}`, false},
		{"no model key", `{"input":"hi"}`, false},
		{"model and a case variant", `{"model":"gpt-4o","Model":"gpt-4o-mini"}`, true},
		{"only a case variant", `{"Model":"gpt-4o"}`, true},
		{"upper case", ` {"MODEL":"gpt-4o"}`, true},
		{"model repeated", `{"model":"gpt-4o","model":"gpt-4o-mini"}`, true},
		{"escaped variant", `{"model":"a","Model":"b"}`, true},
		{"escaped exact key repeated", `{"model":"a","model":"b"}`, true},
		{"modelId case variant", `{"model":"a","modelid":"b"}`, true},
		{"modelId repeated", `{"modelId":"a","modelId":"b"}`, true},
		{"exact modelId alone", `{"modelId":"a"}`, false},
		{"nested Model is the client's", `{"model":"a","tools":[{"parameters":{"properties":{"Model":{"type":"string"},"model":{}}}}]}`, false},
		{"nested object value", `{"metadata":{"Model":"x"},"model":"a"}`, false},
		{"model inside a string value", `{"model":"a","input":"\"Model\":\"b\""}`, false},
		{"similar keys", `{"models":["a"],"model_name":"b","model":"c"}`, false},
		{"array body", `[{"Model":"a"}]`, false},
		{"byte order mark", "\xef\xbb\xbf{\"model\":\"a\"}", true},
		{"invalid escape before the model", `{"\q":0,"model":"a","Model":"b"}`, true},
		{"two objects", `{"model":"a"}{"model":"b"}`, true},
		{"truncated object", `{"model":"a"`, true},
		{"not json", `--boundary\r\nContent-Disposition: form-data; name="Model"`, false},
		{"empty", ``, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := HasAmbiguousModelKey([]byte(tt.body)); got != tt.want {
				t.Fatalf("HasAmbiguousModelKey(%s) = %v, want %v", tt.body, got, tt.want)
			}
		})
	}
}

func BenchmarkHasAmbiguousModelKey(b *testing.B) {
	text := strings.Repeat("lorem ipsum dolor sit amet ", 1<<15)
	numbers := strings.TrimSuffix(strings.Repeat("0.0123456789,", 1<<16), ",")
	bodies := map[string][]byte{
		"chat 1MiB":       []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"` + text + `"}]}`),
		"embeddings 1MiB": []byte(`{"model":"text-embedding-3-small","input":[[` + numbers + `]]}`),
	}
	for name, body := range bodies {
		b.Run(name+" validated", func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for range b.N {
				HasAmbiguousModelKey(body)
			}
		})
		b.Run(name+" keys only", func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for range b.N {
				HasAmbiguousModelKeyIn(body)
			}
		})
	}
}
