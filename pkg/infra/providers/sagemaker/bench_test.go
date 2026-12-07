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

package sagemaker

import (
	"fmt"
	"iter"
	"strings"
	"testing"
)

func chatCompletionOfSize(contentBytes int) []byte {
	return []byte(fmt.Sprintf(
		`{"id":"cmpl-1","object":"chat.completion","model":"org/example-model","choices":[{"index":0,"message":{"role":"assistant","content":%q},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}`,
		strings.Repeat("a", contentBytes),
	))
}

func BenchmarkIsChatCompletion(b *testing.B) {
	for _, size := range []int{2 << 10, 1 << 20} {
		body := chatCompletionOfSize(size)
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				if !isChatCompletion(body) {
					b.Fatal("not a chat completion")
				}
			}
		})
	}
}

func sseLines(chunks int) [][]byte {
	out := make([][]byte, 0, 2*chunks+2)
	for range chunks {
		out = append(out, []byte("data: "+firstChunk), []byte{})
	}
	return append(out, []byte("data: "+lastChunk), []byte{})
}

func seqOf(src [][]byte) iter.Seq2[[]byte, error] {
	return func(yield func([]byte, error) bool) {
		for _, line := range src {
			if !yield(line, nil) {
				return
			}
		}
	}
}

func BenchmarkNormalizeStream(b *testing.B) {
	const chunks = 200
	upstream := sseLines(chunks)
	b.ReportAllocs()
	for b.Loop() {
		n := 0
		for _, err := range normalizeStream(seqOf(upstream), nil) {
			if err != nil {
				b.Fatal(err)
			}
			n++
		}
		if n != 2*chunks+4 {
			b.Fatalf("got %d lines", n)
		}
	}
}
