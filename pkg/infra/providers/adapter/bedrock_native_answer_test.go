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
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMayHoldAnswer(t *testing.T) {
	t.Parallel()

	const asked = `{"role":"assistant","content":null}`
	tests := []struct {
		name, body string
		want       bool
	}{
		{name: "messages that cannot be read", body: `{"messages":{}}`, want: true},
		{name: "a tool message's blocks are its result", body: `{"messages":[` + asked + `,{"role":"tool","tool_call_id":"c1","content":[{"type":"image_url"}]}]}`},
		{name: "an image of the user", body: `{"messages":[` + asked + `,{"role":"user","content":[{"type":"image_url"}]}]}`, want: true},
		{name: "content that is no list", body: `{"messages":[{"role":"user","content":{"text":"go"}}]}`, want: true},
		{name: "text beside another block", body: `{"messages":[{"role":"user","content":[{"type":"image"},{"type":"text","text":"go"}]}]}`, want: true},
		{name: "null content", body: `{"messages":[{"role":"user","content":null}]}`},
		{name: "no messages", body: `{"inputText":"go"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, mayHoldAnswer([]byte(tt.body)))
		})
	}
}
