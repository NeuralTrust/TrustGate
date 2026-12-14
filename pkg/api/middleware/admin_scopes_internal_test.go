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

package middleware

import "testing"

func TestGrantsScope(t *testing.T) {
	for _, tc := range []struct {
		granted []string
		want    string
		ok      bool
	}{
		{[]string{"mcp:read"}, "mcp:read", true},
		{[]string{"mcp:write"}, "mcp:read", true},
		{[]string{"mcp:admin"}, "mcp:write", true},
		{[]string{"mcp:read"}, "mcp:write", false},
		{[]string{"mcp:write"}, "mcp:admin", false},
		{[]string{"gateways:admin"}, "mcp:read", false},
		{[]string{"mcpx:admin"}, "mcp:read", false},
		{[]string{"mcp:owner"}, "mcp:read", false},
		{[]string{"mcp:admin"}, "mcp:owner", false},
		{[]string{"mcp:owner"}, "mcp:owner", true},
		{[]string{"plain"}, "plain", true},
		{nil, "mcp:read", false},
	} {
		if got := grantsScope(tc.granted, tc.want); got != tc.ok {
			t.Errorf("grantsScope(%v, %q) = %v, want %v", tc.granted, tc.want, got, tc.ok)
		}
	}
}

func BenchmarkGrantsScope(b *testing.B) {
	granted := []string{"gateways:read", "llm-store:write", "mcp:admin"}
	b.ReportAllocs()
	for b.Loop() {
		grantsScope(granted, "mcp:read")
	}
}
