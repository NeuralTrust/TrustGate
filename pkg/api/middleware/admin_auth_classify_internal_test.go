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

import (
	"encoding/base64"
	"testing"
)

func testToken(header string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(header)) + ".eyJzdWIiOiJ1MSJ9.c2ln"
}

func TestClassifyToken(t *testing.T) {
	for _, tc := range []struct {
		token      string
		alg, kid   string
		asymmetric bool
	}{
		{testToken(`{"alg":"HS256","typ":"JWT"}`), "HS256", "", false},
		{testToken(`{"alg":"RS256","kid":"svc"}`), "RS256", "svc", true},
		{testToken(`{"alg":"ES256","kid":"k1"}`), "ES256", "k1", true},
		{testToken(`{"alg":"EdDSA"}`), "EdDSA", "", true},
		{"not-a-jwt", "", "", false},
		{"a.b", "", "", false},
	} {
		alg, kid, asym := classifyToken(tc.token)
		if alg != tc.alg || kid != tc.kid || asym != tc.asymmetric {
			t.Errorf("classifyToken(%q) = %q, %q, %v; want %q, %q, %v", tc.token, alg, kid, asym, tc.alg, tc.kid, tc.asymmetric)
		}
	}
}

// BenchmarkClassifyToken covers the routing every HS256 and RS256 admin call pays.
func BenchmarkClassifyToken(b *testing.B) {
	for name, token := range map[string]string{
		"HS256": testToken(`{"alg":"HS256","typ":"JWT"}`),
		"RS256": testToken(`{"alg":"RS256","kid":"svc","typ":"JWT"}`),
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				classifyToken(token)
			}
		})
	}
}
