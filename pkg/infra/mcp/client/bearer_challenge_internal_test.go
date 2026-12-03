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

package client

import (
	"net/http"
	"testing"
)

func TestBearerErrorIs(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		header string
		want   bool
	}{
		{"quoted", `Bearer error="invalid_token", error_description="Invalid token"`, true},
		{"unquoted", `Bearer error=invalid_token`, true},
		{"scheme case", `bearer realm="x", error="invalid_token"`, true},
		{"after another challenge", `Basic realm="a, b", Bearer error="invalid_token"`, true},
		{"escaped quote in a value", `Bearer error_description="say \"hi\", error=invalid_token", error="invalid_token"`, true},
		{"other error", `Bearer error="insufficient_scope"`, false},
		{"description only", `Bearer error_description="invalid_token"`, false},
		{"another scheme's error", `Basic error="invalid_token", Bearer realm="x"`, false},
		{"inside a quoted value", `Bearer realm="error=invalid_token"`, false},
		{"token68", `Basic dXNlcjpwYXNz==`, false},
		{"malformed", `Bearer ,,, = "" error`, false},
		{"empty", ``, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := bearerErrorIs(tc.header, "invalid_token"); got != tc.want {
				t.Fatalf("bearerErrorIs(%q) = %v, want %v", tc.header, got, tc.want)
			}
		})
	}
}

func TestInvalidTokenRefusal(t *testing.T) {
	t.Parallel()
	const challenge = `Bearer error="invalid_token"`
	cases := []struct {
		name   string
		status int
		header string
		want   bool
	}{
		{"400 with the challenge", http.StatusBadRequest, challenge, true},
		{"400 without it", http.StatusBadRequest, "", false},
		{"401 is handled as 401", http.StatusUnauthorized, challenge, false},
		{"403 never trips the refresh retry", http.StatusForbidden, challenge, false},
		{"5xx is not a refusal", http.StatusBadGateway, challenge, false},
		{"200", http.StatusOK, challenge, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: tc.status, Header: http.Header{}}
			if tc.header != "" {
				resp.Header.Set("WWW-Authenticate", tc.header)
			}
			if got := invalidTokenRefusal(resp); got != tc.want {
				t.Fatalf("invalidTokenRefusal(%d, %q) = %v, want %v", tc.status, tc.header, got, tc.want)
			}
		})
	}
}
