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
	"strings"
)

// invalidTokenRefusal reports a client error other than 401 and 403 whose
// Bearer challenge says error="invalid_token". RFC 6750 §3.1 asks for 401
// there, but some servers answer a malformed token with 400; the token was
// still read and refused, and treating it as an unreachable server would
// leave the caller with no hint that the value they entered is wrong. A 403
// stays what it is: that status must not trip the refresh retry.
func invalidTokenRefusal(resp *http.Response) bool {
	if resp == nil || resp.StatusCode < http.StatusBadRequest || resp.StatusCode >= http.StatusInternalServerError ||
		resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return false
	}
	for _, value := range resp.Header.Values("WWW-Authenticate") {
		if bearerErrorIs(value, "invalid_token") {
			return true
		}
	}
	return false
}

// bearerErrorIs reports whether the Bearer challenge in a WWW-Authenticate
// value carries error=want. The value may hold several challenges
// (RFC 9110 §11.6.1); only the Bearer one's parameters count.
func bearerErrorIs(header, want string) bool {
	s := header
	inBearer := false
	for {
		s = strings.TrimLeft(s, " \t,")
		if s == "" {
			return false
		}
		name, rest := cutToken(s)
		if name == "" {
			// Not a token: skip one byte so a malformed value cannot loop.
			s = s[1:]
			continue
		}
		rest = strings.TrimLeft(rest, " \t")
		if !strings.HasPrefix(rest, "=") {
			// A token not followed by "=" starts a new challenge.
			inBearer = strings.EqualFold(name, "Bearer")
			s = rest
			continue
		}
		value, after := cutParamValue(strings.TrimLeft(rest[1:], " \t"))
		if inBearer && strings.EqualFold(name, "error") && value == want {
			return true
		}
		s = after
	}
}

// cutToken splits a leading RFC 9110 token off s.
func cutToken(s string) (string, string) {
	i := 0
	for i < len(s) && isTokenChar(s[i]) {
		i++
	}
	return s[:i], s[i:]
}

// cutParamValue splits a leading token or quoted-string off s, unquoting it.
func cutParamValue(s string) (string, string) {
	if !strings.HasPrefix(s, `"`) {
		return cutToken(s)
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			}
		case '"':
			return b.String(), s[i+1:]
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String(), ""
}

func isTokenChar(c byte) bool {
	if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}
