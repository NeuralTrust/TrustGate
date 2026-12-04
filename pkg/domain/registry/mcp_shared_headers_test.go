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

package registry

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestMCPTarget_SharedHeadersValidate(t *testing.T) {
	t.Parallel()
	many := make(map[string]string, maxSharedHeaders+1)
	for i := range maxSharedHeaders + 1 {
		many[fmt.Sprintf("X-Header-%d", i)] = "v"
	}
	cases := []struct {
		name    string
		headers map[string]string
		wantErr string
	}{
		{name: "custom headers", headers: map[string]string{"X-Team": "platform", "X-Region": "eu"}},
		{name: "Authorization among several admin headers", headers: map[string]string{"Authorization": "Bearer k", "X-Team": "platform"}},
		{name: "vendor name with underscores", headers: map[string]string{"VENDOR_ORG": "o"}},
		{name: "name with a space", headers: map[string]string{"X Team": "v"}, wantErr: "not a valid HTTP header name"},
		{name: "empty name", headers: map[string]string{" ": "v"}, wantErr: "not a valid HTTP header name"},
		{name: "transport header", headers: map[string]string{"Content-Length": "1"}, wantErr: "reserved"},
		{name: "host", headers: map[string]string{"host": "other.example.com"}, wantErr: "reserved"},
		{name: "MCP session header", headers: map[string]string{"Mcp-Session-Id": "s"}, wantErr: "reserved"},
		{name: "gateway namespace", headers: map[string]string{"X-NeuralTrust-Principal": "p"}, wantErr: "reserved"},
		{name: "same name in two cases", headers: map[string]string{"X-Team": "a", "x-team": "b"}, wantErr: "set twice"},
		{name: "line break in a value", headers: map[string]string{"X-Team": "a\r\nX-Injected: b"}, wantErr: "cannot carry"},
		{name: "NUL in a value", headers: map[string]string{"X-Team": "a\x00"}, wantErr: "cannot carry"},
		{name: "space before a name", headers: map[string]string{" X-Team": "a"}, wantErr: "not a valid HTTP header name"},
		{name: "space after a name", headers: map[string]string{"X-Team ": "a"}, wantErr: "not a valid HTTP header name"},
		{name: "another control character in a value", headers: map[string]string{"X-Team": "a\x01b"}, wantErr: "cannot carry"},
		{name: "DEL in a value", headers: map[string]string{"X-Team": "a\x7f"}, wantErr: "cannot carry"},
		{name: "non-ASCII value", headers: map[string]string{"X-Team": "équipe"}, wantErr: "cannot carry"},
		{name: "tab and spaces in a value", headers: map[string]string{"X-Team": "a b\tc"}},
		{name: "value at the limit", headers: map[string]string{"X-Team": strings.Repeat("v", maxSharedHeaderValueLen)}},
		{name: "value over the limit", headers: map[string]string{"X-Team": strings.Repeat("v", maxSharedHeaderValueLen+1)}, wantErr: "too long"},
		{name: "masked value echoed back", headers: map[string]string{"X-Team": "***abcd"}},
		{name: "too large together", headers: map[string]string{
			"X-A": strings.Repeat("v", maxSharedHeaderValueLen), "X-B": strings.Repeat("v", maxSharedHeaderValueLen),
		}, wantErr: "too large together"},
		{name: "too many", headers: many, wantErr: "at most"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			target := &MCPTarget{URL: "https://mcp.example.com/mcp", Headers: tc.headers}
			err := target.ValidateSharedHeaders()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidateSharedHeaders() = %v, want nil", err)
				}
				return
			}
			if err == nil || !errors.Is(err, ErrInvalidMCPTarget) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ValidateSharedHeaders() = %v, want ErrInvalidMCPTarget containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestMCPTarget_SharedHeadersErrorNeverEchoesTheValue(t *testing.T) {
	t.Parallel()
	target := &MCPTarget{URL: "https://mcp.example.com/mcp", Headers: map[string]string{"X-Key": "not-a-real-key\n"}}
	err := target.ValidateSharedHeaders()
	if err == nil || strings.Contains(err.Error(), "not-a-real-key") {
		t.Fatalf("ValidateSharedHeaders() = %v, want an error that names the header only", err)
	}
}

// A shared header under the name the auth mode writes would be sent next to
// the caller's own credential, in an order that varies, so it is refused.
func TestMCPTarget_SharedHeadersClearOfAuth(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		auth    *MCPAuth
		headers map[string]string
		wantErr bool
	}{
		{name: "Authorization with no auth mode", auth: &MCPAuth{Mode: MCPAuthModeNone}, headers: map[string]string{"Authorization": "Bearer k"}},
		{name: "Authorization in another case with forwarded", auth: &MCPAuth{Mode: MCPAuthModeForwarded, Provider: "p", Registration: RegistrationAuto}, headers: map[string]string{"authorization": "Bearer k"}, wantErr: true},
		{name: "Authorization with passthrough", auth: &MCPAuth{Mode: MCPAuthModePassthrough}, headers: map[string]string{"Authorization": "Bearer k"}, wantErr: true},
		{name: "the static header in another case", auth: &MCPAuth{Mode: MCPAuthModeStatic, Header: "X-Api-Key", Value: "k"}, headers: map[string]string{"x-api-key": "other"}, wantErr: true},
		{name: "another header next to static auth", auth: &MCPAuth{Mode: MCPAuthModeStatic, Header: "X-Api-Key", Value: "k"}, headers: map[string]string{"X-Team": "t"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			target := &MCPTarget{URL: "https://mcp.example.com/mcp", Auth: tc.auth, Headers: tc.headers}
			for _, err := range []error{target.SharedHeadersClearOfAuth(), target.ValidateSharedHeaders()} {
				if got := err != nil; got != tc.wantErr {
					t.Fatalf("err = %v, want error %v", err, tc.wantErr)
				}
				if err != nil && !errors.Is(err, ErrInvalidMCPTarget) {
					t.Fatalf("err = %v, want ErrInvalidMCPTarget", err)
				}
			}
		})
	}
}

// Validate itself does not apply the shared-header rules, so a registry stored
// before them still validates.
func TestMCPTarget_ValidateLeavesSharedHeadersToTheService(t *testing.T) {
	t.Parallel()
	target := &MCPTarget{URL: "https://mcp.example.com/mcp", Headers: map[string]string{"Accept": "application/json"}}
	if err := target.Validate(); err != nil {
		t.Fatalf("Validate() = %v, want nil", err)
	}
}
