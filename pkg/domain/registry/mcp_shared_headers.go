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
	"fmt"
	"strings"
)

// maxSharedHeaders bounds how many headers an admin sets for everyone on one
// MCP server.
const maxSharedHeaders = 32

// maxSharedHeaderValueLen bounds one shared header value. It is sent on every
// call, and upstreams refuse request headers much larger than this.
const maxSharedHeaderValueLen = 8192

// maxSharedHeadersSize bounds the names and values of all shared headers
// together, within the 16 KiB of request headers common upstreams accept.
const maxSharedHeadersSize = 16 << 10

// ValidateSharedHeaders checks the headers an admin sets once for every caller.
// They follow the per-user rules for names: a valid HTTP header name with no
// surrounding spaces, none the transport, the MCP protocol or the gateway
// owns, no name twice in another case, and none the auth mode already sets
// (see SharedHeadersClearOfAuth). A value holds visible ASCII, spaces and tabs
// only, the per-user rule: net/http refuses control characters, and bytes
// past ASCII are not carried reliably by every upstream.
// Authorization stays allowed with no auth mode, where it is one of several
// admin headers.
//
// It is not part of Validate: a registry stored before these rules would then
// refuse every update, a rename or a disable included. The registry service
// runs it when a create or an update sets the headers, once the catalog has
// filled the auth mode and masked values are back to the stored ones.
func (t *MCPTarget) ValidateSharedHeaders() error {
	if t == nil {
		return nil
	}
	if len(t.Headers) > maxSharedHeaders {
		return fmt.Errorf("%w: at most %d headers", ErrInvalidMCPTarget, maxSharedHeaders)
	}
	seen := make(map[string]struct{}, len(t.Headers))
	size := 0
	for name, value := range t.Headers {
		size += len(name) + len(value)
		trimmed, problem := checkHeaderName(name, seen)
		switch {
		case problem == headerNameInvalid || trimmed != name:
			// net/http refuses a name with spaces around it on every call.
			return fmt.Errorf("%w: header name %q is not a valid HTTP header name", ErrInvalidMCPTarget, name)
		case problem == headerNameReserved:
			return fmt.Errorf("%w: header %q is reserved and cannot be set", ErrInvalidMCPTarget, trimmed)
		case problem == headerNameRepeated:
			return fmt.Errorf("%w: header %q is set twice", ErrInvalidMCPTarget, trimmed)
		}
		if len(value) > maxSharedHeaderValueLen {
			return fmt.Errorf("%w: header %q value is too long (max %d characters)", ErrInvalidMCPTarget, trimmed, maxSharedHeaderValueLen)
		}
		if !headerValueSendable(value) {
			return fmt.Errorf("%w: header %q value has characters an HTTP header cannot carry", ErrInvalidMCPTarget, trimmed)
		}
	}
	if size > maxSharedHeadersSize {
		return fmt.Errorf("%w: headers are too large together (max %d characters)", ErrInvalidMCPTarget, maxSharedHeadersSize)
	}
	return t.SharedHeadersClearOfAuth()
}

// SharedHeadersClearOfAuth refuses a shared header under the name the auth
// mode writes on every call (Authorization for a caller's token, or the static
// header). Header names are one key per spelling until the request is built,
// so both would be sent in an order that varies, and the shared value could
// replace the caller's own credential.
func (t *MCPTarget) SharedHeadersClearOfAuth() error {
	if t == nil {
		return nil
	}
	authHeader := t.authSetsHeader()
	if authHeader == "" {
		return nil
	}
	for name := range t.Headers {
		if strings.EqualFold(strings.TrimSpace(name), authHeader) {
			return fmt.Errorf("%w: header %q is already set by auth mode %q", ErrInvalidMCPTarget, strings.TrimSpace(name), t.Auth.Mode)
		}
	}
	return nil
}
