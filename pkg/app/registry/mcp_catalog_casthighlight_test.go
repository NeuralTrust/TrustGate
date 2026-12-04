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

package registry_test

import (
	"testing"

	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	appregistry "github.com/NeuralTrust/TrustGate/pkg/app/registry"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/stretchr/testify/require"
)

const castHighlightCode = "com.casthighlight/mcp"

// castHighlightTarget is a CAST Highlight instance as the console saves it: the
// host filled into the catalog URL and the domain ID as a header every call
// carries. The access token is the shared static credential, or, with perUser,
// each caller's own value and no credential of the instance's.
func castHighlightTarget(url string, perUser bool) *domain.MCPTarget {
	target := &domain.MCPTarget{
		Code:      castHighlightCode,
		URL:       url,
		Transport: domain.MCPTransportStreamableHTTP,
		Headers:   map[string]string{"highlight_domain": "123456"},
	}
	if perUser {
		target.Auth = &domain.MCPAuth{Mode: domain.MCPAuthModeNone}
		target.UserHeaders = []domain.MCPUserHeader{{Name: "highlight_api_key", Required: true, Secret: true}}
		return target
	}
	target.Auth = &domain.MCPAuth{Mode: domain.MCPAuthModeStatic, Header: "highlight_api_key", Value: "test-token"}
	return target
}

// An instance on casthighlight.com or one of its subdomains is accepted with the
// token shared or left to each user.
func TestCASTHighlightInstanceAcceptsSharedOrPerUserToken(t *testing.T) {
	t.Parallel()
	cat, err := appcatalog.NewMCPServerCatalog(nil)
	require.NoError(t, err)

	for _, url := range []string{
		"https://example.casthighlight.com/mcp",
		"https://casthighlight.com/mcp",
	} {
		for _, perUser := range []bool{false, true} {
			target := castHighlightTarget(url, perUser)
			require.NoErrorf(t, appregistry.RequireAdminBoundURLVariables(target, cat), "%s (per user: %v)", url, perUser)
			require.NoErrorf(t, target.Validate(), "%s (per user: %v)", url, perUser)
		}
	}
}

// The token goes only to a CAST Highlight host: a host that merely starts or ends
// with the name is refused before the instance is saved.
func TestCASTHighlightInstanceRefusesHostOutsideCASTHighlight(t *testing.T) {
	t.Parallel()
	cat, err := appcatalog.NewMCPServerCatalog(nil)
	require.NoError(t, err)

	for _, url := range []string{
		"https://casthighlight.com.example.com/mcp",
		"https://examplecasthighlight.com/mcp",
	} {
		for _, perUser := range []bool{false, true} {
			target := castHighlightTarget(url, perUser)
			require.ErrorContainsf(t, appregistry.RequireAdminBoundURLVariables(target, cat),
				"outside the declared host suffix", "%s (per user: %v)", url, perUser)
		}
	}
}
