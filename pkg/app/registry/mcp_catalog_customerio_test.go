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
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/stretchr/testify/require"
)

const (
	customerIOCode = "com.customer.io/mcp"
	customerIOUS   = "https://mcp.customer.io/mcp"
	customerIOEU   = "https://mcp-eu.customer.io/mcp"
)

func customerIOTarget(url string, auth *domain.MCPAuth) *domain.MCPTarget {
	return &domain.MCPTarget{Code: customerIOCode, URL: url, Transport: "streamable-http", Auth: auth}
}

func customerIOVaultKey(t *testing.T, gw ids.GatewayID, target *domain.MCPTarget) string {
	t.Helper()
	reg, err := domain.NewMCPRegistry(gw, "Customer.io", "", target)
	require.NoError(t, err)
	return domain.ForwardedVaultProvider(reg)
}

// The entry became a region choice. A row saved when it was US-only keeps its
// audience and vault key, so its users stay signed in; a Europe row gets the
// EU audience and a key of its own; a host Customer.io does not publish is
// refused.
func TestCanonicalizeMCPAuthFromCatalog_CustomerIORegions(t *testing.T) {
	t.Parallel()
	cat, err := appcatalog.NewMCPServerCatalog(nil)
	require.NoError(t, err)
	gw := ids.New[ids.GatewayKind]()

	legacy := customerIOTarget(customerIOUS, &domain.MCPAuth{
		Mode:         domain.MCPAuthModeForwarded,
		Provider:     customerIOCode,
		Registration: domain.RegistrationAuto,
		Resource:     customerIOUS,
	})
	usKey := customerIOVaultKey(t, gw, legacy)
	require.NoError(t, appregistry.CanonicalizeMCPAuthFromCatalog(legacy, cat))
	require.NoError(t, appregistry.RequireAdminBoundURLVariables(legacy, cat))
	require.Equal(t, customerIOUS, legacy.Auth.Resource)
	require.Equal(t, usKey, customerIOVaultKey(t, gw, legacy))

	eu := customerIOTarget(customerIOEU, &domain.MCPAuth{Mode: domain.MCPAuthModeForwarded})
	require.NoError(t, appregistry.CanonicalizeMCPAuthFromCatalog(eu, cat))
	require.NoError(t, appregistry.RequireAdminBoundURLVariables(eu, cat))
	require.Equal(t, customerIOEU, eu.Auth.Resource)
	require.Equal(t, domain.RegistrationAuto, eu.Auth.Registration)
	require.NotEqual(t, usKey, customerIOVaultKey(t, gw, eu))

	off := customerIOTarget("https://mcp-ap.customer.io/mcp", &domain.MCPAuth{Mode: domain.MCPAuthModeForwarded})
	require.NoError(t, appregistry.CanonicalizeMCPAuthFromCatalog(off, cat))
	require.Error(t, appregistry.RequireAdminBoundURLVariables(off, cat))
}
