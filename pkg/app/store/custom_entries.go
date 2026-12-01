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

package store

import (
	"cmp"
	"context"
	"slices"
	"strings"

	catalogdomain "github.com/NeuralTrust/TrustGate/pkg/domain/catalog"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
)

// CustomEntries returns, as Store catalog entries sorted by name, the enabled
// custom MCP servers of the gateway that codes name. Codes that are not custom
// Store codes are ignored, and with none left no registry is read.
func CustomEntries(ctx context.Context, lister RegistryLister, gatewayID ids.GatewayID, codes []string) ([]catalogdomain.MCPServer, error) {
	if lister == nil {
		return nil, nil
	}
	wanted := make(map[ids.RegistryID]struct{})
	registryIDs := make([]ids.RegistryID, 0, len(codes))
	for _, code := range codes {
		id, ok := registrydomain.ParseCustomStoreCode(code)
		if !ok {
			continue
		}
		if _, dup := wanted[id]; !dup {
			wanted[id] = struct{}{}
			registryIDs = append(registryIDs, id)
		}
	}
	if len(registryIDs) == 0 {
		return nil, nil
	}
	registries, err := registriesByIDs(ctx, lister, gatewayID, registryIDs)
	if err != nil {
		return nil, err
	}
	type keyed struct {
		key   string
		entry catalogdomain.MCPServer
	}
	found := make([]keyed, 0, len(registryIDs))
	for _, reg := range registries {
		if reg == nil || !reg.Enabled || reg.MCPTarget == nil || strings.TrimSpace(reg.MCPTarget.Code) != "" {
			continue
		}
		if !reg.GatewayID.IsNil() && reg.GatewayID != gatewayID {
			continue
		}
		if _, ok := wanted[reg.ID]; !ok {
			continue
		}
		entry := customEntry(registrydomain.CustomStoreCode(reg.ID), reg)
		found = append(found, keyed{key: strings.ToLower(entry.DisplayName), entry: entry})
	}
	slices.SortStableFunc(found, func(a, b keyed) int {
		return cmp.Or(cmp.Compare(a.key, b.key), cmp.Compare(a.entry.Code, b.entry.Code))
	})
	entries := make([]catalogdomain.MCPServer, len(found))
	for i := range found {
		entries[i] = found[i].entry
	}
	return entries, nil
}

// CustomServer describes the custom server a Store code names, enabled or
// not. False when the code is not a custom Store code or names no custom
// server of the gateway.
func CustomServer(ctx context.Context, lister RegistryLister, gatewayID ids.GatewayID, code string) (catalogdomain.MCPServer, bool, error) {
	if _, custom := registrydomain.ParseCustomStoreCode(code); !custom || lister == nil {
		return catalogdomain.MCPServer{}, false, nil
	}
	return storeEntry(ctx, nil, lister, gatewayID, code)
}
