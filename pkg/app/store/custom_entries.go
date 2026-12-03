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
	"sort"
	"strings"

	catalogdomain "github.com/NeuralTrust/TrustGate/pkg/domain/catalog"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
)

// CustomEntries returns, as Store catalog entries sorted by name, the enabled
// custom MCP servers of the gateway that codes name. Codes that are not custom
// Store codes are ignored, and with none left no registry is read.
func CustomEntries(ctx context.Context, lister RegistryLister, gatewayID ids.GatewayID, codes []string) ([]catalogdomain.MCPServer, error) {
	entries, _, err := CustomEntriesMatching(ctx, lister, gatewayID, codes, nil, 0)
	return entries, err
}

type keyedCustomEntry struct {
	key   string
	entry catalogdomain.MCPServer
}

func compareCustomEntries(a, b keyedCustomEntry) int {
	return cmp.Or(cmp.Compare(a.key, b.key), cmp.Compare(a.entry.Code, b.entry.Code))
}

// CustomEntriesMatching returns the sorted first limit matches and the full match count.
// A nonpositive limit returns all matches.
func CustomEntriesMatching(
	ctx context.Context,
	lister RegistryLister,
	gatewayID ids.GatewayID,
	codes []string,
	matches func(catalogdomain.MCPServer) bool,
	limit int,
) ([]catalogdomain.MCPServer, int, error) {
	if lister == nil {
		return nil, 0, nil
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
		return nil, 0, nil
	}
	registries, err := registriesByIDs(ctx, lister, gatewayID, registryIDs)
	if err != nil {
		return nil, 0, err
	}
	capacity := len(registryIDs)
	if limit > 0 {
		capacity = min(capacity, limit)
	}
	found := make([]keyedCustomEntry, 0, capacity)
	total := 0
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
		if matches != nil && !matches(entry) {
			continue
		}
		total++
		candidate := keyedCustomEntry{key: strings.ToLower(entry.DisplayName), entry: entry}
		if limit <= 0 {
			found = append(found, candidate)
			continue
		}
		pos := sort.Search(len(found), func(i int) bool { return compareCustomEntries(found[i], candidate) > 0 })
		if pos == limit {
			continue
		}
		if len(found) == limit {
			found = found[:limit-1]
		}
		found = slices.Insert(found, pos, candidate)
	}
	if limit <= 0 {
		slices.SortStableFunc(found, compareCustomEntries)
	}
	entries := make([]catalogdomain.MCPServer, len(found))
	for i := range found {
		entries[i] = found[i].entry
	}
	return entries, total, nil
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
