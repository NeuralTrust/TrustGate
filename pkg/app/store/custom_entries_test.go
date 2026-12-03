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
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
)

type failingRegistryLister struct{ err error }

func (f failingRegistryLister) List(context.Context, registrydomain.ListFilter) ([]*registrydomain.Registry, int, error) {
	return nil, 0, f.err
}

type noReadRegistryLister struct{}

func (noReadRegistryLister) List(context.Context, registrydomain.ListFilter) ([]*registrydomain.Registry, int, error) {
	panic("no registry may be read")
}

type findingRegistryLister struct {
	items []*registrydomain.Registry
	asked []ids.RegistryID
}

func (f *findingRegistryLister) List(context.Context, registrydomain.ListFilter) ([]*registrydomain.Registry, int, error) {
	panic("the gateway listing must not be paged when registries can be found by id")
}

func (f *findingRegistryLister) FindByIDs(_ context.Context, _ ids.GatewayID, registryIDs []ids.RegistryID) ([]*registrydomain.Registry, error) {
	f.asked = append(f.asked, registryIDs...)
	return f.items, nil
}

func TestCustomEntriesListsTheEnabledCustomServersCodesName(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()

	wiki, wikiCode := customServer("Team Wiki")
	wiki.GatewayID = gatewayID
	wiki.Description = "  Shared knowledge base  "
	wiki.MCPTarget.Transport = registrydomain.MCPTransportStreamableHTTP

	bot, botCode := customServer("tools hub")
	bot.GatewayID = gatewayID

	unnamed, _ := customServer("Unnamed in codes")
	unnamed.GatewayID = gatewayID

	disabled, disabledCode := customServer("Disabled")
	disabled.GatewayID = gatewayID
	disabled.Enabled = false

	foreign, foreignCode := customServer("Foreign")
	foreign.GatewayID = ids.New[ids.GatewayKind]()

	catalogBacked := shelfRegistry("github")
	catalogBacked.GatewayID = gatewayID

	lister := &indexedRegistryLister{items: []*registrydomain.Registry{bot, nil, unnamed, disabled, foreign, catalogBacked, wiki}}
	codes := []string{"github", botCode, wikiCode, disabledCode, foreignCode}

	got, err := CustomEntries(context.Background(), lister, gatewayID, codes)
	if err != nil {
		t.Fatalf("CustomEntries: %v", err)
	}
	if len(got) != 2 || got[0].Code != wikiCode || got[1].Code != botCode {
		t.Fatalf("entries = %+v, want [%s %s] sorted by name", got, wikiCode, botCode)
	}
	first := got[0]
	if first.DisplayName != "Team Wiki" || first.Description != "Shared knowledge base" {
		t.Fatalf("name/description = %q/%q", first.DisplayName, first.Description)
	}
	if first.URL != wiki.MCPTarget.URL || first.Transport != string(registrydomain.MCPTransportStreamableHTTP) || !first.SelfService {
		t.Fatalf("entry = %+v", first)
	}
	if lister.idCalls != 1 || lister.listCalls != 0 {
		t.Fatalf("reads: by id %d, paged %d; want one indexed read by id", lister.idCalls, lister.listCalls)
	}
}

func TestCustomEntriesReadsNothingWithoutCustomCodes(t *testing.T) {
	got, err := CustomEntries(context.Background(), noReadRegistryLister{}, ids.New[ids.GatewayKind](), []string{"github", "custom:not-a-uuid"})
	if err != nil || len(got) != 0 {
		t.Fatalf("no custom codes = %+v / %v", got, err)
	}
}

func TestCustomEntriesFindsRegistriesByID(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	wiki, code := customServer("Team Wiki")
	wiki.GatewayID = gatewayID
	lister := &findingRegistryLister{items: []*registrydomain.Registry{wiki}}

	got, err := CustomEntries(context.Background(), lister, gatewayID, []string{code})
	if err != nil || len(got) != 1 || got[0].Code != code {
		t.Fatalf("entries = %+v / %v", got, err)
	}
	if len(lister.asked) != 1 || lister.asked[0] != wiki.ID {
		t.Fatalf("asked for %v, want only %s", lister.asked, wiki.ID)
	}
}

func TestCustomEntriesWithoutListerIsEmpty(t *testing.T) {
	_, code := customServer("Team Wiki")
	got, err := CustomEntries(context.Background(), nil, ids.New[ids.GatewayKind](), []string{code})
	if err != nil || len(got) != 0 {
		t.Fatalf("nil lister = %+v / %v", got, err)
	}
}

func TestCustomEntriesSurfacesReadError(t *testing.T) {
	readErr := errors.New("registry store down")
	_, code := customServer("Team Wiki")
	_, err := CustomEntries(context.Background(), failingRegistryLister{err: readErr}, ids.New[ids.GatewayKind](), []string{code})
	if !errors.Is(err, readErr) {
		t.Fatalf("err = %v, want wrapped %v", err, readErr)
	}
}

func TestCustomServerNamesADisabledServer(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	wiki, code := customServer("Team Wiki")
	wiki.GatewayID = gatewayID
	wiki.Enabled = false
	lister := &indexedRegistryLister{items: []*registrydomain.Registry{wiki}}

	entry, ok, err := CustomServer(context.Background(), lister, gatewayID, code)
	if err != nil || !ok || entry.DisplayName != "Team Wiki" {
		t.Fatalf("CustomServer = %+v, %v, %v", entry, ok, err)
	}
	if _, ok, err := CustomServer(context.Background(), noReadRegistryLister{}, gatewayID, "github"); ok || err != nil {
		t.Fatalf("a catalog code is not a custom server: %v, %v", ok, err)
	}
}

func TestCustomEntryCapsItsDescription(t *testing.T) {
	reg, code := customServer("Team Wiki")
	reg.Description = "Shared knowledge base"
	if got := customEntry(code, reg).Description; got != "Shared knowledge base" {
		t.Fatalf("description = %q", got)
	}
	reg.Description = strings.Repeat("é", maxCustomDescription+50)
	got := customEntry(code, reg).Description
	if utf8.RuneCountInString(got) != maxCustomDescription+1 || !strings.HasSuffix(got, "…") {
		t.Fatalf("capped description has %d runes", utf8.RuneCountInString(got))
	}
}
