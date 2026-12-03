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

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appgateway "github.com/NeuralTrust/TrustGate/pkg/app/gateway"
	appstore "github.com/NeuralTrust/TrustGate/pkg/app/store"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/identity"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	storeaccessdomain "github.com/NeuralTrust/TrustGate/pkg/domain/storeaccess"
)

type erroringRegistryLister struct{ err error }

func (f erroringRegistryLister) List(context.Context, registrydomain.ListFilter) ([]*registrydomain.Registry, int, error) {
	return nil, 0, f.err
}

type everyoneGrantReader struct {
	fakeGrantReader
	everyone *storeaccessdomain.Everyone
}

func (r everyoneGrantReader) GetEveryone(context.Context, ids.GatewayID) (*storeaccessdomain.Everyone, error) {
	return r.everyone, nil
}

func (r everyoneGrantReader) ListPoliciesByGateway(context.Context, ids.GatewayID) ([]*storeaccessdomain.Policy, error) {
	return nil, nil
}

func customReg(name, description string) (*registrydomain.Registry, string) {
	reg := &registrydomain.Registry{
		ID:          ids.New[ids.RegistryKind](),
		Name:        name,
		Description: description,
		Enabled:     true,
		MCPTarget:   &registrydomain.MCPTarget{URL: "https://mcp.example.com/mcp"},
	}
	return reg, registrydomain.CustomStoreCode(reg.ID)
}

func grantTo(code string, users ...string) *storeaccessdomain.Grant {
	return grantFor(code, ids.RegistryID{}, nil, users)
}

func withStorePrincipal(base context.Context, subject string, groups ...string) context.Context {
	return identity.WithPrincipal(base, &identity.Principal{Subject: subject, Claims: map[string]any{identity.ClaimGroups: groups}})
}

func openCtx(subject string, groups ...string) context.Context {
	return withStorePrincipal(selfServiceCtx(), subject, groups...)
}

func curatedCtx(subject string, groups ...string) context.Context {
	return withStorePrincipal(appgateway.WithGateway(context.Background(), enterpriseGateway(gatewaydomain.StoreModeCurated)), subject, groups...)
}

func searchCall(t *testing.T, ctx context.Context, tool StoreTool, rc *appconsumer.RoutableConsumer, args string) json.RawMessage {
	t.Helper()
	var raw json.RawMessage
	if args != "" {
		raw = json.RawMessage(args)
	}
	out, err := tool.Call(ctx, rc, "", StoreSearchToolName, raw)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	return out
}

func TestStoreSearchFindsAGrantedCustomServerByNameDescriptionAndCode(t *testing.T) {
	t.Parallel()
	wiki, code := customReg("Team Wiki", "Shared knowledge base for the team")
	tool := storeToolWithGrants(t, []*storeaccessdomain.Grant{grantTo(code, "ana")}, wiki)

	for _, query := range []string{"wiki", "SHARED knowledge", code} {
		got := resultsByCode(t, searchCall(t, openCtx("ana"), tool, storeRC(), `{"query":"`+query+`"}`))
		result, ok := got[code]
		if !ok || len(got) != 1 {
			t.Fatalf("query %q: results = %v, want only %s", query, got, code)
		}
		if result["name"] != "Team Wiki" || result["store_state"] != storeStateAvailable {
			t.Fatalf("query %q: result = %v", query, result)
		}
	}
}

func TestStoreSearchDoesNotMatchInsideACustomCode(t *testing.T) {
	t.Parallel()
	wiki, code := customReg("Team Wiki", "")
	tool := storeToolWithGrants(t, []*storeaccessdomain.Grant{grantTo(code, "ana")}, wiki)

	fragment := strings.TrimPrefix(code, "custom:")[:8]
	for _, query := range []string{"custom", fragment} {
		if _, ok := resultsByCode(t, searchCall(t, openCtx("ana"), tool, storeRC(), `{"query":"`+query+`"}`))[code]; ok {
			t.Fatalf("query %q matched the opaque code of %s", query, code)
		}
	}
	if codeMatches(code, fragment) || !codeMatches(code, strings.ToUpper(code)) || !codeMatches("github", "git") {
		t.Fatal("codeMatches must match a custom code whole and a catalog code by substring")
	}
	if matchesServerFilter(InventoryServer{Name: "Team Wiki", Code: code}, fragment) || !matchesServerFilter(InventoryServer{Name: "Team Wiki", Code: code}, code) {
		t.Fatal("the bound-server filter must match a custom code only whole")
	}
}

func TestStoreSearchListsOnlyCustomServersTheCallerIsGranted(t *testing.T) {
	t.Parallel()
	wiki, wikiCode := customReg("Team Wiki", "")
	bot, botCode := customReg("Build Bot", "")
	internal, internalCode := customReg("Internal Admin", "")
	tool := storeToolWithGrants(t,
		[]*storeaccessdomain.Grant{
			grantTo(wikiCode, "ana"),
			grantFor(botCode, ids.RegistryID{}, []string{"sre"}, nil),
		},
		wiki, bot, internal,
	)

	for name, ctx := range map[string]context.Context{"open": openCtx("ana", "eng"), "curated": curatedCtx("ana", "eng")} {
		got := resultsByCode(t, searchCall(t, ctx, tool, storeRC(), ""))
		if got[wikiCode]["store_state"] != storeStateAvailable {
			t.Fatalf("%s: the server granted to ana = %v, want available", name, got[wikiCode]["store_state"])
		}
		for _, hidden := range []string{botCode, internalCode} {
			if _, ok := got[hidden]; ok {
				t.Fatalf("%s: %s is not granted to ana and must not be listed", name, hidden)
			}
		}
	}
	if _, ok := resultsByCode(t, searchCall(t, openCtx("bob", "sre"), tool, storeRC(), ""))[botCode]; !ok {
		t.Fatal("a member of the granted group must see the server")
	}
}

func TestStoreSearchListsCustomServersGrantedByInstanceOrEveryone(t *testing.T) {
	t.Parallel()
	byInstance, instanceCode := customReg("Team Wiki", "")
	byEveryone, everyoneCode := customReg("Build Bot", "")
	everyone, err := storeaccessdomain.NewEveryone(ids.New[ids.GatewayKind](), gatewaydomain.StoreModeCurated,
		[]storeaccessdomain.EveryoneGrant{{CatalogCode: everyoneCode}}, nil)
	if err != nil {
		t.Fatalf("NewEveryone: %v", err)
	}
	grants := everyoneGrantReader{
		fakeGrantReader: fakeGrantReader{items: []*storeaccessdomain.Grant{grantFor(instanceCode, byInstance.ID, nil, []string{"ana"})}},
		everyone:        everyone,
	}
	tool, err := NewStoreToolWithInstaller(sampleCatalog(), nil, fakeRegistryLister{items: []*registrydomain.Registry{byInstance, byEveryone}}, grants, nil, nil)
	if err != nil {
		t.Fatalf("NewStoreToolWithInstaller: %v", err)
	}

	got := resultsByCode(t, searchCall(t, openCtx("ana", "eng"), tool, storeRC(), ""))
	for _, code := range []string{instanceCode, everyoneCode} {
		if _, ok := got[code]; !ok {
			t.Fatalf("search did not list %s, granted to ana", code)
		}
	}
}

func TestStoreSearchBrowseListsCustomServersFirst(t *testing.T) {
	t.Parallel()
	wiki, code := customReg("Team Wiki", "")
	tool := storeToolWithGrants(t, []*storeaccessdomain.Grant{grantTo(code, "ana")}, shelfReg("github"), wiki)

	sc := decodeStructured(t, searchCall(t, openCtx("ana"), tool, storeRC(), ""))
	if total, _ := sc["total"].(float64); total != 4 {
		t.Fatalf("total = %v, want catalog (3) plus one custom server", sc["total"])
	}
	results := sc["results"].([]any)
	first := results[0].(map[string]any)
	if first["code"] != code {
		t.Fatalf("first result = %v, want the custom server %s", first["code"], code)
	}
	if _, ok := first["tool_count"]; ok {
		t.Fatalf("a custom server's tools are unknown, tool_count must be absent: %v", first)
	}
	if github := resultsByCode(t, searchCall(t, openCtx("ana"), tool, storeRC(), ""))["github"]; github["tool_count"] != float64(2) {
		t.Fatalf("a catalog server keeps its tool_count, got %v", github["tool_count"])
	}
}

func TestStoreSearchClosedStoreHidesCustomServers(t *testing.T) {
	t.Parallel()
	wiki, code := customReg("Team Wiki", "")
	tool := storeToolWithGrants(t, []*storeaccessdomain.Grant{grantTo(code, "ana")}, wiki)
	ctx := withStorePrincipal(appgateway.WithGateway(context.Background(), enterpriseGateway(gatewaydomain.StoreModeNone)), "ana")

	sc := decodeStructured(t, searchCall(t, ctx, tool, storeRC(), ""))
	if total, _ := sc["total"].(float64); total != 0 {
		t.Fatalf("closed Store total = %v, want 0", sc["total"])
	}
}

func TestStoreSearchReportsInstalledCustomServer(t *testing.T) {
	t.Parallel()
	wiki, code := customReg("Team Wiki", "")
	installer := &fakeInstaller{
		installedCodes: map[string]struct{}{code: {}},
		shelves:        map[string][]ids.RegistryID{code: {wiki.ID}},
	}
	tool, err := NewStoreToolWithInstaller(sampleCatalog(), installer, fakeRegistryLister{items: []*registrydomain.Registry{wiki}},
		fakeGrantReader{items: []*storeaccessdomain.Grant{grantTo(code, "ana")}}, nil, nil)
	if err != nil {
		t.Fatalf("NewStoreToolWithInstaller: %v", err)
	}

	if got := resultsByCode(t, searchCall(t, openCtx("ana"), tool, storeRC(), ""))[code]["store_state"]; got != storeStateInstalled {
		t.Fatalf("open: state = %v, want installed", got)
	}
	if got := resultsByCode(t, searchCall(t, curatedCtx("ana"), tool, storeRC(), ""))[code]["store_state"]; got != storeStateInstalled {
		t.Fatalf("curated: state = %v, want installed", got)
	}
}

func TestStoreSkipsForeignAndDisabledCustomServers(t *testing.T) {
	t.Parallel()
	foreign, foreignCode := customReg("Team Wiki", "")
	foreign.GatewayID = ids.New[ids.GatewayKind]()
	disabled, disabledCode := customReg("Build Bot", "")
	disabled.Enabled = false
	tool := storeToolWithGrants(t,
		[]*storeaccessdomain.Grant{grantTo(foreignCode, "ana"), grantTo(disabledCode, "ana")},
		foreign, disabled,
	)

	got := resultsByCode(t, searchCall(t, openCtx("ana"), tool, storeRC(), ""))
	for _, code := range []string{foreignCode, disabledCode} {
		if _, ok := got[code]; ok {
			t.Fatalf("search listed %s", code)
		}
	}
	offer, err := tool.(StoreOfferReader).StoreOffer(curatedCtx("ana"), storeRC())
	if err != nil {
		t.Fatalf("StoreOffer: %v", err)
	}
	if len(offer.Servers) != 0 {
		t.Fatalf("offer = %+v, want neither server", offer.Servers)
	}
}

func TestStoreSearchCategoryExcludesCustomServers(t *testing.T) {
	t.Parallel()
	wiki, code := customReg("Team Wiki", "")
	tool := storeToolWithGrants(t, []*storeaccessdomain.Grant{grantTo(code, "ana")}, wiki)

	got := resultsByCode(t, searchCall(t, openCtx("ana"), tool, storeRC(), `{"category":"dev"}`))
	if _, ok := got[code]; ok || len(got) != 2 {
		t.Fatalf("category dev = %v, want github and gitlab only", got)
	}
}

func TestStoreSearchReadsNoRegistryWithoutACustomGrant(t *testing.T) {
	t.Parallel()
	_, foreignCode := customReg("Team Wiki", "")
	tool, err := NewStoreToolWithInstaller(sampleCatalog(), nil, panicRegistryLister{},
		fakeGrantReader{items: []*storeaccessdomain.Grant{grantTo("github", "ana"), grantTo(foreignCode, "bob")}}, nil, nil)
	if err != nil {
		t.Fatalf("NewStoreToolWithInstaller: %v", err)
	}
	for _, ctx := range []context.Context{openCtx("ana"), curatedCtx("ana")} {
		if sc := decodeStructured(t, searchCall(t, ctx, tool, storeRC(), "")); sc["total"].(float64) != 3 {
			t.Fatalf("total = %v, want the catalog", sc["total"])
		}
	}
}

func TestStoreSearchFallsBackToCatalogAndLogsWhenRegistryReadFails(t *testing.T) {
	t.Parallel()
	_, code := customReg("Team Wiki", "")
	var logs bytes.Buffer
	tool, err := NewStoreToolWithInstaller(sampleCatalog(), nil, erroringRegistryLister{err: errors.New("registry store down")},
		fakeGrantReader{items: []*storeaccessdomain.Grant{grantTo(code, "ana")}}, nil, nil,
		WithStoreToolLogger(slog.New(slog.NewTextHandler(&logs, nil))))
	if err != nil {
		t.Fatalf("NewStoreToolWithInstaller: %v", err)
	}
	sc := decodeStructured(t, searchCall(t, openCtx("ana"), tool, storeRC(), ""))
	if total, _ := sc["total"].(float64); total != 3 {
		t.Fatalf("total = %v, want the catalog alone", sc["total"])
	}
	if !strings.Contains(logs.String(), "registry store down") {
		t.Fatalf("the failed read must be logged, got %q", logs.String())
	}
}

func TestStoreSearchOpenModeSurvivesAGrantReadFailure(t *testing.T) {
	t.Parallel()
	wiki, _ := customReg("Team Wiki", "")
	var logs bytes.Buffer
	tool, err := NewStoreToolWithInstaller(sampleCatalog(), nil, fakeRegistryLister{items: []*registrydomain.Registry{wiki}},
		fakeGrantReader{err: errors.New("grants unavailable")}, nil, nil,
		WithStoreToolLogger(slog.New(slog.NewTextHandler(&logs, nil))))
	if err != nil {
		t.Fatalf("NewStoreToolWithInstaller: %v", err)
	}
	sc := decodeStructured(t, searchCall(t, openCtx("ana"), tool, storeRC(), ""))
	if total, _ := sc["total"].(float64); total != 3 {
		t.Fatalf("total = %v, want the catalog alone", sc["total"])
	}
	if !strings.Contains(logs.String(), "grants unavailable") {
		t.Fatalf("the failed grant read must be logged, got %q", logs.String())
	}
}

func TestStoreOffTheStoreConsumerListsNoCustomServers(t *testing.T) {
	t.Parallel()
	wiki, code := customReg("Team Wiki", "")
	tool := storeToolWithGrants(t, []*storeaccessdomain.Grant{grantTo(code, "ana")}, wiki)
	app := &appconsumer.RoutableConsumer{Consumer: &consumerdomain.Consumer{Type: consumerdomain.TypeMCP, GatewayID: ids.New[ids.GatewayKind]()}}

	if _, ok := resultsByCode(t, searchCall(t, openCtx("ana"), tool, app, ""))[code]; ok {
		t.Fatal("search off the Store consumer must not list custom servers")
	}
	offer, err := tool.(StoreOfferReader).StoreOffer(curatedCtx("ana"), app)
	if err != nil {
		t.Fatalf("StoreOffer: %v", err)
	}
	for _, entry := range offer.Servers {
		if entry.Code == code {
			t.Fatalf("offer off the Store consumer listed %s", code)
		}
	}
}

func TestStoreOfferIncludesCustomServersGrantedToTheCaller(t *testing.T) {
	t.Parallel()
	wiki, wikiCode := customReg("Team Wiki", "")
	bot, botCode := customReg("Build Bot", "")
	tool := storeToolWithGrants(t,
		[]*storeaccessdomain.Grant{grantTo(wikiCode, "ana"), grantTo(botCode, "bob")},
		wiki, bot,
	)

	offer, err := tool.(StoreOfferReader).StoreOffer(curatedCtx("ana"), storeRC())
	if err != nil {
		t.Fatalf("StoreOffer: %v", err)
	}
	if !offer.Bounded || len(offer.Servers) != 1 || offer.Servers[0].Code != wikiCode || offer.Servers[0].DisplayName != "Team Wiki" {
		t.Fatalf("offer = %+v, want only Team Wiki", offer)
	}
}

func TestStoreInstallRepliesNameACustomServer(t *testing.T) {
	t.Parallel()
	bot, code := customReg("Build Bot", "")
	inst := &fakeInstaller{installErr: fmt.Errorf("%w: %q", appstore.ErrServerDisabled, code)}
	tool, err := NewStoreToolWithInstaller(sampleCatalog(), inst, fakeRegistryLister{items: []*registrydomain.Registry{bot}}, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewStoreToolWithInstaller: %v", err)
	}

	raw, err := tool.Call(ctxWithPrincipal(), storeRC(), "https://gw.example", StoreInstallToolName,
		json.RawMessage(`{"code":"`+code+`"}`))
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if sc := decodeStructured(t, raw); sc["name"] != "Build Bot" || sc["code"] != code {
		t.Fatalf("reply = %+v, want the registry's name", sc)
	}
}
