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

package store_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	storehttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/store"
	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	appstore "github.com/NeuralTrust/TrustGate/pkg/app/store"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/require"
)

var (
	userToken    = middleware.AdminIdentity{Kind: middleware.AdminIdentityHuman, TenantID: "t1", Subject: "ana", Scopes: []string{"store:self"}, Groups: []string{"from-token"}, UserScoped: true}
	consoleToken = middleware.AdminIdentity{Kind: middleware.AdminIdentityHuman, TenantID: "t1", Subject: "ana"}
)

type principalDeps struct {
	installer  *fakePrincipalInstaller
	linker     *fakeConnectLinker
	configurer *fakeConfigureLinker
}

func newIdentityPrincipalApp(caller middleware.AdminIdentity) (*fiber.App, principalDeps) {
	d := principalDeps{
		installer:  &fakePrincipalInstaller{res: &appstore.InstallResult{Code: "github"}},
		linker:     &fakeConnectLinker{res: &appstore.PrincipalConnectLink{Ticket: "t"}},
		configurer: &fakeConfigureLinker{res: &appstore.PrincipalConfigureLink{Ticket: "t"}},
	}
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		middleware.StoreAdminIdentity(c, caller)
		return c.Next()
	})
	h := storehttp.NewPrincipalHandler(&fakePreview{state: &appstore.PrincipalState{}}, d.installer, d.linker, d.configurer)
	app.Get("/v1/gateways/:gateway_id/store/principal", h.Get)
	app.Post("/v1/gateways/:gateway_id/store/principal/installs", h.Install)
	app.Post("/v1/gateways/:gateway_id/store/principal/connect-link", h.ConnectLink)
	app.Post("/v1/gateways/:gateway_id/store/principal/configure-link", h.ConfigureLink)
	return app, d
}

// gotGroups is what the route forwarded, nil when it was not called.
func (d principalDeps) gotGroups(route string) []string {
	switch route {
	case "installs":
		if d.installer.got != nil {
			return d.installer.got.Groups
		}
	case "connect-link":
		if d.linker.got != nil {
			return d.linker.got.Groups
		}
	case "configure-link":
		if d.configurer.got != nil {
			return d.configurer.got.Groups
		}
	}
	return nil
}

var principalWrites = []string{"installs", "connect-link", "configure-link"}

func TestPrincipalHandler_UserTokenCannotActOnAnotherPrincipal(t *testing.T) {
	for _, route := range principalWrites {
		t.Run(route, func(t *testing.T) {
			app, d := newIdentityPrincipalApp(userToken)
			gw := ids.New[ids.GatewayKind]().String()
			resp := postJSON(t, app, "/v1/gateways/"+gw+"/store/principal/"+route, `{"principal_sub":"bob","code":"github"}`)
			require.Equal(t, http.StatusForbidden, resp.StatusCode)
			require.Nil(t, d.gotGroups(route))
		})
	}
}

func TestPrincipalHandler_UserTokenUsesTokenGroups(t *testing.T) {
	for _, route := range principalWrites {
		t.Run(route, func(t *testing.T) {
			app, d := newIdentityPrincipalApp(userToken)
			gw := ids.New[ids.GatewayKind]().String()
			resp := postJSON(t, app, "/v1/gateways/"+gw+"/store/principal/"+route, `{"principal_sub":"ana","code":"github","groups":["admins"]}`)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.Equal(t, []string{"from-token"}, d.gotGroups(route))
		})
	}
}

func TestPrincipalHandler_UserTokenWithoutGroupsClaimHasNone(t *testing.T) {
	noGroups := userToken
	noGroups.Groups = nil
	app, d := newIdentityPrincipalApp(noGroups)
	gw := ids.New[ids.GatewayKind]().String()
	resp := postJSON(t, app, "/v1/gateways/"+gw+"/store/principal/installs", `{"principal_sub":"ana","code":"github","groups":["admins"]}`)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Empty(t, d.installer.got.Groups)
}

func TestPrincipalHandler_ConsoleIdentityKeepsBodyGroups(t *testing.T) {
	for _, route := range principalWrites {
		t.Run(route, func(t *testing.T) {
			app, d := newIdentityPrincipalApp(consoleToken)
			gw := ids.New[ids.GatewayKind]().String()
			resp := postJSON(t, app, "/v1/gateways/"+gw+"/store/principal/"+route, `{"principal_sub":"ana","code":"github","groups":["admins"]}`)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.Equal(t, []string{"admins"}, d.gotGroups(route))
		})
	}
}

func TestPrincipalHandler_ConsoleIdentityInstallsForAnotherPrincipal(t *testing.T) {
	app, d := newIdentityPrincipalApp(consoleToken)
	gw := ids.New[ids.GatewayKind]().String()
	resp := postJSON(t, app, "/v1/gateways/"+gw+"/store/principal/installs", `{"principal_sub":"bob","code":"github","groups":["admins"]}`)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "bob", d.installer.got.PrincipalSub)
}

func TestPrincipalHandler_GetForAnotherPrincipal(t *testing.T) {
	reader := userToken
	reader.Scopes = []string{"mcp:read"}
	for name, tc := range map[string]struct {
		caller middleware.AdminIdentity
		sub    string
		want   int
	}{
		"store:self reads itself":       {userToken, "ana", http.StatusOK},
		"store:self reads someone else": {userToken, "bob", http.StatusForbidden},
		"mcp:read reads someone else":   {reader, "bob", http.StatusOK},
		"console reads someone else":    {consoleToken, "bob", http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			app, _ := newIdentityPrincipalApp(tc.caller)
			req := httptest.NewRequest(http.MethodGet, "/v1/gateways/"+ids.New[ids.GatewayKind]().String()+"/store/principal?sub="+tc.sub, nil)
			resp, err := app.Test(req)
			require.NoError(t, err)
			require.Equal(t, tc.want, resp.StatusCode)
		})
	}
}
