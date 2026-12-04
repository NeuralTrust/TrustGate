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
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	storehttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/store"
	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	appregistry "github.com/NeuralTrust/TrustGate/pkg/app/registry"
	appstore "github.com/NeuralTrust/TrustGate/pkg/app/store"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	installationdomain "github.com/NeuralTrust/TrustGate/pkg/domain/installation"
	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/require"
)

type fakeUserHeaders struct {
	servers []appstore.PrincipalUserHeaderServer
	err     error

	sub      string
	registry ids.RegistryID
	values   map[string]string
	header   string
	calls    int

	// InstallWithValues answers installRes, saved and installErr; installs
	// counts the calls and code is the Store code the last one named.
	installRes *appstore.InstallResult
	installErr error
	installs   int
	code       string
	saved      bool
}

func (f *fakeUserHeaders) InstallWithValues(
	_ context.Context,
	in appstore.OnBehalfInstallRequest,
	values map[string]string,
) (*appstore.InstallResult, bool, error) {
	f.installs++
	f.sub, f.registry, f.code, f.values = in.PrincipalSub, in.RegistryID, in.Code, values
	if f.installErr != nil {
		return nil, false, f.installErr
	}
	return f.installRes, f.saved, nil
}

func (f *fakeUserHeaders) List(_ context.Context, _ ids.GatewayID, sub string) ([]appstore.PrincipalUserHeaderServer, error) {
	f.calls++
	f.sub = sub
	return f.servers, f.err
}

func (f *fakeUserHeaders) Save(_ context.Context, _ ids.GatewayID, sub string, id ids.RegistryID, values map[string]string) error {
	f.calls++
	f.sub, f.registry, f.values = sub, id, values
	return f.err
}

func (f *fakeUserHeaders) Remove(_ context.Context, _ ids.GatewayID, sub string, id ids.RegistryID, header string) error {
	f.calls++
	f.sub, f.registry, f.header = sub, id, header
	return f.err
}

func userHeadersApp(s appstore.PrincipalUserHeaders, preview appstore.PrincipalPreview, caller middleware.AdminIdentity) *fiber.App {
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		middleware.StoreAdminIdentity(c, caller)
		return c.Next()
	})
	var opts []storehttp.PrincipalHandlerOption
	if s != nil {
		opts = append(opts, storehttp.WithPrincipalUserHeaders(s))
	}
	if preview == nil {
		preview = &fakePreview{}
	}
	h := storehttp.NewPrincipalHandler(preview, nil, nil, nil, opts...)
	app.Get("/v1/gateways/:gateway_id/store/principal", h.Get)
	app.Get("/v1/gateways/:gateway_id/store/principal/user-headers", h.UserHeaders)
	app.Put("/v1/gateways/:gateway_id/store/principal/user-headers/:registry_id", h.SaveUserHeaders)
	app.Delete("/v1/gateways/:gateway_id/store/principal/user-headers/:registry_id", h.RemoveUserHeaders)
	return app
}

func call(t *testing.T, app *fiber.App, method, path, body string) (int, string) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := app.Test(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	return res.StatusCode, string(raw)
}

func TestUserHeaders_ListReturnsOnlyNonSecretValuesToTheCaller(t *testing.T) {
	gw, reg := ids.New[ids.GatewayKind](), ids.New[ids.RegistryKind]()
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	s := &fakeUserHeaders{servers: []appstore.PrincipalUserHeaderServer{{
		RegistryID: reg, Registry: "Keyed", Code: "keyed",
		Fields: []appregistry.UserHeaderField{
			// A secret Value is never filled by the service; the handler drops
			// it anyway.
			{Name: "X-Api-Key", Required: true, Secret: true, Set: true, Value: "must-not-leak", UpdatedAt: at},
			{Name: "X-Region", Set: true, Value: "eu"},
			{Name: "X-Other", Required: true},
		},
		Missing: []string{"X-Other"},
	}}}

	status, raw := call(t, userHeadersApp(s, nil, portalUser), http.MethodGet, "/v1/gateways/"+gw.String()+"/store/principal/user-headers", "")
	require.Equal(t, http.StatusOK, status, raw)
	require.Equal(t, "alice", s.sub, "the caller's own values")
	require.NotContains(t, raw, "must-not-leak")

	var out struct {
		Servers []struct {
			RegistryID string   `json:"registry_id"`
			Missing    []string `json:"missing"`
			Fields     []struct {
				Name   string `json:"name"`
				Secret bool   `json:"secret"`
				Set    bool   `json:"set"`
				Value  string `json:"value"`
			} `json:"fields"`
		} `json:"servers"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &out))
	require.Len(t, out.Servers, 1)
	require.Equal(t, reg.String(), out.Servers[0].RegistryID)
	require.Equal(t, []string{"X-Other"}, out.Servers[0].Missing)
	require.Equal(t, "eu", out.Servers[0].Fields[1].Value)
	require.True(t, out.Servers[0].Fields[0].Set)
}

// The body names values, never a person: the caller is whoever signed in.
func TestUserHeaders_SaveAndRemoveActOnTheCaller(t *testing.T) {
	gw, reg := ids.New[ids.GatewayKind](), ids.New[ids.RegistryKind]()
	base := "/v1/gateways/" + gw.String() + "/store/principal/user-headers/" + reg.String()

	s := &fakeUserHeaders{}
	status, raw := call(t, userHeadersApp(s, nil, portalUser), http.MethodPut, base,
		`{"principal_sub":"bob","values":{"X-Api-Key":"key-a"}}`)
	require.Equal(t, http.StatusNoContent, status, raw)
	require.Equal(t, "alice", s.sub)
	require.Equal(t, reg, s.registry)
	require.Equal(t, map[string]string{"X-Api-Key": "key-a"}, s.values)

	s = &fakeUserHeaders{}
	status, raw = call(t, userHeadersApp(s, nil, portalUser), http.MethodDelete, base+"?header=X-Api-Key&principal_sub=bob", "")
	require.Equal(t, http.StatusNoContent, status, raw)
	require.Equal(t, "alice", s.sub)
	require.Equal(t, "X-Api-Key", s.header)
}

// A header parameter sent blank is a client mistake, not "remove all".
func TestUserHeaders_RemoveRefusesABlankHeader(t *testing.T) {
	gw, reg := ids.New[ids.GatewayKind](), ids.New[ids.RegistryKind]()
	s := &fakeUserHeaders{}
	status, raw := call(t, userHeadersApp(s, nil, portalUser), http.MethodDelete,
		"/v1/gateways/"+gw.String()+"/store/principal/user-headers/"+reg.String()+"?header=%20", "")
	require.Equal(t, http.StatusUnprocessableEntity, status, raw)
	require.Zero(t, s.calls, "nothing is removed")
}

func TestUserHeaders_Refusals(t *testing.T) {
	gw, reg := ids.New[ids.GatewayKind](), ids.New[ids.RegistryKind]().String()
	service := middleware.AdminIdentity{Kind: middleware.AdminIdentityService, TenantID: "t1", Subject: "svc"}
	base := "/v1/gateways/" + gw.String() + "/store/principal/user-headers/"
	invalid := fmt.Errorf("%w: header %q needs a value", appregistry.ErrUserHeaderValueInvalid, "X-Api-Key")

	for name, tc := range map[string]struct {
		s        *fakeUserHeaders
		caller   middleware.AdminIdentity
		method   string
		registry string
		body     string
		want     int
		wantCall bool
	}{
		"a service credential lists":  {s: &fakeUserHeaders{}, caller: service, method: http.MethodGet, want: http.StatusForbidden},
		"a service credential writes": {s: &fakeUserHeaders{}, caller: service, method: http.MethodPut, registry: reg, body: `{"values":{}}`, want: http.StatusForbidden},
		"a service credential clears": {s: &fakeUserHeaders{}, caller: service, method: http.MethodDelete, registry: reg, want: http.StatusForbidden},
		"a malformed instance":        {s: &fakeUserHeaders{}, caller: portalUser, method: http.MethodPut, registry: "keyed", body: `{"values":{}}`, want: http.StatusUnprocessableEntity},
		"a refused value":             {s: &fakeUserHeaders{err: invalid}, caller: portalUser, method: http.MethodPut, registry: reg, body: `{"values":{}}`, want: http.StatusUnprocessableEntity, wantCall: true},
		"a server not installed":      {s: &fakeUserHeaders{err: appstore.ErrUserHeaderServerNotInstalled}, caller: portalUser, method: http.MethodDelete, registry: reg, want: http.StatusNotFound, wantCall: true},
		"no service on this plane":    {caller: portalUser, method: http.MethodGet, want: http.StatusNotFound},
	} {
		path := strings.TrimSuffix(base, "/")
		if tc.method != http.MethodGet {
			path = base + tc.registry
		}
		var s appstore.PrincipalUserHeaders
		if tc.s != nil {
			s = tc.s
		}
		status, raw := call(t, userHeadersApp(s, nil, tc.caller), tc.method, path, tc.body)
		require.Equal(t, tc.want, status, "%s: %s", name, raw)
		if tc.s != nil {
			require.Equal(t, tc.wantCall, tc.s.calls > 0, "%s: service called", name)
		}
	}
}

// The principal view also serves an admin previewing a user: header status
// only, never a value, even one a caller forgot to strip.
func TestPrincipalGet_UserHeaderStatusCarriesNoValue(t *testing.T) {
	gw := ids.New[ids.GatewayKind]()
	preview := &fakePreview{state: &appstore.PrincipalState{
		PrincipalSub: "bob",
		Installs: []appstore.PrincipalInstall{{
			InstanceID: ids.New[ids.InstallationKind](),
			Code:       "keyed",
			Status:     installationdomain.StatusInstalled,
			UserHeaders: []appregistry.UserHeaderField{
				{Name: "X-Region", Set: true, Value: "must-not-leak"},
				{Name: "X-Api-Key", Required: true, Secret: true},
			},
			NeedsUserHeaders: []string{"X-Api-Key"},
		}},
	}}

	status, raw := call(t, userHeadersApp(nil, preview, portalUser), http.MethodGet,
		"/v1/gateways/"+gw.String()+"/store/principal?sub=bob", "")
	require.Equal(t, http.StatusOK, status, raw)
	require.NotContains(t, raw, "must-not-leak")
	require.Contains(t, raw, `"needs_user_headers":["X-Api-Key"]`)
	require.Contains(t, raw, `"name":"X-Region"`)
}
