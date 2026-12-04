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
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	storehttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/store"
	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	appregistry "github.com/NeuralTrust/TrustGate/pkg/app/registry"
	appstore "github.com/NeuralTrust/TrustGate/pkg/app/store"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	installationdomain "github.com/NeuralTrust/TrustGate/pkg/domain/installation"
	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/require"
)

func installWithValuesApp(installer appstore.PrincipalInstaller, s appstore.PrincipalUserHeaders, caller middleware.AdminIdentity) *fiber.App {
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		middleware.StoreAdminIdentity(c, caller)
		return c.Next()
	})
	var opts []storehttp.PrincipalHandlerOption
	if s != nil {
		opts = append(opts, storehttp.WithPrincipalUserHeaders(s))
	}
	h := storehttp.NewPrincipalHandler(&fakePreview{}, installer, nil, nil, opts...)
	app.Post("/v1/gateways/:gateway_id/store/principal/installs", h.Install)
	return app
}

func installBody(sub, code, instance, values string) string {
	body := `{"principal_sub":"` + sub + `","code":"` + code + `"`
	if instance != "" {
		body += `,"instance_id":"` + instance + `"`
	}
	if values != "" {
		body += `,"user_header_values":` + values
	}
	return body + `}`
}

// One Connect installs the server and stores the person's own key, and the
// answer names the instance without echoing the key.
func TestInstall_WithUserHeaderValuesInstallsAndSaves(t *testing.T) {
	gw, reg := ids.New[ids.GatewayKind](), ids.New[ids.RegistryKind]()
	installer := &fakePrincipalInstaller{}
	s := &fakeUserHeaders{saved: true, installRes: &appstore.InstallResult{
		Code: "keyed", Name: "Keyed", Status: installationdomain.StatusInstalled, InstanceID: "inst-1", RegistryID: reg,
	}}
	status, raw := call(t, installWithValuesApp(installer, s, portalUser), http.MethodPost,
		"/v1/gateways/"+gw.String()+"/store/principal/installs",
		installBody("alice", "keyed", reg.String(), `{"X-Api-Key":"not-a-real-key"}`))
	require.Equal(t, http.StatusOK, status, raw)
	require.Equal(t, 1, s.installs)
	require.Equal(t, "keyed", s.code)
	require.Equal(t, "alice", s.sub)
	require.Equal(t, reg, s.registry)
	require.Equal(t, map[string]string{"X-Api-Key": "not-a-real-key"}, s.values)
	require.Nil(t, installer.got, "the service ran the install")
	require.NotContains(t, raw, "not-a-real-key")

	var out struct {
		RegistryID       string `json:"registry_id"`
		UserHeadersSaved bool   `json:"user_headers_saved"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &out))
	require.Equal(t, reg.String(), out.RegistryID)
	require.True(t, out.UserHeadersSaved)
}

// A bad value stops the install before anything is recorded, and the error
// names the header, never the value.
func TestInstall_WithABadUserHeaderValueInstallsNothing(t *testing.T) {
	gw, reg := ids.New[ids.GatewayKind](), ids.New[ids.RegistryKind]()
	installer := &fakePrincipalInstaller{res: &appstore.InstallResult{Code: "keyed", InstanceID: "inst-1"}}
	s := &fakeUserHeaders{installErr: fmt.Errorf("%w: header %q needs a value", appregistry.ErrUserHeaderValueInvalid, "X-Api-Key")}
	status, raw := call(t, installWithValuesApp(installer, s, portalUser), http.MethodPost,
		"/v1/gateways/"+gw.String()+"/store/principal/installs",
		installBody("alice", "keyed", reg.String(), `{"X-Api-Key":" "}`))
	require.Equal(t, http.StatusUnprocessableEntity, status, raw)
	require.Nil(t, installer.got, "no install was attempted")
}

func TestInstall_UserHeaderValuesRefusals(t *testing.T) {
	gw, reg := ids.New[ids.GatewayKind](), ids.New[ids.RegistryKind]()
	service := middleware.AdminIdentity{Kind: middleware.AdminIdentityService, TenantID: "t1", Subject: "svc"}
	values := `{"X-Api-Key":"k"}`
	for name, tc := range map[string]struct {
		s      *fakeUserHeaders
		caller middleware.AdminIdentity
		body   string
		want   int
	}{
		"for someone else":           {s: &fakeUserHeaders{}, caller: portalUser, body: installBody("bob", "keyed", reg.String(), values), want: http.StatusForbidden},
		"from a service account":     {s: &fakeUserHeaders{}, caller: service, body: installBody("svc", "keyed", reg.String(), values), want: http.StatusForbidden},
		"without an instance":        {s: &fakeUserHeaders{}, caller: portalUser, body: installBody("alice", "keyed", "", values), want: http.StatusUnprocessableEntity},
		"on a plane without a vault": {s: nil, caller: portalUser, body: installBody("alice", "keyed", reg.String(), values), want: http.StatusNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			installer := &fakePrincipalInstaller{res: &appstore.InstallResult{Code: "keyed", InstanceID: "inst-1"}}
			var s appstore.PrincipalUserHeaders
			if tc.s != nil {
				s = tc.s
			}
			status, raw := call(t, installWithValuesApp(installer, s, tc.caller), http.MethodPost,
				"/v1/gateways/"+gw.String()+"/store/principal/installs", tc.body)
			require.Equal(t, tc.want, status, raw)
			require.Nil(t, installer.got, "no install was attempted")
			if tc.s != nil {
				require.Zero(t, tc.s.installs)
			}
		})
	}
}

// An install the values could not be kept for still answers with the install,
// and leaves user_headers_saved out.
func TestInstall_UserHeaderValuesNotSavedStillAnswersTheInstall(t *testing.T) {
	gw, reg := ids.New[ids.GatewayKind](), ids.New[ids.RegistryKind]()
	s := &fakeUserHeaders{installRes: &appstore.InstallResult{Code: "keyed", InstanceID: "inst-1", RegistryID: reg, RequiresConfig: true}}
	status, raw := call(t, installWithValuesApp(&fakePrincipalInstaller{}, s, portalUser), http.MethodPost,
		"/v1/gateways/"+gw.String()+"/store/principal/installs",
		installBody("alice", "keyed", reg.String(), `{"X-Api-Key":"k"}`))
	require.Equal(t, http.StatusOK, status, raw)
	require.Contains(t, raw, `"instance_id":"inst-1"`)
	require.Contains(t, raw, `"requires_config":true`)
	require.Contains(t, raw, `"registry_id":"`+reg.String()+`"`)
	require.NotContains(t, raw, "user_headers_saved")
}

// An install without values is unchanged, and still answers with the
// instance it is bound to.
func TestInstall_WithoutValuesNamesTheInstance(t *testing.T) {
	gw, reg := ids.New[ids.GatewayKind](), ids.New[ids.RegistryKind]()
	installer := &fakePrincipalInstaller{res: &appstore.InstallResult{Code: "keyed", InstanceID: "inst-1", RegistryID: reg}}
	s := &fakeUserHeaders{}
	status, raw := call(t, installWithValuesApp(installer, s, portalUser), http.MethodPost,
		"/v1/gateways/"+gw.String()+"/store/principal/installs", installBody("alice", "keyed", "", ""))
	require.Equal(t, http.StatusOK, status, raw)
	require.Zero(t, s.installs+s.calls)
	require.Contains(t, raw, `"registry_id":"`+reg.String()+`"`)
}
