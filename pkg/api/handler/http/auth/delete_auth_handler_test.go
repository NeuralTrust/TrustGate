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

package auth_test

import (
	"net/http"
	"testing"

	authhttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/auth"
	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	appauthmocks "github.com/NeuralTrust/TrustGate/pkg/app/auth/mocks"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func deleteAuthApp(t *testing.T, identity middleware.AdminIdentity) (*fiber.App, *appauthmocks.Deleter, *appauthmocks.Finder) {
	t.Helper()
	deleter := appauthmocks.NewDeleter(t)
	finder := appauthmocks.NewFinder(t)
	app := fiber.New()
	app.Delete("/gateways/:gateway_id/auths/:id", func(c *fiber.Ctx) error {
		middleware.StoreAdminIdentity(c, identity)
		return c.Next()
	}, authhttp.NewDeleteAuthHandler(deleter, finder).Handle)
	return app, deleter, finder
}

// Two owners on one gateway: a user token deletes its own personal key and
// application keys, never another owner's personal key.
func TestDeleteAuth_UserTokenCannotDeleteAnotherOwnersKey(t *testing.T) {
	gwID := ids.New[ids.GatewayKind]()
	alice := middleware.AdminIdentity{Kind: middleware.AdminIdentityHuman, TenantID: "t1", Subject: "alice", UserScoped: true}
	for name, tc := range map[string]struct {
		owner string
		want  int
	}{
		"another owner's key": {owner: "bob", want: http.StatusForbidden},
		"own key":             {owner: "alice", want: http.StatusNoContent},
		"application key":     {owner: "", want: http.StatusNoContent},
	} {
		t.Run(name, func(t *testing.T) {
			key := testAPIKeyAuth(t, gwID, "key", tc.owner)
			app, deleter, finder := deleteAuthApp(t, alice)
			finder.EXPECT().FindByID(mock.Anything, gwID, key.ID).Return(key, nil).Once()
			if tc.want == http.StatusNoContent {
				deleter.EXPECT().Delete(mock.Anything, gwID, key.ID).Return(nil).Once()
			}
			status, _ := doJSON(t, app, http.MethodDelete, "/gateways/"+gwID.String()+"/auths/"+key.ID.String(), "")
			require.Equal(t, tc.want, status)
		})
	}
}

// The console deletes any key on the gateway, a personal one included.
func TestDeleteAuth_ConsoleDeletesAPersonalKey(t *testing.T) {
	gwID := ids.New[ids.GatewayKind]()
	key := testAPIKeyAuth(t, gwID, "key", "bob")
	app, deleter, _ := deleteAuthApp(t, middleware.AdminIdentity{Kind: middleware.AdminIdentityHuman, TenantID: "t1", Subject: "admin"})
	deleter.EXPECT().Delete(mock.Anything, gwID, key.ID).Return(nil).Once()
	status, _ := doJSON(t, app, http.MethodDelete, "/gateways/"+gwID.String()+"/auths/"+key.ID.String(), "")
	require.Equal(t, http.StatusNoContent, status)
}

// A tenant service token deletes another owner's personal key; the route's
// gateways:write guard already ran.
func TestDeleteAuth_TenantServiceTokenDeletesAPersonalKey(t *testing.T) {
	gwID := ids.New[ids.GatewayKind]()
	key := testAPIKeyAuth(t, gwID, "key", "bob")
	svc := middleware.AdminIdentity{
		Kind: middleware.AdminIdentityHuman, TenantID: "t1", Subject: "svc:app",
		Scopes: []string{"gateways:write"}, UserScoped: true, ServiceToken: true,
	}
	app, deleter, _ := deleteAuthApp(t, svc)
	deleter.EXPECT().Delete(mock.Anything, gwID, key.ID).Return(nil).Once()
	status, _ := doJSON(t, app, http.MethodDelete, "/gateways/"+gwID.String()+"/auths/"+key.ID.String(), "")
	require.Equal(t, http.StatusNoContent, status)
}
