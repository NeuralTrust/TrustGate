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

package oauthclient_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testNow = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

func TestNewClient_IssuesIDSecretAndKindRedirects(t *testing.T) {
	gw := ids.New[ids.GatewayKind]()
	c, secret, err := oauthclient.NewClient(gw, "  Copilot – Contoso ", oauthclient.KindM365Copilot, "admin@contoso.com", testNow)
	require.NoError(t, err)

	assert.True(t, oauthclient.IsClientID(c.ClientID))
	assert.True(t, strings.HasPrefix(secret, oauthclient.SecretPrefix))
	assert.Equal(t, "Copilot – Contoso", c.Name)
	assert.Equal(t, gw, c.GatewayID)
	assert.Equal(t, []string{
		"https://teams.microsoft.com/api/platform/v1.0/oAuthRedirect",
		"https://teams.microsoft.com/api/platform/v1.0/oAuthConsentRedirect",
	}, c.RedirectURIs)
	assert.Equal(t, testNow, c.CreatedAt)
	assert.Equal(t, testNow, c.SecretRotatedAt)
	assert.NotContains(t, c.SecretHash, secret, "only the digest is kept")
	assert.True(t, c.VerifySecret(secret))
}

func TestNewClient_FreshValuesEachTime(t *testing.T) {
	gw := ids.New[ids.GatewayKind]()
	a, secretA, err := oauthclient.NewClient(gw, "a", oauthclient.KindM365Copilot, "", testNow)
	require.NoError(t, err)
	b, secretB, err := oauthclient.NewClient(gw, "b", oauthclient.KindM365Copilot, "", testNow)
	require.NoError(t, err)
	assert.NotEqual(t, a.ClientID, b.ClientID)
	assert.NotEqual(t, secretA, secretB)
	assert.False(t, a.VerifySecret(secretB))
}

func TestNewClient_Rejects(t *testing.T) {
	gw := ids.New[ids.GatewayKind]()
	cases := map[string]struct {
		gateway ids.GatewayID
		name    string
		kind    oauthclient.Kind
	}{
		"no gateway":        {ids.GatewayID{}, "x", oauthclient.KindM365Copilot},
		"blank name":        {gw, "   ", oauthclient.KindM365Copilot},
		"long name":         {gw, strings.Repeat("a", oauthclient.MaxNameRunes+1), oauthclient.KindM365Copilot},
		"control character": {gw, "bad\nname", oauthclient.KindM365Copilot},
		"unknown kind":      {gw, "x", oauthclient.Kind("custom")},
		"empty kind":        {gw, "x", ""},
	}
	for label, tc := range cases {
		t.Run(label, func(t *testing.T) {
			_, _, err := oauthclient.NewClient(tc.gateway, tc.name, tc.kind, "", testNow)
			require.Error(t, err)
			assert.True(t, errors.Is(err, commonerrors.ErrValidation))
		})
	}
}

func TestRotateSecret_OldSecretStopsMatching(t *testing.T) {
	c, old, err := oauthclient.NewClient(ids.New[ids.GatewayKind](), "x", oauthclient.KindM365Copilot, "", testNow)
	require.NoError(t, err)
	later := testNow.Add(time.Hour)
	fresh, err := c.RotateSecret(later)
	require.NoError(t, err)
	assert.NotEqual(t, old, fresh)
	assert.False(t, c.VerifySecret(old))
	assert.True(t, c.VerifySecret(fresh))
	assert.Equal(t, later, c.SecretRotatedAt)
	assert.Equal(t, testNow, c.CreatedAt)
}

func TestVerifySecret_EmptyNeverMatches(t *testing.T) {
	c, _, err := oauthclient.NewClient(ids.New[ids.GatewayKind](), "x", oauthclient.KindM365Copilot, "", testNow)
	require.NoError(t, err)
	assert.False(t, c.VerifySecret(""))
	c.SecretHash = ""
	assert.False(t, c.VerifySecret(""))
	var none *oauthclient.Client
	assert.False(t, none.VerifySecret("tgcs_x"))
}

func TestAllowsRedirect_ExactMatchOnly(t *testing.T) {
	c, _, err := oauthclient.NewClient(ids.New[ids.GatewayKind](), "x", oauthclient.KindM365Copilot, "", testNow)
	require.NoError(t, err)
	assert.True(t, c.AllowsRedirect("https://teams.microsoft.com/api/platform/v1.0/oAuthRedirect"))
	assert.False(t, c.AllowsRedirect("https://teams.microsoft.com/api/platform/v1.0/oauthredirect"))
	assert.False(t, c.AllowsRedirect("https://teams.microsoft.com/api/platform/v1.0/oAuthRedirect/"))
	assert.False(t, c.AllowsRedirect("https://evil.example/cb"))
}

func TestIsClientID(t *testing.T) {
	assert.True(t, oauthclient.IsClientID("agwc-0123"))
	assert.False(t, oauthclient.IsClientID("agw-0123"))
	assert.False(t, oauthclient.IsClientID("https://client.example/metadata.json"))
	assert.False(t, oauthclient.IsClientID(""))
}
