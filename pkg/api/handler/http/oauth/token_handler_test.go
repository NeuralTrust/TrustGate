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

package oauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	appoauth "github.com/NeuralTrust/TrustGate/pkg/app/oauth"
	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	copilotClient = "agwc-0123456789abcdef0123456789abcdef"
	copilotSecret = "tgcs_s3cr3t-Value_x"
)

// recordingProxy answers Exchange with err, or a token, and keeps the request.
type recordingProxy struct {
	stubAuthProxy
	got   *appoauth.TokenRequest
	err   error
	calls int
}

func (p *recordingProxy) Exchange(_ context.Context, _ string, req appoauth.TokenRequest) (map[string]any, error) {
	p.calls++
	p.got = &req
	if p.err != nil {
		return nil, p.err
	}
	return map[string]any{"access_token": "at", "token_type": "Bearer"}, nil
}

func postToken(t *testing.T, proxy appoauth.AuthProxy, form url.Values, authorization string) *http.Response {
	t.Helper()
	app := fiber.New()
	app.Post(TokenPath, NewTokenHandler(proxy, nil).Handle)
	req := httptest.NewRequest(http.MethodPost, TokenPath, strings.NewReader(form.Encode()))
	req.Header.Set(fiber.HeaderContentType, fiber.MIMEApplicationForm)
	if authorization != "" {
		req.Header.Set(fiber.HeaderAuthorization, authorization)
	}
	res, err := app.Test(req)
	require.NoError(t, err)
	return res
}

func basic(id, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(id)+":"+url.QueryEscape(secret)))
}

func codeForm() url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {"the-code"}, "redirect_uri": {"https://teams.microsoft.com/api/platform/v1.0/oAuthRedirect"}, "code_verifier": {"the-verifier"}}
}

func TestTokenHandler_ClientSecretBasic(t *testing.T) {
	proxy := &recordingProxy{}
	res := postToken(t, proxy, codeForm(), basic(copilotClient, copilotSecret))
	require.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, "no-store", res.Header.Get(fiber.HeaderCacheControl))
	require.NotNil(t, proxy.got)
	assert.Equal(t, copilotClient, proxy.got.ClientID)
	assert.Equal(t, copilotSecret, proxy.got.ClientSecret)
}

func TestTokenHandler_ClientSecretBasicIsFormDecoded(t *testing.T) {
	proxy := &recordingProxy{}
	const secret = "tgcs_a+b:c%d"
	res := postToken(t, proxy, codeForm(), basic(copilotClient, secret))
	require.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, secret, proxy.got.ClientSecret, "RFC 6749 §2.3.1: the secret is form-urlencoded before base64")
}

func TestTokenHandler_ClientSecretPost(t *testing.T) {
	proxy := &recordingProxy{}
	form := codeForm()
	form.Set("client_id", copilotClient)
	form.Set("client_secret", copilotSecret)
	res := postToken(t, proxy, form, "")
	require.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, copilotClient, proxy.got.ClientID)
	assert.Equal(t, copilotSecret, proxy.got.ClientSecret)
}

func TestTokenHandler_RefusesTwoAuthenticationMethods(t *testing.T) {
	proxy := &recordingProxy{}
	form := codeForm()
	form.Set("client_secret", copilotSecret)
	res := postToken(t, proxy, form, basic(copilotClient, copilotSecret))
	assert.Equal(t, http.StatusBadRequest, res.StatusCode)
	assert.Zero(t, proxy.calls, "nothing is exchanged")
}

func TestTokenHandler_RefusesAClientIDOtherThanTheAuthenticatedOne(t *testing.T) {
	proxy := &recordingProxy{}
	form := codeForm()
	form.Set("client_id", "agw-other")
	res := postToken(t, proxy, form, basic(copilotClient, copilotSecret))
	assert.Equal(t, http.StatusUnauthorized, res.StatusCode)
	assert.Contains(t, res.Header.Get(fiber.HeaderWWWAuthenticate), "Basic")
	assert.Zero(t, proxy.calls)
}

func TestTokenHandler_BasicForAPublicClientIsIgnoredAsBefore(t *testing.T) {
	proxy := &recordingProxy{}
	form := codeForm()
	form.Set("client_id", "agw-public")
	res := postToken(t, proxy, form, basic("agw-public", ""))
	require.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, "agw-public", proxy.got.ClientID)
	assert.Empty(t, proxy.got.ClientSecret)
}

func TestTokenHandler_InvalidClientAnswersWithTheSchemeUsed(t *testing.T) {
	proxy := &recordingProxy{err: &appoauth.OAuthError{Code: "invalid_client", Description: "client authentication failed"}}
	res := postToken(t, proxy, codeForm(), basic(copilotClient, "tgcs_wrong"))
	assert.Equal(t, http.StatusUnauthorized, res.StatusCode)
	assert.Contains(t, res.Header.Get(fiber.HeaderWWWAuthenticate), "Basic")

	form := codeForm()
	form.Set("client_id", copilotClient)
	form.Set("client_secret", "tgcs_wrong")
	res = postToken(t, proxy, form, "")
	assert.Equal(t, http.StatusUnauthorized, res.StatusCode)
	assert.Empty(t, res.Header.Get(fiber.HeaderWWWAuthenticate), "client_secret_post gets no Basic challenge")
}

// The refusal is logged so a client that cannot finish a sign-in can be
// diagnosed, and the log never carries a credential.
func TestTokenHandler_LogsRefusalsWithoutSecrets(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	proxy := &recordingProxy{err: &appoauth.OAuthError{Code: "invalid_grant", Description: "PKCE verification failed"}}
	form := codeForm()
	form.Set("refresh_token", "gwrt_the-refresh-token")
	res := postToken(t, proxy, form, basic(copilotClient, copilotSecret))
	_, _ = io.Copy(io.Discard, res.Body)
	require.Equal(t, http.StatusBadRequest, res.StatusCode)

	logged := buf.String()
	assert.Contains(t, logged, "oauth: token request refused")
	assert.Contains(t, logged, copilotClient)
	assert.Contains(t, logged, "client_secret_basic")
	assert.Contains(t, logged, "PKCE verification failed")
	for _, secret := range []string{copilotSecret, "the-code", "the-verifier", "gwrt_the-refresh-token", base64.StdEncoding.EncodeToString([]byte(copilotClient + ":" + copilotSecret))} {
		assert.NotContains(t, logged, secret)
	}
}

func TestBasicCredentials(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		header     string
		id, secret string
		ok         bool
	}{
		"plain":           {basic("agwc-1", "s"), "agwc-1", "s", true},
		"scheme any case": {"basic " + base64.StdEncoding.EncodeToString([]byte("agwc-1:s")), "agwc-1", "s", true},
		"colon in secret": {basic("agwc-1", "a:b"), "agwc-1", "a:b", true},
		"empty secret":    {basic("agwc-1", ""), "agwc-1", "", true},
		"bearer":          {"Bearer abc", "", "", false},
		"not base64":      {"Basic !!!", "", "", false},
		"no colon":        {"Basic " + base64.StdEncoding.EncodeToString([]byte("agwc-1")), "", "", false},
		"bad escape":      {"Basic " + base64.StdEncoding.EncodeToString([]byte("agwc-1:%zz")), "", "", false},
		"no header":       {"", "", "", false},
		"scheme only":     {"Basic", "", "", false},
	} {
		id, secret, ok := basicCredentials(tc.header)
		assert.Equal(t, tc.ok, ok, name)
		assert.Equal(t, tc.id, id, name)
		assert.Equal(t, tc.secret, secret, name)
	}
}
