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
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/url"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/api/handler/http/httpio"
	"github.com/NeuralTrust/TrustGate/pkg/api/resolver"
	appgateway "github.com/NeuralTrust/TrustGate/pkg/app/gateway"
	appoauth "github.com/NeuralTrust/TrustGate/pkg/app/oauth"
	oauthclientdomain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
	"github.com/gofiber/fiber/v2"
)

const TokenPath = "/oauth/token" // #nosec G101 -- route path, not a credential

type TokenHandler struct {
	proxy    appoauth.AuthProxy
	gateways resolver.GatewayResolver
}

func NewTokenHandler(proxy appoauth.AuthProxy, gateways resolver.GatewayResolver) *TokenHandler {
	return &TokenHandler{proxy: proxy, gateways: gateways}
}

func (h *TokenHandler) Handle(c *fiber.Ctx) error {
	req := appoauth.TokenRequest{
		GrantType:    c.FormValue("grant_type"),
		Code:         c.FormValue("code"),
		RedirectURI:  c.FormValue("redirect_uri"),
		ClientID:     c.FormValue("client_id"),
		CodeVerifier: c.FormValue("code_verifier"),
		RefreshToken: c.FormValue("refresh_token"),
		Resource:     c.FormValue("resource"),
		ClientSecret: c.FormValue("client_secret"),
	}
	ctx := resolver.WithResolvedGateway(c, h.gateways)
	method, err := clientAuthentication(c, &req)
	if err == nil {
		var token map[string]any
		if token, err = h.proxy.Exchange(ctx, c.BaseURL(), req); err == nil {
			c.Set(fiber.HeaderCacheControl, "no-store")
			c.Set(fiber.HeaderPragma, "no-cache")
			return httpio.WriteOK(c, token)
		}
	}
	logTokenRefusal(ctx, req, method, err)
	if method == appoauth.ClientAuthBasic && isInvalidClient(err) {
		// RFC 6749 §5.2: a client that authenticated with the Authorization
		// header is answered with the scheme it used.
		c.Set(fiber.HeaderWWWAuthenticate, `Basic realm="oauth", charset="UTF-8"`)
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	return writeOAuthError(c, err)
}

// clientAuthentication reads how a confidential client (agwc-...)
// authenticates: HTTP Basic (client_secret_basic) or client_secret in the form
// (client_secret_post). It fills req.ClientID and req.ClientSecret from Basic
// and names the method used, empty when the request carried no secret. A Basic
// header naming any other client is ignored, as it always was: public clients
// have no secret to present. A client may use one method only (RFC 6749
// §2.3), and the client_id in the form, if any, must be the one it
// authenticated as.
func clientAuthentication(c *fiber.Ctx, req *appoauth.TokenRequest) (string, error) {
	id, secret, ok := basicCredentials(c.Get(fiber.HeaderAuthorization))
	if ok && oauthclientdomain.IsClientID(id) {
		if req.ClientSecret != "" {
			return appoauth.ClientAuthBasic, &appoauth.OAuthError{Code: "invalid_request", Description: "use one client authentication method: client_secret_basic or client_secret_post, not both"}
		}
		if req.ClientID != "" && req.ClientID != id {
			return appoauth.ClientAuthBasic, &appoauth.OAuthError{Code: "invalid_client", Description: "client_id does not match the authenticated client"}
		}
		req.ClientID, req.ClientSecret = id, secret
		return appoauth.ClientAuthBasic, nil
	}
	if req.ClientSecret != "" {
		return appoauth.ClientAuthPost, nil
	}
	return "", nil
}

// basicCredentials decodes an HTTP Basic Authorization header the way RFC 6749
// §2.3.1 sends client credentials: base64 of the form-urlencoded client id and
// secret joined by a colon.
func basicCredentials(header string) (id, secret string, ok bool) {
	scheme, value, found := strings.Cut(strings.TrimSpace(header), " ")
	if !found || !strings.EqualFold(scheme, "Basic") {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return "", "", false
	}
	rawID, rawSecret, found := strings.Cut(string(raw), ":")
	if !found {
		return "", "", false
	}
	if id, err = url.QueryUnescape(rawID); err != nil {
		return "", "", false
	}
	if secret, err = url.QueryUnescape(rawSecret); err != nil {
		return "", "", false
	}
	return id, secret, true
}

func isInvalidClient(err error) bool {
	var oe *appoauth.OAuthError
	return errors.As(err, &oe) && oe.Code == "invalid_client"
}

// logTokenRefusal records why a token request was refused, so a client that
// cannot finish a sign-in (a Copilot connector that reports only "Connection
// didn't complete") can be diagnosed from the gateway's logs. It names the
// grant, the client, how it authenticated and the error, and never the
// secret, the Authorization header, the code, the verifier or a token.
func logTokenRefusal(ctx context.Context, req appoauth.TokenRequest, method string, err error) {
	attrs := []any{
		slog.String("grant_type", req.GrantType),
		slog.String("client_id", req.ClientID),
		slog.String("client_auth", method),
		slog.Bool("resource", req.Resource != ""),
	}
	if gw, ok := appgateway.FromContext(ctx); ok {
		attrs = append(attrs, slog.String("gateway_id", gw.ID.String()))
	}
	var oe *appoauth.OAuthError
	if errors.As(err, &oe) {
		attrs = append(attrs, slog.String("error", oe.Code), slog.String("error_description", oe.Description))
		level := slog.LevelWarn
		if oe.Code == "invalid_grant" {
			// Expired and rotated refresh tokens land here in normal use.
			level = slog.LevelInfo
		}
		slog.Default().Log(ctx, level, "oauth: token request refused", attrs...)
		return
	}
	attrs = append(attrs, slog.String("error", err.Error()))
	slog.Default().Error("oauth: token request failed", attrs...)
}

func writeOAuthError(c *fiber.Ctx, err error) error {
	var oe *appoauth.OAuthError
	if errors.As(err, &oe) {
		status := fiber.StatusBadRequest
		if oe.Code == "invalid_client" {
			status = fiber.StatusUnauthorized
		}
		return c.Status(status).JSON(oe)
	}
	if errors.Is(err, appoauth.ErrNoAuthorizationServer) || errors.Is(err, appoauth.ErrAmbiguousAuthorizationServer) {
		return c.Status(fiber.StatusNotFound).JSON(appoauth.OAuthError{Code: "invalid_request", Description: err.Error()})
	}
	return httpio.WriteError(c, err)
}
