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

// Package oauthclient serves the confidential OAuth clients an admin registers
// for a gateway, such as the one Microsoft 365 Copilot signs people in with.
package oauthclient

import (
	"fmt"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/api/handler/http/httpio"
	"github.com/NeuralTrust/TrustGate/pkg/api/handler/http/oauthclient/request"
	"github.com/NeuralTrust/TrustGate/pkg/api/handler/http/oauthclient/response"
	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	appoauthclient "github.com/NeuralTrust/TrustGate/pkg/app/oauthclient"
	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
	"github.com/gofiber/fiber/v2"
)

// Handler lists, registers, rotates and revokes a gateway's OAuth clients.
type Handler struct {
	clients appoauthclient.Service
}

// NewHandler returns the handler over the clients service.
func NewHandler(clients appoauthclient.Service) *Handler {
	return &Handler{clients: clients}
}

// List godoc
// @Summary      List the gateway's OAuth clients
// @Description  Returns the confidential OAuth clients an admin registered for the gateway: their id, name, kind, redirect URIs, who registered them and when the secret last changed. A secret is never returned here.
// @Tags         oauth-clients
// @Produce      json
// @Security     BearerAuth
// @Param        gateway_id  path      string  true  "Gateway id"  format(uuid)
// @Success      200         {object}  response.OAuthClientList
// @Failure      400         {object}  httpio.ErrorBody
// @Failure      401         {object}  httpio.ErrorBody
// @Failure      403         {object}  httpio.ErrorBody
// @Failure      404         {object}  httpio.ErrorBody  "No such gateway"
// @Router       /v1/gateways/{gateway_id}/oauth-clients [get]
func (h *Handler) List(c *fiber.Ctx) error {
	gatewayID, err := httpio.ParseGatewayID(c)
	if err != nil {
		return httpio.WriteError(c, err)
	}
	clients, err := h.clients.List(c.UserContext(), gatewayID)
	if err != nil {
		return httpio.WriteError(c, err)
	}
	return httpio.WriteOK(c, response.FromClients(clients))
}

// Create godoc
// @Summary      Register an OAuth client
// @Description  Registers a confidential OAuth client for the gateway and returns its client_secret once: it is stored only as a digest and can never be read again. kind m365_copilot is Microsoft 365 Copilot signing people in to the MCP Store through a Teams Developer Portal OAuth client registration; it fixes the redirect URIs to Teams' OAuth redirects. The client authenticates to /oauth/token with client_secret_basic or client_secret_post, and PKCE stays required. A gateway holds at most 20 clients. A tenant service token with the gateways:write scope is accepted.
// @Tags         oauth-clients
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        gateway_id  path      string                            true  "Gateway id"  format(uuid)
// @Param        body        body      request.CreateOAuthClientRequest  true  "The client"
// @Success      201         {object}  response.IssuedOAuthClient
// @Failure      400         {object}  httpio.ErrorBody
// @Failure      401         {object}  httpio.ErrorBody
// @Failure      403         {object}  httpio.ErrorBody  "A person user token, a gateway service credential, or no access to the gateway"
// @Failure      404         {object}  httpio.ErrorBody  "No such gateway"
// @Failure      422         {object}  httpio.ErrorBody  "No name, an unknown kind, or the gateway already holds 20 clients (validation_failed)"
// @Router       /v1/gateways/{gateway_id}/oauth-clients [post]
func (h *Handler) Create(c *fiber.Ctx) error {
	gatewayID, err := httpio.ParseGatewayID(c)
	if err != nil {
		return httpio.WriteError(c, err)
	}
	var req request.CreateOAuthClientRequest
	if err := c.BodyParser(&req); err != nil {
		return httpio.WriteError(c, fmt.Errorf("invalid request body: %w", commonerrors.ErrValidation))
	}
	issued, err := h.clients.Create(c.UserContext(), appoauthclient.CreateRequest{
		GatewayID: gatewayID,
		Name:      req.Name,
		Kind:      domain.Kind(req.Kind),
		CreatedBy: caller(c),
	})
	if err != nil {
		return httpio.WriteError(c, err)
	}
	noStore(c)
	return httpio.WriteCreated(c, response.FromIssued(issued.Client, issued.Secret))
}

// RotateSecret godoc
// @Summary      Rotate an OAuth client's secret
// @Description  Issues a new client_secret and returns it once. The previous secret stops working as soon as the change reaches the data planes, so the product holding it (the Teams Developer Portal registration) must be updated with the new one. Sessions already signed in keep their access token until it expires, and refresh with the new secret. A tenant service token with the gateways:write scope is accepted.
// @Tags         oauth-clients
// @Produce      json
// @Security     BearerAuth
// @Param        gateway_id  path      string  true  "Gateway id"  format(uuid)
// @Param        client_id   path      string  true  "Client id"
// @Success      200         {object}  response.IssuedOAuthClient
// @Failure      400         {object}  httpio.ErrorBody
// @Failure      401         {object}  httpio.ErrorBody
// @Failure      403         {object}  httpio.ErrorBody  "A person user token, a gateway service credential, or no access to the gateway"
// @Failure      404         {object}  httpio.ErrorBody  "No such gateway or client"
// @Router       /v1/gateways/{gateway_id}/oauth-clients/{client_id}/rotate-secret [post]
func (h *Handler) RotateSecret(c *fiber.Ctx) error {
	gatewayID, err := httpio.ParseGatewayID(c)
	if err != nil {
		return httpio.WriteError(c, err)
	}
	issued, err := h.clients.RotateSecret(c.UserContext(), gatewayID, c.Params("client_id"))
	if err != nil {
		return httpio.WriteError(c, err)
	}
	noStore(c)
	return httpio.WriteOK(c, response.FromIssued(issued.Client, issued.Secret))
}

// Delete godoc
// @Summary      Revoke an OAuth client
// @Description  Deletes the client. Once the change reaches the data planes, its sign-ins, code exchanges and refreshes are refused, so every session it holds ends when its access token expires (at most an hour). A tenant service token with the gateways:write scope is accepted.
// @Tags         oauth-clients
// @Security     BearerAuth
// @Param        gateway_id  path  string  true  "Gateway id"  format(uuid)
// @Param        client_id   path  string  true  "Client id"
// @Success      204         "Client revoked"
// @Failure      400         {object}  httpio.ErrorBody
// @Failure      401         {object}  httpio.ErrorBody
// @Failure      403         {object}  httpio.ErrorBody  "A person user token, a gateway service credential, or no access to the gateway"
// @Failure      404         {object}  httpio.ErrorBody  "No such gateway or client"
// @Router       /v1/gateways/{gateway_id}/oauth-clients/{client_id} [delete]
func (h *Handler) Delete(c *fiber.Ctx) error {
	gatewayID, err := httpio.ParseGatewayID(c)
	if err != nil {
		return httpio.WriteError(c, err)
	}
	if err := h.clients.Delete(c.UserContext(), gatewayID, c.Params("client_id")); err != nil {
		return httpio.WriteError(c, err)
	}
	return httpio.WriteNoContent(c)
}

// caller names the admin acting, for the console's list.
func caller(c *fiber.Ctx) string {
	identity := middleware.AdminIdentityFromContext(c)
	if email := strings.TrimSpace(identity.Email); email != "" {
		return email
	}
	return strings.TrimSpace(identity.Subject)
}

// noStore keeps a response carrying a secret out of every cache.
func noStore(c *fiber.Ctx) {
	c.Set(fiber.HeaderCacheControl, "no-store")
	c.Set(fiber.HeaderPragma, "no-cache")
}
