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
	"errors"
	"fmt"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/api/handler/http/httpio"
	storerequest "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/store/request"
	storeresponse "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/store/response"
	appregistry "github.com/NeuralTrust/TrustGate/pkg/app/registry"
	appstore "github.com/NeuralTrust/TrustGate/pkg/app/store"
	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/gofiber/fiber/v2"
)

// WithPrincipalUserHeaders serves a user's own per-user header values.
func WithPrincipalUserHeaders(s appstore.PrincipalUserHeaders) PrincipalHandlerOption {
	return func(h *PrincipalHandler) { h.userHeaders = s }
}

// UserHeaders godoc
// @Summary      List your per-user header values
// @Description  Lists the Store servers the signed-in user installed whose upstream needs a value of their own (an API key, an account id) in a header, with each header's state. A non-secret value is returned to its owner; a secret value never is. Acts on the signed-in user only: a service credential or a platform token answers 403, and no request field names another user.
// @Tags         store
// @Produce      json
// @Security     BearerAuth
// @Param        gateway_id  path      string  true  "Gateway id"  format(uuid)
// @Success      200         {object}  storeresponse.UserHeaderServers
// @Failure      401         {object}  httpio.ErrorBody
// @Failure      403         {object}  httpio.ErrorBody  "Not a signed-in tenant user"
// @Failure      404         {object}  httpio.ErrorBody
// @Router       /v1/gateways/{gateway_id}/store/principal/user-headers [get]
func (h *PrincipalHandler) UserHeaders(c *fiber.Ctx) error {
	if h.userHeaders == nil {
		return httpio.WriteError(c, fmt.Errorf("store user headers: %w", commonerrors.ErrNotFound))
	}
	gatewayID, owner, err := selfScope(c)
	if err != nil {
		return httpio.WriteError(c, err)
	}
	servers, err := h.userHeaders.List(c.UserContext(), gatewayID, owner)
	if err != nil {
		return httpio.WriteError(c, err)
	}
	out := storeresponse.UserHeaderServers{Servers: make([]storeresponse.UserHeaderServer, 0, len(servers))}
	for _, s := range servers {
		out.Servers = append(out.Servers, storeresponse.UserHeaderServer{
			RegistryID: s.RegistryID.String(),
			Registry:   s.Registry,
			Code:       s.Code,
			Fields:     userHeaderFieldsResponse(s.Fields),
			Missing:    s.Missing,
		})
	}
	return httpio.WriteOK(c, out)
}

// SaveUserHeaders godoc
// @Summary      Enter your per-user header values for a server
// @Description  Stores the signed-in user's own values for the per-user headers of one installed server (the instance's registry_id). A header sent empty or left out keeps the stored value; a required header with neither is refused, and so is a name the server does not declare. Every value is checked before any is written. Values are never echoed, and the error names the header only. Acts on the signed-in user only.
// @Tags         store
// @Accept       json
// @Security     BearerAuth
// @Param        gateway_id   path  string                       true  "Gateway id"              format(uuid)
// @Param        registry_id  path  string                       true  "Instance (registry) id"  format(uuid)
// @Param        body         body  storerequest.SetUserHeaders  true  "Values by header name"
// @Success      204
// @Failure      400  {object}  httpio.ErrorBody
// @Failure      401  {object}  httpio.ErrorBody
// @Failure      403  {object}  httpio.ErrorBody  "Not a signed-in tenant user"
// @Failure      404  {object}  httpio.ErrorBody  "No installed server with per-user headers by that id"
// @Failure      422  {object}  httpio.ErrorBody
// @Router       /v1/gateways/{gateway_id}/store/principal/user-headers/{registry_id} [put]
func (h *PrincipalHandler) SaveUserHeaders(c *fiber.Ctx) error {
	if h.userHeaders == nil {
		return httpio.WriteError(c, fmt.Errorf("store user headers: %w", commonerrors.ErrNotFound))
	}
	gatewayID, owner, registryID, err := userHeaderScope(c)
	if err != nil {
		return httpio.WriteError(c, err)
	}
	var req storerequest.SetUserHeaders
	if err := c.BodyParser(&req); err != nil {
		return httpio.WriteError(c, fmt.Errorf("invalid request body: %w", commonerrors.ErrValidation))
	}
	if err := h.userHeaders.Save(c.UserContext(), gatewayID, owner, registryID, req.Values); err != nil {
		return httpio.WriteError(c, userHeaderError(err))
	}
	return httpio.WriteNoContent(c)
}

// RemoveUserHeaders godoc
// @Summary      Remove your per-user header values for a server
// @Description  Deletes the signed-in user's own value for one per-user header of a server (the instance's registry_id), or all of their values for it when header is omitted. No live install is needed, so a user who uninstalled the server, or whose server was disabled, can still erase their value. The next call that needs a required value is refused with a link to enter it again. A value that was never stored answers 204; a blank header answers 422. Acts on the signed-in user only.
// @Tags         store
// @Security     BearerAuth
// @Param        gateway_id   path   string  true   "Gateway id"              format(uuid)
// @Param        registry_id  path   string  true   "Instance (registry) id"  format(uuid)
// @Param        header       query  string  false  "One header to remove; omit for all"
// @Success      204
// @Failure      400  {object}  httpio.ErrorBody
// @Failure      401  {object}  httpio.ErrorBody
// @Failure      403  {object}  httpio.ErrorBody  "Not a signed-in tenant user"
// @Failure      404  {object}  httpio.ErrorBody  "No server with per-user headers by that id on this gateway"
// @Failure      422  {object}  httpio.ErrorBody
// @Router       /v1/gateways/{gateway_id}/store/principal/user-headers/{registry_id} [delete]
func (h *PrincipalHandler) RemoveUserHeaders(c *fiber.Ctx) error {
	if h.userHeaders == nil {
		return httpio.WriteError(c, fmt.Errorf("store user headers: %w", commonerrors.ErrNotFound))
	}
	gatewayID, owner, registryID, err := userHeaderScope(c)
	if err != nil {
		return httpio.WriteError(c, err)
	}
	header := strings.TrimSpace(c.Query("header"))
	// A header parameter sent blank is a client mistake, not "remove all".
	if header == "" && c.Context().QueryArgs().Has("header") {
		return httpio.WriteError(c, fmt.Errorf("header must name a header; omit it to remove all: %w", commonerrors.ErrValidation))
	}
	if err := h.userHeaders.Remove(c.UserContext(), gatewayID, owner, registryID, header); err != nil {
		return httpio.WriteError(c, userHeaderError(err))
	}
	return httpio.WriteNoContent(c)
}

// userHeaderScope is the signed-in caller and the instance a self-service
// header route acts on.
func userHeaderScope(c *fiber.Ctx) (ids.GatewayID, string, ids.RegistryID, error) {
	gatewayID, owner, err := selfScope(c)
	if err != nil {
		return gatewayID, "", ids.RegistryID{}, err
	}
	registryID, err := ids.Parse[ids.RegistryKind](strings.TrimSpace(c.Params("registry_id")))
	if err != nil {
		return gatewayID, "", ids.RegistryID{}, fmt.Errorf("invalid registry_id: %w", commonerrors.ErrValidation)
	}
	return gatewayID, owner, registryID, nil
}

// userHeaderError maps a refused value to 422. Its text names the header and
// the rule, never the value, so it is safe to return as it is.
func userHeaderError(err error) error {
	if errors.Is(err, appregistry.ErrUserHeaderValueInvalid) {
		return fmt.Errorf("%w: %w", err, commonerrors.ErrValidation)
	}
	return err
}

func userHeaderFieldsResponse(fields []appregistry.UserHeaderField) []storeresponse.UserHeaderField {
	if len(fields) == 0 {
		return nil
	}
	out := make([]storeresponse.UserHeaderField, 0, len(fields))
	for _, f := range fields {
		row := storeresponse.UserHeaderField{
			Name:        f.Name,
			Description: f.Description,
			Required:    f.Required,
			Secret:      f.Secret,
			Set:         f.Set,
			Rejected:    f.Rejected,
		}
		if !f.Secret {
			row.Value = f.Value
		}
		if !f.UpdatedAt.IsZero() {
			at := f.UpdatedAt
			row.UpdatedAt = &at
		}
		out = append(out, row)
	}
	return out
}
