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
	"github.com/NeuralTrust/TrustGate/pkg/api/handler/http/httpio"
	storerequest "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/store/request"
	storeresponse "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/store/response"
	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	appoauth "github.com/NeuralTrust/TrustGate/pkg/app/oauth"
	appregistry "github.com/NeuralTrust/TrustGate/pkg/app/registry"
	appstore "github.com/NeuralTrust/TrustGate/pkg/app/store"
	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	"github.com/NeuralTrust/TrustGate/pkg/domain/identity"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	installationdomain "github.com/NeuralTrust/TrustGate/pkg/domain/installation"
	"github.com/gofiber/fiber/v2"
	"strings"
	"time"
)

type PrincipalHandler struct {
	preview   appstore.PrincipalPreview
	installer appstore.PrincipalInstaller
	// linker mints the connect link a user opens to sign in to a server with
	// their own account. Nil on planes without the OAuth connect service, and
	// the endpoint then reports itself unavailable.
	linker appstore.PrincipalConnectLinker
	// configurer mints the hosted form where a user enters a server's per-user
	// values. Nil on planes without the configure service.
	configurer appstore.PrincipalConfigureLinker
	// disconnector revokes an account a user linked. Nil on planes without a
	// credential store, and the endpoint then reports itself unavailable.
	disconnector appstore.PrincipalDisconnector
	// userHeaders serves a user's own per-user header values. Nil on planes
	// without a vault, and the routes then report themselves unavailable.
	userHeaders appstore.PrincipalUserHeaders
	// subjectGroups holds the groups stored for a subject; a user token's
	// groups come from here, never from the body.
	subjectGroups appoauth.DirectoryGroupsLookup
}

// PrincipalHandlerOption configures NewPrincipalHandler.
type PrincipalHandlerOption func(*PrincipalHandler)

// WithSubjectGroups reads the groups stored for a user token's subject.
func WithSubjectGroups(g appoauth.DirectoryGroupsLookup) PrincipalHandlerOption {
	return func(h *PrincipalHandler) { h.subjectGroups = g }
}

// WithPrincipalDisconnector serves the revoke of a user's own linked account.
func WithPrincipalDisconnector(d appstore.PrincipalDisconnector) PrincipalHandlerOption {
	return func(h *PrincipalHandler) { h.disconnector = d }
}

func NewPrincipalHandler(
	preview appstore.PrincipalPreview,
	installer appstore.PrincipalInstaller,
	linker appstore.PrincipalConnectLinker,
	configurer appstore.PrincipalConfigureLinker,
	opts ...PrincipalHandlerOption,
) *PrincipalHandler {
	h := &PrincipalHandler{preview: preview, installer: installer, linker: linker, configurer: configurer}
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}
	return h
}

func validateInstall(r storerequest.Install) error {
	if strings.TrimSpace(r.PrincipalSub) == "" {
		return fmt.Errorf("principal_sub is required: %w", commonerrors.ErrValidation)
	}
	if strings.TrimSpace(r.Code) == "" {
		return fmt.Errorf("code is required: %w", commonerrors.ErrValidation)
	}
	// Refuse an over-long reason here rather than truncating it: a request whose
	// justification was silently cut is worse for the approver reading it than
	// one the caller was told to shorten.
	if len([]rune(strings.TrimSpace(r.Reason))) > installationdomain.MaxReasonLength {
		return fmt.Errorf("reason must be at most %d characters: %w",
			installationdomain.MaxReasonLength, commonerrors.ErrValidation)
	}
	return nil
}

// Get godoc
// @Summary      Preview a principal's MCP Store state
// @Description  Returns what one user holds on the gateway's Store: installed and pending instances, plus per forwarded-auth source whether they linked their own account. Credential material is never returned.
// @Tags         store
// @Produce      json
// @Security     BearerAuth
// @Param        gateway_id  path      string  true  "Gateway id"  format(uuid)
// @Param        sub         query     string  true  "Principal subject (the user id the gateway sees)"
// @Success      200         {object}  storeresponse.Principal
// @Failure      401         {object}  httpio.ErrorBody
// @Failure      404         {object}  httpio.ErrorBody
// @Failure      422         {object}  httpio.ErrorBody
// @Router       /v1/gateways/{gateway_id}/store/principal [get]
func (h *PrincipalHandler) Get(c *fiber.Ctx) error {
	gatewayID, err := httpio.ParseGatewayID(c)
	if err != nil {
		return httpio.WriteError(c, err)
	}
	sub := strings.TrimSpace(c.Query("sub"))
	if sub == "" {
		return httpio.WriteError(c, fmt.Errorf("sub is required: %w", commonerrors.ErrValidation))
	}
	if err := requireSelfFor(c, sub); err != nil {
		return httpio.WriteError(c, err)
	}
	state, err := h.preview.Preview(c.UserContext(), gatewayID, sub)
	if err != nil {
		return httpio.WriteError(c, err)
	}
	out := storeresponse.Principal{
		PrincipalSub: state.PrincipalSub,
		Installs:     make([]storeresponse.PrincipalInstall, 0, len(state.Installs)),
		Connections:  make([]storeresponse.PrincipalConnection, 0, len(state.Connections)),
	}
	for _, in := range state.Installs {
		row := storeresponse.PrincipalInstall{
			InstanceID:  in.InstanceID.String(),
			Code:        in.Code,
			Name:        in.Name,
			Registry:    in.Registry,
			Status:      string(in.Status),
			InstalledBy: in.InstalledBy,
			CreatedAt:   in.CreatedAt,
			UpdatedAt:   in.UpdatedAt,
		}
		if !in.RegistryID.IsNil() {
			row.RegistryID = in.RegistryID.String()
		}
		row.NeedsConfig = in.NeedsConfig
		// Status only: this read also serves an admin previewing the user.
		row.UserHeaders = userHeaderFieldsResponse(appregistry.WithoutValues(in.UserHeaders))
		row.NeedsUserHeaders = in.NeedsUserHeaders
		out.Installs = append(out.Installs, row)
	}
	for _, conn := range state.Connections {
		row := storeresponse.PrincipalConnection{
			Provider:       conn.Provider,
			Code:           conn.Code,
			RegistryID:     conn.RegistryID.String(),
			Registry:       conn.Registry,
			Shared:         conn.Shared,
			Linked:         conn.Linked,
			AccountRef:     conn.AccountRef,
			NeedsReconnect: conn.NeedsReconnect,
		}
		if !conn.ExpiresAt.IsZero() {
			exp := conn.ExpiresAt
			row.ExpiresAt = &exp
		}
		out.Connections = append(out.Connections, row)
	}
	return httpio.WriteOK(c, out)
}

// Disconnect godoc
// @Summary      Disconnect your account from a Store server
// @Description  Revokes the account the caller linked to one Store server: the instance's registry_id, as the principal preview lists it under connections. The credential is deleted from the gateway vault, and the next call to that server asks the caller to connect again; the install stays. Acts on the signed-in user only; a service credential or a platform token answers 403. An instance that reads one account shared by everyone answers 409: an administrator disconnects it in Registry. An account that is not linked answers 204, as one just revoked does.
// @Tags         store
// @Security     BearerAuth
// @Param        gateway_id   path  string  true  "Gateway id"            format(uuid)
// @Param        registry_id  path  string  true  "Instance (registry) id"  format(uuid)
// @Success      204
// @Failure      400  {object}  httpio.ErrorBody
// @Failure      401  {object}  httpio.ErrorBody
// @Failure      403  {object}  httpio.ErrorBody  "Not a signed-in tenant user"
// @Failure      404  {object}  httpio.ErrorBody  "No such instance on the gateway, or one that needs no account"
// @Failure      409  {object}  httpio.ErrorBody  "The instance uses one shared account"
// @Failure      422  {object}  httpio.ErrorBody
// @Router       /v1/gateways/{gateway_id}/store/principal/connections/{registry_id} [delete]
func (h *PrincipalHandler) Disconnect(c *fiber.Ctx) error {
	if h.disconnector == nil {
		return httpio.WriteError(c, fmt.Errorf("store disconnect: %w", commonerrors.ErrNotFound))
	}
	gatewayID, owner, err := selfScope(c)
	if err != nil {
		return httpio.WriteError(c, err)
	}
	registryID, err := ids.Parse[ids.RegistryKind](strings.TrimSpace(c.Params("registry_id")))
	if err != nil {
		return httpio.WriteError(c, fmt.Errorf("invalid registry_id: %w", commonerrors.ErrValidation))
	}
	if err := h.disconnector.Disconnect(c.UserContext(), appstore.PrincipalDisconnectRequest{
		GatewayID:    gatewayID,
		PrincipalSub: owner,
		RegistryID:   registryID,
	}); err != nil {
		return httpio.WriteError(c, err)
	}
	return httpio.WriteNoContent(c)
}

// Install godoc
// @Summary      Install or request a Store server for a principal
// @Description  Runs the Store installer as the given user (their live access level applies): installs at once when allowed, records an approval request otherwise. Same outcome the user's own client would get. The signed-in user installing for themselves may send user_header_values (with instance_id): their own values for the headers the instance asks each user for, checked before the install is recorded and stored right after it, never echoed back. user_headers_saved is true once they are stored. It is absent when the install recorded nothing to keep them for, or the write failed after the install; the server then asks the user for them again.
// @Tags         store
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        gateway_id  path      string          true  "Gateway id"  format(uuid)
// @Param        body        body      storerequest.Install  true  "Who and what"
// @Success      200         {object}  storeresponse.Install
// @Failure      401         {object}  httpio.ErrorBody
// @Failure      403         {object}  httpio.ErrorBody  "user_header_values sent for someone other than the signed-in caller"
// @Failure      404         {object}  httpio.ErrorBody
// @Failure      409         {object}  httpio.ErrorBody  "The principal's access level is None"
// @Failure      422         {object}  httpio.ErrorBody  "Invalid request, or a user_header_values entry the instance refuses; nothing is installed"
// @Router       /v1/gateways/{gateway_id}/store/principal/installs [post]
func (h *PrincipalHandler) Install(c *fiber.Ctx) error {
	gatewayID, err := httpio.ParseGatewayID(c)
	if err != nil {
		return httpio.WriteError(c, err)
	}
	var req storerequest.Install
	if err := c.BodyParser(&req); err != nil {
		return httpio.WriteError(c, fmt.Errorf("invalid request body: %w", commonerrors.ErrValidation))
	}
	if err := validateInstall(req); err != nil {
		return httpio.WriteError(c, err)
	}
	if err := requireUserTokenSelf(c, req.PrincipalSub); err != nil {
		return httpio.WriteError(c, err)
	}
	if h.installer == nil {
		return httpio.WriteError(c, fmt.Errorf("store installer: %w", commonerrors.ErrNotFound))
	}
	groups, err := h.groupsFor(c, gatewayID, req.Groups)
	if err != nil {
		return httpio.WriteError(c, err)
	}
	var registryID ids.RegistryID
	if raw := strings.TrimSpace(req.InstanceID); raw != "" {
		parsed, err := ids.Parse[ids.RegistryKind](raw)
		if err != nil {
			return httpio.WriteError(c, fmt.Errorf("invalid instance_id: %w", commonerrors.ErrValidation))
		}
		registryID = parsed
	}
	code := strings.TrimSpace(req.Code)
	in := appstore.OnBehalfInstallRequest{
		GatewayID:    gatewayID,
		PrincipalSub: req.PrincipalSub,
		Code:         code,
		Groups:       groups,
		RegistryID:   registryID,
		Reason:       strings.TrimSpace(req.Reason),
		Actor:        callerActor(c),
	}
	var res *appstore.InstallResult
	saved := false
	if len(req.UserHeaderValues) > 0 {
		if err := h.admitInstallUserHeaders(c, registryID, req.PrincipalSub); err != nil {
			return httpio.WriteError(c, err)
		}
		res, saved, err = h.userHeaders.InstallWithValues(c.UserContext(), in, req.UserHeaderValues)
		err = userHeaderError(err)
	} else {
		res, err = h.installer.InstallFor(c.UserContext(), in)
	}
	// Outside the user's access the install is a request, and a request carries
	// the requester's words. The caller asked for an install because its view of
	// their access level was stale, so answer with what is actually needed
	// rather than an error it can only report.
	if errors.Is(err, appstore.ErrReasonRequired) {
		return httpio.WriteOK(c, storeresponse.Install{Code: code, Name: code, RequiresReason: true})
	}
	if err != nil {
		return httpio.WriteError(c, err)
	}
	out := storeresponse.Install{
		Code:                   res.Code,
		Name:                   res.Name,
		Status:                 string(res.Status),
		InstanceID:             res.InstanceID,
		Pending:                res.Pending,
		AlreadyInstalled:       res.AlreadyInstalled,
		RequiresAuth:           res.RequiresAuth,
		RequiresConfig:         res.RequiresConfig,
		RequiresAdminSetup:     res.RequiresAdminSetup,
		RequiresInstanceChoice: res.RequiresInstanceChoice,
	}
	for _, choice := range res.InstanceChoices {
		out.InstanceChoices = append(out.InstanceChoices, storeresponse.InstanceChoice{RegistryID: choice.RegistryID.String(), Name: choice.Name})
	}
	if !res.RegistryID.IsNil() {
		out.RegistryID = res.RegistryID.String()
	}
	out.UserHeadersSaved = saved
	return httpio.WriteOK(c, out)
}

// admitInstallUserHeaders admits the per-user header values an install
// carries. They are the installing person's own, so only that person may send
// them, signed in, and they need the instance they are for.
func (h *PrincipalHandler) admitInstallUserHeaders(c *fiber.Ctx, registryID ids.RegistryID, principalSub string) error {
	if h.userHeaders == nil {
		return fmt.Errorf("store user headers: %w", commonerrors.ErrNotFound)
	}
	if registryID.IsNil() {
		return fmt.Errorf("instance_id is required with user_header_values: %w", commonerrors.ErrValidation)
	}
	_, owner, err := selfScope(c)
	if err != nil {
		return err
	}
	if owner != strings.TrimSpace(principalSub) {
		return fmt.Errorf("user_header_values can only be sent for yourself: %w", commonerrors.ErrForbidden)
	}
	return nil
}

// ConnectLink godoc
// @Summary      Link a user's own account to a Store server
// @Description  Mints the connect ticket the user opens to sign in to one Store server with their own account, and returns where it is redeemed. Only for the caller themselves: the ticket completes OAuth as that principal, so asking for another user's is refused.
// @Tags         store
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        gateway_id  path      string                    true  "Gateway id"  format(uuid)
// @Param        body        body      storerequest.ConnectLink  true  "Which server, for whom"
// @Success      200         {object}  storeresponse.PrincipalConnectLink
// @Failure      401         {object}  httpio.ErrorBody
// @Failure      403         {object}  httpio.ErrorBody  "principal_sub is not the caller"
// @Failure      404         {object}  httpio.ErrorBody
// @Failure      422         {object}  httpio.ErrorBody
// @Router       /v1/gateways/{gateway_id}/store/principal/connect-link [post]
func (h *PrincipalHandler) ConnectLink(c *fiber.Ctx) error {
	if h.linker == nil {
		return httpio.WriteError(c, fmt.Errorf("store connect link: %w", commonerrors.ErrNotFound))
	}
	gatewayID, err := httpio.ParseGatewayID(c)
	if err != nil {
		return httpio.WriteError(c, err)
	}
	var req storerequest.ConnectLink
	if err := c.BodyParser(&req); err != nil {
		return httpio.WriteError(c, fmt.Errorf("invalid request body: %w", commonerrors.ErrValidation))
	}
	principalSub := strings.TrimSpace(req.PrincipalSub)
	if principalSub == "" {
		return httpio.WriteError(c, fmt.Errorf("principal_sub is required: %w", commonerrors.ErrValidation))
	}
	if strings.TrimSpace(req.Code) == "" {
		return httpio.WriteError(c, fmt.Errorf("code is required: %w", commonerrors.ErrValidation))
	}
	// A connect ticket is a bearer capability to complete OAuth as its
	// principal and store the resulting credential under their name. Nobody can
	// consent to an upstream on someone else's behalf, so this is the caller's
	// own link or nothing — an admin previewing a user's Portal included.
	caller := callerSubject(c)
	if caller == "" || caller != principalSub {
		return httpio.WriteError(c, fmt.Errorf("a connect link can only be minted for yourself: %w", commonerrors.ErrForbidden))
	}
	var registryID ids.RegistryID
	if raw := strings.TrimSpace(req.InstanceID); raw != "" {
		parsed, err := ids.Parse[ids.RegistryKind](raw)
		if err != nil {
			return httpio.WriteError(c, fmt.Errorf("invalid instance_id: %w", commonerrors.ErrValidation))
		}
		registryID = parsed
	}
	groups, err := h.groupsFor(c, gatewayID, requestGroups(c, req.Groups))
	if err != nil {
		return httpio.WriteError(c, err)
	}
	// The link is the caller's own, so its page names them by their email.
	ctx := appoauth.WithTicketOwnerEmail(c.UserContext(), callerEmail(c))
	link, err := h.linker.LinkFor(ctx, appstore.PrincipalConnectRequest{
		GatewayID:    gatewayID,
		PrincipalSub: principalSub,
		Code:         strings.TrimSpace(req.Code),
		Groups:       groups,
		RegistryID:   registryID,
		ResumeURL:    strings.TrimSpace(req.ResumeURL),
	})
	if err != nil {
		return httpio.WriteError(c, err)
	}
	return httpio.WriteOK(c, storeresponse.PrincipalConnectLink{
		Ticket:       link.Ticket,
		ConsumerPath: link.ConsumerPath,
		ConnectPath:  link.ConsumerPath + "/connect",
		ExpiresAt:    time.Now().UTC().Add(appoauth.ConnectTicketTTL),
	})
}

func requestGroups(c *fiber.Ctx, groups []string) []string {
	if len(groups) > 0 {
		return groups
	}
	if principal := identity.PrincipalFromContext(c.UserContext()); principal != nil {
		return principal.StoreGroups()
	}
	return nil
}

// ConfigureLink godoc
// @Summary      Get the form a user finishes a server's setup on
// @Description  Mints the hosted form where one user enters a server's per-user values (an account URL, a database, a personal token), and returns where it is redeemed. Only for the caller themselves: the form writes that principal's own configuration.
// @Tags         store
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        gateway_id  path      string                      true  "Gateway id"  format(uuid)
// @Param        body        body      storerequest.ConfigureLink  true  "Which server, for whom"
// @Success      200         {object}  storeresponse.PrincipalConfigureLink
// @Failure      401         {object}  httpio.ErrorBody
// @Failure      403         {object}  httpio.ErrorBody  "principal_sub is not the caller"
// @Failure      404         {object}  httpio.ErrorBody
// @Failure      422         {object}  httpio.ErrorBody
// @Router       /v1/gateways/{gateway_id}/store/principal/configure-link [post]
func (h *PrincipalHandler) ConfigureLink(c *fiber.Ctx) error {
	if h.configurer == nil {
		return httpio.WriteError(c, fmt.Errorf("store configure link: %w", commonerrors.ErrNotFound))
	}
	gatewayID, err := httpio.ParseGatewayID(c)
	if err != nil {
		return httpio.WriteError(c, err)
	}
	var req storerequest.ConfigureLink
	if err := c.BodyParser(&req); err != nil {
		return httpio.WriteError(c, fmt.Errorf("invalid request body: %w", commonerrors.ErrValidation))
	}
	principalSub := strings.TrimSpace(req.PrincipalSub)
	if principalSub == "" {
		return httpio.WriteError(c, fmt.Errorf("principal_sub is required: %w", commonerrors.ErrValidation))
	}
	if strings.TrimSpace(req.Code) == "" {
		return httpio.WriteError(c, fmt.Errorf("code is required: %w", commonerrors.ErrValidation))
	}
	// The ticket authorizes writing this principal's own configuration, and the
	// browser that redeems it is unauthenticated — so, like the connect link, it
	// is minted for the caller and nobody else.
	if caller := callerSubject(c); caller == "" || caller != principalSub {
		return httpio.WriteError(c,
			fmt.Errorf("a configure link can only be minted for yourself: %w", commonerrors.ErrForbidden))
	}
	groups, err := h.groupsFor(c, gatewayID, req.Groups)
	if err != nil {
		return httpio.WriteError(c, err)
	}
	link, err := h.configurer.LinkFor(c.UserContext(), appstore.PrincipalConfigureRequest{
		GatewayID:    gatewayID,
		PrincipalSub: principalSub,
		Code:         strings.TrimSpace(req.Code),
		InstanceID:   strings.TrimSpace(req.InstanceID),
		Groups:       groups,
	})
	if err != nil {
		return httpio.WriteError(c, err)
	}
	return httpio.WriteOK(c, storeresponse.PrincipalConfigureLink{
		Ticket:        link.Ticket,
		ConsumerPath:  link.ConsumerPath,
		ConfigurePath: link.ConsumerPath + "/configure",
		ExpiresAt:     time.Now().UTC().Add(appoauth.ConnectTicketTTL),
	})
}

// requireUserTokenSelf refuses a user token acting on a principal other than its own sub.
func requireUserTokenSelf(c *fiber.Ctx, principalSub string) error {
	if !middleware.AdminIdentityFromContext(c).IsUserToken() {
		return nil
	}
	if caller := callerSubject(c); caller == "" || caller != strings.TrimSpace(principalSub) {
		return fmt.Errorf("a user token can only act on its own principal: %w", commonerrors.ErrForbidden)
	}
	return nil
}

// requireSelfFor is requireUserTokenSelf for a user token without mcp:read,
// which may only read its own Store state.
func requireSelfFor(c *fiber.Ctx, sub string) error {
	if middleware.AdminIdentityFromContext(c).AllowsScope(middleware.ScopeFamilyMCP + ":read") {
		return nil
	}
	return requireUserTokenSelf(c, sub)
}

// groupsFor returns the body groups, or for a user token the groups stored for
// its subject. No stored groups is no groups.
func (h *PrincipalHandler) groupsFor(c *fiber.Ctx, gatewayID ids.GatewayID, body []string) ([]string, error) {
	identity := middleware.AdminIdentityFromContext(c)
	if !identity.IsUserToken() {
		return body, nil
	}
	if h.subjectGroups == nil {
		return nil, nil
	}
	groups, _, _, err := h.subjectGroups.LookupDirectoryGroups(c.UserContext(), gatewayID.String(), identity.TenantID, callerSubject(c))
	if err != nil {
		return nil, fmt.Errorf("read subject groups: %w", err)
	}
	return groups, nil
}
