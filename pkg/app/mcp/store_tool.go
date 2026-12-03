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

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appoauth "github.com/NeuralTrust/TrustGate/pkg/app/oauth"
	appstore "github.com/NeuralTrust/TrustGate/pkg/app/store"
	catalogdomain "github.com/NeuralTrust/TrustGate/pkg/domain/catalog"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/identity"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	storeaccessdomain "github.com/NeuralTrust/TrustGate/pkg/domain/storeaccess"
)

const (
	// StoreToolNamePrefix namespaces the gateway-implemented Store meta-tools,
	// keeping them distinct from proxied upstream tools and from the connection
	// tools (trustgate_connect_*).
	StoreToolNamePrefix = "trustgate_store_"
	// StoreSearchToolName is the catalog-search meta-tool: it searches the whole
	// MCP catalog, not just what the caller has installed.
	StoreSearchToolName = StoreToolNamePrefix + "search"
	// StoreInstallToolName installs a catalog entry for the calling principal.
	StoreInstallToolName = StoreToolNamePrefix + "install"
	// StoreUninstallToolName removes a catalog entry the principal installed.
	StoreUninstallToolName = StoreToolNamePrefix + "uninstall"

	defaultStoreSearchLimit = 20
	maxStoreSearchLimit     = 50
)

// ErrStoreToolUnavailable is returned when the Store meta-tools cannot serve a
// request because the catalog or the caller is missing. An unknown tool name
// is not this error.
var ErrStoreToolUnavailable = errors.New("mcp: store tool unavailable")

// ErrStoreInstallDisabled: the caller's Store access is None, so nothing can
// be installed and a server they already have does not answer with a connect
// link. It is a refusal the caller can read, not a fault.
var ErrStoreInstallDisabled = fmt.Errorf(
	"%w: installing from the Store is turned off for you on this gateway; an administrator changes that in Access",
	ErrStoreToolUnavailable)

// MCPServerCatalog is the read side of the curated MCP-server catalog the Store
// searches over. It is a narrow local view of the catalog service.
type MCPServerCatalog interface {
	ListMCPServers() []catalogdomain.MCPServer
}

// ConfigureGateway mints a ticket for the hosted "configure" form where a user
// enters a server's per-user URL variables (e.g. a Snowflake account URL, a
// secret token). appoauth.ConfigureService satisfies it. Optional: without it the
// install tool still works but returns no configure link.
type ConfigureGateway interface {
	CreateTicket(ctx context.Context, in appoauth.ConfigureTicketRequest) (string, error)
}

// ServerConnectGateway mints a connect ticket scoped to one catalog server, so
// the install's OAuth connect link opens the focused single-server connect page.
// appoauth.ConnectService satisfies it. instanceID pins the ticket to the
// configured instance (registry id) the install is bound to ("" when the code
// alone names it).
type ServerConnectGateway interface {
	CreateServerTicket(ctx context.Context, gatewayID ids.GatewayID, principalSub, consumerPath, code, instanceID string) (string, error)
}

// StoreTool implements the MCP Store's gateway-side meta-tools (SEARCH today;
// INSTALL and friends later). It mirrors ConnectionTool but its Call takes
// arguments, since a search carries a query.
type StoreTool interface {
	Definitions(ctx context.Context, rc *appconsumer.RoutableConsumer) []Tool
	Handles(name string) bool
	Call(ctx context.Context, rc *appconsumer.RoutableConsumer, baseURL, name string, arguments json.RawMessage) (json.RawMessage, error)
}

type storeTool struct {
	catalog    MCPServerCatalog
	installer  appstore.Installer
	registries appstore.RegistryLister
	grants     storeaccessdomain.Reader
	modes      appstore.ModeResolver
	configure  ConfigureGateway
	connect    ServerConnectGateway
	// personalKeys offers the personal key page; nil keeps the tool dark.
	personalKeys PersonalKeyLinks
	// ownedKeys and modelLister answer the models tool; nil keeps it dark.
	ownedKeys   OwnedKeyFinder
	modelLister StoreModelLister
	proxyDomain string
	// modelRequests and modelRequestLinks answer the request tool; nil keeps
	// it dark.
	modelRequests     appoauth.ModelAccessConsole
	modelRequestLinks ModelRequestLinks
	logger            *slog.Logger
}

// StoreToolOption tunes NewStoreToolWithInstaller.
type StoreToolOption func(*storeTool)

// WithStoreToolLogger reports lookups the Store answers around, such as a
// failed read of the gateway's custom servers.
func WithStoreToolLogger(logger *slog.Logger) StoreToolOption {
	return func(t *storeTool) { t.logger = logger }
}

// WithStoreToolModes resolves the caller's Store mode live from the gateway's
// per-principal policies (see appstore.ModeResolver).
func WithStoreToolModes(r appstore.ModeResolver) StoreToolOption {
	return func(t *storeTool) { t.modes = r }
}

// NewStoreTool wires the catalog-search meta-tool (SEARCH only).
func NewStoreTool(catalog MCPServerCatalog) (StoreTool, error) {
	return NewStoreToolWithInstaller(catalog, nil, nil, nil, nil, nil)
}

// NewStoreToolWithInstaller wires the Store meta-tools. When installer is nil
// only SEARCH is offered (e.g. a plane without the installation store); when
// registries is nil SEARCH lists the catalog without the gateway's custom
// servers; when grants is nil SEARCH reports every server as a request under
// Selected access; when configure is nil an install that needs per-user setup
// returns the variable list but no hosted-form link; when connect is nil an
// install that needs the user's account returns requires_auth but no OAuth
// connect link.
func NewStoreToolWithInstaller(
	catalog MCPServerCatalog,
	installer appstore.Installer,
	registries appstore.RegistryLister,
	grants storeaccessdomain.Reader,
	configure ConfigureGateway,
	connect ServerConnectGateway,
	opts ...StoreToolOption,
) (StoreTool, error) {
	if catalog == nil {
		return nil, ErrStoreToolUnavailable
	}
	t := &storeTool{
		catalog:    catalog,
		installer:  installer,
		registries: registries,
		grants:     grants,
		configure:  configure,
		connect:    connect,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(t)
		}
	}
	return t, nil
}

func (t *storeTool) Handles(name string) bool {
	return strings.HasPrefix(name, StoreToolNamePrefix)
}

func (t *storeTool) Definitions(_ context.Context, rc *appconsumer.RoutableConsumer) []Tool {
	if t == nil || t.catalog == nil || rc == nil {
		return nil
	}
	search, err := storeSearchDefinition()
	if err != nil {
		return nil
	}
	tools := []Tool{search}
	if t.installer != nil {
		if install, err := storeInstallDefinition(); err == nil {
			tools = append(tools, install)
		}
		if uninstall, err := storeUninstallDefinition(); err == nil {
			tools = append(tools, uninstall)
		}
	}
	if t.personalKeys != nil {
		if personalKey, err := storePersonalKeyDefinition(); err == nil {
			tools = append(tools, personalKey)
		}
	}
	if t.ownedKeys != nil && t.modelLister != nil {
		if models, err := storeModelsDefinition(); err == nil {
			tools = append(tools, models)
		}
	}
	if t.modelRequests != nil && t.modelRequestLinks != nil {
		if request, err := storeRequestModelsDefinition(); err == nil {
			tools = append(tools, request)
		}
	}
	return tools
}

func (t *storeTool) Call(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	baseURL,
	name string,
	arguments json.RawMessage,
) (json.RawMessage, error) {
	if t == nil || t.catalog == nil || rc == nil || rc.Consumer == nil {
		return nil, ErrStoreToolUnavailable
	}
	switch name {
	case StoreSearchToolName:
		return t.search(ctx, rc, arguments)
	case StoreInstallToolName:
		return t.install(ctx, rc, baseURL, arguments)
	case StoreUninstallToolName:
		return t.uninstall(ctx, rc, arguments)
	case StorePersonalKeyToolName:
		return t.personalKey(ctx, rc, baseURL)
	case StoreModelsToolName:
		return t.models(ctx, baseURL)
	case StoreRequestModelsToolName:
		return t.requestModels(ctx, baseURL, arguments)
	default:
		return nil, &UnknownToolError{Name: name}
	}
}

// storeInstallArgs is the install meta-tool's input: the catalog code plus the
// per-user URL-variable values (config), collected from the user for servers that
// declare them (e.g. Snowflake's account_url/database).
type storeInstallArgs struct {
	Code   string            `json:"code"`
	Config map[string]string `json:"config,omitempty"`
	// Instance is the configured instance (registry id) to install when the
	// server has several, from a prior requires_instance_choice response.
	Instance string `json:"instance,omitempty"`
}

func (t *storeTool) principalSubject(ctx context.Context) (string, error) {
	principal := identity.PrincipalFromContext(ctx)
	if principal == nil || strings.TrimSpace(principal.Subject) == "" {
		return "", ErrNoPrincipal
	}
	return principal.Subject, nil
}

func (t *storeTool) install(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	baseURL string,
	arguments json.RawMessage,
) (json.RawMessage, error) {
	if t.installer == nil {
		return nil, fmt.Errorf("%w: install is not available here", ErrStoreToolUnavailable)
	}
	var args storeInstallArgs
	if err := json.Unmarshal(arguments, &args); err != nil || strings.TrimSpace(args.Code) == "" {
		return nil, fmt.Errorf("%w: install requires a catalog code", ErrStoreToolUnavailable)
	}
	principal := identity.PrincipalFromContext(ctx)
	if principal == nil || strings.TrimSpace(principal.Subject) == "" {
		return nil, ErrNoPrincipal
	}
	var registryID ids.RegistryID
	if raw := strings.TrimSpace(args.Instance); raw != "" {
		parsed, err := ids.Parse[ids.RegistryKind](raw)
		if err != nil {
			// A malformed id is a fact about the request. ErrStoreToolUnavailable
			// is for a tool that cannot run; sending this as that error becomes
			// an internal error (-32603). The submitted id is not repeated.
			return instanceIDToolError(args.Code)
		}
		registryID = parsed
	}
	mode := t.effectiveStoreMode(ctx, rc)
	if mode == gatewaydomain.StoreModeNone {
		return nil, ErrStoreInstallDisabled
	}
	res, err := t.installer.Install(ctx, appstore.InstallRequest{
		GatewayID:    rc.Consumer.GatewayID,
		PrincipalSub: principal.Subject,
		Code:         args.Code,
		InstalledBy:  principal.Subject,
		Groups:       principal.StoreGroups(),
		GroupScoped:  principal.KeyGroup() != "",
		OpenMode:     mode == gatewaydomain.StoreModeOpen,
		Config:       args.Config,
		RegistryID:   registryID,
	})
	if errors.Is(err, appstore.ErrReasonRequired) {
		// Not an error the caller can only report: what is missing is the
		// requester's own words, so hand them the form that asks for them.
		return t.reasonRequired(ctx, rc, baseURL, args.Code, registryID, principal)
	}
	if errors.Is(err, appstore.ErrServerDisabled) {
		return serverDisabled(args.Code, t.displayNameFor(ctx, rc, args.Code))
	}
	// These are facts about the request, not faults in the gateway. A tool
	// error is a successful JSON-RPC response the caller can read; leaving
	// them as Go errors turns them into an internal error (-32603).
	if errors.Is(err, appstore.ErrCatalogEntryNotFound) {
		return toolErrorResult("no catalog server with code "+strings.TrimSpace(args.Code), map[string]any{
			"code": strings.TrimSpace(args.Code),
		})
	}
	if errors.Is(err, appstore.ErrSSEUnsupported) {
		return toolErrorResult("SSE transport is not supported by the gateway yet", map[string]any{
			"code": strings.TrimSpace(args.Code),
		})
	}
	if errors.Is(err, appstore.ErrConfigInvalid) {
		// The installer's text names the variable and the rule. It does not
		// include the supplied value, so a secret passed inline cannot leak.
		return toolErrorResult(err.Error(), map[string]any{
			"code": strings.TrimSpace(args.Code),
		})
	}
	if errors.Is(err, appstore.ErrUnknownInstance) {
		return instanceIDToolError(args.Code)
	}
	if err != nil {
		return nil, err
	}
	// Several configured instances are usable and none was named: hand back the
	// list so the caller re-issues install with the chosen one.
	if res.RequiresInstanceChoice {
		return instanceChoices(res)
	}
	// A server that needs per-user setup gets a hosted-form link the user opens to
	// enter their values (the only path for secrets, and a nicer one for the rest).
	// The link is pinned to the instance this install recorded (if any) so the
	// form writes to that exact instance.
	configureURL := ""
	if res.RequiresConfig {
		configureURL, err = t.configureLink(
			ctx, rc, baseURL, res.Code, res.InstanceID, principal, false,
		)
		if err != nil {
			return nil, err
		}
	}
	// A server that needs the user's own account gets the OAuth connect link right
	// in the install result — the second step of the install, so the user does not
	// have to hunt for it in their client. Offered even when the server was already
	// installed: "installed" is not "connected", so a re-install of an unconnected
	// server must still surface the link. Not offered when nothing was installed
	// (an admin must connect the server first). The link pins the server the
	// install is bound to, never the installation row: the connect page resolves
	// its pin against the gateway's servers, and a row id matches none of them,
	// which left the page waiting for a server that was already there.
	connectURL := ""
	if res.RequiresAuth && !res.RequiresAdminSetup {
		registryID := ""
		if !res.RegistryID.IsNil() {
			registryID = res.RegistryID.String()
		}
		connectURL, err = t.connectLink(ctx, rc, baseURL, res.Code, registryID)
		if err != nil {
			return nil, err
		}
	}
	structured := map[string]any{
		"code":                 res.Code,
		"name":                 res.Name,
		"status":               string(res.Status),
		"pending":              res.Pending,
		"requires_auth":        res.RequiresAuth,
		"already_installed":    res.AlreadyInstalled,
		"requires_config":      res.RequiresConfig,
		"requires_admin_setup": res.RequiresAdminSetup,
		"config_variables":     configVariablesJSON(res.ConfigVariables),
	}
	if res.InstanceID != "" {
		structured["instance"] = res.InstanceID
	}
	if configureURL != "" {
		structured["configure_url"] = configureURL
		structured["configure_label"] = "Configure " + res.Name
	}
	if connectURL != "" {
		structured["connect_url"] = connectURL
		structured["connect_label"] = "Connect " + res.Name
	}
	return marshalToolResult(installMessage(res, configureURL, connectURL), structured)
}

// linkMarkdown renders a URL as a labeled markdown link so the client shows the
// label (e.g. "Connect Linear") rather than the raw URL.
func linkMarkdown(label, url string) string {
	return "[" + label + "](" + url + ")"
}

func (t *storeTool) connectLink(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	baseURL, code, registryID string,
) (string, error) {
	if t.connect == nil || strings.TrimSpace(baseURL) == "" {
		return "", nil
	}
	principal := identity.PrincipalFromContext(ctx)
	if principal == nil || strings.TrimSpace(principal.Subject) == "" {
		return "", ErrNoPrincipal
	}
	consumerPath := appconsumer.MCPPath(rc.Consumer.Slug)
	ticket, err := t.connect.CreateServerTicket(ctx, rc.Consumer.GatewayID, principal.Subject, consumerPath, code, registryID)
	if err != nil {
		return "", fmt.Errorf("%w: create connection ticket: %w", ErrStoreToolUnavailable, err)
	}
	url, err := buildConnectionURL(baseURL, consumerPath, ticket)
	if err != nil {
		return "", err
	}
	return url, nil
}

// configureLink mints the hosted form's URL. askReason makes that form collect
// the requester's words as well: submitting it is what files the request, and
// the requester is the only acceptable author of the reason it carries.
func (t *storeTool) configureLink(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	baseURL, code, instanceID string,
	principal *identity.Principal,
	askReason bool,
) (string, error) {
	if t.configure == nil || strings.TrimSpace(baseURL) == "" {
		return "", nil
	}
	if principal == nil || strings.TrimSpace(principal.Subject) == "" {
		return "", ErrNoPrincipal
	}
	consumerPath := appconsumer.MCPPath(rc.Consumer.Slug)
	ticket, err := t.configure.CreateTicket(ctx, appoauth.ConfigureTicketRequest{
		GatewayID:    rc.Consumer.GatewayID,
		PrincipalSub: principal.Subject,
		ConsumerPath: consumerPath,
		Code:         code,
		InstanceID:   instanceID,
		Groups:       principal.StoreGroups(),
		GroupScoped:  principal.KeyGroup() != "",
		AskReason:    askReason,
	})
	if err != nil {
		return "", fmt.Errorf("%w: create configuration ticket: %w", ErrStoreToolUnavailable, err)
	}
	url, err := buildConfigureURL(baseURL, consumerPath, ticket)
	if err != nil {
		return "", err
	}
	return url, nil
}

// configVariablesJSON renders the required-config variables for the tool result
// so the caller (the model) knows exactly what to collect and re-submit.
func configVariablesJSON(vars []registrydomain.MCPURLVariable) []map[string]any {
	if len(vars) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(vars))
	for _, v := range vars {
		out = append(out, map[string]any{
			"name":        v.Name,
			"description": v.Description,
			"required":    v.Required,
			"secret":      v.Secret,
		})
	}
	return out
}

// storeUninstallArgs is the uninstall meta-tool's input: the catalog code and,
// when the principal holds several instances of it, the instance id to remove.
type storeUninstallArgs struct {
	Code     string `json:"code"`
	Instance string `json:"instance,omitempty"`
}

func (t *storeTool) uninstall(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	arguments json.RawMessage,
) (json.RawMessage, error) {
	if t.installer == nil {
		return nil, fmt.Errorf("%w: uninstall is not available here", ErrStoreToolUnavailable)
	}
	var args storeUninstallArgs
	if err := json.Unmarshal(arguments, &args); err != nil || strings.TrimSpace(args.Code) == "" {
		return nil, fmt.Errorf("%w: uninstall requires a catalog code", ErrStoreToolUnavailable)
	}
	code := strings.TrimSpace(args.Code)
	sub, err := t.principalSubject(ctx)
	if err != nil {
		return nil, err
	}
	err = t.installer.Uninstall(ctx, rc.Consumer.GatewayID, sub, code, args.Instance)
	if errors.Is(err, appstore.ErrAmbiguousInstance) {
		// Several instances of this code are installed; hand back the list so the
		// caller can re-issue uninstall with the chosen instance id.
		return t.instancePicker(ctx, rc, code, "uninstall")
	}
	if errors.Is(err, appstore.ErrNothingInstalled) {
		return marshalToolResult(
			fmt.Sprintf("%s is not installed.", code),
			map[string]any{"code": code, "uninstalled": false, "was_installed": false},
		)
	}
	if err != nil {
		return nil, err
	}
	return marshalToolResult(
		fmt.Sprintf("Uninstalled %s.", code),
		map[string]any{"code": code, "uninstalled": true, "was_installed": true},
	)
}

// instancePicker returns a structured "which instance?" result listing the
// principal's active instances of a code (id + label), for an operation that
// must target one of several. It is a normal (non-error) result: the caller
// re-issues the operation with the chosen instance id.
func (t *storeTool) instancePicker(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	code, action string,
) (json.RawMessage, error) {
	sub, err := t.principalSubject(ctx)
	if err != nil {
		return nil, err
	}
	instances, err := t.installer.Instances(ctx, rc.Consumer.GatewayID, sub, code)
	if err != nil {
		return nil, err
	}
	list := make([]map[string]any, 0, len(instances))
	var b strings.Builder
	fmt.Fprintf(&b, "%s has several instances installed. Re-run %s with the `instance` id of the one you mean:", code, action)
	for _, in := range instances {
		label := in.InstanceLabel()
		if label == "" {
			label = code
		}
		list = append(list, map[string]any{"instance": in.ID.String(), "label": label})
		fmt.Fprintf(&b, "\n• %s — instance \"%s\"", label, in.ID.String())
	}
	return marshalToolResult(b.String(), map[string]any{
		"code":      code,
		"ambiguous": true,
		"instances": list,
	})
}

// instanceChoices returns a structured "which instance?" result listing the
// configured instances of a server the principal may install (registry id +
// name). It is a normal (non-error) result: the caller re-issues install with
// the chosen id in `instance`.
func instanceChoices(res *appstore.InstallResult) (json.RawMessage, error) {
	list := make([]map[string]any, 0, len(res.InstanceChoices))
	var b strings.Builder
	fmt.Fprintf(&b, "%s has several configured instances. Ask the user which one they mean, then re-run install with its `instance` id:", res.Name)
	for _, c := range res.InstanceChoices {
		list = append(list, map[string]any{"instance": c.RegistryID.String(), "name": c.Name})
		fmt.Fprintf(&b, "\n• %s — instance \"%s\"", c.Name, c.RegistryID.String())
	}
	return marshalToolResult(b.String(), map[string]any{
		"code":                     res.Code,
		"name":                     res.Name,
		"requires_instance_choice": true,
		"instances":                list,
	})
}

// reasonRequired hands back the form the requester says why on: the server is
// outside their access, so installing it files a request a person decides on,
// and the requester's own words are what that person reads (Access →
// Approvals).
//
// The words are not asked of the caller. An agent asked for a reason writes one
// from the task it was given — a paraphrase of its own prompt, presented to an
// approver as the user's justification — so the install tool does not accept a
// reason at all, and the request is filed by the person submitting this form.
func (t *storeTool) reasonRequired(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	baseURL, code string,
	registryID ids.RegistryID,
	principal *identity.Principal,
) (json.RawMessage, error) {
	instanceID := ""
	if !registryID.IsNil() {
		instanceID = registryID.String()
	}
	requestURL, err := t.configureLink(ctx, rc, baseURL, code, instanceID, principal, true)
	if err != nil {
		return nil, err
	}
	name := t.displayNameFor(ctx, rc, code)
	text := fmt.Sprintf(
		"%s is outside your access, so getting it files a request an administrator has to decide on.",
		name,
	)
	structured := map[string]any{
		"code":            code,
		"name":            name,
		"requires_reason": true,
	}
	if requestURL == "" {
		// No hosted form on this plane: say so plainly rather than inviting the
		// caller to invent the justification an approver will read.
		return marshalToolResult(
			text+" Ask an administrator for access to it; this Store cannot file the request from here.",
			structured,
		)
	}
	// The label is spelled out because a ticket URL is ~130 characters: pasted
	// raw it wraps over three lines and buries the one thing the user has to do.
	label := "Request access to " + name
	structured["request_url"] = requestURL
	structured["request_link_label"] = label
	return marshalToolResult(
		text+" Show the user this as a link titled \""+label+"\", not as a bare URL: "+requestURL+
			" — they write, in their own words, why they need it, and the request is filed when they submit"+
			" the form. Do not write the reason for them, and do not re-run install.",
		structured,
	)
}

// serverDisabled answers an install of a server an administrator turned off on
// the gateway. It is a decision the caller reports to the user, not a fault, so
// it is a result rather than an error a client shows as "internal error".
func serverDisabled(code, name string) (json.RawMessage, error) {
	return marshalToolResult(
		fmt.Sprintf("%s is turned off on this gateway by an administrator, so it cannot be installed or used right now. Do not re-run install; tell the user an administrator has to turn it back on.", name),
		map[string]any{"code": code, "name": name, "disabled": true},
	)
}

// displayNameFor is the catalog's name for a code, or a custom server's
// registry name, for text a person reads. Falls back to the code, which is all
// there is for an entry this plane does not carry.
func (t *storeTool) displayNameFor(ctx context.Context, rc *appconsumer.RoutableConsumer, code string) string {
	if t == nil || t.catalog == nil {
		return code
	}
	if _, custom := registrydomain.ParseCustomStoreCode(code); custom {
		if rc == nil || rc.Consumer == nil {
			return code
		}
		entry, ok, err := appstore.CustomServer(ctx, t.registries, rc.Consumer.GatewayID, code)
		if err != nil {
			t.warn(ctx, "store: custom server name unavailable", rc.Consumer.GatewayID, err)
			return code
		}
		if !ok || strings.TrimSpace(entry.DisplayName) == "" {
			return code
		}
		return strings.TrimSpace(entry.DisplayName)
	}
	for _, entry := range t.catalog.ListMCPServers() {
		if entry.Code == code {
			if name := strings.TrimSpace(entry.DisplayName); name != "" {
				return name
			}
			break
		}
	}
	return code
}

// toolsRefreshHint is what to do when the client does not pick up the new
// tools. The gateway announces them (tools/list_changed), but Claude's hosted
// connectors keep the tool list they fetched when the connector was added until
// the user disconnects and reconnects it. The call-through reaches the new
// tools without either, so the caller is pointed at it before the user is.
const toolsRefreshHint = "Its tools are announced to the user's client. If they do not show up in your tool list, do not ask the user to reconnect: call " + InventoryToolName + " with the server's code to see its tools, and call them with " + CallToolName + " (a refused call answers with the tool's input schema)."

func installMessage(res *appstore.InstallResult, configureURL, connectURL string) string {
	if res.AlreadyInstalled {
		text := fmt.Sprintf("%s was already installed.", res.Name)
		if res.RequiresAuth && connectURL != "" {
			text += fmt.Sprintf(" If its tools aren't working yet, present this link to the user to connect their account: %s. %s", linkMarkdown("Connect "+res.Name, connectURL), toolsRefreshHint)
		}
		return text
	}
	if res.RequiresAdminSetup {
		return fmt.Sprintf("%s cannot be installed by users yet: it needs a credential only an administrator can add (a shared API key or a pre-registered OAuth client). Ask an admin to connect %s on this gateway's registry with that credential; once it is on the shelf, run install again.", res.Name, res.Name)
	}
	if res.RequiresConfig {
		return requiresConfigMessage(res, configureURL)
	}
	if res.Pending {
		return fmt.Sprintf("%s has been requested and is awaiting approval; you'll get its tools once an admin approves it.", res.Name)
	}
	text := fmt.Sprintf("Installed %s.", res.Name)
	if !res.RequiresAuth {
		return text + " " + toolsRefreshHint
	}
	if connectURL != "" {
		// The connect link is the second install step; the tools appear once the
		// user authorizes their account. Present it as a labeled link, not a raw
		// URL, so the user sees "Connect <server>".
		text += fmt.Sprintf(" To finish, present this link to the user to connect their account: %s. Once they authorize: %s", linkMarkdown("Connect "+res.Name, connectURL), toolsRefreshHint)
	} else {
		text += " It needs your account connected before its tools can be used."
	}
	return text
}

// requiresConfigMessage tells the caller which values the server needs before its
// tools work and how to supply them: plain values inline via `config` or through
// the hosted form, secrets only through the form. It names each variable and,
// when available, hands over the configure link for the user to open.
func requiresConfigMessage(res *appstore.InstallResult, configureURL string) string {
	var plain, secret []string
	for _, v := range res.ConfigVariables {
		if v.Secret {
			secret = append(secret, v.Name)
		} else {
			plain = append(plain, v.Name)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s needs some setup before its tools can be used.", res.Name)
	if len(plain) > 0 {
		fmt.Fprintf(&b, " It needs %s — ask the user, then either call install again with them in `config` (e.g. {\"code\":%q,\"config\":{%q:\"…\"}}) or have the user enter them at the link below.",
			strings.Join(plain, ", "), res.Code, plain[0])
	}
	if len(secret) > 0 {
		fmt.Fprintf(&b, " It needs a secret value (%s) that must be entered at the link below, never here.",
			strings.Join(secret, ", "))
	}
	if configureURL != "" {
		fmt.Fprintf(&b, " Present this link to the user to enter the values: %s.", linkMarkdown("Configure "+res.Name, configureURL))
	}
	return b.String()
}

// buildConfigureURL builds the hosted configure-form URL for a ticket, mirroring
// buildConnectionURL but ending in /configure.
func buildConfigureURL(baseURL, consumerPath, ticket string) (string, error) {
	base, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return "", fmt.Errorf("%w: parse base url: %w", ErrStoreToolUnavailable, err)
	}
	base.Path = strings.TrimRight(consumerPath, "/") + "/configure"
	q := base.Query()
	q.Set("ticket", ticket)
	base.RawQuery = q.Encode()
	return base.String(), nil
}

func marshalToolResult(text string, structured map[string]any) (json.RawMessage, error) {
	raw, err := json.Marshal(map[string]any{
		"content":           []map[string]string{{"type": "text", "text": text}},
		"structuredContent": structured,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: encode result: %w", ErrStoreToolUnavailable, err)
	}
	return raw, nil
}

// instanceIDToolError refuses an install whose instance is not one of the ids
// a previous choice listed. The submitted id is left out of the result.
func instanceIDToolError(code string) (json.RawMessage, error) {
	return toolErrorResult("instance must be one of the listed instance ids", map[string]any{
		"code": strings.TrimSpace(code),
	})
}

// toolErrorResult is a tool result the caller reads as a failure (isError)
// without it becoming a JSON-RPC internal error.
func toolErrorResult(text string, structured map[string]any) (json.RawMessage, error) {
	raw, err := json.Marshal(map[string]any{
		"content":           []map[string]string{{"type": "text", "text": text}},
		"structuredContent": structured,
		"isError":           true,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: encode result: %w", ErrStoreToolUnavailable, err)
	}
	return raw, nil
}

type storeSearchArgs struct {
	Query    string `json:"query"`
	Category string `json:"category"`
	Limit    int    `json:"limit"`
}

type storeSearchResult struct {
	Code         string `json:"code"`
	Name         string `json:"name"`
	Vendor       string `json:"vendor,omitempty"`
	Category     string `json:"category,omitempty"`
	Description  string `json:"description,omitempty"`
	ToolCount    *int   `json:"tool_count,omitempty"`
	RequiresAuth bool   `json:"requires_auth"`
	// StoreState is how the caller can obtain this server: "installed" (this
	// principal already has it), "available" (installs immediately), "approval"
	// (install needs approval), or "request" (not on the admin's shelf yet —
	// installing files a request).
	StoreState string `json:"store_state"`
}

const (
	storeStateInstalled = "installed"
	storeStateAvailable = "available"
	storeStateRequest   = "request"
)

type storeAccessIndex struct {
	grants *storeaccessdomain.Set
}

func (t *storeTool) search(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	arguments json.RawMessage,
) (json.RawMessage, error) {
	var args storeSearchArgs
	if len(arguments) > 0 {
		if err := json.Unmarshal(arguments, &args); err != nil {
			return nil, fmt.Errorf("%w: decode search arguments: %w", ErrStoreToolUnavailable, err)
		}
	}
	limit := args.Limit
	if limit <= 0 {
		limit = defaultStoreSearchLimit
	}
	if limit > maxStoreSearchLimit {
		limit = maxStoreSearchLimit
	}
	query := strings.ToLower(strings.TrimSpace(args.Query))
	category := strings.ToLower(strings.TrimSpace(args.Category))

	mode := t.effectiveStoreMode(ctx, rc)
	var access *storeAccessIndex
	switch mode {
	case gatewaydomain.StoreModeCurated:
		var err error
		access, err = t.loadStoreAccess(ctx, rc)
		if err != nil {
			return nil, err
		}
	case gatewaydomain.StoreModeOpen:
		access = t.openModeAccess(ctx, rc)
	}
	principal := identity.PrincipalFromContext(ctx)
	// Availability is decided for the principal's Store identity; what is
	// installed is the principal's own.
	groups, grantee := principal.StoreGroups(), principal.StoreSubject()
	subject := ""
	if principal != nil {
		subject = principal.Subject
	}
	// None closes the Store: nothing in the catalog is browsable.
	if mode == gatewaydomain.StoreModeNone {
		structured := map[string]any{
			"results":   []storeSearchResult{},
			"total":     0,
			"returned":  0,
			"truncated": false,
			"mode":      mode,
		}
		result := map[string]any{
			"content": []map[string]string{{
				"type": "text",
				"text": "The MCP Store is closed for this gateway; no servers are available to browse or install.",
			}},
			"structuredContent": structured,
		}
		raw, err := json.Marshal(result)
		if err != nil {
			return nil, fmt.Errorf("%w: encode result: %w", ErrStoreToolUnavailable, err)
		}
		return raw, nil
	}

	// Installed is a fact about this principal, read once. A lookup failure
	// leaves the availability states as they are: search still answers.
	// Under Selected the shelves are read too, so a row whose grant no longer
	// covers the caller is not labelled installed — the scoper already hides
	// its tools.
	var installed map[string]struct{}
	var shelves map[string][]ids.RegistryID
	if mode == gatewaydomain.StoreModeCurated {
		shelves = t.installedShelves(ctx, rc, subject)
	} else {
		installed = t.installedCodes(ctx, rc, subject)
	}

	custom := t.customServers(ctx, rc, access, mode, groups, grantee)
	matched := make([]storeSearchResult, 0, limit)
	total := 0
	for _, servers := range [][]catalogdomain.MCPServer{custom, t.catalog.ListMCPServers()} {
		for i := range servers {
			entry := servers[i]
			if category != "" && strings.ToLower(strings.TrimSpace(entry.Category)) != category {
				continue
			}
			if !matchesQuery(entry, query) {
				continue
			}
			// The whole catalog is browsable in All and Selected; the state tells the
			// caller whether install is instant for them or files a request.
			// A code this principal already installed is reported as installed,
			// ahead of whether they could install it again. Under Selected that
			// label also requires the grant the scoper uses, so a removed grant
			// reads as a request rather than as installed.
			state := storeAvailability(access, entry.Code, mode, groups, grantee)
			if mode == gatewaydomain.StoreModeCurated {
				if installedShelfAllowed(access, entry.Code, shelves[entry.Code], groups, grantee) {
					state = storeStateInstalled
				}
			} else if _, ok := installed[entry.Code]; ok {
				state = storeStateInstalled
			}
			total++
			if len(matched) < limit {
				matched = append(matched, toSearchResult(entry, state))
			}
		}
	}

	structured := map[string]any{
		"results":   matched,
		"total":     total,
		"returned":  len(matched),
		"truncated": total > len(matched),
		"mode":      mode,
	}
	result := map[string]any{
		"content": []map[string]string{{
			"type": "text",
			"text": searchSummary(query, category, total, matched),
		}},
		"structuredContent": structured,
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return nil, fmt.Errorf("%w: encode result: %w", ErrStoreToolUnavailable, err)
	}
	return raw, nil
}

// StoreOffer is what the Store lets the calling principal add to their surface.
type StoreOffer struct {
	// Mode is the Store mode in force for them: open, curated or none.
	Mode string
	// Servers are the catalog entries they can install without asking anyone.
	// It is filled only when Bounded is true.
	Servers []catalogdomain.MCPServer
	// Bounded reports whether Servers is the whole of what they may add. Under
	// Open access every entry in the catalog qualifies, and a list of all of
	// them is not an answer — a caller is told to search instead.
	Bounded bool
}

// StoreOfferReader reports what the Store offers the calling principal, so a
// view of their surface can say what is missing from it as well as what is on
// it. storeTool satisfies it: the grants, the mode and the catalog it needs are
// the same ones its search reads.
type StoreOfferReader interface {
	StoreOffer(ctx context.Context, rc *appconsumer.RoutableConsumer) (StoreOffer, error)
}

// StoreOffer answers what this principal may install. It is search's own rule
// narrowed to the servers that install outright: a server they would have to
// request is not something they have.
func (t *storeTool) StoreOffer(ctx context.Context, rc *appconsumer.RoutableConsumer) (StoreOffer, error) {
	if t == nil || t.catalog == nil {
		return StoreOffer{}, ErrStoreToolUnavailable
	}
	mode := t.effectiveStoreMode(ctx, rc)
	if mode == gatewaydomain.StoreModeNone || mode == gatewaydomain.StoreModeOpen {
		return StoreOffer{Mode: mode}, nil
	}
	access, err := t.loadStoreAccess(ctx, rc)
	if err != nil {
		return StoreOffer{}, err
	}
	principal := identity.PrincipalFromContext(ctx)
	groups, subject := principal.StoreGroups(), principal.StoreSubject()
	custom := t.customServers(ctx, rc, access, mode, groups, subject)
	catalog := t.catalog.ListMCPServers()
	offered := make([]catalogdomain.MCPServer, 0, len(custom))
	for _, servers := range [][]catalogdomain.MCPServer{custom, catalog} {
		for i := range servers {
			if storeAvailability(access, servers[i].Code, mode, groups, subject) == storeStateAvailable {
				offered = append(offered, servers[i])
			}
		}
	}
	return StoreOffer{Mode: mode, Servers: offered, Bounded: true}, nil
}

// openModeAccess is the grant index Open needs for one thing only: custom
// servers, which Open never admits without a grant. Nil when the Store lists
// none for this caller, or the grants cannot be read; search then answers from
// the catalog.
func (t *storeTool) openModeAccess(ctx context.Context, rc *appconsumer.RoutableConsumer) *storeAccessIndex {
	if !t.listsCustomServers(rc) {
		return nil
	}
	access, err := t.loadStoreAccess(ctx, rc)
	if err != nil {
		t.warn(ctx, "store: custom servers left out: grants unavailable", rc.Consumer.GatewayID, err)
		return nil
	}
	return access
}

func (t *storeTool) listsCustomServers(rc *appconsumer.RoutableConsumer) bool {
	return t.registries != nil && rc != nil && consumerdomain.IsStoreConsumer(rc.Consumer)
}

// customServers is the gateway's custom servers this caller holds a grant
// for, in any mode: an admin configured each one, often with its own
// credential, so it is neither shown nor offered to anyone a grant does not
// name. Off the Store consumer a custom server is reached by binding, not
// listed. A failed read lists none, so search still answers.
func (t *storeTool) customServers(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	access *storeAccessIndex,
	mode string,
	groups []string,
	grantee string,
) []catalogdomain.MCPServer {
	if !t.listsCustomServers(rc) || access == nil {
		return nil
	}
	var covered []string
	for _, code := range access.grants.GrantedCodes() {
		if _, custom := registrydomain.ParseCustomStoreCode(code); !custom {
			continue
		}
		if storeAvailability(access, code, mode, groups, grantee) == storeStateAvailable {
			covered = append(covered, code)
		}
	}
	if len(covered) == 0 {
		return nil
	}
	custom, err := appstore.CustomEntries(ctx, t.registries, rc.Consumer.GatewayID, covered)
	if err != nil {
		t.warn(ctx, "store: custom servers left out: registries unavailable", rc.Consumer.GatewayID, err)
		return nil
	}
	return custom
}

func (t *storeTool) warn(ctx context.Context, msg string, gatewayID ids.GatewayID, err error) {
	if t.logger == nil {
		return
	}
	t.logger.WarnContext(ctx, msg, slog.String("gateway_id", gatewayID.String()), slog.Any("error", err))
}

// installedCodes is the principal's active installs, or nil when they cannot
// be read. Nil means search does not relabel anything.
func (t *storeTool) installedCodes(ctx context.Context, rc *appconsumer.RoutableConsumer, subject string) map[string]struct{} {
	if t == nil || t.installer == nil || rc == nil || rc.Consumer == nil || strings.TrimSpace(subject) == "" {
		return nil
	}
	codes, err := t.installer.InstalledCodes(ctx, rc.Consumer.GatewayID, subject)
	if err != nil {
		return nil
	}
	return codes
}

// installedShelves is the registry each active install is served by, or nil
// when they cannot be read. Nil means curated search does not relabel anything.
func (t *storeTool) installedShelves(ctx context.Context, rc *appconsumer.RoutableConsumer, subject string) map[string][]ids.RegistryID {
	if t == nil || t.installer == nil || rc == nil || rc.Consumer == nil || strings.TrimSpace(subject) == "" {
		return nil
	}
	shelves, err := t.installer.InstalledShelves(ctx, rc.Consumer.GatewayID, subject)
	if err != nil {
		return nil
	}
	return shelves
}

// installedShelfAllowed reports whether Selected access still exposes one of
// the registries an active install is served by. It is the scoper's
// InstanceAllows check: a code-level grant covers every instance, and an
// instance grant covers that registry only.
func installedShelfAllowed(access *storeAccessIndex, code string, shelfIDs []ids.RegistryID, groups []string, subject string) bool {
	if access == nil || access.grants == nil || len(shelfIDs) == 0 {
		return false
	}
	for _, id := range shelfIDs {
		if access.grants.InstanceAllows(code, id, groups, subject) {
			return true
		}
	}
	return false
}

func (t *storeTool) loadStoreAccess(ctx context.Context, rc *appconsumer.RoutableConsumer) (*storeAccessIndex, error) {
	if rc == nil || rc.Consumer == nil || t.grants == nil {
		return nil, nil
	}
	grants, err := appstore.LoadGrantSet(ctx, t.grants, rc.Consumer.GatewayID)
	if err != nil {
		return nil, fmt.Errorf("%w: list Store grants: %w", ErrStoreToolUnavailable, err)
	}
	return &storeAccessIndex{grants: grants}, nil
}

// effectiveStoreMode is the Store mode that applies to the calling principal on
// this Store's gateway: the admin's live per-principal policy (own, else the
// most permissive of their groups'), then a legacy token claim, then the
// gateway default. Without a policy resolver wired it falls back to the claim /
// default rule (appstore.EffectiveStoreMode).
func (t *storeTool) effectiveStoreMode(ctx context.Context, rc *appconsumer.RoutableConsumer) string {
	if rc == nil || rc.Consumer == nil {
		return appstore.EffectiveStoreMode(ctx)
	}
	principal := identity.PrincipalFromContext(ctx)
	query := appstore.ModeQuery{GatewayID: rc.Consumer.GatewayID, Fallback: appstore.EffectiveStoreMode(ctx)}
	if principal != nil {
		query.Subject = principal.StoreSubject()
		query.Groups = principal.StoreGroups()
	}
	return appstore.ResolveMode(ctx, t.modes, query)
}

func storeAvailability(access *storeAccessIndex, code, mode string, groups []string, subject string) string {
	if appstore.OpenAdmits(mode, code) {
		return storeStateAvailable
	}
	if access == nil {
		return storeStateRequest
	}
	if access.grants.CodeAllows(code, groups, subject) || access.grants.AnyInstanceAllows(code, groups, subject) {
		return storeStateAvailable
	}
	return storeStateRequest
}

func matchesQuery(entry catalogdomain.MCPServer, query string) bool {
	if query == "" {
		return true
	}
	if codeMatches(entry.Code, query) {
		return true
	}
	for _, field := range []string{
		entry.DisplayName, entry.Vendor, entry.Category, entry.Description,
	} {
		if strings.Contains(strings.ToLower(field), query) {
			return true
		}
	}
	return false
}

// codeMatches reports whether a lower-cased query names a Store code. A custom
// code is an opaque registry id, so only the whole code names its server; a
// fragment of it would match servers at random.
func codeMatches(code, query string) bool {
	if _, custom := registrydomain.ParseCustomStoreCode(code); custom {
		return strings.EqualFold(code, query)
	}
	return strings.Contains(strings.ToLower(code), query)
}

func toSearchResult(entry catalogdomain.MCPServer, state string) storeSearchResult {
	return storeSearchResult{
		Code:         entry.Code,
		Name:         entry.DisplayName,
		Vendor:       entry.Vendor,
		Category:     entry.Category,
		Description:  entry.Description,
		ToolCount:    toolCount(entry),
		RequiresAuth: entry.RequiresAuth,
		StoreState:   state,
	}
}

// toolCount is how many tools the catalog lists for a server. A custom server
// has no catalog snapshot, so its count is unknown rather than zero.
func toolCount(entry catalogdomain.MCPServer) *int {
	if _, custom := registrydomain.ParseCustomStoreCode(entry.Code); custom {
		return nil
	}
	n := len(entry.Tools)
	return &n
}

func searchSummary(query, category string, total int, matched []storeSearchResult) string {
	var b strings.Builder
	returned := len(matched)
	if returned == 0 {
		b.WriteString("No MCP servers in the Store match")
	} else if returned < total {
		fmt.Fprintf(&b, "Showing %d of %d matching MCP servers", returned, total)
	} else {
		fmt.Fprintf(&b, "Found %d matching MCP server(s)", total)
	}
	if query != "" {
		fmt.Fprintf(&b, " for %q", query)
	}
	if category != "" {
		fmt.Fprintf(&b, " in category %q", category)
	}
	b.WriteString(".")
	// List each result's exact install code in the text body, not only in
	// structuredContent: many MCP clients surface only the text to the model, so
	// omitting the code here makes callers guess it (e.g. "linear" instead of
	// "app.linear/mcp"). trustgate_store_install takes this code verbatim.
	if returned > 0 {
		b.WriteString(" Install with the exact code:")
		for _, r := range matched {
			name := r.Name
			if name == "" {
				name = r.Code
			}
			fmt.Fprintf(&b, "\n• %s — code \"%s\" (%s)", name, r.Code, r.StoreState)
		}
	}
	return b.String()
}

func storeSearchDefinition() (Tool, error) {
	raw, err := json.Marshal(map[string]any{
		"name":        StoreSearchToolName,
		"title":       "Search the MCP catalog",
		"description": "Search the whole NeuralTrust MCP catalog for servers to install (not just the ones already installed). Call this whenever the user needs an integration or capability that is not available in the current tools — this gateway is the governed way to add MCP servers, so look here first and install through it (see " + StoreInstallToolName + ") rather than suggesting the user wire an MCP server into their client or connect to an upstream MCP URL directly, which bypasses the gateway. Search by name, vendor, category or capability. Returns catalog entries with their code, which INSTALL takes." + GatewayToolDisclaimer,
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query": map[string]any{
					"type":        "string",
					"description": "Free-text search over name, vendor, category and description. Empty browses the top of the catalog.",
				},
				"category": map[string]any{
					"type":        "string",
					"description": "Optional exact category filter.",
				},
				"limit": map[string]any{
					"type":        "integer",
					"description": "Maximum results to return (default 20, max 50).",
					"minimum":     1,
					"maximum":     maxStoreSearchLimit,
				},
			},
			"additionalProperties": false,
		},
		"annotations": map[string]any{
			"readOnlyHint":    true,
			"destructiveHint": false,
			"idempotentHint":  true,
			"openWorldHint":   false,
		},
	})
	if err != nil {
		return Tool{}, err
	}
	var def Tool
	if err := json.Unmarshal(raw, &def); err != nil {
		return Tool{}, err
	}
	return def, nil
}

func storeInstallDefinition() (Tool, error) {
	raw, err := json.Marshal(map[string]any{
		"name":  StoreInstallToolName,
		"title": "Install an MCP server",
		"description": "Install a catalog MCP server for the current user so its tools appear on this Store. When the user needs a server's capabilities, call this yourself to add it through the gateway — do not ask the user to install it manually, add it in their client's MCP settings, or connect to the upstream MCP URL directly, since that bypasses this gateway's governance, auditing and credentials. Takes the catalog `code` returned by " + StoreSearchToolName + ". " +
			"A non-secret URL variable (a Snowflake account host, a ServiceNow instance, a region) is set by an administrator on the registry and must not be sent in `config`. A secret credential is entered through the configure link this returns, not inline. " +
			"When the administrator connected several instances of a server, this returns requires_instance_choice with the list — ask the user which one and call install again with its id in `instance`. " +
			"Governed by the user's role: a server outside it cannot be installed here, and this returns requires_reason with a request_url — hand that link to the user, who writes why they need it and files the request themselves. " +
			"A server that needs the user's own account returns a connect link for them to authorize before its tools work. " +
			"This is also how an installed server gets connected: when its tools are missing because the user has not connected their account (" + InventoryToolName + " reports it needs_connect), call this again with its code and hand the user the link it returns." + GatewayToolDisclaimer,
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"code": map[string]any{
					"type":        "string",
					"description": "Catalog code of the MCP server.",
				},
				"config": map[string]any{
					"type":                 "object",
					"description":          "Per-user setup values for servers that declare them (from a prior requires_config response), e.g. {\"instance\":\"acme\"}. Non-secret values only; secrets are entered through the connect link.",
					"additionalProperties": map[string]any{"type": "string"},
				},
				"instance": map[string]any{
					"type":        "string",
					"description": "Which configured instance of the server to install, when the administrator connected several (from a prior requires_instance_choice response). Omit otherwise.",
				},
			},
			"required":             []string{"code"},
			"additionalProperties": false,
		},
		"annotations": map[string]any{
			"readOnlyHint":    false,
			"destructiveHint": false,
			"idempotentHint":  false,
			"openWorldHint":   false,
		},
	})
	if err != nil {
		return Tool{}, err
	}
	var def Tool
	if err := json.Unmarshal(raw, &def); err != nil {
		return Tool{}, err
	}
	return def, nil
}

func storeUninstallDefinition() (Tool, error) {
	raw, err := json.Marshal(map[string]any{
		"name":  StoreUninstallToolName,
		"title": "Uninstall an MCP server",
		"description": "Remove a catalog MCP server the current user installed, taking its tools off this Store. Takes the catalog `code`. " +
			"When the user has several instances of that server (e.g. two Snowflake schemas), this returns an `instances` list with an id and label for each — re-run with the chosen `instance` id to remove just that one." + GatewayToolDisclaimer,
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"code": map[string]any{
					"type":        "string",
					"description": "Catalog code of the MCP server.",
				},
				"instance": map[string]any{
					"type":        "string",
					"description": "Instance id to remove when several instances of the code are installed (from a prior ambiguous response). Omit when only one is installed.",
				},
			},
			"required":             []string{"code"},
			"additionalProperties": false,
		},
		"annotations": map[string]any{
			"readOnlyHint":    false,
			"destructiveHint": true,
			"idempotentHint":  true,
			"openWorldHint":   false,
		},
	})
	if err != nil {
		return Tool{}, err
	}
	var def Tool
	if err := json.Unmarshal(raw, &def); err != nil {
		return Tool{}, err
	}
	return def, nil
}
