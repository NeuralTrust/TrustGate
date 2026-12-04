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

package response

import "time"

type Grant struct {
	CatalogCode string   `json:"catalog_code"`
	RegistryID  string   `json:"registry_id,omitempty"`
	Groups      []string `json:"groups"`
	Users       []string `json:"users"`
}

type Grants struct {
	Items []Grant `json:"items"`
	Total int     `json:"total"`
}

type Policy struct {
	PrincipalType string `json:"principal_type"`
	PrincipalID   string `json:"principal_id"`
	Mode          string `json:"mode"`
}

type Policies struct {
	Items []Policy `json:"items"`
	Total int      `json:"total"`
}

type InstanceChoice struct {
	RegistryID string `json:"registry_id"`
	Name       string `json:"name"`
}

type Install struct {
	Code               string `json:"code"`
	Name               string `json:"name"`
	Status             string `json:"status,omitempty"`
	InstanceID         string `json:"instance_id,omitempty"`
	Pending            bool   `json:"pending"`
	AlreadyInstalled   bool   `json:"already_installed"`
	RequiresAuth       bool   `json:"requires_auth"`
	RequiresConfig     bool   `json:"requires_config"`
	RequiresAdminSetup bool   `json:"requires_admin_setup"`
	// RequiresReason is an install the caller must ask about first: it is outside
	// the user's access, so it files a request an approver decides on, and the
	// requester's words are what they read. A caller whose view of the access
	// level was stale asked for an install and gets this instead of a refusal.
	RequiresReason         bool             `json:"requires_reason"`
	RequiresInstanceChoice bool             `json:"requires_instance_choice"`
	InstanceChoices        []InstanceChoice `json:"instance_choices,omitempty"`
	// RegistryID is the configured instance the install is pinned to: the one
	// the request named, or the one picked among several. It is absent when
	// the code has a single instance, which the code alone names.
	RegistryID string `json:"registry_id,omitempty"`
	// UserHeadersSaved is true once the user_header_values sent with the
	// install were stored for the installing person, and absent otherwise.
	UserHeadersSaved bool `json:"user_headers_saved,omitempty"`
}

type PrincipalInstall struct {
	InstanceID  string `json:"instance_id"`
	Code        string `json:"code"`
	Name        string `json:"name"`
	RegistryID  string `json:"registry_id,omitempty"`
	Registry    string `json:"registry,omitempty"`
	Status      string `json:"status"`
	InstalledBy string `json:"installed_by,omitempty"`
	// NeedsConfig names the per-user values this installation is still missing.
	// An approved request is recorded the moment the approver says yes, before
	// anyone has asked the requester for their own account URL — the row reads
	// as installed while its first tool call cannot resolve the server's URL.
	NeedsConfig []string `json:"needs_config,omitempty"`
	// UserHeaders is the state of the per-user headers the server declares.
	// Never a value: this view also answers an admin previewing a user.
	UserHeaders []UserHeaderField `json:"user_headers,omitempty"`
	// NeedsUserHeaders names the required per-user headers the user has no
	// usable value for; calls to the server fail until they enter them.
	NeedsUserHeaders []string  `json:"needs_user_headers,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// UserHeaderField is one per-user header as its owner manages it.
type UserHeaderField struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required"`
	Secret      bool   `json:"secret"`
	// Set reports whether a value is stored.
	Set bool `json:"set"`
	// Rejected reports that the upstream refused the stored value (or it can no
	// longer be read), so it has to be entered again.
	Rejected bool `json:"rejected"`
	// Value is the stored value of a non-secret header, returned only to its
	// owner on the self-service route. Never present for a secret header.
	Value     string     `json:"value,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

// UserHeaderServer is one installed server whose upstream needs the caller's
// own header values.
type UserHeaderServer struct {
	RegistryID string            `json:"registry_id"`
	Registry   string            `json:"registry"`
	Code       string            `json:"code"`
	Fields     []UserHeaderField `json:"fields"`
	// Missing names the required headers without a usable value.
	Missing []string `json:"missing,omitempty"`
}

// UserHeaderServers lists the caller's servers with per-user headers.
type UserHeaderServers struct {
	Servers []UserHeaderServer `json:"servers"`
}

type PrincipalConnection struct {
	Provider   string `json:"provider"`
	Code       string `json:"code,omitempty"`
	RegistryID string `json:"registry_id"`
	Registry   string `json:"registry"`
	// Shared is an instance with one account for everyone, which only an
	// administrator connects and disconnects.
	Shared         bool       `json:"shared"`
	Linked         bool       `json:"linked"`
	AccountRef     string     `json:"account_ref,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	NeedsReconnect bool       `json:"needs_reconnect"`
}

type Principal struct {
	PrincipalSub string                `json:"principal_sub"`
	Installs     []PrincipalInstall    `json:"installs"`
	Connections  []PrincipalConnection `json:"connections"`
}

// PrincipalConnectLink is a connect ticket for one user's own account on one
// Store server. Like a consumer's, the URL is composed by the caller from the
// gateway's public MCP host and consumer_path: the admin API answers on another
// host and only the MCP one serves the connect page.
type PrincipalConnectLink struct {
	Ticket       string    `json:"ticket"`
	ConsumerPath string    `json:"consumer_path"`
	ConnectPath  string    `json:"connect_path"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// PrincipalConfigureLink is the hosted form for one user's own settings on one
// server. The URL is composed by the caller from the gateway's public MCP host
// and consumer_path, as for the connect link.
type PrincipalConfigureLink struct {
	Ticket        string    `json:"ticket"`
	ConsumerPath  string    `json:"consumer_path"`
	ConfigurePath string    `json:"configure_path"`
	ExpiresAt     time.Time `json:"expires_at"`
}

type PendingRequest struct {
	InstanceID   string `json:"instance_id"`
	PrincipalSub string `json:"principal_sub"`
	Code         string `json:"code"`
	Name         string `json:"name"`
	InstalledBy  string `json:"installed_by,omitempty"`
	// Reason is why the requester asked for the server, in their own words.
	// Omitted when they gave none.
	Reason string `json:"reason,omitempty"`
	// RequesterGroups are the groups the requester carried when they filed, and
	// the only ones an approval may grant instead of the person.
	RequesterGroups []string  `json:"requester_groups,omitempty"`
	RequestedAt     time.Time `json:"requested_at"`
	// ServerDeleted marks a request whose server was deleted: approving it fails
	// with stale_request, so the only decision left is to deny it.
	ServerDeleted bool `json:"server_deleted"`
}

type PendingRequests struct {
	Items []PendingRequest `json:"items"`
	Total int              `json:"total"`
}

type DecidedRequest struct {
	InstanceID   string `json:"instance_id"`
	PrincipalSub string `json:"principal_sub"`
	Code         string `json:"code"`
	Name         string `json:"name"`
	RegistryID   string `json:"registry_id,omitempty"`
	// Reason is what the requester wrote when they asked, kept with the verdict.
	Reason      string    `json:"reason,omitempty"`
	Decision    string    `json:"decision"`
	DecidedBy   string    `json:"decided_by,omitempty"`
	DecidedAt   time.Time `json:"decided_at"`
	RequestedAt time.Time `json:"requested_at"`
}

type History struct {
	Items []DecidedRequest `json:"items"`
	Total int              `json:"total"`
}
