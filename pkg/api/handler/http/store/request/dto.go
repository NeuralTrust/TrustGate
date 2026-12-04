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

package request

type SetGrant struct {
	CatalogCode string   `json:"catalog_code"`
	RegistryID  string   `json:"registry_id"`
	Groups      []string `json:"groups"`
	Users       []string `json:"users"`
}

type SetPolicy struct {
	PrincipalType string `json:"principal_type"`
	PrincipalID   string `json:"principal_id"`
	Mode          string `json:"mode"`
}

type Install struct {
	PrincipalSub string   `json:"principal_sub"`
	Code         string   `json:"code"`
	Groups       []string `json:"groups"`
	InstanceID   string   `json:"instance_id"`
	// Reason is why the user wants the server, in their own words. Kept only on
	// a request an approver has to decide, and shown to them there.
	Reason string `json:"reason"`
	// UserHeaderValues are the installing person's own values for the headers
	// the instance asks each user for (header name to value), so one Connect
	// installs and enrolls. Only the signed-in person may send them, for
	// themselves, and only with instance_id; they are checked before the
	// install is recorded and never echoed back.
	UserHeaderValues map[string]string `json:"user_header_values,omitempty"`
}

// ConnectLink asks for the link one user opens to sign in to a Store server
// with their own account. Only the caller's own subject is accepted: the ticket
// it mints completes OAuth as that principal, so nobody may ask for someone
// else's.
type ConnectLink struct {
	PrincipalSub string   `json:"principal_sub"`
	Code         string   `json:"code"`
	Groups       []string `json:"groups"`
	// InstanceID pins the link to one installed instance of Code, for a server
	// the gateway holds more than once. Empty opens the code's own card.
	InstanceID string `json:"instance_id"`
	// ResumeURL is where the connect page sends the user once their account is
	// connected — the Portal screen they came from. An absolute https URL;
	// empty leaves them on the page.
	ResumeURL string `json:"resume_url"`
}

// ConfigureLink asks for the hosted form one user fills in to finish setting up
// a server they hold. Like ConnectLink it is only ever minted for the caller
// themselves: the form writes that principal's own values.
type ConfigureLink struct {
	PrincipalSub string   `json:"principal_sub"`
	Code         string   `json:"code"`
	InstanceID   string   `json:"instance_id"`
	Groups       []string `json:"groups"`
}

type Decide struct {
	PrincipalSub string `json:"principal_sub"`
	Code         string `json:"code"`
	InstanceID   string `json:"instance_id"`
	GrantToGroup string `json:"grant_to_group"`
}

// SetUserHeaders carries the values a user enters for one server's per-user
// headers, by header name. A header sent empty keeps the stored value.
type SetUserHeaders struct {
	Values map[string]string `json:"values"`
}
