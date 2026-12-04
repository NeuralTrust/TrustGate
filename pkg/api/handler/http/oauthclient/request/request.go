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

// CreateOAuthClientRequest registers a confidential OAuth client.
type CreateOAuthClientRequest struct {
	// Name labels the client in the console and on the consent page.
	Name string `json:"name" example:"Microsoft 365 Copilot"`
	// Kind is what the client is for. It fixes the redirect URIs.
	Kind string `json:"kind" example:"m365_copilot" enums:"m365_copilot"`
}
