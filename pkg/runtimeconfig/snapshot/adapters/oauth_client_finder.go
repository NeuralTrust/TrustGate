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

package adapters

import (
	"context"
	"slices"

	domain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/readmodel"
	configsync "github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/sync"
)

// oauthClientFinder serves the confidential OAuth clients from the config
// snapshot, the read side of a data plane with no database. Clients are
// registered, rotated and revoked on the control plane only.
type oauthClientFinder struct {
	store configsync.ConfigStore[*readmodel.Snapshot]
}

// NewOAuthClientFinder wires the snapshot-backed client lookup.
func NewOAuthClientFinder(store configsync.ConfigStore[*readmodel.Snapshot]) domain.Finder {
	return &oauthClientFinder{store: store}
}

// FindByClientID returns a copy of the client, or nil when the snapshot holds
// none under that id. An unloaded snapshot holds no client, so a plane refuses
// every confidential client until its first snapshot arrives.
func (f *oauthClientFinder) FindByClientID(_ context.Context, clientID string) (*domain.Client, error) {
	if !domain.IsClientID(clientID) {
		return nil, nil
	}
	snap, ok := snapshotFrom(f.store)
	if !ok {
		return nil, nil
	}
	c := snap.OAuthClient(clientID)
	if c == nil {
		return nil, nil
	}
	clone := *c
	clone.RedirectURIs = slices.Clone(c.RedirectURIs)
	return &clone, nil
}
