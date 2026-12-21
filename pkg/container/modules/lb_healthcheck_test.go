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

package modules

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	appauth "github.com/NeuralTrust/TrustGate/pkg/app/auth"
	appoauth "github.com/NeuralTrust/TrustGate/pkg/app/oauth"
	authdomain "github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/adapters"
	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/readmodel"
	configsync "github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/sync"
)

// A data-plane pod with no config snapshot fails readiness and cannot register
// OAuth clients; publishing a snapshot fixes both at once. This is the state a
// new pod is in while it cannot reach the control plane.
func TestDataPlaneRegistrationFollowsSnapshotReadiness(t *testing.T) {
	t.Parallel()
	store := configsync.NewMemoryStore[*readmodel.Snapshot]()
	defaultIdP := appauth.BuildDefaultIdP(appauth.DefaultIdPConfig{Issuer: "https://idp.example.com", ClientID: "platform-client"})
	finder := appauth.NewCredentialFinder(adapters.NewAuthRepository(store), cache.NewTTLMapManager(time.Minute), slog.New(slog.DiscardHandler), defaultIdP)
	metadata := appoauth.NewMetadataService(finder, nil, nil, nil)
	ready := configsync.ReadinessCheck(store)
	register := func() error {
		_, err := metadata.RegisterClient(context.Background(), "https://gw.example.com", appoauth.RegisterRequest{
			RedirectURIs: []string{"https://client.example.com/cb"},
		})
		return err
	}

	if err := ready(context.Background()); !errors.Is(err, configsync.ErrNotReady) {
		t.Fatalf("readiness without a snapshot = %v, want ErrNotReady", err)
	}
	if err := register(); !errors.Is(err, authdomain.ErrNotFound) {
		t.Fatalf("registration without a snapshot = %v, want %v", err, authdomain.ErrNotFound)
	}

	store.Swap(&configsync.Versioned[*readmodel.Snapshot]{Version: "v1", Snapshot: &readmodel.Snapshot{}})

	if err := ready(context.Background()); err != nil {
		t.Fatalf("readiness with a snapshot = %v, want ready", err)
	}
	if err := register(); err != nil {
		t.Fatalf("registration with a snapshot = %v, want success", err)
	}
}
