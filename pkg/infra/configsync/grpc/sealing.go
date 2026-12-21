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

package grpc

import (
	"context"
	"log/slog"

	snapshotpb "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot/proto"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// SealingKeySource hands out the keys data planes use to open sealed
// credentials. *crypto.SealingKeyring satisfies it.
type SealingKeySource interface {
	RootKeys() []crypto.SealingKey
	GatewayKeys(gatewayID string) ([]crypto.SealingKey, error)
}

// WithSealing turns sealing on for the snapshots this service serves: data
// planes that announce accepts_sealed_credentials, for a scope that may hold
// keys, get the snapshot as compiled and their keys through GetSealingKeys;
// every other one gets a copy with the credentials opened by unsealer, pulled
// only as a single blob. With either argument nil the option does nothing, so
// half of the wiring can never serve sealed bytes to a plane without keys.
func WithSealing(keys SealingKeySource, unsealer SnapshotUnsealer) ServiceOption {
	return func(s *Service) {
		if keys == nil || unsealer == nil {
			return
		}
		s.sealing = keys
		s.clear = newClearVariants(unsealer)
	}
}

// sealingScope returns the scope whose keys the caller may hold: "" for the
// unscoped in-cluster data plane on the private listener, the gateway id for
// a token bound to one gateway. ok is false for any other caller, such as a
// legacy scope claim or the shared token on the public listener, which is
// served no keys and credentials in clear.
func sealingScope(ctx context.Context) (scope string, ok bool) {
	scope = ScopeFromContext(ctx)
	if scope == "" {
		return "", !onPublicListener(ctx)
	}
	identity, _ := IdentityFromContext(ctx)
	return scope, identity.InstanceScoped
}

// GetSealingKeys returns the current and previous keys of the caller's own
// scope: the hosted roots for the unscoped in-cluster plane, the gateway's
// keys for a plane bound to one gateway. A revoked token is refused like on
// GetFragments, and the roots never leave through the public listener, even
// while it only observes. The response is never logged.
func (s *Service) GetSealingKeys(ctx context.Context, req *snapshotpb.GetSealingKeysRequest) (*snapshotpb.SealingKeys, error) {
	identity, _ := IdentityFromContext(ctx)
	if s.revoked(identity) {
		return nil, errInvalidToken
	}
	resp := &snapshotpb.SealingKeys{}
	if s.sealing == nil {
		return resp, nil
	}
	if ScopeFromContext(ctx) == "" && onPublicListener(ctx) {
		return nil, status.Error(codes.PermissionDenied, "sealing roots are served only on the private listener")
	}
	scope, ok := sealingScope(ctx)
	if !ok {
		return resp, nil
	}
	keys, err := s.keysFor(scope)
	if err != nil {
		s.logger.WarnContext(ctx, "configsync: derive sealing keys",
			slog.String("component", component),
			slog.String("scope", scope),
			slog.String("instance_id", req.GetInstanceId()),
			slog.Any("error", err))
		return nil, status.Error(codes.Internal, "sealing keys unavailable")
	}
	for _, k := range keys {
		resp.Keys = append(resp.Keys, &snapshotpb.SealingKey{Kid: k.KID, Key: k.Key, Root: k.Root, GatewayId: k.GatewayID, OwnPlane: k.OwnPlane})
	}
	return resp, nil
}

func (s *Service) keysFor(scope string) ([]crypto.SealingKey, error) {
	if scope == "" {
		return s.sealing.RootKeys(), nil
	}
	return s.sealing.GatewayKeys(scope)
}
