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

// SealingKeySource hands out the keys a data plane of a scope may hold.
// *crypto.SealingKeyring satisfies it.
type SealingKeySource interface {
	KeysFor(scope string) ([]crypto.SealingKey, error)
}

// WithSealing makes GetSealingKeys hand out the keys that open the
// credentials the control plane seals. Without it no keys are served.
func WithSealing(keys SealingKeySource) ServiceOption {
	return func(s *Service) {
		s.sealing = keys
	}
}

// sealingScope returns the scope whose keys the caller may hold: "" for the
// unscoped in-cluster data plane, the gateway id for a token bound to one
// gateway. ok is false for any other scope, such as a legacy scope claim,
// which is served no keys and credentials in clear.
func sealingScope(ctx context.Context) (scope string, ok bool) {
	scope = ScopeFromContext(ctx)
	if scope == "" {
		return "", true
	}
	identity, _ := IdentityFromContext(ctx)
	return scope, identity.InstanceScoped
}

// GetSealingKeys returns the current and previous keys of the caller's own
// scope. A revoked token is refused like on GetFragments, and the roots never
// leave through the public listener, even while it only observes. The response
// is never logged.
func (s *Service) GetSealingKeys(ctx context.Context, req *snapshotpb.GetSealingKeysRequest) (*snapshotpb.SealingKeys, error) {
	identity, _ := IdentityFromContext(ctx)
	if s.revoked(identity) {
		return nil, errInvalidToken
	}
	resp := &snapshotpb.SealingKeys{}
	if s.sealing == nil {
		return resp, nil
	}
	scope, ok := sealingScope(ctx)
	if !ok {
		return resp, nil
	}
	if scope == "" && onPublicListener(ctx) {
		return nil, status.Error(codes.PermissionDenied, "sealing roots are served only on the private listener")
	}
	keys, err := s.sealing.KeysFor(scope)
	if err != nil {
		s.logger.WarnContext(ctx, "configsync: derive sealing keys",
			slog.String("component", component),
			slog.String("scope", scope),
			slog.String("instance_id", req.GetInstanceId()),
			slog.Any("error", err))
		return nil, status.Error(codes.Internal, "sealing keys unavailable")
	}
	for _, k := range keys {
		resp.Keys = append(resp.Keys, &snapshotpb.SealingKey{Kid: k.KID, Key: k.Key, Root: k.Root, GatewayId: k.GatewayID})
	}
	return resp, nil
}
