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
	"fmt"
	"log/slog"
	"strings"

	snapshotpb "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot/proto"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
)

// SealingKeyStore holds the keys that open sealed snapshot credentials.
// *configsync.SealingKeys satisfies it.
type SealingKeyStore interface {
	Missing(kids []string) []string
	Add(keys ...crypto.SealingKey) error
}

// SetSealingKeys makes the client announce that it opens sealed credentials
// and fetch the keys a pulled snapshot needs into keys. Without it the
// control plane keeps serving credentials in clear.
func (c *Client) SetSealingKeys(keys SealingKeyStore) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sealingKeys = keys
}

func (c *Client) sealingStore() SealingKeyStore {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sealingKeys
}

func (c *Client) acceptsSealed() bool { return c.sealingStore() != nil }

// ensureSealingKeys fetches the keys of the sealed values in raw that the
// plane does not hold yet, at most once per snapshot version once a fetch
// succeeds, so a failed fetch is retried on the next pull and a value
// that only looks sealed cannot make every pull call the control plane. A key
// still missing afterwards is left to the decoder, which refuses the
// snapshot only when a credential needs it.
func (c *Client) ensureSealingKeys(ctx context.Context, raw []byte, version string) {
	keys := c.sealingStore()
	if keys == nil {
		return
	}
	missing := keys.Missing(crypto.SnapshotSealedKIDs(raw))
	if len(missing) == 0 {
		return
	}
	c.mu.Lock()
	tried := c.sealingTriedVersion == version
	c.mu.Unlock()
	if tried {
		return
	}
	if err := c.fetchSealingKeys(ctx, keys); err != nil {
		c.logger.WarnContext(ctx, "configsync: fetch sealing keys",
			slog.String("component", component),
			slog.String("version", version),
			slog.String("missing_kids", strings.Join(missing, ",")),
			slog.Any("error", err))
		return
	}
	c.mu.Lock()
	c.sealingTriedVersion = version
	c.mu.Unlock()
	if still := keys.Missing(missing); len(still) > 0 {
		c.logger.WarnContext(ctx, "configsync: control plane holds no key for sealed snapshot values",
			slog.String("component", component),
			slog.String("version", version),
			slog.String("missing_kids", strings.Join(still, ",")))
	}
}

func (c *Client) fetchSealingKeys(ctx context.Context, keys SealingKeyStore) error {
	resp, err := c.cli.GetSealingKeys(ctx, &snapshotpb.GetSealingKeysRequest{InstanceId: c.instanceID})
	if err != nil {
		return fmt.Errorf("configsync: get sealing keys: %w", err)
	}
	received := make([]crypto.SealingKey, 0, len(resp.GetKeys()))
	for _, k := range resp.GetKeys() {
		received = append(received, crypto.SealingKey{KID: k.GetKid(), Key: k.GetKey(), Root: k.GetRoot(), GatewayID: k.GetGatewayId()})
	}
	if err := keys.Add(received...); err != nil {
		return fmt.Errorf("configsync: keep sealing keys: %w", err)
	}
	return nil
}
