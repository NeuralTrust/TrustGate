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
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"

	"go.opentelemetry.io/otel/attribute"

	"github.com/NeuralTrust/TrustGate/pkg/common/otelcount"
	snapshotpb "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot/proto"
	"github.com/NeuralTrust/TrustGate/pkg/infra/configsync/sealingkeys"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
)

const sealingKeysFetchedMetric = "trustgate.configsync.sealing_keys_fetched"

// SealingKeyStore holds the keys that open sealed snapshot credentials.
// *sealingkeys.Keys satisfies it.
type SealingKeyStore interface {
	Missing(kids []string) []string
	Replace(keys ...crypto.SealingKey) error
}

// SetSealingKeys makes the client announce that it opens sealed credentials
// and fetch the keys a pulled snapshot needs into keys. Without it, or with a
// nil store, the control plane keeps serving credentials in clear.
func (c *Client) SetSealingKeys(keys SealingKeyStore) {
	if keys == nil {
		return
	}
	if v := reflect.ValueOf(keys); v.Kind() == reflect.Pointer && v.IsNil() {
		return
	}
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

// ensureSealingKeys fetches the keys when a sealed value in raw names a key
// id the plane does not hold. It runs on pulls that return a new snapshot
// only, so a key a lagging control-plane replica did not hand out is
// requested again on the next pull, and a value that only looks sealed stops
// costing calls once the snapshot is applied. A key still missing is left to
// the decoder, which refuses the snapshot only when a credential needs that key.
func (c *Client) ensureSealingKeys(ctx context.Context, raw []byte, version string) {
	keys := c.sealingStore()
	if keys == nil {
		return
	}
	missing := keys.Missing(crypto.SnapshotSealedKIDs(raw))
	if len(missing) == 0 {
		return
	}
	if !c.refreshSealingKeys(ctx, keys, version, strings.Join(missing, ",")) {
		return
	}
	if still := keys.Missing(missing); len(still) > 0 {
		c.countSealingFetch(ctx, "missing")
		c.logger.WarnContext(ctx, "configsync: control plane holds no key for sealed snapshot values",
			slog.String("component", component),
			slog.String("version", version),
			slog.String("missing_kids", strings.Join(still, ",")))
		return
	}
	c.countSealingFetch(ctx, "ok")
}

// RecoverDecode fetches the keys again when a pulled snapshot could not be
// decoded because a sealed value did not open with the keys held: material
// replaced under the same key id, or keys persisted for another gateway. The
// worker calls it at most once per pull and decodes again when it reports
// true.
func (c *Client) RecoverDecode(ctx context.Context, err error) bool {
	keys := c.sealingStore()
	if keys == nil || (!errors.Is(err, crypto.ErrSealedOpen) && !errors.Is(err, crypto.ErrUnknownSealingKey)) {
		return false
	}
	if !c.refreshSealingKeys(ctx, keys, "", "") {
		return false
	}
	c.countSealingFetch(ctx, "recovered")
	return true
}

// refreshSealingKeys replaces the held keys with the control plane's answer
// and reports whether they are in use. Keys that could not be written to disk
// still are: that failure has its own outcome, since the control plane
// answered.
func (c *Client) refreshSealingKeys(ctx context.Context, keys SealingKeyStore, version, missing string) bool {
	err := c.fetchSealingKeys(ctx, keys)
	if err == nil {
		return true
	}
	if errors.Is(err, sealingkeys.ErrNotPersisted) {
		c.countSealingFetch(ctx, "persist_error")
		c.logger.WarnContext(ctx, "configsync: persist sealing keys",
			slog.String("component", component),
			slog.String("version", version),
			slog.Any("error", err))
		return true
	}
	c.countSealingFetch(ctx, "error")
	c.logger.WarnContext(ctx, "configsync: fetch sealing keys",
		slog.String("component", component),
		slog.String("version", version),
		slog.String("missing_kids", missing),
		slog.Any("error", err))
	return false
}

func (c *Client) countSealingFetch(ctx context.Context, outcome string) {
	otelcount.Add(ctx, "trustgate/configsync", sealingKeysFetchedMetric,
		"GetSealingKeys calls a data plane made for keys a snapshot needs, by outcome", 1,
		attribute.String("outcome", outcome))
}

func (c *Client) fetchSealingKeys(ctx context.Context, keys SealingKeyStore) error {
	resp, err := c.cli.GetSealingKeys(ctx, &snapshotpb.GetSealingKeysRequest{InstanceId: c.instanceID})
	if err != nil {
		return fmt.Errorf("configsync: get sealing keys: %w", err)
	}
	received := make([]crypto.SealingKey, 0, len(resp.GetKeys()))
	for _, k := range resp.GetKeys() {
		received = append(received, crypto.SealingKey{KID: k.GetKid(), Key: k.GetKey(), Root: k.GetRoot(), OwnPlane: k.GetOwnPlane(), GatewayID: k.GetGatewayId()})
	}
	if err := keys.Replace(received...); err != nil {
		return fmt.Errorf("configsync: keep sealing keys: %w", err)
	}
	return nil
}
