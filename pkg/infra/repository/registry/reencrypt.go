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

package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	vaultdomain "github.com/NeuralTrust/TrustGate/pkg/domain/vault"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	"github.com/NeuralTrust/TrustGate/pkg/infra/database"
	"github.com/jackc/pgx/v5"
)

// storedCredentials are the registry columns that hold encrypted credentials,
// as they are stored.
type storedCredentials struct {
	auth            *string
	providerOptions []byte
	mcpTarget       []byte
	a2aTarget       []byte
}

// ReencryptCredentials moves every registry credential onto the current key. A
// registry with a credential no key opens is logged, counted in failed and
// left as it was. Registries already under the current key are neither locked
// nor written, so it is safe to run often and on several replicas at once. The
// decrypted configuration does not change, so no config-snapshot change marker
// is recorded.
func (r *Repository) ReencryptCredentials(ctx context.Context, cipher vaultdomain.Reencrypter) (moved, failed int, err error) {
	if r.sealer == nil {
		return 0, 0, crypto.ErrNoFieldSealer
	}
	const list = `SELECT id FROM registries
		WHERE auth IS NOT NULL OR provider_options IS NOT NULL OR mcp_target IS NOT NULL OR a2a_target IS NOT NULL
		ORDER BY id`
	rows, err := r.conn.Pool.Query(ctx, list)
	if err != nil {
		return 0, 0, fmt.Errorf("registry repository: list credentials: %w", err)
	}
	registryIDs, err := pgx.CollectRows(rows, pgx.RowTo[ids.RegistryID])
	if err != nil {
		return 0, 0, fmt.Errorf("registry repository: list credentials: %w", err)
	}
	for _, id := range registryIDs {
		changed, err := r.reencryptRegistry(ctx, id, cipher)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return moved, failed, ctxErr
		}
		if err != nil {
			failed++
			slog.ErrorContext(ctx, "registry repository: credentials not moved to the current key",
				slog.String("component", "registry_repository"),
				slog.String("registry_id", id.String()),
				slog.String("error", err.Error()))
			continue
		}
		if changed {
			moved++
		}
	}
	return moved, failed, nil
}

func (r *Repository) reencryptRegistry(ctx context.Context, id ids.RegistryID, cipher vaultdomain.Reencrypter) (bool, error) {
	const read = `SELECT auth, provider_options, mcp_target, a2a_target FROM registries WHERE id = $1`
	const update = `UPDATE registries SET auth = $2, provider_options = $3, mcp_target = $4, a2a_target = $5 WHERE id = $1`
	scan := func(row pgx.Row) (storedCredentials, error) {
		var c storedCredentials
		err := row.Scan(&c.auth, &c.providerOptions, &c.mcpTarget, &c.a2aTarget)
		return c, err
	}
	stored, err := scan(r.conn.Pool.QueryRow(ctx, read, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if changed, err := r.reencryptStored(id, &stored, cipher); err != nil || !changed {
		return false, err
	}
	changed := false
	err = database.WithTx(ctx, r.conn, func(tx pgx.Tx) error {
		changed = false
		stored, err := scan(tx.QueryRow(ctx, read+` FOR UPDATE`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if changed, err = r.reencryptStored(id, &stored, cipher); err != nil || !changed {
			return err
		}
		_, err = tx.Exec(ctx, update, id, stored.auth, stored.providerOptions, stored.mcpTarget, stored.a2aTarget)
		return err
	})
	return changed && err == nil, err
}

func (r *Repository) reencryptStored(id ids.RegistryID, c *storedCredentials, cipher vaultdomain.Reencrypter) (bool, error) {
	changed := false
	if c.auth != nil {
		moved, authChanged, err := cipher.Reencrypt(*c.auth)
		if err != nil {
			return false, fmt.Errorf("%w: auth: %w", commonerrors.ErrCorruptData, err)
		}
		c.auth, changed = &moved, authChanged
	}
	for _, column := range []struct {
		raw    *[]byte
		reseal func(ids.RegistryID, []byte) ([]byte, bool, error)
	}{
		{&c.providerOptions, r.resealProviderOptions},
		{&c.mcpTarget, r.resealMCPTarget},
		{&c.a2aTarget, r.resealA2ATarget},
	} {
		if len(*column.raw) == 0 {
			continue
		}
		moved, columnChanged, err := column.reseal(id, *column.raw)
		if err != nil {
			return false, fmt.Errorf("%w: %w", commonerrors.ErrCorruptData, err)
		}
		if columnChanged {
			*column.raw, changed = moved, true
		}
	}
	return changed, nil
}

func (r *Repository) resealProviderOptions(id ids.RegistryID, raw []byte) ([]byte, bool, error) {
	// Options are free-form, so numbers are kept as written rather than as
	// float64, which would round a large integer.
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var options map[string]any
	if err := decoder.Decode(&options); err != nil {
		return nil, false, err
	}
	headers, ok := domain.ProviderOptionHeaders(options)
	if !ok || len(headers) == 0 {
		return raw, false, nil
	}
	changed, err := r.resealHeaders(id, fieldProviderHeaderPrefix, headers)
	if err != nil || !changed {
		return raw, false, err
	}
	options["headers"] = headers
	moved, err := json.Marshal(options)
	return moved, err == nil, err
}

func (r *Repository) resealMCPTarget(id ids.RegistryID, raw []byte) ([]byte, bool, error) {
	var target domain.MCPTarget
	if err := json.Unmarshal(raw, &target); err != nil {
		return nil, false, err
	}
	changed, err := r.resealCredentials(mcpFields, id, mcpCredentials(&target))
	if err != nil || !changed {
		return raw, false, err
	}
	moved, err := json.Marshal(&target)
	return moved, err == nil, err
}

func (r *Repository) resealA2ATarget(id ids.RegistryID, raw []byte) ([]byte, bool, error) {
	var target domain.A2ATarget
	if err := json.Unmarshal(raw, &target); err != nil {
		return nil, false, err
	}
	changed, err := r.resealCredentials(a2aFields, id, a2aCredentials(&target))
	if err != nil {
		return raw, false, err
	}
	for field, value := range cloudSecrets(target.CloudAuth) {
		secretChanged, err := r.resealValue(field, id, value)
		if err != nil {
			return raw, false, err
		}
		changed = changed || secretChanged
	}
	if !changed {
		return raw, false, nil
	}
	moved, err := json.Marshal(&target)
	return moved, err == nil, err
}

func (r *Repository) resealCredentials(f sealedFields, id ids.RegistryID, c *credentials) (bool, error) {
	changed, err := r.resealHeaders(id, f.headerPrefix, c.Headers)
	if err != nil || c.Auth == nil {
		return changed, err
	}
	for field, value := range map[string]*string{f.authValue: &c.Auth.Value, f.authClient: &c.Auth.ClientSecret} {
		valueChanged, err := r.resealValue(field, id, value)
		if err != nil {
			return false, err
		}
		changed = changed || valueChanged
	}
	return changed, nil
}

func (r *Repository) resealHeaders(id ids.RegistryID, prefix string, headers map[string]string) (bool, error) {
	changed := false
	for name, value := range headers {
		valueChanged, err := r.resealValue(prefix+name, id, &value)
		if err != nil {
			return false, err
		}
		headers[name] = value
		changed = changed || valueChanged
	}
	return changed, nil
}

func (r *Repository) resealValue(field string, id ids.RegistryID, value *string) (bool, error) {
	moved, changed, err := r.sealer.Reseal(sealedAAD(field, id), *value)
	if err != nil {
		return false, fmt.Errorf("%s: %w", field, err)
	}
	*value = moved
	return changed, nil
}
