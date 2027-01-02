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

package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	"github.com/NeuralTrust/TrustGate/pkg/infra/database"
	"github.com/jackc/pgx/v5"
)

// ReencryptCredentials moves the client secrets of every auth onto the current
// key. An auth with a secret no key opens is logged, counted in failed and left
// as it was. Auths already under the current key are neither locked nor
// written, so it is safe to run often and on several replicas at once. The
// decrypted configuration does not change, so no config-snapshot change marker
// is recorded.
func (r *Repository) ReencryptCredentials(ctx context.Context) (moved, failed int, err error) {
	if r.sealer == nil {
		return 0, 0, crypto.ErrNoFieldSealer
	}
	const list = `SELECT id, config FROM auths WHERE config::text LIKE '%client_secret%' ORDER BY id`
	type row struct {
		ID     ids.AuthID
		Config []byte
	}
	rows, err := r.conn.Pool.Query(ctx, list)
	if err != nil {
		return 0, 0, fmt.Errorf("auth repository: list configs: %w", err)
	}
	stored, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return 0, 0, fmt.Errorf("auth repository: list configs: %w", err)
	}
	for _, s := range stored {
		_, changed, err := r.resealConfig(s.ID, s.Config)
		if err == nil && changed {
			changed, err = r.reencryptAuth(ctx, s.ID)
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return moved, failed, ctxErr
		}
		if err != nil {
			failed++
			slog.ErrorContext(ctx, "auth repository: credentials not moved to the current key",
				slog.String("component", "auth_repository"),
				slog.String("auth_id", s.ID.String()),
				slog.String("error", err.Error()))
			continue
		}
		if changed {
			moved++
		}
	}
	return moved, failed, nil
}

func (r *Repository) reencryptAuth(ctx context.Context, id ids.AuthID) (bool, error) {
	const lock = `SELECT config FROM auths WHERE id = $1 FOR UPDATE`
	const update = `UPDATE auths SET config = $2 WHERE id = $1`
	changed := false
	err := database.WithTx(ctx, r.conn, func(tx pgx.Tx) error {
		changed = false
		var raw []byte
		if err := tx.QueryRow(ctx, lock, id).Scan(&raw); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		moved, configChanged, err := r.resealConfig(id, raw)
		if err != nil || !configChanged {
			return err
		}
		changed = true
		_, err = tx.Exec(ctx, update, id, moved)
		return err
	})
	return changed && err == nil, err
}

func (r *Repository) resealConfig(id ids.AuthID, raw []byte) ([]byte, bool, error) {
	var cfg domain.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, false, fmt.Errorf("%w: %w", commonerrors.ErrCorruptData, err)
	}
	if cfg.OAuth2 == nil {
		return raw, false, nil
	}
	changed := false
	for field, value := range map[string]*string{
		fieldLoginClient:    &cfg.OAuth2.ClientSecret,
		fieldExchangeClient: &cfg.OAuth2.ExchangeClientSecret,
	} {
		moved, valueChanged, err := r.sealer.Reseal(sealedAAD(field, id), *value)
		if err != nil {
			return nil, false, fmt.Errorf("%w: %s: %w", commonerrors.ErrCorruptData, field, err)
		}
		*value = moved
		changed = changed || valueChanged
	}
	if !changed {
		return raw, false, nil
	}
	moved, err := json.Marshal(cfg)
	return moved, err == nil, err
}
