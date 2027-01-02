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

package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/vault"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	"github.com/NeuralTrust/TrustGate/pkg/infra/database"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
)

const reencryptPageSize = 500

var errRewrittenMeanwhile = errors.New("rewritten while it was being moved")

type storedTokens struct {
	ID      ids.VaultID
	Access  string
	Refresh string
}

func (t *storedTokens) reencrypt(cipher domain.Reencrypter) (bool, error) {
	access, accessChanged, err := cipher.Reencrypt(t.Access)
	if err != nil {
		return false, fmt.Errorf("access token: %w", err)
	}
	refresh, refreshChanged, err := cipher.Reencrypt(t.Refresh)
	if err != nil {
		return false, fmt.Errorf("refresh token: %w", err)
	}
	t.Access, t.Refresh = access, refresh
	return accessChanged || refreshChanged, nil
}

// ReencryptCredentials moves every credential in Postgres onto the current
// key. One that no key opens is logged, counted in failed and left as it was.
// Credentials already under the current key are neither locked nor written, so
// it is safe to run often and on several replicas at once.
func (r *Repository) ReencryptCredentials(ctx context.Context, cipher domain.Reencrypter) (moved, failed int, err error) {
	const list = `SELECT id, access_token, refresh_token FROM vault_credentials WHERE id > $1 ORDER BY id LIMIT $2`
	var after ids.VaultID
	for {
		rows, err := r.conn.Pool.Query(ctx, list, after, reencryptPageSize)
		if err != nil {
			return moved, failed, fmt.Errorf("vault repository: list credentials: %w", err)
		}
		page, err := pgx.CollectRows(rows, pgx.RowToStructByPos[storedTokens])
		if err != nil {
			return moved, failed, fmt.Errorf("vault repository: list credentials: %w", err)
		}
		for _, tokens := range page {
			changed, err := tokens.reencrypt(cipher)
			if err == nil && changed {
				changed, err = r.reencryptRow(ctx, tokens.ID, cipher)
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return moved, failed, ctxErr
			}
			if err != nil {
				failed++
				logNotMoved(ctx, slog.String("credential_id", tokens.ID.String()), err)
				continue
			}
			if changed {
				moved++
			}
		}
		if len(page) < reencryptPageSize {
			return moved, failed, nil
		}
		after = page[len(page)-1].ID
	}
}

func (r *Repository) reencryptRow(ctx context.Context, id ids.VaultID, cipher domain.Reencrypter) (bool, error) {
	const lock = `SELECT access_token, refresh_token FROM vault_credentials WHERE id = $1 FOR UPDATE`
	const update = `UPDATE vault_credentials SET access_token = $2, refresh_token = $3 WHERE id = $1`
	changed := false
	err := database.WithTx(ctx, r.conn, func(tx pgx.Tx) error {
		changed = false
		tokens := storedTokens{ID: id}
		if err := tx.QueryRow(ctx, lock, id).Scan(&tokens.Access, &tokens.Refresh); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		var err error
		if changed, err = tokens.reencrypt(cipher); err != nil || !changed {
			return err
		}
		_, err = tx.Exec(ctx, update, id, tokens.Access, tokens.Refresh)
		return err
	})
	return changed && err == nil, err
}

// ReencryptCredentials moves every credential in the shared Redis vault onto
// the current key. One that no key opens is logged, counted in failed and left
// as it was. So is a credential rewritten while it is being moved, which keeps a
// refresh or a reconnect from being undone; the next run picks it up.
func (r *redisRepository) ReencryptCredentials(ctx context.Context, cipher domain.Reencrypter) (moved, failed int, err error) {
	err = cache.ScanKeys(ctx, r.rc, redisKeyPrefix+":*", redisScanBatchSize, func(ctx context.Context, keys []string) error {
		for _, key := range keys {
			changed, err := r.reencryptKey(ctx, key, cipher)
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			if err != nil {
				failed++
				logNotMoved(ctx, slog.String("store", "redis"), err)
				continue
			}
			if changed {
				moved++
			}
		}
		return nil
	})
	if err != nil {
		return moved, failed, fmt.Errorf("vault repository: scan credentials: %w", err)
	}
	return moved, failed, nil
}

func (r *redisRepository) reencryptKey(ctx context.Context, key string, cipher domain.Reencrypter) (bool, error) {
	changed := false
	err := r.rc.Watch(ctx, func(tx *redis.Tx) error {
		stored, err := loadFrom(ctx, tx, key)
		if errors.Is(err, domain.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		tokens := storedTokens{Access: stored.AccessToken, Refresh: stored.RefreshToken}
		if changed, err = tokens.reencrypt(cipher); err != nil || !changed {
			return err
		}
		stored.AccessToken, stored.RefreshToken = tokens.Access, tokens.Refresh
		// #nosec G117 -- token fields hold encrypted values.
		payload, err := json.Marshal(stored)
		if err != nil {
			return err
		}
		_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
			pipe.Set(ctx, key, payload, redis.KeepTTL)
			return nil
		})
		return err
	}, key)
	if errors.Is(err, redis.TxFailedErr) {
		return false, errRewrittenMeanwhile
	}
	return changed && err == nil, err
}

func logNotMoved(ctx context.Context, where slog.Attr, err error) {
	slog.ErrorContext(ctx, "vault repository: credential not moved to the current key",
		slog.String("component", "vault_repository"), where, slog.String("error", err.Error()))
}
