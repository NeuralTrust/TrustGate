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
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/vault"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	"github.com/redis/go-redis/v9"
)

var (
	_ domain.Repository        = (*redisRepository)(nil)
	_ domain.ReconnectRequirer = (*redisRepository)(nil)
)

const (
	redisKeyPrefix     = "vault"
	redisScanBatchSize = 100
	refreshLockTTL     = 45 * time.Second
	refreshLockRetry   = 25 * time.Millisecond
)

var deleteCredentialScript = redis.NewScript(`
local raw = redis.call("GET", KEYS[1])
if not raw then
  return 0
end
local ok, stored = pcall(cjson.decode, raw)
if not ok or type(stored) ~= "table" then
  return 0
end
if stored.gateway_id ~= ARGV[1] or stored.principal_sub ~= ARGV[2] or stored.provider ~= ARGV[3] then
  return 0
end
return redis.call("DEL", KEYS[1])
`)

var releaseRefreshLockScript = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
  return redis.call("DEL", KEYS[1])
end
return 0
`)

type redisRepository struct {
	rc     redis.UniversalClient
	cipher domain.Encrypter
}

func NewRedisRepository(rc redis.UniversalClient, cipher domain.Encrypter) *redisRepository {
	return &redisRepository{rc: rc, cipher: cipher}
}

func (r *redisRepository) AcquireRefreshLock(
	ctx context.Context,
	gatewayID ids.GatewayID,
	principalSub, provider string,
) (func(context.Context) error, error) {
	ownerBytes := make([]byte, 16)
	if _, err := rand.Read(ownerBytes); err != nil {
		return nil, fmt.Errorf("vault repository: generate refresh lock owner: %w", err)
	}
	owner := hex.EncodeToString(ownerBytes)
	key := refreshLockKey(gatewayID, principalSub, provider)
	ticker := time.NewTicker(refreshLockRetry)
	defer ticker.Stop()
	for {
		acquired, err := r.rc.SetNX(ctx, key, owner, refreshLockTTL).Result()
		if err != nil {
			return nil, fmt.Errorf("vault repository: acquire refresh lock: %w", err)
		}
		if acquired {
			return func(releaseCtx context.Context) error {
				if err := releaseRefreshLockScript.Run(releaseCtx, r.rc, []string{key}, owner).Err(); err != nil {
					return fmt.Errorf("vault repository: release refresh lock: %w", err)
				}
				return nil
			}, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("vault repository: wait for refresh lock: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

type storedCredential struct {
	ID           ids.VaultID   `json:"id"`
	GatewayID    ids.GatewayID `json:"gateway_id"`
	PrincipalSub string        `json:"principal_sub"`
	Provider     string        `json:"provider"`
	AccountRef   string        `json:"account_ref"`
	// OAuthClientID is the client the grant was issued to, dynamic or entered
	// by an administrator. Empty means it was issued before the id was stored.
	// A gateway replica that predates
	// this field drops it when it re-marshals the JSON. That absence must not
	// grow a fallback that picks a different client: refresh keeps the client
	// the slot already selected. Every replica has to run this version before
	// a redirect_uri swap can retain a legacy client (ENG-2190).
	OAuthClientID string     `json:"oauth_client_id,omitempty"`
	AccessToken   string     `json:"access_token"`
	RefreshToken  string     `json:"refresh_token"`
	Scopes        []string   `json:"scopes"`
	ExpiresAt     *time.Time `json:"expires_at"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

func (s *storedCredential) matches(gatewayID ids.GatewayID, principalSub, provider string) bool {
	return s.GatewayID == gatewayID && s.PrincipalSub == principalSub && s.Provider == provider
}

func (r *redisRepository) Upsert(ctx context.Context, c *domain.Credential) error {
	if c == nil {
		return errors.New("vault repository: nil credential")
	}
	access, err := r.cipher.Encrypt(c.AccessToken)
	if err != nil {
		return fmt.Errorf("vault repository: encrypt access token: %w", err)
	}
	refresh, err := r.cipher.Encrypt(c.RefreshToken)
	if err != nil {
		return fmt.Errorf("vault repository: encrypt refresh token: %w", err)
	}
	key := redisKey(c.GatewayID, c.PrincipalSub, c.Provider)
	existing, err := r.load(ctx, key)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	id := c.ID
	createdAt := c.CreatedAt
	oauthClientID := c.OAuthClientID
	if existing != nil {
		id = existing.ID
		createdAt = existing.CreatedAt
		if refresh == "" {
			refresh = existing.RefreshToken
		}
		if oauthClientID == "" {
			oauthClientID = existing.OAuthClientID
		}
	}
	stored := storedCredential{
		ID:            id,
		GatewayID:     c.GatewayID,
		PrincipalSub:  c.PrincipalSub,
		Provider:      c.Provider,
		AccountRef:    c.AccountRef,
		OAuthClientID: oauthClientID,
		AccessToken:   access,
		RefreshToken:  refresh,
		Scopes:        c.Scopes,
		ExpiresAt:     nullableTime(c.ExpiresAt),
		CreatedAt:     createdAt,
		UpdatedAt:     time.Now().UTC(),
	}
	// #nosec G117 -- token fields are encrypted before this struct is marshaled.
	payload, err := json.Marshal(stored)
	if err != nil {
		return fmt.Errorf("vault repository: marshal credential: %w", err)
	}
	if err := r.rc.Set(ctx, key, payload, 0).Err(); err != nil {
		return fmt.Errorf("vault repository: set: %w", err)
	}
	return nil
}

func (r *redisRepository) Find(ctx context.Context, gatewayID ids.GatewayID, principalSub, provider string) (*domain.Credential, error) {
	stored, err := r.load(ctx, redisKey(gatewayID, principalSub, provider))
	if err != nil {
		return nil, err
	}
	if !stored.matches(gatewayID, principalSub, provider) {
		return nil, domain.ErrNotFound
	}
	return r.decrypt(stored)
}

func (r *redisRepository) ListByPrincipal(ctx context.Context, gatewayID ids.GatewayID, principalSub string) ([]*domain.Credential, error) {
	match := fmt.Sprintf("%s:%s:%s:*", redisKeyPrefix, escapeGlob(gatewayID.String()), escapeGlob(principalSub))
	var out []*domain.Credential
	err := cache.ScanKeys(ctx, r.rc, match, redisScanBatchSize, func(ctx context.Context, keys []string) error {
		for _, key := range keys {
			stored, err := r.load(ctx, key)
			if err != nil {
				if errors.Is(err, domain.ErrNotFound) {
					continue
				}
				return err
			}
			if stored.GatewayID != gatewayID || stored.PrincipalSub != principalSub {
				continue
			}
			cred, err := r.decrypt(stored)
			if err != nil {
				return err
			}
			out = append(out, cred)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("vault repository: list by principal: %w", err)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Provider < out[j].Provider
	})
	return out, nil
}

func (r *redisRepository) Delete(ctx context.Context, gatewayID ids.GatewayID, principalSub, provider string) error {
	key := redisKey(gatewayID, principalSub, provider)
	deleted, err := deleteCredentialScript.Run(
		ctx,
		r.rc,
		[]string{key},
		gatewayID.String(),
		principalSub,
		provider,
	).Int()
	if err != nil {
		return fmt.Errorf("vault repository: delete: %w", err)
	}
	if deleted == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// RequireReconnect drops the refresh token of a credential the provider refused for
// good and expires it, keeping the account so every status view reports it as
// needing a reconnect. It only applies to the credential exactly as it was
// read: one rewritten since (a reconnect, a rotation) returns
// ErrCredentialChanged untouched.
func (r *redisRepository) RequireReconnect(ctx context.Context, c *domain.Credential) error {
	if c == nil {
		return errors.New("vault repository: nil credential")
	}
	key := redisKey(c.GatewayID, c.PrincipalSub, c.Provider)
	err := r.rc.Watch(ctx, func(tx *redis.Tx) error {
		stored, err := loadFrom(ctx, tx, key)
		if errors.Is(err, domain.ErrNotFound) {
			return domain.ErrCredentialChanged
		}
		if err != nil {
			return err
		}
		if !stored.matches(c.GatewayID, c.PrincipalSub, c.Provider) || !stored.UpdatedAt.Equal(c.UpdatedAt) {
			return domain.ErrCredentialChanged
		}
		now := time.Now().UTC()
		stored.RefreshToken = ""
		stored.ExpiresAt = &now
		stored.UpdatedAt = now
		// #nosec G117 -- token fields are still the encrypted values loaded from the store.
		payload, err := json.Marshal(stored)
		if err != nil {
			return fmt.Errorf("vault repository: marshal credential: %w", err)
		}
		_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
			pipe.Set(ctx, key, payload, 0)
			return nil
		})
		return err
	}, key)
	if errors.Is(err, redis.TxFailedErr) {
		return domain.ErrCredentialChanged
	}
	if err != nil && !errors.Is(err, domain.ErrCredentialChanged) {
		return fmt.Errorf("vault repository: require reconnect: %w", err)
	}
	return err
}

func (r *redisRepository) load(ctx context.Context, key string) (*storedCredential, error) {
	return loadFrom(ctx, r.rc, key)
}

func loadFrom(ctx context.Context, rc redis.Cmdable, key string) (*storedCredential, error) {
	val, err := rc.Get(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("vault repository: get: %w", err)
	}
	var stored storedCredential
	if err := json.Unmarshal([]byte(val), &stored); err != nil {
		return nil, fmt.Errorf("vault repository: unmarshal credential: %w", err)
	}
	return &stored, nil
}

func (r *redisRepository) decrypt(stored *storedCredential) (*domain.Credential, error) {
	c := &domain.Credential{
		ID:            stored.ID,
		GatewayID:     stored.GatewayID,
		PrincipalSub:  stored.PrincipalSub,
		Provider:      stored.Provider,
		AccountRef:    stored.AccountRef,
		OAuthClientID: stored.OAuthClientID,
		Scopes:        stored.Scopes,
		CreatedAt:     stored.CreatedAt,
		UpdatedAt:     stored.UpdatedAt,
	}
	var err error
	if c.AccessToken, err = r.cipher.Decrypt(stored.AccessToken); err != nil {
		return nil, fmt.Errorf("%w: undecryptable access token for %s/%s: %v",
			domain.ErrUndecryptable, stored.PrincipalSub, stored.Provider, err)
	}
	if c.RefreshToken, err = r.cipher.Decrypt(stored.RefreshToken); err != nil {
		return nil, fmt.Errorf("%w: undecryptable refresh token for %s/%s: %v",
			domain.ErrUndecryptable, stored.PrincipalSub, stored.Provider, err)
	}
	if stored.ExpiresAt != nil {
		c.ExpiresAt = *stored.ExpiresAt
	}
	return c, nil
}

func redisKey(gatewayID ids.GatewayID, principalSub, provider string) string {
	return fmt.Sprintf("%s:%s:%s:%s", redisKeyPrefix, gatewayID.String(), principalSub, provider)
}

func refreshLockKey(gatewayID ids.GatewayID, principalSub, provider string) string {
	return fmt.Sprintf("vault-refresh-lock:%s:%s:%s", gatewayID.String(), principalSub, provider)
}

func escapeGlob(s string) string {
	replacer := strings.NewReplacer(
		`\`, `\\`,
		`*`, `\*`,
		`?`, `\?`,
		`[`, `\[`,
		`]`, `\]`,
	)
	return replacer.Replace(s)
}
