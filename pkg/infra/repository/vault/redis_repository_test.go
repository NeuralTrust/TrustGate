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

package vault_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	vaultdomain "github.com/NeuralTrust/TrustGate/pkg/domain/vault"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	vaultrepo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/vault"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func newRedisVaultRepo(t *testing.T) (vaultdomain.Repository, *miniredis.Miniredis, vaultdomain.Encrypter) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	cipher, err := crypto.NewCipher("test-secret-key-that-is-long-enough-1234567890")
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	return vaultrepo.NewRedisRepository(rdb, cipher), mr, cipher
}

func newTestCredential(t *testing.T, gw ids.GatewayID, sub, provider, access, refresh string) *vaultdomain.Credential {
	t.Helper()
	cred, err := vaultdomain.NewCredential(gw, sub, provider, "acct-"+provider, access, refresh, []string{"read"}, time.Now().Add(time.Hour).UTC())
	if err != nil {
		t.Fatalf("new credential: %v", err)
	}
	return cred
}

func TestRedisRepository_UpsertFindRoundTrip(t *testing.T) {
	repo, _, _ := newRedisVaultRepo(t)
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()

	cred := newTestCredential(t, gw, "user-1", "github", "access-token", "refresh-token")
	cred.OAuthClientID = "client-issued"
	if err := repo.Upsert(ctx, cred); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	got, err := repo.Find(ctx, gw, "user-1", "github")
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	if got.AccessToken != "access-token" || got.RefreshToken != "refresh-token" {
		t.Fatalf("token mismatch: %+v", got)
	}
	if got.OAuthClientID != "client-issued" {
		t.Fatalf("oauth client id = %q, want the issuing client", got.OAuthClientID)
	}
	if got.AccountRef != "acct-github" || got.Provider != "github" || got.PrincipalSub != "user-1" {
		t.Fatalf("metadata mismatch: %+v", got)
	}
	if got.GatewayID != gw {
		t.Fatalf("gateway id mismatch: %v != %v", got.GatewayID, gw)
	}
}

func TestRedisRepository_StoresEncryptedBlob(t *testing.T) {
	repo, mr, cipher := newRedisVaultRepo(t)
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()

	cred := newTestCredential(t, gw, "user-1", "github", "plaintext-access", "plaintext-refresh")
	if err := repo.Upsert(ctx, cred); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	key := "vault:" + gw.String() + ":user-1:github"
	raw, err := mr.Get(key)
	if err != nil {
		t.Fatalf("miniredis get: %v", err)
	}
	if strings.Contains(raw, "plaintext-access") || strings.Contains(raw, "plaintext-refresh") {
		t.Fatalf("raw redis value leaked plaintext tokens: %s", raw)
	}

	var blob struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal([]byte(raw), &blob); err != nil {
		t.Fatalf("unmarshal raw blob: %v", err)
	}
	if blob.AccessToken == "plaintext-access" {
		t.Fatal("access token stored as plaintext")
	}
	access, err := cipher.Decrypt(blob.AccessToken)
	if err != nil {
		t.Fatalf("decrypt stored access token: %v", err)
	}
	if access != "plaintext-access" {
		t.Fatalf("decrypted access token = %q, want %q", access, "plaintext-access")
	}
	refresh, err := cipher.Decrypt(blob.RefreshToken)
	if err != nil {
		t.Fatalf("decrypt stored refresh token: %v", err)
	}
	if refresh != "plaintext-refresh" {
		t.Fatalf("decrypted refresh token = %q, want %q", refresh, "plaintext-refresh")
	}
}

func TestRedisRepository_UpsertPreservesRefreshWhenEmpty(t *testing.T) {
	repo, _, _ := newRedisVaultRepo(t)
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()

	if err := repo.Upsert(ctx, newTestCredential(t, gw, "user-1", "github", "access-1", "refresh-1")); err != nil {
		t.Fatalf("first upsert: %v", err)
	}
	refreshed := newTestCredential(t, gw, "user-1", "github", "access-2", "")
	if err := repo.Upsert(ctx, refreshed); err != nil {
		t.Fatalf("second upsert: %v", err)
	}

	got, err := repo.Find(ctx, gw, "user-1", "github")
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	if got.AccessToken != "access-2" {
		t.Fatalf("access token = %q, want access-2", got.AccessToken)
	}
	if got.RefreshToken != "refresh-1" {
		t.Fatalf("refresh token = %q, want preserved refresh-1", got.RefreshToken)
	}
}

func TestRedisRepository_ListByPrincipal(t *testing.T) {
	repo, _, _ := newRedisVaultRepo(t)
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()
	other := ids.New[ids.GatewayKind]()

	if err := repo.Upsert(ctx, newTestCredential(t, gw, "user-1", "github", "a", "r")); err != nil {
		t.Fatalf("upsert github: %v", err)
	}
	if err := repo.Upsert(ctx, newTestCredential(t, gw, "user-1", "atlassian", "a", "r")); err != nil {
		t.Fatalf("upsert atlassian: %v", err)
	}
	if err := repo.Upsert(ctx, newTestCredential(t, gw, "user-2", "github", "a", "r")); err != nil {
		t.Fatalf("upsert other principal: %v", err)
	}
	if err := repo.Upsert(ctx, newTestCredential(t, other, "user-1", "github", "a", "r")); err != nil {
		t.Fatalf("upsert other gateway: %v", err)
	}

	creds, err := repo.ListByPrincipal(ctx, gw, "user-1")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(creds) != 2 {
		t.Fatalf("expected 2 credentials for principal, got %d", len(creds))
	}
	if creds[0].Provider != "atlassian" || creds[1].Provider != "github" {
		t.Fatalf("providers not sorted: %s, %s", creds[0].Provider, creds[1].Provider)
	}
}

func TestRedisRepository_ListByPrincipalIsolatesGlobAndDelimiterSubjects(t *testing.T) {
	repo, _, _ := newRedisVaultRepo(t)
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()

	if err := repo.Upsert(ctx, newTestCredential(t, gw, "user:1", "github", "a", "r")); err != nil {
		t.Fatalf("upsert delimiter sub: %v", err)
	}
	if err := repo.Upsert(ctx, newTestCredential(t, gw, "user:1:extra", "github", "a", "r")); err != nil {
		t.Fatalf("upsert nested sub: %v", err)
	}
	if err := repo.Upsert(ctx, newTestCredential(t, gw, "*", "github", "a", "r")); err != nil {
		t.Fatalf("upsert glob sub: %v", err)
	}

	creds, err := repo.ListByPrincipal(ctx, gw, "user:1")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(creds) != 1 {
		t.Fatalf("expected exactly 1 credential for principal user:1, got %d", len(creds))
	}
	if creds[0].PrincipalSub != "user:1" {
		t.Fatalf("leaked another principal: %s", creds[0].PrincipalSub)
	}

	globCreds, err := repo.ListByPrincipal(ctx, gw, "*")
	if err != nil {
		t.Fatalf("list glob principal: %v", err)
	}
	if len(globCreds) != 1 || globCreds[0].PrincipalSub != "*" {
		t.Fatalf("glob principal must not match every key, got %d", len(globCreds))
	}
}

func TestRedisRepository_Delete(t *testing.T) {
	repo, _, _ := newRedisVaultRepo(t)
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()

	if err := repo.Upsert(ctx, newTestCredential(t, gw, "user-1", "github", "a", "r")); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := repo.Delete(ctx, gw, "user-1", "github"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := repo.Find(ctx, gw, "user-1", "github"); !errors.Is(err, vaultdomain.ErrNotFound) {
		t.Fatalf("find after delete err = %v, want ErrNotFound", err)
	}
	if err := repo.Delete(ctx, gw, "user-1", "github"); !errors.Is(err, vaultdomain.ErrNotFound) {
		t.Fatalf("delete missing err = %v, want ErrNotFound", err)
	}
}

func TestRedisRepository_DeleteConcurrentExactlyOnce(t *testing.T) {
	repo, _, _ := newRedisVaultRepo(t)
	ctx := context.Background()
	gatewayID := ids.New[ids.GatewayKind]()
	requireCredential := newTestCredential(t, gatewayID, "user-1", "github", "a", "r")
	if err := repo.Upsert(ctx, requireCredential); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	const attempts = 16
	start := make(chan struct{})
	results := make(chan error, attempts)
	var wait sync.WaitGroup
	for range attempts {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			results <- repo.Delete(ctx, gatewayID, "user-1", "github")
		}()
	}
	close(start)
	wait.Wait()
	close(results)

	var deleted, notFound int
	for err := range results {
		switch {
		case err == nil:
			deleted++
		case errors.Is(err, vaultdomain.ErrNotFound):
			notFound++
		default:
			t.Fatalf("unexpected delete error: %v", err)
		}
	}
	if deleted != 1 || notFound != attempts-1 {
		t.Fatalf("delete outcomes = %d deleted, %d not found", deleted, notFound)
	}
}

func TestRedisRepository_RefreshLockSerializesOwners(t *testing.T) {
	repo, _, _ := newRedisVaultRepo(t)
	locker, ok := repo.(interface {
		AcquireRefreshLock(context.Context, ids.GatewayID, string, string) (func(context.Context) error, error)
	})
	if !ok {
		t.Fatal("redis repository does not implement refresh locking")
	}
	gw := ids.New[ids.GatewayKind]()
	ctx := context.Background()
	unlock, err := locker.AcquireRefreshLock(ctx, gw, "user", "com.notion/mcp")
	if err != nil {
		t.Fatalf("first lock: %v", err)
	}

	waitCtx, cancel := context.WithTimeout(ctx, 60*time.Millisecond)
	defer cancel()
	if _, err := locker.AcquireRefreshLock(waitCtx, gw, "user", "com.notion/mcp"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("contending lock error = %v, want deadline exceeded", err)
	}
	if err := unlock(ctx); err != nil {
		t.Fatalf("release first lock: %v", err)
	}

	unlock, err = locker.AcquireRefreshLock(ctx, gw, "user", "com.notion/mcp")
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	if err := unlock(ctx); err != nil {
		t.Fatalf("release second lock: %v", err)
	}
}

func TestRedisRepository_RefreshLockReleaseChecksOwner(t *testing.T) {
	repo, server, _ := newRedisVaultRepo(t)
	locker, ok := repo.(interface {
		AcquireRefreshLock(context.Context, ids.GatewayID, string, string) (func(context.Context) error, error)
	})
	if !ok {
		t.Fatal("redis repository does not implement refresh locking")
	}
	gw := ids.New[ids.GatewayKind]()
	ctx := context.Background()
	staleUnlock, err := locker.AcquireRefreshLock(ctx, gw, "user", "com.notion/mcp")
	if err != nil {
		t.Fatalf("first lock: %v", err)
	}
	server.FastForward(46 * time.Second)
	currentUnlock, err := locker.AcquireRefreshLock(ctx, gw, "user", "com.notion/mcp")
	if err != nil {
		t.Fatalf("replacement lock: %v", err)
	}
	if err := staleUnlock(ctx); err != nil {
		t.Fatalf("release stale lock: %v", err)
	}

	waitCtx, cancel := context.WithTimeout(ctx, 60*time.Millisecond)
	defer cancel()
	if _, err := locker.AcquireRefreshLock(waitCtx, gw, "user", "com.notion/mcp"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lock after stale release error = %v, want deadline exceeded", err)
	}
	if err := currentUnlock(ctx); err != nil {
		t.Fatalf("release current lock: %v", err)
	}
}

func TestRedisRepository_DeleteCorruptPayloadReturnsNotFound(t *testing.T) {
	repo, server, _ := newRedisVaultRepo(t)
	ctx := context.Background()
	gatewayID := ids.New[ids.GatewayKind]()
	key := "vault:" + gatewayID.String() + ":user-1:github"
	if err := server.Set(key, "{corrupt"); err != nil {
		t.Fatalf("set corrupt payload: %v", err)
	}

	err := repo.Delete(ctx, gatewayID, "user-1", "github")

	if !errors.Is(err, vaultdomain.ErrNotFound) {
		t.Fatalf("delete corrupt payload err = %v, want ErrNotFound", err)
	}
	raw, err := server.Get(key)
	if err != nil {
		t.Fatalf("get corrupt payload: %v", err)
	}
	if raw != "{corrupt" {
		t.Fatalf("corrupt payload was modified: %q", raw)
	}
}

func TestRedisRepository_FindAndDeleteRejectCollidingCompositeKeys(t *testing.T) {
	repo, _, _ := newRedisVaultRepo(t)
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()

	if err := repo.Upsert(ctx, newTestCredential(t, gw, "user", "a:b", "access", "refresh")); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	if _, err := repo.Find(ctx, gw, "user:a", "b"); !errors.Is(err, vaultdomain.ErrNotFound) {
		t.Fatalf("find colliding tuple err = %v, want ErrNotFound", err)
	}
	if err := repo.Delete(ctx, gw, "user:a", "b"); !errors.Is(err, vaultdomain.ErrNotFound) {
		t.Fatalf("delete colliding tuple err = %v, want ErrNotFound", err)
	}

	got, err := repo.Find(ctx, gw, "user", "a:b")
	if err != nil {
		t.Fatalf("original credential must survive colliding delete: %v", err)
	}
	if got.AccessToken != "access" {
		t.Fatalf("unexpected credential: %+v", got)
	}
}

func TestRedisRepository_FindMissingReturnsNotFound(t *testing.T) {
	repo, _, _ := newRedisVaultRepo(t)
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()

	_, err := repo.Find(ctx, gw, "nobody", "github")
	if !errors.Is(err, vaultdomain.ErrNotFound) {
		t.Fatalf("find missing err = %v, want ErrNotFound", err)
	}
}

type reconnectRequirer interface {
	RequireReconnect(context.Context, *vaultdomain.Credential) error
}

func TestRedisRepository_RequireReconnect(t *testing.T) {
	ctx := context.Background()

	t.Run("drops the refresh token and expires the credential, keeping the account", func(t *testing.T) {
		repo, _, _ := newRedisVaultRepo(t)
		gw := ids.New[ids.GatewayKind]()
		if err := repo.Upsert(ctx, newTestCredential(t, gw, "user-1", "linear", "access", "dead-refresh")); err != nil {
			t.Fatalf("upsert: %v", err)
		}
		read, err := repo.Find(ctx, gw, "user-1", "linear")
		if err != nil {
			t.Fatalf("find: %v", err)
		}
		if err := repo.(reconnectRequirer).RequireReconnect(ctx, read); err != nil {
			t.Fatalf("require reconnect: %v", err)
		}
		got, err := repo.Find(ctx, gw, "user-1", "linear")
		if err != nil {
			t.Fatalf("find after mark: %v", err)
		}
		if got.RefreshToken != "" {
			t.Fatalf("the refresh token survived the mark: %+v", got)
		}
		if !got.Expired(0) {
			t.Fatalf("marked credential is not expired: expires_at=%v", got.ExpiresAt)
		}
		if got.AccountRef != "acct-linear" || len(got.Scopes) != 1 {
			t.Fatalf("the mark lost the account: %+v", got)
		}
	})

	t.Run("a credential rewritten since it was read is left alone", func(t *testing.T) {
		repo, _, _ := newRedisVaultRepo(t)
		gw := ids.New[ids.GatewayKind]()
		if err := repo.Upsert(ctx, newTestCredential(t, gw, "user-1", "linear", "access", "dead-refresh")); err != nil {
			t.Fatalf("upsert: %v", err)
		}
		stale, err := repo.Find(ctx, gw, "user-1", "linear")
		if err != nil {
			t.Fatalf("find: %v", err)
		}
		if err := repo.Upsert(ctx, newTestCredential(t, gw, "user-1", "linear", "reconnected", "fresh-refresh")); err != nil {
			t.Fatalf("reconnect upsert: %v", err)
		}
		err = repo.(reconnectRequirer).RequireReconnect(ctx, stale)
		if !errors.Is(err, vaultdomain.ErrCredentialChanged) {
			t.Fatalf("error = %v, want ErrCredentialChanged", err)
		}
		got, err := repo.Find(ctx, gw, "user-1", "linear")
		if err != nil {
			t.Fatalf("find: %v", err)
		}
		if got.RefreshToken != "fresh-refresh" || got.AccessToken != "reconnected" {
			t.Fatalf("a reconnect was wiped by a stale mark: %+v", got)
		}
	})

	t.Run("a credential deleted since it was read is not recreated", func(t *testing.T) {
		repo, mr, _ := newRedisVaultRepo(t)
		gw := ids.New[ids.GatewayKind]()
		cred := newTestCredential(t, gw, "user-1", "linear", "access", "dead-refresh")
		err := repo.(reconnectRequirer).RequireReconnect(ctx, cred)
		if !errors.Is(err, vaultdomain.ErrCredentialChanged) {
			t.Fatalf("error = %v, want ErrCredentialChanged", err)
		}
		if keys := mr.Keys(); len(keys) != 0 {
			t.Fatalf("the mark created keys: %v", keys)
		}
	})
}

func TestRedisRepository_ReencryptCredentials(t *testing.T) {
	const oldSecret, newSecret = "old-secret-key-that-is-long-enough-123456", "new-secret-key-that-is-long-enough-123456"
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	newCipher := func(secret string, read ...string) *crypto.Cipher {
		c, err := crypto.NewCipher(secret, read...)
		if err != nil {
			t.Fatalf("new cipher: %v", err)
		}
		return c
	}
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()

	before := vaultrepo.NewRedisRepository(rdb, newCipher(oldSecret))
	linked := newTestCredential(t, gw, "user-1", "github", "access-1", "refresh-1")
	linked.OAuthClientID = "client-issued"
	for _, cred := range []*vaultdomain.Credential{linked, newTestCredential(t, gw, "user-2", "slack", "access-2", "")} {
		if err := before.Upsert(ctx, cred); err != nil {
			t.Fatalf("upsert: %v", err)
		}
	}
	read, err := before.Find(ctx, gw, "user-1", "github")
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	foreign := vaultrepo.NewRedisRepository(rdb, newCipher("foreign-secret-key-that-is-long-enough-12"))
	if err := foreign.Upsert(ctx, newTestCredential(t, gw, "user-3", "linear", "access-3", "refresh-3")); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := mr.Set("vault:broken", "not json"); err != nil {
		t.Fatalf("set: %v", err)
	}
	foreignRaw, _ := mr.Get("vault:" + gw.String() + ":user-3:linear")

	both := newCipher(newSecret, oldSecret)
	repo := vaultrepo.NewRedisRepository(rdb, both)
	moved, failed, err := repo.ReencryptCredentials(ctx, both)
	if err != nil || moved != 2 || failed != 2 {
		t.Fatalf("ReencryptCredentials = %d moved, %d failed, %v; want 2, 2", moved, failed, err)
	}

	after := vaultrepo.NewRedisRepository(rdb, newCipher(newSecret))
	got, err := after.Find(ctx, gw, "user-1", "github")
	if err != nil {
		t.Fatalf("the new key alone must read a moved credential: %v", err)
	}
	if got.AccessToken != "access-1" || got.RefreshToken != "refresh-1" || got.OAuthClientID != "client-issued" {
		t.Fatalf("moved credential = %+v", got)
	}
	if !got.UpdatedAt.Equal(read.UpdatedAt) {
		t.Fatal("moving a credential must not count as an update of it")
	}
	if raw, _ := mr.Get("vault:" + gw.String() + ":user-3:linear"); raw != foreignRaw {
		t.Fatal("a credential no key opens must stay as stored")
	}
	if moved, failed, err = repo.ReencryptCredentials(ctx, both); err != nil || moved != 0 || failed != 2 {
		t.Fatalf("second pass = %d moved, %d failed, %v; want 0, 2", moved, failed, err)
	}
}
