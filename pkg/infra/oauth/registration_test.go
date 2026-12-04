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

package oauth_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	appoauth "github.com/NeuralTrust/TrustGate/pkg/app/oauth"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache/clustertest"
	infraoauth "github.com/NeuralTrust/TrustGate/pkg/infra/oauth"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestRegistrationQuotaAdmission(t *testing.T) {
	for _, cluster := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster=%t", cluster), func(t *testing.T) {
			ctx := t.Context()
			server := miniredis.RunT(t)
			var rdb redis.UniversalClient = redis.NewClient(&redis.Options{Addr: server.Addr()})
			if cluster {
				require.NoError(t, rdb.Close())
				rdb = clustertest.NewCluster(server.Addr())
			}
			t.Cleanup(func() { require.NoError(t, rdb.Close()) })
			store := infraoauth.NewStore(rdb)
			const capacity = 3
			require.NoError(t, store.SaveGatewayClient(ctx, appoauth.RegisteredGatewayClient{ClientID: "bootstrap"}))
			require.NoError(t, store.DeleteGatewayClient(ctx, "bootstrap"))
			store.SetRegistrationQuota(config.MCPOAuthRegistrationQuotaConfig{MaxClients: capacity, Enforced: true})
			require.NoError(t, store.SaveSession(ctx, "existing", appoauth.SessionRecord{Subject: "person"}))
			const requests = 12
			var wg sync.WaitGroup
			results := make([]error, requests)
			clients := make([]appoauth.RegisteredGatewayClient, requests)
			for i := range requests {
				clients[i] = appoauth.RegisteredGatewayClient{ClientID: fmt.Sprintf("agw-%d", i)}
				wg.Go(func() { results[i] = store.SaveGatewayClient(ctx, clients[i]) })
			}
			wg.Wait()
			var admitted []appoauth.RegisteredGatewayClient
			for i, opErr := range results {
				client, err := store.PeekGatewayClient(ctx, clients[i].ClientID)
				require.NoError(t, err)
				if opErr == nil {
					require.NotNil(t, client)
					admitted = append(admitted, clients[i])
				} else {
					require.ErrorIs(t, opErr, appoauth.ErrRegistrationCapacity)
					require.Nil(t, client)
				}
			}
			require.Len(t, admitted, capacity)
			updated := admitted[0]
			updated.ClientName = "updated"
			require.NoError(t, store.UpdateGatewayClient(ctx, updated))
			got, err := store.GetGatewayClient(ctx, updated.ClientID)
			require.NoError(t, err)
			require.Equal(t, "updated", got.ClientName)
			require.NoError(t, store.DeleteGatewayClient(ctx, updated.ClientID))
			require.NoError(t, store.SaveGatewayClient(ctx, appoauth.RegisteredGatewayClient{ClientID: "agw-next"}))
			session, err := store.GetSession(ctx, "existing")
			require.NoError(t, err)
			require.Equal(t, "person", session.Subject)
		})
	}
}

func TestRegistrationQuotaObserveExpiryAndLegacyManagement(t *testing.T) {
	ctx := t.Context()
	store, server := newSessionStore(t)
	now := time.Now().Truncate(time.Millisecond)
	server.SetTime(now)
	server.ClockTTL(true)
	token := "registration-management-token"
	hash := sha256.Sum256([]byte(token))
	legacy := appoauth.RegisteredGatewayClient{ClientID: "agw-legacy", RegistrationTokenHash: hex.EncodeToString(hash[:])}
	data, err := json.Marshal(legacy)
	require.NoError(t, err)
	require.NoError(t, server.Set("oauth:gwclient:"+legacy.ClientID, string(data)))
	server.SetTTL("oauth:gwclient:"+legacy.ClientID, 24*time.Hour)
	metadata := appoauth.NewMetadataService(nil, nil, nil, store)
	_, err = metadata.ReadClient(ctx, "https://gateway.test", legacy.ClientID, "expired-token")
	require.ErrorIs(t, err, appoauth.ErrRegistrationForbidden)
	require.Equal(t, 24*time.Hour, server.TTL("oauth:gwclient:"+legacy.ClientID))
	store.SetRegistrationQuota(config.MCPOAuthRegistrationQuotaConfig{MaxClients: 1})
	_, err = metadata.ReadClient(ctx, "https://gateway.test", legacy.ClientID, token)
	require.NoError(t, err)
	require.Equal(t, 30*24*time.Hour, server.TTL("oauth:gwclient:"+legacy.ClientID))
	require.NoError(t, store.SaveGatewayClient(ctx, appoauth.RegisteredGatewayClient{ClientID: "agw-observed"}))
	store.SetRegistrationQuota(config.MCPOAuthRegistrationQuotaConfig{MaxClients: 1, Enforced: true})
	next := appoauth.RegisteredGatewayClient{ClientID: "agw-next"}
	require.ErrorIs(t, store.SaveGatewayClient(ctx, next), appoauth.ErrRegistrationCapacity)
	server.SetTime(now.Add(20 * 24 * time.Hour))
	_, err = metadata.ReadClient(ctx, "https://gateway.test", legacy.ClientID, token)
	require.NoError(t, err)
	server.SetTime(now.Add(31 * 24 * time.Hour))
	require.ErrorIs(t, store.SaveGatewayClient(ctx, next), appoauth.ErrRegistrationCapacity)
	server.SetTime(now.Add(51 * 24 * time.Hour))
	require.NoError(t, store.SaveGatewayClient(ctx, next))
	client, err := store.GetGatewayClient(ctx, legacy.ClientID)
	require.NoError(t, err)
	require.Nil(t, client)
}

type pauseReservation struct {
	clustertest.Hook
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (h *pauseReservation) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if cmd.Name() == "evalsha" {
			h.once.Do(func() { close(h.entered); <-h.release })
		}
		return next(ctx, cmd)
	}
}

func TestRegistrationDeletedDuringRenewalReleasesCapacity(t *testing.T) {
	for _, op := range []string{"read", "update"} {
		t.Run(op, func(t *testing.T) {
			ctx := t.Context()
			server := miniredis.RunT(t)
			rdb := redis.NewClient(&redis.Options{Addr: server.Addr()})
			t.Cleanup(func() { require.NoError(t, rdb.Close()) })
			writer := infraoauth.NewStore(rdb)
			cfg := config.MCPOAuthRegistrationQuotaConfig{MaxClients: 1, Enforced: true}
			client := appoauth.RegisteredGatewayClient{ClientID: "agw-first"}
			require.NoError(t, writer.SaveGatewayClient(ctx, client))
			writer.SetRegistrationQuota(cfg)
			concurrent := redis.NewClient(&redis.Options{Addr: server.Addr()})
			t.Cleanup(func() { require.NoError(t, concurrent.Close()) })
			block := &pauseReservation{entered: make(chan struct{}), release: make(chan struct{})}
			concurrent.AddHook(block)
			reader := infraoauth.NewStore(concurrent)
			reader.SetRegistrationQuota(cfg)
			deleted := make(chan error, 1)
			go func() {
				if op == "update" {
					deleted <- reader.UpdateGatewayClient(ctx, client)
					return
				}
				reg, err := reader.GetGatewayClient(ctx, client.ClientID)
				if reg != nil {
					err = errors.New("read returned withdrawn registration")
				}
				deleted <- err
			}()
			<-block.entered
			err := writer.DeleteGatewayClient(ctx, client.ClientID)
			close(block.release)
			require.NoError(t, err)
			err = <-deleted
			if op == "update" {
				require.ErrorIs(t, err, appoauth.ErrClientNotFound)
			} else {
				require.NoError(t, err)
			}
			require.NoError(t, writer.SaveGatewayClient(ctx, appoauth.RegisteredGatewayClient{ClientID: "agw-next"}))
		})
	}
}

func TestRegistrationQuotaIndexOutage(t *testing.T) {
	ctx := t.Context()
	store, server := newSessionStore(t)
	require.NoError(t, server.Set("oauth:registration:leases", "wrong-index-type"))
	first := appoauth.RegisteredGatewayClient{ClientID: "agw-first"}
	require.NoError(t, store.SaveGatewayClient(ctx, first))
	first.ClientName = "edited"
	require.NoError(t, store.UpdateGatewayClient(ctx, first))
	got, err := store.GetGatewayClient(ctx, first.ClientID)
	require.NoError(t, err)
	require.Equal(t, "edited", got.ClientName)
	store.SetRegistrationQuota(config.MCPOAuthRegistrationQuotaConfig{MaxClients: 2, Enforced: true})
	next := appoauth.RegisteredGatewayClient{ClientID: "agw-next"}
	require.ErrorIs(t, store.SaveGatewayClient(ctx, next), appoauth.ErrRegistrationStoreUnavailable)
	got, err = store.PeekGatewayClient(ctx, next.ClientID)
	require.NoError(t, err)
	require.Nil(t, got)
	got, err = store.GetGatewayClient(ctx, first.ClientID)
	require.NoError(t, err)
	require.Equal(t, first.ClientID, got.ClientID)
}

func TestRegistrationQuotaIndexLossRequiresObservation(t *testing.T) {
	ctx := t.Context()
	store, server := newSessionStore(t)
	now := time.Now().Truncate(time.Millisecond)
	server.SetTime(now)
	server.ClockTTL(true)
	cfg := config.MCPOAuthRegistrationQuotaConfig{MaxClients: 1, Enforced: true}
	current := appoauth.RegisteredGatewayClient{ClientID: "agw-current"}
	next := appoauth.RegisteredGatewayClient{ClientID: "agw-next"}
	require.NoError(t, store.SaveGatewayClient(ctx, current))
	store.SetRegistrationQuota(cfg)
	require.True(t, server.Del("oauth:registration:leases"))
	server.SetTime(now.Add(24 * time.Hour))
	got, err := store.GetGatewayClient(ctx, current.ClientID)
	require.NoError(t, err)
	require.Equal(t, current.ClientID, got.ClientID)
	require.Equal(t, 29*24*time.Hour, server.TTL("oauth:gwclient:"+current.ClientID))
	require.ErrorIs(t, store.UpdateGatewayClient(ctx, current), appoauth.ErrRegistrationStoreUnavailable)
	require.ErrorIs(t, store.SaveGatewayClient(ctx, next), appoauth.ErrRegistrationStoreUnavailable)
	require.False(t, server.Exists("oauth:registration:leases"))
	cfg.Enforced = false
	store.SetRegistrationQuota(cfg)
	_, err = store.GetGatewayClient(ctx, current.ClientID)
	require.NoError(t, err)
	cfg.Enforced = true
	store.SetRegistrationQuota(cfg)
	require.ErrorIs(t, store.SaveGatewayClient(ctx, next), appoauth.ErrRegistrationCapacity)
	require.NoError(t, store.DeleteGatewayClient(ctx, current.ClientID))
	server.SetTime(now.Add(65 * 24 * time.Hour))
	require.NoError(t, store.SaveGatewayClient(ctx, next))
	server.SetTime(now.Add(100 * 24 * time.Hour))
	require.NoError(t, store.SaveGatewayClient(ctx, current))
}

type loseRegistrationReply struct {
	clustertest.Hook
	command string
}

func (h loseRegistrationReply) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		err := next(ctx, cmd)
		if err == nil && cmd.Name() == h.command {
			return errors.New("connection lost after command")
		}
		return err
	}
}

func TestRegistrationAmbiguousRedisReply(t *testing.T) {
	ctx := t.Context()
	normal, server := newSessionStore(t)
	require.NoError(t, normal.SaveGatewayClient(ctx, appoauth.RegisteredGatewayClient{ClientID: "bootstrap"}))
	require.NoError(t, normal.DeleteGatewayClient(ctx, "bootstrap"))
	cfg := config.MCPOAuthRegistrationQuotaConfig{MaxClients: 1, Enforced: true}
	normal.SetRegistrationQuota(cfg)
	faulty := func(cmd string) *infraoauth.Store {
		rdb := redis.NewClient(&redis.Options{Addr: server.Addr()})
		t.Cleanup(func() { require.NoError(t, rdb.Close()) })
		rdb.AddHook(loseRegistrationReply{command: cmd})
		s := infraoauth.NewStore(rdb)
		s.SetRegistrationQuota(cfg)
		return s
	}
	current := appoauth.RegisteredGatewayClient{ClientID: "agw-current"}
	require.ErrorIs(t, faulty("set").SaveGatewayClient(ctx, current), appoauth.ErrRegistrationStoreUnavailable)
	require.ErrorIs(t, normal.SaveGatewayClient(ctx, appoauth.RegisteredGatewayClient{ClientID: "agw-next"}), appoauth.ErrRegistrationCapacity)
	got, err := faulty("pexpireat").GetGatewayClient(ctx, current.ClientID)
	require.NoError(t, err)
	require.Equal(t, current.ClientID, got.ClientID)
}

type unavailableRegistrationWithdrawal struct {
	clustertest.Hook
	key string
}

func (h unavailableRegistrationWithdrawal) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		args := cmd.Args()
		if (cmd.Name() == "evalsha" || cmd.Name() == "eval") && len(args) > 3 && args[3] == h.key {
			return errors.New("registration Redis operation unavailable")
		}
		return next(ctx, cmd)
	}
}

func TestRegistrationWithdrawalRecoversFromUnavailableCleanup(t *testing.T) {
	for _, recovery := range []string{"repeat withdrawal", "admission"} {
		t.Run(recovery, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			store, server := newSessionStore(t)
			cfg := config.MCPOAuthRegistrationQuotaConfig{MaxClients: 1, Enforced: true}
			client := appoauth.RegisteredGatewayClient{ClientID: "agw-first"}
			require.NoError(t, store.SaveGatewayClient(ctx, client))
			store.SetRegistrationQuota(cfg)

			rdb := clustertest.New(redis.NewClient(&redis.Options{Addr: server.Addr()}))
			t.Cleanup(func() { require.NoError(t, rdb.Close()) })
			rdb.AddHook(unavailableRegistrationWithdrawal{key: "oauth:registration:leases"})
			withUnavailableCleanup := infraoauth.NewStore(rdb)
			withUnavailableCleanup.SetRegistrationQuota(cfg)
			require.ErrorIs(t, withUnavailableCleanup.DeleteGatewayClient(ctx, client.ClientID), appoauth.ErrRegistrationStoreUnavailable)
			got, err := store.PeekGatewayClient(ctx, client.ClientID)
			require.NoError(t, err)
			require.Nil(t, got)

			if recovery == "repeat withdrawal" {
				require.NoError(t, store.DeleteGatewayClient(ctx, client.ClientID))
				require.False(t, server.Exists("oauth:{oauth:registration:leases}:withdrawals"))
			}
			require.NoError(t, store.SaveGatewayClient(ctx, appoauth.RegisteredGatewayClient{ClientID: "agw-next"}))
			require.False(t, server.Exists("oauth:{oauth:registration:leases}:withdrawals"))
		})
	}
}

func TestRegistrationWithdrawalRetainsCapacityUntilClientIsGone(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, server := newSessionStore(t)
	client := appoauth.RegisteredGatewayClient{ClientID: "agw-first"}
	require.NoError(t, store.SaveGatewayClient(ctx, client))
	cfg := config.MCPOAuthRegistrationQuotaConfig{MaxClients: 1, Enforced: true}
	store.SetRegistrationQuota(cfg)

	rdb := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { require.NoError(t, rdb.Close()) })
	rdb.AddHook(unavailableRegistrationWithdrawal{key: "oauth:gwclient:" + client.ClientID})
	withUnavailableStorage := infraoauth.NewStore(rdb)
	withUnavailableStorage.SetRegistrationQuota(cfg)
	require.ErrorIs(t, withUnavailableStorage.DeleteGatewayClient(ctx, client.ClientID), appoauth.ErrRegistrationStoreUnavailable)
	got, err := store.PeekGatewayClient(ctx, client.ClientID)
	require.NoError(t, err)
	require.NotNil(t, got)
	next := appoauth.RegisteredGatewayClient{ClientID: "agw-next"}
	require.ErrorIs(t, store.SaveGatewayClient(ctx, next), appoauth.ErrRegistrationCapacity)
	require.NoError(t, store.DeleteGatewayClient(ctx, client.ClientID))
	require.NoError(t, store.SaveGatewayClient(ctx, next))
}

func TestRegistrationWithdrawalRequiresRoomInJournalBeforeDeleting(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, server := newSessionStore(t)
	client := appoauth.RegisteredGatewayClient{ClientID: "agw-first"}
	require.NoError(t, store.SaveGatewayClient(ctx, client))
	store.SetRegistrationQuota(config.MCPOAuthRegistrationQuotaConfig{MaxClients: 16})
	for i := range 16 {
		id := fmt.Sprintf("agw-pending-%d", i)
		require.NoError(t, server.Set("oauth:gwclient:"+id, `{}`))
		server.HSet("oauth:{oauth:registration:leases}:withdrawals", id, "pending")
	}
	require.ErrorIs(t, store.DeleteGatewayClient(ctx, client.ClientID), appoauth.ErrRegistrationStoreUnavailable)
	got, err := store.PeekGatewayClient(ctx, client.ClientID)
	require.NoError(t, err)
	require.NotNil(t, got)

	require.True(t, server.Del("oauth:gwclient:agw-pending-0"))
	require.NoError(t, store.DeleteGatewayClient(ctx, client.ClientID))
	got, err = store.PeekGatewayClient(ctx, client.ClientID)
	require.NoError(t, err)
	require.Nil(t, got)
}

type pauseWithdrawalCleanup struct {
	clustertest.Hook
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (h *pauseWithdrawalCleanup) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		args := cmd.Args()
		if (cmd.Name() == "evalsha" || cmd.Name() == "eval") && len(args) == 7 && args[3] == "oauth:registration:leases" {
			h.once.Do(func() { close(h.entered) })
			select {
			case <-h.release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return next(ctx, cmd)
	}
}

func TestRegistrationWithdrawalReconciliationKeepsANewerRegistration(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, server := newSessionStore(t)
	client := appoauth.RegisteredGatewayClient{ClientID: "agw-first", ClientName: "original"}
	require.NoError(t, store.SaveGatewayClient(ctx, client))
	cfg := config.MCPOAuthRegistrationQuotaConfig{MaxClients: 1, Enforced: true}
	store.SetRegistrationQuota(cfg)

	faulty := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { require.NoError(t, faulty.Close()) })
	faulty.AddHook(unavailableRegistrationWithdrawal{key: "oauth:registration:leases"})
	withdrawal := infraoauth.NewStore(faulty)
	withdrawal.SetRegistrationQuota(cfg)
	require.ErrorIs(t, withdrawal.DeleteGatewayClient(ctx, client.ClientID), appoauth.ErrRegistrationStoreUnavailable)

	rdb := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { require.NoError(t, rdb.Close()) })
	pause := &pauseWithdrawalCleanup{entered: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(pause.release) })
	t.Cleanup(release)
	rdb.AddHook(pause)
	concurrent := infraoauth.NewStore(rdb)
	concurrent.SetRegistrationQuota(cfg)
	result := make(chan error, 1)
	go func() {
		result <- concurrent.SaveGatewayClient(ctx, appoauth.RegisteredGatewayClient{ClientID: "agw-next"})
	}()
	select {
	case <-pause.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("withdrawal reconciliation did not reach cleanup")
	}
	require.NoError(t, store.DeleteGatewayClient(ctx, client.ClientID))
	client.ClientName = "replacement"
	require.NoError(t, store.SaveGatewayClient(ctx, client))
	release()
	require.ErrorIs(t, <-result, appoauth.ErrRegistrationCapacity)
	got, err := store.PeekGatewayClient(ctx, client.ClientID)
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, client.ClientName, got.ClientName)
	require.ErrorIs(t, store.SaveGatewayClient(ctx, appoauth.RegisteredGatewayClient{ClientID: "agw-later"}), appoauth.ErrRegistrationCapacity)
}
