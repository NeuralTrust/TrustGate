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

package oauth

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	appoauth "github.com/NeuralTrust/TrustGate/pkg/app/oauth"
	"github.com/NeuralTrust/TrustGate/pkg/common/otelcount"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel/attribute"
)

const (
	registrationIndexKey        = "oauth:registration:leases"
	registrationWithdrawalsKey  = "oauth:{" + registrationIndexKey + "}:withdrawals"
	registrationWithdrawalBatch = 16
)

// Existing registration keys occupy different Redis Cluster slots.
// Reserve before touching their TTL, with one absolute deadline for both operations.
// An ambiguous record write retains its reservation until expiry.
var reserveRegistration = redis.NewScript(`
if not redis.call('ZSCORE', KEYS[1], '') then
    if ARGV[5] == '1' then return {-1, 0, 0} end
    redis.call('ZADD', KEYS[1], -1, '')
    redis.call('PERSIST', KEYS[1])
end
local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000 + math.floor(tonumber(clock[2]) / 1000)
local deadline = now + tonumber(ARGV[2])
local expired = redis.call('ZRANGEBYSCORE', KEYS[1], 0, now, 'LIMIT', 0, 128)
if #expired > 0 then redis.call('ZREM', KEYS[1], unpack(expired)) end
local admission = 0
local withdrawals = 0
if ARGV[4] == '1' then
    if redis.call('HLEN', KEYS[2]) > 0 then
        withdrawals = 1
        if redis.call('HEXISTS', KEYS[2], ARGV[1]) == 1 then return {0, 1, withdrawals} end
    end
    local count = redis.call('ZCOUNT', KEYS[1], '(' .. now, '+inf')
    if count >= tonumber(ARGV[3]) then
        admission = 1
        if ARGV[5] == '1' then return {0, admission, withdrawals} end
    end
end
redis.call('ZADD', KEYS[1], deadline, ARGV[1])
return {deadline, admission, withdrawals}
`)

var releaseMissingRegistration = redis.NewScript(`
local score = redis.call('ZSCORE', KEYS[1], ARGV[1])
if score and tonumber(score) == tonumber(ARGV[2]) then
    return redis.call('ZREM', KEYS[1], ARGV[1])
end
return 0
`)

var beginRegistrationWithdrawal = redis.NewScript(`
local token = redis.call('HGET', KEYS[1], ARGV[1])
if token then return token end
if redis.call('HLEN', KEYS[1]) >= tonumber(ARGV[3]) then return '' end
redis.call('HSET', KEYS[1], ARGV[1], ARGV[2])
return ARGV[2]
`)

var deleteRegisteredClient = redis.NewScript(`
local raw = redis.call('GET', KEYS[1])
if not raw then return 1 end
if raw == ARGV[1] or (ARGV[2] ~= '' and cjson.decode(raw).registration_token_hash == ARGV[2]) then
    return redis.call('DEL', KEYS[1])
end
return 0
`)

var completeRegistrationWithdrawals = redis.NewScript(`
local completed = 0
for i = 1, #ARGV, 2 do
    local id = ARGV[i]
    if redis.call('HGET', KEYS[2], id) == ARGV[i + 1] then
        redis.call('ZREM', KEYS[1], id)
        redis.call('HDEL', KEYS[2], id)
        completed = completed + 1
    end
end
return completed
`)

var sampleRegistrationWithdrawals = redis.NewScript(`
local entries = {}
for _, id in ipairs(redis.call('HRANDFIELD', KEYS[1], ARGV[1])) do
    entries[#entries + 1] = id
    entries[#entries + 1] = redis.call('HGET', KEYS[1], id)
end
return entries
`)

func (s *Store) registrationIndexFailure(ctx context.Context, err error) error {
	otelcount.Add(ctx, "trustgate/oauth", "trustgate.oauth.registration.accounting_failures", "Failed registration quota operations", 1)
	if s.registrationQuota.Enforced {
		return fmt.Errorf("%w: registration quota: %w", appoauth.ErrRegistrationStoreUnavailable, err)
	}
	return nil
}

// SetRegistrationQuota configures admission for newly minted registration IDs.
func (s *Store) SetRegistrationQuota(cfg config.MCPOAuthRegistrationQuotaConfig) {
	if cfg.MaxClients > 0 {
		s.registrationQuota = cfg
	}
}

func (s *Store) reserveGatewayClient(ctx context.Context, id string, create bool) (time.Time, error) {
	keys := []string{registrationIndexKey, registrationWithdrawalsKey}
	args := []any{id, gatewayClientTTL.Milliseconds(), s.registrationQuota.MaxClients, create, s.registrationQuota.Enforced}
	result, err := reserveRegistration.Run(ctx, s.rdb, keys, args...).Int64Slice()
	if err == nil && len(result) == 3 && result[2] != 0 {
		if s.reconcileRegistrationWithdrawals(ctx) && result[0] == 0 {
			result, err = reserveRegistration.Run(ctx, s.rdb, keys, args...).Int64Slice()
		}
	}
	if err != nil {
		return time.Time{}, s.registrationIndexFailure(ctx, err)
	}
	if len(result) != 3 {
		return time.Time{}, s.registrationIndexFailure(ctx, errors.New("invalid quota response"))
	}
	if result[0] < 0 {
		return time.Time{}, s.registrationIndexFailure(ctx, errors.New("registration index requires observation"))
	}
	if create {
		outcome := "allowed"
		if result[0] == 0 {
			outcome = "rejected"
		} else if result[1] != 0 {
			outcome = "would_reject"
		}
		otelcount.Add(ctx, "trustgate/oauth", "trustgate.oauth.registration.admissions", "Dynamic client registrations by quota outcome", 1, attribute.String("outcome", outcome))
	}
	if result[0] == 0 {
		return time.Time{}, appoauth.ErrRegistrationCapacity
	}
	return time.UnixMilli(result[0]), nil
}

// SaveGatewayClient creates a dynamically registered client.
func (s *Store) SaveGatewayClient(ctx context.Context, c appoauth.RegisteredGatewayClient) error {
	return s.writeGatewayClient(ctx, c, true)
}

// UpdateGatewayClient replaces metadata only while the authorized registration exists.
func (s *Store) UpdateGatewayClient(ctx context.Context, c appoauth.RegisteredGatewayClient) error {
	return s.writeGatewayClient(ctx, c, false)
}

func (s *Store) writeGatewayClient(ctx context.Context, c appoauth.RegisteredGatewayClient, create bool) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return fmt.Errorf("oauth: encode registration: %w", err)
	}
	deadline, err := s.reserveGatewayClient(ctx, c.ClientID, create)
	if err != nil {
		return err
	}
	mode := "XX"
	if create {
		mode = "NX"
	}
	options := redis.SetArgs{Mode: mode, ExpireAt: deadline}
	if deadline.IsZero() {
		options.TTL = gatewayClientTTL
	}
	err = s.rdb.SetArgs(ctx, gatewayClientPrefix+c.ClientID, raw, options).Err()
	if errors.Is(err, redis.Nil) && !create {
		if err := s.releaseMissingClient(ctx, c.ClientID, deadline); err != nil {
			return err
		}
		return appoauth.ErrClientNotFound
	}
	if err != nil {
		return fmt.Errorf("%w: store registration: %w", appoauth.ErrRegistrationStoreUnavailable, err)
	}
	return nil
}

// PeekGatewayClient loads client metadata without refreshing its expiry.
func (s *Store) PeekGatewayClient(ctx context.Context, clientID string) (*appoauth.RegisteredGatewayClient, error) {
	raw, err := s.rdb.Get(ctx, gatewayClientPrefix+clientID).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: load registration: %w", appoauth.ErrRegistrationStoreUnavailable, err)
	}
	var client appoauth.RegisteredGatewayClient
	if err := json.Unmarshal(raw, &client); err != nil {
		return nil, fmt.Errorf("oauth: decode registration: %w", err)
	}
	return &client, nil
}

// GetGatewayClient loads an active client and renews its registration.
func (s *Store) GetGatewayClient(ctx context.Context, clientID string) (*appoauth.RegisteredGatewayClient, error) {
	client, err := s.PeekGatewayClient(ctx, clientID)
	if err != nil || client == nil {
		return nil, err
	}
	deadline, err := s.reserveGatewayClient(ctx, clientID, false)
	if err != nil {
		// An index outage must not interrupt login for an already stored client.
		return client, nil
	}
	key := gatewayClientPrefix + clientID
	var renewed *redis.BoolCmd
	if deadline.IsZero() {
		renewed = s.rdb.PExpire(ctx, key, gatewayClientTTL)
	} else {
		renewed = s.rdb.PExpireAt(ctx, key, deadline)
	}
	exists, err := renewed.Result()
	if err != nil {
		otelcount.Add(ctx, "trustgate/oauth", "trustgate.oauth.registration.renewal_failures", "Failed expiry renewals of readable registrations", 1)
		return client, nil
	}
	if !exists {
		return nil, s.releaseMissingClient(ctx, clientID, deadline)
	}
	return client, nil
}

func (s *Store) releaseMissingClient(ctx context.Context, id string, deadline time.Time) error {
	if deadline.IsZero() {
		return nil
	}
	if err := releaseMissingRegistration.Run(ctx, s.rdb, []string{registrationIndexKey}, id, deadline.UnixMilli()).Err(); err != nil {
		return s.registrationIndexFailure(ctx, err)
	}
	return nil
}

// DeleteGatewayClient withdraws a client and releases its admission slot.
func (s *Store) DeleteGatewayClient(ctx context.Context, clientID string) error {
	key := gatewayClientPrefix + clientID
	raw, err := s.rdb.Get(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		token, err := s.rdb.HGet(ctx, registrationWithdrawalsKey, clientID).Result()
		if errors.Is(err, redis.Nil) {
			return nil
		}
		if err != nil {
			return s.registrationIndexFailure(ctx, err)
		}
		exists, err := s.rdb.Exists(ctx, key).Result()
		if err != nil {
			return fmt.Errorf("%w: confirm registration withdrawal: %w", appoauth.ErrRegistrationStoreUnavailable, err)
		}
		if exists != 0 {
			return nil
		}
		return s.finishRegistrationWithdrawal(ctx, clientID, token)
	}
	if err != nil {
		return fmt.Errorf("%w: load registration for deletion: %w", appoauth.ErrRegistrationStoreUnavailable, err)
	}
	var client appoauth.RegisteredGatewayClient
	if err := json.Unmarshal(raw, &client); err != nil {
		return fmt.Errorf("oauth: decode registration for deletion: %w", err)
	}
	keys := []string{registrationWithdrawalsKey}
	args := []any{clientID, rand.Text(), max(s.registrationQuota.MaxClients, registrationWithdrawalBatch)}
	token, err := beginRegistrationWithdrawal.Run(ctx, s.rdb, keys, args...).Text()
	if err == nil && token == "" && s.reconcileRegistrationWithdrawals(ctx) {
		token, err = beginRegistrationWithdrawal.Run(ctx, s.rdb, keys, args...).Text()
	}
	if err != nil {
		return fmt.Errorf("%w: start registration withdrawal: %w", appoauth.ErrRegistrationStoreUnavailable, err)
	}
	if token == "" {
		return fmt.Errorf("%w: pending registration withdrawals reached capacity", appoauth.ErrRegistrationStoreUnavailable)
	}
	removed, err := deleteRegisteredClient.Run(ctx, s.rdb, []string{key}, raw, client.RegistrationTokenHash).Bool()
	if err != nil {
		return fmt.Errorf("%w: delete registration: %w", appoauth.ErrRegistrationStoreUnavailable, err)
	}
	if !removed {
		return fmt.Errorf("%w: registration changed during withdrawal", appoauth.ErrRegistrationStoreUnavailable)
	}
	return s.finishRegistrationWithdrawal(ctx, clientID, token)
}

func (s *Store) finishRegistrationWithdrawal(ctx context.Context, id, token string) error {
	if err := completeRegistrationWithdrawals.Run(ctx, s.rdb, []string{registrationIndexKey, registrationWithdrawalsKey}, id, token).Err(); err != nil {
		return s.registrationIndexFailure(ctx, err)
	}
	return nil
}

func (s *Store) reconcileRegistrationWithdrawals(ctx context.Context) bool {
	entries, err := sampleRegistrationWithdrawals.Run(ctx, s.rdb, []string{registrationWithdrawalsKey}, registrationWithdrawalBatch).StringSlice()
	if err != nil || len(entries) == 0 {
		return false
	}
	exists := make([]*redis.IntCmd, len(entries)/2)
	_, err = s.rdb.Pipelined(ctx, func(pipe redis.Pipeliner) error {
		for i := range exists {
			exists[i] = pipe.Exists(ctx, gatewayClientPrefix+entries[2*i])
		}
		return nil
	})
	if err != nil {
		return false
	}
	missing := make([]any, 0, len(entries))
	for i, cmd := range exists {
		if cmd.Val() == 0 {
			missing = append(missing, entries[2*i], entries[2*i+1])
		}
	}
	if len(missing) == 0 {
		return false
	}
	completed, err := completeRegistrationWithdrawals.Run(ctx, s.rdb, []string{registrationIndexKey, registrationWithdrawalsKey}, missing...).Int()
	return err == nil && completed > 0
}
