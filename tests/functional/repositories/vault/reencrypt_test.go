//go:build functional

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
	"os"
	"strconv"
	"testing"
	"time"

	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/vault"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	"github.com/NeuralTrust/TrustGate/pkg/infra/database"
	gatewayrepo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/gateway"
	outboxrepo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/outbox"
	repo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/vault"
	"github.com/NeuralTrust/TrustGate/tests/functional/repositories/internal/pgtest"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

const (
	oldKey = "functional-test-secret-0123456789abcdef"
	newKey = "new-functional-secret-0123456789abcdef"
)

func setup(t *testing.T) (*database.Connection, ids.GatewayID) {
	t.Helper()
	dsn := os.Getenv("PG_TEST_URL")
	if dsn == "" {
		t.Skip("PG_TEST_URL not set; skipping vault repository integration test")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "TRUNCATE TABLE vault_credentials, gateways CASCADE")
		pool.Close()
	})
	require.NoError(t, pgtest.ApplyMigrations(pool))
	conn := &database.Connection{Pool: pool}
	g, err := gatewaydomain.New("vault")
	require.NoError(t, err)
	require.NoError(t, gatewayrepo.NewRepository(conn, outboxrepo.NewRepository(conn)).Save(ctx, g))
	return conn, g.ID
}

func newCipher(t *testing.T, secret string, read ...string) *crypto.Cipher {
	t.Helper()
	c, err := crypto.NewCipher(secret, read...)
	require.NoError(t, err)
	return c
}

func credential(t *testing.T, gw ids.GatewayID, sub string) *domain.Credential {
	t.Helper()
	c, err := domain.NewCredential(gw, sub, "github", "acct", "access-"+sub, "refresh-"+sub, nil, time.Now().Add(time.Hour).UTC())
	require.NoError(t, err)
	return c
}

func TestRepository_ReencryptCredentials(t *testing.T) {
	conn, gw := setup(t)
	ctx := context.Background()
	const count = 501
	before := repo.NewRepository(conn, newCipher(t, oldKey))
	for i := range count {
		require.NoError(t, before.Upsert(ctx, credential(t, gw, strconv.Itoa(i))))
	}
	require.NoError(t, repo.NewRepository(conn, newCipher(t, "another-functional-secret-0123456789")).Upsert(ctx, credential(t, gw, "foreign")))
	read, err := before.Find(ctx, gw, "7", "github")
	require.NoError(t, err)

	cipher := newCipher(t, newKey, oldKey)
	both := repo.NewRepository(conn, cipher)
	moved, failed, err := both.ReencryptCredentials(ctx, cipher)
	require.NoError(t, err)
	require.Equal(t, count, moved, "every page is visited")
	require.Equal(t, 1, failed)

	after := repo.NewRepository(conn, newCipher(t, newKey))
	got, err := after.Find(ctx, gw, "7", "github")
	require.NoError(t, err)
	require.Equal(t, "access-7", got.AccessToken)
	require.Equal(t, "refresh-7", got.RefreshToken)
	require.Equal(t, read.UpdatedAt, got.UpdatedAt, "moving a credential does not count as an update of it")

	moved, failed, err = both.ReencryptCredentials(ctx, cipher)
	require.NoError(t, err)
	require.Zero(t, moved)
	require.Equal(t, 1, failed)
}
