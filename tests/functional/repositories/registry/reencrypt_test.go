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

package registry_test

import (
	"context"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	"github.com/NeuralTrust/TrustGate/pkg/infra/database"
	outboxrepo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/outbox"
	repo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/registry"
	"github.com/stretchr/testify/require"
)

const newTestSecretKey = "new-functional-secret-0123456789abcdef"

func repoWithKeys(t *testing.T, conn *database.Connection, secret string, read ...string) (*repo.Repository, *crypto.Cipher) {
	t.Helper()
	cipher, err := crypto.NewCipher(secret, read...)
	require.NoError(t, err)
	sealer, err := crypto.NewFieldSealer(secret, crypto.RegistrySecretsPurpose, read...)
	require.NoError(t, err)
	return repo.NewRepository(conn, cipher, outboxrepo.NewRepository(conn), repo.WithFieldSealer(sealer, true)), cipher
}

func storedRow(t *testing.T, conn *database.Connection, id ids.RegistryID) string {
	t.Helper()
	var raw string
	require.NoError(t, conn.Pool.QueryRow(context.Background(),
		`SELECT concat_ws('|', auth, provider_options::text, mcp_target::text, a2a_target::text, updated_at::text) FROM registries WHERE id = $1`, id).Scan(&raw))
	return raw
}

func TestRepository_ReencryptCredentials(t *testing.T) {
	before, gw, conn := setupRepo(t)
	ctx := context.Background()
	gwID := seedGateway(t, gw, "reencrypt")

	llm := validRegistry(t, gwID, "llm")
	llm.LLMTarget.Auth = domain.NewAPIKeyAuth("provider-key")
	llm.LLMTarget.ProviderOptions = map[string]any{
		"headers": map[string]string{"X-Provider": headerValue},
		"budget":  int64(9007199254740993),
	}
	mcp := staticMCPRegistry(t, gwID, "mcp")
	agent := a2aRegistry(t, gwID)
	cloud := a2aRegistry(t, gwID)
	cloud.Name = "Cloud agent"
	cloud.A2ATarget.Auth = nil
	cloud.A2ATarget.CloudAuth = &domain.A2ACloudAuth{AWS: &domain.A2AAWSAuth{SecretAccessKey: "aws-secret", SessionToken: "aws-session"}}
	moving := []*domain.Registry{llm, mcp, agent, cloud}
	for _, reg := range moving {
		require.NoError(t, before.Save(ctx, reg))
	}
	foreignRepo, _ := repoWithKeys(t, conn, "another-functional-secret-0123456789")
	foreign := staticMCPRegistry(t, gwID, "foreign")
	require.NoError(t, foreignRepo.Save(ctx, foreign))
	foreignRow := storedRow(t, conn, foreign.ID)
	markers := outboxCount(t, conn)

	both, cipher := repoWithKeys(t, conn, newTestSecretKey, testSecretKey)
	moved, failed, err := both.ReencryptCredentials(ctx, cipher)
	require.NoError(t, err)
	require.Equal(t, len(moving), moved)
	require.Equal(t, 1, failed)
	require.Equal(t, markers, outboxCount(t, conn), "the decrypted configuration did not change")
	require.Equal(t, foreignRow, storedRow(t, conn, foreign.ID), "a credential no key opens stays as stored")

	after, _ := repoWithKeys(t, conn, newTestSecretKey)
	got, err := after.FindByID(ctx, llm.ID)
	require.NoError(t, err)
	require.Equal(t, "provider-key", got.LLMTarget.Auth.APIKey.APIKey)
	headers, ok := domain.ProviderOptionHeaders(got.ProviderOptions())
	require.True(t, ok)
	require.Equal(t, headerValue, headers["X-Provider"])
	require.Contains(t, storedRow(t, conn, llm.ID), "9007199254740993", "other options keep their exact value")
	got, err = after.FindByID(ctx, mcp.ID)
	require.NoError(t, err)
	require.Equal(t, staticValue, got.MCPTarget.Auth.Value)
	require.Equal(t, headerValue, got.MCPTarget.Headers["X-Api-Key"])
	got, err = after.FindByID(ctx, agent.ID)
	require.NoError(t, err)
	require.Equal(t, staticValue, got.A2ATarget.Auth.Value)
	require.Equal(t, headerValue, got.A2ATarget.Headers["X-Tenant"])
	got, err = after.FindByID(ctx, cloud.ID)
	require.NoError(t, err)
	require.Equal(t, "aws-secret", got.A2ATarget.CloudAuth.AWS.SecretAccessKey)
	require.Equal(t, "aws-session", got.A2ATarget.CloudAuth.AWS.SessionToken)

	rows := make([]string, len(moving))
	for i, reg := range moving {
		rows[i] = storedRow(t, conn, reg.ID)
	}
	moved, failed, err = both.ReencryptCredentials(ctx, cipher)
	require.NoError(t, err)
	require.Zero(t, moved)
	require.Equal(t, 1, failed)
	for i, reg := range moving {
		require.Equal(t, rows[i], storedRow(t, conn, reg.ID), "a row already moved is not written again")
	}
}
