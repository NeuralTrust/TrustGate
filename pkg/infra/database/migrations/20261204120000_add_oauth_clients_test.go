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

package migrations

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAddOAuthClientsMigration(t *testing.T) {
	const gatewayG = "aaaaaaaa-0000-0000-0000-000000000010"
	const table = `SELECT COUNT(*) FROM pg_class WHERE relname = 'oauth_clients' AND relnamespace = pg_my_temp_schema()`
	ctx, tx := beginShadowTx(t, `
		CREATE TEMP TABLE gateways (id UUID PRIMARY KEY) ON COMMIT DROP;
		INSERT INTO gateways (id) VALUES ('`+gatewayG+`')`)

	runTwice(t, ctx, tx, upAddOAuthClients)
	require.Equal(t, 1, countOf(t, ctx, tx, table))
	hash := strings.Repeat("a", 64)
	const insert = `INSERT INTO oauth_clients (client_id, gateway_id, name, kind, redirect_uris, secret_hash, created_at, secret_rotated_at) VALUES ($1, $2, $3, $4, '[]', $5, now(), now())`
	_, err := tx.Exec(ctx, insert, "agwc-1", gatewayG, "Copilot", "m365_copilot", hash)
	require.NoError(t, err)
	require.Equal(t, "23505", sqlStateOf(t, ctx, tx, insert, "agwc-1", gatewayG, "Copilot", "m365_copilot", hash), "a client id is unique")
	require.Equal(t, "23514", sqlStateOf(t, ctx, tx, insert, "agwc-2", gatewayG, "Copilot", "custom", hash), "the kind is a known one")
	require.Equal(t, "23514", sqlStateOf(t, ctx, tx, insert, "agwc-3", gatewayG, "", "m365_copilot", hash), "a client has a name")
	require.Equal(t, "23514", sqlStateOf(t, ctx, tx, insert, "agwc-4", gatewayG, "Copilot", "m365_copilot", "plain-secret"), "only a SHA-256 digest is stored")
	require.Equal(t, "23503", sqlStateOf(t, ctx, tx, insert, "agwc-5", "bbbbbbbb-0000-0000-0000-000000000010", "Copilot", "m365_copilot", hash), "the gateway must exist")
	_, err = tx.Exec(ctx, `DELETE FROM gateways`)
	require.NoError(t, err)
	require.Zero(t, countOf(t, ctx, tx, `SELECT COUNT(*) FROM oauth_clients`), "a gateway's clients go with it")

	runTwice(t, ctx, tx, downAddOAuthClients)
	require.Zero(t, countOf(t, ctx, tx, table))
}
