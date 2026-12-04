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
	"context"

	"github.com/NeuralTrust/TrustGate/pkg/infra/database"
	"github.com/jackc/pgx/v5"
)

func init() {
	database.RegisterMigration(database.Migration{
		ID:   "20261204120000_add_oauth_clients",
		Name: "store the confidential OAuth clients an admin registers for a gateway",
		Up:   upAddOAuthClients,
		Down: downAddOAuthClients,
	})
}

// upAddOAuthClients stores one row per client an admin registers for a
// gateway (Microsoft 365 Copilot, which only authenticates with a secret).
// Only the SHA-256 of the secret is kept. The kind fixes the redirect URIs,
// which are stored as issued so a later change to a kind's list does not move
// clients already pasted into another product.
func upAddOAuthClients(ctx context.Context, tx pgx.Tx) error {
	const ddl = llmStoreLockTimeout + `
		CREATE TABLE IF NOT EXISTS oauth_clients (
			client_id         TEXT PRIMARY KEY,
			gateway_id        UUID NOT NULL REFERENCES gateways(id) ON DELETE CASCADE,
			name              TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 400),
			kind              TEXT NOT NULL CHECK (kind IN ('m365_copilot')),
			redirect_uris     JSONB NOT NULL,
			secret_hash       TEXT NOT NULL CHECK (length(secret_hash) = 64),
			created_by        TEXT NOT NULL DEFAULT '',
			created_at        TIMESTAMPTZ NOT NULL,
			secret_rotated_at TIMESTAMPTZ NOT NULL
		);
		CREATE INDEX IF NOT EXISTS oauth_clients_gateway_id_idx ON oauth_clients (gateway_id);`
	_, err := tx.Exec(ctx, ddl)
	return err
}

func downAddOAuthClients(ctx context.Context, tx pgx.Tx) error {
	const ddl = llmStoreLockTimeout + `DROP TABLE IF EXISTS oauth_clients;`
	_, err := tx.Exec(ctx, ddl)
	return err
}
