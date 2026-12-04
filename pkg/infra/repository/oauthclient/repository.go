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

// Package oauthclient is the pgx-backed store of the confidential OAuth
// clients an admin registers for a gateway.
package oauthclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
	"github.com/NeuralTrust/TrustGate/pkg/infra/database"
	"github.com/NeuralTrust/TrustGate/pkg/infra/repository/outbox"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	pgUniqueViolation     = "23505"
	pgForeignKeyViolation = "23503"
)

const selectColumns = `
	SELECT client_id, gateway_id, name, kind, redirect_uris, secret_hash, created_by, created_at, secret_rotated_at
	  FROM oauth_clients`

var _ domain.Repository = (*Repository)(nil)

// Repository stores the clients. They ride the config snapshot, so every
// write appends the gateway's change marker in the same transaction.
type Repository struct {
	conn   *database.Connection
	outbox outbox.Appender
}

// NewRepository builds the repository; appender may be nil.
func NewRepository(conn *database.Connection, appender outbox.Appender) *Repository {
	return &Repository{conn: conn, outbox: appender}
}

func (r *Repository) withGatewayMarkedTx(ctx context.Context, gatewayID ids.GatewayID, fn func(pgx.Tx) error) error {
	return outbox.WithGatewayMarkedTx(ctx, r.conn, r.outbox, gatewayID, fn)
}

// Create inserts the client. It refuses one past MaxClientsPerGateway, counted
// under a lock on the gateway's row so two concurrent creates cannot both slip
// under the bound.
func (r *Repository) Create(ctx context.Context, c *domain.Client) error {
	redirects, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return fmt.Errorf("oauth client repository: encode redirect uris: %w", err)
	}
	return r.withGatewayMarkedTx(ctx, c.GatewayID, func(tx pgx.Tx) error {
		var locked int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM gateways WHERE id = $1 FOR UPDATE`, c.GatewayID).Scan(&locked); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("%w: unknown gateway", domain.ErrInvalidClient)
			}
			return mapPgError(err)
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM oauth_clients WHERE gateway_id = $1`, c.GatewayID).Scan(&count); err != nil {
			return mapPgError(err)
		}
		if count >= domain.MaxClientsPerGateway {
			return domain.ErrTooManyClients
		}
		const insert = `
			INSERT INTO oauth_clients
				(client_id, gateway_id, name, kind, redirect_uris, secret_hash, created_by, created_at, secret_rotated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`
		if _, err := tx.Exec(ctx, insert, c.ClientID, c.GatewayID, c.Name, string(c.Kind), redirects, c.SecretHash, c.CreatedBy, c.CreatedAt, c.SecretRotatedAt); err != nil {
			return mapPgError(err)
		}
		return nil
	})
}

func (r *Repository) UpdateSecret(ctx context.Context, c *domain.Client) error {
	const update = `
		UPDATE oauth_clients
		   SET secret_hash = $3, secret_rotated_at = $4
		 WHERE gateway_id = $1 AND client_id = $2`
	return r.withGatewayMarkedTx(ctx, c.GatewayID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, update, c.GatewayID, c.ClientID, c.SecretHash, c.SecretRotatedAt)
		if err != nil {
			return mapPgError(err)
		}
		if tag.RowsAffected() == 0 {
			return domain.ErrNotFound
		}
		return nil
	})
}

func (r *Repository) Delete(ctx context.Context, gatewayID ids.GatewayID, clientID string) error {
	const del = `DELETE FROM oauth_clients WHERE gateway_id = $1 AND client_id = $2`
	return r.withGatewayMarkedTx(ctx, gatewayID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, del, gatewayID, clientID)
		if err != nil {
			return mapPgError(err)
		}
		if tag.RowsAffected() == 0 {
			return domain.ErrNotFound
		}
		return nil
	})
}

func (r *Repository) FindByClientID(ctx context.Context, clientID string) (*domain.Client, error) {
	clientID = strings.TrimSpace(clientID)
	if !domain.IsClientID(clientID) {
		return nil, nil
	}
	found, err := r.query(ctx, selectColumns+` WHERE client_id = $1`, clientID)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return found[0], nil
}

func (r *Repository) ListByGateway(ctx context.Context, gatewayID ids.GatewayID) ([]*domain.Client, error) {
	return r.query(ctx, selectColumns+` WHERE gateway_id = $1 ORDER BY created_at, client_id`, gatewayID)
}

func (r *Repository) List(ctx context.Context, page, size int) ([]*domain.Client, int, error) {
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 100
	}
	var total int
	if err := database.Reader(ctx, r.conn.Pool).QueryRow(ctx, `SELECT COUNT(*) FROM oauth_clients`).Scan(&total); err != nil {
		return nil, 0, mapPgError(err)
	}
	items, err := r.query(ctx, selectColumns+`
		ORDER BY gateway_id, client_id
		LIMIT $1 OFFSET $2`, size, (page-1)*size)
	if err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

func (r *Repository) query(ctx context.Context, query string, args ...any) ([]*domain.Client, error) {
	rows, err := database.Reader(ctx, r.conn.Pool).Query(ctx, query, args...)
	if err != nil {
		return nil, mapPgError(err)
	}
	defer rows.Close()
	out := make([]*domain.Client, 0)
	for rows.Next() {
		var (
			c         domain.Client
			kind      string
			redirects []byte
		)
		if err := rows.Scan(&c.ClientID, &c.GatewayID, &c.Name, &kind, &redirects, &c.SecretHash, &c.CreatedBy, &c.CreatedAt, &c.SecretRotatedAt); err != nil {
			return nil, fmt.Errorf("oauth client repository: scan: %w", err)
		}
		if err := json.Unmarshal(redirects, &c.RedirectURIs); err != nil {
			return nil, fmt.Errorf("oauth client repository: decode redirect uris: %w", err)
		}
		c.Kind = domain.Kind(kind)
		c.CreatedAt = c.CreatedAt.UTC()
		c.SecretRotatedAt = c.SecretRotatedAt.UTC()
		out = append(out, &c)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPgError(err)
	}
	return out, nil
}

func mapPgError(err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case pgForeignKeyViolation:
			return fmt.Errorf("%w: unknown gateway", domain.ErrInvalidClient)
		case pgUniqueViolation:
			return fmt.Errorf("%w: client id already taken", domain.ErrInvalidClient)
		}
	}
	return fmt.Errorf("oauth client repository: %w", err)
}
