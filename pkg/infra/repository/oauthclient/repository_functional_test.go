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

package oauthclient

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
	"github.com/NeuralTrust/TrustGate/pkg/infra/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openSchema(t *testing.T) (context.Context, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("PG_TEST_URL")
	if dsn == "" {
		t.Skip("PG_TEST_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	schema := "oauth_clients_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	quoted := pgx.Identifier{schema}.Sanitize()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("open admin pool: %v", err)
	}
	t.Cleanup(admin.Close)
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(context.Background(), "DROP SCHEMA "+quoted+" CASCADE") })

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("parse pool config: %v", err)
	}
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET search_path TO "+quoted)
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("open test pool: %v", err)
	}
	t.Cleanup(pool.Close)

	const setup = `
		CREATE TABLE gateways (id UUID PRIMARY KEY);
		CREATE TABLE oauth_clients (
			client_id         TEXT PRIMARY KEY,
			gateway_id        UUID NOT NULL REFERENCES gateways(id) ON DELETE CASCADE,
			name              TEXT NOT NULL,
			kind              TEXT NOT NULL,
			redirect_uris     JSONB NOT NULL,
			secret_hash       TEXT NOT NULL,
			created_by        TEXT NOT NULL DEFAULT '',
			created_at        TIMESTAMPTZ NOT NULL,
			secret_rotated_at TIMESTAMPTZ NOT NULL
		);`
	if _, err := pool.Exec(ctx, setup); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	return ctx, pool
}

func insertGateway(t *testing.T, ctx context.Context, pool *pgxpool.Pool) ids.GatewayID {
	t.Helper()
	gw, err := ids.NewV7[ids.GatewayKind]()
	if err != nil {
		t.Fatalf("gateway id: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO gateways (id) VALUES ($1)`, gw); err != nil {
		t.Fatalf("insert gateway: %v", err)
	}
	return gw
}

func mustClient(t *testing.T, gw ids.GatewayID, name string) (*domain.Client, string) {
	t.Helper()
	c, secret, err := domain.NewClient(gw, name, domain.KindM365Copilot, "admin@example.com", time.Now())
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c, secret
}

func TestRepositoryRoundTrip(t *testing.T) {
	ctx, pool := openSchema(t)
	repo := NewRepository(&database.Connection{Pool: pool}, nil)
	gw := insertGateway(t, ctx, pool)
	other := insertGateway(t, ctx, pool)

	first, secret := mustClient(t, gw, "Copilot")
	if err := repo.Create(ctx, first); err != nil {
		t.Fatalf("Create: %v", err)
	}
	foreign, _ := mustClient(t, other, "Other")
	if err := repo.Create(ctx, foreign); err != nil {
		t.Fatalf("Create other: %v", err)
	}

	got, err := repo.FindByClientID(ctx, first.ClientID)
	if err != nil || got == nil {
		t.Fatalf("FindByClientID: %+v / %v", got, err)
	}
	if got.GatewayID != gw || got.Name != "Copilot" || got.Kind != domain.KindM365Copilot ||
		len(got.RedirectURIs) != 2 || !got.VerifySecret(secret) || got.CreatedBy != "admin@example.com" {
		t.Fatalf("round trip lost data: %+v", got)
	}
	if none, err := repo.FindByClientID(ctx, "agwc-missing"); err != nil || none != nil {
		t.Fatalf("an unknown id must read nil: %+v / %v", none, err)
	}
	if none, err := repo.FindByClientID(ctx, "agw-dynamic"); err != nil || none != nil {
		t.Fatalf("a dynamic client id is not looked up here: %+v / %v", none, err)
	}

	listed, err := repo.ListByGateway(ctx, gw)
	if err != nil || len(listed) != 1 || listed[0].ClientID != first.ClientID {
		t.Fatalf("ListByGateway: %+v / %v", listed, err)
	}
	all, total, err := repo.List(ctx, 1, 10)
	if err != nil || total != 2 || len(all) != 2 {
		t.Fatalf("List: %d of %d / %v", len(all), total, err)
	}

	fresh, err := got.RotateSecret(time.Now())
	if err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}
	if err := repo.UpdateSecret(ctx, got); err != nil {
		t.Fatalf("UpdateSecret: %v", err)
	}
	rotated, _ := repo.FindByClientID(ctx, first.ClientID)
	if rotated.VerifySecret(secret) || !rotated.VerifySecret(fresh) {
		t.Fatal("the stored secret must be the rotated one")
	}

	moved := *rotated
	moved.GatewayID = other
	if err := repo.UpdateSecret(ctx, &moved); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("another gateway cannot rotate this client: %v", err)
	}
	if err := repo.Delete(ctx, other, first.ClientID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("another gateway cannot delete this client: %v", err)
	}
	if err := repo.Delete(ctx, gw, first.ClientID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if gone, _ := repo.FindByClientID(ctx, first.ClientID); gone != nil {
		t.Fatal("a deleted client must not be found")
	}
	if err := repo.Delete(ctx, gw, first.ClientID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("deleting twice: %v", err)
	}
}

func TestRepositoryBoundsClientsPerGateway(t *testing.T) {
	ctx, pool := openSchema(t)
	repo := NewRepository(&database.Connection{Pool: pool}, nil)
	gw := insertGateway(t, ctx, pool)
	for i := 0; i < domain.MaxClientsPerGateway; i++ {
		c, _ := mustClient(t, gw, "c")
		if err := repo.Create(ctx, c); err != nil {
			t.Fatalf("Create %d: %v", i, err)
		}
	}
	extra, _ := mustClient(t, gw, "one too many")
	if err := repo.Create(ctx, extra); !errors.Is(err, domain.ErrTooManyClients) {
		t.Fatalf("past the bound: %v", err)
	}
	unknown, _ := mustClient(t, ids.New[ids.GatewayKind](), "no gateway")
	if err := repo.Create(ctx, unknown); !errors.Is(err, domain.ErrInvalidClient) {
		t.Fatalf("an unknown gateway: %v", err)
	}
}
