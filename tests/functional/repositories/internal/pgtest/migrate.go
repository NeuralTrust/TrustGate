// Copyright 2026 NeuralTrust
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build functional

// Package pgtest holds what the repository integration tests share.
package pgtest

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/NeuralTrust/TrustGate/pkg/infra/database"
	_ "github.com/NeuralTrust/TrustGate/pkg/infra/database/migrations"
)

// MigrationTimeout bounds applying the migrations. The first package to run
// applies the whole chain to an empty database, a couple of seconds on a
// healthy runner and over a minute on a starved one; the packages after it
// find everything applied.
const MigrationTimeout = 3 * time.Minute

// ApplyMigrations applies the pending migrations under MigrationTimeout, apart
// from the short deadline a test gives its connection.
func ApplyMigrations(pool *pgxpool.Pool) error {
	ctx, cancel := context.WithTimeout(context.Background(), MigrationTimeout)
	defer cancel()
	return database.NewMigrationsManager(pool).ApplyPending(ctx)
}
