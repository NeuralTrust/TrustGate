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

// Package storedsecrets keeps stored credentials under the current encryption key.
package storedsecrets

import (
	"context"
	"log/slog"
	"strings"
)

// Store is one place credentials are kept encrypted. Reencrypt moves the ones
// under another key onto the current one and counts those it could not.
type Store struct {
	Name      string
	Reencrypt func(ctx context.Context) (moved, failed int, err error)
}

// Reencryptor moves the credentials of every store onto the current key.
type Reencryptor struct {
	stores []Store
	logger *slog.Logger
}

// NewReencryptor builds a Reencryptor over stores.
func NewReencryptor(logger *slog.Logger, stores ...Store) *Reencryptor {
	return &Reencryptor{stores: stores, logger: logger}
}

// Run makes one pass over every store and logs the outcome. It logs completion
// only when every store was checked and nothing is left under another key,
// which is when the other keys can be removed.
func (r *Reencryptor) Run(ctx context.Context) {
	var (
		moved, remaining int
		unchecked        []string
	)
	for _, store := range r.stores {
		storeMoved, failed, err := store.Reencrypt(ctx)
		if ctx.Err() != nil {
			return
		}
		moved += storeMoved
		remaining += failed
		if err != nil {
			unchecked = append(unchecked, store.Name)
			r.logger.ErrorContext(ctx, "stored secrets re-encryption could not check a store",
				slog.String("component", "stored_secrets"),
				slog.String("store", store.Name),
				slog.String("error", err.Error()))
		}
	}
	if remaining > 0 || len(unchecked) > 0 {
		r.logger.ErrorContext(ctx, "stored secrets re-encryption incomplete",
			slog.String("component", "stored_secrets"),
			slog.Int("moved", moved),
			slog.Int("remaining", remaining),
			slog.String("stores_unchecked", strings.Join(unchecked, ",")))
		return
	}
	r.logger.InfoContext(ctx, "stored secrets re-encryption complete",
		slog.String("component", "stored_secrets"),
		slog.Int("moved", moved),
		slog.Int("remaining", 0))
}
