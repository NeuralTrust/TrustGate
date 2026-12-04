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

package modules

import (
	oauthclienthttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/oauthclient"
	appoauthclient "github.com/NeuralTrust/TrustGate/pkg/app/oauthclient"
	"github.com/NeuralTrust/TrustGate/pkg/container"
	oauthclientdomain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
	"github.com/NeuralTrust/TrustGate/pkg/infra/database"
	oauthclientrepo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/oauthclient"
	outboxrepo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/outbox"
)

// OAuthClients registers the full plane's confidential OAuth clients: the
// Postgres store, the admin use case and its handler, and the lookup the token
// endpoint uses on this plane. A data plane with no database looks clients up
// in the config snapshot (CoreData).
func OAuthClients(c *container.Container) error {
	if err := c.Provide(func(conn *database.Connection, appender outboxrepo.Appender) oauthclientdomain.Repository {
		return oauthclientrepo.NewRepository(conn, appender)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(repo oauthclientdomain.Repository) oauthclientdomain.Finder { return repo }); err != nil {
		return err
	}
	if err := c.Provide(func(repo oauthclientdomain.Repository, sig snapshotSignalParams) (appoauthclient.Service, error) {
		return appoauthclient.NewService(repo, sig.Signaler)
	}); err != nil {
		return err
	}
	return c.Provide(oauthclienthttp.NewHandler)
}
