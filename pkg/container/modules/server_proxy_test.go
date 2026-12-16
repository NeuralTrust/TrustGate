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
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	"github.com/NeuralTrust/TrustGate/pkg/server"
	"github.com/stretchr/testify/require"
)

func TestProxyTransport_ReadsALargeBodyOnceTheRequestIsAuthenticated(t *testing.T) {
	m := proxyMiddlewares{
		Auth:               &middleware.AuthMiddleware{},
		HybridGatewayGuard: &middleware.HybridGatewayGuardMiddleware{},
		Session:            &middleware.SessionMiddleware{},
	}
	got := proxyTransport(m).Middlewares
	index := func(want middleware.Middleware) int {
		for i, mw := range got {
			if mw == want {
				return i
			}
		}
		t.Fatalf("%T is not in the proxy transport", want)
		return -1
	}
	deferred := index(server.DeferredBody{})
	require.Equal(t, index(m.HybridGatewayGuard)+1, deferred, "the body is read once the request is authenticated and its gateway admitted")
	require.Equal(t, deferred+1, index(m.Session), "and before the first middleware that reads it")
	require.Less(t, index(m.Auth), deferred)
}
