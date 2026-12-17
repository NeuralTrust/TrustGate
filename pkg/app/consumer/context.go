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

package consumer

import (
	"context"

	domain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/identity"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
)

type contextKey string

const (
	GatewayIDKey    contextKey = "auth.gateway_id"
	ConsumerDataKey contextKey = "auth.consumer_data"
	AuthIDKey       contextKey = "auth.auth_id"
	ConsumerKey     contextKey = "auth.consumer"
	UserScopedKey   contextKey = "auth.user_scoped"
)

func WithGatewayID(ctx context.Context, id ids.GatewayID) context.Context {
	return context.WithValue(ctx, GatewayIDKey, id)
}

func GatewayIDFromContext(ctx context.Context) (ids.GatewayID, bool) {
	id, ok := ctx.Value(GatewayIDKey).(ids.GatewayID)
	return id, ok
}

func WithAuthID(ctx context.Context, id ids.AuthID) context.Context {
	return context.WithValue(ctx, AuthIDKey, id)
}

func AuthIDFromContext(ctx context.Context) (ids.AuthID, bool) {
	id, ok := ctx.Value(AuthIDKey).(ids.AuthID)
	return id, ok
}

func WithData(ctx context.Context, data *Data) context.Context {
	return context.WithValue(ctx, ConsumerDataKey, data)
}

func DataFromContext(ctx context.Context) (*Data, bool) {
	data, ok := ctx.Value(ConsumerDataKey).(*Data)
	return data, ok
}

// WithUserScoped marks ctx as a request made with a scoped user token.
func WithUserScoped(ctx context.Context) context.Context {
	return context.WithValue(ctx, UserScopedKey, true)
}

func UserScopedFromContext(ctx context.Context) bool {
	v, _ := ctx.Value(UserScopedKey).(bool)
	return v
}

func WithConsumer(ctx context.Context, consumer *RoutableConsumer) context.Context {
	return context.WithValue(ctx, ConsumerKey, consumer)
}

func ConsumerFromContext(ctx context.Context) (*RoutableConsumer, bool) {
	consumer, ok := ctx.Value(ConsumerKey).(*RoutableConsumer)
	return consumer, ok && consumer != nil
}

// CallerFromContext is who a request on ctx counts as for a per-caller limit
// and the verified claims a per-claim limit reads, from the principal and the
// credential the auth middleware attached (consumer.CallerSubject). Nothing
// attached is nobody.
func CallerFromContext(ctx context.Context) (string, map[string]any) {
	p := identity.PrincipalFromContext(ctx)
	if p == nil {
		return "", nil
	}
	authID := ""
	if id, ok := AuthIDFromContext(ctx); ok && !id.IsNil() {
		authID = id.String()
	}
	return domain.CallerSubject(p, authID), p.Claims
}
