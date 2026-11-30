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

package mcp

import (
	"context"
	"errors"
	"time"

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
)

const upstreamCloseTimeout = 5 * time.Second

type credentialRefresher interface {
	Refresh(context.Context, *appconsumer.RoutableConsumer, *registrydomain.Registry, *Target) error
}

// credentialRejecter turns a credential the upstream refused again, right
// after it was refreshed, into a reconnect. A non-nil answer replaces the
// upstream's 401: it is what the caller is told instead (a connect link).
type credentialRejecter interface {
	RejectRefreshed(context.Context, *appconsumer.RoutableConsumer, *registrydomain.Registry) error
}

func invokeUpstream[T any](
	c *composer,
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	reg *registrydomain.Registry,
	invoke func(Upstream) (T, error),
) (T, error) {
	target, err := c.target(ctx, rc, reg)
	if err != nil {
		var zero T
		return zero, err
	}
	return invokeResolvedUpstream(c, ctx, rc, reg, target, invoke)
}

func invokeResolvedUpstream[T any](c *composer, ctx context.Context, rc *appconsumer.RoutableConsumer, reg *registrydomain.Registry, target Target, invoke func(Upstream) (T, error)) (T, error) {
	out, err := invokeTarget(c, ctx, reg, target, invoke)
	if !errors.Is(err, ErrUpstreamUnauthorized) || c.creds == nil {
		return out, err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		var zero T
		return zero, ctxErr
	}
	refresher, ok := c.creds.(credentialRefresher)
	if !ok {
		return out, err
	}
	if refreshErr := refresher.Refresh(ctx, rc, reg, &target); refreshErr != nil {
		// Throttled: this very token was refreshed moments ago and the
		// upstream refuses it again, which a refresh cannot fix.
		if errors.Is(refreshErr, errCredentialRefreshThrottled) {
			return out, rejectRefreshed(c, ctx, rc, reg, err)
		}
		if errors.Is(refreshErr, errCredentialRefreshUnsupported) {
			return out, err
		}
		var zero T
		return zero, refreshErr
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		var zero T
		return zero, ctxErr
	}
	out, err = invokeTarget(c, ctx, reg, target, invoke)
	if errors.Is(err, ErrUpstreamUnauthorized) {
		return out, rejectRefreshed(c, ctx, rc, reg, err)
	}
	return out, err
}

// rejectRefreshed is what a caller is told when the upstream refuses a token
// it was just handed: the grant no longer opens the server (its scopes, the
// account's access or the client changed upstream), and only a new
// authorization replaces it. Without a rejecter, or for a credential nobody
// can reconnect from here, the upstream's own rejection stands.
func rejectRefreshed(c *composer, ctx context.Context, rc *appconsumer.RoutableConsumer, reg *registrydomain.Registry, rejected error) error {
	rejecter, ok := c.creds.(credentialRejecter)
	if !ok {
		return rejected
	}
	if err := rejecter.RejectRefreshed(ctx, rc, reg); err != nil {
		return err
	}
	return rejected
}

func invokeTarget[T any](
	c *composer,
	ctx context.Context,
	reg *registrydomain.Registry,
	target Target,
	invoke func(Upstream) (T, error),
) (T, error) {
	up, err := c.dialer.Connect(ctx, target)
	if err != nil {
		var zero T
		return zero, err
	}
	closeCtx, cancelClose := context.WithTimeout(context.WithoutCancel(ctx), upstreamCloseTimeout)
	defer cancelClose()
	defer up.Close(closeCtx)
	if err := ctx.Err(); err != nil {
		var zero T
		return zero, err
	}
	out, err := invoke(up)
	return out, nameUpstreamRefusal(err, reg)
}

// nameUpstreamRefusal names reg on an UpstreamStatusError the client returned
// without a server. It builds a new error instead of setting the field: a
// discovery error can be cached and handed to several callers.
func nameUpstreamRefusal(err error, reg *registrydomain.Registry) error {
	var refused *UpstreamStatusError
	if reg == nil || !errors.As(err, &refused) || refused.Server != "" {
		return err
	}
	named := &UpstreamStatusError{Server: inventoryServerName(reg), Status: refused.Status, Err: refused.Err}
	if err != error(refused) {
		named.Err = err
	}
	return named
}
