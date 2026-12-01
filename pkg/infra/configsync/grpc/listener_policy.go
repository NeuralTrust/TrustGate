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
package grpc

import (
	"context"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/domain/configsyncrevocation"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const listenerAdmissionsMetric = "trustgate.configsync.listener.admissions"

type listenerPolicy struct {
	mode    string
	counter metric.Int64Counter
}

func (p listenerPolicy) name() string {
	if p.mode == "" {
		return "private"
	}
	return "public"
}

func credentialClass(id configsyncrevocation.Identity) string {
	if !id.Signed {
		return "shared"
	}
	scope := strings.TrimSpace(id.Scope)
	if scope == "" || scope == "*" || strings.EqualFold(scope, "global") {
		return "unscoped_jwt"
	}
	if !id.InstanceScoped {
		return "legacy_scoped_jwt"
	}
	gateway, err := ids.Parse[ids.GatewayKind](id.Scope)
	if err != nil || gateway.IsNil() || gateway.String() != id.Scope {
		return "unscoped_jwt"
	}
	switch id.Product {
	case "trustgate":
		return "scoped_jwt"
	case "":
		return "unbound_product_jwt"
	default:
		return "other_product_jwt"
	}
}

func (p listenerPolicy) admit(ctx context.Context, id configsyncrevocation.Identity, isSync bool) error {
	class := credentialClass(id)
	decision := "allow"
	if p.mode != "" && class != "scoped_jwt" {
		decision = "deny"
		if p.mode == config.ConfigSyncPublicObserve {
			decision = "would_deny"
		}
	}
	if p.counter != nil {
		group := "other"
		if isSync {
			group = "sync"
		}
		p.counter.Add(ctx, 1, metric.WithAttributes(attribute.String("listener", p.name()), attribute.String("credential_class", class),
			attribute.String("decision", decision), attribute.String("rpc_group", group)))
	}
	if decision == "deny" {
		return status.Error(codes.PermissionDenied, "public config sync requires a signed gateway identity")
	}
	return nil
}
