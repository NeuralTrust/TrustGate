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

package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/bedrocknative"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/provider"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

// groupPool is the load balancer of a request's equivalence group and the
// pool routes it must not choose: routes of other groups, members whose
// registry cannot take the request, and managed members the tenant may not use
// now. members are the routes left.
type groupPool struct {
	group   string
	lb      *loadbalancer.LoadBalancer
	outside map[routingdomain.RouteKey]struct{}
	members []routingdomain.Route
}

func (g *groupPool) usable() bool {
	return g != nil && len(g.members) > 0
}

// groupPoolFor builds the pool of group, or nil when the request is not
// group-routed or the pool cannot be read.
func (f *forwarder) groupPoolFor(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	req *infracontext.RequestContext,
	intent routingdomain.Intent,
	group string,
) *groupPool {
	if group == "" || len(rc.Registries) == 0 {
		return nil
	}
	lb, err := f.routeLoadBalancer(rc, intent)
	if err != nil {
		return nil
	}
	pool := &groupPool{group: group, lb: lb, outside: make(map[routingdomain.RouteKey]struct{})}
	for _, route := range lb.Routes() {
		if route.Group != group || !servesRequest(route, req) || f.managedBlocked(ctx, route.Registry) {
			pool.outside[route.Key()] = struct{}{}
			continue
		}
		pool.members = append(pool.members, route)
	}
	return pool
}

// routeGroup routes a request whose model is the model of a grouped pool
// member through the load balancer, restricted to the usable members of that
// group. It runs once the pre_request plugins have judged the client's model
// on its own route. When the balancer cannot pick, it falls back as the pool
// route does: the consumer's first available fallback, else the usable member
// down longest (last resort). It reports false when no group member can take
// the request, so the caller keeps the route it already has, with its own
// failover.
func (f *forwarder) routeGroup(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	req *infracontext.RequestContext,
	intent routingdomain.Intent,
	candidates *routingdomain.CandidateSet,
	pool *groupPool,
) (routedBackend, bool) {
	if !pool.usable() {
		return routedBackend{}, false
	}
	excluded := make(map[routingdomain.RouteKey]struct{})
	excludeNonCandidateFallbacks(excluded, rc, candidates)
	routed := routedBackend{
		lb:           pool.lb,
		excluded:     excluded,
		group:        pool.group,
		groupModel:   intent.Model,
		outsideGroup: pool.outside,
	}
	poolExcluded := withOutsideGroup(excluded, pool.outside)
	sel, err := timedNextRoute(ctx, pool.lb, req, poolExcluded)
	if err == nil {
		routed.route = *sel.Route
		routed.selection = sel
		return routed, true
	}
	if fallback := firstAvailableFallback(rc, excluded); fallback != nil {
		routed.route = routingdomain.RouteForRegistry(fallback)
		routed.fromFallback = true
		return routed, true
	}
	if last := pool.lb.LastResort(ctx, poolExcluded); last != nil {
		routed.route = *last
		routed.lastResort = true
		return routed, true
	}
	return routedBackend{}, false
}

// prefetchGroupModels starts, without waiting, the lookup of the model behind
// each group member's opaque Bedrock ARN, so the bounded wait for the member
// the group routing chooses overlaps the wait for the client's own ARN instead
// of following it. Members on the client's own registry are left out, so they
// never take the lookup slots the client's ARN needs.
func (f *forwarder) prefetchGroupModels(
	ctx context.Context,
	req *infracontext.RequestContext,
	pool *groupPool,
	clientRegistry ids.RegistryID,
) {
	if f.models == nil || !req.IsBedrockNative() || !pool.usable() {
		return
	}
	for _, member := range pool.members {
		if member.Model == req.BedrockNative.ModelID || member.RegistryID() == clientRegistry ||
			bedrocknative.ValidateModelID(member.Model) != nil {
			continue
		}
		if _, opaque := bedrocknative.ParseOpaqueBedrockARN(member.Model); opaque {
			f.models.Lookup(ctx, member.Registry, member.Model)
		}
	}
}

// stampGroupRoute points the request at the group member routing chose, as
// Forward does for its first route.
func (f *forwarder) stampGroupRoute(
	ctx context.Context,
	in ForwardInput,
	candidates *routingdomain.CandidateSet,
	route routedBackend,
) {
	stampTarget(in.Request, route.route.Registry)
	_, in.Request.DefaultModel = routePolicy(candidates, in.Consumer, route.route)
	in.Request.FallbackLeg = route.fromFallback
	in.Request.UpstreamModel = upstreamModel(route, route.route)
	if in.Request.UpstreamModel != "" {
		in.Request.ResolvedModel = ""
		f.resolveOpaqueNativeModel(ctx, route.route.Registry, in.Request)
	}
}

// clientModelKept reports whether the pre_request plugins left the model the
// client named in place. A plugin that changed it (a budget downgrade, an
// allowlist substitute) decided for that model, so the request keeps the route
// those plugins judged instead of moving to a group member.
func clientModelKept(req *infracontext.RequestContext, before []byte, model string) bool {
	if req.IsBedrockNative() || bytes.Equal(before, req.Body) {
		return true
	}
	current, err := adapter.ExtractModel(req.Body)
	return err == nil && strings.TrimSpace(current) == model
}

// servesRequest reports whether a group member's registry can take the
// request at all: a native Bedrock call only goes to a Bedrock registry.
func servesRequest(route routingdomain.Route, req *infracontext.RequestContext) bool {
	if route.Registry == nil {
		return false
	}
	return !req.IsBedrockNative() || route.Registry.Provider() == provider.Bedrock
}

// withOutsideGroup is excluded plus the routes outside the request's group,
// the set the load balancer chooses from. It returns excluded itself when the
// request is not group-routed.
func withOutsideGroup(
	excluded map[routingdomain.RouteKey]struct{},
	outside map[routingdomain.RouteKey]struct{},
) map[routingdomain.RouteKey]struct{} {
	if len(outside) == 0 {
		return excluded
	}
	merged := make(map[routingdomain.RouteKey]struct{}, len(excluded)+len(outside))
	for key := range excluded {
		merged[key] = struct{}{}
	}
	for key := range outside {
		merged[key] = struct{}{}
	}
	return merged
}

// requestGroup is the equivalence group of the pool member whose model the
// request names, or "" when the request is not routed by group: the pool is
// not lowest-latency, the request names no plain model of a grouped member, it
// belongs to a gateway session or keeps server-side Responses state (both live
// on the registry that served the earlier turn), it is neither a chat call nor
// a native Bedrock call, or its format carries the model in the URL.
func requestGroup(
	rc *appconsumer.RoutableConsumer,
	req *infracontext.RequestContext,
	intent routingdomain.Intent,
) string {
	if rc == nil || rc.Consumer == nil || !rc.Consumer.LBConfig.UsesLowestLatency() || !intent.IsShortModel() {
		return ""
	}
	group := rc.Consumer.LBConfig.GroupOf(intent.Model)
	if group == "" || pinnedSession(req) || req.PreviousResponseID != "" {
		return ""
	}
	if req.IsBedrockNative() {
		return group
	}
	if !isChatRequest(req) || keepsResponsesState(req) {
		return ""
	}
	if _, inPath := modelFromPath(req); inPath {
		return ""
	}
	return group
}

// pinnedSession reports a request that continues a conversation the client
// named, which stays on one registry. An id the gateway generated names none:
// a Responses call's state is read from its body instead.
func pinnedSession(req *infracontext.RequestContext) bool {
	return req.SessionID != "" && !req.SessionGenerated
}

// memberModelRefused reports an attempt on a group member refused for the
// model it would send (not allowed by the member's registry, or not a valid
// identifier). Another member sends another model, so the request moves on
// within the group, as on a model miss, without hiding an earlier failure.
func memberModelRefused(route routedBackend, current routingdomain.Route, err error) bool {
	return route.groupMember(current) && errors.Is(err, ErrModelNotAllowed)
}

func (rb routedBackend) groupMember(route routingdomain.Route) bool {
	return rb.group != "" && route.Group == rb.group
}

// upstreamModel is the model an attempt on route sends instead of the
// client's: the route's own model when the request was routed within the
// route's group and that model differs from the client's, "" otherwise.
func upstreamModel(rb routedBackend, route routingdomain.Route) string {
	if !rb.groupMember(route) || route.Model == rb.groupModel {
		return ""
	}
	return route.Model
}

// keepsResponsesState reports a Responses call that continues or creates
// server-side state. The Responses API stores a response unless the call says
// store:false, so only an explicit false is stateless.
func keepsResponsesState(req *infracontext.RequestContext) bool {
	if sourceFormatFromRequest(req) != adapter.FormatOpenAIResponses {
		return false
	}
	var probe struct {
		PreviousResponseID json.RawMessage `json:"previous_response_id"`
		Store              json.RawMessage `json:"store"`
		Conversation       json.RawMessage `json:"conversation"`
	}
	if json.Unmarshal(req.Body, &probe) != nil {
		return true
	}
	if jsonRequestsPreviousResponse(probe.PreviousResponseID) {
		return true
	}
	if conversation := strings.TrimSpace(string(probe.Conversation)); conversation != "" && conversation != "null" {
		return true
	}
	return strings.TrimSpace(string(probe.Store)) != "false"
}
