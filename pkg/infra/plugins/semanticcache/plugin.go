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

// Package semanticcache implements a semantic response cache: on PreRequest it
// serves a cached response when a semantically similar request is found, and on
// PostResponse it stores successful upstream responses for future hits.
package semanticcache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/embedding"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	"github.com/NeuralTrust/TrustGate/pkg/domain/provider"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache/semantic"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	embeddingfactory "github.com/NeuralTrust/TrustGate/pkg/infra/embedding/factory"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/pluginutil"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

// PluginName is the catalog name used in policy configuration.
const PluginName = "semantic_cache"

const defaultVectorDimension = 1536

// metadataCacheStatus records the PreRequest decision so PostResponse can skip
// re-storing a served cache hit.
const metadataCacheStatus = "semantic_cache_status"

const (
	cacheStatusHit  = "HIT"
	cacheStatusMiss = "MISS"
)

const (
	toolCallsFinishReason = "tool_calls"

	skipReasonTools     = "tools_present"
	skipReasonStreaming = "streaming"
	skipReasonImages    = "images_present"
	skipReasonDocuments = "documents_present"
)

const (
	matchTypeExact    = "exact"
	matchTypeSemantic = "semantic"
)

var _ appplugins.Plugin = (*Plugin)(nil)

// Plugin caches responses by request embedding similarity, scoped per registry.
type Plugin struct {
	store     semantic.Store
	locator   embeddingfactory.EmbeddingServiceLocator
	registry  *adapter.Registry
	pricing   appcatalog.PricingResolver
	dimension int

	indexMu    sync.Mutex
	indexReady atomic.Bool
}

// Option customizes the plugin.
type Option func(*Plugin)

// WithDimension overrides the vector dimension used to create the index.
func WithDimension(dimension int) Option {
	return func(p *Plugin) {
		if dimension > 0 {
			p.dimension = dimension
		}
	}
}

// WithPricing prices the call a served hit avoids, for the cost savings the hit
// reports. Without it a hit reports no saving.
func WithPricing(pricing appcatalog.PricingResolver) Option {
	return func(p *Plugin) {
		p.pricing = pricing
	}
}

// New builds a semantic cache plugin.
func New(
	store semantic.Store,
	locator embeddingfactory.EmbeddingServiceLocator,
	registry *adapter.Registry,
	opts ...Option,
) *Plugin {
	p := &Plugin{
		store:     store,
		locator:   locator,
		registry:  registry,
		dimension: defaultVectorDimension,
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

func (p *Plugin) Name() string { return PluginName }

func (p *Plugin) MutatesRequestBody() bool { return false }

func (p *Plugin) MutatesResponseBody() bool { return true }

func (p *Plugin) MutatesMetadata() bool { return true }

// BedrockNativeSkipExtras keeps the span of a skipped call in the shape the console
// renders for the cache: never a hit, the threshold, scope and mode, with the skip
// reason beside them.
func (p *Plugin) BedrockNativeSkipExtras(settings map[string]any, stage string) any {
	cfg, err := parseConfig(settings)
	if err != nil {
		return nil
	}
	return SemanticCacheData{
		Threshold: cfg.SimilarityThreshold, CacheHit: false, Scope: cfg.scope(), Mode: cfg.mode(),
		SkipReason: appplugins.BedrockNativePassthrough, Skipped: true, Stage: stage,
	}
}

// BedrockNative: a hit would answer a native Bedrock call with a stored body the
// gateway cannot show to be a valid Bedrock response, and a store would key on a
// model-native body, so the cache is skipped on a native call (see
// appplugins.BedrockNativeAware).
func (p *Plugin) BedrockNative() appplugins.BedrockNativeBehavior {
	return appplugins.BedrockNativeSkips
}

// ReadsContent opts into being sequenced after any same-priority rewriter at
// pre_request, where it only reads the prompt to key its cache lookup, so the
// lookup key matches the one post_response stores under (the rewritten body).
// At post_response MutatesResponseBody is true, so the planner treats it as a
// rewriter there and this opt-in has no effect (RUN-1693).
func (p *Plugin) ReadsContent() bool { return true }

func (p *Plugin) MandatoryStages() []policy.Stage {
	return []policy.Stage{policy.StagePreRequest, policy.StagePostResponse}
}

func (p *Plugin) SupportedStages() []policy.Stage {
	return []policy.Stage{policy.StagePreRequest, policy.StagePostResponse}
}

func (p *Plugin) SupportedProtocols() []appplugins.Protocol {
	return []appplugins.Protocol{appplugins.ProtocolLLM}
}

func (p *Plugin) SupportedModes() []policy.Mode {
	return []policy.Mode{policy.ModeEnforce, policy.ModeObserve}
}

func (p *Plugin) ValidateConfig(settings map[string]any) error {
	_, err := parseConfig(settings)
	return err
}

// CredentialPaths declares the settings paths that hold secrets, so the policy
// API masks them on read: the embedding provider key, "embedding.api_key" (see
// embeddingConfig). There is no credentials.api_key variant in this plugin's
// config; only embedding_provider and embedding_model have top-level aliases.
func (p *Plugin) CredentialPaths() []string {
	return []string{"embedding.api_key"}
}

// CredentialHosts is where embedding.api_key goes: the embedding provider's
// API.
func (p *Plugin) CredentialHosts(settings map[string]any) []string {
	cfg, err := pluginutil.Parse[config](settings)
	if err != nil {
		return nil
	}
	if host := provider.DefaultHost(cfg.provider()); host != "" {
		return []string{host}
	}
	return nil
}

func (p *Plugin) Execute(ctx context.Context, in appplugins.ExecInput) (*appplugins.Result, error) {
	cfg, err := parseConfig(in.Config.Settings)
	if err != nil {
		return nil, fmt.Errorf("semantic_cache: %w", err)
	}

	pinCacheRoute(in.Request, in.Stage)
	if p.bypassed(in.Request, cfg) {
		setCacheExtras(in.Event, in.Mode, SemanticCacheData{Threshold: cfg.SimilarityThreshold, Bypassed: true, Mode: cfg.mode(), Scope: cfg.scope()})
		return p.degraded(in), nil
	}

	partition, ok := partitionKey(cfg, in.Scope, in.Request)
	if !ok {
		setCacheExtras(in.Event, in.Mode, SemanticCacheData{Threshold: cfg.SimilarityThreshold, Degraded: true, DegradedReason: "no_partition", Scope: cfg.scope()})
		return p.degraded(in), nil
	}

	switch in.Stage {
	case policy.StagePreRequest:
		return p.preRequest(ctx, in, cfg, partition)
	case policy.StagePostResponse:
		return p.postResponse(ctx, in, cfg, partition)
	default:
		return passThrough(), nil
	}
}

// semanticCreator lazily acquires the vector index and embedding service needed
// only by the semantic lookup/store legs. It returns a non-empty degrade reason
// when either is unavailable so exact mode never depends on embeddings.
func (p *Plugin) semanticCreator(ctx context.Context, cfg *config) (embedding.Creator, string) {
	if err := p.ensureIndex(ctx); err != nil {
		return nil, "index_unavailable"
	}
	creator, err := p.locator.GetService(cfg.provider())
	if err != nil {
		return nil, "embedding_service_unavailable"
	}
	return creator, ""
}

func (p *Plugin) bypassed(req *infracontext.RequestContext, cfg *config) bool {
	if noCache(req) {
		return true
	}
	if req.HeaderValue(cfg.bypassHeader()) != "" {
		return true
	}
	if cfg.skipIfStreaming() && p.requestWantsStream(req) {
		return true
	}
	return false
}

func (p *Plugin) requestWantsStream(req *infracontext.RequestContext) bool {
	if req == nil {
		return false
	}
	if adapter.URLRequestsStream(req.Path, req.Query) {
		return true
	}
	if format := requestFormat(req); format != "" && p.registry != nil {
		if canonical, err := p.registry.DecodeRequestFor(req.Body, adapter.Format(format)); err == nil && canonical != nil {
			return canonical.Stream
		}
	}
	if stream, explicit := adapter.RequestWantsStream(req.Body); explicit {
		return stream
	}
	return false
}

func (p *Plugin) requestHasTools(req *infracontext.RequestContext) bool {
	format := requestFormat(req)
	if format == "" || p.registry == nil {
		return false
	}
	canonical, err := p.registry.DecodeRequestFor(req.Body, adapter.Format(format))
	if err != nil || canonical == nil {
		return false
	}
	return len(canonical.Tools) > 0
}

func (p *Plugin) responseHasToolCalls(provider string, resp *infracontext.ResponseContext) bool {
	if resp == nil || provider == "" || p.registry == nil {
		return false
	}
	canonical, err := p.registry.DecodeResponseFor(resp.Body, adapter.Format(provider))
	if err != nil || canonical == nil {
		return false
	}
	return len(canonical.ToolCalls) > 0 || canonical.FinishReason == toolCallsFinishReason
}

func (p *Plugin) degraded(in appplugins.ExecInput) *appplugins.Result {
	if in.Stage == policy.StagePreRequest {
		markStatus(in.Response, cacheStatusMiss)
		return missResult()
	}
	return passThrough()
}

func (p *Plugin) ensureIndex(ctx context.Context) error {
	if p.indexReady.Load() {
		return nil
	}
	p.indexMu.Lock()
	defer p.indexMu.Unlock()
	if p.indexReady.Load() {
		return nil
	}
	if err := p.store.EnsureIndex(ctx, p.dimension); err != nil {
		return err
	}
	p.indexReady.Store(true)
	return nil
}

func (p *Plugin) preRequest(
	ctx context.Context,
	in appplugins.ExecInput,
	cfg *config,
	partition string,
) (*appplugins.Result, error) {
	if cfg.skipIfTools() && p.requestHasTools(in.Request) {
		markStatus(in.Response, cacheStatusMiss)
		setCacheExtras(in.Event, in.Mode, SemanticCacheData{Threshold: cfg.SimilarityThreshold, CacheHit: false, Scope: cfg.scope(), Mode: cfg.mode(), SkipReason: skipReasonTools})
		return missResult(), nil
	}

	text, skipReason := p.extractUserInput(in.Request)
	if skipReason != "" {
		markStatus(in.Response, cacheStatusMiss)
		setCacheExtras(in.Event, in.Mode, SemanticCacheData{Threshold: cfg.SimilarityThreshold, CacheHit: false, Scope: cfg.scope(), Mode: cfg.mode(), SkipReason: skipReason})
		return missResult(), nil
	}
	if text == "" {
		markStatus(in.Response, cacheStatusMiss)
		setCacheExtras(in.Event, in.Mode, SemanticCacheData{Threshold: cfg.SimilarityThreshold, CacheHit: false, Scope: cfg.scope(), Mode: cfg.mode()})
		return missResult(), nil
	}

	mode := cfg.mode()
	if mode == modeExact || mode == modeBoth {
		if res := p.preRequestExact(ctx, in, cfg, partition, text); res != nil {
			return res, nil
		}
		if mode == modeExact {
			markStatus(in.Response, cacheStatusMiss)
			setCacheExtras(in.Event, in.Mode, SemanticCacheData{Threshold: cfg.SimilarityThreshold, CacheHit: false, Scope: cfg.scope(), Mode: mode})
			return missResult(), nil
		}
	}

	return p.preRequestSemantic(ctx, in, cfg, partition, text)
}

// preRequestExact serves an exact cache hit. It returns a terminal Result on a
// hit (or an observed hit), and nil to signal a miss the caller may resolve via
// the semantic path. It never computes an embedding.
func (p *Plugin) preRequestExact(
	ctx context.Context,
	in appplugins.ExecInput,
	cfg *config,
	partition, text string,
) *appplugins.Result {
	body, hit, _ := p.store.GetExact(ctx, partition, exactKey(partition, text))
	if !hit {
		return nil
	}
	if in.Mode == policy.ModeObserve {
		markStatus(in.Response, cacheStatusMiss)
		setCacheExtras(in.Event, in.Mode, SemanticCacheData{Threshold: cfg.SimilarityThreshold, CacheHit: true, Stored: false, Scope: cfg.scope(), Mode: cfg.mode(), MatchType: matchTypeExact})
		appplugins.SetDecision(in.Event, in.Mode)
		return missResult()
	}
	markStatus(in.Response, cacheStatusHit)
	setCacheExtras(in.Event, in.Mode, SemanticCacheData{
		Threshold:  cfg.SimilarityThreshold,
		CacheHit:   true,
		Served:     true,
		AvoidedUsd: p.avoidedUsd(ctx, in.Request, []byte(body)),
		Scope:      cfg.scope(),
		Mode:       cfg.mode(),
		MatchType:  matchTypeExact,
	})
	return hitResult([]byte(body), 0, true)
}

func (p *Plugin) preRequestSemantic(
	ctx context.Context,
	in appplugins.ExecInput,
	cfg *config,
	partition, text string,
) (*appplugins.Result, error) {
	creator, degradeReason := p.semanticCreator(ctx, cfg)
	if degradeReason != "" {
		markStatus(in.Response, cacheStatusMiss)
		setCacheExtras(in.Event, in.Mode, SemanticCacheData{Threshold: cfg.SimilarityThreshold, Degraded: true, DegradedReason: degradeReason, Scope: cfg.scope(), Mode: cfg.mode()})
		return missResult(), nil
	}

	emb, err := creator.Generate(ctx, text, cfg.model(), cfg.embeddingDomainConfig())
	if err != nil || emb == nil {
		markStatus(in.Response, cacheStatusMiss)
		setCacheExtras(in.Event, in.Mode, SemanticCacheData{Threshold: cfg.SimilarityThreshold, Degraded: true, DegradedReason: "embedding_failed", Scope: cfg.scope(), Mode: cfg.mode()})
		return missResult(), nil
	}

	candidates, err := p.store.Lookup(ctx, partition, emb, 1)
	if err != nil || len(candidates) == 0 || candidates[0].Similarity < cfg.SimilarityThreshold {
		markStatus(in.Response, cacheStatusMiss)
		miss := SemanticCacheData{
			Threshold:     cfg.SimilarityThreshold,
			CacheHit:      false,
			Scope:         cfg.scope(),
			Mode:          cfg.mode(),
			EmbeddingSize: embeddingSize(emb),
			VectorDim:     p.dimension,
		}
		if err == nil && len(candidates) > 0 {
			miss.Similarity = candidates[0].Similarity
		}
		setCacheExtras(in.Event, in.Mode, miss)
		return missResult(), nil
	}

	best := candidates[0]
	if in.Mode == policy.ModeObserve {
		markStatus(in.Response, cacheStatusMiss)
		setCacheExtras(in.Event, in.Mode, SemanticCacheData{
			Threshold:     cfg.SimilarityThreshold,
			CacheHit:      true,
			Stored:        false,
			Scope:         cfg.scope(),
			Mode:          cfg.mode(),
			MatchType:     matchTypeSemantic,
			Similarity:    best.Similarity,
			EmbeddingSize: embeddingSize(emb),
			VectorDim:     p.dimension,
		})
		appplugins.SetDecision(in.Event, in.Mode)
		return missResult(), nil
	}

	markStatus(in.Response, cacheStatusHit)
	setCacheExtras(in.Event, in.Mode, SemanticCacheData{
		Threshold:     cfg.SimilarityThreshold,
		CacheHit:      true,
		Served:        true,
		AvoidedUsd:    p.avoidedUsd(ctx, in.Request, []byte(best.Response)),
		Scope:         cfg.scope(),
		Mode:          cfg.mode(),
		MatchType:     matchTypeSemantic,
		Similarity:    best.Similarity,
		EmbeddingSize: embeddingSize(emb),
		VectorDim:     p.dimension,
	})
	return hitResult([]byte(best.Response), best.Similarity, false), nil
}

func (p *Plugin) postResponse(
	ctx context.Context,
	in appplugins.ExecInput,
	cfg *config,
	partition string,
) (*appplugins.Result, error) {
	resp := in.Response
	if resp == nil || len(resp.Body) == 0 {
		return passThrough(), nil
	}
	if !cfg.cacheableStatus(resp.StatusCode) {
		setCacheExtras(in.Event, in.Mode, SemanticCacheData{Threshold: cfg.SimilarityThreshold, Stored: false, Scope: cfg.scope(), Mode: cfg.mode(), SkipReason: "status"})
		return passThrough(), nil
	}
	if in.Mode == policy.ModeObserve {
		setCacheExtras(in.Event, in.Mode, SemanticCacheData{Threshold: cfg.SimilarityThreshold, Stored: false, Scope: cfg.scope(), Mode: cfg.mode()})
		return passThrough(), nil
	}
	if statusOf(resp) == cacheStatusHit {
		setCacheExtras(in.Event, in.Mode, SemanticCacheData{Threshold: cfg.SimilarityThreshold, CacheHit: true, Stored: false, Scope: cfg.scope(), Mode: cfg.mode()})
		return passThrough(), nil
	}
	if cfg.skipIfStreaming() && resp.Streaming {
		setCacheExtras(in.Event, in.Mode, SemanticCacheData{Threshold: cfg.SimilarityThreshold, Stored: false, Scope: cfg.scope(), Mode: cfg.mode(), SkipReason: skipReasonStreaming})
		return passThrough(), nil
	}
	if cfg.skipIfTools() && (p.requestHasTools(in.Request) || p.responseHasToolCalls(providerOf(in.Request), resp)) {
		setCacheExtras(in.Event, in.Mode, SemanticCacheData{Threshold: cfg.SimilarityThreshold, Stored: false, Scope: cfg.scope(), Mode: cfg.mode(), SkipReason: skipReasonTools})
		return passThrough(), nil
	}

	text, skipReason := p.extractUserInput(in.Request)
	if skipReason != "" {
		setCacheExtras(in.Event, in.Mode, SemanticCacheData{Threshold: cfg.SimilarityThreshold, Stored: false, Scope: cfg.scope(), Mode: cfg.mode(), SkipReason: skipReason})
		return passThrough(), nil
	}
	if text == "" {
		return passThrough(), nil
	}

	mode := cfg.mode()
	data := SemanticCacheData{Threshold: cfg.SimilarityThreshold, Scope: cfg.scope(), Mode: mode}
	exactStored, semanticStored := false, false

	if mode == modeExact || mode == modeBoth {
		if err := p.store.PutExact(ctx, partition, exactKey(partition, text), string(resp.Body), cfg.resolvedTTL()); err != nil {
			data.Degraded = true
			data.DegradedReason = "exact_store_failed"
		} else {
			exactStored = true
		}
	}

	if mode == modeSemantic || mode == modeBoth {
		if degradeReason := p.storeSemantic(ctx, cfg, partition, text, resp.Body); degradeReason != "" {
			data.Degraded = true
			data.DegradedReason = degradeReason
		} else {
			semanticStored = true
		}
	}

	data.Stored = exactStored || semanticStored
	switch {
	case exactStored && semanticStored:
		data.MatchType = modeBoth
	case exactStored:
		data.MatchType = matchTypeExact
	case semanticStored:
		data.MatchType = matchTypeSemantic
	}
	setCacheExtras(in.Event, in.Mode, data)
	return passThrough(), nil
}

// storeSemantic embeds the request text and persists the response under the
// partition. It returns a non-empty degrade reason when the embedding service,
// embedding generation, or the store fails; the caller treats this as a trace,
// never a request failure.
func (p *Plugin) storeSemantic(ctx context.Context, cfg *config, partition, text string, body []byte) string {
	creator, degradeReason := p.semanticCreator(ctx, cfg)
	if degradeReason != "" {
		return degradeReason
	}
	emb, err := creator.Generate(ctx, text, cfg.model(), cfg.embeddingDomainConfig())
	if err != nil || emb == nil {
		return "embedding_failed"
	}
	if err := p.store.Store(ctx, semantic.Entry{
		RuleID:    partition,
		Embedding: emb,
		Response:  string(body),
		TTL:       cfg.resolvedTTL(),
	}); err != nil {
		return "store_failed"
	}
	return ""
}

func embeddingSize(emb *embedding.Embedding) int {
	if emb == nil {
		return 0
	}
	return len(emb.Value)
}

func setCacheExtras(event *metrics.EventContext, mode policy.Mode, data SemanticCacheData) {
	if event == nil {
		return
	}
	data.PolicyMode = string(mode)
	event.SetExtras(data)
}

// extractUserInput returns the text of the last user turn, the cache key, or
// the reason to skip the cache when that turn carries images or documents: the
// key cannot see them, so two requests with the same text and different
// attachments would share an answer.
func (p *Plugin) extractUserInput(req *infracontext.RequestContext) (string, string) {
	if req == nil {
		return "", ""
	}
	if format := requestFormat(req); format != "" && p.registry != nil {
		canonical, err := p.registry.DecodeRequestFor(req.Body, adapter.Format(format))
		if err == nil && canonical != nil {
			for i := len(canonical.Messages) - 1; i >= 0; i-- {
				m := canonical.Messages[i]
				if m.Role != "user" {
					continue
				}
				if len(m.Images) > 0 {
					return "", skipReasonImages
				}
				if len(m.Documents) > 0 {
					return "", skipReasonDocuments
				}
				if m.Content != "" {
					return m.Content, ""
				}
			}
			return "", ""
		}
	}
	return adapter.ExtractUserInputGeneric(req.Body), ""
}

func partitionKey(cfg *config, scope appplugins.RuntimeScope, req *infracontext.RequestContext) (string, bool) {
	registry := registryNamespace(req)
	switch cfg.scope() {
	case scopeGlobal:
		if scope.GatewayID == "" {
			return "", false
		}
		return registry + "|g:" + scope.GatewayID, true
	default:
		if scope.ConsumerID == "" {
			return "", false
		}
		return registry + "|c:" + scope.ConsumerID, true
	}
}

func exactKey(partition, text string) string {
	sum := sha256.Sum256([]byte(partition + "\x00" + normalize(text)))
	return hex.EncodeToString(sum[:])
}

func normalize(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

// cacheRoute is the registry namespace a request's entries are keyed under
// and the provider format its body is decoded with.
type cacheRoute struct {
	namespace string
	provider  string
	fallback  bool
}

const metadataCacheRoute = "semantic_cache.route"

// pinCacheRoute records, at pre_request, the registry and provider the lookup
// used, so post_response stores the answer where the next lookup looks even
// when group routing or the registry chain's failover sent the call to another
// registry serving the same model.
func pinCacheRoute(req *infracontext.RequestContext, stage policy.Stage) {
	if req == nil || stage != policy.StagePreRequest {
		return
	}
	if req.Metadata == nil {
		req.Metadata = map[string]any{}
	}
	req.Metadata[metadataCacheRoute] = cacheRoute{namespace: currentNamespace(req), provider: req.Provider, fallback: req.FallbackLeg}
}

// pinnedCacheRoute is the route pinned at pre_request, unless the lookup or the
// answer was on the consumer's fallback: another registry, possibly another
// model, so the two must not share entries.
func pinnedCacheRoute(req *infracontext.RequestContext) (cacheRoute, bool) {
	route, ok := req.Metadata[metadataCacheRoute].(cacheRoute)
	if !ok || route.fallback || req.FallbackLeg {
		return cacheRoute{}, false
	}
	return route, true
}

// requestFormat prefers the pinned route's provider, so post_response decodes
// the body in the format the pre_request lookup used.
func requestFormat(req *infracontext.RequestContext) string {
	if req == nil {
		return ""
	}
	if route, ok := pinnedCacheRoute(req); ok {
		return route.provider
	}
	return req.Provider
}

func registryNamespace(req *infracontext.RequestContext) string {
	if req == nil {
		return ""
	}
	if route, ok := pinnedCacheRoute(req); ok {
		return route.namespace
	}
	return currentNamespace(req)
}

func currentNamespace(req *infracontext.RequestContext) string {
	if req.RegistryID != "" {
		return req.RegistryID
	}
	return req.GatewayID
}

func providerOf(req *infracontext.RequestContext) string {
	if req == nil {
		return ""
	}
	return req.Provider
}

func noCache(req *infracontext.RequestContext) bool {
	if req == nil {
		return false
	}
	values, ok := req.Headers["Cache-Control"]
	return ok && len(values) > 0 && values[0] == "no-cache"
}

func markStatus(resp *infracontext.ResponseContext, status string) {
	if resp == nil {
		return
	}
	if resp.Metadata == nil {
		resp.Metadata = make(map[string]interface{})
	}
	resp.Metadata[metadataCacheStatus] = status
}

func statusOf(resp *infracontext.ResponseContext) string {
	if resp == nil || resp.Metadata == nil {
		return ""
	}
	if s, ok := resp.Metadata[metadataCacheStatus].(string); ok {
		return s
	}
	return ""
}

func passThrough() *appplugins.Result {
	return &appplugins.Result{StatusCode: http.StatusOK}
}

func missResult() *appplugins.Result {
	return &appplugins.Result{
		StatusCode: http.StatusOK,
		Headers: map[string][]string{
			"X-Cache":        {cacheStatusMiss},
			"X-Cache-Status": {cacheStatusMiss},
		},
	}
}

func hitResult(body []byte, similarity float64, exact bool) *appplugins.Result {
	headers := map[string][]string{
		"X-Cache":        {cacheStatusHit},
		"X-Cache-Status": {cacheStatusHit},
	}
	if !exact {
		headers["X-Cache-Similarity"] = []string{fmt.Sprintf("%.4f", similarity)}
	}
	return &appplugins.Result{
		StatusCode:   http.StatusOK,
		Body:         body,
		StopUpstream: true,
		Headers:      headers,
	}
}
