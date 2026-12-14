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
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"net/http"
	"strings"

	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
	"github.com/NeuralTrust/TrustGate/pkg/domain/provider"
	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/factory"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

const (
	headerSelectedProvider = "X-Selected-Provider"
	headerSelectedModel    = "X-Selected-Model"
	headerSelectedReason   = "X-Selected-Reason"
	headerContentType      = "Content-Type"
	contentTypeJSON        = "application/json"

	responsesTurnIDPrefix = "resp_"
	fieldPreviousResponse = "previous_response_id"
	fieldConversation     = "conversation"
	fieldStore            = "store"

	capabilityChat               = "chat"
	capabilityEmbeddings         = "embeddings"
	capabilityRerank             = "rerank"
	capabilityFiles              = "files"
	capabilityImages             = "images"
	capabilityAudioSpeech        = "audio_speech"
	capabilityAudioTranscription = "audio_transcription"
)

var ErrInvalidRequestPayload = errors.New("invalid request payload")

var ErrModelNotAllowed = errors.New("model not allowed")

// invalidJSONObjectMessage is what a client sees when model enforcement cannot
// read the body as a JSON object. The parser's own text stays in the log.
const invalidJSONObjectMessage = "request body must be a JSON object"

// invalidMessagesMessage is what a client sees when chat messages are present
// but are not an array. The decoder's type error stays in the log.
const invalidMessagesMessage = "messages must be an array"

var ErrContextWindowExceeded = errors.New("context window exceeded")

type ProviderResponse struct {
	StatusCode int
	Headers    map[string][]string
	Body       []byte
	// Stream, when non-nil, yields SSE lines (without trailing newline) already
	// adapted to the client's source format. The consumer writes each line + "\n"
	// and is responsible for draining the sequence (which closes the backend
	// body). The second value carries mid-stream errors.
	Stream iter.Seq2[[]byte, error]
	Usage  *adapter.CanonicalUsage
	// Model is the model echoed by the provider in its response. Some providers
	// (e.g. Bedrock Titan/Llama/Mistral) leave it empty.
	Model string
	// SentModel is the model the gateway actually put on the outbound request to
	// the provider, after routing-ref parsing, pool/LB resolution and model
	// enforcement. It is the most reliable identifier for cost attribution.
	SentModel    string
	FinishReason string
	ResponseID   string
	// RawFrames marks a Stream whose items are whole Bedrock eventstream
	// frames, written to the client as they are with no line separator.
	// StreamView turns one such frame into the SSE-style lines the observers
	// and post_response read; it never feeds what the client receives.
	RawFrames  bool
	StreamView func(frame []byte) [][]byte
	// upstreamBody is the provider's error body as it came, kept for the
	// retry and failover checks that read the provider's own wording. Body is
	// what the client gets (see adapter.ClientErrorBody).
	upstreamBody []byte
	// upstreamAnswer is a successful answer's body as the provider sent it, kept
	// when Body was adapted to the client's format and the provider's body
	// carried an error. The circuit breaker judges this one, so an error the
	// provider put in a 2xx body counts the same whatever format the client
	// speaks; the adaptation may drop it.
	upstreamAnswer []byte
	// ending is how a stream built by adaptStream ended, filled in as the
	// stream is read; nil for a buffered answer and for a native Bedrock
	// stream, whose frames do not pass through adaptStream.
	ending *streamEnding
	// ErrorCode is set on an error the gateway answered in the provider's
	// place, before any upstream call, so the client reads it as the gateway's.
	ErrorCode errcode.Code
}

//go:generate mockery --name=ProviderInvoker --dir=. --output=./mocks --filename=provider_invoker_mock.go --case=underscore --with-expecter
type ProviderInvoker interface {
	Invoke(ctx context.Context, bk *registry.Registry, req *infracontext.RequestContext) (*ProviderResponse, error)
	InvokeStream(ctx context.Context, bk *registry.Registry, req *infracontext.RequestContext) (*ProviderResponse, error)
}

// providerCodec is the segregated view of the provider-format adapter registry
// the invoker needs: decoding and cross-format adaptation of request, response
// and stream payloads. Depending on this abstraction rather than the concrete
// registry keeps the app layer off the infra adapter implementation and makes
// the invoker testable in isolation.
type providerCodec interface {
	AdaptRequestForProvider(body []byte, source, target adapter.Format, providerName, defaultModel string) ([]byte, error)
	DecodeResponseFor(body []byte, providerFormat adapter.Format) (*adapter.CanonicalResponse, error)
	AdaptResponseWithModel(body []byte, source, target adapter.Format, sentModel string) ([]byte, error)
	AdaptStreamChunk(chunk []byte, source, target adapter.Format) ([][]byte, error)
	DecodeStreamChunkFor(chunk []byte, target adapter.Format) (*adapter.CanonicalStreamChunk, error)
	EncodeStreamChunkFor(canonical *adapter.CanonicalStreamChunk, source adapter.Format) ([][]byte, error)
}

var _ ProviderInvoker = (*providerInvoker)(nil)

type providerInvoker struct {
	locator  factory.ProviderLocator
	registry providerCodec
	logger   *slog.Logger
	catalog  CatalogReader
	limits   *outputLimits
	models   appcatalog.BedrockModelResolver

	nativeMaxResponseBytes int64
}

type InvokerOption func(*providerInvoker)

// WithBedrockModelResolver attaches the lookup that names the model behind an
// opaque Bedrock ARN, so a native call through one can be priced.
func WithBedrockModelResolver(models appcatalog.BedrockModelResolver) InvokerOption {
	return func(p *providerInvoker) { p.models = models }
}

// WithNativeMaxResponseBytes bounds a buffered answer of a native Bedrock call.
func WithNativeMaxResponseBytes(n int64) InvokerOption {
	return func(p *providerInvoker) { p.nativeMaxResponseBytes = n }
}

// WithCatalog attaches the catalog used for output-token clamps and
// context-window preflight. Tests omit it to keep those paths off.
func WithCatalog(reader CatalogReader) InvokerOption {
	return func(p *providerInvoker) {
		p.catalog = reader
		if reader != nil {
			p.limits = newOutputLimits(reader, p.logger)
		}
	}
}

func NewProviderInvoker(
	locator factory.ProviderLocator,
	registry providerCodec,
	logger *slog.Logger,
	opts ...InvokerOption,
) ProviderInvoker {
	inv := &providerInvoker{
		locator:  locator,
		registry: registry,
		logger:   logger,
	}
	for _, opt := range opts {
		opt(inv)
	}
	return inv
}

// preparedInvocation is the shared result of resolving the provider client and
// transforming the request payload, used by both the synchronous and streaming
// paths.
type preparedInvocation struct {
	client       providers.Client
	cfg          *providers.Config
	body         []byte
	sentModel    string
	providerName string
	sourceFormat adapter.Format
	targetFormat adapter.Format
	crossFormat  bool
	capability   string
	clampedTo    int
	clampSource  string
	// signedReasoning streams the answer's reasoning as signed thinking
	// blocks; see prepareAnthropicConverse.
	signedReasoning bool
	files           providers.FilesRequest
	images          providers.ImagesRequest
	audio           providers.AudioRequest
}

func (p *providerInvoker) Invoke(
	ctx context.Context,
	bk *registry.Registry,
	req *infracontext.RequestContext,
) (*ProviderResponse, error) {
	if bk.CredentialUnavailable() {
		return nil, registry.ErrSecretUnavailable
	}
	ctx = withForwardedClientHeaders(ctx, bk, req)
	if req.IsBedrockNative() {
		return p.invokeBedrockNative(ctx, bk, req)
	}
	prep, err := p.prepare(ctx, bk, req)
	if resp, ok := responsesStateRejection(bk, err); ok {
		return resp, nil
	}
	if err != nil {
		return nil, err
	}

	if prep.capability == capabilityFiles {
		return p.invokeFiles(ctx, bk, prep)
	}
	if prep.capability == capabilityImages {
		return p.invokeImages(ctx, bk, prep)
	}
	if isAudioCapability(prep.capability) {
		return p.invokeAudio(ctx, bk, prep)
	}

	if err := p.checkContextBudget(ctx, prep); err != nil {
		return nil, err
	}

	respBody, err := p.invokeUpstream(ctx, prep)
	if retryBody, ok := p.retryBodyFor(ctx, prep, prep.body, err); ok {
		retryPrep := *prep
		retryPrep.body = retryBody
		respBody, err = p.invokeUpstream(ctx, &retryPrep)
		prep = &retryPrep
	} else {
		err = unsupportedReasoningToolsError(prep, req.Body, err)
	}
	if err != nil {
		if be, ok := registry.IsBackendError(err); ok {
			return p.backendErrorResponse(be, bk, prep), nil
		}
		return nil, clientRequestError(err)
	}

	usage, model, finishReason, responseID := p.decodeResponseMeta(respBody, prep.targetFormat)

	var upstreamAnswer []byte
	if prep.crossFormat {
		adapted, aerr := p.adaptResponseBody(respBody, prep)
		if aerr != nil {
			p.logger.Warn("failed to adapt response, returning raw",
				slog.String("error", aerr.Error()))
		} else {
			if carriesErrorKey(respBody) {
				upstreamAnswer = respBody
			}
			respBody = adapted
		}
	}

	return &ProviderResponse{
		StatusCode: http.StatusOK,
		Headers: withOutputLimitHeader(withSelectionHeaders(
			map[string][]string{headerContentType: {contentTypeJSON}},
			bk,
			prep.sentModel,
		), prep),
		Body:           respBody,
		Usage:          usage,
		Model:          model,
		SentModel:      prep.sentModel,
		FinishReason:   finishReason,
		ResponseID:     responseID,
		upstreamAnswer: upstreamAnswer,
	}, nil
}

func (p *providerInvoker) decodeResponseMeta(body []byte, format adapter.Format) (*adapter.CanonicalUsage, string, string, string) {
	canonical, err := p.registry.DecodeResponseFor(body, format)
	if err != nil || canonical == nil {
		return nil, "", "", ""
	}
	return canonical.Usage, canonical.Model, canonical.FinishReason, canonical.ID
}

func (p *providerInvoker) InvokeStream(
	ctx context.Context,
	bk *registry.Registry,
	req *infracontext.RequestContext,
) (*ProviderResponse, error) {
	if bk.CredentialUnavailable() {
		return nil, registry.ErrSecretUnavailable
	}
	ctx = withForwardedClientHeaders(ctx, bk, req)
	if req.IsBedrockNative() {
		return p.invokeBedrockNative(ctx, bk, req)
	}
	prep, err := p.prepare(ctx, bk, req)
	if resp, ok := responsesStateRejection(bk, err); ok {
		return resp, nil
	}
	if err != nil {
		return nil, err
	}
	if prep.capability == capabilityFiles {
		return p.invokeFiles(ctx, bk, prep)
	}
	if isAudioCapability(prep.capability) {
		return p.invokeAudio(ctx, bk, prep)
	}

	if err := p.checkContextBudget(ctx, prep); err != nil {
		return nil, err
	}

	body := prep.body
	// Registries speaking the OpenAI-style API need an explicit "stream": true even
	// when the source format (e.g. Gemini) does not carry it in the body.
	if prep.targetFormat.SupportsCanonicalToolCalls() {
		body = injectStreamTrue(body)
	}

	if adapter.IsSameWireFormat(prep.targetFormat, adapter.FormatOpenAI) {
		body = applyStreamIncludeUsage(body, prep.providerName, prep.sentModel)
	}

	ctx, cancel := context.WithCancel(ctx)
	seq, err := prep.client.CompletionsStream(ctx, prep.cfg, body)
	if retryBody, ok := p.retryBodyFor(ctx, prep, body, err); ok {
		seq, err = prep.client.CompletionsStream(ctx, prep.cfg, retryBody)
	} else {
		err = unsupportedReasoningToolsError(prep, req.Body, err)
	}
	if err != nil {
		cancel()
		if be, ok := registry.IsBackendError(err); ok {
			return p.backendErrorResponse(be, bk, prep), nil
		}
		return nil, clientRequestError(fmt.Errorf("provider completions stream: %w", err))
	}

	ending := &streamEnding{}
	stream := adaptStream(seq, p.registry, prep.sourceFormat, prep.targetFormat, p.logger, p.streamObserver(ctx, req),
		withStreamContext(ctx), withStreamCancel(cancel), withStreamIncludeUsage(adapter.OpenAIChatIncludesUsage(req.Body)),
		withStreamModel(prep.sentModel), withStreamSignedReasoning(prep.signedReasoning), withStreamEnding(ending))

	return &ProviderResponse{
		StatusCode: http.StatusOK,
		Headers:    withOutputLimitHeader(withSelectionHeaders(streamHeaders(), bk, prep.sentModel), prep),
		Stream:     stream,
		SentModel:  prep.sentModel,
		ending:     ending,
	}, nil
}

// applyModelEnforcement runs the binding's model rules. A body it cannot read,
// when the binding restricts models, is an invalid request with a generic
// message. With no allow-list the call proceeds on the original body and the
// parser's text stays in the log.
func (p *providerInvoker) applyModelEnforcement(body []byte, allowed []string, defaultModel string) ([]byte, error) {
	normalized, _, verr := adapter.EnforceModel(body, allowed, defaultModel)
	if verr == nil {
		return normalized, nil
	}
	if errors.Is(verr, adapter.ErrModelNotAllowed) {
		// EnforceModel already starts with "model not allowed". Prefixing it
		// again doubled the client message (model not allowed: model not allowed: "").
		detail := strings.TrimPrefix(verr.Error(), adapter.ErrModelNotAllowed.Error()+": ")
		return nil, fmt.Errorf("%w: %s", ErrModelNotAllowed, detail)
	}
	// A JSON object whose model is not a string is still a request. Name the
	// model field. An empty body or a JSON array is not an object.
	if errors.Is(verr, adapter.ErrModelMustBeString) {
		return nil, fmt.Errorf("%w: %s", ErrInvalidRequestPayload, verr.Error())
	}
	if len(allowed) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrInvalidRequestPayload, invalidJSONObjectMessage)
	}
	p.logger.Warn("model enforcement failed, proceeding without override",
		slog.String("error", verr.Error()))
	return body, nil
}

// clientRequestError turns a body the provider client could not decode into a
// terminal ErrInvalidRequestPayload; on a same-format passthrough the client is
// the first to parse what the caller sent.
func clientRequestError(err error) error {
	var decodeErr *adapter.RequestDecodeError
	if errors.As(err, &decodeErr) {
		return fmt.Errorf("%w: %w", ErrInvalidRequestPayload, decodeErr)
	}
	return err
}

// prepare resolves the provider client and transforms the request payload across
// provider formats when needed, mutating req with the resolved format metadata.
func (p *providerInvoker) prepare(
	ctx context.Context,
	bk *registry.Registry,
	req *infracontext.RequestContext,
) (*preparedInvocation, error) {
	client, err := p.locator.Get(bk.Provider())
	if err != nil {
		return nil, fmt.Errorf("resolve provider client: %w", err)
	}

	sourceFormat := sourceFormatFromRequest(req)
	capability := capabilityFromRequest(req)
	targetFormat := adapter.ResolveTargetFormatForModel(
		bk.Provider(), capability, sourceFormat, bk.ProviderOptions(),
		func() string { return cmp.Or(req.UpstreamModel, requestedModel(req)) })

	req.Provider = bk.Provider()
	req.SourceFormat = string(sourceFormat)
	req.TargetFormat = string(targetFormat)

	if capability == capabilityFiles {
		return &preparedInvocation{
			client:       client,
			cfg:          filesProviderConfig(bk, req.HeaderValue("Authorization")),
			body:         req.Body,
			sourceFormat: sourceFormat,
			targetFormat: targetFormat,
			capability:   capability,
			files:        filesRequestFromContext(req),
		}, nil
	}
	if capability == capabilityImages {
		return p.prepareImages(bk, req, client, sourceFormat, targetFormat)
	}
	if isAudioCapability(capability) {
		return p.prepareAudio(bk, req, client, sourceFormat, targetFormat, capability)
	}

	crossFormat := !adapter.ShouldPassthroughSameWireFormat(sourceFormat, targetFormat)

	// previous_response_id and store:true ask the upstream to continue or keep
	// server-side response state. A translated route drops both fields, so the
	// client would believe state was honored. There is no product path that
	// stores Responses state for a non-Responses registry: gateway session
	// threading injects previous_response_id only when the target already
	// speaks the Responses API. store:false is not a request for that state.
	if crossFormat && sourceFormat == adapter.FormatOpenAIResponses {
		if params := translatedResponsesState(req.Body); len(params) > 0 {
			return nil, &responsesStateError{params: params}
		}
	}

	// The attempt's model goes into the copy before any model-dependent shaping
	// (adaptation, provider normalisation), so every step judges the model that
	// is actually sent; req.Body keeps the client's.
	source := req.Body
	if req.UpstreamModel != "" {
		source = adapter.OverrideModel(req.Body, req.UpstreamModel)
	}
	body := source
	if crossFormat {
		body, err = p.adaptRequestBody(source, sourceFormat, targetFormat, bk.Provider(), req.DefaultModel, capability)
		if err != nil {
			var contentErr *adapter.UnsupportedContentError
			if errors.As(err, &contentErr) {
				p.logger.Debug("request content not representable in target format",
					slog.String("error", err.Error()))
				return nil, fmt.Errorf("%w: %w", ErrInvalidRequestPayload, contentErr)
			}
			if adapter.IsRequestDecodeError(err) {
				return nil, fmt.Errorf("%w: %w", ErrInvalidRequestPayload, err)
			}
			return nil, fmt.Errorf("adapt request (%s->%s): %w", sourceFormat, targetFormat, err)
		}
	}

	body = adapter.NormalizeRequestForProvider(bk.Provider(), targetFormat, body)
	if crossFormat {
		body = adapter.CarryModel(source, body)
	}

	body, err = p.applyModelEnforcement(body, req.AllowedModels, req.DefaultModel)
	if err != nil {
		return nil, err
	}

	body = injectPreviousResponseID(body, targetFormat, req.PreviousResponseID)

	sentModel := resolveSentModel(body, req)
	body = adapter.OmitUnsupportedReasoningEffort(body, sentModel)
	var converse anthropicConverse
	if crossFormat && adapter.IsSameWireFormat(sourceFormat, adapter.FormatAnthropic) && targetFormat == adapter.FormatBedrock {
		converse, err = p.prepareAnthropicConverse(ctx, req, bk.ProviderOptions(), body, sentModel)
		if err != nil {
			return nil, err
		}
		body = converse.body
	}

	prep := &preparedInvocation{
		client: client,
		cfg: &providers.Config{
			Options:              adapter.OpenAIProviderOptionsForTarget(bk.Provider(), targetFormat, bk.ProviderOptions()),
			Credentials:          registryCredentials(bk, req.HeaderValue("Authorization")),
			Model:                sentModel,
			DefaultModel:         req.DefaultModel,
			AllowedModels:        req.AllowedModels,
			CacheRetentionMapped: crossFormat,
		},
		body:         body,
		sentModel:    sentModel,
		providerName: bk.Provider(),
		sourceFormat: sourceFormat,
		targetFormat: targetFormat,
		crossFormat:  crossFormat,
		capability:   capability,
	}
	if !crossFormat && carriesAnthropicBetas(bk.Provider()) && adapter.IsSameWireFormat(targetFormat, adapter.FormatAnthropic) {
		prep.cfg.AnthropicBeta = passthroughAnthropicBetas(bk.Provider(), req)
	}
	if converse.betas != "" {
		prep.cfg.AnthropicBeta = converse.betas
	}
	prep.signedReasoning = converse.signedReasoning
	p.applyOutputLimit(ctx, prep)
	prep.cfg.Model = prep.sentModel
	return prep, nil
}

func (p *providerInvoker) retryBodyFor(ctx context.Context, prep *preparedInvocation, body []byte, err error) ([]byte, bool) {
	if retryBody, ok := p.maxTokensRetryBody(ctx, prep, body, err); ok {
		return retryBody, true
	}
	if retryBody, ok := reasoningEffortRetryBody(prep, body, err); ok {
		p.logger.Info("retrying OpenAI request with reasoning effort disabled",
			slog.String("model", prep.sentModel))
		return retryBody, true
	}
	return nil, false
}

func (p *providerInvoker) maxTokensRetryBody(ctx context.Context, prep *preparedInvocation, body []byte, err error) ([]byte, bool) {
	if prep.clampedTo > 0 {
		return nil, false
	}
	backendErr, ok := registry.IsBackendError(err)
	if !ok || backendErr.StatusCode != http.StatusBadRequest {
		return nil, false
	}
	limit, hit := adapter.BodyExceedsMaxTokens(backendErr.Body)
	if !hit {
		return nil, false
	}
	out, requested, clamped := adapter.ClampMaxOutputTokens(body, limit)
	if !clamped || requested <= limit {
		return nil, false
	}
	if p.limits != nil {
		p.limits.Learn(prep.providerName, prep.sentModel, limit)
	}
	prep.clampedTo = limit
	prep.clampSource = clampSourceUpstream
	p.logger.Info("clamped max output tokens",
		slog.String("provider", prep.providerName),
		slog.String("model", prep.sentModel),
		slog.Int("requested", requested),
		slog.Int("limit", limit),
		slog.String("source", clampSourceUpstream))
	p.limits.record(ctx, prep.providerName, clampSourceUpstream)
	return out, true
}

func (p *providerInvoker) backendErrorResponse(
	be *registry.BackendError,
	bk *registry.Registry,
	prep *preparedInvocation,
) *ProviderResponse {
	source, target := adapter.FormatOpenAI, adapter.FormatOpenAI
	if prep != nil {
		source, target = prep.sourceFormat, prep.targetFormat
	}
	body := adapter.ClientErrorBody(be.Body, be.StatusCode, source, target)
	headers := be.PassthroughHeaders()
	sentModel := ""
	if prep != nil {
		sentModel = prep.sentModel
		headers = withOutputLimitHeader(withSelectionHeaders(headers, bk, sentModel), prep)
	} else {
		headers = withSelectionHeaders(headers, bk, "")
	}
	// The model the attempt went out with, as X-Selected-Model already says: a
	// failed request is recorded under it rather than under the client's
	// routing keyword ("auto", "pool:…"), which names no model.
	return &ProviderResponse{
		StatusCode:   be.StatusCode,
		Headers:      headers,
		Body:         body,
		SentModel:    sentModel,
		upstreamBody: be.Body,
	}
}

func reasoningEffortRetryBody(prep *preparedInvocation, body []byte, err error) ([]byte, bool) {
	if prep.providerName != provider.OpenAI || prep.targetFormat != adapter.FormatOpenAI {
		return nil, false
	}
	backendErr, ok := registry.IsBackendError(err)
	if !ok || backendErr.StatusCode != http.StatusBadRequest ||
		!adapter.BodyRequiresReasoningEffortNone(backendErr.Body) {
		return nil, false
	}

	var request map[string]json.RawMessage
	if json.Unmarshal(body, &request) != nil {
		return nil, false
	}
	if _, exists := request["reasoning_effort"]; exists {
		return nil, false
	}
	var tools []json.RawMessage
	if json.Unmarshal(request["tools"], &tools) != nil || len(tools) == 0 {
		return nil, false
	}
	// GPT-6.1 Sol and GPT-6 Astra reject reasoning_effort "none", and Chat
	// Completions does not accept function tools for them at any effort.
	// Retrying with "low" is still a reasoning effort, so it fails the same way.
	if adapter.ModelRejectsReasoningEffortNone(prep.sentModel) {
		return nil, false
	}
	request["reasoning_effort"] = json.RawMessage(`"none"`)
	retryBody, marshalErr := json.Marshal(request)
	if marshalErr != nil {
		return nil, false
	}
	return retryBody, true
}

// unsupportedReasoningToolsError replaces OpenAI's "set reasoning_effort to
// none" instruction when the model rejects that value. Function tools are not
// supported on Chat Completions for these models at any effort, so the
// instruction is not actionable. reasoning_effort is named only when the
// client request included it.
func unsupportedReasoningToolsError(prep *preparedInvocation, requestBody []byte, err error) error {
	if prep == nil || err == nil || prep.providerName != provider.OpenAI || prep.targetFormat != adapter.FormatOpenAI ||
		!adapter.ModelRejectsReasoningEffortNone(prep.sentModel) {
		return err
	}
	backendErr, ok := registry.IsBackendError(err)
	if !ok || !adapter.BodyRequiresReasoningEffortNone(backendErr.Body) {
		return err
	}
	message := fmt.Sprintf(
		"function tools are not supported on Chat Completions for %s. Use the Responses API for tool calling.",
		prep.sentModel,
	)
	if clientSentReasoningEffort(requestBody) {
		message = fmt.Sprintf(
			"function tools are not supported on Chat Completions for %s. This model does not accept reasoning_effort \"none\". Use the Responses API for tool calling.",
			prep.sentModel,
		)
	}
	body, marshalErr := json.Marshal(map[string]any{
		"error": map[string]any{
			"message": message,
			"type":    "invalid_request_error",
			"param":   "tools",
			"code":    "unsupported_value",
		},
	})
	if marshalErr != nil {
		return err
	}
	return &registry.BackendError{
		StatusCode: http.StatusBadRequest,
		Body:       body,
		RetryAfter: backendErr.RetryAfter,
	}
}

// clientSentReasoningEffort reports whether the original client body set
// reasoning_effort. A missing, empty, or null field does not count. The body
// forwarded upstream is not a substitute: "none" is removed before calling
// models that reject it.
func clientSentReasoningEffort(body []byte) bool {
	var request map[string]json.RawMessage
	if json.Unmarshal(body, &request) != nil {
		return false
	}
	effort, ok := request["reasoning_effort"]
	if !ok {
		return false
	}
	switch strings.TrimSpace(string(effort)) {
	case "", "null", `""`:
		return false
	default:
		return true
	}
}

// Bedrock/Vertex strip the model from the adapted body (it travels out of band),
// so fall back to the post-routing request body and then the binding default.
func resolveSentModel(body []byte, req *infracontext.RequestContext) string {
	if m, err := adapter.ExtractModel(body); err == nil && m != "" {
		return m
	}
	return requestedModel(req)
}

// requestedModel is the model of the post-routing request body, or the binding
// default when the body names none: the model resolveSentModel settles on before
// the body is adapted, read with a single decode.
func requestedModel(req *infracontext.RequestContext) string {
	if m, err := adapter.ExtractModel(req.Body); err == nil && m != "" {
		return m
	}
	return req.DefaultModel
}

func capabilityFromRequest(req *infracontext.RequestContext) string {
	switch req.ProxyCapability {
	case capabilityEmbeddings:
		return capabilityEmbeddings
	case capabilityRerank:
		return capabilityRerank
	case capabilityFiles:
		return capabilityFiles
	case capabilityImages:
		return capabilityImages
	case capabilityAudioSpeech:
		return capabilityAudioSpeech
	case capabilityAudioTranscription:
		return capabilityAudioTranscription
	default:
		return capabilityChat
	}
}

func (p *providerInvoker) adaptRequestBody(
	body []byte,
	sourceFormat, targetFormat adapter.Format,
	providerName, defaultModel, capability string,
) ([]byte, error) {
	switch capability {
	case capabilityEmbeddings:
		reg, ok := p.registry.(*adapter.Registry)
		if !ok {
			return nil, fmt.Errorf("embedding adaptation requires concrete adapter registry")
		}
		return adapter.AdaptEmbeddingRequestForProvider(reg, body, sourceFormat, targetFormat, providerName)
	case capabilityRerank:
		reg, ok := p.registry.(*adapter.Registry)
		if !ok {
			return nil, fmt.Errorf("rerank adaptation requires concrete adapter registry")
		}
		return adapter.AdaptRerankRequest(reg, body, sourceFormat, targetFormat)
	default:
		return p.registry.AdaptRequestForProvider(body, sourceFormat, targetFormat, providerName, defaultModel)
	}
}

func (p *providerInvoker) adaptResponseBody(body []byte, prep *preparedInvocation) ([]byte, error) {
	switch prep.capability {
	case capabilityEmbeddings:
		reg, ok := p.registry.(*adapter.Registry)
		if !ok {
			return nil, fmt.Errorf("embedding adaptation requires concrete adapter registry")
		}
		return adapter.AdaptEmbeddingResponse(reg, body, prep.sourceFormat, prep.targetFormat)
	case capabilityRerank:
		reg, ok := p.registry.(*adapter.Registry)
		if !ok {
			return nil, fmt.Errorf("rerank adaptation requires concrete adapter registry")
		}
		return adapter.AdaptRerankResponse(reg, body, prep.sourceFormat, prep.targetFormat)
	default:
		var fallbackModel string
		if prep.targetFormat == adapter.FormatCohere {
			fallbackModel = prep.sentModel
		}
		return p.registry.AdaptResponseWithModel(body, prep.sourceFormat, prep.targetFormat, fallbackModel)
	}
}

func filesProviderConfig(bk *registry.Registry, authorization string) *providers.Config {
	return &providers.Config{
		Options:     adapter.OpenAIProviderOptionsForTarget(bk.Provider(), adapter.FormatOpenAIFiles, bk.ProviderOptions()),
		Credentials: registryCredentials(bk, authorization),
	}
}

func registryCredentials(bk *registry.Registry, authorization string) providers.Credentials {
	creds := providers.CredentialsFromTargetAuth(bk.EffectiveAuth())
	providers.ApplyIncomingBearer(&creds, bk.EffectiveAuth(), authorization)
	if digest := bk.SecretDigest(); digest != "" {
		creds.PoolKey = "ref:" + bk.ID.String() + ":" + digest
	}
	return creds
}

func (p *providerInvoker) prepareAudio(
	bk *registry.Registry,
	req *infracontext.RequestContext,
	client providers.Client,
	sourceFormat, targetFormat adapter.Format,
	capability string,
) (*preparedInvocation, error) {
	body := req.Body
	contentType := req.HeaderValue(headerContentType)
	var sentModel string
	if providers.IsAudioMultipart(contentType) {
		sentModel = audioMultipartSentModel(contentType, body, req.DefaultModel)
		if err := adapter.CheckAllowedModel(sentModel, req.AllowedModels); err != nil {
			return nil, fmt.Errorf("%w: %s", ErrModelNotAllowed, err.Error())
		}
	} else {
		enforced, err := p.applyModelEnforcement(body, req.AllowedModels, req.DefaultModel)
		if err != nil {
			return nil, err
		}
		body = enforced
		sentModel = resolveSentModel(body, req)
	}
	audio := audioRequestFromContext(req)
	audio.Body = body
	if audio.ContentType == "" {
		audio.ContentType = contentTypeJSON
	}
	return &preparedInvocation{
		client: client,
		cfg: &providers.Config{
			Options:       adapter.OpenAIProviderOptionsForTarget(bk.Provider(), adapter.FormatOpenAIAudio, bk.ProviderOptions()),
			Credentials:   registryCredentials(bk, req.HeaderValue("Authorization")),
			Model:         sentModel,
			DefaultModel:  req.DefaultModel,
			AllowedModels: req.AllowedModels,
		},
		body:         body,
		sentModel:    sentModel,
		sourceFormat: sourceFormat,
		targetFormat: targetFormat,
		capability:   capability,
		audio:        audio,
	}, nil
}

func audioRequestFromContext(req *infracontext.RequestContext) providers.AudioRequest {
	return providers.AudioRequest{
		Method:      req.Method,
		Path:        providers.RestAfterConsumerSlug(req.Path),
		Query:       req.Query,
		ContentType: req.HeaderValue(headerContentType),
		Body:        req.Body,
	}
}

func audioMultipartSentModel(contentType string, body []byte, defaultModel string) string {
	model := providers.ExtractAudioModel(contentType, body)
	if intent, err := routingdomain.ParseModelRef(model); err == nil {
		switch {
		case intent.IsQualified(), intent.IsShortModel():
			model = intent.Model
		case intent.IsAuto(), intent.IsPool():
			model = ""
		}
	}
	if model == "" {
		return defaultModel
	}
	return model
}

func (p *providerInvoker) invokeAudio(
	ctx context.Context,
	bk *registry.Registry,
	prep *preparedInvocation,
) (*ProviderResponse, error) {
	if err := providers.ValidateAudioMethod(prep.audio.Method, prep.audio.Path); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalidRequestPayload, err.Error())
	}
	result, err := invokeAudioClient(ctx, prep)
	if err != nil {
		if be, ok := registry.IsBackendError(err); ok {
			return p.backendErrorResponse(be, bk, prep), nil
		}
		return nil, fmt.Errorf("provider audio: %w", err)
	}
	contentType := result.ContentType
	if contentType == "" {
		contentType = contentTypeJSON
	}
	return &ProviderResponse{
		StatusCode: http.StatusOK,
		Headers: withSelectionHeaders(
			map[string][]string{headerContentType: {contentType}},
			bk,
			prep.sentModel,
		),
		Body:      result.Body,
		SentModel: prep.sentModel,
	}, nil
}

func invokeAudioClient(ctx context.Context, prep *preparedInvocation) (*providers.AudioResult, error) {
	switch prep.capability {
	case capabilityAudioSpeech:
		client, ok := prep.client.(providers.AudioSpeechClient)
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrCapabilityNotSupported, capabilityAudioSpeech)
		}
		return client.AudioSpeech(ctx, prep.cfg, prep.audio)
	case capabilityAudioTranscription:
		client, ok := prep.client.(providers.AudioTranscriptionClient)
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrCapabilityNotSupported, capabilityAudioTranscription)
		}
		return client.AudioTranscription(ctx, prep.cfg, prep.audio)
	default:
		return nil, fmt.Errorf("%w: %s", ErrCapabilityNotSupported, prep.capability)
	}
}

func filesRequestFromContext(req *infracontext.RequestContext) providers.FilesRequest {
	return providers.FilesRequest{
		Method:      req.Method,
		Path:        providers.RestAfterConsumerSlug(req.Path),
		Query:       req.Query,
		ContentType: req.HeaderValue(headerContentType),
		Body:        req.Body,
	}
}

func (p *providerInvoker) prepareImages(
	bk *registry.Registry,
	req *infracontext.RequestContext,
	client providers.Client,
	sourceFormat, targetFormat adapter.Format,
) (*preparedInvocation, error) {
	body := req.Body
	contentType := req.HeaderValue(headerContentType)
	var sentModel string
	if providers.IsImagesMultipart(contentType) {
		sentModel = imagesMultipartSentModel(contentType, body, req.DefaultModel)
		if err := adapter.CheckAllowedModel(sentModel, req.AllowedModels); err != nil {
			return nil, fmt.Errorf("%w: %s", ErrModelNotAllowed, err.Error())
		}
	} else {
		enforced, err := p.applyModelEnforcement(body, req.AllowedModels, req.DefaultModel)
		if err != nil {
			return nil, err
		}
		body = enforced
		sentModel = resolveSentModel(body, req)
	}
	images := imagesRequestFromContext(req)
	images.Body = body
	if images.ContentType == "" {
		images.ContentType = contentTypeJSON
	}
	return &preparedInvocation{
		client: client,
		cfg: &providers.Config{
			Options:       adapter.OpenAIProviderOptionsForTarget(bk.Provider(), adapter.FormatOpenAIImages, bk.ProviderOptions()),
			Credentials:   registryCredentials(bk, req.HeaderValue("Authorization")),
			Model:         sentModel,
			DefaultModel:  req.DefaultModel,
			AllowedModels: req.AllowedModels,
		},
		body:         body,
		sentModel:    sentModel,
		sourceFormat: sourceFormat,
		targetFormat: targetFormat,
		capability:   capabilityImages,
		images:       images,
	}, nil
}

func imagesRequestFromContext(req *infracontext.RequestContext) providers.ImagesRequest {
	return providers.ImagesRequest{
		Method:      req.Method,
		Path:        providers.RestAfterConsumerSlug(req.Path),
		Query:       req.Query,
		ContentType: req.HeaderValue(headerContentType),
		Body:        req.Body,
	}
}

func imagesMultipartSentModel(contentType string, body []byte, defaultModel string) string {
	model := providers.ExtractImagesModel(contentType, body)
	if intent, err := routingdomain.ParseModelRef(model); err == nil {
		switch {
		case intent.IsQualified(), intent.IsShortModel():
			model = intent.Model
		case intent.IsAuto(), intent.IsPool():
			model = ""
		}
	}
	if model == "" {
		return defaultModel
	}
	return model
}

func (p *providerInvoker) invokeFiles(
	ctx context.Context,
	bk *registry.Registry,
	prep *preparedInvocation,
) (*ProviderResponse, error) {
	filesClient, ok := prep.client.(providers.FilesClient)
	if !ok {
		return nil, fmt.Errorf("%w: files", ErrCapabilityNotSupported)
	}
	if err := providers.ValidateFilesMethod(prep.files.Method, prep.files.Path); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalidRequestPayload, err.Error())
	}
	result, err := filesClient.Files(ctx, prep.cfg, prep.files)
	if err != nil {
		if be, ok := registry.IsBackendError(err); ok {
			return p.backendErrorResponse(be, bk, prep), nil
		}
		return nil, fmt.Errorf("provider files: %w", err)
	}
	contentType := result.ContentType
	if contentType == "" {
		contentType = contentTypeJSON
	}
	return &ProviderResponse{
		StatusCode: http.StatusOK,
		Headers: withSelectionHeaders(
			map[string][]string{headerContentType: {contentType}},
			bk,
			prep.sentModel,
		),
		Body: result.Body,
	}, nil
}

func (p *providerInvoker) invokeImages(
	ctx context.Context,
	bk *registry.Registry,
	prep *preparedInvocation,
) (*ProviderResponse, error) {
	imagesClient, ok := prep.client.(providers.ImagesClient)
	if !ok {
		return nil, fmt.Errorf("%w: images", ErrCapabilityNotSupported)
	}
	if err := providers.ValidateImagesMethod(prep.images.Method, prep.images.Path); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalidRequestPayload, err.Error())
	}
	result, err := imagesClient.Images(ctx, prep.cfg, prep.images)
	if err != nil {
		if be, ok := registry.IsBackendError(err); ok {
			return p.backendErrorResponse(be, bk, prep), nil
		}
		return nil, fmt.Errorf("provider images: %w", err)
	}
	contentType := result.ContentType
	if contentType == "" {
		contentType = contentTypeJSON
	}
	return &ProviderResponse{
		StatusCode: http.StatusOK,
		Headers: withSelectionHeaders(
			map[string][]string{headerContentType: {contentType}},
			bk,
			prep.sentModel,
		),
		Body:      result.Body,
		SentModel: prep.sentModel,
	}, nil
}

func (p *providerInvoker) invokeUpstream(ctx context.Context, prep *preparedInvocation) ([]byte, error) {
	switch prep.capability {
	case capabilityEmbeddings:
		embedder, ok := prep.client.(providers.EmbeddingsClient)
		if !ok {
			return nil, fmt.Errorf("%w: embeddings", ErrCapabilityNotSupported)
		}
		respBody, err := embedder.Embeddings(ctx, prep.cfg, prep.body)
		if err != nil {
			return nil, fmt.Errorf("provider embeddings: %w", err)
		}
		return respBody, nil
	case capabilityRerank:
		reranker, ok := prep.client.(providers.RerankClient)
		if !ok {
			return nil, fmt.Errorf("%w: rerank", ErrCapabilityNotSupported)
		}
		respBody, err := reranker.Rerank(ctx, prep.cfg, prep.body)
		if err != nil {
			return nil, fmt.Errorf("provider rerank: %w", err)
		}
		return respBody, nil
	default:
		respBody, err := prep.client.Completions(ctx, prep.cfg, prep.body)
		if err != nil {
			return nil, fmt.Errorf("provider completions: %w", err)
		}
		return respBody, nil
	}
}

// responsesStateError is a client request for Responses server-side state on a
// route that translates off the Responses API.
type responsesStateError struct {
	params []string
}

func (e *responsesStateError) Error() string {
	if len(e.params) == 1 && e.params[0] == fieldPreviousResponse {
		return "previous_response_id requires an OpenAI registry. This route translates the Responses API and cannot continue a stored response."
	}
	if len(e.params) == 1 && e.params[0] == fieldStore {
		return "store requires an OpenAI registry. This route translates the Responses API and cannot store responses for later retrieval."
	}
	return "previous_response_id and store require an OpenAI registry. This route translates the Responses API and cannot continue or store response state."
}

func (e *responsesStateError) Unwrap() error { return ErrInvalidRequestPayload }

func translatedResponsesState(body []byte) []string {
	var probe struct {
		PreviousResponseID json.RawMessage `json:"previous_response_id"`
		Store              json.RawMessage `json:"store"`
	}
	if json.Unmarshal(body, &probe) != nil {
		return nil
	}
	var params []string
	if jsonRequestsPreviousResponse(probe.PreviousResponseID) {
		params = append(params, fieldPreviousResponse)
	}
	if strings.TrimSpace(string(probe.Store)) == "true" {
		params = append(params, fieldStore)
	}
	return params
}

func jsonRequestsPreviousResponse(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return false
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s) != ""
	}
	return true
}

func responsesStateRejection(bk *registry.Registry, err error) (*ProviderResponse, bool) {
	var state *responsesStateError
	if !errors.As(err, &state) {
		return nil, false
	}
	var param any
	if len(state.params) == 1 {
		param = state.params[0]
	}
	body, marshalErr := json.Marshal(map[string]any{
		"error": map[string]any{
			"message": state.Error(),
			"type":    "invalid_request_error",
			"param":   param,
			"code":    nil,
		},
	})
	if marshalErr != nil {
		return nil, false
	}
	return &ProviderResponse{
		StatusCode: http.StatusBadRequest,
		Headers: withSelectionHeaders(
			map[string][]string{headerContentType: {contentTypeJSON}},
			bk,
			"",
		),
		Body:      body,
		ErrorCode: errcode.InvalidRequest,
	}, true
}

func injectPreviousResponseID(body []byte, targetFormat adapter.Format, previousResponseID string) []byte {
	if previousResponseID == "" ||
		targetFormat != adapter.FormatOpenAIResponses ||
		!strings.HasPrefix(previousResponseID, responsesTurnIDPrefix) {
		return body
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil {
		return body
	}
	if _, exists := obj[fieldPreviousResponse]; exists {
		return body
	}
	// The Responses API rejects previous_response_id next to conversation:
	// the conversation already carries the history.
	if _, exists := obj[fieldConversation]; exists {
		return body
	}
	raw, err := json.Marshal(previousResponseID)
	if err != nil {
		return body
	}
	obj[fieldPreviousResponse] = raw
	merged, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return merged
}

func (p *providerInvoker) streamObserver(ctx context.Context, req *infracontext.RequestContext) func(*adapter.CanonicalStreamChunk) {
	requestTrace := trace.FromContext(ctx)
	return func(chunk *adapter.CanonicalStreamChunk) {
		if chunk == nil {
			return
		}
		if requestTrace != nil {
			requestTrace.ObserveLLMResult(chunk.Model, chunk.FinishReason)
			requestTrace.ObserveLLMTurnID(chunk.ID)
		}
		if chunk.Usage == nil {
			return
		}
		if req != nil {
			if req.Metadata == nil {
				req.Metadata = map[string]interface{}{}
			}
			prev, _ := req.Metadata[adapter.MetadataUsageKey].(*adapter.CanonicalUsage)
			req.Metadata[adapter.MetadataUsageKey] = adapter.MergeUsage(prev, chunk.Usage)
		}
		if requestTrace != nil {
			requestTrace.ObserveLLMUsage(chunk.Usage)
		}
		p.logger.Debug("stream usage observed",
			slog.Int("input_tokens", chunk.Usage.InputTokens),
			slog.Int("output_tokens", chunk.Usage.OutputTokens),
			slog.Int("total_tokens", chunk.Usage.TotalTokens))
	}
}

func streamHeaders() map[string][]string {
	return map[string][]string{
		headerContentType:   {"text/event-stream"},
		"Cache-Control":     {"no-cache"},
		"Connection":        {"keep-alive"},
		"X-Accel-Buffering": {"no"},
	}
}

func withSelectionHeaders(
	headers map[string][]string,
	bk *registry.Registry,
	sentModel string,
) map[string][]string {
	// No capacity hint: len(headers)+N trips CodeQL's allocation-overflow check
	// and HTTP header maps are tiny, so the hint buys nothing.
	out := make(map[string][]string)
	for name, values := range headers {
		out[name] = values
	}
	if provider := bk.Provider(); provider != "" {
		out[headerSelectedProvider] = []string{provider}
	}
	if sentModel != "" {
		out[headerSelectedModel] = []string{sentModel}
	}
	return out
}

func sourceFormatFromRequest(req *infracontext.RequestContext) adapter.Format {
	if req.SourceFormat == "" {
		return adapter.FormatOpenAI
	}
	return adapter.Format(req.SourceFormat)
}
