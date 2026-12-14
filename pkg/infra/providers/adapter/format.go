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

package adapter

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/domain/provider"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
)

type Format string

const (
	FormatOpenAI            Format = "openai"
	FormatOpenAIResponses   Format = "openai_responses"
	FormatAnthropic         Format = "anthropic"
	FormatGemini            Format = "google"
	FormatBedrock           Format = "bedrock"
	FormatAzure             Format = "azure" // wire-compatible with OpenAI
	FormatGroq              Format = "groq"  // wire-compatible with OpenAI Chat Completions
	FormatVertex            Format = "vertex"
	FormatMistral           Format = "mistral"
	FormatDeepSeek          Format = "deepseek"   // wire-compatible with OpenAI Chat Completions
	FormatXAI               Format = "xai"        // wire-compatible with OpenAI Chat Completions
	FormatOpenRouter        Format = "openrouter" // wire-compatible with OpenAI Chat Completions
	FormatCohere            Format = "cohere"
	FormatOpenAIEmbeddings  Format = "openai_embeddings"
	FormatOpenAIFiles       Format = "openai_files"
	FormatOpenAIImages      Format = "openai_images"
	FormatOpenAIAudio       Format = "openai_audio"
	FormatCohereEmbed       Format = "cohere_embed"
	FormatCohereRerank      Format = "cohere_rerank"
	FormatVertexEmbed       Format = "vertex_embed"
	FormatBedrockTitanEmbed Format = "bedrock_titan_embed"
	// FormatVertexPredictEmbed is the Vertex `:predict` embeddings dialect
	// (instances[].content in, predictions[].embeddings.values out).
	FormatVertexPredictEmbed Format = "vertex_predict_embed"
	FormatGeminiEmbed        Format = "gemini_embed"
	FormatGeminiBatchEmbed   Format = "gemini_batch_embed"
)

// ClientFormat is the wire format the client spoke, as recorded on the request:
// an unrecorded source is an OpenAI Chat Completions client.
func ClientFormat(source string) Format {
	if source == "" {
		return FormatOpenAI
	}
	return Format(source)
}

// GeminiModelsRoutePrefix is the fixed Gemini route segment that carries the
// model in the URL instead of the body.
const GeminiModelsRoutePrefix = "/v1beta/models/"

// VertexModelsRouteSegment precedes the model in a native Vertex path such as
// "/v1/projects/p/locations/r/publishers/google/models/gemini-pro:generateContent".
const VertexModelsRouteSegment = "/publishers/google/models/"

// VertexAnthropicActionRawPredict and VertexAnthropicActionStreamRawPredict are
// the actions a native Vertex AI Claude path ends with: a buffered and a
// streamed Anthropic Messages call.
const (
	VertexAnthropicActionRawPredict       = "rawPredict"
	VertexAnthropicActionStreamRawPredict = "streamRawPredict"
)

// VertexAnthropicPathSegments is how many segments a native Vertex AI Claude
// path has: /{v1|v1beta1}/projects/{p}/locations/{l}/publishers/anthropic/models/{model}:{action}.
const VertexAnthropicPathSegments = 9

// ParseVertexAnthropicPath returns the Claude model and the action of a path
// that ends in a native Vertex AI Claude call,
// /{v1|v1beta1}/projects/{p}/locations/{l}/publishers/anthropic/models/{model}:{rawPredict|streamRawPredict}.
// Whatever precedes that suffix, such as the consumer slug, and a trailing '/'
// are ignored. Vertex AI has no express-mode form for this publisher. A model
// that is not Claude's is refused rather than sent to Google's publisher, and
// so is the count-tokens segment Anthropic's Vertex SDK puts in the URL of a
// token count.
func ParseVertexAnthropicPath(path string) (model, action string, ok bool) {
	parts := strings.Split(strings.TrimRight(path, "/"), "/")
	if len(parts) < VertexAnthropicPathSegments {
		return "", "", false
	}
	p := parts[len(parts)-VertexAnthropicPathSegments:]
	if (p[0] != "v1" && p[0] != "v1beta1") || p[1] != "projects" || p[2] == "" ||
		p[3] != "locations" || p[4] == "" || p[5] != "publishers" || p[6] != "anthropic" || p[7] != "models" {
		return "", "", false
	}
	model, action = SplitGeminiModelAction(p[8])
	if !IsVertexAnthropicModel(model) || strings.Contains(model, ":") {
		return "", "", false
	}
	if action != VertexAnthropicActionRawPredict && action != VertexAnthropicActionStreamRawPredict {
		return "", "", false
	}
	return model, action, true
}

// GeminiModelFromPath extracts the model segment of a Gemini or Vertex
// generateContent path, e.g. "/v1beta/models/gemini-pro:generateContent" ->
// "gemini-pro".
func GeminiModelFromPath(path string) string {
	marker := GeminiModelsRoutePrefix
	idx := strings.Index(path, marker)
	if idx < 0 {
		marker = VertexModelsRouteSegment
		idx = strings.Index(path, marker)
	}
	if idx < 0 {
		return ""
	}
	model, _ := SplitGeminiModelAction(path[idx+len(marker):])
	return model
}

// geminiMethods are the methods TrustGate routes on a Gemini or Vertex model
// path. Any other suffix after a ':' is part of the model id.
var geminiMethods = map[string]struct{}{
	"generateContent":       {},
	"streamGenerateContent": {},
	"countTokens":           {},
	"embedContent":          {},
	"batchEmbedContents":    {},
	"predict":               {},
	"streamRawPredict":      {},
	"rawPredict":            {},
}

// SplitGeminiModelAction splits the last segment of a Gemini model path into
// the model and its method. The split is at the last ':' followed by one of
// the methods TrustGate routes (geminiMethods), because model ids can contain
// ':' themselves (Bedrock "eu.amazon.nova-lite-v1:0"). A segment without such
// a method, an unknown one such as batchGenerateContent included, is all
// model. The segment is not percent-decoded: no SDK encodes the ':', and
// decoding here alone would let the stream detection, which reads the raw
// path, disagree with routing, and would let %3F or %23 into model ids.
func SplitGeminiModelAction(segment string) (model, action string) {
	if c := strings.LastIndexByte(segment, ':'); c >= 0 {
		if _, ok := geminiMethods[segment[c+1:]]; ok {
			return segment[:c], segment[c+1:]
		}
	}
	return segment, ""
}

func DetectFormat(body []byte) Format {
	var probe struct {
		Contents         json.RawMessage `json:"contents"`
		AnthropicVersion json.RawMessage `json:"anthropic_version"`
		System           json.RawMessage `json:"system"`
		Messages         json.RawMessage `json:"messages"`
		Input            json.RawMessage `json:"input"`
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		return FormatOpenAI // safe default
	}

	if probe.Contents != nil {
		return FormatGemini
	}

	if probe.AnthropicVersion != nil {
		return FormatAnthropic
	}

	if probe.System != nil && probe.Messages != nil {
		var s string
		if json.Unmarshal(probe.System, &s) == nil {
			return FormatAnthropic
		}
		var arr []json.RawMessage
		if json.Unmarshal(probe.System, &arr) == nil && len(arr) > 0 {
			return FormatAnthropic
		}
	}

	if probe.Input != nil && probe.Messages == nil {
		return FormatOpenAIResponses
	}

	return FormatOpenAI
}

// ChatMessagesNotArray reports a JSON object whose messages field is present
// and is not a JSON array. An absent field, a body that is not an object, and
// an array (including an empty one) are not reported: those are other refusals,
// or a shape the chat decoders accept.
func ChatMessagesNotArray(body []byte) bool {
	var probe struct {
		Messages json.RawMessage `json:"messages"`
	}
	if json.Unmarshal(body, &probe) != nil {
		return false
	}
	raw := probe.Messages
	i := 0
	for i < len(raw) && (raw[i] == ' ' || raw[i] == '\n' || raw[i] == '\r' || raw[i] == '\t') {
		i++
	}
	if i >= len(raw) {
		return false
	}
	return raw[i] != '['
}

// SupportsCanonicalToolCalls reports whether a response in this wire format can
// carry tool calls the gateway knows how to translate into the caller's format.
func (f Format) SupportsCanonicalToolCalls() bool {
	return IsSameWireFormat(f, FormatOpenAI) ||
		f == FormatOpenAIResponses ||
		f == FormatAnthropic ||
		f == FormatMistral ||
		f == FormatCohere
}

// IsOpenAIFamily reports whether the format speaks an OpenAI-compatible wire
// protocol: Chat Completions (openai, azure, groq, deepseek) or the Responses API.
func (f Format) IsOpenAIFamily() bool {
	return f == FormatOpenAIResponses || IsSameWireFormat(f, FormatOpenAI)
}

// IsChatRequest reports whether a request of the proxy capability, sent in
// wire format f, is a chat request, the only kind that declares tools. The
// capability decides when set; a caller that does not route by capability
// leaves it to the format.
func IsChatRequest(capability string, f Format) bool {
	if capability != "" {
		return capability == providers.CapabilityChat || capability == providers.CapabilityBedrockNative
	}
	switch f {
	case FormatOpenAIEmbeddings, FormatOpenAIFiles, FormatOpenAIImages, FormatOpenAIAudio,
		FormatCohereEmbed, FormatCohereRerank, FormatVertexEmbed, FormatBedrockTitanEmbed, FormatVertexPredictEmbed,
		FormatGeminiEmbed, FormatGeminiBatchEmbed:
		return false
	default:
		return true
	}
}

func SupportedSourceFormat(f Format) bool {
	switch f {
	case FormatOpenAI, FormatOpenAIResponses, FormatAnthropic, FormatGemini, FormatBedrock, FormatBedrockNative,
		FormatAzure, FormatGroq, FormatVertex, FormatMistral, FormatDeepSeek, FormatXAI, FormatOpenRouter,
		FormatCohere, FormatOpenAIEmbeddings, FormatOpenAIFiles, FormatOpenAIImages, FormatOpenAIAudio,
		FormatCohereEmbed, FormatCohereRerank,
		FormatVertexEmbed, FormatBedrockTitanEmbed, FormatVertexPredictEmbed, FormatGeminiEmbed, FormatGeminiBatchEmbed:
		return true
	default:
		return false
	}
}

// ModelInPath reports whether a request in format f names its model in the URL
// path, as the Gemini and Vertex actions do, rather than in the body.
func ModelInPath(f Format) bool {
	switch f {
	case FormatGemini, FormatVertexPredictEmbed, FormatGeminiEmbed, FormatGeminiBatchEmbed:
		return true
	default:
		return false
	}
}

// geminiStreamAction is the Gemini/Vertex URL action that signals a streamed
// response (clients hit ".../models/<model>:streamGenerateContent"). The leading
// colon is part of the match so unrelated paths that merely contain the word
// "streamGenerateContent" do not trigger a false positive.
const geminiStreamAction = ":streamGenerateContent"

// URLRequestsStream reports whether the request URL asks for a streamed
// response, the way Gemini and Vertex signal it: the ":streamGenerateContent"
// action in the path or "alt=sse" in the query. Their bodies carry no stream
// flag, so a decoded Gemini request always reads as buffered; anything that
// decides on the stream flag must consult the URL as well. A native Vertex AI
// Claude path streams on ":streamRawPredict".
func URLRequestsStream(path string, query url.Values) bool {
	if strings.Contains(path, geminiStreamAction) {
		return true
	}
	if _, action, ok := ParseVertexAnthropicPath(path); ok && action == VertexAnthropicActionStreamRawPredict {
		return true
	}
	return query != nil && query.Get("alt") == "sse"
}

func RequestWantsStream(body []byte) (stream bool, explicit bool) {
	var probe struct {
		Stream *bool `json:"stream"`
	}
	if err := json.Unmarshal(body, &probe); err != nil || probe.Stream == nil {
		return false, false
	}
	return *probe.Stream, true
}

func resolveProviderWireFormat(providerName string) Format {
	switch providerName {
	case provider.Groq:
		return FormatGroq
	case provider.DeepSeek:
		return FormatDeepSeek
	case provider.XAI:
		return FormatXAI
	case provider.Cerebras:
		return FormatOpenAI
	case provider.Moonshot, provider.DigitalOcean:
		return FormatOpenAI
	case provider.Watsonx:
		// The watsonx client translates OpenAI Chat Completions to the
		// watsonx text/chat API, so the gateway encodes for OpenAI.
		return FormatOpenAI
	case provider.OpenRouter:
		return FormatOpenRouter
	case provider.Cohere:
		return FormatCohere
	case provider.OpenAICompatible:
		return FormatOpenAI
	case provider.SageMaker:
		// SageMaker endpoints served by OpenAI-compatible containers take
		// Chat Completions bodies, so the gateway encodes for OpenAI.
		return FormatOpenAI
	default:
		return Format(providerName)
	}
}

// prefersMaxCompletionTokens reports whether this Chat Completions call should
// send max_completion_tokens instead of max_tokens. That field is valid for
// OpenAI and Azure OpenAI models (the reasoning families reject max_tokens).
// Azure Foundry serves other families on the same wire, and those reject the
// field. The OpenAI provider only hosts OpenAI models, so the model is not
// consulted there. DigitalOcean deprecates max_tokens for every model it
// serves, so it gets the newer field regardless of the family.
func prefersMaxCompletionTokens(providerName, model string) bool {
	switch providerName {
	case provider.OpenAI, provider.DigitalOcean:
		return true
	case provider.Azure:
		return !foundryModelKeepsMaxTokens(model)
	default:
		return false
	}
}

// AcceptsStreamIncludeUsage reports whether this Chat Completions call accepts
// stream_options.include_usage. Azure Foundry non-OpenAI families (mistral,
// llama, …) reject the field even though they share the OpenAI-compatible
// surface; detection uses the same deployment-name family tokens as
// prefersMaxCompletionTokens. Other OpenAI-wire providers, including Groq,
// take the field.
func AcceptsStreamIncludeUsage(providerName, model string) bool {
	if providerName == provider.Azure {
		return !foundryModelKeepsMaxTokens(model)
	}
	return true
}

// foundryMaxTokensFamilies are non-OpenAI chat families Azure Foundry hosts on
// its OpenAI-compatible surface. A deployment name often only embeds the
// family (probe-mistral, probe-llama33), so matching is by family token, not
// the full model id. OpenAI families are absent: gpt-*, chatgpt-*, and the
// o-series take max_completion_tokens.
var foundryMaxTokensFamilies = []string{
	"aya",
	"claude",
	"codestral",
	"cohere",
	"command-a",
	"command-r",
	"deepseek",
	"devstral",
	"gemma",
	"gpt-oss",
	"grok",
	"jamba",
	"llama",
	"magistral",
	"ministral",
	"mistral",
	"mixtral",
	"nemotron",
	"phi",
	"pixtral",
	"qwen",
}

func foundryModelKeepsMaxTokens(model string) bool {
	model = strings.ToLower(strings.TrimSpace(model))
	if model == "" {
		return false
	}
	for _, family := range foundryMaxTokensFamilies {
		if modelHasFamily(model, family) {
			return true
		}
	}
	return false
}

// modelHasFamily reports whether family occurs in model on an identifier
// boundary. A following digit still matches, so llama33 is the llama family,
// while a following letter does not, so phi is not graphite.
func modelHasFamily(model, family string) bool {
	if family == "" || len(model) < len(family) {
		return false
	}
	from := 0
	for from <= len(model)-len(family) {
		rel := strings.Index(model[from:], family)
		if rel < 0 {
			return false
		}
		start := from + rel
		end := start + len(family)
		if familyBounded(model, start, end) {
			return true
		}
		from = start + 1
	}
	return false
}

func familyBounded(model string, start, end int) bool {
	if start > 0 && isModelNameChar(model[start-1]) {
		return false
	}
	if end < len(model) && isModelNameLetter(model[end]) {
		return false
	}
	return true
}

func isModelNameChar(c byte) bool {
	return isModelNameLetter(c) || (c >= '0' && c <= '9')
}

func isModelNameLetter(c byte) bool {
	return c >= 'a' && c <= 'z'
}

func ResolveTargetFormat(providerName string, providerOptions map[string]any) Format {
	f := resolveProviderWireFormat(providerName)
	providerFormat := Format(providerName)

	if providerFormat == FormatOpenAI || providerFormat == FormatAzure {
		if api, ok := providerOptions["api"]; ok {
			if s, ok := api.(string); ok {
				switch s {
				case providers.OpenAIAPIResponses:
					return FormatOpenAIResponses
				case providers.AzureAPIAnthropic:
					return FormatAnthropic
				}
			}
		}
	}

	return f
}

func ResolveAgentFormat(providerName, sourceFormat string, providerOptions map[string]any) (Format, error) {
	if sourceFormat != "" {
		return Format(sourceFormat), nil
	}
	switch providerName {
	case provider.OpenAI, provider.OpenAICompatible, provider.Azure, provider.Groq, provider.DeepSeek, provider.XAI, provider.Cerebras, provider.Moonshot, provider.DigitalOcean, provider.OpenRouter, provider.Watsonx, provider.SageMaker:
		return ResolveTargetFormat(providerName, providerOptions), nil
	case provider.Anthropic:
		return FormatAnthropic, nil
	case provider.Google:
		return FormatGemini, nil
	case provider.Bedrock:
		return FormatBedrock, nil
	case provider.Mistral:
		return FormatMistral, nil
	case provider.Cohere:
		return FormatCohere, nil
	case provider.Vertex:
		return FormatVertex, nil
	default:
		return "", fmt.Errorf("unsupported provider: %s", providerName)
	}
}

// ResolveTargetFormatForCapability picks the provider wire format for a proxy capability.
// sourceFormat is the dialect the client spoke, derived from the inbound route.
func ResolveTargetFormatForCapability(
	providerName string,
	capability string,
	sourceFormat Format,
	providerOptions map[string]any,
) Format {
	switch capability {
	case "embeddings":
		switch providerName {
		case provider.Cohere:
			return FormatCohereEmbed
		case provider.Vertex:
			return FormatVertexPredictEmbed
		case provider.Bedrock:
			return FormatBedrockTitanEmbed
		default:
			return FormatOpenAIEmbeddings
		}
	case "rerank":
		return FormatCohereRerank
	case "files":
		return FormatOpenAIFiles
	case "images":
		return FormatOpenAIImages
	case "audio_speech", "audio_transcription":
		return FormatOpenAIAudio
	default:
		return resolveChatTargetFormat(providerName, sourceFormat, providerOptions)
	}
}

// ResolveTargetFormatForModel is ResolveTargetFormatForCapability for a request
// whose model decides the wire. Vertex AI serves Claude models on its Anthropic
// publisher, which speaks the Anthropic Messages wire instead of Gemini's, so a
// Vertex chat request for one of them targets FormatAnthropic. model is called
// only for a Vertex chat request, since resolving it can mean decoding the body.
func ResolveTargetFormatForModel(
	providerName string,
	capability string,
	sourceFormat Format,
	providerOptions map[string]any,
	model func() string,
) Format {
	if providerName == provider.Vertex && capability == providers.CapabilityChat && IsVertexAnthropicModel(model()) {
		return FormatAnthropic
	}
	return ResolveTargetFormatForCapability(providerName, capability, sourceFormat, providerOptions)
}

// IsVertexAnthropicModel reports whether model is a Claude model, which Vertex
// AI serves on its Anthropic publisher rather than on Google's.
func IsVertexAnthropicModel(model string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(model)), "claude-")
}

// Values accepted by provider_options.api for the OpenAI provider. Duplicated
// from pkg/infra/providers to keep this package free of that dependency.
const (
	OpenAIAPICompletions = "completions"
	OpenAIAPIResponses   = "responses"
)

// OpenAI exposes two chat surfaces, and a client picks one by calling either
// /v1/chat/completions or /v1/responses. Honour that choice: downgrading a
// Responses request to Chat Completions drops everything the newer surface
// adds. An explicit provider_options.api still wins. Azure registries select
// their Foundry wire format explicitly because the resource endpoint alone
// does not identify the deployed model protocol.
func resolveChatTargetFormat(providerName string, sourceFormat Format, providerOptions map[string]any) Format {
	wireFormat := resolveProviderWireFormat(providerName)
	providerFormat := Format(providerName)
	if providerFormat != FormatOpenAI && providerFormat != FormatAzure {
		return wireFormat
	}
	if api, ok := providerOptions["api"].(string); ok {
		switch api {
		case OpenAIAPIResponses:
			return FormatOpenAIResponses
		case providers.AzureAPIAnthropic:
			return FormatAnthropic
		case OpenAIAPICompletions:
			return wireFormat
		}
	}
	if providerFormat == FormatOpenAI && sourceFormat == FormatOpenAIResponses {
		return FormatOpenAIResponses
	}
	return wireFormat
}

// OpenAIProviderOptionsForTarget restates the resolved chat surface in the
// options handed to the provider client, which picks its endpoint from
// provider_options.api. Without this the route-derived decision and the URL the
// client builds could disagree. The input map is never mutated.
func OpenAIProviderOptionsForTarget(providerName string, targetFormat Format, options map[string]any) map[string]any {
	if Format(providerName) != FormatOpenAI {
		return options
	}
	api := OpenAIAPICompletions
	if targetFormat == FormatOpenAIResponses {
		api = OpenAIAPIResponses
	}
	if current, ok := options["api"].(string); ok && current == api {
		return options
	}
	out := make(map[string]any)
	for k, v := range options {
		out[k] = v
	}
	out["api"] = api
	return out
}

func IsSameWireFormat(a, b Format) bool {
	na := normalizeFormat(a)
	nb := normalizeFormat(b)
	return na == nb
}

func normalizeFormat(f Format) Format {
	switch f {
	case FormatAzure, FormatGroq, FormatDeepSeek, FormatXAI, FormatOpenRouter:
		return FormatOpenAI
	case FormatVertex:
		return FormatGemini
	default:
		return f
	}
}
