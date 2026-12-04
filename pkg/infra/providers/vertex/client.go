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

package vertex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"regexp"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/domain/provider"
	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/modelmatch"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/gcpauth"
)

const (
	defaultAction    = "generateContent"
	streamAction     = "streamGenerateContent"
	embedAction      = "embedContent"
	batchEmbedAction = "batchEmbedContents"
	predictAction    = "predict"

	googlePublisher    = "google"
	anthropicPublisher = "anthropic"

	// anthropicVersion is the Messages API version Vertex AI requires in the
	// body of every Anthropic publisher request, in place of the header.
	anthropicVersion = "vertex-2023-10-16"
	// defaultVersionSuffix marks the catalog's unpinned Claude ids
	// (claude-sonnet-4-5@default); Vertex AI names those models without it.
	defaultVersionSuffix = "@default"

	optKeyAction = "action"
)

var (
	_ providers.Client           = (*client)(nil)
	_ providers.EmbeddingsClient = (*client)(nil)
)

// modelIDPattern is the shape of a Vertex AI model id (gemini-2.5-flash,
// claude-opus-4-1@20250805). The model becomes a path segment of a request
// sent with the registry's credentials, so a '/', '?', '#' or '%' that would
// move it to another resource, or a ':' that would add a method to it, is
// refused, whatever the allow-list matched.
var modelIDPattern = regexp.MustCompile(`^[A-Za-z0-9._@-]+$`)

var errBodyNotObject = errors.New("request body is not a JSON object")

type client struct {
	pool        *providers.HTTPClientPool
	tokenSource tokenSource
}

func NewVertexClient() providers.Client {
	return &client{
		pool:        providers.NewHTTPClientPool(),
		tokenSource: defaultTokenCache.token,
	}
}

func (c *client) Completions(
	ctx context.Context,
	config *providers.Config,
	reqBody []byte,
) ([]byte, error) {
	req, err := c.completionRequest(ctx, config, reqBody, false)
	if err != nil {
		return nil, err
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("vertex request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if registry.IsHTTPError(resp.StatusCode) {
		return nil, readBackendError(resp)
	}

	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		return nil, fmt.Errorf("reading vertex response: %w", err)
	}
	return buf.Bytes(), nil
}

func (c *client) CompletionsStream(
	ctx context.Context,
	config *providers.Config,
	reqBody []byte,
) (iter.Seq2[[]byte, error], error) {
	req, err := c.completionRequest(ctx, config, reqBody, true)
	if err != nil {
		return nil, err
	}

	resp, err := c.pool.GetStream(providers.ProviderVertex).Do(req)
	if err != nil {
		return nil, fmt.Errorf("vertex request failed: %w", err)
	}
	if registry.IsHTTPError(resp.StatusCode) {
		var preview bytes.Buffer
		_, _ = io.CopyN(&preview, resp.Body, 64*1024)
		providers.DrainBody(resp.Body)
		return nil, registry.NewBackendHTTPError(resp.StatusCode, preview.Bytes(), resp.Header)
	}

	return providers.StreamResponse(ctx, resp.Body), nil
}

func (c *client) Embeddings(
	ctx context.Context,
	config *providers.Config,
	reqBody []byte,
) ([]byte, error) {
	url, err := c.buildEmbeddingsURL(config, reqBody)
	if err != nil {
		return nil, err
	}
	// PredictRequest has no model field and Vertex rejects unknown fields;
	// the model the gateway stamps for routing travels in the URL instead.
	if embeddingsAction(reqBody) == predictAction {
		reqBody = adapter.StripModel(reqBody)
	}

	token, err := c.bearerToken(ctx, config)
	if err != nil {
		return nil, err
	}

	req, err := c.newHTTPRequest(ctx, url, token, reqBody)
	if err != nil {
		return nil, err
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("vertex embeddings request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if registry.IsHTTPError(resp.StatusCode) {
		return nil, readBackendError(resp)
	}

	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		return nil, fmt.Errorf("reading vertex embeddings response: %w", err)
	}
	return buf.Bytes(), nil
}

func (c *client) buildEmbeddingsURL(config *providers.Config, reqBody []byte) (string, error) {
	opts, err := providers.DecodeVertexOptions(config.Options)
	if err != nil {
		return "", err
	}

	model, err := resolveModel(reqBody, config)
	if err != nil {
		return "", err
	}

	action := embeddingsAction(reqBody)
	if opts.BaseURL != "" {
		return strings.TrimRight(opts.BaseURL, "/") + "/" + model + ":" + action, nil
	}
	return buildVertexURL(opts, model, action), nil
}

func embeddingsAction(reqBody []byte) string {
	var probe struct {
		Requests  json.RawMessage `json:"requests"`
		Instances json.RawMessage `json:"instances"`
	}
	if json.Unmarshal(reqBody, &probe) != nil {
		return embedAction
	}
	if len(probe.Instances) > 0 {
		return predictAction
	}
	if len(probe.Requests) > 0 {
		return batchEmbedAction
	}
	return embedAction
}

func (c *client) bearerToken(ctx context.Context, config *providers.Config) (string, error) {
	if config.Credentials.GCP != nil {
		source := c.tokenSource
		if source == nil {
			source = defaultTokenCache.token
		}
		token, err := source(ctx, config.Credentials.GCP)
		if err != nil {
			if config.Credentials.GCP.FromCaller && gcpauth.KeyRejected(err) {
				return "", fmt.Errorf("%w: %w", registry.ErrCallerCredentialRejected, err)
			}
			return "", fmt.Errorf("%w: failed to get Vertex AI bearer token: %w", registry.ErrCredentialAcquisition, err)
		}
		return token, nil
	}

	if config.Credentials.ApiKey == "" {
		return "", fmt.Errorf(
			"%w: vertex requires either gcp service account credentials or a bearer token (api_key)",
			registry.ErrCredentialAcquisition,
		)
	}
	return config.Credentials.ApiKey, nil
}

type completionTarget struct {
	url       string
	body      []byte
	anthropic bool
}

func (c *client) completionRequest(
	ctx context.Context,
	config *providers.Config,
	reqBody []byte,
	stream bool,
) (*http.Request, error) {
	target, err := resolveCompletionTarget(config, reqBody, stream)
	if err != nil {
		return nil, err
	}

	token, err := c.bearerToken(ctx, config)
	if err != nil {
		return nil, err
	}

	req, err := c.newHTTPRequest(ctx, target.url, token, target.body)
	if err != nil {
		return nil, err
	}
	if target.anthropic && config.AnthropicBeta != "" {
		req.Header.Set("anthropic-beta", config.AnthropicBeta)
	}
	return req, nil
}

// resolveCompletionTarget picks the publisher a chat request goes to. Claude
// models live on the Anthropic publisher, which takes an Anthropic Messages body
// on rawPredict and streamRawPredict; every other model is a Google one.
func resolveCompletionTarget(config *providers.Config, reqBody []byte, stream bool) (completionTarget, error) {
	opts, err := providers.DecodeVertexOptions(config.Options)
	if err != nil {
		return completionTarget{}, err
	}

	model, err := resolveModel(reqBody, config)
	if err != nil {
		return completionTarget{}, err
	}

	if !adapter.IsVertexAnthropicModel(model) {
		action := resolveAction(config.Options, stream)
		return completionTarget{url: buildVertexURL(opts, model, action), body: reqBody}, nil
	}

	body, err := anthropicRequestBody(reqBody, stream)
	if err != nil {
		return completionTarget{}, err
	}
	action := adapter.VertexAnthropicActionRawPredict
	if stream {
		action = adapter.VertexAnthropicActionStreamRawPredict
	}
	upstreamModel := strings.TrimSuffix(model, defaultVersionSuffix)
	return completionTarget{
		url:       buildPublisherURL(opts, anthropicPublisher, upstreamModel, action),
		body:      body,
		anthropic: true,
	}, nil
}

// anthropicRequestBody turns an Anthropic Messages body into the one Vertex AI
// accepts: the model travels in the URL, the API version in the body, and the
// stream flag must match the action the request is sent to.
func anthropicRequestBody(reqBody []byte, stream bool) ([]byte, error) {
	version := json.RawMessage(`"` + anthropicVersion + `"`)
	var set map[string]json.RawMessage
	remove := []string{"model"}
	if stream {
		set = map[string]json.RawMessage{"stream": json.RawMessage(`true`)}
	} else {
		remove = append(remove, "stream")
	}
	out, err := adapter.PatchExactTopLevelFields(reqBody, set, map[string]json.RawMessage{"anthropic_version": version}, remove)
	if err == nil {
		return out, nil
	}
	return reencodeAnthropicRequestBody(reqBody, stream)
}

func reencodeAnthropicRequestBody(reqBody []byte, stream bool) ([]byte, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(reqBody, &raw); err != nil || raw == nil {
		if err == nil {
			err = errBodyNotObject
		}
		return nil, &adapter.RequestDecodeError{Format: adapter.FormatAnthropic, Cause: err}
	}
	delete(raw, "model")
	if _, ok := raw["anthropic_version"]; !ok {
		raw["anthropic_version"] = json.RawMessage(`"` + anthropicVersion + `"`)
	}
	if stream {
		raw["stream"] = json.RawMessage(`true`)
	} else {
		delete(raw, "stream")
	}
	out, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("encoding vertex anthropic request: %w", err)
	}
	return out, nil
}

func (c *client) newHTTPRequest(ctx context.Context, url, token string, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("creating vertex request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	return req, nil
}

func (c *client) httpClient() *http.Client {
	return c.pool.Get(providers.ProviderVertex, providers.DefaultHTTPTimeout)
}

func resolveModel(reqBody []byte, config *providers.Config) (string, error) {
	model := config.Model
	if model == "" {
		model = config.DefaultModel
	}
	if model == "" {
		model, _ = adapter.ExtractModel(reqBody)
	}
	if model == "" {
		return "", fmt.Errorf("model is required for Vertex AI requests")
	}
	if err := modelmatch.RequireConcrete("model", model); err != nil {
		return "", err
	}
	if !modelIDPattern.MatchString(model) {
		return "", fmt.Errorf("model %q is not a valid Vertex AI model id", model)
	}

	if len(config.AllowedModels) > 0 && !isModelAllowed(model, config.AllowedModels) {
		return "", fmt.Errorf("model %q is not in the allowed models list", model)
	}

	return model, nil
}

func resolveAction(options map[string]any, stream bool) string {
	action := defaultAction
	if a, ok := options[optKeyAction]; ok {
		if s, ok := a.(string); ok && s != "" {
			action = s
		}
	}
	if stream && action == defaultAction {
		action = streamAction
	}
	return action
}

func isModelAllowed(model string, allowed []string) bool {
	_, ok := modelmatch.MatchAny(model, allowed)
	return ok
}

func vertexHost(location string) string {
	return provider.VertexHost(location)
}

func buildVertexURL(opts providers.VertexOptions, model, action string) string {
	return buildPublisherURL(opts, googlePublisher, model, action)
}

func buildPublisherURL(opts providers.VertexOptions, publisher, model, action string) string {
	var sb strings.Builder
	sb.WriteString("https://")
	sb.WriteString(vertexHost(opts.Location))
	sb.WriteByte('/')
	sb.WriteString(opts.Version)
	sb.WriteString("/projects/")
	sb.WriteString(opts.Project)
	sb.WriteString("/locations/")
	sb.WriteString(opts.Location)
	sb.WriteString("/publishers/")
	sb.WriteString(publisher)
	sb.WriteString("/models/")
	sb.WriteString(model)
	sb.WriteByte(':')
	sb.WriteString(action)

	if action == streamAction {
		sb.WriteString("?alt=sse")
	}

	return sb.String()
}

func readBackendError(resp *http.Response) *registry.BackendError {
	var preview bytes.Buffer
	_, _ = io.CopyN(&preview, resp.Body, 64*1024)
	providers.DrainBody(resp.Body)
	return registry.NewBackendHTTPError(resp.StatusCode, preview.Bytes(), resp.Header)
}
