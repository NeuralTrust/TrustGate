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
	"errors"
	"fmt"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/modelmatch"
)

const (
	modelKey   = "model"
	modelIDKey = "modelId"
)

var ErrModelNotAllowed = errors.New("model not allowed")

// ErrModelMustBeString means the body is a JSON object and its model field is not a string.
var ErrModelMustBeString = errors.New("model must be a string")

func EnforceModel(body []byte, allowedModels []string, defaultModel string) ([]byte, string, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return body, "", err
	}

	modelKeyName := modelKey
	modelRaw, ok := raw[modelKeyName]
	if !ok || modelRaw == nil {
		modelKeyName = modelIDKey
		modelRaw, ok = raw[modelKeyName]
	}
	if !ok || modelRaw == nil {
		if defaultModel != "" {
			if modelmatch.IsPattern(defaultModel) {
				return body, "", fmt.Errorf("%w: default %q is a pattern, not a model", ErrModelNotAllowed, defaultModel)
			}
			b, err := json.Marshal(defaultModel)
			if err != nil {
				return body, defaultModel, nil
			}
			raw[modelKey] = b
			out, err := json.Marshal(raw)
			if err != nil {
				return body, defaultModel, nil
			}
			return out, defaultModel, nil
		}
		if len(allowedModels) > 0 {
			return body, "", fmt.Errorf("%w: request has no model and binding has no default", ErrModelNotAllowed)
		}
		return body, "", nil
	}

	// Null, numbers, and objects are not model names. Returning a plain error
	// (not ErrModelNotAllowed) lets callers use the invalid-request path
	// without echoing the JSON decoder.
	if !isJSONString(modelRaw) {
		return body, "", ErrModelMustBeString
	}
	var model string
	if err := json.Unmarshal(modelRaw, &model); err != nil {
		return body, "", err
	}

	if len(allowedModels) > 0 && !isAllowed(model, allowedModels) {
		return body, model, fmt.Errorf("%w: %q", ErrModelNotAllowed, model)
	}

	return body, model, nil
}

func ExtractModelField(body []byte) (model string, hasModelID bool, err error) {
	var probe struct {
		Model   string          `json:"model"`
		ModelID json.RawMessage `json:"modelId"`
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		return "", false, err
	}
	return probe.Model, probe.ModelID != nil, nil
}

func ExtractModel(body []byte) (string, error) {
	var probe struct {
		Model   string `json:"model"`
		ModelID string `json:"modelId"`
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		return "", err
	}
	if probe.Model != "" {
		return probe.Model, nil
	}
	if probe.ModelID != "" {
		return probe.ModelID, nil
	}
	return probe.Model, nil
}

func CheckAllowedModel(model string, allowedModels []string) error {
	if modelmatch.IsPattern(model) {
		return fmt.Errorf("%w: %q is a pattern, not a model", ErrModelNotAllowed, model)
	}
	if len(allowedModels) == 0 {
		return nil
	}
	if model == "" {
		return fmt.Errorf("%w: request has no model and binding has no default", ErrModelNotAllowed)
	}
	if !isAllowed(model, allowedModels) {
		return fmt.Errorf("%w: %q", ErrModelNotAllowed, model)
	}
	return nil
}

func isAllowed(model string, allowed []string) bool {
	_, ok := modelmatch.MatchAny(model, allowed)
	return ok
}

func OverrideModel(body []byte, model string) []byte {
	if model == "" {
		return body
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil || raw == nil {
		return body
	}
	encoded, err := json.Marshal(model)
	if err != nil {
		return body
	}
	key := modelKey
	if _, ok := raw[modelKey]; !ok {
		if _, ok := raw[modelIDKey]; ok {
			key = modelIDKey
		}
	}
	raw[key] = encoded
	out, err := json.Marshal(raw)
	if err != nil {
		return body
	}
	return out
}

// CarryModel copies the model named in src onto dst when dst names none.
// Encoders for wire formats that carry the model out of band (Bedrock
// Converse, Titan and Vertex embeddings) drop it, and without it EnforceModel
// treats the request as model-less and applies the binding default.
func CarryModel(src, dst []byte) []byte {
	if model, err := ExtractModel(dst); err == nil && model != "" {
		return dst
	}
	model, err := ExtractModel(src)
	if err != nil || model == "" {
		return dst
	}
	return OverrideModel(dst, model)
}

// StripBlankModel removes a model field whose value is an empty or blank
// string. Such a field names no model, so the body then reads as one that
// omits it, and the route's default model can take its place. A body with any
// other model value, or that is not a JSON object, is returned unchanged.
func StripBlankModel(body []byte) []byte {
	var probe struct {
		Model *string `json:"model"`
	}
	if json.Unmarshal(body, &probe) != nil || probe.Model == nil || strings.TrimSpace(*probe.Model) != "" {
		return body
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return body
	}
	var model string
	if value, ok := raw[modelKey]; !ok || !isJSONString(value) || json.Unmarshal(value, &model) != nil ||
		strings.TrimSpace(model) != "" {
		return body
	}
	delete(raw, modelKey)
	out, err := json.Marshal(raw)
	if err != nil {
		return body
	}
	return out
}

func StripModel(body []byte) []byte {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return body
	}
	if _, hasModel := raw[modelKey]; !hasModel {
		if _, hasModelID := raw[modelIDKey]; !hasModelID {
			return body
		}
	}
	delete(raw, modelKey)
	delete(raw, modelIDKey)
	out, err := json.Marshal(raw)
	if err != nil {
		return body
	}
	return out
}
