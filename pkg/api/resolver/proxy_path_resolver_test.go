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

package resolver

import (
	"errors"
	"net/http"
	"slices"
	"testing"
	"unsafe"

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

func TestResolveProxyPath(t *testing.T) {
	t.Parallel()
	cases := []struct {
		path           string
		wantSlug       string
		wantFormat     adapter.Format
		wantCapability ProxyCapability
	}{
		{"/X84Yhsy8/v1/chat/completions", "X84Yhsy8", adapter.FormatOpenAI, CapabilityChat},
		{"/X84Yhsy8/v1/chat/completions/", "X84Yhsy8", adapter.FormatOpenAI, CapabilityChat},
		{"/X84Yhsy8/v1/messages", "X84Yhsy8", adapter.FormatAnthropic, CapabilityChat},
		{"/X84Yhsy8/v1/responses", "X84Yhsy8", adapter.FormatOpenAIResponses, CapabilityChat},
		{"/X84Yhsy8/v2/chat", "X84Yhsy8", adapter.FormatCohere, CapabilityChat},
		{"/X84Yhsy8/v1/embeddings", "X84Yhsy8", adapter.FormatOpenAIEmbeddings, CapabilityEmbeddings},
		{"/X84Yhsy8/v1/rerank", "X84Yhsy8", adapter.FormatCohereRerank, CapabilityRerank},
		{"/X84Yhsy8/v1/files", "X84Yhsy8", adapter.FormatOpenAIFiles, CapabilityFiles},
		{"/X84Yhsy8/v1/files/file-1", "X84Yhsy8", adapter.FormatOpenAIFiles, CapabilityFiles},
		{"/X84Yhsy8/v1/files/file-1/content", "X84Yhsy8", adapter.FormatOpenAIFiles, CapabilityFiles},
		{"/X84Yhsy8/v1/audio/speech", "X84Yhsy8", adapter.FormatOpenAIAudio, CapabilityAudioSpeech},
		{"/X84Yhsy8/v1/audio/transcriptions", "X84Yhsy8", adapter.FormatOpenAIAudio, CapabilityAudioTranscription},
		{"/X84Yhsy8/v1/models", "X84Yhsy8", adapter.FormatOpenAI, CapabilityModels},
		{"/X84Yhsy8/v1/images/generations", "X84Yhsy8", adapter.FormatOpenAIImages, CapabilityImages},
		{"/X84Yhsy8/v1/images/generations/", "X84Yhsy8", adapter.FormatOpenAIImages, CapabilityImages},
		{"/X84Yhsy8/v1/images/edits", "X84Yhsy8", adapter.FormatOpenAIImages, CapabilityImages},
		{"/X84Yhsy8/v1/images/variations", "X84Yhsy8", adapter.FormatOpenAIImages, CapabilityImages},
		{"/X84Yhsy8/v1/models/", "X84Yhsy8", adapter.FormatOpenAI, CapabilityModels},
		{"/X84Yhsy8/v1/models/gpt-4o-mini", "X84Yhsy8", adapter.FormatOpenAI, CapabilityModels},
		{"/X84Yhsy8/v1/models/amazon.titan-embed-text-v2:0", "X84Yhsy8", adapter.FormatOpenAI, CapabilityModels},
		{"/X84Yhsy8/v1beta/models/gemini-pro:generateContent", "X84Yhsy8", adapter.FormatGemini, CapabilityChat},
		{"/X84Yhsy8/v1beta/models/gemini-pro:streamGenerateContent", "X84Yhsy8", adapter.FormatGemini, CapabilityChat},
		{"/X84Yhsy8/v1/projects/p/locations/europe-west1/publishers/google/models/gemini-2.5-flash:generateContent", "X84Yhsy8", adapter.FormatGemini, CapabilityChat},
		{"/X84Yhsy8/v1/projects/p/locations/global/publishers/google/models/gemini-2.5-flash:streamGenerateContent", "X84Yhsy8", adapter.FormatGemini, CapabilityChat},
		{"/X84Yhsy8/v1beta1/projects/p/locations/us-central1/publishers/google/models/gemini-2.5-pro:generateContent", "X84Yhsy8", adapter.FormatGemini, CapabilityChat},
		{"/X84Yhsy8/v1/publishers/google/models/gemini-2.5-flash:generateContent", "X84Yhsy8", adapter.FormatGemini, CapabilityChat},
		{"/X84Yhsy8/v1beta1/publishers/google/models/gemini-3.5-flash:generateContent", "X84Yhsy8", adapter.FormatGemini, CapabilityChat},
		{"/X84Yhsy8/v1beta1/publishers/google/models/gemini-3.5-flash:streamGenerateContent", "X84Yhsy8", adapter.FormatGemini, CapabilityChat},
		{"/X84Yhsy8/v1beta1/projects/p/locations/global/publishers/google/models/gemini-embedding-001:predict", "X84Yhsy8", adapter.FormatVertexPredictEmbed, CapabilityEmbeddings},
		{"/X84Yhsy8/v1/projects/p/locations/us-central1/publishers/google/models/text-embedding-005:predict", "X84Yhsy8", adapter.FormatVertexPredictEmbed, CapabilityEmbeddings},
		{"/X84Yhsy8/v1/projects/p/locations/us-central1/publishers/google/models/text-multilingual-embedding-002:predict", "X84Yhsy8", adapter.FormatVertexPredictEmbed, CapabilityEmbeddings},
		{"/X84Yhsy8/v1/publishers/google/models/gemini-embedding-001:predict", "X84Yhsy8", adapter.FormatVertexPredictEmbed, CapabilityEmbeddings},
		{"/X84Yhsy8/v1beta1/publishers/google/models/text-embedding-005:predict", "X84Yhsy8", adapter.FormatVertexPredictEmbed, CapabilityEmbeddings},
		{"/X84Yhsy8/v1beta/models/gemini-embedding-001:embedContent", "X84Yhsy8", adapter.FormatGeminiEmbed, CapabilityEmbeddings},
		{"/X84Yhsy8/v1beta/models/@my-vertex/gemini-2.5-flash:generateContent", "X84Yhsy8", adapter.FormatGemini, CapabilityChat},
		{"/X84Yhsy8/v1beta/models/@my-vertex/gemini-embedding-001:embedContent", "X84Yhsy8", adapter.FormatGeminiEmbed, CapabilityEmbeddings},
		{"/X84Yhsy8/v1beta/models/google/gemini-2.5-flash:generateContent", "X84Yhsy8", adapter.FormatGemini, CapabilityChat},
		{"/X84Yhsy8/v1beta/models/gemini-embedding-001:batchEmbedContents", "X84Yhsy8", adapter.FormatGeminiBatchEmbed, CapabilityEmbeddings},
		{"/X84Yhsy8/v1/projects/x/locations/y/publishers/google/models/gemini-embedding-001:embedContent", "X84Yhsy8", adapter.FormatGeminiEmbed, CapabilityEmbeddings},
		{"/X84Yhsy8/v1beta1/projects/p/locations/global/publishers/google/models/text-embedding-005:batchEmbedContents", "X84Yhsy8", adapter.FormatGeminiBatchEmbed, CapabilityEmbeddings},
		{"/X84Yhsy8/v1/publishers/google/models/gemini-embedding-001:embedContent", "X84Yhsy8", adapter.FormatGeminiEmbed, CapabilityEmbeddings},
		{"/X84Yhsy8/v1beta1/publishers/google/models/gemini-embedding-001:batchEmbedContents", "X84Yhsy8", adapter.FormatGeminiBatchEmbed, CapabilityEmbeddings},
	}
	for _, tc := range cases {
		route, err := ResolveProxyPath(tc.path)
		if err != nil {
			t.Fatalf("ResolveProxyPath(%q) error: %v", tc.path, err)
		}
		if route.ConsumerSlug != tc.wantSlug {
			t.Fatalf("ResolveProxyPath(%q).ConsumerSlug = %q, want %q", tc.path, route.ConsumerSlug, tc.wantSlug)
		}
		if route.SourceFormat != tc.wantFormat {
			t.Fatalf("ResolveProxyPath(%q).SourceFormat = %q, want %q", tc.path, route.SourceFormat, tc.wantFormat)
		}
		if route.Capability != tc.wantCapability {
			t.Fatalf("ResolveProxyPath(%q).Capability = %q, want %q", tc.path, route.Capability, tc.wantCapability)
		}
	}
}

func TestResolveProxyPath_UnknownRoutes(t *testing.T) {
	t.Parallel()
	for _, path := range []string{
		"/",
		"/X84Yhsy8",
		"/X84Yhsy8/",
		"/X84Yhsy8/v2/chat/completions",
		"/X84Yhsy8/v1beta/models/",
		"/X84Yhsy8/v1beta/models/:generateContent",
		"/X84Yhsy8/v1beta/models/:embedContent",
		"/X84Yhsy8/v1beta/models/gemini-pro",
		"/X84Yhsy8/v1beta/models/gemini-pro:countTokens",
		"/X84Yhsy8/v1beta/models/gemini-pro:predict",
		"/X84Yhsy8/v1beta/models/gemini-pro:rawPredict",
		"/X84Yhsy8/v1beta/models/gemini-pro:streamRawPredict",
		"/X84Yhsy8/v1beta/models/gemini-pro:batchGenerateContent",
		"/X84Yhsy8/v1beta/models/gemini-pro:generateContent/extra",
		"/X84Yhsy8/v1beta/models/gemini-embedding-001:embedContent/extra",
		"/X84Yhsy8/v1/files/file-1/other",
		"/X84Yhsy8/v1/audio/translations",
		"/X84Yhsy8/v1/audio/speech/extra",
		"/X84Yhsy8/v1/audio",
		"/X84Yhsy8/v1/models/gpt-4/extra",
		"/X84Yhsy8/v1/images",
		"/X84Yhsy8/v1/images/generations/extra",
		"/X84Yhsy8/v1/images/edits/extra",
		"/X84Yhsy8/v1/images/variations/extra",
		"/v1/chat/completions",
		"/X84Yhsy8/v1/projects/p/locations/global/publishers/google/models/gemini-2.5-flash:predict",
		"/X84Yhsy8/v1/publishers/google/models/gemini-2.5-flash:predict",
		"/X84Yhsy8/v1/projects/p/locations/global/publishers/google/models/text-embedding-:predict",
		"/X84Yhsy8/v1/projects/p/locations/global/publishers/google/models/gemini-embedding-001:countTokens",
		"/X84Yhsy8/v1/projects/p/locations/global/publishers/google/models/gemini-embedding-001",
		"/X84Yhsy8/v2/projects/p/locations/global/publishers/google/models/gemini-embedding-001:predict",
	} {
		if _, err := ResolveProxyPath(path); !errors.Is(err, ErrUnknownProxyPath) {
			t.Fatalf("ResolveProxyPath(%q) err = %v, want ErrUnknownProxyPath", path, err)
		}
	}
}

func TestModelsIDFromRest(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"/v1/models":           "",
		"/v1/models/gpt-4o":    "gpt-4o",
		"/v1/models/foo/bar":   "",
		"/v1/chat/completions": "",
	}
	for rest, want := range cases {
		if got := ModelsIDFromRest(rest); got != want {
			t.Fatalf("ModelsIDFromRest(%q) = %q, want %q", rest, got, want)
		}
	}
}

func TestGeminiModelFromPath(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"/v1beta/models/gemini-pro:generateContent":                                                             "gemini-pro",
		"/v1beta/models/gemini-1.5-flash:streamGenerateContent":                                                 "gemini-1.5-flash",
		"/v1beta/models/gemini-pro":                                                                             "gemini-pro",
		"/slug/v1beta/models/gemini-pro:generateContent":                                                        "gemini-pro",
		"/v1beta/models/:generateContent":                                                                       "",
		"/v1/projects/p/locations/r/publishers/google/models/gemini-2.5-flash:generateContent":                  "gemini-2.5-flash",
		"/slug/v1beta1/projects/p/locations/r/publishers/google/models/gemini-2.5-pro:streamGenerateContent":    "gemini-2.5-pro",
		"/slug/v1beta1/publishers/google/models/gemini-3.5-flash:generateContent":                               "gemini-3.5-flash",
		"/v1/chat/completions":                                                                                  "",
		"/v1beta/models/eu.amazon.nova-lite-v1:0:generateContent":                                               "eu.amazon.nova-lite-v1:0",
		"/v1beta/models/mistral.mistral-7b-instruct-v0:2:streamGenerateContent":                                 "mistral.mistral-7b-instruct-v0:2",
		"/v1beta/models/gemini-2.5-pro:batchGenerateContent":                                                    "gemini-2.5-pro:batchGenerateContent",
		"/v1beta/models/eu.amazon.nova-lite-v1:0":                                                               "eu.amazon.nova-lite-v1:0",
		"/v1/projects/p/locations/r/publishers/google/models/us.anthropic.claude-opus-5-5-v1:0:generateContent": "us.anthropic.claude-opus-5-5-v1:0",
	}
	for rest, want := range cases {
		if got := adapter.GeminiModelFromPath(rest); got != want {
			t.Fatalf("GeminiModelFromPath(%q) = %q, want %q", rest, got, want)
		}
	}
}

func TestResolveProxyPathKeepsColonsInGeminiModelIDs(t *testing.T) {
	t.Parallel()
	for _, path := range []string{
		"/slug/v1beta/models/eu.amazon.nova-lite-v1:0:generateContent",
		"/slug/v1beta/models/mistral.mistral-7b-instruct-v0:2:streamGenerateContent",
		"/slug/v1/projects/p/locations/r/publishers/google/models/eu.amazon.nova-lite-v1:0:generateContent",
		"/slug/v1/publishers/google/models/eu.amazon.nova-lite-v1:0:generateContent",
	} {
		route, err := ResolveProxyPath(path)
		if err != nil {
			t.Fatalf("ResolveProxyPath(%q) error = %v", path, err)
		}
		if route.SourceFormat != adapter.FormatGemini || route.Capability != CapabilityChat {
			t.Fatalf("ResolveProxyPath(%q) = %+v, want a Gemini chat route", path, route)
		}
	}
	if _, err := ResolveProxyPath("/slug/v1/projects/p/locations/r/publishers/google/models/eu.amazon.nova-lite-v1:0"); !errors.Is(err, ErrUnknownProxyPath) {
		t.Fatalf("a Vertex path without a method must stay unknown, got %v", err)
	}
}

func TestSplitGeminiModelActionDoesNotDecodePercentEscapes(t *testing.T) {
	t.Parallel()
	cases := map[string][2]string{
		"gemini-pro%3AgenerateContent":               {"gemini-pro%3AgenerateContent", ""},
		"eu.amazon.nova-lite-v1%3A0:generateContent": {"eu.amazon.nova-lite-v1%3A0", "generateContent"},
		"gemini-pro%3F:generateContent":              {"gemini-pro%3F", "generateContent"},
	}
	for segment, want := range cases {
		model, action := adapter.SplitGeminiModelAction(segment)
		if model != want[0] || action != want[1] {
			t.Fatalf("SplitGeminiModelAction(%q) = (%q, %q), want (%q, %q)", segment, model, action, want[0], want[1])
		}
	}
	if _, err := ResolveProxyPath("/slug/v1/projects/p/locations/r/publishers/google/models/gemini-2.5-pro%3AgenerateContent"); !errors.Is(err, ErrUnknownProxyPath) {
		t.Fatalf("a Vertex path whose ':' is percent-encoded must not be split, got %v", err)
	}
}

func TestSplitGeminiModelActionKeepsUnknownMethodsInTheModel(t *testing.T) {
	t.Parallel()
	model, action := adapter.SplitGeminiModelAction("gemini-2.5-pro:batchGenerateContent")
	if model != "gemini-2.5-pro:batchGenerateContent" || action != "" {
		t.Fatalf("SplitGeminiModelAction = (%q, %q), want the whole segment as the model", model, action)
	}
	if _, err := ResolveProxyPath("/slug/v1/projects/p/locations/r/publishers/google/models/gemini-2.5-pro:batchGenerateContent"); !errors.Is(err, ErrUnknownProxyPath) {
		t.Fatalf("a Vertex path with a method TrustGate does not route must stay unknown, got %v", err)
	}
}

func TestResolveProxyPathRoutesVertexAnthropicPaths(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"/slug/v1/projects/p/locations/global/publishers/anthropic/models/claude-sonnet-4-5:rawPredict":                   "claude-sonnet-4-5",
		"/slug/v1/projects/p/locations/us-east5/publishers/anthropic/models/claude-sonnet-4-5:streamRawPredict":           "claude-sonnet-4-5",
		"/slug/v1beta1/projects/p/locations/europe-west1/publishers/anthropic/models/claude-opus-4-1@20250805:rawPredict": "claude-opus-4-1@20250805",
		"/slug/v1/projects/p/locations/global/publishers/anthropic/models/claude-sonnet-4-5:streamRawPredict/":            "claude-sonnet-4-5",
	}
	for path, wantModel := range cases {
		route, err := ResolveProxyPath(path)
		if err != nil {
			t.Fatalf("ResolveProxyPath(%q) error = %v", path, err)
		}
		if route.SourceFormat != adapter.FormatAnthropic || route.Capability != CapabilityChat {
			t.Fatalf("ResolveProxyPath(%q) = %+v, want an Anthropic chat route", path, route)
		}
		model, _, ok := adapter.ParseVertexAnthropicPath(path)
		if !ok || model != wantModel {
			t.Fatalf("ParseVertexAnthropicPath(%q) = (%q, %v), want %q", path, model, ok, wantModel)
		}
	}
}

func TestResolveProxyPathRejectsMalformedVertexPaths(t *testing.T) {
	t.Parallel()
	paths := []string{
		"/slug/v1/projects//locations/r/publishers/google/models/gemini-pro:generateContent",
		"/slug/v1/projects/p/locations//publishers/google/models/gemini-pro:generateContent",
		"/slug/v1/projects/p/locations/r/publishers/google/models/:generateContent",
		"/slug/v1/projects/p/locations/r/publishers/google/models/gemini-pro",
		"/slug/v1/projects/p/locations/r/publishers/google/models/gemini-pro:countTokens",
		"/slug/v1/projects/p/locations/r/publishers/anthropic/models/claude-sonnet-4-5:generateContent",
		"/slug/v1/projects/p/locations/r/publishers/anthropic/models/claude-sonnet-4-5:countTokens",
		"/slug/v1/projects/p/locations/r/publishers/anthropic/models/claude-sonnet-4-5",
		"/slug/v1/projects/p/locations/r/publishers/anthropic/models/:rawPredict",
		"/slug/v1/projects/p/locations/r/publishers/anthropic/models/count-tokens:rawPredict",
		"/slug/v1/projects/p/locations/r/publishers/anthropic/models/claude-haiku-4-5:countTokens:rawPredict",
		"/slug/extra/v1/projects/p/locations/r/publishers/anthropic/models/claude-sonnet-4-5:rawPredict",
		"/slug/v1/projects//locations/r/publishers/anthropic/models/claude-sonnet-4-5:rawPredict",
		"/slug/v2/projects/p/locations/r/publishers/anthropic/models/claude-sonnet-4-5:rawPredict",
		"/slug/v1/projects/p/locations/r/publishers/anthropic/models/claude-sonnet-4-5:rawPredict/extra",
		"/slug/v2/projects/p/locations/r/publishers/google/models/gemini-pro:generateContent",
		"/slug/v1/projects/p/regions/r/publishers/google/models/gemini-pro:generateContent",
		"/slug/v1/projects/p/locations/r/extra/publishers/google/models/gemini-pro:generateContent",
		"/slug/v1/publishers/google/models/:generateContent",
		"/slug/v1/publishers/google/models/gemini-pro",
		"/slug/v1/publishers/google/models/gemini-pro:countTokens",
		"/slug/v1/publishers/google/models/gemini-pro:rawPredict",
		"/slug/v1/projects/p/locations/r/publishers/google/models/gemini-pro:streamRawPredict",
		"/slug/v1/publishers/google/models/:embedContent",
		"/slug/v1/publishers/google/models/eu.amazon.nova-lite-v1:0",
		"/slug/v1/publishers/anthropic/models/claude:rawPredict",
		"/slug/v1/publishers/anthropic/models/claude:generateContent",
		"/slug/v2/publishers/google/models/gemini-pro:generateContent",
		"/slug/v1beta/publishers/google/models/gemini-pro:generateContent",
		"/slug/v1/locations/r/publishers/google/models/gemini-pro:generateContent",
		"/slug/v1/publishers/google/gemini-pro:generateContent",
		"/slug/v1/publishers/google/models/gemini-pro:generateContent/extra",
	}
	for _, path := range paths {
		if _, err := ResolveProxyPath(path); !errors.Is(err, ErrUnknownProxyPath) {
			t.Fatalf("ResolveProxyPath(%q) error = %v, want ErrUnknownProxyPath", path, err)
		}
	}
}

func TestProxyRouteAllowedMethods(t *testing.T) {
	cases := []struct {
		path string
		want []string
	}{
		{"/acme/v1/chat/completions", []string{http.MethodPost}},
		{"/acme/v1/embeddings", []string{http.MethodPost}},
		{"/acme/v1/audio/speech", []string{http.MethodPost}},
		{"/acme/v1/models", []string{http.MethodGet}},
		{"/acme/v1/models/gpt-4o", []string{http.MethodGet}},
		{"/acme/v1/files", []string{http.MethodGet, http.MethodPost}},
		{"/acme/v1/files/file-abc", []string{http.MethodGet, http.MethodDelete}},
		{"/acme/v1/files/file-abc/content", []string{http.MethodGet}},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			route, err := ResolveProxyPath(tc.path)
			if err != nil {
				t.Fatalf("ResolveProxyPath: %v", err)
			}
			if got := route.AllowedMethods(); !slices.Equal(got, tc.want) {
				t.Fatalf("AllowedMethods = %v, want %v", got, tc.want)
			}
			for _, method := range tc.want {
				if !route.AllowsMethod(method) {
					t.Fatalf("AllowsMethod(%s) = false", method)
				}
			}
			if route.AllowsMethod(http.MethodPut) {
				t.Fatal("AllowsMethod(PUT) = true")
			}
		})
	}
}

func TestProxyCapabilities_OnlyChatIsAChatRequest(t *testing.T) {
	t.Parallel()
	if string(CapabilityChat) != providers.CapabilityChat {
		t.Fatalf("CapabilityChat = %q, providers.CapabilityChat = %q", CapabilityChat, providers.CapabilityChat)
	}
	cases := []struct {
		capability ProxyCapability
		want       bool
	}{
		{capability: CapabilityChat, want: true},
		{capability: CapabilityBedrockNative, want: true},
		{capability: CapabilityEmbeddings},
		{capability: CapabilityRerank},
		{capability: CapabilityFiles},
		{capability: CapabilityModels},
		{capability: CapabilityImages},
		{capability: CapabilityAudioSpeech},
		{capability: CapabilityAudioTranscription},
	}
	formats := []adapter.Format{adapter.FormatOpenAI, adapter.FormatOpenAIEmbeddings, adapter.FormatCohereRerank}
	for _, tc := range cases {
		for _, f := range formats {
			if got := adapter.IsChatRequest(string(tc.capability), f); got != tc.want {
				t.Errorf("IsChatRequest(%q, %s) = %v, want %v", tc.capability, f, got, tc.want)
			}
		}
	}
}

func TestResolveProxyPath_NativeBedrock(t *testing.T) {
	t.Parallel()
	const arn = "arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Ainference-profile%2Fus.anthropic.claude-3-5-sonnet-20241022-v2%3A0"
	cases := []struct {
		path    string
		wantOp  adapter.BedrockNativeOp
		wantRaw string
		wantID  string
	}{
		{"/acme/model/amazon.nova-lite-v1:0/converse", adapter.BedrockOpConverse,
			"amazon.nova-lite-v1:0", "amazon.nova-lite-v1:0"},
		{"/acme/model/amazon.nova-lite-v1:0/converse-stream/", adapter.BedrockOpConverseStream,
			"amazon.nova-lite-v1:0", "amazon.nova-lite-v1:0"},
		{"/acme/model/amazon.titan-text-express-v1/invoke", adapter.BedrockOpInvoke,
			"amazon.titan-text-express-v1", "amazon.titan-text-express-v1"},
		{"/acme/model/anthropic.claude-v2/invoke-with-response-stream", adapter.BedrockOpInvokeStream,
			"anthropic.claude-v2", "anthropic.claude-v2"},
		{"/acme/model/" + arn + "/converse", adapter.BedrockOpConverse, arn,
			"arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-3-5-sonnet-20241022-v2:0"},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			t.Parallel()
			route, err := ResolveProxyPath(tc.path)
			if err != nil {
				t.Fatalf("ResolveProxyPath: %v", err)
			}
			if route.ConsumerSlug != "acme" || route.SourceFormat != adapter.FormatBedrock ||
				route.Capability != CapabilityBedrockNative {
				t.Fatalf("route = %+v", route)
			}
			if route.Bedrock == nil || route.Bedrock.Op != tc.wantOp ||
				route.Bedrock.RawModelID != tc.wantRaw || route.Bedrock.ModelID != tc.wantID {
				t.Fatalf("Bedrock = %+v", route.Bedrock)
			}
			if !route.AllowsMethod(http.MethodPost) || route.AllowsMethod(http.MethodGet) {
				t.Fatalf("AllowedMethods = %v", route.AllowedMethods())
			}
		})
	}
}

func TestResolveProxyPath_NativeBedrockRejectsBadModelIDs(t *testing.T) {
	t.Parallel()
	for _, path := range []string{
		"/acme/model/%2e%2e/converse",
		"/acme/model/a%2Fb/invoke",
		"/acme/model/a%3Fb/converse",
	} {
		if _, err := ResolveProxyPath(path); !errors.Is(err, ErrInvalidBedrockModelID) {
			t.Fatalf("ResolveProxyPath(%q) error = %v, want ErrInvalidBedrockModelID", path, err)
		}
	}
	for _, path := range []string{"/acme/model/x/count-tokens", "/acme/model/x"} {
		if _, err := ResolveProxyPath(path); !errors.Is(err, ErrUnknownProxyPath) {
			t.Fatalf("ResolveProxyPath(%q) error = %v, want ErrUnknownProxyPath", path, err)
		}
	}
}

// The store slug serves the OpenAI-shaped routes only: a native Bedrock path
// under it is an unknown route, and so is one whose model identifier would be
// refused, which is not a 400 there.
func TestResolveProxyPath_NativeBedrockIsNeverAStorePath(t *testing.T) {
	t.Parallel()
	for _, path := range []string{
		"/store/model/amazon.nova-lite-v1:0/converse",
		"/store/model/amazon.nova-lite-v1:0/invoke-with-response-stream",
		"/store/model/%2e%2e/converse",
		"/store/model/a%2Fb/invoke",
	} {
		_, err := ResolveProxyPath(path)
		if !errors.Is(err, ErrUnknownProxyPath) {
			t.Fatalf("ResolveProxyPath(%q) error = %v, want ErrUnknownProxyPath", path, err)
		}
	}
	route, err := ResolveProxyPath("/store/v1/chat/completions")
	if err != nil || route.Bedrock != nil || route.Capability != CapabilityChat || route.ConsumerSlug != "store" {
		t.Fatalf("store chat route = %+v, %v", route, err)
	}
	// The same paths under an application slug are still native.
	if route, err := ResolveProxyPath("/acme/model/amazon.nova-lite-v1:0/converse"); err != nil || route.Bedrock == nil {
		t.Fatalf("application native route = %+v, %v", route, err)
	}
}

// fiber hands out the request path as a string over a buffer it reuses for the
// next request. The ids of a native route are read after the handler has returned
// (a stream, the budget, the metrics, the ARN lookup), so they must own their bytes.
func TestResolveProxyPath_NativeIDsDoNotAliasThePathBuffer(t *testing.T) {
	t.Parallel()
	buf := []byte("/acme/model/amazon.nova-lite-v1:0/converse")
	path := unsafe.String(&buf[0], len(buf)) //nolint:gosec // a view of the buffer, as fiber's Path() is
	route, err := ResolveProxyPath(path)
	if err != nil {
		t.Fatalf("ResolveProxyPath: %v", err)
	}
	copy(buf, "/zzzz/v1/chat/completionsxpress-v1:0/xxxxxxx") // the next request reuses the buffer
	if route.Bedrock == nil || route.Bedrock.ModelID != "amazon.nova-lite-v1:0" || route.Bedrock.RawModelID != "amazon.nova-lite-v1:0" {
		t.Fatalf("ids = %+v, corrupted by the buffer reuse", route.Bedrock)
	}
	if route.ConsumerSlug != "acme" || route.Rest != "/model/amazon.nova-lite-v1:0/converse" {
		t.Fatalf("route = %+v, corrupted by the buffer reuse", route)
	}
}
