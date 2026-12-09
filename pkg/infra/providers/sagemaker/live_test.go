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

//go:build sagemaker_live

package sagemaker

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const liveRequest = `{"messages":[{"role":"user","content":"Reply with the single word: pong"}],"max_tokens":16,"temperature":0}`

// liveConfig configures the live tests, which run against a real SageMaker
// endpoint serving an OpenAI-compatible chat container. Everything comes from
// the environment:
//
//	SAGEMAKER_LIVE_ENDPOINT            endpoint name (required)
//	SAGEMAKER_LIVE_INFERENCE_COMPONENT inference component, if the endpoint uses them
//	SAGEMAKER_LIVE_SERVED_MODEL        model name the container expects, if any
//	AWS_REGION                         endpoint region (required)
//	SAGEMAKER_LIVE_ROLE_ARN            role to assume, if any
//
// Credentials come from the SDK's default chain (AWS_* variables, then the
// default profile), so nothing secret is passed on the command line. Run them
// with the sagemaker_live build tag and -run TestLive on this package.
func liveConfig(t *testing.T) *providers.Config {
	t.Helper()
	endpoint := os.Getenv("SAGEMAKER_LIVE_ENDPOINT")
	if endpoint == "" {
		t.Skip("SAGEMAKER_LIVE_ENDPOINT not set")
	}
	options := map[string]any{"endpoint_name": endpoint}
	if ic := os.Getenv("SAGEMAKER_LIVE_INFERENCE_COMPONENT"); ic != "" {
		options["inference_component"] = ic
	}
	if served := os.Getenv("SAGEMAKER_LIVE_SERVED_MODEL"); served != "" {
		options["served_model_name"] = served
	}
	role := os.Getenv("SAGEMAKER_LIVE_ROLE_ARN")
	return &providers.Config{
		Options: options,
		Credentials: providers.Credentials{AwsBedrock: &providers.AwsBedrock{
			Region:       os.Getenv("AWS_REGION"),
			AccessKey:    os.Getenv("AWS_ACCESS_KEY_ID"),
			SecretKey:    os.Getenv("AWS_SECRET_ACCESS_KEY"),
			SessionToken: os.Getenv("AWS_SESSION_TOKEN"),
			UseRole:      role != "",
			RoleARN:      role,
		}},
	}
}

func liveContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestLive_ConnectionTest(t *testing.T) {
	cfg := liveConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), providers.ProbeHTTPTimeout)
	defer cancel()

	res := NewSageMakerClient().(providers.ConnectionTester).TestConnection(ctx, cfg)

	assert.True(t, res.OK, "stage=%s message=%s", res.Stage, res.Message)
	t.Logf("stage=%s message=%q", res.Stage, res.Message)
}

func TestLive_Completion(t *testing.T) {
	cfg := liveConfig(t)

	out, err := NewSageMakerClient().Completions(liveContext(t), cfg, []byte(liveRequest))
	require.NoError(t, err)

	var resp struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			TotalTokens int `json:"total_tokens"`
		} `json:"usage"`
	}
	require.NoError(t, json.Unmarshal(out, &resp), "answer: %s", out)
	require.NotEmpty(t, resp.Choices)
	assert.NotEmpty(t, strings.TrimSpace(resp.Choices[0].Message.Content))
	assert.Positive(t, resp.Usage.TotalTokens)
}

func TestLive_StreamedCompletion(t *testing.T) {
	cfg := liveConfig(t)
	body := strings.Replace(liveRequest, `"temperature":0`, `"temperature":0,"stream":true,"stream_options":{"include_usage":true}`, 1)

	seq, err := NewSageMakerClient().CompletionsStream(liveContext(t), cfg, []byte(body))
	require.NoError(t, err)

	var dataLines int
	var last string
	for line, err := range seq {
		require.NoError(t, err)
		if s := string(line); strings.HasPrefix(s, "data: ") {
			dataLines++
			last = s
		}
	}
	assert.Greater(t, dataLines, 1, "a streamed answer has chunks before the end")
	assert.Equal(t, "data: [DONE]", last)
}
