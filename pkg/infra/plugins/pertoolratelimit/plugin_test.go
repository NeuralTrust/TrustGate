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

package pertoolratelimit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache/clustertest"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func allStages() []policy.Stage {
	return []policy.Stage{policy.StagePreRequest, policy.StagePreResponse}
}

func TestPlugin_Stages(t *testing.T) {
	p := New(nil, nil)
	assert.Equal(t, PluginName, p.Name())
	assert.Equal(t, allStages(), p.MandatoryStages())
	assert.Equal(t, allStages(), p.SupportedStages())
	assert.Equal(t, []policy.Mode{policy.ModeEnforce}, p.SupportedModes())
}

func TestPlugin_New_Defaults(t *testing.T) {
	p := New(nil, nil)
	require.NotNil(t, p.now)
	assert.Nil(t, p.redis)
	assert.Nil(t, p.registry)
}

func TestPlugin_WithClock(t *testing.T) {
	fixed := time.Unix(1000, 0)
	p := New(nil, nil, WithClock(func() time.Time { return fixed }))
	assert.Equal(t, fixed, p.now())
}

func TestPlugin_Execute_NilDeps(t *testing.T) {
	p := New(nil, nil)
	res, err := p.Execute(context.Background(), appplugins.ExecInput{Stage: policy.StagePreRequest})
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, http.StatusOK, res.StatusCode)
}

func TestPlugin_RateLimitTemplate(t *testing.T) {
	msg := fmt.Sprintf(rateLimitTemplate, "send_email", "call_1")
	assert.Contains(t, msg, "send_email")
	assert.Contains(t, msg, "call_1")
}

func TestPlugin_ValidateConfig(t *testing.T) {
	tests := []struct {
		name     string
		settings map[string]any
		wantErr  bool
	}{
		{
			name: "valid reject",
			settings: map[string]any{
				"rules": []any{map[string]any{
					"tool": "execute_code*", "windows": []any{map[string]any{"duration": "1h", "max": 50}},
					"behavior": "reject_response",
				}},
			},
		},
		{
			name: "valid inject",
			settings: map[string]any{
				"rules": []any{map[string]any{
					"tool": "execute_code*", "windows": []any{map[string]any{"duration": "1h", "max": 50}},
					"behavior": "inject_error_result",
				}},
			},
		},
		{
			name: "valid strip",
			settings: map[string]any{
				"rules": []any{map[string]any{
					"tool": "send_email", "windows": []any{map[string]any{"duration": "1m", "max": 5}},
					"behavior": "strip_tool_from_request",
				}},
			},
		},
		{
			name: "valid strip default",
			settings: map[string]any{
				"behavior_default": "strip_tool_from_request",
				"rules": []any{map[string]any{
					"tool": "send_email", "windows": []any{map[string]any{"duration": "1m", "max": 5}},
				}},
			},
		},
		{
			name: "rule without behavior uses default",
			settings: map[string]any{
				"rules": []any{map[string]any{
					"tool": "*", "windows": []any{map[string]any{"duration": "1m", "max": 5}},
				}},
			},
		},
		{
			name:     "empty rules",
			settings: map[string]any{"behavior_default": "reject_response", "rules": []any{}},
			wantErr:  true,
		},
		{
			name:     "missing rules",
			settings: map[string]any{"behavior_default": "reject_response"},
			wantErr:  true,
		},
		{
			name: "empty tool",
			settings: map[string]any{"rules": []any{map[string]any{
				"tool": "", "windows": []any{map[string]any{"duration": "1m", "max": 5}},
			}}},
			wantErr: true,
		},
		{
			name: "bad glob",
			settings: map[string]any{"rules": []any{map[string]any{
				"tool": "[", "windows": []any{map[string]any{"duration": "1m", "max": 5}},
			}}},
			wantErr: true,
		},
		{
			name: "no windows",
			settings: map[string]any{"rules": []any{map[string]any{
				"tool": "send_email", "windows": []any{},
			}}},
			wantErr: true,
		},
		{
			name: "unparseable duration",
			settings: map[string]any{"rules": []any{map[string]any{
				"tool": "send_email", "windows": []any{map[string]any{"duration": "abc", "max": 5}},
			}}},
			wantErr: true,
		},
		{
			name: "zero duration",
			settings: map[string]any{"rules": []any{map[string]any{
				"tool": "send_email", "windows": []any{map[string]any{"duration": "0s", "max": 5}},
			}}},
			wantErr: true,
		},
		{
			name: "fractional duration",
			settings: map[string]any{"rules": []any{map[string]any{
				"tool": "send_email", "windows": []any{map[string]any{"duration": "1500ms", "max": 5}},
			}}},
			wantErr: true,
		},
		{
			name: "max not positive",
			settings: map[string]any{"rules": []any{map[string]any{
				"tool": "send_email", "windows": []any{map[string]any{"duration": "1m", "max": 0}},
			}}},
			wantErr: true,
		},
		{
			name: "bad behavior",
			settings: map[string]any{"rules": []any{map[string]any{
				"tool": "send_email", "windows": []any{map[string]any{"duration": "1m", "max": 5}},
				"behavior": "explode",
			}}},
			wantErr: true,
		},
		{
			name: "scope is no longer a setting and is ignored like any other unknown key",
			settings: map[string]any{"scope": "tenant", "rules": []any{map[string]any{
				"tool": "send_email", "windows": []any{map[string]any{"duration": "1m", "max": 5}},
			}}},
		},
	}

	p := New(nil, nil)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := p.ValidateConfig(tt.settings)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestPlugin_ValidateConfigForProtocol(t *testing.T) {
	rule := func(behavior string) map[string]any {
		r := map[string]any{
			"tool": "send_email", "windows": []any{map[string]any{"duration": "1m", "max": 5}},
		}
		if behavior != "" {
			r["behavior"] = behavior
		}
		return r
	}

	tests := []struct {
		name     string
		protocol appplugins.Protocol
		settings map[string]any
		wantErr  string
	}{
		{
			name:     "rewriting behaviour is fine on the path that can rewrite",
			protocol: appplugins.ProtocolLLM,
			settings: map[string]any{"rules": []any{rule(behaviorStrip)}},
		},
		{
			name:     "refusing is the same on both paths",
			protocol: appplugins.ProtocolMCP,
			settings: map[string]any{"rules": []any{rule(behaviorReject)}},
		},
		{
			name:     "an unset behaviour refuses, so it carries over",
			protocol: appplugins.ProtocolMCP,
			settings: map[string]any{"rules": []any{rule("")}},
		},
		{
			name:     "stripping cannot be honoured on mcp",
			protocol: appplugins.ProtocolMCP,
			settings: map[string]any{"rules": []any{rule(behaviorStrip)}},
			wantErr:  behaviorStrip,
		},
		{
			name:     "injecting cannot be honoured on mcp",
			protocol: appplugins.ProtocolMCP,
			settings: map[string]any{"rules": []any{rule(behaviorInject)}},
			wantErr:  behaviorInject,
		},
		{
			name:     "a rewriting default is caught too",
			protocol: appplugins.ProtocolMCP,
			settings: map[string]any{
				"behavior_default": behaviorInject,
				"rules":            []any{rule("")},
			},
			wantErr: "behavior_default",
		},
		{
			name:     "an invalid rule set is still invalid",
			protocol: appplugins.ProtocolMCP,
			settings: map[string]any{"rules": []any{}},
			wantErr:  "rules must not be empty",
		},
	}

	p := New(nil, nil)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := p.ValidateConfigForProtocol(tt.protocol, tt.settings)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

// The offending tool is named so an operator with a long rule set is told which
// line to change rather than that something, somewhere, is wrong.
func TestPlugin_ValidateConfigForProtocol_NamesTheOffendingRule(t *testing.T) {
	err := New(nil, nil).ValidateConfigForProtocol(appplugins.ProtocolMCP, map[string]any{
		"rules": []any{
			map[string]any{
				"tool": "safe_tool", "windows": []any{map[string]any{"duration": "1m", "max": 5}},
			},
			map[string]any{
				"tool": "send_email", "windows": []any{map[string]any{"duration": "1m", "max": 5}},
				"behavior": behaviorStrip,
			},
		},
	})

	require.ErrorContains(t, err, "send_email")
	assert.NotContains(t, err.Error(), "safe_tool")
}

func TestPlugin_AppearsInCatalog(t *testing.T) {
	reg := appplugins.NewRegistry()
	require.NoError(t, reg.Register(New(nil, nil)))

	catalog := appplugins.NewCatalogService(reg).Catalog()

	var entry appplugins.CatalogEntry
	found := false
	for _, group := range catalog.Groups {
		for _, item := range group.Items {
			if item.Slug == PluginName {
				entry = item
				found = true
			}
		}
	}
	require.Truef(t, found, "slug %q missing from catalog", PluginName)
	assert.Equal(t, allStages(), entry.SupportedStages)
	assert.Equal(t, []policy.Mode{policy.ModeEnforce}, entry.SupportedModes)
	assert.NotEmpty(t, entry.SettingsSchema.Fields)
}

type tcSpec struct {
	id   string
	name string
}

func newPluginRedis(t *testing.T, opts ...Option) (*Plugin, *redis.Client) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return New(rdb, adapter.NewRegistry(), opts...), rdb
}

func openAIRespBody(t *testing.T, calls ...tcSpec) []byte {
	t.Helper()
	toolCalls := make([]map[string]any, 0, len(calls))
	for _, c := range calls {
		toolCalls = append(toolCalls, map[string]any{
			"id": c.id, "type": "function",
			"function": map[string]any{"name": c.name, "arguments": "{}"},
		})
	}
	body := map[string]any{
		"id": "resp_1", "model": "gpt",
		"choices": []any{map[string]any{
			"message":       map[string]any{"role": "assistant", "content": "", "tool_calls": toolCalls},
			"finish_reason": "tool_calls",
		}},
	}
	b, err := json.Marshal(body)
	require.NoError(t, err)
	return b
}

func openAIStreamBody(t *testing.T, calls ...tcSpec) []byte {
	t.Helper()
	var buf bytes.Buffer
	for i, c := range calls {
		chunk := map[string]any{
			"id": "x", "object": "chat.completion.chunk",
			"choices": []any{map[string]any{
				"index": 0,
				"delta": map[string]any{"tool_calls": []any{map[string]any{
					"index": i, "id": c.id, "type": "function",
					"function": map[string]any{"name": c.name, "arguments": ""},
				}}},
			}},
		}
		b, err := json.Marshal(chunk)
		require.NoError(t, err)
		buf.WriteString("data: ")
		buf.Write(b)
		buf.WriteString("\n\n")
	}
	buf.WriteString("data: [DONE]\n")
	return buf.Bytes()
}

func openAIReqBody(t *testing.T, tools ...string) []byte {
	t.Helper()
	specs := make([]map[string]any, 0, len(tools))
	for _, name := range tools {
		specs = append(specs, map[string]any{
			"type":     "function",
			"function": map[string]any{"name": name, "parameters": map[string]any{"type": "object"}},
		})
	}
	body := map[string]any{
		"model":    "gpt",
		"messages": []any{map[string]any{"role": "user", "content": "hi"}},
		"tools":    specs,
	}
	b, err := json.Marshal(body)
	require.NoError(t, err)
	return b
}

func openAIToolResultsRaw(t *testing.T, declared []string, assistant []tcSpec, resultIDs []string) []byte {
	t.Helper()
	messages := []any{map[string]any{"role": "user", "content": "hi"}}
	if len(assistant) > 0 {
		toolCalls := make([]map[string]any, 0, len(assistant))
		for _, c := range assistant {
			toolCalls = append(toolCalls, map[string]any{
				"id": c.id, "type": "function",
				"function": map[string]any{"name": c.name, "arguments": "{}"},
			})
		}
		messages = append(messages, map[string]any{"role": "assistant", "content": "", "tool_calls": toolCalls})
	}
	for _, id := range resultIDs {
		messages = append(messages, map[string]any{"role": "tool", "tool_call_id": id, "content": "ok"})
	}
	body := map[string]any{"model": "gpt", "messages": messages}
	if len(declared) > 0 {
		specs := make([]map[string]any, 0, len(declared))
		for _, name := range declared {
			specs = append(specs, map[string]any{
				"type":     "function",
				"function": map[string]any{"name": name, "parameters": map[string]any{"type": "object"}},
			})
		}
		body["tools"] = specs
	}
	b, err := json.Marshal(body)
	require.NoError(t, err)
	return b
}

func openAIToolResults(t *testing.T, calls ...tcSpec) []byte {
	t.Helper()
	ids := make([]string, 0, len(calls))
	for _, c := range calls {
		ids = append(ids, c.id)
	}
	return openAIToolResultsRaw(t, nil, calls, ids)
}

func openAIMultiTurnBody(t *testing.T, batches ...[]tcSpec) []byte {
	t.Helper()
	messages := []any{map[string]any{"role": "user", "content": "hi"}}
	for _, batch := range batches {
		toolCalls := make([]map[string]any, 0, len(batch))
		for _, c := range batch {
			toolCalls = append(toolCalls, map[string]any{
				"id": c.id, "type": "function",
				"function": map[string]any{"name": c.name, "arguments": "{}"},
			})
		}
		messages = append(messages, map[string]any{"role": "assistant", "content": "", "tool_calls": toolCalls})
		for _, c := range batch {
			messages = append(messages, map[string]any{"role": "tool", "tool_call_id": c.id, "content": "ok"})
		}
	}
	body := map[string]any{"model": "gpt", "messages": messages}
	b, err := json.Marshal(body)
	require.NoError(t, err)
	return b
}

func anthropicToolResults(t *testing.T, calls ...tcSpec) []byte {
	t.Helper()
	blocks := make([]map[string]any, 0, len(calls))
	for _, c := range calls {
		blocks = append(blocks, map[string]any{
			"type": "tool_use", "id": c.id, "name": c.name, "input": map[string]any{},
		})
	}
	results := make([]map[string]any, 0, len(calls))
	for _, c := range calls {
		results = append(results, map[string]any{
			"type": "tool_result", "tool_use_id": c.id, "content": "ok",
		})
	}
	body := map[string]any{
		"model": "claude",
		"messages": []any{
			map[string]any{"role": "user", "content": "hi"},
			map[string]any{"role": "assistant", "content": blocks},
			map[string]any{"role": "user", "content": results},
		},
	}
	b, err := json.Marshal(body)
	require.NoError(t, err)
	return b
}

func anthropicRespBody(t *testing.T, calls ...tcSpec) []byte {
	t.Helper()
	content := make([]map[string]any, 0, len(calls))
	for _, c := range calls {
		content = append(content, map[string]any{
			"type": "tool_use", "id": c.id, "name": c.name, "input": map[string]any{},
		})
	}
	body := map[string]any{
		"id": "msg_1", "type": "message", "role": "assistant", "model": "claude",
		"content": content, "stop_reason": "tool_use",
	}
	b, err := json.Marshal(body)
	require.NoError(t, err)
	return b
}

func openAIReq(body []byte) *infracontext.RequestContext {
	return &infracontext.RequestContext{Provider: "openai", SourceFormat: "openai", Body: body}
}

func anthropicReq(body []byte) *infracontext.RequestContext {
	return &infracontext.RequestContext{Provider: "anthropic", SourceFormat: "anthropic", Body: body}
}

func input(stage policy.Stage, settings map[string]any, req *infracontext.RequestContext, resp *infracontext.ResponseContext) appplugins.ExecInput {
	return appplugins.ExecInput{
		Stage:    stage,
		Config:   policy.PluginConfig{ID: "pt-1", Slug: PluginName, Name: PluginName, Settings: settings},
		Scope:    appplugins.RuntimeScope{ConsumerID: "c-1", GatewayID: "gw-1"},
		Request:  req,
		Response: resp,
	}
}

func ruleSettings(tool, behavior, duration string, max int) map[string]any {
	return map[string]any{
		"rules": []any{map[string]any{
			"tool": tool, "behavior": behavior,
			"windows": []any{map[string]any{"duration": duration, "max": max}},
		}},
	}
}

func consumerKey(tool string, win int) string {
	return counterKey("pt-1", "consumer", "c-1", tool, win)
}

func seed(t *testing.T, rdb *redis.Client, key string, val int) {
	t.Helper()
	require.NoError(t, rdb.Set(context.Background(), key, val, time.Minute).Err())
}

func consumerDedupeKey(toolCallID string) string {
	return dedupeKey("pt-1", "consumer", "c-1", toolCallID)
}

func mcpBody(t *testing.T, name string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"name": name, "arguments": map[string]any{}})
	require.NoError(t, err)
	return b
}

func mcpReq(body []byte) *infracontext.RequestContext {
	return &infracontext.RequestContext{MCP: true, Body: body}
}

func TestPlugin_PreRequest_CountsExecutedResult(t *testing.T) {
	tests := []struct {
		name string
		req  *infracontext.RequestContext
	}{
		{name: "openai", req: openAIReq(openAIToolResults(t, tcSpec{"call_1", "send_email"}))},
		{name: "anthropic", req: anthropicReq(anthropicToolResults(t, tcSpec{"toolu_1", "send_email"}))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, rdb := newPluginRedis(t)
			settings := ruleSettings("send_email", "reject_response", "1m", 5)

			res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, tt.req, nil))
			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, res.StatusCode)

			val, err := rdb.Get(context.Background(), consumerKey("send_email", 0)).Result()
			require.NoError(t, err)
			assert.Equal(t, "1", val)

			ttl, err := rdb.TTL(context.Background(), consumerKey("send_email", 0)).Result()
			require.NoError(t, err)
			assert.Greater(t, ttl, time.Duration(0))
		})
	}
}

func TestPlugin_PreRequest_CountsEachDistinctResult(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 5)
	req := openAIReq(openAIToolResults(t, tcSpec{"call_1", "send_email"}, tcSpec{"call_2", "send_email"}))

	_, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, req, nil))
	require.NoError(t, err)

	val, err := rdb.Get(context.Background(), consumerKey("send_email", 0)).Result()
	require.NoError(t, err)
	assert.Equal(t, "2", val)
}

func TestPlugin_PreRequest_DedupeReplayStaysOne(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 5)
	body := openAIToolResults(t, tcSpec{"call_1", "send_email"})

	for i := 0; i < 3; i++ {
		_, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, openAIReq(body), nil))
		require.NoError(t, err)
	}

	val, err := rdb.Get(context.Background(), consumerKey("send_email", 0)).Result()
	require.NoError(t, err)
	assert.Equal(t, "1", val)
}

func TestPlugin_PreRequest_DedupeKeyTTLIsLargestWindow(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := map[string]any{
		"rules": []any{map[string]any{
			"tool":     "send_email",
			"behavior": "reject_response",
			"windows": []any{
				map[string]any{"duration": "1m", "max": 5},
				map[string]any{"duration": "1h", "max": 50},
			},
		}},
	}
	req := openAIReq(openAIToolResults(t, tcSpec{"call_1", "send_email"}))

	_, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, req, nil))
	require.NoError(t, err)

	ttl, err := rdb.TTL(context.Background(), consumerDedupeKey("call_1")).Result()
	require.NoError(t, err)
	assert.Equal(t, time.Hour, ttl)
}

func TestPlugin_PreRequest_TwoWindows(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := map[string]any{
		"rules": []any{map[string]any{
			"tool":     "send_email",
			"behavior": "reject_response",
			"windows": []any{
				map[string]any{"duration": "1m", "max": 5},
				map[string]any{"duration": "1h", "max": 50},
			},
		}},
	}
	req := openAIReq(openAIToolResults(t, tcSpec{"call_1", "send_email"}))

	_, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, req, nil))
	require.NoError(t, err)

	w0, err := rdb.Get(context.Background(), consumerKey("send_email", 0)).Result()
	require.NoError(t, err)
	assert.Equal(t, "1", w0)
	w1, err := rdb.Get(context.Background(), consumerKey("send_email", 1)).Result()
	require.NoError(t, err)
	assert.Equal(t, "1", w1)
}

func TestPlugin_PreRequest_UnmatchedToolNoCount(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 5)
	req := openAIReq(openAIToolResults(t, tcSpec{"call_1", "lookup"}))

	_, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, req, nil))
	require.NoError(t, err)

	_, err = rdb.Get(context.Background(), consumerKey("lookup", 0)).Result()
	assert.ErrorIs(t, err, redis.Nil)
}

func TestPlugin_PreRequest_ResultsWithoutDeclaredToolsStillCount(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 5)
	body := openAIToolResultsRaw(t, nil, []tcSpec{{"call_1", "send_email"}}, []string{"call_1"})

	_, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, openAIReq(body), nil))
	require.NoError(t, err)

	val, err := rdb.Get(context.Background(), consumerKey("send_email", 0)).Result()
	require.NoError(t, err)
	assert.Equal(t, "1", val)
}

func TestPlugin_PreRequest_UnresolvedNoCount(t *testing.T) {
	tests := []struct {
		name      string
		assistant []tcSpec
		resultIDs []string
	}{
		{name: "unresolved id", assistant: nil, resultIDs: []string{"call_1"}},
		{name: "missing tool_call_id", assistant: []tcSpec{{"call_1", "send_email"}}, resultIDs: []string{""}},
		{name: "empty tool name", assistant: []tcSpec{{"call_1", ""}}, resultIDs: []string{"call_1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, rdb := newPluginRedis(t)
			settings := ruleSettings("*", "reject_response", "1m", 5)
			body := openAIToolResultsRaw(t, nil, tt.assistant, tt.resultIDs)

			_, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, openAIReq(body), nil))
			require.NoError(t, err)

			_, err = rdb.Get(context.Background(), consumerKey("send_email", 0)).Result()
			assert.ErrorIs(t, err, redis.Nil)
		})
	}
}

func TestPlugin_PreRequest_DuplicateIdCountsOnce(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 5)
	body := openAIToolResultsRaw(t, nil,
		[]tcSpec{{"call_1", "send_email"}, {"call_1", "send_email"}},
		[]string{"call_1"},
	)

	_, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, openAIReq(body), nil))
	require.NoError(t, err)

	val, err := rdb.Get(context.Background(), consumerKey("send_email", 0)).Result()
	require.NoError(t, err)
	assert.Equal(t, "1", val)
}

func TestPlugin_PreRequest_OnlyLatestBatchCounted(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 100000)

	firstTurn := openAIToolResultsRaw(t, nil, []tcSpec{{"call_a", "send_email"}}, []string{"call_a"})
	_, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, openAIReq(firstTurn), nil))
	require.NoError(t, err)

	require.NoError(t, rdb.Del(context.Background(), consumerDedupeKey("call_a")).Err())

	secondTurn := openAIMultiTurnBody(t,
		[]tcSpec{{"call_a", "send_email"}},
		[]tcSpec{{"call_b", "send_email"}},
	)
	_, err = p.Execute(context.Background(), input(policy.StagePreRequest, settings, openAIReq(secondTurn), nil))
	require.NoError(t, err)

	val, err := rdb.Get(context.Background(), consumerKey("send_email", 0)).Result()
	require.NoError(t, err)
	assert.Equal(t, "2", val)

	_, err = rdb.Get(context.Background(), consumerDedupeKey("call_a")).Result()
	assert.ErrorIs(t, err, redis.Nil)
	dedupeB, err := rdb.Get(context.Background(), consumerDedupeKey("call_b")).Result()
	require.NoError(t, err)
	assert.Equal(t, "1", dedupeB)
}

func TestPlugin_PreRequest_CountScopeIsolation(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 5)
	req := func() *infracontext.RequestContext {
		return openAIReq(openAIToolResults(t, tcSpec{"call_1", "send_email"}))
	}

	consumer := input(policy.StagePreRequest, settings, req(), nil)
	global := input(policy.StagePreRequest, settings, req(), nil)
	global.Scope = appplugins.RuntimeScope{GatewayID: "gw-1", Global: true}

	_, err := p.Execute(context.Background(), consumer)
	require.NoError(t, err)
	_, err = p.Execute(context.Background(), global)
	require.NoError(t, err)

	cVal, err := rdb.Get(context.Background(), consumerKey("send_email", 0)).Result()
	require.NoError(t, err)
	assert.Equal(t, "1", cVal)
	gVal, err := rdb.Get(context.Background(), counterKey("pt-1", "global", "gw-1", "send_email", 0)).Result()
	require.NoError(t, err)
	assert.Equal(t, "1", gVal)
}

func TestPlugin_PreRequest_CountConcurrentAtomic(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 100000)

	const n = 50
	inputs := make([]appplugins.ExecInput, n)
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("call_%d", i)
		inputs[i] = input(policy.StagePreRequest, settings, openAIReq(openAIToolResults(t, tcSpec{id, "send_email"})), nil)
	}

	errs := make([]error, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			_, errs[i] = p.Execute(context.Background(), inputs[i])
		}()
	}
	wg.Wait()

	for i := range errs {
		require.NoError(t, errs[i])
	}
	val, err := rdb.Get(context.Background(), consumerKey("send_email", 0)).Result()
	require.NoError(t, err)
	assert.Equal(t, fmt.Sprintf("%d", n), val)
}

func TestPlugin_PreRequest_DedupeConcurrentSameID(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 100000)

	const n = 50
	body := openAIToolResults(t, tcSpec{"call_dup", "send_email"})
	inputs := make([]appplugins.ExecInput, n)
	for i := 0; i < n; i++ {
		inputs[i] = input(policy.StagePreRequest, settings, openAIReq(body), nil)
	}

	errs := make([]error, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			_, errs[i] = p.Execute(context.Background(), inputs[i])
		}()
	}
	wg.Wait()

	for i := range errs {
		require.NoError(t, errs[i])
	}
	val, err := rdb.Get(context.Background(), consumerKey("send_email", 0)).Result()
	require.NoError(t, err)
	assert.Equal(t, "1", val)
}

func TestPlugin_PreRequest_RejectWhenOverBudget(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 5)
	seed(t, rdb, consumerKey("send_email", 0), 5)

	_, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, openAIReq(openAIReqBody(t, "send_email")), nil))
	pe, ok := appplugins.AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, http.StatusTooManyRequests, pe.StatusCode)
	assert.Equal(t, errcode.ToolRateLimited, pe.ErrorCode)
	assert.Equal(t, `tool "send_email" rate limit exceeded`, pe.Message)
}

func TestPlugin_PreRequest_NoRejectUnderBudget(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 5)
	seed(t, rdb, consumerKey("send_email", 0), 4)

	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, openAIReq(openAIReqBody(t, "send_email")), nil))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Nil(t, res.RequestBody)
}

// Most cases here seed the counter and check the limit, or count with no limit
// in play. These two do both in the one request, which is where the budget used
// to lose a call: the request handing back the Nth result moved the counter to
// max and was then refused by it, so max: 1 completed none.

func TestPlugin_PreRequest_ReportingAResultDoesNotRefuseTheCallThatEarnedIt(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 1)
	body := openAIToolResultsRaw(t, []string{"send_email"}, []tcSpec{{"call_1", "send_email"}}, []string{"call_1"})

	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, openAIReq(body), nil))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)

	val, err := rdb.Get(context.Background(), consumerKey("send_email", 0)).Result()
	require.NoError(t, err)
	assert.Equal(t, "1", val, "the result is still counted, it just does not refuse itself")
}

func TestPlugin_PreRequest_RejectsOnceTheBudgetWasAlreadySpent(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 1)
	seed(t, rdb, consumerKey("send_email", 0), 1)
	body := openAIToolResultsRaw(t, []string{"send_email"}, []tcSpec{{"call_2", "send_email"}}, []string{"call_2"})

	_, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, openAIReq(body), nil))

	pe, ok := appplugins.AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, http.StatusTooManyRequests, pe.StatusCode)
}

func TestPlugin_PreRequest_NoRejectWhenToolNotDeclared(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 5)
	seed(t, rdb, consumerKey("send_email", 0), 5)

	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, openAIReq(openAIReqBody(t, "lookup")), nil))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
}

func TestPlugin_PreRequest_RejectHeaders(t *testing.T) {
	fixed := time.Unix(1000, 0)
	p, rdb := newPluginRedis(t, WithClock(func() time.Time { return fixed }))
	settings := ruleSettings("send_email", "reject_response", "1m", 5)
	seed(t, rdb, consumerKey("send_email", 0), 7)

	_, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, openAIReq(openAIReqBody(t, "send_email")), nil))
	pe, ok := appplugins.AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, []string{"5"}, pe.Headers["X-RateLimit-consumer-Limit"])
	assert.Equal(t, []string{"0"}, pe.Headers["X-RateLimit-consumer-Remaining"])
	assert.Equal(t, []string{fmt.Sprintf("%d", fixed.Add(time.Minute).Unix())}, pe.Headers["X-RateLimit-consumer-Reset"])
	assert.Equal(t, []string{"send_email"}, pe.Headers["X-RateLimit-Tool"])
	assert.Equal(t, []string{"60"}, pe.Headers["Retry-After"])
}

func TestPlugin_PreRequest_StripRemovesOverBudgetTool(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "strip_tool_from_request", "1m", 5)
	seed(t, rdb, consumerKey("send_email", 0), 5)

	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, openAIReq(openAIReqBody(t, "send_email", "lookup")), nil))
	require.NoError(t, err)
	require.NotNil(t, res.RequestBody)

	decoded, err := adapter.NewRegistry().DecodeRequestFor(res.RequestBody, adapter.FormatOpenAI)
	require.NoError(t, err)
	require.Len(t, decoded.Tools, 1)
	assert.Equal(t, "lookup", decoded.Tools[0].Name)
}

func TestPlugin_PreRequest_StripPreservesNonCanonicalFields(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "strip_tool_from_request", "1m", 5)
	seed(t, rdb, consumerKey("send_email", 0), 5)

	raw := []byte(`{"model":"gpt","messages":[{"role":"user","content":"hi"}],` +
		`"temperature":0.7,"frequency_penalty":0.5,"seed":42,"top_logprobs":3,` +
		`"tools":[` +
		`{"type":"function","function":{"name":"send_email","parameters":{"type":"object"}}},` +
		`{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]}`)

	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, openAIReq(raw), nil))
	require.NoError(t, err)
	require.NotNil(t, res.RequestBody)

	var out map[string]any
	require.NoError(t, json.Unmarshal(res.RequestBody, &out))
	assert.EqualValues(t, 0.7, out["temperature"])
	assert.EqualValues(t, 0.5, out["frequency_penalty"])
	assert.EqualValues(t, 42, out["seed"])
	assert.EqualValues(t, 3, out["top_logprobs"])

	decoded, err := adapter.NewRegistry().DecodeRequestFor(res.RequestBody, adapter.FormatOpenAI)
	require.NoError(t, err)
	require.Len(t, decoded.Tools, 1)
	assert.Equal(t, "lookup", decoded.Tools[0].Name)
}

func TestPlugin_PreRequest_StripAllToolsRemovesToolsField(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "strip_tool_from_request", "1m", 5)
	seed(t, rdb, consumerKey("send_email", 0), 5)

	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, openAIReq(openAIReqBody(t, "send_email")), nil))
	require.NoError(t, err)
	require.NotNil(t, res.RequestBody)

	var out map[string]any
	require.NoError(t, json.Unmarshal(res.RequestBody, &out))
	_, hasTools := out["tools"]
	assert.False(t, hasTools, "tools field must be dropped when empty")
}

func TestPlugin_PreRequest_StripUnderBudgetNoChange(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "strip_tool_from_request", "1m", 5)
	seed(t, rdb, consumerKey("send_email", 0), 4)

	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, openAIReq(openAIReqBody(t, "send_email", "lookup")), nil))
	require.NoError(t, err)
	assert.Nil(t, res.RequestBody)
}

func TestPlugin_PreResponse_InjectWhenOverBudget(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("execute_code*", "inject_error_result", "1m", 1)
	seed(t, rdb, consumerKey("execute_code_py", 0), 1)
	resp := &infracontext.ResponseContext{Body: openAIRespBody(t, tcSpec{"call_1", "execute_code_py"})}

	res, err := p.Execute(context.Background(), input(policy.StagePreResponse, settings, openAIReq(nil), resp))
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.True(t, res.StopUpstream)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	require.NotNil(t, res.Body)

	decoded, err := adapter.NewRegistry().DecodeResponseFor(res.Body, adapter.FormatOpenAI)
	require.NoError(t, err)
	assert.Empty(t, decoded.ToolCalls)
	assert.Contains(t, decoded.Content, "execute_code_py")
	assert.Contains(t, decoded.Content, "call_1")
	assert.Equal(t, "stop", decoded.FinishReason)
}

func TestPlugin_PreResponse_InjectAnthropic(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("execute_code*", "inject_error_result", "1m", 1)
	seed(t, rdb, consumerKey("execute_code_py", 0), 1)
	resp := &infracontext.ResponseContext{Body: anthropicRespBody(t, tcSpec{"toolu_1", "execute_code_py"})}

	res, err := p.Execute(context.Background(), input(policy.StagePreResponse, settings, anthropicReq(nil), resp))
	require.NoError(t, err)
	require.NotNil(t, res.Body)

	decoded, err := adapter.NewRegistry().DecodeResponseFor(res.Body, adapter.FormatAnthropic)
	require.NoError(t, err)
	assert.Empty(t, decoded.ToolCalls)
	assert.Contains(t, decoded.Content, "execute_code_py")
}

func TestPlugin_PreResponse_InjectKeepsOtherToolCalls(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("execute_code*", "inject_error_result", "1m", 1)
	seed(t, rdb, consumerKey("execute_code_py", 0), 1)
	resp := &infracontext.ResponseContext{Body: openAIRespBody(t,
		tcSpec{"call_1", "execute_code_py"},
		tcSpec{"call_2", "lookup"},
	)}

	res, err := p.Execute(context.Background(), input(policy.StagePreResponse, settings, openAIReq(nil), resp))
	require.NoError(t, err)
	require.NotNil(t, res.Body)

	decoded, err := adapter.NewRegistry().DecodeResponseFor(res.Body, adapter.FormatOpenAI)
	require.NoError(t, err)
	require.Len(t, decoded.ToolCalls, 1)
	assert.Equal(t, "lookup", decoded.ToolCalls[0].Name)
	assert.Equal(t, "tool_calls", decoded.FinishReason)
}

func TestPlugin_PreResponse_NoInjectUnderBudget(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("execute_code*", "inject_error_result", "1m", 5)
	seed(t, rdb, consumerKey("execute_code_py", 0), 4)
	resp := &infracontext.ResponseContext{Body: openAIRespBody(t, tcSpec{"call_1", "execute_code_py"})}

	res, err := p.Execute(context.Background(), input(policy.StagePreResponse, settings, openAIReq(nil), resp))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.False(t, res.StopUpstream)
	assert.Nil(t, res.Body)
}

func openAIStreamReqBody(t *testing.T, tools ...string) []byte {
	t.Helper()
	body := map[string]any{
		"model":    "gpt",
		"messages": []any{map[string]any{"role": "user", "content": "hi"}},
		"stream":   true,
	}
	specs := make([]map[string]any, 0, len(tools))
	for _, name := range tools {
		specs = append(specs, map[string]any{
			"type":     "function",
			"function": map[string]any{"name": name, "parameters": map[string]any{"type": "object"}},
		})
	}
	body["tools"] = specs
	b, err := json.Marshal(body)
	require.NoError(t, err)
	return b
}

func TestPlugin_PreRequest_InjectStreamingDegradesToStrip(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "inject_error_result", "1m", 5)
	seed(t, rdb, consumerKey("send_email", 0), 5)

	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, openAIReq(openAIStreamReqBody(t, "send_email", "lookup")), nil))
	require.NoError(t, err)
	require.NotNil(t, res.RequestBody, "streaming inject must strip the tool at pre_request")

	decoded, err := adapter.NewRegistry().DecodeRequestFor(res.RequestBody, adapter.FormatOpenAI)
	require.NoError(t, err)
	require.Len(t, decoded.Tools, 1)
	assert.Equal(t, "lookup", decoded.Tools[0].Name)
}

func TestPlugin_PreRequest_InjectNonStreamingNoStrip(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "inject_error_result", "1m", 5)
	seed(t, rdb, consumerKey("send_email", 0), 5)

	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, openAIReq(openAIReqBody(t, "send_email")), nil))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Nil(t, res.RequestBody, "non-streaming inject is handled at pre_response, not pre_request")
}

func TestMatchToolPattern(t *testing.T) {
	tests := []struct {
		pattern string
		name    string
		want    bool
	}{
		{"get_weather", "get_weather", true},
		{"get_*", "get_weather", true},
		{"execute_code*", "execute_code_py", true},
		{"*", "srv/get_weather", true},
		{"srv/get_*", "srv/get_weather", true},
		{"*/get_weather", "srv/get_weather", true},
		{"get_*", "srv/get_weather", false},
		{"send_email", "send_sms", false},
	}
	for _, tt := range tests {
		t.Run(tt.pattern+"|"+tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, matchToolPattern(tt.pattern, tt.name))
		})
	}
}

func TestPlugin_PreResponse_StreamingNoop(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("execute_code*", "inject_error_result", "1m", 1)
	seed(t, rdb, consumerKey("execute_code_py", 0), 1)
	resp := &infracontext.ResponseContext{Streaming: true, Body: openAIStreamBody(t, tcSpec{"call_1", "execute_code_py"})}

	res, err := p.Execute(context.Background(), input(policy.StagePreResponse, settings, openAIReq(nil), resp))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.False(t, res.StopUpstream)
}

func TestPlugin_FullCycle_CountThenReject(t *testing.T) {
	p, _ := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 2)
	turn := func(id string) *infracontext.RequestContext {
		return openAIReq(openAIToolResultsRaw(t, []string{"send_email"}, []tcSpec{{id, "send_email"}}, []string{id}))
	}

	for _, id := range []string{"call_1", "call_2"} {
		res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, turn(id), nil))
		require.NoError(t, err, "a budget of two covers %s", id)
		assert.Equal(t, http.StatusOK, res.StatusCode)
	}

	_, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, turn("call_3"), nil))
	pe, ok := appplugins.AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, http.StatusTooManyRequests, pe.StatusCode)
}

func TestPlugin_MCP_ToolName(t *testing.T) {
	tests := []struct {
		name string
		body []byte
		want string
	}{
		{name: "tools/call body", body: mcpBody(t, "send_email"), want: "send_email"},
		{name: "no name field", body: []byte(`{"arguments":{}}`), want: ""},
		{name: "garbage body", body: []byte("{not-json"), want: ""},
		{name: "empty body", body: nil, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, mcpToolName(tt.body))
		})
	}
}

func TestPlugin_MCP_PreRequest_DenyCollapsesAllBehaviors(t *testing.T) {
	behaviors := []string{"reject_response", "strip_tool_from_request", "inject_error_result"}
	for _, behavior := range behaviors {
		t.Run(behavior, func(t *testing.T) {
			p, rdb := newPluginRedis(t)
			settings := ruleSettings("send_email", behavior, "1m", 5)
			seed(t, rdb, consumerKey("send_email", 0), 5)

			in, _, span := withSpan(input(policy.StagePreRequest, settings, mcpReq(mcpBody(t, "send_email")), nil))
			_, err := p.Execute(context.Background(), in)
			assert.Equal(t, "block", span.PluginAttrsCopy().Decision)
			pe, ok := appplugins.AsPluginError(err)
			require.True(t, ok)
			assert.Equal(t, http.StatusTooManyRequests, pe.StatusCode)
			assert.Equal(t, `tool "send_email" rate limit exceeded`, pe.Message)
			assert.Equal(t, []string{"send_email"}, pe.Headers["X-RateLimit-Tool"])
			assert.Equal(t, []string{"5"}, pe.Headers["X-RateLimit-consumer-Limit"])
		})
	}
}

func TestPlugin_MCP_PreRequest_UnderBudgetOk(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 5)
	seed(t, rdb, consumerKey("send_email", 0), 4)

	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, mcpReq(mcpBody(t, "send_email")), nil))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
}

func TestPlugin_MCP_PreRequest_NoMatchOrEmptyOk(t *testing.T) {
	tests := []struct {
		name string
		body []byte
	}{
		{name: "unmatched tool", body: mcpBody(t, "lookup")},
		{name: "empty name", body: mcpBody(t, "")},
		{name: "garbage body", body: []byte("{not-json")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, rdb := newPluginRedis(t)
			settings := ruleSettings("send_email", "reject_response", "1m", 5)
			seed(t, rdb, consumerKey("send_email", 0), 5)

			res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, mcpReq(tt.body), nil))
			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, res.StatusCode)
		})
	}
}

func rule(tool string, max int) map[string]any {
	return map[string]any{
		"tool": tool, "behavior": "reject_response",
		"windows": []any{map[string]any{"duration": "1m", "max": max}},
	}
}

func mcpBoundReq(t *testing.T, exposed, native string) *infracontext.RequestContext {
	t.Helper()
	req := mcpReq(mcpBody(t, exposed))
	req.MCPTool = native
	return req
}

func TestPlugin_MCP_RuleMatchesNativeOrExposedName(t *testing.T) {
	const exposed, native = "s9f062919_get_weather", "get_weather"
	tests := []struct {
		name  string
		rules []any
		limit int
	}{
		{name: "native name", rules: []any{rule("get_weather", 1)}, limit: 1},
		{name: "exposed name", rules: []any{rule(exposed, 1)}, limit: 1},
		{name: "glob over the exposed name", rules: []any{rule("*get_weather", 1)}, limit: 1},
		{name: "first match wins across spellings", rules: []any{rule(exposed, 1), rule("get_*", 10)}, limit: 1},
		{name: "an earlier native match shadows a later exposed rule", rules: []any{rule("get_*", 3), rule(exposed, 1)}, limit: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, rdb := newPluginRedis(t)
			settings := map[string]any{"rules": tt.rules}
			seed(t, rdb, consumerKey(exposed, 0), tt.limit)

			_, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, mcpBoundReq(t, exposed, native), nil))
			pe, ok := appplugins.AsPluginError(err)
			require.True(t, ok, "a spent budget refuses the call")
			assert.Equal(t, `tool "`+exposed+`" rate limit exceeded`, pe.Message)
			assert.Equal(t, []string{strconv.Itoa(tt.limit)}, pe.Headers["X-RateLimit-consumer-Limit"])
		})
	}
}

func TestPlugin_MCP_NativeRuleCountsUnderTheExposedName(t *testing.T) {
	const exposed, native = "s9f062919_get_weather", "get_weather"
	p, rdb := newPluginRedis(t)
	settings := ruleSettings(native, "reject_response", "1m", 1)

	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, mcpBoundReq(t, exposed, native), nil))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)

	res, err = p.Execute(context.Background(), input(policy.StagePreResponse, settings, mcpBoundReq(t, exposed, native), nil))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, "1", rdb.Get(context.Background(), consumerKey(exposed, 0)).Val())
	assert.Empty(t, rdb.Keys(context.Background(), consumerKey(native, 0)).Val(), "the counter is keyed by the exposed name")

	_, err = p.Execute(context.Background(), input(policy.StagePreRequest, settings, mcpBoundReq(t, exposed, native), nil))
	_, ok := appplugins.AsPluginError(err)
	assert.True(t, ok, "the second call sees the count the first one recorded")
}

func TestPlugin_MCP_UnboundCallMatchesOnlyTheExposedName(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("get_weather", "reject_response", "1m", 1)
	seed(t, rdb, consumerKey("trustgate_list_tools", 0), 5)

	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, mcpBoundReq(t, "trustgate_list_tools", ""), nil))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
}

func TestPlugin_MCP_PreResponse_CountsPerCall(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 5)

	for i := 0; i < 2; i++ {
		res, err := p.Execute(context.Background(), input(policy.StagePreResponse, settings, mcpReq(mcpBody(t, "send_email")), nil))
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, res.StatusCode)
		assert.False(t, res.StopUpstream)
	}

	val, err := rdb.Get(context.Background(), consumerKey("send_email", 0)).Result()
	require.NoError(t, err)
	assert.Equal(t, "2", val)

	ttl, err := rdb.TTL(context.Background(), consumerKey("send_email", 0)).Result()
	require.NoError(t, err)
	assert.Greater(t, ttl, time.Duration(0))

	dedupe := rdb.Keys(context.Background(), "pertoolrl:dedupe:*").Val()
	assert.Empty(t, dedupe)
}

func TestPlugin_MCP_PreResponse_NonToolCallNoCount(t *testing.T) {
	tests := []struct {
		name string
		body []byte
	}{
		{name: "empty name", body: mcpBody(t, "")},
		{name: "unmatched tool", body: mcpBody(t, "lookup")},
		{name: "garbage body", body: []byte("{not-json")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, rdb := newPluginRedis(t)
			settings := ruleSettings("send_email", "reject_response", "1m", 5)

			res, err := p.Execute(context.Background(), input(policy.StagePreResponse, settings, mcpReq(tt.body), nil))
			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, res.StatusCode)

			_, err = rdb.Get(context.Background(), consumerKey("send_email", 0)).Result()
			assert.ErrorIs(t, err, redis.Nil)
		})
	}
}

func TestPlugin_MCP_PreRequestDoesNotCount(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 5)

	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, mcpReq(mcpBody(t, "send_email")), nil))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)

	_, err = rdb.Get(context.Background(), consumerKey("send_email", 0)).Result()
	assert.ErrorIs(t, err, redis.Nil)
}

func TestPlugin_MCP_PreResponse_WorksWithoutRegistry(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	p := New(rdb, nil)
	settings := ruleSettings("send_email", "reject_response", "1m", 5)

	res, err := p.Execute(context.Background(), input(policy.StagePreResponse, settings, mcpReq(mcpBody(t, "send_email")), nil))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)

	val, err := rdb.Get(context.Background(), consumerKey("send_email", 0)).Result()
	require.NoError(t, err)
	assert.Equal(t, "1", val)
}

func TestPlugin_PreRequest_NoopPaths(t *testing.T) {
	settings := ruleSettings("send_email", "reject_response", "1m", 1)
	tests := []struct {
		name string
		req  *infracontext.RequestContext
	}{
		{name: "nil request", req: nil},
		{name: "empty body", req: openAIReq(nil)},
		{name: "no tools declared", req: openAIReq(openAIReqBody(t))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, rdb := newPluginRedis(t)
			seed(t, rdb, consumerKey("send_email", 0), 5)
			res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, tt.req, nil))
			require.NoError(t, err)
			require.NotNil(t, res)
			assert.Equal(t, http.StatusOK, res.StatusCode)
		})
	}
}

func TestPlugin_PreRequest_UndecodableBodyFailsClosed(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 5)
	seed(t, rdb, consumerKey("send_email", 0), 5)
	body := []byte(`{"model":"gpt-4o","messages":123,"tools":[{"type":"function","function":{"name":"send_email"}}]}`)

	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, openAIReq(body), nil))

	assert.Nil(t, res)
	pe, ok := appplugins.AsPluginError(err)
	require.True(t, ok, "err = %v", err)
	assert.Equal(t, http.StatusBadRequest, pe.StatusCode)
	assert.Equal(t, "invalid_request_body", pe.Type)
}

func TestPlugin_PreRequest_ResponsesInputItemItCannotDecode(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 5)
	seed(t, rdb, consumerKey("send_email", 0), 5)
	body := []byte(`{"model":"gpt-5","input":[` +
		`{"role":"user","content":"mail it"},` +
		`{"type":"tool_search_call","call_id":"ts1","execution":"client","arguments":{"query":"mail"}},` +
		`{"type":"input_text","text":42}` +
		`],"tools":[{"type":"function","name":"send_email","parameters":{"type":"object"}}]}`)
	req := &infracontext.RequestContext{Provider: "openai", SourceFormat: "openai_responses", Body: body}

	_, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, req, nil))

	pe, ok := appplugins.AsPluginError(err)
	require.True(t, ok, "err = %v", err)
	assert.Equal(t, http.StatusTooManyRequests, pe.StatusCode, "the tool over budget is still enforced")
}

func TestPlugin_PreRequest_NonChatRequestsPassThrough(t *testing.T) {
	for _, body := range []string{
		`{"model":"text-embedding-3-small","input":[1,2,3]}`,
		`{"model":"text-embedding-3-small","input":[[1,2],[3]]}`,
		`{"model":"m","input":[1,"a"]}`,
	} {
		t.Run(body, func(t *testing.T) {
			p, rdb := newPluginRedis(t)
			settings := ruleSettings("send_email", "reject_response", "1m", 5)
			seed(t, rdb, consumerKey("send_email", 0), 5)
			req := &infracontext.RequestContext{Provider: "openai", SourceFormat: "openai_embeddings", ProxyCapability: "embeddings", Body: []byte(body)}

			res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, req, nil))

			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, res.StatusCode)
		})
	}
}

func mcpReqWithToolCallID(body []byte, toolCallID string) *infracontext.RequestContext {
	req := mcpReq(body)
	req.MCPToolCallID = toolCallID
	return req
}

func globalInput(
	stage policy.Stage,
	settings map[string]any,
	req *infracontext.RequestContext,
) appplugins.ExecInput {
	in := input(stage, settings, req, nil)
	in.Scope = appplugins.RuntimeScope{GatewayID: "gw-1", Global: true}
	return in
}

func globalKey(tool string, win int) string {
	return counterKey("pt-1", "global", "gw-1", tool, win)
}

func TestPlugin_GlobalScope_CrossProtocolCountsOnce(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 10)

	mcp := globalInput(policy.StagePreResponse, settings, mcpReqWithToolCallID(mcpBody(t, "send_email"), "call_1"))
	_, err := p.Execute(context.Background(), mcp)
	require.NoError(t, err)

	llm := globalInput(policy.StagePreRequest, settings, openAIReq(openAIToolResults(t, tcSpec{"call_1", "send_email"})))
	_, err = p.Execute(context.Background(), llm)
	require.NoError(t, err)

	val, err := rdb.Get(context.Background(), globalKey("send_email", 0)).Result()
	require.NoError(t, err)
	assert.Equal(t, "1", val)
}

func TestPlugin_GlobalScope_CrossProtocolUsesOnlyClientToolCallID(t *testing.T) {
	const id = "ag_c1_4"
	for _, tt := range []struct {
		name       string
		clientID   string
		derivedID  string
		wantMarker bool
		wantTotal  int
	}{
		{name: "client supplied the ID", clientID: id, wantMarker: true, wantTotal: 1},
		{name: "gateway derived the same ID", derivedID: id, wantTotal: 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			p, rdb := newPluginRedis(t)
			settings := ruleSettings("send_email", "reject_response", "1m", 10)
			req := mcpReqWithToolCallID(mcpBody(t, "send_email"), tt.clientID)
			req.MCPDerivedToolCallID = tt.derivedID

			_, err := p.Execute(ctx, globalInput(policy.StagePreResponse, settings, req))
			require.NoError(t, err)
			key := globalKey("send_email", 0)
			count, err := rdb.Get(ctx, key).Int()
			require.NoError(t, err)
			require.Equal(t, 1, count)
			markers, err := rdb.Exists(ctx, dedupeKey("pt-1", "global", "gw-1", id)).Result()
			require.NoError(t, err)
			assert.Equal(t, tt.wantMarker, markers == 1)

			modelResult := &infracontext.RequestContext{
				Provider: "google", SourceFormat: "google",
				Body: []byte(fmt.Sprintf(`{"contents":[
					{"role":"model","parts":[{"functionCall":{"id":%[1]q,"name":"send_email","args":{}}}]},
					{"role":"user","parts":[{"functionResponse":{"id":%[1]q,"name":"send_email","response":{}}}]}
				]}`, id)),
			}
			_, err = p.Execute(ctx, globalInput(policy.StagePreRequest, settings, modelResult))
			require.NoError(t, err)
			count, err = rdb.Get(ctx, key).Int()
			require.NoError(t, err)
			assert.Equal(t, tt.wantTotal, count)
		})
	}
}

// A tools/call is the only observation that witnesses a real execution: the
// `role: tool` message only reports one. So a slot already claimed from a
// conversation must not excuse an MCP count, or a client could fabricate one
// tool result and then run the tool for free. The real order never needs it —
// the tool runs before its result can be in the conversation, so the MCP path
// always observes first.
func TestPlugin_GlobalScope_ConversationClaimDoesNotExcuseMCPCount(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 10)

	llm := globalInput(policy.StagePreRequest, settings, openAIReq(openAIToolResults(t, tcSpec{"call_1", "send_email"})))
	_, err := p.Execute(context.Background(), llm)
	require.NoError(t, err)

	mcp := globalInput(policy.StagePreResponse, settings, mcpReqWithToolCallID(mcpBody(t, "send_email"), "call_1"))
	_, err = p.Execute(context.Background(), mcp)
	require.NoError(t, err)

	val, err := rdb.Get(context.Background(), globalKey("send_email", 0)).Result()
	require.NoError(t, err)
	assert.Equal(t, "2", val)
}

func TestPlugin_GlobalScope_CrossProtocolWithoutCorrelationCountsBoth(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 10)

	mcp := globalInput(policy.StagePreResponse, settings, mcpReq(mcpBody(t, "send_email")))
	_, err := p.Execute(context.Background(), mcp)
	require.NoError(t, err)

	llm := globalInput(policy.StagePreRequest, settings, openAIReq(openAIToolResults(t, tcSpec{"call_1", "send_email"})))
	_, err = p.Execute(context.Background(), llm)
	require.NoError(t, err)

	val, err := rdb.Get(context.Background(), globalKey("send_email", 0)).Result()
	require.NoError(t, err)
	assert.Equal(t, "2", val)
}

func TestPlugin_MCP_PreResponse_RepeatedToolCallIDStillCounts(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 10)

	for i := 0; i < 3; i++ {
		in := globalInput(policy.StagePreResponse, settings, mcpReqWithToolCallID(mcpBody(t, "send_email"), "call_1"))
		_, err := p.Execute(context.Background(), in)
		require.NoError(t, err)
	}

	val, err := rdb.Get(context.Background(), globalKey("send_email", 0)).Result()
	require.NoError(t, err)
	assert.Equal(t, "3", val)
}

func TestPlugin_MCP_PreResponse_ClaimsDedupeSlotWithLargestWindowTTL(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := map[string]any{
		"rules": []any{map[string]any{
			"tool": "send_email", "behavior": "reject_response",
			"windows": []any{
				map[string]any{"duration": "1m", "max": 10},
				map[string]any{"duration": "1h", "max": 100},
			},
		}},
	}

	in := globalInput(policy.StagePreResponse, settings, mcpReqWithToolCallID(mcpBody(t, "send_email"), "call_1"))
	_, err := p.Execute(context.Background(), in)
	require.NoError(t, err)

	key := dedupeKey("pt-1", "global", "gw-1", "call_1")
	ttl, err := rdb.TTL(context.Background(), key).Result()
	require.NoError(t, err)
	assert.Equal(t, time.Hour, ttl)
}

func TestPlugin_ConsumerScope_CrossProtocolChargesEachBudget(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 10)

	mcp := input(policy.StagePreResponse, settings, mcpReqWithToolCallID(mcpBody(t, "send_email"), "call_1"), nil)
	mcp.Scope = appplugins.RuntimeScope{ConsumerID: "c-mcp", GatewayID: "gw-1"}
	_, err := p.Execute(context.Background(), mcp)
	require.NoError(t, err)

	llm := input(policy.StagePreRequest, settings, openAIReq(openAIToolResults(t, tcSpec{"call_1", "send_email"})), nil)
	llm.Scope = appplugins.RuntimeScope{ConsumerID: "c-llm", GatewayID: "gw-1"}
	_, err = p.Execute(context.Background(), llm)
	require.NoError(t, err)

	mcpVal, err := rdb.Get(context.Background(), counterKey("pt-1", "consumer", "c-mcp", "send_email", 0)).Result()
	require.NoError(t, err)
	assert.Equal(t, "1", mcpVal)
	llmVal, err := rdb.Get(context.Background(), counterKey("pt-1", "consumer", "c-llm", "send_email", 0)).Result()
	require.NoError(t, err)
	assert.Equal(t, "1", llmVal)
}

func TestPlugin_GlobalScope_CrossProtocolBudgetReachesMax(t *testing.T) {
	p, _ := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 3)

	for i := 0; i < 3; i++ {
		id := fmt.Sprintf("call_%d", i)
		mcp := globalInput(policy.StagePreResponse, settings, mcpReqWithToolCallID(mcpBody(t, "send_email"), id))
		_, err := p.Execute(context.Background(), mcp)
		require.NoError(t, err)

		llm := globalInput(policy.StagePreRequest, settings, openAIReq(openAIToolResults(t, tcSpec{id, "send_email"})))
		_, err = p.Execute(context.Background(), llm)
		require.NoError(t, err)
	}

	blocked := globalInput(policy.StagePreRequest, settings, mcpReqWithToolCallID(mcpBody(t, "send_email"), "call_3"))
	_, err := p.Execute(context.Background(), blocked)
	var pe *appplugins.PluginError
	require.ErrorAs(t, err, &pe)
	assert.Equal(t, http.StatusTooManyRequests, pe.StatusCode)
}

// commandBreakerHook fails any command (plain or inside a pipeline/script)
// whose name is in targets, letting everything else through untouched —
// including go-redis's own internal connection handshake, which a
// blanket break would take down too. It is how the tests below simulate a
// counter-store outage on exactly one leg (a GET read, or the
// EVALSHA/EVAL a counting script runs as) while leaving the other leg
// free to succeed, without needing to shut miniredis down outright.
type commandBreakerHook struct {
	targets map[string]struct{}
	err     error
}

func (h commandBreakerHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h commandBreakerHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if _, ok := h.targets[cmd.Name()]; ok {
			return h.err
		}
		return next(ctx, cmd)
	}
}
func (h commandBreakerHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		for _, c := range cmds {
			if _, ok := h.targets[c.Name()]; ok {
				return h.err
			}
		}
		return next(ctx, cmds)
	}
}

func breakReads(err error) commandBreakerHook {
	return commandBreakerHook{targets: map[string]struct{}{"get": {}}, err: err}
}

func breakRecords(err error) commandBreakerHook {
	return commandBreakerHook{targets: map[string]struct{}{"evalsha": {}, "eval": {}}, err: err}
}

func assertCounterFailedOpen(t *testing.T, res *appplugins.Result, err error, span *trace.Span, wantDetail string) {
	t.Helper()
	require.NoError(t, err, "a counter-store failure must never reject the request")
	require.NotNil(t, res)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	require.NotNil(t, span.Plugin)
	assert.Equal(t, "failed_open", span.Plugin.Decision)
	data, ok := span.Plugin.Extras.(PerToolRateLimiterData)
	require.True(t, ok, "extras should carry per-tool rate limiter data")
	assert.Equal(t, string(appplugins.FailureCounterUnavailable), data.FailureReason)
	assert.Equal(t, wantDetail, data.FailureDetail)
}

// TestPlugin_PreRequest_CounterStoreReadFailureFailsOpen proves RUN-1675 for
// the LLM preRequest path's read leg (spentBefore/overLimit's GET): a
// counter-store outage never refuses the request, even though this plugin
// only supports enforce mode — "our own infrastructure fails open" holds in
// every mode, not just the non-blocking ones.
func TestPlugin_PreRequest_CounterStoreReadFailureFailsOpen(t *testing.T) {
	p, rdb := newPluginRedis(t)
	rdb.AddHook(breakReads(errors.New("dial tcp: connection refused")))
	settings := ruleSettings("send_email", "reject_response", "1m", 5)
	body := openAIToolResultsRaw(t, []string{"send_email"}, []tcSpec{{"call_1", "send_email"}}, []string{"call_1"})

	rt := trace.New("t", trace.Metadata{})
	span := rt.StartSpan(trace.SpanPlugin, PluginName)
	in := input(policy.StagePreRequest, settings, openAIReq(body), nil)
	in.Event = metrics.NewEventContext(span)

	res, err := p.Execute(context.Background(), in)
	assertCounterFailedOpen(t, res, err, span, "read")
}

// TestPlugin_PreRequest_CounterStoreRecordFailureFailsOpen proves the same
// rule for the record leg (countExecuted/recordOnce's counting script): the
// read (spentBefore) succeeds against the still-live counter store, and only
// the write-back fails, which must not turn a request that already cleared
// its budget check into a refusal.
func TestPlugin_PreRequest_CounterStoreRecordFailureFailsOpen(t *testing.T) {
	p, rdb := newPluginRedis(t)
	rdb.AddHook(breakRecords(errors.New("dial tcp: connection refused")))
	settings := ruleSettings("send_email", "reject_response", "1m", 5)
	body := openAIToolResultsRaw(t, []string{"send_email"}, []tcSpec{{"call_1", "send_email"}}, []string{"call_1"})

	rt := trace.New("t", trace.Metadata{})
	span := rt.StartSpan(trace.SpanPlugin, PluginName)
	in := input(policy.StagePreRequest, settings, openAIReq(body), nil)
	in.Event = metrics.NewEventContext(span)

	res, err := p.Execute(context.Background(), in)
	assertCounterFailedOpen(t, res, err, span, "record")
}

// redisReplyError stands in for the error go-redis returns for a Redis error
// reply (it carries a RedisError method).
type redisReplyError string

func (e redisReplyError) Error() string { return string(e) }
func (redisReplyError) RedisError()     {}

// TestPlugin_PreRequest_RecordRefusedByRedisReportsTheCause covers a counter
// store out of memory under noeviction: the counting script's write is
// refused, the request still passes, and the failure names the cause.
func TestPlugin_PreRequest_RecordRefusedByRedisReportsTheCause(t *testing.T) {
	p, rdb := newPluginRedis(t)
	rdb.AddHook(breakRecords(redisReplyError("OOM command not allowed when used memory > 'maxmemory'. script: 9e8f, on @user_script:1.")))
	settings := ruleSettings("send_email", "reject_response", "1m", 5)
	body := openAIToolResultsRaw(t, []string{"send_email"}, []tcSpec{{"call_1", "send_email"}}, []string{"call_1"})

	rt := trace.New("t", trace.Metadata{})
	span := rt.StartSpan(trace.SpanPlugin, PluginName)
	in := input(policy.StagePreRequest, settings, openAIReq(body), nil)
	in.Event = metrics.NewEventContext(span)

	res, err := p.Execute(context.Background(), in)
	assertCounterFailedOpen(t, res, err, span, "record")
	data, ok := span.Plugin.Extras.(PerToolRateLimiterData)
	require.True(t, ok)
	assert.Equal(t, "oom", data.FailureErrorClass)
}

// TestPlugin_PreRequest_CounterStoreRecordFailureAfterExceededReadKeepsToolTelemetry
// proves the per_tool_rate_limiter half of item 3 of the RUN-1675 review:
// spentBefore already found a tool over its window in this same request, so
// a countExecuted (record) failure right after it must not lose that signal
// to a bare failure record — see spentTelemetry in plugin.go.
func TestPlugin_PreRequest_CounterStoreRecordFailureAfterExceededReadKeepsToolTelemetry(t *testing.T) {
	p, rdb := newPluginRedis(t)
	settings := ruleSettings("send_email", "reject_response", "1m", 1)
	seed(t, rdb, consumerKey("send_email", 0), 5) // already well over the max of 1

	rdb.AddHook(breakRecords(errors.New("dial tcp: connection refused")))
	body := openAIToolResultsRaw(t, []string{"send_email"}, []tcSpec{{"call_1", "send_email"}}, []string{"call_1"})

	rt := trace.New("t", trace.Metadata{})
	span := rt.StartSpan(trace.SpanPlugin, PluginName)
	in := input(policy.StagePreRequest, settings, openAIReq(body), nil)
	in.Event = metrics.NewEventContext(span)

	res, err := p.Execute(context.Background(), in)
	assertCounterFailedOpen(t, res, err, span, "record")

	data, ok := span.Plugin.Extras.(PerToolRateLimiterData)
	require.True(t, ok, "extras should carry per-tool rate limiter data")
	assert.Equal(t, "send_email", data.Tool, "the tool spentBefore already found over budget must survive the record failure")
	assert.True(t, data.LimitExceeded)
	assert.Equal(t, 5, data.CurrentCount)
}

// TestPlugin_MCP_PreRequest_CounterStoreReadFailureFailsOpen is the same read
// failure, on the MCP tools/call path (mcpPreRequest/overLimit's GET).
func TestPlugin_MCP_PreRequest_CounterStoreReadFailureFailsOpen(t *testing.T) {
	p, rdb := newPluginRedis(t)
	rdb.AddHook(breakReads(errors.New("dial tcp: connection refused")))
	settings := ruleSettings("send_email", "reject_response", "1m", 5)

	rt := trace.New("t", trace.Metadata{})
	span := rt.StartSpan(trace.SpanPlugin, PluginName)
	in := input(policy.StagePreRequest, settings, mcpReq(mcpBody(t, "send_email")), nil)
	in.Event = metrics.NewEventContext(span)

	res, err := p.Execute(context.Background(), in)
	assertCounterFailedOpen(t, res, err, span, "read")
}

// TestPlugin_MCP_PreResponse_CounterStoreRecordFailureFailsOpen is the same
// record failure, on the MCP tools/call path (mcpPreResponse's counting
// script, which has no preceding read of its own).
func TestPlugin_MCP_PreResponse_CounterStoreRecordFailureFailsOpen(t *testing.T) {
	p, rdb := newPluginRedis(t)
	rdb.AddHook(breakRecords(errors.New("dial tcp: connection refused")))
	settings := ruleSettings("send_email", "reject_response", "1m", 5)

	rt := trace.New("t", trace.Metadata{})
	span := rt.StartSpan(trace.SpanPlugin, PluginName)
	in := input(policy.StagePreResponse, settings, mcpReq(mcpBody(t, "send_email")), nil)
	in.Event = metrics.NewEventContext(span)

	res, err := p.Execute(context.Background(), in)
	assertCounterFailedOpen(t, res, err, span, "record")
}

// TestPlugin_LLM_CounterStoreErrorFailsOpen pins the LLM leg: a Redis error
// lets the call through with HTTP 200 and decision failed_open. The tool is
// already over its window, so a successful read would refuse or rewrite it.
// ENG-1943. A change that refuses this leg has to break this test on purpose.
func TestPlugin_LLM_CounterStoreErrorFailsOpen(t *testing.T) {
	storeErr := errors.New("dial tcp: connection refused")

	t.Run("pre_request", func(t *testing.T) {
		p, rdb := newPluginRedis(t)
		settings := ruleSettings("send_email", "reject_response", "1m", 1)
		seed(t, rdb, consumerKey("send_email", 0), 1)
		rdb.AddHook(breakReads(storeErr))

		rt := trace.New("t", trace.Metadata{})
		span := rt.StartSpan(trace.SpanPlugin, PluginName)
		in := input(policy.StagePreRequest, settings, openAIReq(openAIReqBody(t, "send_email")), nil)
		in.Event = metrics.NewEventContext(span)

		res, err := p.Execute(context.Background(), in)
		assertLLMCounterFailedOpen(t, res, err, span)
		assert.Nil(t, res.RequestBody)
	})

	t.Run("pre_response", func(t *testing.T) {
		p, rdb := newPluginRedis(t)
		settings := ruleSettings("send_email", "inject_error_result", "1m", 1)
		seed(t, rdb, consumerKey("send_email", 0), 1)
		rdb.AddHook(breakReads(storeErr))

		original := openAIRespBody(t, tcSpec{"call_1", "send_email"})
		resp := &infracontext.ResponseContext{Body: append([]byte(nil), original...)}
		rt := trace.New("t", trace.Metadata{})
		span := rt.StartSpan(trace.SpanPlugin, PluginName)
		in := input(policy.StagePreResponse, settings, openAIReq(nil), resp)
		in.Event = metrics.NewEventContext(span)

		res, err := p.Execute(context.Background(), in)
		assertLLMCounterFailedOpen(t, res, err, span)
		assert.False(t, res.StopUpstream)
		assert.Nil(t, res.Body)
		assert.Equal(t, original, resp.Body)
	})
}

func assertLLMCounterFailedOpen(t *testing.T, res *appplugins.Result, err error, span *trace.Span) {
	t.Helper()
	var refused *appplugins.PluginError
	require.False(t, errors.As(err, &refused), "a counter-store error must not refuse the request")
	assertCounterFailedOpen(t, res, err, span, "read")
}

func geminiReqBody(t *testing.T, tools ...string) []byte {
	t.Helper()
	decls := make([]map[string]any, 0, len(tools))
	for _, name := range tools {
		decls = append(decls, map[string]any{"name": name, "parameters": map[string]any{"type": "object"}})
	}
	b, err := json.Marshal(map[string]any{
		"contents": []any{map[string]any{"role": "user", "parts": []any{map[string]any{"text": "hi"}}}},
		"tools":    []any{map[string]any{"functionDeclarations": decls}},
	})
	require.NoError(t, err)
	return b
}

// RUN-1745: Gemini and Vertex signal a stream in the URL and their bodies carry
// no stream flag. Inject read only the decoded flag, so on a Gemini stream the
// request leg left the tool in and the response leg skipped the stream: an
// over-budget tool went through.
func TestPlugin_PreRequest_InjectGeminiURLStreamDegradesToStrip(t *testing.T) {
	tests := []struct {
		name  string
		path  string
		query url.Values
		strip bool
	}{
		{name: "streamGenerateContent action", path: "/v1beta/models/gemini-2.0-flash:streamGenerateContent", strip: true},
		{name: "alt=sse query", path: "/v1beta/models/gemini-2.0-flash:generateContent", query: url.Values{"alt": {"sse"}}, strip: true},
		{name: "buffered generateContent", path: "/v1beta/models/gemini-2.0-flash:generateContent"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, rdb := newPluginRedis(t)
			settings := ruleSettings("send_email", "inject_error_result", "1m", 5)
			seed(t, rdb, consumerKey("send_email", 0), 5)
			req := &infracontext.RequestContext{
				Provider: "google", SourceFormat: "google",
				Path: tt.path, Query: tt.query,
				Body: geminiReqBody(t, "send_email", "lookup"),
			}

			res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, req, nil))
			require.NoError(t, err)

			if !tt.strip {
				assert.Nil(t, res.RequestBody, "buffered inject is handled at pre_response")
				return
			}
			require.NotNil(t, res.RequestBody, "a Gemini stream must strip the tool at pre_request")
			decoded, err := adapter.NewRegistry().DecodeRequestFor(res.RequestBody, adapter.FormatGemini)
			require.NoError(t, err)
			require.Len(t, decoded.Tools, 1)
			assert.Equal(t, "lookup", decoded.Tools[0].Name)
		})
	}
}

func multiWindowSettings(tool string) map[string]any {
	return map[string]any{
		"rules": []any{map[string]any{
			"tool": tool, "behavior": "reject_response",
			"windows": []any{
				map[string]any{"duration": "1m", "max": 5},
				map[string]any{"duration": "1h", "max": 50},
			},
		}},
	}
}

func newClusterPluginRedis(t *testing.T) (*Plugin, *redis.Client) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := clustertest.New(redis.NewClient(&redis.Options{Addr: mr.Addr()}))
	t.Cleanup(func() { _ = rdb.Close() })
	return New(rdb, adapter.NewRegistry()), rdb
}

// A cluster-mode server only runs a script whose keys share a slot, so the
// dedupe key and every window counter of one subject must carry one hash tag.
func TestPlugin_MCP_PreResponse_ClusterModeCountsEveryWindow(t *testing.T) {
	p, rdb := newClusterPluginRedis(t)
	settings := multiWindowSettings("send_email")

	in := input(policy.StagePreResponse, settings, mcpReqWithToolCallID(mcpBody(t, "send_email"), "call_1"), nil)
	_, err := p.Execute(context.Background(), in)
	require.NoError(t, err)

	for w := 0; w < 2; w++ {
		val, err := rdb.Get(context.Background(), consumerKey("send_email", w)).Result()
		require.NoError(t, err, "window %d", w)
		assert.Equal(t, "1", val)
	}
	assert.EqualValues(t, 1, rdb.Exists(context.Background(), consumerDedupeKey("call_1")).Val())
}

func TestPlugin_PreRequest_ClusterModeCountsExecutedResultOnce(t *testing.T) {
	p, rdb := newClusterPluginRedis(t)
	settings := multiWindowSettings("send_email")
	req := openAIReq(openAIToolResults(t, tcSpec{"call_1", "send_email"}))

	for i := 0; i < 2; i++ {
		_, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, req, nil))
		require.NoError(t, err)
	}

	for w := 0; w < 2; w++ {
		val, err := rdb.Get(context.Background(), consumerKey("send_email", w)).Result()
		require.NoError(t, err, "window %d", w)
		assert.Equal(t, "1", val, "the dedupe slot must stop the replay")
	}
}
