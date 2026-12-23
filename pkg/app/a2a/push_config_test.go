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

package a2a_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/app/a2a"
	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stagePlugin is a policy plugin that runs at the given stages and lets
// everything through.
type stagePlugin struct{ stages []policy.Stage }

func (stagePlugin) Name() string                        { return "stage_stub" }
func (p stagePlugin) MandatoryStages() []policy.Stage   { return nil }
func (p stagePlugin) SupportedStages() []policy.Stage   { return p.stages }
func (stagePlugin) SupportedModes() []policy.Mode       { return []policy.Mode{policy.ModeEnforce} }
func (stagePlugin) ValidateConfig(map[string]any) error { return nil }
func (stagePlugin) MutatesRequestBody() bool            { return false }
func (stagePlugin) MutatesResponseBody() bool           { return false }
func (stagePlugin) MutatesMetadata() bool               { return false }
func (stagePlugin) SupportedProtocols() []appplugins.Protocol {
	return []appplugins.Protocol{appplugins.ProtocolLLM}
}
func (stagePlugin) Execute(context.Context, appplugins.ExecInput) (*appplugins.Result, error) {
	return nil, nil
}

// withPolicyAt gives the harness's consumer one enabled policy at stage,
// compiled into its plan as the gateway does.
func withPolicyAt(t *testing.T, h *harness, stage policy.Stage) {
	t.Helper()
	reg := appplugins.NewRegistry()
	require.NoError(t, reg.Register(stagePlugin{stages: []policy.Stage{stage}}))
	h.consumer.Policies = []*policy.Policy{{ID: ids.New[ids.PolicyKind](), Slug: "stage_stub", Name: "stub", Enabled: true, Stages: []policy.Stage{stage}, Mode: policy.ModeEnforce}}
	h.consumer.PolicyPlan = appplugins.NewInertStagePlan(reg, h.consumer.Policies, slog.New(slog.DiscardHandler))
}

func configurationSent(t *testing.T, body []byte) map[string]json.RawMessage {
	t.Helper()
	var sent struct {
		Params struct {
			Configuration map[string]json.RawMessage `json:"configuration"`
		} `json:"params"`
	}
	require.NoError(t, json.Unmarshal(body, &sent))
	return sent.Params.Configuration
}

// A consumer whose policies read the agent's answers gets them through the
// gateway: the push notification settings of a send call are not forwarded,
// and the rest of the call is.
func TestForwarderKeepsAnswersOnTheGatewayWithResponsePolicies(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		v      a2a.Version
		params string
	}{
		"0.3":       {a2a.Version03, `{"message":{"kind":"message","messageId":"m-1","role":"user","parts":[{"kind":"text","text":"hi <b>"}]},"configuration":{"blocking":false,"historyLength":2,"pushNotificationConfig":{"url":"https://hook.example.com"}}}`},
		"0.3 snake": {a2a.Version03, `{"message":{"kind":"message","messageId":"m-1","role":"user","parts":[{"kind":"text","text":"hi <b>"}]},"configuration":{"blocking":false,"historyLength":2,"push_notification_config":{"url":"https://hook.example.com"}}}`},
		"1.0":       {a2a.Version10, `{"message":{"messageId":"m-1","role":"ROLE_USER","parts":[{"text":"hi <b>"}]},"configuration":{"blocking":false,"historyLength":2,"pushNotificationConfig":{"url":"https://hook.example.com"}}}`},
		"1.0 task":  {a2a.Version10, `{"message":{"messageId":"m-1","role":"ROLE_USER","parts":[{"text":"hi <b>"}]},"configuration":{"blocking":false,"historyLength":2,"taskPushNotificationConfig":{"url":"https://hook.example.com"}}}`},
	}
	for name, tc := range cases {
		ag := newAgent(t, answer(readFixture(t, versions[tc.v]+".send.response.json")))
		h := newHarness(t, tc.v, ag.URL, allow)
		withPolicyAt(t, h, policy.StagePreResponse)
		method := "message/send"
		if tc.v == a2a.Version10 {
			method = "SendMessage"
		}

		_, rpcErr := h.send(t, rpcRequest(method, tc.params), nil)
		require.Nil(t, rpcErr, name)

		require.Equal(t, 1, ag.calls(), name)
		_, body := ag.request(0)
		cfg := configurationSent(t, body)
		assert.Len(t, cfg, 2, "%s: %s", name, body)
		assert.JSONEq(t, `false`, string(cfg["blocking"]), name)
		assert.JSONEq(t, `2`, string(cfg["historyLength"]), name)
		assert.Contains(t, string(body), `"hi <b>"`, name)
	}
}

// The gateway answers the methods that set push notifications itself, with
// or without policies, and never calls the agent.
func TestForwarderRefusesPushNotificationSettingsWithResponsePolicies(t *testing.T) {
	t.Parallel()
	ag := newAgent(t, answer(nil))
	h := newHarness(t, a2a.Version03, ag.URL, allow)
	withPolicyAt(t, h, policy.StagePreResponse)
	_, rpcErr := h.forwarder.Prepare(context.Background(), h.call(t, rpcRequest("tasks/pushNotificationConfig/set", `{"taskId":"t","pushNotificationConfig":{"url":"https://hook.example.com"}}`), nil))
	require.NotNil(t, rpcErr)
	assert.Equal(t, a2a.CodePushNotificationNotSupported, rpcErr.Code)
	assert.Zero(t, ag.calls())
}

// Without a policy that reads the answers, or without push notification
// settings, a send call reaches the agent as the caller wrote it.
func TestForwarderSendsTheCallAsItIsWithoutResponsePolicies(t *testing.T) {
	t.Parallel()
	withPush := rpcRequest("message/send", `{"message":{"kind":"message","messageId":"m-1","role":"user","parts":[{"kind":"text","text":"hi"}]},"configuration":{"blocking":false,"pushNotificationConfig":{"url":"https://hook.example.com"}}}`)
	withoutPush := rpcRequest("message/send", `{"message":{"kind":"message","messageId":"m-1","role":"user","parts":[{"kind":"text","text":"hi"}]},"configuration":{"blocking":false,"historyLength":2}}`)
	cases := map[string]struct {
		stage policy.Stage
		body  []byte
	}{
		"no policy":                       {"", withPush},
		"request policy":                  {policy.StagePreRequest, withPush},
		"response policy, no push config": {policy.StagePreResponse, withoutPush},
	}
	for name, tc := range cases {
		ag := newAgent(t, answer(readFixture(t, "v03.send.response.json")))
		h := newHarness(t, a2a.Version03, ag.URL, allow)
		if tc.stage != "" {
			withPolicyAt(t, h, tc.stage)
		}
		_, rpcErr := h.send(t, tc.body, nil)
		require.Nil(t, rpcErr, name)
		_, got := ag.request(0)
		assert.Equal(t, tc.body, got, name)
	}
}
