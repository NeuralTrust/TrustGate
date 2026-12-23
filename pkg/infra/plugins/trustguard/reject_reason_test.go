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

package trustguard

import (
	"cmp"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
)

const runawayText = "Runaway stopped this: Bash was called 5 times in a row with the same arguments."

func controlFinding(plugin, action, reason string) GuardFinding {
	return GuardFinding{
		Source:   &GuardFindingSource{Kind: "control", Plugin: plugin},
		Signal:   &GuardFindingSignal{Type: plugin, Confidence: 1},
		Outcome:  &GuardFindingOutcome{Action: action},
		Evidence: map[string]any{"reason": reason, "tool": "Bash"},
	}
}

func TestBlockMessageFromTheControlsReason(t *testing.T) {
	t.Parallel()

	const generic = "Request blocked by security policy: runaway_execution."
	notExecuted := controlFinding("runaway_execution", statusBlock, "partial_block")
	notExecuted.NotExecuted = true
	failedOpen := notExecuted
	failedOpen.Outcome = nil
	tooLarge := controlFinding("toxicity", statusBlock, "internal_code")
	tooLarge.Signal, tooLarge.NotExecuted = &GuardFindingSignal{Type: "guard_payload_too_large"}, true
	surerReport := controlFinding("runaway_execution", statusReport, runawayText)
	jailbreak := controlFinding("jailbreak", statusBlock, "")
	jailbreak.Signal.Confidence = 0.93
	noOutcome := controlFinding("runaway_execution", statusBlock, runawayText)
	noOutcome.Outcome = nil
	noSource := GuardFinding{Outcome: &GuardFindingOutcome{Action: statusBlock}, Evidence: map[string]any{"reason": runawayText}}
	notText := controlFinding("runaway_execution", statusBlock, "")
	notText.Evidence["reason"] = 7

	tests := []struct {
		name     string
		status   string
		findings []GuardFinding
		message  string
		reason   string
		explains bool
		code     errcode.Code
	}{
		{name: "block", status: statusBlock, message: runawayText, reason: "runaway_execution", explains: true,
			findings: []GuardFinding{controlFinding("runaway_execution", statusBlock, " "+runawayText+"\n")}},
		{name: "ask", status: statusAsk, message: runawayText, reason: "runaway_execution", explains: true,
			findings: []GuardFinding{controlFinding("runaway_execution", statusAsk, runawayText)}},
		{name: "after a finding that did not block", status: statusBlock, message: runawayText, reason: "runaway_execution", explains: true,
			findings: []GuardFinding{controlFinding("jailbreak", statusReport, ""), controlFinding("runaway_execution", statusBlock, runawayText)}},
		{name: "blocked by another control", status: statusBlock, message: "Request blocked by security policy: jailbreak.", reason: "jailbreak", code: errcode.PromptInjection,
			findings: []GuardFinding{controlFinding("jailbreak", statusBlock, ""), controlFinding("runaway_execution", statusReport, runawayText)}},
		{name: "reason not written for the caller", status: statusBlock, message: "Request blocked by security policy: kill_switch.", reason: "kill_switch",
			findings: []GuardFinding{controlFinding("kill_switch", statusBlock, "kill switch on agent asset Payroll")}},
		{name: "blocked with another control", status: statusBlock, message: runawayText, reason: "runaway_execution", explains: true,
			findings: []GuardFinding{controlFinding("jailbreak", statusBlock, ""), controlFinding("runaway_execution", statusBlock, runawayText)}},
		{name: "two reasons", status: statusBlock, message: runawayText, reason: "runaway_execution", explains: true,
			findings: []GuardFinding{controlFinding("runaway_execution", statusBlock, runawayText), controlFinding("runaway_execution", statusBlock, "another")}},
		{name: "blocked by another control less sure than the report", status: statusBlock, message: "Request blocked by security policy: jailbreak.", reason: "jailbreak", code: errcode.PromptInjection,
			findings: []GuardFinding{surerReport, jailbreak}},
		{name: "not executed", status: statusBlock, message: generic, reason: "runaway_execution", findings: []GuardFinding{notExecuted}},
		{name: "not executed and failed open", status: statusBlock, message: blockMessage, findings: []GuardFinding{failedOpen}},
		{name: "refused without running", status: statusBlock, message: "Request blocked by security policy: guard_payload_too_large.", reason: "guard_payload_too_large",
			findings: []GuardFinding{tooLarge}},
		{name: "refused without running beside a report", status: statusBlock, message: "Request blocked by security policy: guard_payload_too_large.", reason: "guard_payload_too_large",
			findings: []GuardFinding{surerReport, tooLarge}},
		{name: "not executed beside a block", status: statusBlock, message: "Request blocked by security policy: pii.", reason: "pii", code: errcode.PIIDetected,
			findings: []GuardFinding{notExecuted, controlFinding("pii", statusBlock, "")}},
		{name: "no outcome", status: statusBlock, message: generic, reason: "runaway_execution", findings: []GuardFinding{noOutcome}},
		{name: "blank reason", status: statusBlock, message: generic, reason: "runaway_execution",
			findings: []GuardFinding{controlFinding("runaway_execution", statusBlock, "  ")}},
		{name: "reason is not text", status: statusBlock, message: generic, reason: "runaway_execution", findings: []GuardFinding{notText}},
		{name: "no source", status: statusBlock, message: blockMessage, findings: []GuardFinding{noSource}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			resp := &GuardResponse{Status: tt.status, Findings: tt.findings}
			pe := blockError(resp, directionInput)

			assert.Equal(t, http.StatusForbidden, pe.StatusCode)
			assert.Equal(t, tt.message, pe.Message)
			assert.Equal(t, tt.explains, pe.ClientEnvelope)
			assert.Equal(t, cmp.Or(tt.code, errcode.PolicyBlocked), pe.ErrorCode)
			var body struct {
				Message string `json:"message"`
				Reason  string `json:"reason"`
			}
			require.NoError(t, json.Unmarshal(pe.Body, &body))
			assert.Equal(t, tt.message, body.Message)
			assert.Equal(t, tt.reason, body.Reason)
			assert.NotContains(t, string(pe.Body), "Payroll")
			assert.NotContains(t, string(pe.Body), "partial_block")
			assert.NotContains(t, string(pe.Body), "internal_code")
		})
	}
}

// TestFindingWireContract pins the JSON names TrustGuard answers with, which the
// tests that build a GuardFinding cannot check, and the key telemetry records.
func TestFindingWireContract(t *testing.T) {
	t.Parallel()

	const finding = `{"source":{"kind":"control","plugin":"runaway_execution"},"signal":{"type":"runaway_execution"},
		"outcome":{"action":"block"},"evidence":{"reason":"stop calling run"}`
	tests := []struct {
		name        string
		finding     string
		message     string
		notExecuted bool
	}{
		{name: "executed", finding: finding + `}`, message: "stop calling run"},
		{name: "not executed", finding: finding + `,"not_executed":true}`, message: "Request blocked by security policy: runaway_execution.", notExecuted: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var resp GuardResponse
			require.NoError(t, json.Unmarshal([]byte(`{"status":"block","findings":[`+tt.finding+`]}`), &resp))
			pe := blockError(&resp, directionInput)
			assert.Equal(t, tt.message, pe.Message)
			assert.Equal(t, !tt.notExecuted, pe.ClientEnvelope)

			extras, err := json.Marshal(guardData{Findings: resp.Findings})
			require.NoError(t, err)
			assert.Equal(t, tt.notExecuted, strings.Contains(string(extras), `"not_executed":true`))
		})
	}
}

func TestBlockWithoutAResponseIsNotExplained(t *testing.T) {
	t.Parallel()

	pe := blockError(nil, directionInput)
	assert.Equal(t, blockMessage, pe.Message)
	assert.False(t, pe.ClientEnvelope)
}

func TestStreamedBlockCarriesTheControlsReason(t *testing.T) {
	t.Parallel()

	resp := GuardResponse{Status: statusBlock, Findings: []GuardFinding{controlFinding("runaway_execution", statusBlock, runawayText)}}
	_, verdict := inspectVerdict(t, policy.ModeEnforce, appplugins.StreamSegment{Seq: 1, Accumulated: "working on it"}, resp)
	assert.True(t, verdict.Block)
	assert.Equal(t, runawayText, verdict.Message)
}
