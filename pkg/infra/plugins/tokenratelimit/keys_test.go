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

package tokenratelimit

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAggregateKey(t *testing.T) {
	tests := []struct {
		name      string
		cfgID     string
		measure   string
		dimension string
		subject   string
		partition string
		want      string
	}{
		{
			name:      "global no header",
			cfgID:     "cfg-1",
			measure:   "tokens:total",
			dimension: "global",
			subject:   "gw-1",
			want:      "trl:cfg-1:tokens:total:global:gw-1",
		},
		{
			name:      "consumer dollars",
			cfgID:     "cfg-1",
			measure:   "dollars",
			dimension: "consumer",
			subject:   "co-9",
			want:      "trl:cfg-1:dollars:consumer:co-9",
		},
		{
			name:      "with group_by partition",
			cfgID:     "cfg-2",
			measure:   "tokens:input",
			dimension: "consumer",
			subject:   "co-9",
			partition: ":hdr:user-1",
			want:      "trl:cfg-2:tokens:input:consumer:co-9:hdr:user-1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := aggregateKey(tt.cfgID, tt.measure, tt.dimension, tt.subject, tt.partition)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestLegacyAggregateKey(t *testing.T) {
	assert.Equal(t, "trl:cfg-1:global:gw-1", legacyAggregateKey("cfg-1", "global", "gw-1", ""))
	assert.Equal(t, "trl:cfg-2:consumer:co-9:hdr:user-1", legacyAggregateKey("cfg-2", "consumer", "co-9", ":hdr:user-1"))
}

func TestCounterMeasure(t *testing.T) {
	tests := []struct {
		name string
		cfg  config
		want string
	}{
		{name: "tokens total", cfg: config{Unit: unitTokens, Counting: countingTotal}, want: "tokens:total"},
		{name: "tokens input", cfg: config{Unit: unitTokens, Counting: countingInput}, want: "tokens:input"},
		{name: "tokens output", cfg: config{Unit: unitTokens, Counting: countingOutput}, want: "tokens:output"},
		{name: "dollars ignore counting", cfg: config{Unit: unitDollars, Counting: countingInput}, want: "dollars"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, counterMeasure(&tt.cfg))
		})
	}
}

func TestNewCounterBase_MeasureChangesKeyNotLegacy(t *testing.T) {
	tokens := newCounterBase(&config{Unit: unitTokens, Counting: countingTotal}, "cfg-1", "global", "gw-1", "")
	dollars := newCounterBase(&config{Unit: unitDollars, Counting: countingTotal}, "cfg-1", "global", "gw-1", "")
	input := newCounterBase(&config{Unit: unitTokens, Counting: countingInput}, "cfg-1", "global", "gw-1", "")

	assert.NotEqual(t, tokens.key, dollars.key)
	assert.NotEqual(t, tokens.key, input.key)
	assert.Equal(t, tokens.legacy, dollars.legacy)
	assert.Equal(t, tokens.legacy, input.legacy)
}

func TestRollingKey(t *testing.T) {
	assert.Equal(t, "trl:cfg-1:tokens:total:global:gw-1:w:600", rollingKey("trl:cfg-1:tokens:total:global:gw-1", 600))
}

func TestModelKey(t *testing.T) {
	base := aggregateKey("cfg-1", "tokens:total", "consumer", "co-9", ":hdr:user-1")
	assert.Equal(t, "trl:cfg-1:tokens:total:consumer:co-9:hdr:user-1:model:gpt-5", modelKey(base, "gpt-5"))
	assert.Equal(t, "trl:cfg-1:tokens:total:consumer:co-9:hdr:user-1:model:claude-opus-*", modelKey(base, "claude-opus-*"))
}

func TestPeriodKey(t *testing.T) {
	tests := []struct {
		name    string
		subject string
		period  string
		model   string
		want    string
	}{
		{name: "owner month", subject: "owner:alice", period: "2026-10", want: "trl:cfg-1:dollars:key:owner:alice:p:2026-10"},
		{name: "owner day per model", subject: "owner:alice", period: "2026-10-02", model: "gpt-5", want: "trl:cfg-1:dollars:key:owner:alice:p:2026-10-02:model:gpt-5"},
		{name: "auth month per model", subject: "auth:auth-a", period: "2026-10", model: "claude-opus-*", want: "trl:cfg-1:dollars:key:auth:auth-a:p:2026-10:model:claude-opus-*"},
		{name: "escaped owner", subject: "owner:idp%3Aalice", period: "2026-10", model: "gpt-5", want: "trl:cfg-1:dollars:key:owner:idp%3Aalice:p:2026-10:model:gpt-5"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key := periodKey(aggregateKey("cfg-1", "dollars", partitionKey, tt.subject, ""), tt.period)
			if tt.model != "" {
				key = modelKey(key, tt.model)
			}
			assert.Equal(t, tt.want, key)
		})
	}
}
