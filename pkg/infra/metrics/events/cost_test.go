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

package events_test

import (
	"encoding/json"
	"regexp"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics/events"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCost_MarshalJSON_UsesDecimalNotation(t *testing.T) {
	cost := events.Cost{
		PromptUsd:     events.DecimalFloat(2.4e-6),
		CompletionUsd: events.DecimalFloat(1.44e-5),
		TotalUsd:      events.DecimalFloat(1.68e-5),
		Currency:      "USD",
	}

	data, err := json.Marshal(cost)
	require.NoError(t, err)

	s := string(data)
	scientific := regexp.MustCompile(`[0-9]e[+-]?[0-9]`)
	assert.False(t, scientific.MatchString(s), "cost JSON must not use scientific notation: %s", s)
	assert.JSONEq(t, `{
		"prompt_usd": 0.0000024,
		"completion_usd": 0.0000144,
		"total_usd": 0.0000168,
		"currency": "USD"
	}`, s)
}

func TestCost_MarshalJSON_SavingsUsesDecimalNotation(t *testing.T) {
	savings := events.DecimalFloat(2.4e-7)
	cost := events.Cost{
		PromptUsd:     events.DecimalFloat(2.4e-6),
		CompletionUsd: events.DecimalFloat(1.44e-5),
		TotalUsd:      events.DecimalFloat(1.68e-5),
		SavingsUsd:    &savings,
		Currency:      "USD",
	}

	data, err := json.Marshal(cost)
	require.NoError(t, err)

	s := string(data)
	scientific := regexp.MustCompile(`[0-9]e[+-]?[0-9]`)
	assert.False(t, scientific.MatchString(s), "cost JSON must not use scientific notation: %s", s)
	assert.JSONEq(t, `{
		"prompt_usd": 0.0000024,
		"completion_usd": 0.0000144,
		"total_usd": 0.0000168,
		"savings_usd": 0.00000024,
		"currency": "USD"
	}`, s)
}

func TestCost_MarshalJSON_KeepsZeroSavingsAndOmitsAbsent(t *testing.T) {
	zero := events.DecimalFloat(0)
	served, err := json.Marshal(events.Cost{Currency: "USD", SavingsUsd: &zero})
	require.NoError(t, err)
	assert.Contains(t, string(served), `"savings_usd":0`,
		"a request served by the top tier saved nothing, which is not the same as not knowing")

	notRouted, err := json.Marshal(events.Cost{Currency: "USD"})
	require.NoError(t, err)
	assert.NotContains(t, string(notRouted), "savings_usd")
}

func TestCost_MarshalJSON_SourceSavingsKeepZeroAndOmitAbsent(t *testing.T) {
	zero := events.DecimalFloat(0)
	saved := events.DecimalFloat(7.5e-4)
	data, err := json.Marshal(events.Cost{Currency: "USD", CompressionSavingsUsd: &saved, CacheSavingsUsd: &zero})
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"prompt_usd": 0,
		"completion_usd": 0,
		"total_usd": 0,
		"compression_savings_usd": 0.00075,
		"cache_savings_usd": 0,
		"currency": "USD"
	}`, string(data))

	none, err := json.Marshal(events.Cost{Currency: "USD"})
	require.NoError(t, err)
	assert.NotContains(t, string(none), "compression_savings_usd")
	assert.NotContains(t, string(none), "cache_savings_usd")
}
