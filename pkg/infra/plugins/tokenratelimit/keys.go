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

import "strconv"

const (
	counterKeyPrefix = "trl"

	measureTokensTotal  = unitTokens + ":" + countingTotal
	measureTokensInput  = unitTokens + ":" + countingInput
	measureTokensOutput = unitTokens + ":" + countingOutput
)

type counterBase struct {
	key      string
	legacy   string
	policyID string
	measure  string
}

// newCounterBase takes the group_by partition suffix
// (appplugins.GroupBy.KeySuffix), "" for the shared counter.
func newCounterBase(cfg *config, cfgID, dimension, subject, partition string) counterBase {
	measure := counterMeasure(cfg)
	return counterBase{
		key:      aggregateKey(cfgID, measure, dimension, subject, partition),
		legacy:   legacyAggregateKey(cfgID, dimension, subject, partition),
		policyID: cfgID,
		measure:  measure,
	}
}

// counterMeasure leaves counting out of a dollar budget: it only picks tokens.
func counterMeasure(cfg *config) string {
	if cfg.Unit == unitDollars {
		return unitDollars
	}
	switch cfg.Counting {
	case countingInput:
		return measureTokensInput
	case countingOutput:
		return measureTokensOutput
	default:
		return measureTokensTotal
	}
}

// aggregateKey is the counter of one scope subject in one measure, followed by
// the group_by partition suffix.
func aggregateKey(cfgID, measure, dimension, subject, partition string) string {
	return counterKeyPrefix + ":" + cfgID + ":" + measure + ":" + dimension + ":" + subject + partition
}

func legacyAggregateKey(cfgID, dimension, subject, partition string) string {
	return counterKeyPrefix + ":" + cfgID + ":" + dimension + ":" + subject + partition
}

// rollingKey names a rolling window by its length, so editing the length
// starts a fresh counter.
func rollingKey(base string, windowSec int) string {
	return base + ":w:" + strconv.Itoa(windowSec)
}

func periodKey(base, period string) string {
	return base + ":p:" + period
}

func modelKey(base, slug string) string {
	return base + ":model:" + slug
}
