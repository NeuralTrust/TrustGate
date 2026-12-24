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

type TokenRateLimiterData struct {
	Stage            string `json:"stage"`
	CounterKey       string `json:"counter_key"`
	Provider         string `json:"provider,omitempty"`
	Model            string `json:"model,omitempty"`
	WindowUnit       string `json:"window_unit"`
	WindowMax        int    `json:"window_max"`
	TokensConsumed   int    `json:"tokens_consumed"`
	TokensActual     int    `json:"tokens_actual,omitempty"`
	TokensRemaining  int    `json:"tokens_remaining"`
	LimitExceeded    bool   `json:"limit_exceeded"`
	Unit             string `json:"unit,omitempty"`
	CostMicroUSD     int64  `json:"cost_micro_usd,omitempty"`
	ConsumedMicroUSD int64  `json:"consumed_micro_usd,omitempty"`
	Unpriced         bool   `json:"unpriced,omitempty"`
	// MemberUnpriced marks a group member's call whose own model has no
	// price at charge time, charged at the price of another model name of the request (the
	// client's or the one the provider reported).
	MemberUnpriced   bool    `json:"member_unpriced,omitempty"`
	CostCapViolation bool    `json:"cost_cap_violation,omitempty"`
	UnknownModel     bool    `json:"unknown_model,omitempty"`
	InputPricePer1k  float64 `json:"input_price_per_1k,omitempty"`
	OutputPricePer1k float64 `json:"output_price_per_1k,omitempty"`
	MaxInputPer1k    float64 `json:"max_input_per_1k,omitempty"`
	MaxOutputPer1k   float64 `json:"max_output_per_1k,omitempty"`
	// FailureReason, FailureDetail and FailureErrorClass are set only on a
	// failed_open or failed_closed decision: the counter store (Redis) could
	// not be read or written. FailureReason is always
	// appplugins.FailureCounterUnavailable; FailureDetail names which call
	// failed ("read_counter", "reserve_tokens", "record_tokens" or
	// "record_cost"); FailureErrorClass is appplugins.CounterErrorClass of the
	// error.
	FailureReason     string `json:"failure_reason,omitempty"`
	FailureDetail     string `json:"failure_detail,omitempty"`
	FailureErrorClass string `json:"failure_error_class,omitempty"`
	// GroupBy, GroupByHeader, GroupByClaim and GroupByValue name the group_by
	// counter the request was counted in (appplugins.PartitionTelemetry):
	// header, subject or claim, what it reads, and the value counted under.
	// GroupByValueWithheld marks a credential header, whose value is never
	// recorded, here or in CounterKey.
	GroupBy              string `json:"group_by,omitempty"`
	GroupByHeader        string `json:"group_by_header,omitempty"`
	GroupByClaim         string `json:"group_by_claim,omitempty"`
	GroupByValue         string `json:"group_by_value,omitempty"`
	GroupByValueWithheld bool   `json:"group_by_value_withheld,omitempty"`
}
