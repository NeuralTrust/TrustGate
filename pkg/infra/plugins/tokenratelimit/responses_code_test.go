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

	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
)

func TestBudgetErrorsCarryTheirCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		code errcode.Code
		want errcode.Code
	}{
		{"token budget", budgetExceededError(unitTokens, partitionKey, "1m", nil, 1).ErrorCode, errcode.TokenLimitReached},
		{"dollar budget", budgetExceededError(unitDollars, partitionKey, "1m", nil, 1).ErrorCode, errcode.TokenLimitReached},
		{"store unavailable", budgetUnavailableError().ErrorCode, errcode.BudgetUnavailable},
		{"model unpriced", modelUnpricedError("m").ErrorCode, errcode.ModelUnpriced},
	}
	for _, tt := range tests {
		if tt.code != tt.want {
			t.Errorf("%s: ErrorCode = %q, want %q", tt.name, tt.code, tt.want)
		}
	}
}
