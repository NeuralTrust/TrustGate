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

package proxy

import (
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

// WithInBandUpstreamError marks resp as a stream whose upstream sent an
// in-band error of the given cause, as adaptStream records one, for tests
// outside the package.
func WithInBandUpstreamError(resp *ProviderResponse, cause string) *ProviderResponse {
	resp.ending = &streamEnding{upstream: &adapter.UpstreamStreamError{Type: cause, Cause: cause}}
	return resp
}

// BreakerResult is how the circuit breaker reads a buffered answer from a
// registry that uses its own credential, for tests outside the package.
func BreakerResult(resp *ProviderResponse) routingdomain.CallResult {
	return callResult(resp, nil, callTraits{})
}
