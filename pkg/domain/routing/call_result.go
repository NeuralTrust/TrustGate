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

package routing

import "time"

// CallResultKind says what one upstream call tells about the health of the
// route it went to.
type CallResultKind uint8

const (
	// CallNeutral says nothing known about the route: the answer depends on
	// the request or on the caller's own credential, or the error is not one
	// the route is known to cause.
	CallNeutral CallResultKind = iota
	// CallSuccess is an answer that shows the route is serving.
	CallSuccess
	// CallFailure is an answer that shows the route is not serving, such as a
	// server error, a rate limit on the route's own credential or a provider
	// that could not be reached in time. The proxy decides which answers are
	// which.
	CallFailure
)

// CallResult is the outcome of one upstream call as the circuit breaker reads
// it, from the raw status and error rather than from the consumer's fallback
// triggers. RetryAfter is set only on a rate-limited failure whose provider
// said how long to wait. Probe is the token the breaker gave the call when it
// let it through to an ejected route, zero for an ordinary call: while a route
// is out, only a probe's result decides whether it comes back. SentAt is when
// the call was sent, zero when unknown: a failure sent before the route was
// last readmitted says nothing about the route as it is now.
type CallResult struct {
	Kind       CallResultKind
	RetryAfter time.Duration
	Probe      uint64
	SentAt     time.Time
}
