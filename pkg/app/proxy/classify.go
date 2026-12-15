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
	"context"
	"errors"
	"net"
	"net/http"

	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
)

type Outcome int

const (
	OutcomeSuccess Outcome = iota

	OutcomeRetryable

	OutcomeTerminal
)

func (o Outcome) String() string {
	switch o {
	case OutcomeSuccess:
		return "success"
	case OutcomeRetryable:
		return "retryable"
	case OutcomeTerminal:
		return "terminal"
	default:
		return "unknown"
	}
}

type fallbackTriggers struct {
	http5xx         bool
	http429         bool
	timeout         bool
	providerError   bool
	pluginRejection bool
}

func triggersFrom(fb *consumerdomain.Fallback) fallbackTriggers {
	if fb == nil || !fb.Enabled {
		return fallbackTriggers{}
	}
	return fallbackTriggers{
		http5xx:         fb.HasTrigger(consumerdomain.TriggerHTTP5xx),
		http429:         fb.HasTrigger(consumerdomain.TriggerHTTP429),
		timeout:         fb.HasTrigger(consumerdomain.TriggerTimeout),
		providerError:   fb.HasTrigger(consumerdomain.TriggerProviderError),
		pluginRejection: fb.HasTrigger(consumerdomain.TriggerPluginReject),
	}
}

type failureKind int

const (
	failureNone failureKind = iota
	failureHTTP5xx
	failureHTTP429
	failureTimeout
	failureProviderError
	failurePluginRejection
)

func classifyFailure(resp *ProviderResponse, err error) failureKind {
	if err != nil {
		if isTimeoutError(err) {
			return failureTimeout
		}
		return failureHTTP5xx
	}
	if resp == nil {
		return failureHTTP5xx
	}
	switch {
	case resp.StatusCode == http.StatusRequestTimeout:
		return failureTimeout
	case resp.StatusCode == http.StatusTooManyRequests:
		return failureHTTP429
	case resp.StatusCode >= http.StatusInternalServerError:
		return failureHTTP5xx
	case resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices:
		return failureProviderError
	default:
		return failureNone
	}
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func (t fallbackTriggers) allowsFallback(kind failureKind) bool {
	switch kind {
	case failureHTTP5xx:
		return t.http5xx
	case failureHTTP429:
		return t.http429
	case failureTimeout:
		return t.timeout
	case failureProviderError:
		return t.providerError
	case failurePluginRejection:
		return t.pluginRejection
	default:
		return false
	}
}

// requestRejectedByGateway reports an error the gateway raised about the
// request itself, before or instead of calling the provider.
func requestRejectedByGateway(err error) bool {
	return errors.Is(err, ErrModelNotAllowed) ||
		errors.Is(err, ErrInvalidRequestPayload) ||
		errors.Is(err, ErrCapabilityNotSupported) ||
		errors.Is(err, ErrModelNotChatCapable) ||
		errors.Is(err, ErrContextWindowExceeded)
}

func classifyOutcome(resp *ProviderResponse, err error, triggers fallbackTriggers) Outcome {
	if err != nil {
		if requestRejectedByGateway(err) || errors.Is(err, registrydomain.ErrCredentialAcquisition) {
			return OutcomeTerminal
		}
		return OutcomeRetryable
	}
	if resp == nil {
		return OutcomeRetryable
	}
	if resp.Stream != nil {
		return OutcomeSuccess
	}
	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		if triggers.providerError && responseCarriesProviderError(resp) {
			return OutcomeRetryable
		}
		return OutcomeSuccess
	}
	if backendFailureStatus(resp.StatusCode) {
		return OutcomeRetryable
	}
	return OutcomeTerminal
}

func backendFailureStatus(statusCode int) bool {
	if statusCode >= http.StatusInternalServerError {
		return true
	}
	switch statusCode {
	case http.StatusTooManyRequests, http.StatusRequestTimeout:
		return true
	default:
		return false
	}
}
