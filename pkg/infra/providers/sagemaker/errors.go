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

package sagemaker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/aws/aws-sdk-go-v2/service/sagemakerruntime/types"
	smithy "github.com/aws/smithy-go"
)

// accountIDPattern matches the AWS account ID SageMaker writes into messages
// such as "Endpoint x of account <id> not found". The account is the
// registry owner's, not the caller's, so it never reaches the client.
var accountIDPattern = regexp.MustCompile(`\b[0-9]{12}\b`)

// linkPattern matches the URIs AWS writes into messages: console links to the
// registry account's CloudWatch log group, and s3:// locations of model data.
var linkPattern = regexp.MustCompile(`\b[a-zA-Z][a-zA-Z0-9+.-]*://\S+`)

const (
	redactedAccount           = "[account]"
	redactedLink              = "[link]"
	notFoundMessage           = "sagemaker: the endpoint or inference component was not found"
	credentialsRefusedMessage = "sagemaker: AWS rejected the registry's credentials" // #nosec G101 -- error message, not a credential
	accessDeniedMessage       = "sagemaker: the registry's AWS identity is not allowed to invoke this endpoint"
	credentialsFailedMessage  = "sagemaker: could not obtain the registry's AWS credentials"
	noCapacityMessage         = "sagemaker: the inference component has no capacity yet; retry once it scales up"
	stsServiceID              = "STS"

	// maxRelayedMessage bounds a container's own error text, which can be a
	// multi-kilobyte stack trace, before it reaches the caller.
	maxRelayedMessage = 1024
)

// backendError maps an InvokeEndpoint error to the BackendError the proxy
// relays, with an OpenAI error envelope. Errors that never reached SageMaker
// are returned wrapped, as transport failures.
func backendError(err error) error {
	var modelErr *types.ModelError
	if errors.As(err, &modelErr) {
		return modelBackendError(modelErr)
	}

	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		if credentialRetrievalFailed(err) {
			// The cause (IMDS, web identity, STS) is kept for the gateway's
			// logs, as Azure and Vertex do; the proxy shows callers a fixed
			// message.
			return fmt.Errorf("%w: %s: %w", registry.ErrCredentialAcquisition, credentialsFailedMessage, err)
		}
		return fmt.Errorf("sagemaker: invoke endpoint: %w", err)
	}
	status := apiErrorStatus(apiErr, err)
	if fromSTS(err) {
		status = stsStatus(status)
		return registry.NewBackendError(status, adapter.EncodeOpenAIGatewayError(status, apiErr.ErrorCode(), stsErrorMessage(status)))
	}
	return registry.NewBackendError(status, adapter.EncodeOpenAIGatewayError(status, apiErr.ErrorCode(), apiErrorMessage(status, apiErr)))
}

// credentialRetrievalFailed reports whether the SDK failed to obtain the
// registry's credentials before it sent anything: the request signer's
// identity lookup fails with "get identity".
func credentialRetrievalFailed(err error) bool {
	return strings.Contains(err.Error(), "get identity:")
}

// fromSTS reports whether err came from fetching the registry's credentials
// (an STS AssumeRole or web-identity call) rather than from SageMaker itself.
// STS messages name the configured role and the cluster's identity provider.
func fromSTS(err error) bool {
	for e := err; e != nil; e = errors.Unwrap(e) {
		if op, ok := e.(*smithy.OperationError); ok && op.Service() == stsServiceID {
			return true
		}
	}
	return false
}

// stsStatus keeps the STS statuses the proxy acts on: 401 and 403 make it
// re-read referenced credentials, and 429 and 5xx are retryable. Any other
// failure to obtain credentials is the registry's configuration, not the
// caller's request, so it becomes a 502 rather than a 4xx.
func stsStatus(status int) int {
	switch {
	case status == http.StatusUnauthorized, status == http.StatusForbidden,
		status == http.StatusTooManyRequests, status >= http.StatusInternalServerError:
		return status
	}
	return http.StatusBadGateway
}

func stsErrorMessage(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return credentialsRefusedMessage
	case http.StatusForbidden:
		return accessDeniedMessage
	}
	return credentialsFailedMessage
}

// apiErrorMessage is the message a caller sees for an AWS error. When AWS
// refuses a credential, denies a call or cannot find the endpoint, its text
// names IAM roles and resources of the registry's account, so those get a
// fixed message instead.
func apiErrorMessage(status int, apiErr smithy.APIError) string {
	switch status {
	case http.StatusUnauthorized:
		return credentialsRefusedMessage
	case http.StatusForbidden:
		return accessDeniedMessage
	case http.StatusNotFound:
		return notFoundMessage
	}
	if noCapacityText(apiErr.ErrorMessage()) {
		return noCapacityMessage
	}
	return redact(apiErr.ErrorMessage())
}

// modelBackendError relays an error the container itself returned, which
// SageMaker wraps as a 424 ModelError. Only a 4xx or 5xx from the container is
// kept, and any other status becomes a 502. A 401 or 403 from the container is
// about the container, not the registry's AWS credentials, so it becomes a 502
// and does not make the proxy re-read the credentials.
//
// An invocation that timed out (SageMaker says so, with status 0) is returned
// as a timeout rather than a status: the container ran, and was billed, for the
// whole invocation timeout, and the proxy sends a 408 or a 5xx to the same
// endpoint again. A timeout is never retried there; it may still fail over as
// the consumer's timeout trigger allows.
func modelBackendError(e *types.ModelError) error {
	original := ""
	if e.OriginalMessage != nil {
		original = strings.TrimSpace(*e.OriginalMessage)
	}
	if invocationTimedOut(e, original) {
		return errInvocationTimedOut
	}
	status := modelErrorStatus(e)
	if isOpenAIErrorBody(original) {
		return registry.NewBackendError(status, []byte(original))
	}
	if inner, innerStatus, ok := unwrapLMIError(original); ok {
		original = inner
		if innerStatus != 0 {
			status = containerStatus(innerStatus)
		}
	}
	message := original
	if message == "" {
		message = e.ErrorMessage()
	}
	return registry.NewBackendError(status, adapter.EncodeOpenAIGatewayError(status, e.ErrorCode(), truncate(redact(message), maxRelayedMessage)))
}

// truncate cuts s to at most n bytes on a rune boundary.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// lmiErrorInfo matches the ErrorInfo the DJL LMI container prints for an
// error vLLM raised: a message, the error type, a param and the status code,
// as in ErrorInfo(message="...", type='BadRequestError', ...).
var lmiErrorInfo = regexp.MustCompile(`(?s)ErrorInfo\(message="(.*)", type='[A-Za-z]*', param=[^,]*, code=(\d{3})\)`)

// unwrapLMIError reads an error the DJL LMI container wraps as
// {"error": "<text>", "code": N}. N is the container's own 500 even when vLLM
// rejected the request, so a request that can never succeed would be retried
// and failed over; the status and message vLLM chose are inside the text. It
// returns the inner message, and the inner status when the text carries one.
func unwrapLMIError(original string) (message string, status int, ok bool) {
	var body struct {
		Error *string         `json:"error"`
		Code  json.RawMessage `json:"code"`
	}
	if json.Unmarshal([]byte(original), &body) != nil || body.Error == nil || *body.Error == "" || len(body.Code) == 0 {
		return "", 0, false
	}
	m := lmiErrorInfo.FindStringSubmatch(*body.Error)
	if m == nil {
		return *body.Error, 0, true
	}
	code, err := strconv.Atoi(m[2])
	if err != nil || !isErrorStatus(code) {
		code = 0
	}
	return strings.TrimSuffix(strings.TrimSpace(m[1]), " None"), code, true
}

// containerStatus is the status relayed for one the container chose: a 401 or
// 403 is about the container, not the registry's AWS credentials, so it must
// not make the proxy re-read them.
func containerStatus(code int) int {
	if code == http.StatusUnauthorized || code == http.StatusForbidden {
		return http.StatusBadGateway
	}
	return code
}

// errInvocationTimedOut wraps context.DeadlineExceeded, so the proxy reports
// an upstream timeout (504) and does not call the same endpoint again.
var errInvocationTimedOut = fmt.Errorf("sagemaker: the endpoint did not answer within its invocation timeout: %w", context.DeadlineExceeded)

func originalStatus(e *types.ModelError) int {
	if e.OriginalStatusCode == nil {
		return -1
	}
	return int(*e.OriginalStatusCode)
}

// invocationTimedOut reports an invocation SageMaker stopped waiting for: no
// error status, and a message saying it timed out. A status 0 without that
// text (a container that crashed or closed the connection) is a 502, which the
// proxy may retry.
func invocationTimedOut(e *types.ModelError, original string) bool {
	if isErrorStatus(originalStatus(e)) {
		return false
	}
	return timedOut(e.ErrorMessage()) || timedOut(original)
}

func modelErrorStatus(e *types.ModelError) int {
	switch code := originalStatus(e); {
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return http.StatusBadGateway
	case isErrorStatus(code):
		return code
	default:
		return http.StatusBadGateway
	}
}

func isErrorStatus(code int) bool {
	return code >= http.StatusBadRequest && code <= 599
}

func timedOut(message string) bool {
	return strings.Contains(strings.ToLower(message), "timed out")
}

func apiErrorStatus(apiErr smithy.APIError, err error) int {
	switch apiErr.ErrorCode() {
	case "InvalidClientTokenId", "SignatureDoesNotMatch", "UnrecognizedClientException",
		"ExpiredToken", "ExpiredTokenException", "InvalidSignatureException", "AuthFailure":
		return http.StatusUnauthorized
	case "AccessDenied", "AccessDeniedException":
		return http.StatusForbidden
	case "ValidationError":
		switch message := apiErr.ErrorMessage(); {
		case notFoundText(message):
			return http.StatusNotFound
		case noCapacityText(message):
			// A scaled-to-zero inference component answers this while it
			// scales out: retryable, so the proxy may retry or fail over.
			return http.StatusServiceUnavailable
		}
		return http.StatusBadRequest
	case "ModelNotReadyException", "ThrottlingException", "Throttling":
		return http.StatusTooManyRequests
	case "ServiceUnavailable":
		return http.StatusServiceUnavailable
	case "InternalFailure", "InternalDependencyException":
		return http.StatusBadGateway
	}
	var statusErr interface{ HTTPStatusCode() int }
	if errors.As(err, &statusErr) && isErrorStatus(statusErr.HTTPStatusCode()) {
		return statusErr.HTTPStatusCode()
	}
	return http.StatusBadGateway
}

// notFoundText recognises SageMaker's "not found" answers: the runtime's
// "Endpoint x of account y not found" and the control plane's "Could not find
// endpoint". They may name an inference component as well as an endpoint.
func notFoundText(message string) bool {
	m := strings.ToLower(message)
	return strings.Contains(m, "not found") || strings.Contains(m, "could not find")
}

func noCapacityText(message string) bool {
	return strings.Contains(strings.ToLower(message), "no capacity")
}

func isOpenAIErrorBody(body string) bool {
	var probe struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal([]byte(body), &probe) != nil || len(probe.Error) == 0 {
		return false
	}
	var obj map[string]json.RawMessage
	return json.Unmarshal(probe.Error, &obj) == nil
}

func redact(message string) string {
	message = linkPattern.ReplaceAllString(message, redactedLink)
	return accountIDPattern.ReplaceAllString(message, redactedAccount)
}
