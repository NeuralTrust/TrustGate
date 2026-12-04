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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/aws/aws-sdk-go-v2/service/sagemakerruntime/types"
	smithy "github.com/aws/smithy-go"
)

// accountIDPattern matches the AWS account ID SageMaker writes into messages
// such as "Endpoint x of account <id> not found". The account is the
// registry owner's, not the caller's, so it never reaches the client.
var accountIDPattern = regexp.MustCompile(`\b[0-9]{12}\b`)

// linkPattern matches the console links AWS appends to messages, which point
// at the registry account's CloudWatch log group for the endpoint.
var linkPattern = regexp.MustCompile(`https?://\S+`)

const (
	redactedAccount           = "[account]"
	redactedLink              = "[link]"
	notFoundMessage           = "sagemaker: the endpoint or inference component was not found"
	credentialsRefusedMessage = "sagemaker: AWS rejected the registry's credentials"
	accessDeniedMessage       = "sagemaker: the registry's AWS identity is not allowed to invoke this endpoint"
	credentialsFailedMessage  = "sagemaker: could not obtain the registry's AWS credentials"
	stsServiceID              = "STS"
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
		return fmt.Errorf("sagemaker: invoke endpoint: %w", err)
	}
	status := apiErrorStatus(apiErr, err)
	if fromSTS(err) {
		status = stsStatus(status)
		return registry.NewBackendError(status, adapter.EncodeOpenAIGatewayError(status, apiErr.ErrorCode(), stsErrorMessage(status)))
	}
	return registry.NewBackendError(status, adapter.EncodeOpenAIGatewayError(status, apiErr.ErrorCode(), apiErrorMessage(status, apiErr)))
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
	return redact(apiErr.ErrorMessage())
}

// modelBackendError relays an error the container itself returned, which
// SageMaker wraps as a 424 ModelError. Only a 4xx or 5xx from the container is
// kept. SageMaker reports an invocation that timed out as status 0, which
// becomes a 408: the status the proxy's timeout fallback reads, and the one
// Bedrock's ModelTimeoutException maps to. Any other non-error status becomes
// a 502. A 401 or 403 from the container is about the container, not the
// registry's AWS credentials, so it becomes a 502 and does not make the proxy
// re-read the credentials.
func modelBackendError(e *types.ModelError) error {
	original := ""
	if e.OriginalMessage != nil {
		original = strings.TrimSpace(*e.OriginalMessage)
	}
	status := modelErrorStatus(e, original)
	if isOpenAIErrorBody(original) {
		return registry.NewBackendError(status, []byte(original))
	}
	message := original
	if message == "" {
		message = e.ErrorMessage()
	}
	return registry.NewBackendError(status, adapter.EncodeOpenAIGatewayError(status, e.ErrorCode(), redact(message)))
}

func modelErrorStatus(e *types.ModelError, original string) int {
	code := -1
	if e.OriginalStatusCode != nil {
		code = int(*e.OriginalStatusCode)
	}
	switch {
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return http.StatusBadGateway
	case isErrorStatus(code):
		return code
	case code == 0 || timedOut(e.ErrorMessage()) || timedOut(original):
		return http.StatusRequestTimeout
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
		if strings.Contains(strings.ToLower(apiErr.ErrorMessage()), "not found") {
			return http.StatusNotFound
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
