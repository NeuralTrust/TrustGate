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

const redactedAccount = "[account]"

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
	message := redact(apiErr.ErrorMessage())
	return registry.NewBackendError(status, adapter.EncodeOpenAIGatewayError(status, apiErr.ErrorCode(), message))
}

// modelBackendError relays an error the container itself returned, which
// SageMaker wraps as a 424 ModelError. A 401 or 403 from the container is about
// the container, not the registry's AWS credentials, so it becomes a 502 and
// does not make the proxy re-read the credentials.
func modelBackendError(e *types.ModelError) error {
	status := http.StatusBadGateway
	if e.OriginalStatusCode != nil && registry.IsHTTPError(int(*e.OriginalStatusCode)) {
		status = int(*e.OriginalStatusCode)
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		status = http.StatusBadGateway
	}

	original := ""
	if e.OriginalMessage != nil {
		original = strings.TrimSpace(*e.OriginalMessage)
	}
	if isOpenAIErrorBody(original) {
		return registry.NewBackendError(status, []byte(original))
	}
	message := original
	if message == "" {
		message = e.ErrorMessage()
	}
	return registry.NewBackendError(status, adapter.EncodeOpenAIGatewayError(status, e.ErrorCode(), redact(message)))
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
	case "ModelNotReadyException", "ThrottlingException":
		return http.StatusTooManyRequests
	case "ServiceUnavailable":
		return http.StatusServiceUnavailable
	case "InternalFailure", "InternalDependencyException":
		return http.StatusBadGateway
	}
	var statusErr interface{ HTTPStatusCode() int }
	if errors.As(err, &statusErr) && registry.IsHTTPError(statusErr.HTTPStatusCode()) {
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
	return accountIDPattern.ReplaceAllString(message, redactedAccount)
}
