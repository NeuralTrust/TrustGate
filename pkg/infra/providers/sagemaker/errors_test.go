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
	"net/http"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/sagemakerruntime/types"
	smithy "github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func modelError(status int32, original string) error {
	return &types.ModelError{
		Message:            aws.String("Received client error from primary with message"),
		OriginalStatusCode: aws.Int32(status),
		OriginalMessage:    aws.String(original),
	}
}

func awsResponseError(status int, apiErr error) error {
	return &awshttp.ResponseError{
		ResponseError: &smithyhttp.ResponseError{
			Response: &smithyhttp.Response{Response: &http.Response{StatusCode: status}},
			Err:      apiErr,
		},
		RequestID: "test-request",
	}
}

type openAIError struct {
	Error struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    string `json:"code"`
	} `json:"error"`
}

func decodeOpenAIError(t *testing.T, body []byte) openAIError {
	t.Helper()
	var e openAIError
	require.NoError(t, json.Unmarshal(body, &e), string(body))
	return e
}

func TestBackendError_ModelErrors(t *testing.T) {
	t.Run("container JSON error keeps its status and body", func(t *testing.T) {
		body := `{"error":{"message":"max_tokens is too large","type":"invalid_request_error"}}`
		be, ok := registry.IsBackendError(backendError(modelError(400, body)))
		require.True(t, ok)
		assert.Equal(t, http.StatusBadRequest, be.StatusCode)
		assert.JSONEq(t, body, string(be.Body))
	})

	t.Run("container text error is wrapped in an OpenAI envelope", func(t *testing.T) {
		be, ok := registry.IsBackendError(backendError(modelError(422, "Input validation error: inputs too long")))
		require.True(t, ok)
		assert.Equal(t, http.StatusUnprocessableEntity, be.StatusCode)
		e := decodeOpenAIError(t, be.Body)
		assert.Equal(t, "Input validation error: inputs too long", e.Error.Message)
		assert.Equal(t, "ModelError", e.Error.Code)
	})

	for _, status := range []int32{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run("container "+http.StatusText(int(status))+" is a bad gateway", func(t *testing.T) {
			be, ok := registry.IsBackendError(backendError(modelError(status, `{"error":{"message":"bad token"}}`)))
			require.True(t, ok)
			assert.Equal(t, http.StatusBadGateway, be.StatusCode)
		})
	}

	t.Run("missing original status is a bad gateway", func(t *testing.T) {
		be, ok := registry.IsBackendError(backendError(&types.ModelError{Message: aws.String("container crashed")}))
		require.True(t, ok)
		assert.Equal(t, http.StatusBadGateway, be.StatusCode)
		assert.Equal(t, "container crashed", decodeOpenAIError(t, be.Body).Error.Message)
	})
}

func TestBackendError_ServiceErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{name: "unknown access key", err: &smithy.GenericAPIError{Code: "UnrecognizedClientException", Message: "invalid token"}, status: http.StatusUnauthorized, code: "UnrecognizedClientException"},
		{name: "expired token", err: &smithy.GenericAPIError{Code: "ExpiredTokenException", Message: "expired"}, status: http.StatusUnauthorized, code: "ExpiredTokenException"},
		{name: "access denied", err: &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "not authorized to perform sagemaker:InvokeEndpoint"}, status: http.StatusForbidden, code: "AccessDeniedException"},
		{name: "endpoint not found", err: &types.ValidationError{Message: aws.String("Endpoint example-chat-endpoint of account 000000000000 not found.")}, status: http.StatusNotFound, code: "ValidationError"},
		{name: "bad request", err: &types.ValidationError{Message: aws.String("Body exceeds the maximum size")}, status: http.StatusBadRequest, code: "ValidationError"},
		{name: "model not ready", err: &types.ModelNotReadyException{Message: aws.String("not ready")}, status: http.StatusTooManyRequests, code: "ModelNotReadyException"},
		{name: "throttled", err: &smithy.GenericAPIError{Code: "ThrottlingException", Message: "slow down"}, status: http.StatusTooManyRequests, code: "ThrottlingException"},
		{name: "service unavailable", err: &types.ServiceUnavailable{Message: aws.String("unavailable")}, status: http.StatusServiceUnavailable, code: "ServiceUnavailable"},
		{name: "internal failure", err: &types.InternalFailure{Message: aws.String("internal")}, status: http.StatusBadGateway, code: "InternalFailure"},
		{name: "internal dependency", err: &types.InternalDependencyException{Message: aws.String("dependency")}, status: http.StatusBadGateway, code: "InternalDependencyException"},
		{name: "unknown code keeps the HTTP status", err: awsResponseError(http.StatusInternalServerError, &smithy.GenericAPIError{Code: "SomethingNew", Message: "boom"}), status: http.StatusInternalServerError, code: "SomethingNew"},
		{name: "unknown code without a status", err: &smithy.GenericAPIError{Code: "SomethingNew", Message: "boom"}, status: http.StatusBadGateway, code: "SomethingNew"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			be, ok := registry.IsBackendError(backendError(tc.err))
			require.True(t, ok)
			assert.Equal(t, tc.status, be.StatusCode)
			assert.Equal(t, tc.code, decodeOpenAIError(t, be.Body).Error.Code)
		})
	}
}

func TestBackendError_RedactsTheAccountID(t *testing.T) {
	be, ok := registry.IsBackendError(backendError(&types.ValidationError{
		Message: aws.String("Endpoint example-chat-endpoint of account 000000000000 not found."),
	}))
	require.True(t, ok)
	msg := decodeOpenAIError(t, be.Body).Error.Message
	assert.NotContains(t, msg, "000000000000")
	assert.Equal(t, "Endpoint example-chat-endpoint of account [account] not found.", msg)
}

func TestBackendError_TransportFailureIsNotABackendError(t *testing.T) {
	cause := errors.New("dial tcp: lookup failed")
	err := backendError(cause)
	_, ok := registry.IsBackendError(err)
	assert.False(t, ok)
	assert.ErrorIs(t, err, cause)
}
