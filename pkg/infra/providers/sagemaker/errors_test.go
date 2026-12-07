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
	"strings"
	"testing"
	"unicode/utf8"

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

func TestBackendError_ModelErrorStatusIsAlwaysAnError(t *testing.T) {
	timeoutMessage := "Received server error (0) from primary with message \"Your invocation timed out while waiting for a response from container primary.\""
	for _, tc := range []struct {
		name     string
		original *int32
		message  string
		want     int
	}{
		{name: "status 0 without a timeout message", original: aws.Int32(0), message: "Received server error (0) from primary: could not get a response", want: http.StatusBadGateway},
		{name: "informational status", original: aws.Int32(100), want: http.StatusBadGateway},
		{name: "success status", original: aws.Int32(200), want: http.StatusBadGateway},
		{name: "redirect status", original: aws.Int32(302), want: http.StatusBadGateway},
		{name: "out of range status", original: aws.Int32(600), want: http.StatusBadGateway},
		{name: "server error kept", original: aws.Int32(503), want: http.StatusServiceUnavailable},
		{name: "server error mentioning a timeout kept", original: aws.Int32(504), message: timeoutMessage, want: http.StatusGatewayTimeout},
		{name: "client error kept", original: aws.Int32(413), want: http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := &types.ModelError{Message: aws.String(tc.message), OriginalStatusCode: tc.original}
			be, ok := registry.IsBackendError(backendError(err))
			require.True(t, ok)
			assert.Equal(t, tc.want, be.StatusCode)
			assert.True(t, registry.IsHTTPError(be.StatusCode))
		})
	}
}

// An invocation timeout means the container ran, and was billed, for the
// whole timeout. The proxy retries a 408 or a 5xx on the same endpoint, so the
// timeout reaches it as a deadline, which it never retries there.
func TestBackendError_InvocationTimeoutIsATimeout(t *testing.T) {
	timeoutMessage := "Received server error (0) from primary with message \"Your invocation timed out while waiting for a response from container primary.\""
	for _, tc := range []struct {
		name     string
		original *int32
		message  string
	}{
		{name: "reported as status 0", original: aws.Int32(0), message: timeoutMessage},
		{name: "no status and a timeout message", message: timeoutMessage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := backendError(&types.ModelError{Message: aws.String(tc.message), OriginalStatusCode: tc.original})
			assert.ErrorIs(t, err, context.DeadlineExceeded)
			_, isBackendErr := registry.IsBackendError(err)
			assert.False(t, isBackendErr, "a status would be retried on the same endpoint")
		})
	}
}

func TestBackendError_STSFailuresDoNotEchoAWS(t *testing.T) {
	stsErr := func(code string, status int) error {
		inner := &smithy.OperationError{ServiceID: "STS", OperationName: "AssumeRole", Err: awsResponseError(status, &smithy.GenericAPIError{
			Code:    code,
			Message: "Value 'gateway-sm-invoker' at 'roleArn' failed to satisfy constraint; issuer https://oidc.example/id/ABC",
		})}
		return &smithy.OperationError{ServiceID: "SageMaker Runtime", OperationName: "InvokeEndpoint", Err: fmt.Errorf("get identity: %w", fmt.Errorf("failed to refresh cached credentials, %w", inner))}
	}
	for _, tc := range []struct {
		code       string
		httpStatus int
		status     int
		message    string
	}{
		{code: "ValidationError", httpStatus: 400, status: http.StatusBadGateway, message: credentialsFailedMessage},
		{code: "InvalidIdentityToken", httpStatus: 400, status: http.StatusBadGateway, message: credentialsFailedMessage},
		{code: "RegionDisabledException", httpStatus: 403, status: http.StatusForbidden, message: accessDeniedMessage},
		{code: "IDPCommunicationError", httpStatus: 503, status: http.StatusServiceUnavailable, message: credentialsFailedMessage},
		{code: "AccessDenied", httpStatus: 403, status: http.StatusForbidden, message: accessDeniedMessage},
		{code: "ExpiredToken", httpStatus: 400, status: http.StatusUnauthorized, message: credentialsRefusedMessage},
		{code: "Throttling", httpStatus: 400, status: http.StatusTooManyRequests, message: credentialsFailedMessage},
	} {
		t.Run(tc.code, func(t *testing.T) {
			be, ok := registry.IsBackendError(backendError(stsErr(tc.code, tc.httpStatus)))
			require.True(t, ok)
			assert.Equal(t, tc.status, be.StatusCode)
			assert.Equal(t, tc.message, decodeOpenAIError(t, be.Body).Error.Message)
			assert.NotContains(t, string(be.Body), "gateway-sm-invoker")
			assert.NotContains(t, string(be.Body), "oidc.example")
		})
	}
}

func TestBackendError_CredentialErrorsDoNotEchoAWS(t *testing.T) {
	awsText := "User: arn:aws:sts::000000000000:assumed-role/gateway-role/SageMakerClientSession is not authorized to perform: sagemaker:InvokeEndpoint"
	for _, tc := range []struct {
		code string
		want string
	}{
		{code: "AccessDeniedException", want: accessDeniedMessage},
		{code: "UnrecognizedClientException", want: credentialsRefusedMessage},
	} {
		t.Run(tc.code, func(t *testing.T) {
			be, ok := registry.IsBackendError(backendError(&smithy.GenericAPIError{Code: tc.code, Message: awsText}))
			require.True(t, ok)
			msg := decodeOpenAIError(t, be.Body).Error.Message
			assert.Equal(t, tc.want, msg)
			assert.NotContains(t, string(be.Body), "gateway-role")
		})
	}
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
		{name: "control-plane wording of not found", err: &types.ValidationError{Message: aws.String("Could not find inference component example-component.")}, status: http.StatusNotFound, code: "ValidationError"},
		{name: "scaled to zero", err: &types.ValidationError{Message: aws.String("Inference Component has no capacity to process this request. ApplicationAutoScaling may be in-progress (if configured) or try to increase the capacity by invoking UpdateInferenceComponentRuntimeConfig API.")}, status: http.StatusServiceUnavailable, code: "ValidationError"},
		{name: "model not ready", err: &types.ModelNotReadyException{Message: aws.String("not ready")}, status: http.StatusTooManyRequests, code: "ModelNotReadyException"},
		{name: "throttled", err: &smithy.GenericAPIError{Code: "ThrottlingException", Message: "slow down"}, status: http.StatusTooManyRequests, code: "ThrottlingException"},
		{name: "query-protocol throttling", err: &smithy.GenericAPIError{Code: "Throttling", Message: "Rate exceeded"}, status: http.StatusTooManyRequests, code: "Throttling"},
		{name: "redirect status is not relayed", err: awsResponseError(http.StatusFound, &smithy.GenericAPIError{Code: "SomethingNew", Message: "moved"}), status: http.StatusBadGateway, code: "SomethingNew"},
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
		Message: aws.String("Inference component of account 000000000000 is not in service."),
	}))
	require.True(t, ok)
	msg := decodeOpenAIError(t, be.Body).Error.Message
	assert.NotContains(t, msg, "000000000000")
	assert.Equal(t, "Inference component of account [account] is not in service.", msg)
}

func TestBackendError_NotFoundDoesNotNameTheEndpoint(t *testing.T) {
	be, ok := registry.IsBackendError(backendError(&types.ValidationError{
		Message: aws.String("Endpoint example-chat-endpoint of account 000000000000 not found."),
	}))
	require.True(t, ok)
	assert.Equal(t, http.StatusNotFound, be.StatusCode)
	assert.Equal(t, notFoundMessage, decodeOpenAIError(t, be.Body).Error.Message)
}

func TestBackendError_DropsConsoleLinks(t *testing.T) {
	message := "Received server error (500) from primary with message \"boom\". See https://eu-west-1.console.aws.amazon.com/cloudwatch/home?region=eu-west-1#logEventViewer:group=/aws/sagemaker/Endpoints/example-chat-endpoint in account 000000000000 for more information."
	be, ok := registry.IsBackendError(backendError(&types.ModelError{Message: aws.String(message), OriginalStatusCode: aws.Int32(500)}))
	require.True(t, ok)
	msg := decodeOpenAIError(t, be.Body).Error.Message
	assert.NotContains(t, msg, "console.aws.amazon.com")
	assert.NotContains(t, msg, "/aws/sagemaker/Endpoints")
	assert.Contains(t, msg, "See [link] in account [account]")
}

func TestBackendError_NoCapacityGetsAFixedMessage(t *testing.T) {
	be, ok := registry.IsBackendError(backendError(&types.ValidationError{Message: aws.String("Inference Component has no capacity to process this request.")}))
	require.True(t, ok)
	assert.Equal(t, noCapacityMessage, decodeOpenAIError(t, be.Body).Error.Message)
}

func TestBackendError_CredentialRetrievalFailureKeepsItsCause(t *testing.T) {
	cause := errors.New("operation error SageMaker Runtime: InvokeEndpoint, get identity: get credentials: failed to refresh cached credentials, no EC2 IMDS role found")
	err := backendError(cause)
	require.ErrorIs(t, err, registry.ErrCredentialAcquisition, "the proxy shows callers a fixed message for it")
	assert.ErrorIs(t, err, cause, "the gateway's logs say why the credentials could not be obtained")
	assert.Contains(t, err.Error(), credentialsFailedMessage)
}

func TestBackendError_LongContainerMessageIsCut(t *testing.T) {
	trace := "Traceback (most recent call last):\n" + strings.Repeat("  File \"/opt/ml/model/code/inference.py\", line 1, in handler\n", 100) + "RuntimeError: é"
	be, ok := registry.IsBackendError(backendError(&types.ModelError{Message: aws.String("model error"), OriginalStatusCode: aws.Int32(500), OriginalMessage: aws.String(trace)}))
	require.True(t, ok)
	msg := decodeOpenAIError(t, be.Body).Error.Message
	assert.LessOrEqual(t, len(msg), maxRelayedMessage+len("…"))
	assert.True(t, strings.HasPrefix(msg, "Traceback"))
	assert.True(t, utf8.ValidString(msg))
}

func TestTruncate_KeepsRunes(t *testing.T) {
	assert.Equal(t, "abc", truncate("abc", 3))
	assert.Equal(t, "ab…", truncate("abc", 2))
	assert.Equal(t, "…", truncate("é", 1), "a rune is never split")
}

func TestBackendError_TransportFailureIsNotABackendError(t *testing.T) {
	cause := errors.New("dial tcp: lookup failed")
	err := backendError(cause)
	_, ok := registry.IsBackendError(err)
	assert.False(t, ok)
	assert.ErrorIs(t, err, cause)
}

// The DJL LMI container wraps an error vLLM raised as {"error": "<text>",
// "code": 500}, whatever vLLM decided; the shape below is what a real LMI
// endpoint sends for a max_tokens over the context window.
const lmiTooManyTokens = `{"error":"error=ErrorInfo(message=\"'max_tokens' or 'max_completion_tokens' is too large: 10000000. This model's maximum context length is 40960 tokens and your request has 9 input tokens (10000000 > 40960 - 9). None\", type='BadRequestError', param=None, code=400)","code":500}`

func TestBackendError_LMIWrappedVLLMErrorKeepsVLLMStatus(t *testing.T) {
	be, ok := registry.IsBackendError(backendError(modelError(500, lmiTooManyTokens)))
	require.True(t, ok)
	assert.Equal(t, http.StatusBadRequest, be.StatusCode, "the request can never succeed: not retryable")
	msg := decodeOpenAIError(t, be.Body).Error.Message
	assert.Equal(t, "'max_tokens' or 'max_completion_tokens' is too large: 10000000. This model's maximum context length is 40960 tokens and your request has 9 input tokens (10000000 > 40960 - 9).", msg)
}

func TestBackendError_LMIWrappedErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		body    string
		status  int
		message string
	}{
		"server error inside stays a server error": {
			body:   `{"error":"error=ErrorInfo(message=\"engine died\", type='InternalServerError', param=None, code=500)","code":500}`,
			status: http.StatusInternalServerError, message: "engine died",
		},
		"auth error inside is about the container": {
			body:   `{"error":"error=ErrorInfo(message=\"no\", type='AuthenticationError', param=None, code=401)","code":500}`,
			status: http.StatusBadGateway, message: "no",
		},
		"plain LMI error keeps the container status": {
			body:   `{"error":"Prediction failed","code":424}`,
			status: http.StatusInternalServerError, message: "Prediction failed",
		},
	} {
		t.Run(name, func(t *testing.T) {
			be, ok := registry.IsBackendError(backendError(modelError(500, tc.body)))
			require.True(t, ok)
			assert.Equal(t, tc.status, be.StatusCode)
			assert.Equal(t, tc.message, decodeOpenAIError(t, be.Body).Error.Message)
		})
	}
}
