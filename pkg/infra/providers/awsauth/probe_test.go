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

package awsauth

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	smithy "github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/stretchr/testify/assert"
)

func awsResponseError(status int, apiErr error) error {
	return &awshttp.ResponseError{
		ResponseError: &smithyhttp.ResponseError{
			Response: &smithyhttp.Response{Response: &http.Response{StatusCode: status}},
			Err:      apiErr,
		},
		RequestID: "test-request",
	}
}

func TestClassifyProbeError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want providers.ProbeResult
	}{
		{
			name: "HTTP 403 is an authentication failure",
			err:  awsResponseError(http.StatusForbidden, &smithy.GenericAPIError{Code: "SomethingElse"}),
			want: providers.ProbeResult{Stage: providers.StageAuthentication, StatusCode: http.StatusForbidden, Message: "AWS rejected the credentials"},
		},
		{
			name: "HTTP 401 is an authentication failure",
			err:  awsResponseError(http.StatusUnauthorized, &smithy.GenericAPIError{Code: "SomethingElse"}),
			want: providers.ProbeResult{Stage: providers.StageAuthentication, StatusCode: http.StatusUnauthorized, Message: "AWS rejected the credentials"},
		},
		{
			name: "auth error code without a status is an authentication failure",
			err:  fmt.Errorf("wrapped: %w", &smithy.GenericAPIError{Code: "ExpiredToken"}),
			want: providers.ProbeResult{Stage: providers.StageAuthentication, Message: "AWS rejected the credentials"},
		},
		{
			name: "other API error is a provider failure",
			err:  awsResponseError(http.StatusBadRequest, &smithy.GenericAPIError{Code: "ValidationError"}),
			want: providers.ProbeResult{Stage: providers.StageProvider, Message: "AWS error: ValidationError"},
		},
		{
			name: "non-API error is a connectivity failure",
			err:  errors.New("dial tcp: no such host"),
			want: providers.ProbeResult{Stage: providers.StageConnectivity, Message: "could not reach AWS"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, ClassifyProbeError(tt.err))
		})
	}
}

func TestIsAuthErrorCode(t *testing.T) {
	for _, code := range []string{
		"InvalidClientTokenId", "SignatureDoesNotMatch", "UnrecognizedClientException",
		"ExpiredToken", "ExpiredTokenException", "InvalidSignatureException",
		"AccessDenied", "AccessDeniedException", "AuthFailure",
	} {
		assert.True(t, isAuthErrorCode(code), code)
	}
	for _, code := range []string{"", "ValidationError", "ThrottlingException", "ModelError"} {
		assert.False(t, isAuthErrorCode(code), code)
	}
}
