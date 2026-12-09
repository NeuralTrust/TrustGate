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

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	smithy "github.com/aws/smithy-go"
)

// ClassifyProbeError maps an error from an AWS call made by a connection probe
// to the stage that failed: rejected credentials, an AWS service error, or no
// answer from AWS at all.
func ClassifyProbeError(err error) providers.ProbeResult {
	var statusErr interface{ HTTPStatusCode() int }
	if errors.As(err, &statusErr) {
		status := statusErr.HTTPStatusCode()
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			return providers.ProbeResult{
				OK:         false,
				Stage:      providers.StageAuthentication,
				StatusCode: status,
				Message:    "AWS rejected the credentials",
			}
		}
	}

	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		if isAuthErrorCode(apiErr.ErrorCode()) {
			return providers.ProbeResult{
				OK:      false,
				Stage:   providers.StageAuthentication,
				Message: "AWS rejected the credentials",
			}
		}
		return providers.ProbeResult{
			OK:      false,
			Stage:   providers.StageProvider,
			Message: fmt.Sprintf("AWS error: %s", apiErr.ErrorCode()),
		}
	}

	return providers.ProbeResult{
		OK:      false,
		Stage:   providers.StageConnectivity,
		Message: "could not reach AWS",
	}
}

func isAuthErrorCode(code string) bool {
	return IsCredentialsRejectedCode(code) || IsAccessDeniedCode(code)
}

// IsCredentialsRejectedCode reports an AWS error code meaning the
// credentials themselves were refused: unknown, expired or badly signed.
func IsCredentialsRejectedCode(code string) bool {
	switch code {
	case "InvalidClientTokenId",
		"SignatureDoesNotMatch",
		"UnrecognizedClientException",
		"ExpiredToken",
		"ExpiredTokenException",
		"InvalidSignatureException",
		"AuthFailure":
		return true
	}
	return false
}

// IsAccessDeniedCode reports an AWS error code meaning valid credentials
// lack a permission.
func IsAccessDeniedCode(code string) bool {
	return code == "AccessDenied" || code == "AccessDeniedException"
}

// IsAccessDenied reports whether err is an AWS answer that valid credentials
// lack a permission.
func IsAccessDenied(err error) bool {
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && IsAccessDeniedCode(apiErr.ErrorCode())
}
