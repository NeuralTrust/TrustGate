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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	smithy "github.com/aws/smithy-go"
)

const (
	describeEndpointTarget = "SageMaker.DescribeEndpoint"
	awsJSONContentType     = "application/x-amz-json-1.1"
	sageMakerSigningName   = "sagemaker"
	// maxDescribeBody bounds the answer read: a real DescribeEndpoint answer
	// is a few KiB, even with several variants.
	maxDescribeBody = 64 << 10
)

type endpointDescription struct {
	EndpointStatus     string `json:"EndpointStatus"`
	FailureReason      string `json:"FailureReason"`
	ProductionVariants []struct {
		VariantName string `json:"VariantName"`
	} `json:"ProductionVariants"`
}

func (d endpointDescription) hasVariant(name string) bool {
	for _, v := range d.ProductionVariants {
		if v.VariantName == name {
			return true
		}
	}
	return false
}

// describeError is an error answer from the SageMaker control plane, shaped
// as a smithy.APIError so the probe classifies it like an SDK error.
type describeError struct {
	status  int
	code    string
	message string
}

var _ smithy.APIError = (*describeError)(nil)

func (e *describeError) Error() string {
	return fmt.Sprintf("sagemaker: DescribeEndpoint: %s: %s", e.code, e.message)
}
func (e *describeError) ErrorCode() string             { return e.code }
func (e *describeError) ErrorMessage() string          { return e.message }
func (e *describeError) ErrorFault() smithy.ErrorFault { return smithy.FaultUnknown }
func (e *describeError) HTTPStatusCode() int           { return e.status }

// describeEndpoint calls SageMaker.DescribeEndpoint with a SigV4-signed
// request, so the gateway does not need the whole SageMaker control-plane SDK
// to make one read-only call, sent to the control-plane origin of the region.
// The request goes through the AWS config's HTTP client, the same transport
// the STS and runtime SDK clients use, so VPC endpoints and egress proxies
// behave alike for every call of the test.
func describeEndpoint(ctx context.Context, cfg aws.Config, baseURL, endpointName string) (endpointDescription, error) {
	payload, err := json.Marshal(map[string]string{"EndpointName": endpointName})
	if err != nil {
		return endpointDescription{}, describeFailure(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/", bytes.NewReader(payload))
	if err != nil {
		return endpointDescription{}, describeFailure(err)
	}
	req.Header.Set("Content-Type", awsJSONContentType)
	req.Header.Set("X-Amz-Target", describeEndpointTarget)

	creds, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return endpointDescription{}, describeFailure(err)
	}
	sum := sha256.Sum256(payload)
	if err := v4.NewSigner().SignHTTP(ctx, creds, req, hex.EncodeToString(sum[:]), sageMakerSigningName, cfg.Region, time.Now()); err != nil {
		return endpointDescription{}, describeFailure(err)
	}

	resp, err := httpClientOf(cfg).Do(req) // #nosec G704 -- URL is the SageMaker API host of a validated AWS region, or an AWS endpoint override the operator configured
	if err != nil {
		return endpointDescription{}, describeFailure(err)
	}
	defer providers.DrainBody(resp.Body)
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDescribeBody))
	if err != nil {
		return endpointDescription{}, describeFailure(err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return endpointDescription{}, decodeDescribeError(resp, body)
	}
	var out endpointDescription
	if err := json.Unmarshal(body, &out); err != nil {
		return endpointDescription{}, describeFailure(fmt.Errorf("decoding the answer: %w", err))
	}
	return out, nil
}

func describeFailure(err error) error {
	return fmt.Errorf("sagemaker: DescribeEndpoint: %w", err)
}

// httpClientOf is the config's client, which awsConfig always sets to the
// shared runtime client.
func httpClientOf(cfg aws.Config) aws.HTTPClient {
	if cfg.HTTPClient != nil {
		return cfg.HTTPClient
	}
	return runtimeHTTPClient()
}

// decodeDescribeError reads an AWS JSON 1.1 error. The code comes from the
// X-Amzn-ErrorType header or the body's __type, either of which may carry a
// namespace ("com.amazonaws.sagemaker#ValidationException") or a suffix after
// a colon. An answer with neither, or with a code that is not shaped like an
// AWS one, did not come from AWS (an egress proxy's HTML 403, a load
// balancer's page): it is returned as a plain error rather than an APIError,
// so the test does not read a proxy's 403 as AWS rejecting the credentials and
// checks the endpoint another way.
func decodeDescribeError(resp *http.Response, body []byte) error {
	var payload struct {
		Type         string `json:"__type"`
		Message      string `json:"message"`
		MessageUpper string `json:"Message"`
	}
	// A body that is not JSON leaves payload empty; the header may still name
	// the error.
	_ = json.Unmarshal(body, &payload)
	code := resp.Header.Get("X-Amzn-ErrorType")
	if code == "" {
		code = payload.Type
	}
	name := errorCodeName(code)
	if name == "" || !errorCodePattern.MatchString(name) {
		return describeFailure(fmt.Errorf("HTTP %d without an AWS error code", resp.StatusCode))
	}
	message := payload.Message
	if message == "" {
		message = payload.MessageUpper
	}
	return &describeError{status: resp.StatusCode, code: name, message: message}
}

// errorCodePattern is the shape of an AWS error code, such as
// ValidationException; the code is relayed to the caller of the test.
var errorCodePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]{0,63}$`)

func errorCodeName(code string) string {
	if i := strings.Index(code, ":"); i >= 0 {
		code = code[:i]
	}
	if i := strings.LastIndex(code, "#"); i >= 0 {
		code = code[i+1:]
	}
	return code
}
