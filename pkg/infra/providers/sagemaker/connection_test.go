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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sagemakerruntime"
	smithy "github.com/aws/smithy-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const callerIdentity = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult>
    <Arn>arn:aws:iam::000000000000:user/test</Arn>
    <UserId>AIDATEST</UserId>
    <Account>000000000000</Account>
  </GetCallerIdentityResult>
  <ResponseMetadata><RequestId>test-request</RequestId></ResponseMetadata>
</GetCallerIdentityResponse>`

const stsInvalidToken = `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error><Type>Sender</Type><Code>InvalidClientTokenId</Code><Message>The security token included in the request is invalid.</Message></Error>
  <RequestId>test-request</RequestId>
</ErrorResponse>`

type fakeAnswer struct {
	status int
	body   string
}

func inService(variants ...string) fakeAnswer {
	return describeAnswer("InService", "", variants...)
}

func describeAnswer(status, reason string, variants ...string) fakeAnswer {
	v := make([]map[string]string, 0, len(variants))
	for _, name := range variants {
		v = append(v, map[string]string{"VariantName": name})
	}
	body, _ := json.Marshal(map[string]any{
		"EndpointName":       "example-chat-endpoint",
		"EndpointStatus":     status,
		"FailureReason":      reason,
		"ProductionVariants": v,
	})
	return fakeAnswer{status: http.StatusOK, body: string(body)}
}

func awsJSONError(code, message string) fakeAnswer {
	return fakeAnswer{status: http.StatusBadRequest, body: `{"__type":"com.amazonaws.sagemaker#` + code + `","message":"` + message + `"}`}
}

type probeFixture struct {
	client        *client
	runtime       *fakeRuntime
	describeCalls atomic.Int32
	describeReq   atomic.Pointer[http.Request]
	describeBody  atomic.Pointer[string]
}

func newProbeFixture(t *testing.T, sts fakeAnswer, describe fakeAnswer) *probeFixture {
	t.Helper()
	isolateAWSEnv(t)
	f := &probeFixture{runtime: &fakeRuntime{}}

	stsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(sts.status)
		_, _ = io.WriteString(w, sts.body)
	}))
	t.Cleanup(stsSrv.Close)

	describeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.describeCalls.Add(1)
		body, _ := io.ReadAll(r.Body)
		s := string(body)
		f.describeBody.Store(&s)
		f.describeReq.Store(r.Clone(context.Background()))
		w.Header().Set("Content-Type", awsJSONContentType)
		w.WriteHeader(describe.status)
		_, _ = io.WriteString(w, describe.body)
	}))
	t.Cleanup(describeSrv.Close)

	f.client = newTestClient(f.runtime)
	f.client.probe = probeHooks{stsBaseURL: stsSrv.URL, controlPlaneBaseURL: describeSrv.URL, runtime: f.runtime}
	return f
}

func (f *probeFixture) test(options map[string]any) providers.ProbeResult {
	if options == nil {
		options = map[string]any{"endpoint_name": "example-chat-endpoint"}
	}
	return f.client.TestConnection(context.Background(), testConfig(options))
}

var callerOK = fakeAnswer{status: http.StatusOK, body: callerIdentity}

func TestConnection_EndpointInService(t *testing.T) {
	f := newProbeFixture(t, callerOK, inService("AllTraffic"))

	res := f.test(nil)

	assert.True(t, res.OK, res.Message)
	assert.Equal(t, providers.StageProvider, res.Stage)
	req := f.describeReq.Load()
	require.NotNil(t, req)
	assert.Equal(t, describeEndpointTarget, req.Header.Get("X-Amz-Target"))
	assert.Equal(t, awsJSONContentType, req.Header.Get("Content-Type"))
	assert.Contains(t, req.Header.Get("Authorization"), "/eu-west-1/sagemaker/aws4_request")
	assert.JSONEq(t, `{"EndpointName":"example-chat-endpoint"}`, *f.describeBody.Load())
	assert.Zero(t, f.runtime.hits, "a described endpoint is not invoked")
}

func TestConnection_EndpointNotServing(t *testing.T) {
	for _, status := range []string{"Creating", "OutOfService", "Deleting", "SomethingNew"} {
		f := newProbeFixture(t, callerOK, describeAnswer(status, ""))
		res := f.test(nil)
		assert.False(t, res.OK, status)
		assert.Equal(t, providers.StageProvider, res.Stage, status)
		assert.Equal(t, `endpoint "example-chat-endpoint" is `+status, res.Message)
	}

	f := newProbeFixture(t, callerOK, describeAnswer("Failed", "could not download model data from s3://example-bucket/model.tar.gz"))
	res := f.test(nil)
	assert.False(t, res.OK)
	assert.Equal(t, `endpoint "example-chat-endpoint" is Failed: could not download model data from [link]`, res.Message)

	f = newProbeFixture(t, callerOK, describeAnswer("Failed", "image not found in account 000000000000"))
	res = f.test(nil)
	assert.False(t, res.OK)
	assert.Contains(t, res.Message, "is Failed: image not found in account [account]")
}

func TestConnection_EndpointServingWhileChanging(t *testing.T) {
	for _, status := range []string{"Updating", "SystemUpdating", "RollingBack", "UpdateRollbackFailed"} {
		f := newProbeFixture(t, callerOK, describeAnswer(status, "a previous update failed", "AllTraffic"))
		res := f.test(nil)
		assert.True(t, res.OK, status)
		assert.Equal(t, providers.StageProvider, res.Stage)
		assert.Equal(t, `endpoint "example-chat-endpoint" is `+status+` and serving its current configuration`, res.Message)
		assert.Zero(t, f.runtime.hits)
	}
}

func TestConnection_EndpointNotFound(t *testing.T) {
	f := newProbeFixture(t, callerOK, awsJSONError("ValidationException", `Could not find endpoint \"example-chat-endpoint\".`))
	res := f.test(nil)
	assert.False(t, res.OK)
	assert.Equal(t, providers.StageProvider, res.Stage)
	assert.Equal(t, `endpoint "example-chat-endpoint" not found in eu-west-1`, res.Message)
}

func TestConnection_TargetVariantMissing(t *testing.T) {
	options := map[string]any{"endpoint_name": "example-chat-endpoint", "target_variant": "Canary"}

	f := newProbeFixture(t, callerOK, inService("AllTraffic"))
	res := f.test(options)
	assert.False(t, res.OK)
	assert.Equal(t, providers.StageProvider, res.Stage)
	assert.Equal(t, `endpoint "example-chat-endpoint" has no production variant "Canary"`, res.Message)

	f = newProbeFixture(t, callerOK, inService("AllTraffic", "Canary"))
	assert.True(t, f.test(options).OK)
}

func TestConnection_DescribeDeniedFallsBackToInvoke(t *testing.T) {
	denied := awsJSONError("AccessDeniedException", "not authorized to perform sagemaker:DescribeEndpoint")

	t.Run("invoke answers", func(t *testing.T) {
		f := newProbeFixture(t, callerOK, denied)
		f.runtime.out = &sagemakerruntime.InvokeEndpointOutput{Body: []byte(chatCompletion)}
		res := f.test(map[string]any{"endpoint_name": "example-chat-endpoint", "served_model_name": "org/served-model"})
		assert.True(t, res.OK)
		assert.Equal(t, reachableWithoutDescribeMessage, res.Message)
		require.NotNil(t, f.runtime.in)
		assert.Equal(t, "example-chat-endpoint", aws.ToString(f.runtime.in.EndpointName))
		assert.JSONEq(t, `{"model":"org/served-model","messages":[{"role":"user","content":"ping"}],"max_tokens":1}`, string(f.runtime.in.Body))
	})

	t.Run("container answers with an error", func(t *testing.T) {
		f := newProbeFixture(t, callerOK, denied)
		f.runtime.err = modelError(400, `{"error":{"message":"bad request"}}`)
		res := f.test(nil)
		assert.True(t, res.OK)
		assert.Equal(t, reachableWithoutDescribeMessage, res.Message)
	})

	t.Run("invoke denied too", func(t *testing.T) {
		f := newProbeFixture(t, callerOK, denied)
		f.runtime.err = &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "User: arn:aws:sts::000000000000:assumed-role/x is not authorized"}
		res := f.test(nil)
		assert.False(t, res.OK)
		assert.Equal(t, providers.StageAuthentication, res.Stage)
		assert.Equal(t, accessDeniedMessage, res.Message)
	})

	t.Run("container answers with something other than a chat completion", func(t *testing.T) {
		f := newProbeFixture(t, callerOK, denied)
		f.runtime.out = &sagemakerruntime.InvokeEndpointOutput{Body: []byte(`{"embedding":[0.1,0.2]}`)}
		res := f.test(nil)
		assert.False(t, res.OK)
		assert.Equal(t, providers.StageProvider, res.Stage)
		assert.Equal(t, unsupportedPayloadMessage, res.Message)
	})

	t.Run("inference component not found", func(t *testing.T) {
		f := newProbeFixture(t, callerOK, denied)
		f.runtime.err = &smithy.GenericAPIError{Code: "ValidationError", Message: "Inference Component example-component not found."}
		res := f.test(map[string]any{"endpoint_name": "example-chat-endpoint", "inference_component": "example-component"})
		assert.False(t, res.OK)
		assert.Equal(t, providers.StageProvider, res.Stage)
		assert.Equal(t, `endpoint "example-chat-endpoint" or inference component "example-component" not found in eu-west-1`, res.Message)
	})

	t.Run("inference component scaled to zero", func(t *testing.T) {
		f := newProbeFixture(t, callerOK, denied)
		f.runtime.err = &smithy.GenericAPIError{Code: "ValidationError", Message: "Inference Component has no capacity to process this request."}
		res := f.test(nil)
		assert.True(t, res.OK)
		assert.Equal(t, scalingUpMessage, res.Message)
	})

	t.Run("endpoint too slow to answer", func(t *testing.T) {
		f := newProbeFixture(t, callerOK, denied)
		f.runtime.err = context.DeadlineExceeded
		res := f.test(nil)
		assert.False(t, res.OK)
		assert.Equal(t, providers.StageProvider, res.Stage)
		assert.Equal(t, probeTimeoutMessage, res.Message)
	})

	t.Run("endpoint not found on invoke", func(t *testing.T) {
		f := newProbeFixture(t, callerOK, denied)
		f.runtime.err = &smithy.GenericAPIError{Code: "ValidationError", Message: "Endpoint example-chat-endpoint of account 000000000000 not found."}
		res := f.test(nil)
		assert.False(t, res.OK)
		assert.Equal(t, providers.StageProvider, res.Stage)
		assert.Equal(t, `endpoint "example-chat-endpoint" not found in eu-west-1`, res.Message)
	})
}

func TestConnection_STSRejectsTheCredentials(t *testing.T) {
	f := newProbeFixture(t, fakeAnswer{status: http.StatusForbidden, body: stsInvalidToken}, inService())
	res := f.test(nil)
	assert.False(t, res.OK)
	assert.Equal(t, providers.StageAuthentication, res.Stage)
	assert.Zero(t, f.describeCalls.Load(), "nothing is described with refused credentials")
}

func TestConnection_DescribeRejectsTheSignature(t *testing.T) {
	f := newProbeFixture(t, callerOK, awsJSONError("UnrecognizedClientException", "The security token included in the request is invalid."))
	res := f.test(nil)
	assert.False(t, res.OK)
	assert.Equal(t, providers.StageAuthentication, res.Stage)
	assert.Zero(t, f.runtime.hits)
}

func TestConnection_DescribeAnswersWithoutAnErrorCode(t *testing.T) {
	f := newProbeFixture(t, callerOK, fakeAnswer{status: http.StatusServiceUnavailable, body: "<html>unavailable</html>"})
	res := f.test(nil)
	assert.False(t, res.OK)
	assert.Equal(t, providers.StageProvider, res.Stage)
	assert.Equal(t, "AWS error: HTTP 503", res.Message)
}

func TestConnection_DescribeValidationErrorIsNotNotFound(t *testing.T) {
	f := newProbeFixture(t, callerOK, awsJSONError("ValidationException", "1 validation error detected: Value at 'endpointName' failed to satisfy constraint"))
	res := f.test(nil)
	assert.False(t, res.OK)
	assert.Equal(t, "AWS error: ValidationException", res.Message)
}

func TestConnection_RegionWithoutAKnownControlPlaneInvokes(t *testing.T) {
	f := newProbeFixture(t, callerOK, inService("AllTraffic"))
	f.client.probe.controlPlaneBaseURL = ""
	f.runtime.out = &sagemakerruntime.InvokeEndpointOutput{Body: []byte(chatCompletion)}
	cfg := testConfig(map[string]any{"endpoint_name": "example-chat-endpoint"})
	cfg.Credentials.AwsBedrock.Region = "us-iso-east-1"

	res := f.client.TestConnection(context.Background(), cfg)

	assert.True(t, res.OK, res.Message)
	assert.Equal(t, reachableUndescribedMessage, res.Message)
	assert.Zero(t, f.describeCalls.Load())
	isolateAWSEnv(t)
	assert.Equal(t, "", (&client{}).controlPlaneURL("us-iso-east-1", aws.Config{}))
	assert.Equal(t, "https://api.sagemaker.eu-west-1.amazonaws.com", (&client{}).controlPlaneURL("eu-west-1", aws.Config{}))
}

func TestControlPlaneURL_HonoursConfiguredEndpoints(t *testing.T) {
	isolateAWSEnv(t)
	c := &client{}

	global := aws.Config{BaseEndpoint: aws.String("http://global.example:4566/")}
	assert.Equal(t, "http://global.example:4566", c.controlPlaneURL("eu-west-1", global), "the endpoint the AWS config resolved")

	t.Setenv("AWS_ENDPOINT_URL_SAGEMAKER", "http://sagemaker.example:9000")
	assert.Equal(t, "http://sagemaker.example:9000", c.controlPlaneURL("eu-west-1", global), "the service variable wins")

	t.Setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "true")
	assert.Equal(t, "https://api.sagemaker.eu-west-1.amazonaws.com", c.controlPlaneURL("eu-west-1", aws.Config{}))
}

func TestConnection_ConfigurationErrorsCallNothing(t *testing.T) {
	f := newProbeFixture(t, callerOK, inService())

	res := f.test(map[string]any{})
	assert.False(t, res.OK)
	assert.Equal(t, providers.StageProvider, res.Stage)

	endpoint := map[string]any{"endpoint_name": "example-chat-endpoint"}
	cfg := testConfig(endpoint)
	cfg.Credentials.AwsBedrock = nil
	res = f.client.TestConnection(context.Background(), cfg)
	assert.False(t, res.OK)
	assert.Equal(t, providers.StageAuthentication, res.Stage)

	cfg = testConfig(endpoint)
	cfg.Credentials.AwsBedrock.Region = "eu-west-1.example"
	res = f.client.TestConnection(context.Background(), cfg)
	assert.False(t, res.OK)
	assert.Equal(t, providers.StageProvider, res.Stage)

	assert.Zero(t, f.describeCalls.Load())
	assert.Zero(t, f.runtime.hits)
}

func TestErrorCodeName(t *testing.T) {
	for in, want := range map[string]string{
		"ValidationException":                            "ValidationException",
		"com.amazonaws.sagemaker#ValidationException":    "ValidationException",
		"AccessDeniedException:http://internal.example/": "AccessDeniedException",
		"": "",
	} {
		assert.Equal(t, want, errorCodeName(in), in)
	}
}

func TestDescribeError_IsAnAPIError(t *testing.T) {
	var err error = &describeError{status: http.StatusBadRequest, code: "ValidationException", message: "x"}
	var apiErr smithy.APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, "ValidationException", apiErr.ErrorCode())
	assert.True(t, strings.Contains(err.Error(), "DescribeEndpoint"))
}
