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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
	stsCalls      atomic.Int32
	describeCalls atomic.Int32
	describeReq   atomic.Pointer[http.Request]
	describeBody  atomic.Pointer[string]
}

func newProbeFixture(t *testing.T, sts fakeAnswer, describe fakeAnswer) *probeFixture {
	t.Helper()
	isolateAWSEnv(t)
	f := &probeFixture{runtime: &fakeRuntime{}}

	stsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.stsCalls.Add(1)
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

	// The fakes are reached the way an operator points the SDK elsewhere, so
	// the production endpoint lookup is what the tests exercise.
	t.Setenv("AWS_ENDPOINT_URL_STS", stsSrv.URL)
	t.Setenv("AWS_ENDPOINT_URL_SAGEMAKER", describeSrv.URL)

	f.client = newTestClient(f.runtime)
	f.client.probeRuntimeForTest = f.runtime
	return f
}

func (f *probeFixture) test(options map[string]any) providers.ProbeResult {
	return f.testIn(context.Background(), options)
}

func (f *probeFixture) testIn(ctx context.Context, options map[string]any) providers.ProbeResult {
	if options == nil {
		options = map[string]any{"endpoint_name": "example-chat-endpoint"}
	}
	return f.client.TestConnection(ctx, testConfig(options))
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

	t.Run("container up but busy or failing on this request", func(t *testing.T) {
		for _, status := range []int32{408, 429, 500, 503} {
			f := newProbeFixture(t, callerOK, denied)
			f.runtime.err = modelError(status, `{"error":{"message":"try again"}}`)
			res := f.test(nil)
			assert.True(t, res.OK, "status %d: %s", status, res.Message)
			assert.Equal(t, reachableWithoutDescribeMessage, res.Message)
		}
	})

	t.Run("container rejects the test request", func(t *testing.T) {
		for name, tc := range map[string]struct {
			status  int32
			body    string
			message string
		}{
			"unknown served model":   {404, `{"object":"error","message":"The model ` + "`org/typo`" + ` does not exist.","code":404}`, "The model `org/typo` does not exist."},
			"no Messages API":        {422, `Unprocessable Entity: route not found`, "Unprocessable Entity: route not found"},
			"unknown model in a 400": {400, `invalid model name: org/typo`, "invalid model name: org/typo"},
			"no chat route":          {400, `{"error":"\"inputs\" is required"}`, `is required`},
			"no chat template":       {400, `Cannot use chat template functions because tokenizer.chat_template is not set`, "chat_template is not set"},
			"any other 400":          {400, `max_tokens is too large for this model`, "max_tokens is too large for this model"},
			"container credentials":  {401, `unauthorized`, "unauthorized"},
			"wrapped by LMI":         {500, `{"error":"error=ErrorInfo(message=\"The model ` + "`x`" + ` does not exist.\", type='NotFoundError', param=None, code=404)","code":500}`, "The model `x` does not exist."},
		} {
			t.Run(name, func(t *testing.T) {
				f := newProbeFixture(t, callerOK, denied)
				f.runtime.err = modelError(tc.status, tc.body)
				res := f.test(nil)
				assert.False(t, res.OK)
				assert.Equal(t, providers.StageProvider, res.Stage)
				assert.Contains(t, res.Message, "the container rejected the test request: ")
				assert.Contains(t, res.Message, tc.message)
			})
		}
	})

	t.Run("throttled or not ready is the endpoint answering", func(t *testing.T) {
		for _, code := range []string{"ThrottlingException", "ModelNotReadyException", "ServiceUnavailable"} {
			f := newProbeFixture(t, callerOK, denied)
			f.runtime.err = &smithy.GenericAPIError{Code: code, Message: "slow down"}
			res := f.test(nil)
			assert.True(t, res.OK, "%s: %s", code, res.Message)
			assert.Equal(t, providers.StageProvider, res.Stage)
			assert.Contains(t, res.Message, code)
		}
	})

	t.Run("runtime validation error keeps its reason", func(t *testing.T) {
		f := newProbeFixture(t, callerOK, denied)
		f.runtime.err = &smithy.GenericAPIError{Code: "ValidationError", Message: "Inference Component Name header is required when the endpoint uses inference components."}
		res := f.test(nil)
		assert.False(t, res.OK)
		assert.Equal(t, "SageMaker rejected the test request: Inference Component Name header is required when the endpoint uses inference components.", res.Message)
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
	assert.Equal(t, int32(1), f.stsCalls.Load())
	assert.Zero(t, f.describeCalls.Load(), "nothing is described with refused credentials")
}

func TestConnection_DescribeRejectsTheSignature(t *testing.T) {
	f := newProbeFixture(t, callerOK, awsJSONError("UnrecognizedClientException", "The security token included in the request is invalid."))
	res := f.test(nil)
	assert.False(t, res.OK)
	assert.Equal(t, providers.StageAuthentication, res.Stage)
	assert.Zero(t, f.runtime.hits)
}

// An answer without an AWS error code came from something else on the way,
// such as an egress proxy that allows the runtime host but not the API host.
// Its 403 is not AWS rejecting the credentials STS just accepted.
func TestConnection_DescribeAnswerNotFromAWS(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusServiceUnavailable} {
		f := newProbeFixture(t, callerOK, fakeAnswer{status: status, body: "<html>blocked by policy</html>"})
		f.runtime.out = &sagemakerruntime.InvokeEndpointOutput{Body: []byte(chatCompletion)}
		res := f.test(nil)
		assert.True(t, res.OK, "status %d: %s", status, res.Message)
		assert.Equal(t, reachableAPIUnreachableMessage, res.Message)
		assert.Equal(t, 1, f.runtime.hits)

		g := newProbeFixture(t, callerOK, fakeAnswer{status: status, body: "<html>blocked by policy</html>"})
		res = g.testIn(providers.WithPassiveProbe(context.Background()), nil)
		assert.False(t, res.OK)
		assert.Equal(t, providers.StageUnsupported, res.Stage, "a health check that saw nothing of the endpoint is unknown")
		assert.Zero(t, g.runtime.hits)
	}
}

func TestConnection_DescribeThrottledOrFailing(t *testing.T) {
	answers := map[string]fakeAnswer{
		"throttled":       awsJSONError("ThrottlingException", "Rate exceeded"),
		"internal error":  {status: http.StatusInternalServerError, body: `{"__type":"InternalFailure","message":"internal error"}`},
		"service failing": {status: http.StatusServiceUnavailable, body: `{"__type":"ServiceUnavailable","message":"try later"}`},
	}
	for name, answer := range answers {
		t.Run(name, func(t *testing.T) {
			f := newProbeFixture(t, callerOK, answer)
			f.runtime.out = &sagemakerruntime.InvokeEndpointOutput{Body: []byte(chatCompletion)}
			res := f.test(nil)
			assert.True(t, res.OK, res.Message)
			assert.Equal(t, reachableDescribeBusyMessage, res.Message)

			g := newProbeFixture(t, callerOK, answer)
			res = g.testIn(providers.WithPassiveProbe(context.Background()), nil)
			assert.False(t, res.OK)
			assert.Equal(t, providers.StageUnsupported, res.Stage)
			assert.Equal(t, passiveDescribeBusyMessage, res.Message)
			assert.Zero(t, g.runtime.hits)
		})
	}
}

func TestConnection_STSUnreachable(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()

	t.Run("static keys go on to the endpoint", func(t *testing.T) {
		f := newProbeFixture(t, callerOK, inService("AllTraffic"))
		t.Setenv("AWS_ENDPOINT_URL_STS", closed.URL)
		t.Setenv("AWS_MAX_ATTEMPTS", "1")
		res := f.test(nil)
		assert.True(t, res.OK, res.Message)
		assert.Equal(t, int32(1), f.describeCalls.Load())
	})

	t.Run("an assumed role needs STS for traffic too", func(t *testing.T) {
		f := newProbeFixture(t, callerOK, inService("AllTraffic"))
		t.Setenv("AWS_ENDPOINT_URL_STS", closed.URL)
		t.Setenv("AWS_MAX_ATTEMPTS", "1")
		cfg := testConfig(map[string]any{"endpoint_name": "example-chat-endpoint"})
		cfg.Credentials.AwsBedrock.UseRole = true
		cfg.Credentials.AwsBedrock.RoleARN = "arn:aws:iam::000000000000:role/example-role"
		res := f.client.TestConnection(context.Background(), cfg)
		assert.False(t, res.OK)
		assert.Equal(t, providers.StageConnectivity, res.Stage)
		assert.Zero(t, f.describeCalls.Load())
	})

	t.Run("STS rejecting static keys still fails", func(t *testing.T) {
		f := newProbeFixture(t, fakeAnswer{status: http.StatusForbidden, body: stsInvalidToken}, inService("AllTraffic"))
		res := f.test(nil)
		assert.False(t, res.OK)
		assert.Equal(t, providers.StageAuthentication, res.Stage)
	})
}

func TestConnection_DescribeValidationErrorIsNotNotFound(t *testing.T) {
	f := newProbeFixture(t, callerOK, awsJSONError("ValidationException", "1 validation error detected: Value at 'endpointName' failed to satisfy constraint"))
	res := f.test(nil)
	assert.False(t, res.OK)
	assert.Equal(t, "AWS error: ValidationException", res.Message)
}

func TestConnection_RegionWithoutAKnownControlPlaneInvokes(t *testing.T) {
	f := newProbeFixture(t, callerOK, inService("AllTraffic"))
	t.Setenv("AWS_ENDPOINT_URL_SAGEMAKER", "")
	f.runtime.out = &sagemakerruntime.InvokeEndpointOutput{Body: []byte(chatCompletion)}
	cfg := testConfig(map[string]any{"endpoint_name": "example-chat-endpoint"})
	cfg.Credentials.AwsBedrock.Region = "us-iso-east-1"

	res := f.client.TestConnection(context.Background(), cfg)

	assert.True(t, res.OK, res.Message)
	assert.Equal(t, reachableUndescribedMessage, res.Message)
	assert.Zero(t, f.describeCalls.Load())
}

func TestControlPlaneURL(t *testing.T) {
	isolateAWSEnv(t)
	ctx := context.Background()
	c := &client{}

	assert.Equal(t, "https://api.sagemaker.eu-west-1.amazonaws.com", c.controlPlaneURL(ctx, "eu-west-1", aws.Config{}))
	assert.Equal(t, "", c.controlPlaneURL(ctx, "us-iso-east-1", aws.Config{}), "no known host in the isolated partitions")

	global := aws.Config{BaseEndpoint: aws.String("http://global.example:4566/")}
	assert.Equal(t, "http://global.example:4566", c.controlPlaneURL(ctx, "eu-west-1", global), "the endpoint the AWS config resolved")

	t.Setenv("AWS_ENDPOINT_URL_SAGEMAKER", "http://sagemaker.example:9000")
	assert.Equal(t, "http://sagemaker.example:9000", c.controlPlaneURL(ctx, "eu-west-1", global), "the service variable wins")

	t.Setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "true")
	assert.Equal(t, "https://api.sagemaker.eu-west-1.amazonaws.com", c.controlPlaneURL(ctx, "eu-west-1", aws.Config{}))
}

func TestControlPlaneURL_LeavesFIPSAndDualStackToTheSDK(t *testing.T) {
	for _, env := range []string{"AWS_USE_FIPS_ENDPOINT", "AWS_USE_DUALSTACK_ENDPOINT"} {
		t.Run(env, func(t *testing.T) {
			isolateAWSEnv(t)
			t.Setenv(env, "true")
			cfg, err := awsConfig(context.Background(), testConfig(nil).Credentials)
			require.NoError(t, err)
			assert.Equal(t, "", (&client{}).controlPlaneURL(context.Background(), "us-gov-west-1", cfg))
		})
	}
}

func TestConnection_HealthCheckNeverInvokes(t *testing.T) {
	denied := awsJSONError("AccessDeniedException", "not authorized to perform sagemaker:DescribeEndpoint")
	ctx := providers.WithPassiveProbe(context.Background())

	// The identity may lack sagemaker:InvokeEndpoint too, so a check that
	// never looked at the endpoint is unknown, not OK.
	t.Run("describe denied", func(t *testing.T) {
		f := newProbeFixture(t, callerOK, denied)
		res := f.testIn(ctx, nil)
		assert.False(t, res.OK)
		assert.Equal(t, providers.StageUnsupported, res.Stage)
		assert.Equal(t, passiveWithoutDescribeMessage, res.Message)
		assert.Zero(t, f.runtime.hits)
	})

	t.Run("no known control plane", func(t *testing.T) {
		f := newProbeFixture(t, callerOK, inService("AllTraffic"))
		t.Setenv("AWS_ENDPOINT_URL_SAGEMAKER", "")
		cfg := testConfig(map[string]any{"endpoint_name": "example-chat-endpoint"})
		cfg.Credentials.AwsBedrock.Region = "us-iso-east-1"
		res := f.client.TestConnection(ctx, cfg)
		assert.False(t, res.OK)
		assert.Equal(t, providers.StageUnsupported, res.Stage)
		assert.Equal(t, passiveUndescribedMessage, res.Message)
		assert.Zero(t, f.runtime.hits)
	})

	t.Run("described endpoint is still checked", func(t *testing.T) {
		f := newProbeFixture(t, callerOK, describeAnswer("Creating", ""))
		res := f.testIn(ctx, nil)
		assert.False(t, res.OK)
		assert.Equal(t, `endpoint "example-chat-endpoint" is Creating`, res.Message)
		assert.Zero(t, f.runtime.hits)
	})
}

func TestConnection_UnreachableAPIHostFallsBackToInvoke(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()

	f := newProbeFixture(t, callerOK, inService("AllTraffic"))
	t.Setenv("AWS_ENDPOINT_URL_SAGEMAKER", closed.URL)
	f.runtime.out = &sagemakerruntime.InvokeEndpointOutput{Body: []byte(chatCompletion)}

	res := f.test(nil)
	assert.True(t, res.OK, res.Message)
	assert.Equal(t, reachableAPIUnreachableMessage, res.Message)
	assert.Equal(t, 1, f.runtime.hits)

	g := newProbeFixture(t, callerOK, inService("AllTraffic"))
	t.Setenv("AWS_ENDPOINT_URL_SAGEMAKER", closed.URL)
	res = g.testIn(providers.WithPassiveProbe(context.Background()), nil)
	assert.False(t, res.OK)
	assert.Equal(t, providers.StageUnsupported, res.Stage)
	assert.Equal(t, passiveAPIUnreachableMessage, res.Message)
	assert.Zero(t, g.runtime.hits)
}

func TestConnection_RunningOutOfTimeIsATimeout(t *testing.T) {
	isolateAWSEnv(t)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(300 * time.Millisecond):
		}
	}))
	t.Cleanup(slow.Close)
	t.Setenv("AWS_ENDPOINT_URL_STS", slow.URL)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	res := newTestClient(&fakeRuntime{}).TestConnection(ctx, testConfig(map[string]any{"endpoint_name": "example-chat-endpoint"}))

	assert.False(t, res.OK)
	assert.Equal(t, testTimeoutMessage, res.Message, "a slow call is not reported as AWS being unreachable")
}

func TestConnection_DescribeWithoutAStatus(t *testing.T) {
	f := newProbeFixture(t, callerOK, fakeAnswer{status: http.StatusOK, body: `{}`})
	res := f.test(nil)
	assert.False(t, res.OK)
	assert.Equal(t, noStatusMessage, res.Message)
}

func TestConnection_DescribeErrorCodeIsBounded(t *testing.T) {
	f := newProbeFixture(t, callerOK, fakeAnswer{status: http.StatusBadGateway, body: `{"__type":"proxy says: upstream internal-host.example unavailable"}`})
	f.runtime.out = &sagemakerruntime.InvokeEndpointOutput{Body: []byte(chatCompletion)}
	res := f.test(nil)
	assert.True(t, res.OK, res.Message)
	assert.Equal(t, reachableAPIUnreachableMessage, res.Message, "a code that is not AWS-shaped is not from AWS, and not relayed")
	assert.NotContains(t, res.Message, "internal-host")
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

	assert.Zero(t, f.stsCalls.Load(), "a configuration error never reaches STS")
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

// A proxy or load balancer between the gateway and AWS answers with a page
// the SDK cannot decode, or with no error code. Its 403 does not judge the
// credentials and its 503 does not mean the endpoint is busy.
func TestConnection_InvokeAnswerNotFromAWS(t *testing.T) {
	denied := awsJSONError("AccessDeniedException", "not authorized to perform sagemaker:DescribeEndpoint")
	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"html 403":           {awsResponseError(http.StatusForbidden, &smithy.DeserializationError{Err: errors.New("invalid character '<'")}), http.StatusForbidden},
		"503 without a code": {awsResponseError(http.StatusServiceUnavailable, &smithy.GenericAPIError{Code: "UnknownError", Message: "no healthy upstream"}), http.StatusServiceUnavailable},
		"429 without a code": {awsResponseError(http.StatusTooManyRequests, &smithy.GenericAPIError{Code: "UnknownError"}), http.StatusTooManyRequests},
	} {
		t.Run(name, func(t *testing.T) {
			f := newProbeFixture(t, callerOK, denied)
			f.runtime.err = tc.err
			res := f.test(nil)
			assert.False(t, res.OK, res.Message)
			assert.Equal(t, providers.StageConnectivity, res.Stage)
			assert.Equal(t, fmt.Sprintf(notFromAWSMessageFormat, tc.status), res.Message)
		})
	}
}

const stsThrottled = `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error><Type>Sender</Type><Code>Throttling</Code><Message>Rate exceeded</Message></Error>
  <RequestId>test-request</RequestId>
</ErrorResponse>`

func roleConfig() *providers.Config {
	cfg := testConfig(map[string]any{"endpoint_name": "example-chat-endpoint"})
	cfg.Credentials.AwsBedrock.UseRole = true
	cfg.Credentials.AwsBedrock.RoleARN = "arn:aws:iam::000000000000:role/example-role"
	return cfg
}

func TestConnection_STSAnswersThatDoNotJudgeTheCredentials(t *testing.T) {
	answers := map[string]fakeAnswer{
		"throttled":       {status: http.StatusBadRequest, body: stsThrottled},
		"proxy html 403":  {status: http.StatusForbidden, body: "<html>blocked by policy</html>"},
		"proxy empty 503": {status: http.StatusServiceUnavailable},
	}
	for name, answer := range answers {
		t.Run(name+": static keys go on", func(t *testing.T) {
			f := newProbeFixture(t, answer, inService("AllTraffic"))
			t.Setenv("AWS_MAX_ATTEMPTS", "1")
			res := f.test(nil)
			assert.True(t, res.OK, res.Message)
			assert.Equal(t, int32(1), f.describeCalls.Load())
		})
		t.Run(name+": an assumed role is not blamed", func(t *testing.T) {
			f := newProbeFixture(t, answer, inService("AllTraffic"))
			t.Setenv("AWS_MAX_ATTEMPTS", "1")
			res := f.client.TestConnection(context.Background(), roleConfig())
			assert.False(t, res.OK)
			assert.Equal(t, providers.StageConnectivity, res.Stage, res.Message)
			assert.Zero(t, f.describeCalls.Load())

			res = f.client.TestConnection(providers.WithPassiveProbe(context.Background()), roleConfig())
			assert.False(t, res.OK)
			assert.Equal(t, providers.StageUnsupported, res.Stage, "a health check shows it as unknown")
		})
	}
}

// STS that accepts the connection and never answers must not take the whole
// test: static keys go on to the endpoint after the identity budget.
func TestConnection_SilentSTSHasItsOwnBudget(t *testing.T) {
	done := make(chan struct{})
	silent := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-done:
		}
	}))
	t.Cleanup(silent.Close)
	t.Cleanup(func() { close(done) })

	f := newProbeFixture(t, callerOK, inService("AllTraffic"))
	t.Setenv("AWS_ENDPOINT_URL_STS", silent.URL)
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
	ctx, cancel := context.WithTimeout(context.Background(), providers.ProbeHTTPTimeout)
	defer cancel()

	start := time.Now()
	res := f.testIn(ctx, nil)
	assert.True(t, res.OK, res.Message)
	assert.Equal(t, int32(1), f.describeCalls.Load())
	assert.Less(t, time.Since(start), identityBudget+2*time.Second)

	res = f.client.TestConnection(ctx, roleConfig())
	assert.False(t, res.OK)
	assert.Equal(t, stsTimeoutMessage, res.Message)
}
