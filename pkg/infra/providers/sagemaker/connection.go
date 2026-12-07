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
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/provider"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/awsauth"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sagemakerruntime"
	"github.com/aws/aws-sdk-go-v2/service/sagemakerruntime/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	smithy "github.com/aws/smithy-go"
)

const (
	reachableWithoutDescribeMessage = "endpoint reachable; DescribeEndpoint not permitted"
	reachableUndescribedMessage     = "endpoint reachable; its status cannot be described in this region"
	reachableAPIUnreachableMessage  = "endpoint reachable; the SageMaker API host could not be reached, so its status was not checked"
	probeTimeoutMessage             = "the endpoint did not answer within the test timeout; it may be starting or scaling up"
	testTimeoutMessage              = "the connection test timed out while contacting AWS"
	scalingUpMessage                = "endpoint reachable; the inference component has no capacity yet and is scaling up"
	noStatusMessage                 = "DescribeEndpoint returned no endpoint status"

	// A background health check never invokes the endpoint, which the
	// registry page would otherwise do on every load for an identity that
	// may invoke but not describe it: on a serverless endpoint each test is
	// billed, and on a scale-to-zero component it brings up capacity.
	passiveWithoutDescribeMessage = "credentials accepted; DescribeEndpoint not permitted, so the endpoint was not checked. Test connection checks it with one request"
	passiveUndescribedMessage     = "credentials accepted; the endpoint's status cannot be described here, so it was not checked. Test connection checks it with one request"
	passiveAPIUnreachableMessage  = "credentials accepted; the SageMaker API host could not be reached, so the endpoint was not checked. Test connection checks it with one request"
)

// describeBudget bounds DescribeEndpoint inside the test's own deadline, so
// an API host the gateway cannot reach (a VPC with interface endpoints for
// the runtime and STS only) leaves time to check the endpoint by invoking it.
const describeBudget = 3 * time.Second

// servingStatuses are the endpoint states in which SageMaker serves requests.
// An endpoint being updated or rolled back keeps serving its current
// configuration, so it passes the test with its status named.
var servingStatuses = map[string]bool{
	"InService":            true,
	"Updating":             true,
	"SystemUpdating":       true,
	"RollingBack":          true,
	"UpdateRollbackFailed": true,
}

var pingBody = []byte(`{"messages":[{"role":"user","content":"ping"}],"max_tokens":1}`)

var _ providers.ConnectionTester = (*client)(nil)

// TestConnection checks, in order, the registry's options, that AWS accepts
// its credentials (STS GetCallerIdentity), and that the endpoint exists and is
// serving with the configured variant (DescribeEndpoint). When the endpoint
// cannot be described (the identity may not, the API host is unreachable, or
// the region's control-plane host is unknown) it is checked with a one-token
// InvokeEndpoint instead, except in a background health check
// (providers.IsPassiveProbe), which never invokes. The inference component is
// not described, which would need one more permission; a wrong component name
// only shows up on that invoke path or on the first real request.
func (c *client) TestConnection(ctx context.Context, cfg *providers.Config) providers.ProbeResult {
	opts, err := providers.DecodeSageMakerOptions(cfg.Options)
	if err != nil {
		return providerFailure(err.Error())
	}
	if err := checkCredentials(cfg.Credentials); err != nil {
		if errors.Is(err, errCredentialsRequired) {
			return providers.ProbeResult{Stage: providers.StageAuthentication, Message: err.Error()}
		}
		return providerFailure(err.Error())
	}
	region := cfg.Credentials.AwsBedrock.Region

	awsCfg, err := awsConfig(ctx, cfg.Credentials)
	if err != nil {
		return classifyAWSError(ctx, err)
	}
	if _, err := sts.NewFromConfig(awsCfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}); err != nil {
		return classifyAWSError(ctx, err)
	}

	baseURL := c.controlPlaneURL(ctx, region, awsCfg)
	if baseURL == "" {
		return c.checkWithoutDescribe(ctx, awsCfg, opts, region, reachableUndescribedMessage, passiveUndescribedMessage)
	}
	describeCtx, cancel := context.WithTimeout(ctx, describeBudget)
	desc, err := describeEndpoint(describeCtx, awsCfg, baseURL, opts.EndpointName)
	cancel()
	var apiErr smithy.APIError
	switch {
	case err == nil:
	case awsauth.IsAccessDenied(err):
		return c.checkWithoutDescribe(ctx, awsCfg, opts, region, reachableWithoutDescribeMessage, passiveWithoutDescribeMessage)
	case isDescribedEndpointMissing(err):
		return endpointNotFound(opts.EndpointName, region)
	case errors.As(err, &apiErr):
		return awsauth.ClassifyProbeError(err)
	case ctx.Err() != nil:
		return testTimedOut()
	default:
		return c.checkWithoutDescribe(ctx, awsCfg, opts, region, reachableAPIUnreachableMessage, passiveAPIUnreachableMessage)
	}
	if desc.EndpointStatus == "" {
		return providerFailure(noStatusMessage)
	}
	if !servingStatuses[desc.EndpointStatus] {
		msg := fmt.Sprintf("endpoint %q is %s", opts.EndpointName, desc.EndpointStatus)
		if desc.FailureReason != "" {
			msg += ": " + redact(desc.FailureReason)
		}
		return providerFailure(msg)
	}
	if opts.TargetVariant != "" && !desc.hasVariant(opts.TargetVariant) {
		return providerFailure(fmt.Sprintf("endpoint %q has no production variant %q", opts.EndpointName, opts.TargetVariant))
	}
	res := providers.ProbeResult{OK: true, Stage: providers.StageProvider}
	if desc.EndpointStatus != endpointInService {
		res.Message = fmt.Sprintf("endpoint %q is %s and serving its current configuration", opts.EndpointName, desc.EndpointStatus)
	}
	return res
}

const endpointInService = "InService"

// checkWithoutDescribe checks an endpoint that could not be described: by a
// one-token invoke, or, in a background health check, not at all, since the
// credentials already passed STS.
func (c *client) checkWithoutDescribe(
	ctx context.Context,
	awsCfg aws.Config,
	opts providers.SageMakerOptions,
	region, reachable, passive string,
) providers.ProbeResult {
	if providers.IsPassiveProbe(ctx) {
		return providers.ProbeResult{OK: true, Stage: providers.StageAuthentication, Message: passive}
	}
	return c.probeByInvoking(ctx, awsCfg, opts, region, reachable)
}

// probeByInvoking sends a one-token request with a throwaway runtime client
// built from the test's AWS config, so a test never adds to the client pool.
// A chat completion, or a container error that is not about the request
// itself, shows the endpoint is reachable and the identity may invoke it. The
// SDK reads the whole answer; SageMaker caps a real-time response at a few
// megabytes and max_tokens keeps a chat container's far smaller.
func (c *client) probeByInvoking(
	ctx context.Context,
	awsCfg aws.Config,
	opts providers.SageMakerOptions,
	region, reachable string,
) providers.ProbeResult {
	body, err := withServedModel(pingBody, opts.ServedModelName)
	if err != nil {
		return providerFailure(err.Error())
	}
	out, err := c.probeRuntime(awsCfg).InvokeEndpoint(ctx, invokeInput(opts, body))
	var modelErr *types.ModelError
	switch {
	case err == nil:
		if !isChatCompletion(out.Body) {
			return providerFailure(unsupportedPayloadMessage)
		}
		return providers.ProbeResult{OK: true, Stage: providers.StageProvider, Message: reachable}
	case errors.As(err, &modelErr):
		if reason, rejected := rejectedTestRequest(modelErr); rejected {
			return providerFailure("the container rejected the test request: " + reason)
		}
		return providers.ProbeResult{OK: true, Stage: providers.StageProvider, Message: reachable}
	case awsauth.IsAccessDenied(err):
		return providers.ProbeResult{Stage: providers.StageAuthentication, Message: accessDeniedMessage}
	case isNoCapacity(err):
		return providers.ProbeResult{OK: true, Stage: providers.StageProvider, Message: scalingUpMessage}
	case isNotFound(err):
		if opts.InferenceComponent != "" {
			return providerFailure(fmt.Sprintf("endpoint %q or inference component %q not found in %s", opts.EndpointName, opts.InferenceComponent, region))
		}
		return endpointNotFound(opts.EndpointName, region)
	case errors.Is(err, context.DeadlineExceeded):
		return providerFailure(probeTimeoutMessage)
	}
	if msg, ok := validationMessage(err); ok {
		return providerFailure("SageMaker rejected the test request: " + truncate(redact(msg), maxRelayedMessage))
	}
	return awsauth.ClassifyProbeError(err)
}

// rejectedTestRequest reports a container error about the request the test
// sent rather than one showing the container is up: an unknown served model
// (vLLM answers 404), a payload the container does not accept (TGI without
// the Messages API answers 422), or a 400 saying the model does not exist or
// is invalid. Real traffic would fail the same way. Any other container error
// shows the container is up. The reason is redacted and cut to size.
func rejectedTestRequest(e *types.ModelError) (string, bool) {
	original := strings.TrimSpace(aws.ToString(e.OriginalMessage))
	status := 0
	if e.OriginalStatusCode != nil {
		status = int(*e.OriginalStatusCode)
	}
	if inner, innerStatus, ok := unwrapLMIError(original); ok {
		original = inner
		if innerStatus != 0 {
			status = innerStatus
		}
	}
	switch {
	case status == http.StatusNotFound, status == http.StatusUnprocessableEntity:
	case status == http.StatusBadRequest && aboutUnknownModel(original):
	default:
		return "", false
	}
	if original == "" {
		original = e.ErrorMessage()
	}
	return truncate(redact(original), maxRelayedMessage), true
}

// aboutUnknownModel reports a message saying the requested model is unknown,
// not one that merely mentions the model ("max_tokens is too large for this
// model").
func aboutUnknownModel(message string) bool {
	m := strings.ToLower(message)
	if !strings.Contains(m, "model") {
		return false
	}
	for _, phrase := range []string{"does not exist", "not found", "unknown", "invalid model"} {
		if strings.Contains(m, phrase) {
			return true
		}
	}
	return false
}

// classifyAWSError classifies a failed AWS call, naming the test's own
// deadline rather than reporting AWS as unreachable when the test ran out of
// time on a slow call.
func classifyAWSError(ctx context.Context, err error) providers.ProbeResult {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) && ctx.Err() != nil {
		return testTimedOut()
	}
	return awsauth.ClassifyProbeError(err)
}

func testTimedOut() providers.ProbeResult {
	return providers.ProbeResult{Stage: providers.StageConnectivity, Message: testTimeoutMessage}
}

func (c *client) probeRuntime(awsCfg aws.Config) runtimeAPI {
	if c.probeRuntimeForTest != nil {
		return c.probeRuntimeForTest
	}
	return sdkRuntime{Client: sagemakerruntime.NewFromConfig(awsCfg, retryUnsentOnce)}
}

// The AWS SDK's own endpoint settings, which its service clients read inside
// the SDK. DescribeEndpoint is signed by hand, without a client of its own,
// so it reads the SageMaker one itself; these are AWS settings, not gateway
// configuration.
const (
	envIgnoreConfiguredEndpoints = "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"
	envSageMakerEndpoint         = "AWS_ENDPOINT_URL_SAGEMAKER"
)

// controlPlaneURL is the SageMaker API origin for region, overridden as the
// SDK clients are: AWS_ENDPOINT_URL_SAGEMAKER first, then the global endpoint
// the AWS config resolved (AWS_ENDPOINT_URL or a profile's endpoint_url).
// Both give way to AWS_IGNORE_CONFIGURED_ENDPOINT_URLS. The URL is empty when
// the gateway does not know the host to call: in the isolated partitions, and
// when FIPS or dual-stack endpoints are configured, whose control-plane hosts
// it does not build. The endpoint is then checked by invoking it through the
// SDK, which resolves those endpoints itself.
func (c *client) controlPlaneURL(ctx context.Context, region string, awsCfg aws.Config) string {
	if configured := configuredControlPlaneURL(awsCfg); configured != "" {
		return configured
	}
	if wantsEndpointVariant(ctx, awsCfg) {
		return ""
	}
	host := provider.SageMakerAPIHost(region)
	if host == "" {
		return ""
	}
	return "https://" + host
}

func configuredControlPlaneURL(awsCfg aws.Config) string {
	if ignore, _ := strconv.ParseBool(os.Getenv(envIgnoreConfiguredEndpoints)); ignore {
		return ""
	}
	if v := strings.TrimSpace(os.Getenv(envSageMakerEndpoint)); v != "" {
		return strings.TrimRight(v, "/")
	}
	return strings.TrimRight(aws.ToString(awsCfg.BaseEndpoint), "/")
}

// wantsEndpointVariant reports whether the AWS config asks for FIPS or
// dual-stack endpoints, read from its sources in the order the SDK reads them.
func wantsEndpointVariant(ctx context.Context, awsCfg aws.Config) bool {
	type fipsSource interface {
		GetUseFIPSEndpoint(context.Context) (aws.FIPSEndpointState, bool, error)
	}
	type dualStackSource interface {
		GetUseDualStackEndpoint(context.Context) (aws.DualStackEndpointState, bool, error)
	}
	fipsSet, dualSet := false, false
	for _, source := range awsCfg.ConfigSources {
		if s, ok := source.(fipsSource); ok && !fipsSet {
			if state, found, err := s.GetUseFIPSEndpoint(ctx); err == nil && found {
				fipsSet = true
				if state == aws.FIPSEndpointStateEnabled {
					return true
				}
			}
		}
		if s, ok := source.(dualStackSource); ok && !dualSet {
			if state, found, err := s.GetUseDualStackEndpoint(ctx); err == nil && found {
				dualSet = true
				if state == aws.DualStackEndpointStateEnabled {
					return true
				}
			}
		}
	}
	return false
}

func providerFailure(message string) providers.ProbeResult {
	return providers.ProbeResult{Stage: providers.StageProvider, Message: message}
}

func endpointNotFound(name, region string) providers.ProbeResult {
	return providerFailure(fmt.Sprintf("endpoint %q not found in %s", name, region))
}

func validationMessage(err error) (string, bool) {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return "", false
	}
	switch apiErr.ErrorCode() {
	case "ValidationException", "ValidationError":
		return apiErr.ErrorMessage(), true
	}
	return "", false
}

// isDescribedEndpointMissing recognises the control plane's answer for an
// unknown endpoint ("Could not find endpoint ...").
func isDescribedEndpointMissing(err error) bool {
	msg, ok := validationMessage(err)
	return ok && strings.Contains(strings.ToLower(msg), "could not find endpoint")
}

// isNotFound recognises a runtime "not found" answer, which may be about the
// endpoint or the inference component the request named. It uses the rule
// chat traffic is mapped with.
func isNotFound(err error) bool {
	msg, ok := validationMessage(err)
	return ok && notFoundText(msg)
}

func isNoCapacity(err error) bool {
	msg, ok := validationMessage(err)
	return ok && noCapacityText(msg)
}
