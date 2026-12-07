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
	reachableAPIUnreachableMessage  = "endpoint reachable; the SageMaker API host could not be reached, or did not answer as AWS, so its status was not checked"
	reachableDescribeBusyMessage    = "endpoint reachable; DescribeEndpoint was throttled or unavailable, so its status was not checked"
	probeTimeoutMessage             = "the endpoint did not answer within the test timeout; it may be starting or scaling up"
	testTimeoutMessage              = "the connection test timed out while contacting AWS"
	scalingUpMessage                = "endpoint reachable; the inference component has no capacity yet and is scaling up"
	noStatusMessage                 = "DescribeEndpoint returned no endpoint status"
	busyMessageFormat               = "endpoint reachable; SageMaker answered %s (busy or not ready yet), which requests retry"
	notFromAWSMessageFormat         = "a host between the gateway and AWS answered HTTP %d instead of AWS; check the egress proxy or endpoint settings"
	stsBusyMessage                  = "STS was throttled or unavailable; the assumed role could not be checked, try again"
	stsTimeoutMessage               = "STS did not answer in time; the assumed role could not be checked"
	passiveSTSMessage               = "not checked: STS could not be reached or was busy. Test connection checks the credentials again" // #nosec G101 -- error message, not a credential

	// A background health check never invokes the endpoint, which the
	// registry page would otherwise do on every load for an identity that
	// may invoke but not describe it: on a serverless endpoint each test is
	// billed, and on a scale-to-zero component it brings up capacity. When
	// it cannot describe the endpoint either, it reports "not checked"
	// (StageUnsupported), which the console shows as unknown.
	passiveWithoutDescribeMessage = "not checked: DescribeEndpoint is not permitted. Test connection checks the endpoint with one request"
	passiveUndescribedMessage     = "not checked: the endpoint's status cannot be described here. Test connection checks the endpoint with one request"
	passiveAPIUnreachableMessage  = "not checked: the SageMaker API host could not be reached or did not answer as AWS. Test connection checks the endpoint with one request"
	passiveDescribeBusyMessage    = "not checked: DescribeEndpoint was throttled or unavailable. Test connection checks the endpoint with one request"
)

// describeBudget and identityBudget bound DescribeEndpoint and STS inside the
// test's own deadline, so a host the gateway cannot reach (a VPC with an
// interface endpoint for the runtime only) leaves time to check the endpoint
// by invoking it.
const (
	describeBudget = 3 * time.Second
	identityBudget = 3 * time.Second
)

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
	if res, failed := checkIdentity(ctx, awsCfg, cfg.Credentials); failed {
		return res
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
	case errors.As(err, &apiErr) && transientStatus(apiErrorStatus(apiErr, err)):
		// A throttled or failing control plane says nothing about the
		// endpoint; DescribeEndpoint has no retryer of its own.
		return c.checkWithoutDescribe(ctx, awsCfg, opts, region, reachableDescribeBusyMessage, passiveDescribeBusyMessage)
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
// one-token invoke, or, in a background health check, not at all. A check
// that did not look at the endpoint is never OK: it reports StageUnsupported,
// which callers show as unknown, because the identity may still lack
// sagemaker:InvokeEndpoint.
func (c *client) checkWithoutDescribe(
	ctx context.Context,
	awsCfg aws.Config,
	opts providers.SageMakerOptions,
	region, reachable, passive string,
) providers.ProbeResult {
	if providers.IsPassiveProbe(ctx) {
		return providers.ProbeResult{Stage: providers.StageUnsupported, Message: passive}
	}
	return c.probeByInvoking(ctx, awsCfg, opts, region, reachable)
}

// checkIdentity asks STS whether AWS accepts the credentials, within its own
// budget. Static keys need no STS call to reach the endpoint, so when STS
// cannot be reached, answers as something other than AWS, or is throttled
// or failing, the test goes on: DescribeEndpoint and InvokeEndpoint reject
// bad keys themselves. Credentials obtained through STS (an assumed role)
// need it for real traffic too, so for them the test stops, without blaming
// the credentials for an answer that does not judge them.
func checkIdentity(ctx context.Context, awsCfg aws.Config, creds providers.Credentials) (providers.ProbeResult, bool) {
	identityCtx, cancel := context.WithTimeout(ctx, identityBudget)
	defer cancel()
	_, err := sts.NewFromConfig(awsCfg).GetCallerIdentity(identityCtx, &sts.GetCallerIdentityInput{})
	if err == nil {
		return providers.ProbeResult{}, false
	}
	if ctx.Err() != nil {
		return testTimedOut(), true
	}
	var apiErr smithy.APIError
	transient := fromAWS(err) && errors.As(err, &apiErr) && transientStatus(apiErrorStatus(apiErr, err))
	if !fromAWS(err) || transient {
		if usesStaticKeys(creds) {
			return providers.ProbeResult{}, false
		}
		if providers.IsPassiveProbe(ctx) {
			return providers.ProbeResult{Stage: providers.StageUnsupported, Message: passiveSTSMessage}, true
		}
		switch {
		case transient:
			return providers.ProbeResult{Stage: providers.StageConnectivity, Message: stsBusyMessage}, true
		case identityCtx.Err() != nil:
			return providers.ProbeResult{Stage: providers.StageConnectivity, Message: stsTimeoutMessage}, true
		}
		return notFromAWS(err), true
	}
	return awsauth.ClassifyProbeError(err), true
}

// fromAWS reports whether err is an answer AWS itself gave: an APIError with
// an AWS-shaped code. A proxy or load balancer on the way answers with a page
// the SDK cannot decode (a DeserializationError carrying only the status) or
// with no error code ("UnknownError"); its 403 does not judge the credentials
// and its 503 does not mean the endpoint is busy.
func fromAWS(err error) bool {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	code := apiErr.ErrorCode()
	return code != "" && code != "UnknownError" && errorCodePattern.MatchString(code)
}

// notFromAWS reports a call that did not get an answer from AWS: it failed on
// the way, or something other than AWS answered.
func notFromAWS(err error) providers.ProbeResult {
	var statusErr interface{ HTTPStatusCode() int }
	if errors.As(err, &statusErr) && statusErr.HTTPStatusCode() != 0 {
		return providers.ProbeResult{Stage: providers.StageConnectivity, Message: fmt.Sprintf(notFromAWSMessageFormat, statusErr.HTTPStatusCode())}
	}
	return awsauth.ClassifyProbeError(err)
}

func usesStaticKeys(creds providers.Credentials) bool {
	a := creds.AwsBedrock
	return a != nil && a.AccessKey != "" && a.SecretKey != "" && !a.UseRole
}

// transientStatus reports a status the request path retries (apiErrorStatus):
// the endpoint, or AWS, is busy or not ready yet, which says nothing about
// the registry's configuration.
func transientStatus(status int) bool {
	return status == http.StatusTooManyRequests || status >= http.StatusInternalServerError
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
	if !fromAWS(err) {
		return notFromAWS(err)
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		// Judged as the request path judges it: throttling and a model that
		// is not ready yet are retried there, so the endpoint is reachable.
		if status := apiErrorStatus(apiErr, err); status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable {
			return providers.ProbeResult{OK: true, Stage: providers.StageProvider, Message: fmt.Sprintf(busyMessageFormat, apiErr.ErrorCode())}
		}
	}
	if msg, ok := validationMessage(err); ok {
		return providerFailure("SageMaker rejected the test request: " + truncate(redact(msg), maxRelayedMessage))
	}
	return awsauth.ClassifyProbeError(err)
}

// rejectedTestRequest reports a container that refused the test's chat
// request: any 4xx except 408 and 429, such as an unknown served model (vLLM
// answers 404), no chat route (TGI without the Messages API answers 422, the
// default inference handler a 400 asking for "inputs") or no chat template.
// Real chat traffic would fail the same way. A 408, a 429 or a 5xx shows the
// container is up but busy or failing on this one request. The reason is
// redacted and cut to size.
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
	if status < http.StatusBadRequest || status >= http.StatusInternalServerError ||
		status == http.StatusRequestTimeout || status == http.StatusTooManyRequests {
		return "", false
	}
	if original == "" {
		original = e.ErrorMessage()
	}
	return truncate(redact(original), maxRelayedMessage), true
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
