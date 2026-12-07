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
	"os"
	"strconv"
	"strings"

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
	probeTimeoutMessage             = "the endpoint did not answer within the test timeout; it may be starting or scaling up"
	scalingUpMessage                = "endpoint reachable; the inference component has no capacity yet and is scaling up"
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
// serving with the configured variant (DescribeEndpoint). An identity allowed
// to invoke the endpoint but not to describe it is checked with a one-token
// InvokeEndpoint instead. The inference component is not described, which
// would need one more permission; a wrong component name only shows up on
// that invoke path or on the first real request.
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
		return awsauth.ClassifyProbeError(err)
	}
	if _, err := sts.NewFromConfig(awsCfg, c.stsOptions).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}); err != nil {
		return awsauth.ClassifyProbeError(err)
	}

	baseURL := c.controlPlaneURL(region, awsCfg)
	if baseURL == "" {
		return c.probeByInvoking(ctx, awsCfg, opts, region, reachableUndescribedMessage)
	}
	desc, err := describeEndpoint(ctx, awsCfg, baseURL, opts.EndpointName)
	switch {
	case isAccessDenied(err):
		return c.probeByInvoking(ctx, awsCfg, opts, region, reachableWithoutDescribeMessage)
	case isDescribedEndpointMissing(err):
		return endpointNotFound(opts.EndpointName, region)
	case err != nil:
		return awsauth.ClassifyProbeError(err)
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

// probeByInvoking sends a one-token request with a throwaway runtime client
// built from the test's AWS config, so a test never adds to the client pool.
// A chat completion, or an error the container itself returned, shows the
// endpoint is reachable and the identity may invoke it. The SDK reads the
// whole answer; SageMaker caps a real-time response at a few megabytes and
// max_tokens keeps a chat container's far smaller.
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
		return providers.ProbeResult{OK: true, Stage: providers.StageProvider, Message: reachable}
	case isAccessDenied(err):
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
	return awsauth.ClassifyProbeError(err)
}

func (c *client) probeRuntime(awsCfg aws.Config) runtimeAPI {
	if c.probe.runtime != nil {
		return c.probe.runtime
	}
	return sdkRuntime{Client: sagemakerruntime.NewFromConfig(awsCfg, retryUnsentOnce)}
}

func (c *client) stsOptions(o *sts.Options) {
	if c.probe.stsBaseURL != "" {
		o.BaseEndpoint = aws.String(c.probe.stsBaseURL)
	}
}

// controlPlaneURL is the SageMaker API origin for region, overridden as the
// SDK clients are: AWS_ENDPOINT_URL_SAGEMAKER first, then the global endpoint
// the AWS config resolved (AWS_ENDPOINT_URL or a profile's endpoint_url).
// Both give way to AWS_IGNORE_CONFIGURED_ENDPOINT_URLS. The SDK resolves the
// service-specific setting inside each service client, and this call has no
// client of its own, so it reads that one variable itself. The URL is empty
// when the gateway does not know the region's control-plane host (the
// isolated partitions).
func (c *client) controlPlaneURL(region string, awsCfg aws.Config) string {
	if c.probe.controlPlaneBaseURL != "" {
		return c.probe.controlPlaneBaseURL
	}
	if configured := configuredControlPlaneURL(awsCfg); configured != "" {
		return configured
	}
	host := provider.SageMakerAPIHost(region)
	if host == "" {
		return ""
	}
	return "https://" + host
}

func configuredControlPlaneURL(awsCfg aws.Config) string {
	if ignore, _ := strconv.ParseBool(os.Getenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS")); ignore {
		return ""
	}
	if v := strings.TrimSpace(os.Getenv("AWS_ENDPOINT_URL_SAGEMAKER")); v != "" {
		return strings.TrimRight(v, "/")
	}
	return strings.TrimRight(aws.ToString(awsCfg.BaseEndpoint), "/")
}

func providerFailure(message string) providers.ProbeResult {
	return providers.ProbeResult{Stage: providers.StageProvider, Message: message}
}

func endpointNotFound(name, region string) providers.ProbeResult {
	return providerFailure(fmt.Sprintf("endpoint %q not found in %s", name, region))
}

func isAccessDenied(err error) bool {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.ErrorCode() {
	case "AccessDenied", "AccessDeniedException":
		return true
	}
	return false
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
