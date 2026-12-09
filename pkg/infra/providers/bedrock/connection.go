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

package bedrock

import (
	"context"

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/awsauth"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

func (c *client) TestConnection(ctx context.Context, cfg *providers.Config) providers.ProbeResult {
	awsCfg, err := buildAwsConfig(ctx, cfg.Credentials)
	if err != nil {
		return awsauth.ClassifyProbeError(err)
	}

	stsClient := sts.NewFromConfig(awsCfg)
	if _, err := stsClient.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}); err != nil {
		return awsauth.ClassifyProbeError(err)
	}

	return providers.ProbeResult{OK: true, Stage: providers.StageAuthentication}
}
