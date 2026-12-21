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

package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadConfigReadsTheKubernetesIdentity(t *testing.T) {
	minimumEnv(t)
	t.Setenv("K8S_DEPLOYMENT_NAME", "agentgateway-proxy")
	t.Setenv("K8S_NAMESPACE_NAME", "agentgateway")
	t.Setenv("K8S_POD_NAME", "agentgateway-proxy-0")

	cfg, err := LoadConfig()
	require.NoError(t, err)
	require.Equal(t, KubernetesResource{
		DeploymentName: "agentgateway-proxy",
		NamespaceName:  "agentgateway",
		PodName:        "agentgateway-proxy-0",
	}, cfg.Kubernetes)
}

func TestLoadConfigLeavesTheKubernetesIdentityEmptyOutsideKubernetes(t *testing.T) {
	minimumEnv(t)
	t.Setenv("K8S_DEPLOYMENT_NAME", "")
	t.Setenv("K8S_NAMESPACE_NAME", "")
	t.Setenv("K8S_POD_NAME", "")

	cfg, err := LoadConfig()
	require.NoError(t, err)
	require.Equal(t, KubernetesResource{}, cfg.Kubernetes)
}
