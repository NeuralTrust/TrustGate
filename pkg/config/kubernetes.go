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

// KubernetesResource is the k8s.* identity of the running pod, as the downward
// API hands it over. It belongs on the operational resource only, never on
// product events or usage records, whose collector can be a tenant's. Empty
// fields are left off the resource.
type KubernetesResource struct {
	DeploymentName string
	NamespaceName  string
	PodName        string
}

// LoadKubernetesResource reads K8S_DEPLOYMENT_NAME, K8S_NAMESPACE_NAME and
// K8S_POD_NAME. Outside Kubernetes all three are unset and the result is empty.
func LoadKubernetesResource() KubernetesResource {
	return KubernetesResource{
		DeploymentName: getEnv("K8S_DEPLOYMENT_NAME", ""),
		NamespaceName:  getEnv("K8S_NAMESPACE_NAME", ""),
		PodName:        getEnv("K8S_POD_NAME", ""),
	}
}
