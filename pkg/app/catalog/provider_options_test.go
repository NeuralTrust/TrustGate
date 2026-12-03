// Copyright 2026 NeuralTrust
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package catalog

import (
	"reflect"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProviderOptions_AzureAPISurfaces(t *testing.T) {
	t.Parallel()

	options := ProviderOptions(providers.ProviderAzure)
	require.Len(t, options, 1)
	assert.Equal(t, "api", options[0].Key)
	assert.Equal(t, providers.AzureAPIDeployments, options[0].Default)

	values := make([]string, 0, len(options[0].Enum))
	for _, option := range options[0].Enum {
		values = append(values, option.Value)
	}
	assert.Equal(t, []string{
		providers.AzureAPIDeployments,
		providers.AzureAPIOpenAIV1,
		providers.AzureAPIResponses,
		providers.AzureAPIAnthropic,
	}, values)
}

func TestProviderOptions_SageMakerFieldsDecode(t *testing.T) {
	t.Parallel()

	options := ProviderOptions(providers.ProviderSageMaker)
	keys := make([]string, 0, len(options))
	required := make([]string, 0, 1)
	for _, option := range options {
		keys = append(keys, option.Key)
		if option.Required {
			required = append(required, option.Key)
		}
		assert.Equal(t, OptionFieldTypeString, option.Type, option.Key)
		assert.NotEqual(t, "endpoint", option.Key, "the console reads a field keyed endpoint as a URL")
	}
	assert.Equal(t, []string{"endpoint_name", "inference_component", "target_variant", "served_model_name"}, keys)
	assert.Equal(t, []string{"endpoint_name"}, required)

	decoded := reflect.TypeOf(providers.SageMakerOptions{})
	tags := make([]string, 0, decoded.NumField())
	for i := range decoded.NumField() {
		tags = append(tags, decoded.Field(i).Tag.Get("mapstructure"))
	}
	assert.ElementsMatch(t, keys, tags, "every catalog field is a decoded option and the other way round")
}
