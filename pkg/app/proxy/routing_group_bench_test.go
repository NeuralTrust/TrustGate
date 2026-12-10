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

package proxy

import (
	"strings"
	"testing"

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

func BenchmarkRequestGroup(b *testing.B) {
	input := strings.Repeat("x", 64<<10)
	body := []byte(`{"model":"model-west","input":"` + input + `","store":false}`)
	member := func(model, group string) consumerdomain.LBPoolMember {
		return consumerdomain.LBPoolMember{RegistryID: ids.New[ids.RegistryKind](), Model: model, Group: group}
	}
	pools := map[string][]consumerdomain.LBPoolMember{
		"no groups": {member("model-west", ""), member("model-central", "")},
		"grouped":   {member("model-west", "family"), member("model-central", "family")},
	}
	for name, members := range pools {
		b.Run(name, func(b *testing.B) {
			rc := &appconsumer.RoutableConsumer{Consumer: &consumerdomain.Consumer{
				LBConfig: &consumerdomain.LBConfig{Enabled: true, Algorithm: algorithm.LowestLatency, Members: members},
			}}
			req := &infracontext.RequestContext{Body: body, SourceFormat: string(adapter.FormatOpenAIResponses)}
			intent := routingdomain.Intent{Model: "model-west"}
			b.ReportAllocs()
			for b.Loop() {
				_ = requestGroup(rc, req, intent)
			}
		})
	}
}
