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

package modules

import "github.com/NeuralTrust/TrustGate/pkg/container"

func All(plane string, dbless bool) []container.Option {
	if dbless && isDataPlane(plane) {
		return append(dataPlaneModules(), container.WithModule(servingPlaneModule(plane)))
	}
	opts := fullModules()
	return append(opts,
		container.WithModule(servingPlaneModule(plane)),
		container.WithModule(adminReadiness(plane)),
		container.WithModule(usageForPlane(plane)),
	)
}

// Plane names, as the binary's first argument gives them.
const (
	PlaneAdmin  = "admin"
	PlaneProxy  = "proxy"
	PlaneMCP    = "mcp"
	PlaneAgent  = "agent"
	PlaneRun    = "run"
	PlaneWorker = "worker"
)

func isDataPlane(plane string) bool {
	return plane == PlaneProxy || plane == PlaneMCP || plane == PlaneAgent || plane == PlaneWorker
}

func fullModules() []container.Option {
	return []container.Option{
		container.WithModule(Core),
		container.WithModule(API),
		container.WithModule(Cache),
		container.WithModule(CacheEvents),
		container.WithModule(Session),
		container.WithModule(Telemetry),
		container.WithModule(UsageRecords),
		container.WithModule(Auth),
		container.WithModule(KeyGroups),
		container.WithModule(OAuthClients),
		container.WithModule(Policy),
		container.WithModule(Plugins),
		container.WithModule(LoadBalancer),
		container.WithModule(Gateway),
		container.WithModule(Registry),
		container.WithModule(Consumer),
		container.WithModule(SecretStoresModule),
		container.WithModule(Catalog),
		container.WithModule(Store),
		container.WithModule(Providers),
		container.WithModule(RateLimit),
		container.WithModule(Proxy),
		container.WithModule(TrafficLabels),
		container.WithModule(STS),
		container.WithModule(MCP),
		container.WithModule(MCPVaultPostgres),
		container.WithModule(ServerAdmin),
		container.WithModule(ServerProxy),
		container.WithModule(ServerMCP),
		container.WithModule(A2A),
		container.WithModule(ServerAgent),
		container.WithModule(Usage),
		container.WithModule(ControlConfigSync),
	}
}

func dataPlaneModules() []container.Option {
	return []container.Option{
		container.WithModule(CoreData),
		container.WithModule(SecretStoresModule),
		container.WithModule(API),
		container.WithModule(Cache),
		container.WithModule(CacheEvents),
		container.WithModule(Session),
		container.WithModule(Telemetry),
		container.WithModule(UsageRecords),
		container.WithModule(Plugins),
		container.WithModule(LoadBalancer),
		container.WithModule(Providers),
		container.WithModule(RateLimit),
		container.WithModule(Proxy),
		container.WithModule(TrafficLabels),
		container.WithModule(STS),
		container.WithModule(MCP),
		container.WithModule(MCPVaultRedis),
		container.WithModule(ServerProxy),
		container.WithModule(ServerMCP),
		container.WithModule(A2A),
		container.WithModule(ServerAgent),
		container.WithModule(ConfigSyncData),
	}
}
