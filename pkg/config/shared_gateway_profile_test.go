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
	"bufio"
	"os"
	"strings"
	"testing"
)

// sharedGatewayProfile lists the settings a shared (multi-tenant) gateway must
// have. TrustGate allows private destinations and the ambient Model Armor
// identity by default for single-operator installs, so these settings are the
// only thing keeping a shared gateway guarded: renaming a variable in code
// without renaming it in the profile must fail these tests.
const sharedGatewayProfile = "testdata/shared-gateway.env"

func TestSharedGatewayProfileKeepsOutboundGuard(t *testing.T) {
	// Start from the code defaults, whatever the test process inherited.
	t.Setenv("OUTBOUND_ALLOW_PRIVATE_NETWORKS", "")
	t.Setenv("PROVIDER_ALLOW_PRIVATE_NETWORKS", "")
	t.Setenv("MODEL_ARMOR_ALLOW_AMBIENT_IDENTITY", "")

	loadProfileEnv(t, sharedGatewayProfile)

	if getOutboundConfig().AllowPrivateNetworks {
		t.Error("shared gateway allows tenant-steered outbound URLs to reach private addresses")
	}
	if getModelArmorConfig().AllowAmbientIdentity {
		t.Error("shared gateway allows Model Armor auth through the pod identity")
	}
}

func TestSharedGatewayProfileRequiresExplicitPlatformClaim(t *testing.T) {
	t.Setenv("ADMIN_PLATFORM_CLAIM_REQUIRED", "")
	loadProfileEnv(t, sharedGatewayProfile)

	if !getAdminM2MConfig().PlatformClaimRequired {
		t.Error("shared admin plane treats a console token without tenant_id as platform admin")
	}
}

func TestSharedGatewayProfileEnforcesTokenRevocation(t *testing.T) {
	t.Setenv("CONFIG_SYNC_TOKEN_REVOCATION_MODE", "")
	loadProfileEnv(t, sharedGatewayProfile)

	if got := getConfigSyncConfig().RevocationMode(); got != ConfigSyncTokenRevocationEnforce {
		t.Errorf("CONFIG_SYNC_TOKEN_REVOCATION_MODE = %q, want %q", got, ConfigSyncTokenRevocationEnforce)
	}
}

func loadProfileEnv(t *testing.T, path string) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open profile: %v", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			t.Setenv(k, v)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read profile: %v", err)
	}
}
