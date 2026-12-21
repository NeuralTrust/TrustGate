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

//go:build integration

// Package tests checks the rendered Kubernetes overlays without contacting a
// cluster. It needs kubectl on PATH.
package tests

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// The rollout order matters: each stage needs the one before it, and enforce
// overrides the observe value the listener sets.
var stages = []string{
	"config-sync-public-listener",
	"config-sync-public-route",
	"config-sync-public-enforce",
}

type stageResult struct {
	mode   string
	target any
}

var expected = []stageResult{
	{"", 8083},
	{"observe", 8083},
	{"observe", "grpc-public"},
	{"enforce", "grpc-public"},
}

var applied = map[string]int{"dev": 2, "prod": 1, "prod-us": 1}

type resource = map[string]any

func TestConfigSyncRolloutStages(t *testing.T) {
	for region, done := range applied {
		for stage := done; stage <= len(stages); stage++ {
			components := stages[done:stage]
			t.Run(fmt.Sprintf("%s/%v", region, components), func(t *testing.T) {
				checkStage(t, render(t, region, components), expected[stage])
			})
		}
	}
}

func TestConfigSyncReservedAddress(t *testing.T) {
	reserved := map[string]string{
		"dev":     "10.0.0.28",
		"prod":    "34.22.134.169",
		"prod-us": "34.148.144.221",
	}
	for region, address := range reserved {
		t.Run(region, func(t *testing.T) {
			spec := field(t, render(t, region, nil)[key("Service", "agentgateway-configsync-external")], "spec")
			require.Equal(t, address, spec["loadBalancerIP"])
		})
	}
}

func checkStage(t *testing.T, resources map[string]resource, want stageResult) {
	t.Helper()
	privateService := resources[key("Service", "agentgateway-admin")]
	private := field(t, privateService, "spec")
	public := field(t, resources[key("Service", "agentgateway-configsync-external")], "spec")
	require.Equal(t, "ClusterIP", private["type"])
	require.Equal(t, "LoadBalancer", public["type"])
	require.Equal(t, private["selector"], public["selector"])

	publicPorts := list(t, public, "ports")
	require.Len(t, publicPorts, 1)
	require.Equal(t, 443, publicPorts[0]["port"])
	require.Equal(t, want.target, publicPorts[0]["targetPort"])

	privateTargets := map[any]any{}
	grpcPort := 0
	for _, p := range list(t, private, "ports") {
		privateTargets[p["port"]] = p["targetPort"]
		if p["name"] == "grpc" {
			grpcPort = p["port"].(int)
		}
		require.NotContains(t, []any{8085, "grpc-public"}, p["targetPort"], "the in-cluster Service must not reach the public socket")
	}
	require.Equal(t, 8083, privateTargets[8083])

	pod := field(t, field(t, field(t, resources[key("Deployment", "agentgateway-admin")], "spec"), "template"), "spec")
	var admin resource
	for _, c := range list(t, pod, "containers") {
		if c["name"] == "admin" {
			admin = c
		}
	}
	require.NotNil(t, admin, "admin container missing")
	env := map[string]any{}
	for _, e := range list(t, admin, "env") {
		env[e["name"].(string)] = e["value"]
	}
	ports := map[string]any{}
	for _, p := range list(t, admin, "ports") {
		ports[p["name"].(string)] = p["containerPort"]
	}
	require.Equal(t, 8083, ports["grpc"])
	require.Equal(t, "/etc/config-sync-tls/tls.crt", env["CONFIG_SYNC_GRPC_TLS_CERT"])
	require.Equal(t, "/etc/config-sync-tls/tls.key", env["CONFIG_SYNC_GRPC_TLS_KEY"])
	if want.mode == "" {
		require.NotContains(t, env, "CONFIG_SYNC_GRPC_PUBLIC_MODE")
		require.NotContains(t, env, "CONFIG_SYNC_GRPC_PUBLIC_LISTEN_ADDR")
		require.NotContains(t, ports, "grpc-public")
	} else {
		require.Equal(t, want.mode, env["CONFIG_SYNC_GRPC_PUBLIC_MODE"])
		require.Equal(t, ":8085", env["CONFIG_SYNC_GRPC_PUBLIC_LISTEN_ADDR"])
		require.Equal(t, 8085, ports["grpc-public"])
	}

	var configMap string
	for _, from := range list(t, admin, "envFrom") {
		if ref, ok := from["configMapRef"].(resource); ok {
			configMap = ref["name"].(string)
		}
	}
	require.NotEmpty(t, configMap)
	meta := field(t, privateService, "metadata")
	data := field(t, resources[key("ConfigMap", configMap)], "data")
	require.Equal(t, fmt.Sprintf("%s.%s.svc.cluster.local:%d", meta["name"], meta["namespace"], grpcPort), data["CONFIG_SYNC_GRPC_ENDPOINT"])
}

func render(t *testing.T, region string, components []string) map[string]resource {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok)
	k8s := filepath.Dir(filepath.Dir(file))
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	rel := func(parts ...string) string {
		path, err := filepath.Rel(tmp, filepath.Join(append([]string{k8s}, parts...)...))
		require.NoError(t, err)
		return path
	}
	kustomization := resource{
		"apiVersion": "kustomize.config.k8s.io/v1beta1",
		"kind":       "Kustomization",
		"resources":  []string{rel("overlays", region)},
	}
	if len(components) > 0 {
		paths := make([]string, 0, len(components))
		for _, c := range components {
			paths = append(paths, rel("components", c))
		}
		kustomization["components"] = paths
	}
	raw, err := yaml.Marshal(kustomization)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(tmp, "kustomization.yaml"), raw, 0o600))

	var stdout, stderr bytes.Buffer
	cmd := exec.Command("kubectl", "kustomize", tmp)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), stderr.String())

	out := map[string]resource{}
	dec := yaml.NewDecoder(&stdout)
	for {
		var r resource
		err := dec.Decode(&r)
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		if r == nil {
			continue
		}
		out[key(r["kind"].(string), field(t, r, "metadata")["name"].(string))] = r
	}
	return out
}

func key(kind, name string) string { return kind + "/" + name }

func field(t *testing.T, r resource, name string) resource {
	t.Helper()
	v, ok := r[name].(resource)
	require.True(t, ok, "missing %q", name)
	return v
}

func list(t *testing.T, r resource, name string) []resource {
	t.Helper()
	items, ok := r[name].([]any)
	require.True(t, ok, "missing list %q", name)
	out := make([]resource, 0, len(items))
	for _, item := range items {
		m, ok := item.(resource)
		require.True(t, ok)
		out = append(out, m)
	}
	return out
}
