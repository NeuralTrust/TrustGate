"""Check rendered Config Sync routes without contacting a cluster. Requires kubectl and yq v4."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

K8S = Path(__file__).resolve().parents[1]


def _render(region: str, components: list[str]) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(os.path.relpath(K8S, Path(tmp).resolve()))
        wrapper = {
            "apiVersion": "kustomize.config.k8s.io/v1beta1",
            "kind": "Kustomization",
            "resources": [str(root / "overlays" / region)],
            "components": [str(root / "components" / c) for c in components],
        }
        Path(tmp, "kustomization.yaml").write_text(json.dumps(wrapper))
        manifest = subprocess.check_output(
            ["kubectl", "kustomize", tmp], stderr=subprocess.PIPE
        )
    resources = json.loads(
        subprocess.check_output(
            ["yq", "eval-all", "-o=json", "-I=0", "[.]", "-"], input=manifest
        )
    )
    return {(r["kind"], r["metadata"]["name"]): r for r in resources}


# Rollout order: each stage needs the one before it, and enforce overrides the
# observe value the listener sets.
STAGES = [
    "config-sync-public-listener",
    "config-sync-public-route",
    "config-sync-public-enforce",
]
# Public mode and external targetPort after each number of stages.
EXPECTED = [(None, 8083), ("observe", 8083), ("observe", "grpc-public"), ("enforce", "grpc-public")]
# How many stages each overlay already includes.
APPLIED = {"dev": 2, "prod": 1, "prod-us": 1}


class ConfigSyncRoutingTest(unittest.TestCase):
    def test_rollout_stages(self) -> None:
        for region, applied in APPLIED.items():
            with self.subTest(region=region):
                for stage in range(applied, len(STAGES) + 1):
                    self._check(region, STAGES[applied:stage], *EXPECTED[stage])

    def test_reserved_address(self) -> None:
        # Data planes dial a fixed hostname, so the load balancer must keep the
        # address reserved for it in cloud-infrastructure.
        reserved = {
            "dev": "10.0.0.28",
            "prod": "34.22.134.169",
            "prod-us": "34.148.144.221",
        }
        for region, address in reserved.items():
            with self.subTest(region=region):
                public = _render(region, [])[
                    "Service", "agentgateway-configsync-external"
                ]["spec"]
                self.assertEqual(public.get("loadBalancerIP"), address)

    def _check(
        self, region: str, components: list[str], mode: str | None, target: int | str
    ) -> None:
        with self.subTest(components=tuple(components)):
            resources = _render(region, components)
            private_service = resources["Service", "agentgateway-admin"]
            private = private_service["spec"]
            public = resources["Service", "agentgateway-configsync-external"]["spec"]
            self.assertEqual(private["type"], "ClusterIP")
            self.assertEqual(public["type"], "LoadBalancer")
            self.assertEqual(private["selector"], public["selector"])
            self.assertEqual(
                [(p["port"], p["targetPort"]) for p in public["ports"]], [(443, target)]
            )
            private_ports = {p["port"]: p["targetPort"] for p in private["ports"]}
            self.assertEqual(private_ports[8083], 8083)
            self.assertTrue({8085, "grpc-public"}.isdisjoint(private_ports.values()))

            pod = resources["Deployment", "agentgateway-admin"]["spec"]["template"][
                "spec"
            ]
            admin = next(c for c in pod["containers"] if c["name"] == "admin")
            env = {e["name"]: e.get("value") for e in admin["env"]}
            ports = {p["name"]: p["containerPort"] for p in admin["ports"]}
            self.assertEqual(ports["grpc"], 8083)
            self.assertEqual(
                env["CONFIG_SYNC_GRPC_TLS_CERT"], "/etc/config-sync-tls/tls.crt"
            )
            self.assertEqual(
                env["CONFIG_SYNC_GRPC_TLS_KEY"], "/etc/config-sync-tls/tls.key"
            )
            self.assertEqual(env.get("CONFIG_SYNC_GRPC_PUBLIC_MODE"), mode)
            self.assertEqual(
                env.get("CONFIG_SYNC_GRPC_PUBLIC_LISTEN_ADDR"),
                ":8085" if mode else None,
            )
            self.assertEqual(ports.get("grpc-public"), 8085 if mode else None)
            config = next(
                e["configMapRef"]["name"]
                for e in admin["envFrom"]
                if "configMapRef" in e
            )
            metadata = private_service["metadata"]
            grpc_port = next(p["port"] for p in private["ports"] if p["name"] == "grpc")
            self.assertEqual(
                resources["ConfigMap", config]["data"]["CONFIG_SYNC_GRPC_ENDPOINT"],
                f"{metadata['name']}.{metadata['namespace']}.svc.cluster.local:{grpc_port}",
            )


if __name__ == "__main__":
    unittest.main()
