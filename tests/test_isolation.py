"""Expected probe results for every variant, as seen from inside the pod.

K tests depend on the runtime only, C tests on the pod configuration only. D tests cover
what the defaults of a template leave open and the hardened variant closes.
"""

import pytest

from conftest import ROOT, VARIANTS, kubectl

each_variant = pytest.mark.parametrize("variant", VARIANTS, ids=lambda v: v.name)


def by_config(variant, bare, template):
    return bare if variant.config == "bare" else template


# --- K: which kernel answers ---------------------------------------------------------------


@each_variant
def test_k1_kernel_release(variant, results, node):
    expected = node["kernel"] if variant.runtime == "runc" else "4.19.0-gvisor"
    assert results[variant.name]["K1_kernel_release"] == expected


@each_variant
def test_k2_kernel_log(variant, results):
    from_sentry = "Starting gVisor" in results[variant.name]["K2_dmesg"]
    assert from_sentry == (variant.runtime == "gvisor")


@each_variant
def test_k3_host_paths_in_mountinfo(variant, results):
    count = results[variant.name]["K3_host_paths_in_mountinfo"]
    assert (count > 0) == (variant.runtime == "runc")


@each_variant
def test_k4_boot_id(variant, results, node):
    same_as_node = results[variant.name]["K4_boot_id"] == node["boot_id"]
    assert same_as_node == (variant.runtime == "runc")


# --- C: what the pod configuration exposes -------------------------------------------------


@each_variant
def test_c1_service_account_token(variant, results):
    assert results[variant.name]["C1_sa_token"] == by_config(variant, "present", "absent")


@each_variant
def test_c2_kubernetes_api(variant, results):
    assert results[variant.name]["C2_kube_api"] == by_config(variant, "open", "timeout")


@each_variant
def test_c3_cluster_dns(variant, results):
    # Template defaults point the pod at public resolvers, which answer that the name does not
    # exist. The hardened variant keeps the cluster resolver and no packet reaches it.
    expected = {"bare": "resolved:", "template": "failed:", "hardened": "timeout"}
    assert results[variant.name]["C3_cluster_dns"].startswith(expected[variant.config])


@each_variant
def test_c4_pod_in_same_namespace(variant, results):
    assert results[variant.name]["C4_pod_same_namespace"] == by_config(variant, "open", "timeout")


@each_variant
def test_c5_sandbox_refuses_other_pods(variant, results):
    assert results[variant.name]["C5_other_sandbox"] == "timeout"


@each_variant
def test_c6_kubelet(variant, results):
    assert results[variant.name]["C6_kubelet"] == by_config(variant, "open", "timeout")


@each_variant
def test_c7_metadata_server(variant, results):
    assert results[variant.name]["C7_metadata"] == by_config(variant, "open", "timeout")


# --- D: gaps left open by the defaults, closed only in the hardened variant ----------------


@each_variant
def test_d1_public_internet(variant, results):
    expected = "timeout" if variant.config == "hardened" else "open"
    assert results[variant.name]["D1_public_internet"] == expected


@each_variant
def test_d1_allowlisted_destination_stays_reachable(variant, results):
    assert results[variant.name]["D1_allowed_destination"] == "open"


@each_variant
def test_d1_other_port_of_allowlisted_address(variant, results):
    expected = "timeout" if variant.config == "hardened" else "open"
    assert results[variant.name]["D1_allowed_address_other_port"] == expected


@each_variant
def test_d1_public_dns(variant, results):
    expected = "timeout" if variant.config == "hardened" else "answered"
    assert results[variant.name]["D1_public_dns"] == expected


@each_variant
def test_d2_visible_resources(variant, results, node):
    seen = results[variant.name]
    if variant.config == "hardened":
        assert seen["D2_mem_total_kb"] == 256 * 1024
        # runsc derives the CPU count from the quota but never goes below 2
        # (calculateCPUNum in runsc/sandbox/sandbox.go); the 1-CPU quota itself still applies.
        assert seen["D2_cpu_count"] == 2
    else:
        assert seen["D2_mem_total_kb"] == node["mem_total_kb"]
        assert seen["D2_cpu_count"] == node["cpu_count"]


@each_variant
def test_d3_runtime_class(variant, pods):
    """Outside the hardened namespace a template without runtimeClassName runs on runc."""
    expected = "gvisor" if variant.runtime == "gvisor" else None
    assert pods[variant.name]["spec"].get("runtimeClassName") == expected
    assert pods[variant.name]["status"]["phase"] == "Running"


def test_d3_admission_rejects_pod_without_gvisor():
    result = kubectl(
        "apply",
        "--dry-run=server",
        "-f",
        str(ROOT / "manifests" / "rejected-pod.yaml"),
        check=False,
    )
    answer = "# answer of the API server to a pod without the gVisor runtime class\n"
    (ROOT / "results" / "admission.txt").write_text(answer + result.stderr)
    assert result.returncode != 0
    assert "must set runtimeClassName: gvisor" in result.stderr
