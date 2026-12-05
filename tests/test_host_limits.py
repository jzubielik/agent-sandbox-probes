"""What the host enforced when a sandbox tried to exceed its limits; recorded by tools/limits.sh."""

import pytest

from conftest import result_rows


@pytest.fixture(scope="module")
def measured():
    out = {}
    for name, cores, oom_kills, swap_peak, written_mib in result_rows("limits.txt"):
        out[name] = {
            "cores": None if cores == "-" else float(cores),
            "oom_kills": int(oom_kills),
            "swap_peak": int(swap_peak),
            "written_mib": int(written_mib),
        }
    return out


def test_cpu_limit_is_enforced(measured):
    assert 0.9 < measured["limited"]["cores"] < 1.1
    assert measured["unlimited"]["cores"] > 1.5


def test_gvisor_keeps_pod_processes_outside_the_container_cgroup():
    """The kubelet forbids swap on the cgroup of a container with a memory limit; under gVisor
    that cgroup is empty and the processes are in a cgroup where swap is allowed."""
    cgroups = {
        (case, kind): (int(procs), swap)
        for case, kind, procs, swap in result_rows("limits-cgroups.txt")
    }
    assert cgroups["limited", "container"] == (0, "0")
    processes, swap = cgroups["limited", "sandbox"]
    assert processes > 0
    assert swap == "max"
    if ("swap-runc", "container") in cgroups:
        processes, swap = cgroups["swap-runc", "container"]
        assert processes > 0
        assert swap == "0"


def test_memory_limit_is_enforced_without_swap(measured):
    limited = measured["limited"]
    assert limited["written_mib"] < 400
    assert limited["oom_kills"] >= 1
    assert limited["swap_peak"] == 0


def test_memory_limit_is_not_enforced_with_swap(measured):
    """The same sandbox while pods on the node may swap: the write goes past the limit."""
    if "swap" not in measured:
        ((free_mib,),) = result_rows("limits-swap-free-mib.txt")
        pytest.skip(f"the host has {free_mib} MiB of free swap; the case needs 300")
    swap = measured["swap"]
    assert swap["written_mib"] == 400
    assert swap["oom_kills"] == 0
    assert swap["swap_peak"] > 0


def test_memory_limit_is_enforced_on_runc_with_swap(measured):
    """The control for the test above: a runc pod with the same limit while pods may swap."""
    if "swap-runc" not in measured:
        ((free_mib,),) = result_rows("limits-swap-free-mib.txt")
        pytest.skip(f"the host has {free_mib} MiB of free swap; the case needs 300")
    control = measured["swap-runc"]
    assert control["written_mib"] < 400
    assert control["oom_kills"] >= 1
    assert control["swap_peak"] < 1 << 20


def test_sandbox_without_limit_is_not_stopped(measured):
    unlimited = measured["unlimited"]
    assert unlimited["written_mib"] == 400
    assert unlimited["oom_kills"] == 0
