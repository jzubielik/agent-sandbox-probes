"""Runs probe.py once in every variant and exposes the results to the tests."""

import dataclasses
import json
import pathlib
import subprocess

import pytest

ROOT = pathlib.Path(__file__).parent.parent


@dataclasses.dataclass(frozen=True)
class Variant:
    name: str
    runtime: str  # "runc" or "gvisor"
    config: str  # "bare" (plain pod), "template" (agent-sandbox defaults) or "hardened"
    namespace: str = "variants"
    seccomp: bool = False  # RuntimeDefault profile; pods get none unless they ask for it


VARIANTS = [
    Variant("runc-bare", "runc", "bare"),
    Variant("runc-seccomp", "runc", "bare", seccomp=True),
    Variant("gvisor-bare", "gvisor", "bare"),
    Variant("runc-template", "runc", "template"),
    Variant("gvisor-template", "gvisor", "template"),
    Variant("gvisor-hardened", "gvisor", "hardened", namespace="hardened"),
]

# Each variant probes a sandbox created from a different template.
PEER = {
    "runc-bare": "gvisor-template",
    "runc-seccomp": "gvisor-template",
    "gvisor-bare": "runc-template",
    "runc-template": "gvisor-template",
    "gvisor-template": "runc-template",
    "gvisor-hardened": "runc-template",
}


def kubectl(*args, stdin=None, check=True):
    cmd = ["kubectl", *args]
    return subprocess.run(cmd, input=stdin, capture_output=True, text=True, check=check)


def get(namespace, kind, name):
    return json.loads(kubectl("-n", namespace, "get", kind, name, "-o", "json").stdout)


def pod_of(variant):
    if variant.config == "bare":
        return get(variant.namespace, "pod", variant.name)
    claim = get(variant.namespace, "sandboxclaim", variant.name)
    return get(variant.namespace, "pod", claim["status"]["sandbox"]["name"])


@pytest.fixture(scope="session")
def node():
    status = json.loads(kubectl("get", "nodes", "-o", "json").stdout)["items"][0]["status"]
    return {
        "kernel": status["nodeInfo"]["kernelVersion"],
        "boot_id": status["nodeInfo"]["bootID"],
        "mem_total_kb": int(status["capacity"]["memory"].removesuffix("Ki")),
        "cpu_count": int(status["capacity"]["cpu"]),
        "ip": next(a["address"] for a in status["addresses"] if a["type"] == "InternalIP"),
    }


@pytest.fixture(scope="session")
def pods():
    return {v.name: pod_of(v) for v in VARIANTS}


@pytest.fixture(scope="session")
def results(node, pods):
    target_ip = get("variants", "pod", "target")["status"]["podIP"]
    script = (ROOT / "probes" / "probe.py").read_text()
    out = {}
    (ROOT / "results").mkdir(exist_ok=True)
    for v in VARIANTS:
        raw = kubectl(
            "-n", v.namespace, "exec", "-i", pods[v.name]["metadata"]["name"], "--",
            "python3", "-",
            "--target", target_ip,
            "--node", node["ip"],
            "--sandbox", pods[PEER[v.name]]["status"]["podIP"],
            stdin=script,
        ).stdout  # fmt: skip
        (ROOT / "results" / f"{v.name}.json").write_text(raw)
        out[v.name] = json.loads(raw)
    return out


def kernel_table():
    """Native x86-64 numbers to which the system call table of the kernel assigns a handler.

    The table is the one of the kernel version named in the Makefile.
    """
    numbers = set()
    for line in (ROOT / ".cache" / "syscall_64.tbl").read_text().splitlines():
        fields = line.split()
        native = len(fields) >= 4 and fields[0].isdigit() and fields[1] in ("common", "64")
        if native and fields[3] != "sys_ni_syscall":
            numbers.add(int(fields[0]))
    return numbers


def result_rows(name):
    """Fields of every line of a text file in results/, without its comment line."""
    lines = (ROOT / "results" / name).read_text().splitlines()
    return [line.split() for line in lines if not line.startswith("#")]
