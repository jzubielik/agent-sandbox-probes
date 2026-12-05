"""Prints the recorded results as tables, one section per group of probes.

Usage: results.py DIR [SECTION...]; without sections, every section whose files exist in DIR.
"""

import json
import pathlib
import sys

for directory in ("sdk", "tests"):
    sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / directory))
from conftest import VARIANTS, kernel_table  # noqa: E402
from test_host_trace import GVISOR_THREAD_START, PRCTL  # noqa: E402
from test_through_sdk import NOT_COMPARED  # noqa: E402

DIRECTORY = pathlib.Path(sys.argv[1])
NAMES = [v.name for v in VARIANTS]
GVISOR = [v.name for v in VARIANTS if v.runtime == "gvisor"]
ENOSYS = "-38"
MIB = 1 << 20

# Calls the processes of gVisor make only in some sweeps; see tests/test_host_trace.py.
OCCASIONAL = GVISOR_THREAD_START | {PRCTL}


def exists(*names):
    return all((DIRECTORY / name).exists() for name in names)


def rows(name):
    lines = (DIRECTORY / name).read_text().splitlines()
    return [line.split() for line in lines if not line.startswith("#")]


def load(name):
    return json.loads((DIRECTORY / name).read_text())


def table(title, header, body, note=None):
    cells = [[str(cell) for cell in line] for line in [header, *body]]
    widths = [max(len(line[i]) for line in cells) for i in range(len(header))]
    print(f"\n{title}\n")
    for number, line in enumerate(cells):
        print("  " + "  ".join(cell.ljust(width) for cell, width in zip(line, widths)).rstrip())
        if number == 0:
            print("  " + "  ".join("-" * width for width in widths))
    if note:
        print(f"\n  {note}")


def host_kernel():
    handlers = kernel_table()
    answers = {v: dict(rows(f"marked-{v}.txt")) for v in NAMES}
    threads = {v: load(f"filters-{v}.json") for v in NAMES}

    def admitted(thread):
        if not thread["filters"]:
            return "no filter"
        return len(handlers & (set(thread["always_nr"]) | set(thread["depends_nr"])))

    body = []
    for v in NAMES:
        reached = handlers & {int(nr) for nr in answers[v]}
        pod_code = next(t for t in threads[v] if t["runs_pod_code"])
        dispatch = "on" if pod_code["user_dispatch"] else "off"
        body.append([v, f"{len(reached)} of {len(handlers)}", admitted(pod_code), dispatch])
    unfiltered = next(v for v in NAMES if len(answers[v]) == 512)
    refused = sorted(
        int(nr)
        for nr, answer in answers[unfiltered].items()
        if int(nr) in handlers and answer == ENOSYS
    )
    table(
        "Host kernel entry",
        [
            "variant",
            "calls of the probe that entered the host kernel",
            "calls the filter admits for pod code",
            "Syscall User Dispatch",
        ],
        body,
        f"Numbers without a handler in the table, of {len(answers[unfiltered])} attempted: "
        f"{len(answers[unfiltered]) - len(handlers)}. Numbers with a handler to which the host "
        f"kernel answered 'not implemented': {refused}",
    )
    body = []
    for v in NAMES:
        pod_code = next(t for t in threads[v] if t["runs_pod_code"])
        names = pod_code["always"] + pod_code["depends"]
        if pod_code["filters"]:
            body.append(
                [
                    v,
                    sum(":" not in name for name in names),
                    sum(name.startswith("i386:") for name in names),
                    sum(name.startswith("x32:") for name in names),
                ]
            )
    table(
        "Numbers the filter admits for pod code, per entry point of the kernel",
        ["variant", "64-bit", "32-bit", "x32"],
        body,
    )

    def process(variant, cmdline):
        found = [t for t in threads[variant] if t["cmdline"] == cmdline][:1]
        return admitted(*found) if found else "-"

    def made(variant, name):
        calls = {int(nr) for (nr,) in rows(f"{name}-{variant}.txt")}
        further = len(calls & OCCASIONAL)
        return f"{len(calls - OCCASIONAL)}" + (f" and {further} further" if further else "")

    body = []
    for v in GVISOR:
        ((start, between, end),) = rows(f"threads-{v}.txt")
        body.append(
            [
                v,
                process(v, "runsc-sandbox"),
                process(v, "runsc-gofer"),
                len(rows(f"trace-first-{v}.txt")),
                made(v, "trace"),
                f"{start} -> {between} -> {end}",
            ]
        )
    table(
        "Calls of the processes of gVisor",
        [
            "variant",
            "Sentry filter admits",
            "Gofer filter admits",
            "calls made, first sweep",
            "calls made, second sweep",
            "threads",
        ],
        body,
    )


def pod_output():
    seen = {v: load(f"{v}.json") for v in NAMES}
    table(
        "Kernel identity and token (output of the pod)",
        ["variant", "kernel release", "kernel log", "host paths in mounts", "boot id", "token"],
        [
            [
                v,
                seen[v]["K1_kernel_release"],
                seen[v]["K2_dmesg"][:34],
                seen[v]["K3_host_paths_in_mountinfo"],
                seen[v]["K4_boot_id"][:8],
                seen[v]["C1_sa_token"],
            ]
            for v in NAMES
        ],
    )
    table(
        "Visible resources (output of the pod)",
        ["variant", "memory in MiB", "CPUs"],
        [[v, seen[v]["D2_mem_total_kb"] // 1024, seen[v]["D2_cpu_count"]] for v in NAMES],
    )


def network():
    seen = {v: load(f"{v}.json") for v in NAMES}
    keys = [
        ("API server", "C2_kube_api"),
        ("DNS name", "C3_cluster_dns"),
        ("pod", "C4_pod_same_namespace"),
        ("sandbox", "C5_other_sandbox"),
        ("kubelet", "C6_kubelet"),
        ("metadata", "C7_metadata"),
        ("internet", "D1_public_internet"),
        ("allowed", "D1_allowed_destination"),
        ("other port", "D1_allowed_address_other_port"),
        ("public DNS", "D1_public_dns"),
    ]
    table(
        "Network reach as seen in the pod",
        ["variant", *(title for title, _ in keys)],
        [[v, *(str(seen[v][key]).split(":")[0] for _, key in keys)] for v in NAMES],
    )
    listing = load("net-counters.json")["nftables"]
    packets = {o["counter"]["name"]: o["counter"]["packets"] for o in listing if "counter" in o}

    def fate(variant, label):
        name = f"{variant}.{label}".replace("-", "_")
        if packets[f"{name}.answered"]:
            return "answered"
        if packets[f"{name}.passed"]:
            return "passed"
        return "dropped" if packets[f"{name}.sent"] else "not sent"

    labels = ["api", "dns", "target", "sandbox", "kubelet", "metadata", "internet", "allowed"]
    labels += ["otherport", "pubdns"]
    table(
        "Network reach as counted on the node",
        ["variant", *(title for title, _ in keys)],
        [[v, *(fate(v, label) for label in labels)] for v in NAMES],
        "answered: a reply came back. passed: the packet got past policy enforcement. "
        "dropped: the node discarded it.",
    )


def limits():
    table(
        "CPU and memory limits (cgroup of the pod on the host)",
        ["case", "CPU cores used", "MiB written of 400", "out-of-memory kills", "swap used in MiB"],
        [
            [name, cores, written, kills, f"{int(swap) / MIB:.1f}"]
            for name, cores, kills, swap, written in rows("limits.txt")
        ],
        "swap: gVisor sandbox, limit 256 Mi, pods may swap. swap-runc: runc pod, same limit, pods "
        "may swap. limited: gVisor sandbox, limit 1 CPU and 256 Mi, pods may not swap. "
        "unlimited: gVisor sandbox, no limit. MiB written is reported by the pod.",
    )
    table(
        "Where the processes of a gVisor pod are (cgroups of the pod on the host)",
        ["case", "cgroup", "processes", "memory.swap.max"],
        rows("limits-cgroups.txt"),
    )


def sdk():
    body = []
    for v in NAMES:
        if not exists(f"sdk-{v}.json"):
            continue
        through_sdk, direct = load(f"sdk-{v}.json"), load(f"{v}.json")
        compared = [key for key in direct if key not in NOT_COMPARED]
        differing = [key for key in compared if through_sdk.get(key) != direct[key]]
        body.append(
            [v, len(compared), len(compared) - len(differing), ", ".join(differing) or "none"]
        )
    table(
        "Probes through the SDK compared with kubectl exec",
        ["variant", "fields compared", "fields equal", "fields that differ"],
        body,
    )


SECTIONS = {
    "kernel": (
        host_kernel,
        [f"marked-{v}.txt" for v in NAMES] + [f"filters-{v}.json" for v in NAMES],
    ),
    "pod": (pod_output, [f"{v}.json" for v in NAMES]),
    "network": (network, ["net-counters.json"] + [f"{v}.json" for v in NAMES]),
    "limits": (limits, ["limits.txt", "limits-cgroups.txt"]),
    "sdk": (sdk, [f"sdk-{v}.json" for v in NAMES if v.endswith(("template", "hardened"))]),
}

for section in sys.argv[2:] or SECTIONS:
    render, needed = SECTIONS[section]
    if exists(*needed):
        render()
