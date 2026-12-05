"""Which system calls of the host kernel the code in each pod reached, and which it could reach.

tools/trace.sh records the system calls that entered the host kernel while the pod attempted
every number below SWEPT, each marked in its sixth argument; tools/filters.sh reads the seccomp
filters the kernel enforces.
"""

import json

import pytest

from conftest import ROOT, VARIANTS, kernel_table, result_rows

SWEPT = 512
ENOSYS = "-38"

# The kernel does not apply seccomp filters to these two calls on the native entry point
# (seccomp_uprobe_exception in kernel/seccomp.c): uretprobe and uprobe on x86_64. A kernel
# without the exemption gives a different result.
EXEMPT_FROM_SECCOMP = {335, 336}

# Calls the processes of gVisor release 20261123.2 make to the host kernel during the second
# sweep, as measured; the same set in every gVisor variant.
GVISOR_HOST_CALLS = {
    0, 1, 3, 5, 9, 11, 15, 16, 24, 27, 28, 35, 39, 46, 47, 48, 72, 74, 75, 202, 233, 234, 247,
    271, 280, 281, 285, 288, 290, 332,
}  # fmt: skip

# Calls the Sentry makes to move the packets of the pod: recvmmsg, sendmmsg. Every probed pod
# answers a readiness request each second, so both occur in every sweep.
GVISOR_NETWORK = {299, 307}

# Calls the Sentry adds when it starts another thread of its own during the sweep:
# rt_sigprocmask, clone, sigaltstack, gettid.
GVISOR_THREAD_START = {14, 56, 131, 186}

# Calls gVisor adds in the first sweep of a sandbox, when it starts the processes that run pod
# code: clone, wait4, kill, ptrace, getppid, sigaltstack, setpriority, prctl, seccomp. As
# measured in six new sandboxes; the same in every one.
GVISOR_FIRST_SWEEP = {56, 61, 62, 101, 110, 131, 141, 157, 317}

# rt_sigprocmask and gettid: present in the first sweep only when the Sentry starts one more
# thread of its own during it. In every measured sandbox where they were present, the host
# counted one more new thread during the sweep than in a like sandbox where they were absent.
GVISOR_ONE_MORE_THREAD = {14, 186}

# The Go runtime of the Sentry names a region of its heap when the heap grows:
# prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, ...), setVMAName in runtime/set_vma_name_linux.go.
PRCTL = 157
PR_SET_VMA = 0x53564D41

each_variant = pytest.mark.parametrize("variant", VARIANTS, ids=lambda v: v.name)
unfiltered_variants = pytest.mark.parametrize(
    "variant",
    [v for v in VARIANTS if v.runtime == "runc" and not v.seccomp],
    ids=lambda v: v.name,
)
gvisor_variants = pytest.mark.parametrize(
    "variant", [v for v in VARIANTS if v.runtime == "gvisor"], ids=lambda v: v.name
)


def entered(variant, sweep):
    """Numbers that entered the host kernel from any thread of the pod during one sweep."""
    name = {"first": "trace-first", "second": "trace"}[sweep]
    return {int(nr) for (nr,) in result_rows(f"{name}-{variant.name}.txt")}


def marked(variant):
    """Calls of the sweep that entered the host kernel: number and answer of the kernel."""
    return {int(nr): answer for nr, answer in result_rows(f"marked-{variant.name}.txt")}


def threads(variant):
    return json.loads((ROOT / "results" / f"filters-{variant.name}.json").read_text())


def pod_code_thread(variant):
    (thread,) = [t for t in threads(variant) if t["runs_pod_code"]]
    return thread


@each_variant
def test_sweep_ran(variant):
    """Reported by the pod; under gVisor the host has no record of the attempts."""
    outcome = json.loads((ROOT / "results" / f"sweep-{variant.name}.json").read_text())
    assert sum(outcome["first"].values()) == SWEPT
    assert sum(outcome["second"].values()) == SWEPT


@each_variant
def test_pod_calls_reaching_host_kernel(variant):
    reached = set(marked(variant))
    if variant.runtime == "gvisor":
        assert reached == set()
    elif variant.seccomp:
        thread = pod_code_thread(variant)
        admitted = set(thread["always_nr"]) | set(thread["depends_nr"])
        assert reached == admitted | EXEMPT_FROM_SECCOMP
    else:
        # The control of the method: without a filter every attempt is in the trace.
        assert reached == set(range(SWEPT))


@unfiltered_variants
def test_kernel_table_matches_host_kernel(variant):
    """To every number without a handler in the table the host kernel answers ENOSYS."""
    answers = marked(variant)
    table = kernel_table()
    assert all(answers[nr] == ENOSYS for nr in range(SWEPT) if nr not in table)


def admitted_by(thread):
    return set(thread["always_nr"]) | set(thread["depends_nr"])


@gvisor_variants
def test_calls_of_gvisor_in_first_sweep(variant):
    """In the first sweep gVisor also starts the processes that run pod code. The set of calls
    is fixed, except for the two that one more thread of the Sentry adds."""
    seen = entered(variant, "first")
    assert seen <= set().union(*(admitted_by(thread) for thread in threads(variant)))
    expected = GVISOR_HOST_CALLS | GVISOR_NETWORK | GVISOR_FIRST_SWEEP
    assert seen - expected in (set(), GVISOR_ONE_MORE_THREAD)
    assert expected <= seen


@gvisor_variants
def test_processes_started_during_the_sweep_are_traced(variant):
    """The control for the empty list of marked calls under gVisor. The first sweep contains
    calls that the filter of the Sentry does not admit. Only the processes that gVisor starts
    for pod code during the sweep can have made them, so the trace covers those processes."""
    (sentry,) = [t for t in threads(variant) if t["cmdline"] == "runsc-sandbox"]
    assert entered(variant, "first") - admitted_by(sentry)


@gvisor_variants
def test_calls_of_gvisor_in_second_sweep(variant):
    seen = entered(variant, "second")
    (sentry,) = [t for t in threads(variant) if t["cmdline"] == "runsc-sandbox"]
    assert seen <= admitted_by(sentry)
    steady = GVISOR_HOST_CALLS | GVISOR_NETWORK
    assert steady <= seen <= steady | GVISOR_THREAD_START | {PRCTL}
    ((_, before, after),) = result_rows(f"threads-{variant.name}.txt")
    if seen & GVISOR_THREAD_START:
        assert int(after) > int(before)
    options = result_rows(f"prctl-{variant.name}.txt")
    assert {int(option, 16) for (option,) in options} <= {PR_SET_VMA}


@each_variant
def test_filter_on_thread_running_pod_code(variant):
    thread = pod_code_thread(variant)
    if variant.runtime == "gvisor":
        assert thread["always"] == []
        assert set(thread["depends"]) == {"rt_sigreturn", "arch_prctl", "futex"}
    elif variant.seccomp:
        assert thread["filters"] >= 1
    else:
        assert thread["filters"] == 0


@each_variant
def test_syscall_user_dispatch_on_thread_running_pod_code(variant):
    """gVisor turns it on; with it the kernel hands a call of the thread to the Sentry before
    seccomp, which is why uprobe, exempt from seccomp, does not reach the host under gVisor."""
    thread = pod_code_thread(variant)
    assert thread["user_dispatch"] == (variant.runtime == "gvisor")
    if variant.runtime == "gvisor":
        # No selector: pod code cannot switch dispatch off. An exempt region exists: the stub.
        assert not thread["user_dispatch_selector"]
        assert thread["user_dispatch_exempt_bytes"] > 0


@gvisor_variants
def test_sandbox_accepts_native_calls_only(variant):
    for thread in threads(variant):
        names = thread["always"] + thread["depends"]
        assert not [n for n in names if ":" in n]
