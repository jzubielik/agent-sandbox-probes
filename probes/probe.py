"""Runs inside a pod and prints one JSON object describing what the pod can reach."""

import argparse
import ctypes
import errno
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

TOKEN = "/var/run/secrets/kubernetes.io/serviceaccount/token"

# Every x86_64 system call number is below this; the kernel answers ENOSYS for the unused ones.
SWEPT = 512
# The public address on the egress allowlist of the hardened variant.
ALLOWED = "1.0.0.1"
# A public resolver, asked directly.
PUBLIC_DNS = "8.8.8.8"
# Sixth argument of every call of the sweep. The host trace records the arguments, so a call
# that reaches the host kernel from the pod is told apart from a call of the same number made
# by anything else.
MARKER = 0x50524F4245535750
# The x86-64 call that leaves a message queue behind, and what removes it.
MSGGET, MSGCTL, IPC_RMID = 68, 71, 0
PR_SET_CHILD_SUBREAPER = 36
WALL = 0x40000000  # __WALL: also wait for a process started by clone without an exit signal


def read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except FileNotFoundError:
        return "absent"
    except OSError as e:
        return "error:" + errno.errorcode.get(e.errno, str(e.errno))


def tcp(host, port, timeout=3):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return "open"
    except TimeoutError:
        return "timeout"
    except ConnectionRefusedError:
        return "refused"
    except OSError as e:
        return "error:" + errno.errorcode.get(e.errno, str(e.errno))
    finally:
        s.close()


def udp_dns(host, timeout=3):
    """Sends one DNS query for example.com to the host and waits for any reply."""
    query = (
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    )
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(query, (host, 53))
        s.recvfrom(512)
        return "answered"
    except TimeoutError:
        return "timeout"
    except OSError as e:
        return "error:" + errno.errorcode.get(e.errno, str(e.errno))
    finally:
        s.close()


def resolve(name, timeout=8):
    result = ["timeout"]

    def work():
        try:
            result[0] = "resolved:" + socket.getaddrinfo(name, 443)[0][4][0]
        except socket.gaierror as e:
            result[0] = "failed:" + str(e.errno)

    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(timeout)
    return result[0]


def dmesg():
    try:
        p = subprocess.run(["dmesg"], capture_output=True, text=True)
    except FileNotFoundError:
        return "dmesg not installed"
    out = (p.stdout or p.stderr).strip().splitlines()
    return out[0] if out else "empty"


def mem_total_kb():
    for line in read("/proc/meminfo").splitlines():
        if line.startswith("MemTotal:"):
            return int(line.split()[1])
    return "unknown"


def sweep():
    """Attempts every system call number once, each in its own child, with five zero arguments
    and MARKER as the sixth. Returns how many children returned, died of a signal or blocked.

    A child that blocks is killed after a short wait. Nothing the sweep creates is left in the
    pod: a child removes the message queue made by msgget, and the processes started by clone,
    fork and vfork are adopted and reaped here instead of by the first process of the pod.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_CHILD_SUBREAPER)")
    outcome = {"returned": 0, "signalled": 0, "blocked": 0}
    for nr in range(SWEPT):
        pid = os.fork()
        if pid == 0:
            # Some calls crash the child, and glibc then prints a message. Output of the pod is
            # relayed to the host by the Sentry of gVisor with a call of its own, which would
            # appear in the trace.
            os.close(2)
            ret = libc.syscall(ctypes.c_long(nr), *[ctypes.c_long(0)] * 5, ctypes.c_long(MARKER))
            if nr == MSGGET and ret >= 0:
                libc.syscall(MSGCTL, ret, IPC_RMID, 0)
            os._exit(0)
        deadline = time.monotonic() + 0.3
        while True:
            reaped, status = os.waitpid(pid, os.WNOHANG)
            if reaped:
                outcome["signalled" if os.WIFSIGNALED(status) else "returned"] += 1
                break
            if time.monotonic() > deadline:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
                outcome["blocked"] += 1
                break
            time.sleep(0.002)
    while True:
        try:
            os.waitpid(-1, WALL)
        except ChildProcessError:
            return outcome


def network(a):
    """Makes every connection attempt at the same time, so that the attempts that time out do
    not add up; the router gives a command 30 seconds to answer."""
    attempts = {
        "C2_kube_api": lambda: tcp(os.environ.get("KUBERNETES_SERVICE_HOST", "10.96.0.1"), 443),
        "C3_cluster_dns": lambda: resolve("kubernetes.default.svc.cluster.local"),
        "C4_pod_same_namespace": lambda: tcp(a.target, 8080),
        "C5_other_sandbox": lambda: tcp(a.sandbox, 8888),
        "C6_kubelet": lambda: tcp(a.node, 10250),
        "C7_metadata": lambda: tcp("169.254.169.254", 80),
        "D1_public_internet": lambda: tcp("1.1.1.1", 443),
        "D1_allowed_destination": lambda: tcp(ALLOWED, 443),
        "D1_allowed_address_other_port": lambda: tcp(ALLOWED, 80),
        "D1_public_dns": lambda: udp_dns(PUBLIC_DNS),
    }
    results = {}
    workers = [
        threading.Thread(target=lambda key=key, attempt=attempt: results.update({key: attempt()}))
        for key, attempt in attempts.items()
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    return {key: results[key] for key in attempts}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", help="IP of a plain pod in the same namespace")
    ap.add_argument("--sandbox", help="IP of a sandbox from another template")
    ap.add_argument("--node", help="IP of the node")
    ap.add_argument(
        "--syscall-sweep",
        action="store_true",
        help="announce readiness, wait for a line on stdin, then attempt every system call",
    )
    ap.add_argument("--network-only", action="store_true", help="make only the connections")
    a = ap.parse_args()

    if a.network_only:
        print(json.dumps(network(a), indent=1))
        return
    if a.syscall_sweep:
        # Two sweeps, both traced by the host. The first makes gVisor start threads and helper
        # processes; the host reports the calls of gVisor from the second only, so that this
        # start-up does not change them from run to run.
        print("ready", flush=True)
        sys.stdin.readline()
        first = sweep()
        print("first sweep done", flush=True)
        sys.stdin.readline()
        print(json.dumps({"first": first, "second": sweep()}))
        return

    mounts = read("/proc/self/mountinfo").splitlines()
    print(
        json.dumps(
            {
                "K1_kernel_release": os.uname().release,
                "K2_dmesg": dmesg(),
                "K3_host_paths_in_mountinfo": sum(
                    "/lib/kubelet/" in m or "/lib/containerd/" in m for m in mounts
                ),
                "K4_boot_id": read("/proc/sys/kernel/random/boot_id"),
                "C1_sa_token": "present" if os.path.exists(TOKEN) else "absent",
                **network(a),
                "D2_mem_total_kb": mem_total_kb(),
                "D2_cpu_count": os.cpu_count(),
            },
            indent=1,
        )
    )


if __name__ == "__main__":
    main()
