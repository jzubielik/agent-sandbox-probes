#!/bin/sh
# Makes a sandbox exceed its CPU and memory limits and records what the cgroup of the pod on
# the host says happened. Runs in throwaway sandboxes: exceeding the memory limit under gVisor
# kills the whole sandbox. The case "swap" repeats the memory part in a limited sandbox while
# pods on the node are allowed to swap, which is the state of a kind node before the deploy
# target forbids it. Usage: limits.sh NODE OUTDIR
set -eu

node=$1 out=$2
# name/namespace/warm pool; "-" instead of a pool: a plain pod on runc with the limits of the
# hardened template, the control for the case in which a gVisor sandbox may swap.
image=registry.k8s.io/agent-sandbox/python-runtime-sandbox:v1.0.12@sha256:a28cf5b846f35f3391977fe6886009d1089875c1cca1ff802be3c3ff87264c47
swap_cases="swap/hardened/pool-hardened swap-runc/variants/-"
cases="$swap_cases limited/hardened/pool-hardened unlimited/variants/pool-gvisor"
pods_swap=/sys/fs/cgroup/kubelet.slice/kubelet-kubepods.slice/memory.swap.max

pods_swap_before=$(docker exec "$node" cat "$pods_swap")

cleanup() {
    docker exec "$node" sh -c "echo $pods_swap_before > $pods_swap"
    for c in $cases; do
        ns=${c#*/} ns=${ns%/*}
        kubectl -n "$ns" delete sandboxclaim,pod "limits-${c%%/*}" --ignore-not-found --wait=false
    done >/dev/null
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# The case "swap" moves about 350 MiB to the swap of the host; with less free the two cases
# in which pods may swap are left out.
swap_free=$(docker exec "$node" awk '$1 == "SwapFree:" { print int($2 / 1024) }' /proc/meminfo)
{
    echo "# free swap of the node in MiB before the measurement; the case swap needs 300"
    echo "$swap_free"
} >"$out/limits-swap-free-mib.txt"
[ "$swap_free" -ge 300 ] || cases=${cases#"$swap_cases" }

stat() { awk -v key="$2" '$1 == key { print $2 }' "$cgroup/$1"; }

echo "# case, CPU cores used, out-of-memory kills, peak swap in bytes, MiB written" \
    "(the last is reported by the pod)" >"$out/limits.txt"
echo "# case, cgroup of the pod (container or sandbox), processes in it, its memory.swap.max" \
    >"$out/limits-cgroups.txt"
for c in $cases; do
    name=${c%%/*} pool=${c##*/} ns=${c#*/} ns=${ns%/*}
    if [ "$pool" = - ]; then
        kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: limits-$name
  namespace: $ns
spec:
  terminationGracePeriodSeconds: 0
  containers:
    - name: main
      image: $image
      resources:
        limits:
          cpu: "1"
          memory: 256Mi
EOF
        kubectl -n "$ns" wait --for=condition=Ready --timeout=300s "pod/limits-$name" >/dev/null
        pod=limits-$name
    else
        kubectl apply -f - >/dev/null <<EOF
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxClaim
metadata:
  name: limits-$name
  namespace: $ns
spec:
  warmPoolRef:
    name: $pool
EOF
        kubectl -n "$ns" wait --for=condition=Ready --timeout=300s "sandboxclaim/limits-$name" >/dev/null
        pod=$(kubectl -n "$ns" get sandboxclaim "limits-$name" -o jsonpath='{.status.sandbox.name}')
    fi
    uid=$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.metadata.uid}' | tr - _)
    cgroup=$(find /sys/fs/cgroup -type d -name "*pod$uid.slice" 2>/dev/null || true)
    [ -n "$cgroup" ] || { echo "no cgroup for $pod" >&2; exit 1; }

    # Where the processes of the pod are, and whether swap is allowed there.
    container=$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].containerID}')
    for scope in "$cgroup"/*/; do
        kind=sandbox
        case $scope in *"${container#containerd://}"*) kind=container ;; esac
        echo "$name $kind $(wc -l <"$scope/cgroup.procs") $(cat "$scope/memory.swap.max")" \
            >>"$out/limits-cgroups.txt"
    done

    if [ "${name#swap}" != "$name" ]; then
        docker exec "$node" sh -c "echo max > $pods_swap"
        cores=-
    else
        docker exec "$node" sh -c "echo $pods_swap_before > $pods_swap"
        # Three busy loops; CPU time charged to the pod over four seconds, in cores.
        kubectl -n "$ns" exec "$pod" -- sh -c \
            'for i in 1 2 3; do timeout 8 python3 -c "while True: pass" & done; wait' \
            >/dev/null 2>&1 &
        sleep 2
        used=$(stat cpu.stat usage_usec) start=$(date +%s%N)
        sleep 4
        cores=$(awk -v u="$(($(stat cpu.stat usage_usec) - used))" \
            -v t="$(($(date +%s%N) - start))" 'BEGIN { printf "%.2f", u * 1000 / t }')
        wait
    fi

    # 400 MiB of random data, which does not compress, that has to stay in memory; the last
    # line printed is how far it got.
    written=$(kubectl -n "$ns" exec "$pod" -- python3 -c '
import os
held = []
for mib in range(1, 401):
    held.append(os.urandom(1 << 20))
    print(mib, flush=True)' 2>/dev/null | tail -1 || true)
    sleep 2
    echo "$name $cores $(stat memory.events oom_kill) $(cat "$cgroup/memory.swap.peak")" \
        "${written:-0}" >>"$out/limits.txt"
done
