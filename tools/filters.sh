#!/bin/sh
# Reads the seccomp filters the host kernel enforces on every thread of a pod and marks the
# thread that executes the pod's own code.
# Usage: filters.sh NODE IMAGE OUTDIR NAMESPACE/pod|claim/NAME...
set -eu

node=$1 image=$2 out=$3
shift 3
tools=$(cd "$(dirname "$0")" && pwd)

for ref in "$@"; do
    ns=${ref%%/*} name=${ref##*/}
    pod=$name
    case $ref in
    */claim/*) pod=$(kubectl -n "$ns" get sandboxclaim "$name" -o jsonpath='{.status.sandbox.name}') ;;
    esac
    uid=$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.metadata.uid}' | tr - _)

    # A busy loop in the pod; the host thread that accumulates user time is the one running it.
    kubectl -n "$ns" exec "$pod" -- timeout 20 python3 -c 'while True: pass' >/dev/null 2>&1 &
    found=$(docker exec "$node" sh -c "
        cg=\$(find /sys/fs/cgroup -type d -name '*pod$uid.slice')
        utime() { awk '{print \$(NF-38)}' /proc/\$1/task/\$1/stat 2>/dev/null || echo 0; }
        for try in 1 2 3 4 5 6 7 8 9 10; do
            threads=\$(find \$cg -name cgroup.threads -exec cat {} +)
            for t in \$threads; do eval before_\$t=\$(utime \$t); done
            sleep 1
            for t in \$threads; do
                eval b=\\\$before_\$t
                if [ \$((\$(utime \$t) - b)) -gt 50 ]; then
                    echo \$t \$(find \$cg -name cgroup.procs -exec cat {} + | tr '\n' ' ')
                    exit 0
                fi
            done
        done
        exit 1")
    # The reader needs the pid namespace of the node, the right to trace other processes and
    # no seccomp filter of its own: the kernel refuses to hand a filter to a filtered process.
    # shellcheck disable=SC2086
    docker run --rm --pid="container:$node" --user 0 --cap-drop ALL \
        --cap-add SYS_PTRACE --cap-add SYS_ADMIN \
        --security-opt no-new-privileges --security-opt seccomp=unconfined \
        -v "$tools:/tools:ro" "$image" python3 /tools/seccomp_filter.py $found \
        >"$out/filters-$name.json"
    kubectl -n "$ns" exec "$pod" -- pkill -f 'while True: pass' >/dev/null 2>&1 || true
    wait
done
