#!/bin/sh
# Records the number of every system call that the threads of a pod enter in the host kernel
# while the pod attempts all of them (probe.py --syscall-sweep).
# Usage: trace.sh NODE OUTDIR NAMESPACE/pod|claim/NAME...
set -eu

node=$1 out=$2
shift 2
inst=/sys/kernel/tracing/instances/probes-$$
tmp=$(mktemp -d -t probes-trace.XXXXXX)
probe=$(cat "$(dirname "$0")/../probes/probe.py")
marker=$(printf '%s\n' "$probe" | sed -n 's/^MARKER = 0x\([0-9A-Fa-f]*\).*/\1/p' | tr A-F a-f)
[ -n "$marker" ] || { echo "no MARKER in probe.py" >&2; exit 1; }

in_node() { docker exec "$node" sh -c "$1"; }

cleanup() {
    in_node "echo 0 > $inst/events/raw_syscalls/enable; rmdir $inst" 2>/dev/null || true
    rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# sys_enter fires after seccomp has admitted the call, so a call rejected by a filter does
# not appear; it fires before the kernel checks that the number has a handler. sys_exit gives
# the answer of the kernel. event-fork extends the trace to the children the sweep creates.
in_node "mkdir $inst && cd $inst && echo 0 > tracing_on && echo 65536 > buffer_size_kb \
    && echo 1 > options/event-fork && echo 1 > events/raw_syscalls/enable"

for ref in "$@"; do
    ns=${ref%%/*} name=${ref##*/}
    pod=$name
    case $ref in
    */claim/*) pod=$(kubectl -n "$ns" get sandboxclaim "$name" -o jsonpath='{.status.sandbox.name}') ;;
    esac
    uid=$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.metadata.uid}' | tr - _)

    # The probe announces itself and then blocks on stdin, so tracing starts after the process
    # exists in the pod and before it makes the first call. It sweeps twice and waits between
    # the sweeps, where a marker is written to the trace.
    mkfifo "$tmp/go" "$tmp/said"
    kubectl -n "$ns" exec -i "$pod" -- python3 -c "$probe" --syscall-sweep \
        <"$tmp/go" >"$tmp/said" &
    exec 3>"$tmp/go" 4<"$tmp/said"
    read -r _ <&4

    # Thread ids are read on the host: the tracer matches ids of the initial pid namespace and
    # the node container has its own.
    cgroup=$(find /sys/fs/cgroup -type d -name "*pod$uid.slice" 2>/dev/null || true)
    [ -n "$cgroup" ] || { echo "no cgroup for $ref" >&2; exit 1; }
    count_threads() { find "$cgroup" -name cgroup.threads -exec cat {} + | wc -l; }
    find "$cgroup" -name cgroup.threads -exec cat {} + |
        docker exec -i "$node" sh -c "cd $inst && : > set_event_pid \
            && while read -r t; do echo \$t >> set_event_pid; done \
            && echo > trace && echo 1 > tracing_on"

    start=$(count_threads)
    echo >&3
    read -r _ <&4
    in_node "echo second-sweep > $inst/trace_marker"
    between=$(count_threads)
    echo >&3
    cat <&4 >"$out/sweep-$name.json"
    wait
    # Threads of the pod on the host around each sweep: gVisor starts one on demand, and the
    # calls it uses for that then appear in the trace.
    {
        echo "# threads of the pod on the host: before the first sweep, between the sweeps," \
            "after the second"
        echo "$start $between $(count_threads)"
    } >"$out/threads-$name.txt"
    exec 3>&- 4<&-
    rm "$tmp/go" "$tmp/said"

    in_node "cd $inst && echo 0 > tracing_on && grep -v '^#' trace" >"$tmp/trace"
    if grep -q 'LOST' "$tmp/trace"; then
        echo "trace buffer overflowed for $ref" >&2
        exit 1
    fi
    sed -n '/tracing_mark_write: second-sweep/,$p' "$tmp/trace" >"$tmp/second"
    [ -s "$tmp/second" ] || { echo "no marker between the sweeps for $ref" >&2; exit 1; }
    {
        echo "# system call numbers that entered the host kernel from any thread of the pod" \
            "during the first sweep"
        sed '/tracing_mark_write: second-sweep/,$d' "$tmp/trace" |
            sed -nE 's/.*sys_enter: NR (-?[0-9]+) .*/\1/p' | sort -n -u
    } >"$out/trace-first-$name.txt"
    {
        echo "# first argument, in hex, of every prctl call that entered the host kernel" \
            "during the first sweep"
        sed '/tracing_mark_write: second-sweep/,$d' "$tmp/trace" |
            sed -nE 's/.*sys_enter: NR 157 \(([0-9a-f]+)[,)].*/\1/p' | sort -u
    } >"$out/prctl-first-$name.txt"
    {
        echo "# system call numbers that entered the host kernel from any thread of the pod" \
            "during the second sweep"
        sed -nE 's/.*sys_enter: NR (-?[0-9]+) .*/\1/p' "$tmp/second" | sort -n -u
    } >"$out/trace-$name.txt"
    # Calls of the sweep itself, told apart by the marker in the sixth argument: number and the
    # answer of the kernel, "-" where the call did not return.
    {
        echo "# system calls of the probe that entered the host kernel in either sweep:" \
            "number, answer (- = none)"
        awk -v marker="$marker" '
        !match($0, /-[0-9]+ +\[[0-9]+\]/) { next }
        { tid = substr($0, RSTART + 1); sub(/ .*/, "", tid) }
        /sys_enter: NR / {
            call = $0; sub(/.*sys_enter: NR /, "", call)
            nr = call; sub(/ .*/, "", nr)
            if (index(call, ", " marker ")")) { pending[tid] = nr; answer[nr] = "-" }
            next
        }
        /sys_exit: NR / {
            call = $0; sub(/.*sys_exit: NR /, "", call)
            nr = call; sub(/ .*/, "", nr)
            if (pending[tid] == nr) { sub(/.*= /, "", call); answer[nr] = call; delete pending[tid] }
        }
        END { for (nr in answer) print nr, answer[nr] }' "$tmp/trace" | sort -n
    } >"$out/marked-$name.txt"
    # First argument of every prctl call, for the check on the Sentry in tests/test_host_trace.py.
    {
        echo "# first argument, in hex, of every prctl call that entered the host kernel" \
            "during the second sweep"
        sed -nE 's/.*sys_enter: NR 157 \(([0-9a-f]+)[,)].*/\1/p' "$tmp/second" | sort -u
    } >"$out/prctl-$name.txt"
done
