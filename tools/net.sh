#!/bin/sh
# Counts, in the kernel of the node, what happens to every connection attempt of the probe:
# packets the pod sent, packets that got past network policy enforcement, and replies.
# Usage: net.sh NODE OUTDIR, with the attempts listed in OUTDIR/net-plan.txt by tools/netplan.py.
set -eu

node=$1 out=$2
plan=$out/net-plan.txt
probe=$(dirname "$0")/../probes/probe.py

cleanup() { docker exec "$node" nft delete table inet probes 2>/dev/null || true; }
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# kindnet enforces policy at prerouting (DNS), postrouting and input, all before srcnat + 10.
# Connection tracking gives the addresses the pod dialed even after the node rewrote them.
{
    cat <<'EOF'
add table inet probes
add chain inet probes sent { type filter hook prerouting priority raw; }
add chain inet probes forwarded { type filter hook postrouting priority srcnat + 10; }
add chain inet probes local { type filter hook input priority srcnat + 10; }
EOF
    awk '/^#/ { next } {
        name = $1 "." $5; gsub("-", "_", name)
        if (!seen[name]++) {
            print "add counter inet probes " name ".sent"
            print "add counter inet probes " name ".passed"
            print "add counter inet probes " name ".answered"
        }
        flow = "meta l4proto " $6 " ct original ip saddr " $4 " ct original ip daddr " $7 \
            " ct original proto-dst " $8
        print "add rule inet probes sent ip saddr " $4 " ip daddr " $7 " " $6 " dport " $8 \
            " counter name " name ".sent"
        print "add rule inet probes forwarded ct direction original " flow \
            " counter name " name ".passed"
        print "add rule inet probes local ct direction original " flow \
            " counter name " name ".passed"
        print "add rule inet probes forwarded ct direction reply " flow \
            " counter name " name ".answered"
    }' "$plan"
} | docker exec -i "$node" nft -f -

ip_of() { awk -v v="$1" -v l="$2" '$1 == v && $5 == l { print $7; exit }' "$plan"; }

echo "# variant, HTTP status of the sandbox it probes when the node requests it" \
    >"$out/net-control.txt"
for variant in $(awk '!/^#/ && !seen[$1]++ { print $1 }' "$plan"); do
    ns=$(awk -v v="$variant" '$1 == v { print $2; exit }' "$plan")
    pod=$(awk -v v="$variant" '$1 == v { print $3; exit }' "$plan")
    kubectl -n "$ns" exec -i "$pod" -- python3 - --network-only \
        --target "$(ip_of "$variant" target)" --sandbox "$(ip_of "$variant" sandbox)" \
        --node "$(ip_of "$variant" kubelet)" <"$probe" >/dev/null
    # The sandbox this variant could not reach does answer the node, which no policy filters.
    echo "$variant $(docker exec "$node" curl -s -o /dev/null -m 5 -w '%{http_code}' \
        "http://$(ip_of "$variant" sandbox):8888/")" >>"$out/net-control.txt"
done

docker exec "$node" nft -j list counters table inet probes >"$out/net-counters.json"
