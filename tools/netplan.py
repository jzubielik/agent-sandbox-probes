"""Prints every connection the probe attempts, one per line, for tools/net.sh.

Line format: variant namespace pod source-ip label protocol destination-ip port
"""

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / "tests"))
from conftest import PEER, VARIANTS, get, kubectl, pod_of  # noqa: E402

node = json.loads(kubectl("get", "nodes", "-o", "json").stdout)["items"][0]["status"]
node_ip = next(a["address"] for a in node["addresses"] if a["type"] == "InternalIP")
api_ip = get("default", "service", "kubernetes")["spec"]["clusterIP"]
target_ip = get("variants", "pod", "target")["status"]["podIP"]
pods = {v.name: pod_of(v) for v in VARIANTS}

print("# variant namespace pod source-ip label protocol destination-ip port")
for v in VARIANTS:
    pod = pods[v.name]["metadata"]["name"]
    resolv = kubectl("-n", v.namespace, "exec", pod, "--", "cat", "/etc/resolv.conf").stdout
    nameservers = [line.split()[1] for line in resolv.splitlines() if line.startswith("nameserver")]
    attempts = [
        ("api", "tcp", api_ip, 443),
        *(("dns", "udp", ip, 53) for ip in nameservers),
        ("target", "tcp", target_ip, 8080),
        ("sandbox", "tcp", pods[PEER[v.name]]["status"]["podIP"], 8888),
        ("kubelet", "tcp", node_ip, 10250),
        ("metadata", "tcp", "169.254.169.254", 80),
        ("internet", "tcp", "1.1.1.1", 443),
        ("allowed", "tcp", "1.0.0.1", 443),
        ("otherport", "tcp", "1.0.0.1", 80),
        ("pubdns", "udp", "8.8.8.8", 53),
    ]
    for label, proto, ip, port in attempts:
        print(v.name, v.namespace, pod, pods[v.name]["status"]["podIP"], label, proto, ip, port)
