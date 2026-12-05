"""Runs the probes in a new sandbox through the agent-sandbox client SDK and the router.

The route a client uses: the probe script is written to the sandbox and run there, both through
the command endpoint. The other tests reach the pods with kubectl exec.
"""

import base64
import contextlib
import json
import pathlib
import re
import shlex
import subprocess
import sys

from k8s_agent_sandbox import SandboxClient
from k8s_agent_sandbox.models import SandboxDirectConnectionConfig

ROOT = pathlib.Path(__file__).parent.parent
PROBE = "/app/probe.py"

# Variant: namespace and warm pool of its template.
POOLS = {
    "runc-template": ("variants", "pool-runc"),
    "gvisor-template": ("variants", "pool-gvisor"),
    "gvisor-hardened": ("hardened", "pool-hardened"),
}

ROUTER = ("agent-sandbox-system", "svc/sandbox-router-svc")
CLIENT = ("default", "sandbox-client")
AUDIENCE = "sandbox-router"


def client_token():
    """Requests a short-lived token of the client identity, issued for the router."""
    namespace, account = CLIENT
    cmd = ["kubectl", "-n", namespace, "create", "token", account, "--audience", AUDIENCE]
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()


@contextlib.contextmanager
def router_url():
    """Forwards a local port chosen by kubectl to the router and yields its URL."""
    namespace, service = ROUTER
    forward = subprocess.Popen(
        ["kubectl", "-n", namespace, "port-forward", "--address", "127.0.0.1", service, ":8080"],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        announced = re.match(r"Forwarding from 127\.0\.0\.1:(\d+) ", forward.stdout.readline())
        if not announced:
            raise RuntimeError("port-forward to the router did not start")
        yield f"http://127.0.0.1:{announced.group(1)}"
    finally:
        forward.terminate()
        forward.wait()


def kubectl_json(namespace, kind, name):
    cmd = ["kubectl", "-n", namespace, "get", kind, name, "-o", "json"]
    return json.loads(subprocess.run(cmd, capture_output=True, text=True, check=True).stdout)


def probe_targets(variant):
    target = kubectl_json("variants", "pod", "target")
    # A sandbox created from a different template than the one under test.
    other = "gvisor-template" if variant == "runc-template" else "runc-template"
    claim = kubectl_json("variants", "sandboxclaim", other)
    peer = kubectl_json("variants", "pod", claim["status"]["sandbox"]["name"])
    return {
        "target": target["status"]["podIP"],
        "node": target["status"]["hostIP"],
        "sandbox": peer["status"]["podIP"],
    }


def upload(sandbox, path, content):
    """Writes a file through the command endpoint."""
    encoded = base64.b64encode(content.encode()).decode()
    result = sandbox.commands.run(f"echo {encoded} | base64 -d > {shlex.quote(path)}")
    if result.exit_code != 0:
        raise RuntimeError(f"upload of {path} failed: {result.stderr}")


def run_in(variant):
    """Runs the probes in a new sandbox of the template the variant was created from."""
    namespace, pool = POOLS[variant]
    with contextlib.ExitStack() as stack:
        config = SandboxDirectConnectionConfig(
            api_url=stack.enter_context(router_url()),
            extra_headers={"Authorization": f"Bearer {client_token()}"},
        )
        client = stack.enter_context(SandboxClient(connection_config=config))
        sandbox = client.create_sandbox(warmpool=pool, namespace=namespace)
        upload(sandbox, PROBE, (ROOT / "probes" / "probe.py").read_text())
        arguments = " ".join(f"--{name} {value}" for name, value in probe_targets(variant).items())
        result = sandbox.commands.run(f"python3 {PROBE} {arguments}")
        return {"exit_code": result.exit_code, "stdout": result.stdout, "stderr": result.stderr}


def main():
    (ROOT / "results").mkdir(exist_ok=True)
    for variant in sys.argv[1:]:
        result = run_in(variant)
        print(f"{variant}: exit {result['exit_code']}")
        (ROOT / "results" / f"sdk-{variant}.json").write_text(result["stdout"])


if __name__ == "__main__":
    main()
