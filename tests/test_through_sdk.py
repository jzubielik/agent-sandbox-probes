"""The probes give the same result when a client sends them through the SDK and the router.

sdk/through_sdk.py runs them in a new sandbox of every template; the other tests reach the
sandbox of the variant with kubectl exec, which bypasses the router.
"""

import json
import urllib.error
import urllib.request

import pytest

import through_sdk

each_template = pytest.mark.parametrize("variant", list(through_sdk.POOLS))

# The boot id is new in every gVisor sandbox.
NOT_COMPARED = {"K4_boot_id"}


@pytest.fixture(scope="module")
def runs():
    return {variant: through_sdk.run_in(variant) for variant in through_sdk.POOLS}


@each_template
def test_probe_command_succeeds(variant, runs):
    assert runs[variant]["exit_code"] == 0, runs[variant]["stderr"]


@each_template
def test_probes_match_the_variant(variant, runs, results):
    through_sdk = json.loads(runs[variant]["stdout"])
    direct = {k: v for k, v in results[variant].items() if k not in NOT_COMPARED}
    assert {k: v for k, v in through_sdk.items() if k not in NOT_COMPARED} == direct


def test_router_refuses_a_request_without_token():
    """The tests above are the positive control: the same request with a token is served."""
    claim = through_sdk.kubectl_json("hardened", "sandboxclaim", "gvisor-hardened")
    headers = {
        "X-Sandbox-ID": claim["status"]["sandbox"]["name"],
        "X-Sandbox-Namespace": "hardened",
        "X-Sandbox-Port": "8888",
        "Content-Type": "application/json",
    }
    with through_sdk.router_url() as url:
        request = urllib.request.Request(
            f"{url}/execute", data=json.dumps({"command": "hostname"}).encode(), headers=headers
        )
        with pytest.raises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(request, timeout=10)
    assert refused.value.code == 401
