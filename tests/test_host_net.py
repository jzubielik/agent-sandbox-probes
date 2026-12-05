"""What the kernel of the node saw of every connection attempt; recorded by tools/net.sh."""

import json

import pytest

from conftest import ROOT, VARIANTS, result_rows

# answered: the destination replied. passed: the packet got past policy enforcement; a reply
# from a public address is not required here. dropped: the pod sent it, the node discarded it.
EXPECTED = {
    "bare": {
        "api": "answered",
        "dns": "answered",
        "target": "answered",
        "sandbox": "dropped",
        "kubelet": "answered",
        "metadata": "answered",
        "internet": "passed",
        "allowed": "passed",
        "otherport": "passed",
        "pubdns": "passed",
    },
    "template": {
        "api": "dropped",
        "dns": "passed",
        "target": "dropped",
        "sandbox": "dropped",
        "kubelet": "dropped",
        "metadata": "dropped",
        "internet": "passed",
        "allowed": "passed",
        "otherport": "passed",
        "pubdns": "passed",
    },
    "hardened": {
        "api": "dropped",
        "dns": "dropped",
        "target": "dropped",
        "sandbox": "dropped",
        "kubelet": "dropped",
        "metadata": "dropped",
        "internet": "dropped",
        "allowed": "passed",
        "otherport": "dropped",
        "pubdns": "dropped",
    },
}

CASES = [(v, label) for v in VARIANTS for label in EXPECTED[v.config]]


@pytest.fixture(scope="module")
def counters():
    listing = json.loads((ROOT / "results" / "net-counters.json").read_text())["nftables"]
    return {o["counter"]["name"]: o["counter"]["packets"] for o in listing if "counter" in o}


@pytest.mark.parametrize(("variant", "label"), CASES, ids=lambda x: getattr(x, "name", x))
def test_connection_attempt(variant, label, counters):
    name = f"{variant.name}.{label}".replace("-", "_")
    sent, passed, answered = (counters[f"{name}.{kind}"] for kind in ("sent", "passed", "answered"))
    expected = EXPECTED[variant.config][label]
    assert sent > 0
    if expected == "dropped":
        assert passed == 0
    elif expected == "passed":
        assert passed > 0
    else:
        assert answered > 0


def test_sandboxes_answer_the_node():
    rows = result_rows("net-control.txt")
    assert len(rows) == len(VARIANTS)
    assert all(status == "200" for _, status in rows)
