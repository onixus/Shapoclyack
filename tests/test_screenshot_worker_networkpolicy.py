"""Egress carve-outs on the screenshot-worker NetworkPolicy.

The manifest is defense in depth for scanner/screenshot_proxy.py. These checks
parse it. They do not apply it on a cluster, and they do not launch Chromium.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path

import yaml

POLICY = (
    Path(__file__).resolve().parents[1]
    / "k8s"
    / "shapoclyack"
    / "base"
    / "screenshot-worker"
    / "networkpolicy.yaml"
)

# Ranges the wide rules must not carve out. A single IMDS address inside CGNAT
# or ULA is allowed as an except; the whole range is not.
_KEEP = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)


def _policy() -> dict:
    docs = list(yaml.safe_load_all(POLICY.read_text(encoding="utf-8")))
    assert docs == [docs[0]]
    assert docs[0]["kind"] == "NetworkPolicy"
    assert docs[0]["metadata"]["name"] == "shapoclyack-screenshot-worker-ingress"
    return docs[0]


def _blocks(spec: dict) -> list[dict]:
    return [
        peer["ipBlock"]
        for rule in spec["egress"]
        for peer in rule["to"]
        if "ipBlock" in peer
    ]


def _port_matches(rule: dict, protocol: str, port: int) -> bool:
    ports = rule.get("ports")
    if not ports:
        return True
    for entry in ports:
        if entry.get("protocol", "TCP") != protocol:
            continue
        if "port" not in entry or entry["port"] == port:
            return True
    return False


def _ipblock_allows(spec: dict, address: str, protocol: str, port: int) -> bool:
    """True when some ipBlock rule allows the address. Pod selectors are not IP."""
    addr = ipaddress.ip_address(address)
    for rule in spec["egress"]:
        if not _port_matches(rule, protocol, port):
            continue
        for peer in rule["to"]:
            block = peer.get("ipBlock")
            if block is None:
                continue
            net = ipaddress.ip_network(block["cidr"])
            if addr not in net:
                continue
            if any(addr in ipaddress.ip_network(item) for item in block.get("except") or []):
                continue
            return True
    return False


def test_ingress_stays_limited_to_scanners_on_8077() -> None:
    spec = _policy()["spec"]
    assert spec["podSelector"]["matchLabels"] == {
        "app.kubernetes.io/name": "shapoclyack",
        "app.kubernetes.io/component": "screenshot-worker",
    }
    assert spec["policyTypes"] == ["Ingress", "Egress"]
    assert spec["ingress"] == [
        {
            "from": [
                {
                    "namespaceSelector": {
                        "matchLabels": {"kubernetes.io/metadata.name": "network-scan-executor"}
                    }
                },
                {
                    "podSelector": {
                        "matchLabels": {
                            "app.kubernetes.io/name": "shapoclyack",
                            "app.kubernetes.io/component": "scan-job",
                        }
                    }
                },
                {
                    "podSelector": {
                        "matchLabels": {
                            "app.kubernetes.io/name": "shapoclyack",
                            "app.kubernetes.io/component": "scan-cronjob",
                        }
                    }
                },
                {
                    "podSelector": {
                        "matchLabels": {
                            "app.kubernetes.io/name": "shapoclyack",
                            "app.kubernetes.io/component": "scan-job-resume",
                        }
                    }
                },
            ],
            "ports": [{"protocol": "TCP", "port": 8077}],
        }
    ]


def test_except_is_a_strict_subset_and_does_not_swallow_scan_ranges() -> None:
    spec = _policy()["spec"]
    assert all(rule.get("to") for rule in spec["egress"])
    blocks = _blocks(spec)
    by_cidr = {block["cidr"]: set(block.get("except") or []) for block in blocks}
    assert by_cidr["0.0.0.0/0"] == {
        "0.0.0.0/8",
        "169.254.0.0/16",
        "100.100.100.200/32",
        "168.63.129.16/32",
    }
    assert by_cidr["::/0"] == {"::/128", "fe80::/10", "fd00:ec2::254/128"}
    assert by_cidr["169.254.20.10/32"] == set()
    for block in blocks:
        cidr = ipaddress.ip_network(block["cidr"])
        for raw in block.get("except") or []:
            excised = ipaddress.ip_network(raw)
            assert excised.version == cidr.version
            assert excised.subnet_of(cidr)
            assert excised.prefixlen > cidr.prefixlen
            for kept in _KEEP:
                if kept.version == excised.version:
                    assert not kept.subnet_of(excised), f"{raw} carves out {kept}"


def test_metadata_is_denied_and_private_scan_targets_stay_reachable() -> None:
    spec = _policy()["spec"]
    denied = (
        "0.0.0.0",
        "0.255.255.255",
        "169.254.169.254",
        "169.254.170.2",
        "169.254.1.1",
        "100.100.100.200",
        "168.63.129.16",
        "::",
        "fe80::1",
        "fd00:ec2::254",
    )
    allowed = (
        "10.1.2.3",
        "172.16.5.5",
        "192.168.1.1",
        "100.64.0.1",
        "100.100.100.201",
        "203.0.113.10",
        "8.8.8.8",
        "fd00::1",
        "2001:db8::1",
        # Loopback stays allowed at this layer. The proxy binds 127.0.0.1, and
        # NetworkPolicy does not see lo consistently.
        "127.0.0.1",
        "::1",
    )
    for address in denied:
        assert not _ipblock_allows(spec, address, "TCP", 443), address
    for address in allowed:
        assert _ipblock_allows(spec, address, "TCP", 443), address
    # NodeLocal DNSCache is the only link-local hole, and only on port 53.
    assert _ipblock_allows(spec, "169.254.20.10", "UDP", 53)
    assert _ipblock_allows(spec, "169.254.20.10", "TCP", 53)
    assert not _ipblock_allows(spec, "169.254.20.10", "TCP", 443)
    assert not _ipblock_allows(spec, "169.254.20.10", "UDP", 443)
    # QUIC is UDP and is not a scan port. Public resolvers are not an ipBlock;
    # cluster DNS is the pod rule.
    assert not _ipblock_allows(spec, "203.0.113.10", "UDP", 443)
    assert not _ipblock_allows(spec, "8.8.8.8", "UDP", 53)


def test_dns_rule_is_port_53_to_pods_and_not_an_empty_allow() -> None:
    spec = _policy()["spec"]
    dns = [
        rule
        for rule in spec["egress"]
        if any(peer == {"namespaceSelector": {}} for peer in rule["to"])
    ]
    assert len(dns) == 1
    assert dns[0]["ports"] == [
        {"protocol": "UDP", "port": 53},
        {"protocol": "TCP", "port": 53},
    ]
    scan = next(
        rule
        for rule in spec["egress"]
        if any(peer.get("ipBlock", {}).get("cidr") == "0.0.0.0/0" for peer in rule["to"])
    )
    assert scan["ports"] == [{"protocol": "TCP"}]
