import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import time
from urllib.parse import urlencode
from urllib.request import Request, urlopen


SERVICE_ACCOUNT = Path("/var/run/secrets/kubernetes.io/serviceaccount")
NODE_LIST_URL = "https://kubernetes.default.svc/api/v1/nodes"
NODE_SELECTOR = os.environ.get("NODE_SELECTOR", "cloud.osixia.net/gateway=true")
ANNOTATION = os.environ.get("SOURCE_ANNOTATION", "cloud.osixia.net/public-ip")
TABLE = "inet detector_probe_filter"
SET = f"{TABLE} sources"
CHAIN = f"{TABLE} input"
READY = Path("/tmp/firewall-sync-ready")


def probe_sources(tls):
    request = Request(
        f"{NODE_LIST_URL}?{urlencode({'labelSelector': NODE_SELECTOR})}",
        headers={"Authorization": f"Bearer {(SERVICE_ACCOUNT / 'token').read_text().strip()}"},
    )
    with urlopen(request, context=tls, timeout=5) as response:
        nodes = json.load(response)["items"]
    sources = set()
    for node in nodes:
        metadata = node["metadata"]
        value = metadata.get("annotations", {}).get(ANNOTATION)
        if value is not None:
            sources.add(ipaddress.IPv4Address(value))
    return sorted(sources)


def reconcile_firewall(sources, interfaces):
    commands = [
        f"add table {TABLE}",
        f"add set {SET} {{ type ipv4_addr; }}",
        f"add chain {CHAIN} {{ type filter hook input priority -5; policy accept; }}",
        f"flush set {SET}",
        f"flush chain {CHAIN}",
    ]
    if sources:
        addresses = ", ".join(map(str, sources))
        commands.append(f"add element {SET} {{ {addresses} }}")
    for interface in interfaces:
        match = f'add rule {CHAIN} iifname "{interface}" tcp dport 27843'
        commands.extend([f"{match} ip saddr @sources accept", f"{match} drop"])
    subprocess.run(
        ["nft", "-f", "-"], input="\n".join(commands) + "\n", text=True, timeout=5, check=True
    )


def main():
    READY.unlink(missing_ok=True)
    interfaces = os.environ.get("PUBLIC_INTERFACES", "eth0").split()
    if not interfaces or any(
        interface == "lo" or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", interface)
        for interface in interfaces
    ):
        raise ValueError("PUBLIC_INTERFACES must contain valid public network interface names")
    tls = ssl.create_default_context(cafile=str(SERVICE_ACCOUNT / "ca.crt"))
    while True:
        try:
            reconcile_firewall(probe_sources(tls), interfaces)
            READY.touch()
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            print(f"probe source sync failed: {error}")
        time.sleep(10)


if __name__ == "__main__":
    main()
