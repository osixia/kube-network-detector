import ipaddress
import json
import os
from pathlib import Path
import ssl
import subprocess
import time
from urllib.request import Request, urlopen
from urllib.parse import urlencode


SERVICE_ACCOUNT = Path("/var/run/secrets/kubernetes.io/serviceaccount")
NODE_LIST_URL = "https://kubernetes.default.svc/api/v1/nodes"
NODE_SELECTOR = os.environ.get("NODE_SELECTOR", "cloud.osixia.net/gateway=true")
ANNOTATION = os.environ.get("SOURCE_ANNOTATION", "cloud.osixia.net/public-ip")
SET = "inet detector_probe_filter sources"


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


def replace_sources(sources):
    commands = f"flush set {SET}\n"
    if sources:
        addresses = ", ".join(map(str, sources))
        commands += f"add element {SET} {{ {addresses} }}\n"
    subprocess.run(["nft", "-f", "-"], input=commands, text=True, timeout=5, check=True)


def main():
    tls = ssl.create_default_context(cafile=str(SERVICE_ACCOUNT / "ca.crt"))
    while True:
        try:
            replace_sources(probe_sources(tls))
            Path("/tmp/firewall-sync-ready").touch()
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            print(f"probe source sync failed: {error}")
        time.sleep(10)


if __name__ == "__main__":
    main()
