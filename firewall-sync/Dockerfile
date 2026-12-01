FROM python:3.13-slim-trixie

LABEL org.opencontainers.image.source="https://github.com/osixia/kube-network-detector" \
      org.opencontainers.image.description="Synchronizes Kubernetes node probe sources into an nftables set"

RUN apt-get update \
    && apt-get install -y --no-install-recommends nftables \
    && rm -rf /var/lib/apt/lists/*

COPY sync.py /opt/firewall-sync/sync.py
ENTRYPOINT ["python3", "-u", "/opt/firewall-sync/sync.py"]
