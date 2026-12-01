# Firewall sync sidecar

`osixia/kube-network-detector-firewall-sync` maintains the IPv4 source allowlist
for node-to-node probes sent to public VIPs. Releases use the same Git tag as
`osixia/kube-network-detector` and include Linux amd64 and arm64 images.

Run it in a host-networked pod with `CAP_NET_ADMIN`. The service account needs
`list` on Kubernetes `nodes`. The sidecar reads its in-cluster credentials from
the mounted service account volume and polls every ten seconds.

| Environment variable | Default |
| --- | --- |
| `NODE_SELECTOR` | `cloud.osixia.net/gateway=true` |
| `SOURCE_ANNOTATION` | `cloud.osixia.net/public-ip` |

The annotation contains the source IPv4 address as seen by the receiving node.
An absent annotation excludes the node. Invalid values or Kubernetes API errors
leave the previous set intact. A successful empty list clears it.

Provision the `sources` set of type `ipv4_addr` in the
`inet detector_probe_filter` table on each host. Manage the input rules with the
host firewall and allow the detector's local health probes. The sidecar replaces
only the set contents in one nftables transaction. Use
`/tmp/firewall-sync-ready` as a readiness marker for the first successful
synchronization. Before enabling the input filter, verify that the expected
addresses appear in the set on every gateway.

```bash
python3 -m unittest discover -s firewall-sync
docker build -t firewall-sync:test firewall-sync
```
