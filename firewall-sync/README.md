# Firewall sync sidecar

`osixia/kube-network-detector-firewall-sync` filters incoming node-to-node
probes on TCP port 27843. Images are published for Linux amd64 and arm64 at
project release tags or through the Firewall sync workflow.

Run it in a host-networked pod with `CAP_NET_ADMIN`. The service account needs
`list` on Kubernetes `nodes`. The sidecar reads its in-cluster credentials from
the mounted service account volume and polls every ten seconds.

| Environment variable | Default |
| --- | --- |
| `NODE_SELECTOR` | `cloud.osixia.net/gateway=true` |
| `SOURCE_ANNOTATION` | `cloud.osixia.net/public-ip` |
| `PUBLIC_INTERFACES` | `eth0` (space-separated interface names) |

The annotation contains the source IPv4 address as seen by the receiving node.
An absent annotation excludes the node. Invalid values or Kubernetes API errors
leave the previous set intact. A successful empty list clears it.

Use a restartable init container with a startup probe that checks for
`/tmp/firewall-sync-ready`. The detector then starts only after the sidecar
installs the filter. The sidecar reconciles its `inet detector_probe_filter`
table, the IPv4 source set, and the input rules in one nftables transaction
and leaves them installed when it exits. Traffic arriving on other interfaces
continues to follow the host firewall. During migration from version 0.1.0,
remove any host configuration that writes to this table after adopting the
new sidecar. If you permanently remove the detector and its sidecar, remove
the table from each host with `nft delete table inet detector_probe_filter`.

```bash
python3 -m unittest discover -s firewall-sync
docker build -t firewall-sync:test firewall-sync
```
