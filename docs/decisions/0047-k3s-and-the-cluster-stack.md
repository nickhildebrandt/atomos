# 0047 -- k3s, and one tool per job in a cluster

**Date:** 2026-12-05 · **Status:** accepted; Kea and Unbound built (M5.4), the rest not ·
**Paragraphs:** §3, §12 · [round 16](../planning/round-16.md#clusters-and-high-availability)

**Superseded 2026-12-16 (owner, voice), in what it says of PostgreSQL:** the native PostgreSQL module is removed; PostgreSQL runs only through CloudNativePG in k3s (Q-362, roadmap M5.9).

## Context

Round 16 makes clusters and high availability a core idea of atomos, and adds
the principle that atomos chooses the technology and the user configures it:
one tool per job. Podman runs containers on one machine and has no answer to
a machine that fails; dnsmasq, Caddy and the native PostgreSQL module each
have one-machine designs.

## Decision

| Job | Tool | Source |
| --- | --- | --- |
| Containers | k3s, only where containers run | upstream binary, pinned, verified |
| Ingress, certificates | Traefik as k3s ships it, cert-manager (ACME and the project CA) | container images by digest |
| Distributed storage | Ceph through Rook, three machines or more | container images by digest |
| Databases | CloudNativePG, a single instance included | container images by digest |
| Virtual machines | KubeVirt | container images by digest |
| Virtual addresses | keepalived (VRRP), routers and the cluster entry | Debian |
| DHCP / DNS | Kea / Unbound | Debian |
| Time | chrony, several sources, NTS | Debian |
| UPS | NUT | Debian |
| Telemetry agent | OpenTelemetry Collector, on the host | upstream binary, pinned, verified |
| Metrics, logs, dashboards | VictoriaMetrics, VictoriaLogs, Grafana | container images by digest |

- **k3s comes from upstream**: Debian 13 carries no server-side Kubernetes
  (only a transitional kubectl and containerd), and Kubernetes' four-month
  cadence with a year's support does not fit a Debian stable release.
- **Removed:** Podman, dnsmasq, Caddy, journal-upload, node_exporter; no
  Longhorn, no DRBD, no kube-vip, no MetalLB.
- Every artifact passes the one supply-chain policy of round 16: pinned,
  signature-checked against trust roots fixed in atomos, in the SBOM,
  scanned, quarantined for a few days, any failure fatal.

## Consequences

- The modules for containers, the reverse proxy, PostgreSQL and DHCP/DNS are
  rewritten; their earlier decisions and questions are superseded.
- A small site gets an automatic light tier (one server: local storage, one
  database instance); see round 16.
- Upgrade paths of this software are built into atomos and tested.
