# 0047 -- k3s, and one tool per job in a cluster

**Date:** 2026-12-05 · **Status:** superseded in part; accepted;
Kea and Unbound built (M5.4), the rest not · **Paragraphs:** §3, §12 ·
[round 16](../planning/round-16.md#clusters-and-high-availability) ·
**Amended by:** [0122](0122-the-journal-shipped-by-atomos-node.md);
[0148](0148-k3s-the-cluster-of-a-site.md) (2026-12-20: Traefik not run
until the cluster's images are built) ·
**Superseded in part by:** the owner, 2026-12-18 to 20 (Rook/Ceph dropped),
Q-366 (the OpenTelemetry Collector, by `atomos-node`), roadmap M21.11
(keepalived, by the Network Manager's VRRP) and Q-632 (chrony, by adopted
ntpd-rs)

**Superseded 2026-12-16 (owner, voice), in what it says of PostgreSQL:** the native PostgreSQL module is removed; PostgreSQL runs only through CloudNativePG in k3s (Q-362, roadmap M5.9).

**Amended 2026-12-25** (k3srecipe, from the owner's D-20261224-0014:
Clang and Rust are fetched finished, every other project is built): k3s's
source in the table below is no longer its makers' finished program but
its release, built by atomos with Go built from source (the recipe `k3s`,
docs/build/recipes.md "Go, and k3s"); the finished program is what still
has to go in [0300](0300-the-exit-from-debian.md), point 2, until the
recipe's program is what the module lays.

**Amended 2026-12-20** (reconciliation R-44; the table below keeps its old
rows, with the reasons they had): **distributed storage** -- Ceph through
Rook is dropped entirely (owner, 2026-12-18 about 18:00, confirmed by voice
2026-12-20 about 02:15; roadmap M5.10): high availability lies in the
applications, and the volumes that do not replicate themselves are
replicated by atomos ([decision 0127](0127-volumes-replicated-by-atomos.md));
**telemetry agent** -- no OpenTelemetry Collector on the host: telemetry is
folded into `atomos-node`, one agent per device (Q-366, owner, voice
2026-12-12), which ships the journal itself ([decision
0122](0122-the-journal-shipped-by-atomos-node.md)); **virtual addresses** --
keepalived is not used: VRRP is the atomos Network Manager's own engine
(roadmap M21.11; the coordinator's choice of 2026-12-20 recorded in
[decision 0128](0128-a-router-pair-shares-its-leases-through-kea.md));
**time** -- chrony goes: the owner, voice 2026-12-20 about 22:12
(reconciliation R-110, Q-632), adopts ntpd-rs -- Rust, an NTS client and server,
audited, in Debian trixie at 1.4 -- as adopted code in atomos's tree,
trimmed to what atomos needs, hardened and shipped with atomos; the part
that sets the clock is a small process confined apart (the owner,
2026-12-12), which also ends chrony's dependency on the keyring.

**Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of machine cannot be known and nothing is built on it): "one
server" became "one machine".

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
- A small site gets an automatic light tier (one machine: local storage, one
  database instance); see round 16.
- Upgrade paths of this software are built into atomos and tested.
