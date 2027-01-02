# Round 16 -- the December restart

The owner resumed atomos on 2026-12-05 after a month's pause and settled,
by voice over 2026-12-05 and 2026-12-06, how the work runs, every open
question (Q-270 ... Q-301), and a large widening of what atomos is: clusters
and high availability as a core idea, a complete security milestone, central
identity, observability, a build service with update waves, virtual
machines, third-party modules, and releases. This page is the record of
every decision of that round, by topic, with the reason where one was given.
The work packages and their order are in [the roadmap](roadmap/README.md); the
answered questions are indexed in [the questions](../QUESTIONS.md#settled).

**1.0 ships only when everything on this page is done.** The date is the
owner's orientation, not a cut line (2026-12-06): nothing decided here is
dropped to meet it. The status page shows the realistic date computed from
progress, and a slip is said at once.

## Principles the round added

These stand above the topics and are checked against every design.

1. **atomos makes the technology decisions; the user makes only
   configuration decisions.** One technology per job, never two ways to do
   one thing, no duplicate tools (DNS is Unbound, DHCP is Kea, VIPs are
   keepalived -- never a second of any).
2. **Nothing is installed that is not needed.** Every image is cut to
   exactly what its target needs: a kiosk image carries no Kubernetes, no
   collector, no Ceph. atomos is meant to shine in this optimization of
   resources per target platform.
3. **From a giant cluster to a single IoT kiosk.** The same configuration
   language describes both; how things are wired is expressed by the
   configuration. A kiosk project with no central logging is valid: the
   missing log target is a warning or a required acknowledgement, by risk.
4. **Cluster and HA complexity is hidden from the user.** The user declares
   what must be available; atomos derives replicas, quorum, witnesses,
   spread and order. Settings for replication exist, comparable to what the
   large cloud platforms offer, but far simpler and derived from context
   wherever the project already says it: the balance is simplicity and
   traceability with access to every feature.
5. **Services and protocols, never programs or hardware** in the YAML (DNS,
   DHCP -- never dnsmasq). The YAML is uniform, built from recurring
   patterns and central rules, and says as much as possible in little text
   without becoming cryptic: everyone must be able to follow it.
6. **External systems where sensible.** atomos fits into existing
   infrastructure (small devices, single images) without becoming endlessly
   flexible. Three classes: trivial integrations (logs and metrics to a
   foreign endpoint) are built without asking; ones that need research and
   an effort estimate (an external reverse proxy in front of k3s) are
   researched during the work and put to the owner; things anchored deep in
   atomos are never externalized.
7. **Every hard rule is a hard gate.** Every rule ever written down that a
   program can check is checked in the pipeline -- not a statement an AI
   has to remember. A registry lists every rule with its check, or why it
   cannot be checked and how it is covered instead; an unmapped rule fails
   the gate. Built first.
8. **Extract everything.** Every metric and security signal any service can
   give is collected -- from its log lines where it has no interface -- and
   the question "does this still make sense, can we get more?" is asked
   again while building.
9. **Internal implementation questions are decided by the builder**,
   recorded with their reasons; only questions that change what the owner
   decided or what a user sees go to the owner. Questions that cannot be
   settled go into [the questions](../QUESTIONS.md) for the next round.

## How the work runs

- **Branches.** `develop` from 2026-12-05; one `feat/` branch per work
  block, at most two blocks at once; every commit commit-tier green; the
  merge tier runs in the background on `develop`, and `main` is
  fast-forwarded only to a merge-green commit. If two blocks slow the tests,
  one block; never a weaker check. No remote, nothing pushed.
- **Tests.** The slowest acceptance tests are split and run in parallel
  (full trust given); slow tests are made faster without dropping a check;
  coverage is measured once per run, not twice.
- **Coverage: one rule, 100 % for everything.** The only exception is code
  that needs a running machine (atomos-init and the like): wildcard-approved,
  each documented with what, why, and how it is covered instead. Any other
  exception goes to the owner.
- **Mutation testing** with cargo-mutants over the whole workspace, in seven
  nightly shards, so everything is mutated once a week; every surviving
  mutant is closed with a test.
- **Review.** An independent fresh-agent review of each work block before
  it reaches `develop`.
- **Nightly.** The full long tier runs nightly on `main`; when green, a
  nightly release is written to `~/atomos-releases`.
- **Test time is judged** against a moving level (Q-286, below).
- **Build caching is a first-class feature.** The owner found caching not
  working in the version he tested: reproduced and fixed first in the build
  block, and guarded from then on by a gate check -- a second identical
  build must take every step from the cache, under a time bound.
- **Status page.** Simple, in German: total percent, a Gantt bar per
  milestone, the realistic end date; local, and a private claude.ai artifact
  for the phone, updated at every change. The old page is archived; nothing
  planned is lost.
- **Tokens.** Never above 90 % of the weekly limit: slow down at 75 %, stop
  at 85 %.

## Releases

- **The host CLI** `atomos` is built **static against musl**, with OpenSSL,
  zstd, xz, zlib and jemalloc vendored through cargo, so it builds and runs
  on any Linux. OpenSSL stays (rustls was decided against long ago).
  [Decision 0045](../decisions/0045-a-static-cli-and-image-programs-built-on-trixie.md).
- **The image programs** (atomos-init, testd, keyring, dyndns) and the
  self-compiled upstream software (Kanidm) stay dynamic against Debian 13,
  **always built in a clean Debian 13 user-namespace chroot** (mmdebstrap
  style, no VM), never against the host, and ship prebuilt in the release.
- `cargo build` builds the CLI; one `cargo xtask` command builds everything;
  `cargo xtask dist` makes the release. The xtask crate is approved.
- **First release: an archive plus a one-command installer** (dist), no
  `.deb`, no container image. Versions are SemVer with nightlies as
  `0.1.0-nightly.YYYYMMDD` and a git tag; the README is English.
- **The JSON Schema of the configuration ships in every release** (Q-270).
- The Rust toolchain for the chroot build is the Rust project's, held to its
  release key by fingerprint (Q-283).

## The configuration language

- **No Jinja in the atomos YAML** (Q-270). Jinja is supported in full in file
  templates only. The YAML keeps a simple `${name}` substitution from
  `variables`, which stays valid YAML. A JSON Schema is published for editor
  completion and ships in every release. This reverses Q-069 for the YAML.
- **Always a project** (Q-271): no machine without one; `atomos init` becomes
  interactive with sensible defaults, asks the domain (Q-278) and lays out a
  sensible directory structure for machines, classes, VMs and modules, with
  git recommended.
- **The rulebook** (`docs/schema/rules.md`) gains principle 5 above and
  uniform rules for structure, naming and defaults, checked by CI where
  possible. The builder owns the syntax review until it is stable.
- **Module scope is much broader**: a far more complete configuration
  surface, OS-level intents, everything integrated and checked, nothing
  written twice.
- **Findings have three tiers, each finding in exactly one**:
  1. **error** -- cannot work, or so unsafe it is not supported; never
     acknowledgeable; the build stops;
  2. **must acknowledge** -- unsafe; the build stops until acknowledged with
     `because` (as rules.md has it today);
  3. **warning** -- less severe; the build goes on; acknowledgeable with a
     reason too.
  Acknowledged findings stay visible, grey, with their reason, in `validate`
  and the scan. The tier may rise with the risk score. Nothing is both an
  error and a warning, and findings that overlap or mean the same are
  merged: the 37 warnings are audited for it.

## The command line

| Command | What it does | State |
| --- | --- | --- |
| `atomos init` | Makes a project, interactively, with sensible defaults | improved |
| `atomos validate` | Checks the configuration without building: errors, must-acknowledge, warnings, acknowledged ones grey; also a settings (binding) file | takes over `settings check` |
| `atomos build` | Builds the images; generates missing CA and WireGuard keys itself | extended |
| `atomos test` | Boots the images in VMs and asks every claim: functionality only | as is |
| `atomos scan` | Security: CVEs, configuration findings, the pen test; table, JSON, CycloneDX, VEX | new |
| `atomos failover` | Availability: single points of failure, real failover tests in VMs, JSON | new |
| `atomos publish` | Sends the project to the build service: Kanidm login with a fresh second factor, the plan in the terminal, confirmed with "yes" | new |
| `atomos logs` | Reads the central logs of all machines, filtered | new |
| `atomos restore` | Restores data from a backup (Q-300) | new |
| `atomos docs` | Generates the project's complete documentation as a PDF | new |
| `atomos vault ...` | `init`, `set`, `generate`, `rename`, `show`, `remove`, `list`, `check`, `passphrase`, and rotation | the three special verbs go |
| `atomos write-image` | Writes an image to a stick | as is; since 2026-12-20 `atomos installer write`, which lays the medium out for the disk ([decision 0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md)) |
| `atomos install` | Installs onto a machine's disks | grows with the installer |
| `atomos completions` | Shell completion | as is |

Gone: `atomos render` (nothing left to render without Jinja), `atomos
settings check` (into `validate`), `atomos vault ca | wireguard | postgres`
(derived by the build; rotation stays a verb). Every command works on the
whole project by default, or on one machine named; `--verbose` and `--yes`
are the same everywhere. A command for the image versions on a machine
comes with updates, its name settled then.

## Security

A milestone of its own, built completely.

- **`atomos scan`** runs where images are built -- the admin's machine, or
  the build service -- never on a device; on the whole project by default or
  one machine; built or unbuilt (from the manifest, or by resolving the
  packages).
- **Findings:** CVEs of every Debian package, libraries included; CVEs in
  every container image; atomos and its programs (RustSec); firmware CVEs
  (fwupd/LVFS); every configuration finding and best practice, acknowledged
  ones included.
  *(Changed 2026-12-28 (firmwarerecord; D-20261228-0320-2, [decision
  0416](../decisions/0416-no-firmware-updates-before-1-0.md)):
  no firmware findings before 1.0: atomos shows a machine's firmware version
  and claims nothing about newer or unsafe ones.)*
- **Sources, fetched live:** Debian Security Tracker, OSV, NVD, CISA KEV,
  EPSS. Networks are online, so no offline database.
- **Display:** a coloured table sorted by severity; acknowledged findings grey
  and not counted as critical; risk in context (services, ports, exposure)
  with the reason.
- **Acknowledging a CVE** in the YAML with a reason, exported as VEX.
- **Output:** JSON and CycloneDX; non-zero exit on an unacknowledged critical.
- **The pen test is part of the scan by default** -- an attacker prober
  against the booted image: unexpected ports, weak TLS, SSH settings, default
  credentials -- deep first, then fast; flags only switch parts off. It may
  take as long as a customer's pipeline allows; depth is never cut.
- **`atomos test` is functionality only.**
- **CycloneDX only**, everywhere; SPDX is dropped.
  [Decision 0046](../decisions/0046-cyclonedx-only.md).
- **Also:** an ISO 27001 / IEC 62443-4-1/4-2 mapping, the EU CRA, a threat
  model and a vulnerability-reporting process.
- **Every machine is scanned equally strictly.** The build service gets
  extra hardening as the most valuable target, not a stricter scan.

### The supply chain

One uniform, strict, paranoid policy for every artifact, whatever its source:

- **pinned** by hash or digest, never "latest";
- **signature checked**: Debian's signed indexes, Sigstore/cosign for images
  and upstream binaries, SLSA provenance where published;
- **trust roots fixed in atomos's code**: no user or downloaded file widens
  them;
- **in the CycloneDX SBOM and scanned**;
- **any failure aborts the build**, with no switch to skip it;
- **quarantine**: a new upstream version is adopted only after a waiting
  period of a few days; security fixes take a fast lane that skips the wait
  and none of the checks.

Four ways in: **Debian packages** (keepalived, Kea, Unbound, chrony, NUT,
NetworkManager, nftables, WireGuard, btrfs, fwupd); **upstream binaries**,
pinned, checksummed, signature-checked (k3s, the OpenTelemetry Collector);
**self-compiled** in the Debian chroot (Kanidm, atomos's programs);
**container images** by digest, Sigstore-verified (Traefik as k3s ships it,
cert-manager, Rook/Ceph, CloudNativePG, VictoriaMetrics, VictoriaLogs,
Grafana, KubeVirt).
*(Changed 2026-12-28 (firmwarerecord; [decision
0416](../decisions/0416-no-firmware-updates-before-1-0.md)): fwupd is in no image;
no firmware is updated before 1.0.)*

## Clusters and high availability

A core idea of atomos. Projects cover clusters; tests and scans run on the
project by default, or on one machine.

- **Containers: k3s** (Go, SUSE, CNCF) replaces Podman entirely, and only on
  machines that need containers. Taken as the official upstream binary,
  pinned and verified: Debian 13 carries no server-side Kubernetes (only a
  transitional kubectl and containerd), and Kubernetes' cadence does not fit
  Debian stable. [Decision 0047](../decisions/0047-k3s-and-the-cluster-stack.md).
- **Networking:** keepalived (VRRP) as the one VIP tool for routers and the
  cluster entry; bonding; **multi-WAN** with an explicit priority in the YAML
  (fibre before DSL before LTE), automatic failover and failback, tested in
  VMs. Inside k3s: NetworkPolicies derived from the atomos firewall (default
  deny, always on); Multus to attach a container or VM to an atomos network
  or VLAN; Traefik for ingress.
- **DHCP Kea, DNS Unbound**; dnsmasq is removed.
- **Time: chrony** with several sources and NTS.
- **Storage:** btrfs raid1 locally; **Ceph via Rook** for distributed storage
  (three or more machines); no Longhorn, no DRBD.
  *(Superseded 2026-12-24 (recordsconform), from earlier decisions: ZFS is
  the one filesystem ([decision 0054](../decisions/0054-zfs-the-one-filesystem.md),
  which supersedes btrfs), and Ceph is gone (0054 as amended 2026-12-20, the
  owner, 2026-12-18; roadmap M5.10). Databases and the S3 store replicate
  themselves; a volume that does not is replicated by atomos by raw ZFS
  sends ([decision 0127](../decisions/0127-volumes-replicated-by-atomos.md),
  the owner's F10 of 2026-12-20). The btrfs and Ceph of the bullets below go
  with it.)*
- **Databases always in Kubernetes via CloudNativePG**, a single instance
  included; the native postgres module is reworked. *(Changed 2026-12-16,
  owner, voice: the native module is removed rather than reworked, Q-362.)* Every container service,
  PostgreSQL first, is tuned with officially supported parameters to our
  environment (btrfs with nodatacow for database files, Ceph, k3s, the
  kernel) and measured (pgbench, fio).
- **Automatic tiers** (analysis point 2), derived from the project with
  nothing to set: one server -- local btrfs instead of Ceph, one database
  instance, slim monitoring; two servers -- mirroring, the witness, database
  replication; three or more -- the full stack with Ceph. Growing migrates
  automatically, data included, at the next update.
- **Replication is configurable** (principle 4): replica count, spread
  across servers, failover behaviour, PodDisruptionBudgets so a wave never
  takes all; containers run on one server too. The risk score says honestly
  what a tier does not protect against (one server; stateful without
  replicated storage; k3s needing three voices).
- **Quorum:** three servers, or a nameable **witness** that gets its own
  image, derived from the declared redundancies.
- **UPS: every model NUT supports**, not only APC. The YAML describes the
  wiring: which UPSes, how each is connected (USB, serial, network card),
  which machine holds the data link, which others only draw power and learn
  the state over the network, several UPSes (a server with two supplies on
  two UPSes). atomos derives who shuts down when, in cluster order. NUT's
  simulator plays power failures in the VM tests.
- **Risk score** per machine, from its services: it drives recommendations,
  never obligations (UPS, backups, redundancy, build service), at build and
  in `atomos failover`, which shows single points of failure, runs real
  failover tests in VMs by default and exports JSON.
- **Upgrade paths of the cluster software are built in** (analysis point
  4): k3s one minor at a time, control plane first; Ceph in its fixed order
  with health waits; PostgreSQL majors with a snapshot, a backup, the
  conversion and a rollback; Kanidm and the rest likewise. Every atomos
  release carries the paths to the versions it ships, and each is played
  through for real in VM tests.

## Virtual machines

- **KubeVirt** in k3s (Go, Apache-2.0, Red Hat's origin, the base of
  OpenShift Virtualization and SUSE Harvester; CNCF graduated on
  2026-11-10): one way, no libvirt or Proxmox beside it. VM disks on Ceph:
  a VM restarts elsewhere when a server fails, and migrates live during an
  update wave.
- **A guest is an atomos image** from the project's own files -- a machine
  of the project that runs on a server -- **or a user-supplied image file**
  (a Windows VM, say).
- **Every target type is optimized to the bone.** The VM target drops
  hardware monitoring and everything else useless on virtual hardware, uses
  PTP-KVM as chrony's time source, and derives its output and settings from
  the project.
- **Large data is not in the image.** VM images, container images and other
  large artifacts are separate build outputs beside the UKI, never inside
  the RAM-loaded image, and no archive bundles them. They reach a machine by
  `atomos install`, the live image (which carries everything) or the build
  service, onto a pool made for them. This replaces "container images baked
  into the image".
  *(Changed 2026-12-27 (imagestorerecord; D-20261225-0911, [decision
  0371](../decisions/0371-the-image-store.md) point 1): the Management
  Plane's container images -- atomos's own and the makers' it runs -- are
  delivered in the system slot, updated and rolled back with it, now that
  the system is no longer loaded into memory ([decision
  0061](../decisions/0061-the-system-on-partitions-of-its-own.md)); a
  person's images come through the site's image store; the pool made for
  large data keeps virtual machines' disk images.)*
- Guest images build in parallel with a shared cache.

## Identity

- **Kanidm** (Rust, MPL-2.0; 1.12.2 of 2026-11-26), the stable release,
  pinned, compiled from source in the Debian chroot and shipped -- server,
  unixd client, PAM/NSS -- only to machines that need it. Two servers for HA.
  No Windows domain join. Clients cache credentials so laptops work offline
  (the allowed offline time is checked later). *(Changed 2026-12-23 (roleout; D-20261223-0828, the owner: a kind of machine cannot be known and nothing is built on it):
  every machine caches credentials and works offline.)* Every application's access
  goes through Kanidm SSO (OIDC); Grafana's roles follow Kanidm groups.
  [Decision 0048](../decisions/0048-kanidm.md).
- **Kanidm is no certificate authority.** One atomos CA per project stays:
  hosts get their certificates from the keyring, k3s's cert-manager from an
  intermediate of the same root. The **domain** is a namespace for machines,
  not a user domain, and works without any identity provider (Q-278).
- Kanidm's own security events (failed logins, lockouts, credential and
  privilege changes) are turned into metrics and alerts from its log.

## Observability

- **One agent everywhere: the OpenTelemetry Collector** as a host service,
  outside k3s -- on clients without Kubernetes too, and measuring while a
  cluster is down -- buffering locally when its target is away.
- **Metrics:** standard system values and atomos's own: image version and
  build, update state and rollbacks, self-tests, backup age and result,
  pools' room and errors, SMART/NVMe, EDAC and machine checks, IPMI sensors,
  certificate expiry, time sync, UPS, cluster state (VIP, quorum), failed,
  crashed and restarted services, open CVEs per machine (from the build
  service's scans of what is rolled out), attestation (below). Delivered by
  atomos's existing programs; no new program.
- **Logs:** every system service logs to the journal; the collector reads the
  journal and the k3s pod logs, tagging machine, service and container. The
  local journal stays complete on each device, size-bounded; a copy goes over
  mTLS (project CA) to VictoriaLogs. Servers send everything; **clients send
  only warnings, errors and system services** (GDPR, works council). Log
  lines become metrics where a service has none. *(Superseded by decision
  0122 of 2026-12-20: the line is drawn by the entry, not the machine, as
  atomos has no kinds of machine; marked 2026-12-23, D-20261223-0828.)* Retention per log kind
  (normal 30 days, security a year, say) is set in the YAML.
- **Stores and view:** VictoriaMetrics and VictoriaLogs; **Grafana** (AGPL,
  unmodified) with Kanidm OIDC and complete prebuilt dashboards -- overview,
  security, availability and cluster, backups, updates, one machine, clients
  -- plus Grafana's log view, and `atomos logs` on the same data.
- **Alerts in Grafana**, with thresholds derived from the configuration
  (a pool at 80/90 %, a backup older than twice its interval, a certificate
  within 14 days, a failed build, a stopped wave, an unacknowledged critical
  CVE). No push or mail is needed.
- **Targets:** none (a kiosk), atomos's own monitoring, or an external
  endpoint (OTLP and the like), credentials from the vault.
- All of it runs in k3s on a monitoring role.

## The build service and updates

- **Optional, no head node.** It is a role one machine of the project takes,
  usually a server, running on the host. *(Changed 2026-12-23 (roleout; D-20261223-0828, the owner: a kind of machine cannot be known and nothing is built on it):
  whichever machine the project names, never a kind of machine.)* Without it, `atomos build` on the
  admin's machine and installing by hand, as today. One build machine is
  enough; **distributed building** across several machines with a shared
  cache is a second stage.
- **Set up at installation:** the project's files are in its image (no
  secrets); the installer seals the project vault into its TPM and creates
  the signing key inside the TPM, so the first publish is like every other.
- **`atomos publish`** from the admin's machine: a Kanidm login (a group
  allowed to publish) with a fresh second factor, the project sent
  encrypted, a Terraform-like plan back in the terminal -- who updates, who
  has downtime, who must be reinstalled, or why a transition is impossible --
  confirmed with "yes". A security update of an unchanged project rolls
  without confirmation. Break-glass: the vault passphrase at the build
  service itself when Kanidm is down.
- **The chain:** trigger (schedule, Debian security updates, a project change,
  an expired quarantine) -> build -> `atomos test` -> scan -> sign -> publish.
  Every delivered image is rescanned daily.
- **Machines pull** and verify the signature against the project key in their
  image, and that the image is in the transparency log.
- **Waves:** a canary first, then groups; never two members of a redundancy
  group at once -- the next only once the first is healthy again (node
  ready, Ceph healthy, the database caught up), k3s draining the node first;
  a failure or a rollback stops the wave with an alarm. Maintenance windows
  per machine or class in the YAML; clients download in the background and
  switch at the next reboot or at night; downtime of single-instance services
  is announced before. The build service updates itself last.
- **The crown jewel**, protected: the signing key never leaves the TPM; a
  local append-only transparency log of every publish (who, when) that
  machines check and Grafana shows; a tested revocation and key rollover.
- **A local registry**: the build service fetches every container image once,
  verifies it, and serves it to all machines; machines never pull from the
  internet.
  *(Changed 2026-12-27 (imagestorerecord; D-20261225-0859, D-20261225-0911,
  Q-709, [decision 0371](../decisions/0371-the-image-store.md)): the build
  service still fetches and verifies each image once, and the machines are
  served by an image store at every site with k3s, the site relay's
  read-only OCI endpoint, pre-staged from the build service before each
  wave, a cache never exposed to people and never pushed into; the
  Management Plane's own images come in the system slot instead.)*
- **Remote attestation**: every machine regularly proves with its TPM that it
  runs exactly the published image; Grafana shows verified or an alarm;
  machines without a (v)TPM show "not verifiable", warned by risk.
- **Firmware** via fwupd/LVFS: capsules staged and applied in the same reboot
  as the image, the same wave rules, a canary per hardware model first
  (firmware rarely rolls back); laptops only on mains; not in VM images.
  *(Changed 2026-12-23 (roleout; D-20261223-0828, the owner: a kind of machine cannot be known and nothing is built on it): only on mains power where a battery is
  present.)*
  *(Changed 2026-12-28 (firmwarerecord; D-20261228-0320-2, [decision
  0416](../decisions/0416-no-firmware-updates-before-1-0.md)):
  "fwupd" was the word of the developer's proposal, which the owner
  approved in principle on 2026-12-05. On 2026-12-28 he left firmware
  updates out before 1.0: a mainboard's BIOS is updated at the machine, by
  its maker's way, and the question is looked at again after 1.0.)*
- **Restore drills**: about weekly the build service restores a backup into a
  test VM and checks the services come up with their data.
- **`atomos docs`** regenerated after every publish.
- **Automatic rotation** of certificates, keys and passwords on a schedule,
  rolled out without an outage; the root CA's ten-year rollover as a
  planned overlap; expiry shown in Grafana; lifetimes in the YAML with safe
  defaults.
- **The atomos CLI on a machine** is a plain YAML switch (for the owner's
  clients); rights come from Kanidm. On any other Linux it comes from the
  release installer.
- **Not taken:** Wake-on-LAN (unreliable, too much friction): a machine that
  is off updates at its next start.

## Backup

- **Data only, never the system**: the system is rebuilt from the project.
- For the user it is "backup on" and a target, written to the uniform YAML
  rules, with everything else derived.
- **restic** stays the one tool out: the Hetzner Storage Box over SFTP, or an
  atomos machine as the target (`restic-rest-server` on an image of its
  own). Versions are restic's snapshots.
- **In a cluster:** host pools by restic from read-only snapshots (built);
  databases by **CloudNativePG's own continuous backup**, once for the
  cluster, to any second, carried out by restic; other volumes by a
  restic-based Kubernetes tool still to research.
- **Pruning** (Q-299): the machine that backs up also prunes, on retention
  set in the YAML with safe defaults, fully automatic. Against a hacked
  machine deleting its backups: snapshots on the target it cannot touch
  (the Storage Box's snapshots; the atomos target's own btrfs snapshots).
- **Restoring** (Q-300): `atomos restore`, from the admin's machine or the
  build service; the machine stops its services, restores, starts them, and
  the result is checked; the installer can restore as part of an install.
- Backup is planned at project and cluster level: each part backs itself up,
  and atomos makes the whole consistent and checks it.
- No backup is a warning or a required acknowledgement, by risk.

## Installer, hardware, desktop

- The install flow decided long ago stands: disks chosen and assigned to
  pools in the installer, RAID derived from the disk count, an ESP with the
  image on every disk.
- **Minimum requirements** (Q-289): every build's summary table says the
  memory a machine needs to boot (three times the UKI and a gibibyte) and to
  run (from its modules: k3s, Ceph per disk, PostgreSQL, monitoring,
  Kanidm). The installer refuses less than the boot need; less than the run
  need is a warning or a required acknowledgement, by risk.
- **Desktop** (Q-301): a minimal GNOME, Wayland only; what GNOME and our
  packages truly depend on is installed properly (Xwayland included), no
  bloat beyond; no Xorg server and no X11 session, which cannot be started;
  a claim checks it. Kiosks log in automatically without a login screen.

## Questions Q-270 ... Q-301

| | Answer |
| --- | --- |
| Q-270 | No Jinja in the YAML; Jinja in full in file templates; `${name}` substitution; a published JSON Schema |
| Q-271 | Always a project |
| Q-272 | (a) `way_out: true` only where the derivation is ambiguous; multi-WAN uplinks with a priority on the router; clients get redundancy from the router pair's VIP |
| Q-273 | (a) `<class>-<eight hex digits of the machine ID>`, at every boot; plus an optional display name per device in the project, used in Grafana, logs and DNS, never in the image |
| Q-274 | (a) a named link, everything else derived, keys made by the build; the tunnel follows the VIP and re-establishes over the next uplink, tested |
| Q-275 | (a) `gateway` required beside a fixed public address, refused elsewhere; per uplink under multi-WAN |
| Q-276 | Moot: Caddy is gone |
| Q-277 | (a) `SOURCE_DATE_EPOCH` from the newest signed input, the archive's `InRelease` date; no separate clock check (a wrong clock fails signature checks, and the message says so); deployed machines take time over NTS and keep their RTC |
| Q-278 | (a) a domain is required wherever networks are served; `atomos init` asks it, suggesting `home.arpa` (RFC 8375) or a company subdomain |
| Q-279 ... Q-282 | Moot: apps are dropped |
| Q-283 | (a) the Rust key pinned by fingerprint, only SHA-512 signatures counted -- now for building atomos's own programs in the chroot |
| Q-284 | (a) the base image's packages upgraded from the verified indexes before anything is installed; that layer is cached per archive state |
| Q-285 | To re-check against CloudNativePG |
| Q-286 | (a) a moving level |
| Q-287 | The builder decides from measurement and research (journal file size or count, whether simple quotas are needed) |
| Q-288 | (a), and every internal test-infrastructure question is the builder's |
| Q-289 | (a), extended to the run need, shown at every build |
| Q-290 | (c) atomos's own writer writes the raid1 pool across all disks at install -- the builder's decision |
| Q-291, Q-292, Q-293, Q-294, Q-297, Q-298 | The builder's (internal); Q-297 rewritten to the uniform rules, Q-298 without Caddy, Q-294 within "extract everything" |
| Q-295 | Answered by the logging design |
| Q-296 | 1 and 2 built; 3 is the UPS above |
| Q-299 | The backing-up machine prunes; target-side snapshots protect |
| Q-300 | (a) on the machine, started by `atomos restore` |
| Q-301 | Minimal GNOME; Xwayland as a dependency; no Xorg, no X11 session |

## Third-party modules

- **WebAssembly components** (wasmtime, Bytecode Alliance, its LTS releases;
  wasmi the fallback) against a **versioned WIT interface** built on
  atomos-modulekit; loaded from the project's `modules/`, hash-pinned,
  sandboxed, through the same checks.
  [Decision 0049](../decisions/0049-modules-as-webassembly-components.md).
- **atomos-module-sdk**: a template, a test harness, schema and doc
  generation. A third-party module equals a built-in one -- the same API,
  caching and performance; **the built-in modules use the SDK in full**, and
  modules use each other through documented, versioned interfaces, so no
  code is written twice.
- Published to crates.io by the owner once WIT v1 is stable; the builder
  says when. This replaces the master prompt's "no plugin ABI" (D-23).

## Documentation

- Everything in English, as one large interlinked Markdown "brain",
  optimized first for the builder; the public website is generated from it
  later.
- **Every decision goes into it as it is made** -- what, when, how and where
  it was discussed -- and every work item is kept current with the newest
  decisions.

## Analysis of the plan (2026-12-06)

An A-to-Z review of the plan, each point taken by the owner:

1. The schedule: the date is flexible, 1.0 only when complete; vertical
   slices; the realistic date on the status page.
2. Automatic tiers for small sites (above, under clusters).
3. Faster cluster tests: a booted cluster kept as a snapshot and many tests
   started from it in parallel, beside at least one cold boot from nothing;
   snapshots regenerated with every image; the test pyramid -- in VMs only
   what needs a running cluster; PTP-KVM for time after a restore; every
   test starts on readiness gates (Ceph healthy, all nodes ready), never on
   fixed sleeps.
4. Built-in upgrade paths of the cluster software (above).
5. The build service as the crown jewel: TPM key, transparency log, set up
   at installation (above).
6. The local registry (above; the image store of [decision
   0371](../decisions/0371-the-image-store.md) since 2026-12-27).
7. Remote attestation (above).
8. Restore drills (above).
9. Firmware updates (above; left out before 1.0 since 2026-12-28, decision
   0416).
10. Wake-on-LAN: not taken.
11. `atomos docs`: a complete project document generated with Typst
    (embedded through its Rust crates, no external program) as a PDF with
    cover page and contents -- architecture, network plans drawn
    automatically, services and access, security posture, the supply chain,
    the scan, acknowledged findings, availability, backups and the last
    restore drill, and an ISO 27001 / IEC 62443 mapping for the auditor.
    English only, like all of atomos.
12. Automatic rotation (above).
