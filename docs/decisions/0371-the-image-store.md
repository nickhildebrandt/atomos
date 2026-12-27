# 0371 -- The image store at every site, the Management Plane's images in the system slot, and every image held to the signed release at the API and at container creation

**Date:** 2026-12-25 · **Status:** accepted 2026-12-26 -- the frame
the owner's (D-20261225-0859, D-20261225-0911); IS-2 (a), no push, the
owner's own word (21:06, Q-709, D-20261226-2106); IS-1 (a), the system
slot, the coordinator's reading of D-20261225-0911 ("delivered with
atomos as files and updated with it"); drafted by the study imagestore,
recorded by the block imagestorerecord ·
**Amends:** [0277](0277-the-project-s-own-tests-and-one-result-record.md)
(§5 and §7: a person's suites and software come as finished container
images, Q-709), [0056](0056-the-build-sandbox-a-central-facility.md) (the
person's build compiles no software and no container image of theirs,
Q-709); and, being no records, Q-142, Q-377, Q-396 and Q-401,
roadmap M5.34, M5.35, M5.62, M5.90, M5.105, M5.109, M5.165 (absorbed
into M5.200), M5.192 (absorbed into M5.205), M3.153, M8.7, M9.23, M9.28,
M15.27, M15.67, M19.20 and M23.7, REQ-SIGN-43 and REQ-SIGN-44, each with
a dated note ·
**Paragraphs:** §3 (no external commands; one way), §12 (confinement),
§13 · **Builds on:** Q-614, Q-472, Q-567, Q-709, decision 0047's
supply-chain policy, [0162](0162-one-software-advisory-step.md),
[0311](0311-no-plugins-and-no-webassembly.md),
[0307](0307-atomos-ledger-the-one-log-engine.md) (the one write-once
store), D-20261224-1413-10, D-20261225-0432, D-20261225-0931-2 ·
**Rows:** M5.200 -- M5.207, M15.132, M4.199, M3.302

## Context

The owner decided at 08:59 on 2026-12-25 that "a store for container
images of the project's own, at every site, is wanted in any case". At
09:11 he narrowed it:

- the store is for images from elsewhere that a person's own applications
  use;
- what the Management Plane needs, atomos's own images and the makers'
  alike, is delivered as files with the atomos image, updated and rolled
  back with it, so it never needs the store to start;
- atomos's own services share one small base from atomos's own build
  (glibc, OpenSSL and the libraries they use), laid down once;
- the store is configured right and safe by default, and a person says
  only which images they want.

On 2026-12-26 at 21:06 he settled the rest (Q-709, D-20261226-2106):
software of a person's own reaches atomos only as a finished container
image, named from a registry or built on their own computer and handed to
atomos for the build; atomos never builds it from source. The image store
serves the site's own machines and is a cache: it is never exposed to
people and takes no push. Whoever needs something in the system itself
changes it by the commands and modules atomos gives them.

Four earlier plans touched the subject. They disagreed with each other
and with the new frame:

- **round 16** (2026-12-05): "a local registry: the build service fetches
  every container image once, verifies it, and serves it to all machines;
  machines never pull from the internet"; "every delivered image is
  rescanned daily"; and the one supply-chain policy: pinned,
  signature-checked against trust roots fixed in atomos's code, in the
  bill, scanned, quarantined for a few days with a fast lane for security
  fixes;
- **M9.28** (management-server-architecture §4.6): one content-addressed
  artifact store with two read views, the update layout and the OCI
  distribution API "for the cluster's containerd" (it absorbed M9.7, the
  local registry);
- **M5.62 and M5.165 with Q-614** (the owner, 2026-12-20): the site
  relay, always a k3s workload with its chunks in atomos's S3, "serves the
  OCI images of a site's workloads by digest";
- **the queued brief 47-imagedigests**: every container image, a person's
  and the plane's alike, laid as a build output on a pool dataset and
  imported into k3s, containerd given no registry to ask, and a registry
  of atomos's own left out of its scope.

The owner's frame keeps the first three. It divides the fourth: the
Management Plane's images take a delivery with the system, and a person's
images go through the store.

**What was measured.** Manifest sizes were read from the makers'
registries on 2026-12-25, for linux/amd64, compressed, with each shared
layer counted once (the study's `sizes-2026-12-25.tsv`):

| Set | Images | Compressed |
| --- | --- | --- |
| k3s and the Management Plane without virtual machines | pause; CoreDNS (22 MB, disabled by the k3s module); CloudNativePG 1.28.0 operator; PostgreSQL 18 minimal (trixie); barman-cloud plugin 0.9.0; VictoriaMetrics, vmalert, vmauth 1.131.0; VictoriaLogs 1.40.0; VictoriaTraces 0.13.0; Grafana 12.3.0 | 463 MB |
| Virtual machines | KubeVirt 1.7.0 (operator, api, controller, handler, launcher); CDI 1.63.1 (six images) | 1,247 MB |
| A base like atomos's | Google's distroless `cc-debian12` (glibc, libgcc, OpenSSL, CA certificates) | 9.2 MB |

The smallest systems [measurement
0092](../measurements/0092-erofs-or-squashfs.md) packed (a gateway and a
file server) are 231-272 MB as EROFS. The slot is 8 GiB ([decision
0061](0061-the-system-on-partitions-of-its-own.md)).

**The worst case.** The same measurement packs the largest plausible
system -- a full GNOME desktop, LibreOffice, every firmware package,
NVIDIA's driver with CUDA and the developer tools -- with atomos's squashfs
writer to 5.0 GiB, 6.5 GiB at the most pessimistic ratio and 6.8 GiB with
every recommend. The plane's images are compressed layers already and
add about their own size: 463 MB is 0.43 GiB, and KubeVirt and CDI's
1,247 MB are 1.16 GiB more.

| System | Alone | With the plane | With the plane and virtual machines |
| --- | --- | --- | --- |
| Largest plausible, the laptop's ratio | 5.0 GiB | 5.4 GiB | 6.6 GiB |
| Largest plausible, the most pessimistic ratio | 6.5 GiB | 6.9 GiB | **8.1 GiB** |
| Largest plausible, every recommend | 6.8 GiB | 7.2 GiB | **8.4 GiB** |

Every system with the plane alone fits. The largest plausible system with
virtual machines does not fit at the two pessimistic calibrations, by 0.1
and 0.4 GiB: such a build is refused, naming both sizes and what takes
the room (M5.205's boundary claim), as an image larger than its slot is
refused (Q-403). There is no second path onto the pool for that case
(one way); the slot's size is the owner's (decision 0061).

## Decision

### 1. Two deliveries, by whom the image belongs to

**The Management Plane's images** are atomos's own services and the
makers' images it runs (k3s's pause image, CloudNativePG with its
PostgreSQL, the telemetry stores, Grafana, and KubeVirt and CDI where a
machine runs virtual machines).

- They are pinned in atomos's code, fetched and checked by the build.
- They are laid **inside the system slot** (`/usr/lib/atomos/containers`)
  as plain-tar OCI image-layout archives, the form k3s imports. There is
  one archive per unit that changes together: atomos's own services with
  their shared base once, and each maker's component. Each archive is
  named by the digest of its content.
- They are therefore covered by the slot's verity, change only with an
  update, and fall back with the slot: a fallback re-imports the images
  its own slot names. This ends archreview-r22's R22-11 by construction.
- k3s imports them at its start, before any pod is scheduled. Only
  changed archives are read, and the imported images are pinned against
  the kubelet's collection.
- The pool dataset for large artefacts (M8.7, within M19.20) stays for
  virtual machines' disk images alone.

**A person's images** (every image a project's workloads name) go through
the image store of their site (point 2). A person's own software comes
only as such a finished image, named from a registry or taken from the
container tool of the computer that builds (Q-709; the brief 02-localimage
carries the second): atomos never builds it from source. A person's own
test suite is such an image too
([0277](0277-the-project-s-own-tests-and-one-result-record.md) as
amended). What a person changes in the system itself, by the commands and
modules atomos gives them ([0311](0311-no-plugins-and-no-webassembly.md);
D-20261225-0931-2), is part of their atomos, and its images travel as
atomos's own do.

**Only machines that run k3s carry the slot's archives, and each carries
only the components it may run.** KubeVirt and CDI are there only where
the project declares virtual machines. The build derives this from the
project (Q-344); nothing is configured.

### 2. The image store is the site relay's OCI distribution endpoint

It builds on Q-614, M5.62 and M9.28's OCI view.

- It is one program of atomos's own at each site with k3s, a one-machine
  site included ("at every site ... in any case"). It runs as a k3s
  workload whose image comes from the slot (point 1).
- Its blobs are in a site-local bucket of atomos's S3. The bucket is a
  copy of global releases, written only by the pre-staging; it is never
  written at two sites or merged (D-20261225-0432).
- It keeps them through **the one content-addressed, write-once store**,
  atomos-ledger's `Store` (`crates/atomos-ledger/src/store.rs`; decision
  [0307](0307-atomos-ledger-the-one-log-engine.md)): a blob's digest is a
  write-once key, created once and never changed, and the one changing key
  is swapped by compare and swap. M9.28's artifact store builds on the
  same store. It never keeps a store of its own. Since a layer can be
  half a gigabyte (KubeVirt's launcher, 505 MB compressed), and the
  `Store` takes and gives its bytes whole today (`create` from a slice,
  `read` into a vector), the `Store` gains, for every user of it, by
  M5.200:
  - a write-once create that takes its bytes as a stream and holds them
    to their digest while they stream;
  - a read that streams and takes a byte range, as an OCI blob request's
    `Range` asks and containerd's resumed pull sends, so that no blob is
    held whole in memory however many nodes pull it;
  - its S3 form on atomos's S3 (M23.5's conditional writes: a key created
    only where nothing is, the head swapped only on the entity tag read),
    which no other row plans.
- Its protocol is the read side of the OCI distribution specification
  1.1, served over atomos's mutual TLS, on atomos's one HTTP library
  (D-20261225-0902).
- **It is never exposed to people** (Q-709). Readers are the site's k3s
  nodes alone, by the role and site their machine identity names, not by
  the CA alone. The writer is the pre-staging's own identity alone.
  **Nobody pushes into an image store** (Q-709, IS-2 (a)).
- There is no second registry program, no Spegel, and no pull-through to
  the internet. containerd on every node of the site is mirrored to the
  store for every registry name, its fallback to the upstream endpoint is
  off, and the firewall derives no egress for image pulls.

### 3. One way in, under the one supply-chain policy

An image enters a project only by a workload naming it (`image:
<registry>/<repository>:<tag>` or `@sha256:`, or an image of the
computer that builds, 02-localimage). The build service (Q-472) then:

- resolves the tag to a manifest digest and pins it in the lock list;
- fetches every blob by digest, each held to its digest;
- verifies a maker's Sigstore signature under the roots atomos carries in
  its code, records the signer's identity at the first pin as policy
  (never as a root), and refuses a later change of identity as a finding;
- treats a signature by a maker's own key under no root atomos carries as
  no anchor: the digest is the anchor;
- adopts a new upstream digest only after the quarantine, with the fast
  lane for a digest that removes a finding (decision 0047);
- reads the image's inventory for the advisory step;
- lists the digest in the release.

An image taken from the computer that builds has no maker's signature;
the release's signature (point 5) stands for it.

### 4. Pre-staged before the roll-out

- A release's foreign digests are copied into every site's image store
  from the build service's artifact store (M9.28) before the wave starts
  there.
- The wave waits until the site's image store confirms every digest.
- A site cut off keeps its image store and restarts its workloads from
  it. It receives no new release until the link is back (siteconcept2's
  table).
- A node replaced without the internet takes the slot's images from its
  own slot and a person's images from the site's image store.
- A site rebuilt without the internet is pre-staged from the installation
  medium its installer was written with, or from the backup of the
  artifact store (point 7).

### 5. Every image held to the signed release, twice

The release is signed as Q-472 signs releases today. If the owner accepts
siteconcept2 C4 (a), it is also held under the majority's checkpoint.

- **At the API:** every pod atomos renders names its images by digest. A
  built-in ValidatingAdmissionPolicy (CEL, no webhook process) refuses a
  pod whose image is not a digest in the admitted set. The Management
  Plane alone writes that set, from the verified release.
- **At container creation:** a validating NRI plugin of atomos's own on
  every k3s node refuses a container whose image is not a digest the node
  itself verified:
  - the admitted digests are the slot's archives, and the foreign digests
    of the node's current, previous and announced target release;
  - containerd's default validator names the plugin as required, so a
    missing plugin fails closed, and no pod may opt out;
  - the check needs neither the API server nor the network, and holds
    against a pod created past admission (a static pod, the kubelet's
    API);
  - it keeps unlisted bytes from starting; what an admitted image may do
    is Pod Security's part.

### 6. Checked for known vulnerabilities, again daily, never changed silently

- The inventory read at the build (point 3) joins the image's components
  in the one advisory step (Q-567, decision 0162). It uses the feeds
  atomos already has: the Debian Security Tracker; OSV with its Alpine,
  Go, PyPI, npm, Maven and crates.io ecosystems; endoflife.date.
- Files no inventory names are counted and said, never called clean.
- The Management Plane's daily check of every delivered bill (M9.15)
  covers them.
- A finding raises the alarm with its risk in context. Under M9.15 it
  triggers a rebuild by the project's policy, in which the build service
  re-resolves the image's tag (Q-472's raises; D-20261224-1413-10's
  "updated with it by the build service").
- A digest that removes the finding goes the quarantine's fast lane and
  is offered as a release that a person confirms (D-20261222-2235).
- There is never a daily search for newer versions
  (D-20261224-1413-10), and never a change of what a tag names under a
  running workload.

### 7. Kept and collected; the store a cache, the copies backed up where they are held

- The image store keeps every digest of every release that some machine
  of the site runs or holds in its other slot, and of a release announced
  and not yet rolled out. It collects the rest by reachability after 24
  hours.
- `atomos validate` prints each site's image store size and the quota
  derived from it.
- **The image store is a cache** (Q-709): its kind of state is `cache`
  (M10.28), never backed up of its own, and filled again by the
  pre-staging. What is kept against an upstream that vanishes is the
  build service's artifact store's copy of every foreign digest a release
  names: it goes into the project's backup as every native part does
  (D-20261225-0851-4), and where no backup target is written, the warning
  atomos gives names it (D-20261225-0856-2). The reason: a maker's image
  can vanish upstream (Bitnami deleted its versioned public tags on
  2025-09-29) and then cannot be fetched again. M9.28's "artifacts are
  not backed up, they are rebuilt" does not hold for these copies.
- An upstream that no longer answers for a pinned image is a finding. The
  image stays available from the artifact store, its backup and every
  site's image store.

### 8. The shared base

- atomos's own service images are two layers: one base from atomos's own
  build, and the service's own layer.
- The base holds glibc, OpenSSL and the libraries atomos's services link,
  plus the CA certificates. It is taken from the same recipes' outputs as
  the OS image's layer zero (M24.3), identical for every service of one
  release, and stored once (M15.132).
- This replaces Q-401's image of the program and its CA certificates on
  no base at all (D-20261225-0911). Still no
  Containerfile builder and no builder of images from images: the base is
  laid from the recipes' outputs as data.

## Alternatives refused

| Option | Why refused |
| --- | --- |
| Spegel, k3s's embedded registry mirror (v0.8.3; in k3s 1.37.4) | It serves only what some node's containerd still holds and keeps nothing itself, so it is no store. k3s's documentation says it "assumes an equal level of privilege and trust between all cluster members", and that whoever writes one node's store can poison the image for the others. It runs a peer-to-peer listener on port 5001 on every node, and is a second distribution path beside the relay (IR-14). |
| zot (v2.1.24, CNCF Sandbox) | The best of the foreign registries (25-54 MiB of memory, online collection, sync, mTLS). But every feature atomos needs from it would duplicate what atomos has, or have to stay switched off: its sync (the pre-staging does that), its Trivy scanning with a database of its own (the advisory step does that), and its signature checks, which are report-only and block no pull. It had 36 advisories in 2023-2026, one of them critical (a trusted tag moved). It would put a Go service in the trust path, with a storage of its own beside atomos S3. |
| Harbor (v2.16.0, CNCF Graduated) | Eight components with its own PostgreSQL and Valkey, and 4-8 GB of memory. 25 advisories, fifteen of them on one day (2026-10-06). The same duplication. |
| CNCF distribution (v3.1.5) | No referrers API, one upstream for its proxy, collection only with the registry stopped, no access control per repository. 20 advisories, eleven in December 2026. |
| The build cache's blob store, served directly | It lives on the build service. Sites need a copy of their own (a cut site; no egress). It is the pre-staging's source. |
| A blob store of the image store's own | A second content-addressed store beside atomos-ledger's `Store`, which M9.28's artifact store uses too (coretech-r4). |
| A pool dataset beside the slot for the Management Plane's images (47-imagedigests; IS-1 (b)) | It needs its own verity, its own two-slot retention (R22-11) and a quota, for data the fixed 8 GiB slot has room for in every case but the largest plausible system with virtual machines at the pessimistic calibrations, which is refused (Context, "The worst case"). |
| A person's images in the slot as well | Every node of a site would carry every image, and a workload's update would wait for a system update of every node. |
| A push into the image store (IS-2 (b)) | A second way in beside the workload that names an image; refused by the owner (Q-709). |
| Per-image signatures by a project key | A second signature beside the release's, which already lists every digest. |
| containerd's image verifiers | They run at pull only, with a 10 s timeout and undocumented in k3s, and must fetch signatures themselves. NRI acts at creation. |
| policy-controller, Kyverno, Ratify, Connaisseur | A second policy engine with a webhook, for a rule the built-in policy and the node's own check express. |

## Consequences

- **Queued briefs:** the coordinator rewrites 47-imagedigests,
  47-containerbuild and the other briefs named in the study's rewrites
  list as one text each. The pool dataset (M8.7) stays for virtual
  machines' disk images only.
- **Rows amended**, each with a dated note:
  - Q-401, Q-377, Q-396, M15.27, M15.67, M5.90, M5.109, M9.23, M23.7 and
    REQ-SIGN-43: atomos's own service images on atomos's own base layer
    (M15.132);
  - Q-396, M5.35 and M5.105 lose the daily search for newer releases
    (D-20261224-1413-10);
  - Q-142 and M19.20: the Management Plane's images in the system slot;
  - M5.62, M5.165 (absorbed into M5.200) and REQ-SIGN-44: the relay's
    OCI endpoint is this store;
  - M9.28: its OCI view is the source of the pre-staging, and its copies
    of foreign images are backed up;
  - Q-396, M5.34, [0056](0056-the-build-sandbox-a-central-facility.md)
    (the person's build) and
    [0277](0277-the-project-s-own-tests-and-one-result-record.md) (§5, §7,
    M3.153): a person's software and test suites come as finished images,
    and a machine of the test world carries no interpreter for a person's
    suite (Q-709); M3.155's coverage of a person's programs stays.
- **New rows:** M5.200 -- M5.207, M15.132 and M4.199 (claimed by the
  study imagestore); M3.302, a person's suite run as a workload of the
  test world (claimed by imagestorerecord).
- **What stands built today:** the k3s module's empty `registries.yaml`
  and its default endpoint switched off ([decision
  0148](0148-k3s-the-cluster-of-a-site.md)) are the state until M5.200
  mirrors containerd to the store.
- **Reversal:** nothing is built of the store yet; reversing it before
  M5.200 lands costs the rows.
