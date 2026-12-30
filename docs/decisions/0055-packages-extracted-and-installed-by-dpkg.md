# 0055 -- Packages fetched by atomos, installed by dpkg under subordinate ids

**Date:** 2026-12-12 · **Status:** superseded; accepted 2026-12-12, by voice
(Q-374, Q-375; the daily check for security updates, Q-390); the nightly raise of
the lock list within the pinned release (Q-372), the base image from the
extractor and each build's own copy from the global cache the builder's,
as implementation details; the subordinate ids built and the emulation
removed (M15.20, M15.23); the extractor built, with no base image anywhere
(M15.21, M15.28, 2026-12-13; Q-400, agreed by voice 2026-12-13); amended
2026-12-23: the subordinate ids are the package path's alone, and a
recipe builds under the builder's own id
([below](#amendment-2026-12-23-a-recipe-builds-under-one-id-m246),
roadmap M24.6); amended 2026-12-26: the package audit against the `.deb`s
given up and the integrity check removed (M24.69) ·
**Supersedes:** [0050](0050-owners-as-data.md) · **Supersedes in part:**
[0034](0034-apt-reaches-no-network.md) (apt's path) and
[0044](0044-one-debian-trixie.md) (`debian:trixie-slim` as the base) ·
**Amended by:** Q-660 (W-1, the owner, voice 2026-12-17; W-3, the night of
2026-12-18): the throwaway build VM rejected below is reversed for people's
project builds, each built once in a VM of its own (roadmap M15.42-M15.47),
as that row bounds it -- **superseded 2026-12-30** for the VM by the owner's
D-20261230-0015 and D-20261230-0055-4 (decision 0056 as amended
2026-12-30): no build runs in a virtual machine, and the rejection stands
again · **Paragraphs:** §3, §12a, §13, §14 ("The build sandbox"), §15's fourth and
fifth exceptions · **Superseded by:** [0300](0300-the-exit-from-debian.md)
(2026-12-23: no package from Debian; the base built from official releases
and laid as data, effective at stage B5) · **Amended by:**
[0325](0325-no-file-of-an-image-raises-a-privilege.md); the owner's
decisions of 2026-12-24 (D-20261224-0205, -0207, -0210; transitionrecords:
the archive's chain stays for the bootstrapper, with the subordinate ids
dpkg installs under; the package audit goes)

> **Superseded 2026-12-23** by [decision 0300](0300-the-exit-from-debian.md)
> (the owner, voice, 02:06, 02:29, 02:37, 04:09), effective at stage B5
> (roadmap M24.29): atomos takes no package from Debian. Its base is built
> from each component's official release in atomos's release
> ([0056](0056-the-build-sandbox-a-central-facility.md) as amended) and
> laid as data (M24.3); dpkg, the maintainer scripts, the extractor, the
> resolver over `Depends` and the subordinate ids the scripts needed leave
> with the package path, each in the block that makes it unneeded (04:09).
> Foreign programs live in the dev environments of Debian stable, where
> Debian's own apt installs (02:29). "An operator must be able to install
> any Debian package" is superseded by 02:29's "no software catalogue". The
> lock list survives as the pin of atomos's base line and of the project's
> own inputs (Q-372 as amended). The sandbox's one-id shape of
> [0050](0050-owners-as-data.md) -- owners as data, no setuid
> `newuidmap` -- returns for the facility's builds (M24.6). Until B5 the
> package path below builds the images that still come from Debian.

**Amended 2026-12-23** ([decision
0325](0325-no-file-of-an-image-raises-a-privilege.md), block setidclear):
the kernel keeps every owner and mode dpkg and the maintainer scripts set,
and the image takes them, but for a file's set-user-ID and set-group-ID
bits and its capabilities, which the sandbox does not read back; the
integrity check holds a package's file to its `.deb`'s mode, or a
statoverride's, less those bits. The set-ID programs no caller has are not
unpacked (`path-exclude`).

> **Amended 2026-12-24** (transitionrecords; the owner, voice, 02:05 and
> 02:07, D-20261224-0205, D-20261224-0207). Not all of this record leaves
> with the images' package path. One bootstrapper in Rust lays the Debian
> stable environments -- the build environment, which gives tools only,
> and the start of the development environments -- on this record's chain:
> the signed `InRelease` checked by atomos's own OpenPGP, the indexes by
> hash, the resolver, the pool by SHA-256, the lock list and
> snapshot.debian.org, the extractor, and dpkg installing inside the
> environment's root in the build sandbox. The owner, 02:05: "dass wir das
> einfach in Rust nachbauen, gar nicht mehr auf dieses OCI-Image gehen"
> ("that we simply rebuild that in Rust, no longer go to that OCI image at
> all"). That chain stays for good, and with it the build sandbox's
> subordinate ids, under which dpkg installs in an environment's root
> (§15's fourth exception; `atomos_engine::environment` lays its roots in
> that sandbox, as `atomos_engine::programs` did until it went on
> 2026-12-26, the base line's Cargo recipe (roadmap M2.2) compiling the
> image programs since); what serves an image
> alone leaves at stage B5 as written
> ([0300](0300-the-exit-from-debian.md) point 13 as amended). Q-400's rule
> below, that no root starts from an OCI image, now holds for the
> development environments too.
>
> The package audit against the verified `.debs` (Q-310), which the
> Decision below keeps, is not built: it holds an image's dpkg database to
> the packages its step installs, and the images leave that path, so it
> goes on 2026-12-24 with its block, held unbuilt (roadmap M15.15; the
> owner's D-20261223-0206 and D-20261224-0138-3, and D-20261224-0210: no
> new work on what is on its way out). Its successor is the base laid as
> data from the recipes' declared outputs, with their owners and modes
> (M24.3).

**Amended 2026-12-26** (roadmap M24.69; the owner, 2026-12-24:
D-20261224-0207, D-20261224-0210): the package audit against the verified
`.deb`s (Q-310) was never built and is given up; the integrity check above,
run by no build since 2026-12-07, is removed with its module,
`atomos_engine::integrity`, ahead of the package path, which leaves at
stage B5 (M24.29); a component's owners and modes become data of its
recipe's declared outputs (M24.3). The kernel still keeps every owner and
mode dpkg and the scripts set, and the finished image's audit holds each
owner to the accounts the image defines.

## Context

Debian's packages give files to `man`, `postgres`, `_apt` and a hundred
other accounts, and their maintainer scripts run as root: they `chown`,
switch users and call `dpkg-statoverride`. A build sandbox that maps one id
has nobody to give those files to. Decision
[0050](0050-owners-as-data.md) answered that by keeping every other owner as
data and answering the scripts' system calls for root itself, through
seccomp user notification: about 4,900 lines that follow the kernel's own
semantics for `chown`, the `stat` family, the `setuid` family, capabilities
and `execve`, with libseccomp, a list of kernel versions reviewed, and
residuals named. It made builds possible where `no_new_privs` is set.

That layer is the fragile part of the package path, not Debian: a newer
kernel's system call, a new flag, a thread that is not its process's first,
each had to be found and answered (0050 lists them). It costs 8 to 20
microseconds per `stat` on one answering thread, and it exists only so that
foreign scripts can believe they are root. The owner wants it gone, and a
mechanism in Rust that holds: a build must never break because Debian
changed, and an operator must be able to install any Debian package.

Two ways to be rid of it were weighed and rejected. Translating the
maintainer scripts into declarations, with dpkg only as an oracle, would
make atomos responsible for what every script means, and Debian's future
scripts cannot be known. A build VM with real root (debos's way) needs
`/dev/kvm` and a second boot path on every build.

> **Amended 2026-12-24** (recordsconform): the build VM's rejection is
> reversed for people's project builds by Q-660 -- W-1 (the owner, voice
> 2026-12-17: every build job in a throwaway VM of its own, so that
> everything untrusted runs behind KVM) and W-3 (the night of 2026-12-18:
> built once, always in that VM, on a TPM-attested worker and on the
> administrator's computer alike, switched off only by an acknowledgement
> written in the project). Q-660's row says where atomos's own build runs.
> Roadmap M15.42-M15.47 build it. **Superseded 2026-12-30** by the owner's
> D-20261230-0015 and D-20261230-0055-4 ([0056](0056-the-build-sandbox-a-central-facility.md) as amended
> 2026-12-30): no build runs in a virtual machine, and the rejection
> stands again; M15.42, M15.43, M15.44 and M15.47 are dropped.

## Decision

**atomos fetches and lays out the packages; dpkg installs them, for real,
in a user namespace of subordinate ids.**

- **The extractor is atomos's own.** It fetches every package the lock list
  names, verifies it against the signed index (SHA-256), keeps it in the
  content-addressed cache (Q-307) and works in parallel. It lays down what
  dpkg needs to start from and gives the order; it installs only what the
  image needs, and the image carries no apt.
- **dpkg installs**, `preinst`, unpacking, `postinst` and triggers in
  Debian's order, its database, diversions, statoverrides and conffiles
  kept by dpkg itself, because a script that runs before the files are
  unpacked needs dpkg's state as it is. Maintainer scripts run as written,
  not translated.
- **The namespace maps a range of subordinate ids** from `/etc/subuid` and
  `/etc/subgid` through `newuidmap` and `newgidmap`, as mmdebstrap, sbuild
  and Podman do. §15's exception 4 returns: the code before 0050
  (`834321b9^`) comes back, improved by what the emulation taught, and a
  build checks at its start for what it needs and names what is missing.
- **The owners emulation goes**, with every other root hack:
  `sandbox/owners/`, libseccomp, `nix`, the reviewed-kernel line, the
  residuals R1 and R3, `APT::Sandbox::User=root`. The answers of Q-304,
  Q-306 and Q-311 go with it; the kernel answers with real ids. The
  package audit against the verified .debs (Q-310) stays. *(Amended
  2026-12-26: given up, M24.69; see the amendment above.)*
- **A lock list replaces resolution at build time** (Q-372): package,
  version, SHA-256 and the archive's state. A build takes exactly what the
  list names -- **the packages are pinned**, and §13's "no snapshot
  pinning" goes. Dependencies are resolved only when the list is raised.
  Whether trixie-security has something new is checked **daily** (Q-390),
  and the list is raised only then, never across the pinned Debian
  release; the raise is a commit of the project's history, signed by the
  scoped machine key where automatic updates are on (Q-381,
  [0057](0057-the-administrators-trust-model.md)), and rolled out through
  the update waves (Q-385). A build from a list behind the security
  archive says so loudly. `SOURCE_DATE_EPOCH` stays the date of trixie's
  `InRelease`, now at the list's archive state.
- **The base image is the extractor's too.** No `debian:trixie-slim`, no
  registry on the build path and no apt: the root filesystem is laid from
  the lock list's essential and required packages and installed by dpkg
  like every other package, so the base is pinned, verified and
  reproducible as the rest. The one Debian of
  [0044](0044-one-debian-trixie.md) stays; only where it comes from
  changes.
- **The global cache hands each build its own copy.** A package or any
  other result a build takes from the cache shared by every project on the
  machine is cloned where the filesystem can (ZFS block cloning, a
  reflink) and copied where it cannot, **never hard-linked**: through a
  hard link a maintainer script of one build could change the file a
  concurrent build of another project installs. A test plays exactly that
  attack.
- **Debian stays the source** (Q-374).
- **Building inside a container is not required**; a build runs on the
  build machine, where subordinate ids are set up as Debian, Ubuntu (with
  atomos's AppArmor profile) and Fedora set them up.

## Alternatives

| | Why not |
| --- | --- |
| `debian:trixie-slim` as the base, as before | apt inside the image, a registry on the build path, and a base that is not pinned: what the tag means changes under every build |
| Keep the emulation (0050) | The fragile layer the owner wants gone; it follows the kernel's semantics by hand and pays for every `stat` |
| Translate maintainer scripts into declarations, dpkg as an oracle | atomos would answer for what every script means; Debian's next scripts are unknown, and a build must not break because Debian changed |
| A throwaway build VM with real root | `/dev/kvm` on every build machine, a VM booted per build, an external program on the build path (§3). **Amended 2026-12-24** (recordsconform): reversed for people's project builds by Q-660 (W-1, W-3), roadmap M15.42-M15.47. **Amended 2026-12-30** (the owner's D-20261230-0015 and D-20261230-0055-4; [0056](0056-the-build-sandbox-a-central-facility.md) as amended 2026-12-30): the rejection stands again, for every build |
| A build service on a side channel, to leave `no_new_privs` | Escapes a safety control by another door; not built, as 0050 already held |
| Ubuntu, or another distribution | The same scripts in the same format; no gain for this question (Q-374) |

## Consequences

- A package step needs `newuidmap`. Where a process carries
  `no_new_privs` -- an agent's session whose process tree inherits it, a
  container run with `no-new-privileges`, Kubernetes with
  `allowPrivilegeEscalation: false` -- or where `/etc/subuid` has no range,
  no package step runs: a build there succeeds only from cache hits, and
  says what is missing. This is the problem 0050 solved, accepted
  knowingly; builds run on build machines, in CI and on the Management
  Server.
- The commit tier's tests that ran under `no_new_privs` because nothing
  set-user-ID was needed need a machine with subordinate ids again.
- Images stay what Debian's install makes them: every owner, mode and
  capability from dpkg itself. The proof is the same image as the `ci`
  example's today, path for path.
- About 5,000 lines leave the engine; the extractor and the lock list come
  in. Builds lose the emulation's cost per call.
- The registry client (`atomos-oci`) leaves the build path of an OS image;
  it stays for container images. apt's indexes placed by the build and its
  `--print-uris` question ([0034](0034-apt-reaches-no-network.md)) go with
  apt; the programs' empty network namespace stays.
- Reversing it means writing the emulation again.

### What was built, 2026-12-13 (M15.21, M15.28)

- **No root starts from an OCI image** (Q-400): not an OS image's, not a
  build environment's -- the ZFS facility's -- and not a test's. Each is a
  root of Debian's essential and required packages at the lock list's
  state, installed by dpkg in the sandbox. Three reasons:
  1. **One supply chain.** Every byte of a root comes through the one
     chain atomos verifies -- the signed `InRelease`, the index by hash, the
     package by SHA-256, the lock list -- and none through a registry,
     whose tag nothing signs and whose digest TLS alone vouches for. The
     archive keyring itself is carried by atomos rather than read out of the
     image it is meant to check.
  2. **The reference itself.** A root laid from `Essential` and
     `Priority: required` is the set debootstrap lays, and Docker's
     `debian` images are made by debootstrap: the same set, without what
     Docker's build adds and does not say -- six configuration files and a
     `policy-rc.d` that shipped in every image
     ([measurement 0091](../measurements/0091-a-root-from-debians-packages.md)).
  3. **Kept by what it is.** The root is a step like any other, kept in
     the step store under its exact package list at the archive's state:
     the same list is the same result, a security update lays it again, and
     there is no upgrade step to bring a stale base up to the archive
     (Q-284, superseded).
- **dpkg installs every package** (measurement 0091's A). An unpacker of
  our own beside dpkg (B) was neither identical nor clearly faster; a
  replacement for dpkg (C) would reimplement the tools every maintainer
  script calls. Perl is in the root at build time; whether it stays in the
  image is another block's (M15.29).
- **The extractor** is atomos's side, whole: it fetches, verifies, caches
  and orders. Its resolver (`atomos_engine::resolve`) is deterministic,
  property-tested and fuzzed; a differential test holds a root laid a batch
  at a time to the one dpkg makes a package at a time.
- **No service starts while dpkg runs** (M15.30): atomos writes its own
  `policy-rc.d`, `exit 101`, for every run and takes it away after; the
  image ships none, which the expectation `system:services/no_start_policy`
  asks.
- **Old inputs are refused by name**: a record that names a base image, and
  a lock list with a `base` line, each saying how to have it again.
- **atomos-oci stays**, for container images (Q-377) and foreign images by
  digest; it is on no OS image's build path.
- **Offline**, the tests build from the signed test archive, whose root is
  busybox standing in for Debian's dpkg and shell (`crates/atomos-engine/
  tests/fixtures/archive`, `crates/atomos-modules/tests/policy.rs`); Debian's
  own dpkg is exercised by the network tests.

## Amendment 2026-12-23: a recipe builds under one id (M24.6)

The owner's exit from Debian (2026-12-23, 02:06; roadmap M24) leaves the
subordinate ids one reason: dpkg and the maintainer scripts it runs, which
give files to real ids themselves. A recipe of the build facility -- a
project's own build system over its official release -- gives nothing away.
So, from 2026-12-23, the facility builds a recipe in a sandbox of another
shape, reviving [decision 0050](0050-owners-as-data.md)'s single id without
its emulation:

- **One id.** The user namespace maps the person building, as root, and no
  other id; the build writes the map itself for a namespace it owns
  (`user_namespaces(7)`), so no set-user-ID helper is asked, and a recipe
  builds under `no_new_privs`, in a rootless container and in a unit with
  `NoNewPrivileges=yes`, on a machine without `/etc/subuid`. A program's
  `chown` to any other id is refused by the kernel (`EINVAL`).
- **Owners and modes as data.** What the programs make is root's; the
  recipe declares the owner and mode of any path that is to be otherwise
  (`atomos_modulekit::facility::Declared`). A set-ID bit nobody declared,
  or a file capability, refuses the build; so does a declaration of a path
  the programs did not make.
- **A read-only root and one output directory.** The recipe's root -- its
  toolchain -- is bound read-only, without set-ID files or devices; its
  sources are in `/build`; `/out`, empty, is the one directory that comes
  back, read inside the namespace and every path the builder's on disk, so
  the build takes everything away without a namespace of its own.
- **The rest kept**: the PID, mount, UTS, IPC and empty network namespaces,
  the sandbox's own `/proc`, `/dev` and `/sys`, the withheld capabilities,
  `no_new_privs` for the programs, the AppArmor change, and the one place
  a run starts (`Sandbox::enter`), where the watchdog of decision 0051 finds
  what to end.

dpkg keeps the subordinate ids, the overlay and the kept tree until the
exit's stage B5 (M24.29) removes the package path, and them with it.
**Amended 2026-12-24** (transitionrecords; the owner, D-20261224-0205,
-0207): stage B5 removes the images' package path, not dpkg's place in the
Debian environments atomos's bootstrapper lays: dpkg installing inside
their roots keeps the subordinate ids, and what of the sandbox that laying
uses, for good (CONTRIBUTING §15.4 as amended; the amendment at this
record's head).
