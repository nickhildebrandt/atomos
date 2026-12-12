# 0054 -- ZFS, the one filesystem

**Date:** 2026-12-12 · **Status:** accepted 2026-12-12, by voice (Q-367
to Q-371, Q-374); not built (M19) · **Supersedes:**
[0029](0029-a-btrfs-writer-of-our-own.md), and the rejection of ZFS of
2026-12-06 · **Paragraphs:** §3, §12a, §13, §15

## Context

Every pool atomos made was Btrfs: a mirror (`raid1`) across two disks, its
checksums healing a bad block from the other half. Two workloads traded
those checksums away. A database and a virtual machine's disk are rewritten
in place, which copy-on-write fragments, and the remedy Btrfs offers,
`nodatacow`, switches the checksums off with it: a PostgreSQL replica or a
VM's disk on such a file has no protection against a flipped bit, and
nothing tells it so. The decision of 2026-12-06 kept copy-on-write wherever
PostgreSQL had no replica on another node; it remained a trade, not an
answer. Beside it the repository paid for Btrfs in operation: a writer of
our own for a VM's pools ([0029](0029-a-btrfs-writer-of-our-own.md)), a
balance timer, a limit on scrubbing, an estimate of the room left per
profile. In the failure case Btrfs resilvers nothing by itself.

ZFS checksums everything always, a database and a VM disk included, heals
from a mirror or raidz, resilvers on its own and reports through `zed`; it
gives atomic snapshots across datasets and raw, encrypted replication. Its
costs: a module outside the kernel that every kernel update depends on,
its licence (CDDL), and signing that module under Secure Boot with the
operator's own keys and no shim (Q-323).

The module question is answered by Debian's own kernel. Trixie's kernel
verifies a module that its built-in keys do not know against the platform
keyring, which holds the UEFI db (Debian's patch "KEYS: Make use of platform
keyring for module signature verify"); a module signed by a certificate in
db loads under `lockdown=integrity` and `module.sig_enforce=1`. And Debian's
`zfs-linux` source package has a target of its own, `binary-modules`, that
builds `zfs-modules-<kernel>` against one kernel's headers, "you will most
likely need to build your own zfs-modules" being its own advice for anyone
not using DKMS on the machine.

## Decision

**ZFS is the one filesystem of atomos.** Btrfs goes, and ext4 with it.
FAT stays for the ESP (UEFI demands it) and squashfs for the image, neither
a data filesystem. The system itself stays the squashfs in the signed UKI,
loaded into memory: ZFS holds the pools and never the root, so the
initramfs needs no ZFS and no key is unlocked early.

- **The module is built at build time, never on the machine.** The build
  sandbox ([0056](0056-the-build-sandbox-a-central-facility.md)) builds
  Debian's `zfs-linux`, through its `binary-modules` target, against the
  headers of exactly the kernel the image carries, whose ABI the verified
  package index names before the first step. atomos signs `zfs.ko` and
  `spl.ko` outside the sandbox, under the operator's own Secure Boot keys,
  and the image installs the result as a package; the image carries no
  compiler and no DKMS. Which certificate in db signs modules is settled by
  the spike (M19.1).
- **Debian's kernel stays** (Q-374). A kernel of atomos's own, built from
  Debian's sources, is a later topic for embedded targets alone.
- **A kernel the module does not build for blocks the release**; the
  images stay on the kernel before it. The nightly run builds against
  trixie-security and trixie-proposed-updates, so that a break shows before
  Debian publishes it. An operator's build in that case **holds the kernel
  of its last successful build record**, from snapshot.debian.org, and warns
  loudly, naming the kernel's security updates it lacks; without such a
  record it stops (Q-368). There is never an image without the module.
- **The source is Debian stable** (`zfs-linux` of trixie); trixie-backports
  only per target, where one needs it or for an advisory, each a declared
  deviation (Q-371). Debian's security team does not cover contrib, so
  OpenZFS's own advisories are watched as well.
- **Encryption is ZFS's own** (Q-369): `aes-256-gcm`, a key per pool
  derived from the vault (Q-131) and loaded as a credential once the TPM
  has opened it, never LUKS beneath -- which in a mirror would encrypt
  every write twice and forbid raw sends. Encrypted datasets are sent raw
  only. Pool structure and dataset names stay visible without the key; no
  dataset name carries personal data.
- **A pool is created on the device, never in the build** (Q-370).
  `zpool create` needs the module in the running kernel, which a build
  machine, let alone a container, does not have; a writer of our own for a
  mirrored, encrypted pool would be far larger than the Btrfs writer. The
  build and the installer write each member's partition with a GPT type of
  atomos's own that marks it as a member of a pool still to be created, and
  the machine creates the pool at its first start, with its own key: only
  where every member is present and marked and none carries a ZFS label,
  never with `-f`, never degraded, and safe against a crash in between. The
  images and the disks the build writes stay byte for byte the same. Every
  disk keeps its ESP in front (0003), ZFS taking a partition, not the whole
  disk.
- **An image that needs no local pool gets no ZFS** (Q-344): one whose
  data is all on Ceph, or a stateless one.
- **The risk analysis checks integrity and redundancy in every respect**:
  a pool without redundancy where the machine's role asks for it, memory
  without ECC, the ARC's share of memory, visible metadata of an encrypted
  pool, Microsoft's certificates beside the operator's in db.

## Alternatives

| | Why not |
| --- | --- |
| Keep Btrfs | A database or a VM disk under `nodatacow` has no checksums, which the owner does not accept |
| The Proxmox VE kernel, with ZFS built in | Built on Ubuntu's kernel, not Debian's; redistributing its packages in images breaches its subscription agreement; a kernel of another vendor's security cycle |
| Ubuntu as the source | Its signed ZFS module is its only advantage here; it brings snaps for browsers, systemd-boot and Unbound in universe, and Canonical's trademark rule |
| A build VM with real root | Needs `/dev/kvm` and a second boot path on every build; rejected with the package question ([0055](0055-packages-extracted-and-installed-by-dpkg.md)) |
| An own kernel built now, ZFS in its tree | Every kernel security update becomes a kernel build; the platform keyring already solves the signing; postponed to embedded targets |
| DKMS on the machine | A compiler in every image, and a key on the machine to sign with |
| OpenZFS upstream, packaged by atomos | Drops Python from the image, but leaves Debian's tracking of the package for one we would carry alone |
| LUKS under each disk | Every write encrypted twice in a mirror, no raw send |

## Consequences

- The trade between checksums and speed disappears: PostgreSQL, a VM's
  disk and etcd keep their checksums on every machine.
- The mirror gains a grown-up failure mode -- resilver, fault states,
  `zed` -- and raidz2 for larger servers; backups gain atomic snapshots
  and raw, encrypted sends.
- atomos depends on Debian keeping its platform-keyring patch. The
  signed acceptance test in QEMU (module loaded, signer the project's,
  pool imported) fails the release the day it goes; the fallback would be a
  kernel of our own.
- About 25 MB more per image that has a pool, Python included, which
  `zfsutils-linux` requires and §12a forbids faking.
- `atomos_image::btrfs`, its oracle and fuzz target, `docs/output/btrfs.md`,
  `btrfs-progs`, the balance timer and the room estimate go; the `storage`
  module is rewritten (import units with a time limit, `mountpoint=legacy`
  datasets, scrub, trim, `zed`). The schema's `pools` and `mirrored` stay;
  a subvolume becomes a dataset.
- `atomos-init` writes `/etc/hostid` per machine, since the root is in
  memory and a hostid that changed every boot would make a pool look
  foreign.
- Reversing it means a filesystem of the pools again, a writer for VM pools
  and the migration of every pool's data.
