# 0054 -- ZFS, the one filesystem

**Date:** 2026-12-12 · **Status:** amended; accepted 2026-12-12, by voice:
Q-367, Q-369 and Q-374 first, Q-368, Q-371 and Q-373 in the read-back round
of the same day, the version rule refined the same evening; Q-370 the
builder's, as an implementation detail; not built (M19) · **Supersedes:**
[0029](0029-a-btrfs-writer-of-our-own.md), and the rejection of ZFS of
2026-12-06 · **Amended by:** [0300](0300-the-exit-from-debian.md)
(2026-12-23: atomos's own kernel, the newest longterm series compatible with
ZFS; the module built in the release and shipped finished);
[0306](0306-image-native-packs.md) (2026-12-29: the module ships finished
in the kernel's pack, built and signed with the kernel in the release);
[0063](0063-one-machine-type.md) (2026-12-13):
the early key is sealed by the TPM alone, never under a passphrase or the
hypervisor's credential, and no machine boots over the network, so every
machine has an ESP of its own; [0061](0061-the-system-on-partitions-of-its-own.md)
(2026-12-13): the system leaves the UKI for A/B partitions of its own read
through dm-verity, and is no longer held in memory; Q-660 (W-1, the owner,
voice 2026-12-17; W-3, the night of 2026-12-18): the build VM rejected
below is reversed for people's project builds, as that row bounds it --
**superseded 2026-12-30** for the VM by the owner's D-20261230-0015 and
D-20261230-0055-4 (decision 0056 as amended 2026-12-30): no build runs
in a virtual machine, and the rejection stands again;
D-20261230-0009 (the owner, 2026-12-30: no machine has a start PIN) ·
**Paragraphs:** §3, §12a, §12c, §13, §15

**Superseded 2026-12-16 (owner, voice), in what it says of PostgreSQL:** the native PostgreSQL module is removed; PostgreSQL runs only through CloudNativePG in k3s (Q-362, roadmap M5.9).

> **Amended 2026-12-20** (reconciliation R-38, R-39, R-44; Q-585, the
> owner's decisions of the night of 2026-12-18 and of 2026-12-20). The text
> below stays for its reasons; these parts no longer hold:
> - **The pool is created by atomos Setup, not at the first start.** Q-370
>   amended, voice 2026-12-18, read back and confirmed: "The installer
>   creates the pools, on the device and with the device's own key ...
>   There is no separate 'first start' step afterwards"; every image
>   carries the installer but the VM images of atomos's own VMs, whose
>   pools their host creates; "No separate installer image that wraps an
>   image." CONTRIBUTING §15's twelfth exception (pool creation at the
>   first start) goes with the creation path (roadmap M8.24). The running
>   system only imports.
> - **"Every disk keeps its ESP in front (0003)"**: every disk of the boot
>   set, and only those (0003 as amended); a data-only disk is a pool
>   member with no boot region.
> - **Ceph is gone** (owner, 2026-12-18, confirmed 2026-12-20, roadmap
>   M5.10): "an image whose data is all on Ceph" describes nothing; an
>   image needs no ZFS when it is stateless. The encryption of Ceph's
>   volumes decided on 2026-12-18 (LUKS2 at the client) went with Ceph.
> - **The early key's halt**: a key that does not open no longer halts the
>   machine; it keeps running without secrets and raises an alarm (Q-499,
>   owner, voice 2026-12-16). The early key opens with the TPM, on every
>   machine: the PIN where `physical_access` was `open` (Q-585) is struck
>   (**amended 2026-12-30**: D-20261230-0009, the owner: no machine has a
>   start PIN; D-20261230-0026, the coordinator: no field of physical
>   access); the passphrase and the hypervisor's credential named below
>   went already with 0063.
> - **"The schema's `pools` and `mirrored` stay"** (amended 2026-12-23,
>   roadmap M19.19, Q-509, Q-331): `mirrored` is gone; how many disks a
>   pool survives is `survives`, atomos's standard from the decision table
>   (the storage design's §5.1), written only below it and acknowledged.

> **Amended 2026-12-23** by [decision 0300](0300-the-exit-from-debian.md)
> (the owner, voice, 02:06, 02:37, 02:41, 02:43, 04:13). **atomos leaves
> Debian, and the kernel is atomos's own**, built from kernel.org's
> official longterm release, unpatched, with atomos's configuration:
> always the newest longterm series compatible with ZFS, now 7.3.
> **Nothing atomos brings is compiled at the person's place**: OpenZFS,
> still its signed upstream release with its series and version chosen per
> atomos release (Q-371), is built in atomos's release build together with
> the kernel it belongs to, and **shipped finished beside that kernel**, as
> Ubuntu ships it; that is settled, and no lawyer is involved.
>
> **The module's signature is upstream Linux's, with no patch, no shim and
> no platform keyring.** The plan (0300, point 7): each release's signer issues an ephemeral module
> key whose certificate is built into that release's kernel
> (`CONFIG_SYSTEM_TRUSTED_KEYS`, with `CONFIG_MODULE_SIG_KEY` blank and
> `CONFIG_MODULE_SIG_ALL` off). The release builds the unsigned kernel
> and modules once
> ([0115](0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
> as amended 2026-12-24, D-20261224-0010); once they passed their tests,
> the signer attaches detached signatures to every module, OpenZFS's
> included, as the
> kernel's documentation describes for reproducible builds, and destroys
> the key, so no key that could load code into a running atomos kernel
> outlives its release. The kernel loads the modules under
> `module.sig_enforce=1` and lockdown. No key is at the person's; the
> operator's Secure Boot keys still sign what the firmware starts (the
> UKI). Roadmap M24.13 and M24.14.
>
> **Superseded** by this: the Context's platform-keyring paragraph and the
> Consequence "atomos depends on Debian keeping its platform-keyring
> patch"; "the named exception to §12c's rule" (every module atomos ships
> is built with its kernel); "built at build time ... cached per kernel",
> "signs ... under the operator's own Secure Boot keys" and "atomos itself
> never ships a prebuilt module"; "Debian's kernel stays" and "no
> backports kernel" (the series is atomos's, by the rule above); the
> nightly pre-build of trixie's kernel. A kernel point and its module are
> one release artefact: a kernel point the module does not build for is
> not released, the line stays on its last kernel, and the release says
> which fixes it lacks. The alternatives "an own kernel built now" and "a
> prebuilt module shipped with atomos" are **taken**; "§12a forbids faking
> a dependency of a Debian package" no longer applies. The measurements
> below stay as history. Until stage B2 the images carry Debian's kernel
> and the module built as written below.

> **Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of
> machine cannot be known and nothing is built on it): the risk analysis
> asks for a pool's redundancy by what the machine runs and how it is
> reached, no longer "where the machine's role asks for it"; raidz2 is for
> pools of many disks, not "for larger servers"; and the amendment of
> 2026-12-20 named the declared `physical_access`, not the machine's place
> -- a clause struck with the PIN and the field on 2026-12-30
> (D-20261230-0009, D-20261230-0026).

> **Amended 2026-12-23** (the owner's of 2026-12-22, evening item 6.1, and
> the brief's addenda r19 and r21; roadmap block 03-zfslibrary). atomos asks
> ZFS through its own libraries, never through `zpool` or `zfs`:
> - **One binding, one wrapper.** OpenZFS's libzfs, `libzfs_core` and
>   libnvpair of the pinned release (Q-371, `atomos_zfs_model::pin`, the
>   one place it is written) are linked dynamically by `atomos-zfs`, whose
>   `raw` module is CONTRIBUTING §3's seventh exception: declarations
>   generated by bindgen from the release's headers, one foreign call per
>   `unsafe` block under ZF-1 to ZF-10, the library and the kernel module
>   held to the pin before any other call. A list crosses packed in XDR,
>   read by `atomos-zfs-model`, which is fuzzed. Built by atomos from the
>   release, not Debian's: OpenZFS is in Debian's contrib, of another
>   release, and the image ships atomos's own build (§3's table of admitted
>   libraries).
> - **What is insecure is not offered**: no forced import or receive, no
>   rollback, no channel program (`lzc_channel_program` is not in the
>   binding, and no call kept uses one: in 2.4.5 only the channel-program
>   ioctl runs `zcp_eval()`, and a snapshot's destroy is a sync task of its
>   own, checked in the release's source, roadmap M19.44), no key read from
>   a file -- a key is handed from memory -- and no batch of snapshots
>   destroyed as one, which 2.4.5 does not keep atomic.
> - **The pool's units run no shell.** Import, reserve, key and early key,
>   scrub, trim, the devices' health and the room are acts of `atomos-pools`,
>   each one argument vector; the import waits for its disks as the kernel
>   makes their nodes in `/dev` (inotify), never by looking again each second.
>   The creating unit at the first start keeps its script until the installer
>   creates the pools (the amendment of 2026-12-20); the backup's scripts,
>   which run `zfs` for snapshots, sends and receives, are slice 3's (roadmap
>   M19.49).
> - **`PoolState` is the one reading of a pool's state**, from the
>   configuration libzfs answers; the health and the room are read from
>   it, never from a text. `zed` stays; the pool's events and its history
>   are offered to the readers that come next.
> - **`zfs` and `zpool` stay on the image** (the owner), for a person at a
>   console; atomos calls neither.

> **Amended 2026-12-23 (zfsjoin)** (the owner's of 2026-12-22, evening item
> 6.1; block zfsjoin, once `atomos-pools` linked ZFS's libraries from the
> project's sysroot). It supersedes the sentence above that the creating
> unit keeps its script until the installer creates the pools:
> - **Interim, until block 04-poolsinsetup**: by Q-370 as amended on
>   2026-12-20 the installer creates the pools and no step at the first
>   start follows; the creating unit, and the coordinator's ruling of
>   2026-12-23 on a stop during its creation (held off and said at the
>   info level, M19.58), stand until that block builds it. What holds of
>   that stop (2026-12-29, roadmap M24.79): the pool is whole or made anew
>   at the next start, whichever end the stop took -- held off where
>   systemd waits for the creation, or a kill at any instant where
>   Debian's systemd 257 took the creation for none of its children, which
>   the next start finishes.
> - **The creating unit is an act too.** `atomos-pool-create-<pool>` runs
>   `atomos-pools create <pool> <disks> <survives> <internal|external>
>   cachefile=none compatibility=openzfs-2.4`, one argument vector, and
>   no shell: nothing where the pool's GUID is kept, the GUID kept where a
>   start cut short made the pool, and otherwise the pool created through
>   `zpool_create()`, never forced, laid out as the disks it has and what
>   it survives say -- one mirror or RAIDZ of every member, or each member
>   on its own where it survives none, no spare (poolschema) -- and its
>   GUID kept: the pool let go again by its name (`zpool_export()`, never
>   forced) and the unit failed where it cannot be, a look at the pool made
>   that fails among the causes. Every unit of a pool, the creating one among
>   them, is now an act of `atomos-pools`; the former questions to it,
>   answering `recorded`, `made` or `create <vdevs>` to a script, are gone,
>   but the claim's `recorded <pool> <internal|external>`.
> - **The root dataset's properties are the import's.** LZ4, no access
>   times, `xattr=sa`, POSIX ACLs, `mountpoint=legacy` and `canmount=off`
>   are no longer given at the creation: the import sets them at every
>   start, before it makes any dataset, so that nothing is written to the
>   root before they hold. The creation gives the pool's own properties
>   alone.
> - **The program and its decisions are two crates.** `atomos-pools` is the
>   program and the calls through `atomos-zfs`; `atomos-pools-model` holds
>   what it decides -- the members, the labels, the record, the layout, the
>   acts' words and what each makes of ZFS's answers -- and links no ZFS.
>   `atomos-zfs` links ZFS's libraries from the sysroot by its build script,
>   and `cargo xtask sysroot lay` builds `atomos-manual-build`, which links
>   `atomos-cli`, which linked the pools' library: with `atomos-zfs`
>   beneath it, the sysroot could not be laid before it existed. The build,
>   the installer, the engine and the fuzz targets link the model alone.
> - **`zfs` and `zpool` still ship** (the owner's), and no unit of a pool
>   runs either; the backup's scripts, which run `zfs` for snapshots, sends
>   and receives, remain slice 3's (roadmap M19.49).
> - **The creation's markers, and what is left of them** (roadmap M19.59).
>   The creation marks each member's four label places before
>   `zpool_create()` and unmarks them once it returned, before the GUID is
>   kept; a start that finds the pool made unmarks the members present. A
>   member absent at that start keeps its markers beneath the pool's
>   committed labels, harmless while those labels hold, as committed labels
>   are read first and stay a pool's. It is cleared only where three
>   conditions meet: the ESP lost `pools.id`, all four of its labels fail,
>   and it was absent at the start that took the pool as made. The remedy,
>   M19.59's: the import unmarks every member it imported the pool from.
>
> **Amended 2026-12-24 (zfsjoincover)** (the coordinator's ruling of
> 2026-12-24 on the independent review of roadmap M0.358, finding 5,
> option (a)): **a pool's block shift is its disks'.** The creating act
> takes `ashift` as the larger of 12 -- blocks of 4 KiB -- and the base-2
> logarithm, rounded up, of the largest physical block sysfs says of its members' disks,
> at most 16 -- OpenZFS's `ASHIFT_MAX`, blocks of 64 KiB, beyond which
> `zpool_create()` refuses -- and sets it on each leaf as `zpool create -o
> ashift=` does; the creating unit no longer gives `ashift=12` among the
> pool's properties, `cachefile=none` and `compatibility=openzfs-2.4`
> alone. The claim `storage:aligned/<pool>` holds it on the running machine:
> each top-level device's `ashift` at least that, broken by a larger
> physical block bound over what sysfs says of a disk for a moment. A RAIDZ2 of four disks of
> 512-byte sectors and 8 KiB physical blocks shows it (`ashift` 13).

> **Amended 2026-12-25, laid 2026-12-31** (28-pid1hostesp, the makeshift list's B4-07, under
> the owner's D-20261223-0720-2; an implementation detail). **The host ID is
> written by `atomos-pools`, not `atomos-init`**: only a pool's creation and
> import need it, not systemd, so `atomos-zfs-hostid.service` runs
> `atomos-pools hostid` before any pool is created or imported, and writes
> `/etc/hostid` of the machine ID systemd places in `/etc/machine-id` -- the
> rule and the file as before, the image laying the file empty so that the
> unit may write it alone of `/etc`
> ([atomos-pools](../boot/atomos-pools.md#the-machines-host-id)). The file
> and not OpenZFS's parameter `spl_hostid`: `zpool` in units not shown
> `/proc/sys` reads the file, and a host ID given to the parameter alone
> had the pools refused at the next start (QEMU, 2026-12-25). One change of
> behaviour: a machine whose ID systemd made for the boot, which got no host
> ID before, gets that ID's. It imports and creates no pool of itself, as
> its ESP, which holds the GUIDs and the members' list, is not mounted; but
> a pool a person imports by hand on that boot with `zpool import -f` carries
> the boot's host ID in its labels, and the machine's own import, never
> `-f`, refuses it at the next start as another system's -- where a host ID
> of nought before left the labels to none and the next import unchecked.
> The way out is the one for a pool another machine had last: the next
> start's pool imported once by hand with `zpool import -f`, which writes the
> machine's own host ID into its labels, and the machine's own import takes
> it at every start after; a pool exported (`zpool export`) before that boot
> ends needs not even that. **Superseded** by this: "`atomos-init` writes
> `/etc/hostid` per machine" and "the host ID `atomos-init` writes" below;
> their reasons stand for `atomos-pools`.

> **Amended 2026-12-29** (pieceformat; [decision
> 0306](0306-image-native-packs.md)): **the module ships finished in the
> kernel's pack.** OpenZFS's module, built and signed with its kernel in
> the release as the amendment of 2026-12-23 says, reaches a person's
> build as part of that kernel's pack -- the kernel's variant with ZFS,
> its `modules.dep` with it -- named in the line's signed release index
> and composed into the image like every other pack; it is never built at
> the person's. What the amendment of 2026-12-23 superseded below is so
> replaced, place by place: the Context's signing paragraph ("signing that module under Secure Boot
> with the operator's own keys", the platform keyring); the Decision's
> "The module is built at build time ... signs `zfs.ko` and `spl.ko` ...
> under the operator's own Secure Boot keys ... atomos itself never ships
> a prebuilt module"; and the Alternatives' rows "An own kernel built now,
> ZFS in its tree" and "A prebuilt module shipped with atomos", both
> taken.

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

The signing question is answered by Debian's own kernel. Trixie's kernel
verifies a module that its built-in keys do not know against the platform
keyring, which holds the UEFI db (Debian's patch "KEYS: Make use of platform
keyring for module signature verify"); a module signed by a certificate in
db loads under `lockdown=integrity` and `module.sig_enforce=1`.

The owner's condition was the kernel: weeks without kernel security
updates because ZFS lagged behind would end the idea. That was measured
before the source was chosen (below).

### The kernel lag, measured

Every kernel upload of bookworm and trixie, security and point updates
alike, was held against the `Linux-Maximum` the OpenZFS of the same suite
declares in its `META` file, and the bug reports were read for the cases
that declaration would miss (sources: Debian's `linux` and `zfs-linux`
changelogs, the security tracker's DSA and DLA lists, snapshot.debian.org,
OpenZFS's release tags and `META`, all 323 reports of Debian's bug tracker
against `src:zfs-linux` and OpenZFS's issues; read 2026-12-12).

| | |
| --- | --- |
| Kernel uploads, bookworm (6.1.x, May 2023 to December 2026) | 55 |
| Kernel uploads, trixie (6.12.x, July 2025 to December 2026) | 30 |
| Of those 85, outside the range the suite's ZFS declares | 0 |
| Confirmed build failures of ZFS against a bookworm or trixie kernel | 0 |
| Longest gap within a Debian stable release | 0 days -- no event |
| The last event within one kernel series at all | Linux 4.19.38, May 2019; Debian shipped the fix to buster 76 days before the first affected buster kernel, a gap of 0 days |
| OpenZFS, a new mainline series to its first supporting release (6.16 to 7.3) | median 28.5 days, at most 68 |
| trixie-backports, a new backports kernel without a matching ZFS (6.16 to 7.3) | up to 21 days |

Debian stable stays on one kernel series, and within a series the stable
kernels almost never change an interface ZFS uses: the only bug filed
against a stable kernel (6.1.69) was a damaged local installation. The lag
is real only for a new series, which is what backports carry. One trap is
known for a kernel built with another configuration: OpenZFS does not build
on 6.12 with `CONFIG_FORTIFY_SOURCE` switched off (OpenZFS #19012, a
one-line fix in its main branch since 2026-12-10, in no release yet);
Debian's kernel has it on.

## Decision

**ZFS is the one filesystem of atomos.** Btrfs goes, and ext4 with it.
FAT stays for the ESP (UEFI demands it) and squashfs for the image, neither
a data filesystem. The system itself stays the squashfs in the signed UKI,
loaded into memory: ZFS holds the pools and never the root, so the
initramfs needs no ZFS and no key is unlocked early.

> **Amended 2026-12-24** (recordsconform): the system's place said here is
> overtaken by [decision 0061](0061-the-system-on-partitions-of-its-own.md)
> of the next day: the system image is on A/B partitions of its own, read
> through dm-verity, its root hash on the signed UKI's command line, and is
> no longer carried in the UKI or held in memory. What follows from it here
> stands: ZFS holds the pools and never the system.

> **Amended 2026-12-29** (poolhardening; archreview-r7 R7-4, r14 R14-8, r28
> R28-9; Q-509, Q-370, Q-499): every pool's root has `setuid=off` and
> `devices=off` beside the properties above, so that a dataset mounted by
> a person's own `zfs mount`, a check's `mount -t zfs` or a copy restored
> honours no set-user-ID file and no device node; every pool atomos creates
> keeps its headroom, `<pool>/atomos-headroom`, an empty dataset whose
> `refreservation` is a tenth of its room on rotational disks and a
> twentieth on flash, made once by its first import and judged by the room
> watch; and a pool is created with its role's `failmode` -- `continue` on
> disks anybody can take out, `wait` elsewhere, never `panic` -- each
> state of each role answered in one table
> ([storage](../modules/storage.md#each-pool-by-its-role-in-every-state)),
> both modes measured with a member gone under a writer
> ([measurement 0529](../measurements/0529-what-a-pool-does-in-each-state-by-its-role.md)).
> A dataset that holds people's files -- one the configuration declares --
> is made with `normalization=formD`, which takes `utf8only=on`, so that a
> name and its other Unicode form are one file (the owner's
> D-20261224-0145, -0146); one that holds programs' data is made as ZFS
> makes one. A name that is no UTF-8 is refused there; the names of a ZIP
> archive from Windows or macOS are read as UTF-8 (measurement 0529).

- **The source is upstream OpenZFS**, its current stable release series
  (Q-371), from the project's signed release tarball, whose key atomos
  carries by fingerprint. It is **the named exception to §12c's rule that
  kernel modules come from the Debian archive alone**: one module and its
  userland, built from a verified source, signed by the operator, and
  nothing else.
- **The module is built at build time, never on the machine.** The build
  sandbox ([0056](0056-the-build-sandbox-a-central-facility.md)) builds it,
  and the userland of the same release, against the headers of exactly the
  kernel the image carries, whose ABI the verified package index names
  before the first step; the result is cached per kernel, so a second build
  against the same kernel builds nothing. atomos signs `zfs.ko` and `spl.ko`
  outside the sandbox, under the operator's own Secure Boot keys, and the
  image installs the result as a package; the image carries no compiler
  and no DKMS. atomos itself never ships a prebuilt module. Which
  certificate in db signs modules is settled by the spike (M19.1).
- **The version is atomos's, never the user's.** Each atomos release
  chooses and pins one OpenZFS version. A **patch release** of the same
  series comes with an atomos update, automatically, once stage 3 of
  [0059](0059-the-test-strategy.md) passed on it. A **change of series**
  comes only with an atomos release that brings its migrations, announced
  in advance and with a risk analysis. **New pool features are switched on
  only by such a migration**, never silently, so that falling back to the
  image before stays possible. atomos warns when a ZFS version in use is no
  longer supported upstream, and refuses where the risk analysis says it
  must; it keeps adopting what new releases bring, always by that route.
  OpenZFS's own advisories are watched.
- **Debian's kernel stays** (Q-374), its security updates within the
  release going through at once (Q-368): every OpenZFS release of the
  current series covers trixie's 6.12 with room to spare, as the
  measurement shows. A new Debian is a new atomos anyway (§12c). No device
  runs a backports kernel, not even a laptop (Q-373): the kernel must always
  work with ZFS. A kernel of atomos's own, built from Debian's sources, is a
  later topic for embedded targets alone.
- **A kernel the module does not build for blocks the release**; the
  images stay on the kernel before it, which is a safety net the
  measurement says has never been needed. **A nightly pre-build** of the
  newest trixie kernel -- from trixie-security and trixie-proposed-updates
  -- with the pinned OpenZFS warns before anything is rolled out, so a
  break like 2019's or a configuration like #19012's shows before Debian
  publishes it. An operator's build in that case holds the kernel of its
  last successful build record and says loudly which kernel security
  updates it lacks; without such a record it stops. There is never an image
  without the module.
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
  disk. Creating the pool is a boot-time action and therefore an exception
  of §15 of its own.
- **An image that needs no local pool gets no ZFS** (Q-344): one whose
  data is all on Ceph, or a stateless one.
- **The risk analysis checks integrity and redundancy in every respect**:
  a pool without redundancy where what the machine runs and how it is
  reached ask for it, memory
  without ECC, the ARC's share of memory, visible metadata of an encrypted
  pool, Microsoft's certificates beside the operator's in db.

## Alternatives

| | Why not |
| --- | --- |
| Keep Btrfs | A database or a VM disk under `nodatacow` has no checksums, which the owner does not accept |
| Debian's `zfs-linux` of trixie, through its `binary-modules` target | The first plan of 2026-12-12. It ties the version to a contrib package Debian's security team does not cover and that moves only at point releases; atomos wants the current stable series and its fixes, under migrations of its own |
| trixie-backports' ZFS or kernel, per target | A new series lags by up to 21 days in backports, and a backports kernel has no security support; rejected for every device (Q-373) |
| The Proxmox VE kernel, with ZFS built in | Built on Ubuntu's kernel, not Debian's; redistributing its packages in images breaches its subscription agreement; a kernel of another vendor's security cycle |
| Ubuntu as the source | Its signed ZFS module is its only advantage here; it brings snaps for browsers, systemd-boot and Unbound in universe, and Canonical's trademark rule |
| A build VM with real root | Needs `/dev/kvm` and a second boot path on every build; rejected with the package question ([0055](0055-packages-extracted-and-installed-by-dpkg.md)). **Amended 2026-12-24** (recordsconform): the rejection is reversed for people's project builds by Q-660 (W-1, the owner, voice 2026-12-17; W-3, the night of 2026-12-18): each built once, in a throwaway VM of its own (roadmap M15.42-M15.47); the row says where atomos's own build runs. **Amended 2026-12-30** (the owner's D-20261230-0015 and D-20261230-0055-4; [0056](0056-the-build-sandbox-a-central-facility.md) as amended 2026-12-30): the rejection stands again, for every build |
| An own kernel built now, ZFS in its tree | Every kernel security update becomes a kernel build; the platform keyring already solves the signing; postponed to embedded targets **Amended 2026-12-29** (pieceformat; decision 0306): taken, by the amendment of 2026-12-23: atomos's own kernel, built in the release, delivered as its pack |
| DKMS on the machine | A compiler in every image, and a key on the machine to sign with |
| A prebuilt module shipped with atomos | A module must match the image's kernel and carry the operator's signature **Amended 2026-12-29** (pieceformat; decision 0306): taken, by the amendment of 2026-12-23: the module is built in the release with its kernel, signed there by the release's module key, and ships finished in the kernel's pack |
| LUKS under each disk | Every write encrypted twice in a mirror, no raw send |

## Consequences

- The trade between checksums and speed disappears: PostgreSQL, a VM's
  disk and etcd keep their checksums on every machine.
- The mirror gains a grown-up failure mode -- resilver, fault states,
  `zed` -- and raidz2 for pools of many disks; backups gain atomic snapshots
  and raw, encrypted sends.
- atomos carries the OpenZFS version itself: watching its advisories, its
  support window and its migrations is atomos's work, which Debian's
  package would have done in part. The migrations of pool features join
  the migration framework (M16), which has to be mature for exactly this.
- atomos depends on Debian keeping its platform-keyring patch. The
  signed acceptance test in QEMU (module loaded, signer the project's,
  pool imported) fails the release the day it goes; the fallback would be a
  kernel of our own.
- The module and the userland come from one release, so they never
  disagree; whether the userland still needs Python in the image is
  settled by the spike (M19.1), since §12a forbids faking a dependency of a
  Debian package that remains.
- `atomos_image::btrfs`, its oracle and fuzz target, `docs/output/btrfs.md`,
  `btrfs-progs`, the balance timer and the room estimate go; the `storage`
  module is rewritten (import units with a time limit, `mountpoint=legacy`
  datasets, scrub, trim, `zed`). The schema's `pools` and `mirrored` stay;
  a subvolume becomes a dataset.
- `atomos-init` writes `/etc/hostid` per machine, since the root is in
  memory and a hostid that changed every boot would make a pool look
  foreign.
- **Built with M19.4** (2026-12-12): `/etc/hostid` from the machine ID's
  last group of eight digits that is not nought; per pool an import unit of
  three minutes at most, never `-f`, a degraded import said at the error
  level; datasets `mountpoint=legacy`, mounted by atomos's units; an
  encrypted pool's datasets `aes-256-gcm`, `keyformat=raw`, each its own
  encryption root, the key the vault derives for the pool given by the
  keyring as a credential and written nowhere; scrub monthly, trim weekly, health and room
  daily; `zed` confined, its events in the journal; the ARC half the
  memory, half of what PostgreSQL's buffers leave, or a quarter beside
  buffers of a size, said as the `arc` decision. The balance timer and the
  backup's top-level mount went with btrfs.
- **Built with M19.6** (2026-12-13): the backup takes ZFS's snapshots of
  every dataset of a pool by one `zfs snapshot`, in a unit that reaches no
  network; systemd mounts each read-only at a fixed place; restic reads
  those alone, in a unit that holds no power over the pool; and the
  snapshots are let go after, however it ended. A restore is checked in an
  encrypted dataset of its own beside the pool, split the same way.
- **Built with M19.5** (2026-12-12): a pool's member is a partition of the
  type `a9bfc33b-a71f-4296-b2bf-445dbabb14dc` named `<pool>:<n>`, so a pool's
  name is 32 characters at most; the `vm` target writes its pool's partition
  so, empty, and `atomos install` every disk of a pool. Per pool
  `atomos-pool-create-<pool>` asks `atomos-pools <pool> <disks> <layout>`
  -- a program of its own, carried as `/usr/lib/atomos/atomos-pools`
  ([atomos-pools](../boot/atomos-pools.md)) -- which waits a minute at most
  for every member, refuses one missing, twice, of another size, under
  64 MiB or holding anything -- a label whose checksums do not hold, or
  another format's signature -- and answers the layout; `zpool create` with `ashift=12`, no cache file, LZ4, no access
  times, `xattr=sa`, POSIX ACLs and `mountpoint=legacy`, never `-f`. Safe
  against a crash by checking at the next start rather than by a marker:
  labels whose first transaction never committed are cleared, and the import
  and the key units make at every start what is not there -- the root's
  properties, each dataset, an encrypted one with its key from standard
  input, the early key kept on the pool before a dataset is made with it.
  The early key is made by the early unit where the pool keeps none, once
  the passphrase opens the vault the image carries. The Btrfs writer stays
  for `atomos test`'s stand-ins of a mounted file system alone (M19.12).
- **A pool is the machine's by its GUID, not by its name or its marks**
  (Q-370, 2026-12-13). A member's mark -- a GPT type and a name -- is what
  anybody can write on a stick, and a pool's name is what anybody can give
  theirs; the import by name took whatever pool of that name a disk put in
  carried, and the creation took a foreign pool of the name as made. So:
  a member is what the list on the ESP names (below); a member's pool counts as made
  only where its labels say the pool's name and the host ID `atomos-init`
  writes for this machine, every member one GUID -- anything else is refused,
  named, never imported and never written; and the GUID `zpool create` drew
  is kept on the ESP the machine booted from, `EFI/atomos/pools.id`, synced
  before the import runs, the import taking the pool by that GUID alone and
  failing where one imported has another. The ESP, beside the machine's ID
  (Q-130), because it is the machine's own, outlasts a boot and is open
  before any pool -- the root forgets, `/etc/hostid` is derived at every
  boot, and the pool cannot vouch for itself; `atomos-init` mounts it at
  `/efi`, root's alone, for an image carrying `atomos-pools`. What it costs:
  a pool whose GUID is kept is never created again -- one whose disks are
  gone fails its import at every start until a person removes its line. A
  pool moved to another machine is imported there by hand
  and its GUID kept by a person, as `-f` was always a person's.
- **A member is listed, not merely marked** (Q-370, 2026-12-13). The
  check that a removable disk is never a member is a list of what to refuse,
  and every bus it does not name -- Thunderbolt, an SD card, FireWire, a SATA
  disk plugged in hot, NVMe in an enclosure -- passed it. So it is the second
  check, behind one that names what to take: whoever marks a member lists its
  partition GUID, pool and number on the ESP, `EFI/atomos/members.id` -- the
  `vm` target, `atomos install`, `atomos test`'s stand-ins, and the installer
  -- and `atomos-pools` takes a partition only where it is listed and its
  type and name are what the list says. Marked and not listed: passed over,
  named, never read. Listed and unlike its line: refused. No list -- an image
  built before -- creates no pool. What it costs: a disk added by hand is a
  member only once a person lists it.
- **Its GUID is one nobody foresees** (Q-370, 2026-12-13, the owner's
  decision on a security review). A member's GUID derived from the pool's
  name was one anybody knowing the name could write on a disk of their own.
  So the `vm` target derives it with HKDF-SHA256 from a key of the machine's
  own -- its vault's master key under `atomos pool member guid v1`, where the
  build holds the vault open, or else `pool-members.key`, random, at 0600 in
  the machine's directory of the project's keys,
  `atomos.project.keys/<machine>/` -- never beside a configuration, one `git
  add` from a commit -- for the machine's name and the member's; `atomos
  install`, `atomos test` and the installer draw it at random. Reproducible
  for whoever holds the vault or the material, unforeseeable for anybody
  else.
- **Carried as it was marked, and on one partition alone** (Q-370,
  2026-12-13, the owner's decision on a second review, and QA's). A GUID is
  in the disk's table and on the ESP, no secret against whoever holds the
  disk: copied onto a stick, it would be taken once the refusal of external
  buses was gone. So the list records, for each member, what carried its disk
  as it was marked -- `internal` (ATA, NVMe, SCSI, virtio) or `external`
  (USB, MMC, Thunderbolt, IEEE 1394, removable, behind an external PCI port);
  the `vm` target and `atomos test` write `internal`, `atomos install` and
  the installer what they detect -- and a member is taken only where it is
  carried as recorded: otherwise the pool is refused, both named, the
  partition never read. A list without the field is refused as no list is.
  And a listed GUID on more than one partition is a copy: the pool is
  neither created nor imported, every partition named, none picked. The
  refusal of every external disk, the denylist before, is gone: it cost the
  machines it fits least -- one started from a USB stick, a mini PC whose one
  disk is an SD card or in an enclosure -- every pool.
- **External by the signed configuration, never by the list** (Q-370,
  2026-12-13, the owner's decision on a third review). With the list
  deciding, whoever could write the ESP could flip a member to `external`
  and put in a stick. So policy comes from the signed image and identity
  from the ESP: a pool's members may be on a disk anybody can take out only
  where its configuration says `external: true`, a field of the pool, off by
  default, which the image carries in the pool's units under the UKI's
  signature. `atomos-pools` refuses a member found external of any other
  pool, at its creation and at every import, whatever `members.id` says --
  the reason named at the journal's error level, the partition never read;
  one that says it takes the member and says so at the notice level. The
  `vm` target refuses the field, its disk the build's; `atomos install` and
  the installer write `external` only for a pool that says it, and refuse to
  install such a disk for any other. A configuration that says it raises
  `pool-on-external-disks`, weighed (Q-338): the pool's data two, one less
  where it is encrypted -- required, so acknowledged with a reason, where it
  is not.
  What is left, out of scope as any physical write is: `members.id` lives on
  the ESP, which nothing signs, so whoever can write the ESP can list a disk
  of their own -- one fixed in the machine, for a pool that does not say
  `external`, which takes opening the machine; a stick, for one that does --
  as whoever can write an unencrypted disk can change what it holds; an
  encrypted pool put in another's place lacks the key the vault derives for
  it. And a copy carried as the original was that replaces the real disk
  before the first start, with no original beside it, is taken -- a
  substitution of hardware before the first boot.
- **Imported from its members alone** (Q-370, 2026-12-13, the owner's
  decision on a fourth review). The import's check looked at the listed
  partitions, and `zpool import` then looked at every device: a partition
  under another partition GUID whose labels carry the pool's GUID -- a
  member copied onto a stick -- could be taken into the pool unseen. So
  `atomos-pools` says, with the GUID kept, the devices it took, each a
  member every look of the creation's takes, and the import names them to
  `zpool import -d` one by one, which OpenZFS 2.4 then searches alone: no
  member there, no search. And it reads the four labels of every other
  partition, and of every disk without one, and refuses the import, naming
  it, where one carries the pool's GUID -- read-only, and failing closed
  on one it cannot read. The creation names its verified members to
  `zpool create` already. Left: the moment between the look and the
  import, in which a member pulled and a copy put in under the same kernel
  name is taken.
- **The early key** (Q-399, decided by the builder, 2026-12-12): the two
  datasets an encrypted first pool needs before the vault is open -- the
  runtime vault's, which the keyring opens the vault with, and the
  journal's, which journald moves onto while the machine starts -- are
  encrypted too, with a key of their own: 32 random bytes per machine, made
  at its first start (M19.5) or by the installer (M8.4), never in an image.
  The pool keeps it sealed in its root's property `atomos:early-key`, the
  way the vault is opened and never by the vault: by the TPM through
  `systemd-creds` under the same measurements, or under the passphrase a
  person types or the hypervisor passes. The boot is: the pool imported, the
  early key opened (`atomos-early-unlock.service`), loaded into the two
  datasets (`atomos-early-key.service`, a minute) and they mounted, the vault
  opened, the pool's other keys given -- each step with a time limit but a
  person's typing. A key that does not open or load halts the machine with
  the reason on its console, as a vault that does not open does. A person is
  asked the passphrase once: the early unit hands it to the keyring. Every
  other dataset keeps the key the vault derives (Q-369). Nothing of an
  encrypted pool lies on it in clear, and the claims say so
  (`storage:early_encrypted`, `storage:early_key_sealed`,
  `storage:early_order`).
  *Amended 2026-12-23* (earlykeyhkdf; decision 0258 as amended that day):
  the early key is derived, never kept -- HKDF-SHA256 of the vault's unlock
  key under the label `atomos early key`, the same at every start, the
  first included -- and the pool keeps no property of it; the early unit
  opens the vault the way it opens and derives the key from the unlock key
  that opened it, reaching no device. The claim of the key sealed on the
  pool is `storage:early_key_prompted` now.
- Reversing it means a filesystem of the pools again, a writer for VM pools
  and the migration of every pool's data.
