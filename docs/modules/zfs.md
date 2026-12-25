# zfs

## Summary

OpenZFS, the filesystem of every pool
([decision 0054](../decisions/0054-zfs-the-one-filesystem.md)): its kernel
module **built in the build sandbox against exactly the kernel the image
carries**, signed with the machine's Secure Boot db key where it has one, and installed with
the programs of the same build as a package atomos wrote, `atomos-openzfs`.
The image never holds a compiler, a header or DKMS, and atomos never ships a
module it built elsewhere: every operator's build makes its own, once per
kernel, and keeps it.

**Which OpenZFS is atomos's**: one release, pinned in this module by its
version, its SHA-256 and the key its project signs releases with, pinned by
the SHA-256 of its key packet, its fingerprint a name only -- today **2.4.5**, the newest of the stable series 2.4. A patch
release of the same series comes with an atomos update; another series only
with the migrations it needs; a pool's new features only by a migration.
Nobody chooses it in a configuration.

## Parameters

None. A machine with a pool (`pools`) gets it; one without gets none,
and the build says which (`filesystem` among the decisions, §6a) -- and,
with it, the ARC's share of the memory (`arc`, [`storage`](storage.md#the-arc)).

| Target | What it writes |
| --- | --- |
| any, with a pool | `atomos-openzfs`, installed by dpkg: `zfs.ko` and `spl.ko` signed and compressed under `/usr/lib/modules/<kernel>/extra/`, the programs (`zpool`, `zfs`, `zed`, `zdb`, `zinject`, `zstream`, `zstreamdump`, `mount.zfs`, `fsck.zfs`, `zgenhostid`, `zfs_ids_to_path`, `zvol_wait`, `zfs_prepare_disk`), the libraries (`libzfs`, `libzfs_core`, `libnvpair`, `libuutil`, `libzpool`, `libzfsbootenv`), `zed`'s scripts, `/etc/zfs`, the units and the `udev` rules; and the Debian libraries they need, from the archive |
| any, without a pool | nothing |

## Prerequisites

[`kernel`](kernel.md) first: the step builds for the release it installed,
the one directory under `/usr/lib/modules`. [`apt`](apt.md) installs the
libraries the package depends on and then the package itself, by dpkg, under
the same rules as every package. The **db key**
(`secure-boot-db.key` and `.crt`, [the CLI](../cli.md#signed-for-secure-boot))
signs the modules, as it signs the UKI: every build has it, and none is
unsigned (Q-405).

## The recipe

One step, `Build OpenZFS 2.4.5 for the kernel, sign and install it`, in the
build facility ([decision 0056](../decisions/0056-the-build-sandbox-a-central-facility.md)),
of two halves, as OpenZFS's own `--with-config=user` and
`--with-config=kernel` divide it: **the userland** -- the programs, the
libraries, their headers, the units and the `udev` rules -- built once for
every kernel, and **the modules**, built against the kernel the image
carries. [The sysroot](../build/sysroot.md) is laid from the userland by
the same step -- the same recipe, release, signature and switches -- with
its environment held to the sysroot's lock list, where an image's is held
to its project's. Where both give the same packages, the key is one and so
is the result; where not, each is a build of its own. That every image
ships the very bytes a program was linked against waits for a release that
builds the userland once and every image takes it (roadmap M24.4).

1. **The kernel**, for the modules: its release, and the headers by exactly
   that name, `linux-headers-<release>`. A name the archive does not have
   is a refusal, never a build against another kernel.
2. **The environment's packages**: a root of Debian's essential and
   required packages at the lock list's state (Q-400), as the image's root
   is laid, with the compiler, the autotools and the
   libraries' development files, and for the modules the headers -- by
   name, version and checksum, as the build's verified indexes name them.
3. **The key** of each half: one framed SHA-256 (domain `atomos openzfs`,
   each field length-prefixed) over this module's epoch, the OpenZFS
   version and the tarball's SHA-256, the half, the kernel's release for
   the modules alone, and each of those packages as
   `name version architecture sha256`; the facility keeps each half under
   its key framed once more with its own epoch, the code that builds a
   recipe's result. Not the archive's whole state: a security update to a
   package the environment does not hold rebuilds nothing; one to the
   compiler or the headers rebuilds exactly what used it. Not the db key
   either: the result is signed after it is taken.
4. **On a miss**: the environment made -- a root of its own, never the
   image -- by dpkg in the sandbox, the extractor resolving its packages,
   and held to the list its key was made from; the release fetched over HTTPS from GitHub once, held to its
   size, its SHA-256 and the signed list of checksums (OpenZFS's
   `zfs-<version>.sha256.asc`, verified against the release key by its
   pin), and kept with the downloads; then one sandbox run of fixed
   commands for each half, no shell: unpack, `configure` with the same
   switches and the half's `--with-config`, `make`; for the userland
   `make install-strip`, for the modules `strip --strip-debug` of the two
   modules taken from the build tree -- never through `modules_install`,
   whose signing with a key that is not there fails and goes on -- and the
   tree removed, so only the results leave the sandbox. The results are
   kept under their keys: another kernel builds the modules alone, and a
   path both halves made otherwise is a refusal.
5. **Outside the sandbox**: each module signed with the db key, in the
   kernel's own format (PKCS #7, the module's SHA-256, RSA), the step's
   result kept under the certificate's digest -- then compressed
   as Debian's are (xz, CRC32, a 1 MiB dictionary); the package written in
   Rust -- `ar`, `control.tar` with `md5sums`, `conffiles`, a `postinst`
   that runs `depmod` for the one kernel and an `ldconfig` trigger -- dated
   by the release, owned by root; and installed by dpkg.

The step's own key in the step cache adds the db certificate's digest: a
machine signed with another key installs the same kept result signed anew.

## What it ships, and what it leaves out

**Everything OpenZFS has but the Python diagnostics and its test suite**
(the owner, 2026-12-20): the programs and libraries, the units, their presets, the
mount generator and `modules-load.d/zfs.conf`, the `udev` rules, `zed`'s
scripts, the manual pages -- `man zpool` and `man zfsprops` answer on every
pool machine (Q-055: manual pages stay) -- the `zpool status -c` and
`zpool iostat -c` scripts of `zpool.d`, which `zpool` runs from
`/etc/zfs/zpool.d`, links into `/usr/libexec/zfs/zpool.d`, the feature sets
`zpool create -o compatibility=` reads from
`/usr/share/zfs/compatibility.d`, `zpool_influxdb`, `zhack`, the headers, `/usr/src` and the libraries a compiler reads, the PAM module `pam_zfs_key`, the shell's
completions, `/etc/default/zfs` and the example configurations.

The pages, the feature sets and the scripts are each claimed on the running
machine (`storage:manual`, `storage:compatibility`, `storage:status_scripts`;
[storage](storage.md)): a person at the console reads `man zpool`, makes a
pool another machine of an older OpenZFS can import, and asks
`zpool status -c` for what it knows of each disk.

The presets, the generator and `modules-load.d` change nothing a machine
does: a preset is read only by `systemctl preset`, which no build and no
first boot runs (the machine ID is empty, never absent); the generator
reads `/etc/zfs/zfs-list.cache`, which no machine has, and makes nothing;
and the module `modules-load.d` names is the one the
[`storage`](storage.md) module loads already.

atomos destroys none of the pools a machine keeps: its acts create,
import, export and look after them, and `zpool destroy` of one is a
person's alone (roadmap M0.358). The only pools it destroys are the two
its claims `storage:compatibility` and `storage:status_scripts` make on a
file in `/run` for the check alone.

What it leaves out is a list with a reason each, never a list of what goes
in, so that a file a new release adds is shipped unless a reason says
otherwise; the build's log (`-v`) says each path left out and why:

| Left out | Why |
| --- | --- |
| The Python diagnostics (`zarcsummary`, `zarcstat`, `dbufstat`, `zilstat`) and their page | No image has Python (the owner, 2026-12-13 and 2026-12-20); what they print is under `/proc/spl/kstat/zfs` |
| The modules as `make install` puts them under `/lib/modules` | Unsigned: the package carries the ones the build signed |
| The hooks of initramfs-tools and dracut, and dracut's page | An image's initramfs is atomos's own, in the UKI; no generator runs (`INITRD=No`) |
| The PAM module's `pam-auth-update` profile, not the module | The profile says `Default: yes`, and the `pam-auth-update` that Debian's packages run while the image is built would put `pam_zfs_key` into every login's stack; a dataset's key is the vault's (the coordinator, 2026-12-20) |
| OpenZFS's own test suite: `/usr/share/zfs/zfs-tests`, `test-runner` and `runfiles`, the scripts beside them (`zfs-tests.sh`, `zfs.sh`, `zimport.sh`, `zloop.sh`, `zfs-helpers.sh`, `common.sh`) and `test-runner(1)`, `ztest` and `raidz_test` with their pages -- what OpenZFS's own packages put in their test package | No part of the suite is in an image (the owner, 2026-12-20, Q-598 amending Q-519; D-20261220-2110-2). `zhack` stays: OpenZFS ships it with its utilities |

The modules and programs carry no debugging information (`strip
--strip-debug`, `make install-strip`; [measurement
0087](../measurements/0087-openzfs-built-in-the-sandbox.md)). Debian's own ZFS packages
are named as conflicts.

## Declared ports

None.

## Hardening

With a db key, the module is signed with it and nothing else: Debian's kernel
accepts a module signed by a certificate in db (its platform keyring), and
atomos's command line has `module.sig_enforce=1` and lockdown, so a module
that is not the build's does not load
([`hardening:modules/signed_only`](hardening.md)). The db key never enters
the sandbox; the compile runs with no network and under subordinate ids
([decision 0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md)).
Its units are OpenZFS's own, and none of them is enabled by it: what starts
is the [`storage`](storage.md) module's (M19.4) -- its own import, key and
mount units in place of OpenZFS's `zfs-import-*`, `zfs-mount`,
`zfs-load-key` and `zfs-share`, which nothing starts, and `zed`, enabled for
`multi-user.target` and confined by a drop-in of atomos's, under 2.5
(`hardening:confined/zfs-zed.service`). `storage` loads the module at boot
and sets its ARC's most as it loads; the host ID every pool is imported under
is `atomos-init`'s ([its host ID](../boot/atomos-init.md#the-machines-host-id)).

## Tests

| Test | Level | What it proves |
| --- | --- | --- |
| `zfs::tests` (unit) | L1 | One step on a machine with a pool, none without; the result built once and kept, or installed from the store without a build; every refusal says what it was doing; the package ships the signed, compressed modules and what it should, and leaves out what it should; without a db key the modules unsigned, and the package says so; the recipe's commands; the key the same for the same inputs and another for any other (property) |
| `deb::tests` (unit) | L1 | The package's `control` paragraph, its tar headers, its `ar` layout, the same bytes twice |
| `atomos-engine` `tests/facility.rs` | L1 | The environment's packages closed over what they need from the verified indexes, and held to; OpenZFS's own signed list of checksums believed under its key and nothing else; a source from the store or fetched and held to its hash; a result kept and found whole, and one whole result of builds that keep it at once; a step's result kept apart by the key that signed it |
| `tests/zfs_built.rs` (`--features network`) | L3 | A real build against Debian's headers: the signature believed by `openssl cms -verify` with the db certificate alone and refused over a changed module; dpkg installs the package and `depmod` lists `zfs` with `spl`; every library the programs need, by `readelf`, is the package's or a dependency's; no compiler in the image; a second build in a store of its own makes the same modules byte for byte; a third with another db key builds nothing and signs anew |
| `a_machine_with_a_pool_loads_the_openzfs_its_build_signed` (QEMU) | L4 | Under Secure Boot with only the firmware's keys, `modprobe zfs` loads it, its signer is the db certificate, nothing is tainted as unsigned, and `zpool version` names the same release for the programs and the module |
| `a_machine_whose_power_is_cut_imports_its_own_pool_at_the_next_start_without_force` (QEMU, `crates/atomos-cli/tests/qemu/pools.rs`) | L4 | A machine whose pool was imported and never exported -- its power cut while it ran -- starts again and imports its own pool through ZFS's libraries, without a question and without force, its host ID that of the machine ID on its ESP (roadmap M19.51); and the binding's own tests run on the machine as root where `/dev/zfs` opens -- its library tests, and `crates/atomos-zfs/tests/pooled.rs` on six scratch disks it is started with, five of 4 GiB and one of 32 MiB: each call and each refusal held to what OpenZFS 2.4.5 answers -- a member too small, held or another pool's, a device the search may not open, a scrub cut by an export, a trim waited for while one runs -- and a RAIDZ1 to RAIDZ3 laid out as `zpool create` lays it out (roadmap M0.358) |
| `a_pool_another_host_left_imported_is_refused_and_nothing_of_it_mounted` (QEMU, `crates/atomos-cli/tests/qemu/pools.rs`) | L4 | A pool another host left imported and never exported is refused at the start, never forced: the import unit fails, the pool, its GUID and the other host ID said at the journal's error level, and nothing of it mounted, as the machine's mount table says (roadmap M19.52); each upkeep act and the reserve started without the pool, each failing with OpenZFS's reason, a namesake pool refused as not the machine's, a pool imported read-only refused its room by that reason; the creation without a descriptor for its stop, the import without a watch over `/dev` (root's inotify instances lowered), the pool on a disk made read-only refused by ZFS, and a dataset the import makes refused for want of room (roadmap M0.358) |
| `a_shutdown_while_the_pool_is_created_waits_for_it_and_the_next_start_imports_it` (QEMU, `crates/atomos-cli/tests/qemu/pools.rs`) | L4 | Ctrl-Alt-Del at the console as the first start creates the pool, the reboot it asks for: the stop, which comes while the pool is created since the act's lines reach the journal as they are said, waits for the creation and is said at the info level, nothing is said at the error level and no unit fails, and the next start imports the pool that start made, never creating it again (roadmap M19.58) |
| `a_pool_whose_guid_cannot_be_kept_is_let_go_and_the_next_start_keeps_it` (QEMU, `crates/atomos-cli/tests/qemu/pools.rs`) | L4 | The record on the ESP made read-only: the first start creates the pool and lets it go, said at the error level; asked again under a name a person took, ZFS refuses it for the name, and on a disk saying a physical block of none it is refused naming the file; the record writable again, the next start keeps the pool made as this machine's and never creates it again (roadmap M0.358) |
| `a_raidz_is_refused_short_of_a_disk_imported_without_two_refused_without_all_and_heals` (QEMU, `crates/atomos-cli/tests/qemu/pools.rs`) | L4 | Four disks of 8 KiB physical blocks, one RAIDZ2: a disk short and stopped by Ctrl-Alt-Del while the creation waits, it ends writing nothing and says so; started so again, the creation says at the notice level the member it waits for, refuses the pool, writing nothing; created whole, of blocks of 8 KiB (`ashift` 13, `storage:aligned/<pool>` holding); two disks absent, imported degraded and never forced; every disk absent, refused after a minute, and its wait refused by the kernel said at once; all back, resilvered and every claim holding (roadmap M0.358) |

## Pitfalls

- **Another db key builds nothing again but signs anew**: the compiled
  modules are kept apart from the key, the signed step's result under it.
- **The first build of a kernel compiles for some three minutes** (measurement
  [0087](../measurements/0087-openzfs-built-in-the-sandbox.md): a whole
  build 200 to 250 s); every later one with the same kernel and compiler
  takes the kept result -- 28 s for the whole build with another db key.
- **The package is installed by dpkg, not apt**: what it depends on is
  installed first from the archive, by name.

## Example

Minimal -- any machine with a pool:

```yaml
# gw01.atomos.yaml
pools:
  - name: data
    disks: 2
    datasets:
      - name: srv
        path: /srv

acknowledge:
  - warning: data-without-backup
    digest: 7701a109d2b17fe8f3d867184b9e62dd971e22ec0a9e5b20b9a9cf5f0a55309e
    because: the page shows the machine alone, without the hub its site would have
```

Realistic: [the office's file server](../../examples/office/files.atomos.yaml).

## See also

[`storage`](storage.md), [`kernel`](kernel.md), [`apt`](apt.md),
[the cache](../build/cache.md), measurement
[0087](../measurements/0087-openzfs-built-in-the-sandbox.md).
