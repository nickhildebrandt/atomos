# zfs

## Summary

OpenZFS, the filesystem of every pool
([decision 0054](../decisions/0054-zfs-the-one-filesystem.md)): its kernel
module **built in the build sandbox against exactly the kernel the image
carries**, signed with the project's Secure Boot db key, and installed with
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

[`kernel`](kernel.md), which it needs on its machine, first
([`atomos module show zfs`](../../manual/src/concepts/how-a-configuration-is-checked.md#modules-pulled-in)): the step builds for the release it installed,
the one directory under `/usr/lib/modules`. [`apt`](apt.md) installs the
libraries the package depends on and then the package itself, by dpkg, under
the same rules as every package. The project's **db key**
(`secure-boot-db.key` and `.crt` in its keys directory, [the CLI](../../manual/src/concepts/the-keys-of-a-build.md#signed-for-secure-boot))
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
3. **The key** of each half: one framed SHA-256 (domain `"atomos openzfs"`,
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
   pin, and made at the moment the module names, 2026-12-03T21:12:12Z, to
   the second, as a recipe's `released` is held to its signature), and
   kept with the downloads; then one recipe for each half built
   in the recipe's sandbox ([sandbox](../build/sandbox.md), roadmap M24.6),
   through the build facility's door and under its grant: the environment
   its read-only root, the tarball its one source in `/source`, fixed
   runtime directory, below), `make`, `make install-strip DESTDIR=/destination`,
   `/destination/modules` -- never through `modules_install`, whose signing with a
   key that is not there fails and goes on. Only `/destination` leaves the
   sandbox, and the source directory goes with it. The results are kept under the
   commands and no shell -- unpack, `configure` with the same switches (its
   run state in `zed`'s runtime directory, below) and the half's
   `--with-config`, `make`; for the userland `make install-strip
   DESTDIR=/out`, for the modules `strip --strip-debug` of the two modules
   taken from the build tree into `/out/modules` -- never through
   `modules_install`, whose signing with a key that is not there fails and
   goes on. Only `/out` leaves the sandbox, and the build directory goes
   with it. The results are kept under their keys: another kernel builds
   the modules alone, and a path both halves made otherwise is a refusal.
5. **Outside the sandbox**: each module signed with the db key, in the
   kernel's own format (PKCS #7, the module's SHA-256, RSA), the step's
   result kept under the certificate's digest -- then compressed
   as Debian's are (xz, CRC32, a 1 MiB dictionary); the package written in
   Rust -- `ar`, `control.tar` with `md5sums`, `conffiles`, a `postinst`
   that runs `depmod` for the one kernel and an `ldconfig` trigger -- dated
   by the release, the day of the moment its list was signed (derived from
   that one written moment; the build's `SOURCE_DATE_EPOCH` the same, until
   roadmap M24.14 dates it by the moment itself), owned by root; and
   installed by dpkg.

The step's own key in the step cache adds the db certificate's digest: a
machine signed with another key installs the same kept result signed anew.

**OpenZFS's run-state directory is `zed`'s runtime directory**
(`--runstatedir=/run/zfs-zed`): `/run` is read-only around `zed`, and the
directory is the one systemd makes for it ([storage](storage.md)), so
OpenZFS's own `zfs-zed.service` starts it by its own command, `zed -F`.
Every use of the run-state directory in OpenZFS 2.4.5's tree, and where it
lands:

| User | There |
| --- | --- |
| `zed`'s process ID and state (`cmd/zed/zed.h`) | `/run/zfs-zed/zed.pid`, `/run/zfs-zed/zed.state` |
| The list `history_event-zfs-list-cacher.sh`, a script `zed` runs, stages before it replaces a pool's `/etc/zfs/zfs-list.cache` file | `/run/zfs-zed/zfs-list.cache@<pool>`, within `zed`'s confinement; never reached, since no machine has the list cache and the script ends at its first check |
| `zed(8)`'s FILES | the two paths above, as `zed` uses them |
| `pam_zfs_key`'s session counters, by default | `/run/zfs-zed/pam_zfs_key`, in `zed`'s directory: no PAM stack of atomos's names the module ([below](#what-it-ships-and-what-it-leaves-out)); a stack that did would give it its own with the module's `runstatedir=` argument |
| The SysV init script | not built (`--disable-sysvinit`) |

`libzfs` reads none of it. Apart from it, `zed.rc`'s `ZED_RUNDIR` and
`ZED_LOCKDIR` (`/var/run` and `/var/lock`, set in `zed-functions.sh`, not by
the build) are read only by `zed_rate_limit` and by `all-debug.sh`: of the
scripts enabled, by `data-notify.sh` alone, once `ZED_NOTIFY_DATA` is set,
which atomos leaves unset; every event is said in the journal
(`all-syslog.sh`).

**A rule for the block that puts `pam_zfs_key` into a PAM stack** (the
coordinator, 2026-12-23): the stack's line passes the module a
`runstatedir=` of its own, a directory under `/run` that is not `zed`'s.
The default the build gives it lies in `zed`'s runtime directory, which is
not there before `zed` has started -- the module makes only the last
component, so its session counter fails and a dataset's key is never
unloaded at the last logout -- and which belongs to another unit once it
is. Today no stack names the module (the profile is left out, below).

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

## Known defects of the pinned release

Read for OpenZFS **2.4.5** on 2026-12-24, from its open issues and the
commits on its master not in the release (the study zfscheck, F1 and F14),
the two defects of Direct I/O, #20257 and #20459, on 2026-12-30, the
release's own regression a727a8138 (found by the binding's study zfsbinding
on 2026-12-22), #19915, which the review speed-r20 met on the pooled
machine, and the receive path's fixes since the release (the review
attack-r28) on 2026-12-31, and on 2027-01-01, read by the coordinator, the
intent log's #20475, #19739's mend #19813, and the receive path's #16065
(after the review archreview-r176) and its neighbours #13445, #13598 and
#10698 -- the places in the release those rows name read in its own source,
the archive the build fetches, its SHA-256 the pin's (roadmap M19.60) --
and measured on the pooled machine ([measurement
0250](../measurements/0250-openzfs-s-open-defects-on-a-pooled-machine.md)).
OpenZFS's security advisories, which 0054 has atomos watch, name none of
them: they are ordinary issues and commits, and the faults one advisory of
FreeBSD's names. The list is read again for every new pin, before it is
pinned -- a test holds the release this list says it was read for to
`zfs::VERSION` -- and a defect leaves it only with the release that carries
its fix. One row is past that: #19235, listed as open on 2026-12-24 though
2.4.5 carries its fix, stays, said mended, until the next pin's reading, so
that the row its load answers to stays beside the load. Only what corrupts
data or ends the kernel under what atomos's configuration allows is listed,
and what a stream atomos receives can reach on the receive path, or an
account it delegates to can ask of the kernel; atomos never patches
OpenZFS, and avoids a defect only by a parameter OpenZFS documents.

| Issue | What meets it | Met on atomos | What atomos does |
| --- | --- | --- | --- |
| [#19235](https://github.com/openzfs/zfs/issues/19235) | Many writers at once rewriting small files of an encrypted dataset in place: a write ends with `EIO` and the pool keeps a permanent error, or the kernel ends with a NULL dereference in `arc_release` (reported on 2.4.4 and on Debian's 2.3.9 under 6.12) | No: mended in the pin -- 2.4.5 carries [#19234](https://github.com/openzfs/zfs/pull/19234) (merged on master 2026-10-06 as f1f96f5e7 for #19185, in 2.4.5 as 4ce40a6df and in 2.3.10), which restores the check for a hole after `dnode_block_freed()` in `dbuf_read_hole()` that 2.4.4 and 2.3.9 lost; the study upstreamreports proved it on 2026-12-27 three ways: by the code and its history, by its reproducer on the unmodified releases -- the defect met in each of three guests of 2.4.4 and in none of three of 2.4.5 or of master, 39 to 80 million writes each -- and by 2.4.4 with #19234's one line alone, which met it no more. On 2.4.4 and 2.3.9, the releases with the regression, every dataset met it, as every dataset is encrypted (Q-585) | Nothing to avoid. Its load stays as the check a pin move runs (measurement 0250: not met in 32 minutes on eight processors, as the pin mends it); it was never run on a release with the defect, and differs from the reproducer that met it (four files of six writers, each a truncation and one write of 1 B to 128 KiB), so it is not shown to meet a regression; the row leaves at the next pin's reading. #19927, open when upstreamreports read it on 2026-12-27, hardens only the panic half and leaves the cause to #19235 |
| [#19643](https://github.com/openzfs/zfs/issues/19643) | Blocks of an encrypted dataset decrypted under AES-GCM's AVX2 code with VAES, which 2.4.0 brought and `icp_gcm_impl=fastest` takes on every processor with VAES: the kernel ends in `gcm_decrypt_final` (two reports on 2.4.4, after days of nightly backups) | Yes, on processors with VAES (Intel since Ice Lake, AMD since Zen 3) | Not avoided: `icp_gcm_impl=avx` keeps the bulk routine off VAES at about the cost of `avx2-vaes` (measurement 0250), but the reported crash site, `gcm_decrypt_final_avx`, is the same function under `avx`, so no parameter is shown to avoid it, and atomos keeps `fastest` (the coordinator, 2026-12-24: `avx` is not set while it is not shown to avoid the defect). Its load did not meet it in 33 minutes under `avx2-vaes` and 31 under `avx`. Watched |
| [#19739](https://github.com/openzfs/zfs/issues/19739) | Writers at once into the blocks of a file cloned in the same transaction group: `cp` clones by default (coreutils 9), as does `copy_file_range`; a list of dirty records is corrupted, the kernel ends with `list_add double add` | No longer: block cloning is off (Q-510, as amended on 2026-12-24) | `zfs_bclone_enabled=0`, the one parameter that avoids it, which the image gives the module as it loads on every machine with ZFS ([block cloning off](storage.md#block-cloning-off), the owner, 2026-12-24 14:24; claim `storage:block_cloning_off`), until the first release atomos ships holds the fix; a copy is an ordinary one, at its cost (measurement 0348). Its load did not meet it in 110 minutes, with transaction groups of 5 s and of 60 s (measurement 0250), which excludes no defect seen after days. Its mend, pull request [#19813](https://github.com/openzfs/zfs/pull/19813), opened on 2026-11-10, is open -- read by the coordinator on 2027-01-01: approved by a contributor on 2026-12-06 and 2026-12-23, no maintainer's approval and no merge; it converts the clone's dirty record in place under `db_mtx`, and its text claims no loss of data, only the list's corruption and the panics it brings where lists are checked and in debug builds -- and no release since 2.4.5 holds it (OpenZFS's releases read by archreview-r162 on 2026-12-31: 2.4.5 and 2.3.10 the newest). Watched |
| [#20257](https://github.com/openzfs/zfs/issues/20257) | Read on 2026-12-30 at 08:22 by the review archreview-r141 (the lane's own reading refused that day; to be read again before the reproduction, M19.60): open, no pull request; a patch was "to follow". A Direct I/O write `fsync` acknowledged is lost at a power failure: its block is not flushed on the data disks before the intent log points at it, and the log's claim stops at the unreadable record, losing the records after it too. Shown where the pool has a separate log device; by its newest comment (2026-12-16) likely also on a pool of several top-level devices without one, read from the code, not tested; 2.4.5 and every release since 2.3.0 affected | Not since Direct I/O is off (D-20261230-0913); before it, a program writing with `O_DIRECT` on a pool atomos lays as a stripe of several members -- where it survives no loss -- in the issue's widened scope, not measured; no pool has a log device (planned only, M19.18) | `zfs_dio_enabled=0`, given for [#20459](https://github.com/openzfs/zfs/issues/20459) (its row), avoids it too: no write is made by Direct I/O, so every acknowledged one is in the intent log or its transaction group. The stripe of several members is not yet measured; 48-stripedirectwrite measures it, a block of its own after the crash recorder's, on that block's recorder (the coordinator, 2026-12-30 09:48, D-20261230-0948, amending D-20261230-0913 (b)); M19.18, which builds log devices, is to name it beside the log device (written into its row, not built); this row is read again when Direct I/O is lifted |
| [#20459](https://github.com/openzfs/zfs/issues/20459) | Parallel `O_DIRECT` writers into a new file: `dbuf_undirty()` races `dnode_set_nlevels_impl()`, and the kernel ends. Read on 2026-12-30 at 08:22 by the review archreview-r141 (the lane's own reading refused that day; to be read again before the reproduction, M19.60): open, no pull request; its reporter saw 60 s of the load clean with `zfs_dio_enabled=0`, and notes that block cloning goes through the same function, `dmu_buf_will_clone_or_dio()`; #19739's pull request does not touch these functions | No longer: Direct I/O is off (D-20261230-0913); before it, any program writing with `O_DIRECT` on any dataset, as Direct I/O is OpenZFS's default (`direct=standard`). Its reproduction on 2.4.5, on an encrypted dataset of each layout, is M19.60's | `zfs_dio_enabled=0`, the parameter that avoids it, which the image gives the module as it loads on every machine with ZFS ([Direct I/O off](storage.md#direct-io-off), the coordinator, 2026-12-30 09:13; claim `storage:direct_io_off`), until the first release atomos ships holds the fix: every `O_DIRECT` request goes through the ARC as uncached I/O, as under `direct=disabled`; a dataset's `direct=standard` acts as `disabled`, and `direct=always` only makes its every request uncached. The block that lifts it removes the option, its claim and this row together, reads #20257's row again, and then measures and sets `direct=always` for the KubeVirt disk and the database roles (the pool properties' measurement, which waits for the lift: under `zfs_dio_enabled=0` `direct=always` writes nothing directly, so there is nothing to measure). Watched |
| [#19936](https://github.com/openzfs/zfs/pull/19936) | A disk cleared (`zpool clear`) while a dRAID pool rebuilds onto its distributed spare loses data; fixed in 2.3.10 and staged for 2.4.6, not in 2.4.5 | No: no pool is dRAID -- a pool is one disk or a mirror; dRAID is planned (M19.18) | Nothing yet, as no layout is dRAID: M19.18, which builds them, is to offer dRAID only on a pin that carries the fix (written into its row, not built) |
| [#20000](https://github.com/openzfs/zfs/pull/20000) | The copies on a dRAID distributed spare, once damaged, are not recovered from the pool's redundancy; fixed in 2.3.10 and staged for 2.4.6, not in 2.4.5 | No: as #19936 | As #19936 |
| [#20324](https://github.com/openzfs/zfs/pull/20324) | libnvpair reads past a string pair with no value bytes, in a list it unpacks; fixed in 2.3.10, in no 2.4 release (none after 2.4.5, as read on 2026-12-31). In 2.4.5 the unpacking of every pair asks the size of its value bounded by the bytes the pair holds after its name (`module/nvpair/nvpair.c:816-818`, from `nvs_decode_pairs()` at :2455), and takes a bound of 0 as no bound at all (`INT32_MAX`, :1022-1023), so a string pair with no value bytes has its string measured by `strnlen()` past the pair's end (:1068-1077) -- the place the defect describes, read here without the fix's diff. The kernel's module and the user-space library are built from that one file (`module/Kbuild.in:226`, `lib/libnvpair/Makefile.am:18-21`) | Yes, by a crafted stream, in the kernel and in user space: the kernel unpacks the list a stream's first record carries (`module/zfs/dmu_recv.c:1336-1356`), and `zfs receive` the list of a stream that says it is a package (`lib/libzfs/libzfs_sendrecv.c:3869-3870`, by `recv_read_nvlist()` at :2912-2932), which it takes whatever it was asked to receive (:5568-5592) -- so a hub meets it in each machine's stream, in its kernel and as its receiving account, and a machine in its hub's at a fetch, in its kernel and as its restoring account (`zfs receive -u`, `crates/atomos-modules/src/backup/programs/mod.rs`). Besides, `zed` unpacks the label of a disk that appears; atomos's own reader of labels is Rust, and an import reads only the listed members | Nothing to set: no parameter OpenZFS documents avoids it. Its end is the first 2.4 release that carries it, which 0054's patch releases bring |
| [#20475](https://github.com/openzfs/zfs/issues/20475) | After a crash, the replay of the intent log can leave one block a mix of two writes though `fsync()` had returned success: silent corruption. The condition, as its reporter gives it (read by the coordinator on 2027-01-01): a write logged as `WR_NEED_COPY` and split over log blocks, and the same range rewritten while the commit runs; without a log device mostly writes above `zfs_immediate_write_sz` (32 KiB), with one any size; volumes too. The issue was opened on 2026-12-31, with no maintainer's comment and no fix linked; reported on master (b06cc7211) and on 2.4.5. 2.4.5's own source says otherwise on size. A write is logged as one to commit at once where it is `O_SYNC` or `O_DSYNC`, or its dataset `sync=always` (`module/zfs/zfs_vnops.c:758-759`); a plain write that an `fsync` commits later is not. Without a log device, a plain write is logged as `WR_NEED_COPY` at any size below `zfs_immediate_write_sz`, and as indirect at or above it (`module/zfs/zil.c:2281-2282`, `:2298-2299`); a write to commit at once is logged as `WR_NEED_COPY` where it is larger than 7,680 bytes (`zil_maxcopied`, `zil.c:2240`; `module/zfs/zfs_log.c:627-629`) and smaller than 32 KiB or than half its record (`zil.c:2281-2282`). With a log device nothing is indirect (`zil.c:2284-2286`): plain writes of any size, and writes to commit at once above 7,680 bytes. Under `logbias=throughput` or `O_DIRECT`, none (`zil.c:2270-2271`). A `WR_NEED_COPY` record is split where its data does not fit the room left in its log block (`zil.c:2413-2423`). So the reporter's "above" holds in the code only for writes to commit at once between 32 KiB and half their record; below 32 KiB the code logs plain writes so at every size | Yes, at a crash, on every pool: atomos lays no log device -- `pools.accelerate` is refused as not built (`not_built` in `atomos-config`'s storage schema; 05-poollayouts carries the log device and its condition on `accelerate.sync`). By the code's reading, a program that rewrites a range in place while an `fsync` commits it meets it in plain writes below 32 KiB, of any size -- a database's pages flushed by `fsync` of the InnoDB kind, a virtual machine's disk image flushed by `fsync` -- and in `O_SYNC` or `O_DSYNC` writes above 7,680 bytes and below 32 KiB or half the record (64 KiB under the default 128 KiB); by the reporter's, mostly in writes above 32 KiB. With a log device, writes of any size would | atomos does not avoid it today. The ways round are the reporter's, not a maintainer's: `logbias=throughput`, and whole-block `O_DIRECT` writes. atomos sets no `logbias` -- a dataset's own `zfs` properties, where it would be written, are refused as not built (M19.20) -- and Direct I/O off (D-20261230-0913) takes the second away. 04-poolproperties weighs it first (`logbias` per workload; the coordinator, 2027-01-01), then 05-poollayouts with the log device; the choice is never this list's. Watched |
| a727a8138 (the backport of [#18658](https://github.com/openzfs/zfs/pull/18658), in 2.4.5 alone) | A batch of snapshots destroyed in one call (`lzc_destroy_snaps()`, `zfs destroy pool/a@s1,s2,s3`) that meets one held: the ones before it are destroyed and the call fails, where `libzfs_core.h` promises that none is, so a caller told that nothing was destroyed has lost them. Of five, the third held, 2.3.9 keeps all five and 2.4.5 the last three (the study zfsbinding, 2026-12-22, §2.4) | Not by atomos's programs: the backup destroys one snapshot a command (`crates/atomos-modules/src/backup/programs/mod.rs`, the machine's thinning and the hub's, `zfs destroy "$one"` and `zfs destroy "$snapshot"`; the claims' helper alike, `crates/atomos-config/src/expectations/backup.rs`), and where its `zfs destroy -r` of a restore's replaced datasets or of a fetched copy meets a held snapshot, part of a tree meant to go whole is gone, which loses nothing kept; the binding offers no batch destroy, by construction (`atomos_zfs`: `Zfs::destroy_snapshot` destroys one). Only a person's own `zfs destroy` of a list, at the console, meets it | Nothing to set: no parameter changes it. Its mend, 81753509f ("dsl: preserve atomic batch snapshot destruction"), was on master alone when read on 2026-12-27, not on `zfs-2.4.6-staging` (61a3af7eb; a build of that branch kept three of five snapshots without it and all five with it), and there is no 2.4 release after 2.4.5 (OpenZFS's releases read on 2026-12-31); the row leaves with the first release the pin takes that holds it |
| [#19915](https://github.com/openzfs/zfs/issues/19915) | `fsync(2)`, `fdatasync(2)` and `msync(MS_SYNC)` on a file with dirty mapped pages return 28 (`ENOSPC`) on a full pool and 122 (`EDQUOT`) at a `refquota`, a positive number, with `errno` untouched: `zpl_putpage()` hands the kernel's writeback `zfs_putpage()`'s positive error as it is (2.4.5's `module/os/linux/zfs/zpl_file.c:469-483`), so a caller that checks for a negative result takes a write the pool refused for a durable one. Fixed on master by pull request #20020 (0176c2c, merged 2026-12-15), not on `zfs-2.4-release` as the review speed-r20 read it on 2026-12-31, nor in 2.4.5 | Yes, measured: on develop 2e09ef8e6bc, the pooled machine with its pool full, journald's `fsync()` of its journal file returned 28 five times of eight, `journalctl --sync` said nothing wrong, and the kernel warned in `writeback_iter`, called from `zpl_fsync` (the review speed-r20, finding speed-r20-1). Every program that writes a mapped file on a dataset that fills meets it -- journald's files wherever its room on the pool does not hold -- and every dataset under a `refquota` or a `quota` | Nothing avoids it: no parameter OpenZFS documents changes it. Its end is a release the pin takes that carries #20020; taking the fix sooner is the held brief 05-zfsmmapsync's, by the coordinator's ruling D-R20-1 |
| [#19672](https://github.com/openzfs/zfs/pull/19672) (issue #19671) | `zfs receive` stores a stream's raw or compressed records under a compression type that names no algorithm, and a crafted raw `DRR_SPILL` record leaves its dataset unmountable; merged on master on 2026-12-21, in neither 2.4.5 nor 2.3.10 (the review attack-r28, by its web helper's summary). In 2.4.5 the receive takes a raw `DRR_SPILL` record's compression type wherever it is below `ZIO_COMPRESS_FUNCTIONS` (`module/zfs/dmu_recv.c:2668-2673`), a range that holds `ZIO_COMPRESS_INHERIT`, `ZIO_COMPRESS_ON` and `ZIO_COMPRESS_EMPTY` (`include/sys/zio_compress.h:42-46`), and a raw or compressed `DRR_WRITE` record's as it comes (`dmu_recv.c:2407-2433`) | Yes, by a crafted stream, on both sides: a hub receives each machine's raw sends, and a machine its hub's at a fetch (`zfs receive -u`, `crates/atomos-modules/src/backup/programs/mod.rs`). What it spoils is the copy received: a machine's own copy on its hub, or a fetched copy, which the restore puts in the live one's place only once its check has read it whole | Nothing yet: no parameter OpenZFS documents avoids it, and no release holds the fix; the row leaves with the first release the pin takes that holds #19672 |
| [FreeBSD-SA-26:40.zfs](https://www.freebsd.org/security/advisories/FreeBSD-SA-26:40.zfs.asc) | Three faults of OpenZFS's ioctls, as the review attack-r28 read the advisory (2026-06-30), which names no OpenZFS commit: CVE-2026-49430, a corrective receive (`heal`) by an account with `receive` delegated; CVE-2026-49429, `ZFS_IOC_USERSPACE_MANY` by an account with `userused`; CVE-2026-49431, `$hasrecvd` set by any local user through `ZFS_IOC_SET_PROP` | Not by a stream, which can ask none of the three of the kernel. CVE-2026-49430: 2.4.5 admits a corrective receive to an account with `receive:append` alone -- its policy refuses that account only a forced or a resumed receive (`module/zfs/zfs_ioctl.c:968-992`; `heal` read at :5885) -- and atomos's receiving and restoring accounts hold `receive:append` with the `mount` and `create` it also asks (`atomos_config::schema::backup`, `RECEIVES` and `RESTORES`), so a program running as either could ask it; atomos's own receives never do (`zfs receive -u`). CVE-2026-49429: 2.4.5 asks `userused` and its kin of the caller (`zfs_ioctl.c:1249-1259`), and atomos delegates none of them. CVE-2026-49431: 2.4.5's receive sets `$hasrecvd` before it stores a stream's properties as received (`zfs_ioctl.c:5487-5493`), so a fetched dataset whose stream carried properties has the flag already, and one whose stream carried none holds no received value the flag could show: what `SEALED`'s `zfs get -s received` lists of a fetched dataset is the stream's, as far as the kernel's side was read; libzfs's listing was not read | Nothing yet: whether 2.4.5 holds the mends is not known, the advisory naming no OpenZFS commit; the row is read again, with the advisory's commits, at the next pin |
| [#16065](https://github.com/openzfs/zfs/issues/16065) | A damaged block in an encrypted dataset ends the kernel in a panic, or hangs its reader, as `zfs send`, a scrub or a read meets it ("PANIC: unencrypted block in encrypted object set"). Read by the coordinator on 2027-01-01, after the review archreview-r176's read of that day: open; reported on 2.2.0 to 2.3.1; no cause given by a maintainer and no fix named -- pull request #15464 is called not enough by a reporter; only the damaged file is lost. In 2.4.5 the panic's text is gone: a block of an encrypted dataset read without the encryption bit is taken for tampering, answered `EIO` and entered in the pool's list of errors (`module/zfs/dbuf.c:1678-1687`); whether that answers every damaged block the issue names, the hung reader among them, is not shown | Yes, on every pool written `encrypted: true` (`Pool::is_encrypted`; a pool's encryption is off unless asked for), where a read, the scrub atomos runs on every pool, or a send meets a damaged block. On every hub too, whatever its own pools are, as every machine's copy it holds is raw and encrypted: its receive of each machine's raw stream (`pull-a-backup`'s `zfs receive -u`, `atomos_modules::backup::programs`), and a machine's receive of its restore from the hub (`fetch-a-restore`'s), can lay such a block from a machine taken over or a stream damaged. No parameter OpenZFS documents avoids it: the pin's zfs-receive(8) says nothing of streams from a source not trusted, and the check that took the panic's place has none | Open, no mend. What atomos's pools do with a damaged block of an encrypted dataset is to be tested, not assumed: the test that would meet it, on the pooled machine, damages one block of a file in an encrypted dataset, then reads the file, scrubs the pool and sends the dataset raw, each within a bound, and holds each to `EIO`, the file named in the pool's list of errors, and the kernel neither ended nor hung -- not yet written (M19.60). Nothing beyond the pin's moves before 1.0: a receiver in a virtual machine of its own is ruled out (X176-P1, the coordinator, 2027-01-01). The row leaves with a release the pin takes that holds the fix. Watched |
| [#13445](https://github.com/openzfs/zfs/issues/13445) | A raw incremental stream received into an encrypted dataset ends the kernel in a panic. Read by the coordinator on 2027-01-01: closed as stale; reported on 2.0.7 and 2.1.2 to 2.1.5; pull request [#15039](https://github.com/openzfs/zfs/pull/15039) linked as its mend, the page not saying which release carries it. That 2.4.5 carries it is not shown: the release's archive names neither number, and its `NEWS` holds no changes, only a pointer to the releases' pages on GitHub. A closed issue is no mend shown | Its path, on every hub: each pull after a machine's first receives a raw incremental into that machine's encrypted dataset (`pull-a-backup`'s `zfs receive -u` of the endpoint's `zfs send -w -i`, `atomos_modules::backup::programs`); whether the pin still holds the fault is not shown | The test that would meet it: OpenZFS's own `zfs_receive_raw_incremental`, in the pin's own suite (`tests/runfiles/common.run:297`), which atomos does not run. atomos's hub tests receive raw incrementals on the pin (`backed_up::a_snapshot_named_ten_years_ahead_stops_no_later_backup_and_is_never_the_newest` pulls three times), but the issue's condition beyond a raw incremental is not known, so they show no mend. Watched |
| [#13598](https://github.com/openzfs/zfs/issues/13598) | A stream received into an encrypted dataset whose key is not loaded ends the kernel in a panic. Read by the coordinator on 2027-01-01: closed; reported on 2.1.4 and 2.1.5; pull request [#14119](https://github.com/openzfs/zfs/pull/14119) linked as its mend, the page not saying which release carries it. That 2.4.5 carries it is not shown, as for #13445 | Its path, on every hub: a hub loads no machine's key, so each of its receives lands in an encrypted dataset whose key is not loaded. Every stream atomos receives is raw (the endpoint sends `zfs send -w` alone); whether the issue's panic is on the raw path the read does not say. Whether the pin still holds the fault is not shown | The tests that would meet it: OpenZFS's own `zfs_receive_to_encrypted` (an incremental, not raw, into an encrypted dataset with its key unloaded must fail) and `zfs_receive_raw_incremental` (raw, the key not loaded where it is received), in the pin's own suite (`tests/runfiles/common.run:296-297`), which atomos does not run. Watched |
| [#10698](https://github.com/openzfs/zfs/issues/10698) | Destroying the `%recv` that a full receive over an existing filesystem left ends the kernel in a panic. Read by the coordinator on 2027-01-01: reported on 0.8.3 to 2.0.1; no cause confirmed; its state could not be read for certain, so it is not settled, and never said mended here. 2.4.5 carries OpenZFS's own test named for it, `zfs_receive_new_props` (`tests/zfs-tests/tests/functional/cli_root/zfs_receive/zfs_receive_new_props.ksh:26`, in `tests/runfiles/common.run:298`): a replication stream carrying a filesystem limit, received with `-F` over a filesystem of a pool whose `filesystem_limits` was just enabled | No, by atomos's programs: a full stream is received over an existing filesystem only with `-F` (`lib/libzfs/libzfs_sendrecv.c:4788`, `:4849`: "must specify -F to overwrite it"), and atomos receives with `-u` alone, never `-F` (`pull-a-backup`, `fetch-a-restore`) | Nothing. The test that would meet it is OpenZFS's own, named beside, which atomos does not run. Watched |
| [#12614](https://github.com/openzfs/zfs/issues/12614) | A raw receive under a root whose key was changed with `zfs change-key -i` overwrites the replica's master key; fixed on master, not in 2.4.5 | Only by `change-key -i` | Nothing yet: the stability rules (M19.34, not built) are to refuse it until the pin carries the fix |
| [#19601](https://github.com/openzfs/zfs/issues/19601) | Raw incrementals omit the blocks `zfs rewrite -P` rewrote; fixed on master, not in 2.4.5 | Only by `zfs rewrite -P` | Nothing yet: the stability rules (M19.34, not built) are to refuse it until the pin carries the fix |

## Declared ports

None.

## Hardening

With a db key, the module is signed with it and nothing else: Debian's kernel
accepts a module signed by a certificate in db (its platform keyring), and
atomos's command line has `module.sig_enforce=1` and lockdown, so a module
that is not the build's does not load
([`hardening:modules/signed_only`](hardening.md)). The db key never enters
the sandbox; the compile runs with no network, in a namespace that maps the
person building alone, its toolchain read-only
([decision 0055's amendment of 2026-12-23](../decisions/0055-packages-extracted-and-installed-by-dpkg.md#amendment-2026-12-23-a-recipe-builds-under-one-id-m246)).
Its units are OpenZFS's own, and none of them is enabled by it: what starts
is the [`storage`](storage.md) module's (M19.4) -- its own import, key and
mount units in place of OpenZFS's `zfs-import-*`, `zfs-mount`,
`zfs-load-key` and `zfs-share`, which nothing starts, and `zed`, enabled for
`multi-user.target` and confined by a drop-in of atomos's, under 2.5
(`hardening:confined/zfs-zed.service`). `storage` loads the module at boot
and sets its ARC's most as it loads; the host ID every pool is imported under
is written before any pool by `atomos-pools`
([its host ID](../boot/atomos-pools.md#the-machines-host-id)).

## Tests

| Test | Level | What it proves |
| --- | --- | --- |
| `zfs::tests` (unit) | L1 | One step on a machine with a pool, none without; the result built once and kept, or installed from the store without a build; every refusal says what it was doing; the package ships the signed, compressed modules and what it should, and leaves out what it should; without a db key the modules unsigned, and the package says so; the recipe's commands, its run state in `zed`'s runtime directory among them; the key the same for the same inputs and another for any other (property) |
| `deb::tests` (unit) | L1 | The package's `control` paragraph, its tar headers, its `ar` layout, the same bytes twice |
| `atomos-engine` `tests/facility.rs` | L1 | The environment's packages closed over what they need from the verified indexes, and held to; OpenZFS's own signed list of checksums believed under its key and nothing else; a source from the store or fetched and held to its hash; a result kept and found whole, and one whole result of builds that keep it at once; a step's result kept apart by the key that signed it |
| `tests/zfs_built.rs` (`--features network`) | L3 | A real build against Debian's headers: the signature believed by `openssl cms -verify` with the db certificate alone and refused over a changed module; dpkg installs the package and `depmod` lists `zfs` with `spl`; every library the programs need, by `readelf`, is the package's or a dependency's; no compiler in the image; `zed`, its script and its manual page name `/run/zfs-zed`; a second build in a store of its own makes the same modules byte for byte; a third with another db key builds nothing and signs anew |
| `a_machine_with_a_pool_loads_the_openzfs_its_build_signed` (QEMU) | L4 | Under Secure Boot with only the firmware's keys, `modprobe zfs` loads it, its signer is the db certificate, nothing is tainted as unsigned, and `zpool version` names the same release for the programs and the module |
| `a_machine_whose_power_is_cut_imports_its_own_pool_at_the_next_start_without_force` (QEMU, `crates/atomos-cli/tests/qemu/pools.rs`) | L4 | A machine whose pool was imported and never exported -- its power cut while it ran -- starts again and imports its own pool through ZFS's libraries, without a question and without force, its host ID that of the machine ID on its ESP (roadmap M19.51); and the binding's own tests run on the machine as root where `/dev/zfs` opens -- its library tests, and `crates/atomos-zfs/tests/pooled.rs` on six scratch disks it is started with, five of 4 GiB and one of 32 MiB: each call and each refusal held to what OpenZFS 2.4.5 answers -- a member too small, held or another pool's, a device the search may not open, a scrub cut by an export, a trim waited for while one runs -- and a RAIDZ1 to RAIDZ3 laid out as `zpool create` lays it out (roadmap M0.358) |
| `a_pool_another_host_left_imported_is_refused_and_nothing_of_it_mounted` (QEMU, `crates/atomos-cli/tests/qemu/pools.rs`) | L4 | A pool another host left imported and never exported is refused at the start, never forced: the import unit fails, the pool, its GUID and the other host ID said at the journal's error level, and nothing of it mounted, as the machine's mount table says (roadmap M19.52); each upkeep act and the reserve started without the pool, each failing with OpenZFS's reason, a namesake pool refused as not the machine's, a pool imported read-only refused its room by that reason; the creation without a descriptor for its stop, the import without a watch over `/dev` (root's inotify instances lowered), the pool on a disk made read-only refused by ZFS, and a dataset the import makes refused for want of room (roadmap M0.358) |
| `a_dataset_its_pool_lost_is_said_and_held_and_never_made_again_empty` (QEMU, `crates/atomos-cli/tests/qemu/pools.rs`) | L4 | The pool is created with its record of its datasets and the first start makes each dataset its image names, recorded made; a dataset destroyed, the machine then stopped and started, is said at the next start as the journal's `dataset-missing`, naming the pool and the dataset, and never made again, empty: ZFS lists none, a service that keeps its state there is held, and every other claim holds; the dataset made again by hand passes none of that; nothing is made at a start after the first (the owner's D-20261225-0413-3, roadmap M19.68) |
| `an_update_on_trial_whose_pool_lost_a_dataset_is_kept_and_says_it` (QEMU, `crates/atomos-cli/tests/qemu/pools.rs`) | L4 | The version before an update loses its service's dataset as it stops for the update -- the record still holding it made; the version after, pushed and started on trial, holds the dataset's mount and so the service, says the dataset missing as the journal's `dataset-missing`, passes every check of its boot's assessment and is marked good, never started into the version before: an update does not fall back for a fault of the data (roadmap M19.68; the coordinator's ruling 2 (a) of 2026-12-28; decision 0078) |
| `a_pool_created_during_a_shutdown_is_whole_or_made_anew_and_imported_at_the_next_start` (QEMU, `crates/atomos-cli/tests/qemu/pools.rs`) | L4 | Ctrl-Alt-Del at the console as the first start creates the pool, the reboot it asks for -- laid back in this test's image alone, every image masking it (D-20261229-2358-3): the stop comes while the pool is created, since the act's lines reach the journal as they are said, and takes one of two ends, each checked whole: it waits for the creation, said at the info level, or, where Debian's systemd 257 took the creation for none of its children, kills it right after its `SIGTERM`, named on the console, the process gone by the machine's final kill at the latest (roadmap M24.79); nothing is said at the error level and no unit fails, and the next start finds the pool whole -- made by that start, kept or kept late, never created again -- or makes it anew where the kill came before `zpool_create()` began, and imports it (roadmap M19.58) |
| `a_pool_whose_guid_cannot_be_kept_is_let_go_and_the_next_start_keeps_it` (QEMU, `crates/atomos-cli/tests/qemu/pools.rs`) | L4 | The record on the ESP made read-only: the first start creates the pool and lets it go, said at the error level; asked again under a name a person took, ZFS refuses it for the name, and on a disk saying a physical block of none it is refused naming the file; the record writable again, the next start keeps the pool made as this machine's and never creates it again (roadmap M0.358) |
| `a_raidz_is_refused_short_of_a_disk_imported_without_two_refused_without_all_and_heals` (QEMU, `crates/atomos-cli/tests/qemu/pools.rs`) | L4 | Four disks of 8 KiB physical blocks, one RAIDZ2: a disk short and stopped by Ctrl-Alt-Del while the creation waits -- laid back in this test's image alone, every image masking it --, it ends writing nothing and says so, or is killed at once where Debian's systemd 257 took it for none of its children (roadmap M24.79), each end checked; started so again, the creation finds nothing written, says at the notice level the member it waits for, refuses the pool, writing nothing; created whole, of blocks of 8 KiB (`ashift` 13, `storage:aligned/<pool>` holding); two disks absent, imported degraded and never forced; every disk absent, refused after a minute, and its wait refused by the kernel said at once; all back, resilvered and every claim holding (roadmap M0.358) |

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
OpenZFS is the component this module declares, and its versions may be
skipped freely: [migrations](../build/migrations.md).
