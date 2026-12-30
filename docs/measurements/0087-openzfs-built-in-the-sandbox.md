# 0087 — OpenZFS built in the sandbox

**Date:** 2026-12-12
**Question:** Decision [0054](../decisions/0054-zfs-the-one-filesystem.md)
builds upstream OpenZFS at build time, in the build sandbox, against the
exact Debian kernel the image ships, and signs the module with the
operator's key (roadmap M19.1). Can the sandbox as it is today -- one id,
the owners emulation of [0050](../decisions/0050-owners-as-data.md) --
install the build dependencies and build `zfs.ko`, `spl.ko` and the
userland? How long does it take cold, warm, and from the cache? Which
userland must match the module, is Python still needed, and how is the
module signed?
**Answer:** **Yes, unchanged: the sandbox installs 127 packages (gcc-14,
the headers of `6.12.121+deb13-amd64`, the autotools, OpenZFS's libraries)
into a copy of the image and builds OpenZFS 2.4.5 -- both modules and the
whole userland -- in 115 to 208 seconds on a loaded machine; the step
takes 2 min 26 s to 4 min 02 s, and from the cache nothing: the whole
build is 4.6 s.** The owners emulation answered 2.44 million calls of the
compile, 46 to 136 seconds of its one thread's time, and is what the
sandbox adds: the same commands in a tree under subordinate ids, without
it, took 83.9 s.
A module signed by atomos's own signer is byte for byte what the kernel's
`sign-file` makes. #19012 does not apply: Debian's headers have
`CONFIG_FORTIFY_SOURCE=y`.

---

## Input and hardware

- `atomos` at `ff59798f` (develop) with the spike: the module
  [`crates/atomos-modules/src/zfs.rs`](../../crates/atomos-modules/src/zfs.rs),
  marked as one and compiled only with the feature `zfs-spike`
  (`cargo build --release -p atomos-cli --features zfs-spike`), and
  `Signer::sign_module` in
  [`secure_boot.rs`](../../crates/atomos-engine/src/secure_boot/mod.rs);
  release build.
- **OpenZFS 2.4.5**, released 2026-12-03, the newest of the current stable
  series (2.4; 2.3.9 and 2.2.12 are the older series' newest). Its `META`
  declares `Linux-Minimum: 4.18`, `Linux-Maximum: 7.3`.
  `zfs-2.4.5.tar.gz` (35,165,348 bytes), SHA-256
  `d67b9492c4457e0825fe9265e5a5fd4d7563b0d0a75ca91e5bcf9674f1d3dfec`, as
  `zfs-2.4.5.sha256.asc` names it. Both that file and the detached
  `zfs-2.4.5.tar.gz.asc` verify (`gpg --verify`: `GOODSIG`, `VALIDSIG`)
  against Tony Hutter's release key, RSA 4096, fingerprint
  `4F3B A9AB 6D1F 8D68 3DC2 DFB5 6AD8 60EE D459 8027`, signatures v4 over
  SHA-512. The key came from `keyserver.ubuntu.com`; `keys.openpgp.org`
  serves it without a user id, which GnuPG refuses to import.
- The project: `examples/ci`, machine `runner` (`target: vm`, one pool),
  `outputs: [raw]`, with the tarball beside the configuration. The spike
  module adds one step to a machine with pools.
- The kernel: `linux-image-amd64` and `linux-headers-amd64` at one state of
  the archive name `6.12.121+deb13-amd64` (trixie-security, 6.12.121-1);
  its headers' `.config` has `CONFIG_FORTIFY_SOURCE=y`,
  `CONFIG_MODULE_SIG_ALL=y`, `CONFIG_MODULE_SIG_HASH="sha256"`,
  `CONFIG_MODULE_COMPRESS_XZ=y`, and was built by
  `x86_64-linux-gnu-gcc-14 (Debian 14.2.0-19)` -- the compiler
  `build-essential` installs.
- The reference machine: AMD Ryzen 7 PRO 8700G (16 threads), 60 GiB, NVMe,
  Linux 6.12.121+deb13-amd64, deb.debian.org over the home line. **Not
  idle:** other sessions compiled and ran coverage on it throughout (load
  average 12 to 26 on 16 threads), so the times below are those of a
  loaded host, and differ by a third between runs.
- In this session `NoNewPrivs` is 0, `newuidmap` is installed and
  `/etc/subuid` gives the builder 65,536 ids: the baseline below used them.

## What the step does

One step, `Build OpenZFS 2.4.5 (spike)`, after the kernel's:

1. The image's one kernel, read from `usr/lib/modules/<release>`.
2. The tarball beside the configuration, held to its SHA-256.
3. **The environment**: a copy of the image as the steps before left it,
   and into the copy, through `apt::install` and the same sandbox, the
   build dependencies -- `linux-headers-amd64 build-essential autoconf
   automake libtool pkgconf uuid-dev libblkid-dev libudev-dev libtirpc-dev
   libssl-dev zlib1g-dev libaio-dev libcurl4-openssl-dev libpam0g-dev
   libelf-dev python3`: 127 packages, 118.6 MiB fetched. The headers'
   release is checked against the image's kernel.
4. One sandbox run of five fixed commands, no shell:

   ```sh
   tar --no-same-owner -xzf /usr/src/atomos-zfs/zfs-2.4.5.tar.gz -C /usr/src/atomos-zfs
   env -C /usr/src/atomos-zfs/zfs-2.4.5 ./configure --prefix=/usr --sysconfdir=/etc \
     --localstatedir=/var --bindir=/usr/bin --sbindir=/usr/sbin \
     --libdir=/usr/lib/x86_64-linux-gnu --with-config=all \
     --with-linux=/usr/src/linux-headers-6.12.121+deb13-common \
     --with-linux-obj=/usr/src/linux-headers-6.12.121+deb13-amd64 \
     --with-udevdir=/usr/lib/udev --with-mounthelperdir=/usr/sbin \
     --with-systemdunitdir=/usr/lib/systemd/system \
     --with-systemdpresetdir=/usr/lib/systemd/system-preset \
     --with-systemdgeneratordir=/usr/lib/systemd/system-generators \
     --with-systemdmodulesloaddir=/usr/lib/modules-load.d \
     --enable-systemd --disable-sysvinit --disable-pyzfs
   make -s -C /usr/src/atomos-zfs/zfs-2.4.5 -j16
   make -s -C /usr/src/atomos-zfs/zfs-2.4.5 install DESTDIR=/usr/src/atomos-zfs/out
   rm -rf /usr/src/atomos-zfs/zfs-2.4.5 /usr/src/atomos-zfs/zfs-2.4.5.tar.gz
   ```

   Environment: `PATH`, `LC_ALL=C.UTF-8`, `LANG`, `KBUILD_BUILD_USER` and
   `KBUILD_BUILD_HOST` fixed, and the build's `SOURCE_DATE_EPOCH`.
5. What `make install` put under `out/` is copied into the image: the
   modules into `usr/lib/modules/6.12.121+deb13-amd64/extra/`, the
   programs, the libraries and `/etc/zfs`. **108 files, 44.1 MB.** Not the
   units, `udev` rules and presets: a module writing where a package's
   units live is refused by §12a's check (run 2 below found it), so those
   come with the `.deb` of M19.2.

The image never holds the compiler: the environment is a separate tree,
thrown away with the step.

## Times

`atomos build runner --cache <own> -o <own> -y -v`, wall time from the
shell; the step's own phases from the `-v` log.

| Run | Cache | Whole build | The step | Its environment (ask, fetch, install) | Compile run | Emulation's thread |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | none | failed after 241.7 s (placing `lib/modules`, fixed) | 2 min 31 s to the failure | 36.0 s, of it 12.1 s asking and fetching 118.6 MiB | 115.1 s | 45.8 s for 2,442,474 calls |
| 2 | earlier steps cached, packages kept | failed after 149.1 s (§12a: a unit, fixed) | 2 min 26 s to the failure | 32.0 s | 114.8 s | 47.8 s for 2,442,264 |
| 3 | earlier steps cached, packages kept | 155.5 s | 2 min 26 s | 29.3 s | 117.1 s | 48.6 s for 2,442,387 |
| 5 | packages kept, no step | 251.2 s | 3 min 08 s | 30.1 s | 158.3 s | 73.6 s for 2,442,480 |
| 6 | none, under the heaviest load (26) | 336.6 s | 4 min 02 s | 34.3 s | 207.7 s | 136.4 s for 2,442,359 |
| 4, 4b | everything | **4.59 s, 4.57 s** | from the cache | -- | -- | -- |

Of the environment's 29 to 36 seconds, about 8 are the step's first
sandbox run -- apt asked what it would fetch, over a tree of 43,851 paths
-- and 21 to 24 are dpkg installing 127 packages. Taking the result out and placing it in the image
is under 0.1 s.

**What the emulation answered during the compile** (run 1): `fstat`
1,592,024, `newfstatat` 564,371, `exit_group` 45,292, `openat` 31,616,
`execve` 30,721, the four `get*id` 96,069, `unlinkat` 14,986, `mkdir`
12,647, `vfork` 4,132 -- every one passed the one answering thread.

### Without the emulation

The same packages and the same commands in a trixie tree `mmdebstrap`
made under subordinate ids (`--mode=unshare`, mmdebstrap 1.5), the build
run in its `customize-hook`, timed inside
(`/tmp/.../scripts/baseline.sh`, reproduced below):

| | configure | make -j16 | make install | together |
| --- | --- | --- | --- | --- |
| Under subordinate ids, no emulation (load average 18 to 20) | 27.6 s | 48.8 s | 7.5 s | **83.9 s** |
| atomos's sandbox, run 1 (load 12) | | | | 115.1 s, with unpacking and removing the tree |
| atomos's sandbox, run 3 | | | | 117.1 s |

The sandbox's own work around the run -- writing the tree out, reading the
upper layer back -- is a second or two here, since the build tree is
removed before it is read back; the difference is the emulation. It grows
with the load: its one thread competes for a processor with sixteen
compilers, and every `fstat` of every compiler waits for it (run 6).

What came out (the baseline's `out/`, 135 MiB):

- `lib/modules/6.12.121+deb13-amd64/extra/zfs.ko.xz` and `spl.ko.xz`,
  **compressed by Kbuild and unsigned**: no signature trailer, because
  Kbuild's attempt to sign them failed (below). `zfs.ko` is 103 MiB
  uncompressed, almost all of it debugging information: with
  `strip --strip-debug` it is 11.9 MB, 1.8 MB as `.xz` (`spl.ko` 4.6 MB,
  0.35 MB, 57 kB); Debian's `btrfs.ko.xz` is 0.78 MB.
- `usr/sbin`: `zpool zfs zed zdb zinject zstream zstreamdump zhack ztest
  mount.zfs fsck.zfs zgenhostid zfs_ids_to_path`; `usr/bin`: `zvol_wait
  raidz_test` and the four Python scripts; `usr/libexec/zfs`:
  `zed.d`, `zpool.d`, `zfs_prepare_disk`, `zpool_influxdb`.
- `usr/lib/x86_64-linux-gnu`: `libzfs.so.7`, `libzfs_core.so.3`,
  `libzpool.so.7`, `libnvpair.so.3`, `libuutil.so.3`,
  `libzfsbootenv.so.1`, and `security/pam_zfs_key.so`.
- 18 units and timers (`zfs-import-cache.service`, `zfs-zed.service`,
  `zfs-scrub@.service` and its monthly and weekly timers, `zfs-trim@`, ...),
  three `udev` rules (`60-zvol`, `69-vdev`, `90-zfs`), presets and a
  generator; and 41 MiB of the test suite under `usr/share/zfs`.

The script, run as `baseline.sh zfs-2.4.5.tar.gz <out>` with `$PKGS` the
step's seventeen packages:

```sh
mmdebstrap --mode=unshare --variant=apt --include="$PKGS" \
  --components="main contrib non-free non-free-firmware" \
  --customize-hook="copy-in $TARBALL /usr/src" \
  --customize-hook='chroot "$1" sh -ec "<the five commands above, each timed with date +%s.%N>"' \
  --customize-hook='copy-out /usr/src/out <dir>' trixie "$OUT"
```

Its last hook, copying `sign-file` out, failed on a path, which is why
mmdebstrap exited 25 after the build had finished; `sign-file` was taken
from the `linux-kbuild` package in the pool instead.

## The userland

- **Everything that speaks to the module must be of the same build.**
  `libzfs` talks to `/dev/zfs` through `ioctl`s carrying `zfs_cmd_t`, a C
  structure compiled into both sides (`include/sys/zfs_ioctl.h`), and
  nvlists whose keys change between releases; nothing refuses a mismatch
  at run time -- `zfs version` prints `zfs-2.4.5` and `zfs-kmod-2.4.5` side by
  side and leaves it there. `zpool`, `zfs`, `zed`, `zdb`, `zinject`,
  `zstream`, `zhack`, `mount.zfs`, `fsck.zfs`, `zgenhostid`,
  `zfs_ids_to_path` and `zvol_wait`, and the libraries `libzfs`,
  `libzfs_core`, `libnvpair`, `libuutil`, `libzpool` (the kernel's code
  in user space, for `zdb` and `ztest`) and `libzfsbootenv` therefore come
  from the same `make` as `zfs.ko` and `spl.ko`, as decision 0054 has
  it; the step builds them in the same run at no extra cost.
- They link Debian's libraries (§3): `libssl3t64`, `zlib1g`, `libuuid1`,
  `libblkid1`, `libudev1`, `libtirpc3t64`, and optionally `libcurl4t64`
  (`keylocation=https://`) and `libpam0g` (`pam_zfs_key`), all in trixie.
- **Python is not needed.** In 2.4.5 only four scripts are Python --
  `zarcsummary`, `zarcstat`, `dbufstat`, `zilstat` (`cmd/Makefile.am`,
  `if USING_PYTHON`) -- plus `pyzfs`, which the step does not build. The
  rest of the userland is C and `/bin/sh`. Debian's own `zfsutils-linux`
  (2.3.9 in trixie) *depends* on `python3` for those scripts, which is
  why the question arose; atomos ships no Debian ZFS package, so §12a
  forbids nothing by leaving it out. Everything the scripts print is read
  from `/proc/spl/kstat/zfs/` (`arcstats`, `dbufs`, `zil`), which the
  health and monitoring of M7 read directly.

## Signing

`Signer::sign_module` (spike, in
[`secure_boot.rs`](../../crates/atomos-engine/src/secure_boot/mod.rs)) signs
with the db key the build already reads for the UKI --
`atomos.project.keys/<machine>/secure-boot-db.key` (PKCS #8, RSA) and
`secure-boot-db.crt` beside it ([the CLI](../../manual/src/concepts/the-keys-of-a-build.md#signed-for-secure-boot));
today that directory is the project's keys, not the vault, and moving it
into the vault is decision 0057's. The format is the kernel's
(`include/linux/module_signature.h`): the module, a detached PKCS #7
`SignedData` without certificates or signed attributes, the signer by
issuer and serial number, RSA PKCS #1 v1.5 over the module's SHA-256; then
`struct module_signature` (`id_type` 2, the length big-endian) and
`~Module signature appended~\n`. Built on the DER writer the UKI's
Authenticode signature already uses, through OpenSSL; no program is run.

- `openssl_believes_a_module_the_db_key_signs_and_nothing_else` (an
  oracle test, `--ignored`): `openssl cms -verify` accepts the signature
  over the module and refuses it over the module with one bit changed.
- `a_module_is_signed_byte_for_byte_as_sign_file_signs_it`: Debian's
  `sign-file` from `linux-kbuild-6.12.121+deb13`, given the same key and
  module, makes **the same bytes** -- PKCS #1 v1.5 is deterministic.

```sh
ATOMOS_SIGN_FILE=.../usr/lib/linux-kbuild-6.12.121+deb13/scripts/sign-file \
  cargo test --release -p atomos-engine --test secure_boot -- --ignored module
```

Three things follow for M19.2:

- **Sign, then compress.** The kernel checks the signature over the
  decompressed module; Debian's modules are `.ko.xz`. atomos links liblzma
  already.
- **Not through `modules_install`.** Debian's headers set
  `CONFIG_MODULE_SIG_ALL=y` and `CONFIG_MODULE_SIG_KEY="output/signing_key.pem"`,
  so OpenZFS's `make install` runs `sign-file` on each module against a
  key that is not there; it fails with an OpenSSL error and goes on,
  leaving the modules unsigned. The recipe should take `module/zfs.ko`
  and `module/spl.ko` from the build tree itself.
- **Which key.** Debian's platform-keyring patch accepts a module signed by
  any certificate in db. A module key of its own would be a second
  certificate to enrol per machine with no gain under
  `lockdown=integrity`, where a module and the UKI are both the kernel's
  equals; the db key per machine keeps one enrolment and the existing
  check of key against certificate. That it loads is the acceptance
  test's to show (below).

## The production recipe (M19.2)

The spike became the `zfs` module, no feature gate
([the module's page](../modules/zfs.md)): the release pinned by version,
SHA-256, size and release key by fingerprint, the signed list of checksums
verified in Rust; the environment made from the **base image** -- not the
image as the steps before left it -- with the build's verified indexes,
under subordinate ids (the emulation is gone, decision 0055), held to its
packages; `make install-strip`, `strip --strip-debug` of the two modules from
the build tree; signed with the db key, xz-compressed, and installed as
`atomos-openzfs`, a `.deb` atomos writes, by dpkg. No `python3` in the
environment: `configure` finds none and builds no Python scripts.

**The key of the result** is SHA-256 over, each length-prefixed: the
module's epoch, `2.4.5`, the tarball's SHA-256, the kernel's release, and
each package of the environment as `name version architecture sha256` from
the verified indexes -- the closure of the recipe's packages over what they
depend on, the base's packages at the archive's version. The archive's state
is not in it, nor the db key: a step whose own key changed takes the kept
result and signs it anew.

Measured with `tests/zfs_built.rs` (`cargo test -p atomos-modules --features
network --test zfs_built`, a debug build of atomos), a whole image of a
`vm` with one pool each time, on the reference machine under the same kind
of load (load average 15 to 22):

| Build | Store | Whole build |
| --- | --- | --- |
| Cold: base image, packages, compile | its own, downloads shared | **219 s, 252 s** |
| Cold again | another of its own | 198 s, 222 s |
| Another db key, the same kernel | the first | **28.1 s**: the step runs again -- its environment made and held, the module taken from the store, signed anew, packaged and installed -- and compiles nothing |

The difference between a cold build and the kept result, some three
minutes, is the compile and the environment's first fetch: the step that
takes the kept result still makes and checks its environment, which is most
of its 28 s. The numbers are whole builds of a test, a debug build of
atomos on a loaded machine; the step's own phases are in its `-v` line
(`zfs: OpenZFS 2.4.5 for <kernel>, built in ... s`).

**Reproducibility: the same.** The two cold builds, in stores of their own,
made `zfs.ko` and `spl.ko` byte for byte the same -- after
`strip --strip-debug`, signed with the same key (RSA PKCS #1 v1.5 is
deterministic) -- with `SOURCE_DATE_EPOCH` the release's date and
`KBUILD_BUILD_USER` and `_HOST` fixed. What makes it hold: Kbuild writes no
date into a module with those set, the build path is the same
(`/usr/src/atomos-zfs/zfs-2.4.5`) in every sandbox, and the debugging
information -- which carries more paths -- is stripped.

What the test held the result to, each by a program other than atomos:
`openssl cms -verify` believes each module's PKCS #7 over the module with the
db certificate alone, and refuses it with one bit of the module changed;
dpkg installs the package and `depmod`, from its `postinst`, lists
`extra/zfs.ko.xz: extra/spl.ko.xz`; `readelf` finds every library a program
or a library of the package needs in the package or in a package it depends
on; and the image holds no `gcc`, no `make` and no build tree.

## What this machine cannot show

- **Loading.** Whether Debian's kernel loads the signed module under
  `module.sig_enforce=1` and Secure Boot with only the operator's and
  Microsoft's keys in db is a boot: QEMU with OVMF and enrolled keys, or
  the test laptop. QEMU is not started on this machine.
- **The subordinate-id path of 0055** is shown only by the baseline: in
  this session `newuidmap` works; where `no_new_privs` is set, today's
  sandbox builds this step as above, and the sandbox of 0055 would build it
  only from the cache.
- **Reproducibility** of two builds is shown above (M19.2); of two
  build machines, which the global cache of 0056's refinement needs, not
  yet.

## Conclusion

- **Today's sandbox builds OpenZFS against the image's kernel, unchanged.**
  Nothing in the owners emulation failed for a compiler, `make` or Kbuild,
  and nothing it does not answer was reached.
- **A build without a cache hit pays two and a half to four minutes** on
  this machine under load, most of it the compile; the emulation's single
  thread answered 2.4 million calls in 46 to 136 s of it, which decision
  0055's subordinate ids remove: the same compile took 84 s without it.
  Built as decision 0056 has it -- the environment cached apart, keyed by
  its own packages -- a new kernel costs the compile alone.
- **From the cache it costs nothing**: a whole build in 4.6 s. The key
  should be (kernel release and ABI, OpenZFS version and tarball hash, and
  the environment's packages with versions and checksums -- gcc-14 and the
  headers included); the spike's step key is the archive's whole state,
  correct but rebuilt by any security update to any package.
- **One build makes the module and its userland**, and Python stays out
  of the image. The `.deb` of M19.2 should carry the stripped modules, the
  programs a machine runs (`zpool`, `zfs`, `zed` and its `zed.d`, `zdb`,
  `zinject`, `zstream`, `mount.zfs`, `fsck.zfs`, `zgenhostid`,
  `zfs_ids_to_path`, `zvol_wait`, `zfs_prepare_disk`), the libraries, the
  units and `udev` rules -- not `ztest`, `raidz_test`, `zhack`, the test
  suite, the headers or the Python scripts.
- **Signing is in Rust, byte for byte the kernel's**, with the db key.
