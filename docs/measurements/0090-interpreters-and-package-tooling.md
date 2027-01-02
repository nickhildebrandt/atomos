# 0090 — The interpreters an image carries, and its package tooling

**Date:** 2026-12-13
**Question:** Which interpreters and language runtimes reach an atomos
image without being needed there, what do they cost in size and in
exposure, and where should atomos write a small program of its own in
Rust instead? And -- the owner's direction of 2026-12-13, by voice -- since
atomos settles every package at build time, what do apt, dpkg, debconf,
Perl and the package database weigh in each image, what still needs them
when the machine runs, and how does the engine take them out?
**Answer:** **The server and kiosk images carry no Python, no Tcl, Lua,
Ruby, Node.js or Guile, and Perl only as Debian's Essential `perl-base`
(11.5 MB on disk). Python, full Perl, Lua and LLVM reach the release
runner because its configuration asks for the packages that need them.
apt, dpkg, debconf, ucf, adduser, Perl and the package database are
28.7 to 34.3 MB on disk in each of the four example images, and 7.2 to
8.1 MB of each compressed root filesystem -- 4.0 % of the `ci` runner's,
1.4 % of the kiosk's -- held in memory for the machine's life. Nothing on a
running machine needs them except two things: Debian's
`console-setup.service` runs Perl (`ckbcomp`) at every boot, because every
time stamp in the image is 0 and the cached keymap never looks newer than
its configuration; and six families of atomos's own claims ask dpkg's
database. Both are replaceable, and the removal is one finishing step
after the last reader of the database.** OpenZFS's Python statistics
scripts are in no image: `atomos-openzfs` ships 157 paths and none is
Python. The shell stays: OpenZFS's 16 `zed` scripts, about 130 programs of
Debian's and two to eight of atomos's own units in every image run
`/bin/sh`.

**Not reproducible:** the `laptop` image's answers: its input is the test
laptop's configuration, a person's machine's, which is not public.

---

## Input

- `atomos` at `a3c6499e` (develop), release build
  (`cargo build --release --bins`, 1 min 57 s, `NoNewPrivs` 0, subordinate
  ids from `/etc/subuid`).
- Four example images, built for this measurement, from copies of the
  examples outside the repository so that no lock list was left behind:

  | Image | Configuration | Packages | Root filesystem (atomos) |
  | --- | --- | --- | --- |
  | `runner` | `examples/ci`, `target: vm`, one pool | 171 | 181,151,533 bytes |
  | `files` | `examples/office`, one pool of two disks | 189 | 222,235,206 bytes |
  | `gw01` | `examples/office`, gateway: PPPoE, dnsmasq, `vim`, `tcpdump`, a person's account | 224 | 249,192,845 bytes |
  | `kiosk01` | `examples/lobby`, Weston and Chromium, network boot, with a settings file binding its one network | 437 | 571,698,491 bytes |

- The release runner's image, `laptop`: QA's stage 3 machine (its
  configuration is the test laptop's), the `laptop.efi` its release loop
  built at 2026-12-12 20:42 from develop of that day, 603 packages,
  794,220,948 bytes. It was not built again: its configuration
  asks for build tools, Python and Perl by name, so it answers only what
  the explicit packages pull, which a day's develop does not change.
- Debian trixie at the archive state of 2026-12-13, kernel
  `6.12.121+deb13-amd64`, OpenZFS 2.4.5 as `atomos-openzfs`.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GiB, NVMe; Debian 13. Not idle:
other sessions compiled throughout (load average 11 to 15). Nothing here
is a time except the one in [Perl at every boot](#perl-at-every-boot).

## Method

No machine was booted: the test laptop runs stage 3's machines. Every
answer is read from the image's own root filesystem, the squashfs inside
the UKI's initramfs.

```sh
# 1. Build (each in its project's copy; kiosk01 with its network bound).
nice -n 19 target/release/atomos build runner -o out/runner -y
nice -n 19 target/release/atomos build gw01 -o out/gw01 -y
nice -n 19 target/release/atomos build files -o out/files -y
printf 'hostname: kiosk01\n\nnetworks:\n  - name: office\n    port: 52:54:00:12:34:56\n    tagged: false\n' > kiosk.settings.yaml
nice -n 19 target/release/atomos build kiosk01 --settings kiosk.settings.yaml -o out/kiosk01 -y
# runner's UKI from its raw disk's ESP:
7z e -so out/runner.img '0.EFI System.img' > esp.img && 7z e -so esp.img EFI/BOOT/BOOTX64.EFI > out/runner.efi

# 2. The root tree of a UKI: its .initrd section is one uncompressed cpio
#    holding rootfs.squashfs.
objcopy -O binary --only-section=.initrd out/gw01.efi initrd
cpio -id rootfs.squashfs < initrd
unsquashfs -q -d gw01/root rootfs.squashfs

# 3. Every executable regular file's first line, outside dpkg's own
#    directory and inside it (the maintainer scripts), grouped by interpreter;
#    each path's package from var/lib/dpkg/info/*.list.
find gw01/root -type f -perm /111 ! -path '*/var/lib/dpkg/info/*' \
  -exec sh -c 'head -c2 "$1" | grep -q "#!" && head -n1 "$1"' _ {} \; | sort | uniq -c

# 4. Programs that embed an interpreter: every ELF's NEEDED entries.
find gw01/root -type f -exec readelf -dW {} + 2>/dev/null | grep NEEDED |
  grep -E 'lib(perl|python3|lua|luajit|tcl|ruby|guile|mozjs|LLVM|node|gjs)'

# 5. The weight of a set, compressed as atomos compresses (zstd at level 15,
#    128 KiB blocks): the tree packed whole and packed without the set's
#    paths. The set: every path the packages' own .list files name (with
#    /bin, /sbin and /lib read as /usr/bin, /usr/sbin, /usr/lib, as the
#    merged /usr has them) and the places named below.
mksquashfs gw01/root x.sqfs -comp zstd -Xcompression-level 15 -b 131072 \
  -no-xattrs -all-root -noappend [-ef set.list]
```

The dependency chains come from the image's own `var/lib/dpkg/status`:
each `Pre-Depends`, `Depends` and `Recommends` resolved against what is
installed (a virtual package through its provider), and the shortest
chain from a package nothing depends on, or from one the configuration
names, down to the interpreter.

mksquashfs is not atomos's writer; packed whole, it lands within 0.06 % of
atomos's own size for every image (`runner` 181,207,040 bytes against
181,151,533), so the differences between its two runs are the sets'
weights as atomos would pack them.

The sets weighed:

| Set | Packages | Places besides |
| --- | --- | --- |
| apt | `apt`, `libapt-pkg7.0`, `debian-archive-keyring`, `sqv`, `gpgv` | `/var/lib/apt`, `/etc/apt`, `/var/cache/apt`, `/var/log/apt` |
| Perl | `perl-base`, `perl`, `perl-modules-5.40`, `libperl5.40`, `liblocale-gettext-perl`, `libtext-charwidth-perl`, `libtext-iconv-perl`, `libtext-wrapi18n-perl` | -- |
| package management | the apt set, `dpkg`, `debconf`, `debconf-i18n`, `libdebconfclient0`, `ucf`, `adduser` | the apt set's, `/var/lib/dpkg`, `/etc/dpkg`, `/var/cache/debconf`, `/var/lib/ucf`, `/usr/share/bug`, `/usr/share/lintian` |
| tooling | package management and Perl | the same |
| initramfs tools | `initramfs-tools`, `-core`, `-bin`, `klibc-utils`, `libklibc`, `dracut-install`, `linux-base`, `cpio` | `/etc/initramfs-tools`, `/usr/share/initramfs-tools` |

`init-system-helpers` (78 KB) is in no set: it is Essential and holds
`service`, which a person at the console may type.

## The interpreters, image by image

Size on disk is the bytes of the package's regular files in the image, as
its `.list` names them.

### The four example images

| Runtime | runner | files | gw01 | kiosk01 | Pulled by | Called at run time by |
| --- | --- | --- | --- | --- | --- | --- |
| `dash` (`/bin/sh`) | 0.13 MB | same | same | same | Essential | 130 to 157 programs; OpenZFS's 16 `zed` scripts; atomos's own units ([below](#atomoss-own-shell)) |
| `bash` | 1.34 MB | same | same | same | Essential | every account's login shell (`root`; `nick` on `gw01`); `ldd`, `tzselect`, `chrony-helper`; 10 programs |
| `mawk` | 0.19 MB | same | same | same | `base-files` Pre-Depends `awk` | Debian's shell programs |
| `perl-base` | 11.48 MB, 618 files | same | same | same | Essential, Priority required, from `debian:trixie-slim`; declared by `liblocale-gettext-perl` and `libtext-charwidth-perl` (debconf's), which no package needs at run time | 32 to 36 programs, of which one runs: `ckbcomp`, at every boot ([below](#perl-at-every-boot)) |
| `libllvm19` (a JIT) | -- | -- | -- | 129.7 MB | `weston` → `libgbm1` → `mesa-libgallium` | Mesa's `libgallium`: llvmpipe and the AMD shader compiler, in Weston and Chromium |
| Python | -- | -- | -- | -- | -- | `/usr/bin/routel` (iproute2) names `python3` and fails |
| Tcl, Lua, Ruby, Node.js, Guile, gawk, busybox | -- | -- | -- | -- | -- | -- |

`busybox-static` is in every initramfs and in no root filesystem
([Q-094](../QUESTIONS.md)): a shell that exists only before the root is
entered, and only for `atomos.rescue`.

### The release runner

| Runtime | Size on disk | Pulled by |
| --- | --- | --- |
| `perl`, `perl-modules-5.40`, `libperl5.40` | 0.85 + 19.59 + 29.62 MB | `git` → `perl`; `linux-perf` → `libperl5.40`; `dpkg-dev` (`build-essential`) |
| `python3.13` and its standard library | 6.90 + 0.82 + 5.38 + 8.87 + 7.51 MB (`libpython3.13`, for `perf`) | asked for: `python3`, `python3-jinja2`, `python3-virt-firmware`, `ssh-audit`; `linux-perf` |
| `liblua5.4-0` | 0.57 MB | `nmap`, `libwireshark18` |
| `libllvm19` | 129.7 MB | `clang`, `lld`, `llvm`; and `postgresql-17`, `mesa-libgallium` |
| `busybox-static` | 2.09 MB | asked for: the sandbox's tests run it |

Every one is asked for by the configuration or needed by a program it asks
for: the runner builds atomos. 114 Perl programs, 41 Python ones.

### Scripts by interpreter

| Interpreter | runner | files | gw01 | kiosk01 | laptop |
| --- | --- | --- | --- | --- | --- |
| `sh`, programs | 130 | 130 | 157 | 131 | 260 |
| `sh`, maintainer scripts | 159 | 174 | 216 | 218 | 386 |
| `perl` | 32 | 32 | 36 | 34 | 114 |
| `bash` | 10 | 10 | 10 | 10 | 117 |
| `nft -f` | 7 | 7 | 7 | 7 | 7 |
| `python3` | 1 (dangling) | 1 | 1 | 1 | 43 |
| `make -f` | 1 | 1 | 1 | 1 | 2 |

The 32 Perl programs of the `ci` image, by what runs them:

| Programs | Package | When they run |
| --- | --- | --- |
| `debconf`, `debconf-*`, `dpkg-preconfigure`, `dpkg-reconfigure`, `fix_db.pl`, `frontend` | debconf | maintainer scripts |
| `deb-systemd-helper`, `deb-systemd-invoke`, `update-rc.d` | init-system-helpers | maintainer scripts |
| `linux-check-removal`, `linux-run-hooks`, `linux-update-symlinks`, `linux-version` | linux-base | the kernel's maintainer scripts |
| `pam-auth-update`, `pam_getenv` | libpam-runtime | maintainer scripts |
| `ucfq`, `/usr/lib/dpkg/methods/apt/setup`, `adduser`, `deluser` | ucf, apt, adduser | maintainer scripts; a person |
| `kbdnames-maker` | keyboard-configuration | its `config` script |
| `c_rehash`, `CA.pl`, `tsget.pl` | openssl | a person |
| `grog` | groff-base | a person |
| two examples under `/usr/share/doc` | adduser, passwd | never |
| **`ckbcomp`** | console-setup | **`console-setup.service`, at every boot** |

`gw01` adds `helpztags` (vim), `update-locale` and `validlocale`
(locales, build time) and a `ppp` example; the kiosk the two of locales.

## The package tooling

### What it weighs

On disk, bytes of regular files:

| Image | apt..adduser, Perl (files) | `/var/lib/dpkg` | of it `info/` | `/usr/share/doc` | of it `copyright` |
| --- | --- | --- | --- | --- | --- |
| runner | 28,735,594 (1,815) | 8,079,197 | 7,702,945 | 8,893,662 | 2,156,036 |
| files | 29,405,088 (1,908) | 8,747,107 | -- | 10,864,619 | 3,335,741 |
| gw01 | 30,156,080 (2,102) | 9,492,073 | -- | 12,301,621 | 3,723,246 |
| kiosk01 | 34,298,575 (3,088) | 13,620,249 | 12,767,110 | 22,864,311 | 7,074,395 |
| laptop | -- | 15,194,613 | -- | 53,378,336 | 7,617,281 |

Of the packages, on every image: `perl-base` 11,478,504; `libapt-pkg7.0`
2,588,603; `apt` 2,209,545; `sqv` 1,876,230; `dpkg` 1,385,165; `adduser`
340,411; `debian-archive-keyring` 262,165; `debconf` 226,734; `ucf`
89,008.

Compressed, the root filesystem packed whole minus packed without the set:

| Image | Whole | apt | Perl | Package management | Tooling | Initramfs tools | Tooling and initramfs tools |
| --- | --- | --- | --- | --- | --- | --- | --- |
| runner | 181,207,040 | 2,785,280 | 2,076,672 | 5,222,400 | **7,249,920 (4.0 %)** | 401,408 | 7,692,288 (4.2 %) |
| files | 222,363,648 | 2,818,048 | 2,072,576 | 5,296,128 | **7,368,704 (3.3 %)** | 425,984 | 7,806,976 (3.5 %) |
| gw01 | 249,253,888 | 2,801,664 | 2,076,672 | 5,451,776 | **7,524,352 (3.0 %)** | 520,192 | 8,036,352 (3.2 %) |
| kiosk01 | 571,895,808 | 2,830,336 | 2,076,672 | 6,004,736 | **8,081,408 (1.4 %)** | 446,464 | 8,491,008 (1.5 %) |
| laptop | 794,316,800 | -- | -- | 6,742,016 (0.85 %) | -- (`git` needs Perl) | 479,232 | -- |

The root filesystem stays in the initramfs, in memory, for the machine's
life ([Q-041](../QUESTIONS.md)): a byte taken from it is a byte of memory
on every machine.

### The state the build leaves

| Image | Packages, and their state | Triggers not run | Maintainer files in `info/` |
| --- | --- | --- | --- |
| runner | 171, all `install ok installed` | none (`triggers/Unincorp` empty) | 58 `postinst`, 27 `preinst`, 27 `prerm`, 44 `postrm`, 7 `config`, 15 `templates` |
| files | 189, all installed | none | 63, 32, 28, 48, 7, 15 |
| gw01 | 224, all installed | none | 76, 39, 36, 60, 9, 17 |
| kiosk01 | 437, all installed | none | 78, 39, 38, 58, 9, 17 |
| laptop | 603, all installed | none | 135, 66, 83, 93, 15, 25 |

Every trigger has run and no package is half done when the build ends: the
database has nothing left to do.

### What reads it while the machine runs

Every regular file under `/usr/bin`, `/usr/sbin`, `/usr/lib`,
`/usr/libexec`, `/etc` and `/usr/share` (but Perl's, documentation,
manuals and translations) outside the tooling's packages, searched for
`/var/lib/dpkg`, `dpkg-query`, `/var/lib/apt`, `debconf` and `apt-get`:

| File | Package | What it is |
| --- | --- | --- |
| `/usr/sbin/pam-auth-update` | libpam-runtime | a maintainer script's tool (Perl) |
| `/usr/sbin/update-passwd` | base-passwd | a maintainer script's tool |
| `/usr/bin/linux-check-removal` | linux-base | the kernel's `prerm` |
| `/usr/share/initramfs-tools/hooks/udev` | udev | an initramfs-tools hook, which no atomos build runs |
| `/usr/sbin/policy-rc.d` | none | Docker's base image's ([below](#a-file-of-dockers)) |
| `/etc/apt/apt.conf.d/99-atomos.conf` | none | atomos's own apt settings |
| `/usr/bin/install`, `/etc/ld.so.cache`, a vim syntax file | coreutils, -, vim-runtime | the word in a help text, a library's name, a highlighter |

No unit, `udev` rule or timer of the four images starts a package tool:
the only units naming `start-stop-daemon` are `man-db`'s cron files, which
end at once where systemd runs. `/etc/cron.daily/apt-compat` and
`/etc/cron.daily/dpkg` are the apt and dpkg packages' own and go with them.

Within atomos, what asks the database on a running machine is the claims
of [the test](../../manual/src/concepts/how-a-machine-is-tested.md), and only they:

| Claims | Where | What they ask |
| --- | --- | --- |
| `packages:installed/<name>`, `packages:none_half_installed` | `atomos_config::expectations::packages` | `dpkg-query -W`, and every status line through `sh` |
| `packages:listed/<name>` | the same | `/var/lib/dpkg/status` contains `Package: <name>` |
| the microcode and firmware claims | `expectations::base` | `dpkg-query` |
| a service's package | `expectations::services` | `dpkg-query` |
| a driver's keystone package | `expectations::drivers` | `dpkg-query` |
| `libnss-systemd` | `expectations::nss` | `dpkg-query` |
| the snakeoil certificate's owners | `expectations::hardening` | `dpkg-query` for `ssl-cert` |

Their breakers (`in_dpkg`) edit `/var/lib/dpkg/status` with `sed`.

The vulnerability scans (M0.34, M4.3, M9.15, M17.10) read the SBOM each
build writes, not a device's database; the update path replaces the whole
image ([Q-319](../QUESTIONS.md)), never a package in place; Q-398's
notices read the finished tree at build time, and deb-systemd-helper's
record, which it keeps so that an upgrade does not enable a unit again,
has no upgrade left to guard on a machine that never runs dpkg. There is
no `needrestart`, `debsecan`, `unattended-upgrades` or
`apt-listchanges` in any image.

### Where the engine has it

`atomos_engine::build` ends: `deliver::take_the_kernel` (already a
package's file taken out of the tree: `/boot/vmlinuz`, Q-041), `fit_out`,
the audit (`audit::fit_to_ship`), the inventory -- `manifest::installed`,
which reads `var/lib/dpkg/status` for the record and the SBOM -- the
warnings, then `packed`. Q-398's notices (`disabled::notices`) and the
integrity check (`integrity`) read the database before. The inventory is
the last reader; between it and `packed`, `assembled.rootfs` is data, and
taking paths out of it changes no cached step: every step's result is
upstream.

There is no mechanism today that takes anything else out after the build.
What forbids it is written: [CONTRIBUTING §12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians),
"nothing a package ships is removed from the image", and
[§12c](../../CONTRIBUTING.md#12c-the-minimal-standard-and-only-additions),
"nothing is removed from what Debian gives us". Both are about a machine
that stays a Debian machine whose packages can be verified and upgraded;
the owner's direction of 2026-12-13 ends that for the package tooling, and
both paragraphs are to say so. [Decision
0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md) and
M15.21 already plan "no apt in the image"; dpkg, debconf, Perl and the
database are new.

### A file of Docker's

`/usr/sbin/policy-rc.d`, owned by no package, is in every image: Docker's
`exit 101`, which `debian:trixie-slim` carries so that `invoke-rc.d`
starts no daemon while a container is built. atomos's build relies on it
without saying so -- a package with an init script and no running systemd
would otherwise start its daemon inside the sandbox -- and nothing in the
repository names it. It is not a bug to fix by deleting it: M15.28's base
from the extractor will not have it, and the guarantee has to be atomos's
own, written before the first package step and taken out with the tooling.

## Perl at every boot

`console-setup.service`, which the `keyboard` module enables on every
image, runs `/lib/console-setup/console-setup.sh`. It calls `setupcon
--save` unless `cached_setup_terminal.sh` is newer than
`/etc/default/keyboard`, and `setupcon` compiles the keymap with
`ckbcomp`, a Perl program, unless the cached keymap is newer than the
configuration. Every time stamp in an atomos image is 0, so neither is
newer, and the keymap is compiled again at every boot and written over the
cached one in the writable layer. Traced in the image's own tree, in a
user namespace, `/etc/console-setup` copied aside first and put back
after:

```sh
unshare -r /usr/sbin/chroot gw01/root /bin/sh -c \
  'PATH=/usr/sbin:/usr/bin; export PATH; sh -x /usr/bin/setupcon --save' 2>&1 | grep ckbcomp
# + /usr/bin/ckbcomp -backspace del -ccharmap ISO-8859-15 -model pc105 de
```

`ckbcomp` alone took 159, 188 and 195 ms on the loaded reference machine.
`keyboard-setup.service` is not affected: it runs
`cached_setup_keyboard.sh` when it is executable, which it is.

So Perl is not only build-time ballast today; and taking it out without
mending this would fail `console-setup.service` at every boot.

## atomos's own shell

Units atomos writes whose `ExecStart` is `/bin/sh -c`, as built:

| Image | Units |
| --- | --- |
| runner | pool import, reserve, room, device errors and trim of `data`; memory errors; sensors; the hypervisor's clock (`atomos-ptp-kvm`) |
| files, gw01 | the five pool units; memory errors; sensors |
| kiosk01 | memory errors; sensors |

And scripts atomos installs: the backup and the restore
(`atomos_modules::backup`, restic over SFTP), PostgreSQL's memory share and
its first cluster (`postgres`). Each is shell parsing a program's output
or reading sysfs:

| Script | What it does | In Rust |
| --- | --- | --- |
| sensors | every `hwmon` alarm and every temperature at or over its critical limit, said at the journal's level, in a loop | trivial: sysfs only |
| memory errors | EDAC's `ce_count` and `ue_count` of every controller | trivial: sysfs only |
| pool room, device errors | `zpool list -p capacity`, `zpool status -x`, compared with a text | small: `/proc/spl/kstat/zfs/<pool>/state` gives the health without a program; the room needs libzfs or `statvfs` over the pool's datasets |
| pool import, reserve, trim | `zpool import` waited for, `zfs set reservation`, `zpool trim -w` | not worth it: they drive ZFS's own programs, which §3 forbids atomos's Rust to call, and libzfs is no stable interface |
| hypervisor clock | waits up to a bound for `/dev/ptp_kvm`, then links chrony's configuration | none needed: a `udev` rule or a unit bound to `dev-ptp_kvm.device` says it with no shell |
| backup, restore | snapshots, restic, ssh options | possible, two days; the gain is testability, not a smaller image |

The shell does not leave the image when these go: `dash` is Essential,
OpenZFS's `zed` runs its 16 scripts with it, and Debian's own programs are
130 more. What moving them buys is code atomos tests as Rust instead of
text it writes, and four fewer `/bin/sh` processes per image.

## OpenZFS's Python

[Measurement 0087](0087-openzfs-built-in-the-sandbox.md) found OpenZFS
2.4.5's userland is C and `/bin/sh`, and Python only in `arc_summary`,
`arcstat`, `dbufstat` and `zilstat`. As built today: the `zfs` module
configures with `--disable-pyzfs` and copies only its `PROGRAMS`,
`LIBRARIES` and `PLACES` into `atomos-openzfs`
([`zfs.rs`](../../crates/atomos-modules/src/zfs.rs)); its environment
installs no Python; the package as installed in `gw01` names 157 paths,
none of them Python, and depends on `kmod` and nine libraries. No image of
the four has `python3`. **Decided by the owner, 2026-12-13:** the four
statistics scripts are not written again in Rust; the dashboards and M7
read `/proc/spl/kstat/zfs` directly.

## The security view

An interpreter on a machine is a tool an attacker does not have to bring:
code that arrives as text runs where a binary could not, and past a
`noexec` mount, since the kernel checks the interpreter's file, not the
script. What already bounds it here:

- **Every filesystem a machine writes to that atomos mounts is `noexec`**
  (`hardening:kernel/ia32`, [hardening](../modules/hardening.md)) -- the
  journal's, PostgreSQL's, the vault's -- but the root is an overlay of the
  squashfs and a writable tmpfs, which is not, so `root` can write and run
  a program in `/usr`. `perl script.pl` from a `noexec` mount works all
  the same: the kernel's answer, `AT_EXECVE_CHECK` and
  `SECBIT_EXEC_RESTRICT_FILE` for interpreters to ask it with, is
  documented from Linux 6.14 and is not in trixie's 6.12, and neither
  Perl nor dash uses it. ChromiumOS patched dash and bash to refuse a
  script on a `noexec` mount for exactly this reason.
- **Every daemon atomos enables runs under its drop-in** (§12), most with
  `NoNewPrivileges=yes` and a closed set of paths; an interpreter in the
  image gives a compromised daemon nothing its unit does not allow.
- **AppArmor** is not enforcing on every image yet (M4.9); **dm-verity**
  over the root (F29) is not built. Until both are, the image's contents
  are what is between an attacker with a foothold and a richer toolbox.

Taking Perl out removes the one general-purpose language every image
carries; the shell stays, and with it the attacker's minimum. Python, Lua
and LLVM's JIT are where the configuration asks for what needs them; the
kiosk's JIT is Mesa's, inside Weston and Chromium, which run confined.

## Elsewhere

| System | Shell | Interpreters | Package manager | Root | Why |
| --- | --- | --- | --- | --- | --- |
| [Talos Linux](https://docs.siderolabs.com/talos/v1.14/learn-more/philosophy.md) | none, no SSH | none | none | SquashFS, always | managed by one gRPC API; nothing a person runs on it |
| [Bottlerocket](https://cdn.jsdelivr.net/gh/bottlerocket-os/bottlerocket@develop/README.md) | none on the host | none ([AWS](https://aws.amazon.com/blogs/opensource/security-features-of-bottlerocket-an-open-source-linux-based-operating-system)) | none: whole images | dm-verity, SELinux enforcing | an admin container, off by default, is the way in |
| [Flatcar](https://www.flatcar.org/docs/latest/devguide/sdk-disk-partitions/) | yes, with sshd ([CNCF self-assessment](https://tag-security.cncf.io/community/assessments/projects/flatcar/self-assessment/)) | debugging tools in a [`toolbox` container](https://www.flatcar.org/docs/latest/diagnostics/install-debugging-tools/) | none: A/B `/usr` | read-only `/usr`, dm-verity | "the bare minimum required to run container workloads" |
| ChromeOS | yes, [refusing scripts on `noexec` mounts](https://chromium.googlesource.com/chromiumos/docs/+/master/security/noexec_shell_scripts.md) | -- | none: verified images | dm-verity | exploits ran shell from `noexec` mounts |
| [distroless](https://github.com/GoogleContainerTools/distroless) | none | the application's own only | none | -- | a scanner's findings mean something when only the application is there |

Every one of them leaves the package manager out of what runs. atomos's
images are closer to Flatcar's: a shell for the person at the console, no
package manager once M15.29 is built, no dm-verity yet.

## Judgement

(a) needed at run time; (b) needed only by package scripts while the
image is built, removable after; (c) pulled by a weak or avoidable
dependency; (d) replaceable by a small atomos program in Rust.

| Item | Images | Judgement | Why |
| --- | --- | --- | --- |
| apt, `libapt-pkg`, `sqv`, the archive's keyring | all | **(b)** | nothing on a machine fetches a package; already planned out (M15.21) |
| dpkg, its database, `/etc/dpkg` | all | **(b)** | the inventory is its last reader; the runtime claims move to the image's package list |
| debconf, ucf, adduser | all | **(b)** | maintainer scripts only; atomos makes every account at build time |
| `perl-base` and debconf's Perl libraries | servers, kiosk | **(b)**, once `console-setup` is mended | maintainer scripts, and `ckbcomp` at every boot |
| `perl`, `perl-modules`, `libperl` | laptop | (a) | `git`, `dpkg-dev`, `perf` |
| initramfs-tools, klibc, `dracut-install`, `linux-base`, `cpio` | all | (c), not worth it | Depends of `linux-image` (or another `linux-initramfs-tool`) and Recommends of the microcode; atomos makes its own initramfs; 0.4 to 0.5 MB compressed; most go with the tooling's step if `linux-base` and initramfs-tools are added to it |
| `dash` | all | (a) | `zed`, Debian's programs, atomos's units |
| `bash` | all | (a) | a person's login shell; whether an image with no person keeps it is the owner's ([the first question](#questions-for-the-owner)) |
| `mawk` | all | (a) | Debian's shell programs |
| `libllvm19` | kiosk, laptop | (a) | Mesa's `libgallium` links it; no Debian Mesa without it |
| Python, Lua | laptop | (a) | asked for, or needed by what is |
| busybox | initramfs only | (a) | the rescue shell, Q-094; in no root |
| OpenZFS's Python scripts | -- | not built; decided | the owner, 2026-12-13 |
| sensors, memory errors | all | **(d)** | sysfs; `atomos-node`'s metrics (M7.1, M7.3) |
| pool health and room | with a pool | **(d)** | `/proc/spl/kstat/zfs/<pool>/state`; room through libzfs or `statvfs` |
| hypervisor clock | VMs | no shell needed | a `udev` rule or a device-bound unit |
| pool import, reserve, trim; backup; PostgreSQL's scripts | some | stay shell | they drive another project's programs |

## Recommendations

1. **The package-free image (M15.29, 4 days).** A finishing step in
   `atomos_engine::build`, after the inventory and before `packed`, in a
   module of its own (`atomos_engine::tooling`):
   - refuses unless every package is `install ok installed` and
     `triggers/Unincorp` is empty -- after the step nobody can tell;
   - takes out, by the packages' own `.list` files read through the merged
     `/usr`: apt, `libapt-pkg7.0`, `sqv`, `gpgv`, `debian-archive-keyring`,
     dpkg, debconf, `debconf-i18n`, `libdebconfclient0`, ucf, adduser and,
     where no kept package declares a dependency on `perl`, `libperl` or
     `perl-modules`, `perl-base` and debconf's Perl libraries; and
     `/var/lib/dpkg` (its alternatives' records with it -- the links under
     `/etc/alternatives` stay), `/var/lib/apt`, `/etc/apt`, `/etc/dpkg`,
     `/var/cache/debconf`, `/var/lib/ucf`, `/usr/share/bug`,
     `/usr/share/lintian`, deb-systemd-helper's record and `policy-rc.d`;
   - keeps `/usr/share/doc/<package>/copyright` of every package taken
     out -- the licences go with the binaries that were shipped, as the
     SBOM names them;
   - writes the image's package list, from the same record
     `manifest::installed` made, to `/usr/lib/atomos/packages`;
   - says once per kept program whose first line names an interpreter
     that is gone (`routel` today; the Perl tools of `openssl` and
     `groff-base`), a notice like Q-398's;
   - and re-points the claims of [above](#what-reads-it-while-the-machine-runs)
     at that list, their breakers editing it instead of dpkg's status, and
     adds `packages:tooling_absent`: no `dpkg`, `apt`, `debconf`,
     `perl` on the machine. §12a and §12c say that the package tooling is
     the one thing taken out, and why; a decision record carries the
     owner's direction. Measured gain: 7.2 MB (`ci`) to 8.1 MB (kiosk)
     of every image and of every machine's memory.
2. **The keymap compiled at build time, once (M15.31, 0.5 day).** The
   `keyboard` module makes `console-setup.service` use the caches the
   build made -- a drop-in whose `ExecStart` runs the cached
   `cached_setup_font.sh` and `cached_setup_terminal.sh`, as the script
   does when they are newer -- so that no boot runs `ckbcomp`; a claim
   that the boot's journal shows no `setupcon --save`. Without it, item 1
   fails `console-setup.service` on every image.
3. **atomos's own `policy-rc.d` (M15.30, 0.5 day)**, written with its
   reason before the first package step, so that the guarantee Docker's
   file gives today survives M15.28; taken out by item 1.
4. **The watches in Rust (M7.16, 2 days)**: sensors, EDAC counters and
   each pool's health and room read by `atomos-node`, the agent every
   device runs (M17.2, Q-366; a crate not made yet), in modules `health`
   and `pools` beside its `src/main.rs` as §5d lays out a program; metrics
   as M7.1 sends them and the journal lines the units say today. The four
   shell units go. Not the import, reserve, trim, backup or PostgreSQL scripts.
5. **No shell where a declaration does it (M4.11, 0.5 day)**: the
   hypervisor clock's link by a `udev` rule, the unit's loop gone.
6. **Not done:** a Rust `atomos` subcommand for ARC, dbuf and ZIL
   statistics (decided); removing `dash`, `bash` or `mawk` (needed; the
   question of an image without a person's login is the owner's);
   removing initramfs-tools beyond what item 1's step takes (0.4 MB);
   Perl on the release runner (needed by `git`).

## Questions for the owner

Drafted here, not in [QUESTIONS](../QUESTIONS.md):

- **Proposed, shell** -- An image whose configuration gives no person a login (no
  `users` that log in, no `ssh.users`): does it keep an interactive shell?
  a) as now: `bash` and `dash`, `root`'s shell `bash`; b) no interactive
  shell: `bash` taken out with the tooling, `root`'s shell `nologin`,
  `dash` kept for the programs that need `/bin/sh`, a person's way in only
  through the console's rescue (`atomos.rescue`) and atomos's own tools;
  c) Talos's: no shell at all, which takes OpenZFS's `zed` scripts,
  Debian's 130 shell programs and atomos's units with it -- weeks of work
  and a fork of what `zed` runs.
- **Proposed, exec restriction** -- Once the kernel offers it (6.14 and later, a future
  Debian): should atomos's images set `SECBIT_EXEC_RESTRICT_FILE` for
  services, so that an interpreter refuses a script on a `noexec` mount,
  as ChromiumOS's shells do?

## What this cannot show

- No machine was booted. That `console-setup.service` runs `ckbcomp` at
  boot is read from Debian's scripts and traced in the image's own tree;
  the journal of a booted machine is item 2's claim.
- The laptop's image is of 2026-12-12; the four examples of 2026-12-13.
- Which of a kept package's Perl programs a person would miss once Perl is
  gone (`c_rehash`, `grog`) is judged, not measured.

## Conclusion

The images carry one interpreter they do not need, Perl, and the whole of
Debian's package tooling around it: 7.2 to 8.1 MB of every image's
compressed root, held in memory. Everything else that interprets is
needed, or asked for. Taking the tooling out is one step after the
inventory, with two things mended first: the keymap compiled at every
boot, and the claims that ask dpkg.
