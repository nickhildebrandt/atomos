# 0585 -- C.UTF-8 laid by glibc's own make target

**Date:** 2026-12-31
**Question:** Does glibc's own make target for its locales as files,
held to C.UTF-8 by the list it reads, lay C.UTF-8 in the line's root when
it runs after the install of the toolchain's pass into the destination,
configured as that pass configures glibc (roadmap M24.94); what does it
add, is it the same bytes every time, and does the proof of glibc's
`locale.c` (REQ-BUILD-752) hold on that root, its breakers red?
**Answer:** **Yes, and the same bytes every time.** Run in the
cross-configured build after `make install`, `make
localedata/install-locale-files SUPPORTED-LOCALES=C.UTF-8/UTF-8
DESTDIR=<destination>` ends 0 in 0.4 to 0.6 s and adds `/usr/lib/locale`
and C.UTF-8's 12 files below `/usr/lib/locale/C.utf8`, 374,805 bytes, and
nothing else; the step run again, and a second build in another
directory, give the same bytes. `locale.c` holds its 22 cases on that
root, with the environment empty and with the sandbox's `LANG`, `LC_ALL`
and `TZ`; without `/usr/lib/locale/C.utf8` it is red (`setlocale C.UTF-8
refused`), and without `/usr/lib/gconv` 5 of 22. glibc here is built by
Debian's GCC, not the line's, and `locale.c` compiled by GCC, not the
official Clang: the root is a stand-in for the line's (Input). Read from
the code and the build machines, not measured: no recipe's build sees the
root's locale -- its programs run on the Debian environment, whose
`libc-bin` lays its own `C.utf8` -- so of the recipes' outputs glibc's
runtime package alone changes, by C.utf8's directory (Results, last part;
Conclusion).

## Input

- glibc 2.44 at commit 21db70be (repo.or.cz's snapshot of the commit, as
  the recipe pins it), configured by the configure line of pass 7 of the
  toolchain (`crates/atomos-base-line/tests/fixtures/plans/toolchain.txt`,
  "glibc, destination") -- so a cross configuration, for which configure
  records `cross_compiling=yes` -- and with the pass's `CFLAGS`,
  `GLIBC_TUNABLES` and `SOURCE_DATE_EPOCH`; but by Debian's GCC 14.2.0
  as `CC` and `BUILD_CC` and against the build machine's own headers
  (Linux 6.12's among them), not by the line's GCC 16.2.0 against the
  sysroot's 7.3.10 headers, which are tools of passes 1 to 5 not laid
  here, and outside the line's sandbox.
- Built twice, in `a/build` and in `bb/build`, each into its own
  destination; and the step run a second time from `a/build` into a
  third.
- The proof: `crates/atomos-base-line/data/proofs/glibc/locale.c` as on
  branch `feat/rootutf8` (base 2e09ef8e6bc), compiled by GCC 14.2.0 with
  the line's profile and link line against a system made of `a`'s
  destination, `/lib` and `/lib64` linked to `usr/lib`, the build
  machine's kernel headers and its `libgcc_s.so.1`, and run in bwrap with
  that system as root. Its breakers: that system less
  `/usr/lib/locale/C.utf8`, and less `/usr/lib/gconv`.
- For comparison: the build machine's own `/usr/lib/locale/C.utf8`, of
  Debian's `libc-bin` 2.41-12+deb13u6, and its `/usr/share/i18n/SUPPORTED`,
  of `locales` 2.41-12+deb13u6.

## Hardware

atomos-build15, taken by the runner's own choice: 64 vCPUs of an AMD EPYC
9V45, 251 GiB of memory, the build on the VM's NVMe scratch (`/srv/work`,
3.5 TB), Debian 13 with Linux 6.12.122+deb13-amd64, GNU Make 4.4.1.
Debian's files read on atomos-build3, a VM of the same kind.

## Command lines

For each of `a` and `bb`, in `<dir>/build`, with `J` 48 (the runner's
jobs, three quarters of the VM's processors):

```text
env -i PATH=/usr/bin:/bin HOME=<dir> LANG=C.UTF-8 LC_ALL=C.UTF-8 TZ=UTC \
  GLIBC_TUNABLES=glibc.malloc.top_pad=67108864 SOURCE_DATE_EPOCH=1797871187 \
  CC=gcc CXX=g++ \
  CFLAGS="-march=x86-64-v3 -O2 -g -fstack-clash-protection -fcf-protection=full -ffunction-sections -fdata-sections" \
  CXXFLAGS="<the same>" LDFLAGS= \
  <source>/configure --prefix=/usr --libdir=/usr/lib --sysconfdir=/etc --localstatedir=/var \
  --runstatedir=/run --enable-option-checking=fatal --build=x86_64-build-linux-gnu \
  --host=x86_64-pc-linux-gnu --target=x86_64-pc-linux-gnu --enable-kernel=6.12 \
  --enable-stack-protector=strong --enable-bind-now --enable-fortify-source --enable-cet \
  --with-rtld-early-cflags=-march=x86-64 --disable-nscd --disable-build-nscd \
  --disable-timezone-tools --without-selinux libc_cv_slibdir=/usr/lib libc_cv_rtlddir=/usr/lib \
  BUILD_CC=gcc
<the same env -i> make -j$J
<the same env -i> make -j$J install DESTDIR=<dir>/dest
<the same env -i> make -j$J localedata/install-locale-files SUPPORTED-LOCALES=C.UTF-8/UTF-8 DESTDIR=<dir>/dest
```

The step again: `env -i PATH=/usr/bin:/bin LC_ALL=C.UTF-8 make
localedata/install-locale-files SUPPORTED-LOCALES=C.UTF-8/UTF-8
DESTDIR=<a>/dest2` in `a/build`. The proof:

```text
gcc --sysroot=<system> -march=x86-64-v3 -O2 -g -D_FORTIFY_SOURCE=3 -fstack-protector-strong \
  -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero \
  -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections \
  -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections -o locale locale.c
bwrap --bind <system> / --proc /proc --dev /dev --ro-bind locale /programs/locale \
  --unshare-user --unshare-pid --unshare-net --die-with-parent --clearenv \
  [--setenv LANG C.UTF-8 --setenv LC_ALL C.UTF-8 --setenv TZ UTC] /programs/locale
```

## Results

What the step added to the destination, the tree's paths listed before
and after it and compared -- `make install` lays no `/usr/lib/locale` at
all:

| Below `/usr/lib/locale/C.utf8` | Bytes | SHA-256 |
| --- | --- | --- |
| `LC_ADDRESS` | 127 | `26e2800affab801cb36d4ff9625a95c3abceeda2b6553a7aecd0cfcf34c98099` |
| `LC_COLLATE` | 1,406 | `47a5f5359a8f324abc39d69a7f6241a2ac0e2fbbeae5b9c3a756e682b75d087b` |
| `LC_CTYPE` | 369,120 | `40680545df4f92443c15e7c6f51a7fdc9154ebedd9eff1ed5c48437039add365` |
| `LC_IDENTIFICATION` | 258 | `be5c6f4aa0cc2c05ab5ce3ed43c538cd7decbf97b42bc7c73f19414292f4dd4c` |
| `LC_MEASUREMENT` | 23 | `bb14a6f2cbd5092a755e8f272079822d3e842620dd4542a8dfa1e5e72fc6115b` |
| `LC_MESSAGES/SYS_LC_MESSAGES` | 48 | `f9ad02f1d8eba721d4cbd50c365b5c681c39aec008f90bfc2be2dc80bfbaddcb` |
| `LC_MONETARY` | 270 | `bfd9e9975443b834582493fe9a8d7aefcd989376789c17470a1e548aee76fd55` |
| `LC_NAME` | 62 | `14507aad9f806112e464b9ca94c93b2e4d759ddc612b5f87922d7cac7170697d` |
| `LC_NUMERIC` | 50 | `f5976e6b3e6b24dfe03caad6a5b98d894d8110d8bd15507e690fd60fd3e04ab2` |
| `LC_PAPER` | 34 | `cde048b81e2a026517cc707c906aebbd50f5ee3957b6f0c1c04699dffcb7c015` |
| `LC_TELEPHONE` | 47 | `f4caf0d12844219b65ba42edc7ec2f5ac1b2fc36a3c88c28887457275daca1ee` |
| `LC_TIME` | 3,360 | `0910b595d1d5d4e52cc0f415bbb1ff07c015d6860d34aae02505dd9973a63154` |

and the directories `/usr/lib/locale`, `/usr/lib/locale/C.utf8` and its
`LC_MESSAGES`: 374,805 bytes in all. The step took 0.58 s in `a`, 0.39 s
in `bb`; its own lines say `mkdir -p -- <dest>/usr/lib/locale` and
`C.UTF-8... done`.

| Compared with `a`'s | Result |
| --- | --- |
| The step again in `a`'s build, into another destination | the same 12 SHA-256 |
| `bb`'s build, in another directory | the same 12 SHA-256 |
| Debian's `libc-bin` 2.41's `C.utf8` | the same but `LC_CTYPE` (`12575972…`) and `LC_IDENTIFICATION` (`38a1d8e5…`), 373,393 bytes in all: the locale's Unicode tables and its revision moved between 2.41 and 2.44 |

The proof, `locale.c`:

| System | Environment empty | The sandbox's `LANG`, `LC_ALL`, `TZ` |
| --- | --- | --- |
| The root with C.UTF-8 | 22 cases, 0 failed, exit 0 | 22 cases, 0 failed, exit 0 |
| Less `/usr/lib/locale/C.utf8` | `setlocale C.UTF-8 refused`, 12 cases, 1 failed, exit 1 | the same |
| Less `/usr/lib/gconv` | 22 cases, 5 failed (each conversion's `iconv_open` refused: from ISO-8859-1, ISO-8859-15 and EUC-JP, to UTF-16LE and to ISO-8859-1), exit 1 | the same |

Read, not measured: the line's run lays a recipe's build on the Debian
environment and lays the toolchain's root nowhere in it
(`crates/atomos-engine/src/line.rs`, the recipe's realisation: its root
`grounds.environment`, beside it the official LLVM and the inputs'
destinations; "A recipe's programs run on the Debian environment"); that
environment is laid with Debian's required set, of which `libc-bin` is,
and `libc-bin` lays `/usr/lib/locale/C.utf8` (`dpkg -S` on the build
machines); `locale charmap` under `env -i LC_ALL=C.UTF-8` says `UTF-8`
there. Debian's `SUPPORTED` lists `C.UTF-8 UTF-8` (its line 78, of 509).

## Conclusion

The toolchain's glibc pass into the destination lays C.UTF-8 by this
target after its install (`atomos_recipe::toolchain::Pass::locale`): one
step of glibc's own, which makes the locale directory itself and runs
the `localedef` of the same build by that build's loader in the cross
configuration; it is reproducible across runs and build directories, and
REQ-BUILD-752's proof holds on the root it lays, glibc built here by
Debian's GCC. One recipe's output changes by it: glibc's runtime
package, which gains the directory `/usr/lib/locale/C.utf8` and its 12
files. Every other recipe is keyed by the toolchain, whose artefact
gains them, so it is built again once, and, as read above -- its build
had Debian's C.UTF-8 already -- to the same bytes; the packages before
and after are not compared here (roadmap M24.94's Waits). Not measured
here: the step inside the line's own sandbox -- with the line's GCC and
the sysroot's headers, the sandbox's kernel table and names -- which no
caller of the line's run takes yet (the proofs through the engine,
roadmap M24.92, once the base line is laid).
