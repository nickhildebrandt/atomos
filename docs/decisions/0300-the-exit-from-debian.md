# 0300 -- The exit from Debian: atomos builds its base from upstream releases

**Date:** 2026-12-23 · **Status:** amended 2026-12-24 by the owner
(voice, 00:10, 00:14, 00:16, 00:25, 00:27, 01:30, 02:00, 02:05, 02:07;
D-20261224-0010, -0014, -0016, -0025, -0027, -0130, -0200, -0205, -0207)
and the coordinator's rulings within them (02:25, 06:15), each dated where
it stands; amended 2026-12-25 by the owner (D-20261225-0413-5, -0414-9;
points 7 and 12); amended 2026-12-27 by the owner (D-20261227-1045-3;
point 4: util-linux's programs come from util-linux); amended 2026-12-28
by the owner (2026-12-27 09:45, D-20261227-0946; point 2, the runtime); amended
2026-12-28 by the owner (D-20261227-2310; point 4: util-linux as its maker
builds it, fdisk included); amended 2026-12-30 by the coordinator's brief
fixedsortkey (point 11: the boot menu's one sort key, M9.105) and
2026-12-30 by 0451 (the owner, D-20261229-2247; point 7: SELinux, not
AppArmor, in the kernel once it enforces); amended 2026-12-30 under the
owner's D-20261230-0003 (block fastlane, the study intakecare's finding
10; point 9: a fix taken at once only where a source other than the
project rates it severe); amended 2026-12-30 by the owner (2026-12-27
09:45, D-20261227-0946; points 2 and 12: GCC and binutils are Debian
stable's, GCC itself is not compiled); amended 2026-12-30 by the owner's
words of 2026-12-27 15:26 and 2026-12-29 11:42 (D-20261227-1526-9,
D-20261229-1147-8; point 8: every version signed by the owner himself, by
his command; the block ownersigns); accepted
2026-12-23 -- decided by the owner (voice, 2026-12-23: 02:06, 02:29, 02:37, 02:41, 02:43, 02:51, 02:54,
03:53, 03:55, 04:01, 04:09, 04:13, 04:17, 04:22, 04:26, 04:39, 06:52; his direction of ~04:12: the
exit starts now, second after CI in Rust); the plan's details
drafted by the planning lane debianexit (its report of 2026-12-23), the
study withoutdebian before it. A point marked **(owner)** is the owner's
word; a point marked **(plan)** is the plan's choice, open to his veto and
changed only by an amendment of this record, never by a lane. Nothing of it
was built when it was accepted (roadmap M24). *Amended 2026-12-30*
(block ownersigns; decisions-r11 R11-7): built since are the base line's
machinery -- the recipe format (`atomos-recipe`), the line's definition
(`atomos-base-line`) and what carries a recipe's plan out
(`atomos-recipe-runner`) --, 45 recipes in
`crates/atomos-base-line/data/recipes/` beside the line's toolchain
(`toolchain.yaml`) and its recipe list (`list.yaml`), and the release
index (`atomos-release-index`); by the M24 rows' own shares, about 4 %
of their estimated days (60 of about 1,670) · **Supersedes:**
[0044](0044-one-debian-trixie.md) (one Debian, trixie), Q-374 (Debian
stays the source, and its kernel), Q-490 (Debian's systemd); at stage B5,
for the base, [0055](0055-packages-extracted-and-installed-by-dpkg.md)
(packages installed by dpkg) and [0064](0064-the-package-free-image.md)
(the package-free image) · **Amends:**
[0015](0015-coarse-driver-categories.md) (2026-12-24: the kernel and
firmware atomos's from stage B2),
[0026](0026-the-accounts-debian-makes.md) (2026-12-24, M24.3: an image
laid from the recipes takes its fixed accounts from the line's
sysusers.d(5) table; again the same day, M24.78: from systemd's own
`basic.conf`, its ids fixed by its build switches),
[0039](0039-linked-against-debian.md),
[0054](0054-zfs-the-one-filesystem.md),
[0056](0056-the-build-sandbox-a-central-facility.md),
[0069](0069-a-debian-package-for-debian-13.md) (a scope note: the host
command line's `.deb` stays),
[0077](0077-oracles-from-pinned-debian-packages.md),
[0115](0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md),
[0118](0118-one-consent-for-everything-proprietary.md),
[0131](0131-multiprecision-adopted-from-rug.md), 0272 (a draft, not yet a
record: point 14), Q-045, Q-064, Q-094, Q-145, Q-277, Q-367, Q-368,
Q-371, Q-372, Q-373, Q-381, Q-390, Q-466, Q-472, Q-516 (the addendum),
Q-598; CONTRIBUTING §3, §4, §12a, §12c, §13; the identity module's
documentation (Debian's names in os-release; M24.56 carries it); amended
in M24.18's block, which carries them:
[0020](0020-jemalloc.md) (Debian's jemalloc),
[0040](0040-openssl-everywhere.md) (Debian's OpenSSL, GnuTLS),
[0114](0114-the-archive-manager-reads-archives-in-rust.md) (Debian's
libbz2 rather than its Rust port) and
[0135](0135-tar-and-zip-are-atomos-s-own.md) (Debian's zlib, libbz2 and
libzstd) · **Cites:** the owner's decisions of 02:51 to 03:55
(corecommands' record of them, 0299 when it lands: atomos's
own command-line tools, the shells, the commands an image carries), which
this record relies on and does not restate; decision 0301 (the owner,
04:39: x86-64-v3 for everything atomos builds), which point 10 cites ·
**Rows:** M24.1-M24.29,
M24.55, M24.56; the commands, M24.30-M24.54, are 0299's · **Amended
by:** the owner's words of 2026-12-24 (D-20261224-0010, -0014, -0016,
-0025, -0027, -0130, -0200, -0205, -0207) and of 2026-12-25
(D-20261225-0413-5, -0414-9), written into points 7, 12 and 13 by the
block transitionrecords on 2026-12-26, each dated as the decisions it
carries; the owner's words of 2026-12-27 15:26 and 2026-12-29 11:42
(D-20261227-1526-9, D-20261229-1147-8), written into point 8 by the
block ownersigns on 2026-12-30; the owner's words of 2026-12-27
(D-20261227-1045-3), written
into point 4 by the block utillinuxkept; the owner's words of 2026-12-27
23:10 (D-20261227-2310), written into point 4 by the block utillinuxwhole
on 2026-12-28; [0407](0407-no-nvidia-graphics-in-atomos-1-0.md) (2026-12-27,
D-20261227-1051: Q11's NVK not kept, no NVIDIA driver in Mesa's recipe);
[0451](0451-selinux-is-atomos-s-mandatory-access-control.md),
2026-12-30 (point 7: SELinux in the kernel in AppArmor's place, from the
release in which it enforces); the owner's words of 2026-12-27 09:45
(D-20261227-0946), written into points 2 and 12 by the block
toolchaindebian on 2026-12-30


**Decided (the coordinator, 2026-12-25, for foldtrain4; built 2026-12-29,
recipeaccounts):** a recipe-laid image's fixed accounts are held by
[0264](0264-one-composition-model-for-everything-an-image-ships.md)'s rule
C-COMPOSITION-11 to what its recipes' sysusers.d(5) files declare -- the line's
table of M24.3, since M24.78 systemd's own `basic.conf` and the files beside it
-- where the build's record says the base was laid from recipes
(`atomos_engine::base::lay` notes that record in the image, as the `apt`
module's root step notes a base laid from Debian's packages, and the build
takes it from whichever step noted it); an image built from Debian's packages
stays held to 0026's tables. The first pipeline step that lays a base from
recipes (M24.19) needs no second edit for it.
## Context

Until now every atomos image is made of Debian trixie's binary packages,
installed by dpkg in a build sandbox
([0055](0055-packages-extracted-and-installed-by-dpkg.md)), and atomos's
programs link Debian's libraries so that Debian's security updates reach
them ([0039](0039-linked-against-debian.md)). The study withoutdebian
(2026-12-22/23) measured what Debian gives -- 258 security updates a year
for exactly atomos's sources, 117 of them backports -- what an own base
costs -- 130 to 340 work-days once, about 330 to 375 upstream release
events a year to rebuild and test (estimates) -- and built a prototype: the
router's image 26.8 MB instead of 198 MB, bit for bit the same on a second
build. It found one hard precondition: under the owner's rule of 2026-12-22
22:37 every fix of the base would have needed his signature. At 02:29 the
owner removed that precondition (every version signed autonomously once
every test and analysis is green; *superseded 2026-12-30 by
D-20261229-1147-8, the owner, 2026-12-29 11:42: every version is signed
by the owner himself, by his command, once every test and analysis is
green -- point 8 as amended; the precondition stands again, and the
Consequences say what it costs*), and at 02:06 he decided: "Lass uns
Debian komplett hinter uns lassen." ("Let us leave Debian behind us
completely.")

The planning lane debianexit then wrote the plan: a recipe list of 308
rows, every switch read in its version's own build file; the stages B0 to
B5 as roadmap rows M24.1 to M24.29 with M24.55 and M24.56; the amendments
of every record that assumes Debian; and the questions only the owner can
answer. Its estimate for this record's rows is 181 to 265 work-days; the
commands (0299) are estimated in their own record.

## Decision

1. **Official releases, unpatched.** **(owner, 02:06)** atomos builds its
   base itself, from each upstream project's official release, with no
   patch of its own and no hack. **(plan, archreview-r23 §10)** A
   project's own published patch files, and its maintained release branch
   pinned by signed tag or by hash, count as its official release; glibc
   publishes no point releases, so its release branch at a pinned commit is
   its release (the owner confirmed this reading on 2026-12-24 at 01:30,
   D-20261224-0130: as the distributions do). A patch atomos writes
   never counts. A fix that exists only on
   a project's main branch waits for the release that carries it, or the
   feature it mends is switched off.
   **Amended 2026-12-30 (the coordinator's ruling D2 of 2026-12-29 13:53,
   D-20261229-1353-2, on the study earlybootstop §7.1 form (c); block
   ovmfsipi): one exception, edk2.** atomos's OVMF -- the firmware every
   machine of atomos's starts on, built by the build facility
   (`atomos_modules::ovmf`) and laid by atomos's sysroot -- is built from
   edk2's main branch pinned at
   `60c71ec6935d309e7fb85b0ec2342cc44046840a`, which holds edk2's three
   commits of PR #13164, merged on 2026-12-16 before any release:
   `e49e1842c32f2020ac3ef3c5ccec6b3cf9510728` (UefiCpuPkg: `SendStartupIpi`
   in LocalApicLib), `48a80b65d667973c2f3dd4fe7e5b07757a4588d1`
   (UefiCpuPkg/MpInitLib: resend the start-up IPI a processor missed) and
   `60c71ec6935d309e7fb85b0ec2342cc44046840a` (OvmfPkg: the resend on
   where system management mode is built in,
   `PcdCpuApSipiResendIntervalInMicroSeconds` 10,000 microseconds,
   `OvmfPkg/OvmfPkgX64.dsc:699-702` at that commit). **Why:** without
   them OVMF built with system management mode waits without end for a
   processor whose start-up IPI KVM dropped while it was in that mode,
   and a machine with two or more processors on a loaded host hangs
   before its kernel, saying nothing -- 18 stops in 6,461 starts in the
   study's lab, on Debian's `ovmf 2025.02-8+deb13u1`; no release of edk2
   holds the fix, and switching the feature off is no choice (system
   management mode keeps Secure Boot's keys, decision 0063). **The form**
   is the main branch at the last of the three commits, not
   edk2-stable202611 with the three applied: a commit as edk2 committed
   it, of the kind of source the facility verifies (a forge's archive
   pinned by its content), with no patch carried beside a release and no
   line atomos's; the commits between that tag and this one are what
   edk2's next release will hold, each tested by edk2's own CI. **The
   exception ends** when an edk2 release tag holds all three commits --
   edk2-stable202702, due in February 2027, which `docs/upkeep/sources.md`
   watches for: then the recipe moves to that tag and this paragraph
   stays as history. It excepts nothing else: every other source,
   edk2's submodules among them, is a release or the commit edk2's tree
   names.
2. **Finished binaries only where they are really well kept and
   trustworthy.** **(owner, 02:06)** **(plan)** These are: device firmware
   and processor microcode from their makers' releases; fonts and icon
   data; the Clang/LLVM and Rust release toolchains on the build hosts
   (the full-source bootstrap once weighed beside them is struck,
   2026-12-24, below); Chromium's own toolchain as its project fetches it
   (D-20261224-0138-4); and data such as IANA's time
   zones (compiled by the tz release's own `zic`) and IANA's root trust
   anchor. GCC and binutils are needed on the build hosts too (glibc
   requires them) and are built in the facility.
   **Amended 2026-12-24 (the owner, 00:10, 00:14, 00:16, 02:00, 02:05,
   02:07; D-20261224-0010, -0014, -0016, -0200, -0205, -0207):** the
   compilers and the environment they run in are these:
   - **Clang/LLVM and Rust are fetched finished**, each its project's
     newest stable release, used as published and never rebuilt; StageX's
     full-source bootstrap is not used (02:00), and no generation of the
     toolchain is built a second time to be compared (00:10): the
     comparisons of the block toolchainboot's measurement 0229 stay as
     history only. "Ja, doppelter Bau
     streichen, auf alle Faelle. Sowas machen wir nicht mehr. Generell."
     ("Yes, strike the double build, by all means. We don't do that any
     more. In general." 00:10)
   - **GCC is built from its release, once per version, started with
     Clang**, for glibc and what belongs to glibc's runtime -- GCC's
     `libgcc_s` (and `libstdc++`, which GCC alone provides: the
     coordinator's brief debianenvironment); glibc is built with GCC; the
     kernel with Clang (00:14).
   - **Clang is every recipe's default compiler; GCC only where the
     project prefers it**, the reason a field of its recipe -- as a rule
     the compiler its upstream tests with; today glibc and what belongs to
     its runtime (00:16). "wenn wir sowieso beides haben, ja, dann nehmen
     wir immer das, was am besten fuer das jeweilige Projekt ist" (00:14);
     "vorzugsweise halt Clang. Wenn es egal ist, dann Clang, aber wenn GCC
     bevorzugt wird, dann halt GCC" (00:16) -- "if we have both anyway,
     then we always take what is best for the project at hand"; "Clang by
     preference. If it does not matter, Clang, but if GCC is preferred,
     then GCC". Once glibc supports Clang
     officially, glibc moves to Clang and GCC's place is weighed anew; the
     watch reads each glibc release's notes for that support (M24.9).
   - **glibc stays; musl is refused for good** (02:00).
   - **The build environment is Debian stable**, pinned to a dated state
     and made by atomos's own bootstrapper in Rust, on the existing code
     and the one central store (02:05, 02:07; the block
     debianenvironment). It gives
     tools only -- make, Python, Perl, Meson, Ninja, CMake, bison --
     never a header or a library of a product, which is compiled against
     atomos's own libraries; where and in which order each component is
     built is atomos's to optimise (02:07). GCC and glibc are built in it
     (M24.5); it takes the place of the full-source bootstrap that M24.5
     weighed.
   **Amended 2026-12-28 (the owner, 2026-12-27 09:45, D-20261227-0946,
   and his answer (A) on D-20261224-0010; the study debianbuild; block
   llvmruntimes, roadmap M24.89):** **the runtime that GCC used to bring
   comes from the LLVM release the line already pins.** The C++ library is
   LLVM's libc++, libc++abi folded into its one shared file, and
   `libgcc_s.so.1` -- which glibc loads for `pthread_cancel` and
   `backtrace`, and which every program of the official Rust names with
   GCC's symbol versions -- is LLVM's llvm-libgcc (libunwind and
   compiler-rt's builtins with GCC's symbol versions). Both are built by
   the official Clang from that release's source, against the line's root,
   with compiler-rt's own start files and the line's profile; the official
   archive's copies of these libraries are not used as they are (measured
   without BIND_NOW), and its compiler is never rebuilt. So no GCC runtime
   library ships: libstdc++, `libatomic` and GCC's `libgcc_s` are no part
   of an image, and GCC's pass that built them leaves the toolchain
   ([measurement 0480](../measurements/0480-the-line-s-runtime-from-llvm-s-source.md);
   [the toolchain](../build/toolchain.md#the-runtime)). What GCC compiles
   carries its code as every GCC build does -- its start objects and
   `libgcc.a`'s helpers in glibc. What this replaces in this point: "GCC
   is built from its release, once per version, started with Clang, for
   glibc and what belongs to glibc's runtime -- GCC's `libgcc_s` (and
   `libstdc++` ...)" now reads **GCC is built from its release for glibc;
   the runtime is LLVM's**; "today glibc and what belongs to its runtime"
   now reads **today glibc**. The rest of the study's amendment -- GCC and
   binutils taken as Debian stable's packages -- is the block
   01-toolchaindebian's.
   **Amended 2026-12-30 (the owner, 2026-12-27 09:45, D-20261227-0946;
   the study debianbuild; block toolchaindebian, roadmap M24.5):** **GCC
   itself is not compiled.** The base is built under Debian stable in the
   one hermetic sandbox (D-20261224-0027). Debian stable's GCC and
   binutils are packages of the build environment like its make and
   Python, at the version its lock pins, and they are the line's GCC
   wherever a recipe is built by GCC (D-20261224-0016: the project
   prefers it, the reason a field of its recipe): glibc, natively, in one
   pass, against the line's own kernel headers, and the recipes whose
   recipe says `compiler: gcc`, today GMP, MPFR and libxcrypt
   ([measurement 0508](../measurements/0508-glibc-by-debian-stable-s-gcc.md);
   [the toolchain](../build/toolchain.md)). Every other recipe is built by
   the official Clang, fetched finished, the kernel too. His words, in
   short: why must we compile GCC? glibc can be compiled with Debian's
   GCC; GCC itself need not be. Building everything under Debian makes
   the most sense. What Debian's GCC compiles carries its code as every
   GCC build does -- its start objects and `libgcc.a`'s helpers in glibc
   and in the GCC-built recipes' files -- and nothing else of a Debian
   package is linked into a shipped file (the leak check holds it). What
   this replaces: "GCC is built from its release, once per version,
   started with Clang" (00:14) and the eight passes of the toolchain
   (measurement 0355) with their cross GCC, first glibc and binutils.
   What it changes in this point: "GCC and binutils are needed on the
   build hosts too (glibc requires them) and are built in the facility"
   now reads **GCC and binutils are Debian stable's, packages of the
   build environment**; "GCC is built from its release for glibc" (as
   amended 2026-12-28) now reads **glibc is built by Debian stable's
   GCC**; "today glibc" now reads **today glibc, GMP, MPFR and
   libxcrypt**; "It gives tools only ... never a header or a library of a
   product" now reads **it gives tools, and the compiler and assembler of
   the recipes built by GCC; nothing of it is linked into a shipped file
   but that GCC's own start objects and helpers in what it compiles**;
   "GCC and glibc are built in it (M24.5)" now reads **glibc is built in
   it by its GCC (M24.5)**. What stays: one hermetic sandbox everywhere
   (D-20261224-0027), its content Debian stable's packages at a pinned,
   signed state laid by atomos's bootstrapper (D-20261224-0205, -0207);
   the official Clang/LLVM and Rust, newest stable, their compilers never
   rebuilt (D-20261224-0010); Clang every other recipe's compiler
   (D-20261224-0016); glibc to Clang once glibc supports it officially;
   no compiler in a shipped image.
   **Amended 2026-12-25** (the coordinator's brief k3srecipe, on the
   owner's D-20261224-0014: Clang and Rust are fetched finished, every
   other project is built): Go is built from its source as well, by Go's
   own chain from Go 1.4, the last Go whose compiler is written in C, to
   the Go a recipe names; no finished Go is taken, so none is an exception
   ([the recipes](../build/recipes.md), "Go, and k3s"). **What still has
   to go:** k3s's finished program -- its makers' file, as decision 0047
   has the cluster's module take it, held to a checksum they list beside
   it and signed by nobody -- is none of the finished binaries this point
   allows. It stays only until its recipes stand -- the recipe `k3s`
   (roadmap M24.74) and the satellites' (runc, containerd's shim, the CNI
   plugins and flannel's, iptables, ipset, conntrack and the libraries they
   link, as the row lists them), run by the one build path (M24.4),
   their outputs laid by the cluster's module in its place -- and goes by
   **2027-01-15**: the row names each block before it with its days, 43 in
   series, about nine calendar days of one lane besides the freeze around
   the repository's move.
3. **Old and insecure features are left out.** **(owner, 02:06, 02:29)**
   Removed: GTK 2 and 3, CUPS, libsoup, glib-networking and libproxy where
   possible, GnuTLS and nettle (OpenSSL alone), Kerberos, LDAP, NTLM,
   FireWire, JACK, SQLite for "last login", pppd, 32-bit. Kept: OpenSSL,
   curl on OpenSSL, OpenSSH built minimal, dav1d. **No software
   catalogue:** Chromium is the one foreign desktop program an image
   carries; foreign programs run in the dev environments (point 12). zlib
   and bzip2 are their Rust ports, zlib-rs and libbz2-rs, for Rust crates
   and, through their C ABI, for C programs: one implementation at one
   version each. **(plan, 2026-12-24; D-20261223-2358)** atomos's own
   programs reach zlib and bzip2 through the one shared library each the
   recipes install (`libz.so.1`, `libbz2.so.1.0`, built from those ports'
   C ABI), never through a copy built into the program: a Rust program
   that compiled a port in while the C programs map the shared library is
   the second copy D-20261223-2358 rules out. The study linkaudit found
   every program naming the shared libraries so today (its report, §3);
   the block linkagerules holds it on the shipped bytes. **(plan)** Four
   things stay, each held by a function no
   build switch removes, and each goes when its holder goes: SQLite for
   NSS's certificate store (Chromium); libtirpc for OpenZFS, built without
   GSS-API; libpulse, which Chromium loads for sound; and NTLM inside
   Chromium, which has no build switch for it and is turned off by policy.
   **Amended 2026-12-25** (k3srecipe's review): a fifth stays, SQLite
   compiled into k3s's program, held by kine through its driver
   go-sqlite3, which every build of k3s with cgo links -- though a member
   never stores in it (embedded etcd always, Q-580); only a build without
   cgo removes it, and that one resolves names by Go's own resolver and is
   linked without `BIND_NOW` (measured). It is the base's own SQLite once
   the base has one, by go-sqlite3's `libsqlite3` tag (roadmap M24.74), and
   goes with kine.
   **(plan; the reading of the owner's 02:06)** A feature left out by a
   project's own build switch is **not built**; it is not a removal from
   what a component installs, and no file is deleted afterwards
   (CONTRIBUTING §12a and §12c as amended). The owner's veto of this
   reading is a one-line change of those two paragraphs.
4. **Rust ports are preferred** **(owner, 02:06)**. atomos's own
   command-line tools, the shells and the commands an image carries are
   the owner's of 02:51 to 03:55 (corecommands' record, 0299), carried by rows M24.30 to
   M24.54; this record does not restate them. So is the owner's rule of
   04:26 that every adopted program gets a name of its own, never the
   original's, its licence and notices kept (fish becomes the atomos
   Shell). **(plan)** Until 0299's
   commands replace them, the base builds the upstream programs unchanged
   as an interim (M24.19): uutils coreutils, GNU findutils, grep, sed,
   procps-ng and gzip, and util-linux's programs only where atomos's own
   code or claims still call them (no `lsblk`, `lscpu` or `lsmem`, 0299);
   ~~the rescue shell of the
   initramfs is BusyBox built from its release (Q-094 as amended).~~
   (Superseded 2026-12-24 by D-20261224-1352, Nick, 13:52, before it was
   built: the boot image carries no shell, so no BusyBox is built for it; a
   rescue shell, where one is ever offered, is atomos Setup's, built by
   atomos -- roadmap M8.42, 06-setuprescue.)
   **Amended 2026-12-24 (the coordinator's ruling within
   [0039](0039-linked-against-debian.md)'s dynamic linking, on the study
   linkaudit's question 1):** BusyBox is in no base; where a rescue image
   needs it, it is linked dynamically against the image's one glibc,
   never static (the static build carried a second glibc of about 2 MB in
   every initramfs).
   **Amended 2026-12-27 (block stopgapwords; the coordinator's ruling of
   2026-12-26 on the study stopgaps' question 5, (a), under the owner's
   D-20261226-1701):** "as an interim" above labels a lasting form: an
   upstream program built unchanged from its release by its recipe is no
   stopgap, and atomos's own replaces it by an ordinary row -- the
   commands by M24.51, family by family; the server programs of M24.20
   likewise, iproute2 by M24.43, conntrack-tools by M21.10 and M21.19, Kea
   by M21.41, polkit by M4.125; tpm2-tools gets no recipe, since atomos's
   own replacement exists (atomos-tpm, through 01-tpmnv, roadmap M18.4):
   the images keep Debian's until 01-tpmnv lands.
   **Amended 2026-12-27 (the owner, chat, about 10:55, D-20261227-1045-3;
   written in by the block utillinuxkept):** "If systemd needs util-linux
   anyway we can compile util-linux normally, optimised. Then we need not
   rewrite things of it in Rust; that makes no sense." util-linux's
   programs are no interim: what an image carries of util-linux comes
   from util-linux's official release, built by atomos's recipe (M24.19),
   and atomos writes no command of its own in its place; corecommands'
   record (0299), when it lands, plans no command for these names. The
   rule that a command is never slower or worse than GNU's binds the
   commands atomos writes, and none of these. The plan's clause above,
   "util-linux's programs only where atomos's own code or claims still
   call them", gave way to a list of what is built, held and not built,
   by util-linux's own names, which the next amendment replaces.
   **Amended 2026-12-28 (the owner, chat, 2026-12-27 23:10,
   D-20261227-2310; written in by the block utillinuxwhole):** "That
   belongs to util-linux, so we take the original. And generally
   everything that comes from util-linux which we had begun to rebuild
   or had planned: out of the plan, we do not rebuild it, we take it."
   util-linux is built as its maker builds it, fdisk included: the
   release's own defaults decide which of its programs an image carries,
   and the lists of 2026-12-27 ("Built", "Held until its question is
   answered", "Not built") are gone. What stays away is only what
   another decision of the owner's forbids, each by its id:
   - login, su and runuser, and chfn and chsh: util-linux builds them
     only with PAM (`configure.ac:2456, 2477, 2535, 2546`@v2.42.4 require
     `security/pam_appl.h`), whose end D-20261227-1044 decides -- atomos's
     own log-in in Rust replaces it -- so the claims that open a log-in
     with `runuser -l` (atomos-config's `in_a_login`) find another way
     there; libuser, chfn's and chsh's other back end, goes with them;
   - agetty and sulogin: no console has a text log-in, the serial line
     included, and administration is by SSH (D-20261226-1715); emergency
     and rescue mode run atomos-init's message, which offers no log-in,
     and nothing of the image runs sulogin *(emergencywords, 2026-12-28)*;
   - no file is set-user-ID or set-group-ID
     ([0325](0325-no-file-of-an-image-raises-a-privilege.md)): mount,
     umount and wall are installed as every other program, root's and
     `0755`, so what they do beyond a person's own rights is root's,
     reached by `run0`, an administrator's (D-20261223-0818);
   - setarch's 32-bit names `i386` and `linux32` (no 32-bit,
     D-20261223-0229-3), the manual pages (on the web only,
     D-20261223-0309) and getopt's example scripts (documentation, the
     same decision): the release installs them with no switch to leave
     them out, so they are the recipe's `left_out`, laid by no image;
   - of the release's other parts: the bash completions
     (D-20261223-0254), libmount's Python binding (D-20261213-0000-4),
     SELinux, audit, libeconf and libcryptsetup (D-20261223-0556-4), and
     lastlog2 with its library and PAM module (Q-145: no `wtmp.db`), each
     by its switch;
   - the tools of the cramfs, Minix and BFS file systems (fsck.cramfs,
     mkfs.cramfs, fsck.minix, mkfs.minix, mkfs.bfs): they make and check
     what the line's kernel refuses to mount (Q-074, its old and exotic
     file systems; point 6 below), so they serve nobody
     (`--disable-cramfs`, `--disable-minix`, `--disable-bfs`). Btrfs is
     no such file system: a person's own disk may carry it (point 6), and
     libmount is built with its support (`--with-btrfs`).

   A program that merely has a second way in atomos is built: lsblk,
   lscpu and lsmem beside `lshardware` (D-20261223-0335), dmesg beside
   `journalctl -k` (D-20261223-0333), more beside the process family's
   pager and kill beside its `kill` (M24.39), sfdisk, cfdisk and partx
   beside fdisk, hwclock beside `timedatectl`, wipefs beside Disks, fsck
   and mkfs as util-linux's front ends over the file systems' own tools
   (M24.53). The release's defaults that build nothing stay so
   (fdformat, tunelp, line, vipw, newgrp, pg and write are `no` at the
   tag; raw is not built, its header having left the kernel's).

   **What holds the machine's own disks** (D-20261223-0700-2 as amended
   by D-20261227-2310: in the terminal a warning, no refusal) is the
   machine's rights, never a program left out: every disk's node and its
   partitions' are root's and the `disk` group's, readable and writable
   by them alone, no account is in `disk` unless its entry gives it, and
   nothing an account runs raises a privilege (0325), so the kernel
   refuses a person's fdisk, wipefs or `dd` the disk, and only root,
   reached by `run0`, writes it. Every machine claims it of each
   account, `users:disks_refused/<name>` ([users](../modules/users.md);
   REQ-PERM-282), and a guest shows it (the QEMU test `disks_held`:
   ada's wipefs refused with "Permission denied", root's reading the
   same disk). A
   table an administrator changes on the machine's own disks is a
   departure, detected and warned of, never repaired (the owner's
   principle "detect and warn, never self-repair"; roadmap M24.76).

   **The recipe** (`util-linux`, M24.19): one build of util-linux, its
   libraries and its programs, before systemd, which links libblkid and
   libmount. The release's defaults stand; a switch is set only for what
   is above, where the build host would otherwise decide (every library
   a program may link: ncursesw and its terminfo, libcap-ng, libutil's
   `openpty`, each found or refused by its switch; zlib, which the cramfs
   tools alone link, goes with them), and where the line
   decides otherwise (translations on, D-20261220-2110; no static
   archives; the programs in `/usr/bin` and `/usr/sbin`, where the
   release would put some in `/bin` and `/sbin`). Built
   `--without-systemd` and `--without-udev`, the programs give up
   logger's `--journald` form and its test of whether systemd runs
   (logger writes through `/dev/log`, which journald serves), the units
   of uuidd and of fstrim's timer, which the release lays only with
   systemd's support, and the device properties lsblk and findmnt would
   read from udev's database: they probe the device with libblkid, which
   a person without root cannot read. Two departures from the release's
   defaults stay open, each until its library's recipe is laid (M24.19):
   GNU Readline, which fdisk's, sfdisk's and cfdisk's dialogues would edit
   lines with, and libmagic, by which `more` tells a binary file; no
   recipe of the line lays either yet, so both are off *(readlinemagic,
   2026-12-30: both recipes laid and both departures ended; fdisk and
   sfdisk link Readline, `more` libmagic, and cfdisk links neither)*.
5. **Nothing atomos brings is compiled at the person's place.** **(owner,
   02:37, 02:41, 02:43)** The release builds everything, OpenZFS's kernel
   module included, and ships it finished beside atomos's own kernel, as
   Ubuntu ships it; shipping it so is settled, and no lawyer is involved.
   How the finished artefacts reach a machine is the study artifactformat's
   and is not decided here. **(owner, 04:22)** The `zfs` and `zpool`
   commands stay on the image, as Btrfs's tools do; that decision and the
   rest of its context (disk replacement through atomos, deviations warned
   of) are recorded with the status work (statusview's record, 0302), not here.
6. **File systems of people's media.** **(owner, 03:53, 03:55, 04:17, 05:32)**
   The kernel's drivers mount, read and write; behind atomos's `mkfs` and
   `fsck` dispatcher (0299, M24.53) stand the upstream tools e2fsprogs
   (ext2, ext3, ext4), exfatprogs and btrfs-progs (Btrfs on foreign disks
   only; atomos's own storage stays ZFS). FAT is created, labelled, checked
   and repaired by atomos's own tool in Rust on one FAT implementation
   shared with the image's ESP writer (0299, M24.52); dosfstools is not
   shipped. **NTFS comes from the kernel's ntfs3 driver alone, read
   only: atomos writes to no NTFS volume, creates none and ships no NTFS
   tool; ntfsprogs-plus is out** (04:17, replacing 03:55's "NTFS tools are
   ntfsprogs-plus"; read only by the owner's word of 05:32,
   D-20261223-0532-2, replacing 04:17's "read and write"). Apple's file
   systems stay out (03:53); no support for
   ancient file systems is compiled into the kernel (~03:55). **(plan)** No
   XFS or F2FS tools are shipped; which file systems the kernel mounts
   stays Q-636's and Q-637's. Who runs these tools on untrusted media, and
   whether "never a kernel mount" (M22.164) holds, are the owner's open
   questions (Q2 below).
7. **The kernel is atomos's.** **(owner, 04:13)** It is always the newest
   longterm series that is compatible with ZFS; now 7.3 (kernel.org's
   longterm line to October 2028, the newest series OpenZFS 2.4.5's
   `Linux-Maximum` names). **(owner)** AppArmor is in the kernel (his ask
   for the plan, the night of 2026-12-23); no 32-bit (02:29). **Amended
   2026-12-30** ([decision 0451](0451-selinux-is-atomos-s-mandatory-access-control.md);
   the owner, 2026-12-29 22:47, D-20261229-2247): SELinux is the kernel's
   mandatory access control, enforcing on every image; AppArmor stays in
   the kernel only until the release in which SELinux enforces, and leaves
   it in that release. **(plan)** Landlock, and lockdown forced to integrity; the
   blocked modules (Q-064) are not built. **Each release's signer issues an
   ephemeral module key** whose certificate is built into that release's
   kernel (`CONFIG_SYSTEM_TRUSTED_KEYS`); once the release's one build of
   the unsigned kernel and modules has passed its tests
   ([0115](0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
   as amended 2026-12-24), the signer attaches detached signatures to
   every module of the release, OpenZFS's included, and destroys the
   key. No key that could load code into a running atomos
   kernel outlives its release, a module of an old release does not load
   into a new kernel, and no key is at the person's. The next longterm
   series is taken once OpenZFS's `Linux-Maximum` covers it and about
   eight weeks have passed, by the plan's intake (point 9).
   **Amended 2026-12-24 and 2026-12-25** (transitionrecords; the owner,
   00:10, D-20261224-0010: builds stay bit for bit repeatable; the
   coordinator's ruling 1 of 2026-12-24 02:25; the owner, 2026-12-25
   04:13, D-20261225-0413-5, which governs, as the coordinator read it on
   2026-12-26): repeatability is held by a second build on the same
   machine compared bit for bit, never by a comparison of builders or
   hosts, on one schedule: a release's image is built twice on the same
   machine and compared, in the tests and before the release, nothing
   beyond that (D-20261225-0413-5); the packages are compared once for
   each new source version, and over the canary set on every change of the
   sandbox (ruling 1); no release repeats its whole package build. For a
   kernel of a new source version the unsigned modules are built a second
   time on the same machine and compared before the signer signs (M24.14).
   **Amended 2026-12-30** (linegrounds; the coordinator's ruling D-R14-1
   (b), dispatch/notes/rulings-1230-0815.md, on acts-r9's addendum of
   07:42): two comparisons across machines stand beside it, each by name,
   and neither is a schedule of repeatability. The first is
   D-20261230-0038-2: a build on atomos compared with the release's own
   digests, a CI run that holds no publication. The second is the test
   that the build sandbox hides the host: a plan of the line's shape that
   reads the kernel's settings, on two sandboxes each described by that
   shape, reads the sandbox's values, and the two descriptions, so the
   two keys, are one, whatever the machine's own settings
   (`a_plan_s_steps_read_the_machine_its_key_holds`, atomos-engine); a
   setting the description reads and the sandbox does not show fails
   `every_setting_the_description_reads_is_one_the_sandbox_shows` (M24.72).
   Until the four distributions' machines of M24.72's waits run it, both
   sandboxes stand on one build host: none lets a test set its
   kernel's. It compares what a build can see of a host, not two builds
   of a release. Every other comparing build stays on one machine.
8. **Every version is signed autonomously.** **(owner, 02:29; 2026-12-24
   00:10)** Once every test and analysis of its one build is green, every
   version is signed -- small fixes, security fixes and large versions alike; no human
   gate, and no owner statement for a new series or a new major. The
   owner guarantees the trusted build environment, and the release key
   signs there without a button press. **(owner, 06:52)** The release key
   is a file whose security the owner looks after; no hardware token, no
   security module, no purchase (on an encrypted medium, the coordinator,
   2026-12-23). **(plan)** The release signer's policy gate stands in front
   of that key and checks, by
   itself: the build's statement checked against the commit and its list
   (a release is built once, D-20261224-0010), the test host's signed
   verdict over exactly these digests, the
   version built from the line's pinned inputs with every bump traced to a
   watch or feed item, a rate limit and the revocation list. Each signature
   is logged in the release transparency log before it leaves the signer
   (M24.11). The owner's question Q6 below is settled by 06:52.
   *Superseded 2026-12-30 by D-20261229-1147-8:* the signing without a
   person above -- every version "signed autonomously", "no human gate",
   the key that "signs there without a button press" (D-20261223-0229) --
   and the plan's rate limit; they stand as the words of that night.
   **Amended 2026-12-30** (block ownersigns; D-20261227-1526-9,
   D-20261229-1147-8): **every version is signed by the owner himself.**
   The owner, 2026-12-29 11:42 (D-20261229-1147-8, superseding
   D-20261223-0229 and answering the open question rl-1): a new version is
   signed by him with the release key, a backup key at most; no small
   signing computer, nothing automatic. Since 2026-12-27 15:26
   (D-20261227-1526-9) the key is his one key, and the signed release lies
   on ordinary web space at his provider; no further key confirms it and
   no machine fetches requests. The release key is a file on his own
   computer (D-20261223-0652-2), Q-410's composite, and he signs each
   version by one command he starts there, `atomos-release-signer sign`
   ([the releases page](../releases.md#signing-a-release)); nothing waits
   for a request and nothing starts it. "A backup key at most" is read in
   these texts as an offline copy of that one file (the registrar's
   reading, decisions-r3 R3-4 (3), not put to the owner); the release
   key's successor (D-20261227-1936-5: made with the key, kept offline in
   a safe, never signing an update, alone revoking the first and putting
   a new one in its place) stays the only second key. Under either reading
   nothing makes or trusts a second signing key. Before it signs, the
   command itself checks the gate host's signed verdict over exactly these
   digests, the build's statement against the commit and its list, the
   revocation list and the version rule, and appends the log leaf before
   the signature leaves (M24.11): the blocks 03-releaseverdict and
   03-releasesigner build these checks, and until they land the command
   checks the statement alone, as these pages say. It refuses, too, a candidate
   whose evidence lacks the screen lock's passing claims, since the screen
   lock is built before a release (D-20261229-1348-3 as amended by
   D-20261230-0009; decisions-r16 R16-1; roadmap M22.11). Nothing signs
   without him. There is no rate limit: a limit guards a signer nobody
   watches, and with a person at the key it has no object.
9. **From an upstream release to a signed patch version, one owner per
   step.** **(owner, 04:01:** one well-defined process for what atomos
   builds in from outside, with vulnerability search, bill of materials,
   update management, QA pipelines and the supply chain automated**; the
   plan for its form)** Every foreign source atomos builds -- a base recipe,
   an adopted or ported crate, a Cargo dependency -- declares its upstream,
   its pinned source, its licence and its upstream test in one place: the
   recipe in the build facility
   ([0056](0056-the-build-sandbox-a-central-facility.md) as amended; M24.2)
   or the crate's origin record. One watch (M24.9) reads each project's
   own release source on a timer, verifies every candidate with the
   recipe's one verifier against the pinned key, and turns it into a typed
   intake item -- take, hold, or a person's -- by **one intake function**:
   a release carrying a fix that the one severity predicate holds (in
   CISA's KEV, CVSS 9 or above, exploited, or an embargo lifted) for code
   atomos builds is taken at once, whatever upstream calls it (a point, a
   new series, a major) -- *amended 2026-12-30 under the owner's
   D-20261230-0003 (block fastlane): where a source other than the project
   rates it so, KEV, NVD or a numbering authority not the project's own;
   the project's own rating counts for the week's hold alone, and the fast
   lane skips the waiting alone ([0412](0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md)'s
   amendment of that day)*; other releases after about seven days; where a
   project's fixes come only in new minors or majors (curl, OpenSSH,
   Unbound; Chromium follows Google's Stable channel), those are its normal
   updates; a new series of a project with maintained series (the kernel's
   longterm lines, up to OpenZFS's `Linux-Maximum`) after about eight
   weeks. These numbers were told to the owner as the plan's (~04:25), not
   decided by him. The base's advisory feed (M24.10) reads the upstream
   advisory sources through one catalogue and matches them with one
   matcher against every image at build time and every live line's bill on
   a timer; its matches feed the intake and the one advisory step (M4.82),
   which levels each finding (Q-479), takes acknowledgements of one type
   and has the one VEX writer (M4.6) write the line's VEX. The patch
   pipeline (M24.12) bumps the recipe from the item; the release machine
   runs the recipe graph once (M24.4), and what the tiers tested is what
   is released -- promoted, never built again for the release (amended
   2026-12-24, D-20261224-0010; the coordinator's ruling 7 of 02:25);
   stage 3 runs the tiers and the test host signs a verdict over
   those digests (M0.88); the bill (M15.69's one writer), the provenance
   and the notes are written by one describer. The release signer signs
   only a typed request whose every condition it checks itself and logs the
   leaf in the release transparency log before the signature leaves it
   (M24.11); publication (M0.88) and the waves (M9.20) carry the version
   out, the emergency profile where the item was urgent (*since
   2026-12-30 the intake sets no profile: what reaches machines is what
   the owner signs into the index, D-20261229-2350-5; block fastlane*). A
   monitor alarms
   on any leaf without its intake item and its build's statement, and on
   any watch source or feed past its freshness lifetime. The step table
   with each step's one owner is
   [upstream sources](../build/upstream-sources.md); a second
   implementation of any step is refused at review.
10. **What atomos builds in is built for atomos.** **(owner, 04:39)** The
    processor baseline is x86-64-v3, globally, for everything atomos
    builds; older hardware is not supported (decision 0301 carries it; it
    replaces 04:01's "v3 only if measured noticeably better, else v2").
    **(plan)** The
    baseline is one value of the base's recipe resource (M24.2), read by
    every recipe and by atomos's own programs; changing it is one change.
    **(owner, 04:01; the plan's form)** What atomos builds from outside is
    optimised for atomos's use, unneeded parts out: one common build
    profile (hardened, unused sections collected) for every recipe and
    atomos's Rust release profile, each departure from it (`-O3`, LTO, PGO
    where upstream supports it, `-Os`) only on a measurement (M24.55).
    **Amended 2026-12-24 (the owner, 00:25, D-20261224-0025):** the build
    of the base's artefacts in CI is planned and optimised to the end --
    its order, caching, reuse and efficiency, each project tuned on its
    own, what is not needed left out, x86-64-v3: "super, super, super
    wichtig". Its plan is the study basebuildplan's report of 2026-12-24.
    **Foreign code is built as its project intends, with no static
    analysis of it** (the owner, 2026-12-24 00:10, D-20261224-0010).
    **The coordinator's rulings within it (2026-12-24, on that report's
    questions; each answer the study recommended, for the reason given):**
    - *The default profile* (question 4): each project's own release
      configuration -- Meson's `buildtype=release`, CMake's Release, an
      autotools project's own flags -- with atomos's common part on top
      (the OpenSSF compiler-hardening set, x86-64-v3, split debug
      information, section garbage collection, the reproducibility
      settings); departures are measured from there. Several projects
      switch their release behaviour on the build type, not on the flags,
      so one `-O2` for every recipe would build what no upstream releases.
    - *The kernel and OpenZFS's module at x86-64-v3* (question 5), through
      `KCFLAGS=-march=x86-64-v3`, Kbuild's own variable, so no patch; once
      the kernel boots so and is measured.
    - *The shadow stack* (question 6) is not enforced yet: each recipe's
      CET marks are recorded and upstream's own switch taken where it
      costs nothing, then measured, then decided where it is enforced;
      the linker takes the mark from a whole library for one unmarked
      object, so the marks are closed first.
      **Amended 2026-12-30** (linegrounds; the coordinator's ruling of
      23:13 on its review, 2 (b); decisions-r11 R11-5): each program and
      library made without the marks is counted (`Made::unmarked`), never
      refused, until the first cold run's count is in; then the count is
      held, and each recipe that stays unmarked comes to the coordinator
      by name with its reason -- the code excepts none.
    - *Compiler and environment changes* (question 8) land together in
      batches at most once a week, a compiler security fix at once: each
      is a rebuild of everything (about 2.2 hours on 64 threads, the
      study's model), and batching halves a year's processor time.
    - *Upstream's own run-time selection above x86-64-v3 stays* (question
      10): glibc's IFUNCs, OpenSSL's capability vector, dav1d's and
      FFmpeg's assembler dispatch, OpenZFS's benchmarks at load.
      D-20261223-0439's "no run-time choice of the baseline" forbids
      atomos building or choosing another baseline at run time, not
      upstream's dispatch above it, which only a patch could switch off.
    - *Mesa's LLVM* (question 3, option a): Mesa's OpenCL-C compiler,
      which iris and anv need at build time, is built as a build tool
      against the official LLVM release's static libraries -- nothing of
      it ships and no Clang is rebuilt; LLVM's library, which llvmpipe
      loads at run time, is built by atomos for x86 alone, with atomos's
      hardening, its CET marks and x86-64-v3 (about 1.2 processor-hours,
      measured). An image carries only what atomos built: the official
      release's library carries no CET marks, all twenty targets and the
      build host's paths (measured by the study). D-20261224-0014's
      "fetched finished" is read as the compilers.
    **The time stamp after Debian (the coordinator, 2026-12-24 06:15; his
    ruling 6 of 02:25; replacing Q-277's suite date once an image leaves
    Debian):** `SOURCE_DATE_EPOCH` is, for a recipe, the date of its
    source's own upstream release, so that a rebuilt neighbour changes no
    bytes; for atomos's own programs, their commit's; for an image, its
    base's. Until an image leaves Debian it keeps Q-277's suite date. The
    block baseindex builds it.
11. **The system names itself atomos.** **(owner, 04:09)** os-release
    carries no Debian name; the issue file, the boot menu, `hostnamectl`
    and the user agents that read them say atomos with atomos's version
    (M24.56). This replaces the earlier choice to keep the distribution's
    names in os-release.
    *Amended 2026-12-30* (roadmap M9.105, the block fixedsortkey; the
    escape ledger's ESC-21): **the boot menu sorts every image by atomos's
    ID.** `IMAGE_ID`, the machine's name, stays in the image's own
    `os-release` for whoever on the running system asks which machine it
    is; every version's boot entry says the sort key `atomos` (roadmap
    M8.32), so that systemd-boot's sort key is one word for every machine
    and version and a renamed machine starts its newest version
    (REQ-BOOT-257).
12. **Debian remains only in the dev environments** (and, since
    2026-12-24, as the build environment that gives tools, point 2). **(owner, 02:29,
    04:09)** A command makes, lists and enters environments of the current
    Debian stable, started from Debian's OCI image and persistent on a data
    pool (the tool warns where it would not be), with windows, network and
    hardware; foreign programs run there, the person uses apt there, and no
    automation of atomos's runs inside. No compilers or languages are in
    an image. **Amended 2026-12-24 (the owner, 02:05, D-20261224-0205):**
    these environments start from atomos's own bootstrapper of Debian
    stable (point 2), no longer from Debian's OCI image. Also outside the product (the host program's form: below, as amended
    2026-12-25): the host command line's package for
    Debian 13 ([0069](0069-a-debian-package-for-debian-13.md) stands); and
    build hosts may run any Linux (archreview-r23's reading of 02:06: the
    host distribution is not the product). **Amended 2026-12-24 (the
    owner, 00:10, 00:27; D-20261224-0010, -0027):** there is one build
    environment for atomos itself, the same everywhere: atomos is
    developed and built in atomos's own hermetic sandbox on every
    supported host -- Debian, Ubuntu LTS, Fedora, Arch -- and on atomos
    itself, with only the host's kernel used and no virtualisation, from
    the very first build on, which starts from the finished Rust and Clang
    compilers. "Genau, genau so wie du es gesagt hast, genau so machen wir
    es. Genau so ist die Abgrenzung." (00:27; "Exactly, exactly as you
    said it, that is exactly how we do it. That is exactly the line.") The Debian stable
    environments for people's own work and foreign desktop programs stay.
    No second build host, on another distribution or elsewhere, builds a
    release again (00:10).
    **The host's own packages (the coordinator's rulings of 2026-12-24 on
    the study exitquestions' questions P2, P3 and P5; whether there are
    such packages at all is the owner's, after D-20261224-0130-3, and the
    block hostpackages is held for it; decided apart since, below, as
    amended 2026-12-25):** Arch's package is made by
    makepkg from a PKGBUILD in an Arch root, Arch's own packaging and
    release tooling, never a shipped file (P2); the AppArmor profile is
    tested live by one boot of Ubuntu 26.04 per release, the one host
    whose kernel policy restricts it and which no root shows, while the
    build itself stays without virtualisation (P3); and atomos carries its
    own OVMF, built from edk2's release, rather than each distribution's,
    so that every test boots the firmware atomos tested on every host,
    where today `atomos test` fails on Fedora, Arch and openSUSE for
    Debian's path (P5).
    **Amended 2026-12-24** (transitionrecords; the owner, 02:05 and 02:07,
    D-20261224-0205, -0207): Debian stable stays in two places, neither of
    them the product: the development environments, and the build
    environment of point 2, which gives the base's build its tools and
    never a header or a library of a product. "So koennen wir uns dann
    immer eine Debian Stable Build-Umgebung schaffen und gleichzeitig eben
    auch das als Ausgangsbasis fuer die Dev-Umgebung nehmen" (02:05; "So we
    can always make ourselves a Debian stable build environment and at the
    same time take it as the starting point for the dev environment").
    Both are laid by atomos's one bootstrapper in Rust from a pinned,
    verified state of Debian's archive and kept in the one central store
    (D-20261224-0138-5); as the bootstrapper replaces Debian's OCI image
    there (D-20261223-0409, D-20261223-0822-2, in that point alone), the
    environments stay as bare as before. **Amended 2026-12-25**
    (transitionrecords; D-20261225-0414-9): the host command line is no
    place of Debian; the host program's form is decided apart
    (D-20261225-0414-9), carried into 0069 by the block hostfloor, and
    what this point says above of the host's packages reads under it.
    **Amended 2026-12-30** (the owner, 2026-12-27 09:45, D-20261227-0946;
    block toolchaindebian; point 2 as amended that day): "which gives the
    base's build its tools and never a header or a library of a product"
    reads **which gives the base's build its tools, and the compiler and
    assembler of the recipes built by GCC (point 2)**.
13. **Code the exit makes unneeded goes with it.** **(owner, 04:09)** apt,
    the unpacking of Debian packages and their automation leave in the
    block that makes each unneeded; M24.29 removes only what remains.
    **(plan)** Until stage B5 the Debian path still builds images, so a
    record amended here keeps its code until its block or B5 removes it.
    The stages (roadmap M24): **B0** this record and the system's name;
    **B1** the recipe resource and the line machinery; **B2** the kernel,
    firmware and Mesa; **B3** the server base and the build tuning; **B4**
    the desktop with Chromium; **B5** the rest of the package path.
    **Amended 2026-12-24** (transitionrecords; the owner, 02:05 and 02:07,
    D-20261224-0205, -0207): reading Debian's archive is not code the exit
    makes unneeded. The signed `InRelease` checked by atomos's own OpenPGP,
    the indexes, the resolver, the pool, the extraction of `.deb` files,
    dpkg run inside an environment's root, the lock list and
    snapshot.debian.org stay for good as the bootstrapper's (point 12 as
    amended), and with them `atomos-debian`
    ([0273](0273-debian-s-formats-read-once.md)) and the test archive that
    tests them. What serves images alone -- apt, the image's dpkg phase and
    its policy, the package-free image's step, the `.deb` writer, the
    Debian tables and fixtures that test only images -- leaves as written,
    each in its block, the rest in M24.29. A record that names a Debian
    package, Debian's kernel, Debian's systemd or a Debian library as what
    today's images carry describes those images until the block that
    replaces that component amends it, whether or not this record names
    it.
14. **The playback chain's draft 0272**, not yet a record, reads under this
    record "as their projects publish them, built by atomos unpatched",
    where it says "as Debian or their projects publish them", and cites
    CONTRIBUTING §3 as amended for "C libraries are Debian's own"; it lands
    so worded.

## Alternatives

- **Road A, Debian done well** (the study's recommendation under the rule
  of 22:37): cheaper (20 to 45 work-days, estimated), with Debian's security
  team and its embargo access, and 106 of 107 foreign products installed
  their makers' way. Not taken: the owner's monolith argument (what atomos
  tests is what everyone runs), newer kernels and graphics for 2026's
  hardware, less code, and the signing precondition answered at 02:29.
- **The middle way** -- atomos's own kernel, Mesa and Chromium on Debian's
  userland: the costs of both roads; not taken.
- **Buildroot's recipes translated** (the study's B3): Buildroot is
  GPL-2.0-or-later, atomos Apache-2.0. Recipes are written from upstream's
  own build files instead; permissive collections (Arch's packaging 0BSD,
  Wolfi Apache-2.0, nixpkgs MIT, Void BSD-2-Clause) may be consulted and
  are credited.
- **A persistent module-signing key** (the study's d8 strand and
  archreview-r23 §2): reproducible as well, but a key that outlives its
  release could load code into every later atomos kernel; the ephemeral
  key per release costs nothing, since every release builds its kernel.
- **A vendor-only compatibility root** (the study's B5): replaced by the
  dev environments (02:29).
- **An intake that holds every new series or major for a person:**
  refused. curl, OpenSSH, Unbound and Chromium ship their fixes only in
  releases of that kind, and it would bring back the human gate 02:29
  removed. *(Amended 2026-12-30, D-20261229-1147-8: the owner's own
  signature is again a person's step before every version, point 8 as
  amended; the intake still holds nothing for a person.)*

## Consequences

- atomos becomes the security owner of about 140 upstream builds (the
  recipe list; about 170 with the second tranche of M24.20 and M24.25,
  estimated), with about 330 to 375 upstream release events a year to
  rebuild and test (the study's estimate); the watch, the feed and the
  patch pipeline carry them, and the owner's signature is no longer the
  gate. Upkeep is estimated at 50 to 90 work-days a year, series
  transitions included. *Superseded in part 2026-12-30* (block
  ownersigns; D-20261229-1147-8; decisions-r11 R11-7): since the owner's
  word of 2026-12-29 his signature is the gate of every version again,
  the base's fixes included: every version that carries any of those
  estimated 330 to 375 upstream release events a year waits for his
  command (point 8 as amended) -- the precondition the study found, which
  02:29 had removed.
- Every user runs exactly what atomos built and tested; every desktop app
  and atomos program moves to the new libraries (GTK 4.24, libadwaita
  1.10, GLib 2.90 end three stand-ins), and CI judges each later library
  upgrade by itself.
- Chromium carries BoringSSL inside it, a second TLS implementation beside
  OpenSSL; CONTRIBUTING §4 names it as the one exception, "the browser's
  own TLS, as its project releases it".
- The calendar: built while the build fleet exists (to 2027-02-28); the
  release key is a file (06:52), so nothing is bought for signing; a hardware
  tier needs a replacement machine after the test laptop leaves
  (2026-12-31). Series transitions are planned work: kernel 7.3 to its
  successor before October 2028, OpenSSL's next LTS, GNOME every six
  months, Mesa every quarter.
- No migration of anything ([0082](0082-no-compatibility-before-1-0.md)).

## The owner's open questions

Each with the answer the plan builds on, so another answer is a small
change (the debianexit report, part 9):

- **Q2** -- Who runs foreign C tools (mkfs, fsck, label) on untrusted
  media: udisks as root, or a confined runner per device as a named
  exception to CONTRIBUTING §15? The plan: the confined runner. M24.27 is
  held for it, with M22.164 ("never a kernel mount").
- **Q3** -- A hardware tier after the test laptop leaves: buy one 2026
  laptop for the harness of [0263](0263-the-hardware-test-harness.md)?
  The plan: yes.
- **Q5** -- The connectivity check's default endpoint, today Debian's
  `network-test.debian.org` (M21.14): the plan: the operator's, none by
  default.
- **Q7** -- WPA-Enterprise with MSCHAPv2 (eduroam): MD4 and DES kept in
  OpenSSL for wpa_supplicant alone? The plan: keep.
- **Q8** -- Old graphics hardware (Haswell and older) and pre-2015 Intel
  video decoding: left out? The plan: left out.
- **Q11** -- NVK, Mesa's Vulkan driver for NVIDIA: kept for NVIDIA
  machines? The plan: kept. *(Amended 2026-12-27 by [0407](0407-no-nvidia-graphics-in-atomos-1-0.md): not
  kept; atomos 1.0 supports no NVIDIA graphics, and Mesa's recipe builds no
  NVIDIA driver -- neither NVK nor Gallium's nouveau, nor Zink.)*
- **Q12** -- An exploited hole in a project atomos builds, and the project
  has released no fix yet (a patch of atomos's is excluded, point 1): the
  plan: switch the affected feature off by its build switch and ship at
  once where a switch exists, otherwise wait for the release and warn the
  machines; a fix the project publishes as a patch file is its release.
  **Answered** (noted 2026-12-30, block ownersigns; decisions-r11 R11-7)
  by the owner's D-20261223-0556-4: an exploited hole without a fix --
  the owner is asked each time; nothing is switched off by itself, as
  [the upkeep of upstream sources](../upkeep/sources.md) has it. The
  plan's answer above stands as history.
- **Q13** -- May atomos state "not affected" automatically in two more
  ways -- the kernel code is not compiled, or the recipe switched the
  feature off? The plan: yes, each with a test that proves the mapping.

Q1, glibc's maintained release branch pinned by commit as its official
release, was settled by the owner at 01:30 on 2026-12-24
(D-20261224-0130; point 1). Q10, Chromium's codecs, was settled by him at
01:47 on 2026-12-24 (D-20261224-0147): Chromium is built once, with H.264
and AAC, and counts as proprietary under
[0118](0118-one-consent-for-everything-proprietary.md)'s one switch;
without that consent there is no Chromium and atomos says so with an
error. Q9 of the report (Apple's file systems) was settled by the owner at
~03:58 (they stay out). Q4, whether a feature left out by a build switch reads as
"not built", is settled by the owner's 02:06 and written in point 3, with
its veto line. Q6, the signing device (a hardware security module or a
split), is settled by the owner at 06:52: the release key is a file, with
no hardware token, no security module and no purchase (point 8).

## Amendment (2026-12-24, block baseindex): a base goes forward only, and how it goes back in an emergency

A base built from the base line is dated by its signed release index: the
index's date is the newest moment a recipe of it was released, each
recipe's moment the one its project signed the release at (Q-277 as
amended; roadmap M24.7). The release signer refuses an index whose date
would fall behind the line's last index (`atomos_release_index::sign`,
`Declined::Earlier`): a base's `SOURCE_DATE_EPOCH` never goes back. The
coordinator ruled so on 2026-12-24 (baseindex's question Q1, option (a)):
a revert is a new release with the older content, never a switch that
lets the date fall.

**How a recipe goes back to an older upstream release in an emergency,**
step by step -- the way the refusal's own sentence names:

1. Pin the older release in the recipe as it was pinned before: its
   source, its signature and its `released` moment, which the one
   verifier holds to its project's signature as it did then.
2. Commit that change to atomos. atomos's own programs are a recipe of the
   line dated by their commit (the coordinator, 2026-12-24 06:00, O3), so
   this commit's moment is newer than every moment the line held.
3. Build the line from that commit: the changed recipe and atomos's own
   programs anew, the rest kept by their keys.
4. Ask the signer for the line's index (`SignIndex`) with every recipe's
   entry: its date is now the new commit's moment, ahead of the last, and
   the signer signs it; then the timestamp (`SignTimestamp`), which names
   it.
5. Publish both as any release, the emergency wave profile where the item
   was urgent (M9.20).

Nothing else is needed and no switch exists: a revert where the reverted
recipe did not hold the line's newest moment is an ordinary index already,
and one where it did is dated forward by step 2. Until atomos's own
programs are a recipe of the line (M24.4), an index whose newest moment
was the reverted recipe's is refused, and the revert waits for that recipe
or a newer release of any recipe of the line.

## Amendment (2026-12-25, the coordinator): which of linux-firmware's files a machine takes

Ruled by the coordinator on the independent review of the block
kernelfirmware (roadmap M24.15), which had built both points without
asking; recorded here as the plan's, open to the owner's veto like every
**(plan)** point of this record. Point 2's "device firmware from its
makers' releases" is read so:

1. **A family's files are the firmware names its drivers' `.modinfo`
   gives, united with what linux-firmware's `WHENCE` keeps for those
   drivers by its `Driver:` stanzas** -- not the `.modinfo` names alone,
   which the block's brief asked for ("exactly the closure of its modules'
   `firmware` fields"). The names alone leave out files that drivers ask
   for at run time by names they work out themselves. Measured on Debian's
   7.3.8 kernel and linux-firmware 20261124
   ([measurement 0365](../measurements/0365-the-firmware-a-kernel-s-drivers-ask-for.md)):
   Wi-Fi takes **297 files (158.5 MiB) by the names, 618 (521.2 MiB) with
   the stanzas**. What the smaller set would cost: of Intel's Bluetooth
   controllers (`btusb` with `btintel`), `.modinfo` names the patch files
   of the two oldest alone (`intel/ibt-11-5`, `intel/ibt-12-16`); every
   other one's (`intel/ibt-<hardware>-<firmware>.sfi`, 83 more files and
   38 links in `btusb`'s stanza) the driver works out from what the
   controller reports, so every newer controller would run without its
   patch; and `iwlwifi`, which
   names one API version of each card's firmware and loads the newest one
   the release has from its range, would find nothing on a card whose
   named version this release does not ship (133 of Wi-Fi's names are
   listed nowhere in it) and stay dark.
2. **No exclusion list.** The plan of the exit (the debianexit report,
   k §4) took over Debian's list of about twenty families it leaves out of
   its firmware packages. The selection is positive -- a file is laid only
   where a carried driver names it or its stanza keeps it, and never one
   `WHENCE` does not list -- so a family no carried driver asks for is
   absent by construction, and there is nothing left to exclude.
