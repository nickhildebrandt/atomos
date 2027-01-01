# The toolchain of the base line

The C library and the compiler's runtime every image of the base line
ships, and the root every other recipe of the line is compiled against,
are built by atomos from their projects' releases ([the
recipes](recipes.md); decision 0300, roadmap M24.5): Linux 7.3.11's
headers, the GNU C library 2.44 from its maintained branch
`release/2.44/master` at a pinned commit (the owner, D-20261224-0130), and
the runtime of LLVM 23.1.8 -- compiler-rt, libunwind as `libgcc_s.so.1`,
libc++ (D-20261227-0946). **No compiler is built** (the owner,
D-20261227-0946): the passes run in the Debian stable build environment
(D-20261224-0205), whose own GCC compiles glibc, as glibc's project
prefers (D-20261224-0016), and the official LLVM release, taken finished
(D-20261224-0014), builds the runtime. No image carries a compiler: what
ships is glibc, `libgcc_s.so.1` (LLVM's libunwind) and `libc++.so.1`.

The toolchain is a recipe of its own kind,
`crates/atomos-base-line/data/toolchain.yaml`, read and held to the line's
recipes by `atomos_recipe::toolchain::read` (`atomos_base_line::toolchain()`
for the line's own):

| Field | What it is |
| --- | --- |
| `environment` | The Debian stable packages laid besides Debian's required set -- tools; Debian's GCC (`gcc`, `gcc-14`) and binutils, the compiler and the assembler and linker of glibc and of every recipe that says `compiler: gcc`; and the development files a native build in the environment links against, never the line's root -- `gcc`, the package whose version is the GCC's own (what it writes into a file's `.comment`, at the version the environment's lock pins), and `requires`: each least version of a tool glibc's own installation notes ask, with the package that brings it and where the release says it. |
| `compiler` | The official LLVM release, pinned by its SHA-256 and size, unpacked into `/opt/llvm`: its Clang builds the root's runtime and the kernel headers' one helper (`scripts/unifdef`, `make LLVM=1`), and proves the root; and `comments`, what its Clang and its LLD write into a file's `.comment`, which the leak check takes as the line's own. |
| `passes` | Each pass a recipe of the line built into the root, with `because`, why the line needs it, and its own switches after the recipe's, each cited at the release and with its reason. A pass names no place and no make targets: every pass builds into the root, by its recipe's own build and install. The C library's pass names the one `locale` it compiles into the root after its install -- `C.UTF-8`, the only name the field takes, with where the release says it and why -- and its recipe ships the locale's directory: a locale on any pass but its recipe's last, an autotools build apart from its source, of a recipe that ships it, or a locale shipped and laid by no pass, is refused. A `cmake` pass -- the runtime's -- is built against the root by the official Clang, and may say that nothing links against the root yet (`links: false`), a directory of the release of its own, install components alone, or C++ compiled against the root's libc++. A recipe built in several passes declares its outputs with its last. |

`Toolchain::plan` prints every pass's plan, each titled with its reason,
which the golden `crates/atomos-base-line/tests/fixtures/plans/toolchain.txt`
holds. `Toolchain::key` is made to be **the environment of every other
recipe** (the `environment` of a recipe's key, [recipes.md](recipes.md#its-key)):
the line's run (`atomos_engine::line`, M24.4) keeps the passes' result
under it. It is made of the Debian environment's output digest -- its GCC
among what it holds -- and its description's, the compiler's pin, every
pass's plan's build as a recipe's key prints it (no output's owner or
licence), and the `source` part of its recipe's key -- every source and
switch -- the key's `line` part, the line's processor level and build
profile, the proof, and the `protocol` part, the epoch of the code that
carries a plan out: a changed environment (a point release of its GCC
among them), compiler, pass, switch, source, level, profile or protocol is
to rebuild the whole line, and a changed reason, citation, watch, owner or
licence nothing. A pass is keyed by these parts and not by a recipe's
whole key, whose environment is to be the toolchain's own result; so a
pass's recipe declares no inputs, which no part of the toolchain's key
would hold.

## The passes

```text
Debian stable environment (its GCC, binutils, make, ...) + official LLVM 23.1.8 (/opt/llvm)
  |
  1 linux-headers ----------> /destination  \
  2 glibc ------------------> /destination   | the line's root: what ships and
    (natively, by Debian's GCC)              | what every recipe compiles against
    (with C.UTF-8, by its own localedef)     |
  3 llvm-runtimes ----------> /destination   |
    (compiler-rt: builtins, start files)     | 3 to 6 by the official Clang
  4 llvm-runtimes ----------> /destination   | against the root
    (llvm-libgcc: libgcc_s.so.1)             |
  5 llvm-runtimes ----------> /destination   |
    (libc++, libc++abi linked in)            |
  6 llvm-runtimes ----------> /destination  /
    (Clang's own headers, nothing built)
  probe: a C and a C++ program, each compiled and linked in one command by
         the official Clang against the root (--sysroot), run under the
         root's own loader; and their breakers
```

Six passes, from eleven ([measurement 0355](../measurements/0355-the-base-s-gnu-part-built-pass-by-pass.md)
built the GNU part's eight; [measurement 0508](../measurements/0508-glibc-by-debian-stable-s-gcc.md) these two). Each pass's
`because` says what the line would lack without it.

- **glibc is built natively, once.** Its configure is told no other
  machine (`--build`, `--host`, `--target` are not passed), `CC=gcc` and
  `BUILD_CC=gcc` (the recipe's compiler, from the environment), and the
  root's headers (`--with-headers=/destination/usr/include`), and it is
  configured, made and installed into the root with the line's compile
  line, less what its recipe takes away. **Why no cross build is needed:**
  a cross build was there to keep the environment's C library out of what
  the line ships while a compiler of the line's own was made for it; with
  no compiler made, there is nothing to keep apart but glibc itself, and
  glibc keeps itself apart -- given its headers, it compiles without the
  system's: `-nostdinc`, then GCC's own freestanding headers (`stddef.h`,
  `stdarg.h`, the intrinsics) and the root's, its configure's
  `SYSINCLUDES` (`-nostdinc -isystem /usr/lib/gcc/x86_64-linux-gnu/14/include
  -isystem /destination/usr/include`, the fixture `glibc-config.log`) --
  and links its own libraries and programs against itself, as its
  `INSTALL` builds it on any system. Its configure's
  checks run test programs against the environment's C library; none of
  them is shipped. The order is the one glibc's own `INSTALL` gives:
  kernel headers, then the library.
- **The environment lends its tools, its GCC and nothing else.** Its
  make, shell, Python, Perl, bison and gawk run the passes; its GCC, with
  GCC's own headers, and its assembler and linker compile and link glibc;
  the runtime's passes are
  compiled by the official Clang against the root alone ([the
  runtime](#the-runtime)). No file of a Debian package is laid in the
  root: what of Debian's GCC is in it is what it compiled, below.
- **The root carries C.UTF-8, and no other locale.** glibc builds no
  locale in and its install lays none (its `NEWS` of 2.35: C.UTF-8 "is not
  built into glibc, and must be installed"), yet the sandbox gives every
  program `LANG` and `LC_ALL` `C.UTF-8`, and every image's services take
  it. So the C library's pass compiles it after its install by the
  library's own make target for its locales as files, in its build
  directory, held to the one locale by the list the target reads
  (`make localedata/install-locale-files SUPPORTED-LOCALES=C.UTF-8/UTF-8
  DESTDIR=/destination`, glibc's `INSTALL`): the `localedef` of the same
  build, run by that build's own loader under the C locale, compiles the
  release's `localedata` into `/usr/lib/locale/C.utf8`, which the recipe
  ships, before the debug information is separated. Like the probe, the
  step runs a program built for the line. Built twice in two build
  directories, and the step run twice, it gave the same 12 files, 374,805
  bytes ([measurement
  0585](../measurements/0585-c-utf8-laid-by-glibc-s-own-make-target.md)).
  A language is an image's matter, never the root's: the field takes no
  other name.
- **The links of the merged layout** come first: in the destination the
  root's links, the one table of them ([below](#the-roots-links)). glibc
  puts `ldconfig` in `/sbin` whatever its switches say, which cannot be
  changed without a patch, and through the link it lies in `/usr/sbin`;
  Clang's driver finds glibc's start files through `/lib/../lib64` (the
  runtime's link maps).

### The root's links

One table holds the links of a root laid from the line's recipes
(`atomos_objects::ROOT_LINKS`; study systemdfirst, row 16): `/bin` to
`usr/bin`, `/sbin` to `usr/sbin`, `/lib` to `usr/lib` -- Debian's merged
`/usr` (DEP 17) -- and the line's one library directory under the names
x86-64's ABI gives it, `/lib64` to `usr/lib`, where every dynamic program
names its loader (`/lib64/ld-linux-x86-64.so.2`), and `/usr/lib64` to
`lib`. The destination is laid with them below its place before its
first pass; the image's base lays them as the line's own, beside its
account databases, and refuses a recipe that lays one or a path below
one (`atomos_engine::base::lay`); and a path of an image is keyed in
their one spelling (`atomos_objects::NormalPath`: `/lib64/x` and
`/usr/lib64/x` are `/usr/lib/x`). No recipe declares them, and without
`/lib64` no dynamic program starts. systemd holds a table of a root's
links too (`base_filesystem_create`), which it lays only in its own
switch-root, nspawn and `RootDirectory=`, which atomos-init does not use
(decision 0009): a test reads that table from the systemd recipe's
release (`crates/atomos-engine/tests/fixtures/systemd/`) and holds each of
its links -- `bin`, `lib`, `sbin` and x86-64's `lib64`, the first of
`usr/lib64` and `usr/lib` that holds the loader -- to lead where the
root's link of that name leads in the laid image.

## What of Debian's GCC is in the root, and why

Debian 13's GCC 14.2 (`gcc-14` 14.2.0-19 today, at the version the
environment's lock pins) and binutils 2.44 build glibc; glibc's `INSTALL`
at the commit asks GCC 12.1 or newer and binutils 2.39 or later
(`INSTALL:478`, `:501`), which `requires` holds at every update of the
environment. What of that GCC is in the root is what any GCC-built C
library carries, and nothing that is a file of its package:

- **glibc's own code, compiled by it**: every file of glibc says
  `GCC: (Debian 14.2.0-19) 14.2.0` in its `.comment`.
- **GCC's helpers linked into glibc**: the routines of `libgcc.a` glibc
  calls, and GCC's start objects of a shared library (`crtbeginS.o`,
  `crtendS.o`), from the environment's `libgcc-14-dev`.
- **glibc's start files in every program**: `crt1.o`, `Scrt1.o`, `crti.o`
  and `crtn.o` are glibc's, compiled by that GCC, and go into each program
  linked against the root, whatever compiled the rest of it -- so every
  program names Debian's GCC beside Clang and LLD, as the study
  debianbuild's probe programs read. A library names it where it takes a
  member of `libc_nonshared.a`; the runtime's libraries, which take none,
  name only Clang and LLD.

Nothing else of the environment, but GCC's own freestanding headers that
glibc's compile includes (above): its `libgcc_s.so.1` and libstdc++ are
never linked, the runtime is LLVM's (D-20261227-0946), and the leak check
holds every file of the root to it. The same GCC compiles GMP, libxcrypt
and MPFR, each by its recipe's reason ([the recipes](recipes.md#the-compiler)).

**Trust in that GCC.** Its packages are taken as every package of the
environment is: by the archive's signature and the pinned checksum of
each, at the state the lock names. Debian's independent rebuilders
(reproduce.debian.net) reproduce binutils, libc6 and the GCC driver
packages bit for bit, but not the compiler proper:
`gcc-14-x86-64-linux-gnu` and `cpp-14-x86-64-linux-gnu` 14.2.0-19 are
"bad" there (build 151149 of 2026-03-05, as the study debianbuild read
its pages on 2026-12-27). The coordinator decided it so
(D-20261227-1347-2): "Debian's gcc-14 builds glibc, GMP, libxcrypt and
MPFR although reproduce.debian.net has not reproduced it bit for bit: its
signature and pinned checksum are checked as for every other tool of the
sandbox; the difference is read once by 01-toolchaindebian and at every
update of the pin." The reading of 14.2.0-19 is
[measurement 0508](../measurements/0508-glibc-by-debian-stable-s-gcc.md#the-rebuilders-difference):
a rebuild by its buildinfo differs from the archive in 485 of `cc1`'s
55,392 functions by machine code other than placement, order or layout,
and a second rebuild of the same inputs differs from the first as much --
Debian builds it by a profile-driven LTO bootstrap, and such a compiler is
never the same twice, so reading its functions cannot end. The
coordinator turned the question on 2026-12-29: does it make the same
libraries as compilers whose origin is known? It does: the four libraries
it builds, built by it, by both rebuilds and by a gcc-14 of the same
source bootstrapped from the official Clang without profile and without
LTO, are byte for byte equal in every one of their 2,500 files and links,
and a compiler altered in one file's optimisation is caught. The
condition is met in this form; the 1,694 functions that differ from the
archive and not between the rebuilds are recorded, and need no names
explained.

**The update of the pin** is the step that raises the lock list the
environment is laid at ([the project's lock list](packages.md#the-projects-lock-list)):
`atomos lock update`, by hand or by the daily check of trixie-security,
written as a diff of the lock list's lines. A diff that moves the
`package` line of `gcc-14` or of `cpp-14` (and with it the version the leak
check allows in `.comment`, `GCC: (Debian <version>) <upstream>`) is an
update of the pin. gcc-14 is held like every tool of the sandbox, by its
signature and pinned checksum (the coordinator's ruling of 2026-12-31 on
decisions-r56 N1): the comparison with a clean compiler that measurement
0508 made of 14.2.0-19 is not repeated at an update of the pin, and no
clean gcc-14 is bootstrapped for it.

## What the toolchain sets, and what it does not

The toolchain sets **no processor level and no build profile of its
own**: every pass takes the line's compile line, as every recipe does,
less the constraints its recipe cites:

- **glibc** sets its own fortification, stack protector and binding at
  load (`--enable-fortify-source`, `--enable-stack-protector=strong`,
  `--enable-bind-now`), so its recipe takes the profile's flags for them
  away; its start files carry CET's property notes (`--enable-cet`). Its
  loader's code that runs before the processor is checked is built for
  x86-64's first level (`--with-rtld-early-cflags=-march=x86-64`,
  D-20261223-0809-7), so an older processor is told it is not supported
  instead of crashing. It is built **without `-ftrivial-auto-var-init`**
  (basebuildplan §5.2 row 1). Its libraries lie in `/usr/lib`
  (`libc_cv_slibdir`, `libc_cv_rtlddir`, autoconf cache values on its
  configure line). It takes the kernel's headers from the root
  (`--with-headers`), the release the first pass lays. Debian's GCC is
  configured `--enable-default-pie` and `--enable-cet` (its `gcc -v`, which
  the fixture `glibc-config.log` records), so what it compiles of glibc's
  programs is position independent and marked; the study debianbuild read every one
  of glibc's 291 ELF files with BIND_NOW, RELRO, a stack not executable
  and CET's notes, and its 16 programs PIE.
- **The runtime** takes the line's compile line whole, the assembler's
  too (`ASMFLAGS`, CMake's own), and the line's link line followed by the
  root's ([the runtime](#the-runtime)). LLVM's libunwind throws with
  `-ftrivial-auto-var-init=zero` as it is: what made libgcc's unwinder
  refuse it does not hold for it (the probe throws a thousand times).

## The runtime

Every program of the line links the compiler's runtime: its builtins
(`libgcc.a`'s part), the unwinder of C++ exceptions, Rust panics and
glibc's thread cancellation and `backtrace()`, which glibc loads by the
name `libgcc_s.so.1` -- and C++ programs a C++ library. The line's are
LLVM's own, built from the release its compiler is
(`crates/atomos-base-line/data/recipes/llvm-runtimes.yaml`,
D-20261227-0946): no file of any GCC is compiled or linked into them, and
none of the official archive's runtime is taken.

- **Four passes, by the official Clang against the root.** The first
  three are CMake builds of the release's `runtimes` directory, for
  `x86_64-pc-linux-gnu` with the root as its sysroot (`CMAKE_SYSROOT`,
  `CMAKE_<LANG>_COMPILER_TARGET`), the line's profile, and the line's link
  line followed by the root's (`Toolchain::link`): LLD, and compiler-rt
  as the runtime of every link, from the resource directory the root
  itself holds, `/usr/lib/clang/23` (`-resource-dir=/destination/usr/lib/clang/23`
  -- on their link line alone: the root's resource directory holds no
  headers until the fourth pass lays them, so the runtime's own compiles
  take the official Clang's, the same release's files). The plan tells
  CMake the compilers work
  (`CMAKE_<LANG>_COMPILER_WORKS`), as LLVM's own build of its runtimes
  does (`llvm/runtimes/CMakeLists.txt:152-154@llvmorg-23.1.8`): the
  runtimes' own checks say which flags each part takes.
- **Pass 3 builds compiler-rt's builtins and start files alone**
  (`clang_rt.crtbegin-x86_64.o`, `crtend`, `libclang_rt.builtins-x86_64.a`)
  into `/usr/lib/clang/23/lib/linux`, where the driver looks for them,
  every other part of compiler-rt off. Nothing can be linked against the
  root before they exist, so the pass says so (`links: false`) and its
  configuration's checks compile and never link
  (`CMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY`).
- **Pass 4 builds llvm-libgcc** (`llvm-libgcc/docs/LLVMLibgcc.rst:27-35@llvmorg-23.1.8`):
  libunwind, marked for the shadow stack and indirect branch tracking
  (`LIBUNWIND_ENABLE_CET`), and compiler-rt's builtins again, unhidden, as
  libgcc's are -- linked into `libunwind.so.1`, which exports them with
  GCC's symbol versions. Its project lays `libgcc_s.so.1` as a link to it
  (`libgcc_s.so.1` -> `libgcc_s.so.1.0` -> `libunwind.so` ->
  `libunwind.so.1` -> `libunwind.so.1.0`), `libgcc_s.so` and the static
  `libgcc.a` and `libgcc_eh.a`. A program linked against the root names
  `libunwind.so.1` -- the soname of the file `-lgcc_s` reaches -- and
  glibc's `dlopen("libgcc_s.so.1")` finds the same object: one unwinder
  in a process (the loader's trace in [measurement 0480](../measurements/0480-the-line-s-runtime-from-llvm-s-source.md)).
- **Pass 5 builds libc++** with libc++abi linked into it
  (`LIBCXX_ENABLE_STATIC_ABI_LIBRARY`) and unwinding through
  `libgcc_s.so.1` (`LIBCXXABI_USE_LLVM_UNWINDER=OFF`): `libc++.so.1`
  needs `libunwind.so.1`, `libc.so.6` and the loader. Its hardening mode,
  the checks built into the library and the default of every program
  compiled against its headers, is `extensive`, the brief's choice unless
  it costs more than 3 %: by instructions, which load does not move, it
  costs LLVM's `opt` and `llc` 0.25 % and 0.15 % over `fast`, and a C++
  benchmark of twelve kernels none ([measurement 0480](../measurements/0480-the-line-s-runtime-from-llvm-s-source.md)).
- **Pass 6 lays Clang's own headers** -- `stddef.h`, `stdarg.h`, the x86
  intrinsics -- from the release's `clang/lib/Headers` into the root's
  resource directory, `/usr/lib/clang/23/include`, beside the runtime
  (the coordinator's ruling of 2026-12-28 under M24.89). It configures the
  LLVM project's top (`directory: llvm`) with clang, its C++ checked
  against the root's libc++ (`cxx: true`: `Toolchain::cxx`, as
  `CheckCompilerVersion.cmake` asks for a C++ library), builds nothing,
  and lays the three install components of the line's target alone
  (`components`: `core-resource-headers`, `x86-resource-headers`,
  `utility-resource-headers`). So the root's line
  (`-resource-dir=/destination/usr/lib/clang/23`) serves a compile and a
  link alike, in one command, as autoconf's `ac_link` and meson's link
  checks run; the probe compiles and links that way. The root's consumer
  line -- `--target`, `--sysroot`, the root's link line,
  `--unwindlib=libgcc`, and for C++ `Toolchain::cxx` -- is told once, in
  `atomos_recipe::toolchain`; the line's recipes take it when they are
  built against the root (basesdk2).
- **What ships**: `libgcc_s.so.1` and the links to `libunwind.so.1.0`,
  and `libc++.so.1`. Never: `libc++abi.so.1` (not built), and no static
  library -- the builtins, `libgcc.a`, `libgcc_eh.a`, `libunwind.a`,
  `libc++experimental.a` are the root's development files, as the
  headers are.
- **The shadow stack.** Every file the runtime ships carries the marks of
  indirect branch tracking and the shadow stack, BIND_NOW, RELRO and a
  stack that is not executable. The build VMs grant a process the shadow
  stack when it asks the kernel itself (`arch_prctl`), but glibc's loader
  did not turn it on for a fully marked program there, so that glibc
  refuses an unmarked `libgcc_s.so.1` under a shadow stack (its
  `INSTALL:150-151`) is cited, not shown ([measurement
  0480](../measurements/0480-the-line-s-runtime-from-llvm-s-source.md)).

## What the root is held to

- **A program of each language.** The probe compiles and links a C and a
  C++ program in one command each with the official Clang against the
  root alone (`--target`, `--sysroot`; the root's resource directory and
  libc++'s headers in the root), with the line's compile line, the
  profile's link line and the root's after it, and the root's unwinder
  (`--unwindlib=libgcc`), so both are marked as the line's programs are;
  and runs each under the root's own loader, its cache not read
  (`--inhibit-cache`). The C one says it runs on glibc 2.44, cancels a
  thread and walks its stack back -- glibc loads `libgcc_s.so.1` for both
  -- and whether the kernel holds it to a shadow stack
  (`x86_Thread_features`), the control a machine whose loader turns it on
  is read by. The C++ one throws through twenty frames a thousand times,
  leaves a thread by `pthread_exit` with a live destructor, cancels a
  `std::thread` sleeping in `sleep_for` and joins it
  (llvm/llvm-project#90041), and finds `libgcc_s.so.1` and
  `libunwind.so.1` one object -- through `libc++.so.1` and the one
  unwinder. Their breakers, a third program, run both again under the
  root's loader with the root's libraries but `libgcc_s.so.1`, and but
  the unwinder's files as well, and hold each run to failing as it should:
  glibc ending the program ("libgcc_s.so.1 must be installed"), the C++
  one not starting without `libunwind.so.1`.
- **Nothing of the environment but its GCC.** `atomos_engine::contamination`
  holds every file the toolchain makes to what is allowed, positively, by
  the one reader of ELF (`atomos_elf`): its interpreter is the psABI's
  `/lib64/ld-linux-x86-64.so.2` -- or, for glibc's own programs and
  `libc.so.6`, the same loader where glibc installs it,
  `/usr/lib/ld-linux-x86-64.so.2` (`Makeconfig:581`) -- each library it
  needs is one the root ships; it searches for libraries only if it is one
  of glibc's gconv modules (below `/usr/lib/gconv/`), and then only beside
  itself (`$ORIGIN` in `DT_RUNPATH` or `DT_RPATH`; measurement 0355 found
  14 such modules and no other file with a search path); each string of
  its `.comment` section is the official Clang's or LLD's, as
  `toolchain.yaml` names them, or the environment's GCC's at the version
  its lock pins (`GCC: (Debian 14.2.0-19) 14.2.0` today,
  `Environment::gcc_comment`; none where its version has an epoch, which
  no `gcc-N` package has had) -- any other GCC, another version of it, or
  another compiler of the environment such as Debian's Clang is said; and
  its bytes name no directory of the environment -- Debian's multiarch
  `/x86_64-linux-gnu`, `/opt/llvm/`. An object file -- a start file such
  as `crt1.o` -- is held by its `.comment` and its bytes, and a static
  library member by member, as the programs later linked with them would
  carry them; an archive that does not read is not taken as clean. A
  property test builds files of every mix of the line's and the
  environment's and holds the check to the mix; the breakers are a library
  linked against `/usr/lib/x86_64-linux-gnu` (one searching it, one
  needing Debian's `libstdc++.so.6`), a file, a start file and an archive
  member another GCC made (Debian's GCC at another version, a GCC 16.2
  built from source), a search path outside the gconv modules, and a cut
  archive.
- **What the release asks of the environment.** glibc's `INSTALL` names
  the least version of each tool it is built with, the compiler and
  binutils among them; `toolchain.yaml` keeps each with its citation, and
  `atomos_engine::requirement::unmet` holds them to the environment's
  packages, compared by their upstream part as dpkg compares versions, at
  each update of the environment's state. A requirement names one of the
  environment's packages or one of Debian's required set the file names
  (`required`: GNU sed, which glibc asks for); every version the notes
  name that is not held is listed in the file with why -- the line's own
  kernel headers, and what only changing a release's sources, its manual
  or its pretty printers' tests would need.

What the check proves, and what not: that no file of the root searches,
needs, loads or records anything of the environment but what its GCC
compiled -- no interpreter, library, search path or directory of it, no
other compiler of it in a `.comment`, in a program, a library, a start
file or a static library's member. It does not prove what the
environment's tools *did*: a fault in Debian's GCC or binutils, or in its
make, Perl, Python, bison, gawk or sed that ran the passes and generated
sources, leaves no name in the code it changed. The second builder that
would have checked further is struck (D-20261224-0010); what holds the
code's behaviour is the probe, which proves that a C and a C++ program
link and run, the repeat of the build (measurement 0508: glibc by the
same GCC twice, bit for bit), and beyond them glibc's proof: atomos's own
programs of the C library's formatting, conversion, string and memory
functions under the profile's fortification, locales and converters,
threads and credentials, and the loader's search and tunables, run in the
root as an image runs them ([the recipes](recipes.md), "The proofs of the
libraries"; roadmap M24.92). A fault of the environment's tools that
changes what one of them does turns it red; one in a part no proof calls
stays unseen. glibc's suite is not run (D-20261225-0414-8).

## Where it runs

On the build VMs only. glibc by Debian's GCC took about a minute and a half
of wall time on 48 jobs of a build VM of 64 vCPUs under load (the study
debianbuild: configure, make and install 84.5 s), the runtime's four
passes about a minute and a half ([measurement 0480](../measurements/0480-the-line-s-runtime-from-llvm-s-source.md)).
Every pass runs in a sandbox over the Debian environment with the fixed
places `/source`, `/build`, `/destination` and `/opt/llvm`, a clean
environment, `PATH=/opt/llvm/bin:/usr/bin` -- the official archive names
its programs by LLVM's own names, so `gcc`, `as` and `ld` are the
environment's -- `SOURCE_DATE_EPOCH` and glibc's heap step, as every
recipe's build but a cargo build's (`GLIBC_TUNABLES`, [the
recipes](recipes.md)). The programs glibc's build runs on the build
machine while it builds, its generators, are compiled by the same GCC
(`BUILD_CC=gcc`, `configure.ac:54-56`).
One program built for the line runs in a pass: glibc's `localedef`,
which compiles C.UTF-8 into the root by that build's own loader (above,
"The root carries C.UTF-8"); as the probe's programs, it needs a build
machine that runs the line's processor level and a kernel the line's
glibc takes.

## Caveats

- **glibc's branch commit comes from a mirror.** The project's own host
  offers no archive of a commit ("403 - Snapshots not allowed" from
  sourceware's gitweb) and GitHub's mirror stopped before the branch, so
  the recipe's file is repo.or.cz's snapshot of the commit, made on demand
  -- never an archive of atomos's own. Its bytes are not pinned, as a
  snapshot made again may differ in them; its content is: the commit's git
  tree and a SHA-256 over its files in a canonical form ([the
  recipes](recipes.md), `commit`), both held before anything else reads
  the archive. That `release/2.44/master` on sourceware holds the commit
  was verified there once (2026-12-24, its tip then); the facility runs no
  git client.
- **The minimum versions and the GCC's version have no caller yet.** The
  line's run (`atomos_engine::line`, M24.4) keys the toolchain by
  `Toolchain::key` and holds its root to the leak check
  (`atomos_engine::contamination::contaminations`), with the environment's
  packages and their versions as its grounds name them, before the store
  keeps it; `atomos_engine::requirement::unmet` asks the same packages,
  which the run's grounds are to be laid from (the line's command, its
  second part).
- **The GCC's `.comment` is read from its package's version.** Debian
  builds its GCC with the source package's version as its own
  identification; a binary-only rebuild of the package (`+b1`) would give
  the binary package a version the compiler does not write, and the leak
  check then says every GCC-built file -- a red to read, never a file let
  through.
- **Clang searches its own directories first.** The official Clang puts
  `/opt/llvm/include/x86_64-unknown-linux-gnu`,
  `/opt/llvm/lib/x86_64-unknown-linux-gnu` and its own libc++'s headers,
  `/opt/llvm/include/c++/v1`, before the sysroot. Against the root it is
  told the target `x86_64-pc-linux-gnu`, whose directories the archive
  does not have, and libc++'s headers in the root by name
  (`-stdlib++-isystem`); the runtime's link maps name no file of
  `/opt/llvm`, and the leak check holds what a recipe makes.
- **glibc's effective switches are held.** Its one configure is held: each
  of its switches, and each the pass adds, by the output variable or the
  definition config.log records of it (`output`, `define`, `records`),
  with fatal option checking.
