# The toolchain of the base line

The C library and the compiler's runtime every image of the base line
ships, and the root every other recipe of the line is compiled against,
are built by atomos from their projects' releases ([the
recipes](recipes.md); decision 0300, roadmap M24.5): Linux 7.3.11's
headers, GNU binutils 2.47, GCC 16.2.0 with GMP 6.3.0, MPFR 4.2.2 and MPC
1.3.1 beside it, the GNU C library 2.44 from its maintained branch
`release/2.44/master` at a pinned commit (the owner, D-20261224-0130), and
the runtime of LLVM 23.1.8 -- compiler-rt, libunwind as `libgcc_s.so.1`,
libc++ (D-20261227-0946). The passes run in the Debian stable build
environment (D-20261224-0205); the tools and the runtime are built by the
official LLVM release, taken finished (D-20261224-0014), and glibc by GCC
(D-20261224-0016). No image carries a compiler: what ships is glibc,
`libgcc_s.so.1` (LLVM's libunwind) and `libc++.so.1`.

The toolchain is a recipe of its own kind,
`crates/atomos-base-line/data/toolchain.yaml`, read and held to the line's
recipes by `atomos_recipe::toolchain::read` (`atomos_base_line::toolchain()`
for the line's own):

| Field | What it is |
| --- | --- |
| `environment` | The Debian stable packages laid besides Debian's required set -- tools, and the development files the official Clang compiles the tools against, never the line's root -- and `requires`: each least version of a tool a release's own installation notes ask, with the package that brings it and where the release says it. |
| `compiler` | The official LLVM release, pinned by its SHA-256 and size, unpacked into `/opt/llvm`: its Clang builds the tools and the root's runtime, and proves the root; and `comments`, what its Clang and its LLD write into a file's `.comment`, which the leak check takes as the line's own. |
| `passes` | Each pass a recipe of the line built for a place -- `tools`, `sysroot` or `destination` -- with `because`, why the line needs it, and its own switches after the recipe's, each cited at the release and with its reason; a pass may leave the recipe's own switches out (`own: false`) and name the Makefile's targets it makes and installs by. The C library's pass into the destination names the one `locale` it compiles into the root after its install -- `C.UTF-8`, the only name the field takes, with where the release says it and why -- and its recipe ships the locale's directory: a locale on any pass but its recipe's last into the destination, an autotools build apart from its source by its Makefile's default targets, of a recipe that ships it, or a locale shipped and laid by no pass, is refused. A `cmake` pass -- the runtime's -- is built into the destination alone, against the root, by `CMake`'s own build and install (no make targets), and may say that nothing links against the root yet (`links: false`). A recipe built in several passes into the destination declares its outputs with its last. |

`Toolchain::plan` prints every pass's plan, each titled with its reason,
which the golden `crates/atomos-base-line/tests/fixtures/plans/toolchain.txt`
holds. `Toolchain::key` is made to be **the environment of every other
recipe** (the `environment` of a recipe's key, [recipes.md](recipes.md#its-key)):
the line's run (`atomos_engine::line`, M24.4) keeps the passes' result
under it, and keys every other recipe by that result's output digest. It is made of the Debian
environment's output digest and its description's, the compiler's pin,
every pass's place, its plan's build as a recipe's key prints it (no
output's owner or licence), and the `source` part of its
recipe's key -- every source and switch -- the key's `line` part, the
line's processor level and build profile, the proof, and the `protocol`
part, the epoch of the code that carries a plan out: a changed
environment, compiler, pass, switch, source, level, profile or protocol is
to rebuild the whole line, and a changed reason, citation, watch, owner or
licence nothing. A pass is keyed by these parts and not by a recipe's
whole key, whose `compiler` parts name the compilers the toolchain itself
makes; so a pass's recipe declares no inputs, which no part of the
toolchain's key would hold.

## The passes

The passes are the GNU toolchain's own cross build, as GCC's installation
manual ("Building a cross compiler") and glibc's
`scripts/build-many-glibcs.py` build a C library and the compiler that
needs it:

```text
Debian stable environment + official LLVM 23.1.8 (/opt/llvm)
  |
  1 linux-headers ----------> /sysroot      the kernel's interface for the first C library
  2 binutils ---------------> /tools        a cross binutils for x86_64-pc-linux-gnu
  3 gcc (own: false) -------> /tools        a cross GCC without a C library
  4 glibc ------------------> /sysroot      the first C library, by that GCC
  5 gcc --------------------> /tools        the whole cross GCC, C and C++
  6 linux-headers ----------> /destination  \
  7 glibc ------------------> /destination   |
    (with C.UTF-8, by its own localedef)     |
  8 llvm-runtimes ----------> /destination   | the line's root: what ships and
    (compiler-rt: builtins, start files)     | what every recipe compiles against;
  9 llvm-runtimes ----------> /destination   | 8 to 11 by the official Clang
    (llvm-libgcc: libgcc_s.so.1)             | against the root
 10 llvm-runtimes ----------> /destination   |
    (libc++, libc++abi linked in)            |
 11 llvm-runtimes ----------> /destination  /
    (Clang's own headers, nothing built)
  probe: a C and a C++ program, each compiled and linked in one command by
         the official Clang against the root (--sysroot), run under the
         root's own loader; and their breakers
```

Eleven passes, from toolchainboot's ten ([measurement 0355](../measurements/0355-the-base-s-gnu-part-built-pass-by-pass.md)),
with GCC's runtime pass replaced by the runtime's four (decision 0300
point 2, as amended 2026-12-28): glibc built a second time into the
sysroot by the whole GCC is not needed, and binutils in the destination
is not, since no image carries a linker. Each pass's `because` says what
the line would lack without it.

- **Nothing is built for the machine it is built on.** The build machine
  is named `x86_64-build-linux-gnu` in every pass, a name of no
  distribution. The tools run on it and make code for
  `x86_64-pc-linux-gnu`; everything for the sysroot and the destination is
  built for `x86_64-pc-linux-gnu` as its host. So configure never runs a
  program it built for the line -- the one a pass runs is glibc's
  `localedef`, after its install (below) -- and a cross compiler searches
  only its sysroot (`--with-sysroot`): no header, library or `pkg-config`
  file of the environment is ever found. An optional library configure
  would detect -- zstd, isl -- is switched off where the release names it.
- **No three-stage bootstrap.** GCC's bootstrap builds a native compiler
  three times and compares the last two; a compiler for another root than
  the one it runs in is built once (`gcc/doc/install.texi`, "Building a
  cross compiler", and `--disable-bootstrap` beside `--with-sysroot`).
  Whether what it makes depends on the environment is held by the leak
  check below, not by a bootstrap -- a departure, named under "The cross
  build, a departure".
- **The environment lends its tools and nothing else.** Its make, shell,
  Python, Perl, bison and gawk run the passes, and the official Clang
  compiles the tools against the environment's C library -- tools only.
  The sysroot's passes and glibc's in the destination are compiled by the
  line's own GCC against the line's own glibc; the runtime's by the
  official Clang against the root alone ([the runtime](#the-runtime)).
- **The root carries C.UTF-8, and no other locale.** glibc builds no
  locale in and its install lays none (its `NEWS` of 2.35: C.UTF-8 "is not
  built into glibc, and must be installed"), yet the sandbox gives every
  program `LANG` and `LC_ALL` `C.UTF-8`, and every image's services take
  it. So the C library's pass into the destination compiles it after its
  install by the library's own make target for its locales as files, in
  its build directory, held to the one locale by the list the target reads
  (`make localedata/install-locale-files SUPPORTED-LOCALES=C.UTF-8/UTF-8
  DESTDIR=/destination`, glibc's `INSTALL`): the `localedef` of the same
  build, run by that build's own loader under the C locale, compiles the
  release's `localedata` into `/usr/lib/locale/C.utf8`, which the recipe
  ships, before the debug information is separated. Like the probe, the
  step runs a program built for the line; configure still runs none. Built
  twice in two build directories, and the step run twice, it gave the same
  12 files, 374,805 bytes ([measurement
  0585](../measurements/0585-c-utf8-laid-by-glibc-s-own-make-target.md)).
  A language is an image's matter, never the root's: the field takes no
  other name.
- **The links of the merged layout** come first: `/lib` and `/lib64` to
  `usr/lib` in the sysroot, and in the destination the root's links, the
  one table of them ([below](#the-roots-links)). glibc puts `ldconfig` in
  `/sbin` whatever its switches say, which cannot be changed without a
  patch, and through the link it lies in `/usr/sbin`; Clang's driver
  finds glibc's start files through `/lib/../lib64` (the runtime's link
  maps).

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

## What the toolchain sets, and what it does not

The toolchain sets **no processor level and no build profile of its
own**. GCC takes the line's level as its default by `--with-arch` (the
recipe names the option, `atomos_recipe::system::LevelOption`; the line's
`baseline` is the value), and every pass for the sysroot and the
destination takes the line's compile line, as every recipe does, less the
constraints its recipe cites:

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
  configure line). Both of its passes take the kernel's headers from the
  sysroot (`--with-headers`), the same release the destination lays.
- **GCC**'s defaults make the profile's protections hold for what it
  compiles -- glibc: `--enable-default-pie`, `--enable-default-ssp`,
  `--enable-cet`, `--with-linker-hash-style=gnu`,
  `--enable-linker-build-id`.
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
- **Pass 8 builds compiler-rt's builtins and start files alone**
  (`clang_rt.crtbegin-x86_64.o`, `crtend`, `libclang_rt.builtins-x86_64.a`)
  into `/usr/lib/clang/23/lib/linux`, where the driver looks for them,
  every other part of compiler-rt off. Nothing can be linked against the
  root before they exist, so the pass says so (`links: false`) and its
  configuration's checks compile and never link
  (`CMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY`).
- **Pass 9 builds llvm-libgcc** (`llvm-libgcc/docs/LLVMLibgcc.rst:27-35@llvmorg-23.1.8`):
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
- **Pass 10 builds libc++** with libc++abi linked into it
  (`LIBCXX_ENABLE_STATIC_ABI_LIBRARY`) and unwinding through
  `libgcc_s.so.1` (`LIBCXXABI_USE_LLVM_UNWINDER=OFF`): `libc++.so.1`
  needs `libunwind.so.1`, `libc.so.6` and the loader. Its hardening mode,
  the checks built into the library and the default of every program
  compiled against its headers, is `extensive`, the brief's choice unless
  it costs more than 3 %: by instructions, which load does not move, it
  costs LLVM's `opt` and `llc` 0.25 % and 0.15 % over `fast`, and a C++
  benchmark of twelve kernels none ([measurement 0480](../measurements/0480-the-line-s-runtime-from-llvm-s-source.md)).
- **Pass 11 lays Clang's own headers** -- `stddef.h`, `stdarg.h`, the x86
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
- **Nothing of the environment.** `atomos_engine::contamination` holds
  every file the toolchain makes to the line's own, positively, by the
  one reader of ELF (`atomos_elf`): its interpreter is the psABI's
  `/lib64/ld-linux-x86-64.so.2` -- or, for glibc's own programs and
  `libc.so.6`, the same loader where glibc installs it,
  `/usr/lib/ld-linux-x86-64.so.2` (`Makeconfig:581`) -- each library it needs is one the line
  ships, it searches for libraries only beside itself (`$ORIGIN` in
  `DT_RUNPATH` or `DT_RPATH`, as glibc's gconv modules do), each string
  of its `.comment` section is the line's GCC's (`GCC: (GNU) 16.2.0`) or
  the official Clang's or LLD's, as `toolchain.yaml` names them, and
  its bytes name no directory of the environment -- Debian's multiarch
  `/x86_64-linux-gnu`, `/tools/`, `/sysroot/`, `/opt/llvm/`. An object
  file -- a start file such as `crt1.o` -- is held by its `.comment` and
  its bytes, and a static library member by member, as the programs later
  linked with them would carry them; an archive that does not read is not
  taken as clean. A property test builds files of every mix of the line's
  and the environment's and holds the check to the mix; the breakers are
  a library whose `DT_RUNPATH` is `/usr/lib/x86_64-linux-gnu`, a start
  file and an archive member Debian's GCC made, and a cut archive.
- **What the releases ask of the environment.** glibc's `INSTALL` and
  GCC's installation manual name the least version of each tool they are
  built with; `toolchain.yaml` keeps each with its citation, and
  `atomos_engine::requirement::unmet` holds them to the environment's
  packages, compared by their upstream part as dpkg compares versions, at
  each update of the environment's state. A requirement names one of the
  environment's packages or one of Debian's required set the file names
  (`required`: GNU sed, which glibc asks for, and tar, which GCC does);
  every version the two notes name that is not held is listed in the file
  with why -- the line's own compilers, binutils and kernel headers, GCC's
  libraries built in its tree, and what only changing a release's sources,
  its manual or its pretty printers' tests would need.

## The cross build, a departure

GCC's own way to build a native compiler is its three-stage bootstrap,
which compares the second stage's objects with the third's. The passes
build cross instead, once, as GCC's manual builds a compiler for another
root; the coordinator accepted that as a named departure (2026-12-24,
the review of gnupart). It rests on the leak check alone, which proves
what the root *names*: that no file the toolchain made searches, needs,
loads or records anything of the environment -- no interpreter, library,
search path or directory of it, no compiler of it in a `.comment`, in a
program, a library, a start file or a static library's member. It does not
prove what the environment's tools *did*: a fault in the official Clang
that built the tools, or in Debian's make, Perl, Python, bison, gawk or
sed that ran the passes and generated sources, leaves no name in the code
it changed. A bootstrap's comparison would catch only the part of such a
fault that makes GCC build itself differently, and the second builder
that would have checked further is struck (D-20261224-0010); what holds
the code's behaviour is the probe, which proves that a C and a C++
program link and run, and beyond it glibc's proof: atomos's own programs
of the C library's formatting, conversion, string and memory functions
under the profile's fortification, locales and converters, threads and
credentials, and the loader's search and tunables, run in the root as an
image runs them ([the recipes](recipes.md), "The proofs of the
libraries"; roadmap M24.92). A fault of the environment's tools that
changes what one of them does turns it red; one in a part no proof calls
stays unseen. glibc's suite is not run (D-20261225-0414-8).

GCC is built twice: pass 3 without a C library and pass 5 whole. They
stay two builds: GCC's installation
manual gives no way to build the whole cross compiler once before its C
library exists. It asks for the target's C library and headers before
configuring (`gcc/doc/install.texi:243-247`, `:3438-3442`), and says that
without them libgcc's exception handling cannot be built for GNU/Linux
(`--without-headers`, `:2814-2817`); the C-library-less first GCC is
glibc's procedure (`scripts/build-many-glibcs.py:1569-1591`), not the
manual's. What they cost, from measurement 0355: pass 3 about 2.8 minutes
(170 s) and pass 5 about 4.2 minutes (253 s); GCC's runtime pass, about
6 minutes (362 s), is gone.

## Where it runs

On the build VMs only: the passes took about 26 minutes of wall time on 48
jobs of a build VM of 64 vCPUs with GCC's runtime pass, ten of them
glibc's suite, which they run no more (D-20261225-0414-8), and the most of
the rest GCC (measurement 0355); the runtime's four passes take about a
minute and a half where GCC's took six ([measurement
0480](../measurements/0480-the-line-s-runtime-from-llvm-s-source.md)).
Every pass runs in a sandbox over the Debian environment with the fixed
places `/source`, `/build`, `/tools`, `/sysroot`, `/destination` and
`/opt/llvm`, a clean environment,
`PATH=/tools/bin:/opt/llvm/bin:/usr/bin`, `SOURCE_DATE_EPOCH` and glibc's
heap step, as every recipe's build but a cargo build's (`GLIBC_TUNABLES`,
[the recipes](recipes.md)). The programs a build runs on the build machine
while it builds -- glibc's and GCC's generators -- are compiled by the
official Clang too: the passes say `BUILD_CC=clang` and
`CC_FOR_BUILD=clang`, `CXX_FOR_BUILD=clang++`, which configure would
otherwise take as `gcc` from `PATH` (glibc's `configure.ac:54-56`, GCC's
`configure.ac:1452-1457`). One program built for the line runs in a pass:
glibc's `localedef`, which compiles C.UTF-8 into the destination by that
build's own loader (above, "The root carries C.UTF-8"); as the probe's
programs, it needs a build machine that runs the line's processor level
and a kernel the line's glibc takes.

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
- **The minimum versions have no caller yet.** The line's run
  (`atomos_engine::line`, M24.4) keys the toolchain by `Toolchain::key` and
  holds its root to the leak check
  (`atomos_engine::contamination::contaminations`) before the store keeps
  it; `atomos_engine::requirement::unmet` asks the environment's packages,
  which the run's grounds are to be laid from (the line's command, its
  second part).
- **Clang searches its own directories first.** The official Clang puts
  `/opt/llvm/include/x86_64-unknown-linux-gnu`,
  `/opt/llvm/lib/x86_64-unknown-linux-gnu` and its own libc++'s headers,
  `/opt/llvm/include/c++/v1`, before the sysroot. Against the root it is
  told the target `x86_64-pc-linux-gnu`, whose directories the archive
  does not have, and libc++'s headers in the root by name
  (`-stdlib++-isystem`); the runtime's link maps name no file of
  `/opt/llvm`, and the leak check holds what a recipe makes.
- **The effective switches of GCC and binutils are not held.** Their
  top-level configure hands each switch to the configure of every
  directory, each of which writes a config.log of its own, and their
  valued switches decide no conditional, definition or summary line: each
  recipe says so (`unread`), and holding them is M24.5's follow-up.
  glibc's one configure is held: each of its switches, and each the
  passes add, by the output variable or the definition config.log records
  of it (`output`, `define`, `records`), with fatal option checking.
