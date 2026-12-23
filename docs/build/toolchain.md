# The toolchain of the base line

The compiler, the linker and the C library every recipe of the base line
is built with ([the recipes](recipes.md); decision 0300, roadmap M24.5)
are built by atomos too, from their projects' signed releases: GNU
binutils 2.47, GCC 16.2.0 and the GNU C library 2.44, against Linux
7.3.10's headers. No host compiler, no host C library and no host header
reaches what the line ships. glibc is **held** for now (below): built as a
stage of the bootstrap, delivered by nothing.

The toolchain is a recipe of its own kind,
`crates/atomos-recipe/data/toolchain.yaml`, read and held to the line's
recipes by `atomos_recipe::toolchain::read` (`line::toolchain()` for the
line's own). It names two things:

| Field | What it is |
| --- | --- |
| `stage0` | What builds the first pass: a distribution's container images, each pinned by its manifest's SHA-256, laid one over another into the root every pass runs in, and the C, C++ and Rust compilers in it. |
| `passes` | Each pass a recipe of the line built for a place -- `tools`, `sysroot` or `destination` -- with its own switches after the recipe's, each cited at the release's tag; a pass may leave the recipe's own switches out (`own: false`) and name the Makefile's targets it makes and installs by. |

`Toolchain::plan` prints every pass's plan, which the golden
`crates/atomos-recipe/tests/fixtures/plans/toolchain.txt` holds;
`Toolchain::key` is **the environment of every other recipe**
(`Inputs::environment`): the stage 0's images, every pass's plan and each
pass's recipe key -- every source and switch, the line's processor level
and build profile -- and the engine's epoch. A changed stage 0, pass,
switch, source, level or profile rebuilds the whole line; a changed
citation, watch or licence rebuilds nothing.

## The bootstrap

The passes are the GNU toolchain's own cross bootstrap, as GCC's
installation manual describes it:

```text
stage 0 (StageX's gcc, make, shell, Python, Perl, bison, rsync)
  |
  +- binutils ---------------> /tools        a cross binutils for x86_64-pc-linux-gnu
  +- gcc (own: false) -------> /tools        a cross GCC without a C library
  +- linux-headers ----------> /sysroot      the kernel's user-space interface
  +- glibc ------------------> /sysroot      built by that GCC
  +- gcc --------------------> /tools        the whole cross GCC, the line's switches
  +- glibc ------------------> /sysroot      again, by the whole GCC
  +- linux-headers ----------> /destination  \
  +- glibc ------------------> /destination   | what the line ships and
  +- binutils ---------------> /destination   | builds with
  +- gcc --------------------> /destination  /
```

- **Nothing is built for the machine it is built on.** The build machine
  is named `x86_64-build-linux-gnu` in every pass, a name of no
  distribution. The tools run on it and make code for
  `x86_64-pc-linux-gnu`; everything for the sysroot and the destination is
  built for `x86_64-pc-linux-gnu` as its host. So configure never runs a
  program it built for the line, and a cross compiler searches only its
  sysroot (`--with-sysroot`): no header, library or `pkg-config` file of
  the host is ever found. An optional library that
  configure would detect -- zstd, isl, jansson -- is switched off where
  the release names it, so that nothing depends on what a host carries.
- **The host lends its kernel and nothing else.** The stage 0 is the root
  every pass runs in: its compiler builds the three passes for the tools,
  and its make, shell, Python, Perl, bison and rsync run all of them. That the
  result does not depend on the host is measured, not argued
  ([measurement 0229](../measurements/0229-the-toolchain-bootstrapped-twice.md)):
  the same stage 0 on another VM gives the same bytes for everything but
  the info pages' index, which no recipe ships; a
  second build on another distribution with another stage 0 -- LLVM's
  clang on Debian's userland, a diverse double compilation -- gives the
  same bytes for GCC's runtime libraries, all of glibc and binutils and
  Linux's headers, but not for GCC's own programs (below); and a host
  without seven of its development packages gives the same bytes for
  everything.
- **The sysroot's links** come first: `/lib` and `/lib64` to `usr/lib`,
  the line's one library directory under the names the merged layout and
  x86-64's ABI (the loader at `/lib64/ld-linux-x86-64.so.2`) give it. The
  line's image lays the same links (its layer zero, M24.3).
- **The merged layout in the destination.** GCC puts its runtime
  libraries in `$libdir/../lib64`, x86-64's multilib directory, even
  without multilib (`gcc/config/i386/t-linux64:36`), and its top-level
  Makefile hands no variable of make's command line on to its own
  (`Makefile.in` sets `MAKEOVERRIDES` empty); glibc puts `ldconfig` in
  `/sbin` whatever its switches say (`sysdeps/gnu/configure.ac:24`).
  Neither can be changed without a patch, so each pass for the destination
  begins with the links `/sbin` to `usr/sbin` and `/usr/lib64` to `lib`,
  through which libgcc_s, libstdc++ and libatomic lie in `/usr/lib` beside
  the C library and `ldconfig` in `/usr/sbin`; the image lays the same
  links.

## What the toolchain sets, and what it does not

The toolchain sets **no processor level and no build profile of its
own**. GCC takes the line's level as its default by `--with-arch`
(the recipe names the option, `atomos_recipe::system::LevelOption`; the
line's `baseline` is the value), and every pass for the sysroot and the destination takes the
line's compile line, as every recipe does. GCC's defaults make the
profile's protections hold for what any recipe compiles:

| GCC switch | What every program and library of the line gets |
| --- | --- |
| `--enable-default-pie` | position-independent programs, which no `CFLAGS` can give a library-and-program build without breaking the library's link |
| `--enable-default-ssp` | the stack protector |
| `--enable-cet` | CET's property notes in GCC's runtime libraries |
| `--with-linker-hash-style=gnu`, `--enable-linker-build-id` | GNU hash tables and a build ID in every link |
| `--with-arch=<the line's level>` | the line's level where a recipe's own flags name none |

The C library is built with its own fortification, stack protector and
binding at load (`--enable-fortify-source`,
`--enable-stack-protector=strong`, `--enable-bind-now`, upstream's
switches for what the profile's flags would do), and its start files with
`-fcf-protection`, so that what links them keeps IBT and SHSTK. Its
recipe's constraints, each cited, take away what it sets itself and the
one flag it cannot take: `-fstrict-flex-arrays=3`, against which its
`gconv.h` declares a zero-length array that `-Werror=array-bounds`
refuses. GCC's recipe takes `-ftrivial-auto-var-init=zero` away from one
variable alone (`only: CFLAGS_FOR_TARGET`): zeroing the unwinder's context
at the line's level asks for a stack aligned to 32 bytes, which a function
returning by `__builtin_eh_return` cannot realign, so libgcc's
`_Unwind_RaiseException` is refused (`gcc/config/i386/i386.cc:10529`).
`CFLAGS_FOR_TARGET` is the C of GCC's target libraries, libgcc and
libatomic alike (`configure.ac:3003-3017`), so both are built without it;
GCC's own programs (`CFLAGS`, `CXXFLAGS`) and libstdc++
(`CXXFLAGS_FOR_TARGET`) keep it, as the producer strings of their debug
information show (measurement 0229).

The stage 0's `rustc` and `cargo` (StageX's Rust 1.97.1, with the LLVM C++
library, ABI library and unwinder its driver links) build the line's Rust
recipes. No pass of the toolchain uses them; they are pinned and in the
key like every image of the stage 0, so that a Rust recipe's compiler is
named by the line's environment as its C compiler is.

## Where it runs

On the build VMs only: the bootstrap is **3.7 to 4.4 vCPU-hours**, 17
to 21 minutes on a build VM of 64 vCPUs, all ten passes (measurement 0229). Every pass runs in a sandbox whose root is the stage 0's images, with
the fixed places `/source`, `/build`, `/tools`, `/sysroot` and
`/destination`, a clean environment, and `SOURCE_DATE_EPOCH`. Decision
0115's two builders build it on two host distributions and must agree bit
for bit; where the second builder lives is the patch-version pipeline's
(M24.12).

## Caveats

- **glibc is the 2.44 release, not its maintained branch.** The branch
  `release/2.44/master` carried 113 commits past the tag on 2026-12-21, 16
  of them CVE fixes. Its project publishes no archive of a branch commit
  (sourceware's snapshots refuse automated clients), so building it needs a
  source of git's kind -- a repository, a commit and its tree -- which the
  recipe format and the one verifier lack. The owner's answer to
  debianexit's Q1 decides whether the branch counts as the release; the
  source kind is then a block of its own. Until then the recipe is
  **held** (`held`, with this reason): every pass after the first compiles
  against glibc, so it is built as a stage of the bootstrap, but its plans
  declare no outputs and nothing delivers it into an image. A test holds
  glibc as the one held recipe and its three passes as delivering
  nothing.
- **The stage 0's images are pinned, not verified by their signatures.**
  StageX signs each image's digest by several maintainers' OpenPGP keys;
  `atomos_engine::release::verify` has no kind for an image's signatures
  yet, so the pin is atomos's own.
- **GCC's own programs are not yet a fixpoint.** GCC's generators run on
  the stage 0's C library while GCC is built, and the order they number
  its instruction patterns in follows it: `cc1` and the drivers differ
  between two stage 0s, though the two compilers compile everything the
  line ships identically. Thirteen ELF files differ: `cc1`, `cc1plus`,
  `lto1`, `lto-dump`, `gcov`, `cpp`, `gcc`, `g++`, `c++` and the four
  `x86_64-pc-linux-gnu-` drivers. A GCC built by the line's GCC on the
  line's C library -- a pass in a root of the destination, which needs the
  line's own make, shell and Perl -- closes it (roadmap M24.65).
- **No pass runs its release's test suite yet.** What a pass builds for the
  target runs on no build machine before the toolchain's own root exists:
  the suites of binutils, GCC and glibc run in that root, the toolchain's
  next pass.
