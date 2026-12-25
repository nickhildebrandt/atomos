# The recipes of the base line

How atomos builds the base of its images from its projects' own releases,
instead of taking Debian's packages (decision 0300, roadmap M24). Each
library or program of the base is a **recipe**: one file of atomos's
configuration language ([decision 0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md)),
under `crates/atomos-recipe/data/recipes/`, read by the crate
`atomos-recipe`, which owns the format; `atomos_engine::release` is the one
verifier of a release. The three that prove the format are OpenSSL 3.5.10,
util-linux 2.42.4's libraries and zlib-rs 0.6.10's C library; k3s
v1.37.4+k3s1 is the first Go recipe ("Go, and k3s", below).

```text
recipe file ──read──▶ Recipe ──plan(line)──▶ Plan ──key(line, inputs)──▶ key
   │                    │                     │
   │ source, keys       │ outputs, licence    │ every variable, every command,
   ▼                    ▼                     ▼ every output
verify(source, …)   held to what the build   golden: tests/fixtures/plans/plans.txt
                    installed
```

## What a recipe says

| Field | What it is |
| --- | --- |
| `name`, `version`, `tag` | The recipe, the release, and the tag its project names it by; every citation of the recipe is read at that tag. |
| `licence` | An SPDX expression read from the release's own files, with where (`verified_in`); an output whose licence differs says its own. |
| `source` | The release: an HTTPS address, its SHA-256 and size, and how its project vouches for it (below). |
| `watch` | Where new releases are seen (`github`, `gitlab`, `listing`, `kernel`, `gnome`, `chromium`), how its fixes arrive -- `fixes_in: point`, `series` or `major` -- and, for the kernel, what bounds it (`limited_by: openzfs`, OpenZFS's `META` `Linux-Maximum`). |
| `build` | The build system's kind -- `autotools`, `meson`, `cmake`, `make`, `cargo`, `kernel` or `go` -- and its switches as typed data, each with its `reason` (below). |
| `profile` | Departures from the build profile and upstream constraints (below); usually nothing. |
| `check` | The project's own test command, run after the build, or `none` with the reason; a recipe that says neither does not parse. A Go build's may instead be its tests (`go:`): of every package a pattern of its directory names (`packages: ./pkg/...`), as `go list` lists them with the build's tags, but those it excepts, each by its import path with its reason (`except:`) -- so that a package the release adds later is tested by itself, and the build fails where an excepted package is no longer listed. |
| `outputs` | Every file, link and directory it installs, each with its mode and, where it is not root's, its owner: `runtime` what an image ships, `development` what only other recipes build against. |

Every claim about the release -- a switch, the licence, a constraint, the
platform, the install's targets, a library's link -- carries `verified_in`:
one `file:lines` at least, read in the release itself and said as
`file:lines@tag` -- `configure.ac:1297-1301@v2.42.4`. An empty list does
not parse. A
switch is a value of its own kind (`enable`, `disable`, `with`, `without`,
`set`), and the build system's kind spells it:

| Kind | `enable: x` | `disable: x` | `set: x`, `value: v` |
| --- | --- | --- | --- |
| autotools | `--enable-x` | `--disable-x` | `--x=v` |
| meson | `-Dx=enabled` | `-Dx=disabled` | `-Dx=v` |
| cmake | `-Dx=ON` | `-Dx=OFF` | `-Dx=v` |
| make (OpenSSL's `Configure`) | `enable-x` | `no-x` | `--x=v` |
| cargo | feature `x` | `default` only: `--no-default-features` | -- |
| kernel | `CONFIG_X=y` | `# CONFIG_X is not set` | `CONFIG_X=v` |
| go | the build tag `x`; `cgo`: `CGO_ENABLED=1` | `cgo` only: `CGO_ENABLED=0` | `-X x=v`, a string its link sets |

## Why a switch is set

Every switch states its `reason`, or the recipe does not parse: so that a
builder's choice can be told from a decision. A reason is one of the
kinds archreview-r30 named -- a decision or an entry of the register, a
roadmap row, a measurement, an upstream constraint with its citation --
or a departure left open, and nothing else; a measurement and a citation
are the profile's own types (`profile::Measurement`, `value::Citations`),
the rest are new beside them (`atomos_recipe::reason`):

| `reason:` | What it is |
| --- | --- |
| `{decision: "0261"}` | A record of `docs/decisions/` (four digits), an entry of the decision register (`D-20261223-0640`, `D-20261223-0556-2`) or a settled question (`Q-647`) |
| `{row: M24.18}` | A roadmap row that builds it |
| `{measurement: 215}` | A measurement of `docs/measurements/` that chose it |
| `{upstream: [<file>:<lines>]}` | A constraint of the upstream, where its release says so |
| `{open: D-20261220-2110}` | A departure from that decision, open: the recipe keeps the switch as it was and does not decide it; the decision's owner rules |

A reason is the review's text, not the build's: it is no part of the plan
and so of no key, and changing one rebuilds nothing. The golden of the
plans prints each switch with its citation, its reason and what of the
build's record it is held to.

On the line today five of util-linux's switches are open departures:
`--disable-nls` (D-20261220-2110: every package's translations stay on
every image); `--enable-libfdisk` and `--enable-libsmartcols`
(D-20261223-0556-4: only the functions needed are built; no consumer this
pass builds is named for either -- findmnt, which needs libsmartcols, is a
program); `--without-systemd` and `--disable-libmount-udev-support`
(D-20261223-0720: systemd done properly -- the libraries are built before
systemd, which links them, so libmount reads no device's properties from
udev; whether a pass after systemd builds libmount again is open). What
OpenSSL keeps on purpose is a switch of its own with its decision, so that
the build's record proves it: TLS 1.0 and 1.1 for the TLS checker
(decision 0261), MD4, DES and the legacy provider for MSCHAPv2
(D-20261223-0556-2), RC4 of the legacy provider for the PDF renderer's
helper (D-20261223-0640, the owner's decision on PDFs; the coordinator's
ruling of 12:19 that RC4 comes from OpenSSL's legacy provider has no
register entry, and a reason names one), and the deprecated API OpenSSH
still calls (D-20261223-0229-4).

**OpenSSL's providers.** `legacy.so` is laid only where wpa_supplicant or
the PDF renderer's helper is, each loading it in a library context of its
own, and the system's `openssl.cnf` activates no provider (the
coordinator's rulings on archreview-r30 R30-4 and r37). The second is held
by a test on the file the install copies, the release's `apps/openssl.cnf`:
it activates no provider and includes no other file. The first is the
image's composition's, which is not built yet (M24.3, the base laid as
data from the recipes' outputs): the recipe's
outputs say what the build yields, `legacy.so` among it, and not where it
is laid.

## The effective switches

What a recipe asks of its upstream's build is what the build took. A
build system can take a switch otherwise and still end 0: the kernel's
`make olddefconfig` sets a requested symbol whose dependencies are unmet
to its default; a meson `auto` feature, an autotools `auto` or `check`
default, is decided by what the build host holds. So once a build is
configured, its plan reads the build system's own record of what it took,
holds every switch the recipe asks to it, and keeps what it read as its
**effective switches** (`atomos_recipe::effective`) in
`/effective/switches`, an entry a line, its key and its value apart by a
tab: what a build yields beside its files, never shipped, and so no kind
of `outputs`, which says what an image may carry. The plan names the
record and its format in a typed field of its own (`plan::Record`, printed
last in the golden as `effective /effective/switches read from <record>,
<format>`), which the steps after the build read -- the kernel's
requirements (01-kernelline), the program manifest's compiler
(01-programmanifest) -- with no text of the plan to parse. The record
itself is not kept: a `config.log`'s host and date would make one build's
output differ from another's. The plan's hold step lists every entry the
record is held to, so that a recipe's key changes with it.

The plan says these steps; nothing runs them yet. They run once the
facility runs plans (roadmap M24.4, the one build path): then a switch
taken otherwise fails the build there, naming the switch, its requested
and its effective value -- the form of the kernel's
`scripts/kconfig/merge_config.sh` in its strict mode:

```text
requested and effective switches differ -- CONFIG_DEBUG_INFO_BTF=y: requested CONFIG_DEBUG_INFO_BTF=y, effective # CONFIG_DEBUG_INFO_BTF is not set
```

Until then the check is held by the tests of `atomos-recipe` over records
real builds wrote ("What was read back", below).

| Kind | The record the plan holds and keeps | What a switch is held to | What the plan adds so that the record holds every choice |
| --- | --- | --- | --- |
| kernel | `/source/.config` after `make olddefconfig` | its line; a symbol absent is not set | -- |
| meson | `/build/meson-info/intro-buildoptions.json` | its option's value | `-Dauto_features=disabled`: no `auto` feature is the host's, and one a switch enables fails at configure where its dependency is missing |
| autotools | `/source/config.log`, the output variables and `confdefs.h` its exit trap writes last | the automake conditional or the `config.h` definition the switch names (`conditional:`, `define:` -- defined as `1` where it enables, so that `#define X 0` is not taken for on; not defined where it disables), or the line of the summary `configure` logs last (`summary:`, by its label: `no` where its value is empty or `no`, `yes` where it is anything else), so that every switch is held and none the build ignores passes | `--enable-option-checking=fatal`: an option the release lacks fails |
| make (OpenSSL) | what `perl configdata.pm --options` prints, captured into `/effective/configdata-options` | its feature, enabled or disabled | -- |
| cmake | `/build/CMakeCache.txt` | its cache entry's value, of a type the project declared (one given on the command line alone stays `UNINITIALIZED`: no option of the project; one of type `INTERNAL` or `STATIC` is hidden from the user and not taken -- `cmake_dependent_option` keeps a value given for an option whose dependency is unmet so, and builds with the forced one) | `--warn-uninitialized` |
| cargo | what `cargo tree --prefix none --format '{p}\t{f}'` prints, captured into `/effective/cargo-tree` | the root's features | -- |
| go | what `go version -m` prints of every program built, captured into `/effective/go-build-information` after the build: the record the go command embeds in each program; and what `go tool nm` prints of each, `/effective/go-symbols-<name>` | `CGO_ENABLED`, each build tag, each string `-ldflags` has the link set (`-X`) -- and the variable each string names, a data symbol of one of the programs: Go's record keeps `-ldflags` as given, and Go's linker ignores a string that names no variable without a word | `CGO_ENABLED` from the recipe's `cgo` switch, which every Go recipe has: Go's own default is whether the host has a C compiler |

Where a record holds no form of a switch the golden says so beside it:
OpenSSL's names features, not values, so where `--openssldir` points is
shown by what the build installs there (`/etc/ssl/openssl.cnf`). Every
autotools switch names what of `config.log` it decides: util-linux's
`--without-python` decides no conditional or definition of its own, so it
is held to its line of the summary (`Python:`, empty where no Python is
used; `configure` run without the switch on the same VM said
`/usr/bin/python3` there, which the hold refuses). A switch that sets a
value has no form any of the three holds, so an autotools recipe writes
none. A meson
feature no switch names stays `auto` in its record, as meson writes it;
the build disables it, by `auto_features`, which the record holds.
`auto_features` reaches meson's features alone: a combo or boolean option
a project reads as "auto" stays the host's unless a switch sets it, which
the first meson recipe (01-systemdrecipe) reads its `meson.options` for.
Autotools also needs its `auto` and `check` defaults written as switches:
util-linux's `./configure --help` does not say them, so they were read in
`configure.ac` at the tag. Those that reach the libraries' sources are
switches -- `--without-btrfs`, `--disable-libmount-udev-support` and
`--enable-libmount-mountfd-support` in libmount, `--without-econf` in
libblkid, `--enable-widechar` in libsmartcols (the build VM's host has
`linux/btrfs.h` and the mount API's headers: left to `check` it built
btrfs and the mount API into libmount). The others (udev, ncursesw,
ncurses, tinfo, readline, cap-ng, plymouth, libz, libmagic, the hwclock's
CMOS, libuser, libutil) reach programs alone, which this pass does not
build: the programs' pass writes them. `--without-cryptsetup` is a switch
although its default is `no` at the tag: libmount's dm-verity hook links or
loads libcryptsetup where it is on, and the record proves it off.

**Run-checks.** A configuration also learns facts by building a program
and running it -- autoconf's `AC_RUN_IFELSE`, meson's `compiler.run()` --
and one whose program never ran answers no as quietly as one whose
program ran and said no, the configuration ending 0. It never runs where
the dynamic loader refuses a library the program loads: from a mount laid
`noexec`, as an input a recipe only links against is to be laid for its
build, the loader cannot map it. So the hold step also reads the
configuration's log of its checks (`atomos_recipe::checks`) and refuses a
run-check whose program did not run -- a loader's refusal, or status 126
or 127 -- naming the check, its status and the library:

```text
a run-check's program did not run -- whether the probe library runs: status 127, the loader: libprobe.so: failed to map segment from shared object: what it loads is an input the build runs, not only links against, and is declared so
```

What it loads is then an input the recipe runs, not only links against,
and is declared `run` (the base's typed inputs, 02-recipekeys). A program
that ran and ended otherwise than 0 is the check's answer, and kept.

| Kind | The log of its checks | A run-check |
| --- | --- | --- |
| autotools | `/source/config.log`, the tests `configure` ran | `./conftest`, then `$? = <status>`, under the `checking` it serves |
| meson | `/build/meson-logs/meson-log.txt` | `Checking if "<name>" ... runs: YES` or `NO (<status>)`; a run without a name by its loader's refusal alone |

The kernel's Kconfig, OpenSSL's `Configure` and cargo's resolver run no
program the plan can read; `CMake`'s `try_run` is logged in
`CMakeFiles/CMakeConfigureLog.yaml`, which the first `CMake` recipe that
runs one reads.

Each record and log atomos reads is a parser, with a fuzz target each
(`read_kernel_configuration`, `read_meson_options`, `read_autoconf_log`,
`read_openssl_options`, `read_cmake_cache`, `read_cargo_tree`,
`read_go_build_information`, `read_go_symbols`, `read_meson_log`)
seeded from the real records below; cargo tree's answer has one reader,
`atomos_cargo::tree`, the CI's resolved features and the recipe alike.

**Who reads them.** The effective switches are read by later steps of the
build, never by the host or an image:

- the kernel's requirements of the engine (`deliver.rs`'s `REQUIRED` and
  `BUILT_IN`) move onto the kernel recipe's effective `.config`, from the
  image's `/boot/config` (01-kernelline);
- the program manifest's compiler refuses a unit directive whose systemd
  feature the build lacks, reading systemd's effective options
  (01-programmanifest, from the first meson recipe, 01-systemdrecipe);
- the claims and `validate` where they judge what a component's build
  contains.

**What was read back.** On a build VM (atomos-build10, 2026-12-23; GCC
14.2, meson 1.7.0, CMake 3.31.6, Rust 1.100.1), each record was made by the
command the plan runs, and is kept in
`crates/atomos-recipe/tests/fixtures/effective/`, where a test holds the
recipes to it:

- OpenSSL 3.5.10: `Configure` with the recipe's switches, then
  `perl configdata.pm --options`; every switch held. The build made
  `legacy.so` with RC4, RC4-40, RC4-HMAC-MD5, DES and MD4, and the default
  provider offers no RC4; `openssl s_client` knows `-tls1` and `-tls1_1`.
- util-linux 2.42.4: `./configure` with the plan's arguments; every
  recorded switch held; an option the release lacks ended configure with
  "unrecognized options". The whole `config.log` of the plan's arguments
  and environment (atomos-build5, 2026-12-24, Clang 19) is kept: every
  switch held, its summary among them, and its four run-checks -- whether
  it cross-compiles, thread-local storage three times -- each ran its
  program. The trap sorts the output variables by line, so a value of
  several lines comes apart among the others, and only whole one-line
  values are entries.
- Two run-check projects (`tests/fixtures/effective/runcheck`): one
  `AC_RUN_IFELSE`, one meson `run()`, each running a program that loads a
  probe library (atomos-build3, 2026-12-24; autoconf 2.72, meson 1.7.0).
  With the library's directory as any other, both ran. With it
  bind-mounted `noexec` in a user and mount namespace, as a `link` input
  is laid, the loader refused it ("failed to map segment from shared
  object", status 127): configure said "checking whether the probe library
  runs... no", meson "runs: NO (127)", and both ended 0. The hold refuses
  both.
- A meson project (`tests/fixtures/effective/meson`): configured with
  `-Dauto_features=disabled`, its record held; enabling its feature whose
  dependency no host has failed at configure ("Dependency ... not found",
  exit 1); without `auto_features` the same project looked for it and went
  on.
- A CMake project (`tests/fixtures/effective/cmake`): an option, a cached
  value, a variable no part of the project, which CMake keeps
  `UNINITIALIZED` and warns of, and a dependent option given `ON` whose
  dependency is unmet: the cache holds `EFFECTIVE_DEPENDENT:INTERNAL=ON`
  and the project built with `OFF`.
- zlib-rs 0.6.10: `cargo tree` with the recipe's features from the
  release's own lock; the root takes `gz` (and its `default` features).
- Linux 7.3.10: `CONFIG_DEBUG_INFO_BTF=y`, a quoted `CONFIG_LSM` and
  `# CONFIG_MODULES is not set` asked, `make olddefconfig` run: the BTF
  symbol and `CONFIG_LSM` are absent after it, and `merge_config.sh -s`
  on the same fragment says "Value requested for CONFIG_DEBUG_INFO_BTF not
  in final .config" and "Requested and effective config differ"; the
  check refuses the same symbol. BTF needs `BPF_SYSCALL`, `pahole` 1.22 or
  later and no split or reduced debug information
  (`lib/Kconfig.debug:398-405@v7.3.10`). An unquoted string value
  (`CONFIG_LSM=landlock,lockdown`) is invalid to Kconfig, which takes the
  default instead, silently; a kernel recipe's string switch needs its
  quotes, which a `Word` cannot hold yet (01-kernelline's).

## How a release is held to its project's word

`atomos_engine::release::verify` is the one verification of a release, whoever
fetched it: the build facility, the watch (M24.9), the security supplier's
intake, the bump of a pin (M24.12). It holds the file to its pinned SHA-256
and size first, then reads the project's key -- carried in
`crates/atomos-recipe/data/keys/`, and trusted only as the key whose key packet's SHA-256
the recipe pins, never by its fingerprint, which is SHA-1 and names a key
without vouching for it -- and then checks the one kind of evidence the
recipe names:

- **`signature`**: a detached OpenPGP signature over the file (OpenSSL), or
  over the file decompressed (`over: decompressed`: util-linux and every
  kernel.org release sign the uncompressed tar, and the `.tar.xz` is
  checked through it). Every stream of the file is decompressed, as tar's
  own decompression reads it: a stream appended after the signed one would
  otherwise be built unsigned;
- **`checksums`**: a clear-signed list naming the file's SHA-256
  (OpenZFS); `release::listed` checks it without the release, so a
  list that does not hold costs no download;
- **`tag`**: a signed git tag (zlib-rs). The tag object is carried in
  `crates/atomos-recipe/data/tags/` and pinned by its SHA-256; it must name the pinned
  commit, `type commit` and the recipe's tag, and its signature is checked
  over its payload as a detached one;
- **`unsigned`**: a project that publishes nothing to check, with the
  reason. Its pin is then atomos's own checksum, named as such: it says the
  file is the one atomos took, not that its project made it.

Every failing case is a test that refuses: a key that is not the pinned
one, a signature by another key, a file that is not the pinned one, a
signature missing, a list that does not name the file, a tag object that
names another commit or tag.

**What the tag proves, and what it does not.** A signed tag vouches for a
commit and, through the commit, for a tree -- not for the archive GitHub
generates from it. That the archive *is* the tag's tree is proven once,
when the source is pinned, and every bump of the pin (M24.12) proves it
again:

```text
mkdir unpacked && tar -xzf <archive> -C unpacked --strip-components=1
cd unpacked && git init -q && git add -A -f && git write-tree
# equals, in a clone with the tag verified:
git rev-parse <tag>^{tree}
```

For zlib-rs v0.6.10 both are `8bd94526…`; the release has no
`.gitattributes`, so nothing is exported differently from the tree.

**The commit and the date an archive carries.** A forge's archive of a
tag, made by `git archive`, names the tag's commit in its pax global
header (`comment=`, what `git get-tar-commit-id` prints) and gives every
entry the commit's time. A source of another kind than a signed tag may
name both (`commit`, `date`), so that a switch takes them from the release
rather than writing them; `release::verify` holds the archive to both
whenever it is fetched -- the commit its global header names, every
member's time -- so that a bump of the pin that leaves either behind is
refused. By hand, the same:

```text
zcat <archive> | git get-tar-commit-id
tar --full-time -tvzf <archive>   # every entry's time, to the second
```

For k3s v1.37.4+k3s1 the commit is `7543011913203918f19d4049d8cc58ab42d67605`
and every entry is of `2026-12-10T20:42:59Z` (2026-12-25). A signed tag
names its commit itself; its source names none beside it.

## The compiler

Clang builds a recipe's C and C++ by default; GCC only where the project
prefers it, and the recipe says why (the owner, D-20261224-0014 and
D-20261224-0016) -- glibc today, until its release supports Clang. Both
are in the line's toolchain (M24.5): Clang and LLVM taken finished from
their release, GCC built from its source by Clang.

The default is never written. The one form a recipe has is

```yaml
compiler:
  gcc: {upstream: [<file>:<lines>]}
```

with a reason of the kinds a switch has, so every recipe built by GCC is
found by that key and each says why; `compiler: clang`, or GCC without a
reason, does not parse. The plan sets `CC` and `CXX` (`clang`, `clang++`
or `gcc`, `g++`) for every kind but the kernel -- a cargo build's build
scripts and the link of its C library take it too -- whose Makefile sets `CC`
itself: its make lines say `LLVM=1`, its whole LLVM toolchain
(`Documentation/kbuild/llvm.rst`), or `CC=gcc`. The compiler is in the
plan and so in the key; why GCC is chosen is in neither, as a switch's
reason is not.

## The build profile

One value for every recipe, `atomos_recipe::profile::PROFILE`; a recipe names no
flag of its own.

- **C and C++**: `-O2`; `-g`, separated after the install into a debug
  artefact that is never shipped; the OpenSSF compiler-hardening set --
  `-D_FORTIFY_SOURCE=3`, `-D_GLIBCXX_ASSERTIONS`,
  `-fstack-protector-strong`, `-fstack-clash-protection`,
  `-fcf-protection=full`, `-ftrivial-auto-var-init=zero`,
  `-fstrict-flex-arrays=3`; `-ffunction-sections -fdata-sections` and
  `-Wl,--gc-sections`; `-Wl,-z,relro,-z,now,-z,noexecstack` and
  `-Wl,--as-needed`. No LTO, no PGO.
- **Rust**: the workspace's own `[profile.release]`, set through cargo's
  `CARGO_PROFILE_RELEASE_*` variables; a test holds the two equal.
- **Go**: `go build -buildmode=pie`, a position-independent program,
  which Go's own default for linux/amd64 is not; its debug information is
  kept and separated as C's is, not stripped by `-ldflags=-s -w`. Where a
  Go recipe builds with cgo, its C takes the C half through `CGO_CFLAGS`,
  `CGO_CXXFLAGS` and `CGO_LDFLAGS`, which the program's external link takes
  too; the definitions the release's build gives its C (`-DNAME`,
  `-DNAME=VALUE`, nothing else) follow the profile's flags. No
  `-trimpath`: given it, Go leaves `-ldflags` out of the program's record
  (measured, "Go, and k3s"), so the strings the link sets could not be
  held; the plan's fixed places -- and the toolchain's one place, M24.5's
  -- make every build's paths the same instead. A Go recipe departs only
  in `-buildmode=`, `-gcflags=` and `-asmflags=`: the flags the plan
  gives itself, where modules come from (`-mod`) and what the record keeps
  (`-trimpath`) are no recipe's. Its cgo's C takes the C half unchanged.
  A program built with cgo is linked by Clang with the profile's
  `-z relro -z now`; one built without cgo is linked by Go's own linker,
  which marks it PIE but sets no `BIND_NOW` (measured), and the first such
  recipe settles that.
- **The processor's level** is atomos's one baseline, x86-64-v3
  (`atomos_hardware::level::BASELINE`, decision 0301): `-march=x86-64-v3`
  first on every compile line, `-C target-cpu=x86-64-v3` for Rust,
  `GOAMD64=v3` for Go. A setting that chooses a processor
  (`-march`, `-mtune`, `-mcpu`, `target-cpu`) or its features (any `-m`
  machine option, `target-feature`) does not parse in a recipe.
  The kernel takes no level: Linux 7.3 has no Kconfig symbol for one, and
  its own Makefile compiles with `-march=x86-64 -mtune=generic`
  (`arch/x86/Makefile:172@v7.3.10`).
- **Position independence** is the toolchain's default, not a flag:
  Clang links position-independent on Linux by its own default since its
  release 15, and M24.5's GCC is configured `--enable-default-pie`, as
  Debian's, Fedora's and Arch Linux's are. The OpenSSF guide's `-fPIE` and `-pie` are a
  program's flags, and one `CFLAGS`/`LDFLAGS` reaches libraries too:
  `-pie` beside `-shared` links a library as a program (GCC 14 refused
  OpenSSL's provider modules for want of a `main`), and `-fPIE` after a
  build system's own `-fPIC` compiles a library's objects for a program.

The kernel takes neither: a kernel recipe with a departure or a
constraint does not parse, since nothing of the profile reaches its build.
A Rust departure sets each key of cargo's profile once: it removes the
default before it adds another value.

A recipe changes the profile in two ways only. A **departure** removes or
adds settings and carries the number of the measurement that justifies it
(M24.55 writes them); one without a measurement does not parse. A
**constraint** removes a default the release cannot take, with where its
own build files say so. A test holds every compile line to exactly the
baseline, the profile, and the recipe's departures and constraints.

## The plan and its key

`atomos_recipe::plan::plan` turns a recipe and the line into its plan: every
variable its build sees, every command in order, run in the fixed places
`/source`, `/build`, `/crates`, `/destination` and `/effective`, and the
outputs, the effective switches last. Printed,
each command is what a POSIX shell runs: a word a shell would split or
unquote is single-quoted. The golden
`crates/atomos-recipe/tests/fixtures/plans/plans.txt` holds the three
recipes' plans; `ATOMOS_BLESS=1` rewrites it.

A plan runs in an environment of its own: nothing of the machine's leaks
in. The evidence build learned this from cargo, which followed an inherited
`CARGO_TARGET_DIR` out of the release's tree.

A recipe's **key** is the SHA-256 of its parts, each framed by its length:
the recipe's name, its source's SHA-256 and size, every pinned crate's
SHA-256, the plan printed, the baseline, the profile, the toolchain
recipe's key (M24.5) and the epoch. Changing any one of them changes the
key, which a property test checks for each -- the baseline excepted, of
which one is decided, so it has no second value to change to; what makes
no other bytes -- the watch, a citation, the release's licence -- does
not. An output's own licence is part of the outputs the plan declares, and
so of the key.

## What was built, and what was read back

Each of the three plans was run as printed on a build VM, with the host's
GCC 14 and Rust standing in for M24.5's toolchain: all three build, OpenSSL's
`make test` and util-linux's `make check` pass, and every declared output
is there. That build came before the owner chose Clang as
the default compiler (2026-12-24), so its plans set no `CC`; the plans now
name Clang, and they run again on M24.5's toolchain once the facility runs
plans (M24.4). Read back by `atomos_image::elf::hardening`, held to readelf:

| Output | PIE | RELRO | BIND_NOW | Stack not executable | CET (IBT, SHSTK) |
| --- | --- | --- | --- | --- | --- |
| `/usr/bin/openssl` | yes (`DF_1_PIE`) | yes | yes | yes | no |
| `libcrypto.so.3`, `libssl.so.3`, `legacy.so` | yes | yes | yes | yes | no |
| util-linux's five libraries | yes | yes | yes | yes | no |
| zlib-rs's `libz.so.1` | yes | yes | yes | yes | no |

One binary of each recipe is kept as a header skeleton in
`crates/atomos-recipe/tests/fixtures/outputs/`, and a test holds it to the first four
columns.

**CET is not there yet, and why.** Every object the profile compiles
carries both features. The linker marks a library or a program only with
the features *every* object linked into it has, and Debian's glibc start
files -- `crti.o`, `crtn.o`, `libc_nonshared.a` -- carry no property note.
M24.5's glibc is built with them. Rust has no stable `-Z cf-protection`, so
zlib-rs's library will lack them even then.

Two more things the evidence build showed:

- A shared library is installed `0755` by libtool and OpenSSL; a recipe
  declares the mode it ships, `0644`, and the output is given it.
- zlib-rs's `libz.so.1` is 521 KB stripped -- the C zlib is about 110 KB --
  and 5.5 MB before its debug information is separated, which cargo's
  `strip` never reaches in a static archive. Every recipe but the kernel
  separates its debug information.

## Go, and k3s

The owner's rule (D-20261224-0014): Clang and LLVM and Rust are fetched
finished, every other project is built. Go is a project like any other, so
atomos builds it, and k3s with it, from their releases; no finished Go is
taken, and no exception beside Clang and Rust is needed.

**Go from its source.** Go's toolchain is written in Go; the last release
whose compiler is written in C is Go 1.4, and each later one needs an
older Go to build it -- Go 1.N one of 1.M, M being N-2 rounded down to an
even number, from 1.22 on (go.dev/doc/install/source, "Install Go compiler
binaries for bootstrap"). So Go is to come by Go's own documented chain,
each link its official source release -- the chain's recipes wait for the
toolchain's row, M24.5, which carries them since 2026-12-25; what stands
today is the chain built by hand on a build VM, by the commands its
recipes will run ("What was read back", below):

| Link | Built by | How its project vouches for it |
| --- | --- | --- |
| `go1.4-bootstrap-20171003` (Go 1.4 with the fixes to build it on newer systems) | the line's Clang, `CGO_ENABLED=0 ./make.bash` | none: no signature is published beside it; atomos's checksum `f4ff5b5e…` |
| Go 1.17.13 | Go 1.4 | an OpenPGP signature (`.asc`) by Google's release key, `EB4C 1BFD 4F04 2F6D DDCC EC91 7721 F63B D38B 4796` |
| Go 1.20.14 | Go 1.17.13 | the same key |
| Go 1.22.12 | Go 1.20.14 | the same key |
| Go 1.24.13 | Go 1.22.12 | the same key |
| Go 1.26.12, the Go k3s's `go.mod` names | Go 1.24.13 | the same key |

GCC's `gccgo` was the other way the documentation names: it would add Go's
front end and its library to every build of the line's GCC (M24.5), whose
library is a Go 1.18 one, and still need the chain from Go 1.20 on; the
chain from C needs only the compiler the line has. Since Go 1.21 a Go
toolchain's bytes do not depend on the Go that built it, which Go's own
`gorebuild` relies on, and the chain's last link shows it: built with the
C compiler Go names by default, its archive is Google's signed one byte
for byte, so no link of the chain, the unsigned first one included,
reached it ("What was read back", below). The chain's recipes are to be
the line's toolchain's (M24.5), beside GCC -- a toolchain recipe ships
nothing into an image, which the format of a recipe here requires -- and
that row is to build the last link so and hold it to Google's archive: a
check of the whole chain for one comparison. The plan of every Go recipe
names its C compiler itself, so the default written into the toolchain
decides nothing.

**The `go` kind.** A Go recipe names its main module's directory (the
release's top where it names none), its `programs` -- each main package
and the file the build makes, in the module's `bin` -- what the release's
own build lays into the tree a program embeds (`embedded`: k3s's build
copies its `manifests` into `pkg/deploy/embed`), the C definitions its
build gives cgo (`definitions`), and its switches: whether it builds with
cgo, which every Go recipe says, the build tags, and the strings its link
sets. Every path it names is one inside the release -- relative, no `..`,
not beginning with `-` -- and a program's package a directory of the main
module (`.` or `./…`), so that no package is read as an option of `go
build` or taken from another module, and no copy leaves the module. A string that k3s's own build reads
from its git checkout takes it from the release instead (`release: tag`,
`commit` with the `digits` it keeps, or `date`): the recipe's tag, and
the commit and date its source names -- what the forge's archive of the tag
carries, its pax header's `comment` and every member's time, to which the
release's verification holds the archive -- so that a bump of the pin
(M24.12) changes them all, and one that leaves them behind is refused. A string
that is a module's version, or the module that replaces it, says which
(`module: {version: …}` or `{replacement: …}`) and is held to what Go's
record says the build took of it, so that a bump whose `go.mod` moves the
module fails where the string stayed behind. The plan:

- builds with the Go of its environment and no other (`GOTOOLCHAIN=local`:
  a `go.mod` asking a newer Go fails rather than fetching one), reads no
  person's settings (`GOENV=off`), builds for linux/amd64 at the line's
  level (`GOAMD64=v3`), and keeps its caches in the build directory, its
  module cache writable (`GOFLAGS=-modcacherw`) so that the directory can
  be removed;
- takes the modules from `/modules` alone, laid as a module proxy's files
  (`GOPROXY=file:///modules`), with no checksum database, which is the
  network (`GOSUMDB=off`): the go command itself holds every module it
  unpacks to its hash in the release's own `go.sum` and fails where one
  differs or is missing. The source's pin covers `go.sum`, so the recipe
  pins every module through it, as cargo's lock does a crate's. The
  facility (M24.4) lays them from the source store, each module's archive
  fetched once by its path and version as `go.sum` lists them -- what
  `go mod download` does -- and kept by both; that the archive is the one
  `go.sum` names, the go command checks as it unpacks it;
- runs `go build -buildmode=pie -buildvcs=false -tags=… -ldflags='-X …'
  -o bin/<name> <package>` for each program, then captures `go version -m`
  of all of them, Go's record of each build, and `go tool nm` of each, and
  holds the record to the switches and every string the link sets to a
  variable of a program, looked up by the name the linker gives it
  (`gopkg.in/yaml%2ev3.X`; `atomos_recipe::symbols`). A tag is held as the
  go command was given it: whether a file of the build names it, Go's
  record cannot tell, so a recipe's tags are measured when it is written
  (k3s's below), and a hold of each tag to the files it chooses -- what
  `go list -deps` lists with it and without it -- is the kind's next step,
  still to do (roadmap M24.74);
- runs its check, where it is Go's tests (`check: go:`), as `go list` of
  the pattern with the build's tags, holding what it lists to holding
  each excepted package, then `go test` of every other one, built as the
  programs are (the profile's `-buildmode=pie`, the build's tags) -- the
  tests of what was built, a package the release adds included; where no
  package is left it fails, since `go test` given none would test the
  directory's own. Only a pattern of every package below a directory
  (`/...`) may except any;
- installs nothing itself: as with cargo, each file the recipe ships says
  where the build left it (`from: bin/k3s`).

**What k3s's build pulls in, and what atomos does with each.** k3s's
release builds with `scripts/download`, `scripts/build` and
`scripts/package-cli`, in a container of Alpine's Go (its `Dockerfile`),
statically against musl:

| Part | In k3s's release | atomos |
| --- | --- | --- |
| k3s's one program: server, agent, `kubectl`, `crictl`, `ctr`, containerd in its process (`ctrd`), etcd, flannel, kine, kube-router's network policy, the Helm controller, and Kubernetes 1.37.4 | Go modules its `go.sum` pins, k3s's own forks among them (`k3s-io/kubernetes`, `k3s-io/containerd` v2.3.8-k3s1, `k3s-io/etcd` v3.7.4-k3s1, `k3s-io/kube-router`, `k3s-io/cadvisor`, `k3s-io/cri-tools`) | built from source here, by the recipe `k3s` |
| cri-dockerd, the CRI of Docker | linked into the program on Linux | left out by k3s's own tag `no_cri_dockerd` (`pkg/agent/cridockerd/nocridockerd.go`), which its Windows build sets: atomos runs no Docker (decision 0300, point 10: unneeded parts out) |
| SELinux support | the tag `selinux`, which the release's `Dockerfile` sets | not set: atomos confines with AppArmor (0300, point 7), whose support containerd links in without a tag (measured, below) |
| `containerd-shim-runc-v2` | built from `k3s-io/containerd` v2.3.8-k3s1, cloned, its `go.mod` edited and tidied with the network | to be built here from the same release, unedited (still to do, roadmap M24.74) |
| runc v1.6.0 | cloned, its `go.mod` edited and tidied, built with cgo and libseccomp | to be built here from runc's signed release with its own vendored modules (still to do, roadmap M24.74); libseccomp is a recipe of the base (corelibs) |
| The CNI plugins | `rancher/plugins` v1.9.1-k3s1, a fork made one program, with `flannel-io/cni-plugin` v1.9.0-flannel1 renamed into it by `sed` | to be built here from `containernetworking/plugins`' and flannel's own releases, each plugin a program of its own, unedited (still to do, roadmap M24.74): k3s finds them by `PATH` (`pkg/executor/embed/embed.go:173-185`) |
| k3s-root v0.15.5 | a finished base system its build downloads: BusyBox, GNU coreutils, findutils, iproute2's `ip`, util-linux's `blkid`, `losetup` and `nsenter`, iptables with ebtables and arptables (legacy and nft), `nft`, `ipset`, `conntrack`, `ethtool`, `pigz`, `slirp4netns`, `fuse-overlayfs`, and a shell script that picks iptables' backend | left out, as every finished base is (0300, point 2): what k3s runs of it on a member is the base's -- the commands of 0299 and M24.19 -- or a recipe of the base where none is yet: iptables with the nft backend alone, `ipset` and `conntrack` (still to do, roadmap M24.74); BusyBox, rootless k3s's `slirp4netns` and `fuse-overlayfs`, `pigz`, the legacy backends and the script are not built |
| The charts of Traefik and the Gateway API | downloaded from k3s.io into the program | left out: atomos turns off Traefik, the Gateway API's definitions and the Helm controller on every member (the cluster's module) |
| The manifests (CoreDNS, local storage, metrics server, role bindings, the cloud controller's, the runtime classes) | in the release, copied into the program | embedded as k3s's build does; the bundled components are off at run time, the bindings and classes k3s needs are applied |
| The images k3s pulls at its first start (`k3s-images.txt`): the pause image, klipper-helm, CoreDNS, local-path-provisioner, metrics-server, Traefik, klipper-lb, BusyBox | from Docker Hub | none pulled: the bundled components are off and no registry is asked; the sandbox's pause image remains, which the cluster's images build from Kubernetes's own `build/pause/linux/pause.c` (M5.9) |
| The self-extracting program of the release (`cmd/k3s`) with its data | what the release ships | not built: the image lays the program and its link `containerd`, which k3s runs by `PATH` (`pkg/agent/containerd/config_linux.go:40`); nothing is unpacked into the member's data, which then holds nothing to run |
| SQLite, through kine | its amalgamation compiled by cgo with the release's definitions | compiled as k3s compiles it, though a member never stores in it (embedded etcd always, Q-580): the fifth thing decision 0300's point 3 keeps, held by kine through go-sqlite3; once the base has a SQLite of its own (Chromium's NSS needs one), go-sqlite3's own tag `libsqlite3` links that one instead (still to do, roadmap M24.74) |

How a release's build is followed, and where it is not: every tag and
every string k3s's `scripts/build` gives its program is a switch, cited
there, but four kinds. The tags `providerless`, `apparmor` and `seccomp`
(`scripts/build:90, 96`), which no file of a package the program builds
names (measured): they are no switch of this program. The strings of the
CNI plugins and of cri-dockerd
(`scripts/build:42-46, 51-53`): k3s gives every program it builds the same
strings, and these name variables only its other programs have -- none is
a symbol of this one (measured) -- so they are no switch of it, and the
hold refuses a string that names no variable. `-ldflags=-s -w`: the
profile keeps the debug information and separates it. And the build date,
which k3s takes from the clock and atomos from the release's commit
(`2026-12-10T20:42:59Z`; Q-277 as amended: a recipe's epoch is its
upstream release's date). It links dynamically
against the base's glibc rather than statically against musl, which the
owner refused (D-20261224-0200). The release's own `.go` files are not
edited, and its `go.mod` is not tidied: k3s's build tidies the satellites'
modules with the network, which atomos's does not.

**What was read back.** On a build VM (atomos-build14, 2026-12-25, a
loaded machine; Debian's Clang 19.1.7 and GCC 14.2 standing in for the
line's):

- The chain, each link `./make.bash` of its release with the one before:
  Go 1.4 in 14 s, 1.17.13 in 76 s, 1.20.14 in 67 s, 1.22.12 in 82 s,
  1.24.13 in 95 s, 1.26.12 in 158 s. The five signatures are good by
  Google's key; `go1.4-bootstrap-20171003.tar.gz.asc` does not exist.
- Go 1.26.12's `./make.bash -distpack`: its source archive is Google's
  (`7ba849c2…`). Built with the default C compiler, its linux-amd64
  archive is Google's signed `go1.26.12.linux-amd64.tar.gz` byte for byte
  (`625e6b3f…`). Built with `CC=clang`, it differs only in the C compiler
  the build writes in as the default (`zdefaultcc.go`, and so `bin/go` and
  the `cgo` tool); with `CGO_ENABLED=0`, every tool differs, Google's
  being built with cgo.
- k3s v1.37.4+k3s1: the 470 module archives its `go.sum` pins (419 MB),
  fetched once as a module proxy's files (`go mod download` from
  `proxy.golang.org`), then the plan's `go build` offline from them -- 1
  to 8 minutes, by the machine's load. The program
  is 444 MB with its debug information, needs `libc.so.6` and `libm.so.6`
  alone, and is PIE with RELRO, `BIND_NOW` and a stack not executable;
  `k3s --version` says `k3s version v1.37.4+k3s1 (75430119)`.
- Built twice in one place from empty caches with the recipe's own
  switches (12 tags, 17 strings; 2026-12-25, after the review), the two
  programs are identical (`5435c9a6…`), as two built with all of
  `scripts/build`'s tags and strings were before (`4d93c3d9…`). Built in
  two directories, they differ: Go writes the path of every source file,
  the module cache's among them, into the program's line table
  (`.gopclntab`), which the program keeps when its debug information is
  separated -- 12,787 such paths in the program without it -- and into the
  debug information as well. The plan's fixed places (`/source`,
  `/build/go`) keep them the same; `-trimpath`, which would drop them, is
  not used (the profile, above).
- Of `scripts/build`'s 25 strings, 8 -- the CNI plugins' and
  cri-dockerd's -- name no symbol of the program (`go tool nm`); of its 15
  tags, `providerless`, `apparmor` and `seccomp` are named by no file of a
  package `go list -deps` lists for it, and containerd's AppArmor and
  seccomp support (`contrib/apparmor`, `pkg/seccomp`) is linked without
  them. The recipe asks neither.
- Built with the recipe's switches (12 tags, 17 strings), its record
  (`tests/fixtures/effective/go-build-information`, 433 modules) holds
  every switch the recipe asks -- the versions of containerd, cri-tools
  and kube-router its strings give among them, as the modules the build
  took (`=>` lines: k3s's forks) -- and each string names a data symbol of
  the program; tests hold the recipe to the record, and the symbols' hold to
  what `go tool nm` printed of a program built with a string of no
  variable (`tests/fixtures/effective/go-symbols`). Go ends a replaced
  module's two lines with an empty one, which the reader takes there and
  nowhere else. With `GOFLAGS=-modcacherw`, which no record shows, the
  module cache is writable; without it, removing the build directory
  failed.
- k3s's unit tests (2026-12-25, after the review): `go test ./pkg/...`,
  built offline from the same modules with the recipe's tags, run as a
  user without root's rights in a user and network namespace of its own
  (no network, loopback down), as a build runs. Of its 87 packages, 28
  have tests; 21 pass. Of the 7 that fail, `agent/loadbalancer`,
  `clientaccess`, `etcd/s3` and `etcd/store` dial servers of their own on
  the loopback ("network is unreachable", "cannot assign requested
  address"), `etcd` and `daemons/control` look for a default route --
  `etcd` panics without one, `daemons/control`'s server waits 60 s a time
  for one and fails after 244 s -- and `etcd/store` also gives a file to a
  user the namespace does not map; run again as the build's user on the
  host's network, these six pass. `flock`'s `Test_UnitFlock` reads its
  lock back with `lsof` (`pkg/flock/flock_unix_test.go:29`), which is no
  input of the build and which the build VM lacks: it fails on the host's
  network too. So the recipe's check (`check: go:`, the coordinator's
  ruling on M24.74, item 5) tests every package of `./pkg/...` but these
  seven, each named with its reason: a package k3s adds later is tested by
  itself, and the build fails where one of the seven is no longer listed.
  No sandbox with a default route is built for the six. What it costs,
  measured on the 64 cores of atomos-build14 with the program built first
  as the recipe builds it (83 s): `go list` 1 s, then `go test` of the 80
  packages it runs (21 with tests, all passing, built with the profile's
  `-buildmode=pie` too) 28 s, as the build has compiled most of what they
  import the same way; run again with
  `-count=1`, which caches no result, 21 s. Built without
  `-buildmode=pie`, so compiled anew, the same tests took 99 s.
- A program built with `-trimpath` has `-trimpath=true` in its record and
  no `-ldflags` line; one built without cgo is linked by Go's own linker
  and is PIE without `BIND_NOW`.

## The source store

A release verified once is kept for good: in the cache's `sources/`, by
its SHA-256, a retained place -- a collection keeps it whole, whatever
reaches it and outside both caps, which neither take nor count it; only
`atomos cache clean` empties it, deliberately ([decision
0091](../decisions/0091-the-cache-kept-by-reachability.md), amended
2026-12-23). A build asks it before any server -- a fresh one too, each
read held to the pin and the file fetched again where it does not hold
(Q-307) -- and a build never needs
the project's server again for a source it has: a project that takes a
release down, moves its files or goes away leaves every pinned build of
atomos buildable. It is also what the corresponding source of every (L)GPL
output is published from beside a release. There is no mirror service: the
store is the build machine's own directory, filled by the builds that need
it.

Its size on the build VMs, by an HTTP `HEAD` of every release the base
line names (2026-12-23, the 199 rows of the line's component list):

| What | Size |
| --- | --- |
| 128 releases that say their length | 4350.7 MiB, of which the firmware twice (648.8 MiB) and LLVM's prebuilt toolchain for the bootstrap (1.9 GiB) |
| 71 GitHub and GitLab archives that say none | about 0.1 GiB at the median of the others (1.4 MiB), at most 1.2 GiB at their 90th percentile (16.8 MiB) |
| Chromium, not pinned yet | its source tarball, several GiB |

So one state of the line is about 4 to 5 GiB without Chromium, and every
bump adds one release: the kernel's weekly point releases (about 150 MiB
each) and the firmware's monthly ones (650 MiB) make most of it -- some 20
to 40 GiB a year, Chromium's releases besides. A build VM's work disk has
3.5 TB, 2.0 TB of it free on build5 that day.

## Caveats

- The engine epoch's `digest::framed` will replace the recipe's own
  framing once that block lands.
- zlib-rs's own test suite needs crates.io crates this recipe does not pin
  (`libz-sys`, zlib-ng); its `check` is `none` until the core libraries'
  block (M24.18) pins them.
- zlib-rs ships no `zlib.pc`; a recipe that asks for zlib through
  pkg-config fails until one is declared.
