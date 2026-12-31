# The recipes of the base line

How atomos builds the base of its images from its projects' own releases,
instead of taking Debian's packages (decision 0300, roadmap M24). Each
library or program of the base is a **recipe**: one file of atomos's
configuration language ([decision 0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md)),
under `crates/atomos-base-line/data/recipes/` -- the base line's
definition, the crate `atomos-base-line`, which the code that carries a
plan out does not link, so that a recipe added or changed moves no other
recipe's key (roadmap M24.4) -- read by the crate
`atomos-recipe`, which owns the format; `atomos_engine::release` is the one
verifier of a release. The three that proved the format are OpenSSL 3.5.10,
util-linux 2.42.4's libraries and zlib-rs 0.6.10's C library; the core
libraries of roadmap M24.18 followed ("The core libraries", below); k3s
v1.37.4+k3s1 is the first Go recipe ("Go, and k3s", below).

```text
recipe file ──read──▶ Recipe ──plan(line)──▶ Plan ──keyed(line, given)──▶ key, places
   │                    │                     │                            │
   │ source, keys       │ outputs, licence    │ every variable, every      │ of each input: link -> its
   ▼                    ▼                     ▼ command, every output      ▼ interface, run -> all of it
verify(source, …)   held to what the build   golden: tests/fixtures/      what the sandbox lays,
                    installed                plans/plans.txt              from the same value
```

## What a recipe says

| Field | What it is |
| --- | --- |
| `name`, `version`, `tag` | The recipe, the release, and the tag its project names it by; every citation of the recipe is read at that tag. A version is written in the release index's grammar -- ASCII letters, digits and `.`, `_`, `+`, `~`, `-`, beginning with a letter or a digit, at most 128 characters -- so that every recipe that reads can be signed into its line's [index](#the-release-index-and-the-date-of-a-base). |
| `released` | The moment its project signed the release, RFC 3339 in UTC to the second (`2026-12-01T14:25:36Z`): every program of its build is given it as `SOURCE_DATE_EPOCH` (Q-277 as amended by [decision 0300](../decisions/0300-the-exit-from-debian.md); [the release index](#the-release-index-and-the-date-of-a-base)), and the verification below holds it to the project's signature. |
| `licence` | An SPDX expression read from the release's own files, with where (`verified_in`); an output whose licence differs says its own. |
| `source` | The release: an HTTPS address, its SHA-256 and size -- or, for a branch's `commit`, its content -- and how its project vouches for it (below). |
| `watch` | Where new releases are seen (`github`, `gitlab`, `listing`, `kernel`, `gnome`, `chromium`), how its fixes arrive -- `fixes_in: point`, `series` or `major` -- and, for the kernel, what bounds it (`limited_by: openzfs`, OpenZFS's `META` `Linux-Maximum`); each copy of another project the release carries and builds as its own, its version and where that project's releases are seen (`carries: [{name: sqlite, version: 3.53.0, github: sqlite/sqlite, verified_in: [...]}]`, NSS's SQLite), so that a fix of the copy is seen too. |
| `build` | The build system's kind -- `autotools`, `meson`, `cmake`, `make`, `makefile`, `cargo`, `kernel`, `headers` (the kernel's `make headers_install`, which takes no switch), `go`, `gn` or `configure` (a configure script of FFmpeg's design: FFmpeg's, libvpx's; [below](#ffmpeg-and-its-codecs)) -- and its switches as typed data, each with its `reason` (below). An autotools build of the [toolchain](toolchain.md) also says how its project builds it: `apart` (configured in a directory of its own), its `baseline` option (GCC's `--with-arch`, the line's level as the value), releases `beside` it (GCC's GMP, MPFR and MPC), the `autoconf` of a `configure` older than 2.70 (GMP's too), and `unread`, why its record is not held. A `cmake` build may name the `directory` of the release its project is configured in (LLVM's runtimes, `runtimes`) and take a `variable`, `-DN=V`, a plain variable of its `CMakeLists.txt` the project's documentation names (llvm-libgcc's `LLVM_LIBGCC_EXPLICIT_OPT_IN`), which CMake's cache records `UNINITIALIZED`. |
| `profile` | Its tuning row -- `kept`, why its project's release configuration stands without a departure, or its departures, each with its measurement -- the flags of that release where its build system has no option for them (`release`), and upstream constraints (below). A recipe without a tuning row does not parse. |
| `inputs` | The other recipes of the line it is built from, each `link: <recipe>` or `run: <recipe>` with `verified_in`, where the release's own build asks for it ([below](#its-inputs)); none where it builds from its release and the environment alone. |
| `outputs` | Every file, link and directory it installs, each with its mode and, where it is not root's, its owner: `runtime` what an image ships, `development` what only other recipes build against; and `left_out`, each path the build installs that no image lays, with its reason. No mode is set-user-ID or set-group-ID and no output declares `capabilities`: no file of an image raises a privilege ([decision 0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md)), and what needs the privilege is given a service of its own whose manifest grants the capability it needs. |

Every claim about the release -- a switch, the licence, a constraint, the
platform, the install's targets, a library's link -- carries `verified_in`:
one `file:lines` at least, read in the release itself and said as
`file:lines@tag` -- `configure.ac:1297-1301@v2.42.4`. An empty list does
not parse. A
switch is a value of its own kind (`enable`, `disable`, `with`, `without`,
`set`, `clear`, `variable`), and the build system's kind spells it:

| Kind | `enable: x` | `disable: x` | `set: x`, `value: v` | `variable: x`, `value: v` |
| --- | --- | --- | --- | --- |
| autotools | `--enable-x`, with `value: v` `--enable-x=v` | `--disable-x` | `--x=v`, an option that is no feature's or package's (GMP's `--build`) | `x=v`, a value of configure's cache |
| meson | `-Dx=enabled` | `-Dx=disabled` | `-Dx=v` | -- |
| cmake | `-Dx=ON` | `-Dx=OFF` | `-Dx=v` | `-Dx=v`, a plain variable the project reads without declaring it (below) |
| make (OpenSSL's `Configure`) | `enable-x` | `no-x` | `--x=v` | -- |
| makefile (a Makefile configured by its variables) | -- | -- | -- | `x=v`, on every make line |
| cargo | feature `x` | `default` only: `--no-default-features` | -- | -- |
| kernel | `CONFIG_X=y` | `# CONFIG_X is not set` | `CONFIG_X=v` for a module (`m`) or a number, `CONFIG_X="v"` for every other value, as Kconfig writes a string | -- |
| go | the build tag `x`; `cgo`: `CGO_ENABLED=1` | `cgo` only: `CGO_ENABLED=0` | `-X x=v`, a string its link sets | -- |
| gn | the argument `x=true` | `x=false` | `x="v"`, a string in GN's quotes; a boolean is an enable's or a disable's | -- |
| configure (FFmpeg's design) | `--enable-x`, with `value: v` `--enable-x=v` | `--disable-x` | `--x=v` | -- |

A string option that a project reads as "nothing" -- systemd's
`dns-servers`, no fallback server at all; its `sbat-distro`, no SBAT entry
-- is set by a switch of a sixth kind, `clear: x`, which takes no value:
meson and CMake spell it `-Dx=`, the record holds the empty string (shown
`''`); the kernel spells it `CONFIG_X=""` (the module signing key's, which
the kernel's documented reproducible signing leaves empty); every other
kind refuses it, since a value is never empty.

**A kernel starts from a configuration the line carries.** A
distribution's kernel is configured for the hardware people plug in --
thousands of drivers as modules -- which no list of switches written by
hand covers (Q-064). So a `kernel` build names one such configuration,
`configuration: {file, sha256, from}`, taken once as data into
`crates/atomos-base-line/data/configurations/` and pinned by its SHA-256;
`from` says which distribution's package it was taken from. Unlike the
recipes, keys and tag objects it is not compiled into atomos: it is
another project's file under its own licence (the crate's
`ATTRIBUTION.md`), read from the line's data when the kernel is built
(`atomos_base_line::configuration`), which refuses a file that is not
there or has another digest than the recipe pins. Its
switches are what atomos changes of it: the plan writes the configuration
first and every switch after it, which Kconfig reads last and so takes
(`scripts/kconfig/confdata.c:538@v7.3.10`, "override: reassigning to
symbol"), then the kernel's own `make olddefconfig` fills in what neither
names at the release's default, and the result is held to every switch. A
switch the hold refuses is mended where Kconfig says why: a symbol
`select`ed by another stays set until that one is off too (io_uring by
ublk, the iSCSI transport by the adapters that offload it: the first
evidence build of the kernel recipe, 2026-12-26). A kernel symbol is
turned on by `enable` and off by `disable`; a `set` to `y` or `n` is
refused, so each has one spelling. The kernel writes its build's moment,
user and host into its version, from Kbuild's own variables and not from
`SOURCE_DATE_EPOCH` (`Documentation/kbuild/reproducible-builds.rst`): the
plan sets `KBUILD_BUILD_TIMESTAMP` to the release's moment and
`KBUILD_BUILD_USER` and `KBUILD_BUILD_HOST` to `atomos`, as OpenZFS's
module is built. Two builds at one path are then identical, every module
and `vmlinuz`; built in two directories every file differed, so the
build's one `/source` is part of what reproduces it (2026-12-26, build VM).

**A kernel trusts the module certificate its key was given.** The
kernel's own reproducible signing (`Documentation/kbuild/reproducible-builds.rst:93-95@v7.3.10`)
builds the signing key's certificate into the trusted keys, makes no key
in the build (`MODULE_SIG_KEY` empty) and signs nothing there
(`MODULE_SIG_ALL` off). So the kernel recipe sets `SYSTEM_TRUSTED_KEYS`
to `certs/atomos-release-modules.pem`, where the plan lays the
certificate first (`plan::MODULE_CERTIFICATE`), and the certificate is a
part of the recipe's key, `module certificate`: who issued it and its
SHA-256 (`key::ModuleCertificate`). It is the release's own, issued by
its signer before the build (roadmap M24.11), whose key signs the modules
once the one build passed its tests (roadmap M24.14); a kernel given none
is not keyed, and a test's certificate says it is a test's -- trusted by
no product kernel. Lockdown forced to integrity refuses every module
without a signature the kernel trusts, so a certificate added after the
build would be a second build (D-20261224-0010).

The line's run hands the build both files it lays -- the certificate and
the configuration the recipe pins -- beside its releases, each named by
its SHA-256 (`atomos_recipe_runner::handed`), and the runner holds each
to that digest before it writes it where the plan says: the
configuration's digest is the plan's, the certificate's the key's, so the
file a kernel was built with is the one its key names.

**The tests' modules come from the same tree.** vkms, the gadget
framework with its UVC function and dummy_hcd are built as modules of the
one configuration (roadmap M24.16, the coordinator's ruling of
2026-12-23). The recipe names their directories below the module tree
(`build.kernel.test_modules`); after `modules_install` the plan moves
them to `/usr/lib/kernel-test-modules/<version>` and makes the tree's
indexes again without them, by `depmod` as the kernel's own
`scripts/depmod.sh` runs it, so that `modules.dep`, `modules.alias` and
the rest name no module an image does not hold. That place, and the
build's `modules.order`, which depmod reads but does not write and which
still names them, are left out of what an image lays (`outputs.left_out`):
the owner's blocklist B7 of the device role holds on every machine. They
are signed with a key no product kernel trusts (M24.14).

Autotools also takes `with: x` and `without: x` (`--with-x[=v]`,
`--without-x`); configure's feature and package options are written in
these four kinds alone, each with its value where it takes one -- a
`set: enable-x` is refused, and so is an `enable` or `with` given `yes`
or `no`, which configure takes as the switch alone or its opposite -- so
that each has one spelling and its switch says whether it turns
something on. Autotools takes, as a
`makefile` build does, `variable: x`, `value:
v`, spelled `x=v`: for autotools a value of configure's cache given on its
command line, autoconf's way to settle a test the project leaves to the
builder (glibc's `libc_cv_slibdir`, which puts the C library in `/usr/lib`
rather than x86-64's `/lib64`); for a `makefile` build a variable given on
every make line (below), the only switch it takes. CMake takes it too,
spelled `-Dx=v`, for a variable the project never declares as an option
or a cache entry of its own, which CMake's cache therefore keeps as
`UNINITIALIZED`: that entry is what a `variable` is held to, and no
`set`, `enable` or `disable` is. SPIRV-Tools reads its
`SPIRV-Headers_SOURCE_DIR` with `if(DEFINED ...)`. SPIRV-LLVM-Translator's
`LLVM_DIR` is read by its `find_package(LLVM ... CONFIG)`
(`CMakeLists.txt:82-93@v23.1.4`): the package is found through the
directory given, so find_package never searches and never stores the
entry, which stays `UNINITIALIZED`. A `<Package>_DIR` that find_package
has to search for is stored as a `PATH` entry instead, which the hold
refuses for a `variable` -- such a directory is not a switch to write.

A value that names a path into an input's place, `/inputs/<recipe>/...`
([below](#its-inputs)), names an input the recipe declares, or the recipe
does not parse: only a declared input is laid there. Every such path in
the value counts, wherever it stands: the whole value, one entry of a list
(`/usr;/inputs/pcre2/usr`), or the path behind a flag
(`-I/inputs/pcre2/usr/include`).

A name a recipe gives reaches a command line as the one name it is, never
as another option or value. A switch's name is held at its line to what
any of the kinds takes -- a letter, digit or `_`, then letters, digits,
`_`, `+`, `.` and `-` -- so that none begins an option (`-`), gives a value
(`=`), a CMake type (`:`), another cargo feature or linker option (`,`) or
a path (`/`). As the build is read it is held to its own
kind's: autoconf's option names (a letter or digit first), meson's,
CMake's and OpenSSL's (letters, digits, `_` and `-`), a make variable, a
Kconfig symbol (letters, digits and `_`); a `variable`'s name to a
shell's or make's (a letter or `_`, then letters, digits and `_`) where
configure or make reads it, and to CMake's where CMake does. OpenSSL's script and platform, a
cargo library's archive, soname and each part of its version script's path
are a file's name (a letter or digit, then letters, digits, `_`, `+`, `.`
and `-`: no comma for the compiler's `-Wl,` to split), and a Makefile's
target begins with no `-` and holds no `=`, in every list of targets.

Beside its switches an autotools build says, where its release needs it,
the `autoconf` its `configure` was made by where that is older than 2.70
(`autoconf: {version: "2.69", verified_in: [...]}`: such a script's option
parser knows no `runstatedir` and refuses `--runstatedir`, GMP's, GCC's
and binutils', so the plan passes the four directories it takes) and the
Makefile's targets that install what is shipped (`install: {targets:
[...], verified_in: [...]}`: `make install` where it says nothing). A
release whose `configure` is in a directory of its own (NSPR's `nspr`,
beside NSS in their one release) names it (`directory: nspr`, one within
the release): the plan bootstraps, configures, makes and installs there,
and reads its `config.log` there. A release whose Makefiles stamp the
build's moment from the clock rather than from `SOURCE_DATE_EPOCH` names
each variable they stamp it into and its form (`moment: {variables:
[{variable: SH_DATE, form: date}, {variable: SH_NOW, form: microseconds}],
verified_in: [...]}`, NSPR's `pr/src/Makefile.in:215-233`): the plan gives
each the release's moment in that form -- `date`, `2026-12-04 18:42:30` in
UTC; `microseconds`, since 1970 -- on every make line, where a value on
make's command line takes the place of the Makefile's own, so that two
builds are the same bit for bit (D-20261224-0010). Each is a make
variable's name of the Makefiles' own, named once and at least one: never
the compiler's or the flags' own (`CFLAGS`, `LDFLAGS`: a command-line
value would take the place of the profile's), and never a word make takes
as an option (`-B`, `--eval=...`). A
release whose `configure` runs itself again in a directory of its own
(autoconf-archive's `AX_ENABLE_BUILDDIR`, libffi's) says where it does
(`builddir: {verified_in: [...]}`), and the plan configures it in place
(`--disable-builddir`): such a run leaves the log of both runs, and the
outer one's, written last, holds none of what the inner one decided. A
`config.log` with a second run's sections is refused, so a release that
starts to do so without its recipe saying it fails loudly. A release that
carries no generated build (libcap-ng's tag) says how its own bootstrap
makes it (`bootstrap: {verified_in: [...], empty: [...]}`): the plan writes
empty the files GNU automake requires and the release lacks (`NEWS`) --
the build refused where the release has one, so that no file of the
release is changed -- then runs `autoreconf --force --install --verbose`
in the source before configure, so that nothing generated comes from
anywhere but the line's toolchain. A release that takes a setting by a C
definition alone, with no option of its `configure` (Kvazaar's bit
depth), is given it in `CPPFLAGS` (`definitions: {definitions:
[-DNAME=VALUE], records: "...", verified_in: [...]}`): each a `-DNAME` or
`-DNAME=VALUE` and nothing else, so that no flag of the profile's is
written in a recipe, and the build held to the value of `CPPFLAGS`
configure's log keeps (`records`, to which a project's `configure.ac` may
add its own -- Kvazaar puts `-DKVZ_DLL_EXPORTS` first), each definition a
word of it. A `configure` made by Thomas Dickey's
autoconf says so (`dickey: {verified_in: [...]}`, ncurses's): it has no
`--enable-option-checking`, so the plan holds the script, before it runs,
to taking every switch asked (below).

A `makefile` build is a Makefile that no script configures: zstd's,
lz4's and libcap's take the variables on make's command line alone (GNU
make's manual, 9.5 "Overriding Variables"). It names the directory whose
Makefile builds what is shipped (`directory`, `make --directory`; the
release's top where it says none; one within the release, relative to its
top, or it does not parse), the variables the Makefile reads the line's
directories from (`directories`), the targets that build it (`targets`;
the default goal where it says none), the targets that install it
(`install`), and its variables, each a switch of its own (`variable`,
`value`) given on every make line of the build -- never a list of them
passed as one string. A Makefile that installs nothing itself (NSS's
coreconf, whose `install` is a synonym of `libs`, `coreconf/rules.mk:57`,
leaving what it builds in its `dist` tree) names no install targets and no
`directories`, which it would not read, and the plan lays each output from
where the build left it (`from`, relative to the Makefile's directory, as
cargo's, Go's and GN's are): a file by `install`, a directory of headers
whole by `tree` (`directory: /usr/include/nss`, `from: ../dist/public/nss`:
its directories 0755, its files 0644, anything else refused), and a file
its release writes as a template, as `nss.pc` from `pkg/pkg-config/nss.pc.in`,
by `substitute`, with the recipe's value of each `%placeholder%`
(`template: {values: [{placeholder: prefix, value: /usr}, ...],
verified_in: [...]}`, the release's own build's values where they are said,
NSS's `build.sh:396-414`): a placeholder of the file without a value, or a
value whose placeholder the file lacks, fails the step.

A Makefile that sets its own `CFLAGS` and links its libraries without
`LDFLAGS` -- coreconf assigns `CFLAGS` and appends `XCFLAGS` last
(`coreconf/command.mk:15-16@NSS_3_135_RTM`), and links a shared library by
`$(CC) $(DSO_LDOPTS)` (`coreconf/Linux.mk:154-161,204`) -- names the
variables it takes the line's flags by (`flags: {compile: XCFLAGS, link:
DSO_LDOPTS, kept: "...", runpath: nss, cxx: CCC, verified_in: [...]}`):
the plan gives the compile line as `compile` and the link line as `link`
on every make line, after the Makefile's own value of `link` (`kept`,
written whole as make's data base prints it -- coreconf's `-shared
$(ARCHFLAG) -Wl,--gc-sections $(if $(findstring
2.11.90.0.8,$(shell $(LD) -v)),,$(ZDEFS_FLAG))` -- one line, choosing no
processor, `-m...`), which a value on make's command line takes the place
of. The plan prints make's data base a second time without the link
variable's value and holds the Makefile's own value, of origin `makefile`,
to `kept`, so that a word a new release adds to it fails the build rather
than being dropped unseen. A run path (`runpath: nss`) is a directory
below the libraries' own where the recipe lays a library of its own that
no other recipe may provide under its name -- NSS's private SQLite, which
`libsoftokn3` needs -- given after `kept` as `-Wl,-rpath,'$$ORIGIN/nss'`:
coreconf links every library by the one `MKSHLIB`
(`coreconf/Linux.mk:204`), so each carries it. The C++ compiler as `cxx` where the Makefile reads it from a
variable other than `CXX` (coreconf's `CCC`, `Linux.mk:6-7`); and of the
profile's variables only `LDFLAGS` in the environment, which such a
Makefile still appends to for its programs, so that no line is given
twice (a word the Makefile keeps may be the line's too: coreconf's own
`-Wl,--gc-sections`). Each of these variables is its own, none the compiler's or the
flags', each named once, and no switch sets one; both lines are held to
make's data base as switches are. Its optimisation level is its own
compile line's (coreconf's `OPTIMIZER`, by `BUILD_OPT`), before the
variable the line is given by: a level in the recipe's profile would be a
second way to the one choice. The line's layout is the one source of where a
Makefile installs, as it is of where `configure` does: each of
`directories` names a variable, which of the line's directories it is
(`prefix`, `libdir`, `sysconfdir`, `localstatedir`, `runstatedir`), where
the Makefile reads it, and whether it is given relative to the prefix
(`relative: true`, libcap's `lib`, joined as `$(lib_prefix)/$(lib)`)
rather than absolute (zstd's and lz4's `PREFIX`, `LIBDIR`); the prefix's
and the libraries' are named, each variable once. The plan gives each
its directory from the layout on every make line, and holds it in make's
data base as a switch is held. The plan gives the recipe's compiler on
every make line too (`CC`, `CXX`), which a Makefile's own assignment does
not override (libcap's `CC := gcc`), and the profile's flags in the
environment; a switch that sets `CC`, `CXX`, `CFLAGS`, `CXXFLAGS`,
`CPPFLAGS` or `LDFLAGS` is refused (a command-line `CFLAGS` would take the
place of what a Makefile adds to it), as is a switch on one of the
directory variables. What the hold cannot see is a variable
the Makefile never reads: make's data base keeps every command-line
variable whatever the Makefile does with it, so each switch's citation is
where the Makefile reads it.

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

On the line today five of util-linux's switches are open departures.
`--without-readline` and `--without-libmagic` wait for a library the line
does not lay yet -- GNU Readline, which fdisk's, sfdisk's and cfdisk's
dialogues would edit lines with, and libmagic, by which `more` tells a
binary file -- and end when the recipes readline and libmagic are laid
(D-20261227-2310: as its maker builds it; M24.19, "Open").
`--without-systemd`, `--without-udev` and `--disable-libmount-udev-support`
(D-20261223-0720: systemd done properly -- util-linux is built before
systemd, which links its libraries, so libmount reads no device's
properties from udev, and its programs, built in the same build without
libsystemd and libudev, give up logger's `--journald` form and its test
for a running systemd, the units of uuidd and of fstrim's timer, and the
properties lsblk and findmnt would read from udev's database
([decision 0300](../decisions/0300-the-exit-from-debian.md), point 4 as
amended 2026-12-28); so whether util-linux is built again after systemd
for its udev support stays open). Its departures on translations and on
libsmartcols and libfdisk ended when its programs joined the build: it is
built at its release's defaults (D-20261227-2310), translations on. Two of
systemd's are: `-Dvmlinux-h=disabled` (D-20261223-0720: the BPF programs
that need the kernel's types wait for a `vmlinux.h` from the line's
kernel) and `-Dipe=false` (Q-578: IPE's policy loader waits for the
ruling on IPE for the one kernel). What OpenSSL keeps on purpose is a switch of its own with its decision, so that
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

The file an image carries is not the release's: atomos writes its own, the
cryptography standard's TLS rendered (the [`openssl`](../modules/openssl.md)
module, roadmap M4.25), which activates no provider and includes no file
either -- held by its own test, `tls::system` in `atomos-cryptography`.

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
output differ from another's. Of configure's output variables and the
answers it logged, only those a switch is held to are kept: the rest --
every path found, every limit measured -- says the host as much as the
build. The plan's hold step lists every entry the
record is held to, so that a recipe's key changes with it.

The plan says these steps; nothing runs them yet. They run once the
facility runs plans (roadmap M24.4, the one build path): then a switch
taken otherwise fails the build there, naming the switch, its requested
and its effective value -- the form of the kernel's
`scripts/kconfig/merge_config.sh` in its strict mode:

```text
requested and effective switches differ -- CONFIG_DEBUG_INFO_BTF=y: requested CONFIG_DEBUG_INFO_BTF=y, effective # CONFIG_DEBUG_INFO_BTF is not set
```

Until then the check is held by the tests of `atomos-base-line` over records
real builds wrote ("What was read back", below).

| Kind | The record the plan holds and keeps | What a switch is held to | What the plan adds so that the record holds every choice |
| --- | --- | --- | --- |
| kernel | `/source/.config` after `make olddefconfig` | its line; a symbol absent is not set | -- |
| meson | `/build/meson-info/intro-buildoptions.json` | its option's value | `-Dauto_features=disabled`: no `auto` feature is the host's, and one a switch enables fails at configure where its dependency is missing |
| autotools | `/source/config.log` (`/build/config.log` for a build `apart`): the output variables and `confdefs.h` its exit trap writes last, the results it logged for its checks, and its summary | what the switch names: an automake conditional (`conditional:`); a `config.h` definition (`define:` -- defined as `1` where it enables, so that `#define X 0` is not taken for on; not defined where it disables; or the text it `records:` as config.log writes it, where the switch makes it: glibc's stack protector level and its kernel version, an expression, jemalloc's space -- a `records:` on a define whose switch turns something off is refused, as is one on an inverse definition whose switch turns something on, since neither is made); a definition made where the switch turns something off (`inverse_define:`, curl's `CURL_DISABLE_X`); the output variable (`AC_SUBST`) it sets (`output:`, by its value: the text it `records`, the switch's own value, or `yes` and `no` where it enables or disables -- glibc's `use_nscd`, libxcrypt's `hashes_enabled`); a check's logged result (`checked:` with the value it `records`: libtool's `whether to build static libraries`, `no` for `--disable-static`); or the line of the summary `configure` logs last (`summary:`, by its label: `no` where its value is empty or `no`, `yes` where it is anything else) -- so that every switch is held and none the build ignores passes. A switch that sets a value is held to an output variable, a definition with the text it records, or a check's result, which keep values; a conditional, an inverse definition, a definition said only as made and a summary line say only on or off | `--enable-option-checking=fatal`: an option the release lacks fails |
| autotools by Thomas Dickey's autoconf (`dickey`, ncurses's) | `/source/config.log`: its `confdefs.h` (titled `## confdefs.h.  ##`) and the results it logged for its checks; it logs no output variables and no summary | a definition (`define:`, `inverse_define:`) or a check's result (`checked:`); a switch held to an output variable, a conditional or a summary line is refused where the recipe is read | before it runs, `/source/configure` held to taking every switch, read from the script (`atomos_recipe::options`): the comment autoconf writes above an `--enable-`'s or a `--with-`'s handling, its parser's pattern for `--x=v` -- the script has no `--enable-option-checking`, and takes an unknown option as quietly as a known one |
| make (OpenSSL) | what `perl configdata.pm --options` prints, captured into `/effective/configdata-options` | its feature, enabled or disabled | -- |
| makefile | GNU make's data base, as `make --print-data-base --dry-run` prints it with the recipe's variables for a target the plan defines empty (`--eval='atomos-record: ;'`), captured into `/effective/make-database` before anything is built; of a Makefile given the line's flags by its own variables (`flags`), the data base again without the link variable's value, into `/effective/make-database-own` | its variable, of origin `command line` with its value -- and each of the Makefile's directory variables with the layout's directory: an `override` directive of the Makefile, which takes the place of a value the command line gives, is refused there; the link variable's own value, of origin `makefile`, is held to what the recipe keeps of it (`kept`). Make takes a variable the Makefile never reads without a word, so each variable's citation is where the Makefile reads it | `LC_ALL=C` in the environment: make names a variable's origin in its locale's language |
| cmake | `/build/CMakeCache.txt` | its cache entry's value, of a type the project declared (one given on the command line alone stays `UNINITIALIZED`: no option of the project, what a `variable` switch alone is held to; one of type `INTERNAL` or `STATIC` is hidden from the user and not taken -- `cmake_dependent_option` keeps a value given for an option whose dependency is unmet so, and builds with the forced one) | `--warn-uninitialized` |
| cargo | what `cargo tree --prefix none --format '{p}\t{f}'` prints, captured into `/effective/cargo-tree` | the root's features | -- |
| configure (FFmpeg's design) | the files of `/build` the recipe names (`records`: FFmpeg's `config.h`, `config_components.h` and `ffbuild/config.mak`; libvpx's `vpx_config.h`), captured by `tail -v -n +1` into `/effective/configure-records`: every `#define` of a header as `define X`, every plain `X=v` of a make fragment as `output X` | the definition the script writes for the switch's option, `CONFIG_X` `1` on and `0` off (each `-` an `_`: FFmpeg's `print_config`, `configure:890-915@n9.1`), or the definition or make variable it names (`define:`, `output:`) with the text it `records` -- a `set`'s always (`--build-suffix=_pool`, `define: BUILDSUF`, `records: '"_pool"'`); with a component list, `disable: everything` is held to the entry `components`, every component its header of components (`config_components.h`, `configure:8676-8688@n9.1`) defines as `1` (`CONFIG_<NAME>_<CLASS>`; an option of `config.h` named like one, `CONFIG_FRAME_THREAD_ENCODER`, is none), said as `<class> <name>, ...` -- exactly the list's set for the build; and the licence the header records (`licence:`, FFmpeg's `FFMPEG_LICENSE`) | the script refuses an option it does not know (`die_unknown`); `--cc` and `--cxx` with the recipe's compilers where it reads no `CC` (`compiler:`) |
| go | what `go version -m` prints of every program built, captured into `/effective/go-build-information` after the build: the record the go command embeds in each program; and what `go tool nm` prints of each, `/effective/go-symbols-<name>` | `CGO_ENABLED`, each build tag, each string `-ldflags` has the link set (`-X`) -- and the variable each string names, a data symbol of one of the programs: Go's record keeps `-ldflags` as given, and Go's linker ignores a string that names no variable without a word | `CGO_ENABLED` from the recipe's `cgo` switch, which every Go recipe has: Go's own default is whether the host has a C compiler |
| gn | what `gn args out/Release --list --json` prints, captured into `/effective/gn-arguments` after `gn gen`: every argument the build files declare, with the value the build takes -- the one it is given, else its default -- as GN writes it | its argument's value; an argument the build files declare not is absent | `is_official_build=true`, Google's release configuration, and `use_siso=false`, ninja the executor: siso's default reads the build directory's state (`build/toolchain/siso.gni:5-21@159.0.8154.112`); and what the release configuration implies, held as the recipe writes it (`implied`). Only what is asked is kept: much of the rest -- the links run at once, by the host's memory -- is the host's |

Where a record holds no form of a switch the golden says so beside it:
OpenSSL's names features, not values, so where `--openssldir` points is
shown by what the build installs there (`/etc/ssl/openssl.cnf`). Every
autotools switch names what of `config.log` it decides: util-linux's
`--without-python` decides no conditional or definition of its own, so it
is held to its line of the summary (`Python:`, empty where no Python is
used; `configure` run without the switch on the same VM said
`/usr/bin/python3` there, which the hold refuses). A meson
feature no switch names stays `auto` in its record, as meson writes it;
the build disables it, by `auto_features`, which the record holds.
`auto_features` reaches meson's features alone: a combo or boolean option
a project reads as "auto" stays the host's unless a switch sets it, which
each meson recipe reads its `meson.options` and `meson.build` for: systemd's
sets `split-bin` (whether the host's `/usr/sbin` is a link), `sbat-distro`
(the host's `/etc/os-release`), `vmlinux-h` (the host's running kernel's
types), the completion directories (pkg-config) and the system-account
range (the host's `/etc/login.defs`, set to Q-125's 100 to 999), and its
test holds that every option its record leaves `auto` is a feature and
that no command of its configuration reads the host's `/etc`.
Autotools also needs its `auto` and `check` defaults written as switches:
util-linux's `./configure --help` does not say them, so they were read in
`configure.ac` at the tag. Those that reach the libraries' sources are
switches -- `--with-btrfs` (Btrfs on a person's own disk, [decision
0300](../decisions/0300-the-exit-from-debian.md), point 6),
`--disable-libmount-udev-support` and
`--enable-libmount-mountfd-support` in libmount, `--without-econf` in
libblkid, `--enable-widechar` in libsmartcols (the build VM's host has
`linux/btrfs.h` and the mount API's headers, which a host without them
would leave out) -- and so is every library a program may link:
`--with-ncursesw`, `--with-tinfo`, `--with-cap-ng` and `--with-util`
found from the recipe's inputs and glibc's
`libutil.a`, held so that a host without one fails rather than builds
without the program (`--with-util` and `--with-cap-ng` end configure 0
where the library is missing, and only the record says so); `--without-udev`,
`--without-readline`, `--without-libmagic` and `--without-user` off;
`--enable-hwclock-cmos`, which the target's architecture decides, on.
`--disable-cramfs`, `--disable-minix` and `--disable-bfs` leave out the
tools of what the line's kernel refuses to mount (Q-074); zlib, which the
cramfs tools alone link, goes with them, its check changing nothing built.
libuuid's per-thread cache of uuidd's UUIDs needs `pthread_atfork` in
`-lpthread`, a check no switch decides: glibc's recipe ships the empty
`libpthread.a` and `librt.a` beside `libutil.a`, so the line's build finds
them as the record's host did, though no entry holds it.
Its programs are left at the release's defaults, which its declared
outputs hold: a program a weaker host would not build is an output the
install did not lay. The release's own place for its essential programs
is `/bin` and `/sbin` wherever its prefix is `/usr`
(`configure.ac:73-82`), so `--bindir` and `--sbindir` are switches,
held to configure's output variables.
`--without-cryptsetup` is a switch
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

A refusal names every check by something. Meson quotes a check's name as
it is, quotes and all, so its name runs to the line's last quote; a name
of nothing but blanks, meson's or autoconf's, is "a run without a name";
a loader's refusal that names no library is named by the loader's whole
line. A meson check's line out of meson's form -- after its name a kind
other than `runs:`, `compiles:` or `links:` (with its dependencies before
it, where it has any), as a name holding a line break leaves it; a
run-check's answer other than `YES`, `NO (<status>)` with a status other
than 0, `DID NOT COMPILE` or `skipped: feature <name> disabled`; a name
without its closing quote on its line -- refuses the log at its line, and
so does a program autoconf ran whose `$? = <status>` never comes: neither
is read by a guess (REQ-BUILD-719).

The kernel's Kconfig, OpenSSL's `Configure` and cargo's resolver run no
program the plan can read; `CMake`'s `try_run` is logged in
`CMakeFiles/CMakeConfigureLog.yaml`, which the first `CMake` recipe that
runs one reads.

Each record and log atomos reads is a parser, with a fuzz target each
(`read_kernel_configuration`, `read_meson_options`, `read_autoconf_log`,
`read_dickey_log`, `read_openssl_options`, `read_make_database`,
`read_cmake_cache`, `read_cargo_tree`, `read_go_build_information`,
`read_go_symbols`, `read_meson_log`, `read_configure_records`) seeded
from the real records below, and so are the reading of the options a
`configure` script takes (`judge_configure_options`) and of a component
list (`read_component_list`); cargo tree's answer has one reader,
`atomos_cargo::tree`, the CI's resolved features and the recipe alike.

**Who reads them.** The effective switches are read by later steps of the
build, never by the host or an image:

- the kernel's requirements of the engine (`deliver.rs`'s `REQUIRED` and
  `BUILT_IN`) move onto the kernel recipe's effective `.config`, from the
  image's `/boot/config`, with the step that makes the images boot the
  line's kernel: the recipe and its effective record are there (M24.13),
  the images still boot Debian's until the modules are signed (M24.14);
- the program manifest's compiler refuses a unit directive whose systemd
  feature the build lacks, reading systemd's effective options
  (01-programmanifest, from the systemd recipe's record, M24.78);
- the claims and `validate` where they judge what a component's build
  contains.

**What was read back.** On a build VM (atomos-build10, 2026-12-23; GCC
14.2, meson 1.7.0, CMake 3.31.6, Rust 1.100.1), each record was made by the
command the plan runs, and is kept in
`crates/atomos-base-line/tests/fixtures/effective/`, where a test holds the
recipes to it:

- OpenSSL 3.5.10: `Configure` with the recipe's switches, then
  `perl configdata.pm --options`; every switch held. The build made
  `legacy.so` with RC4, RC4-40, RC4-HMAC-MD5, DES and MD4, and the default
  provider offers no RC4; `openssl s_client` knows `-tls1` and `-tls1_1`.
- util-linux 2.42.4: `./configure` with the plan's arguments; every
  recorded switch held; an option the release lacks ended configure with
  "unrecognized options". The whole `config.log` of the plan's arguments
  and environment, its programs built at the release's defaults
  (atomos-build8, 2026-12-28, Clang 19; the host's ncurses and libcap-ng
  standing in for the inputs, and its PAM, Readline, libmagic,
  libsystemd and libudev for what the switches refuse) is kept: every
  switch held, its summary among them, and its four run-checks -- whether
  it cross-compiles, thread-local storage three times -- each ran its
  program. At the release's defaults alone the same host built login, su,
  runuser, chfn, chsh, agetty and sulogin. The trap sorts the output
  variables by line, so a value of several lines comes apart among the
  others, and only whole one-line values are entries. Its suite, run
  once on that VM as evidence and by no plan (a recipe runs no release's
  suite, D-20261225-0414-8, M24.91), `make check` one test after another
  (`TESTS_PARALLEL=`), the whole suite, ended 0, all 368 tests passed (159 skipping themselves, most for want of
  root); run in parallel on 64 processors, flock's
  test, which waits one second for its child, failed, and passed five
  times of five alone.
- glibc at 21db70be, the line's root's pass (the [toolchain](toolchain.md)
  pass 7): the whole `config.log` of its configure with the plan's
  arguments and `--enable-option-checking=fatal` (atomos-build12,
  2026-12-25, the line's own GCC 16.2.0) is kept
  (`glibc-config.log`): every switch held by the definition or the output
  variable it names, the pass's own (`sysheaders`, `BUILD_CC`) among them.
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
  on. Made again with the plan's `--buildtype=release` (atomos-build16,
  2026-12-27): the record holds `buildtype` `release`, `optimization` 3.
- A CMake project (`tests/fixtures/effective/cmake`): an option, a cached
  value, a variable no part of the project, which CMake keeps
  `UNINITIALIZED` and warns of, and a dependent option given `ON` whose
  dependency is unmet: the cache holds `EFFECTIVE_DEPENDENT:INTERNAL=ON`
  and the project built with `OFF`. Made again with the plan's
  `-DCMAKE_BUILD_TYPE=Release` and C enabled (atomos-build16, 2026-12-27,
  CMake 3.31.6): enabling a language declares
  `CMAKE_BUILD_TYPE:STRING=Release`, while a project of no language keeps
  it `UNINITIALIZED`, which the hold refuses.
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
  default instead, silently (`scripts/kconfig/confdata.c:336-340`): a
  kernel recipe's `set` therefore writes every value but a module and a
  number in quotes, as Kconfig writes a string.

## How a release is held to its project's word

`atomos_engine::release::verify` is the one verification of a release, whoever
fetched it: the build facility, the watch (M24.9), the security supplier's
intake, the bump of a pin (M24.12). It holds the file to its pinned SHA-256
and size first, then reads the project's key -- carried in
`crates/atomos-base-line/data/keys/`, and trusted only as the key whose key packet's SHA-256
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
  `crates/atomos-base-line/data/tags/` and pinned by its SHA-256; it must name the pinned
  commit, `type commit` and the recipe's tag, and its signature is checked
  over its payload as a detached one;
- **`unsigned`**: a project that publishes nothing to check, with the
  reason, and `announced`, the HTTPS address where its project announces
  the release. Its pin is then atomos's own checksum, named as such: it
  says the file is the one atomos took, not that its project made it;
- **`commit`**: a commit of the project's maintained release branch, which
  counts as its release (glibc's `release/2.44/master`, D-20261224-0130):
  the `branch`, the `commit`, the commit's `tree`, the `content`, and the
  reason no word of the project's is had. No project signs a branch
  commit, and an archive of one is made on demand by a host's snapshot --
  sourceware's gitweb refuses snapshots, so glibc's is a mirror's,
  repo.or.cz -- never kept by atomos. A snapshot made again may differ in
  its bytes (compression, the order and metadata of its members), so a
  `commit` source pins no `sha256` or `size` (a recipe that does is
  refused) but its content, checked by `atomos_engine::content` before
  anything else reads the archive: the git tree its files make, as `git
  write-tree` names it, and the SHA-256 of a canonical form of them -- a
  framed digest under the domain `atomos release content` of each file in
  the order of its path's bytes, each its kind (`file`, `executable` or
  `link`), its path below the archive's one top directory, and the
  SHA-256 of its bytes or its link's target -- executable as git takes a
  file to be, by its owner's bit. An archive whose member is of another
  kind, lies outside that directory, comes twice or as both a file and a
  directory, or is over a gibibyte, or whose files are over four
  together, is refused. So is one that holds what `git archive` never
  writes, since an extractor would lay other files than the content names:
  a global header with any record but the commit's `comment` (GNU tar
  applies a global `path` or `size` to every member after it: all of them
  laid at one path, or each cut to that size), a member's pax record but
  `path`, `linkpath` and `size` (an extended attribute, an ACL, a time), a
  mode with a set-user-ID, set-group-ID or sticky bit, or a file the group
  or others may run but its owner not (a plain file to git, laid
  executable by an extractor), data on a directory or a link (GNU tar
  reads a directory's as the headers after it), a sparse member, or a
  member described twice, by a pax record and a GNU long name both, or
  across a global header, which the tar reader refuses (decision 0135 as
  amended 2026-12-25; REQ-SIGN-201, REQ-SIGN-202). Every archive the
  recipes and the toolchain pin was read so on 2026-12-25 (block
  contentstrict, roadmap M24.83): no set-id or sticky mode anywhere,
  global headers only of `comment`, and glibc's snapshot named as pinned;
  release tarballs made by GNU tar (GCC, libseccomp, util-linux) carry
  per-member times, which this reading refuses -- they are no git archives
  and are pinned by their bytes. What the pin does not hold -- the other
  mode bits, owners, times, empty directories -- is no part of a commit,
  and the facility's unpacking is to lay a pinned source as the pin says:
  files of mode 0644 or 0755 and links, nothing else (M24.4). The tree
  ties the content to the commit, the digest to atomos's own reading; its
  `released` moment is the commit's time, cited, not signed.

Every failing case is a test that refuses: a key that is not the pinned
one, a signature by another key, a file that is not the pinned one, a
signature missing, a list that does not name the file, a tag object that
names another commit or tag.

**When a key ends.** A release is pinned by its hash and signed once, so
the key that signed it is judged at the moment its signature says it was
made (`release::verify`, `Keyring::when_signed`), its revocations at the
moment of the check: a key that has ended since still vouches for what it
signed while it lasted, as `gpgv` takes such a signature, and a revoked
key vouches for nothing (the corelibs ruling of 2026-12-24, item 10).
expat's key ends on 2026-12-28; expat 2.11.0 stays checkable by its pin
after it. A release not yet pinned is admitted (`release::admit`) with
its key's life judged at the moment of the check: its signature's moment
is the signer's own word, and a key that has ended would otherwise vouch
for whatever is dated back into its life. A subkey, or a key trusted
unpinned, that has ended admits nothing, so what ends with it is the
project's next release, until its renewed certificate is carried --
whole, with the self-signatures that held when the releases already
pinned were signed, as `gpg --export` gives it: a minimal one would leave
those releases without a binding that held when they were made. expat's
key signs by such a subkey. A pinned primary does not: it signs on its pin
alone (Q-283), whatever its own self-signatures say, its expiry among
them, so its end is named, not enforced -- past it, a release it signs is
still admitted, and only a renewed certificate or a pin replaced on the
watch's word answers it. xz's key is one, ending on 2027-02-10. Whether
admission should hold a pinned primary to its end is a question of its
own (the coordinator's ruling of 2026-12-25 on corelibs2's review).
A verified release says when its signers' keys stop signing, a subkey by
its binding or its primary's self-signature, a pinned primary by its own,
and `Verified::ending` names that moment from sixty days before it
(`release::NOTICE`) for the watch (M24.9) to name; the watch and the bump
of a pin (M24.12) take a new release by `admit`.
The archive's `InRelease` and an update are held to keys that count at
the moment of the check: what they say must be current.

**What the tag proves, and what it does not.** A signed tag vouches for a
commit and, through the commit, for a tree -- not for the archive GitHub
generates from it. GitHub's archive is the tag's `git archive` export:
the commit's tree without what `.gitattributes` marks `export-ignore` and
without submodules. That the archive *is* that export is proven once, when
the source is pinned, and every bump of the pin (M24.12) proves it again;
the recipe's `tree` is the export's:

```text
mkdir unpacked && tar -xzf <archive> -C unpacked --strip-components=1
cd unpacked && git init -q && git add -A -f && git write-tree
# equals, in a clone with the tag verified:
git archive <tag> | tar -x -C export && cd export &&
  git init -q && git add -A -f && git write-tree
```

For zlib-rs v0.6.10 both are `8bd94526…`, the commit's own tree: the
release has no `.gitattributes`. libbz2-rs v0.2.8 marks paths
`export-ignore` (its `.gitattributes:16-17`) and has a submodule, so its
recipe's tree, `a0c3ba0c…`, is the export's, not the commit's
`4818aca9…`; its GitHub archive and `git archive v0.2.8` are byte-equal.

**The moment a release was signed.** `released` is held to the same
evidence, in every signed kind alike: it is the moment the detached
signature, the list of checksums or the signed tag says it was made (RFC
9580 section 5.2.3.11), to the second, so that a recipe dated before its
release -- or after -- is refused. Where the evidence carries several
signatures that hold, the recipe names which one's moment is its
release's. An unsigned source has no signed moment: its `announced`
address is where the moment is cited, and that moment is cited, not
verified. The three recipes' moments were read
with `gpg --list-packets` from each project's own signature on 2026-12-24.

**The commit and the date an archive carries.** A forge's archive of a
tag, made by `git archive`, names the tag's commit in its pax global
header (`comment=`, what `git get-tar-commit-id` prints) and gives every
entry the commit's time. A source of another kind than a signed tag or a
branch's `commit`, which name their commit themselves, may name both
(`revision`, `date`), so that a switch takes them from the release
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

Every recipe is built as its project releases it, with atomos's common part
on top ([decision 0300](../decisions/0300-the-exit-from-debian.md), point
10, as ruled on 2026-12-24; roadmap M24.55). Several projects switch their
release behaviour on their build type, not on the flags -- HarfBuzz's and
Mesa's `b_ndebug=if-release`, dav1d's `trim_dsp`, GLib's release
definitions -- so one level for every recipe would build what no upstream
releases.

- **The project's release configuration.** Meson is set up with
  `--buildtype=release` (its `optimization` 3, no debug information of its
  own), `CMake` with `CMAKE_BUILD_TYPE=Release` (`-O3 -DNDEBUG` after the
  environment's flags), each build system's own. An autotools build's, or
  a make build's (a project's own configuration program, OpenSSL's
  `Configure`), configuration sets its flags only where the environment
  names none -- Autoconf's `AC_PROG_CC` sets `-g -O2` only where `CFLAGS` is
  unset, OpenSSL's `Configure` takes its target's `-O3` only where the
  environment's `CFLAGS` is empty (`Configure:1463-1496@openssl-3.5.10`) --
  so the line's `CFLAGS` would replace them: the recipe names them as its
  `release` flags -- those that make code: warnings make none, and the
  common part's `-g` is not named twice -- with where its release sets
  them, and the plan passes them first. A recipe of another kind that
  names release flags, or an autotools or make recipe that names none or
  names no optimisation level among them, does not parse. Rust takes the workspace's own `[profile.release]`, set
  through cargo's `CARGO_PROFILE_RELEASE_*` variables; a test holds the
  two equal.
- **Meson's and `CMake`'s release by their option alone.** The plan passes
  the build type and holds it to the build's record, as it does meson's
  `auto_features`: a project's `default_options`, or a cache entry it
  forces, cannot build another build type unseen. The hold reads the build
  type, not the flags a project sets for it -- a project that forces its
  own `CMAKE_C_FLAGS_RELEASE` into the cache, or sets `CMAKE_BUILD_TYPE` as
  a plain variable rather than a cache entry, is not seen by it -- so each
  recipe's citations of its build files say what its release sets. No
  switch sets the build type (`buildtype`, `CMAKE_BUILD_TYPE`) or any other
  setting of the build system's own rather than its project's: meson's
  base options (`b_`), compiler arguments (`_args`) and build machine's
  (`build.`), `CMake`'s variables (`CMAKE_`), Autoconf's compiler and flag
  variables (`CC`, `CFLAGS`, `LDFLAGS` and their kin). Such a recipe
  departs from its level by its build system's own option -- a switch of
  `optimization`, `debug`, `b_lto`, `b_pgo` or `b_ndebug`, of
  `CMAKE_C_FLAGS_RELEASE` (and its linker kin) or
  `CMAKE_INTERPROCEDURAL_OPTIMIZATION` -- whose reason is the measurement;
  with any other reason it does not parse. A departure that adds a level
  does not parse either, for a reason of each kind: meson passes its
  `optimization` before the environment's flags, so a `CFLAGS` level
  would be a second way to the one choice; `CMake` passes its build type's
  flags after the environment's, so a `CFLAGS` level would change nothing.
- **atomos's common part**, `atomos_recipe::profile::PROFILE`, for C and
  C++: `-g`, separated after the install into a debug artefact that is
  never shipped; the OpenSSF compiler-hardening set --
  `-D_FORTIFY_SOURCE=3`, `-fstack-protector-strong`,
  `-fstack-clash-protection`, `-fcf-protection=full`,
  `-ftrivial-auto-var-init=zero`, `-fstrict-flex-arrays=3`, and not its
  `-D_GLIBCXX_ASSERTIONS`, which only libstdc++ reads: the line's C++
  library is libc++, whose checks are its hardening mode, built into it
  (`docs/build/toolchain.md`, the runtime); `-ffunction-sections -fdata-sections` and
  `-Wl,--gc-sections`; `-Wl,-z,relro,-z,now,-z,noexecstack` and
  `-Wl,--as-needed`. It names no optimisation: that is the project's. LTO
  and PGO as the project's release has them; any other only by a measured
  departure.
- **Go**: the go command builds one way, optimised, with no release
  configuration to ask for, so a Go recipe names no release flags. The
  common part is `go build -buildmode=pie`, a position-independent program,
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
  machine option, `target-feature`) does not parse in a recipe, its release
  flags included.
  The kernel takes the level by Kbuild's own variable for a builder's C
  flags, `KCFLAGS=-march=x86-64-v3`: its Makefile appends `KCFLAGS` after
  the architecture's flags (`Makefile:1234@v7.3.10`, after
  `arch/x86/Makefile:172`'s `-march=x86-64 -mtune=generic`), so the later
  `-march` is the one the compiler takes, while the architecture's
  `-mno-sse`, `-mno-avx` and the rest stand (the coordinator, 2026-12-24,
  on basebuildplan section 9 question 5). Linux 7.3 has no Kconfig symbol
  for a level.
- **Position independence** is the toolchain's default, not a flag:
  Clang links position-independent on Linux by its own default since its
  release 15, and M24.5's GCC is configured `--enable-default-pie`, as
  Debian's, Fedora's and Arch Linux's are. The OpenSSF guide's `-fPIE` and `-pie` are a
  program's flags, and one `CFLAGS`/`LDFLAGS` reaches libraries too:
  `-pie` beside `-shared` links a library as a program (GCC 14 refused
  OpenSSL's provider modules for want of a `main`), and `-fPIE` after a
  build system's own `-fPIC` compiles a library's objects for a program.

So a compile line reads: the baseline, the project's release flags (where
its build system has no option for them), atomos's common part, then the
recipe's departures. An autotools recipe's line is what it was under the
former one `-O2` for every recipe; a meson or `CMake` recipe's release now
optimises as its project's does, and OpenSSL's is its own `-O3` again,
which the former line's `CFLAGS` had replaced.

The kernel takes neither: a kernel recipe with a departure or a
constraint does not parse, since nothing of the profile reaches its build.
A Rust departure sets each key of cargo's profile once: it removes the
default before it adds another value.

### The tuning row, departures and constraints

Every recipe carries its **tuning row** (M24.55; the owner, 2026-12-24
00:25: each project tuned on its own): `kept`, why its project's release
configuration stands without a departure, or its departures. A recipe that
says neither, or both, does not parse; the golden of the line's plans
prints each row.

A recipe changes the profile in two ways only. A **departure** removes or
adds settings and carries the number of the measurement that justifies it
-- one of the profile's, or a switch whose `reason` is a measurement (an
upstream's own LTO switch, say); one without a measurement does not parse,
and a test holds every departure's number to a record of
[the measurements](../measurements/README.md). The rule a measurement is
judged by is fixed before it is taken: a speed departure (`-O3` where the
release does not use it, LTO by upstream's own switch, PGO only where
upstream supports it, with a pinned profile) when the recipe's own
benchmark or atomos's everyday scenario using it falls in processor time
by 3 % or more and its build is still bit for bit the same on the same
machine -- the project's own test suite is no condition, since foreign
suites are not run (D-20261225-0414-8), and what holds the result are
atomos's own tests of the finished system, the libraries' proofs ("The
proofs of the libraries", below), which a departure runs again as it
changes the library's bytes; a size
departure (`-Os`) when
the image shrinks by 5 % or more at no measured speed loss; a hardening
flag of the common part dropped for a recipe only when it costs more than
1 % of processor time on that recipe's scenario (Q-340), named then as a
security departure. Where a measurement cannot resolve the effect, nothing
departs. A departure that removes the optimisation level (Rust's
`opt-level` too) puts another in its place, and no recipe names `-O0` or
`opt-level=0`: an unoptimised build is slower, and `_FORTIFY_SOURCE` does
nothing without optimisation (glibc's `features.h`). A **constraint**
removes a default of the common part the release cannot take, with where
its own build files say so; it needs no measurement, so it never removes
the project's own release flags or a level. A test
holds every compile line to exactly the baseline, the release flags, the
profile, and the recipe's departures and constraints.

## The plan and its key

`atomos_recipe::plan::plan` turns a recipe and the line into its plan: every
variable its build sees, every command in order, run in the fixed places
`/source`, `/build`, `/crates`, `/destination` and `/effective`, and the
outputs, the effective switches last. Printed,
each command is what a POSIX shell runs: a word a shell would split or
unquote is single-quoted. The golden
`crates/atomos-base-line/tests/fixtures/plans/plans.txt` holds every
recipe's plan; `ATOMOS_BLESS=1` rewrites it.

Its first variable is `SOURCE_DATE_EPOCH`, the recipe's `released`
moment in seconds: a recipe's date moves only with its release, so a
rebuild of a neighbour changes none of its bytes (the coordinator's ruling
6 of 2026-12-24).

Its second, in every plan but a cargo build's, is glibc's own tunable
for the heap's step, `GLIBC_TUNABLES=glibc.malloc.top_pad=67108864` (the
GNU C Library manual, "Memory Allocation Tunables";
`atomos_recipe::plan::HEAP_STEP`): a growing heap asks the kernel for
64 MiB more than the request at once, where glibc's default is 128 KiB
more, and keeps 64 MiB when it shrinks, so that a compiler's heap is not
grown and faulted in again page by page but by transparent huge pages,
which the build machines take `always`: Linux's build takes 9 % less
processor time, glibc's 3.5 % ([measurement
0528](../measurements/0528-glibc-s-heap-step-under-the-recipes-builds.md)).
It is laid by the plan's kind, never by a recipe. A cargo build is not
given it: Rust's compiler brings its own allocator (jemalloc, in place of
`malloc`), which the setting does not reach, and the Rust load measured
no gain with it -- 6.6 % more processor time and 31 % more page faults,
under the build machines' load, not resolved (the coordinator's ruling of
2026-12-29). It is a variable of the plan, and so of the key's `plan`
part, because it could change an output: a program that writes out heap
memory it never initialised can write other bytes, since the setting
also holds the size from which glibc maps a block of its own, zeroed by
the kernel, where the default would reuse the heap. An output it changed
is kept under another key; none of the builds measured with it made
other bytes.

A plan runs in an environment of its own: nothing of the machine's leaks
in. The evidence build learned this from cargo, which followed an inherited
`CARGO_TARGET_DIR` out of the release's tree.

A plan is its build's steps and nothing else: no step runs the release's
own tests, and a recipe has no key that could ask for one. A foreign
project's suite is not run for what atomos only builds -- whoever
releases it has tested it; atomos's own tests of the finished system hold
the result -- the libraries' proofs ("The proofs of the libraries",
below; roadmap M24.92), beside the toolchain's probe, which proves that a
C and a C++ program link and run ([the toolchain](toolchain.md)) -- and a
project's suite is at most read as a model for them (the owner,
D-20261225-0414-8). Code adopted into atomos's repository is another
thing: it is atomos's own, tested in full.

### A plan's steps, by kind

The steps of an image's recipe's plan are, by its build system's kind,
these and in this order -- each a step's kind as the runner takes it
(`atomos_recipe::plan::Step`): `unpack` a release beside the recipe's own,
`create` an empty file, `run` a program, `capture` a program's output as
the build system's record, `hold` the record to the switches asked,
`accepts` the configuring script held to taking every switch,
`certificate` and `configure` the kernel's module certificate and
configuration laid, `install` a file the build left, `tree` a directory
the build left, its files and directories laid whole, `substitute` a file
made from a template of the release with the recipe's values, `link` a link made,
`separate-debug` the debug information split off. A word or a group in
parentheses followed by `?` is there at most once, by `*` any number of
times, by `+` at least once; without one, once. A test holds every
recipe of `data/recipes` to its row, the toolchain's planned for an image
as the line's are, and a property test every recipe the format's
generated forms write (`crates/atomos-base-line/tests/recipes.rs`); in
the toolchain itself its recipes are planned by its passes, which its own
golden holds ([the toolchain](toolchain.md)).

| Kind | Its plan's steps |
| --- | --- |
| `autotools` | `unpack*` `(create* run)?` `accepts?` `run` `hold?` `run` `run` `separate-debug` |
| `meson` | `unpack*` `run` `hold` `run` `run` `separate-debug` |
| `cmake` | `unpack*` `run` `hold` `run` `run` `separate-debug` |
| `make` | `unpack*` `run` `capture` `hold` `run` `run` `separate-debug` |
| `makefile` | `unpack*` `capture` `hold` `(capture hold)?` `run` `run?` `(install? tree? substitute?)*` `link*` `separate-debug` |
| `cargo` | `unpack*` `capture` `hold` `run` `run?` `(install? tree? substitute?)*` `link*` `separate-debug` |
| `kernel` | `unpack*` `certificate` `configure` `run` `hold` `run` `run` `run*` `install` |
| `headers` | `unpack*` `run` |
| `go` | `unpack*` `run+` `capture+` `hold` `(install? tree? substitute?)*` `link*` `separate-debug` |
| `gn` | `run` `capture` `capture?` `hold` `run` `(install? tree? substitute?)*` `link*` `separate-debug` |
| `configure` | `run` `capture` `hold` `run` `run` `separate-debug` |

An autotools build's first `create` and `run` bootstrap a tag without
its generated build (`bootstrap`: the files it lacks made empty, then
`autoreconf`); `accepts` holds a script by Dickey's autoconf before it
runs; then `configure`, its record held where the recipe reads it, make,
and make's install. Meson and CMake configure, hold, build and install;
OpenSSL's `make` kind runs its `Configure` and captures `configdata.pm
--options` before it holds; a `makefile` build captures make's data base,
and one without install targets lays each output from where the build
left it (`install`, `tree`, `substitute`) and makes its links, as a
cargo, Go or GN build does.
A cargo build captures `cargo tree`, builds, and links its C library from
cargo's static archive where it makes one, then installs and links what
it declares. The kernel's `run*` moves the modules only the tests load
apart and makes the indexes again (`depmod`), where it has such modules.
A Go build's runs copy what its programs embed into place and build each
program; it captures Go's record of them and each program's symbols,
holds both, then installs and links what it declares. A GN build runs
the release's `gn gen` into `out/Release`, captures GN's record of every
argument, holds it, runs the release's ninja of its targets, then installs
and links what it declares ([Chromium](#chromium)).
A `configure` build runs `/source/configure` in `/build`, captures the files
it records what it took in, holds them, then runs make and make's install
there.

### Its inputs

A recipe names every other recipe of the line its build is built from,
and how its build uses it -- one that compiles against zlib-rs and whose
tests run OpenSSL's program writes:

```yaml
inputs:
  - link: zlib-rs
    verified_in: [configure.ac:1180-1190]
  - run: openssl
    verified_in: [tests/Makefile.am:40]
```

A tool the build runs from the build environment -- a compiler, `make`,
Python -- is no input: the environment is keyed as a whole, by its output
and description digests ([its key](#its-key)).

- **`link`**: compiled and linked against, never run. The sandbox lays it
  where nothing runs (`noexec`), and the key holds its **interface**
  (below): a change to its code that keeps its interface rebuilds nothing
  that only links against it.
- **`run`**: a program of it is run -- a tool, a code generator -- or a
  program the build has just made loads it, as a test does. The sandbox
  lays it executable, and the key holds **all of it**.

Each input is laid at a place of its own, `/inputs/<recipe>` -- as Nix lays
each at its own prefix -- so that no two inputs, nor an input and the
environment, meet at one path; and the plan finds it where every kind of
build looks: pkg-config's directories (its `lib/pkgconfig` and
`share/pkgconfig`), `CMAKE_PREFIX_PATH`, and `-I` and `-L` after the
profile's flags, in the order the recipe names its inputs. pkg-config and
CMake look nowhere else: `PKG_CONFIG_LIBDIR` names the inputs' directories
alone -- none for a recipe without inputs -- and CMake is configured with
`CMAKE_FIND_USE_CMAKE_SYSTEM_PATH=OFF`, so that a library a recipe forgets
to declare is not found in the environment and built against in its
place. Two things the plan cannot do alone
wait for the facility that runs it (roadmap M24.81): an input's `.pc` file
names the prefix it was built for, `/usr`, so pkg-config must be told to
take the prefix from where it found the file (pkgconf's `--define-prefix`),
which is not yet shown on a real build; and a `run` input's programs and
libraries are found by the run's `PATH` and loader path, which the
facility sets. An input is named once; a recipe is not
its own; and the line holds every input to a recipe of its own and orders
them, each after what it is built from, by the one dependency model's
engine (decision 0159) -- an input of no recipe, or a cycle, refuses the
line, naming it. A configure or meson run-check against a `link` input
cannot run its program; the hold step refuses such a check by its loader's
refusal ([above](#the-effective-switches)), and the input is then declared
`run`. MPFR runs GMP, and Giac and MPFI link their libraries
([below](#giac-and-the-libraries-it-links), where their plans were run
with their inputs so laid); libgcrypt's input libgpg-error is not in the
line yet and is declared when its recipe is laid. libtool's archives
(`.la`) are left out of every recipe's outputs: each names the libraries
its library was linked with by their installed path, which an input's
place does not have, and libtool stops at it. util-linux names
ncurses and libcap-ng, each `link`.

### Its key

A recipe's **key** is a list of named **parts**, each a SHA-256, and the
SHA-256 of that list, each name and digest framed by its length
(`atomos_recipe::key`):

| Part | What it holds |
| --- | --- |
| `source` | the recipe's name and version, its release's pin -- a file's SHA-256 and size, or a commit's content -- every pinned crate's SHA-256, and the pin of every release unpacked beside it |
| `plan` | the plan's build printed: every variable -- `SOURCE_DATE_EPOCH` among them -- every command, every output, where the effective switches are read from |
| `line` | the baseline and the profile |
| `protocol` | the epoch of the code that carries a plan out -- how a step runs, what the sandbox shows the build, how its result is taken back out (decision 0056's "the engine's code that ran it") -- the narrow epoch of the runner's own crate, which links none of the line's recipes (M24.4); never a module's epoch, nor the whole engine's |
| `environment`, `description` | the build environment's output digest, and the digest of what a probe inside the sandbox reads of it |
| `compiler <name>` | the identity of each compiler laid for it: its C and C++ compiler -- Clang's release, or GCC's artefact -- and Rust's release where cargo builds it |
| `input <recipe>` | how the input is used, and of a `link` input its interface digest, of a `run` input its output digest |

Nothing else: not a citation, a reason, the watch, the release's licence
or how its source is authenticated, and not a module's epoch, which keyed
a recipe before -- a comment in the systemd module gave OpenZFS's kernel
module a new key, and a compile of three minutes in every tree (effectpool,
2026-12-23; [measurement 0384](../measurements/0384-how-often-a-recipe-was-built-again-and-why.md):
46 builds in 100 commits, one for an input). The plan's build part prints
each output as the build installs it -- its kind, path and mode or target
-- and not its owner or its own licence, which no build reads, so a change
to either builds nothing again. A property test changes each part alone, and the file written
otherwise with the same value -- a comment, its fields in another order --
keeps the key. The base line's recipes are not yet built by this key: the
store keeps a recipe's result under the engine's epoch until the facility
runs a plan by `keyed` (M24.4).

The places the sandbox lays for the build -- each input's artefact by its
output digest, `noexec` where it is linked, and the compilers -- are worked
out from the same value the key is, by the one function that keys it
(`Recipe::keyed`): an input the recipe does not declare is refused, one it
declares and nobody built has no key yet, so what is laid is what the key
holds, and an input the key forgot cannot be laid at all. The facility that
lays them as mounts is M24.4's.

**Why a recipe is built again** is the parts of its key that changed since
the key a record kept, each by its name with both digests -- `its input
`zlib-rs` changed: <old> -> <new>` (`Key::changed`).

### An artefact's two digests

An artefact -- what a recipe's build installed, every file, link and
directory by its path and mode (`atomos_recipe::artefact`) -- has two
digests. Its **output digest** is of all of it: what a `run` input is
keyed by, and the result's SHA-256 the [release
index](#the-release-index-and-the-date-of-a-base) names. Its **interface
digest** is of all of it but the code of its shared libraries, of each of
which its interface to a linker instead (`atomos_elf::interface`,
the one ELF reader): its own name, the libraries it needs and where it
looks for them, the versions it defines and requires, every symbol it
defines with its version, type, binding and visibility -- and of every
symbol but a function the size and alignment a program's copy of it is
given, as lld works them out -- which of its definitions share an address,
and every symbol it takes from another object. Headers, `pkg-config` and
CMake files, static archives and objects, linker scripts and data are held
whole, and so is a program, a file the reader cannot read as a library,
an object with no dynamic segment, as an `llvm-ifs` stub is, which a
linker reads by its section headers, and a library whose section headers
place its dynamic section, symbols, their names or versions elsewhere than
its program headers do -- the two views a linker and the reader read it by:
a doubt costs a rebuild, never a wrong key. Held to zlib-rs, libpng, OpenSSL and GLib built by LLVM 23 and GCC 16,
an equal interface digest never linked two programs in 224 cases
([measurement 0385](../measurements/0385-a-library-s-interface-held-to-real-libraries.md)). An upstream release
almost always changes the interface -- its version is in its headers and
its `.pc` -- so its direct `link` users are built again and the cut-off
works one level down; it pays fully for a rebuild of the same version
(basebuildplan §3.2).

## What was built, and what was read back

Each of the three plans was run as printed on a build VM, with the host's
GCC 14 and Rust standing in for M24.5's toolchain: all three build, and
every declared output is there (OpenSSL's `make test` and util-linux's
`make check` passed then, before D-20261225-0414-8 ended a release's own
suite in a build). That build came before the owner chose Clang as
the default compiler (2026-12-24), so its plans set no `CC`; the plans now
name Clang, and they run again on M24.5's toolchain by the line's run
(`atomos_engine::line`, M24.4) once its grounds are laid. Read back by `atomos_elf::hardening`, held to readelf:

| Output | PIE | RELRO | BIND_NOW | Stack not executable | CET (IBT, SHSTK) |
| --- | --- | --- | --- | --- | --- |
| `/usr/bin/openssl` | yes (`DF_1_PIE`) | yes | yes | yes | no |
| `libcrypto.so.3`, `libssl.so.3`, `legacy.so` | yes | yes | yes | yes | no |
| util-linux's five libraries | yes | yes | yes | yes | no |
| zlib-rs's `libz.so.1` | yes | yes | yes | yes | no |
| libbz2-rs's `libbz2.so.1.0` | yes | yes | yes | yes | no |
| NSPR's three libraries (Clang, 2026-12-30) | yes | yes | yes | yes | no |
| NSS's seven libraries (Clang, 2026-12-30) | yes | yes | yes | yes | no: freebl's assembly besides the start files |

One binary of each recipe in this table is kept as a header skeleton in
`crates/atomos-base-line/tests/fixtures/outputs/`, and a test holds it to the first four
columns.

**CET is not there yet, and why.** Every object the profile compiles
carries both features. The linker marks a library or a program only with
the features *every* object linked into it has, and Debian's glibc start
files -- `crti.o`, `crtn.o`, `libc_nonshared.a` -- carry no property note.
M24.5's glibc is built with them. Rust has no stable `-Z cf-protection`, so
zlib-rs's library will lack them even then. NSS has a cause of its own:
linked with `-z cet-report=warning` (atomos-build8, 2026-12-31), NSPR's
libraries lack the features only for `crti.o` and `crtn.o` (and its
programs for `Scrt1.o`), but NSS's `libfreeblpriv3.so` also for four
objects of freebl's own assembly, which carry no property note:
`arcfour-amd64-gas.o`, `intel-aes.o`, `intel-gcm.o` and
`mpi_amd64_common.o` (`lib/freebl/*.s`). M24.5's glibc does not mend
those; M24.18 carries them -- the note added to those four files, or
freebl built without them.

Two more things the evidence build showed:

- A shared library is installed `0755` by libtool and OpenSSL; a recipe
  declares the mode it ships, `0644`, and the output is given it.
- zlib-rs's `libz.so.1` is 521 KB stripped -- the C zlib is about 110 KB --
  and 5.5 MB before its debug information is separated, which cargo's
  `strip` never reaches in a static archive. Every recipe but the kernel
  separates its debug information.

## The proofs of the libraries

What a library the line ships does is held by its **proof**: atomos's
own programs, never its project's suite (the owner, D-20261225-0414-8:
"tests of the finished system are our own, theirs at most read as a
model"; roadmap M24.92). The suite is read for the cases that hold
behaviour atomos relies on, and each is written again as a case of
atomos's, its expected value worked out from the standard or the manual
that defines it, never from a run. A proof is the line's data
(`atomos_base_line::PROOFS`, `crates/atomos-base-line/data/proofs/`),
its form `atomos_recipe::proof`:

| Proof | Laid over the root | Its programs, each tracing its requirement |
| --- | --- | --- |
| glibc | nothing: the root's own | `formatting.c` (printf and scanf, REQ-BUILD-749), `conversion.c` (strtod and printf at binary64's boundaries, and 200,000 round trips, REQ-BUILD-750), `memory.c` (the string and memory functions at every alignment, and `_FORTIFY_SOURCE=3`'s refusals, REQ-BUILD-751), `locale.c` (C.UTF-8 and iconv, REQ-BUILD-752), `threads.c` (threads, setuid across them, nice, REQ-BUILD-753), `loader.c` (the loader's search and its tunables, REQ-BUILD-754) |
| mpfr | gmp, mpfr | `format.c` (`mpfr_sprintf` and `mpfr_vsprintf`, REQ-BUILD-747), `rounding.c` (each rounding mode, and decision 0131's per-thread flags, REQ-BUILD-748) |
| openssl | openssl | `algorithms.c` (the default and legacy providers and known answers -- among them each algorithm atomos-openssl fetches by its name, which a test of that crate, `tests/proved.rs`, reads from its code and finds here, so that one fetched without its answer is red -- REQ-BUILD-755), `handshake.c` (TLS 1.3, 1.2, and at security level 0 1.1 and 1.0, between its own client and server, REQ-BUILD-756) |
| clang | nothing: the root's own | `handed.c` (doubles handed on by a program's own variadic function of each frame, to `vsnprintf` alone: the compiler's requirement, REQ-BUILD-766, so that its red names the compiler) |

**Where it runs: in the system the library ships in.** A proof is a
node of the line's run (`atomos_engine::line`) after the toolchain and
every recipe it lays, and is carried out in two plans
(`tests/fixtures/plans/proofs.txt` holds both of each):

1. **compiled**, in the build environment: each program compiled and
   linked in one command by the official Clang for the line's target
   against the **system** laid at `/system` -- the toolchain's root with
   the recipes' destinations laid over it, as an image lays them under one
   `/usr`, a path two of them lay refused -- with the line's compile line
   and the root's link line, as the toolchain's probe is compiled
   ([the toolchain](toolchain.md)): the same function compiles both;
2. **run**, with that system as the sandbox's root and the programs laid
   at `/programs`: each started as an image starts a program -- by the
   psABI's loader at `/lib64/ld-linux-x86-64.so.2`, its libraries found in
   `/usr/lib` where the loader looks of itself, a locale and a converter
   where the C library looks of itself -- with no argument and no
   variable of the plan's own, so no `LOCPATH`, `GCONV_PATH` or
   `--library-path` stands between the programs and the library as it
   ships; the sandbox gives them what it gives every program of a build
   (`TZ`, `LANG` and `LC_ALL` `C.UTF-8`, `HOME`, `TMPDIR`, `PATH`:
   [the sandbox](sandbox.md)), and a case that takes a locale names it
   itself. The proofs were measured on the build machines as they run
   here, not yet through the engine's own sandbox (the line's run has no
   caller but its tests until the base line is laid). A program that does not compile, or ends other
   than 0, fails the run, naming the proof; what it printed is the run's
   log, each case that failed with what it expected and what it got.

A proof is keyed apart from every build (`Proof::key`): its programs and
plans, the recipes it lays and the root by their output digests, the
environment, the official Clang and the protocol. A program changed runs
it again and builds nothing; a library built into other bytes runs its
proof again; a line run again as it was runs no proof. Nothing waits for
a proof, so the builds go on beside it, and a release is made only from
a run in which every proof held.

**Its first breaker is the fault the line measured -- and the fault is
the compiler's, not MPFR's.** MPFR's `tsprintf`, built by Clang 19.1.7
with the line's profile, said `mpfr_vsprintf(s, "%e", -1.25)` gave
`0.000000e+00` (MPFR's recipe's header). Reduced (baselibtests,
2026-12-29; [measurement 0513](../measurements/0513-the-libraries-proofs-and-the-variadic-fault.md)):
the double is lost in the *caller*. A variadic function whose frame
`-fstack-clash-protection` probes in a loop -- past 8 KiB; `tsprintf`'s
`check_vsprintf` holds a buffer of 64 KiB -- reads its floating-point
arguments as zero when Clang compiles it, 19.1.7 and the line's own
23.1.8 alike, at `-O0` as at `-O2`, whether it hands them to
`mpfr_vsprintf` or to glibc's `vsprintf`; with 4 or 8 KiB, without
`-fstack-clash-protection`, or by GCC 14.2 it reads them right. The MPFR
Clang builds with the profile is right. So the case is the compiler's
requirement, REQ-BUILD-766, held by a proof of its own, the line's
Clang's: `handed.c`, over the root alone, handing its arguments on to
`vsnprintf` -- a red of it names the compiler, never MPFR. MPFR's own
breaker is a build of MPFR (atomos-build12; each program compiled by
Clang 23.1.8):

| Program | GCC's MPFR (the recipe's) | Clang 19.1.7's MPFR, the whole profile | GCC's MPFR `--disable-thread-safe` |
| --- | --- | --- | --- |
| `format.c`, 39 cases | holds | holds | holds |
| `rounding.c`, 60 cases | holds | holds | red: built without its flags and caches per thread, and a flag raised in one thread seen in another (decision 0131, MP-8) |

And the line's Clang's own proof, `handed.c`, 12 cases -- `%e` of -1.25,
doubles among an `int` and a string, and nine doubles, one past the eight
registers -- from frames of 4 KiB, 8 KiB, 64 KiB and 1 MiB, over the
root alone (atomos-build16):

| Compiled by | `handed.c` |
| --- | --- |
| Clang 23.1.8, the line's compile line | red: the 6 cases from a frame of 64 KiB and 1 MiB -- `0.000000e+00`; `7 0.000000 x 0.0`; `0 0 0 0 0 0 0 0 9`, every double from a register lost, the ninth, on the stack, kept |
| Clang 23.1.8, the profile less `-fstack-clash-protection` | holds |
| GCC 14.2, the whole profile | holds |

The brief's breaker -- Clang's MPFR red, GCC's green -- is therefore not
what the line has: no MPFR turns red for the compiler that built it; what
turns red is the compiler of the program. **Until the line's Clang is
mended or its profile changes, `handed.c` fails the line's run** -- the
truth about every program the line compiles with a variadic function of a
large frame that takes a floating-point argument; REQ-BUILD-766 is in
force, not met until roadmap M24.95, whose first item is the measurement
that chooses between mending LLVM and changing the flag, stack-clash
protection kept.

**A breaker of each other library**, measured the same way (atomos-build18;
glibc 2.44 at the recipe's commit built with pass 7's switches, OpenSSL
3.5.10 with its recipe's; each program compiled by Clang 23.1.8 with the
line's compile line against the system, and run with it as root):

| Proof | The library as the line builds it | Its breaker |
| --- | --- | --- |
| glibc | `formatting.c` 51 cases, `conversion.c` 41, `memory.c` 1,455,132, `threads.c` 22, `loader.c` 12: each holds. `locale.c` fails: `setlocale(LC_ALL, "C.UTF-8")` is refused -- glibc's `make install` installs no locale, and the root the line lays has no `/usr/lib/locale/C.utf8` | with C.UTF-8 compiled into the root by its own `localedef` from its own `localedata`, `locale.c`'s 22 cases hold; with that root less `/usr/lib/gconv` -- a split that left the converters out -- 5 of them fail (`iconv_open` refused for ISO-8859-1, ISO-8859-15, UTF-16LE and EUC-JP) |
| openssl | `algorithms.c` 39 cases -- the known answers of AES-256-GCM-SIV, AES-128-SIV, AES-256-SIV, TLS13-KDF, ML-KEM-1024, ML-DSA-87 and DH among them (atomos-build2) -- and `handshake.c` 6 (TLS 1.3 by `TLS_AES_256_GCM_SHA384` over X25519MLKEM768, 1.2, 1.1 and 1.0): each holds | built `no-legacy`: 4 fail -- the legacy provider, MD4, DES and RC4 -- and the handshakes hold; built `no-tls1`: the TLS 1.0 handshake fails, `no protocols available`, and the 39 known answers hold |

So the proof of glibc fails the line's run until the root carries
C.UTF-8 -- what the sandbox's `LC_ALL` names for every build and the
locale module calls the C library's own ([locale](../modules/locale.md))
-- which is the toolchain's glibc pass's to lay (roadmap M24.94).

**What a proof does not reach.** A case that needs a privilege the
sandbox does not give -- a credential changed to another id, which
glibc's `nptl/tst-setuid3` holds as root -- is held where the system has
it (the program changes every thread's ids where it is root and its
namespace maps another id) and otherwise held to the kernel's refusal. The
line's sandbox is never such a system, so the half of REQ-BUILD-753 that
changes every thread's credentials at once -- glibc's setxid broadcast --
waits for a claim on a running image, named in roadmap M24.92 as what it
still lacks. The proofs of the line's other libraries --
xz, zstd, curl and the rest of the core libraries' table below -- are
rows still to write, each with its own breaker.

## The core libraries

Roadmap M24.18 lays the base's core C libraries as recipes, each built
from its release on a build VM with its compiler and the profile
(2026-12-24; the evidence of each is the corelibs block's report, and for
the recipes M24.73 laid, the recipekinds block's). Those evidence builds
also ran each release's own suite, before D-20261225-0414-8: the last
column records what they gave, and no plan runs one.
The plan of each was run as printed -- in a sandbox without a network,
with only the plan's places and environment -- its record and its log
read back and held, and its installed files compared with its outputs.
Those builds gave a dependency by a sysroot, as the format could not
say one then; MPFR's GMP and libgcrypt's libgpg-error came so (MPFR has
declared GMP its input since the giacfamily block, [below](#giac-and-the-libraries-it-links)):

| Recipe | Kind | Its project's word | Its suite in the evidence build |
| --- | --- | --- | --- |
| xz 5.8.5 (`liblzma.so.5`) | autotools | signature | `make check`: 17 passed, 6 skipped (they need the `xz` program, not built) |
| brotli 1.2.1 | cmake | unsigned | `ctest`: 14 of 14 in a second configuration with its program built (`BROTLI_BUILD_TOOLS`, off in the recipe); 73 of 73 with the release's `testdata.txz` beside |
| expat 2.11.0 | autotools | signature | `make check`: 5556 checks, none failed |
| pcre2 10.50 (8-bit, no JIT) | cmake | signature | `ctest`: 2 of 2 |
| libpsl 0.23.3 (its list built in) | meson | signature | `meson test`: 8 of 8 |
| libseccomp 2.6.2 | autotools | signature | `make check` with every test type: 8027 passed, 35 skipped (other architectures) |
| libtirpc 1.3.8 (no GSS-API) | autotools | unsigned | none: the release has no test suite |
| libbz2-rs 0.2.8 (`libbz2.so.1.0`) | cargo | signed tag | none (its suite needs crates the recipe does not pin); the release's own `bzpipe` round trip passed |
| libgcrypt 1.12.5 (libsecret's) | autotools | signature | `make check`: 41 passed, 2 skipped (the large-data hashes), against libgpg-error 1.62, which waits (below) |
| MPFR 4.2.2 (by GCC) | autotools | signature | `make check`: 195 passed, 3 skipped; GCC builds it (D-20261224-0014) for a fault its `tsprintf` showed under Clang with `-fstack-clash-protection`, since reduced to Clang's code for the test's own variadic function, not the library (the recipe's header; [the proofs](#the-proofs-of-the-libraries)) |
| zstd 1.6.0 (`libzstd.so.1`) | makefile | signature | `make check`: "All tests completed successfully", 331 test steps |
| lz4 1.11.1 (`liblz4.so.1`) | makefile | unsigned | `make check`: 19 test sections, none failed |
| libcap 2.78 (`libcap.so.2`, no libpsx) | makefile | signature | `make test` in `libcap`, made with the build's variables: `cap_test` passed, the library run as a program |
| libxcrypt 4.5.2 (yescrypt alone) | autotools | signature | `make check`: 19 passed, 33 skipped (the methods not built); by GCC, as its `-Werror` warnings under Clang are the release's |
| GMP 6.3.0 (by GCC) | autotools | signature | `make check`: 177 passed, 1 skipped |
| curl 8.24.0 (`libcurl.so.4`, HTTP and HTTPS) | autotools | signature | `make test`: 1183 of 1183 |
| jemalloc 5.4.0 | autotools | unsigned | `make check`: 169 programs, none failed |
| libffi 3.8.3 | autotools | unsigned | `make check` with DejaGnu 1.6.3: 1996 passed, 3 unsupported (other targets) |
| ncurses 6.6 (wide characters, `libtinfow` apart) | autotools (Dickey's) | signature | none: its `make check` needs a library built `--with-trace`, not the one shipped |
| libcap-ng 1.0 | autotools, bootstrapped | unsigned | `make -C src check`: 7 of 7 |
| NSPR 4.41 (`libnspr4.so`, `libplc4.so`, `libplds4.so`) | autotools, in `nspr` | unsigned | none in the product (D-20261225-0414-8); run once in the lab, the brief's "run once in the lab": `pr/tests/runtests.sh` over a build with the profile's flags, 101 passed, none failed (atomos-build8, 2026-12-31) |
| NSS 3.135 (Chromium's libraries; `certdata.txt`) | makefile, without install | unsigned | none in the product (`NSS_DISABLE_GTESTS`, D-20261225-0414-8); `certutil -N` and `-L` against the built libraries in a test root (2026-12-30, again with SQLite in `/usr/lib/nss` 2026-12-31); run once in the lab: a build with its tests and the key log its `ssl_gtest` tests, otherwise the recipe's variables, `tests/all.sh`'s standard cycle, its 21 suites, gtests among them: 25580 passed, none failed, 2 unknown -- `softoken_static_gtest` and `mozpkix_gtest`, which that build does not make (atomos-build8, 2026-12-31) |

**zlib and bzip2 in Rust, as the C libraries too.** zlib-rs's
`libz.so.1` and libbz2-rs's `libbz2.so.1.0` stand in for zlib's and
bzip2's own (decision 0300, point 3). A cargo recipe's library is linked
from the static archive cargo makes of the package's library -- `cargo
rustc --lib --crate-type staticlib`, whatever crate types its manifest
declares: libbz2-rs's declares a `cdylib` alone -- with its soname, and
with its symbols' version script where the project has one (zlib's
versions its symbols, bzip2's does not). The **interface gate**
(`crates/atomos-base-line/tests/interfaces.rs`) holds each to the library it
replaces, built from that project's signed release with the profile's
flags as far as its build takes them (bzip2's makefile takes no link
flags) and read by the one ELF reader: every symbol zlib 1.4 exports,
zlib-rs exports at the same version, but `gzprintf` and `gzvprintf`,
which zlib-rs builds only with a nightly compiler; every symbol bzip2
1.0.8 exports, libbz2-rs exports, but eleven of bzip2's internals, which
its makefile exports for want of a version script and its header does not
declare. Measured against zlib 1.4 as the one `libz.so.1` ([measurement
0340](../measurements/0340-zlib-rs-as-libz-against-zlib-1-4.md)):
deflating two to three and a half times and inflating 1.8 to 2.4 times as
fast, the same memory, other compressed bytes.

**NSS and NSPR, from Mozilla's one release.** Mozilla publishes NSS
with NSPR as one file (`nss-3.135-with-nspr-4.41.tar.gz`), which it does
not sign: two recipes pin it by atomos's own SHA-256 and size, NSPR's
built by its `configure` in `nspr` (`directory`), NSS's by its coreconf
make in `nss`, the one build without gyp, which no build host has. NSPR
stamps its build's moment from the clock (`moment`); NSS names its
build directory after the build host's kernel release unless told
(`OBJDIR_NAME`), a name that reached `libnssckbi.so`'s bytes when
measured. With both given, two builds of the plans' commands lay the
same bytes, NSPR's 79 files and NSS's 118 (atomos-build12, 2026-12-30):
the build's commands as the plans print them, in a sandbox at the plans'
places, but the plans' own steps (`install`, `tree`, `substitute`) done
by equivalent shell commands rather than by the runner, and with the
build VM's Clang rather than the line's toolchain -- the runner's steps
are held by its own tests, not yet by a build of these recipes. Every
library is linked `BIND_NOW` with a `GNU_RELRO` segment, its stack not
executable, and its only run path is `$ORIGIN/nss` (`runpath`); and
`certutil -N` and `-L`, run against the laid libraries in a test root,
exit 0, with SQLite found in `/usr/lib/nss` by that run path alone
(atomos-build8, 2026-12-31). The product builds no suite of NSS's
(`NSS_DISABLE_GTESTS`, D-20261225-0414-8); its suite and NSPR's were run
once in the lab, as the table above says. What it lays: the libraries
Chromium needs (`libnss3`, `libnssutil3`, `libsmime3`) and those they
load (`libsoftokn3`, `libfreeblpriv3`, `libnssckbi`), NSS's own copy of
SQLite, which `libsoftokn3` needs, in a directory of NSS's own
(`/usr/lib/nss/libsqlite3.so`: it is not the image's SQLite, whose name
`/usr/lib/libsqlite3.so` stays free), its headers and `nss.pc`,
and Mozilla's `certdata.txt` of the release, from which the system's root
store is made. Built and not laid: `libssl3` (OpenSSL is the one TLS
library), `libfreebl3`, `libnsssysinit`, and shlibsign's `.chk` files,
which the separation of the debug information makes stale (NSS's FIPS
mode, which reads them, is not offered).

**What the format says since M24.73, and what still waits.** The
recipes above that M24.73 laid each needed a form the format lacked: a
Makefile configured by its variables (the `makefile` kind: zstd, lz4,
libcap), the line's directories given to the variables it reads them from
(`directories`); install targets that leave out what no image needs
(jemalloc's);
a switch with a value (libxcrypt's `--enable-hashes=yescrypt`, GMP's
`--build`, jemalloc's page sizes); a setting recorded only as an output
variable (`output:` with the value it `records`, libxcrypt's) or by the
answer configure logs for a check (`checked:` -- libtool's
`--disable-static`, now held in every autotools recipe whose release
builds a static archive unless told not to, so that none ships one); a
script of autoconf 2.69 (GMP's `autoconf`, which refuses `--runstatedir`,
as GCC's and binutils' do); a definition made where a
switch turns a feature off (`inverse_define:`, curl's `CURL_DISABLE_X`); a
release that configures itself again in a directory of its own (libffi's
`builddir`); a tag without its generated build (libcap-ng's `bootstrap`);
and a configure made by Thomas Dickey's autoconf (ncurses's `dickey`),
which refuses no unknown option and so is held to taking every switch,
read from its own text, before it runs. What still waits, as written
recipes outside the line:

- SQLite as a recipe of its own: its autosetup -- an option grammar of
  its own (`--x`, `--x=v`, no `--with-`) and a record of its own
  (`config.defines.txt`, by `--dump-defines`) -- is a form the format
  lacks. Until it has one, an image has no SQLite of its own: NSS's copy
  (3.53.0, `lib/sqlite`) is NSS's private library in `/usr/lib/nss`,
  which does not count as one, and which NSS's make replaces by the
  line's once there is one (`NSS_USE_SYSTEM_SQLITE`,
  `coreconf/location.mk:67-77`; 05-sqliterecipe, M24.73). Its fixes are
  watched beside NSS's (`watch.carries`).
- jemalloc's prefix and its compiled-in configuration, which the line
  wants empty (`--with-jemalloc-prefix=`, `--with-malloc-conf=`): a switch's
  value is a word, never empty, and `clear`, an option set to nothing, is
  meson's and CMake's alone, so they are the release's defaults on Linux,
  not switches -- the record shows both.
- Ncurses's `config.status`, whose substitutions are what each Makefile
  received: its switches are held to its `config.log`, whose answers echo
  what configure kept, and which is the one record a plan holds.
- A recipe that is another's input (libgcrypt needs libgpg-error; curl
  needs OpenSSL, nghttp2, libpsl, zlib-rs, brotli and
  zstd), which the evidence builds gave by a sysroot or by the build VM's
  own packages (curl's: Debian 13's). Of curl's, nghttp2 is no recipe of
  the line yet: its key's DSA binding is none the verifier accepts, so it
  is laid as a release pinned by its archive's SHA-256 in the follow-up
  block 01-corelibs2 (the corelibs ruling of 2026-12-24, item 3); until
  then curl as laid, `--with-nghttp2`, cannot be built from the line.
- A tool a release's build needs beside the compiler: libseccomp's
  build runs GNU gperf, libcap-ng's bootstrap runs autoconf, automake and
  libtool; ncurses's
  and curl's configure run pkg-config, and two of ncurses's held labels
  carry its path (`checked: if we should install .pc files for
  /usr/bin/pkg-config`, `checked: for /usr/bin/pkg-config library
  directory`), so the facility's pkg-config must be found as
  `/usr/bin/pkg-config` or those labels say another path and the build
  is refused. gperf is not on the build VMs, so the evidence built it
  from its release; all of them belong to M24.5's toolchain.

libgpg-error 1.62 waits for its owner: its release ends
structures with one-element arrays used as flexible ones
(`src/gpg-error.h.in:982-988`, `src/argparse.c:85-90`), and under the
profile's `-fstrict-flex-arrays=3` its fortified copies into them abort
(`t-argparse`, `t-strlist`; by Clang and by GCC); leaving that flag out is
a departure from the profile, not the release's build file's constraint.
Two more are not on the line: MPC 1.4.1 and nghttp2 1.72.0, whose keys
are DSA, which the verifier does not check for a source it fetches, so
atomos would pin them by its own SHA-256 (the corelibs ruling of
2026-12-24). Neither has the tuning row every recipe carries (M24.55):
MPC comes back with its own, and nghttp2's one user is curl, whose place
on the images is still open. OpenSSL, expat and pcre2 sign with a subkey of the pinned primary,
which counts once its binding and back-signature hold, so their releases
verify (each line release fetched and verified on a build VM on
2026-12-25, and again as of a week past the end of expat's key).

## Giac and the libraries it links

Roadmap M24.25's Giac lays the Calculator's computer algebra
(decision 0204) and the libraries it links that the line lacked, each
from its release with the line's compiler and profile (block giacfamily,
2026-12-28). Their projects' own suites are not run
(D-20261225-0414-8); what holds the library atomos links are
atomos-giac's tests, which ran against it on the build VMs and run in CI
once atomos-giac links the line's Giac instead of the build
environment's.

| Recipe | Kind | Its project's word | Its inputs |
| --- | --- | --- | --- |
| Giac 2.1.0-7 (`libgiac.so.0`, no programs, no Xcas) | autotools | unsigned | GMP, GSL, MPFI, MPFR (each linked) |
| GSL 2.9 (`libgsl.so.28`, `libgslcblas.so.0`) | autotools | signature | none |
| MPFI 1.5.4 (`libmpfi.so.0`) | autotools | unsigned | GMP, MPFR (each linked) |

MPFR, on the line since M24.18, has declared GMP its input since this
block, as `run`: its `configure` runs programs linked against GMP
(`acinclude.m4:962-980`, whether `gmp.h` and libgmp are one version, and
its checks of GMP after it).

**The plans, run as printed.** GMP's, MPFR's, GSL's, MPFI's and Giac's
plans were carried out on atomos-build12 (2026-12-28) by
`atomos-recipe-runner`, each program started under bwrap with no network,
a cleared environment and only the plan's places, each input laid at
`/inputs/<recipe>` from the run before it -- its declared outputs alone --
and a `run` input's libraries on the loader's path, as the facility will
lay them (M24.81). The build VM's own `/usr` stood in for M24.5's
toolchain, with the development files of every library the line builds
itself masked out of it, and the runtime libraries of GSL and MPFI, so
that only the inputs could be found. Each record was held to its
switches, each run-check held to having run its program, the debug
information separated, and the installed files compared with the
outputs: all five carried out, every output there and nothing installed
undeclared (9, 22, 291, 13 and 5287 files). Giac's library, so built,
passed atomos-giac's 23 unit tests, 10 integration tests and 2
documentation tests. Two things the runs found:

- **libtool's archives are left out of every recipe's outputs.** A
  `.la` names the libraries its library was linked with by their
  installed path: MPFR's says `/usr/lib/libgmp.la`, which MPFI's build,
  with GMP laid at `/inputs/gmp`, does not have, and libtool stopped
  there ("not a valid libtool archive"). pkg-config and the linker need
  none of them; no install switch leaves them out, so each recipe lists
  them as left out (the coordinator's ruling of 2026-12-28).
- **MPFR's GMP is `run` by its release's word, not by the run.** The
  stand-in environment's GCC and gawk load its own `libgmp.so.10`, so a
  GMP laid where nothing runs could not be told from the environment's
  there; GSL's and MPFI's runtime libraries were masked, and Giac's
  run-checks, held, loaded neither, so both stay `link`.

The Calculator model's `tests/algebra.rs`,
`the_analysis_of_a_function_is_computed_and_verified`, fails against Giac
2.1.0: the antiderivative of `x*e^x` is `x*e^x-e^x` in Giac 2.1.0 and
`(x-1)*e^x` in Debian's Giac 1.9.0.93, which the test expects -- the same
function, written otherwise. The expectation changes with the block that
moves atomos-giac onto the line's Giac (04-bindingsysroot).

**What Giac is built with, and without.** Giac links a dozen optional
libraries where its configure finds them; the recipe switches each off
but GSL, its numerical library, and MPFI, its interval arithmetic. The
Calculator's commands of today give the same answers without either --
27 commands, the kinds the Calculator sends and Giac's numerical
evaluation of `Gamma`, `zeta`, `erf` and `sqrt`, and atomos-giac's tests,
against a build without both (2026-12-28) -- and the two are kept as
functions of Giac's that M24.25 lays with it (D-20261223-0556-4: the
functions needed or reasonable; the coordinator's ruling of 2026-12-28).
Off:

- **PARI** -- Giac 2.1.0 does not compile against PARI 2.19.1, PARI's
  newest release: Giac's `optimization.cc:1274` writes `bitset<32> b(k)`
  under `using namespace std`, and PARI's `paridecl.h:3030` declares a
  function `bitset`, so the name is ambiguous, to GCC and to Clang. A fix
  that is no release's waits, and the feature is switched off
  (decision 0300, point 1) until a Giac release compiles against it.
- **NTL** -- its `configure` is a shell script that runs `DoConfig`, a
  Perl program taking `VAR=value` words, a build form the format has no
  kind for (M24.73, the format's build forms), so no recipe can build it;
  with NTL and without it the Calculator's tests and a bench of
  factorisations, products and integrals gave the same answers, each in
  at most 0.03 s.
- **FLTK and Xcas** -- atomos's programs use its own user interface
  library (decision 0393); Giac's programs (`icas`, `xcas`, `pgiac`, its
  help programs) are built by every `make install` and left out of every
  image: the Calculator calls the library in its helper process alone
  (decision 0204), which is also why Giac's loading of shared objects
  (`insmod`, `--disable-dl`) is off.

Two of Giac's checks have no option of their own: it links MPFI wherever
its configure finds `mpfi.h` (`configure.ac:94-95`) and readline wherever
`GINAC_READLINE` finds its headers (`acinclude.m4:38-44`). Each is set by
configure's cache instead (a `variable` switch) and held: MPFI to
`HAVE_LIBMPFI` defined `1`, so that a build that does not find it is
refused rather than built without interval arithmetic; readline to the
answer `no` logged for `readline/readline.h`, so that readline's headers
in an environment never make `libgiac` need a library no recipe ships.

**No C++ library's checks are in force in Giac yet.** Giac's
`configure.ac:64` appends `-U_GLIBCXX_ASSERTIONS` to `CXXFLAGS`, so
libstdc++'s assertions never reach it -- in Debian's Giac, which
`atomos-giac` links on develop, neither -- and the profile names them no
more, since the line's C++ library is libc++, whose checks are its
hardening mode ([the toolchain](toolchain.md), pass 10). libc++ reaches a
recipe only once recipes build against the line's root: roadmap M24.8
(basesdk2) carries its checks into Giac, which the coordinator's ruling of
2026-12-28 asks for the library that parses what a person types. What
stands between a hostile input and the machine until then, each by its
name in the tree:

- no program of an image links Giac: `atomos-giac` is a development
  dependency of `atomos-calculator-model` alone, and the helper that will
  link it, `atomos-calculator-algebra`, is roadmap M12.58;
- no text of the person's reaches Giac: `atomos_calculator_model::algebra`
  lowers a request of its allow-list of eleven commands
  (`algebra::command`) from the Calculator's own parse tree and prints it
  in Giac's language with every name renamed `v0`, `v1`, ...
  (`algebra::printing`);
- `atomos_giac::Input` takes only a text of its checked grammar --
  numbers, those names, operators, matched brackets at most 1,024 deep, no
  name but the 50 of its allow-list, no zero byte, at most 1 MiB --
  (roadmap M12.56, the fuzz target `check_giac_input`), and
  `atomos_giac::Giac` never arms Giac's watchdog and opens one session a
  process;
- Giac's answer is read as hostile, by `algebra::answer`'s bounded reader
  (64 KiB, depth 64, 16,384 nodes; the fuzz target `read_giac_answer`),
  and held to the question at sample points (`algebra::verification`);
- the helper of M12.58 runs inside M12.24's sandbox, the desktop's one
  mechanism for its helpers ([decision 0139](../decisions/0139-the-desktop-s-helpers-confine-themselves.md)):
  started by `atomos_confinement::launch` with an explicit map of
  descriptors, it confines itself by `atomos_confinement::layers` before
  it reads a byte -- its limits, no new privileges, a Landlock domain with
  no path, and a seccomp allow-list made from its trace.

**Giac's releases.** Giac publishes each build of a version as
`giac_<version>-<n>.tar.gz` beside its Debian packages, signs none of
them (its archive's `Release.gpg`, of 2024, covers an index that no longer
names 2.1.0), and announces the stable one on its installation page; the
recipe's watch reads that directory.

## The release index and the date of a base

A line's state is published as a **release index**
(`atomos-release-index`; roadmap M24.7): the line, a version that rises
with every signing, an expiry, and each recipe -- its upstream version, its
`released` moment, its key and its result's SHA-256 -- as a C2SP signed
note under the release key's composite. Its **date** is the newest
`released` moment it holds: never written, so that an index signed again
for its expiry keeps its date. That date is the `SOURCE_DATE_EPOCH` of a
base built from the index, as each recipe's own is its release's moment.

Beside it a short-lived **timestamp** names the newest index by its
version, size and SHA-512 (TUF's split of the snapshot and timestamp
roles): the index lasts thirty days, the timestamp two, and only the
timestamp is signed again every twelve hours. Debian's archive had no such
split -- trixie-security's `InRelease` was signed again with a new date
while naming every index as before (2026-12-09) -- so its date could not be
an image's, and Q-277 took the release suite's alone.

The release signer signs either note only through a typed request,
`SignIndex` (the line's recipes) or `SignTimestamp` (nothing but the line),
against what it keeps of the line: the last index and timestamp it signed,
its own state in its own store, never a requester's. It sets each version
(one above its last), each expiry (its lifetime from its own clock) and the
index a timestamp names (always its newest) itself, and refuses a recipe
released after the moment it signs, an index whose date would fall behind
the last one's -- a base's `SOURCE_DATE_EPOCH` never goes back; a revert
is a new atomos commit with the older recipe, whose own programs date the
index forward ([decision 0300](../decisions/0300-the-exit-from-debian.md),
the amendment of 2026-12-24, step by step) -- and a
timestamp where its newest index has expired. The release's own conditions
(the build's sums and statement, the test host's verdict, the rate limit,
the revocation list, the log leaf before the signature leaves) are the
signer's deployment's (M2.14, M24.11). A reader takes the newest index of
the line it follows only through an unexpired timestamp of that line that
names its bytes, neither below the highest versions it has seen of the
line; a build's pinned index by its SHA-512 alone, whatever its expiry. A
pinned index is behind when the newest is the same line's at a higher
version, and the reader names each recipe whose entry differs -- another
version, or the same built anew: the base line's form of
[`lock-behind-archive`](../warnings/lock-behind-archive.md).

**Why a recipe's moment is its signature's, to the second.** It is the
one moment of a release its project signs, so it is checked, not
believed. The price is named: a project that signs its release again -- a
new key, a replaced `.asc` -- changes the moment, the recipe's key and so
its bytes, though the source is the same; the bump of the pin (M24.12)
sees it as such. A list of checksums is held the same way (the
coordinator's ruling of 2026-12-24, 10:40): OpenZFS signs one list per
release, and kernel.org's releases are checked through their own
`.tar.sign`, so a looser bound would only let a recipe be dated before
its release. Where a project signs nothing, the moment stands on the
announcement `announced` cites, the one moment of the line no signature
vouches for.

Until images leave Debian's archive (stage B5) an image's date stays the
Debian release suite's (Q-277; the coordinator's ruling 6 of 2026-12-24);
the signer's deployment (M2.14), the publication of the notes (M0.88) and
the lock list's pin of an index wait on their blocks.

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
  network too. The recipe's check that ran them so (`check: go:`, the
  coordinator's ruling on M24.74, item 5) went with D-20261225-0414-8
  (roadmap M24.91): no Go test runs in a build, and what k3s does is the
  cluster's claims' to hold on a member (M5.1).
- A program built with `-trimpath` has `-trimpath=true` in its record and
  no `-ldflags` line; one built without cgo is linked by Go's own linker
  and is PIE without `BIND_NOW`.

## The source store

A release verified once is kept for good: in the cache's `sources/`, by
its SHA-256 -- a `commit` source, which pins no file's SHA-256, is to be
kept by the file's own as fetched, once its content held; the store does
not take one yet (M24.4) -- a retained place -- a collection keeps it whole, whatever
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

## systemd

Roadmap M24.78 builds systemd v263, the newest stable release
(D-20261223-0713; upstream keeps no long-term series), from GitHub's
archive of the tag Luca Boccassi signed: the archive's tree is the tag's
(`834c16b6…`, proven when the source was pinned), the tag object is
carried and pinned, and the key is his primary key with the signing
subkey (`AC24AAC7…CD77241E`, which expires on 2027-01-06: its renewed
binding is fetched before then, the pin of the primary key packet
unchanged). Every part atomos does not use or replaces is left out by
systemd's own switches (D-20261223-0720): meson's `auto_features` disables
every feature not enabled, and each switch says why it is set; the
recipe's header names what replaces each part left out.

What it keeps on purpose, each a switch its record proves:

| Kept | Why |
| --- | --- |
| polkit | logind's console switch, `check_polkit_chvt`, allows every caller where polkit is compiled out (`src/login/logind-polkit.c:24-28@v263`), against decision 0293's second rule; atomos's own authority answers `org.freedesktop.PolicyKit1` |
| the BPF framework | without it `RestrictFileSystems=`, `RestrictNetworkInterfaces=` and `SocketBindAllow=`/`Deny=` are accepted and enforce nothing (archreview-r29) |
| SELinux | atomos's mandatory access control (D-20261229-2247): PID 1 loads the policy before any unit and labels what it creates, libselinux loaded by dlopen ([SELinux's userspace](#selinuxs-userspace)) |
| AppArmor | services are confined by it (Q-576) until SELinux enforces on every image; libapparmor is loaded only where a profile is |
| resolved, nss-resolve | `.local` by multicast DNS on a desktop (Q-574), resolving only: `default-mdns=resolve`, so that it never announces the machine's name or answers a neighbour; no unicast DNS of its own: no fallback servers, no LLMNR, no DNS over TLS |
| report | PID 1's metrics over `io.systemd.Metrics` (D-20261223-1738) |
| mountfsd, nsresourced | the first choice for a development environment's id mapping without admin rights (D-20261223-0652); built, and left out of every image until atomos's authority answers their actions for the session in front alone (the coordinator, 2026-12-25) |

**What the build read back** (atomos-build2, 2026-12-30, the plan's own
`meson setup`, its switches in the plan's order, with its environment,
Clang 19.1.7, in a Debian 13 build root standing in for the facility, with
the line's libsepol and libselinux built by their plans in place of
Debian's): every switch held, the release build type and its tests off
among them, kept in `tests/fixtures/effective/systemd/`; `systemctl
--version` says `+PAM +SELINUX +APPARMOR +SECCOMP +OPENSSL +ACL +BLKID
+KMOD +PCRE2 +TPM2 +ZSTD +BPF_FRAMEWORK +XKBCOMMON`, the rest off. The
build of 2026-12-24 installed 936 entries. Only four
BPF programs are built: those
that need the kernel's types (nsresourced's user-namespace restriction,
the trusted execution of `RestrictFileSystemAccess=`, the sysctl and
varlink monitors) wait for a `vmlinux.h` made from the line's kernel, an
input of this recipe (01-kernelline, 02-recipekeys); until then
nsresourced offers no user namespace at all.

## SELinux's userspace

Roadmap M24.104 builds the two libraries of the SELinux project's userspace
that atomos's mandatory access control needs (D-20261229-2247): libsepol
and libselinux 3.12.2, the newest release (2026-12-29), from the archives
the project publishes with Petr Lautrbach's detached signatures. The key
the recipes carry (`data/keys/selinux.asc`) is his primary key with its
signing subkey (`7200EB2C…C927C6BE31`) as GitHub publishes it for the
release's author: the keyservers' copies still end the subkey's binding on
2026-11-04, before the release was signed, and GitHub's renews it to
2027-11-04; the pin is the primary key packet's, so a renewed copy keeps
it. That binding states its key flags in two octets (`20 04`), as RFC 9580
5.2.3.29 allows, and atomos's OpenPGP reader, which had taken the field
only as one octet, now reads its first octet of any length.

**What is laid, and what is not.** An image lays `libselinux.so.1`
alone, which systemd loads by `dlopen` as PID 1 to load the policy before
any unit and to label what it creates
(`src/shared/selinux-util.c:122-167@v263`, 36 functions). None of the
project's programs -- `load_policy`, `setfiles`, `restorecon`, `secilc`,
`semodule`, `setenforce` -- is laid: PID 1 loads the policy and nothing on
a machine loads one again. libselinux's top Makefile builds `utils/`
beside the library with no switch to leave it out (`Makefile:1,57-60`;
`SUBDIRS` would take two words, which a recipe's value cannot hold), so
those programs are built and left out by `/usr/sbin`; libsepol's
`/usr/bin` likewise.

libsepol is built for its headers and static library alone
(`DISABLE_SHARED`), and without its CIL compiler (`DISABLE_CIL`): atomos
compiles its policy itself, and the CIL compiler runs only in
[the oracle's guest](selinux-oracle.md). It is not laid, read at the tag:
libselinux opens `libsepol.so.2` only in `selinux_mkload_policy`, and only
to take a binary policy newer than the kernel down to the kernel's version
(`src/load_policy.c:78-127,191-226`); without it libselinux looks for a
policy file of the kernel's version and below (`:129-161`), and atomos
compiles its policy for the kernel it ships.

libselinux leaves out, by its own switches, what nothing atomos runs calls
(D-20261223-0556-4: only what is needed is built in): the client of
mcstransd's translations (`DISABLE_SETRANS`), booleans (`DISABLE_BOOL`),
the X server's label backend (`DISABLE_X11`) and `rpm_execcon`, rpm's
exec wrapper (`DISABLE_RPM`). Its version script still names
`rpm_execcon`, which GNU ld lets pass; LLD, the line's linker (the root's
link line, M24.89), refuses this release's script whatever the switches,
as it names `matchpathcon_filespec_add64`, which x86-64 does not define
(`src/libselinux.map:258`, `src/matchpathcon.c:298-318`), unless the
release's own `EXTRA_LD_FLAGS` says `--undefined-version`
(`src/Makefile:10-11,169`) -- which the recipe gives. Read on build VMs
(2026-12-30, GNU ld 2.44 and LLD 19.1.7, Debian's): GNU ld links the
library with and without `DISABLE_RPM`, the switch taking `rpm_execcon`
out; LLD links neither without `EXTRA_LD_FLAGS`, and links the recipe's
plan with it ([measurement 0562](../measurements/0562-libselinux-keeps-its-release-s-stack-protector.md)).

libselinux keeps its release's `-fstack-protector-all`: the profile's
`-fstack-protector-strong`, given after the release's flags, would leave
unguarded every function with no array and no local whose address is
taken, in a library PID 1 loads; the recipe removes the profile's flag
as a departure on measurement 0562, the stricter side
(D-20261227-1526-6).

**What libselinux reads.** `/etc/selinux/`, and since 3.12 (3.11 has
none) a second root, `/usr/lib/selinux/`
(`src/selinux_internal.h:106-116`, `src/selinux_config.c:65-67`). The
configuration and every context file are taken from `/etc/selinux/`
first, and from `/usr/lib/selinux/` where the first is missing or
unreadable (`EACCES`; `src/selinux_config.c:94-114,577-633`); the binary
policy is searched by version first, each version in both roots, so a
newer `policy.N` under `/usr/lib/selinux/` wins over an older one under
`/etc/selinux/` (`src/load_policy.c:135-166`). The list of roots is a C
definition, `SELINUXFALLBACKDIRS`, which no variable of the Makefile
sets: the release's default stands, and what an image holds under
`/usr/lib/selinux/` is the image's to check (06-selinuxlabels): empty, or
the same tree as `/etc/selinux/` -- the same `config` alone would not do.

**What the compiler does, read at the tag and asked of the oracle.**
`handleunknown` is read at `cil/src/cil_build_ast.c:6198-6202`; a policy
may state it once (`cil/src/cil_verify.c:1987-1993`), and where it states
none, the binary policy denies what it does not know
(`cil/src/cil_post.c:3069-3075`), written at `src/write.c:1887` and checked
when a policy is read back (`src/policydb_validate.c:2132-2138`). CIL's
`deny` statement came with 3.6 (`CIL_KEY_DENY_RULE`: absent in 3.5's
`cil/src/cil_build_ast.c`, present in 3.6's); atomos's model has no
`deny`, so atomos prints none. The oracle's first run
(atomos-build14, 2026-12-30), the guest as `guest.sh` defines it, answered
alike: secilc's own `minimum.cil` compiled to a policy of version 35 whose
header says deny; with `(handleunknown reject)` it says reject;
`test/policy.cil`, with `(handleunknown allow)` and `(mls true)`, says
allow and MLS; two `handleunknown` statements are refused ("Policy can not
have more than one handleunknown", exit 255); and `deny_rule_test1.cil`
compiles.

**What the build read back** (atomos-build2, 2026-12-30, each plan run as
printed, Clang 19.1.7, in a Debian 13 build root standing in for the
facility; libselinux's final plan again on atomos-build7): each library
built twice gives the same bytes in every file (libsepol's 128 entries,
libselinux's 594); each plan's `make --print-data-base` holds every
variable its recipe gives (kept in `tests/fixtures/effective/libsepol/`
and `libselinux/`, libselinux's from atomos-build7);
`libselinux.so.1` needs `libpcre2-8.so.0`, `libgcc_s.so.1` and glibc
alone, defines all 36 functions systemd loads and, with `DISABLE_RPM`,
no `rpm_execcon`. systemd's plan built
against that libselinux finds it (`Run-time dependency libselinux found:
YES 3.12.2`) and says `+SELINUX`.

**What PID 1 does without it.** systemd's `mac_selinux_setup` returns
quietly, as if SELinux were not wanted, when `libselinux.so.1` cannot be
loaded (`src/core/selinux-setup.c:20-22@v263`); where no policy loads,
it stops the boot only if enforcing was asked and no policy was loaded
before, and otherwise says "Unable to load SELinux policy. Ignoring." at
debug level alone (`:79-90`). That the policy is loaded is therefore the
image's claim to prove (06-selinuxbase3, 09-selinuxenforce), not
something PID 1 asserts.

## kbd

Roadmap M24.19 builds kbd 2.10.0, the newest release (2.11 is a release
candidate), from kernel.org's tarball, whose decompressed tar Alexey
Gladkov's primary key signs. It is what sets a console's keyboard and font
once an image applies them by `systemd-vconsole-setup`, which runs
`loadkeys` and `setfont` from the search path
(`src/vconsole/vconsole-setup.c:396-405,466-475@v263`); Debian's
console-setup, which compiled the keymap with ckbcomp, a Perl program, and
brought debconf, has no recipe (decision 0300).

An image lays those two programs, the PC keymaps (`keymaps/i386` and the
files they include) and kbd's message catalogs; the other programs, the
keymaps of other machines' keyboards, the console fonts and the manual
pages are left out, each with its reason. The configuration accepts any
lowercase layout code, and no list of layouts is held by hand: whether the
console has a layout is asked of the keymaps this recipe lays, and a
layout without one is typed as `us` on the console, which `atomos
validate` and the build say by name as a warning (M24.21). So the whole
`i386` tree is laid. M24.21 names the console's font, which moves out of
`left_out` then. The data is
installed uncompressed and the four decompression libraries are off, so
that neither a library nor a `popen` of a decompressor
(`src/libkbdfile/kbdfile.c:24-29,152-167@v2.10.0`) reads a keymap or font
the image lays.

**A build that sees its host's library is refused.** The build declares
no libbz2 among its inputs. `--without-bzip2` leaves pkg-config's look for
bzip2 out, and then configure looks for `libbz2` with `AC_CHECK_LIB`
whatever the switch said (`configure.ac:295-301@v2.10.0`): the plan's
configure on a build VM whose host has libbz2 said "with dlopen libbz2:
yes", the record held `USE_BZIP2` true, and loadkeys carried a dlopen note
for `libbz2.so.1`. The hold refuses that build, by the switch's
conditional. The cause is the host's library, which a recipe's build sees
until the hermetic sandbox (02-hermeticsandbox, M24.72) shows it only its
declared inputs; no switch or cache value of ours covers it, and kbd is
built and laid in no image before that sandbox stands. The sandbox's brief
also checks an output's dlopen names against its declared inputs, with
this build as its breaker.

**What the build read back** (atomos-build12, 2026-12-26, the plan's
arguments and environment, Clang 19): in a build root without libbz2 --
its files bound empty in a mount namespace of the run's own, standing in
for the sandbox -- every switch held; two builds installed the same tree
byte for byte; loadkeys and setfont link the C library alone and load
nothing by dlopen. Its records, kept in `tests/fixtures/effective/kbd/`,
were made again with the release's tests not built (`--disable-tests`;
atomos-build13, 2026-12-28, Clang 19.1.7): every switch held
(`config.log`), and on the host as it is, the same configure took libbz2
(`config-host-libbz2.log`), which the test refuses. Both loadkeys
binaries are kept as header skeletons for the hardening and dlopen
tests.

## Mesa and what it is built from

Roadmap M24.17 builds Mesa 26.3.3, the newest release of its series,
signed by Dylan Baker (the key's copy in the release's
`docs/release-maintainers-keys.asc` expired in 2020; the recipe pins the
renewed key, which holds to 2030). Its drivers are those of the hardware
atomos supports (D-20261223-0556, D-20261227-1051): iris, radeonsi and
virgl for OpenGL and OpenGL ES through EGL and GBM, anv and radv for
Vulkan -- for Wayland alone (Q-301), with libglvnd's dispatch and VA-API on libva.
Its video codecs are named one by one, AV1 decoding and encoding, VP9
decoding and JPEG decoding, not Mesa's default `all_free`, which adds
MPEG-1/2 decoding (`meson.build:456-466@mesa-26.3.3`): AV1 and VP9 play
without the proprietary consent (Q-650 (c), D-20261222-2338), knowingly
with Sisvel's claims of pools for them, and every codec of a pool waits
for the owner with Q-650 -- H.264, H.265, VC-1, and MPEG-2, whose pool's
patents have expired but whether it still counts as one is that
question's. The drivers of hardware from before about
2014 -- crocus, i915, hasvk, r300, r600 -- are not built, and no software
rasteriser is (softpipe, llvmpipe, lavapipe; D-20261226-1715-2).

**Broadwell has OpenGL and no Vulkan**, a consequence of D-20261223-0556
(graphics from before about 2014 and 2015 left out), as the coordinator
recorded it on 2026-12-28. Intel's Gen8, Broadwell (late 2014 to 2015),
draws through iris with OpenGL and OpenGL ES (its ELK compiler), which
atomos's own interface draws with. Its Vulkan driver is hasvk, which is
not built; anv starts at Gen9, Skylake, and refuses an older device so
that hasvk would take it (`src/intel/vulkan/anv_physical_device.c:3058-3061`).
So on a Broadwell machine no Vulkan device is found: a program that
prefers Vulkan must draw with OpenGL there, and one that needs Vulkan does
not run.

NVIDIA's graphics are not in atomos 1.0 (the owner, D-20261227-1051,
amending D-20261223-0556): no NVK, no Gallium nouveau -- whose VA-API
driver would decode only with firmware of NVIDIA's proprietary driver
anyway (D-20261223-0653-2) -- and no zink, OpenGL on a Vulkan driver,
which draws on no other hardware atomos supports. Every card anv or radv
drives, iris or radeonsi draws natively. A virtual machine's virtio-gpu
takes virgl or a native context
(`src/gallium/auxiliary/pipe-loader/pipe_loader_drm.c:159-173@mesa-26.3.3`),
never zink, which would need a Vulkan driver of the guest's, Venus, not
built. The loader's other ways to zink are NVIDIA's
(`src/loader/loader.c:149-209`), PowerVR's (`pipe_loader_drm.c:153-157`)
and a fallback when a native driver fails to start
(`src/egl/main/eglapi.c:697-712`, `src/gbm/backends/dri/gbm_dri.c:283-287`),
which on Intel and AMD would land on the same hardware's Vulkan driver.
With NVK gone nothing of the build compiles Rust (`meson.build:945-951`):
no crate, no wrap and no Rust compiler, bindgen or cbindgen at build time.

So the shipped Mesa needs no LLVM: only i915, llvmpipe, r300 and radeonsi
built to use LLVM force it (`meson.build:246-250@mesa-26.3.3`), lavapipe
and the ACO tests (`:319-321`), and Mesa's own OpenCL C compiler, which
compiles the drivers' internal shaders (`:1047-1059`). AMD's compiler is
ACO, and the internal shaders are compiled by a second recipe of the same
release, **mesa-clc**: Mesa's own build of `mesa_clc` and `vtn_bindgen2`
alone (`-Dmesa-clc=enabled -Dinstall-mesa-clc=true`, no driver), on the
line's LLVM 23.1.8 linked statically, which ships nothing; Mesa's build
runs them (`-Dmesa-clc=system`, a `run` input). Nothing Mesa installs
names LLVM (the evidence build's `NEEDED` entries).

What they are built from, each a recipe of its own: libdrm 2.4.134 (its
amdgpu library), Wayland 1.26.0 and wayland-protocols 1.50 (both signed by
their maintainers), libglvnd 1.7.1 (a tag, unsigned), libva 2.24.1
(signed by Intel Media Stack Release's key, whose first self-signature had
expired before the release was signed: its renewal, self-signed on
2025-12-23 and lasting to 2028, is the key the recipe carries -- found on
keyserver.ubuntu.com, while keys.openpgp.org, Intel's pages and the
project's repository have none), the Vulkan headers and loader 1.4.372, elfutils
0.197 (libelf, which radeonsi requires, `meson.build:2165-2175`, and
AMD's other code links where it is found; one recipe with the
kernel's tools), and for mesa-clc SPIRV-Headers and SPIRV-Tools of the
Vulkan SDK 1.4.370.0 and SPIRV-LLVM-Translator 23.1.4 -- the Khronos
releases, tags without a signature of their project's (a commit GitHub
signed for a merge on its site carries GitHub's key, not the project's).
The tools Mesa's build runs are the build environment's, which is
modelled for the toolchain's passes alone: meson 1.5 or newer
(`meson.build:9`), Python's Mako and PyYAML, and glslang 12.2 or newer
(`glslangValidator`, the ray-tracing shaders); how the facility lays
them, and how its key holds them, waits for it (M24.4).

The toolchain's LLVM brings libraries no recipe gives, and they wait with
those tools. Its official archive is static, and its
`llvm-config --system-libs` prints
`-lrt -ldl -lm -lz /usr/lib/x86_64-linux-gnu/libzstd.a -lxml2`, which
mesa-clc's meson links: zlib and libxml2 from the build environment, and
zstd's static library at the path of the machine LLVM's release was built
on -- a path a Debian environment happens to have. SPIRV-LLVM-Translator's
CMake asks the environment for the same three through LLVM's package
(`lib/cmake/llvm/LLVMConfig.cmake:304-317` of the archive). The evidence
took them from Debian's `zlib1g-dev`, `libzstd-dev` and `libxml2-dev`; an
environment without them cannot link mesa-clc. Whether the facility lays
them as the environment's or as recipes of the toolchain's LLVM waits for
it (M24.4).

**What the build read back** (atomos-build3, 2026-12-28, the release
configuration of measurement 0449 and the drivers without NVIDIA's): each
recipe's plan's switches, variables and commands, run in a Debian 13
build root standing in for the facility, with the official Clang 23.1.8
and no Rust compiler at all -- each input built first by its own recipe
and installed into the root rather than laid at its place, Debian's zlib,
zstd, expat and libffi standing in for the line's recipes, and the tools
from the root: every recipe's switches held. No project's own suite is
built or run (D-20261225-0414-8): Mesa's `build-tests` stays at its
default, off (`meson.options:484-490`), libdrm's, Wayland's and
wayland-protocols' `tests` and the Khronos headers' `*_ENABLE_TESTS` are
switched off, and libglvnd, which has no switch for them, builds its test
programs (`meson.build:259@v1.7.1`) and runs none. Switching the suites off
changes no installed file: every recipe's install is the same, byte for
byte, built with its project's tests and without them (atomos-build3,
2026-12-28, the same root twice). Mesa installs
39 files and links, none of them NVK's, and its record says
`buildtype=release`, `optimization=3` and `b_ndebug=if-release`, under
which Mesa defines `NDEBUG` (`meson.build:61-62,82-83@mesa-26.3.3`): its
assertions are not compiled in, which a test holds of the record. Two of
Mesa's own couplings set its switches: its Intel batch decoder, which iris
and anv link (`src/gallium/drivers/iris/meson.build:93-94`,
`src/intel/vulkan/meson.build:323`), reads its genxml only with expat and
is a stub without it (`src/intel/decoder/meson.build:12-26`), and it
inflates its embedded XML with zlib (`src/intel/decoder/intel_decoder.c:740`),
so expat is on and zlib stays at Mesa's default, on; meson's summary names
the codecs `av1dec av1enc vp9dec jpegdec`.

**What loading it costs** (atomos-build19, 2026-12-27, a build of the
same switches but Mesa's tests, which change no installed file;
a virtual machine without a GPU, so what a library costs to load, not to
draw): a probe loads each library with `dlopen(RTLD_NOW)` in a Debian 13
root holding Debian's Mesa 25.0.7 and this build, and reads the dynamic
linker's relocations (`LD_DEBUG=statistics`), the private dirty memory of
every mapping (`/proc/self/smaps`) and the time to load, five runs each.
The root's files are written back first (`sync`): a page of a file
written moments before and not yet written back counts as dirty without
any relocation, and without the write-back an earlier build's figure was
more than twice as high in two runs out of three.

| Loaded | Relocations, Debian → atomos | Private dirty memory | Median load time |
| --- | --- | --- | --- |
| The EGL vendor library, with Gallium | 18116 → 4070 | 8512 → 1244 KiB | 21.95 → 3.38 ms |
| radv (AMD's Vulkan) | 17336 → 3801 | 7864 → 800 KiB | 18.88 → 2.42 ms |
| anv (Intel's Vulkan) | 4126 → 3659 | 1040 → 808 KiB | 3.24 → 2.21 ms |

The times are the machine's as much as the library's (a load of 1.2 to
4.8 a core during the run): the same build with NVK and zink still in
loaded its EGL library in 4.41 ms against Debian's 25.61 ms on
atomos-build13, with 12 relocations and 12 KiB more.

Most of Debian's figure is its shared LLVM: `libLLVM.so.19.1` alone
holds 5.4 MiB of the EGL library's dirty memory and radv's, and this build
links no LLVM. The time to a current context needs a GPU and is the
laptop's claim (QA). A linker switch changed later (roadmap M24.55) is
judged against these figures.

**Its tuning row** (measurement 0457): the release, `-O3` with `NDEBUG`,
against `-O2`, by ACO's compile time on radv over Mesa's drm-shim -- no
gain at `-O2` (x0.993 [0.956, 1.023], x0.999 [0.959, 1.039], and
x1.008 [0.987, 1.032] with elfutils as now planned; 1.6 to 1.7 % more
instructions), so the release stands; GLmark2, the row's other
measurement, needs a GPU and is the test laptop's. elfutils' row, `-O3`
against its `-O2` by `eu-readelf -w`: 0.12 % fewer instructions by GCC
and 0.27 % by Clang, and no processor time the machines resolve, in four
runs (the fourth by Clang as now planned, x0.996 [0.955, 1.050]), so its
release level stands too.

**elfutils departs from the profile once**
([measurement 0468](../measurements/0468-elfutils-0-197-under-the-strict-flex-arrays-levels-and-its-exprlocs-test-under-the-profile.md)),
held by a test to release 0.197, so that each new release is built under
the profile first: **the bounds of trailing arrays, level 2 in level 3's
place**, by the owner's decision (D-20261227-1936, Nick, 2026-12-27 19:36:
elfutils from its official release, with an exception for
`-fstrict-flex-arrays`). Under the profile's `-fstrict-flex-arrays=3` its
release does not build: it indexes trailing arrays declared `[0]` --
libelf's sections (`struct Elf_Scn data[0]`, `libelf/libelfP.h:258`),
libdw's lines and files (`libdw/libdwP.h:353`, `:318`) -- past their
declared size, and its own `-Werror=array-bounds` refuses them: 13 errors
by Clang 23, 249 by GCC 14. Level 2 takes a trailing `[0]` as flexible and
still bounds every other array; it builds, and is the strongest level that
does. Every other setting of the profile stays, `--gc-sections` at its
link among them.

It is built by Clang, as every recipe is: its libraries build so, and no
part of the release needs GCC. Against the former plan's build by GCC
without `--gc-sections`, its libraries export the same symbols at the same
versions (`libelf.so` 120, `libdw.so` 296, `libasm.so` 32), and Mesa's
libgallium, where radeonsi lives, resolves every symbol it asks of libelf
in it (atomos-build3, 2026-12-28).

## Chromium

Roadmap M24.24 builds Chromium 159.0.8154.112, the Stable release, from
Google's own source release, as its project builds its browser
(`data/recipes/chromium.yaml`): GN and ninja of the release, Google's
official configuration, the toolchain its project fetched, its bundled
libraries kept (D-20261224-0138-4), no patch and no unbundling.

**The toolchain is in the release.** Chromium's packager runs the DEPS
hooks before it packs the source release, so the archive already holds
Google's clang (`third_party/llvm-build/Release+Asserts`, its revision
`llvmorg-24-init-17044-gc3223914-1` in its own `cr_build_revision`), Rust
1.101.0 of the same LLVM (`third_party/rust-toolchain`, with the archive
it was unpacked from and that archive's SHA-256), gn 2616
(`buildtools/linux64/gn`), ninja 1.12.1 (`third_party/ninja/ninja`) and
the PGO profile (`chrome/build/pgo_profiles`). Measured on a build VM on
2026-12-29: the clang tree is the clang archive on Google's storage file
for file, and the Rust archive inside is Google's, its SHA-256 equal. So
the recipe's one pinned file carries every input of the build, and
nothing is fetched while it builds.

**The GN kind.** GN takes its compiler and every flag from its build files
and its arguments, never from the environment, so a `gn` build takes none
of the line's profile, and its release configuration is what its build
files make of
`is_official_build=true` -- ThinLTO linked with `-Wl,--lto-O2` (browsergap:
12 % in Speedometer 3.1), PGO by the profile the release carries, CFI --
which the plan passes and holds, never a switch; so the ThinLTO cache,
which Chromium's own build files say can make two builds of one release
differ (`thin_lto_enable_cache=false`,
`build/config/compiler/BUILD.gn:129-132@159.0.8154.112`). The release's
security measures -- control flow integrity, MiraclePtr and its
allocator, the hardened libc++, initialised stack variables -- no switch
turns off or on: a recipe that names one is refused (decision 0300: the
release unpatched, its protections kept). The plan generates the
build in `out/Release` (two levels down, as Chromium's own build asks of
a build that is the same in another place,
`build/config/compiler/BUILD.gn:1390-1393@159.0.8154.112`) with ninja as
its executor (`use_siso=false`: siso's default reads the state of the
build directory, `build/toolchain/siso.gni:5-21`), captures
`gn args out/Release --list --json` and, where the recipe names a target's
link (`linked`), the flags GN gives that link
(`gn desc out/Release <label> ldflags`), holds the one to the switches
and the other to the flags named -- Chromium's `-Wl,--lto-O2` on
`//chrome:chrome_initial`, which no argument shows -- runs ninja of
`chrome`, and installs what the recipe declares. What the official configuration
implies -- `is_cfi`, `use_thin_lto`, `chrome_pgo_phase`, MiraclePtr's
`enable_backup_ref_ptr_support`, the hardened libc++ and the rest -- is
written in the recipe as `implied` and held in GN's record as the
switches are. GN's Python writes no bytecode (`PYTHONDONTWRITEBYTECODE`):
a cache that names the build's directory and a script's moment is the one
difference two builds in two directories had (chromiumrepeat,
2026-12-24).

**Where a `gn` build finds its inputs.** Only through the `pkg-config`
its build files run, which the plan points at the inputs' `.pc` files;
and those name the prefix their recipe was built for, `/usr`, as every
kind's do ([its inputs](#its-inputs): taking the prefix from where the
file was found is not yet shown on a real build), so today every input
of a `gn` build is found in the root's `/usr`. Some are found there
alone, whatever pkg-config says: a build file that names a library by
`libs` and includes its header from the system's directories -- expat's
`-lexpat` (`third_party/expat/BUILD.gn:23`), FFmpeg's `-lz`
(`third_party/ffmpeg/BUILD.gn:384-402`), crashpad's `curl/curl.h`,
OpenXR's `vulkan/vulkan.h` -- leaves the compiler and the linker to look
in the root's `/usr` alone, where the plan points GN at nothing. So a
`gn` build's inputs reach it from a root that lays them under `/usr`,
the staging root (M24.8, item 1).

**What is switched**, each at `file:line@159.0.8154.112` in the recipe:
CUPS, Kerberos, X11, GTK and Pango-Cairo off; Ozone's Wayland the one
platform; the sysroot off, the line's root instead; one build with H.264
and AAC (`proprietary_codecs`, FFmpeg's `Chrome` branding;
D-20261224-0147), no Widevine; PulseAudio on, for the one function only
its backend has -- the system's sound captured for a shared screen
(`media/audio/BUILD.gn:337-340`); WebRTC's PipeWire capture; the line's
libffi.so.8 (`use_system_libffi`); and the release's warnings kept
warnings (`treat_warnings_as_errors=false`), a detour, open under
decision 0300: Linux links the system's expat
(`third_party/expat/BUILD.gn:18-28`), whose headers mark functions Skia
calls deprecated, which `-Werror` stopped the first build on
(`SkXMLParser.cpp:182`, `SkFontMgr_android_parser.cpp:203`) -- measured
with Debian 13's expat standing in for the line's, whose expat 2.11.0
was not built against; and a warning the switch keeps from stopping a
build is not seen.

**What is lost by leaving GTK out, and its way back.** The colours do not
follow the desktop's dark mode and accent colour
(`ui/linux/fallback_linux_ui.cc:127-129`): the way back is a Linux UI of
atomos's own UI library in place of GTK's, from browserdesign's blocks.
The system print dialog is gone with CUPS and GTK; Chromium's own print
preview stays, and the way back is M24.26's print dialogs through CPDB.
The file chooser is the portal's, as ruled.

**What is not reached, named.** No official argument raises the
processor level on Linux: x64 always compiles with `-msse3`, and a
`-march` is given only for ChromeOS (`build/config/compiler_cpu_abi.gn:50-63`),
so x86-64-v3 is not taken; Thorium's settings, which might show
another way, were not read (the report lists its pages). Without the
sysroot the release falls back from FORTIFY 3 to FORTIFY 2 by itself
(`build/config/compiler/BUILD.gn:2199-2222`), and no argument restores
it. Measured in the generated build's 57,830 commands for `chrome`:
`-D_FORTIFY_SOURCE=2` in 39,304 and `=3` in none;
`-fstack-clash-protection` and `-fcf-protection` in none; CFI
(`-fsanitize=cfi`) in 46,960, `-ftrivial-auto-var-init=zero` in 45,287,
ThinLTO in 47,187 and PGO's profile in 47,026, and `--lto-O2` on the
link of `chrome` (`obj/chrome/chrome_initial.ninja`). The three missing
flags are gaps of the release configuration, never closed by a patch. The
staging root the build is to see (M24.8, item 1) is not on develop: the
evidence was built in a Debian 13 root with Debian's `-dev` packages
standing in for the libraries the line has no recipe of yet -- GLib,
D-Bus, at-spi2-core, ATK, alsa-lib, libxkbcommon, libpci and libpulse's
headers -- and for the line's own inputs (libdrm, libva, Mesa's GBM,
libffi, expat, zlib, libudev, libcurl's and Vulkan's headers), NSS and
NSPR built in it from Mozilla's release by NSS's `build.sh`; with the
line's libglvnd, which installs no
`gl.pc`, Chromium's `gn gen` stops at
`third_party/webrtc/modules/portal/BUILD.gn:35-38`. The source release
unpacks to 25.1 GiB in 1,367,535 members: the runner's bound
(`LARGEST_UNPACKED`, 4 GiB) and the archive reader's (a million members)
both refuse it, which the facility that runs recipes (M24.4) settles.

**What the build lays, and what it needs.** The recipe installs what
Chromium's own Linux packaging takes of a build
(`chrome/installer/linux/common/installer.py:569-802`) into
`/usr/lib/chromium`: the program, its crash handler, ANGLE's `libEGL.so`
and `libGLESv2.so`, SwiftShader's Vulkan driver and its manifest, the
resources, ICU's data, V8's snapshot, the 220 locale files and the Media
Engagement preload, and the Vulkan loader the release builds and
packages, `libvulkan.so.1`: ANGLE's Vulkan back end, which WebGL takes
through SwiftShader where no GPU is usable, looks for it in Chromium's
directory alone (`third_party/angle/src/common/vulkan/libvulkan_loader.cpp:35-41`),
while Chromium's own Vulkan loads the system's by name
(`ui/ozone/platform/wayland/gpu/vulkan_implementation_wayland.cc:42`),
the line's vulkan-loader's. The two do not meet, for the list's one rule
on libraries: a library provides to the loader's search only when it
lies in the line's library directory, `/usr/lib`, so one in a program's
own directory -- systemd's private library, Chromium's loader -- provides
nothing, and the same file laid in `/usr/lib` beside vulkan-loader's is
refused as a library of two sources (`crates/atomos-recipe/src/list.rs`,
`crates/atomos-base-line/tests/list.rs`). Built
and laid by no packaging, so not installed: Dawn's Vulkan validation
layer (65.8 MB) and mock driver, and the build's own tools. Measured on
the evidence build: `chrome` needs 21 libraries, `libffi.so.8` among
them, and calls libffi's `ffi_call` (`U ffi_call@LIBFFI_BASE_8.0`, none
of its own); NSS and NSPR, ATK, at-spi2-core, D-Bus and alsa-lib have no
source of the line yet (`crates/atomos-base-line/tests/list.rs` holds
the set). It needs neither `libpci.so.3` nor `libspeechd.so.2` to load:
ANGLE opens libpci by name to identify the GPU
(`third_party/angle/src/gpu_info_util/SystemInfo_libpci.cpp:38-42`),
which a page shown with no GPU never does (measured: a headless page
loaded and read back with neither library on the machine, and neither
opened); its effect on a machine with a GPU is open. Speech synthesis
loads libspeechd only when Chromium is started with
`--enable-speech-dispatcher` (`content/browser/speech/tts_linux.cc:436`):
without it, as without the library, a page finds no voice (measured:
`speechSynthesis.getVoices()` gives none). The release's link names more
than the program keeps: `--as-needed` drops, among others, `-lpci`,
`-lz` and `-ldrm`.

**Debian's launcher goes with Debian's package.** Debian's
`/usr/bin/chromium` is a shell script: it refuses a processor without
SSE3, deletes crash reports older than 30 days, sources
`/etc/chromium.d/*` -- Debian's Google API key and OAuth client, the
flags `--show-component-extension-options`, `--enable-gpu-rasterization`,
`--no-default-browser-check`, `--disable-pings`, `--media-router=0`,
`--disable-dev-shm-usage` below 3.8 GB of `/dev/shm`, and
`--enable-remote-extensions` with the extensions of
`/usr/share/chromium/extensions` -- adds `--disable-background-networking`
unless remote extensions are enabled, sets `CHROME_WRAPPER`,
`CHROME_DESKTOP=chromium.desktop` and `CHROME_VERSION_EXTRA`, and offers
`--debug` (gdb) and `--temp-profile`. The recipe ships none of it: it
installs the program as `/usr/lib/chromium/chromium`, which the kiosk
already starts itself, and the image that takes the recipe's browser in
Debian's place starts it so from its desktop entry. What is to be carried
over then, as the browser's own settings: the desktop file's name, which
Chromium reads from `CHROME_DESKTOP` -- else `chromium-browser.desktop` --
for its default-browser calls and its Wayland application id
(`base/version_info/nix/version_extra_utils.cc:112-119`,
`chrome/browser/ui/views/frame/browser_native_widget_aura_linux.cc:95-112`),
so the image's own entry is named `chromium-browser.desktop`; and what of
Debian's flags the image wants -- no pings, no default-browser check -- as
managed policy beside `AuthSchemes`, which `atomos.json` alone carries
today. Until that switch Debian's package and its launcher stay. Dropped
then: the SSE3 check (the baseline is x86-64-v3), the
crash-report cleanup (no crash reporter is uploaded to), Debian's API keys
(Google's services stay off), the extension directory, `--debug` and
`--temp-profile` (`--user-data-dir` does the latter), and the
`/dev/shm` test (an image's `/dev/shm` is the kernel's default).

**The GN arguments judged** (the owner's wish of 2026-12-23: leave out
what atomos does not need by the release's own switches; never a
security measure -- the sandbox, CFI, the hardened libc++, MiraclePtr --
nor what an ordinary page or a video call needs). Each read in
`gn args --list` of the pinned release, at its declaration. "Off" is
the recipe's; "candidate" is a switch this block judged off but did not
build, since its saving is measured only by a build without it, which
this block did not make: the saving of each is not measured.

| Argument (declared at) | What it brings | Needed by whom on atomos | Off or on |
| --- | --- | --- | --- |
| `use_cups` (`printing/buildflags/buildflags.gni:41`) | printing to CUPS queues | no one: atomos's print service has no CUPS (decision 0300) | off |
| `use_kerberos` (`net/features.gni:22`) | Negotiate authentication by GSS-API | no one: no Kerberos (decision 0300) | off |
| `ozone_platform_x11` (`build/config/ozone.gni:84`) | the X11 platform | no one: Wayland alone (Q-301) | off |
| `use_gtk`, `use_pangocairo` (`build/config/linux/gtk/gtk.gni:9`, `pangocairo/pangocairo.gni:8`) | GTK's dialogs, theme and print dialog; Pango's text for X11 titles and printing | no one: no GTK in any image (ruled 2026-12-26) | off |
| `enable_remoting` (`remoting/remoting_enable.gni:13`) | Chrome Remote Desktop's host | no one | off by default |
| `enable_hangout_services_extension` (`chrome/common/features.gni:62`) | the Hangouts extension | no one | off by default |
| `use_official_google_api_keys` (`google_apis/config.gni:21`) | Google's keys for its services (sync, sign-in, translation, location) | no one: no key is built in, and none is given at run time (Debian's launcher's are dropped) | off by default |
| `enable_widevine` (`third_party/widevine/cdm/widevine.gni:14`) | the Widevine CDM | no one: no Widevine (D-20261224-0147) | off by default |
| `enable_vr`, `enable_openxr` (`device/vr/buildflags/buildflags.gni:52`, `:35`) | WebXR through OpenXR runtimes | no one: no XR hardware in 1.0 | on; candidate, off in the next build by the owner's wish (and with it, if the build then asks for them nowhere, the recipe's input of Vulkan's headers: OpenXR's build alone asked the system for them in run all3) |
| `enable_media_remoting` (`media/media_options.gni:376`) | playing a casted tab's media on the receiver | no one: atomos casts nothing | on; candidate, off in the next build by the owner's wish |
| `enable_mdns` (`net/features.gni:32`) | multicast DNS in the network service: WebRTC's local addresses hidden behind `.local` names a page cannot read (`third_party/blink/renderer/modules/peerconnection/peer_connection_dependency_factory.cc:802-810`, `services/network/network_context.cc:3119-3129`) and a peer's `.local` candidates resolved (`services/network/p2p/socket_manager.cc:118-122`) | every video call: without it a page reads the machine's local addresses, or a peer's hidden ones are not reached | on |
| `enable_service_discovery` (`chrome/common/features.gni:66`, `enable_mdns` by default) | Cast receivers and printers found by mDNS | Cast alone; atomos's print service finds printers itself | on; candidate |
| `enable_compose` (`components/compose/features.gni:7`) | "Help me write", a Google service behind sign-in | no one: no Google service | on; candidate, off in the next build by the owner's wish |
| `use_glib` (`build/config/ui.gni:34`; ATK and at-spi follow it, `:42`) | GLib, GObject and GIO in the browser, and with them the accessibility tree a screen reader reads through ATK and at-spi2 over D-Bus | people who use a screen reader; decision 0393 takes GLib out of atomos, and screen readers are not a goal of 1.0 (the owner) | on, for this block: kept while `chrome` is held to what it was built and measured with (a foreign program under M24.22's clause); the next build is made once with it off, to say what else is lost |
| `enable_screen_ai_service` (`services/screen_ai/buildflags/features.gni:9`) | Screen AI, text read from images and PDFs for screen readers | people who use a screen reader | on |
| `enable_on_device_translation` (`components/on_device_translation/buildflags/features.gni:8`) | translation on the machine, its models downloaded on use | people who translate a page | on |
| `enable_ml_internal` (`services/on_device_model/on_device_model.gni:25`) | Google's internal on-device model | no one | off by default |
| `enable_cast_receiver` (`build/config/cast.gni:29`) | a Chromecast build | no one | off by default |
| `angle_enable_vulkan_validation_layers` (`third_party/angle/gni/angle.gni:378`) | ANGLE's use of the Vulkan validation layer | developers alone | off by default |
| `dawn_enable_vulkan_validation_layers` (`third_party/dawn/scripts/dawn_features.gni:178`) | the Vulkan validation layer and its mock driver, built beside `chrome` (65.8 MB, measured) | developers alone | on by default: built, and laid by no packaging (`chrome/installer/linux/common/installer.py:569-802`), so the recipe installs it not; switching it off would save its build time alone |
| `enable_swiftshader`, `enable_swiftshader_vulkan` (`ui/gl/features.gni:28`, `gpu/vulkan/features.gni:16`) | SwiftShader, WebGL and Vulkan in software where the GPU is blocked | a machine without a usable GPU -- every virtual machine without virgl | on |
| `use_vaapi` (`media/gpu/args.gni:17`) | hardware video decoding and encoding through VA-API | every machine with Intel or AMD graphics | on by default |
| `use_bundled_fontconfig` (`third_party/fontconfig/fontconfig.gni:10`) | Chromium's own fontconfig 2.18.3 (`third_party/fontconfig/README.chromium:3`), whose cache format atomos-font-index writes | the browser | on by default (D-20261224-0138-4) |

**Codecs.** Chromium brings its own, each from its own tree and built
into the browser: FFmpeg's decoders of H.264, AAC, MP3, FLAC, Vorbis and
PCM, its parsers (VP9's too) and its demuxers of MP4, Matroska and WebM,
Ogg, MP3, AAC, FLAC and WAV -- 29 components in all
(`third_party/ffmpeg/chromium/config/Chrome/linux/x64/config_components.h`,
read in the build) -- with Opus by libopus; VP8 and VP9 by libvpx
(`media_use_libvpx`, `media/media_options.gni:42`), AV1 decoded by dav1d
(`enable_dav1d_decoder`, `:112`) and encoded for WebRTC by libaom
(`third_party/libaom/options.gni:6`), and H.264 encoded for WebRTC by
OpenH264 (`media_use_openh264`, `media/media_options.gni:58`). HEVC
plays only through the hardware (`enable_platform_hevc`, `:164`), AC-3
and DTS not at all (`:74`, `:85`). Nothing beside the browser is needed
but the graphics drivers: VA-API (`use_vaapi`, `media/gpu/args.gni:17`)
for hardware decoding and encoding, through the line's libva and Mesa.

## FFmpeg and its codecs

atomos Media's codecs are FFmpeg 9.1's libraries, built by atomos from
FFmpeg's signed release (decision 0399, point 4; roadmap M24.23): every
component off (`disable: everything`), and only those of one list on, in
three builds of the one release, each a recipe of its own --
**`ffmpeg`**, royalty-free, in every image with atomos Media;
**`ffmpeg-pool`**, which adds H.264's, HEVC's and AAC's decoders, parsers,
encoders and VA-API accelerations under library names of its own
(`--build-suffix=_pool`: `libavcodec_pool.so.63`), only where the project
file says `proprietary: true` (decision 0118; point 8 of 0399); and
**`ffmpeg-corpus`**, which adds the BSD-licensed encoders, libswscale and
the `ffmpeg` program that the test kit's corpus generator needs, carried by
no image. Each is one build for every image (decision 0318). libswscale
is not built for an image (0399 as amended 2026-12-27, the coordinator's
ruling (a)); no program, no network and no libavdevice either.

**The `configure` kind.** FFmpeg's `configure` is a script of its own --
libvpx's is "based in part on" it -- not GNU's: it takes
`--enable-x[=v]`, `--disable-x` and `--x=v`, refuses an option it does not
know, configures in a directory apart from the source, and writes what it
decided as `#define CONFIG_X 1` or `0` for every option into its headers,
and `X=yes` or `!X=yes` into its make fragment. Those files are its
record: the plan captures them after the heading `tail -v` gives each, and
holds every switch to its definition there ([the effective
switches](#the-effective-switches)). FFmpeg reads no `CC` from the
environment, so its recipe says `compiler:` and the plan passes `--cc` and
`--cxx`, held to the `CC` and `CXX` its make fragment writes
(`configure:8476-8477@n9.1`), so that a script that took another compiler
fails the build; it takes `CFLAGS` and `LDFLAGS` and adds its own `-O3` after
them, so its optimisation is its release's option, as meson's and CMake's
are. Its licence is held too: `FFMPEG_LICENSE` must be `"LGPL version 2.1
or later"`, which a GPL or non-free component would turn to another
(`configure:4825-4835@n9.1`) -- the recipe's own check that no x264,
x265 or libpostproc creeps in. iconv is off (`disable: iconv`, held as
`CONFIG_ICONV 0`), which configure would otherwise take from the C library
on its own (`configure:4779-4781`): glibc's loads its converters with
`dlopen` at run time, inside a worker whose Landlock domain grants no
paths, and Matroska's and MP4's text tracks are UTF-8 by their formats.
A recipe read without its list plans a hold that fails: `disable:
everything` is held to a set no list says, never passed over.

**The component list** is one file, `data/components/ffmpeg.yaml`
(`atomos_recipe::components`): every component of every build, of one
class each -- `decoder`, `encoder`, `parser`, `bsf`, `hwaccel`,
`demuxer`, `muxer`, `filter` or `protocol` -- with the build it is
carried `from` (each build carries what every smaller one does), the
`purpose` that needs it (point 4: "each component added names the purpose
that needs it"), its reason and where FFmpeg defines it. A component the
script turns on itself because another needs it (configure's `_select`
lists: the VP9 decoder's `vp9_superframe_split` bitstream filter, the
Theora decoder's `vp3`, the MP4 muxer's `mov` and `ac3` parser) is listed
`selected`: not passed, and held all the same. A recipe names its list and
build (`components: {list: ffmpeg, build: pool}`) and is read with the
line's lists (`atomos_recipe::read_with`; `read` refuses it): each
component becomes a switch, `--enable-<class>=<name>`, and `disable:
everything` is held to the build's whole set, so that a component the list
does not name is never built. atomos-media-codec's table of what it binds
is compared with the same list (`atomos_base_line::component_lists`): one
list, read by both. `buffer`, `buffersink`, `abuffer` and `abuffersink`
are libavfilter's own and no component (`configure:8804-8808`).

**The libraries it links**, each a recipe from its release, unpatched and
linked dynamically: dav1d 1.6.0 (AV1 in software, `-Denable_tools=false`),
libopus 1.6.1, libvorbis 1.3.7 with libogg 1.3.6, LAME 4.1 (its hardening
off: its own `_FORTIFY_SOURCE=2` would lower the line's 3), libvpx 1.17.0
(the VP9 encoder alone, built with high bit depth for every build: an
export keeps a picture's depth, so VP9's profile 2 is needed), SVT-AV1
4.3.0, libva and libdrm (Mesa's block), and zlib-rs's `libz.so.1`, the
line's one zlib (decision 0300, point 3), which the OpenEXR decoder needs;
and for the corpus build alone OpenH264 2.7.0, Kvazaar 2.3.2 and
libtheora 1.2.0. FFmpeg's own FLAC encoder writes FLAC; libFLAC is built
by no one: at compression level 8 its files are 0.04 to 0.38 % larger
than libFLAC's level 8 ([measurement 0514](../measurements/0514-ffmpeg-s-flac-encoder-against-libflac.md)).
FFmpeg's own test suite, FATE, is not run: a foreign project's suite is
not run for what atomos only builds (D-20261225-0414-8).

What the lab showed (ffmpegrecipe, 2026-12-29, atomos-build20, Clang
23.1.8): every build's configure says `License: LGPL version 2.1 or
later`; the royalty-free and pool builds built twice at one path give the
same bytes (176 files each); each build's `config_components.h` holds
exactly its list's set (98, 111 and 150 components); a WavPack file the
corpus build's own `wavpack` encoder wrote decodes to its end and after a
seek at 7.5, 12.25 and 29.0 s sample for sample equal to its source.

**The corpus's Main 10 HEVC.** Kvazaar's bit depth is fixed when it is
compiled (`KVZ_BIT_DEPTH`, 8 unless defined: `src/kvazaar.h:90-91`), and
FFmpeg 9.1's `libkvazaar` encoder takes 8-bit 4:2:0 alone, so the corpus
writes its 10-bit HEVC with a second build of Kvazaar, `kvazaar-main10`:
the encoder's own program, built with `-DKVZ_BIT_DEPTH=10` in `CPPFLAGS`
(the autotools `definitions` above), its library linked into it
statically -- a 10-bit `libkvazaar.so.7` would carry the 8-bit one's
soname -- and named apart (`--program-suffix=-main10`). It is test
material on the build VMs and on no image. The corpus build of FFmpeg
feeds it raw pictures and reads its bare stream back through the `hevc`
demuxer (the corpus's alone). In the lab a lossless Main 10 stream of
eight 352x288 pictures read back to the byte, and a lossy one to every
picture; the interlaced source, field-coded (`--source-scan-type tff` or
`bff`), read back lossless field for field where its GOP has no B-frames
(`--gop 0`, or the low-delay `lp-g4d3t1`). Kvazaar 2.3.2's default GOP of
8 writes a field-coded stream without its parameter sets and first intra
picture, which no decoder opens: the corpus generator names a GOP for its
field-coded files.

## The base laid from the recipes

An image of the line is laid from what its recipes built, as data
(`atomos_engine::base::lay`, roadmap M24.3; [decision
0300](../decisions/0300-the-exit-from-debian.md)): no package, no
maintainer script and no package database. Each recipe's destination,
read back from its build, is held to the recipe's outputs -- every
declared output there as declared, a link to the target declared, and
nothing there that is not declared (a directory above a declared output
excepted) -- and its runtime part is laid: a file with the mode the recipe
gives it, whatever the release's install left; a directory installed whole
with what the build put in it, its directories `0755`, its files `0644` or
`0755` as installed (any other mode is declared as a file of its own). The
development part is held and never laid, and so is what a recipe leaves
out (`left_out`: a path with its reason, which the build must have
installed and which is never laid, nor anything below it, below a
directory installed whole too; a path declared and left out is refused).
Leaving out is the recipe's own statement, not a mask an image lays over
it: nothing of the image can copy what was never laid. systemd's recipe
leaves out its factory `pam.d` -- whose `other` takes a password by
`pam_unix` for every service without a file of its own -- and its factory
`nsswitch.conf`, which `tmpfiles.d/etc.conf`'s `C!` lines would copy into
an empty `/etc` (a copy whose source is absent is skipped,
`src/tmpfiles/tmpfiles.c:4728-4733@v263`): every image lays its own
`pam.d`, with an `other` that denies, and its own `nsswitch.conf`. It
leaves out mountfsd and nsresourced as well, whose actions polkit allows
every local user where no authority answers them: the lay refuses a base
that carries either (`UNANSWERED`) until atomos's authority answers their
actions for the session in front alone and a claim shows the refusal (the
coordinator's ruling of 2026-12-25). Every base has root 0 and nobody
65534, which systemd's `basic.conf` declares: a base without either is
refused. Recipes are laid in the order of
their names, and a path laid by two of them, or by one and the line, is
refused naming both: the same inputs lay the same tree, bit for bit. It is
laid into an empty image alone: never over another base.

**The accounts are sysusers.d(5) declarations.** The line's fixed accounts
are what its recipes' sysusers.d(5) files declare, first systemd's own
`basic.conf`: root's 0 and nobody's 65534 are systemd's own, and its
recipe fixes the other 19 groups' ids by systemd's `<group>-gid` switches
(the groups base-passwd has at the ids it gave them, users 100 among them,
and the seven it has not -- wheel, empower, clock, input, kvm, render,
sgx -- at numbers below 100 it gives to no group). The group 65534 is
`nobody` here and `nogroup` on an image built from Debian's packages
(base-passwd), so a reader matches it by its id, never by its name. The
journal's group and the resolver's account take the ids Q-125's digest
gives their names (`systemd-journal` 921, `systemd-resolve` 127). The line has no table of
its own beside them: one source, systemd's, whose build the ids are
switches of. A recipe whose release installs a sysusers.d(5) file declares
it among its outputs, and its accounts join systemd's. From all of them, read in the order of
their names, the base's `/etc/passwd`, `/etc/group`, `/etc/shadow` and
`/etc/gshadow` are written byte for byte as `systemd-sysusers --root`
writes them into an empty tree, `SOURCE_DATE_EPOCH` the image's date
(`atomos_accounts::sysusers`; an oracle test holds it), so that a boot
with an empty `/etc` makes the same accounts again. An output's owner names an
account of these declarations; any other name is refused. The lay notes in
the image the build's record of the base it laid
(`atomos_modulekit::base::Laid`), as the root step notes a base laid from
Debian's packages: the recipes, and every account and group their
declarations fix with its id and the recipe and file that declare it, as
the one resolution that writes the databases names them. Once a build lays
its base this way (M24.19), the run takes that record from the step, whether
it ran or came from the cache, and the finished image's `/etc/passwd` and
`/etc/group` are held to it before anything is packed ([the
accounts](accounts.md), "What the build holds the image to"), never to
base-passwd's table, which such an image does not have. Every id is
fixed: an id sysusers would allocate (`-`), take from a path or draw from a
range depends on what a tree holds, and is refused; so is what sysusers
would do silently -- take another id where the written one is taken, make
a group a membership names, ignore a second, different declaration -- and a
sysusers.d(5) file anywhere but `/usr/lib/sysusers.d/`, where another would
override it. A recipe that declares a path twice, or one below a directory
it installs whole, is refused, as is an extended attribute or a hard link
its build made, and an owner given to a link: none can be declared.

**Not yet, each with its carrier:** an image project's switch to this
base, the router's QEMU boot from recipes alone and two builds of that
image bit-identical (02-systembase, M24.19; the lay's own determinism is
tested here); the generators as keyed actions over a hermetic view of the
laid tree (05-imagecaches: `ldconfig`'s cache, hwdb, the journal catalog,
the font and icon caches, `depmod` and `glib-compile-schemas`; 03-trustbundle:
the CA bundle; 04-actiongraph: the keying); persons as systemd user records
and the account module rendering through `Accounts::databases`
(05-personrecords, M24.71, and M3.140; REQ-PERM-1 as amended 2026-12-24).
The line's systemd recipe sets `default-user-shell` to `/bin/sh` and
`nologin-path` to `/usr/sbin/nologin`, the defaults the databases are
written with.

## The recipe list

The base's first list of sources was the images' package closures, and it
lacked what atomos's own programs link beyond them: Giac and its
libraries, jemalloc, liblz4 (archreview-r23 §7; the debianexit report
§1.6). So the list is data of the line now, `atomos-base-line`'s
`data/list.yaml` (its form `atomos_recipe::list`, roadmap M24.8), and
every program of atomos's that ships is held to it by the libraries its
`DT_NEEDED` names.

An entry is a source, by the name an image's build record knows it by --
its Debian source package's, while images are laid from Debian's packages
(M24.29) -- and says exactly one of: **`recipe`**, the recipes of the line
that build it, an image's or the toolchain's, one at least -- a source may
be built by several, as Debian's `linux` is the kernel's headers and the
kernel, and a recipe is one source's; **`planned`**, the roadmap row that
is to write its recipe, with the libraries that recipe will ship;
**`replaced`**, the decision that puts atomos's own in its place, with the
libraries atomos's programs link of it until then (the own interface
library in place of the GNOME stack, D-20261226-1736); **`module`**, built
from its pinned source by a module's own recipe and laid by that module,
with the recipe -- one the build registers
(`atomos_base_line::module_recipes`), its release pinned by its content and
built in the build sandbox, so never a Debian package -- and the libraries
it ships (OpenZFS's, which the `zfs` module builds from the release atomos
pins and atomos-pools links; the line's own recipe of it comes with
M24.14); **`finished`**,
taken finished from its project, with the decision -- and no package of
the hosts beside it, which would be Debian's build of it; **`host`**, it stays
on the build hosts and reaches no image, with the decision (dpkg's tools
for the command line's own package, decision 0069). Beside it,
**`development`** names the build hosts' packages of `ci/tools.tsv` that
carry its headers, its links or its tools today, which the base's SDK
takes off the hosts -- Debian's LLVM 19 among them, planned under M24.8,
whose official release from the base replaces it (the r51 addendum).

What the list answers is which source provides a library: the source whose
recipe ships a file by that name in the line's library directory -- a file
or a link of its runtime part -- or whose plan, replacement or module's
recipe names it. A library laid in a directory of its own provides nothing
to the loader's search, one rule for systemd's private library and
Chromium's own Vulkan loader in `/usr/lib/chromium` ([Chromium](#chromium));
laid in the library directory beside another source's, it is refused. It is
refused where a library or a development package would be two sources',
where an entry names a recipe the line does not have or a module's recipe
the build registers none of, and where a recipe of the line is no entry's.

A planned or a replaced library counts as provided until the base is laid
from the recipes (the coordinator's ruling of 2026-12-27): the list says
what the base is to have. Those no recipe of the line ships yet are
counted: the effect stage prints them by program, and their number is kept
beside the list, `atomos_base_line::UNBUILT`, which may only fall -- the
stage fails where the programs need more, and where they need fewer until
the number is lowered to their count. From the first image laid from the
recipes (`base::lay`'s first caller), a planned library is no provider
(M24.8).

Three checks hold the list to the rest of the repository:

- **C-RECIPES-1, the effect stage**
  (`crates/atomos-cli/tests/qemu/provided.rs`) reads every program of
  atomos's table that an image carries or a machine's test runs -- the
  programs the stage builds, as they ship -- by the one ELF reader, and
  fails naming each program and each library no source provides -- before
  an image is laid without it -- and where the count of those only planned
  or replaced is not `UNBUILT`. A `module` library is provided and not
  counted: it is built today, from its pin, and the number is what still
  comes from Debian. The entry's libraries are held equal to the sysroot's
  pin of its recipe (`crates/atomos-base-line/tests/list.rs`), which
  `atomos_sysroot::laid::lay` holds to what the recipe builds; the stage
  judges by program, not by image;
- **C-RECIPES-2, the hosts' list**
  (`crates/atomos-xtask/tests/recipe_list.rs`): every `-dev` package of
  `ci/tools.tsv`, as Debian Policy 8.4 names a development package, is one
  an entry names, and every package an entry names is a package row there;
- **C-RECIPES-3, the roadmap** (`crates/atomos-base-line/tests/list.rs`):
  every plan names a row of it whose Done column is below 100.

The first reading of every release program's `DT_NEEDED` (2026-12-27,
develop cd29e401d4) found eight sources that no roadmap row named among
its recipes: libglvnd, tpm2-tss, libinput, libxkbcommon, cairo, pango,
gdk-pixbuf and graphene. The rows were amended on the coordinator's ruling
of 2026-12-27: libglvnd is built with Mesa (M24.17), tpm2-tss with the
system recipes (M24.19), libinput and libxkbcommon by M24.22, which the
GNOME stack left for the own interface library (D-20261226-1736); GLib,
GTK, libadwaita, GtkSourceView and cairo, pango, gdk-pixbuf and graphene
beneath GTK are `replaced` in the list. GStreamer's core and base set are
`replaced` by decision 0399 since 2026-12-29: atomos Media takes their
place, and no recipe builds GStreamer, gst-plugins-rs or orc.

## Caveats

- The engine epoch's `digest::framed` will replace the recipe's own
  framing once that block lands.
- zlib-rs ships no `zlib.pc`; a recipe that asks for zlib through
  pkg-config fails until one is declared.
