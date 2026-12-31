# Building atomos from source

No release of atomos is published yet: building it from its source, as this
page does, is the one way to have it. The package built here is Debian's, for
Debian 13 (trixie) on amd64, the one system atomos supports until 1.0
([decision 0069](decisions/0069-a-debian-package-for-debian-13.md));
[releases](releases.md) says what a release will hold. The machine is the
build machine of
[CONTRIBUTING §2](../CONTRIBUTING.md#the-build-machine). On another system
atomos may be built the same way, and is not supported or tested there.

## Related

- [Releases](releases.md) -- what a release holds, and how to check one
- [What atomos downloads](downloads.md) -- every place the build and the
  checks reach the network
- [CONTRIBUTING.md](../CONTRIBUTING.md) -- the toolchain, the build machine,
  and the checks behind every paragraph

## 1. The machine

A Debian 13 machine on amd64 whose processor is x86-64-v3 -- AVX2, BMI1/2,
FMA and MOVBE, which every program of the workspace is compiled for
([CONTRIBUTING, Shipping](../CONTRIBUTING.md#shipping)): Intel's Core
from Haswell on, AMD's from Excavator on. What runs the tests needs KVM as well,
`/dev/kvm` the user's.

Git, a C compiler and linker, rustup, and OpenSSL's headers with
pkg-config, which the checkout's own tasks link -- each Debian's:

```sh
sudo apt install git build-essential rustup pkg-config libssl-dev
git clone https://github.com/nickhildebrandt/atomos.git
cd atomos
```

## 2. The toolchain

The compiler is pinned in [`rust-toolchain.toml`](../rust-toolchain.toml):
one stable release of Rust, never beta and never nightly, with the
components the checks use -- rustfmt, clippy, llvm-tools-preview for the
coverage, and rust-src, whose sources the Debian package's copyright file
names ([CONTRIBUTING §2](../CONTRIBUTING.md#2-toolchain-and-edition)). Nothing
has to be chosen: the first `cargo` in the checkout has rustup install
exactly that release and those components, and every later one uses it.
Debian's rustup configures no default toolchain, so `cargo` answers only
in the checkout, where the file names one; outside it, it names none, and
nothing here needs it to.

```sh
cargo --version   # the release rust-toolchain.toml names
```

## 3. The host

One command installs what the build machine needs beyond Debian's
defaults, from the one list [`ci/tools.tsv`](../ci/tools.tsv), each row with
the stages that need it and why -- [the host's tools](host-tools.md) is that
list as a page:

```sh
cargo xtask setup                 # what is missing, installed
cargo xtask doctor                # what is missing, only said
cargo xtask setup --for package   # only what building and packaging needs
```

It looks first and changes nothing where nothing is missing. What needs
root -- the Debian packages, Vale, the subordinate IDs and udmabuf --
it asks for once, through `sudo`, by running
[`ci/host-setup.sh`](../ci/host-setup.sh); the tools cargo installs it
installs as the person, at the version the list pins. A device only the
machine can offer -- KVM, udmabuf -- it says where it is missing, and the
stages that need it refuse to start there. Every run of the CI asks the
same list before its first job, and stops at once, naming what is missing
and this command (decision 0200). Before the stages that run the oracle
groups, the mechanism and flakes stages, it also traces every program a
group asks to the Debian package that installed it, by dpkg's records,
and stops where no row of the list brings that package -- neither the row
itself nor a package a row needs -- and it is neither essential nor of
priority required: the list then lacks a row, which no setup can mend, and
the command says so too. Compiling the command itself takes Git,
a C toolchain, rustup and OpenSSL's headers, which section 1 installs:
`pkg-config` and `libssl-dev` beside `build-essential`. What it installs:

- the C libraries atomos links against, Debian's own
  ([CONTRIBUTING §3](../CONTRIBUTING.md#linked-dynamically-against-debians)):
  OpenSSL, liblzma, libzstd, zlib, jemalloc and Linux-PAM (the login
  daemon's), as their `-dev`
  packages, and pkg-config;
- what a build's sandbox needs: `uidmap`, and a range of subordinate user
  and group ids for the user who ran it, where the account has none
  ([decision 0055](decisions/0055-packages-extracted-and-installed-by-dpkg.md));
- what the tests and the measurements ask: OVMF and swtpm, which every
  machine a test starts runs on, with swtpm-tools, which manufactures its
  TPM
  ([decision 0063](decisions/0063-one-machine-type.md)), tpm2-tools,
  systemd-boot-efi -- Debian's UEFI stub and boot manager, the files alone,
  installed on no boot partition of the host -- the network tools the
  oracles compare with, and chromium;
- what makes and checks the package: dpkg-dev, mmdebstrap, xz-utils, and
  cargo-deb at the version the package is held to, compiled in the checkout
  by the pinned release of Rust into the user's cargo;
- the checks' own cargo tools, at the versions they are held to and
  installed the same way: cargo-deny, cargo-audit, cargo-machete,
  cargo-llvm-cov and cargo-afl with the AFL++ it builds -- a check whose
  tool is missing fails rather than skips
  ([CONTRIBUTING §10](../CONTRIBUTING.md#nothing-disables-itself-silently));
  and busybox, the root the sandbox's and the policy's tests run in;
- the kernel's udmabuf for the user at the seat, given with acl's
  `setfacl`.

Where it brings PipeWire's session daemon, its user units are masked, and
on a gate host (`--slots`) whatever was there before, and stopped in every
user manager that runs them: the tests start their own, and every gate
host is in one state, which the run checks before its first job -- the
socket and the service masked, and no PipeWire served by the run's own
manager. Run as root by hand, `sudo bash ci/host-setup.sh` sets up every
row, the tools of measurements done by hand among them (`by-hand`:
iperf3, conntrack, perf with the kernel's leave to profile one's own
processes, hyperfine), which no stage asks for and `cargo xtask setup`
therefore leaves out.

The command is run in the checkout, where section 1 cloned it.

It changes nothing of the machine's network. A machine on which a user may
not make user namespaces -- Ubuntu's AppArmor restriction -- needs a profile
for atomos first, which [the manual's requirements](../manual/src/overview/requirements.md#ubuntus-restriction-of-user-namespaces) describe; a build there
without it is refused, saying so. What the machine is held to as a build
machine and as a test machine is [section 7](#7-what-the-machine-needs),
each requirement by its id, which `atomos doctor --for build` and `--for
test` check: the build sandbox is proven there by setting it up once, every
step of a run's, and a step that fails is named with what the kernel
answered and what on the machine is known to answer so.

## 4. The programs

atomos is the command line, the programs it puts into images or starts
beside them -- `atomos-init`, `atomos-testd`, `atomos-keyring` and the
rest -- and the atomos Desktop's. The command line finds each in the
directory it is in itself. They are built one way, together, by one
command ([decision 0318](decisions/0318-one-build-for-every-image.md)):

```sh
cargo xtask build programs
target/release/atomos --version
```

The [README](../README.md)'s build step runs the same command, and its
test holds it to that command (atomos-cli's `tests/readme.rs`); the effect
stage, the release step and every message that tells a working copy how
to build a program name it too (`atomos_programs::BUILT_BY`).

**One set, built together.** The command builds every program a release
carries in one cargo build a profile: the command line, every program the
Debian package puts beside it in `/usr/lib/atomos`, the tool a release is
made with (`atomos-manual-build`) and the atomos Desktop's programs: the
release set, which the CI's driver derives from where each program is
declared -- the one table of programs (`crates/atomos-programs`), the
command line's package and each package that declares `host =
"release-tool"` -- and which the package's assets are held to (atomos-ci's
`release::set`). `cargo xtask build features` writes it down,
`crates/atomos-epoch/data/release-set.tsv`, a program a line -- its name,
its package, its kind (`command-line`, `beside`, `release-tool` or
`desktop`), its profile, whether it carries a settings schema and the
directory below `/` a system holds it in (`-` for the tool) -- and
`ci/release-flags.sh`'s `release_set` reads it for the shell's steps; the
`deps` stage fails a commit whose file is not what the driver derives.
Cargo turns on the features of every package one
build names together: a program built alone (`cargo build -p ...`) can be
resolved with other features than the release's, and be other bytes --
`atomos-init` alone turned on another feature of `syn` (measured
2026-12-23), and built alone with the release's flags it compiled 17 units
anew, `bitflags` without its feature `std`, and was other bytes (measured
2026-12-24). So each profile's build names its own packages together --
the compositor's `release-compositor` build names the compositor alone --,
and every run names the same ones: a program is resolved the same way every
time, never alone where the release has it with others. Stable cargo has no workspace-wide unification yet (`resolver.feature-unification`);
once it has, the workspace sets it.

`--locked` is always given: the dependencies `Cargo.lock` pins and nothing
newer. The programs are in `target/release`, beside each other, and run
from there; nothing is installed.

**What they say they are.** Every program names its version and the commit
it was built from ([decision 0068](decisions/0068-every-program-names-its-commit.md)),
`-dirty` after it where the tree was not shown to be that commit. The build
reads no repository: the commit and its day are stated to it in
`ATOMOS_COMMIT` and `ATOMOS_COMMIT_DATE`, which `ci/revision.py` computes
from the checkout with Git itself, and which the command hands cargo as
`--config env.ATOMOS_COMMIT` and `--config env.ATOMOS_COMMIT_DATE`:

```sh
$ python3 ci/revision.py .
ATOMOS_COMMIT=7d6ca9a5fba5136ca01cf9e01841ccc61f334bbf
ATOMOS_COMMIT_DATE=2026-12-13
```

A plain `cargo build`, an editor's check or a test's build states neither,
and its programs say `(unknown)` in place of the commit; `--from-record`
holds no build to one of them. Builds with and without them in one
`target/` compile the programs anew at each switch. `ci/revision.py`
refuses an `ATOMOS_COMMIT` or `ATOMOS_COMMIT_DATE` already set that says
otherwise, so that a value left in a shell never names a build. It states
only the top of a working tree of its own repository: a source archive
unpacked inside another checkout has no revision, and is refused rather
than stated as that checkout's commit. `-dirty` is exact: every tracked
file's bytes, kind and owner's executable bit are held to the commit
whatever the clone's configuration or attributes say, and a file nobody
added that the repository does not ignore counts.

**The release's bytes.** The command writes the build machine's paths as
neutral ones besides: the checkout's, cargo's home's and rustup's as
`crates/atomos-ci/data/release-paths` names them, and the standard
library's sources as the Rust project's own build names them,
`/rustc/<the compiler's commit>` -- so that no program carries the place it
was built in or the builder's account. It states the compiler too, as
`rustc -vV` names its release and its commit, as `--config
env.ATOMOS_TOOLCHAIN`: the record of every image those programs build names
it, and a build from a record refuses an atomos built with another (Q-328);
one already set that names another compiler is refused, as cargo would let
it win. Built so, the same commit gives the
same programs wherever it is checked out, which the package's check holds
it to (section 6). `--measured` keeps the paths, for a coverage report
that reads each line where the checkout is (the machines' coverage);
`--unchanged` fails, naming it, where cargo compiles anything anew -- the
release step's proof that it packs the very programs the effect stage
tested; `--target` and `--messages <file>` name where cargo builds and
where its JSON messages are kept.

**The atomos Desktop's tree.** Each Desktop program is built with its
profile: `release` for every one but the compositor, which is built with
`release-compositor`, `release` that unwinds, so that a client whose
request fails a handler is ended alone while every other client goes on
(the program says so at its start, before its serving line); a panic
strategy is a profile's, never a package's, and every other program keeps
`release`'s abort. The Desktop's programs are the Desktop root's closure,
which `atomos_programs::desktop()` derives from the table of programs: its
internal programs (the compositor, the wake broker `atomos-wake`, the
Clocks' alarm service `atomos-clocks-alarms`, the Secret Service
`atomos-secret-service`, the operations service `atomos-operations` and
the grant of realtime scheduling `atomos-realtime`) in `usr/lib/atomos`, the helpers apps start (the decode
helper `atomos-picture-loader` and the Archive Manager's
`atomos-archive-reader`) in `usr/libexec/atomos`, and every app of the kit
in `usr/bin`. Once built, the command gathers them with `atomos-manual-build
desktop build` into `target/release/desktop`, a tree rooted as an image is,
with each app's desktop entry with its translations merged in as `msgfmt
--desktop` merges them, its message catalogues, its icons and its settings
schema, all written by atomos's own code (decision 0105); then GLib's
`glib-compile-schemas` compiles the schemas, the one program the tree
needs. A tree an earlier run laid goes first, and a step that fails leaves
none. `atomos` lays the tree into every image with a desktop session, and
the release step packs it into `/usr/lib/atomos/desktop`.

**The atomos Manual.** With the tree, the command builds the atomos
Manual's HTML into `target/release/manual`, beside the programs: its
diagrams drawn by Graphviz first (`ci/manual-diagrams.sh`, decision 0087,
which the manual's builder reads and never runs), then its pages by
`atomos-manual-build manual build`, without the two hidden files a build
leaves (mdBook's `.nojekyll` and the builder's mark). A manual an earlier
run laid goes first, and a step that fails, or a build that leaves no
`index.html`, leaves none. `atomos` takes the manual from there for every
image with a desktop session, whose apps' Help opens it ([the desktop
module](modules/desktop.md)), and the release step packs it. So the one
command builds everything a build of an image refuses without: a working
copy that ran it builds a machine with a desktop session. The lists of the
crates each program is built from are not yet among it: they are still
`release_lay`'s (below), and an image built without them has a bill of
materials that says its programs' crates are not known. `--tested` builds
neither the tree nor the manual, which are the release set's;
`--unchanged` lays both anew from the programs it finds built and the same
sources.

**The lists beside the programs.** `release_lay` of
[`ci/release-flags.sh`](../ci/release-flags.sh) lays the rest a release lays
beside the programs, in `target/release`:

```sh
(
    set -e
    cargo xtask build programs
    . ci/release-flags.sh
    release_lay "$PWD" "$PWD/target"
)
```

Each line of `release_lists` is a directory and the step that lays it, in
that order -- the crates' lists below -- each step handed the checkout, the
target directory and the set the command lists. It first removes every
list an earlier run laid, so that each list there is this run's, and stops
at the first step that fails or leaves no directory, naming the list:
neither that list -- what its step wrote before it failed goes -- nor any
after it is there. It is the one way the lists are laid -- by the effect
stage, the machines' coverage, the release step and a working copy -- so a
list added is a line of `release_lists`, which atomos-cli's
`tests/released.rs` holds, with the Desktop's tree and the manual, to the
directories the Debian package takes from `target/release`.

`release_crates` writes, for each program of the set but the tool, the
crates it is built from into `target/release/crates`, one file a program:
`cargo tree` over the set's packages together, for the release's platform,
along normal dependencies, each crate of crates.io with the SHA-256 the
lock pins and its scope (`excluded` for what only a procedural macro brings
in). `atomos` reads the list beside each program it lays into an image and
names its crates in the image's bill of materials ([the bill of
materials](build/manifest.md#the-bill-of-materials)); the release step packs
them into `/usr/lib/atomos/crates`. A program built without the lists has
none until `release_lay` lays one, and its bill says its crates are not
known.

## 5. The checks

Everything the pipeline runs, runs on the build machine, as
[the README](../README.md#development) shows: stage 1 for every commit, stage 2
for a finished block, stage 3 the release tier, which boots the machines.

```sh
cargo xtask validate   # stage 1
cargo xtask test       # stage 2
cargo xtask publish    # stage 3
```

## 6. The Debian package

[`ci/package-check.sh`](../ci/package-check.sh) makes the release's package
and checks it, as the release tier's `package` stage does: out of the
programs built as in section 4 with the release's flags -- refused where
cargo would have to compile any of them again, so that the package holds
the very programs that were tested -- made twice, the second time in a
checkout and a target directory of their own, and the two the same bytes;
read with dpkg-deb, its fields, dependencies, owners, modes and dates;
the atomos Manual in it, every page of its desktop part with the search
index the page loads, its page of third-party notices, and every link of
it followed in the unpacked package, offline;
installed with `apt install` on a new Debian 13 that mmdebstrap lays in a
user namespace, used, and purged; and held to lintian.

```sh
ci/package-check.sh                    # the nightly of today, in target/package-check/checked
ci/package-check.sh <directory> <version>
```

It fetches Debian 13's packages from `deb.debian.org` for the machine it
installs on ([downloads](downloads.md)). The package alone, with no check
and the programs compiled where they are not built yet, is what
[`ci/release-package.sh`](../ci/release-package.sh) makes:

```sh
ci/release-package.sh --compile <directory> [<version>]
```

A package made so is the release's in all but what a release adds to it:
the stages that tested its programs, and the release key's signatures
([releases](releases.md)).

<!-- @generated by `cargo xtask build generated build-host` from atomos_engine::host::REQUIREMENTS, from here to the end; never edited by hand. -->

## 7. What the machine needs

What a machine needs to build images and to test them, each requirement with its id: what it holds the machine to, when it is judged besides by `atomos doctor --for build` or `--for test`, which judges every one, and what failing it does. A requirement that **refuses** stops what it is judged for, and makes the doctor exit 4; one that **warns** is said, and the doctor's exit code is not changed; one that **informs** says what the build does instead. A row another roadmap row builds keeps its id here, and is judged by nothing yet. The requirements of a machine atomos builds *for* are the image's own: [the requirements](requirements.md).

| Id | Holds the machine to | Judged | Failing it | What to do |
| --- | --- | --- | --- | --- |
| `build.not-root` | the build runs as an ordinary user: the sandbox's root would be this machine's | not yet: roadmap M15.55 | refuses | build as an ordinary user; `atomos install --image` writes as root what was built |
| `build.sandbox` | the build sandbox is set up once, every step of a run's in its order: the user namespace, the mapping, the overlay with `user.` attributes and file capabilities on the cache's file system, its own /sys, /dev and /proc, pivot_root, the capabilities taken, AppArmor's profile -- and the cache's file system keeps change times of 10 ms or finer; where it is not, a build finishes from the cache, and its first package step not in the cache is refused | before a build's first package step | refuses | do what the causes named say; where none is named, the step and the kernel's answer say what refused it, and docs/building.md's section 3 what the build machine needs |
| `build.subordinate-ids` | this user's subordinate ids, from the source /etc/nsswitch.conf names for `subid:`, are mapped by `newuidmap` and `newgidmap`, whose verdict is the one that counts (decision 0055) | before a build's first package step | informs | install `uidmap`, give the user a range of 65536 -- a local account by `usermod --add-subuids 100000-165535 --add-subgids 100000-165535 <user>`, an account from a directory through /etc/nsswitch.conf's `subid:` source (FreeIPA: `ipa subid-generate --owner <user>`, `subid: sss`) or a line above the directory's highest uidNumber -- and build from a process without no_new_privs; until then a package step runs only from the cache |
| `build.space` | the cache's file system has room for a first build: about 10 GB; below 2 GiB nothing is built | at every build's start | refuses | free room on the cache's file system, or put the cache on another with --cache or XDG_CACHE_HOME |
| `build.memory` | the memory available to the build -- the machine's, and its control group's `memory.max` -- holds a cold build's peak, 1.2 GB (measurement 0017) | at every build's start | warns | give the build more memory, or its control group a higher `memory.max` |
| `build.clock` | the kernel holds its clock synchronised: a build's version and the archive's signatures are judged by it | at every build's start | warns | run a time daemon -- chrony or systemd-timesyncd -- and let it synchronise the clock |
| `build.trust-store` | a store of trusted roots is readable, by which the archive's and the sources' servers are checked; without one a build is refused at its first fetch over HTTPS, by the fetch itself | by `atomos doctor` alone | refuses | install `ca-certificates`, or name a store with SSL_CERT_FILE |
| `build.network` | the archive answers, through the proxy the environment names where it names one -- a tunnel, never opened (Q-568) | by `atomos doctor` alone | warns | let this machine reach the archive, or name the proxy it reaches it through with https_proxy and http_proxy |
| `build.threads` | a build uses as many threads as its memory carries | not yet: roadmap M15.55 | warns | give the build more memory |
| `host.cpu` | the processor is x86-64-v3, the baseline everything atomos builds is compiled for (decision 0301) | by `atomos doctor` alone | warns | build on a processor of x86-64-v3 (2015 or later) |
| `test.kvm` | /dev/kvm opens for reading and writing: a test's machines run on this processor | at `atomos test`'s start | refuses | put the user in the group kvm; on a virtual machine, its host has to pass virtualisation through (nested); or, for a machine with no neighbour, test on QEMU's own clock, ATOMOS_TEST_CLOCK=virtual |
| `test.firmware` | QEMU with the module of the display a machine's screen is drawn through, the OVMF firmware built for Secure Boot with its variables, and swtpm with what manufactures its TPM are installed | at `atomos test`'s start | refuses | install the Debian packages named beside each file missing |
| `test.render-node` | a render node of this host's that the user may open for reading and writing, a GPU's or vgem's: the screens of a test's machines draw in 3D on it, as a machine's graphics unit draws, and nothing atomos ships draws on the processor (D-20261226-1715-2) | at `atomos test`'s start | refuses | put the user in the group render; where this host has no render node, load vgem, which Debian builds as a module: `modprobe vgem` as root, and a line `vgem` in a file of /etc/modules-load.d/ for every boot after; a kernel without DRM, as Debian's cloud kernel, has no vgem to load: boot Debian's generic kernel, linux-image-amd64 |
