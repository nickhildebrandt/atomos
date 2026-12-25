# Building atomos from source

A release is a Debian package for Debian 13 (trixie) on amd64, the one
system atomos supports until 1.0
([decision 0069](decisions/0069-a-debian-package-for-debian-13.md)), and
[releases](releases.md) says how to check and install one. This page is
the other way to have atomos: built from its source, on the machine that
builds and tests it -- the build machine of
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
cargo xtask setup --check         # what is missing, only said
cargo xtask setup --for package   # only what building and packaging needs
```

It looks first and changes nothing where nothing is missing. What needs
root -- the Debian packages, Vale, the subordinate IDs and vhost-net --
it asks for once, through `sudo`, by running
[`ci/host-setup.sh`](../ci/host-setup.sh); the tools cargo installs it
installs as the person, at the version the list pins. A device only the
machine can offer -- KVM, vhost-net -- it says where it is missing, and the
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
  oracles compare with, chromium, and socat, which relays a test
  machine's connections to its update server;
- what makes and checks the package: dpkg-dev, mmdebstrap, xz-utils, and
  cargo-deb at the version the package is held to, compiled in the checkout
  by the pinned release of Rust into the user's cargo;
- the checks' own cargo tools, at the versions they are held to and
  installed the same way: cargo-deny, cargo-audit, cargo-machete,
  cargo-llvm-cov and cargo-afl with the AFL++ it builds -- a check whose
  tool is missing fails rather than skips
  ([CONTRIBUTING §10](../CONTRIBUTING.md#nothing-disables-itself-silently));
  and busybox, the root the sandbox's and the policy's tests run in;
- the kernel's vhost-net for the user at the seat, given with acl's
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

atomos is the command line and the programs it puts into images or starts
beside them -- `atomos-init`, `atomos-testd`, `atomos-keyring` and the
rest. The command line finds each in the directory it is in itself, so
they are built together. Which they are is written once: the one table of
atomos's programs (`crates/atomos-programs/programs.tsv`, derived from what
each crate declares) puts each beside the command line, and the CI's
driver reads them with it into the release set,
`crates/atomos-epoch/data/release-set.tsv` (`cargo xtask features
regenerate`), whose command line and programs beside it the Debian
package's assets are held to; `release_programs` reads them from there
(below), so this page names them by that list rather than by a copy of it.
Where the set cannot be read, `release_programs` refuses, and the build
stops there rather than build the whole workspace in its place:

```sh
(
    set -e
    . ci/release-flags.sh
    shipped="$(release_programs "$PWD")"
    packages=()
    while read -r package _; do packages+=(-p "$package"); done <<<"$shipped"
    cargo build --locked --release "${packages[@]}"
    target/release/atomos --version
)
```

The [README](../README.md)'s build command spells the same packages out,
and its check holds them to that list.

`--locked` builds with the dependencies `Cargo.lock` pins and nothing newer.
The programs are in `target/release`, beside each other, and run from there;
nothing is installed.

**What they say they are.** Every program names its version and the commit
it was built from ([decision 0068](decisions/0068-every-program-names-its-commit.md)),
`-dirty` after it where the tree was not shown to be that commit. The build
reads no repository: the commit and its day are stated to it in
`ATOMOS_COMMIT` and `ATOMOS_COMMIT_DATE`, which `ci/revision.py` computes
from the checkout with Git itself:

```sh
$ python3 ci/revision.py .
ATOMOS_COMMIT=7d6ca9a5fba5136ca01cf9e01841ccc61f334bbf
ATOMOS_COMMIT_DATE=2026-12-13
```

Built as above, with neither stated, the programs say `(unknown)` in place
of the commit, and `--from-record` holds no build to one of them, nor does
`atomos __manual` write pages it could not date. The pipeline, the Debian
package and the release build below state the two; to state them for a
build by hand, `env $(python3 ci/revision.py .) cargo build ...`. Builds with
and without them in one `target/` compile the programs anew at each switch.
`ci/revision.py` refuses an `ATOMOS_COMMIT` or `ATOMOS_COMMIT_DATE` already
set that says otherwise, so that a value left in a shell never names a build.
It states only the top of a working tree of its own repository: a source
archive unpacked inside another checkout has no revision, and is refused
rather than stated as that checkout's commit.
`-dirty` is exact: every tracked file's bytes, kind and owner's executable bit
are held to the commit whatever the clone's configuration or attributes
say, and a file nobody added that the repository does not ignore counts.

**The release's bytes.** A release is built with the flags of
[`ci/release-flags.sh`](../ci/release-flags.sh) besides: the checkout's
path, cargo's and rustup's written as neutral ones, so that no program
carries the place it was built in or the builder's account, and the
revision stated, which `release_build_config` computes as `ci/revision.py`
does and hands cargo as `--config env.ATOMOS_COMMIT` and
`--config env.ATOMOS_COMMIT_DATE`, and the compiler, as `rustc -vV` names
its release and its commit, as `--config env.ATOMOS_TOOLCHAIN`: the record
of every image those programs build names it, and a build from a record
refuses an atomos built with another (Q-328). Built with them,
the same commit gives the same programs wherever it is checked out, which
the package's check holds it to (section 6). What a release builds in its
one cargo invocation is the release set: the command line and the programs
the Debian package puts beside it in `/usr/lib/atomos`, which
`release_programs` prints, a package and a program a line, the acceptance
tests hand every command they run and the release step packs; the tools it
is made with (`release_tools`); and the atomos Desktop's programs of the
release profile. `release_package_arguments` prints the cargo arguments that
name the set's packages, a `-p` and a package a line, which the effect stage
and the release step both hand cargo, adding none. Cargo unifies features
across one invocation, so the set is a build root of its own: the driver
records what cargo resolves for exactly these packages as the root
`release` of the cache epochs' resolved features ([decision
0159](decisions/0159-the-dependency-model-s-engine.md), §13 of
CONTRIBUTING), and a feature one of them turns on beneath an epoch moves
that epoch:

```sh
(
    set -e
    . ci/release-flags.sh
    configured="$(release_build_config "$PWD")"
    mapfile -t release_config <<<"$configured"
    built="$(release_package_arguments "$PWD")"
    mapfile -t packages <<<"$built"
    cargo build --locked --release "${release_config[@]}" "${packages[@]}"
    release_lay "$PWD" "$PWD/target" "${release_config[@]}"
)
```

Each step stops the build where the one before it refused: a revision
`ci/revision.py` will not state, or a set `release_package_arguments` cannot
read.

`release_lay` lays beside the programs, in `target/release`, every list a
release lays there: each line of `release_lists`, a directory and the
step that lays it, in that order -- the manual, the desktop and the
crates' lists below -- each step handed the checkout, the target
directory and the release's cargo arguments. It first removes every list
an earlier run laid, so that each list there is this run's; it then
refuses a target directory where a tool of `release_tools` is not built,
before any step runs, and stops at the first step that fails or leaves no
directory, naming the list: neither that list -- what its step wrote before
it failed goes -- nor any after it is there. It is the one way the lists are laid -- by the effect
stage, the machines' coverage, the release step and a working copy --
so a list added is a line of `release_lists`, which atomos-cli's
`tests/released.rs` holds to the directories the Debian package takes
from `target/release`, and to the acceptance tests' table of the trees
they hand every command by an option of each one's name, `--manual` and
`--desktop` (`tests/common/released.rs`'s `TREES`).

`release_tools` names what a release is made with and never ships -- each
package that declares `host = "release-tool"` in its
`[package.metadata.atomos]`, `atomos-manual-build` -- built the same way; `release_manual` builds the atomos
Manual's HTML with it into `target/release/manual`, beside the programs,
its diagrams drawn by Graphviz first. `atomos` takes the manual from there
for every image with a desktop session, whose apps' Help opens it
([the desktop module](modules/desktop.md)), and the release step packs it.

`release_desktop_programs` names the atomos Desktop's programs, each with
the directory it goes in -- the programs of the Desktop root's closure,
which `atomos_programs::desktop()` derives from the table of programs
(`crates/atomos-programs/programs.tsv`): its internal programs (the
compositor, the wake broker `atomos-wake`, the Clocks' alarm service
`atomos-clocks-alarms`, the Secret Service `atomos-secret-service`, the
grant of realtime scheduling `atomos-realtime`, the session manager
`atomos-session-manager`, the search service `atomos-search` and the feed
of a home's changes `atomos-search-feed`) in
`usr/lib/atomos`, the helpers apps start (Files's `atomos-files-thumbnailer`
and the Archive Manager's `atomos-archive-reader`) in `usr/libexec/atomos`,
and every app of the kit in `usr/bin` -- and the cargo profile it is built with: `release`, built the
same way, for every one but the compositor, which is built with
`release-compositor`, `release` that unwinds, so that a client whose
request fails a handler is ended alone while every other client goes on
(the program says so at its start, before its serving line); a panic strategy is a profile's,
never a package's, and every other program keeps `release`'s abort.
`release_desktop` builds the compositor with the flags `release_lay` hands it, then
gathers them all with `atomos-manual-build desktop build` into
`target/release/desktop`, a tree rooted as an image is, with each app's
desktop entry with its translations merged in as `msgfmt --desktop`
merges them, its message catalogues, its icons and its settings schema,
all written by atomos's own code (decision 0105); then GLib's
`glib-compile-schemas` compiles the
schemas, the one program the tree needs. `atomos` lays the tree into every
image with a desktop session, and the release step packs it into
`/usr/lib/atomos/desktop`.

`release_crates` writes, for each of those programs, the crates it is built
from into `target/release/crates`, one file a program: `cargo tree` over the
packages of each cargo invocation the release builds -- the release set's in
the one of the release profile, the Desktop's of each other profile in one of
its own -- whose features cargo unifies as that invocation builds them, for
its platform, along normal dependencies,
each crate of crates.io with the SHA-256 the lock pins and its scope
(`excluded` for what only a procedural macro brings in). `atomos` reads the
list beside each program it lays into an image and names its crates in the
image's bill of materials ([the bill of
materials](build/manifest.md#the-bill-of-materials)); the release step packs
them into `/usr/lib/atomos/crates`. A program a working copy's `cargo build`
made has no list until `release_lay` lays one, and its bill says its
crates are not known.

## 5. The checks

Everything the pipeline runs, runs on the build machine, as
[the README](../README.md#development) shows: stage 1 for every commit, stage 2
for a finished block, stage 3 the release tier, which boots the machines.

```sh
cargo xtask ci                  # stage 1
cargo xtask ci --tier feature   # stage 2
cargo xtask ci --tier release   # stage 3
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

<!-- @generated by `cargo xtask generate build-host` from atomos_engine::host::REQUIREMENTS, from here to the end; never edited by hand. -->

## 7. What the machine needs

What a machine needs to build images and to test them, each requirement with its id: what it holds the machine to, when it is judged besides by `atomos doctor --for build` or `--for test`, which judges every one, and what failing it does. A requirement that **refuses** stops what it is judged for, and makes the doctor exit 4; one that **warns** is said, and the doctor's exit code is not changed; one that **informs** says what the build does instead. A row another roadmap row builds keeps its id here, and is judged by nothing yet. The requirements of a machine atomos builds *for* are the image's own: [the requirements](requirements.md).

| Id | Holds the machine to | Judged | Failing it | What to do |
| --- | --- | --- | --- | --- |
| `build.not-root` | the build runs as an ordinary user: the sandbox's root would be this machine's | not yet: roadmap M15.55 | refuses | build as an ordinary user; `atomos install --image` writes as root what was built |
| `build.sandbox` | the build sandbox is set up once, every step of a run's in its order: the user namespace, the mapping, the overlay with `user.` attributes and file capabilities on the cache's file system, its own /sys, /dev and /proc, pivot_root, the capabilities taken, AppArmor's profile -- and the cache's file system keeps change times of 10 ms or finer; where it is not, a build finishes from the cache, and its first package step not in the cache is refused | before a build's first package step | refuses | do what the causes named say; where none is named, the step and the kernel's answer say what refused it, and docs/building.md's section 3 what the build machine needs |
| `build.subordinate-ids` | this user's subordinate ids are mapped by `newuidmap` and `newgidmap`, whose verdict is the one that counts (decision 0055) | before a build's first package step | informs | install `uidmap`, give the user a range of 65536 (`usermod --add-subuids 100000-165535 --add-subgids 100000-165535 <user>`) and build from a process without no_new_privs; until then a package step runs only from the cache |
| `build.space` | the cache's file system has room for a first build: about 10 GB; below 2 GiB nothing is built | at every build's start | refuses | free room on the cache's file system, or put the cache on another with --cache or XDG_CACHE_HOME |
| `build.memory` | the memory available to the build -- the machine's, and its control group's `memory.max` -- holds a cold build's peak, 1.2 GB (measurement 0017) | at every build's start | warns | give the build more memory, or its control group a higher `memory.max` |
| `build.clock` | the kernel holds its clock synchronised: a build's version and the archive's signatures are judged by it | at every build's start | warns | run a time daemon -- chrony or systemd-timesyncd -- and let it synchronise the clock |
| `build.trust-store` | a store of trusted roots is readable, by which the archive's and the sources' servers are checked; without one a build is refused at its first fetch over HTTPS, by the fetch itself | by `atomos doctor` alone | refuses | install `ca-certificates`, or name a store with SSL_CERT_FILE |
| `build.network` | the archive answers, through the proxy the environment names where it names one -- a tunnel, never opened (Q-568) | by `atomos doctor` alone | warns | let this machine reach the archive, or name the proxy it reaches it through with https_proxy and http_proxy |
| `build.threads` | a build uses as many threads as its memory carries | not yet: roadmap M15.55 | warns | give the build more memory |
| `build.vm-kvm` | /dev/kvm opens, for the build's own throwaway machine | not yet: roadmap M15.43 | refuses | give the user KVM: the group kvm |
| `host.cpu` | the processor is x86-64-v3, the baseline everything atomos builds is compiled for (decision 0301) | by `atomos doctor` alone | warns | build on a processor of x86-64-v3 (2015 or later) |
| `test.kvm` | /dev/kvm opens for reading and writing: a test's machines run on this processor | at `atomos test`'s start | refuses | put the user in the group kvm; on a virtual machine, its host has to pass virtualisation through (nested); or test on QEMU's own clock, ATOMOS_TEST_CLOCK=virtual |
| `test.firmware` | QEMU, the OVMF firmware built for Secure Boot with its variables, and swtpm with what manufactures its TPM are installed | at `atomos test`'s start | refuses | install the Debian packages named beside each file missing |
