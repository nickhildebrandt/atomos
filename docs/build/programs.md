# The image programs, built in a clean trixie environment

The programs a release puts beside the command line -- every one the
table of programs derives for it (`atomos_programs::beside`: the init, the
test daemon and each program a module runs, `atomos_engine::programs::shipped`
in the table's order) -- run inside the images atomos builds, linked dynamically
against Debian's libraries ([CONTRIBUTING.md §3](../../CONTRIBUTING.md#3-unsafe-and-the-no-c-policy),
[decision 0039](../decisions/0039-linked-against-debian.md)). Built on
whatever machine happens to compile them, they link whatever that machine
has. [Decision 0045](../decisions/0045-a-static-cli-and-image-programs-built-on-trixie.md)
says where they are built instead: **in a clean Debian 13 tree, made in a
user namespace, never against the host's libraries** -- debootstrap's and
mmdebstrap's way, with no virtual machine. This page is how
(`atomos_engine::programs`, roadmap M2.2).

Nothing of it is new machinery. The tree is laid as every image's root and
every [build facility](../decisions/0056-the-build-sandbox-a-central-facility.md)
environment is: [the packages](packages.md) resolved from the verified
indexes at a lock list's state, installed by dpkg in
[the build sandbox](sandbox.md), the subordinate ids mapped. What is
particular to the programs is what goes into that tree besides, and what
comes out.

## What a build is made of

| Input | Where it comes from | Held to |
| --- | --- | --- |
| **The environment** | Debian's root -- its essential and required packages -- with `build-essential`, `libssl-dev`, `libzstd-dev` and `zlib1g-dev` (Debian's Zstandard and zlib, which the updater, the feeds' fetcher and the journal's shipper link rather than compiling copies) and `pkgconf` installed into it (no `libpam0g-dev`: the login daemon alone links Linux-PAM, decision 0039; no `libdbus-1-dev`: no program of atomos links libdbus, decision 0150), by the package module's `apt::lay_environment` | The environment's lock list: the archive's state and every package by version and SHA-256, pinned under the name `programs`. Where the archive has moved on, its state is taken from snapshot.debian.org ([the lock list](packages.md#the-projects-lock-list)) |
| **Rust's toolchain** | `rustc`, `cargo` and `rust-std` for `x86_64-unknown-linux-gnu`, the release `rust-toolchain.toml` names, from `static.rust-lang.org`; their `bin/` and `lib/` where rustup lays a toolchain, `/rustup/toolchains/<release>-x86_64-unknown-linux-gnu` | The release's manifest, `channel-rust-<version>.toml`, by its detached signature, against the Rust project's release key, which atomos carries (`crates/atomos-engine/data/rust/release-key.asc`) and pins by the SHA-256 of its key packet, `53708a784e2f189c735ebaad3b86c082d564855a59f90318d905dcd52b79b7be` -- the key the Rust project names by its fingerprint `108F 6620 5EAE B0AA A8DD 5E1C 85AB 96E6 FA1B E5FE`, which a test holds it to ([Q-283](../QUESTIONS.md#settled)); each component to the SHA-256 the manifest names. A manifest of another release than the one asked for is refused |
| **The crates** | Every package `Cargo.lock` takes from crates.io -- every one, whatever platform it is for, as cargo resolves the whole graph -- from `static.crates.io`, laid as cargo's directory source where cargo itself unpacks crates.io's crates, `/cargo/registry/src/index.crates.io-1949cf8c6b5b557f` | Each `.crate` to the checksum `Cargo.lock` names. `Cargo.lock` is read by the workspace's one reader of it (`atomos-cargo`'s `lock`), on the reading of TOML cargo itself reads it with, so that no spelling hides a package from the crates fetched: a lock of a form other than 3 and 4, or a package without a crate's name and a version's form, is refused. A package from anywhere else -- a git repository, another registry -- is refused: nothing pins its bytes |
| **The source** | The workspace's `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.cargo/config.toml` and every file below the folders of the workspace's members, as its manifest names them -- `crates/` for atomos's -- but a name that begins with a dot; the manifest, the lock file and those folders laid at `/atomos`. Every other path the manifest names lies below one of them, or the build is refused, since cargo would read it from the machine that builds -- and the revision the tooling states it is: `ATOMOS_COMMIT` and `ATOMOS_COMMIT_DATE`, as `ci/revision.py` computes them with Git ([decision 0068](../decisions/0068-every-program-names-its-commit.md)). No repository is read. The manifest is read by `atomos_cargo::manifest`, so the members are those it lists by name: a root manifest that builds a package of its own, members named by a pattern (`crates/*`) and a `[patch]` or `[replace]` table are refused: the folders laid are the ones the members name, and another's code is a dependency as published or adopted, never patched in ([decision 0149](../decisions/0149-the-event-loop-adopted-from-calloop.md)) | A build stated no revision, or one with `-dirty`, is refused, unless uncommitted changes are allowed. The revision reaches the compile, where `atomos-version`'s build script holds it to its form and every program says it. A link is refused. One digest over every path read, its mode and its bytes, recorded with the revision |
| **The compile's settings** | What of `.cargo/config.toml` may reach the compile: `[target.x86_64-unknown-linux-gnu] rustflags` as pairs of `-C` and `target-cpu=`, and `[env] CFLAGS_x86_64_unknown_linux_gnu` of `-march=` and `-mtune=` -- the processor (§5), and nothing else. The processor named is the baseline, `x86-64-v3` (`atomos_hardware::level::BASELINE`), for both compilers, and nothing beside it but the tuning: another processor, a `target-feature` that adds or takes away an instruction set, or a compiler told no processor fails the build, naming the line or the compiler ([decision 0301](../decisions/0301-x86-64-v3-the-processor-baseline.md)) | Read strictly by the one reader of Cargo's configuration (`atomos-cargo`'s `configuration`), held to the baseline the build hands it -- the CI's deps stage holds every such file of the repository to its keys and their forms -- any other line refused naming it: cargo never reads the workspace's file (it runs from `/`, and the file is not laid), so a `rustc-wrapper`, a linker, a source or a variable written there cannot reach the compile. What is allowed is written into cargo's home's `config.toml`, the one configuration cargo reads, beside atomos's directory source and `offline = true` |

Every download is kept in the store's `blobs/` by its SHA-256 and every
package in `packages/pool/`, so a second build fetches nothing it has
([what atomos downloads](../downloads.md#when-the-image-programs-are-built)).

## How it runs

The stages, each with its limit
([decision 0051](../decisions/0051-every-step-has-a-time-limit.md)), in
the order a caller shows them:

1. **Read the workspace**: refused at once where atomos runs as the
   machine's root; the revision stated, the workspace's files,
   `rust-toolchain.toml`'s release,
   `Cargo.lock`'s crates and `.cargo/config.toml`'s settings -- and whether
   the sandbox can be made. A workspace that cannot be built is said before
   anything is fetched.
2. **Verify signed Debian archive release**, 3. **read package
   indexes** and 4. **lay the Debian environment, or take it from the
   store**: a [Debian environment](packages.md#a-debian-environment-the-root-as-a-function-of-its-inputs)
   of the `required` variant every image's root is, with the compiler, the
   linker, `pkgconf` and the libraries' development files named -- kept
   under the key of its packages, so that a second build lays nothing --
   then held to its lock list: one held to it (for what is published)
   installs nothing it does not pin, and one that keeps it pins what the
   environment holds.
5. **Fetch Rust's toolchain** and 6. **the crates**, and lay them, the
   source and cargo's configuration into the environment.
7. **Compile**: the environment is asked `/proc/self/uid_map` and
   `/proc/self/gid_map` first, and a map any of whose ranges outside the
   namespace holds id 0 is refused -- the compile runs as root of a
   namespace of its own, never as the machine's. (Inside a namespace that
   itself maps the outer machine's root, this refuses too: from inside, the
   two cannot be told apart.) Then, fixed in the code, no shell:

   ```text
   /rustup/toolchains/<release>-x86_64-unknown-linux-gnu/bin/cargo build \
       --release --locked --offline --manifest-path /atomos/Cargo.toml \
       --package <each program of the table's set, in its order>
   /usr/bin/install -D -m 0755 -t /usr/src/atomos-programs <each program>
   /usr/bin/rm -rf /atomos /cargo /rustup
   ```

   from `/`, with `PATH`, `HOME`, `CARGO_HOME` (`/cargo`),
   `CARGO_TARGET_DIR` (`/atomos/target`), one locale and nothing that
   colours, `ATOMOS_COMMIT` and `ATOMOS_COMMIT_DATE` as they were
   stated, and `SOURCE_DATE_EPOCH` the archive's state's
   ([Q-277](../QUESTIONS.md#settled)), as every program in the sandbox is
   given. No network: everything was fetched before, by the build, and
   held to its hash. Everything the compile was given and made but the
   programs is taken away inside the sandbox, so what comes back is the
   programs.
8. **Check what each program links**: its loader and every library it
   needs, and theirs, as the loader would find them in the tree it was
   built in. The environment is the only root the compile ever saw, so a
   library of the machine that builds cannot be linked; a program that
   names one the environment lacks is refused all the same. The search is
   glibc's, read by atomos's one ELF reader (`atomos_image::elf`): the
   libraries already loaded, the `DT_RPATH` of every object above (where
   the asking one has no `DT_RUNPATH`), its own `DT_RUNPATH` with
   `$ORIGIN` its directory, then glibc's trusted directories in glibc's
   order. What only the running machine decides -- a relative entry,
   `$LIB` or `$PLATFORM`, a copy for a processor level under
   `glibc-hwcaps` -- is refused rather than guessed.

## Reproducible

Every path the compile sees is the same in every build, the toolchain and
the crates are the same bytes, and the environment is the lock list's: so
two builds of the same workspace, toolchain and lock list make the same
programs, byte for byte.

**One path scheme for every build of the release programs.** rustc writes
the path of every source file into the programs' panic locations.
`crates/atomos-engine/data/release-paths` names where a release's programs
are built -- the checkout at `/atomos`, cargo's home at `/cargo`, rustup's
at `/rustup` -- and both ways of building them read it: `ci/release-flags.sh`
remaps a build machine's own places to those paths (`--remap-path-prefix`)
for the effect stage and the release step, and this build lays the
workspace, cargo's home with the crates and the toolchain at those very
paths, so nothing needs remapping. A crate's file is
`/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/<crate>-<version>/...`
in both, a workspace file `crates/...`, a build script's output below
`/atomos/target`. cargo keeps `RUSTFLAGS` out of `-C metadata` (measured
with 1.100.1: two remaps, the same bytes), so the remap flags themselves
change nothing. Whether the two builds then agree byte for byte -- the
build machine links its own C libraries and linker, the environment
Debian's at the lock list's state -- is for the comparison of M2.8 to
measure. The network test
`crates/atomos-modules/tests/programs_built.rs` builds every one of them
twice -- the second time held to the lock list the first left, in a store,
a sandbox and a pool of its own -- and compares every byte; it asks
`readelf` that every library a program needs is one the environment holds,
that none carries a search path of its own, and that each starts by
Debian's loader; it asks `objdump` that every program holds instructions
only x86-64-v3 has (BMI2's), which shows that `.cargo/config.toml`'s flags
reached the compile; and that no program names this checkout's place or
the home of whoever built it, and each names its crates below `/cargo`.
The offline test `crates/atomos-engine/tests/programs.rs`, whose stand-in
cargo writes what it was given after every program it makes, holds the
compile to its inputs: the flags in cargo's home and nowhere else, the
archive's date as `SOURCE_DATE_EPOCH`, the revision stated, the paths,
nothing of the workspace a build does not read, and the same again from
the lock list. The network test also finds the revision its run was
stated in every program. Reproducibility across two machines, and with the path,
user, time and cores changed on purpose, is
[M2.8 and M2.10](../planning/roadmap.md#m2----releases).

## The entry point

`atomos_engine::programs::build` takes the workspace, the lock list and
how it is taken, where the toolchain and the crates come from, and the
means to fetch, keep, run and lay with: the registry, the store, a build
sandbox with a place for packages, a download, `atomos_modules::apt::lay_environment`
-- which the engine cannot name (§5) -- and whoever watches the stages. It
answers the programs, what each links, the toolchain's release and
manifest digest, the source -- the revision stated and the digest of what
was read -- every package of the environment, the namespace's maps of ids,
the lock list as it leaves it, and what it has to say. The revision is the
caller's to state, as the tooling computes it, and whether a tree not
stated clean is built is the caller's to say (`Uncommitted`): a release
builds a commit stated clean.

**A clean statement and a clean tree.** `ci/revision.py` states a tree
clean where Git's index is the commit and no file Git does not ignore is
untracked; a file Git ignores may still lie in it, and a build reads every
file below `crates/` but a dot-named one. A release therefore builds from
a checkout of the commit (`ci/revision.py witness`, or a fresh clone),
which holds no such file; the digest recorded beside the revision says
what was read either way.

The sandbox's inside is the calling binary under a hidden argument, as for
every build. Nothing calls the entry point yet: the release is a Debian
package made of the programs the effect stage built
([decision 0069](../decisions/0069-a-debian-package-for-debian-13.md),
which superseded `cargo xtask dist`, M2.3); which caller takes these
programs into it, and where the environment's lock list is kept and when it
is raised, are open.

## Related

- [Decision 0045](../decisions/0045-a-static-cli-and-image-programs-built-on-trixie.md)
  -- why the image programs are built this way, and the host CLI not.
- [The build sandbox](sandbox.md) -- where the compile runs.
- [The packages](packages.md) -- how the environment's are chosen and kept.
- [CONTRIBUTING.md §15](../../CONTRIBUTING.md#15-exceptions) -- the
  eleventh exception, under which a foreign build system runs.
