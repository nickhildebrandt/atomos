# The image programs, and where they are built

The programs a release puts beside the command line -- every one the
table of programs derives for it (`atomos_programs::beside`: the init, the
test daemon and each program a module runs) -- run inside the images
atomos builds, linked dynamically against the libraries the image holds
([CONTRIBUTING.md §3](../../CONTRIBUTING.md#3-unsafe-and-the-no-c-policy),
[decision 0039](../decisions/0039-linked-against-debian.md)). Built on
whatever machine happens to compile them, they link whatever that machine
has. [Decision 0045](../decisions/0045-a-static-cli-and-image-programs-built-on-trixie.md)
says where they are built instead: **in a clean environment, never
against the build machine's libraries**, with Rust's toolchain held to the
Rust project's release key ([Q-283](../QUESTIONS.md#settled),
REQ-SIGN-34).

## Today

The effect stage builds them with the build machine's cargo, and the
release packs those very bytes ([decision 0069](../decisions/0069-a-debian-package-for-debian-13.md),
`ci/package-check.sh`). What holds them there:

- **One path scheme.** rustc writes the path of every source file into the
  programs' panic locations. `crates/atomos-engine/data/release-paths`
  names where a release's programs are built -- the checkout at `/atomos`,
  cargo's home at `/cargo`, rustup's at `/rustup` -- and
  `cargo xtask build programs` remaps the build machine's own places to
  those paths (`--remap-path-prefix`), so that no program carries the checkout's
  place or the home of whoever built it.
- **The revision.** Every build made with those arguments states the
  revision `ci/revision.py` computes ([decision 0068](../decisions/0068-every-program-names-its-commit.md)),
  and `atomos-version`'s build script holds it to its form.
- **The processor.** `.cargo/config.toml` names the baseline, x86-64-v3,
  for both compilers ([decision 0301](../decisions/0301-x86-64-v3-the-processor-baseline.md)),
  held by the repository's rules (`atomos-conformance`) and by the deps
  stage's one reader of Cargo's configuration.
- **Reproducible on one machine.** The release tier's `package` stage
  makes the package a second time, in a second checkout at another path,
  on half the cores, in another time zone and locale, and holds the two to
  the same bytes (`ci/package-check.sh`,
  [decision 0115](../decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)).
- **What each program links, in the image.** Every program's `DT_NEEDED`
  and interpreter is an edge the image's composition holds to what the
  image has ([decision 0264](../decisions/0264-one-composition-model-for-everything-an-image-ships.md),
  `atomos_engine::edges`), and the effect tests run them on the machines.

## What is owed

The clean environment and the toolchain's release key are the base line's
Cargo recipe's to meet (roadmap M2.2, on the toolchain recipe of M24.5):
the programs built once, in the build sandbox, against the line's own
libraries and the [sysroot](sysroot.md), with Rust's toolchain taken only
through its signed manifest. Until it is built, REQ-SIGN-34 is not met.

Decision 0045's own builder, `atomos_engine::programs`, which built the
programs in a Debian root laid in the build sandbox, is removed
(2026-12-26): no command ran it, the exit from Debian
([decision 0300](../decisions/0300-the-exit-from-debian.md)) removes the
root it was built on, its environment held no sysroot, and its successor is
that recipe, one way. Its network test built the programs twice and
compared them byte for byte in a fresh store, held every library a program
needs to the environment, found x86-64-v3's instructions in every program
and the revision stated; what the package stage and the image's edges do
not prove of these -- the clean environment, a build in a fresh sandbox
with no cache, the processor's instructions found in the programs -- the
recipe is to prove. Its reader of a Rust release,
`atomos_engine::programs::toolchain`, with the release key it holds a
release's manifest to, stays: `atomos-manual-build`'s `rust-release verify`
believes a release of Rust's by it for the CI's toolchain snapshot (roadmap
M0.279), and the recipe will take the toolchain through it.

## Related

- [Decision 0045](../decisions/0045-a-static-cli-and-image-programs-built-on-trixie.md)
  -- why the image programs are built this way, and the host CLI not.
- [The sysroot](sysroot.md) -- what atomos's programs link against.
- [The build sandbox](sandbox.md) -- where a recipe's build runs.
