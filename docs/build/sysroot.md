# The sysroot: what atomos's programs link against

A program of atomos's that calls a C library atomos builds itself -- the
first is `libzfs`, OpenZFS's userland -- links against **atomos's sysroot**,
never against a package the machine that compiles happens to have
installed. The sysroot is a directory beneath the workspace,
`target/sysroot`, whatever target directory cargo builds into
(`CARGO_TARGET_DIR`), that holds the headers, the shared libraries with
their links, and the pkg-config files of each component (roadmap M24.8,
`atomos-sysroot`). A component comes from the
[build facility](../decisions/0056-the-build-sandbox-a-central-facility.md),
by the step an image's build runs: the same recipe, release, source pin,
signature and switches -- or, for a library of the base line, from the
line's own recipes (below, "A component of the base line's recipes").

What that makes the same, and what not yet: a component's result is kept
under a key of everything it is built from, the packages of its
environment among them. The sysroot's environment is held to its own lock
list, `ci/sysroot.lock`; an image's to its project's. Where the two give
the same packages, the key is one, and so is the result -- a test holds
the image's step and the sysroot's to one key there, and to two where a
package differs. Where they differ, the image's OpenZFS is a build of its
own, of the same source and switches, whose bytes are not held to the
sysroot's pin. That every image ships the very bytes a program was linked
against waits for a release that builds each component once and every
image takes it (roadmap M24.4).

## What it holds

| Component | Its pin | Laid from |
| --- | --- | --- |
| OpenZFS's userland | `crates/atomos-sysroot/data/openzfs.pin` | The `zfs` module's userland half, `atomos_modules::zfs::userland`: `--with-config=user`, built once for every kernel, by the very key an image's build of OpenZFS keeps it under ([the recipe](../modules/zfs.md#the-recipe)) |
| libpq, PostgreSQL 17's client library | `crates/atomos-sysroot/data/libpq.pin` | Debian's packages of it, libpq-dev and libpq5 of the release the pin names, installed by the apt module into an environment of their own as every image's packages are, and of them the files dpkg lists for the two (`atomos-manual-build`'s `packaged`; decision 0422) |

The sysroot takes from each result only what a compile and a link read.
It takes `usr/include/**`, each `lib*.so` and `lib*.so.*` directly under
`usr/lib/x86_64-linux-gnu` or `usr/lib`, and the `pkgconfig/*.pc` files
of either. Debian's layout, OpenZFS's, is multiarch; the base line's is
`usr/lib`, since its system is one architecture's. A library is looked up
in the multiarch directory first.
It takes no program, no static archive and no libtool file: atomos links
dynamically, one copy of each library ([CONTRIBUTING.md §3](../../CONTRIBUTING.md#3-unsafe-and-the-no-c-policy)).

A pin lists every path a component lays. A file is listed with its mode
and SHA-256, and a link with its target. The paths are sorted and each
appears once, and none leads out of the sysroot. Before them, after the
component's line, the pin names the step key the build facility built the
component under: the address its result is kept under in the store, a
digest of everything it is built from -- the recipe's module and the code
it reaches, the release, its source and switches, its environment's
packages:

```text
component openzfs 2.4.5
key <64 hexadecimal digits>
file usr/include/libzfs/libzfs.h 0644 <64 hexadecimal digits>
link usr/lib/x86_64-linux-gnu/libzfs.so libzfs.so.7.0.0
```

The reader is strict, and a fuzz target (`read_sysroot_pin`) holds it to
that. The pin is written by `cargo xtask sysroot update` and never edited by
hand.

The environments the components are built in are pinned too, by
`ci/sysroot.lock`. That file is a lock list like a project's: the archive's
state, and each package by version and SHA-256, under each component's
name, `sysroot-openzfs`.
A laying holds the build to it, so two machines lay the same bytes.

## How it is laid

```console
$ cargo xtask build sysroot      # laid where it is not its pins; else left as it is
$ cargo xtask validate sysroot   # says whether it is its pins; lays nothing (atomos-sysroot-check)
$ cargo xtask sysroot update     # builds anew, writes the pins and the lock list, lays
```

No one runs these by hand. The commands that need the sysroot lay it
themselves:

- **`cargo xtask setup`** checks it, and lays it where it is not its pins,
  with the host's tools, for every stage that compiles; `cargo xtask
  doctor` only checks it.
- **`cargo xtask validate`**, **`test`** and **`publish`** do the same
  before the first job of a stage that compiles, on every machine, the
  gates' VMs among them, and before the first job of a run whose `deps`
  stage generates a binding of the sysroot's again -- where the change
  moved what that binding is generated from. The job itself only asks
  the sysroot: a laying's build in a job's time would make stage 1's
  `deps` slow enough to be run again (decision 0358), and would take the
  processor from the jobs beside it
  ([measurement 0531](../measurements/0531-stage-one-on-a-large-fold.md)).
  The run holds the check to 30 minutes and the laying to 60, and keeps
  what they spent of the processor and the clock as a line of its own in
  its events (`"event":"sysroot"`) and a note of its times, never a
  job's and never counted against stage 1's bound. A sysroot that cannot
  be laid, or a program past its deadline, starts no job. A sysroot the
  job still finds not its pins fails it, naming the run's laying at fault.
- **`cargo xtask build binding`** holds it the same way, within the same
  deadlines, before it writes a binding of the sysroot's, and writes
  nothing over one it could not lay.
- **`cargo xtask build release`**: a rebuild lays its checkout's own
  sysroot first, in the same surroundings, before it compiles. It never
  inherits the caller's `ATOMOS_SYSROOT`, so the commit's own pins decide.
- **`ci/package-check.sh`** does the same in the second checkout, whose
  package it holds to the first's bytes.

The check is a program of its own, `atomos-sysroot-check`, on the
sysroot's own crate, `atomos-sysroot` -- a library alone, so that a build
script may link it -- and on nothing heavier: the driver links no
cryptography of its own, and a sysroot already laid should not cost the
build of the program that lays one. That program, `atomos-manual-build`, links the
build facility: run through cargo in a target directory of its own, its
check took 40.7 s on a 64-core build VM, the check's own crate 6.5 s; in
one built before, 0.28 to 0.37 s against 0.19 to 0.21 s; the check alone,
the program started directly, 19 to 25 ms
([measurement 0230](../measurements/0230-the-sysroot-s-check.md)).

A sysroot that is already its pins is left as it is. Otherwise each
component laid as its pin is carried over as it is, and each other is
taken from this user's store, `$XDG_CACHE_HOME/atomos` (the one `atomos
build` keeps its results in), or built there in the build sandbox: a
store is needed only then. OpenZFS's userland took 1 min 47 s to 2 min
cold. Whatever is built is held
to the pins before anything is written, and a different build is refused
for what it is; the sysroot already laid is kept. Different bytes made
under the pin's own step key are a build that is not reproducible: the
refusal names the first file that differs, says so, and says that the
recipe needs mending before it is pinned anew. Different bytes made under
another key mean that the recipe, the code of its module included, has
changed since the pin was made: the pin is of an older recipe, and the
refusal names both keys and says that `cargo xtask sysroot update` makes it
anew. The pin's own bytes made under another key are laid: the key moves
with every change of the code the recipe's module reaches, a moved
comment included, and the bytes only with what the build reads. The
bytes compared are always those of the step key of the checkout at hand:
the store is asked under the key the recipe computes, never under the
pin's, so a recipe that changed is built once under its own key and
compared, and the pin's bytes kept under the pin's key never stand in for
it. A sysroot already laid as its pins is not built again. So a
build that is not reproducible is told as such only under the pin's own
key: on a machine whose store keeps that key's result, or from a checkout
of the pin's own commit.
A new sysroot is written beside the old one and checked; then the old one
is moved aside, the new one renamed into its place, and the old one
removed. One laying runs at a time: a second waits on the first's lock,
`target/sysroot.lock`.

## How a crate links against it

A crate that links a library of the sysroot has a build script that says
to cargo what `atomos_sysroot::link` gives it, with `atomos-sysroot` as
its build dependency:

```rust
fn main() {
    for line in atomos_sysroot::link(&["zfs", "zfs_core", "nvpair"], std::env::var_os) {
        println!("{line}");
    }
}
```

`link` reads `ATOMOS_SYSROOT`, which `.cargo/config.toml` sets for every
compile, and holds every file of every component to its pin. It then makes
a directory in the build script's `OUT_DIR` that holds a link to each
library the pins name, by the names the loader asks for, and nothing else.
Each library a crate links is given to the linker by its pinned file's
own name, `libzfs-<SHA-256>.so`, which no other directory holds:
`rustc-link-lib=dylib:+verbatim=libzfs-<SHA-256>.so`, which rustc hands
the linker as `-l:libzfs-<SHA-256>.so`. A library of the host by the same
name -- `libzfs.so`, even with the same soname -- is never taken, whatever
directory another crate's build script adds to the search and in whatever
order. The linker drops a library a program calls nothing of
(`--as-needed`). A test builds a host `libzfs_core.so` with another
soname, searched *before* the sysroot's directory, has rustc link a
program as cargo hands it the build script's lines, and finds the
sysroot's soname recorded in the program; the same link by the plain name
takes the host's (the breaker).

`atomos-zfs` is the one crate that links OpenZFS's libraries
(`links = "zfs"`), and the program `atomos-pools` links them through it;
the build side -- `atomos-cli`, `atomos-engine`, `atomos-image`, and
`atomos-manual-build`, which `cargo xtask build sysroot` itself builds --
links `atomos-pools-model`, the program's half that links no ZFS, so that
laying the sysroot never needs the sysroot.

Cargo puts a search directory inside the target directory on the library
path of `cargo test` and `cargo run`, so a test or a program it starts runs
with the same libraries. Nothing is written into the binaries: no `RUNPATH`
reaches a program an image ships, which finds the libraries where the
image's own package put them.

A sysroot that is missing, not laid, or one byte off its pins ends the
build with one sentence, which cargo prefixes with the crate's name and
follows with its own line that the script logged an error:

```text
error: atomos-zfs@0.1.0: the sysroot cannot be linked against: <what is wrong>; `cargo xtask setup` lays it
error: build script logged errors
```

## A component of the base line's recipes

FFmpeg 9.1 and the libraries it links are built by the base line's
own recipes, not by a module's step (roadmap M24.8, amended 2026-12-30;
the coordinator's order to the block mediacodec): the recipe `ffmpeg` --
the one build of every image, every codec in it (D-20261229-1147-10,
D-20261230-0011-2), libavcodec, libavformat, libavutil, libswresample
and libavfilter -- and every recipe it reads: dav1d, opus, libvorbis with
libogg, LAME, libvpx, SVT-AV1, libva with libdrm, and zlib-rs
([decision 0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md)
points 4 and 5). It is listed among the sysroot's components and pinned
as `ffmpeg.pin`, FFmpeg's libraries and those of every recipe it reads,
303 paths (roadmap M22.768): each recipe is built with its `link`
inputs and theirs laid in one root at the paths they were built for, and
each `run` input -- the line's ninja -- at a place of its own ([the
recipes](recipes.md#its-inputs); brief 00-oneinputroot), so libdrm's
pkg-config file, which names `/usr`, leads libva's build to libdrm's
headers, and FFmpeg's configure finds libvorbis, whose file requires
libogg, an input of libvorbis's. FFmpeg's release tarball is held by
atomos's own SHA-256: its signing key is RSA of 2048 bits, which the
line's verifier does not count.

Such a component names the recipes it is made of (`Making::Line` in
`atomos-manual-build`): `ffmpeg`, and every recipe that recipe reads,
found from the recipes' `inputs`. Each is built by its own plan, after
every recipe it reads, with those laid in its root as the line lays them,
its key computed as the line computes it, and its result held to what the
recipe declares, and what it links to its declared inputs, before the
store keeps it (`atomos_engine::line::part`). The sysroot's tree is every
recipe's destination together, as one root lays them; a file two recipes
lay otherwise is refused. The pin's key is a digest of every recipe's
key, in order.

The line's own command cannot run yet: its official LLVM 23.1.8, its
Rust and its toolchain are the grounds' assembly (roadmap M24.4). So the
recipes are compiled by the compilers of a Debian environment of their
own, to be pinned in `ci/sysroot.lock` under `sysroot-ffmpeg`: Debian 13's
Clang and LLVM tools, laid at `/opt/llvm` where the line lays the
official release, Rust and cargo, meson and ninja, CMake, NASM, make,
pkgconf, Python and file. They are compiled and linked against that
environment's own headers and libraries, not the toolchain's root the
line's recipes are built against, so their keys name no root, and their
results are held to what they declare but not to the line's leak check,
being the environment's by their making. Each recipe's key names the
environment's content in the place of the line's compilers, so a result
of this build is never taken for the line's, nor the line's for this
one. The C ABI
of x86-64 is the same under both compilers, so a binding generated from
these headers and linked against these libraries holds against the
line's build of the same recipes. When the line runs, the component is
laid from the line's results instead, and its pin moves once.

FFmpeg is one build, and the component builds it: H.264, HEVC, AAC and
every other codec of atomos Media's playback are in the one `libavcodec`,
under FFmpeg's own library names (D-20261229-1147-10, D-20261230-0011-2;
[decision 0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md),
amendment of 2027-01-01). The corpus build (the recipe `ffmpeg-corpus`,
the test kit's corpus generator's alone) lays the same headers under
`/usr/include/libav*` -- and libswscale's besides -- with its libraries
named `_corpus`; it is no component and no image carries it. No program
of an image chooses between two libraries by name.

## How it grows

A component atomos does not build is taken from Debian as an image takes
it: its packages of one release, installed into an environment held to
the lock list like any other, and of each package the files dpkg says it
installed, of those the paths above. The recipe holds the archive's state
to the release the pin names: a state that holds another release is
refused, not laid. libpq is the first such component (the coordinator's
of 2026-12-31): the library an image with a database's client carries is
Debian's libpq5, and the one linked is that very package's.

The interface is the base SDK's (roadmap M24.8). A further library is a
further component: a name, the release its recipe builds, and the recipe,
whose result is the facility's step an image installs. `cargo xtask
sysroot update` writes its pin beside OpenZFS's and its environment into the
lock list under `sysroot-<component>`, and its crates name it in `link`.
Nothing already laid is rebuilt: a component laid as its pin is carried
over into the new sysroot as it is, and each has its own key in the
store, its own pin and its own environment.

## What it does not do

- It never reads a host package. The host's `libzfs-dev`, if one is
  installed, is never linked: no library is asked for by a name it has.
- It never copies a library onto a machine by hand, and adds no row to
  `ci/tools.tsv`.
- It never loads a library at run time by name (`dlopen`).
- It has no second recipe: the image's and the sysroot's OpenZFS are one
  step, the same source and switches -- one build where their
  environments' packages are the same (above).
- It is no environment of a build in the sandbox: [the image
  programs](programs.md) link against it where the build machine's cargo
  builds them, and the recipe that builds them in the sandbox (roadmap
  M2.2) lays it there.
