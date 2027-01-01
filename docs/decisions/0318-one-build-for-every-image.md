# 0318 -- One build for every image: each program and library compiled once, the same bytes wherever it is carried

**Date:** 2026-12-23 · **Status:** amended 2026-12-26 by 0399 (point 7, for
FFmpeg) and 2027-01-01 (point 7 answered); accepted, the owner's decision by voice
(Nick, 2026-12-23 08:52, D-20261223-0852-2); point 1's reading of a crate
linked into two programs is the coordinator's, put to him in the written
report; point 7's codec question open with him (Q-650), answered for
FFmpeg by 0399 · **Paragraphs:** §5, §13 · roadmap M15.111 · **Amended by:**
[0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md) (point 7, for FFmpeg); the
owner's D-20261229-1147-10 and D-20261230-0011-2 (point 7, block
ffmpegone, 2027-01-01) ·
**Builds on:** [0301](0301-x86-64-v3-the-processor-baseline.md) (one
processor level), [0056](0056-the-build-sandbox-a-central-facility.md)
(recipes), [0264](0264-one-composition-model-for-everything-an-image-ships.md)
(an artefact is the closure of its roots), the owner's rule of 2026-12-23
02:37 (D-20261223-0237: nothing atomos brings is compiled at the person's
place) and of 08:28 (D-20261223-0828: no server or desktop distinction)

> **Amended 2026-12-26** by
> [decision 0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md)
> (the owner, 2026-12-26 22:40 and 22:50, D-20261226-2240 and -2250:
> atomos Media in GStreamer's place; Q-650 answered for FFmpeg by the
> coordinator's derivation, 23:11). Point 7, for FFmpeg: two programs of
> their own names, each built once for every image that carries it --
> the royalty-free `libav*` with the worker `atomos-media-host`, in every
> image with atomos Media, and `libav*_pool` (FFmpeg's `--build-suffix`)
> with the worker `atomos-media-host-pool`, which adds H.264, HEVC and AAC,
> only in an image under `proprietary: true`: point 3's way, Q-650's (b).
> The recipe 01-ffmpegrecipe builds both. Chromium and Mesa stay as
> point 7 and Q-650 say.
>
> **Amended 2027-01-01** (block ffmpegone; roadmap M24.23): point 7 is no
> longer open with the owner. D-20261229-1147-10 (closed parts for
> hardware support, codecs among them, "always used ... no switch and no
> question: whoever builds an atomos image agrees") took the consent away,
> and D-20261230-0011-2 ("No licence is ever a reason to build a thing
> twice") leaves no second build by a codec's licence: a program is one
> build with its codecs, for every image -- Q-650's (a), answered. FFmpeg
> is one build, `libav*` under its own names with H.264, HEVC, AAC and the
> rest in it; the amendment of 2026-12-26's `libav*_pool` and
> `atomos-media-host-pool` are built by no one. What Chromium's and Mesa's
> builds switch on is their carriers' (M24.24, M24.17), by the codecs'
> maintenance and use, never by a consent.

## Context

The owner, 2026-12-23 08:52: "wir machen definitiv nicht unterschiedliche
Builds ... wenn eine Anwendung kompiliert oder eine Bibliothek kompiliert
wird, dann wird sie einmal gebaut. Und so wie sie dann ausgeliefert wird,
wird sie in allen Images ausgeliefert." The base line atomos is moving to
(the Debian exit) compiles many components from source, each by a recipe,
and several planned recipes named a variant -- by the consent to
patent-pool codecs, by a project's switch, by a Cargo feature per edition.
An inventory of the workspace (2026-12-23, block onebuild) found no image,
target or device choosing a profile, a feature or a kernel today: every
image takes its programs from the one release build, and a test image is the
shipped image with the test's layer over it (Q-184).

## Decision

1. **Each thing atomos ships is built once for its architecture** --
   every program, shared library file, kernel module, object and data
   tree; amd64 at x86-64-v3, the one level (0301). Every image that
   carries it carries those bytes. Images differ by *what* they carry and
   by their configuration, never by a second build of the same thing.

   *The coordinator's reading (2026-12-23), not the owner's word; put to
   him in the written report.* A crate linked statically into two programs
   is part of each program -- fat LTO compiles every program whole -- and
   is no library built twice. So the compositor's own profile,
   `release-compositor` (`panic = "unwind"`, so that one client's panic
   ends that client and not the desktop: R22.32, roadmap M22.8), is one
   build of one program under one stated profile, the same in every image,
   and stays. The owner said "wenn ... eine Bibliothek kompiliert wird,
   dann wird sie einmal gebaut", and this profile compiles the compositor's
   66 crates a second time under another panic strategy. Measured on
   atomos-build8 (2026-12-23): it costs 30.5 s of wall time and 53 s of
   processor time a build, and the binary is 13 % larger (2,724,080 bytes
   against 2,401,744 aborting). The coordinator's reason: a desktop that
   survives a client's fault is worth both. The other ways are unwinding
   in every program, at about 13 % of each binary, or aborting in the
   compositor and isolating its clients another way.
2. **A recipe has one output per architecture.** What its result is
   identified and kept by is made of its source, its switches, its
   environment, the baseline, the build profile and the code that keys it
   -- never of an image, a machine, a project, a target (`installation`,
   `vm`), a device, a role or a profile of its own. Today's two recipes --
   OpenZFS's modules and the XDP object -- are keyed by their source, their
   environment, the kernel or the compiler's arguments and their epoch
   alone, and the level reaches them through the code that keys them. The
   recipe format the Debian exit is building (not yet on this base) is to
   have no word for any of them and to key a recipe by the line's one
   value and the recipe's own inputs, so that a second build of one recipe
   cannot be written down. The composition of an image takes outputs and
   compiles nothing.
3. **What differs is configuration.** An image carries a subset of the one
   build -- a package it does not need is left out, a program it does not
   run is not laid -- and its own files, units and settings. A program that
   must do less somewhere does so by configuration it reads, or it is a
   program of its own with a name of its own. Performance per hardware is
   chosen when a program starts, where the libraries that have such a choice
   make it (0301 point 5), never by a second compile.
4. **Signing is not building.** What a build signs with the project's keys
   -- the UKI, the loader, the OpenZFS modules under the Secure Boot db key
   every machine of a project shares (Q-405) -- is the one build with the
   project's signature: within a project every image carries the same
   signed bytes; another project's signature over the same build is the
   one difference between them.
5. **Tools are not shipped.** Builds instrumented for coverage, fuzzing,
   mutation or sanitizers, and the debug builds of the tests, are tools of
   the tests and never laid into an image that ships. A test image's
   programs are the release's bytes, but in a run that measures the
   tests' coverage of a machine (`atomos_testkit::measured`), whose images
   are that run's own.
6. **One version, one commit.** A build that ships or is shown -- a
   release, a stage-3 run, the test laptop's preview of the desktop -- is
   made from a named commit (`refs/laptop/r<n>` for a preview), never from
   a tree with uncommitted changes: two such trees both say `<commit>-dirty`
   (decision 0068) and are two builds under one version. A record of a
   dirty build is taken only by an atomos that says the same, with the
   warning `record-of-a-dirty-build`. Nothing refuses such a build yet
   where it ships or is shown -- `ci/release-package.sh` words one as
   "with changes to it not committed" -- so the refusal is planned
   (REQ-BUILD-5; the brief cleanrelease, M15.111).
7. **Open with the owner:** the patent-pool codecs. Decision 0118 ties
   them to the project's consent, and on 2026-12-23 05:50 the owner kept
   Chromium's H.264 and AAC to it with "one build with, one without"
   (D-20261223-0550); Mesa's `video-codecs` is a switch of its build. Both
   are second builds under point 1. The choices, with the recommendation,
   are [Q-650](../QUESTIONS.md); until he answers, no recipe builds either
   variant.

## What checks it

`atomos_concordance`, beneath the engine and the CI's driver
(decision 0200, amendment of 2026-12-29), with what reads an image's record
into it, `atomos_engine::carried`: an image's record names what it carries -- each
package of its system and initramfs by name, version and architecture with
the SHA-256 of its `.deb` and the source it was built from; each program
and object atomos laid by its name, wherever it lays it -- were
`atomos-init`, laid at `/init` in the initramfs, laid into the system as
well, both would be one build -- and each file of a tree by its place; each
with its SHA-256 -- and `Concordance::of` reads the records of images
together (named `Catalogue` until the block runcatalogue, 2026-12-25: that
word names the findings catalogue, M3.114). A concordance exists only
where one thing at one version is the same bytes from the same origin in
every image and every part of an image; otherwise it is refused, naming
each build and the images that carry it. An image may carry part of a tree
atomos lays, a file of it being a thing of its own; a package no checksum
names proves nothing and is listed apart. Its decision table, its
properties and the acceptance test
`carried::two_machines_of_one_project_carry_one_build_of_everything_they_share`
hold it ([the specification](../specification/build.md)): a site's backup
hub and the file server it pulls, each built as it ships in a cache of its
own with a store of recipe results of its own, so that OpenZFS is compiled
twice, kept under one key and carried as one package by both.

**Every image the acceptance tests build of a run** (block runcatalogue,
M15.126, REQ-BUILD-695): every image the tests build themselves in one run
-- through the harness's one build (an update's two versions, a router's
pair, every machine a test builds and boots), the test of `atomos build
--test`, the slot-reads measurement and the examples' warm builds -- joins
one concordance, in whatever test process. Each build enters what its
image carries as a file of its own into the run's directory
(`ATOMOS_CI_RUN`'s `concordance/`; a run that measures the machines'
coverage, whose images carry the programs built for measuring (point 5),
its measurement's own; outside a run of the CI driver, the test process is
the run) and only then reads every file there, so that of any two builds
the later reads both, and a second build of a thing it carries fails it,
naming the image that carries the other.

**Every part of a stage run on several machines** (block partsconcordance,
M15.150, REQ-BUILD-757; QA's finding of 2026-12-28 on the landing look of
8d0b2706f7, whose part 2 held its 46 images to one another and to none of
the other four parts'): a stage run as parts is several runs, each with a
directory of its own, so each part's run names in its events every image
its tests entered there, and `cargo xtask parts verdict` -- and the
verdict a landing moves develop by, where its runs are parts -- reads every
part's beside its events and holds all of them to one concordance, as one
run of the whole stage is held. What a machine of its own gives a part --
the db keys its tests generate and sign under -- is told apart by point
4's ruling above, and by nothing else; a part whose events name no record,
or whose record did not come home whole, is no pass. A difference is a
finding about reproducible builds: a red a thing, naming it, the first of
its files that differs (a tree's by its place; a package's file is its
`.deb`, the one file its record names) and each build of that file with
the parts and machines whose images carry it.

**What is not joined.** The images `atomos test` builds of a configuration
itself -- the release tier's pairwise variants and the machines of the
project test among them -- are built into its cache and taken away when it
passes: no record of them is left to read, and they join no concordance
until `atomos test` keeps each image's record and those tests join it
(REQ-BUILD-701, roadmap M15.130).

**Point 4 by the coordinator's ruling** (2026-12-23, on the brief
runcatalogue): one concordance per project for what a project signs, and
images of different projects compared without their signatures and keys,
by the digest of each program and library alone. So a package atomos built
and signed is a thing of the db key it was signed under (`ProjectKey`, the
SHA-256 of the key's certificate), held to one build -- its bytes -- among
that key's images, and never the package of an archive of its name and
version; every other thing -- a package of an archive, a program, an object
or a file atomos laid -- is held to its digest among the images of every
project. **The ruling is not met yet for a package atomos builds and signs
in two projects:** its record names only the signed package, so across
projects such a package -- today the OpenZFS modules and programs -- is
compared by its origin alone, the address of the source it was built from.
That misses a second build from the same source: the same pinned tarball
compiled with other switches, another environment or another compiler in
two projects passes, as does any difference inside the package that its
signature hides. The coordinator does not accept the origin and the
recipe's key (REQ-BUILD-3) as meeting the ruling (2026-12-25); the record
naming the unsigned build's digest, and that digest compared across
projects, is roadmap M15.131.

**The release's programs, built by one command** (amended 2026-12-25,
releaseentry with releaseroot, the coordinator's ruling of 14:48):
`cargo xtask release programs` builds every program a release carries
from the release set alone -- the one derivation, `atomos_ci::release::set`,
of the command line, the table's programs beside it and the Desktop's,
each with its profile, and each package that declares `host =
"release-tool"` -- a cargo build a profile, and gathers the Desktop's
tree with the release tool `atomos-manual-build`. **Amended 2026-12-29**
(readmebuild, the coordinator's brief from the round realuse-r1): with the
tree it builds the atomos Manual's HTML into `<target>/release/manual`, by
the same tool, its diagrams drawn first by `ci/manual-diagrams.sh`, so that
the one command makes everything a build of an image refuses without
-- a person who followed the README's build was refused at the first
desktop machine, asked for a second command (`release_lay`) the README
never named; `ci/release-flags.sh`'s `release_manual` is gone. (The
crates' lists the bill of materials reads where they are stay
`release_lay`'s, a second step the README, `docs/building.md` and the
Manual name: an image built without them has a bill that says its
programs' crates are not known.) The set is written down beside the
epoch generator's file (`crates/atomos-epoch/data/release-set.tsv`),
which the shell's steps read (`ci/release-flags.sh`'s `release_set`); the
command lists nothing (`--list` is gone), and `--tested` builds the
programs a machine's test alone runs, after the set, in builds of their
own.

## Reasons

- **One thing to test.** A finding on one image holds on every image that
  carries the thing, and a test of it once is a test of it everywhere.
- **One thing to sign, to scan and to update.** An update of a library is
  one artefact; the bill of materials names one component once; a
  vulnerability is matched against one build.
- **The smaller store and transfer.** One copy in the cache, in the
  release and on the wire, whatever number of images carry it.
- **Reproducibility stays checkable**: a second build of the same thing is
  compared, never shipped.

## Cost

- No program is specialised for one machine when it is compiled: no
  `-march=native`, no feature compiled out for one image. A machine that
  carries a program carries all of it.
- A difference that upstream offers only as a build switch must become
  configuration, a separate program, or one choice for every image --
  the codecs of point 7 the first case met.
- Until the release builds what atomos brings (D-20261223-0237), the
  OpenZFS modules are compiled on the machine that builds, kept under a key
  of their content; two builds of them are one build only because they
  agree byte for byte, which the `effect` stage proves (§13), and the move
  into the release is the Debian exit's.

## Alternatives

| | Why not |
| --- | --- |
| A build per image or per device, each with only what it needs | Every image a thing of its own to test, sign and update; the store and the transfer multiplied; a finding on one image says nothing of another |
| A build per processor level, chosen when installing | Decided against in 0301: twice the build time, and a machine moved to an older processor stops |
| Cargo features chosen per image or per edition of a program | A second build under one name; a program of its own with its own name, or configuration, says the same without one |
| Compiling at the person's place, per kernel (DKMS) | A compiler and a signing key in every image (0056); and the rule of 2026-12-23 02:37 |
