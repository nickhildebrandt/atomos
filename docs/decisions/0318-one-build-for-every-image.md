# 0318 -- One build for every image: each program and library compiled once, the same bytes wherever it is carried

**Date:** 2026-12-23 · **Status:** amended 2026-12-26 by 0399 (point 7, for
FFmpeg); accepted, the owner's decision by voice
(Nick, 2026-12-23 08:52, D-20261223-0852-2); point 1's reading of a crate
linked into two programs is the coordinator's, put to him in the written
report; point 7's codec question open with him (Q-650), answered for
FFmpeg by 0399 · **Paragraphs:** §5, §13 · roadmap M15.111 · **Amended by:**
[0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md) (point 7, for FFmpeg) ·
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

`atomos_engine::carried`: an image's record names what it carries -- each
package of its system and initramfs by name, version and architecture with
the SHA-256 of its `.deb` and the source it was built from; each program
and object atomos laid by its name, wherever it lays it -- were
`atomos-init`, laid at `/init` in the initramfs, laid into the system as
well, both would be one build -- and each file of a tree by its place; each with its SHA-256 -- and `Catalogue::of`
reads the records of a project's images together. A catalogue exists only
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
