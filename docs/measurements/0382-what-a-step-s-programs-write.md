# 0382 — What a step's programs write

**Date:** 2026-12-25
**Question:** Every step that runs programs in the build sandbox declares
how much they may write, and the kernel holds them to it: the upper layer
is a tmpfs bounded by `size=` and `nr_inodes=`, per step, worked out as the
timeouts are (Q-308, roadmap M15.11). A step that installs packages is
given a page and a file for each kibibyte the packages say they unpack to,
which bounds what they unpack (`atomos_engine::sandbox::room::allowance`).
How much do the programs of real builds write, and how much besides what
their packages unpack -- so that each room rests on a measurement, and the
memory and swap a build machine needs are known?
**Answer:** **Every step that installs packages wrote at most 25.4 MiB
past what its packages say they unpack to, and at most 8,859 files; the
largest run of all, the environment OpenZFS is built in, held 670 MiB in
34,928 files.** Sized as the limits are -- five times the most measured,
rounded up, here to a power of two -- that gives a step that installs
128 MiB in 65,536 files besides its packages, OpenZFS's step 4 GiB in
262,144 files, and the XDP compile's 2 GiB in 32,768. The largest room of
these builds is OpenZFS's, 4,152 MiB with what the step installs; a
desktop's largest, its desktop step's, is 3,092 MiB. A build machine needs
memory and swap together of at least that.

---

## Input and hardware

The Azure build VM `atomos-build14` (64 vCPUs, 251 GiB, no swap, Debian
13, Linux 6.12.122, the work on local NVMe). The tree of `uppertmpfs` on
`develop` at `46b25c9926`, as staged (write-tree `f8d94947925`), with the
rooms then provisional -- every step that installs given 512 MiB in 65,536
files besides its packages -- so that no measured run was cut short.
Debian's archive as it stood on 2026-12-25, one cache shared by the builds.

## Method

`atomos build --verbose` of four examples, copied out of the tree, each
with a db key of its own (`openssl req -x509 -newkey rsa:2048`) and
`--new-pcr-policy-key`. With `--verbose` every run of the sandbox logs
what its programs' upper layer held when they ended -- the tmpfs's
`statvfs` less what the sandbox itself took to lay it -- and the room it
was given, and the build logs what each step's packages unpack to by
Debian's `Installed-Size`. A step served from the shared cache runs
nothing, so each step was measured the first time a build met it.

- `examples/office`, machine `files`: a file server on a pool, OpenZFS
  built for it, the XDP ingress program compiled. Debug programs.
- `examples/ci`, machine `runner`: a virtual machine on a pool. Debug
  programs.
- `examples/laptop-desktop`, machine `kq7zvx`: a laptop with the atomos
  Desktop, Intel's graphics, sound and Wi-Fi. A release, laid as the effect
  stage lays one (`release_lay`), since the desktop and the manual are read
  from beside `atomos`.
- `examples/studio`, machine `desk`, did not build: its network `staff` is
  bound to no socket and the image is stateless, which needs the install's
  settings -- a configuration's refusal, before any step.

## Results

What the programs held, by step, each the most of its runs, with what the
step's packages unpack to and the room the step was given:

| Step | Packages | Unpack to | Held | Files | Past the packages | Room given |
|---|---|---|---|---|---|---|
| Lay the root | 78 | 120,115 KiB | 127,428 KiB | 5,387 | 7,313 KiB | 982 MiB, 185,651 |
| The system bus | 9 | 2,299 KiB | 2,660 KiB | 294 | 361 KiB | 521 MiB, 67,835 |
| Firewall | 7 | 1,991 KiB | 2,332 KiB | 146 | 341 KiB | 520 MiB, 67,527 |
| Hardening | 3 | 3,051 KiB | 3,468 KiB | 299 | 417 KiB | 524 MiB, 68,587 |
| Hardware's health | 1 | 2,369 KiB | 3,088 KiB | 90 | 719 KiB | 522 MiB, 67,905 |
| Kernel, microcode, firmware | 23 | 267,587 KiB | 293,572 KiB | 8,248 | 25,985 KiB | 1,558 MiB, 333,123 |
| man-db | 6 | 8,131 KiB | 9,744 KiB | 975 | 1,613 KiB | 544 MiB, 73,667 |
| Hardware: graphics, audio, Wi-Fi | 74 | 706,036 KiB | 711,500 KiB | 4,229 | 5,464 KiB | 3,270 MiB, 771,572 |
| Keyboard layout | 6 | 19,393 KiB | 23,960 KiB | 1,612 | 4,567 KiB | 588 MiB, 84,929 |
| The atomos Desktop | 165 | 758,594 KiB | 784,600 KiB | 8,859 | 26,006 KiB | 3,476 MiB, 824,130 |
| Sound and GStreamer | 157 | 309,961 KiB | 315,512 KiB | 3,238 | 5,551 KiB | 1,723 MiB, 375,497 |
| NetworkManager | 19 | 25,906 KiB | 27,836 KiB | 950 | 1,930 KiB | 614 MiB, 91,442 |
| OpenZFS: the environment's packages | | | 686,544 KiB | 34,928 | | 4,152 MiB, 276,380 |
| OpenZFS: the compile | | | 94,796 KiB | 3,619 | | 4,152 MiB, 276,380 |
| XDP: the environment's packages | | | 415,388 KiB | 5,426 | | 2 GiB, 131,072 |
| XDP: the compile | | | 32 KiB | 4 | | 2 GiB, 131,072 |

The desktop's other ten steps that install held 1.4 to 32 MiB in 115 to
1,021 files, none more than 4.8 MiB past its packages. Every run held less
than a quarter of its room; the desktop's held the most of one, 22 %.

What the builds took besides: `files` 3 min 43 s, its `atomos` 2.5 GB at
its largest; `runner` 53 s, 1.4 GB (its root and OpenZFS's environment
from the cache); `kq7zvx` 2 min 26 s, 4.9 GB -- the root filesystem
compressed in its own memory.

## What it decides

- **A step that installs, besides its packages** (`atomos_modules::rooms::
  INSTALLS`): 5 × 25.4 MiB is 127 MiB, rounded up to **128 MiB**; 5 × 8,859
  files is 44,295, rounded up to **65,536**. What its packages unpack to is
  allowed on top, a page and a file a kibibyte -- for the desktop's 165
  packages 2,964 MiB, four times what they took, which is the bound's price:
  it holds for any package, since `dpkg-gencontrol` counts every file
  rounded up to a kibibyte, where the measurement would hold for these.
- **OpenZFS** (`atomos_modules::zfs`): 5 × 670 MiB is 3,352 MiB, rounded up
  to **4 GiB**; 5 × 34,928 files to **262,144**.
- **The XDP compile** (`atomos_modules::ingress`): 5 × 406 MiB is 2,028
  MiB, rounded up to **2 GiB**; 5 × 5,426 files to **32,768**.
- **A build machine** needs memory and swap together of at least the
  largest room of a step its build runs: 4,152 MiB for a machine with a
  pool, 3,092 MiB for this desktop -- besides what `atomos` itself holds,
  which for the desktop was 4.9 GB.

## The fold's replacement, against measurement 0030

With the upper layer on a tmpfs, the fold by rename that [measurement
0030](0030-the-tree-kept-from-run-to-run.md) made the hot path is gone:
the kept tree stays the image as of before the run, and what the programs
changed reaches it staged from the image when the next run starts, as
modules' changes do -- the desktop step's 784 MB written there where it
was renamed before -- and while a step runs its changes are in memory
twice, on the tmpfs and in the image. Measured rather than assumed (the
review's finding 5): the same desktop build, `kq7zvx` with `--fresh`, by
`develop`'s release at `46b25c9926` (the fold) and this tree's (the tmpfs),
eight of each, alternating, on `atomos-build14` (as above, under other
lanes' load, 20 to 140 at the start of a run, 0.0 % steal), every package
in the cache and every step run; each build in a scope of its own, its
`memory.peak` -- `atomos`, its programs, their tmpfs and the page cache
they made -- read at its end, and `atomos`'s largest resident set by
`time -v`.

| | Before (fold), median [range] | After (tmpfs), median [range] |
|---|---|---|
| The whole build | 90.2 s [83.3 .. 117.0] | 86.7 s [74.6 .. 110.7] |
| Its package steps (13 to 35) | 69.1 s [64.4 .. 93.2] | 62.6 s [56.1 .. 78.2] |
| The atomos Desktop's step | 12.5 s [10.1 .. 14.1] | 10.5 s [9.3 .. 13.6] |
| The step after it, which stages the Desktop's changes | 1.75 s [1.3 .. 2.3] | 1.70 s [1.6 .. 2.4] |
| `atomos`'s largest resident set | 4.50 GiB [4.38 .. 4.71] | 4.55 GiB [4.36 .. 4.69] |
| The build's `memory.peak` | 9.07 GiB [7.78 .. 9.81] | 9.49 GiB [7.70 .. 10.21] |

**Nothing got slower, and memory moved within its noise.** The package
steps took a tenth less, the desktop's step two seconds less: its upper
layer no longer goes to the disk and is not renamed into the tree. The
step after it, which now writes the desktop's changes into the kept tree,
took what it took before. 0030's gain -- the tree kept from run to run,
the eleven package steps of its gateway from 58.5 s to 24.8 s -- stands:
what replaced the fold costs no more than the fold did. The build's peak
rose by 0.4 GiB at the median, less than its spread from run to run (2.4
GiB), the page cache's share of it moving with the load; `atomos`'s own
did not move. The step's changes held twice while it runs are bounded by
its room, which [the check before each run](../build/sandbox.md) holds
to what is free.

## Bounded, not measured

The image programs' compile -- the base line's Cargo recipe (roadmap
M2.2), since decision 0045's builder, `atomos_engine::programs`, went
(amended 2026-12-26) -- no build runs yet: the release packs the effect
stage's programs (decision 0069). What it
writes is cargo's target directory -- the toolchain, the crates and the
source are laid below the programs, not written by them -- so a release
build of the whole workspace, of which the image programs are a part,
bounds it: `cargo build --release --locked --workspace --bins` into an
empty target directory on the same VM held 1,705,105,270 bytes (1,626 MiB)
in 7,627 files, in 3 min 44 s. Five times that, rounded up to a power of
two: **8 GiB in 65,536 files**. A build that runs it measures it, as these
steps were.
