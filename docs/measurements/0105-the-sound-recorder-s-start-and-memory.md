# 0105 — The Sound Recorder's start and memory

**Date:** 2026-12-18
**Question:** Does `atomos-sound-recorder`, the port of GNOME Sound
Recorder (`main` at 902c7ee), start as fast and take as little memory as
Debian's GNOME Sound Recorder 43.beta on the same machine (the desktop's
rulebook, R16.1)?
**Answer:** **Faster, and smaller.** From `exec` to the first frame the
compositor has used, the port takes 634.9 ms against upstream's 1,197.6 ms
warm (median of 20 runs each), and 1,496 ms against 3,796 ms with the page
cache dropped (median of 7). With GTK's Cairo renderer, which takes Mesa's
software rasteriser out of both, it is 92.4 ms against 463.1 ms. Its
proportional set size two seconds after that frame, GStreamer started in
both, is 30 MiB smaller with the default renderer (186.8 against
216.8 MiB) and 24 MiB smaller with Cairo (29.6 against 54.0 MiB). Most of
the difference in time is what the port does not do before its first
frame: start GJS, and start GStreamer, which the port starts on a worker
thread after that frame (rulebook R12.4).

---

## Input and hardware

The Azure build VM `atomos-build2`: an AMD EPYC 9V45 (64 vCPUs), Debian
13, Linux 6.12.122 (cloud kernel), no GPU; other agents' builds ran on it
(load average 8 to 10 of 64). GTK 4.18.6, libadwaita 1.7.6, GStreamer
1.26.2, GJS 1.82.3 from Debian's archive.

- **Upstream:** `/usr/bin/gnome-sound-recorder` from Debian's
  `gnome-sound-recorder` 43~beta-4. Debian 13 has no build of `main`,
  which is TypeScript compiled for GJS; 43.beta is the release Debian
  ships and the one the strike of 2026-12-16 judged.
- **The port:** `atomos-sound-recorder` built with `cargo build --release`
  from this change, its settings schema compiled into a directory named by
  `GSETTINGS_SCHEMA_DIR`.

## Method

0103's method, by a script of this block's research: both programs
started alternately on one private headless Weston
(`--backend=headless --renderer=pixman`, 1920×1080) and one private
session bus, with the same environment -- `LANG=C.UTF-8`, the memory
settings backend, an empty home and XDG directories (so an empty
recordings directory and the empty page for both), `NO_AT_BRIDGE=1` and
`WAYLAND_DEBUG=client` -- under `nice -n 19`.

- **Start:** the time is taken right before the fork; libwayland's log,
  read as it is written, says when a surface is first committed with a
  buffer and when the frame callback requested with that commit is done.
- **Memory:** two seconds after the first frame, `Rss` and `Pss` of
  `/proc/<pid>/smaps_rollup`, summed over the program's processes.
- **Runs:** 21 warm runs of each, the first discarded; a second warm
  series with `GSK_RENDERER=cairo`; 7 cold runs of each with `sync` and
  `drop_caches=3` before every start.

## Results

Milliseconds from `exec`; MiB.

| Series | Program | Runs | First frame used, median | min | max | RSS, median | PSS, median | PSS min | PSS max |
|---|---|---|---|---|---|---|---|---|---|
| warm, default renderer | GNOME Sound Recorder 43.beta | 20 | 1,197.6 | 1,145.4 | 1,251.1 | 233.8 | 216.8 | 204.3 | 217.2 |
| warm, default renderer | atomos-sound-recorder | 20 | 634.9 | 614.4 | 669.4 | 203.4 | 186.8 | 174.7 | 187.3 |
| cold, default renderer | GNOME Sound Recorder 43.beta | 7 | 3,796.3 | 3,768.0 | 4,604.3 | 233.8 | 204.8 | 204.2 | 216.8 |
| cold, default renderer | atomos-sound-recorder | 7 | 1,496.2 | 1,485.4 | 1,513.4 | 203.2 | 174.7 | 174.3 | 186.5 |
| warm, Cairo | GNOME Sound Recorder 43.beta | 20 | 463.1 | 437.1 | 493.8 | 82.6 | 54.0 | 50.5 | 66.7 |
| warm, Cairo | atomos-sound-recorder | 20 | 92.4 | 83.6 | 110.1 | 57.5 | 29.6 | 29.3 | 41.6 |

Two earlier series of the same method trace the design. With the port
starting GStreamer before its window, as upstream does, it took 935.2 ms
warm, 3,960 ms cold and 415.2 ms with Cairo: reading GStreamer's registry
and loading its core cost some 300 ms of every start and 2.4 s of a cold
one, which is why it moved after the first frame. With GStreamer started
only at its first use -- not at all on the empty page -- it took 627.7 ms,
1,547 ms and 86.3 ms, at 169.5 and 20.7 MiB, against upstream's 204.5 and
50.1 MiB in the same series: the first frame is the same whether
GStreamer starts after it or not at all, and the start on the worker,
which the code now does so that the first recording finds GStreamer
ready, is what the table above measures.

## What it means

- **R16.1 holds**: the port is faster and smaller than upstream.
- **The memory is like for like**: two seconds after the first frame
  both programs have started GStreamer, with no pipeline yet. Upstream
  runs a JavaScript engine besides. PSS moved by up to 12 MiB between the
  series of this record for both programs alike: what the other agents on
  the VM shared at the time; the comparison is within one series.
- **Against R16.3 and R22.9's budgets** (warm ≤ 220 ms, cold ≤ 320 ms,
  PSS ≤ 150 MiB), the port fails with the default renderer on this
  machine, as the Calculator does and upstream does by more; with Cairo it
  is inside them (92.4 ms, 29.6 MiB). As for the Calculator, the verdict
  waits for reference hardware with a GPU (desktop-quality DQ-8).

## Caveats

- 43.beta is not `main`, the code the port follows; nothing else of
  upstream runs on Debian 13.
- The VM was shared with other agents' builds, under `nice -n 19`; the
  alternation of the two programs puts the same load on both, and the
  spread of each series is in the table.
- No GPU: the default renderer is Mesa's software one, for both.
- The cold start drops a VM's page cache; its absolute numbers say more
  about that VM's disk than about either program.
