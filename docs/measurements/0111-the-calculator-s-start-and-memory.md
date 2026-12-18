# 0111 — The Calculator's start and memory

**Date:** 2026-12-18
**Question:** Does `atomos-calculator`, the port of GNOME Calculator 51.1,
start as fast and take as little memory as Debian's GNOME Calculator 48.1
on the same machine (the desktop's rulebook, R16.1)?
**Answer:** **As fast, and a little smaller.** From `exec` to the first
frame the compositor has used, the two take the same time: 236.6 against
237.1 ms warm (median of 20 runs each), and 1,201 against 1,203 ms with the
page cache dropped (median of 7). The port's proportional set size two
seconds after that frame is 1.1 MiB smaller with GTK's default renderer
(167.1 against 168.2 MiB) and 1.5 MiB smaller with its Cairo renderer
(42.4 against 43.9 MiB, 3.4 %). Both numbers are almost all GTK's: with the
default renderer, GTK on a machine without a GPU draws through Mesa's
software rasteriser, and the difference to the Cairo series -- three
quarters of the memory and half of the start -- is that renderer's. Nothing of the port's own -- the engine, the
interface definitions compiled in, the stylesheet -- shows above the
spread between runs.

---

## Input and hardware

The Azure build VM `atomos-build2`: an AMD EPYC 9V45 (64 vCPUs), 251 GiB
of memory, Debian 13, Linux 6.12.122 (cloud kernel), no GPU. GTK
4.18.6, libadwaita 1.7.6, MPFR 4.2.2 from Debian's archive.

- **Upstream:** `/usr/bin/gnome-calculator` from Debian's
  `gnome-calculator` 1:48.1-2+b1. Debian 13 has no 51.1; 48.1 is the
  release the port's behaviour is measured against elsewhere too (the
  model's oracle test).
- **The port:** `atomos-calculator` built with `cargo build --release` from
  this change (1.9 MB, against upstream's 0.8 MB, which links its engine
  from a shared library of its own and Vala's runtime from GLib), its
  settings schema compiled into a directory named by
  `GSETTINGS_SCHEMA_DIR`.

## Method

A script of the block's research starts both programs, alternating, on
one private headless Weston (`--backend=headless --renderer=pixman`,
1920×1080) and one private session bus, with the same environment:
`LANG=C.UTF-8`, the memory settings backend, an empty home and XDG
directories, `NO_AT_BRIDGE=1`, and `WAYLAND_DEBUG=client`.

- **Start:** the time is taken right before the fork. libwayland's log
  says when the toplevel's surface is first committed with a buffer, and
  when the frame callback requested with that commit is done: the
  compositor has used the first frame. That is the perf lab's measure
  (its `launch.py`), and it is the one this record reports.
- **Memory:** two seconds after the first frame, `Rss` and `Pss` of
  `/proc/<pid>/smaps_rollup`, summed over the program's processes.
- **Runs:** 21 warm runs of each, the first of which is discarded as the
  warm-up of the page cache; then 7 cold runs of each, with `sync` and
  `drop_caches=3` before every start. A second series of 21 warm runs
  sets `GSK_RENDERER=cairo`, which takes Mesa out of both.

## Results

Milliseconds from `exec`; MiB.

| Series | Program | Runs | First frame used, median | min | max | RSS, median | PSS, median | PSS min | PSS max |
|---|---|---|---|---|---|---|---|---|---|
| warm, default renderer | GNOME Calculator 48.1 | 20 | 237.1 | 197.1 | 401.4 | 184.1 | 168.2 | 166.4 | 168.6 |
| warm, default renderer | atomos-calculator | 20 | 236.6 | 195.8 | 393.1 | 182.8 | 167.1 | 164.3 | 168.2 |
| cold, default renderer | GNOME Calculator 48.1 | 7 | 1,202.6 | 1,169.9 | 1,459.1 | 185.9 | 170.0 | 169.5 | 186.7 |
| cold, default renderer | atomos-calculator | 7 | 1,201.4 | 1,160.9 | 1,833.1 | 185.0 | 168.9 | 167.7 | 169.6 |
| warm, Cairo | GNOME Calculator 48.1 | 20 | 108.9 | 107.5 | 188.4 | 60.6 | 43.9 | 43.5 | 44.4 |
| warm, Cairo | atomos-calculator | 20 | 108.9 | 107.2 | 190.1 | 58.8 | 42.4 | 42.2 | 42.6 |

## What it means

- **R16.1 holds**: the port is neither slower nor larger than upstream.
- **What the start is made of** is GTK's: its initialisation, the
  theme's stylesheet, the fonts and, with the default renderer, the
  compilation of Mesa's shaders, which is the difference between the two
  series. A cold start is a second longer for both, all of it reading
  GTK's, Mesa's and the fonts' files from the disk. The port's own work
  -- building the window from interface definitions compiled into the
  binary -- is below what the runs spread by.
- **What the port does not do** at start that upstream 48.1 does: it
  reads no currency rates (the port has no currency conversion), and it
  registers no search provider. Neither shows in these numbers: upstream
  starts neither before its first frame is used.
- **Where a gain would come from** is the toolkit, not the app: a
  machine with a GPU, or a session that has GTK's shader cache warm, starts
  either program faster. The desktop's session (rulebook R1.4) is where
  that belongs.
- **Against the absolute budgets** the rulebook took over afterwards
  (R16.3 and R22.9: warm ≤ 220 ms, cold ≤ 320 ms, PSS ≤ 150 MiB), the
  port fails on this machine with the default renderer: 236.6 ms warm,
  1,201 ms cold, 167.1 MiB. So does upstream, with 237.1 ms, 1,203 ms and
  168.2 MiB. With Cairo, which takes Mesa's software rasteriser out, it
  is well inside: 108.9 ms and 42.4 MiB. Those budgets are meant for a
  machine with a GPU, so the verdict on them waits for a measurement on
  reference hardware (desktop-quality DQ-8); the cold budget also needs a
  disk that is not a VM's.

## Caveats

- 48.1 is not 51.1, the release the port follows; Debian 13 has no other.
- The machine has no GPU, so the default renderer is Mesa's software one;
  on the laptop of a person the numbers are lower for both, and the
  difference between the two is not expected to change.
- A cold start here drops the page cache of a VM; the absolute cold
  numbers say more about that VM's disk than about either program.
