# 0104 — The Clocks' start and memory

**Date:** 2026-12-18
**Question:** Does `atomos-clocks`, the port of GNOME Clocks 51.0, start
as fast and take as little memory as Debian's GNOME Clocks 48 on the same
machine (the desktop's rulebook, R16.1)?
**Answer:** **As fast, and smaller.** From `exec` to the first frame the
compositor has used, the two take the same time: 545.8 against 545.5 ms
with GTK's default renderer and 110.3 against 111.5 ms with its Cairo
renderer (median of 20 warm runs each). The port's proportional set size
two seconds after that frame is 9.5 MiB smaller with the default renderer
(151.5 against 161.0 MiB, 5.9 %) and 13.1 MiB smaller with Cairo (39.1
against 52.2 MiB, 25.0 %), most of it in the heap. Upstream links
libgweather, geocode-glib, GeoClue's library and libsoup and maps
libgweather's database of places; the port has its own table of places
compiled in and none of those libraries.
The start, as for the Calculator (0103), is GTK's: with the default
renderer three quarters of the memory and four fifths of the time are
Mesa's software rasteriser.

---

## Input and hardware

The workstation the block runs on: an AMD Ryzen 7 PRO 8700G (8 cores, 16
threads, Radeon 780M graphics integrated), 60.5 GiB of memory, Debian 13,
Linux 6.12.121. GTK 4.18.6, libadwaita 1.7.6, Mesa 25.0.7, libwayland
1.23.1, Weston 14.0.2 from Debian's archive.

- **Upstream:** `/usr/bin/gnome-clocks` from Debian's `gnome-clocks`
  48.0-2+b1, with its schema `org.gnome.clocks` installed in
  `/usr/share/glib-2.0/schemas`. Debian 13 has no 51.0.
- **The port:** `atomos-clocks` built with `cargo build --release` from
  this change (4.1 MB, against upstream's 0.5 MB, which takes its places,
  time zones and geocoding from shared libraries), its schema
  `de.ts13.atomos.Clocks` read from the compiled fixture in
  `crates/atomos-clocks/tests/fixtures/settings`, named by
  `GSETTINGS_SCHEMA_DIR`. The desktop's `org.gnome.desktop.interface`,
  which the port reads for the clock format where it is installed, came
  for both from the system's schemas through
  `XDG_DATA_DIRS=/usr/local/share:/usr/share`.

## Method

A script of the block's research (Python, run with `python3 -I`, not
committed, as for 0103) starts both programs, alternating, on one private
headless Weston (`--backend=headless --renderer=pixman`, 1920×1080,
`--no-config`, a socket of its own, and `--idle-time=0` so that the output
never goes idle during the series) and one private session bus
(`dbus-daemon --session`), with the same environment: `LANG=C.UTF-8`,
`GSETTINGS_BACKEND=memory`, a home and XDG directories created empty for
every run and removed after it, `NO_AT_BRIDGE=1`, and
`WAYLAND_DEBUG=client`.

- **The face:** both open on the world clocks, the default of their
  `panel-id` and `panel` keys, and both with no world clock saved: the
  memory backend starts every run from the schemas' defaults. Both
  windows come up at 870×690 (`xdg_surface.set_window_geometry`).
- **Start:** the time is taken right before the fork, from the clock
  libwayland stamps its log with (`CLOCK_REALTIME`, microseconds modulo
  2³²). libwayland's log on standard error says when the toplevel's
  `wl_surface` is first committed with a buffer attached, and when the
  frame callback requested with that commit is done: the compositor has
  used the first frame. That is 0103's measure, and the one this record
  reports.
- **Memory:** two seconds after the first frame, `Rss` and `Pss` of
  `/proc/<pid>/smaps_rollup`, summed over the program's process and its
  descendants (each program ran as one process). One extra run of each,
  outside the series, read `/proc/<pid>/smaps` mapping by mapping to see
  where the difference lies.
- **Runs:** 21 warm runs of each, the first of which is discarded as the
  warm-up of the page cache; then a second series of 21 warm runs of each
  with `GSK_RENDERER=cairo`, which takes Mesa out of both. Within a pair,
  the order alternates. After every run the script stops the program it
  started by its PID (`SIGTERM`) and waits for it to exit before the next
  start, so that no start hands over to a running instance on the bus.
- **The renderer:** the GPU is there, but a headless Weston with Pixman
  offers no `zwp_linux_dmabuf_v1` and no `wl_drm`, only `wl_shm`. Mesa's
  EGL therefore draws in software (`libgallium` and `libLLVM` mapped,
  its "swrast" queues in the log), as on 0103's VM without a GPU.

## Results

Milliseconds from `exec`; MiB.

| Series | Program | Runs | First frame used, median | min | max | RSS, median | PSS, median | PSS min | PSS max |
|---|---|---|---|---|---|---|---|---|---|
| warm, default renderer | GNOME Clocks 48 | 20 | 545.5 | 543.4 | 573.7 | 219.2 | 161.0 | 160.5 | 162.4 |
| warm, default renderer | atomos-clocks | 20 | 545.8 | 543.3 | 574.8 | 207.1 | 151.5 | 151.0 | 152.2 |
| warm, Cairo | GNOME Clocks 48 | 20 | 111.5 | 109.2 | 114.3 | 76.8 | 52.2 | 51.9 | 58.9 |
| warm, Cairo | atomos-clocks | 20 | 110.3 | 87.8 | 114.3 | 60.5 | 39.1 | 38.7 | 40.1 |

The mapping-by-mapping run, Cairo renderer, PSS in KiB:

| Mapping | GNOME Clocks 48 | atomos-clocks |
|---|---|---|
| heap | 21,592 | 5,800 |
| `libgtk-4` | 6,935 | 6,811 |
| the program's own binary | 360 | 2,152 |
| `memfd:gdk-wayland` (the window's buffers) | 3,148 | 1,574 |
| `libgweather-4/Locations.bin` | 612 | not mapped |
| `libsoup-3.0` | 544 | not mapped |

## What it means

- **R16.1 holds**: the port is neither slower nor larger than upstream.
  The medians of the start differ by 0.3 ms with the default renderer and
  by 1.2 ms the other way with Cairo, less than the runs spread by. The
  memory is smaller in every run of both series: the port's largest PSS
  is below upstream's smallest.
- **Where the port is smaller** is the heap: 15.8 MiB less in the run read
  mapping by mapping. Upstream maps libgweather's `Locations.bin` and
  links libgweather, geocode-glib, GeoClue's library and libsoup, whose
  state at start is the likely bulk of it; the port carries its places
  (taken from libgweather 4.4.4's database) as a table in its binary,
  2.1 MiB of PSS against upstream's 0.4 MiB. This record does not split
  upstream's heap further, so which of those libraries the 15.8 MiB
  belong to is not measured.
- **What the start is made of** is GTK's: its initialisation, the theme's
  stylesheet, the fonts and, with the default renderer, LLVM compiling
  Mesa's shaders for the first frame, which is the difference of about
  435 ms and 110 MiB between the two series. The first frames of both
  land within the same few milliseconds in nearly every run, the mark of a
  start dominated by the toolkit rather than the app.
- **Against the absolute budgets** (R16.3 and R22.9: warm ≤ 220 ms,
  PSS ≤ 150 MiB), the port fails on this machine with the default
  renderer: 545.8 ms and 151.5 MiB. So does upstream, with 545.5 ms and
  161.0 MiB. With Cairo, which takes Mesa's software rasteriser out, the
  port is well inside: 110.3 ms and 39.1 MiB. As in 0103, those budgets
  are meant for a session that draws on the GPU, which a headless Weston
  with Pixman does not give a client; the verdict on them waits for a
  measurement on reference hardware (desktop-quality DQ-8).

## Caveats

- 48 is not 51.0, the release the port follows; Debian 13 has no other.
- No cold series: dropping the page cache (`drop_caches`) needs root,
  which this block does not use. Only warm starts are measured.
- The machine ran other work at the same time (other blocks' builds; a
  load average between 2 and 3 on 16 threads), and the script and both
  programs ran at `nice -n 19`. The spread is therefore wider than on an
  idle machine; the minima and maxima are given for that reason. The
  starts near 572 ms with the default renderer (two of upstream's, one of
  the port's) are such outliers, and so, the other way, are three Cairo
  starts of the port near 88 ms, about 22 ms before the rest: more than
  one of the compositor's frames (16.7 ms at 60 Hz) apart.
- Upstream's PSS with Cairo falls in two groups, 15 runs near 52.2 MiB
  and 5 near 58 MiB; in the run read mapping by mapping (59.4 MiB) its
  window buffers (`memfd:gdk-wayland`) took twice the port's PSS, and its
  heap was larger too. Its median is the lower group's.
- The machine has a GPU (Radeon 780M), but neither program used it: the
  headless compositor offers clients only shared-memory buffers, so the
  default renderer is Mesa's software one, and the absolute numbers of
  that series say more about LLVM than about either program.
- The private bus started, on the first run, the services GTK and
  upstream ask for (`xdg-desktop-portal` with its GTK backend, the
  permission store, the documents portal, GVfs and the accessibility
  bus); they stayed for all later runs of both programs and ended with
  the bus.
