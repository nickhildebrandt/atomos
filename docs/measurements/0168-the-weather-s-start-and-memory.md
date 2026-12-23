# 0168 — The Weather's start and memory

**Date:** 2026-12-21
**Question:** Does `atomos-weather`, the port of GNOME Weather 50.0, start
as fast and take as little memory as Debian's GNOME Weather 48 on the same
machine (the desktop's rulebook, R16.1)? Both are measured on the welcome
page of a first start and on one place shown, and both have no forecast
from the network.
**Answer:** **Smaller in every series, and faster in every series but
one.** Five seconds after its first frame the port's resident set is
smaller than upstream's in all 200 pairs of runs. Its proportional set
size is smaller in 191 of them, by 8 to 32 MiB per series (paired
medians): 29.8 against 51.8 MiB with one place shown and GTK's Cairo
renderer, 39.2 against 48.3 MiB on the welcome page. From `exec` to the
first frame the compositor has used, the port takes 125.7 against
198.1 ms with one place shown and 216.7 against
283.6 ms on the welcome page with Cairo. With GTK's default renderer and
Mesa's shader cache kept from start to start, as a person's second start
has it, the port takes 258.0 against 343.8 ms and 250.6 against 317.3 ms
(medians of 20 warm runs each; the port faster in 17 of 20 pairs).
The exception is the welcome page with the default renderer when every
start has an empty shader cache, the method of 0103 to 0105. There the
port is no faster: 1,393.9 against 1,312.6 ms, 730.5 against 719.1 ms in
a second series, and 918.5 against 821.5 ms with both windows at
upstream's size. The cause is measured. The port's welcome page needs
eight of GTK's GPU shader programs for its first frame and upstream's
five. Mesa's software rasteriser compiles each in about 50 ms, so the
three extra programs cost about 150 ms. They are compiled once per shader
cache, and with the cache kept the port is faster here too.

---

## Input and hardware

The workstation the block runs on: an AMD Ryzen 7 PRO 8700G (8 cores, 16
threads, Radeon 780M graphics integrated), 60.5 GiB of memory, Debian 13,
Linux 6.12.121+deb13-amd64. Everything from Debian's archive: GTK
4.18.6+ds-2, libadwaita 1.7.6-1~deb13u1, GLib 2.84.4-3~deb13u5, Mesa
25.0.7-2+deb13u1, libwayland 1.23.1-3, Weston 14.0.2-1, librsvg
2.60.0+dfsg-1+deb13u1, dbus-daemon 1.16.6-0+deb13u1, xdg-desktop-portal
1.20.3+ds-1 with xdg-desktop-portal-gnome 48.0-2 and xdg-desktop-portal-gtk
1.15.3-1.

- **Upstream:** Debian's `gnome-weather` 48.0-2 (architecture `all`: the
  JavaScript in two GResource bundles, 90,785 and 24,088 bytes). It runs
  on GJS 1.82.3-1 (SpiderMonkey `libmozjs-128-0` 128.14.0-1~deb13u1) with
  libgweather 4.4.4-1, its `Locations.bin` (643,256 bytes), libgeoclue
  2.7.2-2 and libsoup 3.6.5-3. Debian 13 has no 50.0, the release the port
  follows. The package was not installed. `apt-get download` fetched it
  into an empty directory of its own, and `dpkg-deb -x` unpacked it into a
  prefix under `/tmp`. Every library it needs was already installed. Its
  launcher was copied with the prefix in place of `/usr` (see Method).
- **The port:** `atomos-weather` built with
  `cargo build --release -p atomos-weather` at 11:16 on 2026-12-21. The
  tree was the `feat/weather` worktree at 18a03c1b6 with the Weather
  block's uncommitted changes; the crate itself was not yet committed. The
  workspace's release profile applies: `opt-level = 3`, fat LTO, one
  codegen unit, `panic = "abort"`, symbols stripped, `x86-64-v3`. The
  binary is 2,254,032 bytes (SHA-256 beginning `d63ea64b77653836`). Its
  `--version` says `0.1.0 (unknown)` because the build was given no
  `ATOMOS_COMMIT`. Its schema `de.ts13.atomos.Weather` was read from the
  compiled fixture in `crates/atomos-weather/tests/fixtures/settings`. Its
  icons came from `crates/atomos-weather/data`, named in `XDG_DATA_DIRS`
  as an installed package would name `/usr/share`.

## Method

0104's method. A script of the block's research ran both programs,
alternating, on one private headless Weston and one private session bus,
with the same environment. As for 0103 to 0105, the script is Python, was
run with `python3 -I` and is not committed. What it does is below.

**Preparing upstream** (scratch under `/tmp/weather-r161`; the download in
a directory of its own, and no script of the package run):

```
cd /tmp/weather-r161/dl && apt-get download gnome-weather
dpkg-deb -x gnome-weather_48.0-2_all.deb /tmp/weather-r161/prefix
sed 's|prefix: "/usr"|prefix: "/tmp/weather-r161/prefix/usr"|;
     s|libdir: "/usr/lib/gnome-weather"|libdir: "/tmp/weather-r161/prefix/usr/lib/gnome-weather"|' \
    prefix/usr/share/org.gnome.Weather/org.gnome.Weather > scripts/org.gnome.Weather
glib-compile-schemas --targetdir schemas-gnome prefix/usr/share/glib-2.0/schemas
```

The copy of the launcher must be named `org.gnome.Weather`. GJS's
`imports.package.init` takes the names of the GResource bundles from the
entry point's file name; under any other name the program fails with "The
resource at /org/gnome/Weather/js/app/main.js does not exist". Upstream
was started as `/usr/bin/gjs-console /tmp/weather-r161/scripts/org.gnome.Weather`
and the port as `target/release/atomos-weather`.

**The session:**

- The whole script, compositor, bus and both programs ran under
  `nice -n 19 timeout <s> unshare --user --map-current-user --net python3 -I r161.py ...`.
  That is a network namespace with nothing in it but a loopback that is
  down, so that neither program reached the network.
- The compositor was `weston --backend=headless --renderer=pixman
  --width=1920 --height=1080 --no-config --socket=wayland-r161
  --idle-time=0`. The bus was `dbus-daemon --session --nofork --nopidfile
  --address=unix:path=<run>/bus`, a path socket because an abstract one
  belongs to the network namespace. Both were started once and kept for
  all runs of an invocation.
- Every run had the same environment:
  - `PATH=/usr/bin:/bin` and `LANG=C.UTF-8`;
  - `XDG_RUNTIME_DIR`, `WAYLAND_DISPLAY` and `DBUS_SESSION_BUS_ADDRESS` for
    the private compositor and bus;
  - `DBUS_SYSTEM_BUS_ADDRESS=unix:path=/tmp/weather-r161/no-system-bus`, a
    socket that does not exist, so that no location service of the machine
    was asked;
  - `XDG_DATA_DIRS=<upstream's prefix>/share:<the port's data>:/usr/local/share:/usr/share`
    and `GSETTINGS_SCHEMA_DIR=<upstream's compiled schema>:<the port's>`:
    both programs saw both;
  - `GSETTINGS_BACKEND=keyfile`, `NO_AT_BRIDGE=1` and
    `WAYLAND_DEBUG=client`;
  - `HOME` and `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_DATA_HOME` and
    `XDG_STATE_HOME` created empty for the run and removed after it.
    The kept-cache series alone kept `XDG_CACHE_HOME` from run to run, one
    for each program. Its discarded first pair filled Mesa's shader cache
    in it (`mesa_shader_cache_db`, 1.9 to 2.0 MiB with everything else
    the programs kept there).
  - `GSK_RENDERER=cairo` in the Cairo series.
- **The two pages.** The keyfile at
  `$XDG_CONFIG_HOME/glib-2.0/settings/keyfile` set each page.
  - **Welcome:** the keyfile was empty, so both programs had their schemas'
    defaults and no place.
  - **One place:** Oslo for both. Upstream's `locations` was the value of
    libgweather's
    `GWeather.Location.get_world().find_nearest_city(59.9127, 10.7461).serialize()`:
    `[<(uint32 2, <('Oslo', 'ENGM', true, [(1.0506882097005865, 0.19344065294494067)], [(1.0457431159710333, 0.18762289458939041)])>)>]`.
    The port had `places=['NO/Oslo']` and `shown='NO/Oslo'`.
  - **The `sized` series** set `window-width=439` and `window-height=414`
    for both, upstream's natural size, so that both windows had the same
    pixels.
- **What each program had, and did.** One run of each page was taken with
  `weston --debug` and `weston-screenshooter`, outside the timed series,
  and the pictures were looked at.
  - The welcome pages: upstream's "Welcome to Weather!" with its search
    button; the port's with its search button and "Show Weather for
    Berlin, Germany", the city of the system's zone.
  - The place pages: "Oslo, Norway" in both. Upstream says "Forecast not
    Available" and the port's banner says "The forecast service is not
    running, and no forecast can be shown".
  - Upstream asked GeoClue on the system bus, which failed at once ("Could
    not connect: No such file or directory"). On the place page it also
    asked `api.met.no` and `aviationweather.gov`, whose names did not
    resolve.
  - The port asked the desktop portal's `Location`. `xdg-desktop-portal`,
    started on the private bus, answered `NotAllowed: Location services
    disabled`. The port asked the forecast service at
    `/run/atomos-forecasts/de.ts13.atomos.Forecasts`, which does not exist on
    this machine: no service ran.
  - Neither program had a forecast; each had what it would have on a
    machine without a network and, for the port, without its service.
- **Start:** as in 0103 to 0105. The time is taken right before the fork,
  from the clock libwayland stamps its log with. The script follows the
  log as it is written:
  - the `wl_surface` given to `xdg_wm_base.get_xdg_surface` whose
    `xdg_surface` then gets `get_toplevel` is the toplevel;
  - its first `commit` after an `attach` of a buffer that is not `nil` is
    the first frame committed;
  - the `done` of a `wl_callback` asked by `wl_surface.frame` for that
    commit is the first frame the compositor has used. That is the number
    reported.
- **Memory:** `Rss` and `Pss` of `/proc/<pid>/smaps_rollup`, summed over
  the program's process and its descendants, two and five seconds after
  the first frame. Each program ran as one process. One extra run of each
  page and program, outside the series, read `/proc/<pid>/smaps`
  mapping by mapping.
- **Runs:** 21 warm runs of each program per series (11 in the `sized`
  Cairo series). Within a pair the order alternates. The first pair is
  discarded as the warm-up of the page cache. After every run the script
  sent `SIGTERM` to the program's PID and waited for it to exit.
- **The renderer:** as in 0104. The headless Weston with Pixman offers a
  client only `wl_shm`, so GTK's default renderer draws through Mesa's EGL
  in software (llvmpipe, with LLVM compiling its shaders).

## Results

Milliseconds from `exec`; MiB, five seconds after the first frame. The
last two columns pair the runs of one index, ours minus upstream's first
frame: the median of the differences, and in how many pairs the port was
the faster. Load is the machine's one-minute load average, median over the
series' runs, on 16 threads.

| Series | Program | Runs | First frame used, median | min | max | RSS, median | PSS, median | PSS min | PSS max | Paired, median | Port faster | Load |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| welcome, Cairo | GNOME Weather 48 | 20 | 283.6 | 154.3 | 789.4 | 84.3 | 48.3 | 46.7 | 57.2 | | | 32 |
| welcome, Cairo | atomos-weather | 20 | 216.7 | 117.8 | 582.3 | 72.1 | 39.2 | 29.3 | 48.2 | −68.8 | 15 of 20 | 32 |
| place, Cairo | GNOME Weather 48 | 20 | 198.1 | 157.6 | 367.9 | 88.4 | 51.8 | 50.9 | 52.6 | | | 13 |
| place, Cairo | atomos-weather | 20 | 125.7 | 103.5 | 334.5 | 62.7 | 29.8 | 26.5 | 30.6 | −66.5 | 20 of 20 | 13 |
| welcome, Cairo, sized | GNOME Weather 48 | 10 | 285.0 | 159.9 | 408.7 | 84.1 | 49.3 | 42.2 | 58.2 | | | 39 |
| welcome, Cairo, sized | atomos-weather | 10 | 192.5 | 107.8 | 365.5 | 59.4 | 27.5 | 24.2 | 39.1 | −89.2 | 9 of 10 | 39 |
| place, Cairo, sized | GNOME Weather 48 | 10 | 216.1 | 170.7 | 451.3 | 88.2 | 50.8 | 47.1 | 61.8 | | | 22 |
| place, Cairo, sized | atomos-weather | 10 | 167.3 | 101.0 | 359.5 | 59.9 | 29.0 | 24.3 | 39.8 | −57.4 | 9 of 10 | 22 |
| welcome, default, shader cache kept | GNOME Weather 48 | 20 | 317.3 | 224.8 | 817.5 | 197.3 | 131.8 | 118.0 | 173.3 | | | 14 |
| welcome, default, shader cache kept | atomos-weather | 20 | 250.6 | 171.5 | 568.5 | 181.8 | 118.4 | 105.0 | 160.7 | −66.4 | 17 of 20 | 14 |
| place, default, shader cache kept | GNOME Weather 48 | 20 | 343.8 | 265.3 | 929.3 | 213.3 | 148.8 | 130.3 | 200.4 | | | 19 |
| place, default, shader cache kept | atomos-weather | 20 | 258.0 | 206.1 | 455.3 | 189.8 | 163.3 | 110.3 | 168.0 | −81.0 | 17 of 20 | 19 |
| welcome, default, empty shader cache | GNOME Weather 48 | 20 | 1,312.6 | 740.6 | 3,169.5 | 223.2 | 194.5 | 177.3 | 200.7 | | | 37 |
| welcome, default, empty shader cache | atomos-weather | 20 | 1,393.9 | 967.2 | 3,257.5 | 211.0 | 186.8 | 185.8 | 189.0 | +172.6 | 7 of 20 | 37 |
| welcome, default, empty shader cache, again | GNOME Weather 48 | 20 | 719.1 | 629.0 | 1,701.3 | 222.9 | 156.8 | 155.9 | 160.3 | | | 12 |
| welcome, default, empty shader cache, again | atomos-weather | 20 | 730.5 | 667.2 | 1,657.8 | 211.1 | 147.7 | 146.6 | 150.0 | +16.8 | 9 of 20 | 12 |
| welcome, default, empty shader cache, sized | GNOME Weather 48 | 20 | 821.5 | 667.6 | 1,276.1 | 222.8 | 189.6 | 157.1 | 200.4 | | | 16 |
| welcome, default, empty shader cache, sized | atomos-weather | 20 | 918.5 | 717.9 | 1,661.4 | 204.2 | 174.7 | 168.5 | 183.9 | +109.0 | 5 of 20 | 16 |
| place, default, empty shader cache | GNOME Weather 48 | 20 | 1,057.7 | 787.9 | 2,167.3 | 251.2 | 213.5 | 212.0 | 222.1 | | | 18 |
| place, default, empty shader cache | atomos-weather | 20 | 841.9 | 706.3 | 1,613.5 | 215.6 | 181.7 | 177.7 | 183.9 | −248.1 | 16 of 20 | 18 |
| place, default, empty shader cache, sized | GNOME Weather 48 | 20 | 943.2 | 795.3 | 1,414.5 | 251.1 | 223.5 | 183.8 | 226.0 | | | 14 |
| place, default, empty shader cache, sized | atomos-weather | 20 | 850.0 | 742.4 | 1,566.5 | 220.2 | 198.2 | 157.1 | 200.1 | −76.3 | 14 of 20 | 14 |

The windows: upstream's toplevel had the window geometry 439×414 in
every run, and the port's 1050×650 (its template's default size), except
in the `sized` series, where both were 439×414.

**Memory, paired.** Ours minus upstream's, five seconds after the first
frame, MiB:

| Series | PSS, paired median | Port smaller | RSS, paired median | Port smaller |
|---|---|---|---|---|
| welcome, Cairo | −9.2 | 20 of 20 | −12.4 | 20 of 20 |
| place, Cairo | −21.9 | 20 of 20 | −25.6 | 20 of 20 |
| welcome, Cairo, sized | −19.7 | 10 of 10 | −24.9 | 10 of 10 |
| place, Cairo, sized | −22.1 | 10 of 10 | −28.3 | 10 of 10 |
| welcome, default, shader cache kept | −12.5 | 17 of 20 | −15.4 | 20 of 20 |
| place, default, shader cache kept | −20.3 | 17 of 20 | −24.0 | 20 of 20 |
| welcome, default, empty shader cache | −7.9 | 18 of 20 | −12.3 | 20 of 20 |
| welcome, default, empty shader cache, again | −9.3 | 20 of 20 | −12.1 | 20 of 20 |
| welcome, default, empty shader cache, sized | −14.2 | 19 of 20 | −18.5 | 20 of 20 |
| place, default, empty shader cache | −32.1 | 20 of 20 | −36.0 | 20 of 20 |
| place, default, empty shader cache, sized | −25.8 | 20 of 20 | −30.9 | 20 of 20 |

RSS was the same two and five seconds after the first frame in every
run. Between those two readings, with Cairo, the port's PSS moved by at
most 1.3 MiB and upstream's by up to 10 MiB. With the default renderer
both programs' PSS moved by up to 40 MiB. It moved in steps, as other GL
clients on the machine came and went and shared `libLLVM` and
`libgallium` with the measured program. That is why the unpaired median
of the port's PSS with a place, the default renderer and the cache kept
(163.3 MiB) lies above upstream's (148.8 MiB), although the port's PSS
was smaller in 17 of the 20 pairs and its RSS in all of them.

The mapping-by-mapping runs, PSS in KiB:

| Mapping | Welcome, Cairo: upstream | Welcome, Cairo: port | Place, Cairo: upstream | Place, Cairo: port | Place, default: upstream | Place, default: port |
|---|---|---|---|---|---|---|
| heap | 12,164 | 15,796 | 14,160 | 5,872 | 95,116 | 72,752 |
| anonymous | 8,196 | 3,788 | 8,180 | 3,684 | 17,320 | 17,380 |
| `libmozjs-128` | 8,349 | not mapped | 8,349 | not mapped | 8,349 | not mapped |
| `libgtk-4` | 2,860 | 2,320 | 2,860 | 2,320 | 4,646 | 4,113 |
| `memfd:gdk-wayland` (the window's buffers) | 588 | 3,536 | 1,176 | 3,536 | -- | -- |
| `memfd:mesa-shared` | -- | -- | -- | -- | 1,444 | 4,088 |
| the program's own binary | -- | 1,996 | -- | 2,020 | -- | 2,064 |
| `libgjs` | 783 | not mapped | 835 | not mapped | 783 | not mapped |
| `libgweather-4/Locations.bin` | 612 | not mapped | 612 | not mapped | 612 | not mapped |
| `Gtk-4.0.typelib` | 544 | not mapped | 544 | not mapped | -- | not mapped |
| `libsoup-3.0` | -- | not mapped | 476 | not mapped | -- | not mapped |
| `libLLVM` | not mapped | not mapped | not mapped | not mapped | 58,984 | 58,984 |
| `libgallium` | not mapped | not mapped | not mapped | not mapped | 11,346 | 11,346 |
| total | 46,261 | 36,877 | 49,380 | 26,866 | 217,448 | 185,565 |

"--": mapped but not among the largest 14 of that run.

**Where the welcome page's time goes with the default renderer.** For this
finding, 12 runs of each program split the start at the toplevel's
creation (`get_toplevel`), with both windows at 439×414. A further
3 runs of each set `GSK_DEBUG=shaders`, so that GTK names every GPU
shader program as it compiles it. The times below are ms from `exec`,
medians of those runs.

| Page | Program | Toplevel created | Toplevel to first commit | Commit to frame used | First frame | Shader programs before the first frame |
|---|---|---|---|---|---|---|
| welcome | GNOME Weather 48 | 246.4 | 715.1 | 31.9 | 998.4 | 5: convert, colorize, rounded colour, border, box shadow |
| welcome | atomos-weather | 290.6 | 988.5 | 10.2 | 1,316.5 | 8: texture, colour, convert, mask, colorize, rounded colour, border, box shadow |
| place | GNOME Weather 48 | 233.1 | 948.5 | 45.2 | 1,227.0 | 8: the port's welcome page's eight |
| place | atomos-weather | 191.5 | 823.2 | 10.4 | 1,049.2 | 8: the same eight |

With `GSK_DEBUG=shaders` the programs came 40 to 125 ms apart, most about
50 ms, and the first frame followed the box shadow's. The port's welcome
page compiled its last program before its first frame at 571 to 637 ms
from `exec`, upstream's at 495 to 533 ms. With Cairo the same split shows
the port's toplevel created before upstream's on both pages (129.1
against 171.4 ms on the welcome page, 100.9 against 122.8 ms with a
place), and no compiling at all.

## What it means

- **R16.1 holds for memory** in every series. The port's RSS is smaller
  in every pair, and its PSS in 191 of 200 pairs; the nine others fall in
  the default renderer's series, where PSS moved with the machine's other
  GL clients. With Cairo, where PSS was steady, the largest difference is
  with a place shown: 22 MiB less PSS (29.8 against 51.8 MiB, 42 %).
  - Upstream maps a JavaScript engine (SpiderMonkey, 8.2 MiB of PSS),
    GJS, the typelibs, libgweather's database of places and libsoup. It
    also carries about 4.4 MiB more anonymous memory, the engine's heap
    among it.
  - The port carries its places in its binary (2.0 MiB of PSS).
  - At the same window size the port's PSS is 27.5 against 49.3 MiB on
    the welcome page, and 29.0 against 50.8 MiB with a place. At its own
    default size its window buffers take 3.5 MiB, against upstream's 0.6
    to 1.2 MiB: its window has 3.8 times the pixels.
- **R16.1 holds for the start with Cairo**, on both pages and at both
  sizes. The port is 57 to 89 ms faster per pair, and faster in 53 of 60
  pairs. That series takes Mesa out and shows what the two programs do
  themselves: upstream starts GJS and SpiderMonkey and evaluates its
  modules before it creates a window. The port's toplevel exists 22 to
  42 ms sooner.
- **With the default renderer, the start is Mesa's compiling.** Every run
  of 0103 to 0105, and of this record's "empty shader cache" series, starts
  with an empty `XDG_CACHE_HOME`, so llvmpipe compiles every shader
  program the first frame needs, about 50 ms each. With the cache kept, as
  it is for a person from the second start on, both programs start in a
  third to less than half of the time they took at a similar load with an
  empty cache. The port is faster on both pages (−66 and −81 ms per pair,
  17 of 20 each).
- **Where R16.1 does not hold**: the welcome page with the default
  renderer and an empty shader cache.
  - There the port is no faster. Its median is 81 ms slower in the first
    series, 11 ms slower in the second, and 97 ms slower at upstream's
    window size, slower in 11 to 15 of 20 pairs.
  - The cause is measured. The port's welcome page draws, in its first
    frame, three kinds of GTK render node that upstream's welcome page
    does not: a texture, a plain colour and a mask. Each makes llvmpipe
    compile one more shader program before that frame. Upstream's place
    page needs all eight programs as well, and there the port is faster.
  - The cost is paid once per shader cache. With the default renderer on a
    GPU, the compiling is the driver's and far cheaper.
  - What is to be done is the block's: find which widgets of the welcome
    page give those three nodes in the first frame (candidates: the
    application icon drawn as a texture, and a symbolic icon or the
    suggested-action button), and either draw them as upstream's page does
    or after the first frame. This record does not split that further.
- **The port's welcome page takes more memory than its place page**
  (39.2 against 29.8 MiB, Cairo). Its PSS there spreads from 29.3 to
  48.2 MiB in three groups. In the run read mapping by mapping the
  difference is heap: 15.8 against 5.9 MiB. Upstream's two pages differ
  by 3.5 MiB.
  - The welcome page alone looks up the city of the system's zone on a
    worker thread for its offer, and builds the welcome page's own places
    popover.
  - Which of these holds the heap is not measured. It is a lead for the
    block, since the welcome page is every first start.
- **Against the absolute budgets** (R16.3 and R22.9: warm ≤ 220 ms,
  PSS ≤ 150 MiB):
  - With Cairo the port is inside both on both pages: 216.7 and 125.7 ms,
    39.2 and 29.8 MiB. Upstream is over on the welcome page's time.
  - With the default renderer and the cache kept, the port is outside the
    time on this machine under load (250.6 and 258.0 ms). Its median PSS
    is 118.4 MiB on the welcome page, inside, and 163.3 MiB with a place,
    outside, in a series whose PSS moved by up to 40 MiB with the
    machine's other GL clients.
  - As in 0103 to 0105, those budgets are meant for a session that draws
    on a GPU, which a headless Weston with Pixman does not give a client.
    The verdict on them waits for reference hardware (desktop-quality
    DQ-8).

## Caveats

- 48 is not 50.0, the release the port follows; Debian 13 has no other.
  Upstream ran from a prefix under `/tmp` rather than `/usr`, from the
  package's own files. Only its launcher's prefix and the launcher's file
  name differ from an installed one.
- **No cold series.** Dropping the page cache (`drop_caches`) needs root,
  which this machine does not give the block. Only warm starts are
  measured; the "empty shader cache" series are warm for the page cache
  and cold for Mesa's shader cache.
- **The machine was loaded.** Other blocks' builds and tests ran
  throughout: a one-minute load average between 9 and 45 on 16 threads,
  the medians per series in the table. The script and both programs ran at
  `nice -n 19`.
  - The spread is therefore wide: the maxima are 1.5 to 3 times the
    medians.
  - The same series, welcome with the default renderer and an empty cache,
    gave medians near 1.3 s at a load of 37, and near 0.72 s at a load
    of 12.
  - Alternating the programs within pairs puts the same load on both. The
    paired column and the count of pairs the port won are given for that
    reason, and series are compared only within themselves.
- **PSS depends on the rest of the machine.** It shares a library's pages
  among every process that maps it. With the default renderer, `libLLVM`
  and `libgallium` (69 MiB of PSS in one run) were shared with other GL
  clients on the machine that came and went. PSS moved by up to 40 MiB
  between series and within a run, for both programs alike. RSS is stable
  and gives the same verdict in every pair.
- **No forecast in either program.** Upstream's network was cut by a
  network namespace; the port had no service. A comparison with a
  forecast shown needs upstream to fetch from `api.met.no` and the port's
  service to answer. It is not made here. The port's forecast arrives
  over a local socket after its first frame, so this record's first frames
  are not changed by it. Its memory with ten days of forecast drawn is
  not measured.
- **Location:** neither program had one. The system bus was absent for
  both, so upstream's GeoClue client failed at once, and the portal
  refused the port.
- **Window sizes differ by default** (439×414 against 1050×650). The
  `sized` series take that out; the tables give both.
- **The phase split and the shader names are small samples.** The split
  has 9 to 12 runs per program; its Cairo place series lost its last
  three runs when a second invocation of the script, started too early,
  took over the scratch directory's sockets, and those runs are discarded.
  The shader names come from 3 runs per program. The order and count of
  the programs were the same in every run of a page.
- The first pair of every series is discarded; no run of the timed series
  failed to reach its first frame.
