# 0347 -- GStreamer's start first in `main`: what it costs the first frame, and who writes GLib's table of value transformations

**Date:** 2026-12-25
**Question:** GLib writes its one table of value transformations without
a lock, and `GStreamer` started on a worker beside GTK wrote it from two
threads and corrupted the heap (measurement 0345). Started first in each
program's `main` instead, how much later does the first frame of the
Camera, the Sound Recorder and the Clocks come, warm and cold, against the
bounds of 20 and 150 ms the coordinator set (2026-12-24, roadmap M22.386)?
Which code of the libraries these apps link writes the table at all, and
does anything write it once the application exists?
**Answer:** **Within the bounds, and nothing writes it after the start.**
The first frame's first commit comes 5.4 to 6.1 ms later warm (median of
20 each) and 3.2 to 19.2 ms later cold (median of 7); the frame the
compositor has used, from 2.1 ms earlier to 7.1 ms later warm. Where
`GStreamer` rebuilds its registry -- a person's first start of such an
app, and the first after the plugins changed -- the first commit comes
0.29 to 0.34 s later (the frame used, 0.29 to 0.35 s), a cost the worker
had put after the first frame. The race forced -- a worker starting
`GStreamer` while the main thread makes GDK's first paintable, released
together -- fell in 10 of 9,000 processes started as before (9 aborts in
`realloc` or `free`, 1 `SIGSEGV`), and in none of 9,000 started as now;
0345's recipe, the Camera's unit tests 9,000 times at 128 at once, fell in
none.
The sources of every library the apps link
name four types that write the table after GObject's and `GStreamer`'s own
starts; registered at the start, under Callgrind the three apps write it
not once after their application exists, where the Sound Recorder before
the change wrote it and `GStreamer`'s table of value types 72 times after
it, 68 of them on its worker.

---

## Input and hardware

- **First frame:** the Azure build VM `atomos-build3`, 64 vCPUs, Debian 13,
  Linux 6.12.122 (cloud kernel), no GPU, shared with other lanes' runs;
  GLib 2.84.4 (`2.84.4-3~deb13u5`), GTK 4.18.6, libadwaita 1.7.6,
  `GStreamer` 1.26.2 and its base plugins 1.26.2 (`1.26.2-1+deb13u3`),
  Weston 14.0.2. The programs: `atomos-camera`, `atomos-sound-recorder` and
  `atomos-clocks`, `cargo build --release`, from the base `2de4b3ea19`
  ("before") and from this change ("after"); their SHA-256 are in
  appendix A.1.
- **Registrations:** `atomos-build8`, the same packages, valgrind 3.24's
  Callgrind; the release programs as above, and the debug window programs
  of the Sound Recorder, the Camera and the Clocks and the alarm service's
  test program, of this change.
- **Sources:** the release tarballs of GLib 2.84.4, GTK 4.18.6, libadwaita
  1.7.6, Pango 1.56.3, GdkPixbuf 2.42.12, graphene 1.10.8, cairo 1.18.4,
  HarfBuzz 10.2.0, json-glib 1.10.6, libgudev 238, PipeWire 1.4.2,
  `GStreamer` 1.26.2 and its base, good, bad and ugly plugins and libav
  1.26.2; and GLib's `main` of the day, `gobject/gvalue.c`. Then the
  modules loaded at run time, each searched whole for
  `g_value_register_transform_func` and `gst_value_register`, with no
  call found, by their archives' SHA-256: gst-plugins-rs 0.13.5, the
  tag's archive
  (`4bdebaedad4971dc11c8b7a24765e68f44e3a3ab242819f9d967a565802e27b9`),
  and the crates.io archives of the binding crates section 2 names;
  librsvg 2.60.0
  (`0b6ffccdf6e70afc9876882f5d2ce9ffcf2c713cbaaf1ad90170daa752e1eec3`);
  dconf 0.40.0
  (`cf7f22a4c9200421d8d3325c5c1b8b93a36843650c9f95d6451e20f0bcb24533`);
  glib-networking 2.80.1
  (`b80e2874157cd55071f1b6710fa0b911d5ac5de106a9ee2a4c9c7bee61782f8e`);
  and GdkPixbuf 2.42.12 again, its loaders with it
  (`b9505b3445b9a7e48ced34760c3bcb73e966df3ac94c95a148cb669ab748e3c7`).
  Debian builds `gstreamer1.0-gtk4` with its own packaged crates, of the
  same series; those were not read apart.

## Method

- **First frame,** measurement 0105's method (0103's): each start on one
  private headless Weston (`--renderer=pixman`, 1920x1080) and one private
  session bus, `LANG=C.UTF-8`, the memory settings backend, the three
  apps' compiled schemas, an empty home, `WAYLAND_DEBUG=client`, under
  `nice -n 19`; the time taken right before the fork, and from libwayland's
  log the first commit of a buffer on the toplevel and the `done` of the
  frame callback asked with it. The variants alternate, the order turned
  each round; one untimed start of each first, so that the registry
  exists. Each start waits until the VM's one-minute load is under a
  quarter of its cores (16); the load and the steal time are recorded for
  every start.
  - **Warm:** 20 starts of each.
  - **Cold:** 7 starts of each, every file either variant mapped in a warm
    run, the cache directory and the program itself evicted from the page
    cache by `posix_fadvise(POSIX_FADV_DONTNEED)` before each: the build
    VMs give no root for 0105's `drop_caches`.
  - **Rebuilt:** 7 starts of each with an empty cache directory of its own,
    where `GStreamer` rebuilds its registry.
- **Registrations:** each program under `valgrind --tool=callgrind
  --separate-threads=yes --trace-children=yes
  --dump-before=g_application_register`: every thread's calls counted
  apart, and a dump as the first application registers, so that part 1 of
  a thread's counts is what came before the application, and part 2 on
  what came after. Counted: the calls of `g_value_register_transform_func`
  and of `gst_value_register` (`GStreamer`'s own table of value types, as
  unlocked), with each caller and its library. An app ran 90 s from its
  start and was then dumped and ended; a test program ran to its end with
  a filter: the Sound Recorder's window tests `recording` and `play`, the
  Camera's `a_video`, the Clocks' `ring` and the alarm service's `ring`.
- **The race forced:** a probe of this block's research, put into the
  tree for its run alone (its source and the run: appendix A.3), one process a run,
  9,000 runs of each form, 64 at once, on `atomos-build19` (load 11 to 43,
  shared). Before: a worker starts `GStreamer` by `gstreamer::init`, as the
  Camera and the Sound Recorder did, while the main thread makes
  `gdk::Paintable::new_empty`, both let go by one barrier, the paintable
  delayed by 0 to 8 ms by the process's id so that the runs sweep
  `gst_init`'s span; the worker then plays a short `videotestsrc` pipeline.
  After: `atomos_gstreamer::start` and GDK's two types first, as a program
  now starts, then the same two threads, the worker reading the start.
- **Sources:** every call of `g_value_register_transform_func` and of
  `gst_value_register` outside tests, documentation and examples, read in
  its function: when it runs, and on which thread it can.

## Results

### 1. The first frame

Milliseconds from the fork, medians; least and most in brackets.

| App | Series | Starts | First commit, before | after | after - before | Frame used, before | after | after - before |
| --- | --- | ---: | --- | --- | ---: | ---: | ---: | ---: |
| Camera | warm | 20 | 184.0 [176.8, 344.4] | 189.6 [180.2, 357.4] | +5.6 | 200.3 | 200.6 | +0.2 |
| Sound Recorder | warm | 20 | 166.2 [160.6, 244.6] | 171.6 [164.1, 347.6] | +5.4 | 186.0 | 183.9 | -2.1 |
| Clocks | warm | 20 | 184.2 [176.3, 372.6] | 190.3 [179.6, 383.0] | +6.1 | 196.8 | 203.9 | +7.1 |
| Camera | cold | 7 | 977.3 [957.4, 999.5] | 984.9 [963.2, 1,033.6] | +7.6 | 987.4 | 995.0 | +7.6 |
| Sound Recorder | cold | 7 | 940.7 [311.2, 971.3] | 959.9 [869.1, 1,067.4] | +19.2 | 950.6 | 969.8 | +19.2 |
| Clocks | cold | 7 | 967.4 [867.6, 1,129.1] | 970.6 [968.4, 1,088.8] | +3.2 | 977.6 | 980.8 | +3.2 |
| Camera | rebuilt | 7 | 1,026.2 | 1,311.5 | +285.3 | 1,036.3 | 1,321.6 | +285.3 |
| Sound Recorder | rebuilt | 7 | 603.1 | 941.2 | +338.1 | 614.8 | 963.5 | +348.7 |
| Clocks | rebuilt | 7 | 590.6 | 913.1 | +322.5 | 603.9 | 927.1 | +323.2 |

The VM's one-minute load at the starts: a median of 4.4 and at most
18.6 (one cold start, whose wait had ended under 16 before the eviction);
no steal time. The proportional set size two seconds after the first
frame moved by under 4 MiB between the variants (Camera 156.5 and
156.8 MiB warm, Sound Recorder 150.4 and 150.2, Clocks 148.6 and 151.1).

### 2. Who writes the table: the sources

GObject's own start, as libgobject loads: `gvaluetransform.c`
(`_g_value_transforms_init`), `gobject.c:894` and `gparam.c:143`, 170
transformations. `GStreamer`'s own start, inside `gst_init`:
`gstvalue.c`'s `_priv_gst_value_initialize`, `gstcaps.c`,
`gststructure.c`, `gstcapsfeatures.c`. And four types that write as they are
first used, on whatever thread uses them first:

| Library | Where | Type | Writes |
| --- | --- | --- | --- |
| GDK 4.18.6 | `gdk/gdkpaintable.c:177-178`, the interface's default | `GdkPaintable` | 2 transformations |
| GDK 4.18.6 | `gdk/gdkrectangle.c:217-221`, the boxed type's first use | `GdkRectangle` | 2 transformations |
| gst-plugins-base 1.26.2, video | `gst-libs/gst/video/gstvideotimecode.c:45-48` | `GstVideoTimeCode` | 2 transformations, 1 value type |
| gst-plugins-base 1.26.2, pbutils | `gst-libs/gst/pbutils/encoding-profile.c:405-408` | `GstEncodingProfile` | 1 transformation, 1 value type |

The rest write neither table: libadwaita, Pango, GdkPixbuf with its
loaders, graphene, cairo, HarfBuzz, json-glib, libgudev, PipeWire, the
good, ugly and libav plugins, and GTK's media module; the bad plugins only
in `ipcpipeline`'s `plugin_init`, which `GStreamer` runs under its
plugin-loading lock and no app of these loads. GLib's `main` writes the
table without a lock as 2.84.4 does (`gvalue.c`: `transform_array =
g_bsearch_array_replace (...)`).

Nor do the modules those libraries load at run time from Debian 13's
packages: the Rust plugins of `gstreamer1.0-gtk4` (gst-plugins-rs 0.13.5,
whose `gtk4paintablesink` is the Camera's viewfinder), read whole with the
binding crates its `Cargo.lock` builds it with -- glib 0.20.9; gstreamer,
gstreamer-base, -video and -gl 0.23.5; gtk4, gdk4, gdk4-wayland and
gdk4-x11 0.9.6 --; librsvg 2.60.0's pixbuf loader; and the GIO modules of
dconf 0.40.0 (`libdconfsettings`) and glib-networking 2.80.1
(`libgiognutls`, `libgiognomeproxy`, `libgiolibproxy`). That is every GIO
module, pixbuf loader and GTK media module a Debian 13 build VM with the
desktop's packages has installed (in `/usr/lib/x86_64-linux-gnu`:
`gio/modules`, `gdk-pixbuf-2.0/2.10.0/loaders`, `gtk-4.0/4.0.0/media`).
The list is closed for these; a module a machine adds beyond them is not
read.

So the change registers the GStreamer side's two at `atomos_gstreamer`'s
start and GDK's two as the desktop kit makes the application, on the main
thread, before there is a second.

### 3. Who writes the table: the counts

| Program | Before the application, thread 1 | After it | On another thread |
| --- | --- | ---: | ---: |
| Camera, after | 207 transformations, 40 value types | 0 | 0 |
| Sound Recorder, after | 207, 40 | 0 | 0 |
| Clocks, after | 207, 40 | 0 | 0 |
| Sound Recorder, **before** | 170, 0 | 34 transformations, 38 value types | 30 and 38, thread 12 |
| Sound Recorder's window tests `recording` | all of them | 0 | 0 |
| Sound Recorder's window tests `play` | all of them | 0 | 0 |
| Camera's window tests `a_video` (274 threads; 7 of 10 passed, 3 failed their speed bounds under Callgrind) | all of them | 0 | 0 |
| Clocks' window tests `ring` | all of them | 0 | 0 |
| the alarm service's tests `ring` | all of them | 0 | 0 |

The 207 transformations of an app after the change, by library:
libgobject 170, libgstreamer 30, libgstvideo 2, libgtk-4 4, libgstpbutils
1; the 40 value types: libgstreamer 38, libgstvideo 1, libgstpbutils 1 --
the table of section 2, and nothing else. Before the change the Sound
Recorder wrote GDK's 4 on its main thread after the application was
registered, and `GStreamer`'s 30 transformations and 38 value types on
thread 12, its worker: the two writers of 0345, in one run (72 calls of
the two functions after the application, 68 off the main thread). The test programs' filtered tests record, play, film and ring with
`GStreamer`'s streaming threads running, and none of those threads wrote
the table. A test program's processes are counted each: the harness's
own, which starts the display, and the one its tests run in.

### 4. The race forced

| Form | Runs | Ended by its test | `SIGABRT` | `SIGSEGV` |
| --- | ---: | ---: | ---: | ---: |
| before: `gst_init` on a worker beside GDK's first paintable | 9,000 | 8,990 | 9 | 1 |
| after: the start first, then the same two threads | 9,000 | 9,000 | 0 | 0 |

The aborts said `realloc(): invalid old size` and `double free or
corruption (!prev)`, the heap's state 0345's cores showed. The base
plugins' `timecodestamper` is not on that VM, so the probe's pipeline made
no time code on a streaming thread; the counts of section 3 show that
none was made after the start anyway.

### 5. 0345's recipe again

atomos-camera's unit test program of this change (a debug build, not 0345's
coverage build), 9,000 runs at 128 at once on `atomos-build19`, the VM's
load rising to 577: no run ended by a signal. 1,767 ended with status
101, every one by the speed bound
`pipeline::tests::the_processor_converts_a_1080p_frame_within_a_frame_s_period`
under that overload, as 0345 counted it (1,789 of its 9,000 before). Its 5
faults came from a paintable made on a test thread beside the unit tests'
starts of `GStreamer`, a test M22.362 moved into the window program; a
unit test program has no `main` to start `GStreamer` in first, and a GDK
object made on one of its threads beside another's start can race again.

## What it means

- **The first way holds:** `GStreamer` is started first in `main` in every
  program that uses it -- the Camera, the Sound Recorder, the Clocks and
  their alarm service -- and the rulebook's R12.4 and decision 0111 §6 are
  amended with the case. The second way, the worker kept and the main
  thread's registrations made first, was not needed; it would have kept the
  registry's rebuild after the first frame.
- **No two threads write the table:** what writes it is written by the
  start and the kit before the application, and the counts show nothing
  writing it after. That holds for the versions read: the crate's and the
  kit's tests hold the series (`GStreamer` 1.26, GTK 4.18), so that a new
  release makes the list be read again by this method.
- **The cost where the registry is rebuilt** is now before the first
  frame: about a third of a second, at a person's first start of a media
  app and at the first after the plugins changed. An image that brings
  its registry built would take it away (decision 0111's consequences
  already name a registry made at build time): roadmap M22.363, which
  this measurement's figures make a cost before the first frame -- at a
  login whose session starts the media apps after an update, one rebuild
  each. Not measured here, and not built.
- **A unit test program stays outside the order:** libtest has no
  `main` to start `GStreamer` in, so such a program may make no GDK object
  off GTK's thread beside its tests' starts; GDK's objects belong in the
  window programs, whose tests run on GTK's thread after the program's
  `main` started `GStreamer` (as M22.362 moved the Camera's).
- **The race was real in the product:** the Sound Recorder's run before
  the change shows both writers after its application exists, on two
  threads.

## Caveats

- The first commit is the program's own work; the frame used waits for
  Weston's next repaint, which rounds a difference of a few milliseconds
  away or up, so the warm bound is judged on both.
- The cold series cannot evict what other processes map (Weston's and the
  bus's libraries, others' processes on a shared VM): one Sound Recorder
  start before the change took 311 ms, a start whose files stayed partly
  cached. The medians are of 7.
- The rebuilt series starts with every cache empty, fontconfig's and
  GTK's too, alike for both variants; the difference is `GStreamer`'s.
- Callgrind runs one thread at a time: it counts who writes and when, not
  whether two writes overlap; that the writes can no longer overlap
  follows from the counts and the order.
- 0345's recipe ran here on the Camera's unit test program of a debug
  build, not of the coverage build 0345 ran: the same tests and the same
  writers, without the coverage counters' extra time between them.
- The forced race is a probe program built for this measurement, its
  source in appendix A.3, and no test of the tree: it sleeps, and it
  spends a process on one race. What keeps the order is the crate's and
  the kit's tests, which find the list's types absent before the start
  and present after it, and the refusal of `gstreamer::init` anywhere
  else. Every command line, script and raw row of this measurement is in
  the appendix, so that a new series of GTK or `GStreamer`, which those
  tests refuse until the list is read again, is measured the same way.
- The alarm service's first ring and a second instance's start, which
  hands its command line to the first and ends, were not measured: each
  now starts `GStreamer` before anything else too, with the registry
  cached a few milliseconds by the series above.
- A unit test program has no `main` of its own: its tests start
  `GStreamer` on libtest's threads, as each first needs it. The order
  holds for programs and for the window and integration test programs,
  which start it first in `main`; a unit test that makes a GDK paintable
  beside the tests that start `GStreamer` would race as 0345's did.

## Appendix: how to repeat it

Everything this measurement ran, as it ran, so that a later series of GTK or `GStreamer` -- which the crate's and the kit's tests refuse until the list is read again -- can be measured by the same method. Each run went through `vm-run.sh <worktree> -- bash -c '<script>'` on the VM named; `$TREE` is the change's worktree there and `$BASE` a worktree of the base `2de4b3ea19`, each built with `cargo build --locked --release` (the programs) or `cargo test --locked --no-run` (the test programs); `$HOME` is the running user's home. The probe of A.3 is a test file put into `crates/atomos-camera/tests/` for the run and taken out after: a test of the tree it is not (it sleeps, and it holds a process for one race).

### A.1 The first frame

On `atomos-build3`. The run, verbatim:

```sh
set -e
M=$TREE/target/gstinit
rm -rf $M; mkdir -p $M/before $M/after $M/schemas
for a in camera sound-recorder clocks; do cp $BASE/target/release/atomos-$a $M/before/; cp target/release/atomos-$a $M/after/; done
cp crates/atomos-camera/data/*.gschema.xml crates/atomos-sound-recorder/data/*.gschema.xml crates/atomos-clocks/data/*.gschema.xml $M/schemas/
glib-compile-schemas $M/schemas
sha256sum $M/before/* $M/after/*
hostname; nproc; uname -r; cat /proc/loadavg
dpkg-query -W libglib2.0-0t64 libgtk-4-1 libadwaita-1-0 libgstreamer1.0-0 libgstreamer-plugins-base1.0-0 weston
# the script below, written to $M/firstframe.py
nice -n 19 python3 -I $M/firstframe.py $M/firstframe.tsv 20 7 7 $M/schemas camera=$M/before/atomos-camera,$M/after/atomos-camera sound-recorder=$M/before/atomos-sound-recorder,$M/after/atomos-sound-recorder clocks=$M/before/atomos-clocks,$M/after/atomos-clocks
echo DONE
```

`firstframe.py`:

```python
#!/usr/bin/python3 -I
"""First frame of the apps with GStreamer started in main and without (block gstreamerinit).

usage: firstframe.py OUT WARM COLD REBUILT SCHEMAS APP=BEFORE,AFTER...

Measurement 0105's method (0103's: desk1-research/perf/startup.py), with three changes:
- cold starts evict the programs' files from the page cache by posix_fadvise(DONTNEED) -- every
  file either variant mapped in a warm run, and GStreamer's registry and every file of the cache
  directory -- because the build VMs give no root for drop_caches;
- a third series, REBUILT, starts each variant with an empty cache directory of its own, as a
  person's first start after an update of the plugins: GStreamer then rebuilds its registry;
- each start waits (up to 15 minutes) for the VM's one-minute load to fall under a quarter of
  its cores, and load and steal are recorded for every start.

Each start: WAYLAND_DEBUG=client on a private headless Weston (pixman) and a private session bus;
t0 right before the fork; from libwayland's log, the first commit with a buffer on the toplevel
and the wl_callback.done of the frame callback requested with it ('frame done'). Two seconds
after frame done the program's PSS is read and it is ended. The variants alternate, BEFORE first
in odd rounds and AFTER first in even ones. One untimed start of each variant comes first, so
that the registry exists (it is discarded).
Output: TSV rows: app variant series round first_commit_ms frame_done_ms pss_kib load1 steal_ms.
"""
import os, re, signal, subprocess, sys, tempfile, time

LINE = re.compile(r'^\[\s*(\d+)\.(\d+)\]\s*(?:\{[^}]*\}\s*)?(->)?\s*(\w+)[#@](\d+)\.(\w+)\((.*)\)\s*$')
ID = re.compile(r'(\w+)[#@](\d+)')


def parse(path):
    res, surf_of_xdg, top, attach, frame_cb, want = {}, {}, None, {}, {}, None
    for line in open(path, errors='replace'):
        m = LINE.match(line)
        if not m:
            continue
        ts = int(m.group(1)) + int(m.group(2)) / 1000.0
        req, iface, oid, msg, args = m.group(3), m.group(4), m.group(5), m.group(6), m.group(7)
        if req and iface == 'xdg_wm_base' and msg == 'get_xdg_surface':
            ids = ID.findall(args)
            if len(ids) >= 2:
                surf_of_xdg[ids[0][1]] = ids[1][1]
        elif req and iface == 'xdg_surface' and msg == 'get_toplevel' and top is None:
            top = surf_of_xdg.get(oid)
        elif req and iface == 'wl_surface' and oid == top and 'first_commit' not in res:
            if msg == 'attach':
                attach[oid] = not args.strip().startswith('nil')
            elif msg == 'frame':
                ids = ID.findall(args)
                if ids:
                    frame_cb[oid] = ids[0][1]
            elif msg == 'commit' and attach.get(oid):
                res['first_commit'] = ts
                want = frame_cb.get(oid)
        elif not req and iface == 'wl_callback' and msg == 'done' and want == oid:
            res['frame_done'] = ts
            break
    return res


def tree(root):
    kids = {}
    for d in os.listdir('/proc'):
        if d.isdigit():
            try:
                s = open('/proc/%s/stat' % d).read()
                kids.setdefault(int(s[s.rindex(')') + 2:].split()[1]), []).append(int(d))
            except (OSError, ValueError):
                pass
    out, todo = [], [root]
    while todo:
        p = todo.pop()
        out.append(p)
        todo.extend(kids.get(p, []))
    return out


def pss(pids):
    total = 0
    for p in pids:
        try:
            for line in open('/proc/%d/smaps_rollup' % p):
                f = line.split()
                if f[0] == 'Pss:':
                    total += int(f[1])
        except OSError:
            pass
    return total


def mapped(pids):
    files = set()
    for p in pids:
        try:
            for line in open('/proc/%d/maps' % p):
                f = line.split(None, 5)
                if len(f) == 6 and f[5].startswith('/') and not f[5].rstrip().endswith('(deleted)'):
                    files.add(f[5].rstrip('\n'))
        except OSError:
            pass
    return files


def evict(paths):
    evicted = 0
    for path in sorted(paths):
        try:
            fd = os.open(path, os.O_RDONLY)
        except OSError:
            continue
        try:
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            evicted += 1
        finally:
            os.close(fd)
    return evicted


def files_under(directory):
    out = set()
    for root, _, names in os.walk(directory):
        for name in names:
            out.add(os.path.join(root, name))
    return out


def steal():
    f = open('/proc/stat').readline().split()
    return int(f[8]) * 1000 // os.sysconf('SC_CLK_TCK')


def main():
    out_path, warm, cold, rebuilt, schemas = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
    apps = []
    for a in sys.argv[6:]:
        name, paths = a.split('=', 1)
        before, after = paths.split(',')
        apps.append((name, [('before', before), ('after', after)]))
    work = tempfile.mkdtemp(prefix='gstinit-')
    os.chmod(work, 0o700)
    for d in ('home', 'config', 'data', 'cache'):
        os.mkdir(os.path.join(work, d))
    weston = subprocess.Popen(['/usr/bin/weston', '--backend=headless', '--renderer=pixman', '--no-config',
                               '--idle-time=0', '--width=1920', '--height=1080', '--socket=wl-gst'],
                              env={'XDG_RUNTIME_DIR': work}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    bus = subprocess.Popen(['/usr/bin/dbus-daemon', '--session', '--nofork', '--nopidfile',
                            '--address=unix:path=%s/bus' % work],
                           env={'XDG_RUNTIME_DIR': work}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(500):
        if os.path.exists(work + '/wl-gst') and os.path.exists(work + '/bus'):
            break
        time.sleep(0.01)
    base_env = {'XDG_RUNTIME_DIR': work, 'WAYLAND_DISPLAY': 'wl-gst', 'GDK_BACKEND': 'wayland',
                'DBUS_SESSION_BUS_ADDRESS': 'unix:path=%s/bus' % work, 'HOME': work + '/home',
                'XDG_CONFIG_HOME': work + '/config', 'XDG_DATA_HOME': work + '/data',
                'XDG_CACHE_HOME': work + '/cache', 'LANG': 'C.UTF-8', 'PATH': '/usr/bin:/bin',
                'GSETTINGS_BACKEND': 'memory', 'GSETTINGS_SCHEMA_DIR': schemas,
                'WAYLAND_DEBUG': 'client', 'NO_AT_BRIDGE': '1'}
    out = open(out_path, 'a')
    closure = set()

    def quiet():
        # The brief's condition: the VM's load under a quarter of its cores.
        limit = os.cpu_count() / 4
        deadline = time.time() + 900
        while time.time() < deadline:
            if float(open('/proc/loadavg').read().split()[0]) < limit:
                return
            time.sleep(5)

    def one(name, variant, command, series, round_, cache=None):
        env = dict(base_env)
        if cache:
            env['XDG_CACHE_HOME'] = cache
        log = os.path.join(work, 'wl.log')
        err = open(log, 'w')
        load1 = open('/proc/loadavg').read().split()[0]
        s0 = steal()
        t0 = time.time_ns()
        p = subprocess.Popen([command], env=env, stdout=subprocess.DEVNULL, stderr=err, start_new_session=True)
        t0_wl = ((t0 // 1000) % (1 << 32)) / 1000.0
        res, deadline = {}, time.time() + 60
        while time.time() < deadline and 'frame_done' not in res:
            time.sleep(0.005)
            res = parse(log)
        s1 = steal()
        time.sleep(2.0)
        pids = tree(p.pid)
        memory = pss(pids)
        closure.update(mapped(pids))
        os.killpg(p.pid, signal.SIGTERM)
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
        ms = lambda k: '%.1f' % ((res[k] - t0_wl) % 4294967.296) if k in res else 'NA'
        row = [name, variant, series, str(round_), ms('first_commit'), ms('frame_done'), str(memory), load1,
               str(s1 - s0)]
        out.write('\t'.join(row) + '\n')
        out.flush()
        print('\t'.join(row), flush=True)

    try:
        for name, variants in apps:
            for variant, command in variants:
                one(name, variant, command, 'prime', 0)
        for series, count in (('warm', warm), ('cold', cold), ('rebuilt', rebuilt)):
            for round_ in range(1, count + 1):
                for name, variants in apps:
                    order = variants if round_ % 2 else list(reversed(variants))
                    for variant, command in order:
                        cache = None
                        quiet()
                        if series == 'cold':
                            subprocess.run(['sync'])
                            evict(closure | files_under(work + '/cache') | {command})
                            time.sleep(1.0)
                        elif series == 'rebuilt':
                            cache = tempfile.mkdtemp(dir=work)
                        one(name, variant, command, series, round_, cache)
                        if cache:
                            subprocess.run(['rm', '-rf', '--', cache])
        out.write('# closure %d files\n' % len(closure))
    finally:
        for proc in (weston, bus):
            proc.terminate()
            proc.wait()
        doc = os.path.join(work, 'doc')
        if os.path.ismount(doc):
            subprocess.run(['fusermount3', '-u', '-z', doc], stderr=subprocess.DEVNULL)
        subprocess.run(['rm', '-rf', '--', work], stderr=subprocess.DEVNULL)


main()
```

`summary.py`, which made section 1's medians from the rows: `python3 -I summary.py firstframe.tsv`.

```python
#!/usr/bin/python3 -I
"""Medians of firstframe.py's rows: per app, series and variant, and the difference after - before.

usage: summary.py TSV
"""
import statistics, sys

rows = {}
loads, steals = [], []
for line in open(sys.argv[1]):
    if line.startswith('#'):
        continue
    f = line.rstrip('\n').split('\t')
    if len(f) != 9 or f[2] == 'prime':
        continue
    app, variant, series, _, _, done, pss, load, steal = f
    if done == 'NA':
        rows.setdefault((app, series, variant), []).append(None)
        continue
    rows.setdefault((app, series, variant), []).append((float(done), int(pss)))
    loads.append(float(load))
    steals.append(int(steal))
print('app\tseries\tvariant\truns\tmissing\tmedian_ms\tmin\tmax\tpss_median_mib')
for (app, series, variant), values in sorted(rows.items()):
    got = [v for v in values if v]
    times = [t for t, _ in got]
    print('%s\t%s\t%s\t%d\t%d\t%.1f\t%.1f\t%.1f\t%.1f' % (
        app, series, variant, len(got), len(values) - len(got), statistics.median(times), min(times), max(times),
        statistics.median([p for _, p in got]) / 1024))
print()
print('app\tseries\tafter-before_median_ms')
for (app, series, variant) in sorted(rows):
    if variant != 'after':
        continue
    a = [t for t, _ in filter(None, rows[(app, series, 'after')])]
    b = [t for t, _ in filter(None, rows[(app, series, 'before')])]
    print('%s\t%s\t%+.1f' % (app, series, statistics.median(a) - statistics.median(b)))
print()
print('load1 at the starts: median %.2f, max %.2f; steal per start: max %d ms' % (
    statistics.median(loads), max(loads), max(steals)))
```

The run's output: the programs' SHA-256, the VM and its packages, and every start's row -- app, variant, series, round, first commit and frame used in ms from the fork, the proportional set size in KiB, the one-minute load, the steal time in ms. The `prime` rows are the untimed first starts.

```text
1940d7e02f8795f8032355db3d01ee4c41a641724454cd19fbcc5c6293d7d2ab  $TREE/target/gstinit/before/atomos-camera
dce0cfeec30908c9cf1a876bc3669e201fe8d9e300cbcee17f45c3a3bcb8deac  $TREE/target/gstinit/before/atomos-clocks
7989389fc5542806ecf1d5ca6b9179c9d3601eab3f62f25cfb5e9966a7764e92  $TREE/target/gstinit/before/atomos-sound-recorder
d1b6a146a3c752bcc432749a0894803592d1a7fb61c6c0fdcf9b006e06f4f4c1  $TREE/target/gstinit/after/atomos-camera
161480385fd02972c75cd4fc931c8bf939ebf44f0858e88944fbc1089f756eb8  $TREE/target/gstinit/after/atomos-clocks
3e0be9b7829edbbf56a980d5e8f43869cb382b322665916dac4d9dc8bbe4bf5a  $TREE/target/gstinit/after/atomos-sound-recorder
atomos-build3
64
6.12.122+deb13-cloud-amd64
3.37 4.00 7.87 3/7152 200776
libadwaita-1-0:amd64	1.7.6-1~deb13u1
libglib2.0-0t64:amd64	2.84.4-3~deb13u5
libgstreamer-plugins-base1.0-0:amd64	1.26.2-1+deb13u3
libgstreamer1.0-0:amd64	1.26.2-2
libgtk-4-1:amd64	4.18.6+ds-2
weston	14.0.2-1
camera	before	prime	0	1202.9	1213.0	195060	3.37	0
camera	after	prime	0	238.6	252.9	165419	3.37	0
sound-recorder	before	prime	0	166.7	175.0	171297	3.26	0
sound-recorder	after	prime	0	195.0	198.9	154750	3.26	0
clocks	before	prime	0	182.6	186.0	154101	5.08	0
clocks	after	prime	0	350.9	369.8	157773	5.08	0
camera	before	warm	1	176.9	198.3	161302	4.83	0
camera	after	warm	1	184.7	198.8	161488	4.83	0
sound-recorder	before	warm	1	167.0	187.6	154770	4.61	0
sound-recorder	after	warm	1	166.5	182.4	154796	4.61	0
clocks	before	warm	1	180.0	193.8	153971	4.61	0
clocks	after	warm	1	186.9	189.6	157570	4.40	0
camera	after	warm	2	186.6	199.7	161900	4.40	0
camera	before	warm	2	186.4	187.7	162315	4.36	0
sound-recorder	after	warm	2	171.8	187.4	155041	4.36	0
sound-recorder	before	warm	2	167.0	172.6	150855	4.17	0
clocks	after	warm	2	184.4	186.1	154001	4.17	0
clocks	before	warm	2	182.3	187.8	149932	4.08	0
camera	before	warm	3	181.8	186.0	160106	4.08	0
camera	after	warm	3	192.4	200.8	159831	3.99	0
sound-recorder	before	warm	3	160.6	186.7	150158	3.99	0
sound-recorder	after	warm	3	173.5	181.0	150227	3.83	0
clocks	before	warm	3	180.9	184.6	149680	3.83	0
clocks	after	warm	3	179.6	198.9	153186	3.61	0
camera	after	warm	4	188.1	190.0	156713	3.61	0
camera	before	warm	4	179.6	203.1	157066	3.61	0
sound-recorder	after	warm	4	168.0	185.0	150073	3.56	0
sound-recorder	before	warm	4	168.0	184.5	150283	3.56	0
clocks	after	warm	4	191.4	206.8	152950	3.35	0
clocks	before	warm	4	182.7	187.9	150502	3.35	0
camera	before	warm	5	176.8	183.1	156079	3.24	0
camera	after	warm	5	184.1	201.5	156216	3.24	0
sound-recorder	before	warm	5	169.3	187.3	148921	3.06	0
sound-recorder	after	warm	5	168.7	184.1	149464	3.06	0
clocks	before	warm	5	181.9	185.1	153931	3.06	0
clocks	after	warm	5	191.4	214.0	157668	3.06	0
camera	after	warm	6	187.9	200.1	157940	2.97	0
camera	before	warm	6	186.1	200.5	158268	2.97	0
sound-recorder	after	warm	6	171.3	183.9	151233	2.90	0
sound-recorder	before	warm	6	163.7	185.5	150974	2.90	0
clocks	after	warm	6	190.4	212.0	153333	2.90	0
clocks	before	warm	6	187.5	200.4	149964	2.82	0
camera	before	warm	7	181.2	198.7	158595	2.82	0
camera	after	warm	7	186.4	201.2	157539	2.68	0
sound-recorder	before	warm	7	163.3	174.1	154517	2.68	0
sound-recorder	after	warm	7	178.6	182.4	154857	2.62	0
clocks	before	warm	7	185.9	190.9	150153	2.62	0
clocks	after	warm	7	184.9	200.7	153996	2.41	0
camera	after	warm	8	191.0	200.3	157728	2.41	0
camera	before	warm	8	186.2	201.0	157663	2.22	0
sound-recorder	after	warm	8	174.8	201.1	150842	2.22	0
sound-recorder	before	warm	8	165.3	184.6	151242	2.20	0
clocks	after	warm	8	189.7	209.5	153551	2.20	0
clocks	before	warm	8	185.7	203.1	150053	2.18	0
camera	before	warm	9	183.3	200.0	157524	2.18	0
camera	after	warm	9	190.4	200.3	157974	2.18	0
sound-recorder	before	warm	9	162.4	175.6	150827	2.01	0
sound-recorder	after	warm	9	166.9	183.6	151123	2.01	0
clocks	before	warm	9	181.0	183.6	154123	2.01	0
clocks	after	warm	9	192.3	200.6	157776	2.01	0
camera	after	warm	10	204.4	226.3	161582	2.09	0
camera	before	warm	10	182.4	189.6	161609	2.09	0
sound-recorder	after	warm	10	164.1	176.6	155067	2.00	0
sound-recorder	before	warm	10	164.9	184.5	154862	2.00	0
clocks	after	warm	10	185.6	198.9	157472	1.84	0
clocks	before	warm	10	177.7	186.9	154074	1.84	0
camera	before	warm	11	178.3	190.0	162089	1.84	0
camera	after	warm	11	180.2	201.0	162289	1.77	0
sound-recorder	before	warm	11	166.6	175.6	154308	1.77	0
sound-recorder	after	warm	11	172.0	184.0	154828	1.71	0
clocks	before	warm	11	180.2	188.1	153913	1.71	0
clocks	after	warm	11	190.0	201.1	157647	1.65	0
camera	after	warm	12	192.8	200.0	161444	1.65	0
camera	before	warm	12	183.1	200.1	162266	2.64	0
sound-recorder	after	warm	12	165.6	175.9	154886	2.64	0
sound-recorder	before	warm	12	176.3	186.0	154034	4.91	0
clocks	after	warm	12	190.2	214.1	157702	4.91	0
clocks	before	warm	12	186.8	199.8	153743	4.60	0
camera	before	warm	13	187.1	213.3	161636	4.60	0
camera	after	warm	13	193.6	201.3	161275	4.60	0
sound-recorder	before	warm	13	174.8	189.0	154032	4.47	0
sound-recorder	after	warm	13	168.7	186.2	150989	4.47	0
clocks	before	warm	13	186.9	208.3	149880	4.51	0
clocks	after	warm	13	186.5	200.6	153693	4.51	0
camera	after	warm	14	194.2	199.8	158011	4.31	0
camera	before	warm	14	190.0	200.7	157550	4.31	0
sound-recorder	after	warm	14	172.1	175.4	150546	4.05	0
sound-recorder	before	warm	14	164.6	186.5	151221	4.05	0
clocks	after	warm	14	193.9	214.2	153495	3.72	0
clocks	before	warm	14	188.0	200.9	149824	3.72	0
camera	before	warm	15	200.4	226.6	157304	3.50	0
camera	after	warm	15	189.6	200.8	157803	3.50	0
sound-recorder	before	warm	15	187.7	199.7	150447	3.30	0
sound-recorder	after	warm	15	174.6	184.8	150997	3.30	0
clocks	before	warm	15	186.5	211.8	149832	3.12	0
clocks	after	warm	15	190.5	199.4	153817	3.12	0
camera	after	warm	16	189.5	199.9	156214	3.12	0
camera	before	warm	16	177.4	202.7	157873	3.03	0
sound-recorder	after	warm	16	164.9	174.9	155056	3.03	0
sound-recorder	before	warm	16	165.8	187.4	154921	2.79	0
clocks	after	warm	16	190.8	213.2	157393	2.79	0
clocks	before	warm	16	176.7	200.3	153838	2.72	0
camera	before	warm	17	184.7	199.8	162140	2.72	0
camera	after	warm	17	188.6	203.4	161955	2.58	0
sound-recorder	before	warm	17	161.8	186.7	155022	2.58	0
sound-recorder	after	warm	17	170.2	182.0	155003	2.46	0
clocks	before	warm	17	176.3	190.1	154100	2.46	0
clocks	after	warm	17	185.7	199.9	158200	2.26	0
camera	after	warm	18	186.0	189.5	161619	2.26	0
camera	before	warm	18	237.1	253.2	161534	3.60	0
sound-recorder	after	warm	18	174.8	200.3	154793	3.60	0
sound-recorder	before	warm	18	163.3	186.0	154806	3.47	0
clocks	after	warm	18	240.1	266.8	155424	3.47	0
clocks	before	warm	18	219.2	235.4	151014	3.47	0
camera	before	warm	19	239.8	260.3	161002	3.84	0
camera	after	warm	19	194.7	214.2	161958	3.84	0
sound-recorder	before	warm	19	167.4	175.5	154204	3.77	0
sound-recorder	after	warm	19	173.3	186.7	154832	3.77	0
clocks	before	warm	19	282.2	286.7	153881	3.63	0
clocks	after	warm	19	383.0	394.4	154710	3.63	0
camera	after	warm	20	357.4	372.1	161718	6.94	0
camera	before	warm	20	344.4	368.5	160421	6.94	0
sound-recorder	after	warm	20	347.6	373.2	152752	10.95	0
sound-recorder	before	warm	20	244.6	253.3	154773	10.95	0
clocks	after	warm	20	381.7	397.5	154686	11.83	0
clocks	before	warm	20	372.6	377.9	153391	11.83	0
camera	before	cold	1	976.0	986.1	156160	14.91	0
camera	after	cold	1	963.2	973.3	155176	13.95	0
sound-recorder	before	cold	1	957.5	967.3	149303	13.00	0
sound-recorder	after	cold	1	981.2	991.4	150012	12.28	0
clocks	before	cold	1	1129.1	1140.1	146585	18.55	0
clocks	after	cold	1	968.4	978.7	154739	14.94	0
camera	after	cold	2	1033.6	1043.6	161892	13.99	0
camera	before	cold	2	974.9	985.1	162048	13.35	0
sound-recorder	after	cold	2	959.9	969.8	152114	12.60	0
sound-recorder	before	cold	2	971.3	981.1	152323	11.75	0
clocks	after	cold	2	1088.8	1098.9	155104	10.97	0
clocks	before	cold	2	867.6	878.0	149862	10.41	0
camera	before	cold	3	957.4	967.5	157060	10.41	0
camera	after	cold	3	978.8	989.0	126120	10.38	0
sound-recorder	before	cold	3	593.4	603.3	154521	10.03	0
sound-recorder	after	cold	3	1067.4	1077.4	152255	9.62	0
clocks	before	cold	3	968.5	978.8	153450	9.57	0
clocks	after	cold	3	969.9	979.9	155080	9.21	0
camera	after	cold	4	984.9	995.0	158885	8.79	0
camera	before	cold	4	990.0	1000.0	160810	8.41	0
sound-recorder	after	cold	4	965.8	975.8	153271	8.21	0
sound-recorder	before	cold	4	311.2	321.1	151725	7.96	0
clocks	after	cold	4	970.6	980.8	157103	7.88	0
clocks	before	cold	4	957.6	967.8	153630	7.65	0
camera	before	cold	5	998.8	1008.9	161888	7.44	0
camera	after	cold	5	983.0	993.1	161224	7.48	0
sound-recorder	before	cold	5	940.7	950.6	153118	7.36	0
sound-recorder	after	cold	5	948.2	958.1	154557	7.41	0
clocks	before	cold	5	967.4	977.6	153779	7.14	0
clocks	after	cold	5	969.9	980.2	156699	6.89	0
camera	after	cold	6	993.9	1004.0	161804	6.90	0
camera	before	cold	6	977.3	987.4	162328	6.59	0
sound-recorder	after	cold	6	869.1	879.1	153756	6.59	0
sound-recorder	before	cold	6	936.6	946.5	153116	6.38	0
clocks	after	cold	6	972.4	982.6	157307	6.11	0
clocks	before	cold	6	964.0	974.1	153943	5.78	0
camera	before	cold	7	999.5	1009.8	162377	5.40	0
camera	after	cold	7	988.6	998.6	162070	5.12	0
sound-recorder	before	cold	7	969.4	979.3	154177	4.87	0
sound-recorder	after	cold	7	880.4	890.3	153619	4.64	0
clocks	before	cold	7	971.9	982.1	153794	4.51	0
clocks	after	cold	7	971.4	981.5	157030	4.39	0
camera	before	rebuilt	1	1181.5	1193.5	194167	4.39	0
camera	after	rebuilt	1	1817.4	1827.6	193606	6.84	0
sound-recorder	before	rebuilt	1	646.8	668.7	183732	7.41	0
sound-recorder	after	rebuilt	1	982.5	996.2	182578	7.41	0
clocks	before	rebuilt	1	590.6	603.9	183984	7.62	0
clocks	after	rebuilt	1	909.5	914.9	186498	7.17	0
camera	after	rebuilt	2	1265.8	1276.0	192985	7.17	0
camera	before	rebuilt	2	1026.5	1036.7	193923	6.76	0
sound-recorder	after	rebuilt	2	998.0	1008.0	182252	6.30	0
sound-recorder	before	rebuilt	2	590.4	614.8	183213	6.30	0
clocks	after	rebuilt	2	904.8	917.4	186726	6.19	0
clocks	before	rebuilt	2	588.2	595.8	184019	5.86	0
camera	before	rebuilt	3	974.3	993.6	194689	5.86	0
camera	after	rebuilt	3	1273.7	1283.9	193206	5.63	0
sound-recorder	before	rebuilt	3	592.1	608.0	183305	5.34	0
sound-recorder	after	rebuilt	3	975.7	985.9	181872	5.34	0
clocks	before	rebuilt	3	1014.1	1025.2	183293	12.28	0
clocks	after	rebuilt	3	909.0	919.3	182944	15.00	0
camera	after	rebuilt	4	1311.5	1321.6	188974	14.11	0
camera	before	rebuilt	4	1003.2	1013.3	189681	13.38	0
sound-recorder	after	rebuilt	4	941.2	963.5	177512	13.38	0
sound-recorder	before	rebuilt	4	603.1	612.3	179111	12.79	0
clocks	after	rebuilt	4	920.0	946.2	182658	12.01	0
clocks	before	rebuilt	4	579.2	589.6	179372	12.01	0
camera	before	rebuilt	5	986.3	988.8	189174	11.21	0
camera	after	rebuilt	5	1274.1	1284.1	189646	11.21	0
sound-recorder	before	rebuilt	5	602.3	608.2	157596	10.47	0
sound-recorder	after	rebuilt	5	889.1	892.8	182356	10.19	0
clocks	before	rebuilt	5	586.9	595.4	183623	10.19	0
clocks	after	rebuilt	5	913.1	927.1	186752	9.45	0
camera	after	rebuilt	6	2191.2	2201.2	192856	9.45	0
camera	before	rebuilt	6	1026.2	1036.3	194942	15.17	0
sound-recorder	after	rebuilt	6	916.8	939.1	182247	14.67	0
sound-recorder	before	rebuilt	6	626.3	637.3	182894	13.82	0
clocks	after	rebuilt	6	1022.9	1034.0	186999	13.82	0
clocks	before	rebuilt	6	961.3	964.7	183573	15.35	0
camera	before	rebuilt	7	1271.8	1284.8	194152	15.35	0
camera	after	rebuilt	7	1401.2	1411.3	192292	15.79	0
sound-recorder	before	rebuilt	7	669.5	683.8	166406	15.33	0
sound-recorder	after	rebuilt	7	939.8	945.4	182307	15.33	0
clocks	before	rebuilt	7	681.1	690.7	183537	14.50	0
clocks	after	rebuilt	7	1007.9	1018.3	187220	13.74	0
DONE
```

### A.2 The registrations

On `atomos-build8`, in two runs: the apps and the Sound Recorder before, with its window tests (A); the Camera's, the Clocks' and the alarm service's tests (B). The runs:

```sh
set -e
R=$TREE/target/gstregA
rm -rf $R; mkdir -p $R/schemas $R/out
cp crates/atomos-camera/data/*.gschema.xml crates/atomos-sound-recorder/data/*.gschema.xml crates/atomos-clocks/data/*.gschema.xml $R/schemas/
glib-compile-schemas $R/schemas
# the script below, written to $R/registrations.py
w() { ls -t target/debug/build/$1/*/out/$2-* | grep -v '\.d$' | head -1; }
SRW=$(w atomos-sound-recorder window); CAW=$(w atomos-camera window); CLW=$(w atomos-clocks window); ALS=$(w atomos-clocks-alarms service)
B=$BASE/target/release
sha256sum target/release/atomos-camera target/release/atomos-sound-recorder target/release/atomos-clocks $B/atomos-sound-recorder $SRW $CAW $CLW $ALS
python3 -I $R/registrations.py $R/out $R/schemas camera-after=90=target/release/atomos-camera sound-recorder-after=90=target/release/atomos-sound-recorder clocks-after=90=target/release/atomos-clocks sound-recorder-before=90=$B/atomos-sound-recorder sound-recorder-recording=0=$SRW,--test-threads=1,recording sound-recorder-play=0=$SRW,--test-threads=1,play
echo DONE
```

```sh
set -e
R=$TREE/target/gstregB
rm -rf $R; mkdir -p $R/schemas $R/out
cp crates/atomos-camera/data/*.gschema.xml crates/atomos-sound-recorder/data/*.gschema.xml crates/atomos-clocks/data/*.gschema.xml $R/schemas/
glib-compile-schemas $R/schemas
# the script below, written to $R/registrations.py
w() { ls -t target/debug/build/$1/*/out/$2-* | grep -v '\.d$' | head -1; }
SRW=$(w atomos-sound-recorder window); CAW=$(w atomos-camera window); CLW=$(w atomos-clocks window); ALS=$(w atomos-clocks-alarms service)
B=$BASE/target/release
sha256sum target/release/atomos-camera target/release/atomos-sound-recorder target/release/atomos-clocks $B/atomos-sound-recorder $SRW $CAW $CLW $ALS
python3 -I $R/registrations.py $R/out $R/schemas clocks-ring=0=$CLW,--test-threads=1,ring alarms-ring=0=$ALS,--test-threads=1,ring camera-video=0=$CAW,--test-threads=1,a_video
echo DONE
```

`registrations.py`:

```python
#!/usr/bin/python3 -I
"""Who writes GObject's table of value transformations, and when (block gstreamerinit).

usage: registrations.py OUTDIR SCHEMAS LABEL=SECONDS=COMMAND[,ARG...]...

Each program runs under Callgrind (valgrind --tool=callgrind) on a private headless Weston and
session bus, every thread counted apart (--separate-threads=yes), its children too, and a dump
taken each time the program enters g_application_register: part 1 of a thread's counts is
everything it did before the first application was registered, part 2 and on what came after.
SECONDS > 0: the program is let run that long, then dumped (callgrind_control -d) and ended;
SECONDS = 0: it runs to its end (a test program).

Output, per program: every (pid, part, thread) whose counts call g_value_register_transform_func
or gst_value_register, with the number of calls and each calling function and its object; two
verdict lines: 'after the first registration: N calls' sums the calls of parts 2 and on, 'on
another thread than the process's first: N calls' those of every thread but the first.
"""
import glob, os, re, signal, subprocess, sys, tempfile, time

TARGETS = ('g_value_register_transform_func', 'gst_value_register')
NAME = re.compile(r'^(fn|cfn|fi|fe|fl|ob|cob)=\((\d+)\)(?: (.*))?$')


def calls(path):
    names, objects, current, called, found, ob = {}, {}, None, None, {}, None
    for line in open(path, errors='replace'):
        line = line.rstrip('\n')
        m = NAME.match(line)
        if m:
            kind, ident, name = m.groups()
            if kind in ('ob', 'cob'):
                if name is not None:
                    objects[ident] = name
                if kind == 'ob':
                    ob = os.path.basename(objects.get(ident, '?'))
                continue
            if kind in ('fn', 'cfn'):
                if name is not None:
                    names[ident] = name
                if kind == 'fn':
                    current = '%s in %s' % (names.get(ident), ob)
                else:
                    called = names.get(ident)
            continue
        if line.startswith('calls=') and called in TARGETS:
            count = int(line.split('=', 1)[1].split()[0])
            key = (called, current)
            found[key] = found.get(key, 0) + count
            called = None
        elif line.startswith('calls='):
            called = None
    return found


def main():
    outdir, schemas = sys.argv[1], sys.argv[2]
    os.makedirs(outdir, exist_ok=True)
    work = tempfile.mkdtemp(prefix='gstreg-')
    os.chmod(work, 0o700)
    for d in ('home', 'config', 'data', 'cache'):
        os.mkdir(os.path.join(work, d))
    weston = subprocess.Popen(['/usr/bin/weston', '--backend=headless', '--renderer=pixman', '--no-config',
                               '--idle-time=0', '--width=1920', '--height=1080', '--socket=wl-reg'],
                              env={'XDG_RUNTIME_DIR': work}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    bus = subprocess.Popen(['/usr/bin/dbus-daemon', '--session', '--nofork', '--nopidfile',
                            '--address=unix:path=%s/bus' % work],
                           env={'XDG_RUNTIME_DIR': work}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(500):
        if os.path.exists(work + '/wl-reg') and os.path.exists(work + '/bus'):
            break
        time.sleep(0.01)
    env = dict(os.environ)
    env.update({'XDG_RUNTIME_DIR': work, 'WAYLAND_DISPLAY': 'wl-reg', 'GDK_BACKEND': 'wayland',
                'DBUS_SESSION_BUS_ADDRESS': 'unix:path=%s/bus' % work, 'HOME': work + '/home',
                'XDG_CONFIG_HOME': work + '/config', 'XDG_DATA_HOME': work + '/data',
                'XDG_CACHE_HOME': work + '/cache', 'LANG': 'C.UTF-8', 'GSETTINGS_BACKEND': 'memory',
                'GSETTINGS_SCHEMA_DIR': schemas, 'NO_AT_BRIDGE': '1'})
    try:
        for spec in sys.argv[3:]:
            label, seconds, command = spec.split('=', 2)
            command = command.split(',')
            seconds = int(seconds)
            prefix = os.path.join(outdir, label)
            argv = ['valgrind', '--tool=callgrind', '--separate-threads=yes', '--trace-children=yes',
                    '--dump-before=g_application_register', '--callgrind-out-file=%s.%%p' % prefix,
                    '--log-file=%s.valgrind.%%p.log' % prefix] + command
            log = open(prefix + '.out', 'w')
            started = time.time()
            p = subprocess.Popen(argv, env=env, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            if seconds > 0:
                time.sleep(seconds)
                subprocess.run(['callgrind_control', '-d', str(p.pid)], stdout=log, stderr=subprocess.STDOUT)
                time.sleep(5)
                os.killpg(p.pid, signal.SIGTERM)
                try:
                    p.wait(timeout=120)
                except subprocess.TimeoutExpired:
                    os.killpg(p.pid, signal.SIGKILL)
                    p.wait()
            else:
                try:
                    p.wait(timeout=3000)
                except subprocess.TimeoutExpired:
                    os.killpg(p.pid, signal.SIGKILL)
                    p.wait()
            print('== %s: exit %s after %.0f s' % (label, p.returncode, time.time() - started), flush=True)
            after = elsewhere = 0
            files = sorted(f for f in glob.glob(prefix + '.*') if not f.endswith('.log') and not f.endswith('.out'))
            print('   %d count files' % len(files), flush=True)
            for f in files:
                # name: <prefix>.<pid>[.<part>][-<thread>]
                tail = f[len(prefix) + 1:]
                m = re.match(r'^(\d+)(?:\.(\d+))?(?:-(\d+))?$', tail)
                if not m:
                    continue
                pid, part, thread = m.group(1), int(m.group(2) or 0), m.group(3) or '1'
                found = calls(f)
                for (called, caller), count in sorted(found.items()):
                    print('   pid %s part %d thread %s: %s x%d from %s' % (pid, part, thread, called, count, caller),
                          flush=True)
                    if part >= 2:
                        after += count
                    if int(thread) != 1:
                        elsewhere += count
            print('   after the first registration: %d calls' % after, flush=True)
            print('   on another thread than the process\'s first: %d calls' % elsewhere, flush=True)
    finally:
        for proc in (weston, bus):
            proc.terminate()
            proc.wait()
        doc = os.path.join(work, 'doc')
        if os.path.ismount(doc):
            subprocess.run(['fusermount3', '-u', '-z', doc], stderr=subprocess.DEVNULL)
        subprocess.run(['rm', '-rf', '--', work], stderr=subprocess.DEVNULL)


main()
```

Their output, whole:

```text
d1b6a146a3c752bcc432749a0894803592d1a7fb61c6c0fdcf9b006e06f4f4c1  target/release/atomos-camera
3e0be9b7829edbbf56a980d5e8f43869cb382b322665916dac4d9dc8bbe4bf5a  target/release/atomos-sound-recorder
161480385fd02972c75cd4fc931c8bf939ebf44f0858e88944fbc1089f756eb8  target/release/atomos-clocks
7989389fc5542806ecf1d5ca6b9179c9d3601eab3f62f25cfb5e9966a7764e92  $BASE/target/release/atomos-sound-recorder
450a3fb60460222eb4c9bc8975347ccfa3165c987237d1045512369a77414f15  target/debug/build/atomos-sound-recorder/160172c23f264ecc/out/window-160172c23f264ecc
275aa4696b01cbc75c5a9b073b1f3ad7c0b7fb886e2f6e0747a7089dddb87a25  target/debug/build/atomos-camera/029a7302c0bef246/out/window-029a7302c0bef246
424dc592ccc26c7326d62750a4751a2c7223adb84768c93207bf9661c63e297f  target/debug/build/atomos-clocks/54638399d796b2da/out/window-54638399d796b2da
c307263aa55dfb89befd2083f83f5c7789e117e3a7cb5b6963b0ddeba64d7083  target/debug/build/atomos-clocks-alarms/62ad7c1969e1f603/out/service-62ad7c1969e1f603
== camera-after: exit -15 after 96 s
   164 count files
   pid 3054486 part 1 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3054486 part 1 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3054486 part 1 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3054486 part 1 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3054486 part 1 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3054486 part 1 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3054486 part 1 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3054486 part 1 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3054486 part 1 thread 01: g_value_register_transform_func x2 from 0x00000000004fa880 in libgtk-4.so.1.1800.6
   pid 3054486 part 1 thread 01: g_value_register_transform_func x2 from 0x00000000004fd120 in libgtk-4.so.1.1800.6
   pid 3054486 part 1 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3054486 part 1 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3054486 part 1 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3054486 part 1 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3054659 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3054659 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3054659 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3054659 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3054659 part 0 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3054659 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3054659 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3054659 part 0 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3054659 part 0 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3054659 part 0 thread 01: gst_value_register x1 from 0x000000000000e6f0 in libgstipcpipeline.so
   pid 3054659 part 0 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3054659 part 0 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3054659 part 0 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   after the first registration: 0 calls
   on another thread than the process's first: 0 calls
== sound-recorder-after: exit -15 after 96 s
   156 count files
   pid 3101745 part 1 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3101745 part 1 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3101745 part 1 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3101745 part 1 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3101745 part 1 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3101745 part 1 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3101745 part 1 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3101745 part 1 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3101745 part 1 thread 01: g_value_register_transform_func x2 from 0x00000000004fa880 in libgtk-4.so.1.1800.6
   pid 3101745 part 1 thread 01: g_value_register_transform_func x2 from 0x00000000004fd120 in libgtk-4.so.1.1800.6
   pid 3101745 part 1 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3101745 part 1 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3101745 part 1 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3101745 part 1 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   after the first registration: 0 calls
   on another thread than the process's first: 0 calls
== clocks-after: exit -15 after 96 s
   156 count files
   pid 3307547 part 1 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3307547 part 1 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3307547 part 1 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3307547 part 1 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3307547 part 1 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3307547 part 1 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3307547 part 1 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3307547 part 1 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3307547 part 1 thread 01: g_value_register_transform_func x2 from 0x00000000004fa880 in libgtk-4.so.1.1800.6
   pid 3307547 part 1 thread 01: g_value_register_transform_func x2 from 0x00000000004fd120 in libgtk-4.so.1.1800.6
   pid 3307547 part 1 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3307547 part 1 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3307547 part 1 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3307547 part 1 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   after the first registration: 0 calls
   on another thread than the process's first: 0 calls
== sound-recorder-before: exit -15 after 96 s
   158 count files
   pid 3339248 part 1 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3339248 part 1 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3339248 part 1 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3339248 part 2 thread 01: g_value_register_transform_func x2 from 0x00000000004fa880 in libgtk-4.so.1.1800.6
   pid 3339248 part 2 thread 01: g_value_register_transform_func x2 from 0x00000000004fd120 in libgtk-4.so.1.1800.6
   pid 3339248 part 2 thread 14: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3339248 part 2 thread 14: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3339248 part 2 thread 14: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3339248 part 2 thread 14: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3339248 part 2 thread 14: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   after the first registration: 72 calls
   on another thread than the process's first: 68 calls
== sound-recorder-recording: exit 0 after 124 s
   78 count files
   pid 3581131 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3581131 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3581131 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3581131 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3581131 part 0 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3581131 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3581131 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3581131 part 0 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3581131 part 0 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3581131 part 0 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3581131 part 0 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3581131 part 0 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3591744 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3591744 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3591744 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3591771 part 1 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3591771 part 1 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3591771 part 1 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3591771 part 1 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3591771 part 1 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3591771 part 1 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3591771 part 1 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3591771 part 1 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3591771 part 1 thread 01: g_value_register_transform_func x2 from 0x00000000004fa880 in libgtk-4.so.1.1800.6
   pid 3591771 part 1 thread 01: g_value_register_transform_func x2 from 0x00000000004fd120 in libgtk-4.so.1.1800.6
   pid 3591771 part 1 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3591771 part 1 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3591771 part 1 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3591771 part 1 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3591772 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3591772 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3591772 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3598103 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3598103 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3598103 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3598103 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3598103 part 0 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3598103 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3598103 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3598103 part 0 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3598103 part 0 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3598103 part 0 thread 01: gst_value_register x1 from 0x000000000000e6f0 in libgstipcpipeline.so
   pid 3598103 part 0 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3598103 part 0 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3598103 part 0 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   after the first registration: 0 calls
   on another thread than the process's first: 0 calls
== sound-recorder-play: exit 0 after 46 s
   45 count files
   pid 3834957 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3834957 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3834957 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3834957 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3834957 part 0 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3834957 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3834957 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3834957 part 0 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3834957 part 0 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3834957 part 0 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3834957 part 0 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3834957 part 0 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3836168 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3836168 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3836168 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3836172 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3836172 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3836172 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3836174 part 1 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3836174 part 1 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3836174 part 1 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3836174 part 1 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3836174 part 1 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3836174 part 1 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3836174 part 1 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3836174 part 1 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3836174 part 1 thread 01: g_value_register_transform_func x2 from 0x00000000004fa880 in libgtk-4.so.1.1800.6
   pid 3836174 part 1 thread 01: g_value_register_transform_func x2 from 0x00000000004fd120 in libgtk-4.so.1.1800.6
   pid 3836174 part 1 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3836174 part 1 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3836174 part 1 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3836174 part 1 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3837000 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3837000 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3837000 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3837000 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3837000 part 0 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3837000 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3837000 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3837000 part 0 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3837000 part 0 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3837000 part 0 thread 01: gst_value_register x1 from 0x000000000000e6f0 in libgstipcpipeline.so
   pid 3837000 part 0 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3837000 part 0 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3837000 part 0 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   after the first registration: 0 calls
   on another thread than the process's first: 0 calls
DONE
```

```text
d1b6a146a3c752bcc432749a0894803592d1a7fb61c6c0fdcf9b006e06f4f4c1  target/release/atomos-camera
3e0be9b7829edbbf56a980d5e8f43869cb382b322665916dac4d9dc8bbe4bf5a  target/release/atomos-sound-recorder
161480385fd02972c75cd4fc931c8bf939ebf44f0858e88944fbc1089f756eb8  target/release/atomos-clocks
7989389fc5542806ecf1d5ca6b9179c9d3601eab3f62f25cfb5e9966a7764e92  $BASE/target/release/atomos-sound-recorder
450a3fb60460222eb4c9bc8975347ccfa3165c987237d1045512369a77414f15  target/debug/build/atomos-sound-recorder/160172c23f264ecc/out/window-160172c23f264ecc
275aa4696b01cbc75c5a9b073b1f3ad7c0b7fb886e2f6e0747a7089dddb87a25  target/debug/build/atomos-camera/029a7302c0bef246/out/window-029a7302c0bef246
424dc592ccc26c7326d62750a4751a2c7223adb84768c93207bf9661c63e297f  target/debug/build/atomos-clocks/54638399d796b2da/out/window-54638399d796b2da
c307263aa55dfb89befd2083f83f5c7789e117e3a7cb5b6963b0ddeba64d7083  target/debug/build/atomos-clocks-alarms/62ad7c1969e1f603/out/service-62ad7c1969e1f603
== clocks-ring: exit 0 after 80 s
   207 count files
   pid 3897696 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3897696 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3897696 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3897696 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3897696 part 0 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3897696 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3897696 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3897696 part 0 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3897696 part 0 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3897696 part 0 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3897696 part 0 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3897696 part 0 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3897815 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3897815 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3897815 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3897815 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3897815 part 0 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3897815 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3897815 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3897815 part 0 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3897815 part 0 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3897815 part 0 thread 01: gst_value_register x1 from 0x000000000000e6f0 in libgstipcpipeline.so
   pid 3897815 part 0 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3897815 part 0 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3897815 part 0 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3899921 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3899921 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3899921 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3899922 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3899922 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3899922 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3899923 part 1 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3899923 part 1 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3899923 part 1 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3899923 part 1 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3899923 part 1 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3899923 part 1 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3899923 part 1 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3899923 part 1 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3899923 part 1 thread 01: g_value_register_transform_func x2 from 0x00000000004fa880 in libgtk-4.so.1.1800.6
   pid 3899923 part 1 thread 01: g_value_register_transform_func x2 from 0x00000000004fd120 in libgtk-4.so.1.1800.6
   pid 3899923 part 1 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3899923 part 1 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3899923 part 1 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3899923 part 1 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3899990 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3899990 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3899990 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3899990 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3899990 part 0 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3899990 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3899990 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3899990 part 0 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3899990 part 0 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3899990 part 0 thread 01: gst_value_register x1 from 0x000000000000e6f0 in libgstipcpipeline.so
   pid 3899990 part 0 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3899990 part 0 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3899990 part 0 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   after the first registration: 0 calls
   on another thread than the process's first: 0 calls
== alarms-ring: exit 0 after 42 s
   33 count files
   pid 3905055 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3905055 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3905055 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3905055 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3905055 part 0 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3905055 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3905055 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3905055 part 0 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3905055 part 0 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3905055 part 0 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3905055 part 0 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3905055 part 0 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3905214 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3905214 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3905214 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3905215 part 1 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3905215 part 1 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3905215 part 1 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3905215 part 1 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3905215 part 1 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3905215 part 1 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3905215 part 1 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3905215 part 1 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3905215 part 1 thread 01: g_value_register_transform_func x2 from 0x00000000004fd120 in libgtk-4.so.1.1800.6
   pid 3905215 part 1 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3905215 part 1 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3905215 part 1 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3905215 part 1 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3905217 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3905217 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3905217 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3905289 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3905289 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3905289 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3905289 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3905289 part 0 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3905289 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3905289 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3905289 part 0 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3905289 part 0 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3905289 part 0 thread 01: gst_value_register x1 from 0x000000000000e6f0 in libgstipcpipeline.so
   pid 3905289 part 0 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3905289 part 0 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3905289 part 0 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3910171 part 1 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3910171 part 1 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3910171 part 1 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3910171 part 1 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3910171 part 1 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3910171 part 1 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3910171 part 1 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3910171 part 1 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3910171 part 1 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3910171 part 1 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3910171 part 1 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3910171 part 1 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   after the first registration: 0 calls
   on another thread than the process's first: 0 calls
== camera-video: exit 101 after 164 s
   299 count files
   pid 3910698 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3910698 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3910698 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3910698 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3910698 part 0 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3910698 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3910698 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3910698 part 0 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3910698 part 0 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3910698 part 0 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3910698 part 0 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3910698 part 0 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3910812 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3910812 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3910812 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3910813 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3910813 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3910813 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3910814 part 1 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3910814 part 1 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3910814 part 1 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3910814 part 1 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3910814 part 1 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3910814 part 1 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3910814 part 1 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3910814 part 1 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3910814 part 1 thread 01: g_value_register_transform_func x2 from 0x00000000004fa880 in libgtk-4.so.1.1800.6
   pid 3910814 part 1 thread 01: g_value_register_transform_func x2 from 0x00000000004fd120 in libgtk-4.so.1.1800.6
   pid 3910814 part 1 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3910814 part 1 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3910814 part 1 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3910814 part 1 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3910839 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000001e840 in libgobject-2.0.so.0.8400.4
   pid 3910839 part 0 thread 01: g_value_register_transform_func x1 from 0x0000000000024800 in libgobject-2.0.so.0.8400.4
   pid 3910839 part 0 thread 01: g_value_register_transform_func x168 from 0x0000000000041a90 in libgobject-2.0.so.0.8400.4
   pid 3910839 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000575e0 in libgstreamer-1.0.so.0.2602.0
   pid 3910839 part 0 thread 01: g_value_register_transform_func x2 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3910839 part 0 thread 01: g_value_register_transform_func x1 from 0x000000000005ed30 in libgstreamer-1.0.so.0.2602.0
   pid 3910839 part 0 thread 01: g_value_register_transform_func x1 from 0x00000000000bd6c0 in libgstreamer-1.0.so.0.2602.0
   pid 3910839 part 0 thread 01: g_value_register_transform_func x27 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3910839 part 0 thread 01: g_value_register_transform_func x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   pid 3910839 part 0 thread 01: gst_value_register x1 from 0x000000000000e6f0 in libgstipcpipeline.so
   pid 3910839 part 0 thread 01: gst_value_register x1 from 0x000000000005b2b0 in libgstvideo-1.0.so.0.2602.0
   pid 3910839 part 0 thread 01: gst_value_register x38 from 0x00000000000f3770 in libgstreamer-1.0.so.0.2602.0
   pid 3910839 part 0 thread 01: gst_value_register x1 from gst_encoding_profile_get_type in libgstpbutils-1.0.so.0.2602.0
   after the first registration: 0 calls
   on another thread than the process's first: 0 calls
DONE
```

### A.3 The race forced

The probe, `crates/atomos-camera/tests/forced_race.rs` for the run (`atomos-camera`'s dev-dependencies hold everything it uses):

```rust
// SPDX-License-Identifier: GPL-3.0-or-later

//! RESEARCH PROBE of block gstreamerinit, never staged: the race of
//! measurement 0345 forced, one process a run. FORCED_RACE=before: a worker
//! starts GStreamer as the Camera and the Sound Recorder did, while the
//! main thread makes GDK's first paintable, both released at once by a
//! barrier and the paintable delayed by 0 to 8 ms by the process's id, so
//! that the runs sweep gst_init's span. FORCED_RACE=after: the start the
//! block makes -- GStreamer first, then GDK's types as the kit registers
//! them -- and then the same two threads: the worker reading the start and
//! making a pipeline whose plugins load, the main thread the paintable.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::sync::{Arc, Barrier};
use std::time::Duration;

use gstreamer::prelude::*;
use gtk::prelude::*;

#[test]
fn forced_race() {
    let mode = std::env::var("FORCED_RACE").unwrap_or_default();
    let delay = Duration::from_micros(u64::from(std::process::id() % 8000));
    if mode == "after" {
        atomos_gstreamer::start();
        gtk::gdk::Rectangle::static_type();
        glib::object::Interface::<gtk::gdk::Paintable>::default();
    }
    let barrier = Arc::new(Barrier::new(2));
    let worker = {
        let barrier = Arc::clone(&barrier);
        let mode = mode.clone();
        std::thread::spawn(move || {
            barrier.wait();
            if mode == "after" {
                atomos_gstreamer::started().unwrap();
            } else {
                gstreamer::init().unwrap();
            }
            // A time code made on a streaming thread, where the base has
            // the element: GstVideoTimeCode registers as it is first used.
            let stamper = if gstreamer::ElementFactory::find("timecodestamper").is_some() {
                "timecodestamper ! "
            } else {
                ""
            };
            let pipeline = gstreamer::parse::launch(&format!(
                "videotestsrc num-buffers=2 ! {stamper}videoconvert ! fakesink"
            ))
            .unwrap();
            pipeline.set_state(gstreamer::State::Playing).unwrap();
            let bus = pipeline.bus().unwrap();
            bus.timed_pop_filtered(
                gstreamer::ClockTime::from_seconds(5),
                &[gstreamer::MessageType::Eos, gstreamer::MessageType::Error],
            );
            pipeline.set_state(gstreamer::State::Null).unwrap();
        })
    };
    barrier.wait();
    std::thread::sleep(delay);
    let paintable = gtk::gdk::Paintable::new_empty(4, 3);
    assert_eq!(paintable.intrinsic_width(), 4);
    worker.join().unwrap();
}
```

On `atomos-build19`. The run:

```sh
set -e
nice -n 19 cargo test --locked --no-run -p atomos-camera --test forced_race 2>&1 | grep -E "Executable|error" 
T=$PWD/$(ls -t target/debug/build/atomos-camera/*/out/forced_race-* | grep -v '\.d$' | head -1)
echo "probe $T"; sha256sum $T
gst-inspect-1.0 timecodestamper >/dev/null 2>&1 && echo "timecodestamper present" || echo "timecodestamper absent"
W=$TREE/target/race; rm -rf $W; mkdir -p $W
cd $W
run() { mode=$1; n=$2; seq 1 $n | nice -n 19 xargs -P 64 -I{} sh -c "d=\$(mktemp -d -p $W); cd \$d; ulimit -c 0; FORCED_RACE=$mode $T --exact forced_race --test-threads=1 >out 2>&1; s=\$?; echo \$s >> $W/$mode.status; if [ \$s -ne 0 ]; then echo \"== \$s\"; tail -5 out; fi >> $W/$mode.fail; cd $W; rm -rf \$d"; echo "$mode: $(sort $W/$mode.status | uniq -c | tr '\n' ' ')"; }
cat /proc/loadavg
run before 9000
run after 9000
head -60 $W/before.fail; head -30 $W/after.fail
cat /proc/loadavg
```

Its output: the statuses counted (`count status`), and the first failures' lines.

```text
  Executable tests/forced_race.rs (target/debug/build/atomos-camera/b1e6dee6edfb1946/out/forced_race-b1e6dee6edfb1946)
probe $TREE/target/debug/build/atomos-camera/b1e6dee6edfb1946/out/forced_race-b1e6dee6edfb1946
40c6f7ef2787f89045f111fb5fe957c06e27345e8b4127dc0fca484234333970  $TREE/target/debug/build/atomos-camera/b1e6dee6edfb1946/out/forced_race-b1e6dee6edfb1946
timecodestamper absent
11.21 26.74 43.24 6/6924 1199307
before:    8990 0       9 134       1 139 
after:    9000 0 
== 134

running 1 test
test forced_race ... double free or corruption (!prev)
Aborted
== 134

running 1 test
test forced_race ... double free or corruption (!prev)
Aborted
== 134

running 1 test
test forced_race ... realloc(): invalid old size
Aborted
== 134

running 1 test
test forced_race ... realloc(): invalid old size
Aborted
== 134

running 1 test
test forced_race ... realloc(): invalid old size
Aborted
== 139
== 134

running 1 test
test forced_race ... Segmentation fault

running 1 test
test forced_race ... double free or corruption (!prev)
Aborted
== 134

running 1 test
test forced_race ... realloc(): invalid old size
Aborted
== 134
== 134

running 1 test
test forced_race ... realloc(): invalid old size
Aborted

running 1 test
test forced_race ... realloc(): invalid old size
Aborted
23.89 28.79 43.65 8/6775 1365371
```

### A.4 0345's recipe

On `atomos-build19`. The run:

```sh
set -e
mv crates/atomos-camera/tests/forced_race.rs $TREE/target/forced_race.rs.aside 2>/dev/null || true
nice -n 19 cargo test --locked --no-run -p atomos-camera --lib 2>&1 | grep -E "Executable|error"
T=$PWD/$(ls -t target/debug/build/atomos-camera/*/out/atomos_camera-* | grep -v '\.d$' | head -1)
echo "program $T"; sha256sum $T
W=$TREE/target/recipe; rm -rf $W; mkdir -p $W; cd $W
cat /proc/loadavg
seq 1 9000 | nice -n 19 xargs -P 128 -I{} sh -c "d=\$(mktemp -d -p $W); cd \$d; ulimit -c 0; $T >out 2>&1; s=\$?; echo \$s >> $W/status; if [ \$s -gt 101 ]; then echo \"== \$s\"; grep -E 'invalid|corruption|Segmentation|Aborted|panicked' out | head -5; fi >> $W/fail; if [ \$s -eq 101 ]; then grep -E '^test .* FAILED' out >> $W/failed101; fi; cd $W; rm -rf \$d"
echo "statuses: $(sort $W/status | uniq -c | tr '\n' ' ')"
echo "tests that failed with 101:"; sort $W/failed101 2>/dev/null | uniq -c | sort -rn | head
head -40 $W/fail 2>/dev/null
cat /proc/loadavg
```

Its output:

```text
  Executable unittests src/lib.rs (target/debug/build/atomos-camera/7446f2ea9d089d69/out/atomos_camera-7446f2ea9d089d69)
program $TREE/target/debug/build/atomos-camera/7446f2ea9d089d69/out/atomos_camera-7446f2ea9d089d69
68725703723f9714d5c35de7afee81eb1c68a17896e5d773b076300c0df476f5  $TREE/target/debug/build/atomos-camera/7446f2ea9d089d69/out/atomos_camera-7446f2ea9d089d69
17.78 23.56 37.85 6/7573 1571095
statuses:    7233 0    1767 101 
tests that failed with 101:
   1767 test pipeline::tests::the_processor_converts_a_1080p_frame_within_a_frame_s_period ... FAILED
     15 test result: FAILED. 67 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.83s
     13 test result: FAILED. 67 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.36s
     12 test result: FAILED. 67 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.86s
     11 test result: FAILED. 67 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.72s
     11 test result: FAILED. 67 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.39s
     11 test result: FAILED. 67 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.07s
     11 test result: FAILED. 67 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.04s
     11 test result: FAILED. 67 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.01s
     11 test result: FAILED. 67 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.74s
sort: write failed: 'standard output': Broken pipe
sort: write error
577.25 332.47 161.53 42/5837 2326809
```
