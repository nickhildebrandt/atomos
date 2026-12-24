# 0345 -- The Camera's two memory faults: their rates before and after, and GStreamer's start alone

**Date:** 2026-12-24
**Question:** How often did atomos-camera's unit tests abort with
`realloc(): invalid old size`, and its window tests end by `SIGSEGV`, what
caused each, and how often after the mends of roadmap M22.362? And what
does `GStreamer`'s start cost a program by itself, with its plugin registry
cached and without one?
**Answer:** **Two faults, each found by its cores or its states, and
none after the mends.**

| Program | Runs | At once | Before | Control or after |
| --- | --- | --- | --- | --- |
| unit tests (44), coverage build | 9,000 | 128 | 4 aborts, 1 `SIGSEGV` (3,000: 2 and 1; 6,000: 2 and 0) | the paintable test skipped: 0 in 9,000 |
| unit tests (44: the paintable test out, the forced test in), coverage build, mended | 45,000 | 128 | -- | 0 aborts, 0 `SIGSEGV` |
| unit tests, the paintable test put back and the lock taken out, for the stacks | 18,000 | 128 | 4 aborts, 0 `SIGSEGV` | -- |
| window test `a_recording_branch_that_fails_is_said_and_the_camera_shows_on` | 800 | 16 | 27 `SIGSEGV` | -- |
| the same, mended | 4,000 | 16 | -- | 0 failures |
| unit test forcing the pipeline's return, without the lock | 20 | 4 | 20 failures | with the lock: 0 in 50, 8 at once |
| window test `the_shutter_pressed_twice_at_once_leaves_the_camera_showing`, without the lock | 800 | 16 | 0 failures | -- |
| window program, all its tests, mended | 400 | 4 | -- | 0 crashes |

The same runs failed speed bounds under overload, not memory: the unit
test `the_processor_converts_a_1080p_frame_within_a_frame_s_period` in
1,789 of the 9,000 runs before (by status 101; every such run whose
output was read had failed that test), in 1,151 of the 9,000 control
runs and in 4,796 of the 45,000 mended ones,
and the window test `the_viewfinder_shows_the_camera_s_frames_at_its_rate`
in 1 of the window program's 400 (43 of 60 frames in two seconds). Each
ended by its assertion with status 101; none is counted above. The unit
test `a_pipeline_that_refuses_to_play_is_stopped_whole` came after these
rates and is in none of them. The 18,000 runs for the stacks were of a
tree without the lock as well, and every one that did not abort failed
with status 101, the unit test that forces the pipeline's return among
its failures.

`gst_init_check` alone, in a fresh process: a median of **9.3 ms** with the
registry cached (30 starts; 7.5 to 10.7 ms), and **621 ms** where the
registry is rebuilt (30 starts, each with an empty cache directory; 520 to
749 ms).

---

## Input and hardware

The Azure build VMs `atomos-build` (the rates) and `atomos-build11` (the
start), 64 vCPUs each, Debian 13: GLib 2.84.4, GStreamer 1.26.2, GTK
4.18.6. Both were shared with other agents' work: `atomos-build`'s load
stood between 160 and 390 while the rates were taken, `atomos-build11`'s at
112. The programs: atomos-camera's unit tests and its window tests, built
as the coverage stage builds them (`cargo llvm-cov show-env`, continuous
counters, `-runtime-counter-relocation`), from base 247899385a with and
without the block's change, and, for the stacks, from a third tree: the
base's paintable test put back beside the change without its lock.

## Method

- **Rates:** each run is the test program started anew in a directory of
  its own, with `ulimit -c unlimited`, `xargs -P` keeping the number at
  once; every run's exit status is recorded, and, from the second
  reproduction on, a core where it ended by `SIGABRT` or `SIGSEGV`; the
  first, of 3,000 runs, recorded the statuses alone. 128 at once on 64
  vCPUs is the load under which requirementshares' coverage stage met
  the abort, which runs the programs side by side
  (`ci/test-programs.py`).
- **Cores:** `gdb -batch -ex 'thread apply all bt'` on each, on the build
  VM where it fell. The cores, tens of megabytes each, were not kept
  past their reading: each was deleted with the run's scratch directory, and
  the stacks quoted here are what they showed. The runs' logs and the
  backtraces are kept with the block's report, outside the repository.
- **Both writers:** `gdb` with a breakpoint on
  `g_value_register_transform_func`, printing each hit's thread and stack,
  on the unpatched unit program with its two tests at once; and Helgrind
  on the same.
- **The window fault's states:** a probe, for the measurement only, wrote
  the branch's and each of its elements' states, and the camera
  pipeline's, before its stop, after it and after its removal.
- **The start:** `python3 -I` loading `libgstreamer-1.0.so.0` through
  `ctypes` and timing `gst_init_check` alone by `time.perf_counter`; 31
  starts with one cache directory, the first discarded, and 30 with an
  empty one each.

## Results

### 1. The unit tests' abort

The two cores of the second reproduction's 6,000 runs abort in
`gst_init_check` -> `g_option_context_parse` -> `GStreamer`'s value
types -> `g_value_register_transform_func` -> `g_realloc` of an array
of 4,112 bytes to 8,192: GObject's one table of value transformations, which
libgobject 2.84.4 grows with no lock taken (its disassembly calls
`g_realloc` and `memmove`, and nothing that locks). Every other test
thread waited in `gst_init_check` for `GStreamer`'s own lock, or was
being started.

**Both writers, by their stacks.** A breakpoint on
`g_value_register_transform_func` in one run of the unpatched program with
two tests at once stopped 202 times on three stacks: GObject's own
constructor as the library loads; `gst_init_check` ->
`g_option_context_parse` -> `libgstreamer` on the thread of
`dmadrm::tests::a_raw_format_is_named_by_its_linear_drm_fourcc_and_back`;
and `gdk_paintable_new_empty` -> `g_object_new` -> `g_type_class_get` ->
`libgtk-4` on the thread of
`pipeline::tests::a_paintable_without_an_orientation_is_not_turned`, which
made a `GdkPaintable` on a libtest thread (its interface registers two
transformations as it is first used). 18,000 further runs of the
unpatched program gave four more cores, all with the same sizes, 4,112 to
8,192 bytes: two aborting on GDK's side, in `gdk_paintable_new_empty`,
while another thread was inside `gst_init_check`'s option parse
registering `GStreamer`'s types; two aborting on `GStreamer`'s side, as
in the first two, one of them with the paintable's thread still inside
`gdk_paintable_new_empty`. So each writer has been seen aborting in the
other's presence. Helgrind (three runs) named no race on the table: it
serialises the threads it runs, and the window of two registrations at
once did not open under it.

Skipped, the paintable test left the program without a fault in 9,000
runs. Moved into the window program, whose tests run one at a time on
GTK's thread and where only the Camera's own worker starts `GStreamer`, as
in the product, the unit program ran 45,000 times without a fault. The
window program keeps the product's race, of one worker against GTK's
thread: roadmap M22.386.

### 2. The window tests' `SIGSEGV`

In all 27 the camera pipeline stood in `PAUSED`, pending `PLAYING`, when the
recording's branch was taken away: adding the branch, whose file sink
prerolls, makes the pipeline wait for it, and its return to `PLAYING`
sets every child. The branch's stop returned success with every element in
`NULL`; after its removal the probe found it pending `PLAYING` and its
elements back in `READY`, `PAUSED` or `PLAYING`, and GStreamer said each
element disposed while playing before the process ended by `SIGSEGV`. The
branch held out of the pipeline's state changes before its stop (the
locked state) ran 4,000 times without a failure; the unit test that forces
the pipeline's return between the stop and the removal failed 20 times of
20 without the lock, and passed 50 of 50 with it. The window test of the
shutter pressed twice at once passed 800 runs of 800 without the lock: the
return seldom lands in that gap, so the test is a scenario test of the
double press, and the forced unit test is the fault's proof.

### 3. The unit program's one `SIGSEGV`

Its cause is not named. It fell once in the 3,000 runs at 128 of the
first reproduction, which kept neither cores nor that run's output; the
24,000 runs of the unpatched program with cores kept since (6,000, then
18,000), at the same load, gave 6 aborts and no `SIGSEGV`. It fell in
the program and under the load of the aborts, and none came in the 9,000
runs with the paintable test skipped or the 45,000 with it moved; a heap
corrupted by the race can end in either signal, but no stack shows that
it did.

### 4. `GStreamer`'s start

| Registry | Starts | Median | Min | Max |
| --- | --- | --- | --- | --- |
| cached | 30 | 9.3 ms | 7.5 ms | 10.7 ms |
| rebuilt (an empty cache directory) | 30 | 621.1 ms | 520.5 ms | 749.4 ms |

The VM holds 267 plugin files, more than an image carries, and the first
start after an update rescans only the plugins that changed: the rebuilt
row is the bound, not the case.

## What it means

- **The abort is GLib's unlocked table, reached by two writers at once.**
  The test's half was ours -- a GDK object made off GTK's thread -- and is
  mended. The table stays unlocked in the GLib atomos ships, and every
  program that starts `GStreamer` on a worker beside GTK (the Camera and
  the Sound Recorder, by rule R12.4 and decision 0111 §6) writes it from
  two threads. The order of that start is roadmap M22.386.
- **Whether GLib's makers know is not established.** GLib's own release
  notes up to 2.84.4 name no lock for the table of transformations; its
  issue tracker could not be read from this work, and nothing was sent
  upstream. The versions affected are at least the 2.84.4 atomos ships,
  whose disassembly shows the unlocked growth.
- **9.3 ms is `gst_init` alone, not a program's start.** Measurement 0105
  found the Sound Recorder's first frame some 300 ms later warm with
  `GStreamer` started before its window. The two are not the same quantity,
  and the order of the start is decided by its own measurement of the
  first frame, not by this one.
- **The window fault was the app's, and a person could meet it** by the
  same way: a recording stopped, given up or failing within its first
  fraction of a second -- the shutter pressed twice, the window closed
  right after the start -- could end the Camera. It was seen 27 times in
  800 where the branch fails as it starts, and not in 800 double presses;
  the window's close was not measured.
