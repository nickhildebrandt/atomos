# 0210 -- The fourth flake round: the repeating reds no lane owned

**Date:** 2026-12-22 and 2026-12-23
**Question:** Which causes stand behind the reds that repeated in the
stage-2 logs of 2026-12-21 and 2026-12-22 without an owner (architecture
review r13, R13-4) -- the Camera's, Files' and the Archive Manager's window
tests, the thumbnailer's confined helper and the Files coverage line --
which of them are already some lane's, and do the fixes of this round hold
where the reds came from?
**Answer:** **One product defect, one test that reached its line only
by a race, and one line its test reached but the sum of the profiles
lost, each read from captures and forced before and after; flakes3's
round 2 applied; the rest are other lanes' causes, gone from the base, or
not reproduced.**
- The Camera's window tests: a test that failed left its window to be
  freed with its camera still playing, and `GStreamer` freed the playing
  elements under their own streaming threads. Every SIGSEGV that followed
  a failed Camera test in a capture came right after `GStreamer`'s
  criticals saying so. The pipeline had no `Drop`; it now stops itself as
  it is let go of (section 1). The link from those criticals to the
  SIGSEGV is read from the captures, not counted: no crash was reproduced
  before or after.
- Files' coverage line, `browser/mod.rs`'s unreadable trash: only the test
  that breaks the trash for a deletion reached it, through the reading
  again after the deletion failed, which the test may mend first (section
  3).
- The thumbnailer's confined helper and the camera's recording branch:
  flakes3's round 2 and its follow-up, applied here (section 2).
- The reaper's orphan line: reached by its test in every run, but
  summed with reapers that other tests kill outright, whose counts LLVM
  derives as if they had left the function, it read 0 in one run. Those
  runs' profiles are kept out of the measurement until the coverage
  stage's merge no killed process can skew (section 5).
- Where the other items went: section 4.

All runs are on atomos-build (64 processors, AMD EPYC 9V45), at the load
the other lanes' gates put on it (60 to 160 runnable tasks), with the test
programs instrumented for coverage as the coverage stage builds them
(LLVM's continuous mode, `-runtime-counter-relocation`).

## 0. The reds, counted

Over the stage-2 logs in the coordinator's log folder (1,300 and more, of
2026-12-21 and 2026-12-22), the failing program as each log names it, and
the failing test where the log holds the test's output:

| program | logs | causes found in the captures |
| --- | --- | --- |
| atomos-camera `window` | 48 | the recording branch read too late (capture.rs `started`, 5 logs), each followed by a SIGSEGV in the next test; a playing pipeline freed after other failures; one PipeWire buffer freed while still read (`gst_buffer_remove_memory_range`, 1 log); a window that did not close while it finished a video (1 log) and a shortcuts dialog that did not settle (2 logs), causes unknown (section 4) |
| atomos-files `window` | 42 | the search's query reset (browsing.rs:383, before b4d91ad37); a `SendWeakRef` cloned on the search's thread (an abort, 1 log; QA's finding, the lane filessearchref); an object used after it was freed (2 logs, not reproduced) |
| atomos-archive-manager `window` | 22 | a rename picture 368 pixels off (3 logs, none since 2026-12-22 09:22; cause unknown, section 4); a settings action left behind by a closed window (the lane kitprogram's item); a file chooser closed while it loads (`gtk_box_remove` on a freed box, 1 log, not reproduced) |
| atomos-yaml `corpus` | 15 | the frozen readings decayed past nine in ten as the repository's YAML changed; refrozen in 2faafd802 |
| atomos-files-thumbnailer `confined` | 13 | "a helper beyond its time: Some(\"ok\"), Killed(9)" in each of the five logs that hold the test's output (section 2) |
| `crates/atomos-files/src/browser/mod.rs` | 8 | one line: read_trash's refusal (section 3) |
| `crates/atomos-ci/src/reaper.rs` | 1 | one line, the orphan arm: reached, then cancelled in the sum by three killed reapers (section 5) |

## 1. A Camera pipeline let go of while it plays

Each SIGSEGV of the Camera's window program in the captures that followed
a failed test of the same process came right after `GStreamer` said, for
each element of the failed test's camera, "Trying to dispose element ...,
but it is in PLAYING instead of the NULL state" (laptoptests 10:07,
shellpolish 14:39 and 21:08, serverfinds 16:33). The harness destroys a
failed test's window, which is freed as the main loop runs on; the
window's `Pipeline` goes with it, and nothing set the pipeline to `NULL`
first: only `Pipeline::retire`, which a closed window calls, does.
`GStreamer` then frees elements whose streaming threads still run.

The fix stops the pipeline in `Drop`. The test
`a_window_destroyed_while_its_camera_plays_stops_the_camera` destroys a
window whose camera plays, holding the pipeline itself, and reads its
state once the window is freed:

| tree | runs | the pipeline after the window is freed |
| --- | --- | --- |
| with the `Drop` | 5 of 5 | `Null` |
| the `Drop` taken out (a planted mutant) | 1 of 1 failed | `Playing`, and `GStreamer`'s "Trying to dispose element ... in PLAYING" as the test let go of it |

The Camera's window suite with the fix: 65 passed, 1 ignored as before.

**On line H** (refs/qa/line-h-aad3657a3), the Camera's second slice
(camerafeatures) had added a `Drop` of its own. It stopped through
`halt`, which sets the state to `NULL` on `GStreamer`'s thread: after a
start under way (a lock both changes take), and never overtaken by a
start not yet begun (a flag the start reads). The two impls are now one.
`Drop` calls `stop`, and `stop` ends in `halt`, so a dropped pipeline
stops the one way every stop does.

A recording cannot be finished from inside `Drop`, since its end needs
the main loop after the pipeline is gone. So a window destroyed rather
than closed now gives its camera up in its `dispose`, as a closed window
does, through `Pipeline::retire`. The pipeline lives on until its video
is finished, and stops after.

Each of the following has a test, and each test fails when its piece is
planted out (atomos-build2, three runs of each test):

| test | without |
| --- | --- |
| `a_window_destroyed_while_recording_finishes_the_video`: the video plays and lasts at least 500 ms | the window's `dispose`: the video read 180 ms |
| `a_pipeline_let_go_before_its_start_began_never_plays`: of 100 pipelines asked to play and let go of at once, none plays after | `Drop`: none stops; the flag: some play on, in 4 of 8 runs (2 of 3 at 100 pipelines, 2 of 5 at 300). The order is the thread pool's, which no test can force; with the flag the test never failed |
| `a_window_destroyed_while_its_camera_starts_stops_it_after_the_start`: a source held in its start, the window destroyed, the start let go; the pipeline ends `NULL` and stays there | (a forcing of the ordering, not a mutant: `GStreamer`'s own state lock serialises the two changes as well) |
| `a_window_destroyed_while_its_camera_plays_stops_the_camera`: now waits for `NULL`, which `halt` sets on another thread | |

The Camera's window suite after the merge, whole and instrumented, run
16 times, four at once (atomos-build2): 16 of 16 passed, 98 tests passed
and 1 ignored in each.

## 2. flakes3's round 2 and its follow-up

Applied from flakes3's patches (made on 16a7659e4; flakes3 is on develop
as b653c876f). Their proofs are flakes3's (its post-ci1 report):
- the Camera's `started()` read the recording state after the main loop
  had run what the recording's start set off; a branch that fails at once
  had ended it already: 7 of 10 failed before, 0 of 20 after;
- the thumbnailer's helper under its processor limit spins until it is
  ended, never for a sized while: its own count of its time, read from
  /proc, passed the size before the kernel's limit ended it, and it said
  "ok" under a limit that works. Each of the five logs of the 13 that
  hold the test's output says exactly that: `Some("ok"), Killed(Signal(9))`.

Two of their parts are not applied, both already on the base through
foreignreds2 (65255e39e): the location test's writer timestamps, and round
2's orphan test of the reaper, which atomos-ci's
`an_orphan_that_ends_while_the_driver_runs_is_reaped_at_once` already is,
ended by an event rather than a sleep.

Measured here with both applied, the three window programs, each run
whole, instrumented:

| round | runs at once | Camera | Files | Archive Manager |
| --- | --- | --- | --- | --- |
| 1 | 4 | 16 of 16 passed | 16 of 16 | 16 of 16 |
| 2 | 16, core dumps kept | 48 of 48 | 48 of 48 | 48 of 48 |

No run crashed, so no core was written.

## 3. Files' unreadable trash

The line the stage-2 logs found uncovered in `browser/mod.rs` is
read_trash's refusal (`.map_err(|error| said(&error.text()))`, named by
the lanes archivereader and isolationdefault from their own coverage
reports). One test reached it: operations' restore and deletion with a
broken trash, through the place's reading again after the deletion had
failed. The test mends the trash as soon as the failure is said, and the
reading again runs on a thread of its own: where it comes after the
mending, the trash reads well and the line is not reached.

The fix reads an unreadable trash where a test waits for the reading: the
empty-places test breaks the trash's information folder, goes to the
trash, and asserts the failure page and the trash's own reason.

Forced with the trash's reading planted 400 ms late, coverage of
`browser/mod.rs` by the Files window program alone:

| trash reading | test | runs | the refusal's line |
| --- | --- | --- | --- |
| planted 400 ms late | as on develop | 4 | uncovered in 4 of 4 |
| planted 400 ms late | with the unreadable trash read where it waits | 4 | covered in 4 of 4 |
| as it is | as on develop | 4 | covered in 4 of 4 |
| as it is | with the unreadable trash read where it waits | 8, and 24 more at 8 at once, 12 more six at once on two processors | covered in every run |

The planted delay stands for a reading again that comes after the
mending: without it the race goes the test's way on this VM, which is why
only the loaded gates met it.

## 4. Not reproduced, and others' causes

- **An object used after it was freed**, "object_ref: assertion
  '!object_already_finalized' failed" before a SIGSEGV: Files'
  `the_keyboard_reaches_every_control_of_the_window` (archivereader
  16:27) and `operations_cancelled_end_without_a_word` (camerafeatures
  20:11), and the Archive Manager's `a_new_archive_is_named_checked_and_started`
  after five `gtk_box_remove` criticals, right after the test cancels a
  `GtkFileChooserDialog` (depmodelbuild 15:28). Not reproduced in the 64
  runs of each program above. The gate keeps no core and copies no
  capture back (architecture review r13 D-2), so no backtrace exists.
- **Files' search abort** (`Value dropped on a different thread`): glib's
  `WeakRef::clone` (glib 0.22.11, object.rs:3576) upgrades the reference
  while it copies; on the search's thread, the copy can be the last
  reference, and the browser is disposed there. The lane filessearchref
  fixes it, from QA's capture.
- **The Archive Manager's settings action**, `g_settings_create_action`
  left behind by a closed window (window/actions.rs:84): the lane
  kitprogram's item.
- **A PipeWire buffer freed while read**, "gst_buffer_remove_memory_range:
  assertion 'gst_buffer_is_writable (buffer)' failed" before a SIGSEGV in
  `a_pipewire_camera_through_the_portal_s_remote_takes_pictures_and_videos`
  (compareandsign 21:54): one log, `pipewiresrc` freeing its stream's
  buffers as it stops while one is still referenced (a reading, not
  proven); not reproduced, cause unknown.
- **The Camera's `a_window_closed_while_recording_finishes_the_video`**,
  "the window closes did not happen in time" (serverfinds 16:33, one
  log): the window stayed open past the 30 s answer, though `FINISHING`
  ends a video within 5 s. Not reproduced, cause unknown; the capture
  holds only the panic.
- **The Camera's `the_shortcuts_dialog_lists_every_key_set`**, "the
  window did not settle within 30s" (workspacenames run 7 07:41,
  camerafeatures run 4 08:20), each right after
  `a_window_without_a_session_bus_shows_the_failure_page` and its
  criticals "New application windows must be added after the
  GApplication::startup signal". Not reproduced, cause unknown; none
  since 08:20.
- **The Archive Manager's rename picture**,
  `every_dialog_is_drawn_in_english_and_german`, "rename window.png:
  the widget differs ... in 368 pixel(s), by up to 61" (media1 03:40,
  clocks2 09:15 and 09:22). Not reproduced, cause
  unknown; none since 09:22.
- **The config floor oracle:** a clock defect in the floor claim itself,
  found and fixed by the lane floorclaim (in its fix round).
- **The SYN-flood and Kea pair oracles:** the lane netflakes' brief
  (queued) holds them, with four more networking tests.
- **The Sound Recorder's `player/mod.rs` lines** (architecture review
  r10, R10-7): on the base through foreignreds2 (65255e39e).
- **read_json_schema's fuzz smoke run:** no seed is slow (the slowest,
  fan-out-onto-a-long-pattern.json, 53 to 113 ms of the processor, within
  250), and since flakes3 took AFL's dry run out (b653c876f) the target
  survived its 120 s run in every deps-and-fuzz log of 2026-12-22, three
  of them on atomos-build.
- **The YAML corpus:** the readings decay as the repository's YAML
  changes; refrozen in 2faafd802. The lane corpusplaces (ready) changes
  the same files. A test that reads the frozen texts rather than the
  files as they are now would not decay at all: a patch for the
  coordinator, not in this tree.

## 5. The reaper's orphan line, lost in the sum

`crates/atomos-ci/src/reaper.rs` line 144 is the orphan arm of
`reaping`. It went uncovered in one of polkitenv2's stage 2 runs
(2026-12-22 23:23, atomos-build5) and was covered in the next, on the
same tree. That run's own profiles were read with `llvm-profdata` and
`llvm-cov` of the toolchain (1.100.1):

- The orphan test, atomos-ci's
  `an_orphan_that_ends_while_the_driver_runs_is_reaped_at_once`, passed,
  and its own profile reaches line 144 once.
- Line 144 has no counter of its own. LLVM derives its count from two
  that it does have: the `Some` arm's count minus the function's entry
  count. That is exact only for a process that leaves `reaping`.
- Three processes of atomos-xtask entered `reaping` and never saw a child
  end. They are the reapers that xtask's
  `a_reaper_killed_outright_ends_the_run_through_its_driver` (one run)
  and `a_kill_to_the_reaper_s_group_ends_the_run_through_its_driver` (two
  runs) kill with `SIGKILL` while they loop. Each counts -1 at line 144.
- The run's sum at line 144 was 0: -3 from the killed reapers, +1 from the
  orphan test, +2 from orphans that xtask's own runs reaped by chance.
  The line was covered only when those chance orphans outnumbered the
  killed reapers.

The same arithmetic runs the other way. Line 144 by the profiles merged:

| profiles merged | line 140, the driver's end | 144, the orphan arm | 153, "the driver was ended by signal" | 174, `ended_left` |
| --- | --- | --- | --- | --- |
| the orphan test alone | 1 | 1 | 0 | 1 |
| the test and one killed reaper | 2 | **0** | **1** | 1 |
| the test and one reaper that ended of itself | 2 | 1 | 0 | 2 |
| one killed reaper alone | **1** | **-1** | **1** | 0 |

A killed reaper alone reads lines 140, 149 to 155 and 164 to 165 as
reached: the driver's end, and the message that the driver was ended by
a signal. It never ran them, since `ended_left`, which it would have had
to call first, reads 0. So a killed process can make a reached line read
as unreached, and an unreached line read as covered.

The fix, interim: the three runs that kill a reaper outright point
`LLVM_PROFILE_FILE` into the fixture's own directory, deleted with it
(`crates/atomos-xtask/tests/ci.rs`, `Reaper::KilledOutright`). The driver
inherits the variable, so its profile goes too. That can only lose
coverage, never claim it. The coverage stage's merge that no killed
process can skew is the lane 00-coveragemerge's, which removes this.
Removed on 2026-12-23: the coverage stage settles each process's counts
before it reports them, and the three runs are measured again
([measurement 0243](0243-a-killed-process-s-coverage-counts.md)).

Forced before and after on atomos-build3, measured as the coverage stage
measures. Each round ran the orphan test and the two tests that kill a
reaper, four rounds at once, and merged that round's profiles alone. All
tests passed in every round.

| `crates/atomos-xtask/tests/ci.rs` | rounds | line 144 | line 153 | profiles measured |
| --- | --- | --- | --- | --- |
| as on the base | 8 | -2 in each (+1 - 3) | 3 in each, never reached | 8: the two test programs, three killed reapers, three drivers |
| with the three runs kept out | 40 | 1 in each | 0 in each | 2: the two test programs |

Line 153 is reached for real by
`a_driver_killed_outright_leaves_no_job_behind`, which stays measured.
