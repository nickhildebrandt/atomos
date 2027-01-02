# 0367 -- four chance failures read to their causes: a shell that reaps, a draft never asked, frames counted by the clock, a daemon that said nothing

**Date:** 2026-12-25
**Question:** Which causes stand behind four tests that failed once in
several runs on 2026-12-24 -- the build watchdog's unreaped child
(`atomos-engine`), the Text Editor's draft of a page opened from the open
popover, the Camera's viewfinder rate, the settings daemon's start with
its lid closed -- and what makes each test hold by construction, without
a wider bound or a second try (roadmap M0.348)?
**Answer:** **One fault of a test, proven and mended; one fault of the
Text Editor, a person's text never drafted, mended by another block on
the fold pins and not yet on develop; one judgement the gate cannot make, kept as a measurement and
replaced in the gate by what load cannot change; one red not reproduced in
2,400 runs, whose test now says what the daemon did.**

- The watchdog's test let a shell hold its child: `dash` reaps an ended
  background child whenever its `SIGCHLD` comes before it executes the
  next program, and the test then asked for a process that was gone
  (section 1). 93 of 1,200 runs red before, 0 of 1,200 after.
- The Text Editor's draft: the write was never asked; draftwritten's mend
  is on the fold pins, not yet on develop (section 2).
- The Camera's rate is counted on the wall clock, which load changes;
  the gate now judges each frame's order, that none reaches the sink
  twice and that the viewfinder is drawn anew no more often than frames
  reach it, and counts the frames lost (section 3).
- The settings daemon's start: the capture holds no word of the daemon's,
  so it cannot say; its test now does (section 4).

## Method

Every run on a build VM from a checkout of the tree, under `nice`, the
test programs built once and run as copies, many at once. "Under load": three
`yes` per processor beside the runs, at the same `nice`, so that the
runs wait for a processor as on a gate VM at two to four times its
processors; the load averages are quoted as `/proc/loadavg` said them. A
run counts by its exit code and by its own "1 passed" (or "31 passed"),
read in every run's output, so that a filter that ran nothing passes
nothing.

**Hardware:** Azure build VMs atomos-build2, -build8, -build11, -build12
and -build13, each 64 virtual processors of an AMD EPYC 9V45, 251 GiB of
memory, the build on a local NVMe at /srv/work, Debian 13 with Linux
6.12.122+deb13-cloud-amd64; shared with other lanes' gates while these
ran.

**Command lines** (each in `bash -c '...'` from the tree's root; `$OUT`
a directory under /srv/work, `$BIN` the test program built by
`cargo test --locked -p <crate> --test <target> --no-run`, or `--lib`):

```
for i in $(seq $(( $(nproc) * 3 ))); do timeout 3600 yes > /dev/null & done
seq 400 | xargs -P 48 -I{} strace -f -qq -e trace=execve,wait4,waitid,clone,clone3,vfork \
    -o "$OUT/trace.{}" sh -c 'true & echo $!; exec sleep 0.05'
seq 300 | xargs -P 64 -I{} sh -c '"$0" --exact "$1" -q >"$2/run.{}" 2>&1 || echo "FAIL {}"' \
    "$BIN" watchdog::tests::a_program_that_has_ended_and_is_not_yet_reaped_names_nothing "$OUT"
seq 300 | xargs -P 16 -I{} sh -c '"$0" --exact "$1" $3 >"$2.{}" 2>&1 || echo "FAIL {}"' \
    "$BIN" the_viewfinder_shows_the_camera_s_frames_in_their_order_each_once "$OUT/run" ""
seq 1200 | xargs -P 48 -I{} env LLVM_PROFILE_FILE="$OUT/prof/{}-%p-%m%c.profraw" \
    sh -c '"$0" >"$1/run.{}" 2>&1 || echo "FAIL {}"' "$BIN" "$OUT"
```

The coverage build: `eval "$(cargo llvm-cov show-env --export-prefix)"`,
then `-C llvm-args=-runtime-counter-relocation` added to
`__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS`, as `ci/legacy.sh`'s
`coverage_measure` does.

## 1. The watchdog's unreaped child: the shell reaped it

**Captures:** envrecord's stage 2 of 2026-12-24 10:03
(`envrecord-gate-stage2-20261224T100354-3733552.log` :16290-16296) and
linkmodels' on atomos-build14 at a load of 270:
`a_program_that_has_ended_and_is_not_yet_reaped_names_nothing` panicked at
`watchdog.rs:792` (`:786` on the later tree), "its pidfd: Errno(3)" --
`ESRCH` from `pidfd_open(2)`: no process had the ID the helper printed.

**The test as it was:** the helper `sh -c 'true & echo $!; exec sleep 600'`
was to leave its child ended and unreaped, as `sleep` never waits. That
holds only after the `exec`; before it the helper is `dash`.

**Cause, measured:** `strace -f` of that command line, 400 times, 48 at
once, on atomos-build13 (`dash` 0.5.12-12). In one run of the 400 the
shell took the child's `SIGCHLD` before its `exec` and reaped it:

```
clone(...) = 2263427
--- SIGCHLD {si_pid=2263427, si_code=CLD_EXITED, ...} ---
wait4(-1, [{WIFEXITED(s) && WEXITSTATUS(s) == 0}], WNOHANG, NULL) = 2263427
execve("/usr/bin/sleep", ["sleep", "0.05"], ...) = 0
```

In the other 399 the `SIGCHLD` came after the `execve` and the child stayed
a zombie of `sleep`'s. The window is the time between the fork and the
`exec` -- three failed `execve`s along `PATH` before the one that works --
and a loaded machine widens it: the test itself, 600 copies, 64 at once,
failed 0 times on an idle atomos-build13 (load 4), and 38 times on
atomos-build11 under load (section "Proof").

**Mend:** the helper is this test binary, started for this test alone
(`atomos_testkit::run::test_started`), not a shell. It starts `true`,
learns its end from its pidfd without reaping it
(`atomos_testkit::run::ended`, `waitid` never called), and stops itself
(`SIGSTOP`). A stopped process runs no instruction, so nothing reaps the
child until the test kills the helper. The test waits for the stop by
`waitid(P_PIDFD, WSTOPPED | WEXITED | WNOWAIT)` under
`atomos_testkit::run::watched` (a helper that neither stops nor ends is
killed at `Timeout::Start`, which ends the wait), and then asserts the
premise itself: the helper has one child, and its state in
`/proc/<pid>/stat` is `Z`. Only then is `found` asked. The test's own
process cannot be the helper: `found` walks every child of every thread
of the process it is given, and the test binary's are every test's that
runs beside it.

**Proof (192 `yes`, 300 runs 64 at once, two rounds each, the first
tree as first written, the second as handed over):**

| VM, load | | round 1 | round 2 |
|---|---|---|---|
| atomos-build11, 90 to 99 | before (develop cdf07dda3a) | 18 of 300 red, all "its pidfd: Errno(3)" | 20 of 300 red, the same |
| | after | 0 of 300 | 0 of 300 |
| atomos-build12, 184 to 206 | before | 27 of 300 red, the same | 28 of 300 red, the same |
| | after | 0 of 300 | 0 of 300 |

All 1,200 runs after said "1 passed".

## 2. The Text Editor's draft: never asked

**Capture:** foldi's 288 runs at 24 at once on 2026-12-24
(`foldi-report.md`, "Foreign reds"): `an_entry_of_the_open_popover_opens`,
`restoring.rs:1181`, "its draft written did not happen within 30s".

**Cause:** the one draftwritten read from two red runs' traces
(`draftwritten-report.md`): the test's page is a draft the open popover
lists and that does not exist (`not-a-draft`). The test waited for
`!document.busy()`, which held before the page's read began; the text was
typed while the read ran, its changes were taken as the read's own, and
the read's end, finding nothing, set the document to need no draft. The
write was never asked: a person's typed text that a crash would have lost,
a fault of the application, not of the test. foldi's tree, d40b21f007,
holds none of draftwritten's commits.

**Mend:** draftwritten's 7b0eeb2d01 "fix(text-editor): text typed while a
read finds nothing is drafted" (`Document::read` says where its text came
from; a read of nowhere that leaves text marks it modified and due its
draft), proven there by 2 of 480 red before and 0 of 480 after at 48 at
once. Its refolded twins, under the same subject, are on the fold pins
(42d37dc3df and 587c52611d on `refs/lanes/foldtrain4-*`, 9319f8a260 and
1a9fafb841 on `refs/lanes/foldz-*`), not on develop. Nothing of it is
repeated here.

## 3. The Camera's viewfinder rate: the wall clock's, not the gate's

**Capture:** cameraheap's 400 runs on atomos-build10, run 93
(`cameraheap.progress` 13:06): "43 of 60 frames in 2 s".

**What develop already holds:** `the_viewfinder_shows_the_camera_s_frames_at_its_rate`
is a measurement since cc5a013589 (2026-12-24 00:43; cameraheap's tree was
older): ignored in the gates, run with `--ignored` alone on a quiet
machine. Its count is of the wall clock: under load a frame is lost on
the way where the processor's conversion falls behind (the leaky queue of
two buffers before it drops one), or where the main context draws none
before the next frame comes (the sink keeps one frame for it, and the next
replaces it).

**What load cannot change, judged in every gate now:**
`the_viewfinder_shows_the_camera_s_frames_in_their_order_each_once`
probes the sink pad of the queue that heads the viewfinder's branch (each
frame the camera gives the viewfinder) and the sink pad of
`gtk4paintablesink` (each frame that reaches it), and counts the
paintable's invalidations (each frame shown). It asserts that the frames
given are each a time later than the one before; that those that reach the
sink are a subsequence of them -- in their order, none twice; and that
the drawings of the viewfinder (the paintable's `invalidate-contents`),
counted while a handler is connected, are no more than the frames that
reached the sink in that same span, read before the handler is connected
and after it is let go, plus one: the frame the sink held for the main
context as the counting began. The frames lost -- given before
the last one that reached the sink and not themselves reached -- are
counted and said in the failure's words, never bounded. Its wait is for
events (30 frames reached and one drawn), never for a time. The sink's
probe is taken off before the queue's, so that no frame is counted at the
sink that the queue's list could lack; buffer lists are counted as their
buffers. Which frame each drawing shows the paintable does not say, so
"drawn no more often than frames reached" is what is held, not each
frame's single drawing.

**Proof (192 `yes`, 16 at once):** the new test 0 of 300 red on
atomos-build2 (load 78 to 193) as first written, 0 of 300 on
atomos-build13 (load 74 to 239) after the review's first round, and 0 of
300 on atomos-build20 (load 97 to 227) with the drawings held to the
frames of their own span, as handed over; each "1 passed". The rate,
alone, before the load: 0 of 10 red on each of atomos-build2 (load 10),
-build8 (load 3) and -build13 (load 7).
The rate itself under the same load, 16 at once (atomos-build8, load 57
to 194): 0 of 300 red; after 10 quiet runs, 0 of 10. The red of cameraheap
(1 of 400) was not reproduced here: the rate's question stays the
measurement's.

## 4. The settings daemon's start: the capture cannot say

**Capture:** setupinstall2's stage 2, coverage, atomos-build11, 2026-12-24
14:16 (`coverage-failed-20261224T141653.log` :26843):
`a_lid_closed_before_the_start_locks_the_session_unless_docked` panicked at
`tests/common/mod.rs:49`, "waited in vain for serving
de.ts13.atomos.SettingsDaemon", after `Timeout::Answer` (the binary
finished in 30.22 s).

**What the capture holds:** that line alone. The test's wait looked at
the journal every 5 ms and said only what it waited for: not what the
daemon had said, nor whether its thread was still running or had ended
with an error -- every call of its start is bounded (5 s each, `ANSWER`;
the compositor's first answer by `FIRST_ANSWER`), and an error ends the
thread, after which the wait ran out its 30 s on a journal nobody wrote
any more. Which of the test's two daemons it was (lid closed, then lid
closed and docked) the line does not say either. Started late, waiting on
another peer, or ended: the capture cannot tell them apart.

**Reproduced?** No, in 2,400 runs. The daemon's test binary (31 tests, each its own
buses, logind, compositor and power service), plain and built with the
coverage stage's flags (`cargo llvm-cov show-env`,
`-runtime-counter-relocation`, continuous profiles), under 192 `yes`:

| VM | build | runs at once | load | red |
|---|---|---|---|---|
| atomos-build11 | coverage | 16 | 113 to 241 | 0 of 300 |
| atomos-build11 | plain | 16 | 241 to 303 | 0 of 300 |
| atomos-build8 | coverage | 48 | 59 to 397 | 0 of 1,200 |
| atomos-build8 | coverage, develop's tests | 32 | 64 to 202 | 0 of 300 |
| atomos-build8 | coverage, as handed over | 32 | 202 to 282 | 0 of 300 |

The first three rows ran the tests with this block's first wording of the
journal's waits; each run said "31 passed".

**Mend of the test's words, so that the next red names its cause:** the
journal the tests keep tells its waits of each write and of the end of the
daemon's thread (a guard the thread drops as it ends, by an error, a panic
or none), under one lock, which a failed test leaves readable. Its waits
are events, never a look after a while. `Machine::serving` tells the two
cases apart: where the daemon ended before it served, the failure says its
error or its panic and all it said; where it still runs, all it said by
then, every call logind, systemd and the notification server were
asked and answered, in order, and the idle notifications the compositor
was asked for (none before the daemon has its seat and notifier,
`Idling::over`). Among these stand-ins, the one whose answer is missing
is the one the daemon still waits on; the bus driver's own calls
(`AddMatch`, `GetNameOwner`, `RequestName`) no stand-in answers, and the
message does not list them: a start held there shows every listed call
answered. `Journal::awaited` waits the same way (`heard`,
once), and two waits that looked at the journal's text every 5 ms
(`heard`, twice) too.

## What this does not settle

- The settings daemon's red has no proven cause. It is not taken out of
  the way: its next red says whether the daemon ended (and why) or still
  ran, and which calls it had made and had answered.
- The viewfinder's rate on a quiet machine is the measurement's
  (`--ignored`) and the laptop's (roadmap M22.33), as decided in
  cc5a013589; no bound was widened.
