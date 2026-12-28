# 0225 -- The fluidity harness: frames judged from the kernel's trace

**Date:** 2026-12-21 · **Status:** amended; accepted (desktop-quality FL-3, FL-15,
FL-20 to FL-22 and DQ-7, in the coordinator's disposition of 2026-12-20,
Q-616; built as roadmap M22.31's crate; amended the same day by the
coordinator's disposition of its review: the animation by its duration,
motion latency in idle scenes, a retimed blank's frame excluded, and the
commands in the CI folder; their grammar moved into the CI's driver with
decision 0200's `cargo xtask`, 2026-12-22; the recorder amended
2026-12-26 by block restwakes's review: one recorder for a caller's own
events and filters too, and the clock and the buffer given back as its
start found them) · **Measurement:**
[0160](../measurements/0160-the-fluidity-harness-on-vkms.md) ·
**Amended by:** [0343](0343-the-statistics-of-every-measurement.md):
every percentile by Hyndman and Fan's eighth definition in place of the
nearest rank; input to latch's interval a confidence sequence, valid at
whatever count a run stops, in place of the binomial interval of a fixed
count; a latency claim measuring in recordings until its samples decide,
its budget fixed by the refresh of the first valid recording that knows
it, in place of the median of the recordings'; a recording invalid by
FL-22 -- its vblank handlers late among the reasons, judged in each
recording as before -- dropped and measured again, at most three times a
run; an input left unanswered counted beyond the budget; and a run its
samples do not decide said `undecided`, not read by its point, its stopped
e-values multiplied with those of the claim's runs before it on the
machine and image

## Context

The atomos Desktop gates "no dropped frame" (rules R20.3, R22.53): every
reference animation, 20 valid runs, measured by the kernel, 60 Hz gated
on vkms and 120 Hz recorded until calibrated. The research built a Python
prototype of the harness (`desktop-quality-spikes/fluidity/`) and asked
for a Rust crate with fuzzed parsers in its place (desktop-quality §12.12).
The compositor's own frame statistics (FL-15) are to be cross-checked
against the kernel's trace, which judges. The rulebook asks every budget
to be a gate with a stated noise model (R22.7).

## Decision

**A crate of its own, `atomos-frametrace`**, a library, never shipped,
depending on `atomos-output` alone (CONTRIBUTING §5, §5d rule 3) -- and,
since 2026-12-25, on `atomos-compositor-interface`, the compositor's
records' one definition, a pure leaf on serde (below).

**Its commands are `cargo xtask frametrace`** (`start`, `mark`, `stop`,
`judge`, `latency`, `idle`, `compare`). The owner's rule is that every
tool of the project lives in the CI folder, and the coordinator decided
how: the crate is the library, and `cargo xtask` gives its commands
their grammar in a thin task of its own. Since decision 0200 moved every
task's command line into the CI's driver, that task is `atomos-ci`'s
(`frametrace`), beside `ci`, `judge` and `setup`, read by hand as they
are and fuzzed with them (`read_ci_command`). It reads no repository and
looks for no target directory, so that the same program copied into a
test guest records there; the harness links nothing of the product, so
that the driver still builds while the product does not (decision 0059).
What a command does, and its exit status, is the library's (`command`);
the task parses, answers `help`, and says the last word, ending with 2,
the harness's status for a wrong command, when the command line does not
read. The brief's "a CLI in the CI folder" is this, not a script
beside it, and not a program of the crate's own, which the lane first
built and the review rejected.

**The kernel judges, through tracefs alone.** The recorder (`start`,
`mark`, `stop`) sets the `nop` tracer and the `mono` clock, which is the
clock of DRM's vblank timestamps. It enables DRM core's
`drm_vblank_event`, `drm_vblank_event_queued` and
`drm_vblank_event_delivered`, and sets three probes in a group
`frametrace`:

- `drm_atomic_set_fb_for_plane`: which framebuffer goes to which plane;
- `drm_mode_atomic_ioctl` at its entry: the commit's flags;
- `drm_mode_atomic_ioctl` at its return: the commit's result.

The harness's marks (`frametrace start`, `stop`, `trigger <name>`,
`input key|motion`) are written to `trace_marker`. They are stamped by
the trace's own clock, in the trace's own order. The prototype instead
kept its own file stamped by its own clock. At its stop the recorder
reads the whole `trace` file, with the header that accounts for the
events written and kept. It then disables and removes what it set and
gives the buffer and the clock back as its start found them; a stop run
as a process of its own, as `cargo xtask frametrace stop` is, knows
nothing of its start's, and gives the buffer back (`free_buffer`) and
leaves the clock. The same recorder records a caller's own events with
their filters beside the probes (block restwakes, 2026-12-26: the test
daemon's `trace-rest`). Every step of the stop runs
whichever failed before it, and the trace is written out before a
teardown failure is said: a recording never stays on. A start that fails
takes away what it had set. No program is run (§3).

**Definitions** (`frames`, `run`):

- A commit is an atomic commit that was neither `TEST_ONLY` nor failed,
  or a framebuffer set outside any atomic commit (a legacy commit).
- A blocking commit belongs to the first flip after it began: it
  returns after its own flip, and measurement 0160 found that the
  prototype's rule ("the sets before a flip are its") is one flip late
  there. A nonblocking one (`DRM_MODE_ATOMIC_NONBLOCK`) belongs to the
  first flip after its return.
- A flip is a delivered event that answers no vblank wait.
- The primary plane is the plane whose framebuffer changed most often, a
  change counted from a framebuffer the trace showed it before. If two
  planes tie, or none changed (an idle scene whose cursor moves), it is
  unknown: no flip is a new frame, and a run fails.
- A new frame is a flip after which the primary plane shows another
  framebuffer, and not none.
- The animation runs from the trigger for the duration the test gives it
  (`--duration-ms`, required): its frames are the new frames submitted
  at or after the trigger and latched at a blank no later than its end.
  The recording must hold a blank at or after the end, or the scene
  failed (`Unfinished`). Where its compositor counts the duration from
  the presentation of a first frame that shows the start unchanged, as
  atomos's does, a library caller says so (`run::Start::FirstFrame`,
  amended 2026-12-25, roadmap M22.401): the animation then ends at the
  first blank at or after the duration past the blank before its first
  new frame, its last changed frame.
- A dropped frame is a blank of the animation, from its first frame's
  to the last within its duration, on which no new frame was latched. A
  stall of any length counts, in the middle or at the end. The blanks
  before the first frame do not: they are the first frame's time, gated
  on their own. The prototype ended the animation at the first gap
  longer than an idle gap (100 ms), which the review showed lets a long
  stall pass as no drop at all; the coordinator decided for the duration.
- Slack is a frame's blank time less its commit's time.
- The first frame is its blank time less the trigger's.

A CRTC's blanks and flips must come in their counter's order and span
less than half its range; a trace whose do not is refused. Every time a
trace holds lies within 2^59 ns (eighteen years) of the clock's start,
so that every measure's arithmetic fits a 64-bit integer: the reader is
fuzzed, and a time beyond is refused rather than overflowed.

`DRM_MODE_ATOMIC_ALLOW_MODESET` is not read as a mode set: modetest sets
it on every commit. A mode set shows in the blanks: a blank more than a
tenth of a refresh off the period after the one before it. As FL-22
decides ("the first commit after a modeset is excluded"), that blank is
excluded from the animation with the frame latched at it, and the rest is
judged; the run says how many it excluded.

FL-21 ("the harness asserts at least 0.8 × duration / refresh frames")
is read by the span of the frames: the blanks from the first frame's to
the last frame's must be at least eight tenths of the duration in
refreshes, or the scene failed (`Short`, its dropped blanks said with
it). Read by the count of frames, the rule would turn every stall of more
than a fifth of an animation into a scene's failure, the test's fault,
which is what the duration was decided to prevent; frames that stop
early are what animations turned off look like, and fail the scene.

**The noise model, per measure:**

- **Dropped frames are counted, not sampled.** The count is exact when
  four conditions hold:
  - no event was lost: the header's written equals kept, and the kernel
    wrote no `LOST` or `buffer started` line;
  - every blank of the animation is in the trace: the vblank interrupt stayed
    on, `drm.vblankoffdelay=0`;
  - every atomic commit's return was traced;
  - the vblank handlers ran on time.

  The handlers' lateness (the trace's time of a blank less the blank's
  own) is the harness's clock error. At p99 above 500 µs the run is
  invalid (FL-22). A frame whose slack is below that p99 is counted as
  marginal and said: a virtual display latched it, and a real one might
  have missed it.
- **Slack and the first frame** carry the trace's microsecond and the
  guest's scheduling. They are said as a run's percentiles and a batch's
  medians. The first frame is gated at p95 ≤ two refreshes over the
  batch. Slack is trend-gated against the last release's median
  (+1 ms).
- **The refresh** is the median period of blanks one sequence apart. It
  is held to the mode's actual refresh within 1 µs (FL-20): vkms's
  "60 Hz" mode keeps 16,665,600 ns, and the nominal 16,666,667 ns fails.
- **Input to latch** is a sample over random phases. Its p95 carries a
  distribution-free 95 % interval from binomial order statistics. The
  gate reads the point, and says whether the interval decides it
  (`within`, `within, not decisively`, ...). Its recording is invalid by
  the same rules as a run's: events lost, a start or stop mark missing,
  the handlers late, a commit's return missing.

  Its answer is found by time, not by content: a motion's is the first
  commit after it, a key's the first new frame. During an animation the
  first commit after a motion is most often a frame drawn before the
  motion was read, and a caret's blink is a new frame no key asked for;
  both make the latency look shorter. The coordinator decided: roadmap
  M22.102 adds a probe on the plane properties `CRTC_X` and `CRTC_Y`, so
  that a motion's answer is the commit that moved the cursor, and key
  scenes turn the caret's blink off. Until then a motion is measured in
  an idle scene alone: a recording of motions in which a new frame was
  latched failed its scene (`Busy`), exit 1.

**A run** is valid, invalid (noise: not counted) or failed (the scene's
precondition was unmet: the test's fault). **A batch** fails on a failed
scene, and then on fewer than nine tenths valid runs. Where no scene
failed, too few valid runs is an infrastructure failure, and the
exit status is 75 (`EX_TEMPFAIL`) so that the job runs again.
In a gated batch a dropped frame fails, and in a recorded one it is
said. The other exit statuses are 0 (passed), 1 (failed) and 2 (a wrong
command or input).

**The compositor's frame record** (FL-15) is one JSON object per line,
as its debug Varlink ring will serve it (roadmap M22.6); until that ring
is built, the compositor says the same objects as lines of its journal
at debug priority, switched on at run time (decision 0256, amended
2026-12-25; roadmap M22.401). Its fields are
the frame clock's own (`Target`, `Presentation`) and the rest FL-15
decides for a frame's statistics:

- `output`, `frame`, `target_sequence`, `target_us`, `deadline_us`,
  `dispatch_us`, `lateness_us`, `cpu_us`, `gpu_us` and `submit_us`;
- `presented`, holding `sequence`, `time_us`, `vsync` and `zero_copy`;
- `drawn_us`, when the GPU finished drawing it, as its buffer's fences
  said once it was shown; `null` where they said nothing or a time before
  its drawing began -- a buffer the processor drew has the kernel's stub
  fence, signalled once at boot, which is no time of the frame;
- `missed`, whether it was shown later than the blank it aimed at;
- `planes`, the KMS planes it was shown on by object id, and `rejected`,
  why each element refused a plane of its own was composited;
- `profile`, how a frame drawn was drawn: `cpu`, the processor it was
  committed on, `run_us`, how long the compositor's thread ran from its
  dispatch to its commit, `render_us`, how long its drawing and commit
  took, and `cpu_khz` and `gpu_mhz`, the processor's and GPU's clocks as it
  was committed (amended 2026-12-25, roadmap M22.401: what tells a frame
  drawn slow at a low clock from one that waited).
- `pointer_alone_us`, the pointer's moves committed alone on the
  output's cursor plane since its record before, after they were left to
  a frame that did not take them -- one that drew nothing, or came too
  late --, each by its lead to the latch it was committed for; `null`
  where there were none (amended 2026-12-28, block cursorcarry, roadmap
  M22.721: decision 0289's amendment of that day counts them, for until
  the commit thread such a move goes at whatever lead the frame left,
  which may be under the plane's own 2 ms).

All times are microseconds of `CLOCK_MONOTONIC`. Unknown and missing
fields are refused; a field without a value is written `null`, never
left out. The compositor writes the record by its own copy,
held to this crate's fixtures (§5d rule 4). *Amended 2026-12-25 (block
interfacecrates, roadmap M3.262; archreview-r3 R3-7, the coordinator's
structure under Q-339):* the record -- its fields, its reader and its
writer -- is one definition, `atomos-compositor-interface`, a pure leaf on
serde alone, which the harness reads by and the compositor's debug
interface (roadmap M22.6) will write by; no copy is written. The harness
still links nothing of the product's programs, so the driver builds while
the product does not.

The records agree with the trace when five things hold:

- every record shown is of the output that flipped;
- every record shown names a flip at its sequence that latched a new
  frame;
- the record's time is the blank's to the microsecond;
- a record that says whether it missed says so of the blank it was shown
  at against the one it aimed at;
- every new frame between the first and last record shown has its
  record.

`compare` holds the trace to the same validity as a run first: a trace
that lost an event or whose handlers ran late is the host's noise, exit
75, never the compositor's disagreement.

## Alternatives

- **The compositor's own records as the judge.** They would judge the
  compositor by its own account, and judge no other compositor. The
  research's rule is the kernel's word, and the records only explain it.
- **Any flip as a frame.** A cursor-only commit flips without drawing,
  and would hide a dropped frame in a pointer-heavy scene.
- **`ALLOW_MODESET` as a mode set.** It failed every atomic run of
  modetest (measurement 0160).
- **The animation as a burst ending at an idle gap.** A stall longer
  than the gap ended the burst and counted as no drop; the review found
  it, and the coordinator decided for the test's duration.
- **A retimed blank failing the scene.** The lane first failed the whole
  scene; FL-22 excludes the first commit after a mode set and judges the
  rest, and the coordinator held to FL-22.
- **A program of the crate's own.** It was one way for one thing too, but
  the owner's rule puts every tool of the project in the CI folder.
- **Requiring `drm_vblank_event_queued`.** It fires for vblank waits
  alone. It is read to tell a wait's delivery from a flip's, and never
  required.
- **A text format of our own for the records.** Varlink carries JSON
  already, and a second format would be a translation.

## Consequences

- The harness judges Mutter, niri and atomos's compositor alike. The
  desktop's QEMU suites (M22.32) link the library, or run `cargo xtask
  frametrace` -- the program copied into the guest to record, on the
  host to judge -- and write their test scenes with its `scene` module.
- One output per trace: the plane probe does not say which CRTC a plane
  serves, so a trace in which several CRTCs flip is refused. Several
  outputs need the CRTC in the probe (M22.31's open part).
- On a nested, shared build VM, a clean three-second run was invalid by
  the 500 µs rule (measurement 0160). Frame jobs reserve their VM, as
  FL-22 says.
- What waits: the vkms module and test images (M22.101, with the KMS
  screen's test D-9), the input injector, the cursor-position probe, the
  caret held still in key scenes and the latency suites (M22.102), the
  apps' frame-timing assert (M22.103), and the reference animations'
  triggers, which need the shell (M22.6, M22.7).
