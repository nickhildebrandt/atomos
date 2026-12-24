# 0200 -- The pointer's input to the screen on the laptop, with the cursor plane

**Date:** 2026-12-22
**Question:** Where does the time go from a pointer's or touchpad's motion
to the screen on the test laptop, and does the cursor plane moved at the
latch's deadline (decision 0289) hold FL-8 -- a refresh and a millisecond
at the 95th percentile, 17.66 ms at the panel's 60.04 Hz?
**Answer:** **Yes, in the scenes measured: idle, the pointer over the
background.** With the cursor plane as built -- after its review's
fixes -- the pointer's p95 was 17.21 and 17.31 ms and the touchpad's 17.30
and 17.08 ms, at 300 motions a claim; every claim held, two of the four
decisively (the p95's 95 % interval below the bound). The build before
those fixes held in five of five claims (pointer 16.75 to 17.54 ms,
touchpad 16.72 and 17.58 ms). The longest motion was 22.6 ms, one in the
first claim after the desktop's start; every other was under 18 ms. The image's
compositor, drawing the pointer into its frames, gave 19.58 to 20.07 ms
(pointer) and 18.92 ms (touchpad). The bound is close by construction:
`p95 = 0.95 T + B + X` leaves the blank `B` and the least lead `X` 1.83
ms together at 60 Hz.

---

## Setup

- The test laptop: Raptor Lake, i915, its built-in panel at 60.04 Hz with
  no panel self refresh (the sink says PSR unsupported); the image of
  2026-12-22 (verity root `5ad98194`) with the render-node drop-in of
  that day.
- Each compositor build bound read-only over
  `/usr/lib/atomos/atomos-compositor` for that boot alone, by a runtime
  drop-in under `/run`, and the desktop restarted -- nothing on the disk
  changed. The builds were release builds of the branch's tree on a
  build machine.
- The hardware harness's claims (decision 0263) run as its controller
  runs them: `pointer-latency` and `touchpad-latency`, a uinput pointer or
  touchpad moving at random phases, each motion's answer the first commit
  after it, its time the kernel's vertical-blank event's (decision 0225:
  the time of the first pixel out). 100 motions were the claim's default;
  300 were asked for the final runs, as at 100 the 95th percentile's
  upper bound is the longest sample, and one outlier leaves a claim
  undecided. Since the block inputlatency2 (2026-12-23) 300 are the
  default.
- Stage times from temporary trace lines in the compositor's journal
  (the lab builds), taken out afterwards.

## Results

| Build | Claim | Motions | p50 ms | p95 ms | p95 upper ms | longest ms | Verdict |
|---|---|---|---|---|---|---|---|
| the image's compositor (trend file, 07:13 and 10:23 UTC) | pointer | 100 | 11.02, 13.89 | 19.58, 20.07 | -- | 20.64, 20.92 | failed |
| the same | touchpad | 100 | 11.38 | 18.92 | -- | 20.64 | failed |
| kms2 and scene1, drawn in frames | pointer | 100 | 10.26 | 17.98 | 18.77 | 18.77 | failed |
| the same | touchpad | 100 | 10.73 | 17.60 | 18.89 | 18.89 | held, not decisively |
| cursor plane, set up at the first move, 1 ms lead | pointer | 300 | 9.41 | 17.34 | 17.66 | 18.01 | held, not decisively |
| the same, `C3_ACPI` disabled for the run | pointer | 300 | 9.63 | 16.84 | 17.42 | 37.50 | held |
| set up at the modeset, image drawn before use | pointer | 100 | 8.36 | 16.93 | 18.06 | 18.06 | held, not decisively |
| 2 ms lead, before the review | pointer | 300 | 9.50 | 17.54 | 17.70 | 22.38 | held, not decisively |
| the same | touchpad | 300 | 9.75 | 16.72 | 17.45 | 17.85 | held |
| the same | pointer | 300 | 9.32 | 16.75 | 17.41 | 17.97 | held |
| the same | pointer | 300 | 9.44 | 16.89 | 17.23 | 17.98 | held |
| the same | touchpad | 300 | 10.84 | 17.58 | 17.84 | 17.97 | held, not decisively |
| **as built, after the review** | pointer | 300 | 9.25 | 17.21 | 17.70 | 22.56 | held, not decisively |
| **as built** | touchpad | 300 | 10.25 | 17.30 | 17.70 | 17.94 | held, not decisively |
| **as built** | pointer | 300 | 9.80 | 17.31 | 17.55 | 17.96 | held |
| **as built** | touchpad | 300 | 9.23 | 17.08 | 17.40 | 17.83 | held |

The runs with a 2 ms lead before the review are the trend file's rows of
13:47 to 13:49 UTC, those as built of 14:19 to 14:20 UTC, their image
field naming the compositor bound over the image's. The review's fixes -- a negative corner's sign,
a frame dispatched before the latch carrying the move, the plane's state
decided without the device -- change nothing an idle scene's motions in
the middle of the panel reach, and the numbers did not move beyond the
runs' own spread.

## Where the time goes

Traced over 300 motions of the cursor-plane build with a 1 ms lead:

- **Kernel to compositor:** about 0.3 ms from the event's time to the
  compositor's handling of it, most of it the CPU's wake from idle.
- **Compositor to commit:** a move is held to the deadline before the
  latch (its median input-to-commit 7.94 ms, by design); 282 deadline
  commits reached their latch, the least 0.91 ms before it.
- **Commit to latch:** the kernel latched a commit made 0.91 ms before
  the latch and left one made 0.79 ms before it to the next blank, so a motion within about 1.3 ms of
  the latch is shown a refresh later -- 18 of the 300, the band `X` that
  sets the 95th percentile.
- **The outliers** (28 to 37 ms, one a run): first the first move's lazy
  setup -- buffers made and imported, the plane tested, 11 ms, the image
  drawn, about 6 ms -- moved to the modeset; then a deadline commit whose
  timer woke 0.36 ms late and was made 0.44 ms after that, 0.79 ms before
  the latch, and missed it. The lead was raised to 2 ms. The final runs'
  longest motion is 22.4 ms in one run, under 18 ms in the other four.
- **Idle states:** the deepest, `C3_ACPI`, exits in 1.05 ms. Disabled for
  one run it lowered the pointer's p95 from 17.34 to 16.84 ms; it was
  enabled again at once. Whether to ask PM QoS for a CPU latency while
  the pointer moves is a product question (decision 0289).

## Limits

- The claims' motions come from uinput, not the laptop's own touchpad:
  its sampling and its I2C-HID transport are outside the measure, as the
  harness says in its evidence.
- An idle scene only: during an animation a motion's answer found by time
  would be a frame drawn before it (decision 0225, roadmap M22.102). A
  scene under load is where the plane waits for a frame -- a move carried
  by a frame drawn past the latch, or held while a frame waits for its
  flip (decision 0289's departure from R22.28) --, and FL-8 is not
  claimed for it: D-15 stays open for such scenes until M22.102's probe
  measures them.
- The p95 varies between runs by about 0.8 ms (16.72 to 17.58), mostly in
  `X`; the bound is held, the margin is under a millisecond, and a claim
  of 300 motions decides it in about half the runs.
