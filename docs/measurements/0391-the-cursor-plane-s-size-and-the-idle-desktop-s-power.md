# 0391 -- The cursor plane's size and the lit, idle desktop's power on the laptop

**Date:** 2026-12-25
**Question:** Why does the lit, idle desktop on the test laptop draw more
on r7 (a0b33a9241) than on r6 (b0912dbc55) -- 799 against 508 mW with ten
apps open, 614 to 635 against 291 mW with none -- and what takes it back
out (roadmap M22.419)?
**Answer:** **The pointer's cursor plane at 256x256.** r7 shows the
pointer on a cursor plane in a linear ARGB buffer of 256x256 pixels, the
largest the device's capability names; r6 drew it into its frames. With
that build alone changed, the plane at 256x256 costs 267 to 277 mW of
package power at the same session work: with ten apps open, r7's
compositor as it is drew 779 mW as the closing control (799 before), the
plane turned off 502 mW -- round 5 drew 508. The package then leaves its
deepest state, C8, for C2: 28 to 31 % of the time in C2 at 256, 16 % with
no plane. The build with the plane at 64x64 drew 512 mW, C2 17 %: nothing
measurable -- **provided its plane was lit**, which is inferred, not read
(below); a C whose plane never showed would read the same. The mend sizes the buffers by the planes' own recommendation
(`SIZE_HINTS`): the first size the pointer's image fits, 64x64 for the
ordinary pointer on i915. Which of i915's display states the larger
plane forbids is **open**: the reads that name it are below.

---

## Setup

- The test laptop: Raptor Lake, i915 (display version 13), its built-in
  panel at 1920x1080 60 Hz with no panel self refresh (the sink says PSR
  unsupported, measurement 0200; decision 0294), Linux 6.12.122.
- The hardware harness's `idle-lit` claim (decision 0263, block
  gnomebaseline): the machine left alone 600 s with the panel lit at 500
  per mille of its backlight, on mains; package power by RAPL, every
  processor's interrupts a second, and the session's, the system's and
  the kernel's processor time and wakeups by their processes. "Ten apps"
  is the desktop with ten of its apps open and left alone; "empty" the
  desktop with none.
- QA read `i915_display_info`, `i915_fbc_status`, `i915_dmc_info`,
  `i915_sagv_status`, the GPU's RC6 and `pmc_core`'s
  `package_cstate_show` at the start and the end of each window (files
  `laptopround6/power/` of QA's offload logs).
- The A/B: four builds of the compositor bound read-only over
  `/usr/lib/atomos/atomos-compositor` for one boot by a runtime drop-in
  under `/run`, nothing on the disk changed, each a release build of
  a0b33a9241 with the release's flags:
  - **A**, unchanged, bit for bit the image's own compositor (sha256
    `7efa2637...facc5`, built three times on two machines, equal);
  - **B**, the cursor plane never used -- the pointer drawn into the
    frames, as r6 did (`ab60e6db...d385`);
  - **C**, the cursor plane's buffers at 64x64 (`5668a625...7c54`);
  - **A** again, the closing control.
  Predictions were written before the four runs: B with C2 at 14 to 19 %;
  C with C2 at 16 to 21 % and within 80 mW of B; A back near its first
  figure.

## Readings

| Run | Build | Desktop | Package power | Interrupts | Session work | Kernel wakeups | Package C2 / C3 / C8 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| round 5 | r6 | empty | 291 mW | 38/s | 641 ms/h | 51,262/h | 12.0 / 0.2 / 86.9 % |
| round 5 | r6 | ten apps | 508 mW | 110/s | 49,245 ms/h | 163,604/h | 16.3 / 0.2 / 82.6 % |
| r7 | r7 | ten apps | 799 mW | 111/s | 54,920 ms/h | 165,817/h | 31.4 / 2.7 / 64.4 % |
| r7 | r7 | empty | 635 and 614 mW | 51 and 42/s | 635 and 461 ms/h | 59,079 and 49,397/h | 28.0 / 2.9 / 67.9 % |
| A1 | r7, A | empty | 628 mW | 48/s | 611 ms/h | 56,342/h | 28.1 / 2.8 / 67.8 % |
| B2 | r7, B | ten apps | 502 mW | 105/s | 56,187 ms/h | 170,469/h | 16.4 / 0.2 / 82.4 % |
| C3 | r7, C | ten apps | 512 mW | 111/s | 54,153 ms/h | 167,804/h | 17.0 / 0.3 / 81.4 % |
| A4 | r7, A | ten apps | 779 mW | 109/s | 52,713 ms/h | 164,446/h | 31.1 / 2.7 / 64.8 % |

The C-states of round 5 and r7 are those of QA's reads of the same build
and desktop, in windows of their own; those of A1 to A4 are of the
claim's window itself. At the start and the end of each of r7's four
windows read, the panel's cursor plane was lit with a linear AR24
buffer of 256x256 at the screen's middle, where a session's pointer
rests before it is moved (`[PLANE:77:cursor A]`, `visible=visible`); in
round 5's it was hidden. The A/B's own snapshots were taken as each
boot's desktop started, before its pointer was drawn, and show the plane
hidden in all four; the A/B's windows were not read again at their end.
That A's plane was lit is inferred from r7's reads -- A is r7's own
compositor, and drew what r7 drew. That C's was lit is inferred alone:
C reads as B would with no plane shown, so that C proves 64x64 harmless
only once a read shows its plane lit at 64x64. QA reads
`i915_display_info` with B, C and A shown in the overview's run, which
settles it.

## What differs and what does not

- **New in r7 against round 5, and gone in B and C:** the lit cursor
  plane at 256x256 and, with it, 14 to 16 points of the time moved from
  C8 to C2 and a package C3 ten times as long (0.2 to 0.3 % against 2.7
  to 2.9 %).
- **Alike in both, costing power in both:** frame buffer compression
  compresses, the display's firmware (DMC) is loaded, the primary plane
  is the same X-tiled XR24 1920x1080, the GPU rests in RC6, there is no
  panel self refresh; the ten apps' session work (49 to 56 s an hour) and
  its interrupts and wakeups are alike in round 5, B, C and A.
- **Different, and not the cause:** r7 lacks the `i915-unordered`
  queue's wakeups among its ten most frequent; in Linux 6.12 that queue
  also carries the GPU's request retirement and its wait boosts
  (`gt/intel_gt_requests.c`, `gt/intel_rps.c`), not the panel's, and B
  and C draw no more than round 5 without them. `i915_flip`'s are alike
  (1,830 in ten minutes on both).

## What the kernel does at 256

Proven from i915's source (Linux 6.12.122):
- the cursor's share of the display buffer is fixed whatever the plane
  shows, sized for a linear ARGB cursor 256 pixels wide
  (`skl_watermark.c`, `skl_cursor_allocation`, lines 752-780) up to the
  first watermark level whose lines exceed the most a level may hold
  (`skl_compute_plane_wm`, its "reject it" at `skl_wm_max_lines`);
- a plane's watermark per level is computed from its width: 1,024 bytes
  a line at 256, 256 at 64 (`skl_compute_wm_params`, method 2 by lines
  of the level's latency);
- the cursor takes no part in the memory bandwidth's limits
  (`intel_bw.c`, lines 764-794);
- the cursor planes recommend 64, 128 and 256 (`intel_cursor.c`, lines
  965-985), and the interface says the first that fits is to be taken
  (`drm_plane.c`, lines 144-161).

**Open:** whether the 256-wide cursor's watermarks leave its deepest
levels disabled -- so that the display can no longer ride out the
memory's longest wake-up and the package stays in C2 -- or whether the
display's fetch of 256 of each frame's 1,118 lines does it by itself.
The reads that settle it, on the laptop with each build: `i915_ddb_info`
(the cursor's blocks), `i915_cur_wm_latency` and `i915_pri_wm_latency`
(the levels' latencies), and the cursor's watermark registers
(`CUR_WM(pipe, level)`, their enable bit) as `intel_reg` reads them.

## A large pointer costs this on purpose

The pointer's buffers follow its image: the ordinary pointer, 24 logical
pixels, fits 64x64 at every scale up to 8/3, and a pointer of the
accessibility sizes, or at a larger scale, takes 128 or 256 -- and the
power above with it, for as long as it is that large. That is the price
of the larger pointer, not a fault. Its buffers grow at once, without a
frame that lacks the pointer, and shrink once the smaller size has held
for a second, so that an animated pointer costs a bounded number of
buffers (`kms/cursor`, roadmap M22.419).

## What holds it

- The compositor's tests on the fake card: the buffers the first size
  the planes recommend that the image fits, growing at once in one
  commit, shrinking once the smaller size held, a pointer alternating
  between 48 and 200 pixels making buffers three times, of two sizes, in
  fifty-one changes, and
  a still pointer on an unchanged screen committing nothing
  (docs/desktop/ports/compositor.md).
- The hardware harness's `cursor-plane` claim (decision 0263): the
  pointer moved so that it shows, each shown cursor plane in
  `i915_display_info` held to 64x64.
- The idle desktop's power against GNOME's on the same machine, block
  gnomebaseline's `hardware compare`.
