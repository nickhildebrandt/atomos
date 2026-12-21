# 0155 — The compositor's frames, drawn by their damage

**Date:** 2026-12-21
**Question:** Roadmap row M22.6 asks the compositor to draw only what a
frame changed: a client's damage carried through the scene to the output,
no frame redrawn whole when a pixel changed, and a frame that changed
nothing not drawn at all (rules R22.29, R22.31). What does that do to the
time a frame takes to draw, to how much of the output is drawn, and to how
many frames miss the vertical blank they were aimed at -- on a GPU, on
Mesa's two software renderers, and in the desktop image's QEMU test, where
the compositor draws with softpipe?
**Answer:** In the desktop image under QEMU (1280x800, softpipe, two
vCPUs), a session that boots, starts five apps and types 44 keys into the
Text Editor drew 4300 to 4600 frames with a median of 1.0 to 1.1 ms and
repainted 0.26 % of the output a frame; 2 to 5 frames were late. The same
session with every frame drawn whole drew 254 to 292 frames, with a median
of 140 to 170 ms, and 72 to 75 % of them were late: while anything moved,
the desktop showed at most six or seven frames a second. On the headless
renderer at 1920x1080, a band of 200x20 pixels changed every frame took a
median of 0.85 ms with softpipe instead of 70 ms drawn whole, 0.24 to 0.54
ms instead of 0.93 to 5.3 ms with llvmpipe, and 0.31 ms instead of 0.54 ms
on a Radeon 780M. On a GPU, drawing by damage saves little time; on a
software renderer it is what makes the desktop usable. Held frame by frame
to the same frame drawn whole (the compositor's check), 20 runs of the
desktop's QEMU test found no frame drawn by its damage that differs (1069
frames checked in the 18 that ran to the end); the differences of one step
in a channel the first checked runs showed were softpipe's rounding, not
the damage.

## The method

### On the headless renderer

The test `frame_times_of_small_changes_on_the_headless_renderer`
(`crates/atomos-compositor/tests/session.rs`, ignored, so that it runs
only when asked) runs a whole session in the test process: the
compositor's Wayland server, its scene and the headless screen, which
draws into an offscreen framebuffer of 1920x1080 through EGL's surfaceless
platform (`EGL_MESA_platform_surfaceless`, no GBM): on the GPU Mesa
chooses, or on Mesa's software renderer where it is told to. One client
window of 800x600 attaches one of two buffers in turn and commits, waiting
for its frame callback each time. Three cases, each 60 frames to warm up
and 600 measured:

- **A band of 200x20:** the client damages a band of 200x20 pixels of the
  buffer each frame, so the scene repaints that band of the output.
- **The same band, drawn whole:** as before, but the screen is told to
  draw its next frame whole (`Screen::invalidate`), as the compositor
  did every frame before this change.
- **The whole window:** the client damages all of its 800x600 pixels.

The time measured is the session's own: from the frame clock's dispatch
to the end of the frame, including the upload of the client's pixels to
the texture, the scene's comparison and the drawing, with `glFinish`
waiting for the renderer. The test prints the median (p50), p90, p99 and
the longest, and the share of the output drawn a frame (a pixel drawn
twice, once under a translucent element, counts twice).

    CARGO_TARGET_DIR=target/linked nice -n 19 cargo test --release \
      -p atomos-compositor --test session -- --ignored --exact \
      frame_times_of_small_changes_on_the_headless_renderer --nocapture

once as it is (the GPU, radeonsi), once with `LIBGL_ALWAYS_SOFTWARE=1`
(llvmpipe) and once with `LIBGL_ALWAYS_SOFTWARE=1 GALLIUM_DRIVER=softpipe`
(softpipe); the series of three ran twice, one test at a time. The
machine is a shared workstation: other blocks' builds ran beside it.

### In the desktop image under QEMU

The numbers below were taken with a QEMU test written for this
measurement on a scratch tree,
`a_desktop_session_s_frames_measured_while_apps_draw_and_text_is_typed`:

1. It boots the desktop image with one person logged in. The compositor
   serves on the guest's VGA screen of 1280x800 through KMS, drawing with
   softpipe (llvmpipe's JIT needs memory that is writable and executable,
   which the image's MDWE refuses).
2. It starts the five apps of the image -- Text Editor, Calculator,
   Clocks, Sound Recorder, Archive Manager -- one after the other, waits
   until each is drawn and the screen is still, and holds each screen to
   its reference picture.
3. It starts the Text Editor and types "the quick brown fox jumps over
   the lazy dog" through QEMU's keyboard, 44 key presses 120 ms apart.
4. It stops the compositor with `SIGTERM`; the session says its frame
   statistics in the journal as it stops, and the test reads that line
   from the console:

       frames: N drawn, N unchanged and not drawn, N shown, N late;
       drawing p50 X ms, p99 Y ms; damage A % of the output, B % drawn

The statistics count every frame of the session, from the first to the
stop: the boot, the apps starting, their animations and the typing. A
frame is late when the page flip's time stamp is half a refresh or more
past the vertical blank the frame clock aimed it at. The drawing time is
the one the headless test measures, kept in a log-linear histogram: a
percentile is said as its bucket's upper edge, within 1/32 of it or a
microsecond, rounded up to ten microseconds. In runs 12 to 16 the edge
was cut down to ten microseconds instead; the histogram's review changed
that after the runs, which moves no number in the tables by more than
0.01 ms.

The second variant draws every frame whole: one line,
`self.scene.invalidate();` before `self.scene.prepare` in `kms.rs`, in the
scratch tree only. It still leaves a frame undrawn when no client
committed anything (the session's own test, before the scene's).

The desktop image's apps were not on `develop` yet (block desktopmachine).
The test ran on a scratch tree: `develop` at 688b27f96, the desktop
image's lane's changes as they were staged, and this block's. Each run,
one at a time:

    VM_HOST=atomos-build8 ~/tcc/atomos-coordination/vm-qemu.sh <scratch tree> -- \
      -p atomos-cli --features qemu --test qemu -- --exact \
      a_desktop_session_s_frames_measured_while_apps_draw_and_text_is_typed --nocapture

**How it is taken again, from the repository.** The test the repository
holds is `a_desktop_session_s_frames_measured` in
`crates/atomos-cli/tests/qemu.rs` (ignored: a measurement, run alone; its
steps in `crates/atomos-cli/tests/acceptance/frames.rs`). It boots the
same machine, lets the session's apps start and draw by themselves rather
than one at a time, types the same sentence, stops the session's unit and
prints the statistics' line on a line that starts with `MEASURED 0155`:

    ~/tcc/atomos-coordination/vm-qemu.sh <worktree> -- -p atomos-cli \
      --features qemu --test qemu -- --ignored --exact \
      a_desktop_session_s_frames_measured --nocapture

Until the image carries the compositor (roadmap M12.1), it says that it
took nothing, and ends. The variant drawn whole is no part of it: it is
the one line above, in a scratch tree.

### The check, in the desktop image under QEMU

The review of this block asked that no difference between a frame drawn
by its damage and the same drawn whole be accepted with a caveat. The
compositor therefore has a check (`atomos-compositor::compose`), switched
on and off by `SIGUSR1`: each frame drawn by its damage is read back from
its buffer before it is shown, the same elements are drawn whole over it
in the same buffer by `scene::draw_whole` -- the background, then every
element where it shows, with no damage, history or culling of the
scene's -- and read back again, and the two are held to each other pixel
by pixel. A difference is said in the journal at the Error priority,
with its pixel count and the rectangle that holds it; the next frame is
drawn whole; and the session's statistics count the frames checked and
those that differed. The QEMU test
`a_desktop_session_s_frames_drawn_by_their_damage_are_those_drawn_whole`
(`crates/atomos-cli/tests/qemu.rs`, in the desktop's QEMU suite for good)
boots the same machine, switches the check on once the compositor serves,
lets the apps start, types the sentence, and fails on any line of a
difference or a count of differing frames other than 0.

**What the first checked runs found.** On a scratch tree, the check on
from the compositor's first frame, frames differed from the same drawn
whole by one step in one or more channels (for example 234 against 233),
in tens to hundreds of pixels at a window's translucent edge. Each such
pixel lay inside the frame's damage, and one such frame's damage was the
whole output: every element was drawn whole in both, and only the
scissor rectangles of the frame drawn by its damage told them apart. GL
requires the scissor rectangle to change no fragment's value (`OpenGL`
ES 3.2, appendix A, rule 2), so the difference was the rasteriser's,
not the damage's. The frame's own geometry and damage, replayed on this
workstation with textures of light greys and a translucent border of
12 pixels:

| Rasteriser | Output | Drawn | Pixels inside the damage that differ |
|---|---|---|---|
| softpipe | 1280x800 | as the compositor draws | 20, each by one step |
| softpipe | 1280x800 | `glFinish` after each layer | 0 |
| softpipe | 256x160 and 128x80, the same scene scaled | as the compositor draws | 0 |
| llvmpipe | 1280x800 | as the compositor draws | 0 |

softpipe keeps the colours it blends in its tile cache at more precision
than the framebuffer's eight bits, and rounds a tile when it writes it
back, as the cache evicts it. Which layers blend over a rounded pixel and
which over an unrounded one depends on the order the draws visit the
tiles, which the scissor rectangles change; an output small enough for
every tile to stay in the cache never rounds in between, and a wait
after each layer rounds every layer. This is read from the measurements
above, not from softpipe's source. It is consistent with two earlier
probes on this workstation: a clear colour that eight bits cannot hold,
and a texture drawn upside down, each moved pixels by a step.

**The remedy.** While the check is on, a frame is drawn layer by layer
(`Frame::set_layer_by_layer`): GL waits after each clear and each draw,
so that every layer is in the buffer's own eight bits before the next is
blended over it, both in the frame drawn by its damage and in the frame
drawn whole. Switching the check on draws the next frames whole, since
the buffers hold frames drawn otherwise. The frames drawn with the check
off are drawn as before: the rounding is the rasteriser's, a step at a
translucent pixel, invisible, and on a GPU, which writes every blend to
the framebuffer's format, absent. The test
`a_frame_drawn_layer_by_layer_in_pieces_is_the_frame_drawn_whole`
(`crates/atomos-graphics/tests/renderer.rs`) replays that frame on
softpipe and fails, at those 20 pixels, without the waits.

A second observation of these runs is the reason for the second half of
the remedy: the first frame checked after `SIGUSR1` differed, in 218
pixels within 48x28 at 418,558, in two runs, while no frame after it did.
The buffer that frame was drawn into held content drawn before the check
was on, which the frame drawn whole over it did not reproduce to the
step. With the next frames drawn whole once the check is switched on, it
did not recur in the 21 checked runs C8 to C28.

## The hardware

- **Headless:** AMD Ryzen 7 PRO 8700G, 8 cores and 16 threads, Radeon
  780M (radeonsi, Mesa with LLVM 19.1.7), 60 GiB, kernel
  6.12.121+deb13-amd64.
- **QEMU host:** atomos-build8, an Azure Spot VM with 64 CPUs (AMD EPYC
  9V45), 251 GiB, kernel 6.12.122+deb13-cloud-amd64, QEMU 10.0.13 (Debian
  1:10.0.13+ds-0+deb13u1).
- **QEMU guest:** q35 with KVM, two vCPUs, 3072 MiB, QEMU's standard
  VGA card (`-device VGA`), driven through the kernel's KMS, OVMF with
  Secure Boot; the desktop image's Debian kernel and Mesa's softpipe.

## The results

### Headless, 1920x1080, drawing times in milliseconds

| Renderer | Case | Run | p50 | p90 | p99 | Longest | Drawn a frame |
|---|---|---|---|---|---|---|---|
| radeonsi | band | 1 | 0.320 | 0.512 | 1.691 | 2.575 | 0.385 % |
| radeonsi | band | 2 | 0.302 | 0.479 | 1.445 | 2.984 | 0.385 % |
| radeonsi | band, drawn whole | 1 | 0.547 | 1.988 | 7.354 | 17.179 | 123.148 % |
| radeonsi | band, drawn whole | 2 | 0.542 | 2.002 | 5.040 | 8.888 | 123.148 % |
| radeonsi | whole window | 1 | 1.022 | 1.732 | 6.493 | 9.552 | 46.296 % |
| radeonsi | whole window | 2 | 1.012 | 1.294 | 3.612 | 13.608 | 46.296 % |
| llvmpipe | band | 1 | 0.239 | 1.120 | 3.932 | 13.053 | 0.385 % |
| llvmpipe | band | 2 | 0.537 | 3.535 | 15.784 | 36.698 | 0.385 % |
| llvmpipe | band, drawn whole | 1 | 0.930 | 3.853 | 11.359 | 14.631 | 123.148 % |
| llvmpipe | band, drawn whole | 2 | 5.349 | 12.049 | 27.209 | 83.908 | 123.148 % |
| llvmpipe | whole window | 1 | 1.086 | 2.644 | 5.468 | 8.764 | 46.296 % |
| llvmpipe | whole window | 2 | 1.430 | 3.411 | 7.033 | 22.067 | 46.296 % |
| softpipe | band | 1 | 0.842 | 1.058 | 1.388 | 2.037 | 0.385 % |
| softpipe | band | 2 | 0.868 | 1.148 | 1.261 | 1.658 | 0.385 % |
| softpipe | band, drawn whole | 1 | 69.887 | 76.331 | 96.462 | 107.252 | 123.148 % |
| softpipe | band, drawn whole | 2 | 71.382 | 82.871 | 105.741 | 140.923 | 123.148 % |
| softpipe | whole window | 1 | 78.496 | 82.962 | 142.376 | 253.112 | 46.296 % |
| softpipe | whole window | 2 | 84.063 | 117.820 | 140.776 | 152.077 | 46.296 % |

The load average was 11 to 18 during the series; llvmpipe's second run,
whose threads compete with the machine's other work, shows it most. The
test's buffers are ARGB8888, which the scene cannot take for opaque, so
each damaged pixel is drawn twice: the background under it and the window.
The band is the same band in every frame and the headless screen's buffer
is one frame old, so a frame repaints 200x20 pixels, and draws 2 x 4000 of
1920 x 1080, 0.386 % (the test cuts it to 0.385). A frame drawn whole
draws the background and the window over it, 123 %. The whole window
damages 800x600 and draws it twice, 46 %.

### QEMU, the desktop image, 1280x800

On the final build, the statistics as the compositor said them when it
stopped (drawing times in milliseconds, as percentiles of the log-linear
histogram):

| Run | Frames drawn | Drawn | Unchanged, not drawn | Late | p50 | p99 | Damage of the output | Drawn of the output |
|---|---|---|---|---|---|---|---|---|
| 12 | whole | 254 | 27 | 184 (72 %) | 167.93 | 319.48 | 100.00 % | 130.50 % |
| 13 | whole | 292 | 27 | 219 (75 %) | 139.26 | 204.80 | 100.00 % | 130.28 % |
| 14 | by damage | 4559 | 53 | 5 (0.11 %) | 1.08 | 13.56 | 0.26 % | 0.42 % |
| 15 | by damage | 4373 | 51 | 2 (0.05 %) | 1.02 | 12.80 | 0.26 % | 0.41 % |
| 16 | by damage | 4317 | 50 | 2 (0.05 %) | 1.02 | 12.28 | 0.26 % | 0.42 % |

Every run's five app screens matched their references to the pixel, and
the Text Editor showed the sentence typed (the picture is kept with the
block's report). The compositor served 6.3 to 11.9 s after the kernel
started in these runs, 5.9 to 6.6 s in runs 2 to 11; the typing took 5.31
to 5.45 s.

## The reading

- **On softpipe, drawing by damage is what makes the desktop usable.**
  Drawn whole, a frame of 1280x800 takes 140 to 170 ms at the median in
  the guest, and three of four frames miss their blank; while anything
  moves, the desktop shows at most six or seven frames a second. Drawn
  by damage, the median frame takes 1 ms and fewer than 1 in 800 frames
  is late.
- **The damage of a desktop session is small.** Over a whole session --
  booting, starting five apps, typing -- the damage covered a quarter of
  a per cent of the output per frame. What the scene draws beyond it
  (0.41 to 0.42 %) is the damage of the frames before, for a buffer two
  frames old, and what lies under a translucent element.
- **On a GPU the gain is in power, not in time.** On the Radeon 780M a
  frame drawn whole takes half a millisecond, against 0.3 ms drawn by
  damage: either fits a refresh of 60 Hz many times over. What drawing by
  damage saves there is the GPU's work, and with it energy; that is not
  measured here.
- **llvmpipe is fast enough either way, and not allowed.** Its frames
  drawn whole take 0.9 to 5.3 ms at the median at 1920x1080; the image
  cannot use it, since its JIT needs memory both writable and executable.
- **The tails are the machine's, not the scene's.** The longest frames on
  the headless renderer (up to 17 ms on radeonsi, 84 ms on llvmpipe) came
  with the other blocks' builds on the same machine; the medians on
  radeonsi and softpipe repeat within 7 % between runs, the tails and
  llvmpipe's medians, which share the processor, do not.

## What this does not show

- **No GPU in the image.** The desktop image's QEMU test draws with
  softpipe; a laptop's GPU is measured headless here, not through KMS.
- **No presentation time from a real display.** In QEMU the page flip's
  time stamp is the emulated VGA's vertical blank, which the host's timer
  drives; "late" is measured against it.
- **One window, one band.** The headless cases are a single client; many
  clients damaging at once are not measured.
- **The QEMU test measures once the image carries the compositor.** It
  is on `develop`; until the desktop image's compositor and apps are
  (block desktopmachine, roadmap M12.1), it takes nothing.
- **A calculator picture differed once, and its cause is not known.** In
  one run of the damage variant on an earlier build (run 4, below), the
  Calculator's screen differed from its reference in 28456 pixels; its
  picture was not kept. Every other run that reached the apps matched
  to the pixel: nine by damage (runs 2, 3, 5 to 8 and 14 to 16) and five
  drawn whole. The check then held every frame of the 18 checked runs
  that ran to the end to the same drawn whole, 1069 frames in all, and
  none differed; the Calculator's picture matched in all 20 checked runs,
  each kept. A damage gap would have shown as a checked frame that
  differs. What the check cannot see is an app that draws something
  else: the Clocks app, in two of the 20 checked runs (C10 and C23) and
  in none of the runs without the check, drew its "Add Alarm..." button
  with GTK's keyboard focus ring after the test's Alt+2, and its picture
  differed from its reference in those 856 pixels alone. In C23 the
  check was on and held every frame to the same drawn whole, and none
  differed: the compositor showed what the app drew. That the ring shows
  depends on timing, and only the check's slow frames brought it out;
  why is for the desktop image's reference test to find, not the
  compositor.

## The runs

Runs 1 to 11 ran on earlier builds of the same block: the scene before
its review (runs 1 to 8, before the widening of a scaled draw's damage by
a texel and the arithmetic in 128 bits) and a histogram of 2000 buckets
of 50 us up to 100 ms, which said a percentile past it as the longest
frame (runs 1 to 11). That is why the log-linear histogram replaced it.

| Run | Frames drawn | Result |
|---|---|---|
| 1 | by damage | Not run: the scratch tree lacked the manual the desktop image carries. |
| 2 | by damage | 4268 drawn, 59 unchanged, 2 late; p50 1.00, p99 10.70; damage 0.27 %, drawn 0.42 %. The keys were typed without the gaps of 120 ms. |
| 3 | by damage | The apps matched; the statistics' line was lost at power-off, before the test stopped the compositor itself. |
| 4 | by damage | The Calculator differed in 28456 pixels (above); no statistics. |
| 5 | by damage | 4367 drawn, 55 unchanged, 2 late; p50 1.00, p99 10.70; 0.26 %, 0.42 % |
| 6 | by damage | 4727 drawn, 51 unchanged, 5 late; p50 1.05, p99 12.30; 0.24 %, 0.38 % |
| 7 | by damage | 4365 drawn, 49 unchanged, 2 late; p50 1.00, p99 10.75; 0.26 %, 0.41 % |
| 8 | by damage | 4361 drawn, 53 unchanged, 5 late; p50 1.00, p99 10.80; 0.27 %, 0.44 % |
| 9 | whole | 289 drawn, 28 unchanged, 211 late; p50 and p99 past 100 ms (said as the longest, 267.31); 100 %, 130.04 % |
| 10 | whole | 282 drawn, 30 unchanged, 205 late; past 100 ms (309.25); 100 %, 130.05 % |
| 11 | whole | 282 drawn, 31 unchanged, 206 late; past 100 ms (250.37); 100 %, 130.17 % |
| 12 to 16 | | The final build, in the table above. |

The checked runs, on the final build, are C9 to C28 below (C for the
check, apart from the runs above), run one at a time on atomos-build8.
Each was the test above on a scratch tree -- `develop` at 1513339e9, the
desktop image's lane's changes as they were staged, and this block's --
with three additions for the runs alone: it also started the five apps one
at a time and held each to its reference picture, keeping every picture;
from C19 on, a failed run's guest console was kept; and the compositor
printed the scene's last six frames on any difference. The check was
switched on once the compositor served; the frames checked are those drawn
from then on. A checked frame takes 0.6 to 0.9 s on softpipe (p99 of the
drawing time), so fewer frames are drawn while it is on.

| Run | Frames checked | Differing | App pictures | Result |
|---|---|---|---|---|
| C9 | 63 | 0 | all five match | passed |
| C10 | -- | -- | Text Editor and Calculator match; Clocks differs in 856 | stopped at the Clocks picture (the focus ring, above); console not kept |
| C11 | 61 | 0 | all five match | passed |
| C12 | 62 | 0 | all five match | passed |
| C13 | 63 | 0 | all five match | passed |
| C14 | 59 | 0 | all five match | passed |
| C15 | 62 | 0 | all five match | passed |
| C16 | 63 | 0 | all five match | passed |
| C17 | 53 | 0 | all five match | passed |
| C18 | 59 | 0 | all five match | passed |
| C19 | 62 | 0 | all five match | passed |
| C20 | 63 | 0 | all five match | passed |
| C21 | 61 | 0 | all five match | passed |
| C22 | 54 | 0 | all five match | passed |
| C23 | -- | -- | Text Editor and Calculator match; Clocks differs in 856 | stopped at the Clocks picture; its console says the check on at 29.3 s and no frame differing |
| C24 | 61 | 0 | all five match | passed |
| C25 | 46 | 0 | all five match | passed |
| C26 | 56 | 0 | all five match | passed |
| C27 | 63 | 0 | all five match | passed |
| C28 | 58 | 0 | all five match | passed |

Before them, C1 to C7 found the rounding above, on builds without the
remedy, and C8 was the first with it (46 frames checked, 0 differing).

The logs of every run are kept beside the block's report, outside the
repository.
