# 0289 -- The pointer on the cursor plane, committed at the latch's deadline

**Date:** 2026-12-22 · **Status:** accepted 2026-12-24 by the coordinator,
with its departure from R22.28 as written below, which D-6's commit
thread ends (the review of block inputlatency2); amended 2026-12-28 (the
buffers on the card's open, below) · **Paragraphs:** desktop-quality FL-8,
FL-10; rules R22.28 (a departure from its second clause, named below);
roadmap M22.9, M22.102

## Context

FL-8 asks that a pointer's or touchpad's motion reach the screen within a
refresh and a millisecond at the 95th percentile: 17.66 ms at the
laptop's 60.04 Hz. The laptop's image of 2026-12-22 (`5ad98194`) failed
it: the pointer's p95 was 19.58 and 20.07 ms, the touchpad's 18.92 ms
(the hardware harness's `pointer-latency` and `touchpad-latency` claims,
decision 0263; the trend file's rows). The pointer was drawn into the
frames (compositor port D-15), so a motion was shown by the next frame
the frame clock drew, and the cursor plane was found and switched off.

Where the time went, traced on the laptop (measurement 0200):

- From the event's kernel time to the compositor's handling of it, about
  0.3 ms -- most of it the CPU's wake from idle; libinput adds little.
- In a frame, the rest: the motion damages the pointer's old and new
  place, the frame clock dispatches at its own deadline, the frame is
  drawn on the GPU, committed, and latched. With the kms2 and scene1
  blocks' damage-only drawing that path gave 17.98 ms (pointer) and
  17.60 ms (touchpad): at the bound, not under it.
- A motion read at a uniformly random phase of the refresh `T`, and shown
  at the next latch it can still reach, has `p95 = 0.95 T + B + X`: `B`
  the vertical blank (the harness reads the time of the first pixel out),
  `X` the least lead before the latch at which a motion still makes it.
  At 60 Hz `0.95 T` alone is 15.82 ms, which leaves `B + X` 1.83 ms.
  A frame's `X` -- dispatch, drawing, the GPU, the commit -- does not fit
  that; a plane's corner set by a commit of its own does.

## Decision

The pointer is shown on each head's cursor plane, moved by atomic commits
of the plane alone, outside any frame's drawing -- as Mutter
(`MetaKmsCursorManager`), KWin and wlroots move theirs:

- **The plane.** Every head's cursor plane is used where every head has
  one that scans ARGB8888 and the pointer's image fits the device's
  cursor size (`DRM_CAP_CURSOR_WIDTH` and `DRM_CAP_CURSOR_HEIGHT`, read
  through `atomos-syscall`; the kernel's default 64 where none is named).
  Each head has two buffers, so that the one shown is never written: a
  new image goes into the other, and shows from the commit that names
  it. A move sets the plane's `CRTC_X` and `CRTC_Y` alone; showing and
  hiding set the whole plane.
- **A virtual GPU's plane.** A virtual GPU's driver (virtio-gpu, vmwgfx,
  qxl) lists its cursor plane to an atomic client only where the client
  sets `DRM_CLIENT_CAP_CURSOR_PLANE_HOTSPOT` (Linux 6.8), and with it the
  plane's `HOTSPOT_X` and `HOTSPOT_Y`, by which the host draws its own
  pointer where the guest's points. The compositor asks for the
  capability -- every other driver refuses it, and lists its cursor
  planes without -- and sets the image's hotspot with every new image on
  a plane that has those properties, as Mutter does. The journal says
  where the pointer is shown, once it changes: on the cursor planes, or
  in the frames and why.
- **The buffers** are linear ARGB8888 GBM buffers made on the render node
  and imported into the card by PRIME -- kms2's split, the card's open
  only setting modes; on the card's own open where the frames are drawn
  there, as on a GPU Mesa draws for only in software -- written through
  GBM's mapping
  (`atomos-graphics::CursorBuffer`). *(Amended 2026-12-28, below: made on
  the card's open alone.)* The image is drawn by the GPU into
  an offscreen of the plane's size and read back: whatever the pointer
  shows -- the theme's arrow, a client's cursor surface -- is drawn by the
  one painter, and the plane shows what a frame would have.
- **When.** A move is committed at the latest point before the vertical
  blank that latches it, not at once (Mutter's KMS deadline timer): the
  latch is the end of the last blank (`DRM_IOCTL_CRTC_GET_SEQUENCE`'s
  time of the first pixel out) plus a refresh less the blank, and the
  commit is made 2 ms before it (`EVASION_US`), so that every move until
  then is in it -- a mouse reporting at 1 kHz is one commit a refresh,
  showing its newest place. A move after that point is committed at once.
- **A frame carries it.** Where the head's next frame is to be ready before
  the latch, the frame's commit carries the move: one commit for both, as
  a CRTC takes one nonblocking commit a blank. A commit of the plane alone
  made first would hold that frame back a refresh (`EBUSY` until its flip)
  -- every frame of a window dragged along. The frame clock tells the
  plane when the frame is to be ready: its dispatch and the estimate of
  its drawing, the GPU's included (D-7); before the first estimate no
  frame carries a move, and a frame that draws nothing leaves the move to
  the plane's own commit, at once.
- **Prepared at the modeset.** A head's buffers are made, imported and
  their showing tested (`TEST_ONLY` alone: as its moves are committed,
  without leave to set a mode) when its mode is set, and the image
  drawn before the pointer is first used, so that the first move costs no
  more than the others (it cost 11 ms of setup when it was lazy).
- **The way back.** Where a device has no plane, or refuses one -- at the
  test, with a move, or with a frame, which is then committed again
  without it -- the pointer is drawn into the frames as before, every
  plane off, and the journal says why, once. A commit that finds the
  session away leaves the front as a frame's does; while it is away no
  plane waits for a point. A plane a head no longer uses has its
  framebuffers removed.
- **On the one loop.** The commits are made from the compositor's one
  loop, as every frame's are since kms2: R22.28's KMS thread is D-6's
  work, and the measured lead suffices without it.
- **Measured by the compositor too.** Each move's time from its input to
  its commit and to the screen (the first pixel after its blank, as the
  harness reads it) is counted and said with the frame statistics
  (FL-15), from the kernel's event time.
- **Decided without the device.** What a plane is to show, which buffer
  takes an image, what a commit sets, and what the plane does at each
  turn -- wait for a busy CRTC, nothing, leave it to a frame, wait for its
  point, commit -- are pure and tested on every build machine
  (`kms/cursor/plan.rs`, its `State`); the device's requests alone are
  left to the hardware.

## Departure from R22.28

R22.28's second clause says the cursor never waits for a scene frame.
This decision departs from it at two turns of the plane's `Step`
(`kms/cursor/plan.rs`):

- **`Step::Carried`.** Where a frame of the head is to be ready before the
  latch, by its estimate, the move is left to that frame's commit. Its
  drawing comes first: a frame drawn longer than its estimate, past the
  latch, takes the move past it too, and the move is shown a refresh late
  with it.
- **`Step::Busy`.** While a commit of the CRTC waits for its flip -- a
  frame's or the plane's own -- the plane is not committed; the move goes
  in the commit after that flip.

Both follow from the kernel: a CRTC takes one nonblocking commit a blank
(`EBUSY` until the last flips), so a commit of the plane alone made
before a frame's holds that frame back a refresh, and one made while a
frame waits for its flip is refused. In an idle scene neither turn is
reached on the laptop's measured path: no frame is drawn while the
pointer moves over the background. In a scene under load -- a frame drawn
long, an animation -- a move can wait for a frame, and how often, and by
how much, is not measured: the harness finds a motion's answer by time,
which an animation's frames make wrong (decision 0225), until M22.102's
probe on `CRTC_X` and `CRTC_Y` finds it by content.

The departure ends with R22.28's first clause, the commit thread (D-6):
a thread that makes the head's one commit at the latch's deadline takes
the newest corner with whatever frame is ready by then, and leaves a
frame still drawing to the next blank instead of the move. Until then
D-15 stays open for scenes under load.

## Lead: why 2 ms

The commit's lead covers the timer's late wake (up to 0.36 ms traced),
the commit's making (up to 0.44 ms) and the kernel's own lead (a commit
made 0.91 ms before the latch was latched by it, one made 0.79 ms before
it by the next blank). At
1 ms, one deadline commit in nearly four hundred woke late enough to miss
its blank and was shown a refresh late (28 ms). A larger lead costs a
single motion nothing, because one after the point is committed at once;
for continuous motion the place shown is the newest up to 2 ms before the
latch.

## Alternatives

- **A commit at every motion.** A CRTC refuses a nonblocking commit while
  its last has not flipped (`EBUSY`), so at most one a blank lands; the
  rest would wait for the flip and show a refresh late. The deadline
  gives the same latch with the newest place.
- **The legacy cursor ioctls** (`SETCURSOR2`, `MOVECURSOR`). kms2 took the
  legacy interface out of `atomos-syscall`; one atomic path serves both.
- **Dumb buffers on the card.** They would give the card's descriptor a
  drawing path besides setting modes; GBM's linear scanout buffers on the
  render node keep kms2's split. *(Amended 2026-12-28,
  [below](#amendment-of-2026-12-28-the-buffers-on-the-cards-open):
  the split is gone -- the card's own open is the compositor's one
  drawing path, GBM's buffers on it, still no dumb buffers of the
  compositor's own.)*
- **A KMS thread first.** Larger, D-6's own; the loop's dispatch
  measured 0.3 ms from the kernel's event to the commit's making.
- **A PM QoS CPU latency request while the pointer moves.** With the
  deepest idle state (`C3_ACPI`, 1.05 ms exit) disabled the pointer's p95
  was 16.84 ms against 17.34 ms; a product question of power against
  latency, not decided here.

## Consequences

- FL-8 holds on the laptop for the pointer and the touchpad in the
  scenes measured -- idle, the pointer over the background --, at 300
  samples a claim, in every run -- four of the build as accepted, five
  before its review's fixes (measurement 0200) --, by a margin under a
  millisecond. For scenes under load it is not measured, and D-15 stays
  open for them until M22.102's probe measures them; the commit thread
  stays D-6's.
- The device glue (`kms/cursor/mod.rs`) runs on the desktop machine with
  a virtio GPU (`virtio-vga`, the machine kind `Display::VirtioVga`): its
  acceptance test moves the pointer over the bare background and across a
  window, and holds every picture of the screen to the one before -- the
  plane is on none -- and the compositor's count of moves shown on the
  plane; on QEMU's standard VGA, bochs-drm's, which has no plane, the
  same moves show in every picture. The release tier measures the glue
  in both machines (`ci/coverage-machines.tsv`). Its decisions are pure
  and tested (`kms/cursor/plan.rs`), and the session's side with a screen
  that has planes (`tests/cursor.rs`).
- On a virtio GPU without virgl Mesa draws only in software, which draws
  into a card's dumb buffers alone: the compositor draws there on the
  card's own open, not on the render node, and says so. *(Amended
  2026-12-28,
  [below](#amendment-of-2026-12-28-the-buffers-on-the-cards-open):
  every GPU is drawn on the card's own open now, not this one alone.)*
- A pointer whose image changes every frame (an animated cursor) is drawn
  and read back each time; not measured, as no animated cursor is shown
  yet.
- Scale and a rotated head are not taken into account beyond what the
  frames did: the scene is drawn at 1 on every head (D-28).

## Amendment of 2026-12-23: on the graphics crate's own GBM calls, and decision 0293's rules

The block inputlatency2 moved this decision onto the compositor and
graphics code of the line that replaced the `gbm` crate by
`atomos-graphics`' own declarations of libgbm (decision 0113's amendments).
What it decided stays but for a frame's time; five things are new:

- **The buffers' calls.** `atomos_graphics::CursorBuffer` is a GBM buffer
  object made alone (`gbm_bo_create`, linear and for scanout, in ARGB8888
  alone, the one format the mapping's arithmetic is of) on the
  display's device, written through `gbm_bo_map` and `gbm_bo_unmap`, beside
  the crate's other foreign calls in `raw.rs`, under precondition GR-18
  (decision 0113, amendment of 2026-12-23): the object keeps its device
  alive, is mapped whole for reading and writing for one write at a time,
  borrowed mutably meanwhile, and destroyed once. Its mapping is read and
  written, not written alone, because a driver may hand a write-only
  mapping out as a staging buffer of whatever was in memory (`gbm.h`), and
  a slice of it must hold no byte that was never written. No second owner
  of a buffer came with it: the frames' buffers stay `GbmTarget`'s, locked
  from a surface; a cursor buffer is no surface's, and is the object's own.
- **Decision 0293's rules 3 and 4.** A cursor buffer holds the pointer's
  images, a client's cursor surface among them, so it goes as the frames'
  buffers go: as the session leaves the front, every head's plane lets go
  of its buffers with every framebuffer the session made -- removing the
  one on the screen turns the plane off -- and new ones are made with the
  heads' next mode set; as the screen locks, the planes' buffers are let
  go of and new ones made at once. A plane keeps where the pointer is
  wanted through both, so the next commit of its head -- the frame the
  lock is told `locked` by, or the first frame back in front -- writes the
  image into a new buffer and shows it there, with no move needed.
- **A head's plane is known from its making**, not only from its first
  mode set, so the pointer's image is drawn for the planes as soon as the
  session places the pointer, before its first move.
- **A frame's time is when it is ready.** Since block framegpu the frame
  clock counts the GPU's drawing (D-7, roadmap M22.241), so a frame is
  dispatched earlier by the GPU's time; the plane leaves a move to a frame
  by when it is to be ready -- `ready_time()` and
  `max_update_time_estimate_us()` together -- not by its dispatch, which
  would leave a move to a frame drawn past the latch and show it a refresh
  late (the condition D-7 set on whichever of the two landed second).
- **Software on a render node** is the line's own: a GPU Mesa draws for
  only in software is drawn for on the card's own open, as this decision
  asked, by the screen's code that was there before.

The pointer's latency on the laptop (measurement 0200) was measured before
the move; the moved code commits the same planes at the same points, and
stage 3 measures it again on the laptop.

## Amendment of 2026-12-24: a frame held for its blank (roadmap M22.358)

Block commitatblank holds a frame drawn while the latch before its blank is
still to come, and commits it half a refresh before its own blank's latch
(the porting record's D-44 (2)). The plane keeps its rules beside it:

- **A frame held stands for the head's next frame.** The plane asks
  about it, not about the session's next dispatch. While the latch before
  the frame's blank is still to come, the frame goes after the latch ahead
  and a move is committed alone at its own point. Once that latch has
  passed, the frame's latch is the next one, and a move is left to the
  frame, which is drawn already and goes at its point before that latch
  (`kms::plan::goes_next`). Committed alone, the move would be taken at
  the frame's latch and hold the frame a refresh.
- **A point passed says nothing of the latch ahead.** A loop woken past a
  move's point reckons the latch a move committed now is taken at from
  now, not from the point it missed, when it asks whether a frame carries
  the move.
- **One commit a blank.** A frame held waits while its plane's own commit
  flips, as a move waits while a frame flips; the plane's flip event wakes
  the session, and the frame goes at its point after it.
- **Two points, not one.** The move's point stays 2 ms before the latch
  and the frame's is half a refresh before it. A move that misses its
  latch costs a refresh of the pointer's lag and is measured; a frame that
  misses it leaves a blank without a new picture, so a frame keeps the
  wider margin on the session's loop. The commit thread (DQ-4, roadmap
  M22.9) brings both to one point at the latch's edge and merges the move
  into every frame there, which ends this decision's departure from
  R22.28.

## Amendment of 2026-12-28: the buffers on the card's open

Block drawoncard2 (decision 0293's amendment of the same day): the frames
are drawn on the card logind hands the compositor, and so are the cursor
planes' buffers -- made on the renderer's GBM device, which is that open,
and made framebuffers of the handles GBM holds for them there, one path
for every GPU. No buffer is shared with the card by PRIME any more, and a
cursor buffer has no DMA-BUF of its own to give (`CursorBuffer::share` and
`CursorDevice::share` gone).

## Amendment of 2026-12-28: a frame's time is its dispatch and its drawing's duration

Block cursorcarry measured what the amendment of 2026-12-23 wrote down. The
session told the plane `ready_time()` and `max_update_time_estimate_us()`
together. That estimate is Clutter's whole one: the drawing's measured
duration, the blank and a margin of a millisecond and more. The clock
dispatches a frame by it at its presentation less the estimate, so the
sum was the presentation itself. That is a blank after the latch, and
`Step::Carried` never fired for a frame the clock dispatched by its estimate.

The cost: the plane committed a move alone at its point, 2 ms before the
latch, while the next frame was dispatched after that point. The frame
then found its CRTC busy until the plane's flip and was shown a blank
later. That happens where a frame's measured duration and the clock's
risen margin together are under a millisecond, as for a client that draws
little at each of its callbacks. Measured on the test's clock (the
compositor's `tests/windows/carried.rs`, a head at 60 Hz with a blank of
0.5 ms, a client drawing a frame at each callback for 200 ms):

- frames that cost nothing: 7 shown of 11, the pointer at 125 or 1000 Hz;
- half a millisecond: 10 of 11;
- three milliseconds: all 11.

In every case the clock's margin rose with the lost frames' lateness until
they were dispatched before the plane's point. Over a minute it fell again,
and the next such scene lost frames anew. The overview's passage lost none
at any cost or rate: each of its frames is asked ahead and dispatched at
the flip before it (`schedule_update_ahead`), long before the plane's point.

What changes: the frame's time is its dispatch and the estimate of its
drawing's duration alone (`FrameClock::max_update_duration_us`), the GPU
included as D-7 asks. By the clock's own aim that time lies a margin
before the latch of the blank the frame is for. A move is so left to every
frame the clock dispatches for the latch ahead, as this decision's "A frame
carries it" says. Measured the same way after the change, no frame is lost
in any of the 18 runs: both scenes, three costs, the pointer still, at
125 Hz and at 1000 Hz. A move waits at most for the frame's flip and the
commit after it (`Step::Busy`), as before.

The departure from R22.28 is unchanged: `Step::Carried` now fires where
this decision meant it to. A frame drawn past its estimate takes the move
past the latch with it, as written above. Holding every frame to the
plane's point and committing both there (Mutter's KMS thread merges them
at its deadline) was built and withdrawn by the same block. The amendment
of 2026-12-24 ("Two points, not one") leaves that merge to the commit
thread.

What it leaves, until the commit thread: a move left to a frame whose
dispatch then draws nothing (a client asked for its callback and
committed no damage) is committed alone at once, as "A frame carries it"
says, and that is now at the frame's dispatch -- the margin, a
millisecond and more, and the drawing's estimate before the latch, and the timer's late
waking after it -- where before every move went at the plane's point, 2 ms
before it. The lead measured above missed the latch at 0.79 ms and about
once in 400 commits at 1 ms, so such a move may be shown a refresh late
-- 16.7 ms at 60 Hz -- now and then, where today's would not be. The
model latches every commit made before the latch and cannot show a miss;
it does show the lead (`tests/windows/carried.rs`, a client that asks
for a callback at each one and draws nothing, the pointer at 1000 Hz):
1 ms where its frames cost nothing, 1.5 ms at half a millisecond, the
plane's own 2 ms from a millisecond on. The laptop's `pointer-latency`
claim moves the pointer over a scene at rest, where no frame is asked
and nothing changes, so no laptop figure exists yet.

So such moves are counted, the coordinator's ruling of 2026-12-28 on the
block's review: the plane tells a commit of its own after a move was
left to a frame (`plan::State::is_left_to_a_frame`), the KMS screen
reckons its lead to the latch from the CRTC's last blank, and the
session counts it -- the statistics line's "moves committed alone after
a frame was to carry them, their lead to the latch p50, the least" --
and says it in the next frame record of its monitor, the field
`pointer_alone_us` (decision 0225, amended 2026-12-28). The commit
thread, which merges the plane into the frame's commit at the latch's
deadline, ends it with the departure (M22.9's row names it).
