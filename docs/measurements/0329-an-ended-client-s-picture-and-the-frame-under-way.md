# 0329 -- An ended client's picture and the frame under way

**Date:** 2026-12-24
**Question:** In the desktop's QEMU test, the shell's panel was restarted
twice and its old bar was last seen 2.15 s and 1.33 s after the restart
returned -- the last pictures with the bar of the two restarts, `the bar
without her settings` and `the bar with her settings again`, in the
test's own lines of block shellinimage's QEMU run 7, which its brief gave
as 1.3 to 1.8 s -- though its process was gone within about 60 ms. Is the picture of an ended client kept by
the compositor -- the end read late, its surfaces kept, no damage recorded,
no frame asked for, a frame callback of the dead client waited on -- or
is it something else? And how long does an ended client's picture stay
where nothing else is drawn?
**Answer:** **The compositor's path from the end to the frame holds; the
time is the software rasteriser's frames.** In the same turn as it reads
a client's end, the compositor destroys the client's surfaces and its
window, records the damage and schedules a frame, and the frame is begun
3 to 8 ms later. On the build VM the compositor draws with softpipe, and
when the panel ended a frame was being drawn: another client's window,
about 0.48 million pixels of damage a frame, kept it drawing. Each frame
took 1.03 to 1.44 s to draw (4.6 to 4.8 million pixels drawn for 0.48 to
0.52 million damaged, 11 elements). The compositor draws on its main
thread (rule R22.44), so the end was read only once the frame under way
was drawn, 0.22 and 0.38 s after systemd had the unit deactivated, and the
frame without the bar took 1.09 and 1.21 s more. On an idle screen, an app
killed was gone 323 ms after the kill was asked, in one run on a build VM.

## The method

### The compositor's own turn, read by probes

A scratch tree -- shellinimage's staged tree on its base `a78e811014`,
where the shell's panel runs in the image -- was given temporary lines on
the compositor's standard error, each with its time on `CLOCK_MONOTONIC`
(never committed). They were at the backend's `ClientData::disconnected`,
at the destruction of every surface (whether it held a picture), at the
destruction of a toplevel (its place and its part of the shell), at the
destruction of a layer surface, after each `Session::dispatch_clients` (the
clients served before and after, whether the desktop was damaged), in
`Session::want_frames` (the frame clock's state, whether the screen was
busy), at the start of each frame, at its end (its time to draw and the
scene's `Painted`), and at each page flip read. The frame lines were said
only within 6 s after a surface was destroyed. The desktop's QEMU test
`desktop_session::a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws`
ran once on atomos-build2 (2026-12-24, about 01:00). Its step that
restarts the panel twice (`the_bar_again`) takes the screen about every
0.11 s from the moment the restart's `systemctl` returned, until the bar
across the top is gone. The machine's console carries the compositor's
lines with the kernel's time.

### The idle screen

The QEMU step `an_ended_app_leaves_no_picture` (roadmap M22.320) starts
the Calculator alone on the still screen. It stops its unit's processes
with `SIGSTOP` and holds the screen unchanged for 4 s, then kills them
with `SIGKILL`. It takes the screen as often as QEMU answers, until the
background alone shows again. It ran once on atomos-build5 (load 1.76 a
core) on `refs/lanes/kcarry` (2ec97c615f).

## The results

### The panel restarted, frame by frame

| | First restart | Second restart |
| --- | --- | --- |
| `Stopping` said by systemd | 76.0826 | 97.2595 |
| The unit deactivated | 76.1362 | 97.3030 |
| The frame under way flipped | 76.5207 | 97.5202 |
| Both connections' end read (`disconnected`) | 76.5206 | 97.5203 |
| The panel's surfaces and window destroyed; damage recorded | 76.5207 to 76.5211 | 97.5214 to 97.5226 |
| The frame without the bar begun | 76.5240 | 97.5282 |
| That frame drawn | 77.7303 (1.206 s) | 98.6209 (1.093 s) |
| Its damage and pixels drawn | 505,129; 4,677,778 | 478,464; 4,573,688 |
| The new panel's two connections served (clients 14 to 16) | 76.5214 | 97.5238 |
| The old bar last seen by the test, after the restart returned | 1.44 s | 1.20 s |
| The test's first picture without it | 1.55 s | 1.31 s |

Times are the compositor's own (`CLOCK_MONOTONIC`) but for systemd's two
lines, which are the console's, printed some 10 to 40 ms after their
event. The two lines of `disconnected` per restart are the panel's two
connections; the new panel had connected while the frame under way was
drawn, and was served in the same turn. No frame was skipped as unchanged between the end and the
frame without the bar. No frame callback of the dead client held one
back: the frame was begun as soon as the screen was free. The frames
after went on drawing: 1.200, 1.295 and 1.443 s after the first restart,
and 1.094 s after the second, until the screen was idle at 99.7215. Then
the next client's damage began the series again (1.026, 1.063 and 1.089
s).

### Every kind of surface, in-process

`atomos-compositor`'s `tests/ended.rs` ends a client on an idle headless
screen for each role a picture can have -- a window and its subsurface, a
part of the shell, a layer surface, a popup, a lock surface, a cursor's
image, a drag's icon. In each case the first frame after the end is
drawn, not skipped, and holds none of the client's colours. All 8 tests
passed on atomos-build5. A copy of a client's end of the connection, as a
process it forked would hold, keeps the client served and its window in
the scene through another client's frame, until the copy closes. That is
the breaker: the compositor can only know a client ended when its last
descriptor closes. `atomos-shell` forks nothing (decision 0238), so no
copy outlives a part of the shell.

### The idle screen under QEMU

| Picture | Time after the kill was asked | Share of the screen still the app's |
| --- | --- | --- |
| first | 206 ms | 0.151 |
| second | 323 ms | 0.000 |

The machine's `systemctl` had returned at 146 ms.

## What follows

- **Nothing to mend in the path from the end to the frame.** Every role's
  picture is its `wl_surface`'s content, which the compositor takes from
  the screen where the surface goes. The handlers of the roles record
  damage too, each for its own layout.
- **The wait on a slow renderer is the frame under way plus one frame.**
  The compositor's state and its GL context live on the main thread (rule
  R22.44), and a software rasteriser draws synchronously in it, so no
  client is read while a frame is drawn. With frames of over a second,
  "the next refresh" is up to two frames away. llvmpipe, about ten times
  faster in measurement 0155, needs memory both writable and executable,
  which the images refuse.
- **What makes a frame cost that much, by reading:** 9 to 10 pixels drawn
  for each one damaged. The scene leaves out what is beneath an opaque
  element, and an element is opaque only where its texture's format has
  no alpha (`scene::Element::is_opaque`). GTK draws its windows in ARGB
  for their shadows and rounded corners, and says what of each is opaque
  in `wl_surface.set_opaque_region`, which `atomos-wayland` parses and the
  scene never reads. Culling by the clients' opaque regions, as Mutter and
  wlroots' scene do, is roadmap M22.345; a part of the shell that keeps
  its place while it is started again, M22.346. Not measured here.
- **The lines are kept.** What the probes said is the compositor's own
  diagnosis since (roadmap M22.320): where its detail is debug as it
  starts (decision 0352), never by a signal while it runs (the
  coordinator's ruling of 2026-12-27, D-20261224-1421; `SIGUSR2` until
  then, and `--frame-records` until block diagnosticdetail), lines at the
  journal's debug level -- each client whose
  connection ended, by its process; how many surfaces with a picture were
  destroyed with it, which always asks every head for a frame; every
  frame drawn, with its time, damage, pixels drawn and elements. Not made
  at the normal detail.
- **Not measured:** a person's wait on real hardware, which is measured on
  a quiet machine (CONTRIBUTING.md §5d rule 45); which client drew the
  0.48 million pixels a frame (by shellinimage's run, the System
  Monitor's graphs, redrawn every second).
