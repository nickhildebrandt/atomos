# 0248 -- The apps' motions on the test laptop

**Date:** 2026-12-24
**Question:** Are the apps' own motions slow on the laptop, as the owner
found them "a little slow sometimes" (voice, 2026-12-23 ~07:50, roadmap
M12.94)? Every view change, popover, bar and dialog a key starts in the
ten atomos apps, measured at the panel's own refresh against decision
0257's motions: the first frame after the key, the frames dropped inside
the motion, and its length. Which cause each departure has, and what
belongs to the kit.
**Answer:** **33 of the 36 steps are red, and nothing is mended in this
block.** Run 3 failed 33 steps and held 3 (the Clocks' world to alarms,
the Files' parent folder and back); the ruling of 2026-12-24 10:05 and the
block's review said 34, which the record does not bear out. Nothing is
mended here because no cause the runs show is proven to be the kit's: the
menu's is the compositor's, proven and mended by block pointergrab; the
dialogs' and the first frames' are not yet placed; and the numbers below
were judged by an earlier rule of the claim, with no traces kept to judge
them again (section 2). Each open cause is a brief of its own, queued by
the coordinator the same day, the most visible first (section 5). The
motions themselves mostly run at the full rate; what a person feels is the
wait before them and four departures:

1. **Crossfades and reloads move at every refresh.** Views crossfaded
   and places faded in drew 10 to 14 new frames a refresh apart, 167 to
   233 ms from the first to the last -- decision 0257's 200 ms. Drops
   inside them came in 4 of 45 runs (the Calculator's modes aside), 3 of
   them a step's first run after its app was started.
2. **The first frame comes late.** From the key to the first new frame:
   crossfades 12 to 49 ms, above two refreshes (33.3 ms, FL-3) at the 95th
   percentile in 3 of 9 content and reload steps (the Calculator's two
   aside, both above it too); dialogs 11 to 121 ms -- the Text
   Editor's preferences 93 to 108 ms in every run, Camera's and the Sound
   Recorder's 103 to 121 ms in their first run and 47 to 79 ms after.
3. **Four departures**, each in every run that reached it:
   - **The primary menu opens once.** F10 opened it in every app's first
     run, its first frame 15 to 32 ms after the key. In every later run of
     eight of the nine apps with one, F10 drew nothing for 600 ms or a
     single frame 83 to 602 ms late; the Text Editor's opened again in its
     second run (18 ms) and 182 to 232 ms late in its last three. The
     compositor's, proven by block pointergrab (section 4).
   - **The Calculator's change of mode is not animated** after the first
     time a mode's panel is shown: 67 to 100 ms, three to four frames, in
     every later run of both steps, against 233 ms the first time.
   - **Preferences dialogs drop frames while the sheet moves**: System
     Monitor 40 frames in 5 runs, Calculator 27, Camera 17, gaps of two to
     four refreshes in every run.
   - **A dialog with a focused entry draws on after its motion**: Files'
     new folder, Clocks' new alarm, the Text Editor's, Console's and the
     Sound Recorder's preferences went on drawing for 583 to 916 ms. A
     focused entry's text cursor draws its blink as frames; this run's
     judgement did not tell its frames from the sheet's, so these lengths
     and drops bound the step, not the sheet. The claim now tells the
     blink's fades apart by GTK's rhythm and leaves the person's setting
     alone (section 5).

## 1. What was run, on what

- **The machine:** the test laptop, 13th Gen Intel Core i5-1345U (12
  threads), 32 GiB, i915, its eDP panel at 1920x1080 and 60 Hz; kernel
  6.12.122+deb13-amd64; image 20261223T1625Z (built from e55fe9f8dd: it
  has the one motion of decision 0257, block motionstandard, and not yet
  the compositor's GPU-timed frame clock, block framegpu, M22.241). The
  person's session on seat0, every app rendering through the render node
  (EGL, Mesa's iris); the seat idle throughout (the keyboard's interrupt
  count unchanged).
- **The program:** `atomos-hardware-harness app-motion --samples 5`, its
  claim as this block builds it (decision 0263, amended 2026-12-24), built
  on a build VM (`cargo build --release --locked -p
  atomos-hardware-harness`), copied to `/run/atomos-hardware-harness/` and
  started as root:

  ```
  systemd-run --unit=atomos-appmotion-r3 \
    --property=StandardOutput=file:/run/atomos-hardware-harness/r3.jsonl \
    --property=StandardError=file:/run/atomos-hardware-harness/r3.err \
    /run/atomos-hardware-harness/atomos-hardware-harness app-motion --samples 5
  ```

  The controller (`cargo xtask hardware run ... app-motion`) runs the same
  program the same way; it was not used here, as it runs from the
  coordinator's machine.
- **The steps:** 36 in the ten apps then in the claim's table (`claims/motion.rs`, `APPS`), each app
  started anew through the person's service manager before its step's
  five runs. Each run: the recording started, the keys that lead to the
  step pressed, 700 ms of quiet, the trigger marked and its keys pressed,
  the step's duration and 600 ms recorded, the keys back to the first view
  pressed inside the recording, 300 ms more.
- **The records:** three runs of the claim, the newest the one judged
  here; each is one JSON line, kept outside the repository with the
  block's report (`r1.jsonl`, `r2.jsonl`, `r3.jsonl`). The first two judged
  by the rules the claim had then (section 2).

## 2. How the judgement was made right

- **Run 1** judged each step by the fluidity harness's rule for the shell's
  motions (`run::judged`): a new frame at every blank of the duration,
  counted from the trigger. A menu shown at once was "no frame": a
  recording whose one new frame is the step's has no primary plane the
  harness can find (`frames::output` knows the plane by its changes). The
  keys back to the first view were moved inside the recording, which adds
  the second frame. Steps whose keys a German layout moves (`Ctrl+?`)
  were taken out.
- **Run 2** counted each motion's blanks from its first frame. Every bar's
  reveal then failed as "frames stopped early": GTK's revealer moves a
  bar by ease-out cubic over 250 ms, and its last refreshes move it less
  than a pixel; GTK draws only what changed, so those refreshes draw
  nothing (in run 3, 167 to 217 ms of frames in 24 of the 25 runs of the
  five bar steps). A dialog's spring settles the same way. The harness's
  rule holds the compositor's motions, which draw every frame; an app's
  motion is now counted between its first and its last new frame, its
  length held to between half its duration and the duration and two
  refreshes.
- **Run 3** is judged so, and is the one below.
- **After run 3**, a review found that a motion standing still for six
  refreshes or more and then going on ended there, its freeze unseen.
  Such a stillness now ends a motion only past its duration and two
  refreshes; within them, its blanks are dropped (decision 0263, amended
  2026-12-24). Run 3 was judged before this rule; its records hold the
  judgement's numbers, not the traces, so it is not judged again here.
  Where a run 3 motion stopped early by a freeze, its length below is
  short and its drops too few; the next run on the laptop judges it by
  the rule.
- **After the review**, `capture frames` runs `app-motion` too and keeps
  every trace it records, so that a run's motions are judged again
  offline whenever the claim's rule changes; and a run whose trace gives
  no refresh period -- no two blanks one after the other -- is invalid,
  where it was judged with no gap counted. The tables below are run 3's
  records, as they were judged; they are rewritten from the traces of
  the next run on the laptop (brief appmotionrerun, section 5), not from
  these.
- **Two apps were not in the table:** the Weather and the Document
  Scanner, whose steps the claim has had since the review (the Weather's
  places popover and primary menu, the Scanner's preferences and primary
  menu). The next run measures them. A list's motions are not a step:
  lists move with the view they are in, never by a key of their own, so
  each is measured as its view's crossfade; the Scanner's scan is not
  pressed, as it would drive the scanner.

## 3. The runs, by app, worst first

The first frames and lengths by run, in milliseconds; a dash where the run
drew nothing. The bound of the first frame is 33.3 ms at the 95th
percentile; a motion's length is bounded by decision 0257's duration (200
ms content and reload, 250 ms bar, 332 ms dialog opened, 126 ms closed)
and two refreshes. The closed dialog's bound was 128 ms when run 3 was
judged; libadwaita 1.7's own spring says 126 ms (section 4).

**Text Editor**

| Step | Verdict | First frames | Lengths | Drops |
| --- | --- | --- | --- | --- |
| preferences dialog | failed | 104.0 108.1 94.2 96.8 92.8 | 833 816 833 833 833 | 33 in 5 runs (entry's cursor in the span) |
| primary menu | failed | 14.8 18.2 232.4 182.5 226.8 | 217 17 300 317 300 | -- |
| open popover (Ctrl+K) | failed | 15.0 - - - - | 217 - - - - | 4 runs drew nothing |
| search bar | failed | 22.9 18.8 16.2 20.2 25.9 | 200 200 200 217 200 | 2 in run 1 |
| go to line | failed | 30.2 23.3 29.7 31.2 27.9 | 200 200 200 200 183 | 2 in run 1 |

**Calculator**

| Step | Verdict | First frames | Lengths | Drops |
| --- | --- | --- | --- | --- |
| basic to scientific | failed | 47.2 21.6 17.4 32.1 32.8 | 233 67 67 100 67 | not animated after run 1 |
| basic to programming | failed | 51.3 21.4 28.7 27.4 35.6 | 233 67 67 67 67 | not animated after run 1 |
| preferences dialog | failed | 51.2 30.9 19.3 50.0 18.8 | 416 400 416 383 416 | 27 in 5 runs |
| preferences dialog closed | failed | 27.6 39.9 37.2 42.1 43.2 | 200 200 200 183 183 | -- (long: 200 against 128, now 126) |
| primary menu | failed | 32.1 - - - - | 217 - - - - | 4 runs drew nothing |

**System Monitor**

| Step | Verdict | First frames | Lengths | Drops |
| --- | --- | --- | --- | --- |
| preferences dialog | failed | 10.7 11.4 10.8 73.5 77.2 | 433 616 416 350 383 | 40 in 5 runs |
| primary menu | failed | 24.6 83.4 - - - | 200 0 - - - | 3 runs drew nothing |
| search bar | failed | 32.6 40.8 26.5 28.4 37.4 | 183 167 183 183 183 | -- |
| resources to processes | failed | 18.8 16.2 17.6 20.6 20.5 | 217 233 217 217 217 | 2 in run 1 |
| processes to file systems | failed | 20.5 21.8 16.3 26.3 15.6 | 200 217 200 183 200 | 2 in run 1 |

**Clocks**

| Step | Verdict | First frames | Lengths | Drops |
| --- | --- | --- | --- | --- |
| new alarm dialog | failed | 64.5 56.7 63.9 48.4 52.2 | 866 866 866 883 883 | 27 in 5 runs (entry's cursor in the span) |
| primary menu | failed | 16.6 - - - - | 233 - - - - | 4 runs drew nothing |
| alarms to stopwatch | failed | 49.1 29.9 47.0 16.9 25.4 | 167 183 167 200 183 | -- |
| stopwatch to timer | failed | 36.4 24.3 11.9 44.2 23.5 | 183 183 200 167 233 | 2 in run 5 |
| world to alarms | held | 13.1 24.0 17.2 26.5 16.9 | 200 183 200 183 200 | -- |

**Sound Recorder**

| Step | Verdict | First frames | Lengths | Drops |
| --- | --- | --- | --- | --- |
| preferences dialog | failed | 102.9 75.6 73.7 78.5 71.1 | 833 866 866 866 866 | 15 in 5 runs (entry's cursor in the span) |
| primary menu | failed | 21.8 - - - - | 217 - - - - | 4 runs drew nothing |

**Camera**

| Step | Verdict | First frames | Lengths | Drops |
| --- | --- | --- | --- | --- |
| preferences dialog | failed | 121.2 62.8 50.0 47.3 54.9 | 267 333 333 333 333 | 17 in 5 runs |
| primary menu | failed | 24.7 505.3 551.4 489.4 - | 217 0 0 0 - | 1 run drew nothing |

**Console**

| Step | Verdict | First frames | Lengths | Drops |
| --- | --- | --- | --- | --- |
| preferences dialog | failed | 27.7 36.3 26.6 34.3 29.0 | 916 899 899 883 899 | 26 in 5 runs (entry's cursor in the span) |
| search bar | failed | 19.9 24.0 13.4 20.6 24.4 | 633 200 200 200 200 | 5 in run 1 |

**Files**

| Step | Verdict | First frames | Lengths | Drops |
| --- | --- | --- | --- | --- |
| new folder dialog | failed | 70.8 35.0 46.9 38.0 50.1 | 583 633 616 616 600 | 1 (entry's cursor in the span) |
| primary menu | failed | 22.5 - - - - | 217 - - - - | 4 runs drew nothing |
| grid to list | failed | 31.1 21.3 27.2 15.1 19.7 | 200 183 183 200 200 | 3 in run 1 |
| parent folder | held | 19.5 15.9 15.9 30.2 27.9 | 183 183 217 200 167 | -- |
| back to the folder | held | 15.9 25.9 22.8 18.2 16.8 | 183 200 217 183 183 | -- |

**System Settings**

| Step | Verdict | First frames | Lengths | Drops |
| --- | --- | --- | --- | --- |
| primary menu | failed | 23.6 444.8 401.7 407.7 369.5 | 217 0 0 0 0 | -- |
| search bar | failed | 52.4 30.4 38.5 33.7 43.2 | 167 183 183 183 167 | -- |
| next panel | failed | 19.9 20.6 12.4 15.0 47.2 | 200 183 200 200 167 | -- |

**Archive Manager**

| Step | Verdict | First frames | Lengths | Drops |
| --- | --- | --- | --- | --- |
| new archive dialog | failed | 83.7 37.6 40.5 52.9 36.4 | 300 333 333 317 400 | 3 in run 5 |
| primary menu | failed | 25.1 - - - 602.1 | 217 - - - 0 | 3 runs drew nothing |

Run 2 (the judgement before section 2's last change) agrees on every
finding: the menus after run 1, the Calculator's modes (33 ms in four of
five runs of both), the preferences dialogs' drops, the first frames.

## 4. Causes: what is proven, and what is not

- **Proven by the trace: the motions that run move at every refresh,**
  their last refreshes drawing nothing where an eased curve moves less
  than a pixel (section 2). That the apps' crossfades are slow is not
  what the laptop shows; what shows is the first frame's wait, the
  dialogs' and the four departures.
- **Proven by block pointergrab: the menu opens once because the
  compositor refused its grab.** GTK names the newest serial it was told
  for a popup's grab -- after F10's release, the release's
  (`_gdk_wayland_seat_get_last_implicit_grab_serial`); the compositor
  granted a grab for the client's last press alone (`desktop/popup.rs`,
  `grant_grab`), refused it, and closed the popup before its first
  configure; GTK's popover stayed open but never shown, and the window
  took no press after. Reproduced with a real GTK client and
  `WAYLAND_DEBUG`; run 1 showed the menu because GTK built the popover
  before the release came. Mutter grants a key's release serial
  (`meta_wayland_keyboard_can_popup`). Block pointergrab mends the
  compositor's rule; GTK 4.18 calls `gtk_menu_button_popup` the same way
  for every F10 (`gtkwindow.c`, `gtk_window_activate_menubar`), so
  nothing is the app's. The single late frame 83 to 602 ms after the key
  in four apps (System Monitor, Camera, System Settings, Archive
  Manager) is not the menu: a menu draws the button's pressed state for
  about 200 ms.
- **Proven by libadwaita's source: a dialog closes in 126 ms.**
  libadwaita 1.7.0 to 1.7.6's floating sheet moves by a spring of damping
  ratio 0.62, mass 1 and stiffness 500 (`adw-floating-sheet.c`), its
  duration the first whole millisecond within epsilon 0.01 of the end
  (`adw-spring-animation.c`, `get_first_zero` where clamped): 332 ms
  open, and 126 ms closed, where it is clamped. So the Calculator's
  closing at 183 to 200 ms is not the sheet. Likely, but not proven, it
  is libadwaita's 200 ms transitions in the parent window that start as
  the sheet closes -- the focus outline's as the focus returns to the
  button that opened it, or a button's hover; the next run proves which
  (brief appmotionrerun).
- **Not proven: the first frame's wait.** A dialog's first frame waits
  for the dialog to be built: the Text Editor's preferences take about
  100 ms in every run, others most in their first run after a start --
  the pattern of work done on the main loop when a window is first shown
  (building widgets, styling, a shader's first compile), not of the
  compositor. A crossfade's first frame at two to three refreshes is the
  path every frame takes -- the key to the app, its frame clock, its
  drawing, the compositor's next frame -- on an image whose compositor
  times its frames by their commit (M22.241 not yet in it).
- **Not proven: the Calculator's modes.** Its sheet changes panels on an
  `AdwViewStack` the kit gives the crossfade (`motion::content`); the
  first change to a panel made then runs 233 ms, every later change to a
  panel already made draws three or four frames.

## 5. What follows

- The claim is the bound: `app-motion` fails any step whose first frame is
  late, whose motion drops a frame, or whose length departs from decision
  0257's, and runs from `cargo xtask hardware run ... app-motion`, on a
  marked test machine alone, after 30 minutes without a person's input
  (decision 0263, amended 2026-12-24). It leaves the person's settings
  alone and tells a text cursor's fades from the motion by GTK 4.18.6's
  own rhythm -- a fade of a quarter of the 1,200 ms blink cycle, one every
  half cycle -- so that the five dialogs with a focused entry are judged
  by their sheet where the fades leave it apart, and are said not judged
  where a fade joined the sheet before its duration ended. The next run
  on the laptop (appmotionrerun) shows which of the five that is.
- Nothing is mended here: the menu's cause is the compositor's and mended
  by block pointergrab; the others are not yet placed, and none is proven
  to be the kit's. The coordinator queued one brief for each the same
  day, the most visible first: the Calculator's modes, which crossfade
  only once (calculatormodes); the preferences dialogs' drops
  (dialogdrops); a dialog's first frame (dialogfirstframe); and the run
  again on the laptop with traces kept, the menu mended and the
  compositor's GPU-timed frame clock (M22.241) in the image, which
  rewrites section 3 from its traces and proves the closed dialog's
  bound (appmotionrerun) -- after which a crossfade's first frame is
  placed (crossfadefirstframe).
- The motions that hold today are held in the suite too: the Clocks'
  world-to-alarms crossfade and the Files' parent folder and back, each
  by a bound in its app's window tests.
