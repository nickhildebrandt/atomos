# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| mutter | git+https://gitlab.gnome.org/GNOME/mutter | 41875922dabba1b03afd2edf3a5b5da8ad02ef9a | 41875922dabba1b03afd2edf3a5b5da8ad02ef9a | GPL-2.0-or-later |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 9f080c5995282071e9c42c5e1e44ff40330c0cde | 9f080c5995282071e9c42c5e1e44ff40330c0cde | GPL-2.0-or-later |

This crate, the atomos Desktop's compositor, is a port of **Mutter**
(repository <https://gitlab.gnome.org/GNOME/mutter>) and, in later parts,
of **GNOME Shell** (repository <https://gitlab.gnome.org/GNOME/gnome-shell>)
to Rust, on Smithay's protocol frontend, adopted as `atomos-wayland`, and
calloop, adopted as `atomos-event-loop`. GNOME is named here as the origin
only. `docs/desktop/ports/compositor.md` is the plan of the whole port.

Some of its upstream files are translated -- their logic and constants
taken into Rust, each named in the module's documentation where it is
followed: Clutter's frame clock and mtk's time arithmetic, Mutter's
placement, the parts of `window.c` that decide what is maximised and
tiled, the window drag, and GNOME Shell's dynamic workspaces, the
overview's layout of the windows, the window preview's lift and close
button and the application switcher. The others are read for their
behaviour and not translated: no code of theirs is in the crate. The
`## Files` list below names each upstream file a module follows, either
way, and says which.

GNOME's default keys on windows and workspaces are those of
gsettings-desktop-schemas' `org.gnome.desktop.wm.keybindings`, Mutter's
`org.gnome.mutter.keybindings` and gnome-settings-daemon's media keys
(`input::bindings`); the defaults for touchpads and mice those of
gsettings-desktop-schemas' `org.gnome.desktop.peripherals`
(`input::libinput`); the overview's colours, the switcher's sizes and the
close button's disc, shadow and cross those of GNOME Shell's theme
(`data/theme/gnome-shell-sass`, `.window-close`, `.switcher-list`) and its
icon `preview-close-symbolic`, read and drawn by the compositor itself.

## Licence

Mutter and gnome-shell are licensed GPL-2.0-or-later. Clutter and mtk are
licensed LGPL-2.0-or-later, as their headers say. This crate is
GPL-3.0-or-later, which all of them permit (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

### Copyright lines of the files translated

The copyright lines of each translated file's header, as upstream writes
them:

- `clutter/clutter/clutter-frame-clock.c`: Copyright (C) 2019 Red Hat Inc.
- `mtk/mtk/mtk-time-utils.c`: Copyright (C) 2025 Red Hat
- `src/core/place.c`: Copyright (C) 2001 Havoc Pennington; Copyright (C)
  2002, 2003 Red Hat, Inc.; Copyright (C) 2003 Rob Adams; Copyright (C)
  2005 Elijah Newren
- `src/core/window.c`: Copyright (C) 2001 Havoc Pennington, Anders
  Carlsson; Copyright (C) 2002, 2003 Red Hat, Inc.; Copyright (C) 2003 Rob
  Adams; Copyright (C) 2004-2006 Elijah Newren
- `src/compositor/meta-window-drag.c`: Copyright (C) 2022 Red Hat Inc.

### GNOME Shell

gnome-shell (repository <https://gitlab.gnome.org/GNOME/gnome-shell>) is
licensed GPL-2.0-or-later as its `COPYING` says; its JavaScript files carry
no copyright lines of their own. The tree followed, and the files read
for the window preview and the application switcher, are under the same
licence.

## What atomos changed

The compositor is one program for the desktop, the login screen and the
kiosk, on atomos's own crates rather than Clutter, Cogl and GLib: the
Wayland protocol is `atomos-wayland`'s (Smithay adopted, decision 0112),
the loop `atomos-event-loop`'s (calloop adopted, decision 0149), the GPU
`atomos-graphics`' (decision 0113), logind and the session's bus
`atomos-dbus`' (decision 0150), and the seat's devices are read through
libinput and logind as Mutter reads them, its design followed and its code
not copied (decision 0116).

- The frame clock counts in integers throughout, takes a refresh rate of
  nought as 60 Hz, never presents at `now`, aims a frame anew as it is
  dispatched, and draws what moves on the desktop ahead; variable
  refresh, the passive mode, inhibition and the debug and profiler output
  are not taken (the porting record's F-10 and D-44).
- The overview, its windows' lift and close button and the switcher's
  model are the compositor's; what the shell's components draw -- the top
  bar, the overview's search, captions and dock, the switcher's list, the
  close dialog -- are GTK 4 processes of their own, told the desktop over
  atomos's private protocol `atomos_desktop_shell_v1` and granted their
  roles by their units (decision 0232).
- Every animation takes its duration and curves from the desktop's one
  motion (`atomos-motion`, decision 0257), not from Clutter or GNOME
  Shell; reduced motion takes each at once.
- The screenshot interface hands the picture over as a sealed memory file
  of raw pixels, to callers judged by the pidfd the bus hands over, and
  flashes every capture (decision 0219).
- Each application's window comes back where and as it was (decision
  0361), which Mutter does not keep.
- A window closed from the overview leaves its layout at once; the pointer
  never chooses in the switcher by hovering (the owner's rules R21.7).
- The session's lock is kept across a restart of the compositor, and an
  unknown state starts locked.
- Every client's resources are bounded, a client that stops answering is
  shown and may be ended, and frames are drawn only where what changed is
  seen.

## Not taken

- `mutter:cogl/` -- replaced by `atomos-graphics`, the GLES subset written fresh from the Khronos specifications behind a safe interface: decision 0113
- `mutter:src/backends/meta-color-manager.c` -- colour management is not started (the porting record's section 2); nothing of the compositor reads a colour profile yet
- `mutter:src/backends/meta-input-capture.c` -- input capture is not started (the porting record's section 2); it comes with PipeWire's buffers in `atomos-graphics`
- `mutter:src/backends/meta-remote-desktop.c` -- remote desktop is not started (the porting record's section 2); it comes with PipeWire's buffers in `atomos-graphics`
- `mutter:src/backends/meta-screen-cast.c` -- the screen cast is not started (the porting record's section 2); a capture is the screenshot interface's alone until then (decision 0219)
- `mutter:src/backends/x11/` -- no X11 session (the owner); a nested session runs on the headless screen
- `mutter:src/frames/` -- the frames of X11 clients; Xwayland is not served until DQ-10 decides
- `mutter:src/x11/` -- window management of X11 clients; Xwayland is not served until DQ-10 decides

## Files

- own -> `src/attribution.rs`
- `gnome-shell:js/ui/screenshot.js` -> `src/capture.rs` -- `Flashspot` and `_checkArea`'s rule: every capture flashed on the desktop's one fade, never at the caller's asking, and read back off the compositor's thread: rulebook R22.37, decision 0257
- own -> `src/compose.rs`
- own -> `src/console.rs`
- `mutter:src/backends/meta-cursor-sprite-xcursor.c` -> `src/cursor.rs` -- the theme's `default` cursor at GNOME's size, read in behaviour and not translated: decision 0116
- `mutter:src/wayland/meta-wayland-activation.c` -> `src/desktop/activation.rs` -- which client may hand another window the focus, read in behaviour and written on `atomos-wayland`: decision 0112
- own -> `src/desktop/attributed.rs`
- own -> `src/desktop/bar.rs`
- `gnome-shell:js/ui/windowPreview.js` -> `src/desktop/chrome.rs` -- the close button centred on the window's top right corner, drawn by the compositor as the theme draws `.window-close`: decision 0232
- own -> `src/desktop/copies.rs`
- own -> `src/desktop/direct.rs`
- own -> `src/desktop/dock.rs`
- own -> `src/desktop/drawn.rs`
- `gnome-shell:js/ui/workspace.js` -> `src/desktop/expose.rs` -- `UnalignedLayoutStrategy` and `_createBestLayout` translated; a layout's gain and loss compared by their magnitudes: the porting record's F-13
- `mutter:src/core/window.c` -> `src/desktop/focus.rs` -- focus on mapping, click to focus and raise, the focus on a window's going to its parent or the most recent, read in behaviour and not translated: decision 0116
- `mutter:src/core/stack.c` -> `src/desktop/focus.rs` -- the stacking order a window is raised in, read in behaviour and not translated: decision 0116
- `mutter:src/core/display.c` -> `src/desktop/focus.rs` -- the list of windows by their last use, read in behaviour and not translated: decision 0116
- `mutter:src/wayland/meta-wayland-keyboard.c` -> `src/desktop/focus.rs` -- the keyboard's focus and a grab ended by another client's window focused, read in behaviour and not translated: decision 0116
- `mutter:src/wayland/meta-wayland-pointer.c` -> `src/desktop/focus.rs` -- a press focusing and raising the window under the pointer, read in behaviour and not translated: decision 0116
- `mutter:src/wayland/meta-wayland-seat.c` -> `src/desktop/focus.rs` -- a device let go once it no longer has the focus, read in behaviour and not translated: decision 0116
- own -> `src/desktop/globals.rs`
- `gnome-shell:js/ui/windowPreview.js` -> `src/desktop/grip.rs` -- a window taken to another workspace in the overview and the wheel over it, read for their facts and written anew: roadmap M22.7
- `gnome-shell:js/ui/dnd.js` -> `src/desktop/grip.rs` -- a window taken to another workspace in the overview and the wheel over it, read for their facts and written anew: roadmap M22.7
- `gnome-shell:js/ui/workspaceThumbnail.js` -> `src/desktop/grip.rs` -- a window taken to another workspace in the overview and the wheel over it, read for their facts and written anew: roadmap M22.7
- `gnome-shell:js/ui/windowManager.js` -> `src/desktop/grip.rs` -- a window taken to another workspace in the overview and the wheel over it, read for their facts and written anew: roadmap M22.7
- own -> `src/desktop/handover.rs`
- `gnome-shell:js/ui/closeDialog.js` -> `src/desktop/liveness.rs` -- an application that stops answering darkened and the close dialog over it, shown only once a ping went unanswered for the bound, never on a timer alone, by the shell's component: gnome-shell#7110, the porting record's section 8
- own -> `src/desktop/lock.rs`
- own -> `src/desktop/mod.rs`
- own -> `src/desktop/motion.rs`
- own -> `src/desktop/observed.rs`
- `mutter:src/core/window.c` -> `src/desktop/occlusion.rs` -- `update_suspend_state`'s rule and its three seconds; a dark screen suspends too, and the greeter's and the lock's windows are shown again only once drawn: the drain measured with nobody at the seat, the porting record's scene row
- `mutter:src/wayland/meta-wayland-outputs.c` -> `src/desktop/outputs.rs` -- a monitor gone disabled at once and its global removed after Mutter's ten seconds, read in behaviour and written on `atomos-wayland`: decision 0112
- `gnome-shell:js/ui/overview.js` -> `src/desktop/overview.rs` -- the passage between the desktop and the overview and its backdrop, on the desktop's one duration and curves: decision 0257
- `gnome-shell:js/ui/overviewControls.js` -> `src/desktop/overview.rs` -- the workspaces faded for the search, drawn by the compositor: decision 0232
- `gnome-shell:js/ui/workspace.js` -> `src/desktop/overview.rs` -- the windows' slots inside the workspace's background; a window closed leaves its layout at once and comes back if its client keeps it: the owner's R21.7, the porting record's D-45
- `gnome-shell:js/ui/workspaceThumbnail.js` -> `src/desktop/overview.rs` -- the workspaces' strip and its colours, drawn by the compositor with no copy of a window's pixels: decision 0232
- `gnome-shell:js/ui/windowPreview.js` -> `src/desktop/overview.rs` -- the window highlighted lifted by `WINDOW_ACTIVE_SIZE_INC`, its icon and title placed as the preview places them, over the desktop's one duration: decision 0257
- `mutter:src/wayland/meta-wayland.c` -> `src/desktop/pacing.rs` -- content updates released by the primary output's frames, as `on_before_update` and `on_after_update` release them: the porting record's D-41
- `mutter:src/core/place.c` -> `src/desktop/place.rs` -- a new window centred on the work area, a window with a parent a third of the way down over it, and the cascade, translated; left to right only: the porting record's D-22
- `mutter:src/core/window.c` -> `src/desktop/place.rs` -- a window covering most of the work area maximised as it shows, and the size of a window floating again, translated: roadmap M22.7
- `mutter:src/wayland/meta-wayland-keyboard.c` -> `src/desktop/pointer.rs` -- the keyboard held with the pointer's implicit grab, read in behaviour and not translated: decision 0116
- `mutter:src/wayland/meta-wayland-pointer.c` -> `src/desktop/pointer.rs` -- the pointer's focus, its implicit grab, and scrolling's events and their order, read in behaviour and not translated: decision 0116
- `mutter:src/wayland/meta-wayland-seat.c` -> `src/desktop/pointer.rs` -- no cursor shown on a seat with no pointer device, read in behaviour and not translated: decision 0116
- `mutter:src/compositor/meta-window-drag.c` -> `src/desktop/pointer.rs` -- tiling and maximising by a drag to an edge, the shake threshold, and resizing from an edge, translated, the place shown beneath the window: roadmap M22.7
- `mutter:src/wayland/meta-wayland-popup.c` -> `src/desktop/popup.rs` -- a menu's grab, granted once for its client's last press, read in behaviour and not translated: decision 0116
- `mutter:src/wayland/meta-wayland-xdg-shell.c` -> `src/desktop/popup.rs` -- a popup placed by its positioner and moved when its client asks, read in behaviour and written on `atomos-wayland`: decision 0112
- `mutter:src/wayland/meta-window-wayland.c` -> `src/desktop/popup.rs` -- the constraints of a popup's placement, flipped, slid and cut in the protocol's order, read in behaviour and not translated: decision 0116
- `mutter:src/core/constraints.c` -> `src/desktop/popup.rs` -- a popup kept on its output, read in behaviour and not translated: decision 0116
- `gnome-shell:js/ui/lightbox.js` -> `src/desktop/prompt.rs` -- `DEFAULT_FADE_FACTOR` alone, every output dimmed under a question; the layer above everything is atomos's own: rulebook R18.6
- own -> `src/desktop/protected.rs`
- own -> `src/desktop/reads.proptest-regressions` -- proptest's kept failing cases for the tests of the module beside it
- own -> `src/desktop/reads.rs`
- own -> `src/desktop/ready.rs`
- own -> `src/desktop/responsiveness.rs`
- own -> `src/desktop/restore.rs`
- own -> `src/desktop/sandbox.rs`
- own -> `src/desktop/seen.rs`
- own -> `src/desktop/shell.rs`
- own -> `src/desktop/single_pixel.rs`
- `gnome-shell:js/ui/workspaceAnimation.js` -> `src/desktop/slide.rs` -- the workspaces side by side and the desktop sliding between them, read for their facts and written anew: roadmap M22.7, the port document's D-20
- `gnome-shell:js/ui/workspacesView.js` -> `src/desktop/slide.rs` -- the workspaces side by side and the desktop sliding between them, read for their facts and written anew: roadmap M22.7, the port document's D-20
- `gnome-shell:js/ui/swipeTracker.js` -> `src/desktop/swipe.rs` -- a touchpad's swipe of three fingers or more, read for its facts and written anew: roadmap M22.7
- `gnome-shell:js/ui/altTab.js` -> `src/desktop/switcher.rs` -- `AppSwitcherPopup`'s choice moved when a window goes (`_itemRemovedHandler`), the list itself the shell's switcher component's: decision 0232
- `gnome-shell:js/ui/switcherPopup.js` -> `src/desktop/switcher.rs` -- `SwitcherPopup`'s delay before the list shows and its fade, on the desktop's one motion: decision 0257
- `mutter:src/wayland/meta-wayland-tablet-seat.c` -> `src/desktop/tablet.rs` -- where each tool's frames go, read in behaviour and written anew: roadmap M22.155, decision 0116
- `mutter:src/wayland/meta-wayland-tablet-tool.c` -> `src/desktop/tablet.rs` -- where each tool's frames go, read in behaviour and written anew: roadmap M22.155, decision 0116
- own -> `src/desktop/termination.rs`
- own -> `src/desktop/tests.rs`
- `mutter:src/wayland/meta-wayland-touch.c` -> `src/desktop/touch.rs` -- each touch point sent to the surface it went down on, read in behaviour and written anew: roadmap M22.7, decision 0116
- own -> `src/desktop/transfer.rs`
- `mutter:clutter/clutter/clutter-timeline.c` -> `src/desktop/transition.rs` -- a timeline started at the presentation of its first frame, and `clutter_actor_ease`'s transition turned back from the value shown; its duration and curves the desktop's one motion: decision 0257
- `mutter:src/core/window.c` -> `src/desktop/window.rs` -- maximising, tiling to a half, full screen, minimising, a window's workspace, and what may be maximised and tiled, translated: roadmap M22.7
- `gnome-shell:js/ui/windowManager.js` -> `src/desktop/window.rs` -- the workspaces settled as `WorkspaceTracker` settles them as a window comes and goes: roadmap M22.7
- `gnome-shell:js/ui/windowManager.js` -> `src/desktop/workspace.rs` -- `WorkspaceTracker`'s dynamic workspaces translated, with Mutter's `dynamic-workspaces` on: roadmap M22.7
- own -> `src/drawing.rs`
- own -> `src/ending.rs`
- own -> `src/firmware_logo.rs`
- `mutter:clutter/clutter/clutter-frame-clock.c` -> `src/frame_clock/mod.rs` -- the fixed-refresh scheduling, double and triple buffering, the update-duration estimator and its margin, and deferred times, translated; integer arithmetic, a rate of nought taken as 60 Hz, no variable refresh, passive mode or inhibition: the porting record's F-10 and D-44
- `mutter:mtk/mtk/mtk-time-utils.c` -> `src/frame_clock/mod.rs` -- `mtk_extrapolate_next_interval_boundary` translated, in integers: the porting record's F-10
- own -> `src/frame_clock/tests.proptest-regressions` -- proptest's kept failing cases for the tests of the module beside it
- own -> `src/frame_clock/tests.rs`
- own -> `src/frame_record/detail.rs`
- own -> `src/frame_record/mod.rs`
- own -> `src/frame_record/tests.rs`
- own -> `src/headless.rs`
- `mutter:src/core/keybindings.c` -> `src/input/bindings.rs` -- GNOME's keys on windows, workspaces and the virtual terminals, read in behaviour and not translated; Control+Alt+Delete bound to nothing: decision 0116, the porting record's D-16
- own -> `src/input/capabilities.rs`
- own -> `src/input/composition.rs`
- own -> `src/input/gate.rs`
- own -> `src/input/keyboard.rs`
- own -> `src/input/layout.rs`
- `mutter:src/backends/native/meta-input-settings-native.c` -> `src/input/libinput.rs` -- GNOME's defaults for touchpads and mice, read in behaviour and not translated, set through the `input` crate: decision 0116
- `gnome-shell:js/ui/swipeTracker.js` -> `src/input/mod.rs` -- `GESTURE_FINGER_COUNT` and the modes a swipe is the desktop's in; a pinch and a hold never the desktop's: roadmap M22.425
- own -> `src/input/queue.rs`
- `mutter:src/backends/native/meta-seat-impl.c` -> `src/input/reader/mod.rs` -- the devices read on a thread of their own, as `input_thread` reads them, read in behaviour and not translated: the porting record's D-46
- `mutter:src/backends/native/meta-device-pool.c` -> `src/input/reader/mod.rs` -- a device opened by the loop, which the thread asks and waits for, not by the thread: the connection to logind is the loop's alone (the porting record's D-46)
- own -> `src/input/reader/tests.rs`
- `mutter:src/backends/native/meta-seat-impl.c` -> `src/input/repeat.rs` -- a held key's repeats kept by the compositor, read in behaviour and written anew: `wl_seat` version 10
- `gnome-shell:js/ui/altTab.js` -> `src/input/switcher.rs` -- `AppSwitcherPopup`'s keys, `_initialSelection` and `_itemRemovedHandler`, translated without the popup; the pointer never chooses by hovering: the owner's R21.7
- `gnome-shell:js/ui/switcherPopup.js` -> `src/input/switcher.rs` -- the switcher's keys and states without its list, which the shell's switcher component shows: decision 0232
- `mutter:src/wayland/meta-wayland-tablet-tool.c` -> `src/input/tablet.rs` -- a tablet's tools and their events, read in behaviour and written anew: roadmap M22.155
- own -> `src/interfaces/callers.rs`
- own -> `src/interfaces/mod.rs`
- `gnome-shell:js/ui/screenshot.js` -> `src/interfaces/screenshot.rs` -- `ScreenshotService`'s screen and area with `_checkArea`'s rule; the pixels in a sealed memory file instead of a PNG at the caller's path, and no `flash` argument: decision 0219
- own -> `src/journal.rs`
- own -> `src/kiosk.rs`
- own -> `src/kms/cursor/mod.rs`
- own -> `src/kms/cursor/plan.rs`
- `mutter:src/backends/native/meta-kms-impl-device-atomic.c` -> `src/kms/mod.rs` -- the atomic commit's order, properties by name and a modeset tested first, read in behaviour and not translated, on the compositor's one loop with no KMS thread: the porting record's D-6
- `mutter:src/backends/native/meta-kms-impl-device.c` -> `src/kms/plan.rs` -- a frame never committed for a blank before the one it was drawn for, as the deadline timer defers an update, held to the middle of the refresh rather than its latch: the porting record's D-44 (2)
- `mutter:src/backends/native/meta-kms-crtc.c` -> `src/kms/plan.rs` -- the last blank read again where it is older than a refresh, and the boundary nearest a target, read in behaviour and not translated: the porting record's D-44 (2)
- own -> `src/kms/scanout.rs`
- own -> `src/kms/tests.rs`
- own -> `src/kms/udev.rs`
- own -> `src/lib.rs`
- own -> `src/lock_record.rs`
- `mutter:src/backends/meta-launcher.c` -> `src/logind.rs` -- the session found, control taken without force, and its activity followed, read in behaviour and written over `atomos-dbus`; a session logind does not know is an error, never another taken: decisions 0116 and 0150
- `mutter:src/backends/native/meta-device-pool.c` -> `src/logind.rs` -- devices taken and given back through logind and a paused device answered, read in behaviour and not translated: decision 0116
- own -> `src/main.rs`
- own -> `src/observation/admission.rs`
- own -> `src/observation/mod.rs`
- own -> `src/observation/tests.rs`
- own -> `src/paint.rs`
- own -> `src/questions.rs`
- own -> `src/restoration/keeper.rs`
- own -> `src/restoration/mod.rs`
- own -> `src/restoration/tests.rs`
- own -> `src/scene/mod.proptest-regressions` -- proptest's kept failing cases for the tests of the module beside it
- `mutter:clutter/clutter/clutter-damage-history.c` -> `src/scene/mod.rs` -- each frame's damage kept, and a buffer of a known age repainted where the frames since changed it, read in behaviour and not translated: roadmap M22.6
- `mutter:clutter/clutter/clutter-stage-view.c` -> `src/scene/mod.rs` -- the damage of a view against its buffer's age, read in behaviour on a flat list of elements: roadmap M22.6
- `mutter:clutter/clutter/clutter-stage.c` -> `src/scene/mod.rs` -- a raised actor's own area queued for redraw, read in behaviour and not translated: roadmap M22.6
- `mutter:src/compositor/meta-cullable.c` -> `src/scene/mod.rs` -- what opaque windows hide is not drawn, read in behaviour and not translated: roadmap M22.6
- `mutter:src/compositor/meta-window-actor.c` -> `src/scene/mod.rs` -- a window actor's culling and its unobscured damage, read in behaviour and not translated: rulebook R22.29
- own -> `src/scene/region.rs`
- `gnome-shell:js/ui/screenShield.js` -> `src/screen_lock.rs` -- the lock on logind's `Lock`, before sleep and on Super+L, the sleep inhibitor and `LockedHint`; each waits for the lock's frame on the screen: desktop-quality SE-20 and SE-22
- own -> `src/session/attributed.rs`
- own -> `src/session/captures.rs`
- own -> `src/session/devices.rs`
- own -> `src/session/first_frames.rs`
- own -> `src/session/first_presentation.rs`
- own -> `src/session/heads.rs`
- own -> `src/session/keys_counted.rs`
- own -> `src/session/locking.rs`
- `mutter:clutter/clutter/clutter-timeline.c` -> `src/session/mod.rs` -- an animation keeps its heads' frame clocks scheduled while it moves, as a running timeline keeps its stage's: the porting record's D-34
- own -> `src/session/observation.rs`
- own -> `src/session/questions.rs`
- own -> `src/session/scanout.rs`
- own -> `src/session/screen.rs`
- own -> `src/session/seat.rs`
- own -> `src/session/serving.rs`
- own -> `src/session/switches.rs`
- own -> `src/session/tests.rs`
- own -> `src/session/timing.rs`
- own -> `src/shell/grant.rs`
- own -> `src/shell/mod.rs`
- own -> `src/starting.rs`
- own -> `src/statistics.proptest-regressions` -- proptest's kept failing cases for the tests of the module beside it
- own -> `src/statistics.rs`
- own -> `src/time.rs`
- `mutter:src/backends/native/meta-kms-utils.c` -> `src/timing.rs` -- a mode's refresh rate and the length of its vertical blank, translated; nought where the timing names no clock, which Mutter would divide by: the porting record's F-10
