# Attribution

This crate, the atomos Desktop's compositor, is a port of **Mutter 51.1**
(repository <https://gitlab.gnome.org/GNOME/mutter>, the tree of commit
`41875922dabba1b03afd2edf3a5b5da8ad02ef9a`) and, in later parts, of
**gnome-shell 51** to Rust, on atomos's own fork of Smithay's protocol
frontend (`atomos-wayland`). GNOME is named here as the origin only.
`docs/desktop/ports/compositor.md` is the plan of the whole port.

## Licence

Mutter is licensed GPL-2.0-or-later. Clutter and mtk, the parts ported so
far, are licensed LGPL-2.0-or-later, as their headers say. This crate is
GPL-3.0-or-later, which both permit (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

## What was ported, file by file

One line per upstream file: the file, the copyright lines of its header as
upstream writes them, and the module it became.

- `clutter/clutter/clutter-frame-clock.c` (Copyright (C) 2019 Red Hat
  Inc.) -> `frame_clock`: the fixed-refresh scheduling, double and triple
  buffering, the update-duration estimator and its margin.
- `mtk/mtk/mtk-time-utils.c` (Copyright (C) 2025 Red Hat) ->
  `frame_clock::extrapolate_next_interval_boundary`.

The rest of the crate -- the desktop's state, painting, the headless and
DRM screens and the session -- follows Mutter's design as the porting
record maps it, and is written for atomos: no code of Mutter's is in it
yet.

Input (block D-3, decision 0116) follows these files of Mutter's `main`
of 2026-12 in behaviour, read for it and not translated; no code of theirs
is in the crate:

- `src/backends/native/meta-launcher.c` -> `logind`: the session found,
  control taken, devices taken and released, the session's activity.
- `src/backends/native/meta-input-settings-native.c` and
  gsettings-desktop-schemas' `org.gnome.desktop.peripherals` ->
  `input::libinput`: GNOME's defaults for touchpads and mice.
- `src/wayland/meta-wayland-keyboard.c`, `meta-wayland-pointer.c`,
  `meta-wayland-seat.c` -> `desktop::focus`, `desktop::pointer`: the foci,
  the implicit grab, scrolling's events and their order, the cursor.
- `src/core/window.c`, `src/core/stack.c`, `src/core/display.c` ->
  `desktop::focus`: focus on mapping, click to focus and raise, the MRU
  list, the focus on a window's going.
- `src/core/keybindings.c` and gnome-settings-daemon's media keys ->
  `input::bindings`; gnome-shell's `js/ui/altTab.js` and
  `switcherPopup.js` -> `input::switcher`.
- `src/wayland/meta-wayland-popup.c`, `meta-wayland-xdg-shell.c` and
  `src/core/constraints.c` -> `desktop::popup`: the grab, and placement
  kept on the output.
- `src/backends/meta-cursor-sprite-xcursor.c` -> `cursor`.

The scene (roadmap M22.6's first slice) follows these files of Mutter's
`main` of 2026-12 in behaviour, read for it and not translated; no code of
theirs is in the crate:

- `clutter/clutter/clutter-damage-history.c` and
  `clutter/clutter/clutter-stage-view.c` -> `scene`: each frame's damage
  kept, and a buffer of a known age repainted where the frames since
  changed it.
- `src/compositor/meta-cullable.c` and `meta-window-actor.c`'s culling ->
  `scene`: what opaque windows hide is not drawn.
- `clutter/clutter/clutter-stage.c`'s redraw clips -> `scene`: a raised
  actor's own area queued for redraw.

## What was left out, for now

Of `clutter-frame-clock.c`: variable refresh, the passive mode, timelines,
deferred update times, inhibition and the debug and profiler output. The
porting record names what comes next.
