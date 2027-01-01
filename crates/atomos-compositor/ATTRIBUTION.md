# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| mutter | git+https://gitlab.gnome.org/GNOME/mutter | 41875922dabba1b03afd2edf3a5b5da8ad02ef9a | 41875922dabba1b03afd2edf3a5b5da8ad02ef9a | GPL-2.0-or-later |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 9f080c5995282071e9c42c5e1e44ff40330c0cde | 9f080c5995282071e9c42c5e1e44ff40330c0cde | GPL-2.0-or-later |

This crate, the atomos Desktop's compositor, is a port of **Mutter 51.1**
(repository <https://gitlab.gnome.org/GNOME/mutter>, the tree of commit
`41875922dabba1b03afd2edf3a5b5da8ad02ef9a`) and, in later parts, of
**gnome-shell 51** to Rust, on Smithay's protocol frontend, adopted as
`atomos-wayland`, and calloop, adopted as `atomos-event-loop`. GNOME is named here as the origin only.
`docs/desktop/ports/compositor.md` is the plan of the whole port.

## Licence

Mutter and gnome-shell are licensed GPL-2.0-or-later. Clutter and mtk are
licensed LGPL-2.0-or-later, as their headers say. This crate is
GPL-3.0-or-later, which all of them permit (decision 0103); the text is in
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
beyond the files named in this list.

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

Window management (block M22.7, its first slice) ports these files: their
logic and constants translated into Rust, each named in the module's
documentation where it is followed.

- `src/core/place.c` (Copyright (C) 2001 Havoc Pennington; Copyright (C)
  2002, 2003 Red Hat, Inc.; Copyright (C) 2003 Rob Adams; Copyright (C)
  2005 Elijah Newren) -> `desktop::place`: a new window centred on the
  work area (`center-new-windows`), a window with a parent centred over
  it a third of the way down, the cascade (`find_next_cascade`).
- `src/core/window.c` (Copyright (C) 2001 Havoc Pennington, Anders
  Carlsson; Copyright (C) 2002, 2003 Red Hat, Inc.; Copyright (C) 2003 Rob
  Adams; Copyright (C) 2004-2006 Elijah Newren) -> `desktop::place`,
  `desktop::window`: a window covering most of the work area maximised as
  it shows, the size of a window floating again, what may be maximised
  and tiled.
- `src/compositor/meta-window-drag.c` (Copyright (C) 2022 Red Hat Inc.)
  -> `desktop::pointer`: tiling and maximising by a drag to an edge, the
  shake threshold, a window shaken loose, resizing from an edge.
- gnome-shell 51 (repository <https://gitlab.gnome.org/GNOME/gnome-shell>,
  `main` at commit `9f080c5995282071e9c42c5e1e44ff40330c0cde`), licensed
  GPL-2.0-or-later as its `COPYING` says; its JavaScript files carry no
  copyright lines of their own:
  - `js/ui/windowManager.js`, `WorkspaceTracker` -> `desktop::workspace`:
    the dynamic workspaces;
  - `js/ui/workspace.js`, `UnalignedLayoutStrategy` and
    `_createBestLayout` -> `desktop::expose`: the overview's layout of the
    windows;
  - `js/ui/overview.js`, `overviewControls.js`, `workspaceThumbnail.js`
    and the theme's `data/theme/gnome-shell-sass` -> `desktop::overview`:
    the passage's time and easing, the backdrop, the strip and its
    colours.
- gnome-shell 48.7 as Debian 13 ships it (block shellpolish), the same
  licence:
  - `js/ui/windowPreview.js` and the theme's `.window-close` and
    `preview-close-symbolic` -> `desktop::overview`, `desktop::chrome`:
    the window under the pointer lifted by `WINDOW_ACTIVE_SIZE_INC` in
    `WINDOW_SCALE_TIME`, the close button centred on its top-right corner,
    its disc, shadow and cross;
  - `js/ui/altTab.js`, `AppSwitcherPopup` and its `_keyPressHandler`,
    `_initialSelection` and `_itemRemovedHandler`, and
    `js/ui/switcherPopup.js` with the theme's `.switcher-list` ->
    `input::switcher`, `desktop::switcher`: the applications by their
    windows, the keys, the popup's delay, sizes and colours.
- Clutter's timelines' running of the frame clock (`clutter-timeline.c`)
  and `clutter_actor_ease`'s transitions, turned from the value shown ->
  `desktop::transition`, `session`; their duration and curves are the
  desktop's one motion (`atomos-motion`, decision 0257), not Clutter's.
- gsettings-desktop-schemas' `org.gnome.desktop.wm.keybindings` and
  Mutter's `org.gnome.mutter.keybindings` -> `input::bindings`: the keys
  on windows and workspaces.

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

Attached modal dialogs (roadmap M22.7, block xdgdialog) follow these files
of Mutter 51.1, the release this crate ports, and of gnome-shell 51.0 in
behaviour, read for it and not translated; no code of theirs is in the
crate. They were read in Mutter 51.0 and compared with 51.1's: the
functions named are the same in both.

- `src/core/constraints.c`, `constrain_modal_dialog` -> `desktop::place`:
  a dialog centred on its parent across and down.
- `src/core/window.c`, `meta_window_should_attach_to_parent`,
  `meta_window_recalc_features`, `get_modal_transient`,
  `should_propagate_focus_appearance`, `ancestor_is_minimized` and
  `detach_foreach_func` -> `desktop::dialog`, `desktop::focus`: which
  windows are attached, what an attached one may not be, the focus handed
  to it and its parent shown focused, and a dialog whose parent went.
- `src/compositor/meta-window-drag.c`, `get_first_freefloating_window` and
  the doubled motion of an attached dialog's resize -> `desktop::pointer`,
  `desktop::dialog`.
- gnome-shell's `js/ui/windowManager.js`, `_checkDimming` and
  `WindowDimmer`, and `data/00_org.gnome.shell.gschema.override`'s
  `attach-modal-dialogs` -> `desktop::dialog`: the parent darkened, and
  dialogs attached by default.

## What was left out, for now

Of `clutter-frame-clock.c`: variable refresh, the passive mode,
deferred update times, the throttled update (never dispatched at once),
inhibition and the debug and profiler output. The porting record names
what comes next.
