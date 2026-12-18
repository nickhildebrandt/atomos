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

## What was left out, for now

Of `clutter-frame-clock.c`: variable refresh, the passive mode, timelines,
deferred update times, inhibition and the debug and profiler output. The
porting record names what comes next.
