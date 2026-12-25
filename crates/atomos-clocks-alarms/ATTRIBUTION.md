# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-clocks | git+https://gitlab.gnome.org/GNOME/gnome-clocks | 51.0 | 51.0 | GPL-2.0-or-later |

This crate, the alarm service of the Clocks of the atomos Desktop, takes
the ringing of **GNOME Clocks 51.0** (repository
<https://gitlab.gnome.org/GNOME/gnome-clocks>, tag `51.0`) out of the app,
ported to Rust. GNOME is named here as the origin only.

## Licence

GNOME Clocks is licensed GPL-2.0-or-later (`LICENSE.md` and the header of
every source file). This crate is GPL-3.0-or-later, as every crate of the
atomos Desktop that ports GNOME is (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

## What was ported, file by file

- `src/alarm-item.vala` (Copyright (C) 2013 Paolo Borelli; Copyright (C)
  2020 Zander Brown) -> `engine`: an alarm's notification, urgent, with
  its Stop and Snooze buttons, and its sound rung again and again while it
  rings.
- `src/timer-item.vala` (Copyright (C) 2013 Paolo Borelli; Copyright (C)
  2020 Zander Brown) -> `engine`: the notification of a timer that ended,
  one for all timers, and its sound rung once.
- `src/utils.vala`'s `Bell` (Copyright (C) 2013 Paolo Borelli) -> `bell`:
  a sound of the Clocks' resource played by GStreamer, once or repeated.

The schedule, the clocks, the file, the wake and the service around them
are atomos's own (decision 0138).

## Sounds

The program carries the Clocks' compiled resource,
`crates/atomos-clocks/data/resources/clocks.gresource`, for its sounds: the
22 alarm sounds and the timer's sound, each under its own licence, with
their authors and sources as `crates/atomos-clocks/ATTRIBUTION.md` lists
them (section "Sounds"); the licence texts are in `LICENSES/CC-BY-3.0.txt`,
`LICENSES/CC-BY-4.0.txt` and `LICENSES/CC0-1.0.txt`.
