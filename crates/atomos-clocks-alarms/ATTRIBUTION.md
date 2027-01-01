# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-clocks | git+https://gitlab.gnome.org/GNOME/gnome-clocks | 51.0 | 51.0 | GPL-2.0-or-later |

This crate, the alarm service of the Clocks of the atomos Desktop, takes
the ringing of **GNOME Clocks** (repository
<https://gitlab.gnome.org/GNOME/gnome-clocks>) out of the app, ported to
Rust: an alarm's notification and its sound, a timer's, and the bell that
plays them. GNOME is named here as the origin only.

## Licence

GNOME Clocks is licensed GPL-2.0-or-later (`LICENSE.md` and the header of
every source file). This crate is GPL-3.0-or-later, as every crate of the
atomos Desktop that ports GNOME is (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

### Copyright of the files ported

- `src/alarm-item.vala`: Copyright (C) 2013 Paolo Borelli; Copyright (C)
  2020 Zander Brown
- `src/timer-item.vala`: Copyright (C) 2013 Paolo Borelli; Copyright (C)
  2020 Zander Brown
- `src/utils.vala`: Copyright (C) 2013 Paolo Borelli

### Sounds

The program carries the Clocks' compiled resource,
`crates/atomos-clocks/data/resources/clocks.gresource`, for its sounds: the
22 alarm sounds and the timer's sound, each under its own licence, with
their authors and sources as `crates/atomos-clocks/ATTRIBUTION.md` lists
them (section "Sounds"); the licence texts are in `LICENSES/CC-BY-3.0.txt`,
`LICENSES/CC-BY-4.0.txt` and `LICENSES/CC0-1.0.txt`.

## What atomos changed

- The alarms and timers ring in a service of their own, one per person,
  started with the session or by the bus, whether the Clocks run or not
  (decision 0138); upstream rang them in the app while it ran.
- The schedule, the clocks, the file, the wake and the service around the
  ringing are atomos's own (decision 0138): a sleeping machine is woken for
  the next alarm or timer through `atomos-wake`.
- The bell is a GStreamer pipeline of the service's own, an alarm's fading
  in; a timer's bell rings once per end.
- The service is the desktop shell's provider of live items for its timers
  and its ringing and next alarms (decision 0262).

## Not taken

None.

## Files

- `gnome-clocks:src/utils.vala` -> `src/bell.rs` -- `Utils.Bell`, played by a GStreamer pipeline of the service's own, an alarm's bell fading in: the alarms ring in the service (decision 0138), the fade the owner's request
- own -> `src/clocks.rs` -- the service's clocks (decision 0110, decision 0331)
- own -> `src/command_line.rs`
- `gnome-clocks:src/alarm-item.vala` -> `src/engine.rs` -- an alarm's notification, urgent, with its Stop and Snooze buttons, and its sound rung again and again while it rings; the schedule around it the service's own: decision 0138
- `gnome-clocks:src/timer-item.vala` -> `src/engine.rs` -- the notification of a timer that ended, one for all timers, and its sound rung once: one bell per ring (F23)
- own -> `src/journal.rs`
- own -> `src/lib.rs` -- the crate's root
- own -> `src/live.rs` -- the shell's live items (decision 0262)
- own -> `src/main.rs` -- the program's start
- own -> `src/messages.rs` -- the notifications' messages looked up in the Clocks' domain
- own -> `src/program.rs` -- the program's run (decision 0138)
- own -> `src/service/imp.rs` -- the service's `GApplication` subclass
- own -> `src/service/mod.rs` -- the service on the session bus (decision 0138)
- own -> `src/store.rs` -- the service's file (decision 0138)
- own -> `src/wake.rs` -- the wake asked of `atomos-wake` (decision 0138)
