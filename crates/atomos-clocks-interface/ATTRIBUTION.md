# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-clocks | git+https://gitlab.gnome.org/GNOME/gnome-clocks | 51.0 | 51.0 | GPL-2.0-or-later |

This crate, what the Clocks of the atomos Desktop and their alarm service
share, carries parts of **GNOME Clocks** (repository
<https://gitlab.gnome.org/GNOME/gnome-clocks>), ported to Rust: the form of
the alarms' and timers' records, and the notifications' texts. GNOME is
named here as the origin only.

## Licence

GNOME Clocks is licensed GPL-2.0-or-later (`LICENSE.md` and the header of
every source file). This crate is GPL-3.0-or-later, as every crate of the
atomos Desktop that ports GNOME is (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

### Copyright of the files ported

- `src/alarm-face.vala` and `src/timer-face.vala`: Copyright (C) 2013
  Paolo Borelli; Copyright (C) 2020 Zander Brown
- `src/alarm-item.vala` and `src/timer-item.vala`: Copyright (C) 2013
  Paolo Borelli; Copyright (C) 2020 Zander Brown

## What atomos changed

- The records upstream keeps in its settings as `aa{sv}` are the form of
  the alarm service's interface and file (decision 0138).
- The interface on the session bus and the files of a person's state are
  atomos's own (decision 0138); upstream keeps its alarms and timers in
  GSettings and rings them in the app.

## Not taken

None.

## Files

- own -> `src/files.rs` -- the files of a person's state (decision 0138)
- own -> `src/interface.rs` -- the alarm service's interface on the session bus (decision 0138)
- own -> `src/lib.rs` -- the crate's root
- `gnome-clocks:src/alarm-item.vala` -> `src/messages.rs` -- an alarm's notification's texts, "Alarm", "Stop", "Snooze", as upstream writes them: kept byte for byte so that upstream's translations apply, now in the service's notifications (decision 0138)
- `gnome-clocks:src/timer-item.vala` -> `src/messages.rs` -- a timer's notification's texts, "Time is up!", "Timer countdown finished", as upstream writes them: kept byte for byte so that upstream's translations apply
- `gnome-clocks:src/alarm-face.vala` -> `src/records.rs` -- the alarms' records as `aa{sv}`, the form upstream keeps them in its settings: now the form of the service's interface and file (decision 0138)
- `gnome-clocks:src/timer-face.vala` -> `src/records.rs` -- the timers' records as `aa{sv}`, the form upstream keeps them in its settings: now the form of the service's interface and file (decision 0138)
