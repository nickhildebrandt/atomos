# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-clocks | git+https://gitlab.gnome.org/GNOME/gnome-clocks | 51.0 | 51.0 | GPL-2.0-or-later |

This crate, what the Clocks of the atomos Desktop and their alarm service
share, carries parts of **GNOME Clocks 51.0** (repository
<https://gitlab.gnome.org/GNOME/gnome-clocks>, tag `51.0`), ported to Rust.
GNOME is named here as the origin only.

## Licence

GNOME Clocks is licensed GPL-2.0-or-later (`LICENSE.md` and the header of
every source file). This crate is GPL-3.0-or-later, as every crate of the
atomos Desktop that ports GNOME is (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

## What was ported, file by file

- `src/alarm-face.vala` and `src/timer-face.vala` (Copyright (C) 2013
  Paolo Borelli; Copyright (C) 2020 Zander Brown) -> `records`: the alarms'
  and the timers' records as `aa{sv}`, the form upstream keeps them in its
  settings, now the form of the service's interface and file.
- `src/alarm-item.vala` and `src/timer-item.vala` (Copyright (C) 2013
  Paolo Borelli; Copyright (C) 2020 Zander Brown) -> `messages`: the
  notifications' texts -- "Alarm", "Stop", "Snooze", "Time is up!",
  "Timer countdown finished" -- as upstream writes them.

The interface on the session bus (`interface`) and the files of a person's
state (`files`) are atomos's own (decision 0138); upstream keeps its
alarms and timers in GSettings and rings them in the app.
