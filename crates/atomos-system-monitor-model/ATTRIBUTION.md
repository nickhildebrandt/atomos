# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-system-monitor | git+https://gitlab.gnome.org/GNOME/gnome-system-monitor | d464bed88296cf219564e28a1232d151f801ab50 | d464bed88296cf219564e28a1232d151f801ab50 | GPL-2.0-or-later |

This crate, the model of the System Monitor of the atomos Desktop, is a
port of parts of **GNOME System Monitor**, as its `main` branch stands at
commit **d464bed8** (2026-12-10; repository
<https://gitlab.gnome.org/GNOME/gnome-system-monitor>).
`docs/desktop/ports/system-monitor.md` says why the port follows `main`.
GNOME is named here as the origin only.

## Licence

GNOME System Monitor is licensed GPL-2.0-or-later (`COPYING`, the files'
SPDX lines and licence headers). This crate is GPL-3.0-or-later, as every
port of the atomos Desktop is (decision 0103), which that allows; the text
is in `LICENSES/GPL-3.0-or-later.txt`.

## Authors

As upstream's about dialog names them: Kevin Vandersloot, Erik Johnsson,
Jorgen Scheibengruber, Benoît Dejean, Paolo Borelli, Karl Lattimer, Chris
Kühl, Robert Roth, Stefano Facchini, Jacob Barkdull and Ondřej Míchal
(developers); Bill Day and Sun Microsystems (documenters); Baptiste
Mille-Mathias (artist). Copyright 2001-2004 Kevin Vandersloot, 2005-2007
Benoît Dejean, 2011 Chris Kühl.

## What was ported, file by file

- `src/util.cpp` (`format_process_state`) -> `proc::stat` (a state's
  name).
- `src/procinfo.cpp` (`get_process_name`, Copyright (C) 2001 Kevin
  Vandersloot) -> `processes::name`; its user lookup -> `accounts`.
- `src/proctable.cpp` (Copyright (C) 2001 Kevin Vandersloot) ->
  `processes`: `update_info`'s processor share, Memory column and storage
  rates, `iter_matches_search_key`'s search, and `show-whose-processes`'
  three choices.
- `src/procdialogs.cpp` (Copyright (C) 2001 Kevin Vandersloot) -> `signal`
  (the questions, warnings and buttons before a signal is sent).
- `src/procactions.cpp` and `src/action-impls/gsm-kill.c` -> `signal`
  (the failure's heading and text).
- `src/disks.c` (`fsusage_stats`, `handle_entry`) -> `file_systems`.
- `src/load-graph.cpp` (memory, swap, network and disk loads) ->
  `resources`.
- `src/proctable.cpp`'s columns (their titles and notes) and its tree
  (`insert_info_to_tree`) -> `processes::Column` and `processes::forest`.
- `src/util.cpp` (`get_nice_level`, `format_duration_for_display`) ->
  `priority` and `text::duration`.
- `src/mem-map.c` and `src/memmaps.cpp` (a map's fields) -> `proc::maps`;
  `src/open-file.cpp` (a file's kind and object) -> `open_files`.
- `src/cgroups/gsm-cgroups.c` (a process's control groups named) and its
  test cases (`src/cgroups/test.c`) -> `proc::cgroup`.
- `src/smooth_refresh.cpp` -> `smooth`.
- `src/load-graph.cpp` (the logarithmic memory scale, the stacked chart)
  -> `resources`.
- The translatable messages of these files, by msgid, with the notes
  upstream gives its translators -> `text` and the modules above.

What upstream asks libgtop -- a process's `stat`, `statm`, `status`, `io`,
command line, memory maps, open files and control groups, the processors'
times, memory, the interfaces' and disks' counters, the mount list and each
file system's usage -- is read here from the kernel's own files (`proc`,
`reader`), with nothing of libgtop's code taken.

Upstream's tests do not cover these parts; the tests here are the port's
own.

## What was left out

Everything that needs GTK, which is the program's
(`atomos-system-monitor`); the `pkexec` helpers that signal, renice and
pin another user's processes, since the System Monitor signals only the
person's own (`signal`); and, for now, changing a process's priority and
affinity, the Unit, Session, Seat and Owner columns and the search for open
files, which the port's later rows bring (roadmap M22.143 to M22.145).
