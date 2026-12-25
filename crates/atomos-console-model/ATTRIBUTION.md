# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| console | git+https://gitlab.gnome.org/GNOME/console | 51.0 | 51.0 | GPL-3.0-or-later |

This crate, the model of the Console of the atomos Desktop, ports what
**GNOME Console** (kgx) **51.0** (<https://gitlab.gnome.org/GNOME/console>)
decides without GTK or VTE to Rust: the link patterns of
`src/kgx-terminal.c`, the subtitle's abbreviation of
`src/kgx-file-closures.h`, the remote and container detection of
`src/kgx-remote.h` and `src/kgx-playbox.h`, the process titles of
`src/kgx-process.c`, the zoom's steps of `src/kgx-settings.c`, the paste
check of `src/kgx-terminal.c`, the drop's quoting of
`src/kgx-drop-target.c` (after GLib's `g_shell_quote`), the search of
`src/kgx-tab.c` and the command-line filter of `src/kgx-utils.c`, with
upstream's tests' cases (`tests/test-utils.c`) among its own.

GNOME Console is Copyright 2019-2026 Zander Brown and licensed
GPL-3.0-or-later (`COPYING`). This crate is GPL-3.0-or-later, as every
port of the atomos Desktop is (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

The readers of a title (OSC 0 and 2), a working directory (OSC 7) and a
process's files are the port's own: upstream hands that text to GLib and
shows it as it came.
