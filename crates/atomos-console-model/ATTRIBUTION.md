# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| console | git+https://gitlab.gnome.org/GNOME/console | 51.0 | 51.0 | GPL-3.0-or-later |

This crate, the model of the Console of the atomos Desktop, ports what
**GNOME Console** (kgx) (<https://gitlab.gnome.org/GNOME/console>)
decides without GTK or VTE to Rust: the link patterns of
`src/kgx-terminal.c`, the subtitle's abbreviation of
`src/kgx-file-closures.h`, the remote and container detection of
`src/kgx-remote.h` and `src/kgx-playbox.h`, the process titles of
`src/kgx-process.c`, the zoom's steps of `src/kgx-settings.c`, the paste
check of `src/kgx-terminal.c`, the drop's quoting of
`src/kgx-drop-target.c` (after GLib's `g_shell_quote`), the search of
`src/kgx-tab.c` and the command-line filter of `src/kgx-utils.c`, with
upstream's tests' cases (`tests/test-utils.c`) among its own; file by file
as `## Files` lists them.

## Licence

GNOME Console is Copyright 2019-2026 Zander Brown and licensed
GPL-3.0-or-later (`COPYING`). This crate is GPL-3.0-or-later, as every
port of the atomos Desktop is (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

## What atomos changed

- The readers of a title (OSC 0 and 2), a working directory (OSC 7) and a
  process's files are the port's own: upstream hands that text to GLib and
  shows it as it came. Each is bounded, and fuzzed (R22.6).
- A link is read before it is opened: a `www.` or `ftp.` name is an
  address, not a file in the shell's directory, and a hyperlink's scheme
  is one a pattern finds.
- Every item dropped is quoted for the shell, an address without a path
  too; the zoom's scale is a whole number of tenths.
- The service's interface and the units the Console and its host service
  hold each other to are named here, once, for both.

## Not taken

None.

## Files

- `console:src/kgx-utils.c` -> `src/command_line.rs` -- `kgx_filter_arguments`, the command taken off the command line: a single word runs through the shell's `exec` on the session's `PATH`, not looked up in the app's sandbox
- own -> `src/interface.rs` -- the host's service's interface on the session bus
- own -> `src/lib.rs` -- the crate's readers and rules
- `console:src/kgx-terminal.c` -> `src/link.rs` -- the five link patterns and a link's resolution: a link read first, a `www.` name an address and not a file (F1), a hyperlink's scheme one a pattern finds
- `console:src/kgx-utils.h` -> `src/link.rs` -- `kgx_uri_is_non_local_file`: a `file` link on another host refused, saying both hosts, as upstream's
- `console:src/kgx-file-closures.h` -> `src/location.rs` -- the subtitle's abbreviation of the home as `~`: the directory read first by atomos's one reader of a `file` URI (decision 0366)
- `console:src/kgx-terminal.c` -> `src/paste.rs` -- `kgx_terminal_accept_paste`, the question before a paste: kept a substring test, as asking once too often costs a click
- `console:src/kgx-drop-target.c` -> `src/quoting.rs` -- `add_file` and `emit_list`: every item quoted, an address without a path too (F4), as a URI may hold the shell's syntax
- `console:src/kgx-tab.c` -> `src/search.rs` -- the search's escaping and smart case: escaped for PCRE2 here, the NUL character an escape, as it would end VTE's C string
- `console:src/kgx-train.h` -> `src/status.rs` -- `KgxStatus`: one status of a session's processes, decided from what the kernel says of each
- `console:src/kgx-remote.h` -> `src/status.rs` -- `kgx_is_remote`: the same programs, read from each process's own files rather than libgtop
- `console:src/kgx-playbox.h` -> `src/status.rs` -- `kgx_is_playbox`: the same rule, read from each process's own files rather than libgtop
- `console:src/kgx-process.c` -> `src/status.rs` -- the effective user 0 and a process's title: read by the port's own bounded reader of `/proc`
- `console:src/kgx-icon-closures.h` -> `src/status.rs` -- the indicator's order: one at a time, where upstream's stylesheet let the classes overlap
- own -> `src/title.rs` -- a title read before a tab shows it; upstream shows it as it came (`src/kgx-tab.c`)
- own -> `src/unit.rs` -- the units the Console and its host service hold each other to (R22.35)
- `console:src/kgx-settings.h` -> `src/zoom.rs` -- `KGX_FONT_SCALE_MIN`, `_MAX` and `_DEFAULT`: a scale a whole number of tenths (F3), as a double drifted from 1
- `console:src/kgx-settings.c` -> `src/zoom.rs` -- `kgx_settings_increase_scale`'s steps: in tenths, the setting's double read into the nearest (F3)
