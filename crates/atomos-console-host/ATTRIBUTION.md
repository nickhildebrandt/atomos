# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| console | git+https://gitlab.gnome.org/GNOME/console | 51.0 | 51.0 | GPL-3.0-or-later |

This crate, the host service of the Console of the atomos Desktop, ports
to Rust what **GNOME Console** (kgx) **51.0**
(<https://gitlab.gnome.org/GNOME/console>) does outside its window when it
starts a shell and watches it:

- the shell's start: `src/kgx-depot.c` -- the person's shell, or the
  command asked for, in its working directory with its environment, on a
  pseudo-terminal (upstream through VTE's `vte_pty_spawn`, here as a
  transient unit of the session's service manager, asked over D-Bus);
- the watch on the shell's processes, for the root, remote and container
  indicators and for the question before a running command is closed:
  `src/kgx-watcher.c` and `src/kgx-train.c`, whose rules the model
  (`atomos-console-model`, `status`) ports.

Upstream does all of this inside the app's process. Here it is a user
service of its own, outside the app's sandbox, that the Console asks over
the session bus (`docs/desktop/ports/console.md`, section 0). GNOME is
named here as the origin only; the product is "Console" of the atomos
Desktop.

## Authors, as upstream lists them

- `src/kgx-depot.c`: Zander Brown, 2021-2024, after Christian Hergert's
  code of 2019, which its header names.
- `src/kgx-watcher.c`: Zander Brown, 2022-2024.
- `src/kgx-train.c`: Zander Brown, 2021-2025.

## Licence

GNOME Console is licensed GPL-3.0-or-later (`COPYING`, `meson.build`).
This crate is GPL-3.0-or-later, as every port of the atomos Desktop is
(decision 0103); the text is in `LICENSES/GPL-3.0-or-later.txt`.

The files under `data/` -- the user unit and the D-Bus activation file --
are atomos's own and under the crate's licence.
