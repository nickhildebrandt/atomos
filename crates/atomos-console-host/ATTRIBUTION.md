# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| console | git+https://gitlab.gnome.org/GNOME/console | 51.0 | 51.0 | GPL-3.0-or-later |

This crate, the host service of the Console of the atomos Desktop, ports
to Rust what **GNOME Console** (kgx)
(<https://gitlab.gnome.org/GNOME/console>) does outside its window when it
starts a shell and watches it, file by file as `## Files` lists them:

- the shell's start: `src/kgx-depot.c` -- the person's shell, or the
  command asked for, in its working directory with its environment, on a
  pseudo-terminal;
- the watch on the shell's processes, for the root, remote and container
  indicators and for the question before a running command is closed:
  `src/kgx-watcher.c` and `src/kgx-train.c`, whose rules the model
  (`atomos-console-model`, `status`) ports.

GNOME is named here as the origin only; the product is "Console" of the
atomos Desktop.

## Licence

GNOME Console is licensed GPL-3.0-or-later (`COPYING`, `meson.build`).
This crate is GPL-3.0-or-later, as every port of the atomos Desktop is
(decision 0103); the text is in `LICENSES/GPL-3.0-or-later.txt`.

### Authors, as upstream lists them

- `src/kgx-depot.c`: Zander Brown, 2021-2024, after Christian Hergert's
  code of 2019, which its header names.
- `src/kgx-watcher.c`: Zander Brown, 2022-2024.
- `src/kgx-train.c`: Zander Brown, 2021-2025.

### Files of atomos's own

The files under `data/` -- the user unit and the D-Bus activation file --
are atomos's own and under the crate's licence.

## What atomos changed

- Upstream does all of this inside the app's process. Here it is a user
  service of its own, outside the app's sandbox, that the Console asks over
  the session bus (`docs/desktop/ports/console.md`, section 0), and that
  starts a shell only for the Console's own app unit (R22.35).
- The shell is started as a transient unit of the session's service
  manager, asked over D-Bus, where upstream started it through VTE's
  `vte_pty_spawn`; a job the shell leaves behind outlives the tab, as it
  outlives any terminal.
- The processes watched are exactly those of the shell's unit, read when
  the Console asks, rather than every process on the system polled.

## Not taken

- `console:src/pids/` -- the process list through libgtop: the service
  reads the processes of the shell's own unit (roadmap M22.24)
- `console:src/kgx-proxy-info.c` -- the proxy variables put into every
  shell's environment: the shell's environment is the person's session's,
  and a proxy password in every child's environment is a leak (roadmap
  M22.24)

## Files

- own -> `src/caller.rs` -- who calls, by the descriptor the bus hands and the unit its process runs in (R22.35)
- own -> `src/command_line.rs`
- `console:src/kgx-watcher.c` -> `src/inspect.rs` -- the watch on a session's processes: the processes of the shell's own unit read when the Console asks, never every process polled (R22.4, R22.5)
- `console:src/kgx-train.c` -> `src/inspect.rs` -- a session's processes and the commands beside the shell: the unit's control group, which holds exactly the session
- own -> `src/journal.rs`
- own -> `src/lib.rs` -- the host-spawn service: why a service, and what it does
- own -> `src/main.rs` -- the program, started by the session bus
- own -> `src/manager.rs` -- the person's service manager as the service asks it
- own -> `src/service.rs` -- the service's loop on the session bus
- `console:src/kgx-depot.c` -> `src/shell.rs` -- the shell's start in its directory with its environment on a pseudo-terminal: a transient unit of the person's service manager, outside the app's sandbox (R22.16, R22.46)
