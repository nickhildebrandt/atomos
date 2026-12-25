# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-system-monitor | git+https://gitlab.gnome.org/GNOME/gnome-system-monitor | d464bed88296cf219564e28a1232d151f801ab50 | d464bed88296cf219564e28a1232d151f801ab50 | GPL-2.0-or-later |

This crate, the System Monitor of the atomos Desktop, is a port of
**GNOME System Monitor**, as its `main` branch stands at commit
**d464bed88296cf219564e28a1232d151f801ab50** (2026-12-10, version 51.1 in
its `meson.build`; repository
<https://gitlab.gnome.org/GNOME/gnome-system-monitor>), to Rust. GNOME is
named here as the origin only; the product is "System Monitor" of the
atomos Desktop. `docs/desktop/ports/system-monitor.md` is the porting
specification: what was ported, what was dropped and why, and every fix.

## Authors, as upstream lists them

- Developers (the about dialog, `src/interface.cpp`): Kevin Vandersloot,
  Erik Johnsson, Jorgen Scheibengruber, Benoît Dejean, Paolo Borelli, Karl
  Lattimer, Chris Kühl, Robert Roth, Stefano Facchini, Jacob Barkdull,
  Ondřej Míchal.
- Documenters (the same dialog): Bill Day, Sun Microsystems.
- Artists (the same dialog): Baptiste Mille-Mathias.
- Copyright, as the dialog states it: 2001-2004 Kevin Vandersloot,
  2005-2007 Benoît Dejean, 2011 Chris Kühl.
- The translations: the translators named in the header of each upstream
  `po/*.po`.

The about dialog (the kit's) credits upstream's developers as upstream's
own dialog lists them, without their addresses, under "Authors of GNOME
System Monitor", and names upstream's copyright as that dialog states it,
its licence (GPL-2.0-or-later) and the port's.

## Licence

GNOME System Monitor is licensed GPL-2.0-or-later as a whole (`COPYING`),
and every source file of `src/` says so in its SPDX line
(`GPL-2.0-or-later`). This crate is GPL-3.0-or-later, as every port of the
atomos Desktop is (decision 0103), which the "or later" allows; the text is
in `LICENSES/GPL-3.0-or-later.txt`.

Files under another licence than the crate's:

- `data/de.ts13.atomos.SystemMonitor.metainfo.xml.in`: CC0-1.0, as
  upstream's `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).

The icons carry no licence of their own in upstream's tree and are therefore
taken under upstream's GPL-2.0-or-later, and conveyed here under
GPL-3.0-or-later with the rest.

## What was taken

- **Code**: the application, the window and its three pages --
  `src/application.cpp`, `src/interface.cpp`, `src/proctable.cpp`,
  `src/procactions.cpp`, `src/procdialogs.cpp`, `src/load-graph.cpp`,
  `src/gsm-graph.c`, `src/disks.c`, `src/disk.c` and `src/util.cpp` -- a
  process's dialogs -- `src/procproperties.cpp`, `src/memmaps.cpp`,
  `src/openfiles.cpp` -- the preferences (`src/prefsdialog.cpp`), the
  columns kept (`src/column-view-persister.c`), the dates
  (`src/legacy/e_date.c`) and the smooth refresh's use
  (`src/smooth_refresh.cpp`), ported to Rust in `src/`; what decides
  without GTK -- the reading of the kernel's files, the process table and
  its tree, the resources' histories, the file systems and the signals --
  in the sibling crate `atomos-system-monitor-model`, which carries its own
  `ATTRIBUTION.md`.
- **Interface definitions**: `data/interface.ui`, `data/menus.ui`,
  `data/disks.ui`, `data/procproperties.ui`, `data/memmaps.ui`,
  `data/openfiles.ui` and `data/preferences.ui`, rewritten as the port's
  `data/ui/` for its widgets; the confirmation texts of
  `src/procdialogs.cpp` and `src/procactions.cpp`; the keys' titles of
  `data/shortcuts-dialog.ui`.
- **Assets**: the app icons `org.gnome.SystemMonitor.svg` and
  `org.gnome.SystemMonitor-symbolic.svg`, and the pages' icons
  `processes-symbolic.svg` and `resources-symbolic.svg`, which Adwaita does
  not have, all from `data/icons/public/hicolor/`, renamed under the port's
  application ID (`de.ts13.atomos.SystemMonitor-processes-symbolic.svg`,
  `de.ts13.atomos.SystemMonitor-resources-symbolic.svg`) so that no other
  app's icon of the same name stands in for them, under `data/icons/`. The
  File Systems page shows Adwaita's `drive-harddisk-symbolic`, as upstream's.
- **Data**: the settings schema (the keys the port reads, with upstream's
  summaries; the window's size and maximised state are the compositor's to
  keep, decision 0361; the
  colours one key a series and the tables' columns kept by name in child
  schemas, as the schema's header says), the desktop entry and the
  AppStream metainfo, in `data/`.
- **Translations**: upstream's `po/*.po`, whose messages this crate's `po/`
  keeps by (context, msgid).

## What was left out

- libgtop: the kernel's files are read directly, by the model's parsers.
- The privileged helpers `gsm-kill`, `gsm-renice` and `gsm-taskset`, run
  through pkexec, and their polkit policy
  (`org.gnome.gnome-system-monitor.policy.in.in`): the port signals only the
  person's own processes and has no privileged path.
- The dialogs not ported yet: the search for open files (`lsof.ui`,
  `src/lsof.cpp`), and changing the priority and the affinity
  (`renice.ui`, `setaffinity.ui`, `src/setaffinity.cpp`), which wait for
  their system calls (roadmap M22.143 and M22.145).
- The Unit, Session, Seat and Owner columns, read through systemd-logind
  upstream, and the X Server Memory column.
- Upstream's legacy `GtkTreeView` code (`src/legacy/`) and its own colour
  button (`gsm_color_button.c`): GTK's list views and colour dialog button
  in their place.
- The shortcuts dialog (`data/shortcuts-dialog.ui`), whose place the kit's
  takes.
- The development profile and its icon (`org.gnome.SystemMonitor.Devel.svg`),
  the KDE desktop entry, the D-Bus service file, the screenshots and the
  release history.
