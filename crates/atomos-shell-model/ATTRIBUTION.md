# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 9f080c5995282071e9c42c5e1e44ff40330c0cde | 9f080c5995282071e9c42c5e1e44ff40330c0cde | GPL-2.0-or-later |
| gnome-desktop | git+https://gitlab.gnome.org/GNOME/gnome-desktop | 44.1 | 44.1 | LGPL-2.0-or-later |

This crate, the engine of the desktop shell -- its state without a
screen -- ports the state and arithmetic of **GNOME Shell**'s top bar,
overview, dock, window switcher and quick settings to Rust
(<https://gitlab.gnome.org/GNOME/gnome-shell>). The clock's sixteen formats
and their translator notes are **gnome-desktop**'s `GnomeWallClock`
(`libgnome-desktop/gnome-wall-clock.c`,
<https://gitlab.gnome.org/GNOME/gnome-desktop>). GNOME is named here as the
origin only; the shell's windows are the sibling crate `atomos-shell`,
which carries its own `ATTRIBUTION.md`.

## Licence

GNOME Shell is licensed GPL-2.0-or-later; `gnome-wall-clock.c` is
LGPL-2.0-or-later, which allows its code to be conveyed under the GPL. This
crate takes both under **GPL-3.0-or-later**, as the "or later" of both
licences allows, and as decision 0103 requires of every crate that ports
GNOME; the text is in `LICENSES/GPL-3.0-or-later.txt`.

### Authors

- GNOME Shell: the GNOME Shell developers, as its repository's history and
  `gnome-shell.doap` name them.
- gnome-desktop's wall clock: Colin Walters and the gnome-desktop
  developers, as `gnome-wall-clock.c`'s header names them.

## What atomos changed

- The desktop is told by the compositor over its private protocol
  (`crates/atomos-wayland-protocols/protocols/atomos-desktop-shell-v1.xml`),
  a group applied at its `done` and every value a peer sends bounded,
  where gnome-shell read Mutter's objects in its own process.
- The dock holds every app, then the running windows of no installed app,
  in one fixed order by name, folded by the desktop's one folding; nothing
  is a favourite, pinned or moved.
- The Unity launcher API's progress, count and urgency, which gnome-shell
  does not read, are written from its description, each update accepted
  only for its sender's own app.
- What apps provide the shell -- live items, date-menu entries, search
  results, an app's commands and its actions on files -- is declared by
  their desktop entries and read within its bounds or refused whole
  (decisions 0262, 0329); the live items, the date-menu entries, the
  commands and the file actions are interfaces of atomos's own.
- The calendar's first day of the week is handed in by the caller, the
  clock's period is the desktop's system clock's (decision 0331), and the
  quick settings' sources are each setting's one owner on the buses
  (decisions 0215, 0217); keep awake is a toggle of the shell's own.
- Nothing here draws, translates or reads a clock: the program hands in the
  time, the translations and the apps, and shows what comes back.

## Not taken

None.

## Files

- `gnome-shell:js/ui/calendar.js` -> `src/calendar.rs` -- `Calendar`'s six-week grid, days off and week numbers: the week's first day handed in by the caller (decision 0331)
- `gnome-desktop:libgnome-desktop/gnome-wall-clock.c` -> `src/clock.rs` -- the formats by the settings' four keys, the en space and the ratio sign: the period the desktop's system clock's (decision 0331)
- own -> `src/commands.rs` -- an app's active window's commands as a search provider (decision 0262)
- own -> `src/desktop.rs` -- the client's side of the compositor's private protocol
- `gnome-shell:js/ui/dash.js` -> `src/dock.rs` -- `_redisplay`'s apps, then the running windows without an entry: every app, in one fixed order, no favourites
- `gnome-shell:js/ui/appDisplay.js` -> `src/dock.rs` -- the grid's order by name: the dock's, folded by the desktop's one folding (`atomos_matching::folded`)
- own -> `src/file_action.rs` -- the actions apps offer on files (decision 0329)
- own -> `src/launcher.rs` -- the Unity launcher API, written from its description: gnome-shell has no reader of it
- own -> `src/lib.rs` -- the crate's modules
- `gnome-shell:js/ui/overviewControls.js` -> `src/overview.rs` -- `ControlsManagerLayout`'s distances: each a share of the height below the top bar, as upstream's
- `gnome-shell:js/ui/dash.js` -> `src/overview.rs` -- the dash's icon sizes, `baseIconSizes`: the largest that fits taken
- `gnome-shell:js/ui/workspaceThumbnail.js` -> `src/overview.rs` -- the strip's scale, `MAX_THUMBNAIL_SCALE`: as upstream's
- `gnome-shell:js/ui/search.js` -> `src/provided.rs` -- five results a provider's section, `MAX_LIST_SEARCH_RESULTS_ROWS`: every answer read within its bounds or refused whole
- `gnome-shell:js/ui/remoteSearch.js` -> `src/provided.rs` -- `GetResultMetas`' results read: live items and date-menu entries, atomos's own interfaces, added (decision 0262)
- `gnome-shell:js/ui/quickSettings.js` -> `src/quick_settings.rs` -- `QuickSettingsMenu`'s grid and its one open submenu: an item a variant of one enumeration
- `gnome-shell:js/ui/panel.js` -> `src/quick_settings.rs` -- the grid's columns, `N_QUICK_SETTINGS_COLUMNS`: as upstream's
- `gnome-shell:js/ui/status/system.js` -> `src/quick_settings.rs` -- the system row, the power menu and the battery's icon: an action that cannot be taken shown with why (roadmap M22.377)
- `gnome-shell:js/misc/systemActions.js` -> `src/quick_settings.rs` -- the session manager's actions and their availability: asked of the session manager alone
- `gnome-shell:js/ui/status/volume.js` -> `src/quick_settings.rs` -- the volume's levels, muting, devices and icons: the settings daemon's sound (decision 0215)
- `gnome-shell:js/ui/status/brightness.js` -> `src/quick_settings.rs` -- the brightness slider: the settings daemon's level (decision 0215)
- `gnome-shell:js/ui/status/doNotDisturb.js` -> `src/quick_settings.rs` -- Do Not Disturb: a toggle the notification daemon owns, not a GSettings key
- `gnome-shell:js/ui/slider.js` -> `src/quick_settings.rs` -- the scroll's step, `SLIDER_SCROLL_STEP`: as upstream's
- `gnome-shell:js/ui/search.js` -> `src/search.rs` -- `_isSubSearch`, the terms narrowing the last: every provider kept by its name and path, an answer to a query no longer shown passed over
- `gnome-shell:js/ui/calendar.js` -> `src/text.rs` -- the calendar's messages and translator notes: looked up in the shell's domain
- `gnome-shell:js/ui/dateMenu.js` -> `src/text.rs` -- the date under the weekday and its translator note: looked up in the shell's domain
- `gnome-desktop:libgnome-desktop/gnome-wall-clock.c` -> `src/text.rs` -- the sixteen clock formats and their translator notes: looked up in the shell's domain
- `gnome-shell:js/ui/panel.js` -> `src/workspaces.rs` -- `WorkspaceIndicators` and `WorkspaceDot`, the expansion and the widths: the easing the program's
- `gnome-shell:js/ui/workspaceThumbnail.js` -> `src/workspaces.rs` -- the strip's threshold, `NUM_WORKSPACES_THRESHOLD`: as upstream's with dynamic workspaces
