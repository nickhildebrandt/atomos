# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 9f080c5995282071e9c42c5e1e44ff40330c0cde | 9f080c5995282071e9c42c5e1e44ff40330c0cde | GPL-2.0-or-later |
| gnome-desktop | git+https://gitlab.gnome.org/GNOME/gnome-desktop | 44.1 | 44.1 | LGPL-2.0-or-later |

This crate, the engine of the atomos Desktop's shell -- its state without a
screen -- ports the state and arithmetic of **GNOME Shell**'s top bar,
overview, dock and window switcher to Rust: `main` at commit `9f080c59`
(<https://gitlab.gnome.org/GNOME/gnome-shell>), checked against **48.7**.
The clock's sixteen formats and their translator notes are **gnome-desktop
44.1**'s `GnomeWallClock` (`libgnome-desktop/gnome-wall-clock.c`). GNOME is
named here as the origin only.

Ported, by module:

- `calendar`: `js/ui/calendar.js` -- the six-week grid from the first day
  of the week the caller gives it (the shell reads the locale's from the C
  library through the kit, as gnome-shell's `shell_util_get_week_start`
  does; decision 0331), the days off (`calendar-no-work`), the ISO week of
  each row's Thursday, the headings.
- `clock`: `gnome-wall-clock.c` -- the formats by the settings' four keys,
  the en space and the ratio sign; the period the clock ticks on is the
  desktop's system clock's (`atomos-system-clock`, decision 0331).
- `dock`: `js/ui/dash.js` and `js/ui/appFavorites.js` -- the favourites
  first, then the other apps, then the running windows without an entry.
- `launcher`: nothing of gnome-shell's, which reads no launcher entries:
  the Unity launcher API (`com.canonical.Unity.LauncherEntry.Update`) as
  GNOME's apps send it, written from its description.
- `workspaces`: `js/ui/panel.js`'s `WorkspaceIndicators` and
  `WorkspaceDot` in the Activities button -- the expansion and the widths;
  `js/ui/workspaceThumbnail.js`'s threshold for showing the strip.
- `text`: the messages of the above, with their upstream contexts and
  translator notes.
- `provided`: `js/ui/search.js` -- a provider's terms narrowing the last
  (`_isSubSearch`), five results a provider's section
  (`MAX_LIST_SEARCH_RESULTS_ROWS`) -- and `js/ui/remoteSearch.js`'s
  reading of `GetResultMetas`; the live items and the date menu's entries,
  read within their bounds, are atomos's own (decision 0262).
- `desktop`: the client's half of the compositor's private protocol
  (`crates/atomos-wayland-protocols/protocols/atomos-shell-v1.xml`), atomos's own.

## Authors

- GNOME Shell: the GNOME Shell developers, as its repository's history and
  `gnome-shell.doap` name them.
- gnome-desktop's wall clock: Colin Walters and the gnome-desktop
  developers, as `gnome-wall-clock.c`'s header names them.

## Licence

GNOME Shell is licensed GPL-2.0-or-later; `gnome-wall-clock.c` is
LGPL-2.0-or-later, which allows its code to be conveyed under the GPL. This
crate takes both under **GPL-3.0-or-later**, as the "or later" of both
licences allows, and as decision 0103 requires of every crate that ports
GNOME; the text is in `LICENSES/GPL-3.0-or-later.txt`.
