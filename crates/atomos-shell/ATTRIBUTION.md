# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 9f080c5995282071e9c42c5e1e44ff40330c0cde | 9f080c5995282071e9c42c5e1e44ff40330c0cde | GPL-2.0-or-later |
| gnome-desktop | git+https://gitlab.gnome.org/GNOME/gnome-desktop | 44.1 | 44.1 | LGPL-2.0-or-later |

This crate, the shell of the atomos Desktop -- its top bar, overview and
window switcher -- is a port of **GNOME Shell** to Rust and GTK 4: the
behaviour and look of its `main` branch at commit `9f080c59`
(<https://gitlab.gnome.org/GNOME/gnome-shell>), checked against **48.7**,
the version Debian 13 ships. Its clock's formats are **gnome-desktop
44.1**'s `GnomeWallClock` (`libgnome-desktop/gnome-wall-clock.c`). GNOME is
named here as the origin only; the product is the shell of the atomos
Desktop.

What is ported, file by file, is in `docs/desktop/ports/shell.md`:
`js/ui/panel.js`, `dateMenu.js`, `calendar.js`, `overviewControls.js`,
`workspacesView.js`, `windowPreview.js`, `search.js`, `dash.js`,
`appDisplay.js`, `switcherPopup.js` and `altTab.js`, and the values of
`data/theme/gnome-shell-sass/` (`_colors.scss`, `_default-colors.scss`,
`_palette.scss`, `_drawing.scss`, `_common.scss` and the widgets' files),
which `data/style.css` cites line by line.

## Authors

- GNOME Shell: the GNOME Shell developers, as its repository's history and
  `gnome-shell.doap` name them. Its JavaScript files carry no copyright
  lines of their own.
- gnome-desktop's wall clock: Colin Walters and the gnome-desktop
  developers, as `gnome-wall-clock.c`'s header names them.
- The translations under `po/`: the translators named in the header of each
  upstream catalogue -- gnome-shell's and gnome-desktop's, as Debian 13's
  `gnome-shell-common` 48.7 and `libgnome-desktop-4-2t64` 44.1 install them
  compiled -- merged into this crate's template. Their e-mail addresses are
  left out.

## Licence

GNOME Shell is licensed GPL-2.0-or-later (`COPYING`, `meson.build`).
`gnome-wall-clock.c` and gnome-desktop's catalogues are LGPL-2.0-or-later
(`COPYING.LIB`), which allows its code to be conveyed under the GPL. This
crate takes all of it under **GPL-3.0-or-later**, as the "or later" of both
licences allows, and as decision 0103 requires of every crate that ports
GNOME; the text is in `LICENSES/GPL-3.0-or-later.txt`.

The icons the tests' fixture desktop entries name (`folder`, `computer`,
`input-gaming` and their like) are the system's Adwaita icon theme's, read
where it is installed; the crate carries no icon file.
