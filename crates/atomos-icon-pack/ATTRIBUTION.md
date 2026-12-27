# Attribution

This crate's code is atomos's own. The pack it compiles in,
`data/icons.pack`, is drawn by `cargo xtask build generated icons` from icons of
others: the Adwaita icon theme's symbolic icons and the symbolic icons of
atomos's applications, each crate's as that crate's `ATTRIBUTION.md` names
them.

## The Adwaita icon theme

`theme/` holds the files of the **Adwaita icon theme 48.1** (repository
<https://gitlab.gnome.org/GNOME/adwaita-icon-theme>, the release tarball
<https://download.gnome.org/sources/adwaita-icon-theme/48/adwaita-icon-theme-48.1.tar.xz>,
SHA-256 `cbfe9b86ebcd14b03ba838c49829f7e86a7b132873803b90ac10be7d318a6e12`),
the release Debian 13 ships as `adwaita-icon-theme 48.1-1` and the images
carry: its symbolic icons (`Adwaita/symbolic/`) and its notice (`COPYING`)
with the text of the licence atomos takes (`COPYING_LGPL`), each byte for
byte as the tarball holds it and held to its SHA-256 by
`theme/release.tsv`. The theme is the work of the GNOME Design Team and the
authors its `COPYING` and its tree's `AUTHORS` name.

Upstream licenses the theme under either the GNU Lesser General Public
License, version 3, or the Creative Commons Attribution-Share Alike 3.0
United States License (`COPYING`). atomos takes it under the **LGPL,
version 3** (`LGPL-3.0-only`, `LICENSES/LGPL-3.0-only.txt`), as decision
0103 grants a desktop crate; the Creative Commons licence is not taken.
The pack holds the symbolic icons redrawn as their outlines from these
files, which stay in the tree as their source. A group GNOME's older
exports keep wholly off an icon's canvas draws nothing of it and is left
out; `data/left-out.tsv` names each.

## The applications' icons

The pack holds every symbolic icon under an `icons` directory of an
application's `data/` that the theme does not hold by the same name: the
symbolic app icons and the symbolic icons drawn inside the windows of the
Archive Manager, the Calculator, the Camera, the Clocks, the Console, the
Document Scanner, Files, the Shell, the Sound Recorder, the System
Monitor, the System Settings, the Text Editor and the Weather. Each is under the licence its
crate's `ATTRIBUTION.md` gives it -- upstream GNOME's under the GPL,
version 2 or later, conveyed under the GPL, version 3 or later, as every
port is (decision 0103). An application's full-colour app icon is no part
of the pack: it stays in its application's crate, under the licence that
crate gives it, and is linked by that application alone.

## Licence

The crate is licensed **`GPL-3.0-or-later AND LGPL-3.0-only`**
(`LICENSES/GPL-3.0-or-later.txt`, `LICENSES/LGPL-3.0-only.txt`): the
expression names what the pack holds, the applications' symbolic icons
under the ports' licence and the theme's under the LGPL, version 3. A
program that links the crate is conveyed under the GPL, version 3 or later,
as every port is; the theme's icons in it keep the LGPL, whose source,
`theme/`, is offered with the program, and a person who receives it may
redraw them from there under the LGPL. The software bill of materials of a
program says what that program links.
