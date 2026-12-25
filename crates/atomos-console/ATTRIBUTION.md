# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| console | git+https://gitlab.gnome.org/GNOME/console | 51.0 | 51.0 | GPL-3.0-or-later |

This crate, the Console of the atomos Desktop, is a port of **GNOME
Console** (kgx) **51.0** (repository
<https://gitlab.gnome.org/GNOME/console>) to Rust. GNOME is named here as
the origin only; the product is "Console" of the atomos Desktop.

## Authors, as upstream lists them

- Developer (the about dialog, `src/kgx-about.c`): Zander Brown.
- Copyright, as the dialog states it: 2019-2026 Zander Brown; the headers
  of `src/*.c` name Zander Brown for every year from 2019.
- The translations: the translators named in the header of each upstream
  `po/*.po`.

The about dialog (the kit's) credits upstream's developer as upstream's
own dialog lists him, without his address, and names upstream's copyright
and licence and the port's.

## Licence

GNOME Console is licensed GPL-3.0-or-later (`COPYING`, `meson.build`).
This crate is GPL-3.0-or-later, as every port of the atomos Desktop is
(decision 0103); the text is in `LICENSES/GPL-3.0-or-later.txt`.

Files under another licence than the crate's:

- `data/de.ts13.atomos.Console.metainfo.xml.in`: CC0-1.0, as upstream's
  `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).

The icons -- the app's two (`data/org.gnome.Console.svg` and
`-symbolic.svg`) and the status icons (`src/icons/scalable/status/`) --
carry no licence of their own in upstream's tree and are therefore taken
under upstream's GPL-3.0-or-later.

## What was taken

- **Code**: the application, the window and its pages, the tab, the
  terminal's links, context menu, clipboard and zoom, the close and paste
  dialogs and the preferences (`src/kgx-*.c`, `src/preferences/`), ported
  to Rust in `src/`; what decides without GTK or VTE -- titles, working
  directories, links, the status of a session's processes, the zoom's
  steps, the paste's question, the drop's quoting, the search's pattern
  and the command line's filter -- in the sibling crate
  `atomos-console-model`, which carries its own `ATTRIBUTION.md`.
- **Interface definitions**: `src/kgx-window.ui`, `src/kgx-pages.ui`,
  `src/kgx-tab.ui`, `src/kgx-terminal.ui` and
  `src/preferences/kgx-preferences-window.ui`, converted to
  `data/ui/window.ui`, `tab.ui` and `preferences.ui`.
- **Data**: the settings schema (`data/org.gnome.Console.gschema.xml.in`,
  its keys renamed into `de.ts13.atomos.Console`), the desktop entry and
  the metainfo, the stylesheet's header colours and bell (`src/style.css`),
  the palette (`src/kgx-livery-manager.c`'s "Console" livery), the icons.
- **Translations**: upstream's `po/*.po`, taken over by context and
  identifier into `po/`.

## What was not taken

The theme switcher, the liveries and the translucent background (no app of
the atomos Desktop has a colour scheme of its own, R23.10); the proxy
variables; libgtop and the poll of every process on the system (the host's
service inspects the shell's own unit); the "Command completed"
notification; the size overlay; the error details dialog; the font picker
(GTK's font dialog in its place); `--set-shell`, `--set-scrollback`,
`--wait`, `--about` and positional directories.
`docs/desktop/ports/console.md` says why for each.
