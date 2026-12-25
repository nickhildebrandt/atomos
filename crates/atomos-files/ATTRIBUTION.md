# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| nautilus | git+https://gitlab.gnome.org/GNOME/nautilus | a471b1be560d7c21fe981bc70e6ad9202ca073f0 | a471b1be560d7c21fe981bc70e6ad9202ca073f0 | GPL-3.0-or-later |

This crate, Files of the atomos Desktop, is a port of **GNOME Files
52.alpha** (Nautilus, <https://apps.gnome.org/Nautilus/>, repository
<https://gitlab.gnome.org/GNOME/nautilus>, main at commit `a471b1be`) to
Rust. GNOME is named here as the origin only; the product is "Files" of the
atomos Desktop.

## Authors, as upstream lists them

- Developers and designers (the about dialog, `src/nautilus-window.c`):
  The GNOME Project.
- Documenters (the same dialog): The GNOME Project, Sun Microsystems.
- The whole, as the same dialog states it: "© 1999 The Files Authors".
- Copyright holders: as the headers of the upstream files this crate
  follows name them, file by file in section "What was taken".
- The AppStream metainfo: The GNOME Project, its `<developer>`.
- The application icon: the GNOME Design Team, as the metadata of
  `org.gnome.Nautilus.svg` names it.
- The translations: the translators named in the header of each upstream
  `po/*.po`, of 52.alpha and of 51.2.

## Licence

GNOME Files is licensed GPL-3.0-or-later (`LICENSE`, `meson.build`). Most
of its source files declare GPL-2.0-or-later, some GPL-3.0-or-later, and
`nautilus-mime-actions.c`, `nautilus-program-choosing.c` and
`nautilus-file-utilities.c` LGPL-2.1-or-later; each lets a port carry it
under GPL-3.0-or-later, the licence of every crate of the atomos Desktop
(decision 0103). The text is in `LICENSES/GPL-3.0-or-later.txt`.

Files under another licence than the crate's:

- `data/de.ts13.atomos.Files.metainfo.xml.in`: CC0-1.0, as upstream's
  `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).
- `data/icons/hicolor/scalable/apps/de.ts13.atomos.Files.svg`:
  CC-BY-SA-4.0, as the Creative Commons metadata inside the file declares;
  taken unchanged but for its name and a comment naming its origin.
  Creative Commons declares CC-BY-SA-4.0 one-way compatible with the GPL,
  version 3, alone, so the program it ships with is conveyed under
  GPL-3.0-only (CONTRIBUTING §11); the deps stage does not compute the
  licence of a file inside a crate yet, so this file says it.

`data/icons/hicolor/symbolic/apps/de.ts13.atomos.Files-symbolic.svg`
carries no licence of its own in upstream's tree (its metadata names only
the GNOME Symbolic Icon Theme) and is therefore taken under the project's
GPL-3.0-or-later, unchanged but for its name and a comment naming its
origin.

## What was taken

- **Code**: the application in `src/*.c`, ported to Rust in `src/`, each
  module naming in its documentation the upstream files it follows:
  - `src/nautilus-application.c` (Copyright 1999, 2000 Red Hat, Inc.;
    2000, 2001 Eazel, Inc.; 2010 Cosimo Cecchi) -> `application`;
  - `src/nautilus-window.c` (1999, 2000, 2004 Red Hat, Inc.; 1999, 2000,
    2001 Eazel, Inc.), `src/nautilus-window-slot.c` (2008 Free Software
    Foundation, Inc.), `src/nautilus-toolbar.c` (2011 Red Hat, Inc.) and
    `src/nautilus-files-view.c` (1999, 2000 Free Software Foundation;
    2000, 2001 Eazel, Inc.) -> `window` (`mod.rs`, `imp.rs`, `actions.rs`);
  - `src/nautilus-files-view.c` and `src/nautilus-file-operations.c`
    (1999, 2000 Free Software Foundation; 2000, 2001 Eazel, Inc.; 2007 Red
    Hat, Inc.) -> `window/work.rs`;
  - `src/nautilus-window-slot.c`, `src/nautilus-directory.c` (1999, 2000,
    2001 Eazel, Inc.) and `src/nautilus-search-engine.c` (2005 Novell,
    Inc.; 2025 The Files contributors) -> `browser`;
  - `src/nautilus-view-item.c` (2022 The GNOME project contributors) and
    `src/nautilus-file.c` (1999, 2000, 2001 Eazel, Inc.) -> `item`;
  - `src/nautilus-grid-cell.c` and `src/nautilus-name-cell.c` (2022 The
    GNOME project contributors) -> `icon`;
  - `src/nautilus-sidebar.c` (no copyright line; its authors' line names
    Jamie McCracken, Cosimo Cecchi, Federico Mena Quintero and Carlos
    Soriano) -> `places`;
  - `src/nautilus-new-folder-dialog.c` and
    `src/nautilus-rename-file-popover.c` (2023 The GNOME project
    contributors) -> `name_dialog`;
  - `src/nautilus-mime-actions.c` (2000, 2001 Eazel, Inc.) -> `launcher`;
  - `src/nautilus-shell-search-provider.c` (2012 Red Hat, Inc.) and GNOME
    Shell's `data/dbus-interfaces/org.gnome.Shell.SearchProvider2.xml`
    -> `search_provider`;
  - `src/nautilus-thumbnails.c` (2000, 2001 Eazel, Inc.; 2002, 2003 Red
    Hat, Inc.) -> `thumbnails`;
  - `src/nautilus-file-undo-manager.c` (2007-2011 Amos Brocco; 2010, 2012
    Red Hat, Inc.) -> `history`;
  - `src/nautilus-date-utilities.c` (2023 The GNOME project contributors)
    -> `format`;
  - the accelerators of `src/nautilus-application.c`,
    `src/nautilus-window.c`, `src/nautilus-window-slot.c`,
    `src/nautilus-toolbar.c` and `src/nautilus-files-view.c`, and
    `src/resources/ui/shortcuts-dialog.blp` -> `keys`;
  - the messages of `src/*.c` and `shortcuts-dialog.blp` -> `messages`;
  - `data/org.gnome.nautilus.gschema.xml` -> `settings`.

  What needs no widget went to the sibling crate `atomos-files-model`,
  and the decoding of thumbnails to `atomos-files-thumbnailer`; each
  carries its own `ATTRIBUTION.md`.
- **Interface definitions**: `src/resources/ui/nautilus-window.blp`,
  `nautilus-toolbar.blp`, `nautilus-view-controls.blp`,
  `nautilus-files-view.blp`, `nautilus-grid-cell.blp`,
  `nautilus-name-cell.blp` and the menus of
  `src/resources/menu/nautilus-toolbar-view-menu.ui` and
  `nautilus-files-view-context-menus.ui` -> `data/ui/window.ui`;
  `nautilus-new-folder-dialog.blp` and `nautilus-rename-file-popover.blp`
  -> `data/ui/name_dialog.ui`; rewritten as GtkBuilder XML for GTK 4.18
  and libadwaita 1.7.
- **Assets**: the grid's cell from `src/resources/style.css` in
  `data/style.css`; the app icons `org.gnome.Nautilus.svg` and
  `org.gnome.Nautilus-symbolic.svg` of upstream's `data/icons/`, copied
  to `data/icons/` under the app's id.
- **Data**: the settings schema, the keys this slice reads with upstream's
  summaries and descriptions; the desktop entry
  (`data/org.gnome.Nautilus.desktop.in.in`) and the AppStream metainfo
  (`data/org.gnome.Nautilus.metainfo.xml.in.in`), in `data/`.
- **Translations**: upstream's `po/*.po`, imported into this crate's `po/`,
  whose messages it keeps by (context, msgid). Where a catalogue of
  52.alpha leaves a message untranslated, the translation of the same
  message -- the same context and msgid, and plural msgid -- is taken from
  the latest stable release, **GNOME Files 51.2** (`nautilus-51.2.tar.xz`
  of <https://download.gnome.org/sources/nautilus/51/>, SHA-256
  `11e3784441cd59a4696b47ed458dddaacf5b1b616f71686d6738fdbaa4809db1`),
  whose `po/*.po` are distributed under GNOME Files' licence,
  GPL-3.0-or-later (its `LICENSE`); a fuzzy or partial translation is not
  taken, nor one that gives a label (of 40 characters at most) without an
  access key one (2026-12-22). Of the ten messages GNOME 52's development
  added, which no stable catalogue has, nine are written with 51.2's own
  identifier of the same place, its translations with it (R9.5): the
  headings of a failed copy, move, deletion, move to the trash and new
  folder, and of a folder copied or moved into itself ("Error while
  copying." and its kin), "_Restore From Trash", and the description of
  the key `default-folder-viewer`; the tenth, the description of
  `default-sort-order`, whose 51.2 text names other values, is listed in
  `po/untranslated.tsv`.

## What was left out

The porting specification, `docs/desktop/ports/files.md` section 8, lists
every part not in this slice and why: tabs, zoom, bookmarks, the network
view and gvfs, the indexer and its search, extensions, the D-Bus services
(`org.freedesktop.FileManager1`, `org.gnome.Nautilus.FileOperations2`, the
Shell search provider), the file chooser portal's back end, the autorun
helper, properties, batch rename, compression and extraction, the
conflict dialog, the Devel icon, the icon's Inkscape source
(`data/org.gnome.Nautilus.Source.svg`), the Mallard help and the release
history.
