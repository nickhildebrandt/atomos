# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| nautilus | git+https://gitlab.gnome.org/GNOME/nautilus | a471b1be560d7c21fe981bc70e6ad9202ca073f0 | a471b1be560d7c21fe981bc70e6ad9202ca073f0 | GPL-3.0-or-later |

This crate, Files of the atomos Desktop, is a port of **GNOME Files**
(Nautilus, <https://apps.gnome.org/Nautilus/>, repository
<https://gitlab.gnome.org/GNOME/nautilus>) to Rust. GNOME is named here as
the origin only; the product is "Files" of the atomos Desktop.

What needs no widget went to the sibling crate `atomos-files-model`, and
the decoding of thumbnails to `atomos-files-thumbnailer`; each carries its
own `ATTRIBUTION.md`.

## Licence

GNOME Files is licensed GPL-3.0-or-later (`LICENSE`, `meson.build`). Most
of its source files declare GPL-2.0-or-later, some GPL-3.0-or-later, and
`nautilus-mime-actions.c`, `nautilus-program-choosing.c` and
`nautilus-file-utilities.c` LGPL-2.1-or-later; each lets a port carry it
under GPL-3.0-or-later, the licence of every crate of the atomos Desktop
(decision 0103). The text is in `LICENSES/GPL-3.0-or-later.txt`.

### Authors, as upstream lists them

- Developers and designers (the about dialog, `src/nautilus-window.c`):
  The GNOME Project.
- Documenters (the same dialog): The GNOME Project, Sun Microsystems.
- The whole, as the same dialog states it: "© 1999 The Files Authors".
- Copyright holders: as the headers of the upstream files this crate
  follows name them, file by file in section "Copyright" below.
- The AppStream metainfo: The GNOME Project, its `<developer>`.
- The application icon: the GNOME Design Team, as the metadata of
  `org.gnome.Nautilus.svg` names it.
- The translations: the translators named in the header of each upstream
  `po/*.po`, of the tree followed and of the latest stable release.

### Copyright

The copyright line of each upstream file's header, as upstream writes it:

- `src/nautilus-application.c`: Copyright 1999, 2000 Red Hat, Inc.; 2000,
  2001 Eazel, Inc.; 2010 Cosimo Cecchi.
- `src/nautilus-window.c`: 1999, 2000, 2004 Red Hat, Inc.; 1999, 2000,
  2001 Eazel, Inc.
- `src/nautilus-window-slot.c`: 2008 Free Software Foundation, Inc.
- `src/nautilus-toolbar.c`: 2011 Red Hat, Inc.
- `src/nautilus-files-view.c`: 1999, 2000 Free Software Foundation; 2000,
  2001 Eazel, Inc.
- `src/nautilus-file-operations.c`: 1999, 2000 Free Software Foundation;
  2000, 2001 Eazel, Inc.; 2007 Red Hat, Inc.
- `src/nautilus-directory.c`: 1999, 2000, 2001 Eazel, Inc.
- `src/nautilus-search-engine.c`: 2005 Novell, Inc.; 2025 The Files
  contributors.
- `src/nautilus-view-item.c`: 2022 The GNOME project contributors.
- `src/nautilus-file.c`: 1999, 2000, 2001 Eazel, Inc.
- `src/nautilus-grid-cell.c` and `src/nautilus-name-cell.c`: 2022 The
  GNOME project contributors.
- `src/nautilus-sidebar.c`: no copyright line; its authors' line names
  Jamie McCracken, Cosimo Cecchi, Federico Mena Quintero and Carlos
  Soriano.
- `src/nautilus-new-folder-dialog.c` and
  `src/nautilus-rename-file-popover.c`: 2023 The GNOME project
  contributors.
- `src/nautilus-mime-actions.c`: 2000, 2001 Eazel, Inc.
- `src/nautilus-thumbnails.c`: 2000, 2001 Eazel, Inc.; 2002, 2003 Red Hat,
  Inc.
- `src/nautilus-file-undo-manager.c`: 2007-2011 Amos Brocco; 2010, 2012
  Red Hat, Inc.
- `src/nautilus-date-utilities.c`: 2023 The GNOME project contributors.

### Other licences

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

### Interface definitions, assets, data and translations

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
  whose messages it keeps by (context, msgid). Where a catalogue of the
  tree followed leaves a message untranslated, the translation of the same
  message -- the same context and msgid, and plural msgid -- is taken from
  the latest stable release of **GNOME Files** (`nautilus-51.2.tar.xz` of
  <https://download.gnome.org/sources/nautilus/51/>, SHA-256
  `11e3784441cd59a4696b47ed458dddaacf5b1b616f71686d6738fdbaa4809db1`),
  whose `po/*.po` are distributed under GNOME Files' licence,
  GPL-3.0-or-later (its `LICENSE`); a fuzzy or partial translation is not
  taken, nor one that gives a label (of 40 characters at most) without an
  access key one (2026-12-22). Of the ten messages upstream's development
  since that release added, which no stable catalogue has, nine are
  written with that release's own identifier of the same place, its
  translations with it (R9.5): the headings of a failed copy, move,
  deletion, move to the trash and new folder, and of a folder copied or
  moved into itself ("Error while copying." and its kin), "_Restore From
  Trash", and the description of the key `default-folder-viewer`; the
  tenth, the description of `default-sort-order`, whose text in that
  release names other values, is listed in `po/untranslated.tsv`.

## What atomos changed

- A file opens in its type's app by D-Bus activation, through the one
  launcher of the desktop (`atomos-activation`, decisions 0238 and 0239):
  the app is no process of Files's, and Files makes no unit, command line
  or environment for it.
- The actions apps declare on files in their desktop entries are offered
  in the context menus and run as the app itself (decision 0329), where
  upstream ran its extensions' code in its own process.
- Thumbnails are made by a confined helper of atomos's own (decision
  0139), a few at a time, off the main thread.
- Renaming is a dialog, not a popover at the item: GTK's list views give
  no item's place to point a popover at (D2).
- Dates are written through GLib's locale formats; atomos links no ICU
  (D9).
- Every read runs off the main thread, a result for a place no longer
  shown is dropped, and a folder shown is watched rather than polled
  (R12.3, R12.4, R22.4); the window's size is the compositor's to keep
  (decision 0361).
- One table of keys builds the accelerators and the shortcuts dialog
  (R7.3); a key of one app's action on files is not Files's.
- The person's search service is the shell's one provider of file names
  (`atomos-search serve`, roadmap M22.48), which hands opening and
  searching to Files by `org.freedesktop.Application.ActivateAction`.
- Earlier versions of a file or folder, from the snapshots of its dataset,
  are a dialog new in the port (roadmap M22.23).
- The porting specification, `docs/desktop/ports/files.md` section 8,
  lists every part not in this slice and why: zoom, bookmarks, the network
  view, properties, batch rename, compression and extraction, the conflict
  dialog and the trash of each mounted file system are later slices or
  rows.

## Not taken

- `nautilus:libnautilus-extension/` -- the extension library: an app runs no plug-in; in its place the actions apps declare in their desktop entries (decision 0329), with no code of theirs in Files
- `nautilus:src/nautilus-shell-search-provider.c` -- the Shell search provider: the person's search service is the desktop shell's one provider of file names (`atomos-search serve`, M22.48), so that the shell shows one section of files
- `nautilus:src/nautilus-file-chooser.c` -- the file chooser portal's back end: the desktop's portal is another row's
- `nautilus:src/nautilus-portal.c` -- the file chooser portal's back end: the desktop's portal is another row's
- `nautilus:src/nautilus-search-engine-localsearch.c` -- the indexer's provider (TinySPARQL, localsearch): full-text search, Search Everywhere and Recent by the indexer; atomos runs no indexer, search is the folder's own crawler
- `nautilus:src/nautilus-search-engine-model.c` -- the loaded folder's provider: the crawler searches the folder shown as well
- `nautilus:src/nautilus-progress-indicator.c` -- the operations indicator: the desktop kit's `operations` (decision 0140)
- `nautilus:src/nautilus-pathbar.c` -- the path bar: the desktop kit's `location::PathBar`, as every app of the desktop has it
- `nautilus:src/nautilus-query-editor.c` -- the search entry: the desktop kit's path bar becomes the search
- `nautilus:data/org.gnome.Nautilus.Source.svg` -- the icon's Inkscape source: the icon is taken as upstream ships it
- `nautilus:docs/` -- the Mallard help: the manual's page replaces it (R23.11)

## Files

- `nautilus:src/nautilus-application.c` -> `src/application.rs` -- the application, its command line and windows, a second start handing its folders to the first: no D-Bus services of its own (§8), the search service's actions served instead (M22.48)
- `nautilus:src/nautilus-window-slot.c` -> `src/browser/imp.rs` -- `NautilusWindowSlot`'s place, items, history and search as a `GObject`'s properties: the tab's view model (R4.2)
- `nautilus:src/nautilus-directory.c` -> `src/browser/imp.rs` -- a folder's items as the browser's list: read off the main thread (R12.4)
- `nautilus:src/nautilus-search-engine.c` -> `src/browser/imp.rs` -- a search's results as the browser's list: the folder's own crawler alone
- `nautilus:src/nautilus-window-slot.c` -> `src/browser/mod.rs` -- what a tab browses, every read off the main thread and cancelled by the next: R12.3, R12.4
- `nautilus:src/nautilus-directory.c` -> `src/browser/mod.rs` -- a folder shown watched and read again a moment after it changes: never polled (R22.4)
- `nautilus:src/nautilus-search-engine.c` -> `src/browser/mod.rs` -- a search of the place shown, its results dropped when the place changes: no indexer (§8)
- own -> `src/file_actions.rs` -- the actions apps declare on files, which replace upstream's extensions' menu providers (decision 0329)
- `nautilus:src/nautilus-date-utilities.c` -> `src/format.rs` -- `date_to_str`'s shape written through GLib's locale formats, the relative words a later row: atomos links no ICU (D9)
- `nautilus:src/nautilus-grid-cell.c` -> `src/grid_cell/imp.rs` -- `nautilus_grid_cell_measure` and `nautilus_grid_cell_size_allocate`: as upstream
- `nautilus:src/nautilus-grid-cell.c` -> `src/grid_cell/mod.rs` -- the grid's cell, as wide as its icon asks: a row's room shared at every width
- `nautilus:src/nautilus-grid-view.c` -> `src/grid_cell/mod.rs` -- `bind_cell`, a cell made for each item by the window's template: GTK's `GtkGridView`
- `nautilus:src/nautilus-file-undo-manager.c` -> `src/history/imp.rs` -- one undo manager for every window as a `GObject`: the model's history's view model (R4.2)
- `nautilus:src/nautilus-file-undo-manager.c` -> `src/history/mod.rs` -- whether an undo or a redo is offered, a property the windows' actions follow: the model's history's view model (R4.2)
- `nautilus:src/nautilus-grid-cell.c` -> `src/icon/imp.rs` -- an item's picture as a widget: its thumbnail once the helper made it
- `nautilus:src/nautilus-name-cell.c` -> `src/icon/imp.rs` -- an item's picture in the list: its thumbnail once the helper made it
- `nautilus:src/nautilus-grid-cell.c` -> `src/icon/mod.rs` -- `nautilus_file_get_icon_paintable`'s picture, the type's icon until a thumbnail is made: atomos's own confined helper (decision 0139)
- `nautilus:src/nautilus-name-cell.c` -> `src/icon/mod.rs` -- the list's picture: as the grid's
- `nautilus:src/nautilus-view-item.c` -> `src/item/imp.rs` -- `NautilusViewItem` as a `GObject`'s properties: the view model a cell binds to (R4.2)
- `nautilus:src/nautilus-file.c` -> `src/item/imp.rs` -- what a file is, as the model's entry says it: no `NautilusFile` cache
- `nautilus:src/nautilus-view-item.c` -> `src/item/mod.rs` -- one item of a view, with what its cell and columns show: as upstream
- `nautilus:src/nautilus-file.c` -> `src/item/mod.rs` -- a file's size, type and date strings, written from the model's entry: no `NautilusFile` cache
- own -> `src/journal.rs`
- `nautilus:src/nautilus-application.c` -> `src/keys.rs` -- the application's accelerators, in one table: the shortcuts dialog is built from it (R7.3)
- `nautilus:src/nautilus-window.c` -> `src/keys.rs` -- the window's accelerators, in one table: the shortcuts dialog is built from it (R7.3)
- `nautilus:src/nautilus-window-slot.c` -> `src/keys.rs` -- the slot's accelerators, in one table: the shortcuts dialog is built from it (R7.3)
- `nautilus:src/nautilus-toolbar.c` -> `src/keys.rs` -- the toolbar's accelerators, in one table: the shortcuts dialog is built from it (R7.3)
- `nautilus:src/nautilus-files-view.c` -> `src/keys.rs` -- the view's accelerators, in one table, Open in Console's key dropped: Files binds only its own actions
- `nautilus:src/resources/ui/shortcuts-dialog.blp` -> `src/keys.rs` -- the shortcuts dialog's sections and titles, built from the table after the kit's common rows: R23.9
- `nautilus:src/nautilus-mime-actions.c` -> `src/launcher.rs` -- a file opened in its type's app by D-Bus activation through the desktop's one launcher, not through GIO: no unit made (F4, decisions 0238 and 0239)
- `nautilus:src/nautilus-program-choosing.c` -> `src/launcher.rs` -- the app launched with the activation token, never a program run by activation ("Run as a Program"): F3, D13
- own -> `src/lib.rs`
- own -> `src/main.rs`
- `nautilus:src/resources/ui/shortcuts-dialog.blp` -> `src/messages.rs` -- the shortcuts dialog's titles in their context, untranslated, beside the program's other messages: upstream's translations apply unchanged
- `nautilus:src/nautilus-new-folder-dialog.c` -> `src/name_dialog/imp.rs` -- the New Folder dialog as a template's subclass, an `AdwDialog`: one way to ask a name (D2)
- `nautilus:src/nautilus-rename-file-popover.c` -> `src/name_dialog/imp.rs` -- the rename asked in the same dialog: GTK's list views give no item's place to point a popover at (D2)
- `nautilus:src/nautilus-new-folder-dialog.c` -> `src/name_dialog/mod.rs` -- a new folder's name, judged against the items listed: never a read of the disk
- `nautilus:src/nautilus-rename-file-popover.c` -> `src/name_dialog/mod.rs` -- a file's new name in a dialog rather than a popover: D2
- `nautilus:src/nautilus-sidebar.c` -> `src/places.rs` -- the sidebar's places and drives mounted, on the kit's sidebar: Other Locations, bookmarks and the network later rows (M22.23)
- `nautilus:data/org.gnome.nautilus.gschema.xml` -> `src/settings.rs` -- the keys this slice reads, a View Option written the moment it changes, the window's size not: R8.3, decision 0361
- `nautilus:src/nautilus-window-slot.c` -> `src/slot/imp.rs` -- `NautilusWindowSlot` as a template's subclass: the tab's widgets bound to its browser (R4.2)
- `nautilus:src/nautilus-files-view.c` -> `src/slot/imp.rs` -- the view's parts, its grid or list and its pages of no items: GTK's list views
- `nautilus:src/nautilus-window-slot.c` -> `src/slot/mod.rs` -- a tab with its own place, history and search, which keeps them while not selected: as upstream's slots
- `nautilus:src/nautilus-files-view.c` -> `src/slot/mod.rs` -- the tab's items and its page that says why there are none, what is done to them the window's: one place for the actions (R7.2)
- `nautilus:src/nautilus-thumbnails.c` -> `src/thumbnails.rs` -- the thumbnails asked a few at a time, of atomos's own confined helper rather than gnome-desktop's thumbnailers in bubblewrap: decision 0139
- own -> `src/versions_dialog/imp.rs` -- the versions dialog, new in the port (roadmap M22.23)
- own -> `src/versions_dialog/mod.rs` -- the versions dialog, new in the port (roadmap M22.23)
- `nautilus:src/nautilus-window.c` -> `src/window/actions.rs` -- the `win.*` actions, installed on the window's class: R7.2
- `nautilus:src/nautilus-window-slot.c` -> `src/window/actions.rs` -- the `slot.*` actions, on the window acting on its selected tab: R7.2
- `nautilus:src/nautilus-toolbar.c` -> `src/window/actions.rs` -- the `toolbar.*` actions, on the window: R7.2
- `nautilus:src/nautilus-files-view.c` -> `src/window/actions.rs` -- the `view.*` actions, on the window acting on its selected tab: R7.2
- `nautilus:src/nautilus-window.c` -> `src/window/imp.rs` -- `NautilusWindow` as a template's subclass, its sidebar, path bar and tabs: the kit's sidebar and path bar (K9, R2.3)
- `nautilus:src/nautilus-window-slot.c` -> `src/window/imp.rs` -- the slot's actions on the window: one place for the actions (R7.2)
- `nautilus:src/nautilus-toolbar.c` -> `src/window/imp.rs` -- the header's buttons and menus, part of the window's template: the kit's path bar in the content header
- `nautilus:src/nautilus-files-view.c` -> `src/window/imp.rs` -- the view's actions on the window: one place for the actions (R7.2)
- `nautilus:src/nautilus-window.c` -> `src/window/mod.rs` -- Files's window, the header and the actions following the selected tab: the tabs by R23.3
- `nautilus:src/nautilus-window-slot.c` -> `src/window/mod.rs` -- the tabs, each a slot: the tabs by R23.3
- `nautilus:src/nautilus-toolbar.c` -> `src/window/mod.rs` -- the header bar: the kit's path bar becomes the search
- `nautilus:src/nautilus-files-view.c` -> `src/window/mod.rs` -- what the person does to the items: the window's, on its selected tab
- `nautilus:src/nautilus-files-view.c` -> `src/window/work.rs` -- copy, cut and paste, trash and restore, rename, new folder, star, undo and redo, each an operation of the kit's run off the main thread: R23.5, decision 0140
- `nautilus:src/nautilus-file-operations.c` -> `src/window/work.rs` -- the operations run by the model, nothing replaced: F6, F7
- `nautilus:src/nautilus-clipboard.c` -> `src/window/work.rs` -- `x-special/gnome-copied-files`, written beside a `GdkFileList`: other programs paste what Files copied
