# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| nautilus | git+https://gitlab.gnome.org/GNOME/nautilus | a471b1be560d7c21fe981bc70e6ad9202ca073f0 | a471b1be560d7c21fe981bc70e6ad9202ca073f0 | GPL-3.0-or-later |
| glib | git+https://gitlab.gnome.org/GNOME/glib | 2.84.4 | 2.84.4 | LGPL-2.1-or-later |

This crate, the model of Files of the atomos Desktop, ports the decisions
of **GNOME Files** (Nautilus, repository
<https://gitlab.gnome.org/GNOME/nautilus>) that need no widget to Rust, and
the parts of GLib and GIO upstream reaches for them. GNOME is named here as
the origin only; the product is "Files" of the atomos Desktop.

Upstream reaches the file system through GIO and gvfs and keeps starred
files in an indexer's database; this crate works on the local file system
through the standard library and `atomos-syscall`, and keeps what it keeps
in files of its own. What it takes from upstream is the behaviour -- how a
folder is listed and sorted, which names are hidden, how a typed location
and a typed name are read, what a copy is called, how operations are
undone, what a search finds and in which order, which files get a
thumbnail -- and upstream's messages, word for word.

## Licence

GNOME Files is licensed GPL-3.0-or-later (`LICENSE`, `meson.build`); the
files below declare GPL-2.0-or-later, GPL-3.0-or-later or
LGPL-2.1-or-later, and GLib, whose parts are ported where named,
LGPL-2.1-or-later. Each lets a port carry it under GPL-3.0-or-later, the
licence of this crate (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

### Copyright

The copyright line of each upstream file's header, as upstream writes it:

- `src/nautilus-directory-async.c`, `src/nautilus-directory.c` and
  `src/nautilus-file.c`: SPDX-FileCopyrightText: 1999, 2000, 2001 Eazel,
  Inc.
- `src/nautilus-location-entry.c`: SPDX-FileCopyrightText: 2000 Eazel,
  Inc.
- `src/nautilus-filename-validator.c`: SPDX-FileCopyrightText: 2016 the
  Nautilus developers.
- `src/nautilus-rename-file-popover.c`: SPDX-FileCopyrightText: 2023 The
  GNOME project contributors.
- `src/nautilus-filename-utilities.c`: SPDX-FileCopyrightText: 2023 The
  GNOME project contributors.
- `src/nautilus-file-operations.c`: SPDX-FileCopyrightText: 1999, 2000
  Free Software Foundation; 2000, 2001 Eazel, Inc.; 2007 Red Hat, Inc.
- `src/nautilus-file-undo-operations.c` and
  `src/nautilus-file-undo-manager.c`: SPDX-FileCopyrightText: 2007-2011
  Amos Brocco; 2010, 2012 Red Hat, Inc.
- `src/nautilus-search-engine-simple.c`: SPDX-FileCopyrightText: 2005 Red
  Hat, Inc.
- `src/nautilus-file-utilities.c` (`nautilus_iterate_directory_recursive`):
  SPDX-FileCopyrightText: 1999, 2000, 2001 Eazel, Inc.
- `src/nautilus-query.c`: SPDX-FileCopyrightText: 2005 Novell, Inc.
- `src/nautilus-search-hit.c`: SPDX-FileCopyrightText: 2012 Red Hat, Inc.
- `src/nautilus-search-engine.c`: SPDX-FileCopyrightText: 2005 Novell,
  Inc.; 2025 The Files contributors.
- `src/nautilus-tag-manager.c`: SPDX-FileCopyrightText: 2017 Alexandru
  Pandelea; 2020 Sam Thursfield.
- `src/nautilus-sidebar.c`: no copyright line; its authors' line names
  Jamie McCracken, Cosimo Cecchi, Federico Mena Quintero and Carlos
  Soriano.
- `src/nautilus-thumbnails.c`: SPDX-FileCopyrightText: 2000, 2001 Eazel,
  Inc.; 2002, 2003 Red Hat, Inc.

GLib's `g_utf8_collate_key_for_filename` (`glib/gunicollate.c`) was ported
here and moved, with the names upstream sorts last, into the leaf crate
`atomos-name-order`, removed on 2026-12-28 (decision 0205, 5.): `order`
sorts by `atomos-matching`'s own order of names, written anew, not
ported, as GLib documents its filename collation, with the names upstream
sorts last.

### Tests

- `test/displayless/test-filename-utilities.c` -> the rows of
  `tests/fixtures/naming/extensions.tsv`, each naming its line.
- `search_hierarchy` of `test/test-utilities.c` (Copyright © 2025 Khalid
  Abu Shawarib), as `test/displayless/test-nautilus-search-engine-simple.c`
  fills it -> `tests/fixtures/search/hierarchy.tsv`.
- `nautilus_filename_for_copy` and `nautilus_filename_for_conflict`'s
  behaviour, row by row -> `tests/fixtures/conflict/names.tsv`.

## What atomos changed

- The file system is reached through the standard library and
  `atomos-syscall`, not GIO and gvfs; every input is bounded.
- Nothing is replaced: a name taken where a file goes is kept free, where
  upstream asks in its conflict dialog; a copy is whole or absent; a name
  is given by `RENAME_NOREPLACE` or the one fallback, a new folder by
  `mkdirat(2)`.
- The starred files are a file of their own, one `file:` URI a line,
  replaced whole, where upstream keeps them in its indexer's `TinySPARQL`
  database.
- The search is the desktop's central search where its index holds the
  folder, and the folder's own crawler where it does not, bounded, matched
  by the desktop's one folding (decision 0205), its words split at
  Unicode's white space (roadmap M22.54).
- The sort is total, by the desktop's one order of names
  (`atomos-matching`).
- A tab's history keeps at most a bounded number of places (R4.6).
- A move is undone to each file's own folder (GNOME issue 828).
- Thumbnails are made by atomos's own confined helper,
  `atomos-files-thumbnailer` (decision 0139), in a protocol of atomos's
  own, a crate of its own, `atomos-files-thumbnailer-interface`.
- Earlier versions of a file are read from the snapshots of its ZFS
  dataset (roadmap M22.23), a feature upstream does not have.

## Not taken

None.

## Files

- own -> `src/command_line.rs`
- `nautilus:src/nautilus-filename-utilities.c` -> `src/conflict.rs` -- `nautilus_filename_for_copy` and `nautilus_filename_for_conflict`, a name kept free beside what a copy would replace: nothing is replaced, the conflict dialog a later slice (D8)
- `nautilus:src/nautilus-file-operations.c` -> `src/conflict.rs` -- `get_unique_target_file`, a copy into its own folder a duplicate: as upstream turns such a copy into one
- `glib:gio/gunixmounts.c` -> `src/drives.rs` -- `g_unix_mount_guess_should_display` and `is_system_fs_type` over the kernel's mount table read by `atomos-mounts`: one reader of its format, no volume monitor
- `nautilus:src/nautilus-sidebar.c` -> `src/drives.rs` -- the drives the sidebar lists, mounted file systems only: unmounting and ejecting are a later row
- `nautilus:src/nautilus-search-engine.c` -> `src/engine.rs` -- which engine searches a folder: the person's search service where its index holds the folder, the walk where not: the desktop's central search (roadmap M22.54)
- own -> `src/lib.rs`
- `nautilus:src/nautilus-directory-async.c` -> `src/listing.rs` -- a folder's entries with the information upstream asks GIO for, read through the standard library: bounded, in the order of the names' bytes
- `nautilus:src/nautilus-directory.c` -> `src/listing.rs` -- a folder's entries and its `.hidden` file, which no special file stands for: never waited on
- `nautilus:src/nautilus-file.c` -> `src/listing.rs` -- the hidden and backup names, taken together as upstream takes them: as upstream
- `nautilus:src/nautilus-location-entry.c` -> `src/location.rs` -- `text_to_location`, with GIO's `g_file_parse_name`, `g_file_resolve_relative_path` and GLib's `g_filename_from_uri` and `g_filename_to_uri` under it, paths made absolute and lexical without asking the file system: two defects fixed (F16), the URI written by `atomos-uri` (decision 0366)
- `nautilus:src/nautilus-filename-validator.c` -> `src/messages.rs` -- a typed name's messages, untranslated: upstream's translations apply unchanged
- `nautilus:src/nautilus-window-slot.c` -> `src/messages.rs` -- the messages of a location that could not be shown, untranslated: upstream's translations apply unchanged
- `nautilus:src/nautilus-filename-validator.c` -> `src/naming.rs` -- a typed name judged, in upstream's order and words: as upstream
- `nautilus:src/nautilus-rename-file-popover.c` -> `src/naming.rs` -- the part of a name a rename selects: as upstream's popover selects it
- `nautilus:src/nautilus-filename-utilities.c` -> `src/naming.rs` -- where a name's extension starts: as upstream
- `nautilus:src/nautilus-window-slot.c` -> `src/navigation.rs` -- the back and forward lists, at most a bounded number of places each, the oldest let go first: memory bounded (R4.6)
- `nautilus:src/nautilus-window.c` -> `src/navigation.rs` -- `NautilusNavigationState`, a tab's places kept whole when it is closed: the kit's one policy of closed tabs
- `nautilus:src/nautilus-file-operations.c` -> `src/operation.rs` -- copy, move, rename, new folder and delete, never replacing anything, a copy whole or absent: F6, F7
- `nautilus:src/nautilus-file.c` -> `src/order.rs` -- `nautilus_file_compare_for_sort`, total, names by the one order of file names: F15, folders by size sorted by name as the model counts no items
- `nautilus:src/nautilus-directory.c` -> `src/reread.rs` -- what its `files-added` and `files-changed` tell a view, said from two readings of the place: a file read again stays the item shown (open-reds row 31)
- `nautilus:src/nautilus-search-engine-simple.c` -> `src/search.rs` -- the crawler, bounded and on one file system: F12, D7
- `nautilus:src/nautilus-file-utilities.c` -> `src/search.rs` -- `nautilus_iterate_directory_recursive`, bounded: F12
- `nautilus:src/nautilus-query.c` -> `src/search.rs` -- the query's words, split at Unicode's white space and folded by the desktop's one folding: decision 0205
- `nautilus:src/nautilus-search-hit.c` -> `src/search.rs` -- the relevance a hit is sorted by: as upstream
- `nautilus:src/nautilus-tag-manager.c` -> `src/starred.rs` -- which files may be starred and stars that follow a move, kept in a file of atomos's own: no indexer (D3)
- `nautilus:src/nautilus-thumbnails.c` -> `src/thumbnail.rs` -- the size by the monitors' scale (`get_thumbnail_scale`), the helper's protocol and client atomos's own: a confined helper of atomos's own (decision 0139)
- `nautilus:src/nautilus-file.c` -> `src/thumbnail.rs` -- `nautilus_file_should_show_thumbnail`, which files get a thumbnail: as upstream
- `glib:gio/glocalfile.c` -> `src/trash.rs` -- `g_local_file_trash` and `get_unique_filename`, the home trash of the freedesktop.org Trash Specification 1.0: home trash only (D4)
- `nautilus:src/nautilus-file-undo-operations.c` -> `src/undo.rs` -- what each operation did and its inverse, a move undone to each file's own folder: GNOME issue 828
- `nautilus:src/nautilus-file-undo-manager.c` -> `src/undo.rs` -- the undo and redo as a bounded stack: F11
- own -> `src/versions.rs` -- earlier versions of a file from the snapshots of its dataset, new in the port (roadmap M22.23)
