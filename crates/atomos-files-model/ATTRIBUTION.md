# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| nautilus | git+https://gitlab.gnome.org/GNOME/nautilus | a471b1be560d7c21fe981bc70e6ad9202ca073f0 | a471b1be560d7c21fe981bc70e6ad9202ca073f0 | GPL-3.0-or-later |
| glib | git+https://gitlab.gnome.org/GNOME/glib | 2.84.4 | 2.84.4 | LGPL-2.1-or-later |

This crate, the model of Files of the atomos Desktop, ports the decisions
of **GNOME Files 52.alpha** (Nautilus, repository
<https://gitlab.gnome.org/GNOME/nautilus>, main at commit `a471b1be`) that
need no widget to Rust, and the parts of GLib and GIO upstream reaches for
them. GNOME is named here as the origin only; the product is "Files" of
the atomos Desktop.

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

## What was ported, file by file

One line per upstream file: the file, the copyright line of its header as
upstream writes it, and the modules it became.

- `src/nautilus-directory-async.c`, `src/nautilus-directory.c` and
  `src/nautilus-file.c` (SPDX-FileCopyrightText: 1999, 2000, 2001 Eazel,
  Inc.) -> `listing` (a folder's entries) and `hidden` (the hidden and
  backup names, and a folder's `.hidden` list as GIO's
  `read_hidden_file` of `gio/glocalfileinfo.c` reads it, from memory:
  GLib's source could not be read where this was written);
  `src/nautilus-file.c` also -> `order`
  (`nautilus_file_compare_for_sort`) and `thumbnail`
  (`nautilus_file_should_show_thumbnail`); `src/nautilus-directory.c`
  also -> `reread` (what its `files-added` and `files-changed` tell a
  view: a file read again stays the item shown).
- GLib's `g_utf8_collate_key_for_filename` (`glib/gunicollate.c`) was
  ported here and moved, with the names upstream sorts last, into the
  leaf crate `atomos-name-order`, removed on 2026-12-28 (decision 0205,
  5.): `order` sorts by `atomos-matching`'s own order of names, written
  anew, not ported, as GLib documents its filename collation, with the
  names upstream sorts last.
- `src/nautilus-location-entry.c` (SPDX-FileCopyrightText: 2000 Eazel,
  Inc.), with GIO's `g_file_parse_name`, `g_file_resolve_relative_path`
  and GLib's `g_filename_from_uri` and `g_filename_to_uri` -> `location`.
- `src/nautilus-filename-validator.c` (SPDX-FileCopyrightText: 2016 the
  Nautilus developers) and `src/nautilus-rename-file-popover.c`
  (SPDX-FileCopyrightText: 2023 The GNOME project contributors) ->
  `naming` (`judge`, `stem`).
- `src/nautilus-filename-utilities.c` (SPDX-FileCopyrightText: 2023 The
  GNOME project contributors) -> `naming` (`extension_start`) and
  `conflict` (`nautilus_filename_for_copy`,
  `nautilus_filename_for_conflict`).
- `src/nautilus-file-operations.c` (SPDX-FileCopyrightText: 1999, 2000
  Free Software Foundation; 2000, 2001 Eazel, Inc.; 2007 Red Hat, Inc.)
  -> `operation` (copy, move, rename, new folder, delete) and `conflict`
  (`get_unique_target_file`).
- GIO's `g_local_file_trash` and `get_unique_filename`
  (`gio/glocalfile.c`), and the freedesktop.org Trash Specification 1.0
  -> `trash`.
- `src/nautilus-file-undo-operations.c` and
  `src/nautilus-file-undo-manager.c` (SPDX-FileCopyrightText: 2007-2011
  Amos Brocco; 2010, 2012 Red Hat, Inc.) -> `undo`.
- `src/nautilus-search-engine-simple.c` (SPDX-FileCopyrightText: 2005 Red
  Hat, Inc.), `nautilus_iterate_directory_recursive` of
  `src/nautilus-file-utilities.c` (SPDX-FileCopyrightText: 1999, 2000,
  2001 Eazel, Inc.), `src/nautilus-query.c` (SPDX-FileCopyrightText: 2005
  Novell, Inc.) and `src/nautilus-search-hit.c` (SPDX-FileCopyrightText:
  2012 Red Hat, Inc.) -> `search`.
- `src/nautilus-search-engine.c` (SPDX-FileCopyrightText: 2005 Novell,
  Inc.; 2025 The Files contributors) -> `engine` (which engine searches
  a folder: the index where it holds the folder, the walk where not).
- `src/nautilus-tag-manager.c` (SPDX-FileCopyrightText: 2017 Alexandru
  Pandelea; 2020 Sam Thursfield) -> `starred` (which files may be starred,
  stars that follow a move).
- GIO's `g_unix_mount_guess_should_display` and `is_system_fs_type`
  (`gio/gunixmounts.c`), as `src/nautilus-sidebar.c` (no copyright line;
  its authors' line names Jamie McCracken, Cosimo Cecchi, Federico Mena
  Quintero and Carlos Soriano) asks them through its volume monitor ->
  `drives`.
- `src/nautilus-thumbnails.c` (SPDX-FileCopyrightText: 2000, 2001 Eazel,
  Inc.; 2002, 2003 Red Hat, Inc.) -> `thumbnail` (the size by the
  monitors' scale, `get_thumbnail_scale`); the helper's client is
  atomos's own, and so is the protocol, a crate of its own,
  `atomos-files-thumbnailer-interface` (decision 0139).
- The messages of the files above -> `messages` and the modules' own
  message constants, each upstream's msgid and msgctxt byte for byte.

## Tests

- `test/displayless/test-filename-utilities.c` (GNOME Files 52.alpha) ->
  the rows of `tests/fixtures/naming/extensions.tsv`, each naming its line.
- `search_hierarchy` of `test/test-utilities.c` (Copyright © 2025 Khalid
  Abu Shawarib), as `test/displayless/test-nautilus-search-engine-simple.c`
  fills it -> `tests/fixtures/search/hierarchy.tsv`.
- `nautilus_filename_for_copy` and `nautilus_filename_for_conflict`'s
  behaviour, row by row -> `tests/fixtures/conflict/names.tsv`.
