# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-text-editor | git+https://gitlab.gnome.org/GNOME/gnome-text-editor | 51.0 | 51.0 | GPL-3.0-or-later |

This crate, the model of the Text Editor of the atomos Desktop, ports the
parts of **GNOME Text Editor 51.0** (repository
<https://gitlab.gnome.org/GNOME/gnome-text-editor>) that need no toolkit to
Rust, and replaces the C library libeditorconfig that upstream links. GNOME
is named here as the origin only; the product is "Text Editor" of the atomos
Desktop.

## Licence

GNOME Text Editor is licensed GPL-3.0-or-later (`COPYING`, `meson.build`).
This crate is GPL-3.0-or-later accordingly; the text is in
`LICENSES/GPL-3.0-or-later.txt`.

`src/modelines/modeline-parser.c` is licensed GPL-2.0-or-later, which its
"or later" lets this port carry under GPL-3.0-or-later.

Two parts are ported from libraries upstream links, each licensed
LGPL-2.1-or-later, which lets a port carry them under the GPL (LGPL-2.1
section 3):

- Pango's word starts and ends, `default_break` (`pango/break.c`) ->
  `statistics`.
- GLib's path joining, `g_build_path_va` (`glib/gfileutils.c`) -> `path`.

The table of `statistics::categories`, `src/statistics/categories/table.rs`,
classes every character as GLib's `g_unichar_type` (`glib/guniprop.c`)
does for Pango's word starts, and names the separators `g_unichar_isspace`
counts as white space, of the tree's one version of Unicode, 18.0.0
(decision 0205): it is generated from the Unicode Character Database's
`DerivedGeneralCategory.txt` that `atomos-terminal-text` holds, by the lint
stage's generator (`atomos_conformance::character_database`) -- data of
Unicode's, licensed under the Unicode License v3 (SPDX `Unicode-3.0`), whose
notice this file carries, under "Unicode's data" below.

Not ported (2026-12-21, decision 0205): GtkSourceView's fuzzy match and
GLib's case folding, which the open popover's search was matched by until
then. The search matches by the desktop's one matching, `atomos-matching`
(Apache-2.0, atomos's own); only upstream's two keywords and its stable
order are taken, into `search`.

Not ported: Git's own matching of `.gitignore` files (`dir.c`,
`wildmatch.c`, GPL-2.0-only). The `gitignore` module is atomos's own,
written from the gitignore(5) manual page of Git 2.47 and from the
behaviour of `git check-ignore`, which the tests ask as their oracle; no
Git code is taken (the owner, 2026-12-20: "no Git at all").

Files under another licence than the crate's:

- `tests/fixtures/editorconfig/core/`: the EditorConfig core test suite,
  BSD-2-Clause, its licence beside it in `LICENSE.txt`.

## What was ported, file by file

One line per upstream file: the file, the copyright line of its header as
upstream writes it, and the modules it became.

- `src/editor-application.c` and `src/main.c` (Copyright 2020 Christian
  Hergert) -> `arguments`, `position` (the command line's `+line:column`).
- `src/editor-page-actions.c` (Copyright 2020 Christian Hergert) ->
  `position` (the go-to-line bar's text).
- `src/defaults/editor-page-defaults.c` (Copyright 2020 Christian Hergert)
  -> `defaults`.
- `src/editor-page-settings.c`, `src/editor-page-gsettings.c` and
  `src/editor-page-settings-provider.h` (Copyright 2020 Christian Hergert)
  -> `settings`.
- `src/modelines/modeline-parser.c` (Copyright 2005-2007 - Steve
  Frécinaux) and `src/modelines/editor-modeline-settings-provider.c`
  (Copyright 2020 Christian Hergert) -> `modeline`.
- `src/editorconfig/editor-page-editorconfig.c` (Copyright 2020 Christian
  Hergert) -> `editorconfig`; libeditorconfig itself is not ported but
  replaced, after the EditorConfig specification 0.17.2
  (<https://spec.editorconfig.org/>, its repository at commit `f5805131`):
  `editorconfig`, `editorconfig::glob`.
- `src/editor-document.c` (Copyright 2020-2023 Christian Hergert) ->
  `title`, and the drafts' and the metadata's part of `session`.
- `src/editor-session.c` (Copyright 2020 Christian Hergert),
  `src/editor-sidebar-model.c` (Copyright 2020-2023 Christian Hergert) and
  `src/editor-sidebar-item.c` (Copyright 2020 Christian Hergert) ->
  `session`.
- `src/editor-search-model.c` (Copyright 2025 Christian Hergert) and the
  matching of `src/editor-sidebar-item.c` -> `search`.
- `src/editor-path.c` (Copyright 2020 Christian Hergert) -> `path`.
- `src/editor-document-statistics.c` (Copyright 2025 Christian Hergert) and
  `src/line-reader-private.h` (Copyright 2015-2023 Christian Hergert) ->
  `statistics`.

Upstream has no test suite of its own. The tests hold the modules to
upstream's behaviour, read from its code; oracle tests hold them to
Debian's GLib and Pango themselves; and
`tests/editorconfig.rs` runs the EditorConfig core test suite
(<https://github.com/editorconfig/editorconfig-core-test>, commit
`895b3a65`; Copyright (c) 2011-2018 EditorConfig Team), its cases kept in
`tests/fixtures/editorconfig/core/` and listed in
`tests/fixtures/editorconfig/core.tsv`.

## What was left out

- libeditorconfig: its C code is not taken; the crate reads `.editorconfig`
  files itself, after the specification.
- The GVariant session file `session.gvariant` and the GIO metadata upstream
  kept beside it: the session is one JSON document (`session`), and no
  compatibility with upstream's files is kept.

## Unicode's data

The Unicode Character Database is licensed under the Unicode License v3
(SPDX `Unicode-3.0`). Its notice, as the Unicode Consortium publishes it,
the copyright's years those of `DerivedGeneralCategory-18.0.0.txt`:

    UNICODE LICENSE V3

    COPYRIGHT AND PERMISSION NOTICE

    Copyright © 1991-2026 Unicode, Inc.

    NOTICE TO USER: Carefully read the following legal agreement. BY
    DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
    SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
    TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
    DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

    Permission is hereby granted, free of charge, to any person obtaining a
    copy of data files and any associated documentation (the "Data Files") or
    software and any associated documentation (the "Software") to deal in the
    Data Files or Software without restriction, including without limitation
    the rights to use, copy, modify, merge, publish, distribute, and/or sell
    copies of the Data Files or Software, and to permit persons to whom the
    Data Files or Software are furnished to do so, provided that either (a)
    this copyright and permission notice appear with all copies of the Data
    Files or Software, or (b) this copyright and permission notice appear in
    associated Documentation.

    THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
    KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
    MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
    THIRD PARTY RIGHTS.

    IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
    BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
    OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
    WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
    ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
    FILES OR SOFTWARE.

    Except as contained in this notice, the name of a copyright holder shall
    not be used in advertising or otherwise to promote the sale, use or other
    dealings in these Data Files or Software without prior written
    authorization of the copyright holder.
