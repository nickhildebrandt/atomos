# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| file-roller | git+https://gitlab.gnome.org/GNOME/file-roller | 44.8 | 44.8 | GPL-2.0-or-later |

This crate, the archive engine of the Archive Manager of the atomos Desktop,
ports the behaviour of **File Roller 44.8** (repository
<https://gitlab.gnome.org/GNOME/file-roller>) to Rust. GNOME is named here
as the origin only.

Upstream has no engine of its own: it runs command-line programs (`tar`,
`gzip`, `xz`, `zip`, `unzip`, `7z` and others) or libarchive and reads their
output. This crate writes the archives itself, through the Rust crates
decision 0114 names, and has them read by a confined helper of its own,
`atomos-archive-reader` (decision 0114 as amended 2026-12-20), whose every
answer it checks again; what it takes from upstream is the behaviour --
the format table, the identification of a file, the safety checks on entry
names, the extraction options, the naming rules and the listing -- rather
than its code line by line.

## Licence

File Roller is licensed GPL-2.0-or-later (`COPYING`, `meson.build`). This
crate takes it under the GPL's "or any later version" as GPL-3.0-or-later
(decision 0103); the text is in `LICENSES/GPL-3.0-or-later.txt`.

## What was ported, file by file

One line per upstream file: the file, the copyright line of its header as
upstream writes it, and the modules it became.

- `src/fr-init.c` (Copyright (C) 2010 Free Software Foundation, Inc.)
  -> `format` (the types, their extensions and MIME types, the
  identification by name); the identification by contents is the
  reader's (`atomos-archive-reader`, its `identify`).
- `src/fr-archive.c` (Copyright (C) 2001, 2003, 2007, 2008 Free Software
  Foundation, Inc.) and `src/fr-archive-libarchive.c` (Copyright (C) 2012
  Free Software Foundation, Inc.) -> `reading`,
  `writing`, `extraction`, `sources`, `listing`; the read loop itself is
  the reader's (`atomos-archive-reader`).
- `src/fr-file-data.c` (Copyright (C) 2001-2006 The Free Software
  Foundation, Inc.) -> `entry`.
- `src/glib-utils.c` (Copyright (C) 2005 Free Software Foundation, Inc.)
  and `src/file-utils.c` (Copyright (C) 2001, 2003 Free Software
  Foundation, Inc.) -> `path`, `naming`, `time`.
- `src/fr-process.c` (Copyright (C) 2001, 2003, 2008, 2012 Free Software
  Foundation, Inc.) and `src/fr-command.c` (Copyright (C) 2001, 2003, 2007,
  2008 Free Software Foundation, Inc.), as to cancelling and progress ->
  `control`.
- `src/test-safe-path.c` (Copyright (C) 2005-2018 Free Software
  Foundation, Inc.) -> the tests of `path`.
