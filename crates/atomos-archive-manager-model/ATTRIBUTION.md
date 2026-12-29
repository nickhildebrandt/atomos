# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| file-roller | git+https://gitlab.gnome.org/GNOME/file-roller | 44.8 | 44.8 | GPL-2.0-or-later |

This crate, the archive engine of the Archive Manager of the atomos Desktop,
ports the behaviour of **File Roller** (repository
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
than its code line by line. The app's main crate, `atomos-archive-manager`,
says what of upstream is not taken.

## Licence

File Roller is licensed GPL-2.0-or-later (`COPYING`, `meson.build`). This
crate takes it under the GPL's "or any later version" as GPL-3.0-or-later
(decision 0103); the text is in `LICENSES/GPL-3.0-or-later.txt`.

### Copyright lines of the files ported

The copyright line of each upstream file's header, as upstream writes it:

- `src/fr-init.c`: Copyright (C) 2010 Free Software Foundation, Inc.
- `src/fr-archive.c`: Copyright (C) 2001, 2003, 2007, 2008 Free Software
  Foundation, Inc.
- `src/fr-archive-libarchive.c`: Copyright (C) 2012 Free Software
  Foundation, Inc.
- `src/fr-file-data.c`: Copyright (C) 2001-2006 The Free Software
  Foundation, Inc.
- `src/glib-utils.c`: Copyright (C) 2005 Free Software Foundation, Inc.
- `src/file-utils.c`: Copyright (C) 2001, 2003 Free Software Foundation,
  Inc.
- `src/fr-process.c`: Copyright (C) 2001, 2003, 2008, 2012 Free Software
  Foundation, Inc.
- `src/fr-command.c`: Copyright (C) 2001, 2003, 2007, 2008 Free Software
  Foundation, Inc.
- `src/test-safe-path.c`: Copyright (C) 2005-2018 Free Software
  Foundation, Inc.; its ten rows are `tests/fixtures/paths/rows.tsv`, which
  `tests/listing.rs` reads.

## What atomos changed

- One engine serves a fixed set of types, the same on every machine; no
  back end is chosen by the programs installed, and no program is run
  (decision 0114).
- The engine parses no archive in its process: a confined helper,
  `atomos-archive-reader`, reads each one (decision 0139), and the engine
  checks every name, size and link it answers again.
- A type is told by its content first and its name second, where upstream
  guessed from the name.
- An entry's name is made safe once, where it is read, by one
  component-wise reader of names; extraction writes every name beneath the
  destination by `openat2`, never through a symbolic link.
- An extraction is planned before anything is written: the conflicts are
  asked about first, and a file cut short by a failure or by Stop is
  removed.
- An archive is never changed in place: the new one is renamed over the old
  only once it is whole and synced, with the old one's permission bits; a
  ZIP archive's unchanged entries are copied as stored.
- Every operation is bounded: it can be cancelled at every entry, and an
  archive cannot make the engine exceed its limits.
- The errors are typed values, which the program words.

## Not taken

None.

## Files

- `file-roller:src/fr-archive-libarchive.c` -> `src/codec.rs` -- the compressions at the levels a person chooses from, encoded by `atomos-archive-encoder`: the engine decodes nothing, decision 0114 as amended
- `file-roller:src/fr-process.c` -> `src/control.rs` -- cancelling and progress, shared by a control between the working thread and the window: no process is run, decision 0114
- `file-roller:src/fr-command.c` -> `src/control.rs` -- cancelling and progress alone, with limits an archive cannot exceed: the rulebook, R4.6
- `file-roller:src/fr-archive-libarchive.c` -> `src/destination.rs` -- the extraction's destination, every name made beneath it by `openat2`, never through a link: upstream followed a link already there, GNOME issue 326
- `file-roller:src/fr-file-data.c` -> `src/entry.rs` -- one listed entry, its name a safe path: the porting record, 1.2
- `file-roller:src/fr-file-data.h` -> `src/entry.rs` -- `FrFileData`'s fields, and a refused name listed as refused: names are checked where they are read
- `file-roller:src/fr-error.c` -> `src/error.rs` -- the error domain as typed errors, each one thing a person can act on, worded by the program: §5d rule 39
- `file-roller:src/fr-archive.c` -> `src/extraction.rs` -- `fr_archive_extract`, planned before anything is written, the room it needs checked first: a failure is met before the first file is written
- `file-roller:src/fr-archive-libarchive.c` -> `src/extraction.rs` -- the extraction's writes, a file cut short by a failure or by Stop removed: a half-written file is never left
- `file-roller:src/dlg-extract.c` -> `src/extraction.rs` -- the extract dialog's options, the folders kept or not and newer files skipped: kept as upstream offers them
- `file-roller:src/fr-window.c` -> `src/extraction.rs` -- the overwrite question, asked before anything is written: upstream stopped the running command for each one
- `file-roller:src/fr-init.c` -> `src/format.rs` -- the table of types, extensions and MIME types, cut to the types read and written in the process: decision 0114
- `file-roller:src/fr-archive.c` -> `src/format.rs` -- the content type's detection, by content first and name second: the porting record's F18
- own -> `src/lib.rs` -- the crate's root
- `file-roller:src/fr-window.c` -> `src/listing.rs` -- the folder and flat views of the list: every folder's size counted once, so that a large archive costs nothing to show
- `file-roller:src/fr-archive.c` -> `src/listing.rs` -- the listing, a name met twice listed as its latest: what extraction leaves
- `file-roller:src/fr-archive-libarchive.c` -> `src/listing.rs` -- the listing's entries, cancellable at every one: the rulebook, R4.6
- `file-roller:src/fr-window.c` -> `src/naming.rs` -- `valid_name` and the search's match, case aside: kept as upstream checks a new name
- `file-roller:src/glib-utils.c` -> `src/naming.rs` -- the order of names, `file2` before `file10`, and `_g_regexp_split_from_patterns`'s patterns, without GLib: the engine has no GLib
- `file-roller:src/file-utils.c` -> `src/naming.rs` -- the name helpers the record maps here, as behaviour: the engine has no GLib
- `file-roller:src/glib-utils.c` -> `src/path.rs` -- the path helpers as one component-wise reader of names, a name kept as bytes: the porting record's F5
- `file-roller:src/file-utils.c` -> `src/path.rs` -- the checks of a name against its destination, made once where the name is read: CVE-2019-16680, CVE-2020-11736
- own -> `src/protocol.rs` -- the protocol of the engine and its reader, decision 0139
- own -> `src/reading/members.rs` -- the reader's answers checked again, decision 0114 as amended
- `file-roller:src/fr-archive.c` -> `src/reading/mod.rs` -- `fr_archive_open` and `fr_archive_list`, the archive read by a confined helper of its own: decisions 0114 as amended and 0139
- `file-roller:src/fr-archive-libarchive.c` -> `src/reading/mod.rs` -- libarchive's read loop, the reader's answers checked again: the reader may be taken over by a hostile archive
- own -> `src/reading/session.rs` -- one reader as the engine holds it, decision 0139
- own -> `src/register.rs` -- the record of hidden files a killed process leaves
- `file-roller:src/dlg-add.c` -> `src/sources.rs` -- the add dialog's options as the engine keeps them, "Follow symbolic links" left out: a link is stored as one, never followed
- `file-roller:src/gio-utils.c` -> `src/sources.rs` -- the walk of a folder, by open folder and never by path: a folder replaced by a link is refused
- `file-roller:src/fr-archive.c` -> `src/sources.rs` -- `fr_archive_add_files`'s gathering, in the order of names: the same folder makes the same archive
- `file-roller:src/fr-archive-libarchive.c` -> `src/sources.rs` -- what a file added is, read from its own descriptor: a file is read only as it was reached
- `file-roller:src/glib-utils.c` -> `src/time.rs` -- an entry's time, kept as the archive says it: a ZIP archive's MS-DOS time has no time zone
- `file-roller:src/file-utils.c` -> `src/time.rs` -- the time helpers the record maps here, a time turned by a clock the program gives: the engine knows no time zone
- `file-roller:src/fr-archive.c` -> `src/writing/mod.rs` -- `fr_archive_create`, add, remove, rename and Save As: never in place
- `file-roller:src/fr-archive-libarchive.c` -> `src/writing/mod.rs` -- `_fr_archive_libarchive_save`, the new archive renamed over the old only once whole and synced, with its permission bits: upstream lost entries after damage and made a private archive readable
- `file-roller:src/fr-archive-libarchive.c` -> `src/writing/sink.rs` -- the containers written, by atomos's own writers: decision 0135
