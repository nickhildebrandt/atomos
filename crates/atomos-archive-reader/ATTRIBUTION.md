# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| file-roller | git+https://gitlab.gnome.org/GNOME/file-roller | 44.8 | 44.8 | GPL-2.0-or-later |

This crate, the archive reader of the Archive Manager of the atomos
Desktop, carries the part of the port of **File Roller** (repository
<https://gitlab.gnome.org/GNOME/file-roller>) that reads an archive: what
`atomos-archive-manager-model` read in its own process until decision 0114
was amended on 2026-12-20, moved into a helper of its own (decision 0139).
GNOME is named here as the origin only.

Upstream reads archives through libarchive in its own process
(`src/fr-archive-libarchive.c`) or through command-line programs whose
output it parses. This crate reads them with atomos's own tar and ZIP
readers (`atomos-archive`, decision 0135) and Debian's compression
libraries (decision 0039), confined by `atomos-confinement`'s layers, and
answers in the protocol of `atomos_archive_manager_model::protocol`. What
it takes from upstream is the behaviour -- the identification of a file by
its contents (`src/fr-init.c`), the listing and the read loop
(`src/fr-archive-libarchive.c`), the single compressed file
(`src/fr-command-cfile.c`) -- rather than any code; its protocol, its list
of system calls (`data/system-calls`, the trace of its reference work) and
its confinement are atomos's. The app's main crate,
`atomos-archive-manager`, says what of upstream is not taken.

## Licence

File Roller is licensed GPL-2.0-or-later (`COPYING`, `meson.build`). This
crate takes it under the GPL's "or any later version" as GPL-3.0-or-later
(decision 0103); the text is in `LICENSES/GPL-3.0-or-later.txt`. It links
the crates `flate2`, `bzip2`, `liblzma` and `zstd` (MIT OR Apache-2.0) over
Debian's zlib, libbz2, liblzma and libzstd, used as published, not
adopted.

### Copyright lines of the files ported

- `src/fr-init.c`: Copyright (C) 2010 Free Software Foundation, Inc.
- `src/fr-archive-libarchive.c`: Copyright (C) 2012 Free Software
  Foundation, Inc.

## What atomos changed

- The archive is read in a helper of its own, confined before it reads a
  byte -- its limits, no new privileges, a Landlock domain without paths,
  its list of system calls -- one helper for each open archive, ended by
  the engine (decisions 0114 as amended and 0139).
- tar and ZIP are read by atomos's own readers, every compression by the
  one bounded decoder, where upstream used libarchive or a program.
- A file's format is told by its content first, by its name only where the
  bytes say nothing.
- A ZIP name is decoded as the archive says: UTF-8 where its flag or
  Info-ZIP's Unicode path field says so, IBM code page 437 otherwise.
- The reader answers in a protocol of fixed binary messages and says how
  far it has come at least every mebibyte, so that the engine's deadline of
  no progress holds.

## Not taken

None.

## Files

- own -> `src/channel.rs` -- the reader's end of its `SOCK_SEQPACKET` channel
- own -> `src/command_line.rs`
- own -> `src/decoding.rs` -- the streams decoded by `atomos-archive-decoder`, decisions 0039 and 0114
- `file-roller:src/fr-init.c` -> `src/identify.rs` -- a file told by its contents, the magic numbers of its compression and container: content first, the name only where the bytes say nothing, the porting record's F18
- own -> `src/lib.rs` -- the reader's confinement and its work, decision 0139
- own -> `src/main.rs` -- the program
- `file-roller:src/fr-archive-libarchive.c` -> `src/serve.rs` -- the read loop, each request of the engine answered in turn: in a confined helper of its own, decision 0139
- `file-roller:src/fr-command-cfile.c` -> `src/single.rs` -- its behaviour alone, one compressed file listed as one entry: no program is run, decision 0114
- `file-roller:src/fr-archive-libarchive.c` -> `src/tar.rs` -- tar's listing and reading, by atomos's own reader: decision 0135
- `file-roller:src/fr-archive-libarchive.c` -> `src/zip.rs` -- ZIP's listing and reading, names decoded as the archive says: GNOME issues 16 and 48, decision 0135
