# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| file-roller | git+https://gitlab.gnome.org/GNOME/file-roller | 44.8 | 44.8 | GPL-2.0-or-later |

This crate, the archive reader of the Archive Manager of the atomos
Desktop, carries the part of the port of **File Roller 44.8** (repository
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
its confinement are atomos's.

## Licence

File Roller is licensed GPL-2.0-or-later (`COPYING`, `meson.build`). This
crate takes it under the GPL's "or any later version" as GPL-3.0-or-later
(decision 0103); the text is in `LICENSES/GPL-3.0-or-later.txt`. It links
the crates `flate2`, `bzip2`, `liblzma` and `zstd` (MIT OR Apache-2.0) over
Debian's zlib, libbz2, liblzma and libzstd, used as published, not
adopted.

## What was ported, file by file

- `src/fr-init.c` (Copyright (C) 2010 Free Software Foundation, Inc.)
  -> `identify` (a file told by its contents).
- `src/fr-archive-libarchive.c` (Copyright (C) 2012 Free Software
  Foundation, Inc.) -> `tar`, `zip`, `serve` (the read loop).
- `src/fr-command-cfile.c` -> `single`: its behaviour alone, one
  compressed file listed as one entry named by the file, as the model's
  `reading` took it before (the model's ATTRIBUTION.md).
