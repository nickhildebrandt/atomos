# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| rar-reader | crates.io | 0.1.0 | 0.1.0 | BSD-2-Clause |

This crate is atomos's own -- tar, ZIP and 7z, read (decision 0135)
-- but for its RAR reader, the module `rar` and the module `ppmd` beside it,
which are adopted code: **rar-reader** 0.1.0 by Josh Lambert (repository
<https://github.com/centrevilletech/rar-reader>, commit
`8dcf66ab6b5a94b49bdffef077047595c6d994c6`; crates.io's
`rar-reader-0.1.0.crate`, SHA-256
`6c7fe14c4af845152fdef04b4b16be2745c7539d946972cd6c72f7fae58982f7`), taken
in, restructured and held to atomos's rules, as decision 0339 records.
rar-reader is itself a port to Rust of **libarchive** 3.8.11's RAR readers
(tag `v3.8.11`, commit `03036ffa409a2aa1c5bbad35be2202641a040fda`):
`libarchive/archive_read_support_format_rar.c` (RAR 1.5 to 4.x) and
`libarchive/archive_read_support_format_rar5.c` (RAR 5), and of its PPMd
variant H, `libarchive/archive_ppmd7.c`, which is Igor Pavlov's public-domain
Ppmd7 after Dmitry Shkarin's public-domain PPMd var.H. No code of unRAR,
UnRAR.dll or WinRAR, nor anything else under RARLAB's unRAR licence, is in
rar-reader or here, and none was read for this crate: RARLAB's licence
forbids its code to make a RAR-compatible archiver, and atomos writes no
RAR. rar-reader and libarchive are named here as the origin only; the code
is atomos's own, held to atomos's whole standard, and compatible with
nothing upstream. Upstream is watched: its manifest declares rar-reader
as the upstream it follows (C-ORIGIN-1), the watch reads a newer release
for a change to a file named below, and libarchive's later changes to the three files are
read by hand, as the last section says.

## Licence

rar-reader and the libarchive files it ports are under the **2-clause BSD
licence**; the PPMd code is in the public domain. atomos's changes are
licensed Apache-2.0, atomos's own licence (`LICENSES/Apache-2.0.txt`); the
BSD licence permits that, and its notice must travel with the source and
with every binary. It is this, word for word from rar-reader's `LICENSE`, and
each ported source file keeps it too:

    Copyright (c) 2003-2007 Tim Kientzle
    Copyright (c) 2011 Andres Mejia
    Copyright (c) 2018 Grzegorz Antoniak (http://antoniak.org)
    Copyright (c) 2026 Josh Lambert
    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions
    are met:
    1. Redistributions of source code must retain the above copyright
       notice, this list of conditions and the following disclaimer.
    2. Redistributions in binary form must reproduce the above copyright
       notice, this list of conditions and the following disclaimer in the
       documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED BY THE AUTHOR(S) ``AS IS'' AND ANY EXPRESS OR
    IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
    OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
    IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT,
    INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
    NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
    DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
    THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
    (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
    THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

The PPMd code's headers, as libarchive and rar-reader carry them:

    Ppmd7.c -- PPMdH codec
    2010-03-12 : Igor Pavlov : Public domain
    This code is based on PPMd var.H (2001): Dmitry Shkarin : Public domain

RAR and WinRAR are trademarks of win.rar GmbH; neither rar-reader nor atomos
is affiliated with it or with RARLAB.

## What was taken, file by file

One line per module of this crate and the upstream files of rar-reader it
follows.

- `rar` (`crates/atomos-archive-read/src/rar/mod.rs`) -- `src/lib.rs` (the
  `Error` enum, each variant now saying what was found and what the format
  allows; `Unsupported`; the module's documentation) and `src/limits.rs`
  (its bounds, merged into this crate's one `Limits`: `memory`, `volumes`
  added; the ratio, entry and total bounds are the crate's own).
- `rar::archive` -- `src/archive.rs` (reading every volume, joining split
  entries, the sink that holds data to its size and CRC-32, a RAR 5 solid
  stream's state; `open_path`, `extract_to_vec` and `test` dropped: no file
  is opened here).
- `rar::entry` -- `src/entry.rs` (`Entry` a record whose fields are all
  public, its decoder's data apart; `Checksum` as `crc32` and `blake2sp`;
  `NameEncoding` and `sanitized_path` dropped).
- `rar::packed` -- `src/packed.rs`.
- `rar::bits` -- `src/bits.rs`.
- `rar::signature` -- `src/sfx.rs` (the search bound a constant).
- `rar::time` -- `src/time.rs` (`DateTime` as `Time`; its `Display`
  dropped).
- `rar::volume` -- `src/volume.rs` (`volume_path` as `volume_name`, a file
  name's bytes in and out: no path is made here).
- `rar::rar4` -- `src/rar4/mod.rs`, `rar::rar4::header` -- `src/rar4/header.rs`,
  `rar::rar4::huffman` -- `src/rar4/huffman.rs`, `rar::rar4::filters` --
  `src/rar4/filters.rs`.
- `rar::rar5` -- `src/rar5/mod.rs`, `rar::rar5::header` -- `src/rar5/header.rs`.
- `ppmd` (`crates/atomos-archive-read/src/ppmd.rs`) -- `src/ppmd7.rs`, a module of
  the crate rather than of `rar`: 7z's PPMd is the same model.
- `rar::harness` -- `src/fuzz_internals.rs` (the fuzz targets' ways in,
  behind the feature `harness`, which no program enables).

Not taken: rar-reader's `blake2sp.rs` -- a BLAKE2sp written from RFC 7693,
cryptography of a construction OpenSSL lacks, which atomos does not write
(CONTRIBUTING §4): a RAR 5 entry's BLAKE2sp digest is handed on for the
caller to check -- `crc32.rs` (atomos's one CRC-32 is `atomos-crc`'s, decision 0234) --
`sanitize.rs` (a name becomes a path only in the crate that writes it) --
and its command-line program.

## The LZMA SDK

7z's BCJ2 decoder, `src/sevenz/bcj2.rs`, is a port to Rust of Igor
Pavlov's **LZMA SDK** 9.20 (2010-11-18), its `C/Bcj2.c` (2008-10-04),
which is in the public domain, as its header says:

    Bcj2.c -- Converter for x86 code (BCJ2)
    2008-10-04 : Igor Pavlov : Public domain

It decodes as `Bcj2_Decode` does, made a reader of four streams rather than
a function over four buffers; nothing else of the SDK is in this crate.
7z's PPMd range decoder, beside RAR's in `src/ppmd.rs`, follows the SDK's
public-domain `Ppmd7Dec.c` (2010-03-12) as rar-reader's model follows
`Ppmd7.c`. The port is atomos's own code under atomos's licence; the
public domain asks for no notice, and this one says where it comes from.

## Test archives

`tests/fixtures/rar/` holds libarchive's own RAR test archives,
`libarchive/test/*.rar.uu` decoded from uuencoding under their names: those
of tag `v3.8.11` that rar-reader's tests carried, and the seven tag
`v3.8.12` added (`test_read_format_rar5_solid_window_{grow,history,shrink}`,
`..._failed_table_{solid,nonsolid}`, `..._extra_record_toosmall{,_htime}`).
Each was checked byte for byte against libarchive's file at its tag. They are
libarchive's, under the 2-clause BSD licence above, copyright the libarchive
contributors who made them. `make-fixtures.sh` decodes them again from a
clone of libarchive.

## libarchive after 3.8.11

libarchive 3.8.12 (2026-12-22) changed `archive_read_support_format_rar5.c`
after the version ported, read on 2026-12-24 (`archive_read_support_format_rar.c`
had no change to its decoding, `archive_ppmd7.c` none):

- #3898, a solid stream whose dictionary grows from one entry to the next:
  the larger window is kept and the history copied into it, as libarchive
  3.8.12 does -- **taken over** in `rar::rar5`.
- #3888, a grown window's new memory left uninitialised in C: not
  applicable, a window here is zeroed when it is made.
- #3909, a decoder resumed after a refused table: its check of a table's
  lengths before the table is built is **taken over** in `rar::rar5`; the
  resumption does not apply, a failed entry drops its solid stream's state.
- #3894, an extra record shorter than its kind: each record is read only
  within its own size.
- #3874 and #3805: messages and integer types; the errors here say what
  was found.

## Not taken

What of rar-reader's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/rar-reader.units`).

- `rar-reader:src/blake2sp.rs` -- a BLAKE2sp written from RFC 7693, cryptography of a construction OpenSSL lacks, which atomos does not write (CONTRIBUTING §4): a RAR 5 entry's BLAKE2sp digest is handed on unchecked until Q-658 is answered
- `rar-reader:src/crc32.rs` -- atomos's one CRC-32 is `atomos-crc`'s (decision 0234)
- `rar-reader:src/sanitize.rs` -- a name becomes a path only in the crate that writes it

## Files

- `rar-reader:src/lib.rs` -> `src/rar/mod.rs` -- the `Error` enum, each variant saying what was found and what the format allows; `Unsupported`
- `rar-reader:src/limits.rs` -> `src/limits.rs` -- its bounds, merged into the crate's one `Limits`: `memory` and `volumes`
- `rar-reader:src/archive.rs` -> `src/rar/archive.rs` -- every volume read, split entries joined; no file opened here
- `rar-reader:src/entry.rs` -> `src/rar/entry.rs`
- `rar-reader:src/packed.rs` -> `src/rar/packed.rs`
- `rar-reader:src/bits.rs` -> `src/rar/bits.rs`
- `rar-reader:src/sfx.rs` -> `src/rar/signature.rs` -- the search bound a constant
- `rar-reader:src/time.rs` -> `src/rar/time.rs`
- `rar-reader:src/volume.rs` -> `src/rar/volume.rs` -- a file name's bytes in and out: no path is made here
- `rar-reader:src/rar4/mod.rs` -> `src/rar/rar4/mod.rs`
- `rar-reader:src/rar4/header.rs` -> `src/rar/rar4/header.rs`
- `rar-reader:src/rar4/huffman.rs` -> `src/rar/rar4/huffman.rs`
- `rar-reader:src/rar4/filters.rs` -> `src/rar/rar4/filters.rs`
- `rar-reader:src/rar5/mod.rs` -> `src/rar/rar5/mod.rs`
- `rar-reader:src/rar5/header.rs` -> `src/rar/rar5/header.rs`
- `rar-reader:src/ppmd7.rs` -> `src/ppmd.rs` -- a module of the crate rather than of `rar`: 7z's PPMd is the same model
- `rar-reader:src/fuzz_internals.rs` -> `src/rar/harness.rs` -- behind the feature `harness`, which no program enables
- own -> `src/ar.rs`
- own -> `src/sevenz/bcj2.rs` -- ported from the LZMA SDK 9.20's public-domain `C/Bcj2.c` (above)
- own -> `src/sevenz/folder.rs`
- own -> `src/sevenz/harness.rs`
- own -> `src/sevenz/header.rs`
- own -> `src/sevenz/mod.rs`
- own -> `src/sevenz/ppmd.rs`
- own -> `src/sevenz/tests.rs`
- own -> `src/code_page.rs`
- own -> `src/lib.rs`
- own -> `src/tar/header.rs`
- own -> `src/tar/mod.rs`
- own -> `src/tar/pax.rs`
- own -> `src/tar/sparse.rs`
- own -> `src/zip/data.rs`
- own -> `src/zip/mod.rs`
- own -> `src/zip/names.rs`
