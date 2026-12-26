# 0339 -- The RAR reader, adopted from rar-reader into `atomos-archive-read`

**Date:** 2026-12-24 · **Status:** accepted · **Paragraphs:** §3, §4, §5,
§5d, §7, §11 · carries roadmap M12.27 (the owner, 2026-12-20, Q7; amended
the same day by Q-596: adopted, not forked) · follows [decision
0149](0149-the-event-loop-adopted-from-calloop.md) (adoption the one way to
take in another's code), [decision
0135](0135-tar-and-zip-are-atomos-s-own.md) (one crate for the formats
atomos reads itself, one set of bounds) and [decision
0265](0265-qr-codes-read-by-atomos-qr-adopted-from-rqrr.md) (an adopted
reader held to the whole standard) · used by M12.29's RAR part (the
sandboxed reader and Files, block archiverar)

## Context

The owner decided on 2026-12-20 that atomos reads RAR (tier 1 of the
archive formats, Q5) and that the reader is rar-reader 0.1.0 taken into
the monorepo (Q7), adopted rather than forked (Q-596). rar-reader is a port
to safe Rust, with no dependencies, of libarchive 3.8.11's two RAR readers
-- `archive_read_support_format_rar.c` for RAR 1.5 to 4.x and
`archive_read_support_format_rar5.c` for RAR 5 -- and of libarchive's PPMd
variant H; BSD-2-Clause, published on crates.io on 2026-11-29 by its one
maintainer. No code of RARLAB's unRAR may be used: its licence forbids
making a RAR-compatible archiver with it, and atomos writes no RAR.

The review before taking it in (this block, 2026-12-24):

- **Provenance.** The `.crate` file's SHA-256,
  `6c7fe14c4af845152fdef04b4b16be2745c7539d946972cd6c72f7fae58982f7`, is
  the one crates.io's index records; its `src/` and `tests/` are byte for
  byte those of the repository's commit `8dcf66ab6b5a`, which
  `.cargo_vcs_info.json` names. Its 121 test archives are libarchive's own,
  each equal to the decoded `.rar.uu` of libarchive's tag `v3.8.11` or, for
  the seven added since, `v3.8.12`. v3.8.11 is the signed tag of commit
  `03036ffa409a`.
- **Licence.** Every ported file carries libarchive's BSD-2-Clause notice
  (Tim Kientzle, Andres Mejia, Grzegorz Antoniak) and rar-reader's; the
  PPMd code is Igor Pavlov's public domain after Dmitry Shkarin's. Both are
  on §11's list; the notice travels in the crate's `ATTRIBUTION.md` and in
  each file.
- **Code.** 6,753 lines of Rust in 20 files, `#![forbid(unsafe_code)]`
  and no `unsafe` anywhere, no dependency. Every header is read whole into
  a buffer of a bounded size (RAR 4: its 16-bit size; RAR 5: the format's
  2 MiB) and held to its CRC before a field is used; every decoder's memory
  -- RAR 5's dictionary up to 4 GiB, RAR 4's window and filters, the PPMd
  model of up to 256 MiB -- is checked against a limit before it is
  allocated; the PPMd model lives in one array whose every access is
  checked. The review found it sound enough to adopt within the row's
  three days: what it changed is listed below, and no part needed the
  fallback of porting libarchive anew.

## Decision

1. **RAR is read by the module `rar` of `atomos-archive-read`**, beside
   tar's and ZIP's readers (decision 0135 as amended 2026-12-24): one crate for the formats atomos reads itself, so
   that RAR is held to the crate's one `Limits` and uses its CRC-32
   -- atomos's one, `atomos-crc` ([decision 0234](0234-one-crc-32.md)),
   which ZIP's reader and writer take now too -- and its code page 437, and so that the
   7z reader that follows (M12.29) shares the PPMd model, which is therefore
   the crate's module `ppmd`, not `rar`'s. A crate of its own would have
   copied the limits, the CRC and the code page, or depended on this one
   for them; the BSD notice needs no crate of its own, as `atomos-qr`'s MIT
   and ISC notices needed none. RAR is read and never written.
2. **Adopted, and watched.** The crate's manifest names rar-reader 0.1.0
   as the upstream it follows, with its checksum (C-ORIGIN-1); `ci/adopted/rar-reader.sha256` the 17 upstream files the
   code follows; `ATTRIBUTION.md` each with the module that follows it.
   libarchive's own changes to the three files after 3.8.11 are read by
   hand: 3.8.12 (2026-12-22) was read on 2026-12-24, and its fix for a
   solid RAR 5 stream whose dictionary grows (#3898), and its check of a
   Huffman table before the table is built (#3909), are taken over.
3. **The interface.** `rar::read(source, &limits)` reads every header of
   an archive at the source's position or after a self-extractor's stub;
   `rar::read_volumes(first, next, &limits)` of every volume of a set, each
   asked of the caller, with `rar::volume_name` naming the next by either
   of RAR's schemes -- a file name's bytes, never a path: no file is opened
   here. `Archive::extract(index, writer)` decodes one entry. An entry's
   name is handed on as its bytes and as text -- UTF-8, RAR 4's packed
   Unicode, or code page 437 where neither, never with a byte replaced --
   and becomes a path only in the crate that writes it.
4. **Bounds.** Every bound is the crate's `Limits`, which gains `memory`
   (a decoder's dictionary, filters and PPMd model; 320 MiB by default)
   and `volumes` (1,000): entries, a name's and a link target's bytes, a
   header's size, an entry's size, all entries' together, and the ratio of
   what an entry expands to to what it stores -- in a RAR 5 solid stream,
   of the stream from its first entry to it, which is what extracting it
   decodes -- each refused at `read`, as ZIP's are. The ratio's default is
   deflate's, as for every method of ZIP: a caller that reads RAR raises
   it and keeps the size bounds. An entry's data is held to its stated
   size, which no byte passes.
5. **No cryptography.** rar-reader's BLAKE2sp, written from RFC 7693, is
   not adopted: OpenSSL is the one cryptography library and no construction
   it lacks is ported (§4), and `atomos-archive-read` depends on
   `atomos-archive`, `atomos-archive-decoder` and `atomos-crc` alone of the
   project, not on `atomos-cryptography` (§5). An entry whose header
   stores a BLAKE2sp digest in place of a CRC-32 (RAR's `-htb`) has it
   carried in `Entry::blake2sp` as an `UncheckedBlake2sp` -- unchecked, as its
   type says, so that no caller takes it for a check made; its data is held
   to its size alone here. Whether the check is made by a
   format-interoperability exception in `atomos-cryptography` -- as M12.29
   places the archive formats' key derivations and ciphers -- is the
   owner's question Q-658. Encrypted entries and
   encrypted headers are recognised and refused by name (M12.29 and block
   archivecrypt read them later).
6. **What it does otherwise than rar-reader, and why:**
   - errors are values of the module's `Error` that say what was found and
     what the format allows, and an entry's decoding error names the
     entry, its cause under it (§6, §5d rule 39);
   - the self-extractor search is a constant, 4 MiB, rather than a
     caller's setting; `sanitize`, `open_path`, `extract_to_vec`, `test`,
     `NameEncoding` and the command-line program are dropped;
   - a name in no recorded encoding that is no UTF-8 is read as code page
     437 for every system, as ZIP's are, where rar-reader replaced its
     bytes for a UNIX one: two names stay two names;
   - a RAR 4 link's target is bounded by `name_bytes`, not by a mebibyte;
   - a solid RAR 5 stream whose dictionary grows is decoded, as libarchive
     3.8.12 does (#3898), where rar-reader refused it;
   - a RAR 5 dictionary is bounded by `Limits::memory` alone, up to the
     format's 4 GiB, where libarchive refuses one over 64 MiB: the bound is
     the caller's, as every other;
   - RAR 4's window keeps its history when a PPMd block asks for a model
     larger than it, as RAR and unRAR keep it, where libarchive allocates
     it again zeroed and loses the bytes not yet handed on;
   - a RAR 4 entry whose data the volume cuts off is listed with the bytes
     the volume holds -- its ratio held to those -- and its data refused,
     as libarchive lists it; a service block cut so is refused, as in RAR
     5, where it would end the listing unseen;
   - RAR 5's checksums keyed by the password (an encryption record's
     "tweaked checksums") are not handed on: they are no checksum of the
     data;
   - the decoders' unreachable defensive branches are removed with the
     proof of each in a comment, so that every line kept is reached by a
     test.
7. **Tested as the brief and §7 ask.** Unit tests in every file; the
   archive tests over libarchive's 121 test archives -- every feature,
   every damaged archive refused as itself; differential tests against the
   pinned `bsdtar` and `7z` (decision 0077; Debian's 7zip is built without
   RAR's codecs, so it lists what bsdtar extracts); property tests that any
   bytes are read within the limits or refused; boundaries of every bound;
   breakers each refused as itself. Six fuzz targets: `read_rar`,
   `read_rar_headers`, and -- reaching the decoders past the headers' CRCs
   through the `harness` feature, which no program enables -- `decode_rar4`,
   `decode_rar5`, `decode_ppmd` and `decode_rar_parts`; named `decode_*`,
   since a `read_*` target feeds a `read` (§5d rule 17).

## Consequences

- RAR is reachable by every crate that reaches `atomos-archive-read`, and
  by no crate that links the writers alone; it reaches
  a person through the sandboxed reader and Files (block archiverar), whose
  helper reads it confined (decision 0114 as amended).
- What libarchive does not read, this does not either, each refused by
  name: RAR 1.5 and 2.x compression and RAR 4 solid streams after their
  first entry -- which the brief asked for, carried to roadmap M12.99 with
  libarchive's own handling cited to its source -- RAR 4's filter programs
  beyond the standard ones, PPMd blocks with a filter, RAR 7's
  compression, encryption.
- A confined reader's progress point is the reading of the source it
  hands in, chunk by chunk, the entries a solid stream passes included;
  an extraction's writes are none (`rar`'s module documentation, which
  block archiverar follows).
- In a RAR 5 solid stream an entry whose data is not its CRC-32 leaves the
  stream to go on from, and one that cannot be decoded refuses the
  entries after it at once, by its name: extracting every entry in the
  archive's order decodes the stream once, whatever its data.
- libarchive's later RAR fixes are read by hand at each of its releases,
  as rar-reader's are by the scheduled job `upstream-watch` (*amended
  2026-12-26*, block onewatch2: before, by `ci/adopted.py`).
