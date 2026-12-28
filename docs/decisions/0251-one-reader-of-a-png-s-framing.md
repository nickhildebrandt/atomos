# 0251 -- One reader of a PNG's framing: `atomos-png`

**Date:** 2026-12-22 · **Status:** amended; accepted 2026-12-22 by the coordinator
(the editor2 block, after the openraster block's review) · **Amended by:**
[0421](0421-one-picture-library-of-atomos-s-own.md) (`png` adopted into
`atomos-png`: every PNG framed here again) · **Paragraphs:**
§4, §5, §5d rule 28, §7

## Context

Five places walked a PNG's chunks, each with a loop of its own:

- the Image Viewer model's metadata (`metadata/png.rs`, decision 0233);
- the OpenRaster project file's layers (`atomos-openraster`, in flight in
  the openraster block, accepted with its own walker only until this one
  lands);
- the manual builder's screenshots (`atomos-manual-build`, its pictures and
  a test of its mark);
- the Files thumbnailer's test pictures, which had a bitwise CRC-32 of
  their own.

Each checked a different subset of the framing. The viewer did not check
that a type is four letters, and its writer refused a block only above
2^32 - 1 bytes, where the format's limit is 2^31 - 1. The manual builder
had no length bound. The OpenRaster walker checked all of it, but alone.

## Decision

`atomos-png`, a crate depending on `atomos-crc` alone, holds the one
reader of a PNG's framing (W3C PNG third edition, section 5):

- `read` checks the signature and gives the chunks one at a time
  (`Chunks`). Each chunk is held to its length (at most 2^31 - 1), its
  four ASCII letters and its CRC-32 before it is handed on. A chunk
  carries where it begins, its type, its data and its framed bytes.
- The walk stops at `IEND`. What follows `IEND` is handed over apart
  (`Chunks::after_end`), for each reader to refuse or ignore
  (aCropalypse, CVE-2023-21036).
- A refusal names where the broken chunk begins. A CRC-32 refusal also
  names the chunk's type.
- `framed` makes a chunk for writing. It gives none for a type that is not
  four letters or data longer than the format allows.

**It walks one chunk at a time** because a reader may refuse a file on a
chunk it has seen: a header too large for its budget, an animation. It
does so before it reads further or allocates for any of it. That is what
OpenRaster's reader does, and a whole-file list of chunks would allocate
first. What chunks mean -- the header, their order, the palette -- stays
each reader's own.

The crate is Apache-2.0, so the GPL viewer model and the Apache
OpenRaster and manual crates may all depend on it. The viewer model, the
manual builder and the thumbnailer's tests use it from this decision on.
OpenRaster adopts it at its rebase.

## Alternatives

- The walker in the viewer model: OpenRaster is Apache-2.0 and may not
  depend on a GPL crate, and a model depending on another model is no
  direction §5 allows.
- The walker in `atomos-crc`, the one crate all of them already depend
  on: a PNG's framing is no CRC, and the CRC crate would grow a format.
- A list of all chunks returned at once: simpler for a reader that wants
  them all, but it allocates before any chunk is judged. Such a reader
  collects the iterator in one line.

## Consequences

Every PNG atomos reads or writes is framed by one function, held to its
cases, two property tests (chunks framed and read back; any byte changed
or cut either read as exactly its bytes or refused) and the fuzz target
`read_png`. A stricter framing anywhere is stricter everywhere: a type that
is not four letters is now refused by the viewer and the manual builder
too.

## Amendments

### 2026-12-27: every PNG framed here again (decision 0421)

The block codecowners (handed 2026-12-25, on train J's line, not on
develop at this writing) narrows "every PNG atomos reads or writes" to
atomos's own code, because the `png` crate atomos depends on frames what
it decodes itself, with its own CRC-32 (`crc32fast`). Decision 0421 adopts
`png` into `atomos-png` (04-pngadopt, roadmap M22.688), so that its
decoder and encoder take their chunks from this crate's walker and their
CRC-32 from `atomos-crc`: the narrowing loses its reason and ends when
04-pngadopt lands, and from then "every PNG atomos reads or writes is
framed by one function" holds as first written. The crate then holds
more than the framing (the header, decoding, encoding, APNG and the one
PNG predictor, decision 0421 point 8); the framing stays its one walker.
