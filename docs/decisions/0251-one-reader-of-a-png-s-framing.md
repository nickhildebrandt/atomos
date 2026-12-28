# 0251 -- One reader of a PNG's framing: `atomos-png`

**Date:** 2026-12-22 · **Status:** accepted 2026-12-22 by the coordinator
(the editor2 block, after the openraster block's review); amended
2026-12-25 (below: the manual builder's pixels through `png`, and so
"atomos's own code"), 2026-12-27 (below: the pixels of atomos's own
pictures in `atomos-png`) and 2026-12-28 (below: the rows deflated
through `atomos-archive-encoder`) · **Paragraphs:** §4, §5, §5d
rule 28, §7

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

## Amendment of 2026-12-25 (codecowners): the manual builder's pixels through `png`, and so every PNG atomos's own code reads or writes

The architecture review of 2026-12-22 (round 3) found the manual builder
undoing PNG's five filters, inflating and encoding pictures by code of its
own beside the workspace's `png` (decision 0235), the decoder and encoder
the thumbnailer, the decode helper, the Document Scanner and OpenRaster
already take. The builder now reads and writes a picture's pixels through
`png` alone, whose own reader holds each chunk to its length, its type and
its CRC-32 as `read` does; a second walk of the same file by `read` would
check nothing more. Its tests frame their broken files with `framed` and
walk its card and icon with `read`, so `atomos-png` is a development
dependency of the builder now.

So "every PNG atomos reads or writes" said more than it can hold: `png`
decodes the pixels of a picture in the decode helper, the Document
Scanner's model, Files's thumbnailer and now the manual builder, and
walks the chunks it decodes and frames those it encodes itself, by its own
framing and `crc32fast`'s CRC-32 (decision 0235). What this record
decides, and what holds, is **every PNG atomos's own code reads or
writes**: no crate of the workspace walks or frames a chunk but through
`atomos-png` -- the viewer model's metadata, OpenRaster's layers --, while
a codec atomos depends on frames what it decodes and encodes. The reason
for the one function is unchanged -- one idea of a chunk's bounds, held by
one set of tests and one fuzz target, so that a stricter framing anywhere
is stricter everywhere. The test pictures of the Document Scanner and the
decode helper, which framed their chunks by hand, take `framed` from this
amendment on (the codecowners block).

## Amendment of 2026-12-27 (the coordinator's ruling E-4b): the pixels of atomos's own pictures in `atomos-png`

The 2026-12-25 amendment moved the manual builder's pictures onto `png`,
and the format table kept that as a debt (`ci/format-dependents.tsv`,
roadmap M0.317): a crate's built code takes a format's library beside its
owner. The coordinator ruled (E-4b) that the builder reads and writes PNG
through the one owner, as every crate does, and that what the owner lacks
for it is added to the owner, with its tests, not beside it. The builder
depended on `atomos-png` already.

So `atomos-png` holds, beside the framing, the pixels of the pictures
atomos makes itself (`picture`): `read` reads eight bits of RGB, with
opacity or without, not interlaced -- every picture of the workspace's,
its screenshots and its windows' golden pictures -- and refuses every
other depth, colour type and interlacing by what it is; it judges the
size its header says against its caller's bound before a pixel is
inflated, and inflates the rows through the one bounded decoder
(`atomos-archive-decoder`, roadmap M4.80) to exactly the bytes the header
says. `encoded` writes a picture as RGB or RGB with opacity, each row by
the filter that leaves the least (the specification's section 12.8), the
rows deflated by Debian's zlib through `flate2` at its best. The builder
no longer depends on `png`, and its row of the debts is gone.

What the 2026-12-25 amendment decided still holds: no crate of the
workspace walks or frames a chunk but through `atomos-png`. The crate no
longer depends on `atomos-crc` alone: it links the bounded decoder and
`flate2` too. A picture from anyone else -- a person's photo, a scanner's
page -- stays the decode helper's, which reads every colour type and
depth in a confined process of its own (decision 0247); `picture` reads
only what atomos made.

## Amendment of 2026-12-28 (the coordinator's ruling of 2026-12-28, 05:22): the rows deflated through `atomos-archive-encoder`

`atomos-png` inflated a picture's rows through the one bounded decoder
and deflated them through `flate2` itself, which put it on the list of
crates that may name `flate2` (`ci/owners.tsv`) beside the encoders' own
crate. The coordinator ruled that `atomos-png` deflates through
`atomos-archive-encoder`, as it inflates through `atomos-archive-decoder`:
the encoder gains zlib's own wrapper (RFC 1950) beside gzip,
`Encoding::Zlib`, at a level of 0 to 9, and is a foundation every crate
that writes a compressed stream may use -- the Archive Manager's, the
build's cache and `atomos-png`. `atomos-png` names `flate2` no more, and
the number of crates that may name it does not rise.

The level stays zlib's best, 9, so a picture is the same file it was:
Debian's zlib writes the same stream through either crate, and no golden
picture changes.
