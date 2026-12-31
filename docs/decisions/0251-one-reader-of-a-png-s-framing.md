# 0251 -- One reader of a PNG's framing: `atomos-png`

**Date:** 2026-12-22 · **Status:** amended; accepted 2026-12-22 by the coordinator
(the editor2 block, after the openraster block's review); amended
2026-12-25 (below: "atomos's own code"), 2026-12-27 (below: the pixels
of atomos's own pictures in `atomos-png`), 2026-12-28 (below: the rows
deflated through `atomos-archive-encoder`) and 2026-12-31 (below: the
header one type, `atomos_png::Header`) · **Amended by:**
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

### 2026-12-25 (codecowners): every PNG atomos's own code reads or writes

The architecture review of 2026-12-22 (round 3) asked what `png`
(decision 0235) -- the decoder and encoder the thumbnailer, the decode
helper, the Document Scanner and OpenRaster take -- does with a PNG's
framing: its own reader holds each chunk to its length, its type and its
CRC-32 as `read` does, and it frames what it encodes itself.

So "every PNG atomos reads or writes" said more than it can hold: `png`
decodes the pixels of a picture in the decode helper, the Document
Scanner's model and Files's thumbnailer, and walks the chunks it decodes and frames those it encodes itself, by its own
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

### 2026-12-27 (the coordinator's ruling E-4b): the pixels of atomos's own pictures in `atomos-png`

The manual builder read and wrote its pictures by a codec of its own:
PNG's five filters undone and applied, its rows inflated by the bounded
decoder and deflated by zlib through `flate2` (the block manualscreens,
measurement 0181). The coordinator ruled (E-4b, and coretech-r37 A-3 for
whichever of the two blocks landed second) that the builder reads and
writes PNG through the one owner, as every crate does, and that what the
owner lacks for it is added to the owner, with its tests, not beside it:
no PNG filter, chunk walk or zlib stream stays in the builder.

So `atomos-png` holds, beside the framing, the pixels of the pictures
atomos makes itself (`picture`): `read` reads eight bits of RGB, with
opacity or without, not interlaced -- every picture of the workspace's,
its screenshots and its windows' golden pictures -- and refuses every
other depth, colour type and interlacing by what it is; it judges the
size its header says against its caller's bound before a pixel is
inflated, and inflates the rows through the one bounded decoder
(`atomos-archive-decoder`, roadmap M4.80) to exactly the bytes the header
says. `encoded` writes a picture as RGB or RGB with opacity, its rows
filtered six ways -- by each of the five filters throughout, and each row
by the filter that leaves the least (the specification's section 12.8) --
each deflated by Debian's zlib through `flate2` at its best and the
shortest kept, as the builder wrote them (measurement 0181): the site's
and the manual's pictures are the same files to the byte.

What the 2026-12-25 amendment decided still holds: no crate of the
workspace walks or frames a chunk but through `atomos-png`. The crate no
longer depends on `atomos-crc` alone: it links the bounded decoder and
`flate2` too. A picture from anyone else -- a person's photo, a scanner's
page -- stays the decode helper's, which reads every colour type and
depth in a confined process of its own (decision 0247); `picture` reads
only what atomos made.

### 2026-12-28 (the coordinator's ruling of 2026-12-28, 05:22): the rows deflated through `atomos-archive-encoder`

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

### 2026-12-31 (the coordinator's ruling 1 on coretech-r17 of 2026-12-27; the block pngheader): the header is the format's, one type

The Decision said that what chunks mean -- the header, their order, the
palette -- stays each reader's own. **The header is taken out of that
sentence.** It now reads: "What chunks mean -- their order, the palette,
an animation, the ancillary chunks, what a picture costs a reader's
budget -- stays each reader's own. The header is the format's:
`atomos-png` reads and writes it as one type, `Header`, and every reader
and writer of atomos's own code takes it from there."

**Why.**

- **The header is the format's grammar, not a reader's meaning.** IHDR's
  thirteen bytes are fixed by the format, and so are the combinations they
  may take (W3C PNG third edition, section 11.2.1):
  - a width and a height of 1 to 2^31 - 1 pixels;
  - colour types 0, 2, 3, 4 and 6, each with the bit depths its row of
    table 11.1 allows;
  - compression method 0 and filter method 0;
  - interlace method 0 or 1.

  They are the same for every reader.
- **The hand copies.** On develop 3bf724a9e80 they were read or written by
  hand at 22 places with values and 5 with a filler of noughts:
  - reads (5): OpenRaster's reader, this crate's reader of atomos's own
    pictures, the Image Viewer model's golden reader, the desktop test
    kit's record test and the manual builder's test of its mark;
  - writes (17): this crate's writer of atomos's own pictures, the
    Settings model's tests, OpenRaster's tests, the PDF lab's tests, the
    metadata engine's tests (four), and nine test builders in seven
    crates.

  The coretech-r17 study counted 15 and 2 on develop 9cf6fc5870; the
  manual builder's decoder has gone into this crate since, and the
  metadata engine's, the desktop test kit's and this crate's own came.
- **Only one of them validated.** OpenRaster's reader validated the fields
  as section 11.2.1 does. The picture reader took two combinations and
  refused the rest as not read, a header the format refuses among them;
  the readers that took only the width and height accepted a header the
  format refuses. A test picture with an invalid header was one mistyped
  byte away.
- **One type, validated once.** It is held by one set of tests and by the
  fuzz target `read_png`, as the framing is.

**What does not change.**

- Each reader still decides what IHDR first and once means for it, what
  its palette may be, what an animation or an ancillary chunk means, and
  what a picture of a header costs its budget: OpenRaster's
  `decoded_bytes`, and its thumbnail's eight bits, no interlace and 256
  pixels a side; the picture reader's eight bits of RGB, with opacity or
  without, not interlaced, within its caller's bound.
- The header decodes no pixel and rests on this crate's framing alone; the
  pixels `atomos-png` reads and writes stay its `picture`'s (the amendment
  of 2026-12-27, E-4b).
- A codec atomos depends on validates the header of what it decodes itself
  (the amendment of 2026-12-25), until 04-pngadopt (decision 0421) makes
  `Header` the adopted codec's own.
- Decision 0248's point 7 ("its header first, its order, its palette")
  still describes OpenRaster's reader: the place of the header stays its
  own, the header's fields are `atomos-png`'s.

**Consequences.**

- `atomos-png` gains `Header` (its width, height, bit depth, colour type
  and interlace method), `ColourType`, `Interlace` and `Malformed`,
  `Header::new` and `Header::read`, and `Header::bytes` and
  `Header::framed`.
  - A `Header` that cannot be written cannot be made: its fields are
    private (CONTRIBUTING §5d rule 12), and `Header::new` and
    `Header::read` each hold it to section 11.2.1.
  - `Header::read` refuses each departure from section 11.2.1 by a
    variant of `Malformed` of its own; §5d rule 16 names a second error
    type of a module for its condition, never with an `Error` suffix.
- OpenRaster's own `Colour` and `Header` types and its header check go.
  Its reader reads `Header` from its first chunk and says each refusal in
  the sentence it said before.
- Every site that reads or writes the thirteen bytes takes the type: here
  the readers, this crate's writer, the single headers of tests, the
  noughts, which become a valid header of one pixel, and two of the nine
  test builders, OpenRaster's and this crate's own picture tests'. The
  seven test builders left take it through one PNG builder of the test kit
  (04-pngbuilder).
- `read_png` reads the first chunk's header of every walk and holds
  `Header::framed` of it to the chunk read.
- Its tests:
  - a property: a header written and read back is itself;
  - every combination of colour type and bit depth, and every byte of each
    method, read as section 11.2.1 says, each refusal by its variant;
  - a property: a header with any byte changed is read as itself where
    section 11.2.1 allows it and refused where it does not;
  - the `png` crate's decoder as a reference: a header is read where it
    reads one, as the same fields, but for a side past 2^31 - 1, which it
    reads and section 11.2.1 refuses.

**Alternatives.**

- **The header in each reader** (the sentence until now): 27 spellings,
  one of them validated whole.
- **The header in `atomos-picture` or the decode helper:**
  - both are GPL-3.0, which the Apache-2.0 OpenRaster, manual builder and
    PDF lab may not link (CONTRIBUTING: no Apache-2.0 crate linking a GPL
    one);
  - a helper's protocol is no place for a file format's grammar.
- **The `png` crate's `Info`, `ColorType` and `BitDepth`:**
  - a decoder: OpenRaster, which decodes no pixel (decision 0248 point 7),
    and every test would link a decoder to read thirteen bytes;
  - it writes no header apart from a whole encoded picture, nor an
    interlaced one (OpenRaster's tests patched a byte for that).
- **Public fields checked by the constructor alone:** a header read could
  then be changed into one no reader allows and written; the type would
  hold nothing.
