# 0333 -- QR codes written by `atomos-qr`, adopted from qrcodegen

**Date:** 2026-12-24 · **Status:** accepted · **Paragraphs:** §3, §5,
§5d, §7a · follows [decision 0149](0149-the-event-loop-adopted-from-calloop.md)
(adoption the one way to take in another's code) and
[decision 0265](0265-qr-codes-read-by-atomos-qr-adopted-from-rqrr.md)
(the reader it shares its tables with)

## Context

atomos writes QR codes as well as reading them: the tests of the reader
need symbols of every version, level, mask and mode, made on the spot
rather than only the ten qrencode drew once, its fuzz target needs
symbols whose codewords it chooses and damages, and products show codes
to be scanned. The owner's rule is that one format has one piece of
code: a writer beside the reader with tables of its own -- the blocks of
each version, where the format bits lie, the order codewords are placed
in, the masks -- could disagree with the reader where both are wrong
alike, and no test of one against the other would notice.

qrcodegen 1.8.0 by Project Nayuki (MIT) is a small writer whose stated
aim is correctness and clarity: one file, the standard's steps in order,
no dependencies, a penalty that finds finder-like patterns against the
light quiet zone. `qrencode` (C, LGPL) is what made the reader's
fixtures, and is the reference, not a candidate: C, and a program called.

## Decision

1. **QR codes are written by `atomos-qr`'s module `encode`, adopted from
   qrcodegen 1.8.0**: `ci/adopted.tsv` names it and its `.crate`'s
   checksum, `ci/adopted/qrcodegen.sha256` its one file, `src/lib.rs`, and
   `ATTRIBUTION.md` its MIT notice. *Amended 2026-12-24* (block
   originmanifest, roadmap M0.377; [decision 0125](0125-atomos-syscall.md)'s
   amendment of that day): `ci/adopted.tsv` is deleted; atomos-qr's
   manifest declares qrcodegen 1.8.0 with its checksum beside rqrr and
   quirc, and `ci/adopted/qrcodegen.units` records the one unit of its
   `src/`, which the writer follows.
2. **One table for each fact.** The writer uses the reader's versions and
   blocks, its format and version codewords and their places
   (`format::format_places`, `format::version_places`, shared by both),
   its walk through the encoding region (`codewords::placement`, which
   the reader's `read` is built on), its masks, its alphanumeric set and
   character count lengths, and the field `gf256`. qrcodegen's own
   tables, formulas and field arithmetic are not taken.
3. **Its interface is small**: `Segment` (numeric, alphanumeric, bytes,
   an ECI designator from a `CharacterSet`, a structured append header
   from a `Part`, and `fitting`, the densest one mode a payload fits, as
   qrcodegen's `make_segments`); `encode(segments, level, mask)`, the
   least version that holds them, the mask of least penalty where none is
   asked for; for data codewords made by the caller, `codewords` (the
   blocks with their error correction, interleaved) and `placed` (the
   symbol of every codeword), so that a caller may damage codewords
   between them -- `decode_qr_symbol` does --; `data_codewords` and
   `correction_capacity`; `Symbol` (`version`, `mask`, `side`, `is_dark`);
   `Unencodable`, the refusals -- among them a second ECI naming another
   character set than the first, which the reader refuses.
4. **What it does otherwise than qrcodegen, and why:**
   - **The level asked for is kept.** qrcodegen raises it where the data
     still fits (`boostecl`); a caller that asks for L gets L.
   - **No panic on any input**: a version, a mask, a count of codewords,
     a character outside its mode's set and a part of no message are
     refusals, and a structured append header after the first segment is
     refused, as the reader refuses it.
   - **Structured append** is written; ECI designators come from the
     character sets the reader knows, all below 128, one byte each; no
     kanji segment and no version range are offered, as no caller needs
     them.
   - **The penalty** keeps qrcodegen's four rules and weights; its
     finder-like rule reads each line as runs, seven at a time, the quiet
     zone light at both ends.
5. **It is held like the reader**: the standard's annex I example as
   data and error correction codewords, each penalty rule on a matrix
   drawn by hand, the capacities of table 7 at their boundaries, every
   refusal; every version at every level drawn and taken apart again by
   the reader's own functions; a property test of every mode, level and
   mask across the version classes written, rendered and read back; and
   a differential test against qrencode's fixtures where both write the
   same segments at the same version, level and mask, module for module.

## Consequences

- The reader's own test helper that encoded Reed-Solomon blocks for its
  tests is gone: its tests use `encode::parity`, the one encoder.
- The fuzz target can give a symbol's codewords and their damage directly,
  rather than only images.
- qrcodegen's later releases are watched by the scheduled job
  `upstream-watch` for its one file (*amended 2026-12-26*, block
  onewatch2: before, by `ci/adopted.py`), and taken in by hand where they
  matter.

## Alternatives

- **qrcodegen as a dependency, published**: a second set of every table
  beside the reader's, its asserts and panics beneath a product, and
  `boostecl` by default.
- **A writer of atomos's own, written fresh**: no less code than adopting
  qrcodegen's, and without its clarity of order to follow.
- **qrencode for tests only**: a program called from tests, C, and no
  writer for products.
