# 0233 -- One metadata reader, run in the decode helper

**Date:** 2026-12-21 · **Status:** accepted 2026-12-21 by the coordinator
(review of the image editor's first slice, item 3, option (a)) ·
**Paragraphs:** §5, §7 · rules R22.6, R22.16 · roadmap M22.27, M22.112

## Context

The image editor's model (`atomos-image-viewer-model`) reads a photo's
EXIF -- from a JPEG's `APP1`, a PNG's `eXIf` or a TIFF -- to keep an
allow-list of its entries and to write them fresh on every save. The
research (`image-editor.md` §2.6, §7.2) had the adopted gufo crates read
the metadata inside glycin's decode helper. Two readers would decide one
fact twice: glycin and gufo the orientation the photo is shown in, this
reader the one a lossless save writes. Where they disagree -- two
orientation tags, an orientation in XMP -- a save turns the photo by an
amount the person never saw, and the original goes to the Trash.

## Decision

The model's reader (`metadata::read`, its `exif`, `jpeg` and `png`
modules) is the one metadata reader of atomos's picture path. It is a pure
function of the file's bytes, bounded (four directories, 1,024 entries
each, what it keeps budgeted by the bytes it takes written) and fuzzed
(`read_picture_metadata`); the sandboxed decode helper (M22.112) runs it
beside the decoder and hands its `Record` over with the pixels. Both the
displayed orientation (`pipeline::Source::new` takes the `Record`) and the
saved one (`saving::plan` takes the same `Record`) are
`Record::file_orientation`: the first valid orientation tag of IFD0,
upright where there is none. gufo is not adopted for this; glycin's
loaders are asked for pixels and not for orientation.

R22.6's "atomos writes no media parser of its own" stands for pixels; the
metadata structure -- JPEG segments, PNG chunks, the TIFF directories of
EXIF -- is read by this one reader under this decision.

## Alternatives

- Adopt gufo and delete this reader once the helper exists (option b):
  one reader too, but a second fuzzing and bounding effort on code that
  does more than the allow-list needs, and the editor's writer would still
  need a JPEG and PNG walker of its own.
- Keep both (option c): the disagreement above, by construction.

## Consequences

The decode helper links the model's metadata modules; nothing else in
atomos reads EXIF. A new container (WebP, AVIF, JPEG XL) gets its EXIF
walk in this module and a fuzz target the day it is written (R22.6).
Reversing it means adopting a library and moving both orientations onto
it at once.
