# 0233 -- One metadata reader, run in the decode helper

**Date:** 2026-12-21 · **Status:** amended; accepted 2026-12-21 by the
coordinator (review of the image editor's first slice, item 3, option
(a)); amended 2026-12-23 by decision 0315: the allow-list withdrawn, the
reader grown into the metadata engine · **Amended by:**
[0315](0315-a-file-s-metadata-is-kept-corrected-and-shown.md) ·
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

> **Amended 2026-12-25** (M0.129 fix round 1, the review's pair 2): R22.6's
> "atomos writes no media parser of its own" (the desktop foundation, a
> lane, 2026-12-18) is superseded for Camera RAW by roadmap M22.162 and
> IQ-3 (the owner's voice, 2026-12-21, about 04:45 and 04:55), an owner's
> decision over a lane's: libopenraw is adopted as atomos's own code and
> ported to Rust, so RAW pixels are parsed by atomos's own code; for every
> other format the clause stands for pixels as written above.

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

## Amendments

### 2026-12-24: the reader in a leaf of its own, `atomos-metadata`

Files's thumbnailer read a photo's orientation by a reader of its own
(decision 0235): the first orientation tag of the first directory,
whatever its type, where this reader takes the first valid one. A photo
with two such tags -- a LONG of 9 and then a SHORT of 6, say -- showed
upright as a thumbnail and turned in the viewer, which is this decision's
reason the other way round. And the decode helper linked the Image Viewer's
model to run the reader, so that every program that shows a picture through
it would link one app's model, which no app or helper may (CONTRIBUTING §5;
the architecture review's Q-C1, 2026-12-22).

The reader and its writer leave `atomos-image-viewer-model` for the leaf
`atomos-metadata`, unchanged: Apache-2.0, as atomos's own code that ports
nothing of GNOME (decision 0103), on the one reader of a PNG's framing alone
(decision 0251). The orientation went with them, `atomos_metadata::Orientation`,
the dihedral group of the square the Image Viewer's geometry and its edits
compose with. The fuzz target `read_picture_metadata` is the leaf's. The
Image Viewer's model, the decode helper (`atomos-picture`,
`atomos-picture-loader`) and Files's thumbnailer each link the leaf, and the
thumbnailer's own walk is gone: its thumbnail is turned by
`Record::file_orientation` of the same bytes, as the viewer's frame is
(tested over every combination of one or two orientation tags of either
type, either byte order, in a JPEG and a PNG, against this decision's rule).

The decode helper links the leaf, not the model's metadata modules; nothing
but `atomos-metadata` reads EXIF.

### 2026-12-23: the reader becomes the metadata engine; the allow-list withdrawn (decision [0315](0315-a-file-s-metadata-is-kept-corrected-and-shown.md); the owner, 2026-12-23 07:42)

The leaf `atomos-metadata` (above) reads **and writes** the metadata of
every format atomos handles (0315 point 3). The orientation rule stands:
the shown and the saved orientation are both the record's
`file_orientation`.

The allow-list "written fresh on every save" is withdrawn. A save keeps
every metadata block of the file and corrects only what the change made
untrue (0315 point 1); the location and the other personal data stay
unless the person chooses to leave them out where the file leaves.
"Nothing else in atomos reads EXIF" now reads: nothing but
`atomos-metadata` reads or writes metadata; the decode helper, Files'
helper and the other confined readers link it.
