# 0248 -- The image editor's project file is OpenRaster with atomos's namespace, read strictly through atomos's own ZIP

**Date:** 2026-12-21 · **Status:** amended 2027-01-02 (item 6's three
figures one its caller sets; a picture judged by its header before it is
expanded); amended 2026-12-28 (the place type names a refused value's
kind); amended 2026-12-27 (the place type a crate of its own); amended
2026-12-24 (`atomos-xml` no longer a leaf); accepted by the coordinator,
2026-12-22 · **Paragraphs:** §4, §5, §7 · rulebook R22.6 · roadmap
M22.119 · **Builds on:**
[0135](0135-tar-and-zip-are-atomos-s-own.md) (the one ZIP),
[0251](0251-one-reader-of-a-png-s-framing.md) (the one reader of a PNG's framing),
[0074](0074-the-cryptography-crate.md) (the one SHA-256), Q-417 (the one
namespace of atomos's identifiers) · **Amends:**
[0224](0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md) (eSCL's
documents read by `atomos-xml`, not by quick-xml into the crate's own
tree: `atomos-escl` now depends on `atomos-xml`; see item 8) ·
**Amended by:** the coordinator's rulings on block scannerstrict
(2026-12-24: `atomos-xml` depends on `atomos-yaml` for the place type
alone), block jsonadopt (2026-12-27: the place type is
`atomos-text-location`) and block jsonwithheld (2026-12-28: it names a
refused value's kind); and block entrycharged2 (2027-01-02: item 6's
figures one, `memory_bytes`, its caller sets; a picture judged by its
header before it is expanded; roadmap M22.853, the finding
codequality-r19-2), each below

> **Amended 2026-12-24** (block scannerstrict, its review's finding 1;
> the coordinator's ruling): `atomos-xml` is no longer a leaf. It depends
> on `atomos-yaml` for the one place type alone -- `Location` and
> `Lines`, a place in a text and the index of its lines, no I/O -- so
> that a refusal of XML names the line and the column as every reader of
> a text format does (CONTRIBUTING.md §6, "A refusal names its place").
> The place type was not moved into `atomos-error`, the candidate both
> readers might share: that crate's one job is an error said whole, as
> one line (decision 0200), which a line index with its cache would bend,
> and neither reader links it outside its tests. Item 8 reads with this.
>
> **Amended 2026-12-27** (block jsonadopt, its review's finding 3; the
> coordinator's ruling): the place type is a crate of its own,
> `atomos-text-location` -- `Location`, `Span` and `Lines`, moved out of
> `atomos-yaml` unchanged and the old place deleted -- because a third
> reader, `atomos-json`, names it too, and a reader of JSON that linked
> the reader of YAML for a type would be the bent dependency the first
> amendment accepted for one reader. `atomos-xml` depends on
> `atomos-text-location` alone, as `atomos-yaml` and `atomos-json` do;
> `atomos-error` stays without it, for the reason above.
>
> **Amended 2026-12-28** (block jsonwithheld, its review's decision 1;
> the coordinator's ruling): `atomos-text-location` names a place and the
> kind of what stood there -- `ValueKind`, by which every reader that
> implements serde's errors names a refused value in place of the value
> (C-SECRET-1) -- and depends for it on `serde_core` alone, serde's data
> model without its derive and without std.
>
> **Amended 2027-01-02** (block entrycharged2, roadmap M22.853; the
> finding codequality-r19-2): item 6's 4 GiB of decoded pixels, 2 GiB an
> entry and 8 GiB in all are one figure, `Limits::memory_bytes`, which
> the caller sets from what it has -- the helper its address space less
> its own frames -- and which has no default. Charged to it before each
> is held: the file, every entry expanded (`atomos-archive-read`'s
> `Entry::bytes` and `Entry::contents` take the caller's `Budget`, so
> that no caller holds an entry without a figure) and every picture's
> decoded pixels; what one entry and every entry together may expand to
> is that figure too. A picture's header is read from its first bytes
> before the rest is expanded, and the picture held to the most atomos
> reads a picture of that header to -- its image data twice over, an
> allowance chosen above what deflate's longest code makes of it, and 16
> MiB for the chunks beside it; a bound of atomos's, which a PNG valid
> by its specification may pass and is then refused -- so that a PNG of
> one pixel carrying gibibytes is refused by name, not ended by the
> helper's bound. Item 6 and item 1's `Entry::bytes` read with this.

## Context

The image editor research (`research/image-editor.md` §4, its E9) chose
OpenRaster 0.0.6 as the project file, with what OpenRaster lacks --
editable text, shapes and strokes, adjustments, masks, the original -- in a
namespace of atomos's own, and left the namespace's URI to be set. An
`.ora` is a file from anyone, read in the sandboxed decode helper; the
research asked for a strict reader under stated limits and three fuzz
targets. What other programs write was measured, not assumed: MyPaint
2.0.1 and Krita 5.2 (Debian 13's) were run on files of atomos's own
choosing in a throwaway system (`crates/atomos-openraster/tests/fixtures/interoperability/make-fixtures.sh`).

## Decision

1. **`atomos-openraster`**, an Apache-2.0 crate without GTK, is the one
   reader and writer of the project file, so that the Image Viewer's model
   and the sandboxed reader may both depend on it. Its ZIP is
   `atomos-archive`'s, which gains two things for it: an entry written
   without a time and so without an extra field (`Header::mtime` is an
   `Option`), which puts the `mimetype`'s data at byte 38, where
   shared-mime-info looks; and `Entry::bytes`, a stored entry's data
   borrowed from the archive in memory and held to its CRC-32, so that a
   project of pictures -- stored, being compressed already -- is held once,
   not twice. Its XML is `atomos-xml`'s (item 8).
2. **The namespace is `https://atomos.ts13.de/ns/openraster`**: under
   `atomos.ts13.de`, which Q-417 set for every identifier atomos coins, in
   MyPaint's form (`http://mypaint.org/ns/openraster`).
   It carries no version: nothing is versioned before 1.0, and the file
   says OpenRaster's own (`0.0.6`).
3. **A layer's extension is attributes, never elements**: `atomos:original`,
   `atomos:mask` and `atomos:drawing` name its files; `atomos:rendered-sha256`
   is the SHA-256 of its rendered PNG; every other attribute of the
   namespace is a parameter of the editor, carried and not read here. A
   layer whose PNG no longer has its digest -- another program repainted it
   -- is read as pixels, its extension dropped and said.
4. **The drawing is a strict subset of SVG 1.1** -- rectangles, ellipses,
   lines, paths of absolute `M`, `L`, `C` and `Z`, text of lines in one font
   (`atomos:line-height` beside each line's `dy`), groups, `matrix()` and
   `atomos:role` -- and anything outside it is refused, not passed over:
   the drawing is atomos's alone; other programs show the rendered pixels.
   A shape that says nothing of its style is painted with SVG's initial
   values (a black fill, no outline), and a text keeps its spaces
   (`xml:space="preserve"`) and holds no tab or line break in a line, so
   that any SVG renderer shows what the editor does.
5. **Reading is strict where atomos is concerned and tolerant where the
   specification lets a reader be**: the `mimetype` first, stored and
   exact; only names the stack refers to read, none leading out of the
   archive; every PNG's framing checked before decoding -- its header
   first, its image data one run, nothing after `IEND`, no animation, no
   critical chunk PNG does not define, no palette larger than its depth
   indexes; every name the stack refers to read once -- a name referred
   to twice is refused, so that what the archive expands to bounds what
   its reading holds; a repainted layer's stale names are neither read
   nor refused -- and only a file's, never a link's or a
   directory's; the composite of any size (MyPaint writes it in its
   tiles); a drawing the size of its layer; the root stack's forbidden
   attributes (MyPaint writes them), a stack's `x` and `y`, unknown
   elements, foreign attributes and blend modes of a program's own passed
   over, the last read as normal blending, each said -- an attribute
   passed over only where it says more than the specification's default,
   since Krita writes every default on every stack.
6. **The limits, each with its reason in `limits.rs`:** 2,000 layers and
   groups, elements 64 deep, 65,535 pixels a side, 4 GiB of decoded pixels
   (the helper sets its own), 8 MiB a document and 32 MiB all of them,
   1,000,000 figures, path segments and lines of text in all drawings
   together -- what they are read into, some 350 bytes each at the most
   -- 2 GiB an entry, 8 GiB in all, 10,000 entries. A document's size is
   held before it is expanded, so that a deflate ratio of its own bounds
   nothing the size does not.
7. **A layer's PNG is read as a structure, not decoded** (R22.6 amended
   in the rulebook): its chunks are walked by the one reader of a PNG's
   framing, `atomos-png` (decision 0251), a chunk at a time, and on top of
   that walk this crate checks what a layer's PNG must be -- its header
   first, its order, its palette, no critical chunk PNG does not define,
   no animation, nothing after `IEND` -- and decodes no pixel; decoding
   stays the picture loaders'.
8. **One XML reader, `atomos-xml`** (§5d rule 28): the stack and the
   drawings are read by the reader `atomos-escl` had of its own, moved
   into a leaf crate both use. It resolves names into the caller's own
   namespaces, so that an element holds no copy of its namespace's URI,
   and bounds -- each the caller's -- the bytes, the depth, the elements,
   an element's attributes and text, and the namespace declarations in
   scope, each a prefix lookup's cost; a namespace's URI is 256 bytes at
   the most. It refuses a document type, an entity of the document's own,
   an encoding other than UTF-8, a character XML cannot hold, an unbound
   prefix, an attribute given twice under one expanded name and text
   outside the root element. eSCL's documents are read the same way, so
   a scanner's capabilities and status are now refused where they hold --
   beyond what `atomos-escl`'s own reader refused (a document type, an
   entity of its own, more than 1 MiB, 32 levels or 10,000 elements, more
   than 4 KiB of text in an element, no single well-formed root):
   - a start tag whose attributes are not well formed (`<a b>`,
     `<a b=1>`), which the old reader, reading no attribute, passed over;
   - an attribute given twice under one expanded name;
   - an entity other than the five predefined ones in an attribute's value
     (the old reader read no attribute);
   - more than 64 attributes on an element, or more than 32 namespace
     declarations in scope (the old reader's bound was quick-xml's 256
     declarations on one element);
   - a namespace's URI longer than 256 bytes;
   - a name or a text that holds a character XML cannot hold (the old
     reader took a name through a lossy conversion);
   - a prefix no declaration binds;
   - an encoding other than UTF-8;
   - text, CDATA or a reference outside the root element.

   It stays strict: a device that shows one of these gets a named quirk
   with a simulator scenario that fails without it, as decision 0224's
   quirk table has them (SC-23) -- never a tolerance switch of the reader,
   which would loosen it for every document.
9. **Writing reads back**: `write` hands over only a file `read` takes
   under the same limits, so that no project is saved that cannot be
   opened again; the reader is the one statement of what a file may be.

## Consequences

- Krita reads atomos's file with every layer's pixels, name, visibility,
  blend mode, lock and opacity (in eight bits); MyPaint too, but keeps no
  canvas of its own: it takes the layers' extent in tiles of 64, which a
  layer partly off the canvas widens. Neither keeps atomos's extension.
- Five fuzz targets, two more than the research's three: the file whole
  besides its stack, a PNG's framing and a drawing, and the XML reader
  itself (`read_xml`).
- A save costs a reading of the file written: its documents parsed and
  each layer's pixels summed once more -- a second at most for a project
  of gigabytes, and no project is saved that cannot be opened. A project
  read from a file near a document's bound may be written larger than it
  was read, every default said and every character escaped; its save is
  refused by name, never written.
- A scanner that wrote one of item 8's refusals and scanned before is
  refused now, with the reader's reason in the scan service's error; the
  remedy is that device's quirk, not a looser reader.

## Alternatives

- **The namespace under a version** (`.../ns/openraster/1`): versioning
  is ruled out before 1.0.
- **Passing over what the SVG subset does not know**: a drawing changed
  outside atomos would be edited without what was changed.
- **Holding the composite to the canvas's size**: every MyPaint file
  would be refused.
- **`zip` or a second ZIP reader**: decision 0135.
- **A second XML reader beside `atomos-escl`'s**: §5d rule 28; the two
  had already drifted apart in what they bound.
- **The writer checking each limit itself**: a second statement of what
  the reader takes, which drifts from it; reading back is the one.
