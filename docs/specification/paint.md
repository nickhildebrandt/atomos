# Specification: the display list and its rasteriser

The requirements of atomos's one display list and its CPU rasteriser
(`atomos-paint`, roadmap M22.191, [decision
0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
§2-§4), of the one resampler the rasteriser resizes by (`atomos-resample`;
the decode helper resizes nothing, [decision
0421](../decisions/0421-one-picture-library-of-atomos-s-own.md)), and of
how a helper's frame reaches its parent ([decision
0247](../decisions/0247-the-decode-helper.md): in memory the program made,
which the program seals), each once, with a stable identifier that is
never reused (decision 0259: the test strategy's specification, a page per
area). Each row is written as [the specification's README](README.md)
says; this page's ids are `REQ-PAINT-<n>`. The list is drawn from
documents that come from outside the machine, so the rasteriser is of
major integrity; the frame's seals are critical, because a frame the
helper can still change after the program checked it lets a hostile
picture change memory the program reads (decision 0259, section 6). ISO
32000-2 is cited by its clauses (ISO 32000-2:2020).

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-PAINT-1 | The rasteriser shall draw the same pixels for a region drawn as one tile and drawn as any tiling of it, at any count of threads. | [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §2 | in force | functional.correctness | major | test: property, metamorphic, boundary; analysis: fuzz targets `paint_display_list` |
| REQ-PAINT-2 | The rasteriser shall draw the same pixels for the same list, transform and region on every run. | [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §2 | in force | functional.correctness | major | test: property, metamorphic; analysis: fuzz targets `paint_display_list` |
| REQ-PAINT-3 | When a request's generation is stale, the rasteriser shall stop its work before its next item and before it rasterises its next block. | [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §3 | in force | performance.time-behaviour | major | test: state-transition |
| REQ-PAINT-4 | The rasteriser shall composite each of the sixteen blend modes of ISO 32000-2 §11.3.5 by the formulas of W3C Compositing and Blending Level 1. | [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §2; ISO 32000-2 §11.3.5; W3C Compositing and Blending Level 1 | in force | functional.correctness | major | test: partition, differential |
| REQ-PAINT-5 | The display list shall carry each item's provenance -- its source and byte range -- and each glyph's Unicode text and box, whether the glyph is drawn or not. | [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §2 | in force | functional.completeness | major | test: partition |
| REQ-PAINT-6 | The rasteriser shall keep a glyph's coverage as an entry of the document's one store, keyed by its font, its glyph, its size in quarter pixels and its sub-pixel offset. | [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §3 | in force | performance.resource-utilisation | major | test: decision-table, differential, partition |
| REQ-PAINT-7 | If an item's bounds miss a block, then the rasteriser shall not draw the item there. | [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §3 | in force | performance.time-behaviour | major | test: boundary, property |
| REQ-PAINT-8 | The resampler shall resize a raster by Lanczos3 in premultiplied linear light, so that the light of its pixels is averaged, not their encoded samples, and a transparent pixel lends its neighbours no colour. | [0247](../decisions/0247-the-decode-helper.md); [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §4; IEC 61966-2-1 | in force | functional.correctness | major | test: boundary, partition, decision-table, property |
| REQ-PAINT-9 | The program shall read a helper's frame only after it has sealed the frame's memory against growing, shrinking, writing and further sealing and checked that it is exactly as long as the header's planes packed one after another. | [0247](../decisions/0247-the-decode-helper.md); [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §4 | in force | security.integrity | critical | test: state-transition, decision-table |
| REQ-PAINT-10 | The helper shall write a frame into the memory file its request brought, from the file's start, and hand over no descriptor of its own. | [0247](../decisions/0247-the-decode-helper.md); [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §4 | in force | security.integrity | critical | test: partition |
| REQ-PAINT-11 | When it is to allocate a buffer of its own, the rasteriser shall first reserve the buffer's bytes from the document's budget and hold them while the buffer lives; if the budget refuses, then it shall stop the tile with the refusal and never abort. | [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §3 | in force | performance.resource-utilisation | major | test: boundary, fault-injection; analysis: fuzz targets `paint_display_list` |
| REQ-PAINT-12 | The rasteriser shall never panic or hang on any display list or for want of a thread: clips and groups nested deeper than its bound are left out and named, a colour or opacity outside nought and one is held to them, and a thread the system will not make is gone without, its blocks drawn by the threads that were made. | [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md); CONTRIBUTING §7 | in force | reliability.fault-tolerance | major | test: fault-injection, boundary; analysis: fuzz targets `paint_display_list` |
| REQ-PAINT-13 | The rasteriser shall draw paths, strokes, images, shadings, patterns and transparency groups -- isolated and knockout, with soft masks of alpha and of luminosity, their backdrop and their transfer -- as ISO 32000-2 clauses 8 and 11 define them; where vello_cpu offers no exact form, it shall draw the nearest and name the item and the form in the tile's departures. | [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §2; ISO 32000-2 §8.5, §8.7, §8.9, §11.4, §11.6 | in force | functional.correctness | major | test: decision-table, partition, boundary, scenario; analysis: fuzz targets `paint_display_list` |
| REQ-PAINT-14 | The display list shall carry each colour and each image in its source space, and the rasteriser shall convert it into sRGB at the item it draws, an ICC space's transform kept as an entry of the document's store under the profile's identity. | [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §3; ISO 32000-2 §8.6, §10.4.2.4 | in force | functional.correctness | major | test: partition, state-transition |

REQ-PAINT-3 stops at items and blocks, not at `vello_cpu`'s strips, as
the brief asked: `vello_cpu` rasterises a block in one call and offers no
point within it to stop; a block of 256 by 256 pixels took 3.4 to 5.4 ms
of a busy page (measurement 0362). REQ-PAINT-11 holds paint's own
buffers; what `vello_cpu` allocates within itself is not budgeted.

The oracles: the blend modes are held against W3C Compositing and Blending
Level 1's formulas, written again in `crates/atomos-paint/tests/blending.rs`
from the specification and fed the inputs the eight-bit pipeline holds;
the goldens of `crates/atomos-paint/tests/golden/paints/` -- an even-odd star, a
linear gradient, a turned pattern and a shading, each in eight bits and in
floats -- are blessed with `ATOMOS_BLESS=1` after a person has looked at
them. Ghostscript's and MuPDF's renders of the same cases are lab data, not
a gate, until the interpreter (M22.192) draws the corpus's pages.
