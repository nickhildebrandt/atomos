# JBIG2 pages split as a PDF holds them

Upstream hayro's JBIG2 test files (hayro-jbig2's `tests/`, at commit
abc33a272, as `atomos-jbig2`'s `tests/fixtures/` carries them; its
`ATTRIBUTION.md`), each a sequential file (ITU-T T.88 Annex D.1) cut on
2026-12-24 into the two streams a PDF image holds (ISO 32000-2 section
7.4.7): its file header dropped, the segments of page association 0 into
`<name>.globals`, the `/JBIG2Globals` stream, and the rest into
`<name>.page`, the image's own data (Annex D.3) -- as `atomos-jbig2`'s
`tests/common/mod.rs` `split` cuts them.

| Streams | From | Picture |
| --- | --- | --- |
| `symbol_global.globals`, `symbol_global.page` | `symbol_global.jbig2`: a symbol dictionary in the globals, a text region on the page | `honeycomb.pbm`, 163 by 109 |
| `generic_template0.page` | `generic_template0.jbig2`: a generic region of template 0 on a page, no globals (its file header dropped, the rest as it is) | none: the tests compare a cut stream's decode with the whole's |
| `halftone_grid_of_21_million_cells_off_its_region.globals`, `halftone_grid_of_21_million_cells_off_its_region.page` | archreview r82's AFL run (atomos's own, as `atomos-jbig2`'s `tests/fixtures/embedded/` carries it): a pattern dictionary in the globals, a halftone region on a page of 155 by 101 whose grid of 1,179,682 by 18 cells lies off the region | none: the test holds the decode's size and that it is whole |
| `halftone_global.globals`, `halftone_global.page` | `halftone_global.jbig2`: a pattern dictionary in the globals, a halftone region on the page | `maze.pbm`, 155 by 101 |

The pictures are upstream's references (`honeycomb.png`, `maze.png`)
written by Pillow 11.1.0 as raw PBM (`convert("1").save(f)`): one bit a
pixel, 1 black, each row padded to a byte.

`SHA256SUMS` holds each file's SHA-256.
