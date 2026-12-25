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
| `halftone_global.globals`, `halftone_global.page` | `halftone_global.jbig2`: a pattern dictionary in the globals, a halftone region on the page | `maze.pbm`, 155 by 101 |

The pictures are upstream's references (`honeycomb.png`, `maze.png`)
written by Pillow 11.1.0 as raw PBM (`convert("1").save(f)`): one bit a
pixel, 1 black, each row padded to a byte.

`SHA256SUMS` holds each file's SHA-256.
