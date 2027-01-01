# A large picture of one colour, and hostile streams

The picture `tests/heap.rs` decodes to hold a JPEG 2000 decode's memory
to its reservations, written by Pillow 11.1.0 on 2026-12-25 from an RGB
picture of 2,048 by 2,048 pixels, all (200, 100, 50): one colour, so
that the file is small and the decode's buffers as large as any picture
of its size. Its JPEG twin, `flat-2048-progressive.jpg`, is the one JPEG
decoder's, in `crates/atomos-jpeg/data/pictures/`.

| File | Pillow's call |
| --- | --- |
| `flat-2048.j2k` | `save(f)` to a `.j2k` name: a lossless codestream by OpenJPEG |

The hostile streams `tests/heap.rs` holds to their budget, each written
by hand on 2027-01-01 by the bits ITU-T T.88 and T.800 lay down, as a
review round's harness wrote them, or as AFL saved them:

| File | What it is |
| --- | --- |
| `symbols-of-no-width.page` | A JBIG2 page of 1 by 1 pixel (T.88 Annex D.3) holding one symbol dictionary of 2^20 symbols of no pixels, one row high, all exported, Huffman coded by the standard tables B.4, B.2 and B.1 (attack-r30, pdf.md F7) |
| `tall-1-by-65552.j2k`, `tall-1-by-1048832.j2k` | archreview-r184's probes j2k-tall-4 and j2k-tall-64 (strand Q2, `j2k_header(1, 16388 * N, ...)` of its harness, N 4 and 64): JPEG 2000 codestreams one sample wide and 65,552 or 1,048,832 high, one tile, one component, no decomposition level, code-blocks of 4 by 4 and no precinct sizes, so that each precinct is 1 by 8,192 code-blocks and its tag trees 13 levels deep, and 64 bytes of 0x80 as the tile's data (attack-r30, pdf.md D5) |
| `tall-32-by-8984.j2k`, `tall-32-by-16408.j2k` | The two hangs AFL saved running `decode_jpeg2000_raw` for 180 s on lj-cut4 3bf724a9e80 (archreview-r159, strand Q2, finding Q2-8): codestreams of 32 by 8,984 and 32 by 16,408 samples of three components, one decomposition level and code-blocks of 4 by 4 |

`SHA256SUMS` holds each file's SHA-256.
