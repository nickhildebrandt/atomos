# A large picture of one colour

The picture `tests/heap.rs` decodes to hold a JPEG 2000 decode's memory
to its reservations, written by Pillow 11.1.0 on 2026-12-25 from an RGB
picture of 2,048 by 2,048 pixels, all (200, 100, 50): one colour, so
that the file is small and the decode's buffers as large as any picture
of its size. Its JPEG twin, `flat-2048-progressive.jpg`, is the one JPEG
decoder's, in `crates/atomos-jpeg/data/pictures/`.

| File | Pillow's call |
| --- | --- |
| `flat-2048.j2k` | `save(f)` to a `.j2k` name: a lossless codestream by OpenJPEG |

`SHA256SUMS` holds its SHA-256.
