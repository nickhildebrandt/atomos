# Large pictures of one colour

The pictures `tests/heap.rs` decodes to hold a decode's memory to its
reservations, each written by Pillow 11.1.0 on 2026-12-25 from an RGB
picture of 2,048 by 2,048 pixels, all (200, 100, 50): one colour, so
that the files are small and the decodes' buffers as large as any
picture of their size.

| File | Pillow's call |
| --- | --- |
| `flat-2048-progressive.jpg` | `save(f, quality=90, subsampling=0, progressive=True)`, libjpeg-turbo's libjpeg 6.2 interface |
| `flat-2048.j2k` | `save(f)` to a `.j2k` name: a lossless codestream by OpenJPEG |

`SHA256SUMS` holds each file's SHA-256.
