# JPEGs written from known pictures

The JPEGs the one JPEG decoder's tests decode -- and, through the PDF
engine's `DCTDecode`, `crates/atomos-pdf-image/tests/dct.rs`, and the decode
helper's answer to a refused decode, `crates/atomos-picture-loader`'s
`src/decode/jpeg.rs` -- the crate's data, so that each of them reads it
(CONTRIBUTING §5d rule 7). Each was written by Pillow 11.1.0 (with
libjpeg-turbo's libjpeg 6.2 interface) unless a table below says another
way, on 2026-12-24 unless said, from a picture of 8-by-8 blocks of flat colour: block
(`bx`, `by`) of a picture is colour `(bx + 3 * by) mod 8` of

    (200, 30, 40), (20, 180, 60), (30, 40, 210), (240, 240, 20),
    (10, 10, 10), (250, 250, 250), (128, 64, 192), (90, 200, 200)

-- the picture the tests draw again as their oracle (`tests/common/mod.rs`'s
`source`). Every block lies
on the 8-by-8 grid of the DCT, so each is one coefficient, and a decode
lies within the rounding of the colour transform of the colour the block
was written in. Each file was written with the call beside it, on an RGB
picture of 32 by 24 unless said otherwise:

| File | Pillow's call |
| --- | --- |
| `rgb.jpg` | `save(f, quality=100, subsampling=0)` |
| `progressive.jpg` | `save(f, quality=100, subsampling=0, progressive=True)` |
| `rgb-stored.jpg` | `save(f, quality=100, subsampling=0, keep_rgb=True)`: RGB stored as it is, under an Adobe marker of transform 0 |
| `grey.jpg` | `convert("L").save(f, quality=100)` |
| `cmyk.jpg` | `convert("CMYK").save(f, quality=100)`: Pillow's CMYK is (255 - R, 255 - G, 255 - B, 0), stored inverted under an Adobe marker of transform 0 |
| `cmyk-inks.jpg` | written on 2026-12-26 from a CMYK picture of 32 by 24 whose blocks are inks of every level of black -- block colour `(bx + 3 * by) mod 8` of `tests/common/mod.rs`'s `INKS`, (200, 30, 40, 0) to (90, 200, 200, 160) -- with `save(f, quality=100)`: stored inverted under an Adobe marker of transform 0, so that a conversion that ignores K, or does not invert it, shows (`tests/colours.rs`) |
| `rgb-64.jpg` | the picture at 64 by 64, `save(f, quality=100, subsampling=0)` |
| `flat-2048-progressive.jpg` | not of blocks: an RGB picture of 2,048 by 2,048 pixels all (200, 100, 50), written on 2026-12-25 with `save(f, quality=90, subsampling=0, progressive=True)`, so that the file is small and the decode's buffers as large as any picture of its size (`tests/heap.rs`) |
| `rgb-420-progressive.jpg` | written on 2026-12-26 with `save(f, quality=100, subsampling=2, progressive=True)`: its chroma sampled at half of each side (4:2:0), so that the working set of a frame of MCUs of six blocks is reserved (`tests/budget.rs`) |
| `flat-4096-progressive-420.jpg` | not of blocks: an RGB picture of 4,096 by 4,096 pixels all (200, 100, 50), written on 2026-12-26 with `save(f, quality=90, subsampling=2, progressive=True)`: the buffers of a subsampled frame as large as any picture of its size, whole and at a half (`tests/heap.rs`) |
| `wide-65500-progressive-420.jpg` | not of blocks: an RGB picture of 65,500 by 64 pixels all (200, 100, 50), libjpeg's widest, written on 2026-12-26 with `save(f, quality=90, subsampling=2, progressive=True)`: the rows a row of MCUs is decoded into as wide as a frame's can be (`tests/heap.rs`) |

Two were rewritten from those by libjpeg-turbo 2.1.5's `jpegtran` on
2026-12-26, as sequential frames of three scans of one component each --
`jpegtran -copy none -scans three-scans.txt`, the script `0;`, `1;`, `2;`
on three lines -- so that the decoder keeps every coefficient until the
last scan:

| File | From |
| --- | --- |
| `rgb-scans.jpg` | `rgb.jpg` (`tests/budget.rs`) |
| `flat-2048-scans.jpg` | `flat-2048-progressive.jpg` (`tests/heap.rs`) |

One was rewritten from `rgb.jpg` by the same `jpegtran` on 2026-12-26
with a restart marker after every MCU -- `jpegtran -copy none -restart
1B` -- so that a scan's data hold restart markers, which have no length
(`tests/budget.rs`):

| File | From |
| --- | --- |
| `rgb-restart.jpg` | `rgb.jpg` |

One file was written by no encoder, byte by byte from ITU-T T.81's syntax
on 2026-12-26, as no encoder at hand writes it:

| File | Its bytes |
| --- | --- |
| `two-bands.jpg` | a baseline frame of 8 by 8 samples and two components (IDs 1 and 2, sampling 1 by 1, both on a quantisation table of all ones), one scan of both: a DC table coding the categories 0 to 11 in four bits each (`0000` to `1011`), an AC table coding the end of block alone (`0`), and each block its DC coefficient alone -- 576 for the first component and -704 for the second, so that T.81's inverse DCT (A.3.3) gives every sample 128 + 576 / 8 = 200 and 128 - 704 / 8 = 40 -- the scan's 30 bits padded with ones to `a9 01 49 fb` |

`SHA256SUMS` holds each file's SHA-256.
