# JPEGs written from known pictures

The JPEGs `tests/dct.rs` decodes, each written by Pillow 11.1.0 (with
libjpeg-turbo's libjpeg 6.2 interface) on 2026-12-24 from a picture of
8-by-8 blocks of flat colour: block (`bx`, `by`) of a picture is colour
`(bx + 3 * by) mod 8` of

    (200, 30, 40), (20, 180, 60), (30, 40, 210), (240, 240, 20),
    (10, 10, 10), (250, 250, 250), (128, 64, 192), (90, 200, 200)

-- the picture `tests/dct.rs` draws again as its oracle. Every block lies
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
| `rgb-64.jpg` | the picture at 64 by 64, `save(f, quality=100, subsampling=0)` |

`SHA256SUMS` holds each file's SHA-256.
