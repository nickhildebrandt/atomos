# JPEG 2000 images of known pictures

The JPEG 2000 images `tests/jpx.rs` decodes. Each but `icc-grey.jp2` is
lossless (the reversible 5/3 wavelet), so that a decode gives back the
very picture it was written from -- the picture `tests/jpx.rs` draws again
as its oracle. Written on 2026-12-24 but where said:

| File | Picture | Written by |
| --- | --- | --- |
| `rgb.j2k` | RGB, 32 by 24: (`8x mod 256`, `10y mod 256`, `4(x + y) mod 256`) | Pillow 11.1.0, `save(f, irreversible=False)`: a raw codestream |
| `rgb.jp2` | the same picture | the same call: a JP2 file, sRGB |
| `rgba.j2k` | the same picture with the same opacity | the same call: a raw codestream of four components |
| `rgba.jp2` | the same picture with an opacity of `xy mod 256` | the same call: a JP2 file with four components |
| `indices.j2k` | one 8-bit component, 16 by 8: `x + 16y` | the same call |
| `flat-64.j2k` | RGB, 64 by 64, every pixel (200, 100, 50); five decomposition levels | the same call |
| `indices-16.j2k` | one 16-bit component, 4 by 4: `1000i` for the `i`-th pixel | Pillow 11.1.0, mode `I;16`, `save(f, irreversible=False)` |
| `icc-grey.jp2` | a grey picture under an embedded ICC profile of 340 bytes (a `colr` box of method 2) | upstream hayro's test corpus at commit abc33a272, `integration_icc_gray.jp2`, as `atomos-jpeg2000`'s `tests/fixtures/streams/` carries it (its `ATTRIBUTION.md`); lossy, so only its colour space is held, not its samples |
| `indices-4.j2k` | one 4-bit component, 16 by 8: `(x + y) mod 16` | OpenJPEG 2.5.3's `opj_compress -F 16,8,1,4,u -n 3` (Debian's `libopenjp2-tools` 2.5.3-2.1~deb13u2, unpacked, never installed), its input one byte a sample |

`SHA256SUMS` holds each file's SHA-256.
