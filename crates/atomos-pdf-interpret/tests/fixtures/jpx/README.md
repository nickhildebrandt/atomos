# JPEG 2000 images of known pictures

The JPEG 2000 images `tests/images.rs` and `tests/colours.rs` draw: an image of `JPXDecode`
leaves its colour space -- and, under `/SMaskInData`, its opacity -- to its
data. Each but `cmyk.jp2` and `icc-rgb.jp2` is a copy of `atomos-pdf-image`'s `tests/fixtures/jpx/` file of
the same name, copied on 2026-12-28 (a crate reads nothing from another
crate's `tests/`, CONTRIBUTING section 5d rule 7); that directory's
`README.md` says how each was written; `cmyk.jp2` is upstream hayro's
test corpus at commit abc33a272, `integration_cmyk.jp2`, as
`atomos-jpeg2000`'s `tests/fixtures/streams/` carries it (its
`ATTRIBUTION.md`), copied the same day; `icc-rgb.jp2` is that directory's
`integration_icc_rgb.jp2`, of the same origin, copied the same day:

| File | Picture | Its colour as the data says it |
| --- | --- | --- |
| `indices.j2k` | one 8-bit component, 16 by 8: `x + 16y` | grey: one component, no colour box |
| `rgb.jp2` | RGB, 32 by 24: (`8x mod 256`, `10y mod 256`, `4(x + y) mod 256`) | sRGB |
| `rgba.j2k` | the same picture with an opacity of `xy mod 256` | RGB with an opacity: four components, no colour box, no space in the dictionary |
| `rgba.jp2` | the same picture with the same opacity | sRGB, its fourth component the opacity |
| `icc-grey.jp2` | a grey picture, lossy | an embedded ICC profile of 340 bytes |
| `icc-rgb.jp2` | an RGB picture of 128 by 96, lossy | an embedded ICC profile of three components |
| `cmyk.jp2` | a CMYK picture of 128 by 96, lossy | CMYK (a `colr` box of method 1, space 12) |

`SHA256SUMS` holds each file's SHA-256, the same as the original's.
