# Fax streams of upstream hayro's tests

Four of upstream hayro's CCITT test streams (hayro-ccitt's `tests/streams/`
at commit abc33a272, as `atomos-ccitt`'s `tests/fixtures/streams/` carries
them, written there as hex; its `ATTRIBUTION.md`), its bytes written back
here on 2026-12-24. Each codes upstream's picture of 211 by 96:

| File | Coding |
| --- | --- |
| `g3_1d_eol.bin` | T.4 one-dimensional, an end of line before each row |
| `g3_2d_byte_align.bin` | T.4 two-dimensional (`/K 1`), each row byte-aligned |
| `g4_eofb.bin` | T.6, ended by its end of block |
| `g3_1d_truncated_line.bin` | as `g3_1d_eol.bin`, row 40 cut short |

`SHA256SUMS` holds each file's SHA-256.
