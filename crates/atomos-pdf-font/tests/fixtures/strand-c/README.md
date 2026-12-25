# Strand C's files of the font layer

Nine files of the pdf.js test suite that strand C of the engine's research
named for the font layer (decision 0254, roadmap M22.190), read by
`tests/strand_c.rs`. Each stands for a class of fonts viewers have failed on.

They are the files of the same names in pdf.js's
`test/pdfs/` at commit `fee7cd0a70f98f3b3daed070ea6a3e16596b842d`
(github.com/mozilla/pdf.js, committed 2026-12-21), all of them committed
files of the suite, none a link to a file elsewhere. pdf.js is under the
Apache License 2.0, as its `LICENSE` at that commit says; the files are
redistributed under it (`LICENSES/Apache-2.0.txt` of this repository
holds its text). Five are byte for byte pdf.js's; four are changed only
in bytes no font reads, because the tree holds a file without a NUL byte
as text, and text is UTF-8 (CONTRIBUTING §1). Each change keeps the
file a valid PDF, its cross-reference table and `startxref` written
anew for the offsets that moved:

- `poor_man_bold.pdf`, `vertical_rotated_fallback_glyphs.pdf`: the
  comment of line 2 that marks a file binary, four bytes above 0x7F, is
  `%ATOM`, as long.
- `issue8372.pdf`: that comment, and the string `(v\xEE)` its page
  shows written as the hexadecimal string `<76EE>`, the same two bytes;
  its content stream's `/Length` 46 is 48.
- `issue2840.pdf`: its `ToUnicode` stream, object 11, stored without
  its `/FlateDecode` filter, the ASCII it decodes to with its lines
  ended by LF where they were ended by CR LF, its `/Length` 2047; and
  each entry of its cross-reference table ended by a space and LF, the
  other two-byte end of line ISO 32000-2 section 7.5.4 allows -- the
  repository keeps a text file's lines ended by LF.

pdf.js's own files' SHA-256, for those four: `poor_man_bold.pdf`
`3c6e23a23a9893d87f96574a31e052f251dc71b2b73e623a4dcc3d4b53756421`,
`vertical_rotated_fallback_glyphs.pdf`
`ad031071cdff838c8527eaaf3249c75706b15ca0d6a8a6844e5f9b60eb428523`,
`issue8372.pdf`
`660d63348bc4f0835286393dcfe2285bc87f9884c57a451388492ac29e42307d`,
`issue2840.pdf`
`5eacce1a54086198b7eb7513bfbfd0254dc651ce4be94bcfe75369001a8395b3`;
the table gives each file as kept.

| File | SHA-256 | The class it stands for |
| --- | --- | --- |
| `issue2537r.pdf` | `6e7bd57ffa12dfc05de588ef2102f00829b95beb2368404351c2a4fe7c9ae8fc` | an embedded TrueType subset whose `head` gives `indexToLocFormat` 256, whose `hhea` counts more metrics than glyphs, and whose `ToUnicode` maps nothing: text from the `post` names |
| `issue11131_reduced.pdf` | `d4d492c6b5dbf6b635f87656210372bd2e3860710d33b9f5c9b7eed841588b06` | an embedded TrueType subset whose `loca` offsets are out of order |
| `XiaoBiaoSong.pdf` | `1ea20b84d94b90fa1ccb08bdd2e79e710071e0593fde6d547ab1cd4a3ebc0f88` | simple TrueType fonts S22PDF wrote, named in GBK, showing GBK codes of two bytes |
| `issue8372.pdf` | `cace8cb88889e5cfd3fdcb9488f9beb7dca99609edea41afd656a3add3470810` | a CIDFont of Adobe-GB1 not embedded, shown through `UniGB-UTF16-H` |
| `vertical_rotated_fallback_glyphs.pdf` | `04602fec682304dfc379c13cbf8a42c7b048ce4dccfa97f230d21e88444f2b36` | vertical CIDFonts of Adobe-Japan1 not embedded, each with its own `/W2`, `/DW2` or `/W` |
| `poor_man_bold.pdf` | `af14ca50dec300d6488d623a1908c969a0e2041a5203fbe3eb1e24a3d61c2ba6` | standard fonts not embedded, one of them showing Hebrew by `/Differences` |
| `issue2840.pdf` | `a7b68034ff094026c16ea24249556e2c5e1694395072b6796d67bdccaad85fc5` | a CIDFont named `Arial,Bold`, not embedded, showing Cyrillic by its `ToUnicode` |
| `issue5244.pdf` | `c58e678695d2e987491236c17e8152f403d885da27f0992f4f4b6a5202b3261c` | a CIDFont named `TimesNewRoman,Bold`, not embedded, showing Polish letters by its `ToUnicode` |
| `bug1650302_reduced.pdf` | `126f650fc22544ecf451adc4a321072261ab7edeba3926aeab8dc92c441f06ee` | an embedded CIDFont whose `/CIDToGIDMap` is a stream and whose `ToUnicode` is the name `Identity-H` |

What the tests hold each file to was read from the files once, on
2026-12-24, by fontTools 4.57 (Debian's `python3-fonttools`) and by hand:
the boxes of the embedded programs' glyphs, as the extent of their
on-curve points (a `glyf` header's box may lie a unit outside them or take
in a contour of one point, which draws nothing; for
`bug1650302_reduced.pdf`, whose program is cut short, from its `glyf`
bytes) -- for `issue11131_reduced.pdf` each glyph's data running to the
next greater `loca` offset --, their `post` names, the `/W`, `/W2`, `/DW2` and
`/CIDToGIDMap` the files state, and the strings their pages show. The
test faces that draw the fonts not embedded are the tests' own
(`tests/common/sfnt.rs`), never the machine's.
