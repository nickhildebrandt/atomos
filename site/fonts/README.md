# The site's typefaces

The start page sets two typefaces of its own. Both are served from the site,
in `site/assets/`, and never from another site. Body text is set in the reader's
system face, which costs no download.

| File | Typeface | Used for | Licence | Taken from |
| --- | --- | --- | --- | --- |
| `sora-600.woff2` | Sora SemiBold, version 2.000 | headlines and the large figures | SIL Open Font License 1.1, no Reserved Font Name, [sora.OFL.txt](sora.OFL.txt) | Debian 13's `fonts-sora` 0+git20201221+ds-3, `Sora-SemiBold.otf`, which Debian builds from its sources |
| `jetbrains-mono-400.woff2` | JetBrains Mono NL Regular, version 2.304 | the terminals and the machine's file | SIL Open Font License 1.1, [jetbrains-mono.OFL.txt](jetbrains-mono.OFL.txt) | Debian 13's `fonts-jetbrains-mono` 2.304+ds-5, `JetBrainsMonoNL-Regular.ttf` |

Each file keeps only the characters the site sets: Latin, the general
punctuation, arrows, the box drawing the terminals draw with, and `✓` and
`✗`. Each keeps its whole name table, which says its copyright and its
licence, so a file never travels without them. Each was cut with fontTools's
subsetter, from the package's file:

```sh
pyftsubset <file> --flavor=woff2 --name-IDs='*' \
  --unicodes='U+0020-007E,U+00A0-00FF,U+2010-2027,U+2030-203A,U+2190-2199,U+2212,U+2500-257F,U+2580-259F,U+25B6,U+2713,U+2717' \
  --layout-features='kern,liga,tnum,lnum'   # 'kern' alone for JetBrains Mono
# Sora without the box drawing, the triangle and the two marks: it
# sets no terminal.
```

Debian's copyright file lists JetBrains Mono under Apache-2.0. The font files
themselves, and the upstream project, say the SIL Open Font License 1.1, so the
site follows the files.

Sora was chosen over IBM Plex Sans and Manrope (round 3 of the site's
design, 2026-12-21). Plex Sans reserves the name Plex, so a subset would
have to be renamed, and Debian ships it in contrib, because its hinting
needs a proprietary tool. Manrope was the more generic of the two left.
