# fonts

## Summary

Every script atomos's translations are written in, and every script of the
web, has a face on a machine that shows a person's text, and emoji are drawn
in colour (the owner, 2026-12-26 17:02; [decision 0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §5).
Before this module the desktop's faces -- Cantarell for the interface and
DejaVu Sans, Serif and Sans Mono, Debian's packages the
[desktop](desktop.md) installs -- covered 102 of the 135 languages atomos
ships translations in: Chinese, Japanese, Korean, the scripts of India, Thai,
Burmese, Khmer, Tibetan, Amharic, Santali and Shavian were drawn as boxes;
Urdu, Pashto and Sindhi lost single letters; and Georgian and Greek one
string each -- a capital of Georgian's Mtavruli, and a private-use character
in the Greek credits of the Document Scanner, a defect of the catalogue,
taken out (the study uifontcoverage, measured 2026-12-26 over every
catalogue and every face of Debian 13).

The module lays, under `/usr/share/fonts/noto`:

| Face | For | Release | In the image |
| --- | --- | --- | --- |
| Noto Sans Arabic, Bengali, Devanagari, Ethiopic, Georgian, Gujarati, Gurmukhi, Kannada, Khmer, Malayalam, Myanmar, Ol Chiki, Oriya, Shavian, Sinhala, Tamil, Telugu, Thai; Noto Serif Tibetan (Noto has no Sans) | the scripts of 33 languages; Arabic and Georgian for the letters DejaVu Sans lacks | Noto's monthly release `noto-monthly-release-2026.12.01`, its unhinted variable files: every weight in one file, Shavian's one static Regular aside | 4.67 MB |
| Noto Sans CJK, one collection of its Japanese, Korean, Simplified Chinese, Traditional Chinese and Hong Kong faces | Han, kana, Hangul | noto-cjk `Sans2.004`, the variable collection: every weight | 18.29 MB |
| Noto Color Emoji, COLRv1 | emoji, in colour | noto-emoji `v2026-09-24-unicode18_0`, Unicode 18.0 (decision 0205) | 2.61 MB |

Each is its project's own file as published at its release's tag, never a
distribution's build of it ([decision 0300](../decisions/0300-the-exit-from-debian.md)
point 2: fonts as their makers' binaries), downloaded at build time and held
to the SHA-256 the module writes -- a pinned download of the lock list
([packages](../build/packages.md#a-download-pinned-in-the-lock-list)), as
k3s's binary is. Sizes are of the image's root, packed as its squashfs packs
it (uifontcoverage §3): about 26 MB in all.

**The order by language** is written once, as fontconfig reads it,
`/etc/fonts/conf.d/56-atomos-faces.conf`; GTK's Pango and Chromium both
ask fontconfig, so both draw by it:

- the face a program asks for by name first for what it holds --
  Cantarell, the interface's, which is also the first face of `sans-serif`,
  the one a web page asks for -- and DejaVu Sans Mono first wherever
  monospace is asked for: fontconfig would otherwise put a face that
  covers the text's language before it, a Japanese terminal's Latin in the
  CJK face's forms;
- DejaVu Serif first wherever `serif` is asked for: Debian's
  `60-latin.conf` names Noto Serif first, which the PDF engine's faces
  carry (decision 0254 section 5), and no face the engine carries for
  documents becomes one of the session's. This is the image's one order of
  faces: the desktop module kept its own rule of the generic families
  until the order became this module's alone (one technology once,
  D-20261226-2153), and the session's faces are held to the ones
  fontconfig answers without the engine's faces, in the desktop's QEMU
  test of its fonts;
- Han in its region's forms: for each language tag GTK hands from a locale
  (`zh-cn`) and Chromium from a page (`zh-CN`, `zh-Hans`), the collection's
  face of that region -- JP for `ja`, KR for `ko`, SC for `zh`, `zh-cn`,
  `zh-sg` and `zh-hans`, TC for `zh-tw` and `zh-hant`, HK for `zh-hk` and
  `zh-mo` -- each with a strong binding, ahead of fontconfig's reckoning of
  a face's coverage of the language, which gives every one of them the
  collection's first face, the Japanese (measured on the faces, 2026-12-26);
- Urdu, Pashto and Sindhi in Noto Sans Arabic, each of their tags (`ur`,
  `ur-pk`, `ur-in`, `ps`, `ps-af`, `ps-pk`, `sd`, `sd-pk`, `sd-in`) with the
  same strong binding: DejaVu Sans lacks a letter of each (Urdu's U+06C1,
  U+06D2 and U+06D3, Pashto's U+06CD, Sindhi's U+06FE), and fontconfig,
  which ranks Noto Sans Arabic first for Urdu and Pashto by its coverage,
  ranks DejaVu Sans first for Sindhi -- a word would change face at the
  letter (measured on the booted image, 2026-12-26); Arabic, Persian,
  Kurdish and Uyghur keep DejaVu Sans, which has every letter of their
  catalogues;
- every other script by its one face of the set, as fontconfig finds it by
  its coverage of the language;
- emoji by fontconfig's own generic family `emoji`, which names Noto Color
  Emoji first: a character drawn as emoji by itself, or asked to be by its
  variation selector, is drawn in colour, and one drawn as text by itself
  stays black.

**The licence** is SIL's Open Font License 1.1, its text at
`/usr/share/doc/noto/OFL-1.1` as noto-cjk publishes it (noto-emoji's beside
its faces is the same file), and `/usr/share/doc/noto/copyright`, in
Debian's machine-readable format, names every face, its release, its address
and its copyright -- where every package of the image keeps its own.

fontconfig's cache of the faces is built with every other at the build's
end, over the finished tree ([sandbox](../build/sandbox.md), §15.18), so no
start of a program builds one. What the faces cost is measured in
[0438](../measurements/0438-the-starts-and-the-image-with-the-faces-and-without.md):
the desktop test's root grows by 24 MB, 3.8 %; no program maps a face whose
script it does not draw; and on machines in English, Chinese and Hindi no
program's start costs more than the bound of 20 ms by the median of its
paired starts, the apps' within it not decisively.

## Parameters

None. The faces come with what shows a person's text on a screen: a
`desktop` session, or a `kiosk` on its graphical display -- a page or a
program. A machine without a screen, or a kiosk drawing on the console,
carries none. A setting for them would be one for taste alone
([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)):
a face missing is a language a person cannot read.

## Prerequisites

[`system-file`](system-file.md), which writes the order;
[`apt`](apt.md): the order is laid in fontconfig's directory of
configuration, which its package installs; and [`desktop`](desktop.md) and
[`kiosk`](kiosk.md), whose packages bring fontconfig and the image's other
faces, and whose field asks for the step.

## Declared ports

None. The downloads are fetched by the build, never by the machine.

## Hardening

Nothing runs. Every file is root's, `0644`, on the read-only image; the
faces are mapped by the programs that draw with them, never read whole.

## Tests

The module's own tests (`crates/atomos-modules/tests/fonts.rs`, L1, against a
sandbox that hands each download its name's bytes): a desktop and a
graphical kiosk lay every face as its download came, the licence's text,
the copyright file and the order; a machine without a screen, and a kiosk
on the console, have no step of the module. Its unit tests hold every face
to a download pinned at its release's tag, one name, file and family each,
every script the study found without a face carried, the order's every
rule and the copyright file's every paragraph.

The desktop's QEMU test (`a_desktop_draws_every_catalogue_and_every_script_with_its_faces`,
on the image's own fontconfig, L3):

| What is asked | What it proves |
| --- | --- |
| Every character of every catalogue that ships, against every face `fc-list` lists | No catalogue is drawn with a box. Broken by a configuration that rejects Noto Sans Thai: Thai, and only Thai, then lacks characters |
| `fc-match --sort` for each language tag of the order, under the interface's face and under monospace | Han is drawn with its region's face, Latin with Cantarell and, under monospace, with DejaVu Sans Mono; `sans-serif` begins with Cantarell. Broken by the image's configuration without the order: a Chinese text's Han then comes from the Japanese face |
| The same for each tag of Urdu, Pashto and Sindhi | Every Arabic letter of their catalogues comes from one face, Noto Sans Arabic |
| A page of every script, Han in the five regions, right to left and emoji, shown by Chromium in the person's session without the faces and with them | The page holds a line of every language the image without its faces leaves a character of undrawn, as the first row finds them on the machine. Every line differs; each region's Han differs from the Japanese, and the Simplified from every other; each right-to-left sentence, alone on its line, is laid from the right; two of three emoji -- one by itself, one by its selector -- are in colour. Both pictures are kept |
| The same lines in the Text Editor, as GTK and Pango draw them -- each app's own text engine, which itemises emoji itself -- in documents of ten lines without the faces and with them, each beside the same maximised window with no text | Every line differs; each right-to-left sentence is laid from the view's right; the same two emoji are in colour and `U+263A` alone in black. Every picture is kept |

A second QEMU test (`a_session_draws_han_in_the_forms_of_its_locale_s_region`,
L3) builds the desktop five times, its machine's locale each of `ja_JP`,
`zh_CN`, `zh_TW`, `zh_HK` and `ko_KR`, and shows Han in the Text Editor on
each: a text file names no language, so Pango asks fontconfig for Han in the
language of the locale the program runs in -- the machine's. Each region's
ink differs from the Japanese, and the Simplified from every other. A
session's `LANGUAGE` cannot stand in for the locale: in `C.UTF-8` Pango asks
for `c` whatever it says (fontconfig's debug output, Pango 1.56).

## Pitfalls

**The order names fontconfig's families, not files.** A face renamed by its
project at a new release -- Noto has renamed before -- leaves its rules
naming nothing; the QEMU test's order check is what says so.

**Chromium asks by the page's language only for what a run's first face
lacks.** It takes the first face of `sans-serif` by the browser's language,
and asks fontconfig with the page's language, or for emoji, only for a
character that face does not have. That is why `sans-serif` begins with
Cantarell, which holds Latin, Greek and Cyrillic and no other script: with
DejaVu Sans first -- Debian's default -- a page's Urdu, Pashto or Sindhi kept
DejaVu Sans for every letter it has, and a smiley of Unicode's Emoticons,
which DejaVu Sans holds in outline, stayed black (seen in the desktop's QEMU
test, 2026-12-26).

**A language tag is compared whole.** fontconfig compares a language without
regard to case but never by prefix: `ko` is not `ko-kr`. The order lists each
tag GTK and Chromium hand it; a new spelling a browser starts to send is a
new line in the module's table.

## Example

Every desktop, including the smallest:

```yaml
# workstation.atomos.yaml
users:
  - name: ben
    service: false
    shell: /bin/bash
desktop:
  users: [ben]
```

## See also

- [desktop](desktop.md), [kiosk](kiosk.md) -- what shows the text
- [packages](../build/packages.md#a-download-pinned-in-the-lock-list) -- how a download is pinned
