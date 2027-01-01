# The faces of every script

A machine that shows a person's text carries every face our languages and
the web need, and colour emoji (the owner, 2026-12-26 17:02,
D-20261226-1702; [decision 0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §5).
Before them the desktop's faces -- Cantarell for the interface and
DejaVu Sans, Serif and Sans Mono, Debian's packages the
[desktop](../modules/desktop.md) installs -- drew Chinese, Japanese, Korean,
the scripts of India, Thai, Burmese, Khmer, Tibetan, Amharic, Santali and
Shavian as boxes; Urdu, Pashto and Sindhi lost single letters; and Georgian
and Greek one string each -- a capital of Georgian's Mtavruli, and a
private-use character in the Greek credits of the Document Scanner, a
defect of the catalogue, taken out (the study uifontcoverage, measured
2026-12-26 over the catalogues of that day and every face of Debian 13).

The [`desktop`](../modules/desktop.md) module lays, for a session -- and the
[`kiosk`](../modules/kiosk.md) module for a kiosk on its graphical display on
a machine with no desktop -- under `/usr/share/fonts/noto`, by the one step
the fonts library of `atomos-modules` plans and does (`atomos_modules::fonts`,
no module of its own):

| Face | For | Release | In the image |
| --- | --- | --- | --- |
| Noto Sans Arabic, Bengali, Devanagari, Ethiopic, Georgian, Gujarati, Gurmukhi, Kannada, Khmer, Malayalam, Myanmar, Ol Chiki, Oriya, Shavian, Sinhala, Tamil, Telugu, Thai; Noto Serif Tibetan (Noto has no Sans) | the scripts of 33 languages; Arabic and Georgian for the letters DejaVu Sans lacks | each family's own release, `NotoSansArabic-v2.013` and its like, its unhinted variable file: every weight in one file, Shavian's one static Regular aside | 4.67 MB |
| Noto Sans CJK, one collection of its Japanese, Korean, Simplified Chinese, Traditional Chinese and Hong Kong faces | Han, kana, Hangul | noto-cjk `Sans2.004`, the variable collection: every weight | 18.29 MB |
| Noto Color Emoji, its vector form (`COLRv1`) | emoji, in colour, every one of Unicode 18.0 | noto-emoji `v2026-09-24-unicode18_0`, version 2.057: the file `2D/fonts/Noto-COLRv1.ttf` at the tag's commit, one object of its repository (below) | its file 5.04 MB; 2.61 MB packed (uifontcoverage §3; [0159](../measurements/0159-the-size-of-a-desktop-image.md): Debian's bitmap build was 10.32 MB packed) |
| Noto Serif Hebrew, Devanagari, Thai; Noto Serif CJK, one collection of its five regional faces -- **the documents' faces**, on a desktop alone | the PDF engine's substitutes for a document's serif fonts in those scripts, where the document embeds none ([below](#the-documents-faces)) | each family's own release; noto-cjk `Serif2.003`, the variable collection | 27.83 MB, packed alone ([0159](../measurements/0159-the-size-of-a-desktop-image.md)) |

Each script's face is its project's own file as published in the archive
of its release, never a distribution's build of it
([decision 0300](../decisions/0300-the-exit-from-debian.md) point 2: fonts as
their makers' binaries): the ZIP its project releases at the release's tag
on GitHub -- `NotoSansArabic-v2.013.zip`, noto-cjk's
`01_NotoSansCJK-OTF-VF.zip` and `02_NotoSerifCJK-OTF-VF.zip` -- is a pinned
download of the lock list
([packages](../build/packages.md#a-download-pinned-in-the-lock-list)), held to
the SHA-256 and size the library writes, and the face is its file there,
`NotoSansArabic/unhinted/variable-ttf/NotoSansArabic[wdth,wght].ttf`, held to
its own (the coordinator's ruling of 2026-12-30: the faces from their
projects' release assets, no host but the releases'). The build reads the
archive from its store's file, never whole, finds the face by its whole name
and lays the face alone: the archives -- about 817 MB for the 24 faces, of which
noto-cjk's two are 259 MB and 225 MB -- are a build's cost, fetched once for
each version pinned and kept in the build's store, and never reach a
machine. Sizes are of the image's root, packed as its squashfs packs it
(uifontcoverage §3), measured with noto-emoji's vector emoji of 2.61 MB:
about 26 MB in all on a machine with a screen, and about 54 MB on a
desktop, which carries the documents' faces too. A desktop's image is
still 37.3 MB smaller than with Debian's Noto packages, which it installed
for the PDF engine before
([0159](../measurements/0159-the-size-of-a-desktop-image.md)).

**The emoji** are Noto Color Emoji in its vector form, `COLRv1`, the form the
owner was shown (D-20261226-1702), from noto-emoji's release of Unicode
18.0, `v2026-09-24-unicode18_0`: every emoji of Unicode 18.0, the 19 it
added among them -- U+1FAEB cracking face; U+1FAF9 leftwards and U+1FAFA
rightwards thumb sign, each with its five skin tones; U+1FACC monarch
butterfly; U+1FADD pickle; U+1F6D9 lighthouse; U+1FA8B meteor; U+1FA8C
eraser; U+1FA8D net with handle --, drawn from outlines, sharp at every
size. noto-emoji publishes the face in its repository alone, as no asset of
a release, so the download is that one file, `2D/fonts/Noto-COLRv1.ttf` at
the tag's commit: one object of the repository, which the build asks of
github.com by Git's protocol version 2 and holds to the size and SHA-256 the
library pins before anything reads it
([packages](../build/packages.md#one-object-of-a-git-repository);
D-20261230-2239). Its copyright is in the library's copyright file beside
the other faces', under the same SIL Open Font License 1.1.

**The order by language** is one table, written once in the font
index's crate (`atomos_font_index::order`, roadmap M22.477) and rendered
twice: as fontconfig reads it, `/etc/fonts/conf.d/56-atomos-faces.conf`,
which GTK's Pango and Chromium both ask, and as the font index's chains,
which atomos's own programs read (`/usr/share/fonts/atomos-font-index`,
written by the image builder from the same faces). A test holds the two
renderings equal for every language tag the table names, and the
desktop's QEMU test asks the booted machine's index for every character
of every catalogue. The table says:

- the face a program asks for by name first for what it holds --
  Cantarell, the interface's, which is also the first face of `sans-serif`,
  the one a web page asks for -- and DejaVu Sans Mono first wherever
  monospace is asked for: fontconfig would otherwise put a face that
  covers the text's language before it, a Japanese terminal's Latin in the
  CJK face's forms;
- DejaVu Serif first wherever `serif` is asked for, the language's face
  after it, as for monospace: fontconfig would otherwise rank a face that
  covers the language first, a Latin letter of a Hebrew or a Thai text in
  a serif face the desktop carries for documents, and no face it carries
  for documents becomes one of the session's generic families. This is the
  image's one order of faces: the desktop module kept its own rule of the
  generic families until the order became the fonts library's alone (one
  technology once, D-20261226-2153), and the session's faces are held to
  the ones fontconfig answers without the documents' faces, in the
  desktop's QEMU test of its fonts;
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
  its coverage of the language; the font index, which holds no
  fontconfig rule beyond the table, takes the first face in its order that
  covers the character and is of the generic family asked -- of fixed
  pitch for monospace, with serifs for serif and without for sans-serif --
  else the first that covers it, so that a sans-serif Hebrew text is drawn
  in DejaVu Sans as fontconfig draws it, not in the documents' Noto Serif
  Hebrew, and a serif Thai text in Noto Serif Thai;
- emoji by fontconfig's own generic family `emoji`, which names Noto Color
  Emoji first: a character drawn as emoji by itself, or asked to be by its
  variation selector, is drawn in colour, and one drawn as text by itself
  stays black.

**The licence** is SIL's Open Font License 1.1, its text at
`/usr/share/doc/noto/OFL-1.1` as noto-cjk publishes it, `LICENSE` in its
release's archive beside the collection (noto-emoji's beside its faces is
the same file), and `/usr/share/doc/noto/copyright`, in Debian's
machine-readable format, names every face the library lays, its release,
its archive and its file there -- the emoji's repository and its path at
the tag's commit -- and its copyright, where every package of the image
keeps its own.

fontconfig's cache of the faces is built with every other at the build's
end, over the finished tree ([sandbox](../build/sandbox.md), §15.18), so no
start of a program builds one. What the faces cost is measured in
[0438](../measurements/0438-the-starts-and-the-image-with-the-faces-and-without.md):
the desktop test's root grew by 24 MB, 3.8 %, with the screen's faces; no
program maps a face whose script it does not draw, nor any the documents'
faces; on machines in English, Chinese and Hindi the shell's parts and
fontconfig hold the bound of 20 ms by the median of their paired starts.
So do the apps, where the faces cost most, in Chinese, measured with 80
pairs: Files +9.1 ms, decisively below the bound; the Text Editor and the
Calculator below it by their medians, not decisively. With 20 pairs the
apps' medians swing by some 50 ms on the build VMs, even in English, where
no face of the set is mapped. The documents' faces alone add nothing
measurable to a Chinese session's starts.

## The documents' faces

The PDF engine draws a document's text in a font the document embeds; where
it embeds none, the engine's substitutes draw it in a face of the machine,
found by the font's script and its letterforms -- sans, serif or monospace
-- in `/usr/share/fonts` ([decision 0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
section 5; `atomos_pdf_font::substitute`). Which face each of its eleven
scripts and three letterforms takes on the desktop is one table,
`atomos_pdf_font::substitute::DRAWN`, and the documents' faces are exactly
those of Noto it names that the faces above lack: measured on
2026-12-27 by the engine's own index (`SystemFonts`) over the desktop's
faces, against the faces of Debian's `fonts-noto-core`, `-mono` and `-cjk`
the desktop installed before. With the screen's faces alone, the serif
letterforms of Hebrew, Devanagari, Thai and Han fell to a sans face; with
the four, each takes its Noto serif, and Han's in the region the font asks
for. No other face was found to be asked for:

- **Arabic** has no serif face of Noto: Noto Naskh Arabic and Noto Kufi
  Arabic are not classed serif by their tables, so a serif request takes
  Noto Sans Arabic either way, and laying them would change nothing.
- **Noto Sans Mono CJK** is not laid: its collection (31.9 MB) is not
  classed monospace either, and in the index it took Latin's, Greek's and
  Cyrillic's sans requests and every request of Han from the faces they
  have now. Han's monospace takes Noto Sans CJK, as it did with Debian's
  faces.
- **Latin, Greek and Cyrillic** take Cantarell, DejaVu Serif and DejaVu
  Sans Mono, the desktop's own, as before.

**The library is the image's one source of Noto.** Debian's
`fonts-noto-core`, `-mono` and `-cjk`, which the desktop installed for the
engine before, are no package of the image (the coordinator's ruling,
2026-12-27; D-20261226-1701, D-20261226-2153): a second face of a family
the library lays would be two technologies for one, and fontconfig would
choose between them. A test holds that no image that lays the library
installs one of Debian's packages of Noto by name: the desktop's, its
compositor's and a kiosk's browser's packages. Refusing a package's face of
a family the library lays, whatever package lays it, needs the family read
from the face; atomos-font, the one reader of TrueType and OpenType
(decision 0254), is to read it, and the step does not do so before then.

## Where they are, and where not

The faces come with what shows a person's text on a screen: a `desktop`
session, or a `kiosk` on its graphical display -- a page or a program. A
machine without a screen, or a kiosk drawing on the console, carries none.
The documents' faces come with the desktop alone, whose apps open the
documents the PDF engine draws.
There is no setting for them, which would be one for taste alone
([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)):
a face missing is a language a person cannot read. Nothing of them runs:
every file is root's, `0644`, on the read-only image, fetched by the build
and never by the machine; the faces are mapped by the programs that draw
with them, never read whole.

When the desktop and the kiosk declare their resources (decision 0275,
`ci/legacy-modules.tsv`), they declare these through the same library, and
the order stays one table.

**One source of each family.** The library is the image's one source of
the families it lays: the step that lays them reads every face beneath
`/usr/share/fonts` a package laid, each family as atomos-font reads it for
the font index -- every face of a collection -- and refuses the build
where one is of a family it lays, naming the file, the family and the
library's face of it (D-20261226-2153). A package's face of another family
is laid; a file the reader cannot read is the font index's to refuse, at
the build's end.

## Tests


The library's own tests (`crates/atomos-modules/tests/fonts.rs`, L1, against a
sandbox that hands each file of an archive its stand-in): a desktop's step
and a graphical kiosk's lay every face as it came, the licence's text, the
copyright file and the order; a machine without a screen, and a kiosk on
the console, have no step that lays them; the emoji are the library's
face wherever the faces are laid, one object of noto-emoji's repository
pinned whole, and no image installs Debian's package of them. The
desktop's and the kiosk's goldens hold every file laid. Its unit tests
hold every face to a file of a release archive pinned at its release's
tag -- the archive by its SHA-256 and size, the file by its own, named
below the archive's top and never climbing out -- or, the emoji's, to the
file at its path at the tag, one name, file and family each, the step keyed
by every archive and every file of one, every script the study found
without a face carried, the order's every rule and the copyright file's every
paragraph. Every face a substitute of the PDF engine draws on a desktop
(`DRAWN`) is a family of a face the desktop lays, or the desktop's own
Cantarell or DejaVu; no package of an image that lays the library is one
of Debian's of Noto.

How a file is taken out of its archive is the engine's, and each rule is a
test of its own (`crates/atomos-engine/tests/download.rs`, L1): the archive
held to its pin before an entry is read, and nothing of it sought then; read
in pieces of a mebibyte at most, never whole; the file found by its whole
name alone, and a name that climbs only a name; a file of another size or
SHA-256 than pinned refused; and through a step, the archive fetched once
and taken from the store after. The reader's lookup by name is
`atomos-archive-read`'s (`tests/zip.rs`), and the fuzz target `read_zip`
finds every entry by its name and streams it out bounded, with a release's
archive among its seeds.

On the booted desktop, the claim `desktop:fonts/scripts` asks the engine's
index for each script and letterform over the image's `/usr/share/fonts`
and holds every answer to the face `DRAWN` names (L3).

The desktop's QEMU test (`a_desktop_draws_every_catalogue_and_every_script_with_its_faces`,
on the image's own fontconfig, L3):

| What is asked | What it proves |
| --- | --- |
| Every character of every catalogue that ships, against every face `fc-list` lists | No catalogue is drawn with a box. Broken by a configuration that rejects the faces of Thai, Noto Sans Thai and the documents' Noto Serif Thai: Thai, and only Thai, then lacks characters |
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

A third QEMU test (`a_desktop_draws_the_emoji_of_every_unicode_version_in_colour`,
L3) draws the emoji in each of the image's two ways of drawing text --
Chromium's Skia, and GTK's Pango and cairo in the Text Editor -- in the
person's session: one emoji of each version of Unicode from 6.0 to 17.0, a
skin tone, a flag and a ZWJ sequence -- the woman astronaut, one glyph --,
and the 19 emoji Unicode 18.0 added. At 16 pixels every one is in colour,
in a cell of its own in Chromium and parted by spaces in the Text Editor.
At 256 pixels every one is in colour and as sharp as the reference
painting of the face's outlines, eight a page in Chromium and one a
document in the Text Editor in a monospace font of 256 pixels. The edges'
measure is, across each row of the glyph, the pixels from the row's
background to the first two alike, the median over the rows. The reference
painting is made outside the programs under test: FreeType 2.13.3 alone
renders, from the very `Noto-COLRv1.ttf` the image lays, every glyph each
emoji's COLRv1 paint graph places, under the graph's transforms,
antialiased and unhinted at 256 pixels to the em, black on white; each of
the line's 35 emoji -- a sequence (a skin tone, a flag, the ZWJ sequence)
as the one glyph the face's GSUB ligatures make of it -- is cropped as
the test crops and measured alike. Its edges are 1 pixel wide for 31 of
them and 2 for U+1FADD, U+1FA8B, U+1FA8C and U+1FA8D (atomos-build5,
2026-12-31), so a program is held to 2 pixels, the painting's widest,
with no tolerance beyond it. The painting's script and every emoji's
glyph, width and edge are kept in the block emojivector's report ("The
reference painting of the outlines"), the script there being the one
record of how the figure is made again for a later tag. The vector face
drawn by the programs has edges of 0 to 2 pixels, most of them 1, in
both (2026-12-31). Its machine's image installs Debian's bitmap build
besides, and every drawing of the image rejects it by fontconfig's
configuration; the breaker rejects the vector face instead, so that
the bitmap face draws: then none of the 19 emoji of Unicode 18.0 is in
colour at 16 pixels in Chromium, and the Text Editor shows 26 runs of
colour for the 35 emoji where the vector face shows one for each (the
bitmap face has none of Unicode 18.0; its runs were not read further);
and at 256 pixels the bitmap's pictures of 136 pixels, scaled up, have
edges 4 or 5 pixels wide in Chromium and 4 in the Text Editor, and fail
(2026-12-31). Every picture is kept.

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
new line in the library's table.

## See also

- [desktop](../modules/desktop.md), [kiosk](../modules/kiosk.md) -- what lays them
- [packages](../build/packages.md#a-download-pinned-in-the-lock-list) -- how a download is pinned
