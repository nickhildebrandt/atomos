# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| simple-scan | git+https://gitlab.gnome.org/GNOME/simple-scan | 8c6534208ed9881b1f42c79a69eac652e9944e1e | 8c6534208ed9881b1f42c79a69eac652e9944e1e | GPL-3.0-or-later |

This crate, the model of the Document Scanner of the atomos Desktop, is a
port of parts of **GNOME Document Scanner** (simple-scan), as its `main`
branch stands at commit **8c65342** (2026-12-17, version 50.0; repository
<https://gitlab.gnome.org/GNOME/simple-scan>). GNOME is named here as the
origin only.

## Licence

GNOME Document Scanner is licensed GPL-3.0-or-later (`COPYING`, the
licence headers of its source files). This crate is GPL-3.0-or-later, as
every port of the atomos Desktop is (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

## Authors

As upstream's about dialog names him: Robert Ancell (developer).
Copyright, as the dialog states it: "Copyright © 2009-2018 Canonical
Ltd."; the source files below say "Copyright (C) 2009-2015 Canonical Ltd."
(author Robert Ancell), and `src/autosave-manager.vala` "Copyright (C)
2011 Timo Kluck".

## What was ported, file by file

- `src/book.vala` (`Book`, Copyright (C) 2009-2015 Canonical Ltd.) ->
  `book`: the document's pages in order, a page appended, copied, moved or
  deleted, upstream's reorderings (`combine_sides`,
  `combine_sides_reverse`, `flip_every_second`, `reverse`) and whether
  anything changed since the document was last saved.
- `src/book.vala` (`BookSaver`, `PDFWriter`, `make_indexed_file`) ->
  `export`: the document saved as one PDF of every page -- each page's
  pixels compressed by zlib and as JPEG, the smaller kept, as upstream
  does -- or as a PNG or JPEG file a page, each file of several named by
  its page. Unlike upstream, the PDF claims no PDF/A-1a conformance, and a
  page the scanner sent as JPEG and that is not cropped keeps the scanner's
  own JPEG.
- `src/page.vala` (`Page`, Copyright (C) 2009-2015 Canonical Ltd.) ->
  `page`: a page's rotation (`rotate_left`, `rotate_right`), its crop --
  none, a named paper size (`set_named_crop`: A3 to A6, US Letter and
  Legal, 4x6 inches), the person's own starting at four fifths of the page
  (`set_custom_crop`), dragged as a rectangle the page holds and turned
  (`rotate_crop`) -- and
  the crop turning with the page; and `pixels`, which turns and crops a
  page's pixels as `get_image` does.
- `src/app-window.vala` (`make_scan_options`) and `src/scanner.vala`
  (`ScanOptions`) -> `options`: what a scan asks from the person's choices
  -- a single page, the feeder or the platen page after page, text or an
  image, one side or both, the paper's size, a resolution for each kind.
- `src/autosave-manager.vala` (`AutosaveManager`, Copyright (C) 2011 Timo
  Kluck) -> `draft`: the document kept between runs until it is saved, as
  the pages the scanner sent and an index of what was done to each, in
  place of upstream's raw decoded pixels and key file.
- `src/scanner.vala`, `src/simple-scan.vala` and `src/app-window.vala`
  -> `advice`: the headings of a failure ("Failed to scan", "Unable to
  connect to scanner", "Unable to start scan", "Error communicating with
  scanner", "Document feeder empty", "Failed to save file", "Unable to
  encode page %i"), by msgid, so that their translations apply. The
  sentence under each, saying what to do, is the port's own.
- The translatable messages of these files, by msgid, with the notes
  upstream gives its translators -> `text` and the modules above.

`scanner` holds the records of the atomos scan service (`de.ts13.atomos.Scanner`,
decision 0224) that replace `src/scanner.vala`'s SANE thread -- its device
listing, options and reading of scan lines; the service's client itself is
the crate `atomos-scanner-interface`. Nothing of upstream's code is taken
there. The decoding of a page in `pixels` is the
port's own, by the memory-safe decoders `png` and `zune-jpeg` (decision
0235), where upstream took SANE's raw scan lines.

Upstream has no tests of these parts; the tests here are the port's own.

## What was left out

Everything that needs GTK, which is the program's
(`atomos-document-scanner`); SANE, its device options, its drivers and
its authorisation (`src/scanner.vala`, `src/drivers-dialog.vala`,
`src/authorize-dialog.vala`), whose place the scan service takes;
brightness and contrast, which the scan service does not ask of a scanner;
the post-processing script (`src/postprocessor.vala`); a page's ICC
profile (`get_icc_data_encoded`) and its copy to the clipboard; and saving
as WebP.
