# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| simple-scan | git+https://gitlab.gnome.org/GNOME/simple-scan | 8c6534208ed9881b1f42c79a69eac652e9944e1e | 8c6534208ed9881b1f42c79a69eac652e9944e1e | GPL-3.0-or-later |

This crate, the model of the Document Scanner of the atomos Desktop, is a
port of parts of **GNOME Document Scanner** (simple-scan; repository
<https://gitlab.gnome.org/GNOME/simple-scan>): what upstream decides
without a screen -- the document's pages, their rotation and crop, the
scan's options, the document saved and kept between runs, the headings of
a failure -- and the records of the atomos scan service
(`de.ts13.atomos.Scanner`, decision 0224) in place of SANE. GNOME is named
here as the origin only. Everything that needs GTK is the program's
(`atomos-document-scanner`), whose `ATTRIBUTION.md` lists the parts of
upstream the port does not take.

## Licence

GNOME Document Scanner is licensed GPL-3.0-or-later (`COPYING`, the
licence headers of its source files). This crate is GPL-3.0-or-later, as
every port of the atomos Desktop is (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

### Authors

As upstream's about dialog names him: Robert Ancell (developer).
Copyright, as the dialog states it: "Copyright © 2009-2018 Canonical
Ltd."; the source files below say "Copyright (C) 2009-2015 Canonical Ltd."
(author Robert Ancell), and `src/autosave-manager.vala` "Copyright (C)
2011 Timo Kluck". `src/book.vala` (`Book`) and `src/page.vala` (`Page`)
are Copyright (C) 2009-2015 Canonical Ltd.; `src/autosave-manager.vala`
(`AutosaveManager`) Copyright (C) 2011 Timo Kluck.

## What atomos changed

- The document saved: unlike upstream, the PDF claims no PDF/A-1a
  conformance, which upstream's files do not meet (they carry no output
  intent), and a page the scanner sent as JPEG and that is not cropped
  keeps the scanner's own JPEG, so that it is never compressed a second
  time.
- A page keeps the bytes the scanner sent -- a tenth of its pixels or
  less -- and is decoded where it is shown or saved, by the memory-safe
  decoders `png` and `zune-jpeg` (decision 0235) under a bound of pixels,
  where upstream took SANE's raw scan lines.
- The draft keeps the pages as the scanner sent them and an index of what
  was done to each, read under bounds, in place of upstream's raw decoded
  pixels and key file; it is opened without a question (rulebook R22.13).
- Every failure has, under upstream's heading, a sentence of the port's
  own saying what to do (rulebook R22.23).
- The document's set counts each change as a version, so that a change
  made while a save runs is still a change after it.
- A scan asks the scanner's own nearest resolution and the nearest mode it
  has; upstream's brightness and contrast are not asked, as the scan
  service offers neither, and a page's ICC profile
  (`get_icc_data_encoded`) is not embedded, as the service names none.
- `scanner` holds the records of the scan service that replace
  `src/scanner.vala`'s SANE thread -- its device listing, options and
  reading of scan lines; the service's client itself is the crate
  `atomos-scanner-interface`. Nothing of upstream's code is taken there.
- Upstream has no tests of these parts; the tests here are the port's own.

## Not taken

None.

## Files

- `simple-scan:src/app-window.vala` -> `src/advice.rs` -- the window's headings of a failure, by msgid, with a sentence under each saying what to do: so that the translations apply, and no failure is without a next step (rulebook R22.23)
- `simple-scan:src/simple-scan.vala` -> `src/advice.rs` -- the application's headings of a failure, by msgid: so that the translations apply
- `simple-scan:src/scanner.vala` -> `src/advice.rs` -- the scanner's headings of a failure, by msgid, without SANE's own words: SANE says nothing of what to do
- `simple-scan:src/book.vala` -> `src/book.rs` -- `Book`: the pages in order, a page appended, copied, moved or deleted, upstream's four reorderings and whether anything changed since the last save, each change counted as a version: a change made while a save runs stays a change after it
- own -> `src/command_line.rs`
- `simple-scan:src/autosave-manager.vala` -> `src/draft.rs` -- `AutosaveManager`'s data: the pages as the scanner sent them and a bounded index of what was done to each, in place of raw decoded pixels and a key file: a tenth of the bytes, and the index is a file any program of the person's may have changed (rulebook R22.13)
- `simple-scan:src/book.vala` -> `src/export.rs` -- `BookSaver`, `PDFWriter` and `make_indexed_file`: one PDF, or a PNG or JPEG file a page, without the PDF/A-1a claim, a scanner's uncropped JPEG kept as sent: upstream's PDF never met PDF/A, and a JPEG compressed twice loses twice
- own -> `src/lib.rs`
- `simple-scan:src/app-window.vala` -> `src/options.rs` -- `make_scan_options`: the request from the person's choices, held to the scanner's own resolutions and modes: the scan service refuses a resolution it was not offered rather than bend it
- `simple-scan:src/scanner.vala` -> `src/options.rs` -- `ScanOptions` and `ScanType`, without brightness and contrast: the scan service offers neither
- `simple-scan:src/page.vala` -> `src/page.rs` -- `Page`: its rotation and its crop, named or the person's own, turning with the page, the scanned bytes kept as they came: a document of many pages does not hold them all decoded
- `simple-scan:src/page.vala` -> `src/pixels.rs` -- `get_image`'s turn and crop; the decoding by `png` and `zune-jpeg` under a bound of pixels is new: a page from the network is never decoded by a C loader (decision 0235)
- own -> `src/scanner.rs` -- the records of the scan service `de.ts13.atomos.Scanner` (decision 0224), which replaces `src/scanner.vala`'s SANE thread; nothing of upstream's code
- own -> `src/text.rs` -- the desktop's message type and the listing of the model's messages; the messages themselves are in the modules above
