# Porting GNOME Document Scanner (main at 8c65342)

The porting specification of `atomos-document-scanner` and
`atomos-document-scanner-model` ([the playbook](../porting.md), step 0.2):
which upstream is ported and why, the map of its files to Rust modules, the
interface and the files it reads and writes, its windows, settings and
translations, what is dropped, and the list of upstream's bugs and
weaknesses the port fixes (**F**) or leaves to a product decision (**D**).
It was written with the first slice; the crates' own documentation says
what each module is now, and `ATTRIBUTION.md` beside each manifest what it
ports. Where the port departs from this page, the crate's documentation is
right and this page is the record of what was planned.

The port is the first slice of roadmap row M22.25: a client of the scan
service (`de.ts13.atomos.Scanner`, decision 0224) in place of SANE, the pages,
their rotation, crop and order, the document saved, and its draft. What the
row asks beyond it is named in section 9.

## 1. Which upstream

GNOME Document Scanner (`simple-scan`) at its `main` branch,
**8c6534208ed9** (2026-12-17), whose `meson.build` says **50.0**. The
program is Vala on GTK 4 and libadwaita; it reaches a scanner through
SANE's library, loaded into its own process. Upstream has no tests; its
help pages are under `help/`.

The app keeps its generic name, **Document Scanner** (R1.1), as upstream's
desktop entry, about dialog and metainfo name it.

| | |
|---|---|
| App id | `de.ts13.atomos.DocumentScanner` |
| Domain | `atomos-document-scanner` |
| Program | `atomos-document-scanner` |
| Manual page | `desktop/document-scanner` |
| Upstream licence | GPL-3.0-or-later (`COPYING`, `meson.build`'s `GPLv3+`, the header of every file of `src/`); the metainfo CC0-1.0; the application icon CC-BY-SA-4.0 |
| Port's licence | GPL-3.0-or-later (decision 0103) |

Upstream is 11,685 lines: 10,546 of Vala in the 15 files of `src/` and
1,139 of interface definitions in the 7 files of `data/ui/`, beside 938
lines of bindings (`src/*.vapi`) to SANE, libwebp and its build. Two files
are most of what the scan service replaces: `src/scanner.vala` (1,848
lines, SANE's thread) and much of `src/simple-scan.vala` (2,046 lines, of
which the tables of USB ids behind the driver dialog are the larger part).

## 2. Architecture map

### 2.1 The model, `atomos-document-scanner-model`

| Upstream | Module | What it holds |
|---|---|---|
| `src/scanner.vala`'s SANE thread: devices listed, options set, scan lines read | `scanner` | the records of `de.ts13.atomos.Scanner`: a scanner, what it can do, a scan asked and its progress, every refusal. The client, its calls and replies on the wire, is `atomos-scanner-interface`'s (`reply`, `service`): each call on a connection of its own, each wait bounded, each page read from the pipe the service hands over. Nothing of upstream's code |
| `src/app-window.vala` (`make_scan_options`), `src/scanner.vala` (`ScanOptions`, `ScanType`) | `options` | the request a scan asks, from the person's choices and the scanner's capabilities |
| none: SANE's backend delivered raw lines | `pixels` | a page decoded by the decode helper (`Helper`, through `atomos-picture`'s client, decision 0247) under the protocol's bounds, kept as eight-bit grey or RGB, turned, cropped and reduced for the screen (decision 0246, as amended 2026-12-30) |
| `src/page.vala` (`Page`, `set_named_crop`, `set_custom_crop`, `move_crop`, `rotate_crop`, `get_image`) | `page` | a page as the scanner sent it, its rotation and its crop |
| `src/book.vala` (`Book`) | `book` | the page set, its order, upstream's four reorderings, whether it changed since it was saved |
| `src/book.vala` (`BookSaver`, `PDFWriter`, `make_indexed_file`) | `export` | the document as one PDF, or one PNG or JPEG file a page |
| `src/autosave-manager.vala` (`AutosaveManager`), the data half | `draft` | the draft's record, written and read under bounds |
| the headings of `src/scanner.vala`, `src/simple-scan.vala`, `src/app-window.vala` | `advice` | every failure as upstream's heading and the port's sentence saying what to do (R22.23) |
| every `_()` of the above | `text` | the messages, untranslated, and their listing |
| `src/simple-scan.vala`'s `GOptionEntry` table | `command_line` | the program's tree: `--help` and `--version`, nothing of upstream's other options |

### 2.2 The program, `atomos-document-scanner`

| Upstream | Module | What it holds |
|---|---|---|
| `src/simple-scan.vala` (`SimpleScan`) | `application` | `PROGRAM`, the command line, the window shown or presented |
| `src/simple-scan.vala` (the scanning half), `src/app-window.vala` (`AppWindow`) | `window` | the scanners found and the one chosen, the scans, the page selected turned, cropped, moved or deleted, the questions before a document with changes is dropped, the save dialog |
| `src/reorder-pages-dialog.vala`, `data/ui/reorder-pages-*.ui` | `window` | the reorderings as one `AdwAlertDialog` of five responses |
| `src/page-view.vala`, the drawing of `src/book-view.vala` | `page_view` | a page drawn by `GtkSnapshot` from its reduced texture, turned by the snapshot's transform; the crop dimmed, edged and dragged |
| `src/page-texture.vala` | `page_item` | a page's picture decoded and reduced once, on a worker, when it is taken in |
| the threads of `src/scanner.vala` and `src/book.vala` | `scanning` | every call to the service, every decode by the helper and every save on a worker (`gio::spawn_blocking`); a scan's `Stopper` held by the window |
| `src/autosave-manager.vala`, the timing and the files | `drafting` | the draft in the store of unsaved work, written on one worker thread in the order asked |
| `compress_jpeg` of `src/book.vala` | `jpeg` | the model's `JpegEncoder` through GdkPixbuf's saver |
| `src/preferences-dialog.vala`, `data/ui/preferences-dialog.ui` | `preferences`, `data/ui/preferences.ui` | the preferences, each row bound to its key both ways |
| `set_accels_for_action` in `src/app-window.vala`, `data/ui/shortcuts-dialog.ui` | `keys` | the key table (R7.3) |
| `data/org.gnome.SimpleScan.gschema.xml` | `settings`, `data/de.ts13.atomos.DocumentScanner.gschema.xml` | the eleven keys kept, and the kit's window state |
| `data/ui/app-window.ui` | `data/ui/window.ui` | the header bar, the status page, the pages and their action bar |
| every `_()` of the program | `messages` | the program's messages and their notes |

## 3. Formats

### 3.1 `de.ts13.atomos.Scanner`, as the app uses it

The service listens at `/run/atomos-scand/de.ts13.atomos.Scanner`
(`service::SOCKET`; its units are M22.96). The interface is Varlink
(`crates/atomos-scand/data/de.ts13.atomos.Scanner.varlink`); the app opens a
connection for each call, so that a scan, whose connection the service
watches and whose end stops the scanner, is held up by no other call.

| Method | Bound on the answer | What the app does with it |
|---|---|---|
| `ListScanners` | 10 s (the browse takes 1.5 s) | the scanners' names in the status page's drop-down; the one `selected-device` names chosen again |
| `GetCapabilities` | 60 s (the service's 30 s a request, retried) | the sources, each with its modes, resolutions, sizes in 1/300 inch, formats and `lossless` |
| `ConfirmKey` | 60 s | the fingerprint a person confirmed; the capabilities, or the scan that was refused, asked again after it |
| `Scan`, with `more` | 11 min a reply (the service's 10 min a page) | the pages, each read from its pipe to its end, then held to the length the service names |

A reply is at most 1 MiB, a page at most 512 MiB and exactly the length
its second reply says. A scan's replies come in this order, and any other
is refused (`service::Error::OutOfOrder`):

```text
app      -> Scan(scanner, input, duplex?, mode?, resolution?, region?)   more
service  -> {page: 1, descriptor: 0}            + the pipe's reading end
app         reads the pipe to its end
service  -> {page: 1, format: "image/png", bytes: N}
            ... a pair for each page ...
service  -> {pages: n, lossy: false}
```

The request is the model's (`options::request`): the platen for a single
page and a batch, the feeder for the feeder; grey for text and colour for
an image, or the nearest mode the source has; the scanner's own resolution
nearest the person's, the finer of two as near, since the service refuses
one it was not offered; both sides only where the feeder turns the sheet;
and the paper's size, from tenths of a millimetre to 1/300 inch, rounded,
only where it is smaller than the whole and not smaller than the least the
source scans. The format is the service's choice: lossless first -- PNG,
then TIFF -- JPEG at the least compression the scanner names, PDF last
(decision 0224, SC-11).

Every error of the interface is a refusal by its name
(`interface::Refusal`), and every refusal is a heading and a sentence
(`advice::of_refusal`); a scan the person stopped (`Cancelled`) is none. A
scanner's state that stops a scan (`Condition`) is said by its name --
busy, feeder empty, jammed, open, mispicked, calibrating, stopped, down --
and a condition a newer service names is said as a fault.

### 3.2 The pages

A page is kept as the scanner sent it (`page::Scan`). No decoder of the
app's reads it: it is decoded by the decode helper of decision 0247
(`pixels::Helper`), through `atomos-picture`'s client, in the confinement
the helper lays on itself, one helper a page, handed a sealed copy of the
page's bytes and ended with its answer, given thirty seconds a frame
(`Helper::ANSWER`, the processor time the helper allows itself). It is
decoded once as it is taken in -- its header and its picture for the list
from that one decode -- on a worker, and again where it is saved or its
draft is read back:

- **PNG and JPEG** are decoded whole, asked in their own colours: a page
  the helper names sRGB's keeps its colours as stored, and any other is
  asked again, converted into sRGB, and colour-managed (`Colours`) -- its
  PDF image written from its pixels, the scanner's JPEG passed through
  only for a page as stored. The app keeps eight bits a sample, grey or
  RGB (`Pixels::of_frame`): an alpha dropped, a sixteen-bit sample's most
  significant byte kept, as the app kept a page when it decoded it itself.
- **A helper that failed** -- past its time, or unable to start -- judged
  nothing of a page: a page in the document whose picture it was to
  decode again stays, shown as paper, and a draft whose reading back met
  it stays on disk for a later start.
- **The helper's bounds** hold every page -- a side of at most 65,535
  pixels, at most 2^28 pixels in all, a file of at most 256 MiB -- before
  anything is allocated for its pixels; a page past one, cut short or
  breaking its standard is refused with the helper's reason and taken out,
  never shown in part. A page whose media type names another format than
  the helper found is refused too (`Undecodable::Mislabelled`), so that a
  PNG is never passed through a PDF as a JPEG.
- **TIFF and PDF**, which a scanner offering neither PNG nor JPEG sends, are
  said by their media type before any helper starts and not shown, until
  the service takes a format preference (M22.139).

A page is shown from a texture reduced to fit the list by a box filter.

### 3.3 The files saved

Each file is written beside its name, synced and renamed over it, so that
a file is written whole or not at all.

- **PDF** (`export::pdf`), one file of every page, written by
  `atomos-pdf-write`, atomos's one PDF writer (decision 0254 §6; decision
  0246 as amended 2026-12-27), to PDF/A-2b's rules but claiming no
  conformance until veraPDF has passed its files (D-20261227-2102): a
  catalogue with an output
  intent of sRGB and XMP metadata in step with the information dictionary
  (`/Creator` "atomos Document Scanner", `/Producer` "atomos",
  `/CreationDate`, `/ModDate`), the pages, object streams and a
  cross-reference stream, and a trailer whose `/ID` is a digest of the
  file; the file is read back by the one reader of PDF before it is put on
  the disk. A page's `/MediaBox` is its pixels at its resolution in
  points; a page smaller than 3 points a side, PDF/A's least, is refused
  with the advice to save it as an image. Its image is `DeviceGray` or
  `DeviceRGB` at eight bits:
  - a JPEG page that is not cropped: the scanner's JPEG itself
    (`DCTDecode`), its turn the page's `/Rotate`;
  - any other page: its pixels turned and cropped, then the smaller of
    their zlib stream (`FlateDecode`) and their JPEG at the quality chosen
    (`DCTDecode`), as upstream chooses. Cropped pixels are written anew, so
    that nothing cropped away stays in the file.
- **PNG** (`export::image`), a file a page: eight bits, grey or RGB, its
  resolution in a `pHYs` chunk in pixels a metre.
- **JPEG**, a file a page: the scanner's own file where the page is upright
  and not cropped; otherwise encoded by GdkPixbuf's saver (`jpeg::Pixbuf`,
  libjpeg-turbo) with `quality` and `x-dpi`, `y-dpi`. The encoder reads only
  pixels the decode helper decoded (decision 0246).

A document of several pages saved as images is one file a page, named as
upstream's `make_indexed_file` names them: `scan.png` becomes `scan-1.png`,
`scan-2.png`, the number as wide as the count's, `scan-01.png` for ten
pages or more. A name without a known extension is given the extension of
the format last saved in.

### 3.4 The draft

The draft (rulebook R22.13; `draft`, `drafting`) is the draft `document`
of the app's store of unsaved work, the one store of every app
(`atomos-drafts`, D-20261224-1434-7), in
`$XDG_STATE_HOME/atomos/document-scanner/drafts`. A version of it is a part
`record` and a part `page` for each page in the document's order, the page
as the scanner sent it; the store writes each part once under a number the
draft never gave before, each file synced and named by itself, its index
named last, so that a crash leaves the old version or the new one whole. A
page unchanged since the last version is kept by its part, not written
again. Where the person has no state directory the app starts all the same
with the store of no place (`atomos_drafts::Store::nowhere`, the store's
one rule for every app), and a banner under the toolbar says that the
scanned pages are not kept until they are saved, and why. The record:

```text
atomos-document-scanner draft
page image/png 300 0
page image/jpeg 150 90 crop iso_a4_210x297mm 12 20 1240 1754
page image/jpeg 150 0 crop custom 0 0 600 800
```

A line is a page in the document's order: its media type, its resolution
in dots per inch, its turn clockwise in degrees, and its crop where it has
one -- a paper's PWG 5101.1 name, as the one catalogue of paper sizes keys
it (`atomos_quantity_notation::paper`), or `custom`, then the rectangle as
the page is
shown, turned. The record is any program of the person's to change, so
`draft::read` takes it whole or not at all: at most 96,030 bytes, UTF-8,
the header first, at most 1,000 pages, each a media type the document
takes, every number without a sign or a leading nought and within 32 bits,
a resolution above nought. A record whose pages are not the draft's pages
in number, or a page that does not decode, refuses the draft whole; the
crop read is held within its page.

The draft is written half a second after the last change (R22.13 allows
two), read back without a question when the window opens, and ended once
the document is saved or a new one begun without changes, or once the
person agreed to discard its changes. The store's sweep at the start
removes only what a write cut short left.

## 4. Windows and dialogs

- **The window** (`data/ui/window.ui`): an `AdwToolbarView` under an
  `AdwHeaderBar` with, at its start, **Stop** (`win.stop`, Escape, with a
  spinner, shown while a scan runs) and **Scan**, an `AdwSplitButton`
  (`win.scan`, the scan type last chosen) whose menu, **Scan Options**,
  holds the scan type -- **Single Page**, **All Pages From Feeder**,
  **Multiple Pages From Flatbed** (`win.scan-type`) -- and the document type,
  **Text** or **Image** (`win.document-type`); at its end the primary menu
  and **Save As** (`win.save`, Shift+Ctrl+S; upstream's Export on Ctrl+S,
  amended 2026-12-28: an act that always asks for a place is Save As,
  R23.9, and the button, its tooltip and the shortcut name one act). An `AdwBanner` under the header says
  "This scanner sends compressed pages only: fine detail may be lost" where
  the source the Scan button takes from has no lossless format (SC-11).
  The window is 360 by 294 at the smallest.
- **The status page** (`startup`): "Searching for Scanners…", then "Ready
  to Scan" with a `GtkDropDown` of the scanners and **Refresh Device List**
  (`win.refresh-devices`), or "No Scanners Detected" with upstream's
  sentence under it.
- **The document** (`document`): the pages side by side in a horizontal
  `GtkListView`, a page selected by a click; under them a `GtkActionBar`
  with **New Document** (`win.new-document`, no key since 2026-12-28:
  Ctrl+N is New Window across the desktop, R23.9), **Rotate Left**
  (`win.rotate-left`, `[`), **Rotate Right** (`win.rotate-right`, `]`), the
  crop menu and **Delete Selected Page** (`win.delete-page`, Delete). The
  crop menu (`win.crop`): None, the one catalogue's papers in its order
  and by its names (A6, A5, A4, A3, US Letter, US Legal, 10 × 15 cm
  (4 × 6 in); upstream's own list and order, A4 first and A3 last, left
  for it, §5d rule 55), Custom, and **Rotate Crop** (`win.rotate-crop`). A crop is
  dragged on the page: from inside it moves, from an edge or a corner those
  edges move. `win.move-left` and `win.move-right` (`<`, `>`) move the page
  selected.
- **The primary menu**: **New Document** and **Reorder Pages**
  (`win.reorder`) in the app's group, then the kit's standard group:
  Preferences (Ctrl+,), Keyboard Shortcuts, Help, About Document Scanner.
- **Reorder Pages** (`src/reorder-pages-dialog.vala`): an `AdwAlertDialog`
  of **Combine sides**, **Combine sides (reverse)**, **Flip odd pages
  upside-down**, **Flip even pages upside-down**, **Reverse** and Cancel.
- **Confirm the Scanner** (new, decision 0224): an `AdwAlertDialog` naming
  the scanner, the certificate's SHA-256 and the public key's SHA-256 in
  colon-separated hexadecimal, to compare with the scanner's panel or its
  own web page; Cancel the default and close response, **Confirm** sends
  `ConfirmKey`, then asks the capabilities, or the scan that was refused,
  again.
- **A failure**: an `AdwAlertDialog` of the advice's heading and sentence,
  with Close.
- **Save current document?** before a new document, and **Save document
  before quitting?** before the window closes, each with Cancel, a
  destructive **Discard Changes** or **Quit without Saving**, and **Save**
  the default. While the document has changes not saved, the session's end
  is held off with "The scanned document has not been saved".
- **Save As**: `GtkFileDialog` with upstream's filters, PDF, JPEG and PNG,
  the name "Scanned Document" with the extension of `save-format`, the
  folder of `save-directory`; "Document Saved" as a toast.
- **Preferences** (`data/ui/preferences.ui`, `AdwPreferencesDialog`):
  **Scanning** -- Scan Sides (Front, Both), Page Size (Automatic, then the
  one catalogue's papers by its names, their sizes upstream's), Delay in Seconds (0, 3, 6, 10, 15) -- and
  **Quality** -- Text Resolution and Image Resolution (75 to 2400 dpi,
  upstream's list and labels), and Compression, a scale from "Minimum size"
  to "Full detail". Upstream's toggle groups are combo rows here. The
  Compression row is laid out as GNOME Settings' Color Temperature row:
  its scale across the row under its title, and the ends' words under the
  scale's ends in labels that wrap, where upstream sets the scale beside
  its title with the words as its marks' labels, which cannot wrap; so set,
  the row was wider than 360 in 13 of the 44 shipped languages (rulebook
  R23.7, roadmap M22.436).
- **About, Help, Keyboard Shortcuts**: the kit's (R23.2).

## 5. Settings

Upstream's key file `$XDG_STATE_HOME/simple-scan/state` of the window's
size is not ported: the compositor keeps every window's place and size
(R23.13, decision 0361). Upstream's schema has 19 keys; the port keeps
eleven, by upstream's names and defaults but one, in
`de.ts13.atomos.DocumentScanner`:

| Key | Upstream | Default |
|---|---|---|
| `selected-device` | `selected-device`, a SANE device name there; the scan service's id of a scanner here | `''` |
| `document-type` | `document-type` | `'photo'` |
| `paper-width`, `paper-height` | the same, in tenths of a millimetre, 0 for the whole | `0`, `0` |
| `text-dpi`, `photo-dpi` | the same | `150`, `300` |
| `page-side` | `page-side`, an enumeration of `front`, `back` and `both`; here the choices `front` and `both` | `'both'` |
| `page-delay` | `page-delay`, 0 to 15,000 ms | `3000` (upstream's `1000`, section 10) |
| `save-directory` | `save-directory` | `''` |
| `save-format` | `save-format`; here the choices PDF, JPEG and PNG | `'application/pdf'` |
| `jpeg-quality` | `jpeg-quality`, 0 to 100 | `75` |

Not kept: `brightness` and `contrast`, which the scan service does not ask
of a scanner (M22.139), and `postproc-enabled`, `postproc-script`,
`postproc-arguments` and `postproc-keep-original`, the post-processing
script (section 9).

## 6. Command line

`--version` (`-v`) alone, as every app's: it prints
`atomos-document-scanner` and the version and ends. The application is
unique, as upstream's, and a second start presents the first window. The
settings are opened before the window, so that a missing schema is said on
standard error and the program ends with a failure. Upstream's `--debug`
(`-d`), `--fix-pdf FILENAME…` and its `DEVICE…` argument are not taken:
the journal is the log; `--fix-pdf` repairs PDF files of upstream's older
versions, which the port never wrote; and the scan service, not the
command line, names the scanners.

The tree is declared in the model, `atomos-document-scanner-model`'s
`command_line` (`COMMAND_LINE`, D-20261223-0659-4), and is what the
program will read its words by, as GNU's `getopt_long` reads them and
before the toolkit sees any, once the own application library takes the
hand-over to the first instance (uiapplication1); until then GLib reads
the command line as above. The tree says `atomos-document-scanner
[OPTION]...`: no option of the Document Scanner's own and no operand, so
that every launch it takes is an activation, which shows the window;
upstream's `--debug`, `--fix-pdf` and device operand are refused in GNU's
words. `--help` is written from the tree, in English as every atomos
command line's help (CLI-074); `--version` prints
`atomos-document-scanner` and the version and exits 0; a word the tree
does not take is refused on standard error in GNU's words, with status 2.
Its unit tests read each word through it.

What the tree changes, and why: the version is GNU's `--version` alone, as
in every program of atomos, and the app's `-v` is refused; none of
GApplication's own options is taken but `--gapplication-service`, the
switch every app's unit starts it with, which every app's tree takes from
its one declaration beside the help and the version
(`atomos_arguments::APP_SERVICE`, decision 0239): its name is GLib's as
long as GLib reads the words, and the own application library changes that
one declaration (uiapplication1).

## 7. Tests

Upstream has no tests. The port's:

- **Model** (`crates/atomos-document-scanner-model/tests/`): each record's
  word as the interface writes it, and a scanner's name as a dialog shows
  it (`scanner.rs`); the request
  from the choices and the capabilities (`options.rs`); the decode
  helper's frame in each memory format kept as eight-bit grey or RGB, a
  page in a format the app does not take refused before a helper starts,
  the helper's refusals kept and said, and turning, cropping and reducing
  held to what each keeps (`pixels.rs`); pages decoded by a stand-in of
  the helper there (`tests/common/pages.rs`, fixtures made by
  `make-fixtures.sh`); the
  page's turns and crops, a crop held within the page whatever is done to
  it (`page.rs`); the page set and its reorderings (`book.rs`); the PDF read
  back object by object and the image files read back (`export.rs`); the
  draft's record written and read back, every record that is no draft's
  refused whole (`draft.rs`); every failure said (`advice.rs`). Property
  tests where a module has a law.
- **The client** (`crates/atomos-scanner-interface/tests/`): every reply of
  the interface read into the model's records, every refusal by its name, a
  reply that breaks the interface refused by the field it lacks, and a
  request held to the service's own reader of a call (`reply.rs`); every
  error of the client said as what to do (`advice.rs`). `service.rs` runs
  **the real scan service** -- `atomos_scand` answering on a socket of the test's, scanning
  from the eSCL scanners of `atomos_escl_simulator` -- through the listing, a
  key refused until it is confirmed, a page from the platen, every page of a
  duplex feeder, a scan stopped from another thread, and a scanner's state
  said as advice; and a service of the test's own that answers as no
  service should, each fault refused by name.
- **Fuzz**: `read_scanner_reply`, a reply read as Varlink and then by the
  reader its first byte picks; and `read_document_scanner_draft`, the
  draft's index, every index that reads written again and read back the
  same, every file named a page's file, none twice. A page is parsed by
  the decode helper alone, whose readers are fuzzed with it
  (`decode_picture_png`, `decode_picture_jpeg`); the app parses none.
- **The pages through the decode helper**
  (`crates/atomos-picture-loader/tests/scanned.rs`, the scanner's own
  `pixels::Helper` against the helper's program as Cargo built it): JPEG
  in colour and grey and PNG of every colour type and depth decoded to the
  pixels the app decoded itself before the helper took the work, each
  page and its preview, by the CRC-32s of the app's own decoding on the
  commit before; a page past a bound, cut short or broken refused with the
  helper's reason and the next page decoded; a page of another format
  than its media type said so; a page saved as PNG decoded back to the
  page as shown, its resolution in `pHYs`.
- **The draft in the store** (`tests/drafting.rs`): a document kept and
  read back the same, each page written once and kept by its part while it
  is unchanged, a broken record or a page missing refusing the draft whole,
  a draft that cannot be written said, and the worker doing what it is
  asked in order, its pages decoded by a stand-in
  of the helper.
- **Window** (`tests/window.rs`, a `harness = false` target on the
  harness's headless display, against a fake `de.ts13.atomos.Scanner` of its
  own in `tests/window/service.rs`, its pages decoded through the decode
  helper's protocol by the helper's stand-in -- the test program itself,
  started under the helper's name, decoding by GDK
  (`atomos_desktop_testkit::decode_helper`); what the helper itself makes
  of a page is held by the helper's `tests/scanned.rs`): the scanners searched for, chosen and
  remembered; scans of a page, of the feeder and of a batch, stopped, and
  refused in every way the service refuses; a key confirmed; the pages
  turned, cropped, dragged, moved, deleted and reordered; the document
  saved, begun anew and closed; its draft kept and read back; the
  preferences; the keys, the dialogs and the command line; reference
  pictures and accessibility trees of the status page, the document, the
  lossy banner, the key's confirmation and the preferences, in the dark
  style too, under `tests/golden/`; every view at 360 by 294; and
  `conformance::violations` on the main window. No high-contrast picture is
  made, as atomos offers no high-contrast style (the owner, 2026-12-26,
  D-20261226-1638).
- **Translations** (`tests/translations.rs`): the template made from the
  sources as `xgettext` would make it, every catalogue holding exactly its
  messages in the canonical form, the untranslated list and `po/LINGUAS`
  held to them (R9.4, R9.5).
- **Not here, and why**: a scan in QEMU through the eSCL simulator needs the
  service in the image (M22.96) and the ports in the image with a desktop session; it is
  written into the acceptance of M22.124, the row that brings every port
  into the image with a desktop session with its on-screen workflow.

## 8. Translations

The domain `atomos-document-scanner`, its 85 catalogues taken from
upstream's 85 `po/*.po` by context and identifier, translated and not fuzzy
entries only, each header cut to the fields the port keeps and every
translator named without an address. The template holds upstream's
messages the port shows, the kit's and the port's own, the 79 the port
adds among them; the languages of `po/LINGUAS`, the desktop's languages, `atomos_gettext::languages` (D-20261227-2016; R9.5),
translate every message.
The messages of the dropped dialogs leave the catalogues with them.

## 9. Dropped, and why

- **SANE and its drivers**: `src/scanner.vala`'s scan thread and device
  options, `src/sane-backends.vapi`, the dialog that installs a vendor's
  driver (`src/drivers-dialog.vala`, its tables of USB ids in
  `src/simple-scan.vala`) and the one that asks a backend's user name and
  password (`src/authorize-dialog.vala`). The scan service is the one way to
  a scanner (R22.23); a USB scanner is reached through eSCL over IPP-USB,
  in the service (M22.95), and no device driver is ported before 1.0
  (decision 0224).
- **The post-processing script** (`src/postprocessor.vala`,
  `src/simple-scan-postprocessing.sh`) and its four keys: a saved file is
  handed to no program (R22.16, R22.23).
- **Saving as WebP, emailing and printing**, and copying a page to the
  clipboard: M22.142, with the portal's `Email` and `Print`.
- **Brightness and contrast**: the interface does not carry them; M22.139
  adds them where the scanner's capabilities offer them.
- **The back side alone** (`page-side` `back`): eSCL asks a source for one
  side or both, not the back alone; M22.142, where a scanner offers it.
- **TIFF and PDF pages shown**: said, not shown, until M22.139's format
  preference.
- **Upstream's PDF/A claim**: its PDF says `pdfaid:part` 1 and
  `pdfaid:conformance` A in its XMP metadata (`src/book.vala` 683-686) but
  carries no output intent, which PDF/A requires of a file in device colour
  spaces, so it never was one. The port's PDF claims nothing (section 10).
- **The autosave question** ("An autosaved book exists. Do you want to open
  it?", `src/app-window.vala` 303-312): the draft is read back without a
  question (R22.13).
- **A page's ICC profile** (`get_icc_data_encoded`), which upstream takes
  from colord for a SANE device and embeds in a PNG, JPEG or WebP: the scan
  service names no profile.
- **The idle inhibition while a scan runs** (`src/simple-scan.vala`,
  `src/screensaver.vala`); the session's end is held off while a document
  is unsaved, through the kit.
- **`src/page-texture.vala`**, which draws a page's scan lines as they
  arrive: a page is shown once the scanner sent it whole.
- **The command line's** `--debug`, `--fix-pdf` and device argument
  (section 6), the development profile and the screenshots.

## 10. Improvement list

Upstream's issues were not read for this slice: the lane that wrote it had
no network. Every entry is from its source at 8c65342, with the file and
line. Reading the open issues, and taking what they show into this list, is
left in roadmap row M22.25 itself, before that row is done.

### 10.1 Scanning

- **F1** SANE runs in the app's process (`Sane.init`, `Sane.open`,
  `src/scanner.vala` 1646 and 935): a flaw of any backend, the network's
  among them, is the app's. The app reaches no scanner itself; the scan
  service speaks to it, and hands each page over as a pipe (decision 0224).
- **F2** A scanner is spoken to over TLS 1.3, by the key a person confirmed
  after comparing it with what the scanner shows; one that shows another key
  is refused (decision 0224). Upstream reaches a network scanner through
  whichever SANE backend is installed; sane-airscan, the eSCL one, checks
  no TLS certificate at all (decision 0224).
- **F3** A failure is a heading and a sentence saying what to do, for every
  refusal and every state of the scanner (R22.23, SC-21). Upstream shows
  "Failed to scan" over the status its scan thread chose -- "Unable to
  connect to scanner", "Unable to start scan", "Error communicating with
  scanner" -- with a next step only where memory ran out
  (`src/simple-scan.vala` 1774-1785, `src/scanner.vala` 938-946,
  1390-1410); a jam or an open cover is one of the first three.
- **F4** The pause between the pages of a batch is a main-loop timer, and
  Stop during it scans no more page. Upstream sleeps in its scan thread
  (`Thread.usleep (job.page_delay * 1000)`, `src/scanner.vala` 1482), which
  nothing interrupts.
- **F5** `page-delay` defaults to 3000 ms. Upstream's default, 1000
  (`data/org.gnome.SimpleScan.gschema.xml` 74-78), is none of the five
  choices its preferences offer -- 0, 3, 6, 10 and 15 seconds
  (`data/ui/preferences-dialog.ui` 77-107) -- so the dialog shows no choice
  selected until the person picks one. 3000 is the shortest pause above
  none that the preferences offer.
- **F6** A scanner that offers no lossless format is said to be so in a
  banner before the scan (SC-11).

### 10.2 Pages and saving

- **F7** A page is kept as the scanner sent it, a PNG or JPEG a tenth of
  its pixels or less, and decoded where it is shown or saved; upstream keeps
  every page's decoded pixels in memory (`src/page.vala`, `pixels`).
- **F8** The scanner's JPEG is never compressed a second time where the
  page needs no new pixels: in a PDF an uncropped JPEG page is passed
  through, its turn the page's `/Rotate`; saved as a JPEG file, an upright
  uncropped page is the scanner's file. Upstream encodes every page anew
  from its pixels (`src/book.vala` 316-351, 549).
- **F9** The PDF claims no conformance it does not meet (section 9).
- **F10** A page is decoded by the decode helper in its confinement, never
  in the app's process; refused beyond the helper's bounds (a side of
  65,535 pixels, 2^28 pixels in all), and a damaged page is said as one,
  never shown in part (decision 0246, as amended 2026-12-30).

### 10.3 The draft

- **F11** The draft is kept in the state directory, not the cache: upstream
  keeps it in `$XDG_CACHE_HOME/simple-scan/autosaves`
  (`src/autosave-manager.vala` 15), which the XDG Base Directory
  specification lets anything empty.
- **F12** The draft holds the scanner's bytes and the index of what was done
  to each page; upstream's holds each page's decoded pixels in a file of its
  own beside a key file.
- **F13** The draft is read under bounds and taken whole or not at all
  (section 3.4). Upstream's loader takes the width, height, row stride and
  depth its key file states, reads the file `pixels-filename` names joined
  to its directory unchecked, and holds neither to the other
  (`src/autosave-manager.vala` 117-166); `Page.from_data` cuts a crop that
  overruns the page to the page's whole width or height, not to what is
  left of it (`src/page.vala` 219-220).
- **F14** It is read back without a question (R22.13). Upstream asks first,
  its No styled as destructive, and an autosave not opened is written over
  by the next change (`src/app-window.vala` 303-312, 1610-1618). With no
  place for the draft -- no state directory -- the app starts and says in
  a banner that the scanned pages are not kept until they are saved, and
  why; upstream's autosave only logs a failure to write.

- **F15** A scanner whose key changed is warned of, not asked as one
  never confirmed: the confirm dialog opens with the advice written for
  `KeyChanged` -- another device may be answering in its place -- and its
  Confirm is styled as destructive. Upstream has no keys to compare.
- **F16** Kept from upstream as the port grew (`src/app-window.vala`
  383-386, 493-556): the person is asked before each existing file of a
  document saved as several images, or of a name given an extension, is
  replaced; and the documents folder is offered where `save-directory` is
  empty.

### 10.4 Open in the port

What the first slice does short of upstream or of its own design, each to
close before the row is done:

- **A black-and-white page in a PDF**: upstream writes one or two bits a
  pixel where the page has them (`src/book.vala` 444-510); the port always
  eight, where zlib alone narrows the difference. A text scan asks grey
  first, so a one-bit page comes only from a scanner without grey.
- **The zlib level**: upstream deflates at its best compression
  (`src/book.vala` 885); the port at zlib's default. Not measured.

### 10.5 Decisions for the owner

| | Upstream's behaviour, kept | Recommendation |
|---|---|---|
| D1 | Closing the window with a document not saved asks first, though the draft keeps it | keep: the draft is a net against a crash, not a second way to leave work unsaved |
| D2 | A PDF page is JPEG where that is smaller than its lossless stream, at the quality chosen, though the scan was lossless | keep, with Compression's "Full detail" end saying it; a page saved as PNG is lossless always |

## 11. Interaction review

| Pattern | Upstream | The port now | Departure, and why |
|---|---|---|---|
| Header bar (R23.1) | Stop, Scan with its options, Export, the main menu | the same | |
| Primary menu (R23.2) | Email…, Print…, Reorder Pages…; Preferences, Keyboard Shortcuts, Help, About | New Document, Reorder Pages; the kit's standard group; no entry ends in an ellipsis (R23.6) | email and print with M22.142; New Document, the action bar's too, in the menu as the workflow's verb |
| Keys (R7.3) | Ctrl+N, Ctrl+1, Ctrl+F, Ctrl+M, Escape, `[`, `]`, `<`, `>`, Ctrl+C, Delete, Ctrl+S, Ctrl+E, Ctrl+P, F1, Ctrl+Q, Ctrl+,, Ctrl+? | the same less Ctrl+C, Ctrl+E and Ctrl+P, plus F10 and Ctrl+W; amended 2026-12-28 by the desktop's one key table (R23.9): the feeder's scan on Ctrl+2 (Ctrl+F finds), Save As on Shift+Ctrl+S, no key for a new document (Ctrl+N is New Window) | a key that does nothing is not offered |
| Preferences (R23.10) | toggle groups and a scale | combo rows and a scale | |
| Breakpoints (R23.7) | none | none: the window fits 360 by 294, the pages scrolled sideways | |
| Help (R23.11) | `help:simple-scan`, upstream's help pages | F1 opens `desktop/document-scanner` | upstream's pages for the atomos Manual with M22.142 |
| About (R23.12) | an `AdwAboutDialog` of its own | the kit's dialog, upstream's developer and copyright named | |
| Window state (R23.13) | a key file in the state directory | none of the app's: the compositor keeps every window's place and size (decision 0361) | |
