# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| simple-scan | git+https://gitlab.gnome.org/GNOME/simple-scan | 8c6534208ed9881b1f42c79a69eac652e9944e1e | 8c6534208ed9881b1f42c79a69eac652e9944e1e | GPL-3.0-or-later |

This crate, the Document Scanner of the atomos Desktop, is a port of
**GNOME Document Scanner** (simple-scan; repository
<https://gitlab.gnome.org/GNOME/simple-scan>) to Rust. GNOME is named here
as the origin only; the product is "Document Scanner" of the atomos
Desktop. It scans through the atomos scan service (`de.ts13.atomos.Scanner`,
decision 0224) alone, from network scanners that speak eSCL (AirScan), in
place of upstream's SANE.

The application and its window are ported in `src/`, each module naming in
its documentation the upstream file it follows (`## Files` below). What
decides without GTK -- the scan's options, the pages, the document and its
saving, and every failure's advice -- is in the sibling crate
`atomos-document-scanner-model`, and the scan service's client in
`atomos-scanner-interface`; each carries its own `ATTRIBUTION.md`. Beside
the code, the crate takes:

- **Interface definitions**: `data/ui/app-window.ui` -> `data/ui/window.ui`
  (the header's Stop, Scan and scan options, the main menu, the status page
  that searches for scanners, the pages and their action bar, the crop
  menu with upstream's items and translator comments);
  `data/ui/preferences-dialog.ui` -> `data/ui/preferences.ui`.
- **Assets**: the app icons `org.gnome.SimpleScan.svg` and
  `org.gnome.SimpleScan-symbolic.svg` of upstream's `data/icons/hicolor/`,
  renamed under the port's application ID, under `data/icons/`; and the
  crop button's icon `crop-symbolic.svg`, renamed likewise.
- **Data**: the settings schema (the keys the port uses, upstream's names
  and defaults), the desktop entry and the AppStream metainfo, in `data/`.
- **Translations**: upstream's `po/*.po`, whose messages this crate's `po/`
  keeps by (context, msgid).

## Licence

GNOME Document Scanner is licensed GPL-3.0-or-later as a whole (`COPYING`,
`meson.build`'s `GPLv3+`), and every source file of `src/` says so in its
licence header ("either version 3 of the License, or (at your option) any
later version"). This crate is GPL-3.0-or-later, as every port of the
atomos Desktop is (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

### Authors, as upstream lists them

- Developers (the about dialog, `src/app-window.vala`): Robert Ancell.
- Copyright, as the dialog states it: "Copyright © 2009-2018 Canonical
  Ltd."; the source files the port follows say "Copyright (C) 2009-2015
  Canonical Ltd." (`src/preferences-dialog.vala`: 2009-2017), and
  `src/autosave-manager.vala` "Copyright (C) 2011 Timo Kluck".
- The application icon: the GNOME Design Team, as the metadata of
  `org.gnome.SimpleScan.svg` names it.
- The translations: the translators named in the header of each upstream
  `po/*.po`.

The about dialog (the kit's) credits upstream's developer as upstream's own
dialog lists him, without his address, under "Authors of GNOME Document
Scanner", and names upstream's copyright as that dialog states it, its
licence (GPL-3.0-or-later) and the port's.

### Files under another licence than the crate's

- `data/de.ts13.atomos.DocumentScanner.metainfo.xml.in`: CC0-1.0, as
  upstream's `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).
- `data/icons/hicolor/scalable/apps/de.ts13.atomos.DocumentScanner.svg`:
  CC-BY-SA-4.0, as the Creative Commons metadata inside the file declares;
  taken unchanged but for its name. Creative Commons declares CC-BY-SA-4.0
  one-way compatible with the GPL, version 3, alone, so the program it
  ships with is conveyed under GPL-3.0-only (CONTRIBUTING §11); the deps
  stage does not compute the licence of a file inside a crate yet, so this
  file says it.

### Icons

`data/icons/hicolor/symbolic/apps/de.ts13.atomos.DocumentScanner-symbolic.svg`
carries no licence of its own in upstream's tree (its metadata names only
the GNOME Symbolic Icon Theme) and is therefore taken under upstream's
GPL-3.0-or-later, unchanged but for its name. So is
`data/icons/hicolor/symbolic/actions/de.ts13.atomos.DocumentScanner.crop-symbolic.svg`,
upstream's `data/icons/scalable/actions/crop-symbolic.svg`, which upstream
ships in its resource bundle; the port installs it into the hicolor theme
under a name in its application ID, as an icon there is named for all
programs at once.

## What atomos changed

- The scan service is the one way to a scanner: the scanners it finds, a
  scanner's key confirmed in a dialog that shows its fingerprints, and a
  scan's pages read one by one as the scanner sent them. Every call to the
  service, every page decoded and every save runs on a worker, so that
  nothing holds a frame up.
- A page is shown once the scanner has sent it whole, decoded by the
  model's memory-safe decoders and drawn by GTK's renderer from a reduced
  texture, turned by the snapshot's transform.
- Upstream's Reorder Pages dialog is an alert of its five reorderings.
- The document is kept in a draft as the pages the scanner sent, not as
  upstream's raw decoded pixels and key file, and read back without a
  question when the window opens again (rulebook R22.13).
- Every failure is a dialog of upstream's heading and a sentence saying
  what to do (rulebook R22.23).
- The keys are one table the kit sets the accelerators and builds its
  shortcuts dialog from, which stands in for upstream's
  `data/ui/shortcuts-dialog.ui`; a key of what the port does not do is
  not offered.
- The session's end is held off only while a document is unsaved, through
  the kit's inhibitor; the window's size and maximised state are the
  compositor's to keep (decision 0361).
- Not offered: brightness and contrast, which the scan service does not
  ask of a scanner, and their keys; sending a document by email, printing
  it and copying a page to the clipboard (M22.142); the development
  profile and the screenshots.

## Not taken

- `simple-scan:src/sane-backends.vapi` -- SANE's bindings: the scan service finds and speaks to the scanners (decision 0224, rulebook R22.23); no device driver is ported before 1.0.
- `simple-scan:src/drivers-dialog.vala` -- the dialog that installs a vendor's SANE driver: the scan service reaches a USB scanner through eSCL over IPP-USB, and needs no driver.
- `simple-scan:data/ui/drivers-dialog.ui` -- the drivers dialog's interface: as `src/drivers-dialog.vala`.
- `simple-scan:src/authorize-dialog.vala` -- the dialog that asks a SANE backend's user name and password: no SANE backend is reached; a scanner's key is confirmed in the port's own dialog.
- `simple-scan:data/ui/authorize-dialog.ui` -- the authorisation dialog's interface: as `src/authorize-dialog.vala`.
- `simple-scan:src/postprocessor.vala` -- the post-processing script and its keys: a saved file is handed to no program (rulebook R22.16, R22.23).
- `simple-scan:src/simple-scan-postprocessing.sh` -- the post-processing script itself: as `src/postprocessor.vala`.
- `simple-scan:src/libwebp.vapi` -- saving as WebP: not yet; it comes with emailing and printing (M22.142).
- `simple-scan:src/libwebpmux.vapi` -- WebP's container: as `src/libwebp.vapi`.
- `simple-scan:src/screensaver.vala` -- the idle inhibition while a scan runs: the session's end is held off while a document is unsaved, through the kit.
- `simple-scan:src/page-texture.vala` -- a page's scan lines drawn into a pixbuf as they arrive: a page is shown once the scanner has sent it whole, decoded by the model and drawn by GTK's renderer.
- `simple-scan:help/` -- upstream's help pages: the manual is atomos's own page, `desktop/document-scanner`.

## Files

- `simple-scan:src/simple-scan.vala` -> `src/application.rs` -- `SimpleScan`: the application, its command line and its window shown or presented, without `--debug`, `--fix-pdf` and a device argument: the scan service is the one way to a scanner (decision 0224)
- `simple-scan:src/autosave-manager.vala` -> `src/drafting.rs` -- `AutosaveManager`'s timing and files: the draft's directory written on one worker thread in the order asked, holding the pages as the scanner sent them and read back without a question: rulebook R22.13
- `simple-scan:src/book.vala` -> `src/jpeg.rs` -- `compress_jpeg` alone, by GdkPixbuf's saver: it encodes only the app's own pixels, decoded by memory-safe decoders (decision 0235)
- `simple-scan:src/app-window.vala` -> `src/keys.rs` -- the accelerators `set_accels_for_action` sets, as one key table: the kit sets the accelerators and builds the shortcuts dialog from it (rulebook R7.3)
- `simple-scan:data/ui/shortcuts-dialog.ui` -> `src/keys.rs` -- the shortcuts' sections and titles, without the keys of email, print and copying a page: a key that does nothing is not offered
- own -> `src/lib.rs`
- own -> `src/main.rs`
- `simple-scan:src/app-window.vala` -> `src/messages.rs` -- the window's translatable messages, by msgid with upstream's notes to translators: so that upstream's translations apply (rulebook R9.5)
- `simple-scan:src/simple-scan.vala` -> `src/messages.rs` -- the application's translatable messages, by msgid: so that upstream's translations apply (rulebook R9.5)
- `simple-scan:data/ui/shortcuts-dialog.ui` -> `src/messages.rs` -- the shortcuts' titles, by msgid: so that upstream's translations apply (rulebook R9.5)
- `simple-scan:src/page-view.vala` -> `src/page_item/imp.rs` -- `PageView`'s page and its properties, each told only when it changes: GObject leaves the notification of an `explicit_notify` property to its setter
- `simple-scan:src/page-view.vala` -> `src/page_item/mod.rs` -- a page as the window's list shows it, its picture decoded and reduced once on a worker: a rotation then decodes nothing again (rulebook R4.2)
- `simple-scan:src/page-view.vala` -> `src/page_view/imp.rs` -- `PageView`'s size and drawing, by `GtkSnapshot`: GTK 4 draws by its renderer, not by Cairo into a pixbuf
- `simple-scan:src/book-view.vala` -> `src/page_view/imp.rs` -- the drawing of a page's border while it is selected: the window's list lays the pages out, not a book view of its own
- `simple-scan:src/page-view.vala` -> `src/page_view/mod.rs` -- `PageView`: a page drawn turned and fitted, its crop dimmed, edged and dragged as upstream's, drawn from the reduced texture: nothing is decoded to draw a page
- `simple-scan:src/book-view.vala` -> `src/page_view/mod.rs` -- the drawing of a selected page's border: the window's list lays the pages out, not a book view of its own
- `simple-scan:src/preferences-dialog.vala` -> `src/preferences/imp.rs` -- `PreferencesDialog`'s template's rows and its settings: GTK 4's composite template
- `simple-scan:src/preferences-dialog.vala` -> `src/preferences/mod.rs` -- `PreferencesDialog`, each row bound to its key both ways, without brightness, contrast and post-processing: the scan service asks neither of a scanner, and a saved file is handed to no program (rulebook R8.3, R22.23)
- own -> `src/scanning.rs` -- the workers every call to the scan service, every decode and every save runs on, in place of upstream's threads of `src/scanner.vala` and `src/book.vala`; no line of either is translated
- `simple-scan:data/org.gnome.SimpleScan.gschema.xml` -> `src/settings.rs` -- the keys the port uses, by upstream's names and defaults, without brightness, contrast, the post-processing script and the window's size: the scan service asks neither, the port hands a saved file to no program, and the window's size is the compositor's (decision 0361)
- `simple-scan:src/app-window.vala` -> `src/window/imp.rs` -- `AppWindow`'s template's children, its properties, its actions and its close request: GTK 4's composite template
- `simple-scan:src/app-window.vala` -> `src/window/mod.rs` -- `AppWindow`: the scanners found and chosen, the scans, the page selected turned, cropped, moved or deleted, the questions before changes are dropped, the save dialog; every call to the scan service on a worker: no call holds a frame up (rulebook R12.1)
- `simple-scan:src/simple-scan.vala` -> `src/window/mod.rs` -- the half of `SimpleScan` that drives a scan, through the scan service: it is the one way to a scanner (decision 0224)
- `simple-scan:src/reorder-pages-dialog.vala` -> `src/window/mod.rs` -- the Reorder Pages dialog's five reorderings as one alert of five responses: a choice of five needs no dialog of its own
