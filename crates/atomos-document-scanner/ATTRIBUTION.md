# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| simple-scan | git+https://gitlab.gnome.org/GNOME/simple-scan | 8c6534208ed9881b1f42c79a69eac652e9944e1e | 8c6534208ed9881b1f42c79a69eac652e9944e1e | GPL-3.0-or-later |

This crate, the Document Scanner of the atomos Desktop, is a port of
**GNOME Document Scanner** (simple-scan), as its `main` branch stands at
commit **8c6534208ed9881b1f42c79a69eac652e9944e1e** (2026-12-17, version
50.0 in its `meson.build`; repository
<https://gitlab.gnome.org/GNOME/simple-scan>), to Rust. GNOME is named here
as the origin only; the product is "Document Scanner" of the atomos
Desktop. It scans through the atomos scan service (`de.ts13.atomos.Scanner`,
decision 0224) alone, from network scanners that speak eSCL (AirScan), in
place of upstream's SANE.

## Authors, as upstream lists them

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

## Licence

GNOME Document Scanner is licensed GPL-3.0-or-later as a whole (`COPYING`,
`meson.build`'s `GPLv3+`), and every source file of `src/` says so in its
licence header ("either version 3 of the License, or (at your option) any
later version"). This crate is GPL-3.0-or-later, as every port of the
atomos Desktop is (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

Files under another licence than the crate's:

- `data/de.ts13.atomos.DocumentScanner.metainfo.xml.in`: CC0-1.0, as
  upstream's `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).
- `data/icons/hicolor/scalable/apps/de.ts13.atomos.DocumentScanner.svg`:
  CC-BY-SA-4.0, as the Creative Commons metadata inside the file declares;
  taken unchanged but for its name. Creative Commons declares CC-BY-SA-4.0
  one-way compatible with the GPL, version 3, alone, so the program it
  ships with is conveyed under GPL-3.0-only (CONTRIBUTING §11); the deps
  stage does not compute the licence of a file inside a crate yet, so this
  file says it.

`data/icons/hicolor/symbolic/apps/de.ts13.atomos.DocumentScanner-symbolic.svg`
carries no licence of its own in upstream's tree (its metadata names only
the GNOME Symbolic Icon Theme) and is therefore taken under upstream's
GPL-3.0-or-later, unchanged but for its name. So is
`data/icons/hicolor/symbolic/actions/de.ts13.atomos.DocumentScanner.crop-symbolic.svg`,
upstream's `data/icons/scalable/actions/crop-symbolic.svg`, which upstream
ships in its resource bundle; the port installs it into the hicolor theme
under a name in its application ID, as an icon there is named for all
programs at once.

## What was taken

- **Code**: the application and its window, ported to Rust in `src/`, each
  module naming in its documentation the upstream file it follows:
  - `src/simple-scan.vala` (`SimpleScan`) -> `application`, and the half
    of it that drives a scan -> `window`;
  - `src/app-window.vala` (`AppWindow`) -> `window` (`mod.rs`, `imp.rs`):
    the scanners found and the one chosen, the scans, the page selected
    turned, cropped, moved or deleted, the questions before a document
    with changes is dropped, the save dialog and its filters, and upstream's
    Reorder Pages dialog (`src/reorder-pages-dialog.vala`) as an alert of
    its five reorderings;
  - `src/page-view.vala` (`PageView`) and the drawing of
    `src/book-view.vala` -> `page_view` (a page drawn, its border while it
    is selected, its crop dimmed, edged and dragged) and `page_item` (a
    page as the window's list shows it);
  - `src/preferences-dialog.vala` (`PreferencesDialog`) -> `preferences`;
  - `src/autosave-manager.vala` (`AutosaveManager`) -> `drafting`, which
    keeps the document's pages between runs as the scanner sent them, not
    as upstream's raw decoded pixels and key file;
  - `compress_jpeg` of `src/book.vala` -> `jpeg`;
  - upstream's accelerators (`set_accels_for_action` in
    `src/app-window.vala`) and `data/ui/shortcuts-dialog.ui` -> `keys`,
    the one table the kit sets the accelerators and builds the shortcuts
    dialog from;
  - the translatable messages of these files, by msgid, with the notes
    upstream gives its translators -> `messages`.

  What decides without GTK -- the scan's options, the pages, the document
  and its saving, and every failure's advice -- is in the sibling crate
  `atomos-document-scanner-model`, and the scan service's client in
  `atomos-scanner-interface`; each carries its own `ATTRIBUTION.md`.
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
  and defaults; the window's size and maximised state are the compositor's
  to keep, decision 0361, not upstream's), the desktop entry and the AppStream metainfo, in
  `data/`.
- **Translations**: upstream's `po/*.po`, whose messages this crate's `po/`
  keeps by (context, msgid).

## What was left out

- SANE and everything of upstream's that speaks to it: `src/scanner.vala`'s
  scan thread and device options, `src/sane-backends.vapi`, the drivers
  dialog that installs a vendor's driver (`src/drivers-dialog.vala`,
  `data/ui/drivers-dialog.ui`) and the authorisation dialog that asks a
  SANE backend's user name and password (`src/authorize-dialog.vala`,
  `data/ui/authorize-dialog.ui`). The scan service finds and speaks to the
  scanners instead.
- The post-processing script (`src/postprocessor.vala`,
  `src/simple-scan-postprocessing.sh`) and its keys.
- Brightness and contrast, which the scan service does not ask of a
  scanner, and their keys.
- Sending a document by email, printing it, copying a page to the
  clipboard, and saving as WebP (`src/libwebp.vapi`,
  `src/libwebpmux.vapi`).
- The idle inhibition while a scan runs ("Scan in progress",
  `src/simple-scan.vala`, with the freedesktop screensaver interface of
  `src/screensaver.vala` as its fallback); the port holds the session's
  end off only while a document is unsaved, through the kit's inhibitor.
- The shortcuts dialog (`data/ui/shortcuts-dialog.ui`), whose place the
  kit's takes.
- `src/page-texture.vala`, which renders a page's scan lines into a pixbuf
  as they arrive: the port shows a page once the scanner has sent it whole,
  decoded by the model and drawn by GTK's renderer.
- The development profile, the screenshots, upstream's command-line
  options `--debug`, `--fix-pdf` and a device argument, and the release
  history.
