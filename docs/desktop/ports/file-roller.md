# Porting GNOME File Roller 44.8

The porting specification of `atomos-archive-manager` and
`atomos-archive-manager-model` ([the playbook](../porting.md), step 0.2): the
map of upstream's files to Rust modules, the formats, the windows, the
settings, the command line, the tests and the translations, and the list of
upstream's bugs and weaknesses the port fixes (**F**) or leaves to a product
decision (**D**). It was written from the 44.8 release (2026-11-15), its
issues and its tests before the program's first line; the crates' own
documentation says what each module is now, and `ATTRIBUTION.md` beside each
manifest what it ports. Where the port departs from this plan, the crate's
documentation is right and this page is the record of what was planned.

`src/x.c:N` refers to 44.8. Issues are
`https://gitlab.gnome.org/GNOME/file-roller/-/issues/N`, read 2026-12-18
(140 open, about 200 recently closed).

## 1. Architecture map

### 1.1 Upstream structure

- One program, `file-roller`, of 42,312 lines of C in `src/` (56 headers
  beside them), on GTK 4 and libadwaita, with a D-Bus service
  (`org.gnome.ArchiveManager1`), a Nautilus extension (`nautilus/`) and a
  PackageKit installer for missing archivers.
- The engine is `FrArchive` (`src/fr-archive.c`, 2,225 lines) with two kinds
  of back end: `FrArchiveLibarchive` (`src/fr-archive-libarchive.c`, 2,358
  lines), in process, and `FrCommand` (`src/fr-command.c`, 3,115 lines) with
  twenty subclasses (`fr-command-*.c`) that run an archiver program each and
  parse its output (`src/fr-process.c`, 1,167 lines). Which back end serves a
  type depends on the programs installed (`src/fr-init.c:343-400`).
- The window is one file, `src/fr-window.c` (9,258 lines): the list, the
  sidebar, the location bar, every operation's flow, drag and drop, the
  clipboard, the batch mode of the command line.
- Interface definitions in `src/ui/` (16 files, 1,426 lines with
  `app.css`); the window itself is built in code.

### 1.2 File -> Rust module map

| Upstream file (lines) | Content | Rust target | Notes |
|---|---|---|---|
| fr-archive.c (2225), fr-archive.h | `FrArchive`: open, list, extract, add, remove, rename, paste, test; content type detection; the async operation API | model `reading` (`open`, `visit`, `test`), `extraction`, `writing` (`create`, `add`, `delete`, `rename`, `convert`), `format` (detection, types) | one engine, no back-end choice |
| fr-archive-libarchive.c (2358) | listing, extraction, writing via libarchive | model `reading/{tar,zip,single}.rs`, `destination.rs`, `extraction.rs`, `writing/{mod,sink}.rs` | in-process Rust crates (decision 0114) |
| fr-command.c (3115), fr-process.c (1167), fr-command-*.c (20 files, 7,980), rar-utils.c, java-utils.c, fr-init.c (649) | archiver programs and their output parsers; MIME/back-end registry | model `format.rs` (`TYPES`, a static table) | dropped: rules R22.16, §3 (no external commands) |
| fr-file-data.c (178) | one listed entry | model `entry.rs` (`Entry`, `EntryKind`, `Refused`) | |
| glib-utils.c (1541), file-utils.c (752), gio-utils.c (1505) | path helpers, `sanitize_filename`, temporary folders, recursive enumeration | `atomos_archive::name` (`Name`, the one checked name of an archive's member, decision 0135 §7 as amended 2026-12-27), model `naming.rs`, `sources.rs` (files to add), `destination.rs` | one component-wise reader of names (F5) |
| fr-error.c (121) | error domain | model `error.rs` (`Error`), program `messages.rs` | typed errors in the model, upstream's words in the program |
| test-safe-path.c (84) | 10 assertions | model `tests/listing.rs` + `tests/fixtures/paths/rows.tsv` | all 10 rows |
| fr-application.c (751), main.c (62) | `AdwApplication`, options, batch mode | program `application.rs`, `batch.rs` | `--service` dropped |
| fr-application-menu.c (261), preferences.c (72) | app actions, settings keys | program `application.rs`, `settings.rs` | |
| fr-window.c (9258), fr-window-actions-callbacks.c (511), fr-window-actions-entries.h | the window, its 39 actions and 13 accelerators | program `window/` (template `data/ui/window.ui`), `session/` (ViewModel), `item/` (row object), `keys.rs`; every widget and GObject type a folder of its own, `mod.rs` and `imp.rs` (R3.5) | |
| fr-location-bar.c (332), fr-location-button.c (271) | back, forward, up, home, location entry; a folder button | the kit's `location::PathBar` in the content header (crumbs, the location entry, the search), Back and Forward beside it, up and home as keys; `GtkFileDialog` for folders | D18 overruled by M12.18 |
| fr-places-sidebar.c (637) | folder tree sidebar (GtkTreeView) | program `window/` on the kit's sidebar (K9, R2.3): the archive, then the folders at its top | upstream's tree becomes `AdwSidebar`'s sections, as GNOME Files' places; deeper folders through the list and the path bar |
| fr-new-archive-dialog.c (996), new-archive-dialog.ui | new archive: name, extension, location, encryption, volumes | program `new_archive/`, `data/ui/new_archive.ui` (`AdwDialog`) | encryption and volumes dropped (D3, D4) |
| dlg-extract.c (408), extract-dialog-options.ui | `GtkFileChooserDialog` with an options widget | program `extract_dialog/`, `data/ui/extract_dialog.ui` (`AdwDialog`, folder by `GtkFileDialog`) | D10 |
| dlg-add.c (893), fr-file-selector-dialog.c (1266), file-selector.ui, add-dialog-options.ui, add-options.ui, dlg-batch-add.c (127) | own file browser with include/exclude options | `GtkFileDialog` (`open_multiple`, `select_multiple_folders`) | D11 |
| dlg-delete.c (202), delete.ui | all / selected / pattern | program `delete_dialog/`, `data/ui/delete_dialog.ui` | |
| dlg-prop.c (172), properties.ui | properties | program `properties/`, `data/ui/properties.ui` | |
| dlg-ask-password.c (205), dlg-password.c (136), password.ui, ask-password.ui | passwords | dropped (D3) | |
| dlg-update.c (419), update.ui | update archive after editing an opened file | dropped (D7) | |
| dlg-open-with.c (172) | `GtkAppChooserDialog` | `GtkFileLauncher` with `always-ask` | |
| dlg-package-installer.c (346), packages.match | PackageKit | dropped: nothing to install | |
| gtk-utils.c (839) | `_gtk_dialog_run`, error dialogs | `adw::AlertDialog`, the journal's `archive-manager-operation-failed` (decision 0256) | |
| progress-dialog.ui, request-dialog.ui | progress, questions | the kit's operations indicator, each operation with Cancel (R23.5, decision 0140); `adw::AlertDialog` | |
| help-overlay.ui (159) | shortcuts window | kit `shortcuts::dialog` from `keys.rs` | |
| gears-menu.ui, menus.ui | main menu, context menus | `data/ui/window.ui` menus | |
| app.css (27) | five classes | `data/style.css` | |
| open-file.c (75) | a member opened in an application | program `window/` (extract to a private cache folder, `GtkFileLauncher`) | F4 |
| test-server.c (276), org.gnome.ArchiveManager1.* | D-Bus service and its test | dropped (R14.2's GDBus amendment is pending) | |
| nautilus/ | Nautilus extension | dropped: Nautilus is not part of the atomos Desktop | |

## 2. Formats

Upstream's types are its `mime_type_desc` (`src/fr-init.c:57-110`); which
are served depends on the programs installed (`src/fr-init.c:343-400`,
`src/fr-archive-libarchive.c:147-194`). The port serves a fixed set, the same
on every machine (F21), read and written in the program's own process:

| Type | MIME | Extensions | Port |
|---|---|---|---|
| tar | application/x-tar | .tar | read, write |
| tar + gzip | application/x-compressed-tar | .tar.gz .tgz | read, write |
| tar + bzip2 | application/x-bzip-compressed-tar | .tar.bz2 .tbz2 | read, write |
| tar + xz | application/x-xz-compressed-tar | .tar.xz .txz | read, write |
| tar + lzma | application/x-lzma-compressed-tar | .tar.lzma .tzma | read, write |
| tar + zstd | application/x-zstd-compressed-tar | .tar.zst .tzst | read, write |
| ZIP | application/zip | .zip | read, write |
| comic book ZIP | application/x-cbz | .cbz | read, write |
| EPUB, Android package, Java archives | application/epub+zip, application/vnd.android.package-archive, application/x-java-archive, application/x-ear, application/x-war | .epub .apk .jar .ear .war | read, extract; not changed (D1) |
| one compressed file | application/gzip, application/x-bzip, application/x-xz, application/x-lzma, application/zstd | .gz .bz2 .xz .lzma .zst | read, write (one file) |

- **Detection** by content first (F18): the ZIP signatures, then the
  compression magic numbers (gzip `1f 8b`, bzip2 `BZh`, xz `fd 37 7a 58 5a
  00`, zstd `28 b5 2f fd`), then the first 512 bytes -- of the file, or of
  what a compression holds -- as a tar header (the `ustar` magic at offset
  257, or a pre-POSIX header whose checksum holds). The name decides only
  what the bytes cannot: raw LZMA, which has no magic number, and an empty tar
  archive, whose first block is its end.
- **Tar** is written as ustar, with a pax header where ustar cannot hold a
  member (long names and link targets of any length), by
  `atomos-archive`'s writer, and read by the reader in every format
  `atomos-archive-read` reads (v7, ustar, GNU, pax with its extended
  headers, sparse files; decision 0135). The engine depends on the
  writers' crate alone, never on the readers' (decision 0135 as amended
  2026-12-24, REQ-SEC-25). Hard links, symbolic links, folders and
  modification times are kept; owners are not (F6).
- **ZIP** names are UTF-8 where the flag says so, else CP437 (APPNOTE
  Appendix D), the Info-ZIP Unicode Path field preferred where present (F29);
  `\` parts the names of archives made on DOS, OS/2 or Windows (F5). Times
  are the extended timestamp (0x5455) where present, else the DOS time in
  the local time zone (F26). Written: deflate at the chosen level (F20),
  Unix permissions, a DOS time and an extended timestamp, ZIP64 where an
  entry needs it.
- **Changes** -- add, delete, rename, convert -- write a new archive beside
  the old one and rename it over the old one only after every entry was read
  and written and synced (F15, F16, F12); a ZIP archive's unchanged entries
  are copied as stored, never decompressed (F54).
- **Not served** (D2): 7z, RAR, CAB, ISO 9660, cpio, rpm, deb, ar, LHA, ARJ,
  ACE, ALZ, ZOO, StuffIt, squashfs, DMG, WIM, XAR, lzip, lzop, lz4, brotli,
  bzip3, compress (`.Z`), lrzip, rzip; encryption of any kind (D3); volumes
  (D4).

## 3. Windows and dialogs

### 3.1 The window

`AdwApplicationWindow`, 960 x 480 by its template, then where and as
large as the compositor kept it, maximised if it was (R23.13, decision
0361), never smaller than 360 x 294 (R23.7). Its content is an `AdwToastOverlay` over a
stack of two pages, laid out as the desktop's apps of locations are
(R23.1, R23.4, R23.5; M12.18, step 3 of the unification):

- **with no archive**, a page of its own: a header bar with the primary
  menu and, inside it, an operations indicator in its header placement
  (opening an archive is this page's work), over `AdwStatusPage` "No
  Archive Opened", "Open an archive or create a new one.", with Open
  (suggested) and New Archive side by side;
- **with an archive**, an `AdwOverlaySplitView`:
  - its sidebar the kit's (K9, `AdwSidebar`'s shape, R2.3): the archive
    itself, then the folders at its top under "Folders" -- the hidden ones
    left out by the sidebar's filter while hidden files are not shown, so
    that Ctrl+H keeps its items and the one selected -- the item of the
    folder shown selected, an item chosen showing its folder and, where
    the sidebar lies over the list, giving the list its place back; a page
    of boxed lists below 600sp (`mode: page`); under a header bar that
    holds the primary menu, with the operations indicator in its sidebar
    placement at its bottom; shown by default (`view-sidebar`, Q-542),
    toggled by `win.view-sidebar` (F9);
  - its content header: at the start the sidebar's toggle, Back, Forward,
    **Extract** (`win.extract-all-by-default`: every entry chosen at
    first, the selection offered; labelled, with `folder-download-symbolic`
    for upstream's own `archive-extract-symbolic`, D12) and **Add Files**
    (`list-add-symbolic`, a menu of "Add _Files" `win.add-files` and "Add
    F_olders" `win.add-folders`, D11); in the centre the kit's path bar,
    its root crumb the archive's name with `package-x-generic-symbolic`;
    at the end the View Options and, only while the sidebar is hidden,
    the primary menu with a header indicator inside it;
  - an `AdwBanner` for entries the archive holds under names that were
    refused (F1, F5);
  - the list: a `GtkColumnView` with Name, Size, Type, Modified, Location
    (context "File"; Location only where files of many folders are listed:
    every file, as upstream, or what a search found), sortable, folders
    first whichever way a column sorts (they are the model's sections,
    which a column's order does not turn round), over the archive's folder
    or all files (`win.list-mode`, Ctrl+1 / Ctrl+2), without the hidden
    files below the folder shown where `win.show-hidden` (Ctrl+H) is
    turned off -- it is on by default (Q-542: whatever is extracted is
    shown);
- **the breakpoints** (R23.7): at `max-width: 720sp` the list shows the
  name column alone, with what the hidden columns would show -- Location
  first where it is shown, Size, Type, Modified, as the settings show them
  -- in a dimmed line under each name, joined by a middle dot as Files's
  narrow list joins them; at `600sp` the sidebar collapses and hides, and
  Back and Forward go (Alt+Left and Alt+Right stay); at `400sp` Extract is
  its icon alone, and Add (Ctrl+plus) and the sidebar's toggle (F9, Show
  Sidebar in the View Options) go;
- **the View Options** (the kit's `location::ViewOptions`): Sort by Name,
  Size, Type or Modification Date (`win.sort-by`, radio items), Reversed
  Order (`win.sort-reversed`) · View All Files, View as a Folder
  (`win.list-mode`) · Show Hidden Files (`win.show-hidden`), Show Sidebar
  (`win.view-sidebar`); a column's header clicked sorts too, and the sort
  is written to the settings the moment it changes;
- **search** is the path bar's (R23.4): Ctrl+F, or typing in the list,
  turns it into a search entry; it lists the files whose names hold what
  is typed, case aside (upstream's `fr-window.c` filter), in the folder
  shown and below it -- in the whole archive in the all-files view -- each
  with its location; Ctrl+L turns the path bar into the location entry,
  where a folder of the archive is typed; Escape returns the crumbs;
- **long work** is the kit's: every operation runs as an `Operation` of
  the application, shown in the indicator after a second with its
  progress and Cancel; the window's actions on the archive are off while
  its work runs; nothing raises the window (F30). Closing a window stops the work
  of its view -- opening, testing, opening a member, looking for what an
  extraction would replace -- and lets the work that writes run on --
  extract, add, delete, rename, save as -- the application held, its end
  said by the kit's notification alone (decision 0140);
- **results** are toasts in the overlay, a newer one replacing the one
  shown: "Extraction completed successfully" with "_Show in Files" (the
  desktop's word for the act, upstream's "_Show the Files"), and
  after Save As "“%s” created successfully" with "_Open the Archive", where
  upstream asked in a dialog.

Context menus (menus.ui): on a file -- Open, Open With, Open Item Location
(all-files view), Extract, Rename, Delete; on a folder -- Open,
Extract, Rename, Delete (no entry ends in an ellipsis, R23.6). Cut, Copy and Paste are dropped (D8), as is the
sidebar's own menu (D9).

Main menu (gears-menu.ui): New Archive, Open · Save As, Test Integrity,
Properties, then the kit's standard group, added when the window is
realized: Keyboard Shortcuts, Help, About (R23.2). One menu, held by each
of the window's three primary buttons -- the empty page's, the sidebar's
and the content header's -- one shown at a time. Upstream's View All
Files, View as a Folder and Sidebar are the View Options' (R23.2 keeps
settings out of the primary menu). Password… is dropped (D3). "About File Roller" becomes
"About Archive Manager" (generic name, rules §17). Help opens this app's
page of the manual installed on the machine (R23.11), where upstream
opened its Mallard pages (`help:file-roller`), which are not ported.

### 3.2 Actions and keys

| Action | Key | Upstream |
|---|---|---|
| app.new | -- | fr-application-menu.c's Ctrl+N, given up 2026-12-28: Ctrl+N is New Window across the desktop (R23.2, R23.9), and the Archive Manager has none |
| app.open | Ctrl+O | |
| app.help | F1 | the kit's: the local manual's page (R23.11) |
| app.quit | Ctrl+Q | the port's own over the kit's: the dialogs over each window closed first, then the kit's quit |
| app.shortcuts | Ctrl+? | the kit's; help-overlay.ui |
| app.about | -- | the kit's about dialog (R23.12) |
| (the primary menu) | F10 | GTK's, on the menu button marked `primary` |
| win.list-mode::all-files | Ctrl+1 | upstream's `list-mode::flat` |
| win.list-mode::as-folder | Ctrl+2 | upstream's `list-mode::as-dir` |
| window.close | Ctrl+W | fr-window-actions-entries.h:180 |
| win.add-files | Ctrl+plus | :192 |
| win.extract-files | Ctrl+E | :183 |
| win.find | Ctrl+F | :184; the path bar's search |
| win.reload | F5, Ctrl+R | :185; F5 added 2026-12-28, Refresh's keys across the desktop (R23.9) |
| win.rename | F2 | :186 |
| win.save-as | Shift+Ctrl+S | :187 |
| win.select-all | Ctrl+A | :188 |
| win.deselect-all | Shift+Ctrl+A | :181 |
| win.view-properties | Alt+Return | :189 |
| win.view-sidebar | F9 | :190 |
| win.focus-location | Ctrl+L | :191; the path bar's location entry, in the folder view |
| win.show-hidden | Ctrl+H | new: the View Options' Show Hidden Files, the key Files gives it |
| win.go-back, win.go-forward, win.go-up, win.go-home | Alt+Left, Alt+Right, Alt+Up, Alt+Home | the location bar's buttons; Back and Forward in the header |
| win.delete | Delete | the list's key handler |

The shortcuts dialog names each row of a common act by the desktop's
word for it (`atomos_desktop_vocabulary::acts`; amended 2026-12-28):
Search, Select None, Refresh, Enter Location, Properties. Ctrl+plus, Add
Files, is the Archive Manager's named exception to Zoom In
(`table::EXCEPTIONS`).

`win.edit-copy` (Ctrl+C), `edit-cut`, `edit-paste` and `edit-password` are
dropped with D3 and D8, and `win.stop` with the progress bar: work is
cancelled in the operations indicator, and Escape is the path bar's, ending
its search or its location entry. `win.test-archive`, `win.view-selection`,
`win.open-with`, `win.open-folder` and `win.navigate-to` have no key, as
upstream; nor do `win.add-folders` and `win.extract-all-by-default`, the
Add menu's second item and the Extract button, nor `win.sort-by` and
`win.sort-reversed`, the View Options' sort.

### 3.3 Dialogs

- **New Archive** (`AdwDialog`, "New Archive", context "Window title"):
  `AdwEntryRow` "File", `AdwComboRow` "Extension" of the creatable types,
  "Location" (a folder chosen by `GtkFileDialog`), Create. The extension
  remembered in `default-extension`. Questions: the name empty ("You have to
  specify an archive name."), the archive one of the files to add ("You
  can’t add an archive to itself."), an existing file ("A file named “%s”
  already exists.  Do you want to replace it?").
- **Extract** (`AdwDialog`, "Extract", context "Window title"): the
  destination (default the archive's folder, chosen by `GtkFileDialog`),
  "_All files" / "_Selected files" / "_Files:" with a pattern,
  "_Keep directory structure", "Do not _overwrite newer files". `--extract`
  asks the same dialog, and what it chooses is what is extracted.
  Then the conflicts: "Replace file “%s”?" with "Another file with the same
  name already exists in “%s”.", answered _Skip, _Replace, Replace _All,
  Replace _Nothing. Then a toast "Extraction completed successfully" with
  "_Show in Files", where upstream showed a dialog (R23.5).
- **Delete** (`AdwAlertDialog`-shaped `AdwDialog`, "Delete"): all files,
  the selected files, or a pattern, "This cannot be undone." under the
  choice (the desktop's one sentence of a final act); "_Delete", the default only where the
  selection is chosen (F33).
- **Rename** (`AdwAlertDialog` with an `AdwEntryRow`, "Rename", "_New file
  name:", "_Rename"): upstream's checks and messages (empty, unchanged,
  `/`), and upstream's first selection: a file's name without its
  extension -- both of `.tar.gz` -- a folder's whole.
- **Properties** (`AdwDialog`, "Properties"): Location, Last Modified,
  Type, Compressed Size, Uncompressed Size, Compression Ratio, Number of
  Files (context "properties dialog").
- **Save As**: `GtkFileDialog::save`, the type by the name typed; the new
  archive written by conversion, then a toast "“%s” created successfully"
  with "_Open the Archive", where upstream showed a dialog (R23.5).
- **Add**: `GtkFileDialog` for files and for folders (D11). Upstream's
  "Follow symbolic links" option is not ported: a link is always stored as
  a link, never followed, so that adding a folder never walks out of it.
- **Writing errors** say what the system said where the person can act on
  it: "You don’t have the right permissions.", "“%s” could not be written:
  the disk is full." (a full disk or quota), "“%s” could not be written:
  the disk is read-only.", otherwise "“%s” could not be written."
- **Errors**: `AdwAlertDialog` with upstream's heading ("Could not open
  “%s”", "An error occurred while extracting files.", "Could not add the
  files to the archive", "Could not delete the files from the archive",
  "Could not rename the file", "Could not save the archive “%s”") and the
  reason in words.

### 3.4 CSS

`app.css`'s five classes: `locationbar` and `extra-widget` (spacing of the
bars), `dialog-content`, `fr-sidebar`, `fr-sidebar-row`. Only `locationbar`
was used by the port's templates, and only it was ported
(`data/style.css`); since the location bar went into the kit's path bar
(M12.18) no template uses it, and it was removed: `data/style.css` holds
no rule, and stays as the rulebook's R10.1 place for one. The
dialogs and the sidebar are libadwaita's own, the path bar, the View
Options and the indicator the kit's.

## 4. Settings

Schema `de.ts13.atomos.ArchiveManager` at `/de/ts13/atomos/ArchiveManager/`,
`gettext-domain` `atomos-archive-manager`, one flat schema as the
Calculator's (rules §8). Kept, with upstream's defaults:

| Key | Type | Default | Upstream |
|---|---|---|---|
| sort-method | enum name, size, type, time, path | name | Listing |
| sort-type | enum ascending, descending | ascending | Listing |
| list-mode | enum all-files, as-folder | as-folder | Listing |
| show-type, show-size, show-time, show-path | b | true | Listing |
| show-hidden | b | true | new: the View Options' Show Hidden Files (R23.4); on, unlike Files, as whatever is extracted must be visible (Q-542) |
| name-column-width | i | 250 | Listing |
| sidebar-width | i | 200 | UI |
| view-sidebar | b | true | UI; upstream's default false: the folders are shown beside the list as GNOME Files shows its sidebar (M12.18). Written as the window closes, as upstream wrote it -- a departure from R8.3, which writes a setting when it changes -- and not where the narrow width collapsed the sidebar, which says nothing of whether the person wants it |
| compression-level | enum very-fast, fast, normal, maximum | normal | General |
| skip-newer | b | false | Dialogs.Extract |
| recreate-folders | b | true | Dialogs.Extract |
| default-extension | s | '.tar.gz' | Dialogs.New |

Dropped (F49): `editors`, `encrypt-header` (twice), `other-options`,
`expand-options`, `volume-size`, the extract dialog's `width`/`height`, the
whole FileSelector, Add and LastOutput schemas (their dialogs are gone).

## 5. The command line

Upstream's options (`src/fr-application.c:57-94`, `README_COMMANDLINE`),
kept:

| Option | Meaning |
|---|---|
| `-a`, `--add-to=ARCHIVE` | add the files to ARCHIVE, made where missing, and quit |
| `-d`, `--add` | add the files, asking for the archive's name -- the one file's, or the folder's of many, in that folder or at home where it cannot be written, as upstream's `dlg-batch-add.c` -- and quit |
| `-e`, `--extract-to=FOLDER` | extract the archives into FOLDER and quit |
| `-f`, `--extract` | extract the archives, asking for the destination, and quit |
| `-h`, `--extract-here` | extract each archive beside it, into a new folder named after it where it holds more than one item at its top, and quit |
| `--default-dir=FOLDER` | the folder `--add` and `--extract` start in |
| `--force` | make the destination folder without asking |
| `--notify` | a notification when the work is done |
| `-v`, `--version` | the version, printed |

`--service` is dropped with the D-Bus service. Remaining arguments are
archives to open, or the files of `--add-to` / `--add`.

The application registers under its identifier and is D-Bus activatable
(decision 0239, row M22.134): a launch without a batch, Files and the bus
reach the one instance -- `Open` opens each archive in a window of its
own, and an activation presents the window shown last, as upstream's
`fr_application_activate` does -- while a batch, which ends the process
with its work, runs apart. Started by the bus, its unit runs it as a
`GApplication` service (`--gapplication-service`, decision 0239 as amended
on 2026-12-25): for an `Open` it shows the archive's window alone, as
upstream's service does.

The command line is declared as a tree in `atomos-arguments`' model
(`atomos-archive-manager-model`'s `command_line`, D-20261223-0659-4), with
what a start asks as a plain value of the model (`Launch`: the batch, if
any, and the files named as their words); the program reads by it once the
desktop's own application library takes the hand-over to the first
instance (`uiapplication1`), and until then GLib reads the command line as
above. The tree says `atomos-archive-manager [OPTION]... [FILE]...`: the
options above with upstream's letters and meanings, read as GNU's
`getopt_long` reads them -- options and files in any order, `--` ending
the options --, `--help` written from the tree, in English as every atomos
command line's help (CLI-074), and a refused word said in GNU's words with
status 2. What it changes, and why: the version is GNU's `--version`
alone, as in every program of atomos, and upstream's `-v` is refused; `-h`
is `--extract-here`'s alone, as the help is `--help` alone; GApplication's
own options are not taken but `--gapplication-service`, the switch every
app's unit starts it with, which every app's tree takes from its one
declaration beside the help and the version
(`atomos_arguments::APP_SERVICE`, decision 0239; its name is GLib's as
long as GLib reads the words, and the own application library changes that
one declaration, uiapplication1); a long option is taken by an unambiguous
prefix, as `getopt_long` takes it, where GLib takes whole names only; a
refused command line ends with 2, where GLib's ends with 1; and an empty
word for a file or a path is refused as no path. The paths `--add-to`,
`--extract-to` and `--default-dir` name stay as given, unresolved, as
GLib's `G_OPTION_ARG_FILENAME` gives them.

## 6. Tests

| Upstream | Rows | Port |
|---|---|---|
| `src/test-safe-path.c` | 10 (`:43-49`, `:69-71`) | model `tests/listing.rs` with `tests/fixtures/paths/rows.tsv`, all 10 |
| `src/test-server.c` | a D-Bus client, no assertions | dropped with the service |

Upstream has no other tests. The port adds:

- model: unit tests per module, the reader's answers checked again among
  them (`reading::members`, property tests over hostile names);
  `tests/listing.rs` and `tests/properties.rs`;
- the reader (`atomos-archive-reader`, decision 0114 as amended
  2026-12-20), which every test that opens an archive needs:
  `tests/archives.rs` (every creatable type
  round-tripped, add, delete, rename, convert, links, conflicts; and its
  oracles: GNU tar and Info-ZIP's unzip reading what the engine writes,
  and the engine reading what GNU tar writes, Debian's programs pinned and
  laid over the machine's in namespaces of the test's own, decision 0077),
  `tests/safety.rs` (every escape of the destination upstream had, F1-F7),
  `tests/failures.rs` (every error said), `tests/properties.rs` (every
  tree written reads back whole; a name written twice listed and extracted
  as its latest; links out of the destination, with members written
  through them, change nothing outside it), `tests/confined.rs` (the reader's traced
  list and a breaker with its control for each layer and limit, the
  deadline and Stop; a scripted reader's answers out of turn, one of each
  the engine refuses at each step), `tests/serving.rs` (the reader's
  work with the test as its engine: requests it cannot take, places it no
  longer holds, an engine that leaves mid-work), `tests/budgets.rs`
  (counted in processor time, §5d rule 45, each with its breaker: the
  first entry within 10 ms at the 95th percentile; listing and extraction
  at nine tenths of the speed in process beyond the reader's fixed start,
  the slower of the two processes setting the speed, the median of fifteen
  paired runs, judged in the affected and the coverage stage alike;
  measurement 0195, whose paired distribution an ignored test of the file
  measures);
- fuzz targets `fuzz/targets/serve_archive.rs` (any bytes identified,
  listed, read decoded, checked and as stored by the reader's own work,
  every answer reading and in its turn) and
  `fuzz/targets/read_archive_answer.rs` (any bytes read as a message of
  the protocol's answers, back to back, and one at a time where they lie,
  each answer's data borrowed from the message);
- program: the window tests (`tests/window.rs`, `harness = false`) --
  every template constructed, behaviour through actions and keys, reference
  pictures (light, dark, German), accessibility trees, the keyboard walk,
  the command line through the program's application with the reader the
  tests built -- and the translations test. No high-contrast picture is
  made, as atomos offers no high-contrast style (the owner, 2026-12-26,
  D-20261226-1638).

## 7. Translations

- Upstream's domain `file-roller`: 106 catalogues in `po/`, 114 words in
  `po/LINGUAS` (some list languages without a catalogue).
- The port's domain is `atomos-archive-manager`. Its template is made by
  `tests/translations.rs` from the interface definitions, `messages.rs`, the
  kit's messages, the desktop entry, the metainfo and the schema; each
  catalogue takes upstream's translations by context and identifier.
- Messages that go with what is dropped -- every archiver program's output,
  passwords, volumes, the D-Bus service, the package installer, update after
  editing, the add dialog's options -- are not in the template.
- Completeness per language, `po/LINGUAS` and `po/untranslated.tsv` are
  the translations test's to hold. At the port: 106 catalogues, 42 of them
  complete but for the port's new messages and so in `po/LINGUAS`, German
  among them, each translating the port's new messages too, as R9.5
  says. *(Amended 2026-12-30, block desktoplanguages:)* `po/LINGUAS`
  names the desktop's languages, `atomos_gettext::languages`, each
  translating every message.

## 8. What is dropped, and why

| Dropped | Why |
|---|---|
| The archiver programs (`fr-command-*`, `fr-process.c`) | R22.16 and §3: an app runs no program. The formats they served are D2. |
| Encryption and passwords | Decided by the owner (Q6 of 2026-12-20, Q-537): ZIP's AES and ZipCrypto are read only and never written; encrypted archives are written as 7z AES-256 alone. Until the formats' read exceptions in `atomos-cryptography` and the sandboxed reader arrive (M12.29), `atomos-archive-read` lists an encrypted ZIP entry with its encryption and refuses its data. D3. |
| Volumes | written only by 7-Zip and RAR programs. D4. |
| The D-Bus service `org.gnome.ArchiveManager1` and its test | R14.2's GDBus amendment is pending; Nautilus, its client, is not on the atomos Desktop. |
| The Nautilus extension | no Nautilus. |
| The PackageKit installer | nothing to install. |
| Update after editing an opened member (`dlg-update.c`) | D7. |
| Cut, copy and paste between archives and with the file manager | D8. |
| Drag and drop | D6. |
| The own file browser of the add dialog and its option sets | `GtkFileDialog` (F34); D11. |
| `.jar` package-path rewriting (`java-utils.c`) | D1. |

## 9. Improvement list

Legend: **F** = fixed without asking (a bug; no visible design change),
**D** = a person would see it; upstream's behaviour is kept until it is
decided. Numbers in brackets are upstream issues.

### 9.1 Security

1. **F** Extraction follows symbolic links already in the destination, so
   two archives extracted one after the other write outside it [#326, open];
   upstream's guard is an in-memory list of links the current run made
   (`fr-archive-libarchive.c:735-770`). Port: every component opened with
   `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`
   from the destination's descriptor, the last created with `O_EXCL |
   O_NOFOLLOW`; links are made after every file (`tests/safety.rs`).
2. **F** A hard link's target is not checked for symbolic parents
   (`:937-958`): resolved beneath the destination, and only to a file this
   extraction made.
3. **F** Opening a member escapes the temporary folder with `../` [#282]
   (`fr-window.c:8225-8228`): members are extracted through the same
   `Destination` into a private folder, with their paths. What Open and
   Open With hand to an application is first found beneath that folder
   through no link (`Destination::kind`: `openat2` under
   `RESOLVE_NO_SYMLINKS`, the name opened `O_PATH | O_NOFOLLOW`, its own
   `fstat`) and must be a regular file: a member that is a symbolic link
   -- `notes.pdf -> ~/.ssh/id_ed25519` -- would hand the file it names to
   the application, and is refused with "“%s” is a link; extract it to see
   where it points."; any other member that is no file with "“%s” is not
   a file; extract it to see what it is." (found in QA's review). Each
   opening extracts into a fresh folder of its own beneath the window's
   (both 0700), which nothing writes again, so the file found is the file
   the application opens, for as long as it keeps it: another archive
   opened in the window never replaces it with a link. A toast says a
   name as plain text, never as markup. Nothing else of an archive's is
   handed to another program: "Show in Files" opens the destination the
   person chose, Properties the archive's own folder (both by the desktop
   kit's `file_manager`, in the app that opens folders), Help a fixed file,
   the manual's page under `/usr/share/doc/atomos/html`; there is no
   preview and no dragging out (D6).
4. **F** `\` and `..` are not parts of names to upstream's
   `sanitize_filename` (`glib-utils.c:986-1012`): one reader of names,
   `atomos_archive::name::Name::read`, for listing, extraction and opening
   -- every extractor of atomos's alike (decision 0135 §7 as amended
   2026-12-27); refused names are
   listed in a banner, never extracted (CVE-2019-16680, CVE-2013-4668 lineage).
5. **F** Extracted files keep setuid, setgid, sticky and world-writable
   bits and ignore the umask (`:635-671`): `mode & 0o777`, owner read and
   write always, the umask applied by `open`; no `chown`.
6. **F** Editing resets the archive's permissions to the default and the
   temporary copy is readable by all while written (`:1240-1243`,
   `:1283-1289`): the temporary file is made 0600 beside the archive, given
   the old permissions, synced and renamed.
7. **F** Passwords visible in `/proc/*/cmdline` [#56], never wiped [#125]:
   gone with the archiver programs and with D3.
8. **F** Temporary work folders left in `$HOME` [#191, #204, #203]:
   extraction writes into the destination itself; opened members go to a
   folder of their window's under the program's cache folder, removed when
   the window closes or the application quits (quitting closes each
   window, the dialogs over it first); its name holds the process's ID, and a folder of a process that
   ended without removing it -- killed, or crashed -- is swept when the next
   starts.
9. **F** Output parsers of archiver programs overflowed their buffers
   [#325, #327]: no output is parsed.
10. **F** The archive's name is URI-unescaped for display [#117]: names are
    shown from the path.

### 9.2 Correctness

11. **F** Editing a damaged archive replaces it with what was read before
    the damage (`:1695` sets the error after the commit at `:1282`): nothing
    is renamed over the archive unless all of it was read and written
    (`tests/archives.rs`).
12. **F** No `fsync` before the archive is replaced [#71]: the new archive
    is synced before the rename, and its folder after it, so that a power
    loss leaves the old archive or the new one, never neither.
13. **F** A libarchive warning ends listing and extraction early, the
    remaining entries silently missing [#11] (`:485`, `:802`): a warning is
    not an end; a damaged entry is an error said.
14. **F** Detection reads 32 bytes, so tar is told only by its name [#67,
    #83, #121]: §2's detection by content.
15. **F** Rename and delete leave hard links to the renamed or deleted entry
    dangling (`:1984-1990`, `:2082-2088`): a hard link follows its original's
    new name, and goes with it; a link to a file an addition replaces links
    the new file (a copy of it where the format holds no hard links).
16. **F** The compression level is ignored for ZIP [#20] (`:1360-1366`):
    deflate's level is the chosen one.
17. **F** The back end, and with it names, permissions and encryption,
    depends on the programs installed [#174, #236, #137, #299, #163]: one
    engine.
18. **F** A read-only archive offers Delete and hangs [#187]: an archive
    that cannot be changed has its changing actions off: a single compressed
    file; a type read alone, told by the file's name, since a `.jar` is a
    ZIP by its content (D1); a file one may not write, or one in a folder
    one may not write, where its replacement is made. Whether one may is
    asked of the kernel (`access(2)`) when the archive is read, off the main
    thread.
19. **F** Names with leading or trailing spaces are merged or dropped [#49,
    #320]: names are bytes, compared whole.
20. **F** A zero DOS time shows as 1970, the ZIP extended timestamp is
    ignored [#36]: §2.
21. **F** The tar `ctime` is filled from the file's creation time
    (`:1505-1507`): not written.
22. **F** ZIP names without the UTF-8 flag are shown as raw bytes [#48, #16,
    #222]: CP437 and the Unicode Path field (§2).
23. **F** Non-UTF-8 file names are converted where they can be and lost
    where not (`fr-window.c:3286`, `:7649`): names are bytes end to end; a
    ZIP archive, whose names are UTF-8, refuses a name -- or a symbolic
    link's target -- that is not, rather than writing another.
24. **F** A cancelled operation leaves a half-written file: every file is
    written where no reader meets it until it is whole, by atomos's one
    replacement (`atomos_syscall_process::replacement`, CONTRIBUTING §5d
    rule 52) -- an extracted one and a new archive alike: unnamed by
    `O_TMPFILE`, which the kernel removes with a writer that is killed, and
    under a hidden name of its own (`<the register's prefix><16 hexadecimal
    digits>`) where the file system has no unnamed file, and for a moment
    on every file system where it replaces a file: a writer killed between
    its two names leaves that name -- and takes its own name once whole;
    one it replaces stays until then (found in review: the port removed the
    old file first and wrote the new one under its final name, so that a
    kill, a power loss or a full disk in between lost both, and an
    interrupted extraction left a truncated file that looked complete).
    Extracted files are named in batches of 128 files or 256 MiB, the
    replacement's batched durability (each one of the files of a
    `Batch`, `Batch::synced`): one `syncfs(2)` a file system puts their
    data on the disk -- through a folder opened before the first file
    there, so that a write-back error since is said -- then each takes its
    name, one that replaces nothing with `RENAME_NOREPLACE`, on a file
    system that refuses the flag by the replacement's one fallback, and
    each folder is synced once after. On FUSE, whose `syncfs` may do
    nothing, each file's data is synced on its own. An `fsync(2)` a file
    took 76 seconds for 5,000 small files on
    btrfs here, batches 1.9, no sync 0.27; each waiting file holds two
    descriptors, its own and its folder's, so a batch holds 128 rather than
    256 below a process's 1,024. A link that replaces something waits in
    the batch under a hidden name and is moved over by the one move
    (`moved`), and one made over its own file leaves the file; the batch
    stops at the first entry that cannot take its name, and what waits
    after it goes, never named. Before the first file in a folder, the
    folder is written to the holder's mark in the cache
    (`partials/<pid>.<64 random bits>`), which it keeps locked (`flock(2)`)
    while it lives and keeps for the next start where a hidden name could
    not be removed; the next start removes, in the folders of every mark
    it can lock and no living holder of its own process has, the names of
    that mark's prefix and 16 lowercase hexadecimal digits and no other
    (`atomos_archive_manager_model::register`). A stopped operation's hidden
    file is removed at once, and the application is held while any work runs
    (the kit's operations, decision 0140), so that the process never ends
    under it. Closing a window stops every operation of its view, two that
    overlap included (a member opened while other work runs) -- opening,
    testing, opening a member, the look for files already in the
    destination -- and lets the work that writes run to its end (changed by
    M12.18: upstream, and the port before it, stopped everything); quitting
    cancels every operation still running once no window is left, and the
    application ends when the last has. The look for files already in the
    destination ends on Cancel before anything is asked; and no work starts
    once its window closed. A dialog over a window takes the window's close
    request, and the window, its work and its opened members stay.
25. **F** Extraction fills the disk before failing: the sizes the archive
    declares are held against the destination's free space first; an entry
    that holds more data than its header says is stopped at the header's
    size (lying headers); a file whose size is not declared (a single
    compressed file's) is stopped once it would take more than the free
    space left, removed, and said as too little space.
26. **F** Every limit of a hostile archive: entries, name length, depth and
    link-target length are bounded (`Limits`), decoders' memory bounded
    (1 GiB), every operation cancellable between pieces of 64 KiB, the
    reading of an archive itself included: skipping a large entry stops at
    the next read. A size an archive claims near 2^64 adds up to the most a
    folder can hold, never to an overflow.
27. **F** (found in the port) Stop during a tar entry never ended: a
    cancelled read must not say `Interrupted`, which `io::copy` retries.
28. **F** (found in the port) An archive emptied by deleting every entry
    could not be opened again: its first block is its end.

### 9.3 Interface

29. **F** `GtkTreeView`, `GtkDialog`, `GtkFileChooser`,
    `GtkAppChooserDialog`, `gtk_show_uri`, `GtkStyleContext`,
    `GSimpleAsyncResult` (`gtk-utils.c:30-56` and others): `GtkColumnView`,
    `GtkListView` with `GtkTreeListModel`, `AdwDialog`, `AdwAlertDialog`,
    `GtkFileDialog`, `GtkFileLauncher`, `gio::spawn_blocking`.
30. **F** Long operations raise the window and steal focus [#250]
    (`fr-window.c:2326-2330`): nothing is raised.
31. **F** No accessible names anywhere in `src/`; icon buttons without
    tooltips (`dlg-add.c:197-198`): every control named (rules §11).
32. **F** A capture-phase click gesture makes tap-to-click unreliable
    [#242] (`fr-window.c:4755-4762`): the list's `activate` signal.
33. **F** "Extract…" with a selection defaults to All files [#315]; the
    delete dialog focuses a radio button [#130]: Selected files is the
    default when there is a selection, and Delete then is the default
    response and has the focus; where nothing is selected and every file is
    chosen, Cancel has the focus and nothing is the default, so that Enter
    never empties an archive (the HIG on destructive actions).
34. **F** The date format is a translatable pattern "%d %B %Y, %H:%M"
    [#74] (`fr-window.c:1479`): `GDateTime`'s locale format.
35. **F** Every navigation recomputes the size of every visible folder over
    all entries (`fr-window.c:1161-1182`) [#149, #52]: `Listing` indexes
    folders and sizes once.
36. **F** Every change decompresses and recompresses a ZIP archive whole
    [#53]: unchanged entries are copied as stored.
37. **F** Start-up looks for about 40 programs on `$PATH` (`fr-init.c:222-259`):
    a static table.
38. **F** A single compressed file is extracted into a temporary folder,
    then copied [#29]: written straight into the destination.
39. **F** Opening or changing an archive blocks the window [#147, #61,
    #205, #329]: all work off the main thread, with its progress and Cancel
    in the kit's operations indicator (R23.5), and
    nothing on the main thread waits on the file system: whether a folder
    is there or may be written, a folder made, a window's folder removed,
    is done off it (R12.4).
40. **F** The schema's unused keys (§4).
41. **F** (found in the port) A hard link opened or extracted without its
    file got nothing: it gets the file's data under its own name, and a
    second link to the same file links that copy.

### 9.4 For a decision

Each keeps upstream's behaviour, or is what the port cannot keep, until it
is decided.

| # | Item | Upstream | Recommendation |
|---|---|---|---|
| D1 | `.jar`, `.ear`, `.war`, `.apk`, `.epub` are read, not changed; `.jar` package-path rewriting [#325, #47] | changed through `zip` and `java-utils.c` | keep read-only; a jar is a ZIP, rename it to change it |
| D2 | Formats beyond §2: 7z, RAR, ISO, cpio, rpm, deb, ar, CAB, LHA and the rare ones | read through programs or libarchive | read-only 7z, ISO 9660, cpio, rpm and deb by memory-safe Rust readers once each has its decision; drop the rare ones and RAR writing |
| D3 | Encryption (ZIP AES / ZipCrypto, 7z AES) [#293, #25, #286] | by whichever program is installed | decided (owner, Q6 of 2026-12-20; Q-537): ZIP AES and ZipCrypto read only, ZipCrypto behind a weak-protection banner; 7z AES-256 read and written, the only encrypted write; the key derivations and ciphers in `atomos-cryptography` as format-interoperability read exceptions (M12.29) |
| D4 | Volumes | 7-Zip and RAR only | drop |
| D5 | Symbolic links that point outside the destination are made as the archive says [#326] | made | skip by default, name them in the result, an "Allow links that point outside" switch |
| D6 | Drag and drop out of and into the window [#4, 53 votes] | into the window only; out of it broken in GTK 4 | both, out of it by `GdkFileList` extracted on demand |
| D7 | Update the archive after editing an opened member | asks after the application saves | drop; extract, edit, add |
| D8 | Cut, copy and paste inside an archive and with the file manager [#32] | inside the window | paste from the file manager as add; copy out as D6 |
| D9 | The sidebar's own context menu | Open, Extract, Cut, Copy, Paste, Rename, Delete | drop; the list's menu does the same |
| D10 | The extract dialog: a folder chooser with options | `GtkFileChooserDialog` with an extra widget | an `AdwDialog` whose destination row opens `GtkFileDialog`, as the port has it |
| D11 | Add: one dialog for files and folders with include/exclude patterns, "update only newer", saved option sets [#330] | own file browser | `GtkFileDialog` for files and for folders, no option sets, as the port has it |
| D12 | The Extract button's icon | own `archive-extract-symbolic` | `folder-download-symbolic` (rules R10.3), as the port has it |
| D13 | Decompression ratio bombs within the free space | extracted | stop and ask beyond a ratio of 1:1000 per entry |
| D14 | Extracting many top-level items into the chosen folder [#218, #38] | spilled, but for `--extract-here` | propose a new folder named after the archive whenever extraction would make more than one top-level item |
| D15 | Compression level only as a hidden key [#89, 9 votes] | hidden key | a level row in New Archive |
| D16 | ZIP names in a Windows OEM code page other than CP437 [#310, #211] | raw bytes | a "File name encoding" choice in Properties |
| D17 | Status line of counts and sizes [#94, #143] | none | "N items, M selected, size" under the list |
| D18 | Breadcrumb path bar instead of the location entry [#289] | entry with buttons | keep the entry; **overruled by M12.18** (the owner, 2026-12-20; R23.4): the kit's path bar -- crumbs, the location entry on Ctrl+L, the search on Ctrl+F or typing -- in the content header; Back and Forward beside it, up and home as keys |
| D19 | Extracted members keep their times; "set to now" [#244] | kept | keep |
| D20 | Close the window after a batch operation started from the file manager [#26] | stays | close when it was opened only for that |
| D21 | An empty archive shows a blank list [#177] | blank | `AdwStatusPage` "Drop files here to add them" with D6 |

### 9.5 Against the rulebook's later rules

| Rule | State |
|---|---|
| R16.3, R22.9 budgets | not measured yet: File Roller is not installed where the port was made, and nothing may be installed there; to be measured as the Calculator's was (measurement 0103) |
| R20.3, R22.12 fluidity | no fluidity harness exists yet (FL-3, DQ-7) |
| R22.14, R22.15 sandbox | its app profile is laid with every section at the closed end ([the app profile](../app-profile.md)); no right in it until the sandbox (M22.3) |

## 10. Interaction review

The window held to the rulebook's §23 and to upstream main's current
layout (file-roller `b3b07ce`, 2026-12-07, as the design's HIG strand read
it: its primary menu is 44.8's, Password… included), at step 1 of the
desktop's unification and again at step 3 (both 2026-12-20), when the
window was laid out on the kit's operations, path bar and View Options
(M12.17, M12.18). The owner decided that archives become part of Files and
that this app is interim until Files carries its features (the design,
§5.4); what is left below waits for Files or for the row named. The test
kit's `conformance::violations` is empty for the window with no archive and
with one (`tests/window/interaction.rs`), and the window is drawn at
360 x 294 (`narrowest.png`), at its default 960 x 480 (`window.png`) and at
1280 x 720 (`wide.png`).

| Topic | Now | Against §23 |
|---|---|---|
| Header bar | with an archive, the content's header: start, the sidebar's toggle, Back, Forward, **Extract** (labelled, with its icon) and Add Files (a menu button); centre, the kit's path bar, its root crumb the archive's name; end, from the outside in, the primary menu and the operations indicator (both only while the sidebar is hidden), then the View Options. The sidebar's own header holds the primary menu, its bottom the indicator. With no archive, a header of the empty page's own with the primary menu and an indicator. File Roller's second row -- back, forward, up, home and the "_Location:" entry -- is gone: Back and Forward in the header, up and home as keys (Alt+Up, Alt+Home), the entry the path bar's (D18 overruled) | kept (R23.1); the labelled Extract is the app's single defining action, which R23.1 allows. Up and home have no button, as Files has none |
| Sidebar | the kit's K9 sidebar: the archive, then the folders at its top under "Folders", the hidden ones filtered out while hidden files are not shown, the folder shown selected; in an `AdwOverlaySplitView`; shown by default (Q-542); collapsed, hidden and in its page mode below 600sp, shown over the list from its toggle or F9 and giving way once a folder is chosen | kept (R2.3, R23.1, R23.7; `sidebar::violations` empty, its page-mode check holding the collapsed sidebar). Upstream's folder tree is given up for `AdwSidebar`'s sections, as GNOME Files' places are sections: deeper folders are reached through the list and the path bar |
| Primary menu | New Archive, Open · Save As, Test Integrity, Properties · the kit's Keyboard Shortcuts, Help, About Archive Manager: three groups, eight items, every item with an access key, no Quit or Close, no setting; the same menu in each of the window's three primary buttons, one shown at a time | kept (R23.2; `menu::violations` empty). The view items went to the View Options. **Departure** from the design's §5.4: no New Window -- one archive a window, Ctrl+N is New Archive, and Open and New Archive make a window of their own where the window shows an archive -- and no Undo group, which waits for undo of member changes (M12.26) |
| Keys | one table (`src/keys.rs`) of the kit's type, the kit's common keys in it with the kit's keys (Ctrl+Q, Ctrl+W, Ctrl+?, F1) and F10; Ctrl+N a new archive, Ctrl+O, Ctrl+E, Ctrl+plus, Shift+Ctrl+S, Alt+Return Properties, F2, F9 the sidebar, Ctrl+1 and Ctrl+2 the list's mode, Ctrl+H hidden files, Ctrl+R, Ctrl+L the location, Alt+Left/Right/Up/Home, Ctrl+F the search, Ctrl+A, Shift+Ctrl+A; Delete written out. Escape is the path bar's; the progress bar's Escape went with it | kept: `keys::violations` and `location::violations` are empty |
| Breakpoints | `max-width: 720sp`, Size, Type, Modified and, where files of many folders are listed, Location fold into a line under each name; `600sp`, the sidebar collapses and hides, Back and Forward go; `400sp`, Extract is its icon alone, Add and the sidebar's toggle go, their keys and Show Sidebar staying. 360 x 294 is the smallest size, and nothing is drawn beyond it | kept (R23.7; `layout::fits` empty). The design's §2.7 gave the app 600sp and 400sp; the columns fold at the two-column width, where content set side by side -- the sidebar beside a list of five columns -- reflows into one, so that no column is cut before the sidebar collapses |
| Search | the path bar's: Ctrl+F, or typing in the list, turns it into a search entry of the folder shown and below it (the whole archive in the all-files view), each result with its location; Ctrl+L the location entry; Escape returns the crumbs | kept (R23.4). **Departure**: a search that finds nothing shows an empty list, not R23.6's "No Results" status page |
| View options | the kit's View Options: Sort by Name, Size, Type or Modification Date, Reversed Order · View All Files, View as a Folder · Show Hidden Files, Show Sidebar; each a stateful action, the sort written when it changes | kept (R23.4). A name starting with a dot below the folder shown is hidden unless Show Hidden Files is on, as in Files; a folder entered is shown whatever its name |
| Long work | every operation a kit `Operation`, in the indicator with its progress and Cancel; nothing raises the window (F30). Closing a window stops its view's work and lets writes run on, the application held, their end said by the kit's notification; closing the last window while writes run asks Keep Running, Cancel Operations or Back (M12.39), and the writes hold the session's end and sleep off at logind (R23.15). Results are toasts with one action, "Show in Files" and "Open the Archive", where upstream showed dialogs | kept (R23.5, decision 0140; `operations::violations` empty). Not built: a thin `.osd` bar in the view beside the indicator, which R23.5 allows and does not require |
| Empty state | `AdwStatusPage` "No Archive Opened", "Open an archive or create a new one.", Open (suggested) and New Archive side by side, in an `AdwWrapBox` that sets them one above the other where a language makes them wider than the window | kept (R23.6); its icon is the app's own, the first empty state's illustration the HIG allows. Side by side alone, the two buttons were wider than 360 in German and fourteen other shipped languages (R23.7, M22.435); the window test holds the window at 360 in each of its languages |
| Help | F1 and the menu's Help open `desktop/archive-manager` of the manual installed on the machine; "The manual is not installed" where it is not | fixed: the port opened an online address before |
| About | the kit's dialog: File Roller 44.8's developer and documenters as its about dialog lists them (`src/fr-application-menu.c`), its GPL-2.0-or-later beside the port's GPL-3.0-or-later, and the libraries the program links beyond the toolkit: liblzma (`liblzma5`), zlib (`zlib1g`), libbz2 (`libbz2-1.0`), libzstd (`libzstd1`) | kept (R23.12) |
| Preferences | none | kept: the Archive Manager has no setting a person changes across sessions (R23.10); the compression level stays a hidden key until D15 is decided |
| Window state | the window's place and size the compositor's (decision 0361); whether the sidebar shows and the name column's width written as the window closes, as upstream wrote them | kept (R23.13). **Departure** from R8.3, which writes a setting when it changes: the sidebar's state is written once, and not where the narrow width collapsed it (§4) |
| Tabs | none; one archive a window | kept (R23.3) |
