# Porting GNOME Text Editor 51.0

The porting specification of `atomos-text-editor` and
`atomos-text-editor-model` ([the playbook](../porting.md), step 0.2): the
map of upstream's files to Rust modules, the formats the port reads and
writes, its windows, settings, command line, tests and translations, what
it drops, and the list of upstream's bugs and weaknesses the port fixes
(**F**) or leaves to a product decision (**D**).

It was written from the 51.0 release (tag `51.0`, commit `0eda8f02`), its
336 issues read on 2026-12-18 (all 41 open, and the 295 closed ones
updated since 2024-01-01) and its source, before the bulk of the port, and
reconciled with the code on 2026-12-18: the map says what each upstream
file became, and each item of section 11 what the code does, with the
module or function that does it. An **F** item the code does not fix, or
fixes only in part, is marked **open**; a **D** item where the code departs
from upstream is marked **differs**. The crates' own documentation says
what each module is now, and `ATTRIBUTION.md` beside each manifest what it
ports. Where the port departs from this page, the crate's documentation is
right and this page is the record of what was planned.

## 1. Architecture map

### 1.1 Upstream structure (51.0)

- One program, `gnome-text-editor`, in C: `src/` (about 32 000 lines of C,
  interface definitions and CSS), with three sub-directories for settings
  discovery: `src/modelines/` (a modeline parser), `src/editorconfig/` (a
  GLib wrapper over the system's libeditorconfig) and `src/defaults/`
  (built-in settings per language).
- Upstream needs GTK 4.19.4 and libadwaita 1.8, GtkSourceView 5, libspelling
  and libeditorconfig (meson.build). Debian 13 has GTK 4.18 and libadwaita
  1.7 (rules §2). Of what upstream uses, only `AdwShortcutsDialog` is new in
  1.8, and the kit's shortcuts dialog replaces it (R7.4).
  `AdwMultiLayoutView`, `AdwBottomSheet` and `AdwLayoutSlot` are in 1.7.
- Deprecated in GTK 4.18 and used upstream: `GtkInfoBar`
  (`editor-info-bar.ui`) and the per-widget `GtkStyleContext` provider
  (`editor-source-view.c:802-810`). Both are replaced (R5.5; item 109).
- Upstream has no unit tests. Its `meson test` runs
  `desktop-file-validate` and `appstreamcli validate` on the data files.
- Global state upstream that becomes values passed in: the application
  singleton `EDITOR_APPLICATION_DEFAULT` (read from the document, the page
  and the session), the position table filled from the command line and
  consumed by the document (`_editor_application_consume_position`), and
  the system font name held on the application.

### 1.2 File -> Rust module map

Model crate `atomos-text-editor-model` (no GTK, every input bounded, every
reader a `read` with a fuzz target):

| Upstream file (lines) | Content | Rust target | Notes |
|---|---|---|---|
| src/modelines/modeline-parser.c, editor-modeline-settings-provider.c, language-mappings | Vim, Emacs and Kate modelines; Vim/Emacs/Kate language names to GtkSourceView ids | `modeline` | ported; items 65-71; a line longer than 4096 bytes is passed over, ten head and ten tail lines |
| src/editorconfig/editorconfig-glib.c, editor-page-editorconfig.c, libeditorconfig (system) | `.editorconfig` lookup, glob matching, properties | `editorconfig` (`mod`, `glob`) | ported; the glob engine is written here and held to the EditorConfig core test suite (item 77); items 72-77 |
| src/defaults/editor-page-defaults.c | built-in settings per language | `defaults` | ported |
| src/editor-page-settings.c, editor-page-settings-provider.c, editor-page-gsettings.c (layering) | precedence of the settings sources | `settings` (`resolve`, `Layers`, `Sources`) | ported; range checks for every value (item 63) |
| src/editor-application.c `parse_line_and_offset`, `editor_application_command_line` (file and `+N` parsing), main.c `check_early_opts` | positions and files on the command line | `position`, `arguments` | ported; items 95, 96 |
| src/editor-document.c `editor_document_dup_title`, `_editor_document_suggest_filename` | title from the first words, suggested file name | `title` | ported; the Unicode script classifier is handed in by the program |
| src/editor-session.c (state, drafts, recents), recently-used.xbel, editor-sidebar-model.c (order) | the session file, the drafts list, the recent documents | `session` (`mod`, `identifiers`, `drafts`, `history`, `windows`) | ported; one JSON file instead of GVariant, xbel and GVfs metadata (section 2) |
| src/editor-document-statistics.c | lines, words, characters | `statistics` (`mod`, `categories`) | ported; the counting thread is the program's (`properties::statistics`) |
| src/editor-sidebar-item.c (matching), editor-search-model.c (order), GtkSourceView's fuzzy match | fuzzy matching of recent documents | `search` | the two keywords and the stable order ported; the match and its score are the desktop's one matching (`atomos-matching`, decision 0205) in place of GLib's case folding and GtkSourceView's fuzzy match, so that the popover ranks as every list and the desktop shell's search do, folds accents, and highlights exactly what matched (2026-12-21) |
| src/editor-path.c | `~` collapsing and expansion | `path` | ported; portal host paths are not translated, as the program runs outside a sandbox and is handed host paths; `~` is expanded, and a home directory is a prefix only before a separator and is matched by its name without trailing separators, so that a collapsed path collapses to itself (each departure a row of the module's fixture table, 2026-12-22) |
| src/editor-recoloring.c (colours) | window colours from the style scheme | dropped | no app sets its own colours (section 9) |

App crate `atomos-text-editor` (GTK 4, libadwaita, GtkSourceView 5; MVVM
per rules §4):

| Upstream file (lines) | Content | Rust target | Notes |
|---|---|---|---|
| main.c (109), editor-application.c (1027), editor-application-actions.c (394) | options, `--standalone`, app actions, style following, portal font | `main`, `application` (`mod`) | ported; `--version` is printed with `g_print` before the application registers; the font is libadwaita's (`style`, section 10) |
| shortcuts-dialog.ui (363), accels in editor-application.c and editor-window.c | keys and the shortcuts dialog | `keys` (one table, R7.3) | ported; section 5 |
| gettext calls throughout | messages | `messages` | ported; upstream's exact msgids with their contexts |
| data/org.gnome.TextEditor.gschema.xml | settings | `settings`, `data/de.ts13.atomos.TextEditor.gschema.xml` | ported; section 4 |
| editor-document.c (2667), editor-buffer-monitor.c (382) | the buffer subclass, load, save, drafts, the change watch | `document` (`mod`, `imp`) | ported; the watch is part of the document |
| editor-session.c (2688) | documents, drafts, restore, autosave, recents | `session` (`mod`, `imp`, `window_state`; ViewModel over the model's `session`, holding no widget, R4.2) | ported; the windows and pages are the view's (`application::windows`, the next row); section 2.2 |
| editor-session.c (2688), the window half | making windows and pages, restoring windows, opening files, recents and closed pages into a window, the quit's alert | `application::windows` (`Windows`, the view's coordinator) | ported; split from the session so that the ViewModel holds no widget (section 2.2) |
| editor-window.c (1397), editor-window-actions.c (820), editor-window-dnd.c (68), editor-window.ui (457), editor-fullscreen-box.c (592), editor-joined-menu.c (325) | the window, its tab view, header bar, menus, drag and drop, fullscreen bars | `window` (`mod`, `imp`, `actions`), `data/ui/window.ui` | ported; the fullscreen box is replaced by `AdwToolbarView`'s reveal properties (`Window::fullscreen_changed`), the joined menu by one menu model with the zoom row as its one custom item; below the narrow width the tab bar gives way to `AdwTabButton` and `AdwTabOverview`, the window's content (section 13) |
| editor-page.c (1850), editor-page-actions.c (266), editor-page.ui (144), editor-info-bar.c/.ui | one tab: view, map, go-to-line, search revealer, info bar | `page` (`mod`, `imp`, `actions`), `data/ui/page.ui` | ported; the info bar is a `GtkRevealer` around an `AdwViewStack` of wrap boxes styled `info-bar`, one page per state, in `page.ui` (item 109); there is no `page::banner`. Every `page.*` action is in one `GSimpleActionGroup` of the page's own, inserted into the page as `page` and by the window for its visible page, where upstream's window installed `page.*` actions of its own that forwarded to the page (`page::actions`) |
| editor-position-label.c/.ui | the position shown after a jump | `position_label` | ported; its fade is `AdwTimedAnimation` |
| editor-page-gsettings.c, editor-page-settings.c (the GObject) | a page's settings bound to its view | `page_settings` | ported; the layering is the model's `settings` |
| editor-page-vim.c (187) | the Vim input method of a page | `source_view` (Vim input), `statusbar` | ported |
| editor-source-view.c (1063), editor-source-iter.c (757) | the view: zoom, font CSS, word-extending selection, line actions | `source_view` (`mod`, `imp`) | ported; not `page::view` |
| editor-source-map.c/.ui | the map beside the text | `source_map` (`mod`, `imp`) | ported; not `page::map` |
| editor-search-bar.c (969), .ui (183), editor-search-entry.c (260), .ui, editor-focus-chain.c (101) | search and replace | `search_bar` (`mod`, `imp`, `entry`) | ported; the focus chain is not ported, GTK's own focus order and the entry's keys (`keys::SEARCH_ENTRY`) take its place |
| editor-open-popover.c (429), .ui, editor-search-model.c (299), editor-sidebar-item.c (681), editor-sidebar-model.c (684), editor-sidebar-row.c (351), .ui | the open popover with recent documents | `open_popover` (`mod`, `imp`), `recent` (the item ViewModel), `recent_row` | ported; ranking and order are the model's (`search`, `session::State::items`); the highlight is the match's own ranges, set bold, in place of GtkSourceView's `fuzzy_highlight` |
| editor-preferences-dialog.c (798), .ui (243), editor-preferences-font.c, -radio.c, -row.c, -spin.c, -switch.c | preferences | `preferences` (`mod`, `imp`) | ported; the row helpers are replaced by libadwaita's rows bound to the settings |
| editor-theme-selector.c (210), .ui | follow/light/dark selector in the menu | dropped | section 9 |
| editor-properties.c (845), editor-properties-panel.c (223), .ui (220), editor-indent-model.c, editor-newline-model.c | the document properties panel and its ViewModel | `properties` (`mod`, `imp`, `panel`, `statistics`) | ported |
| editor-language-dialog.c (447), .ui, editor-language-row.c, .ui | choose the syntax | `language_dialog` (`mod`, `imp`, `query`, `row`) | ported; the search's text and rows folded by the desktop's one folding (`atomos_matching::folded`, decision 0205) where upstream lowers them, the GLib pattern kept, its wildcards only the ASCII `*` and `?` and white space typed -- any white space a run, the ideographic space too (2026-12-22) |
| editor-encoding-dialog.c (338), .ui, editor-encoding-row.c, .ui, editor-encoding-model.c | choose the encoding to reopen in | `encoding_dialog` (`mod`, `imp`, `row`) | ported; its search is the language dialog's `query`, folded alike (2026-12-22) |
| editor-save-changes-dialog.c (391) | ask before closing unsaved documents | `save_changes` | ported; a draft is saved through the save dialog (item 28) |
| editor-print-operation.c (360) | printing | `print` | ported; the preview is the program's own, not GTK's external program (`print::Preview`, section 11.7) |
| editor-statusbar.c (318), .ui | the Vim command and mode bar | `statusbar` (`mod`, `imp`) | ported; shown only while Vim's keys are on, as upstream (`Window::bind_session`) |
| editor-recoloring.c (397) | window colours from the style scheme | dropped | section 9 |
| styles/*.xml | Builder and Peninsula schemes, printing scheme | `resources`, `data/resources/styles/printing.xml` | the printing scheme ported, compiled into the program's resource (decision 0109); Builder and Peninsula dropped (section 9) |
| style.css (168) | the app's CSS | `data/style.css` | ported without the selector's and the schemes' rules; window selectors use `window.text-editor` |
| editor-animation.c (1187), editor-frame-source.c (173) | a frame-clock animation engine | dropped | libadwaita's `AdwTimedAnimation` replaces it (`position_label`'s fade) |
| editor-file-manager.c (210) | "Show in Files" over the FileManager1 D-Bus interface | replaced by the kit's `file_manager::show_item` in `properties` (the panel's location row) and `file_manager` in `folder_pane`: the folder opened in the app that opens folders, the file not yet marked (Files's port, M22.23) | no D-Bus of the app's own; a failure is said in an alert or a toast |
| editor-utils.c (433) | binding transforms, date formatting, font CSS | spread over the modules that use them | ported; dates in `recent`, font CSS in `source_view` and `preferences` |
| editor-types.h, *-private.h, build-ident.h.in, org.gnome.TextEditor.gresource.xml, win32.rc.in, data/macos/ | build and platform files | dropped | upstream's resource bundle replaced by the program's own GResource of language definitions and the printing scheme (section 2.4, decision 0109), no macOS or Windows |

## 2. Formats

### 2.1 Settings discovery (model)

- **Modelines** (`modeline-parser.c`): Vim (`vim:`, `vi:`, `ex:`, with or
  without `set`), Emacs (`-*- ... -*-`) and Kate (`kate:`), with the options
  upstream understands; the table in the `modeline` module's documentation
  lists them. Lines scanned: upstream's head and tail counts with the
  off-by-one corrected (item 67). A number is read as C's `atoi` reads it,
  its leading digits, and then range-checked; one past 32 bits is no number
  (item 65). A line longer than 4096 bytes is passed over (item 70).
- **EditorConfig** (specification commit `f5805131`): section globs with
  `*`, `**`, `?`, `[...]`, `[!...]`, `{a,b}` and `{n..m}`; properties
  `indent_style`, `indent_size`, `tab_width`, `insert_final_newline`,
  `max_line_length`, and since roadmap M12.22 `trim_trailing_whitespace`,
  `end_of_line` and `charset` (section 2.5), with `unset` honoured (items
  72, 73, 76). Files are read by
  the program off the main thread (`page_settings`, item 74) and parsed by
  the model.
- **Precedence** (`editor-page-settings.c:231-240`): per-page override,
  then modeline, then EditorConfig, then the built-in language defaults,
  then the user's settings. The modeline, EditorConfig and language layers
  apply only with `discover-settings` on. Kept as upstream has it (item 64).

### 2.2 Session and drafts

Upstream keeps `session.gvariant` (an `a{sv}` of version 1),
`recently-used.xbel` (at most 1000 entries) and, per file, GVfs metadata
`metadata::gte-cursor`, `gte-syntax` and `gte-spelling`; drafts are
`$XDG_DATA_HOME/org.gnome.TextEditor/drafts/<uuid>`.

The port keeps one JSON file, `session.json`, under
`glib::user_data_dir()/de.ts13.atomos.TextEditor/`
(`application::data_directory`), read and written by the model's `session`
module with bounded sizes:

- the windows, whether in front, the folder each pane shows, and their
  pages (file URI, draft identifier, the document's character set, the
  language a person chose, the selection, which page is shown);
- the drafts: identifier, title, the URI of the file they belong to, that
  file's stamp as the person last read or saved it (item 7), when they
  were stashed, and whether the draft holds only the part a read in part
  took in of a file gone since (a remnant, item 19);
- the recent documents: URI, last visit, cursor position, the language a
  person chose, a spelling language (unused while spell checking is
  dropped), at most 1000, newest first.

The session is split along R4.2. The ViewModel, `session::Session`, holds
the model's `Held` session -- unread, or its `State` once read -- makes
and follows the documents (drafts written after the auto-save delay,
listed before their first write), keeps the history and the open
popover's list (`recents`, a `gio::ListModel`, with `can-clear-history`),
decides what a file opens with (its listed draft, the cursor the command
line asked or the history remembers, the language chosen), writes the
session file one write at a time, and sets a refused file aside. It
holds no widget, no window and no page, and its logic is unit-tested
without a display (`session::tests`, on the GSettings memory backend and
the schema of `tests/fixtures/settings`). Of each open window it knows a
`session::WindowState`: the window's documents in their order (a
`gtk::MapListModel` over the tab view's pages, as a `gio::ListModel` of
documents), the one shown, and whether it is in front, all bound to the
window (R4.3); the session follows each window's documents, refilling the
open popover as they change and writing when one leaves. What it decides
for the windows it returns as values: the windows of the session file to
restore (`Session::restoration`), the documents restored for each, the
shown one marked (`Session::restored_documents`), the file to reopen
(`Session::reopenable`); and what a quit could not keep as an
`Err(session::Unkept)` of the future `Session::quit` returns.

The view's side is `application::Windows`, plain Rust (R6.1), held by the
application's handlers and by each window: it makes the windows and their
pages, restores the windows at the first launch (a second launch meanwhile
waiting for it), opens files, the open popover's entries and the pages
closed last into a window -- raising the page that shows one already,
replacing an empty new document --, gives each window its `WindowState`,
and runs the quit: every window closes where the session is not kept; else
the session writes, and an alert over the current window says what it could
not keep.

Drafts are the app's store of unsaved work's, the one store of every app
(`atomos-drafts`, D-20261224-1434-7), in
`$XDG_STATE_HOME/atomos/text-editor/drafts`: each document's draft is the
draft named by its `<uuid>`, one part `text` a version
(`crate::drafts`), written by the document itself
(`document::Document::write_draft`):

- the text as GtkSourceView's saver would write it, in UTF-8, with the
  document's line ends and its implicit last line end;
- whole or not at all, by the store: each file of a version by atomos's
  one replacement, synced by itself and named, its part before its index,
  a part never written over (REQ-FILE-1, REQ-FILE-2), readable by the
  owner alone (item 44), under the draft's own lock;
- one write after another, a change during a write causing one more, and
  a write asked meanwhile answering once that one ended (item 45), on
  GIO's pool (item 94); a write that fails is said once in the journal
  and in a banner over the page, and tried again a delay later until it
  succeeds, with no edit needed;
- listed in the session file before a document's first draft is written,
  and ended when a file's document is no longer modified (item 45);
- ended otherwise only as the person agreed: Discard in the question
  before a window or a tab closes, or Delete Draft in the open popover,
  which asks "Delete “<title>”? Its text is lost." first, the row's button
  saying "Delete Draft" in its tooltip and as its name; Remove From List
  forgets a file of the history and never a draft;
- named "Draft" everywhere: the restored bar, headed "Draft Restored",
  and a draft's row in the open popover say when it was last changed (its
  index's modification time, in the person's zone), a draft's properties
  say "Not saved yet" and show no location, and Restore Session says that
  drafts are kept when it is off (clarity round 2, item 2).

A process that has no state directory to keep drafts in -- no absolute
home and no absolute `XDG_STATE_HOME` -- starts all the same, with the
store of no place (`atomos_drafts::Store::nowhere`, the store's one rule
for every app): each page's draft banner says that its unsaved changes
are not kept, and why, and the journal says why once; `--version` and
`--help` need no state directory.

The last window's closing writes its drafts and the session file, as
ended, before the window goes; where either cannot be written the window
stays, and an alert in it says what was not kept, as a quit does. The
session file it writes keeps the window's pages, their cursors and
languages, the drafts' list and the window's size, which the next start
restores.

The print settings and page setup are kept beside the session file, in
`print-settings` and `page-setup` (`print`, item 99).

GVfs metadata is not used: it is not kept by every backend (item 33) and
outlives the session's own switches (item 48). No earlier format is read
(no compatibility before 1.0).

### 2.3 Documents

- A document's file is read through the document's own `GtkSourceFile`, so
  that its compression and time of change reach the save (item 21). Its
  draft, read whole from the store, is read through a `GtkSourceFile` of
  its own from the bytes.
- A draft, where one exists, is read instead of the file (upstream; item
  15).
- A file's encoding is decided before it is read (M22.706): a look at it
  (`worker::examine`) refuses what is no regular file and bytes that are not
  text, and finds its first bytes and whether all of it is UTF-8; the model
  (`atomos_text_editor_model::encoding`) reads it in the Unicode encoding
  its byte order mark names, else in UTF-8 through GtkSourceView's loader,
  else in the legacy set Windows gives the person's language, and last in
  ISO 8859-1, which reads every byte and writes it back as it was
  (`encoding::after`; the coordinator's ruling of 2026-12-28) -- upstream's
  candidates end in ISO 8859-15, which misreads a Windows-1252 file without
  a word --. Each choice names its step of that order (`encoding::Step`),
  which the document keeps with the set it read (`Document::reading`) and
  the page reads, never guessing it from the set's name: where the step
  guessed -- the legacy set, in which a UTF-8 file with a few stray bytes
  reads whole without a fault, and the last resort -- the info bar names the
  set, with Reopen With Encoding, one sentence for each ("Read as ...: this
  file is not UTF-8", block texteditorguard after clarity round 35; the last
  resort's); a file saved in another encoding ends it. The properties name
  the set of every read. Bytes a byte order mark's UTF-8 does not read, and
  a NUL, are shown as their codes, as GtkSourceView's fallback shows them,
  and said. GTK's text buffer holds no NUL, and a save would write the codes
  in the bytes' place, so such a text is open read-only (the coordinator's
  ruling on U+0000, 2026-12-29): the info bar says in one short sentence
  that some bytes are shown as their codes and the file is open read-only
  and never saved over, with Reopen With Encoding and Save a Copy, so that
  the bar stands whole at 360 by 294; the encoding read and the whole of it
  -- the bytes no character shows, a zero byte among them, and their codes,
  such as `\00` -- are said by the properties' row that chooses the
  encoding, and by the alert of a save refused (the coordinator's ruling of
  2026-12-30). The read-only banner and the encoding bar never both take
  height over the text: while the encoding bar is shown, it says what the
  banner would, with Save a Copy -- in its one sentence for a text showing
  codes, in a line of its own for a file read in the last resort that the
  person may not write -- and the banner says it once the bar is closed.
  Such a text takes no typing, and its file is never saved over, by itself
  or by hand (`Document::shows_codes`); a copy elsewhere, Save a Copy, asks
  first ("Save With Codes", Cancel the default). The state is kept in its
  draft (`Draft::codes`) and shown again when the draft is read back. Until
  a buffer that holds every character is the editor's, a file whose zero
  byte it would keep as it was stays read-only. A file is examined whatever
  encoding the person chose for it; a gzip file whose content type is not
  gzip itself (a `.tar.gz`, say) is refused as not text. **Open:** a
  compressed file and one of no local path (a `GVfs` address, standard
  input) are GtkSourceView's loader's to read, unexamined and with its
  candidates, ISO 8859-15 among them. A set found, or chosen by the person,
  is applied by reading the bytes and converting them with GIO's converter
  (`gio::CharsetConverter`, on GIO's threads), because
  `gtk_source_file_loader_set_candidate_encodings` has no Rust binding --
  within the one read of a file (`Document::read_file`), so that a file
  opened in an encoding the file dialog names is read as any other (item 5).
  A file that ends inside a character is not read in that set --
  `glib::convert` would leave such a tail out without a word where its count
  of bytes read is asked -- : a read in a set chosen fails, the text left as
  it was, and one found goes on as a set that does not read the file
  (`Document::read_converted`).
- Saves go through `GtkSourceFileSaver::new_with_target`, which moves the
  document's location only on success (item 31), with
  `IGNORE_MODIFICATION_TIME | IGNORE_INVALID_CHARS` as upstream (items 6,
  7); a save that names no file is refused where another program changed
  the file since its read or last save (item 7).
- The large-file mode (roadmap M12.22, measurement 0202) replaces
  upstream's `IS_LARGE_FILE` (a file of 1 MiB or more, its highlighting
  off). Every read weighs the text (`Document::weigh`), one that fell
  back on escapes too: a document of `document::LARGE` characters or more
  (10 MiB), or with a line of more than `document::LONG_LINE` characters
  (5,000) -- counted as the read moves the text in
  (`atomos_text_editor_model::weight`), lines ended as GTK's buffer ends
  them, the weight carried in the read's result; a walk over the
  buffer's lines once held the main loop 563 ms at the read's end for 10
  MiB of lines of four characters (measurement 0483) --, is shown with
  its language set aside -- a document read anew is never given it, so
  that no context engine is made for its text --, its matching brackets
  not highlighted and the overview map hidden, and an `adw::Banner` over
  the text says why. Highlighting off is not
  enough: GtkSourceView's context engine analyses a buffer with a language
  whether its syntax is highlighted or not -- with C set and the
  highlighting off, a keystroke on a line of 30,000 characters took 567 ms,
  without the language 18 ms, and a line of 100,000 stalled the page's
  opening 2.1 s until the engine gave up with a critical. The language set
  aside is kept for the session and the save's suggested name, and set
  again as the mode is left: by the banner's button, Highlight Anyway, or a
  language chosen, the person asking for what it costs; the next read
  weighs again. The map is hidden in the mode because its first frame grows
  with the text (56 ms over 10 MiB of C). A file of more than
  `document::LARGEST` bytes (400 MB) is refused before it is read, with
  GtkSourceView's own `TOO_BIG` error naming its size and the largest,
  which the info bar shows.
- What a read hands a document is counted as it is read, against
  `document::LARGEST`, whatever it reads (the desktop's rule R12.7,
  roadmap M12.130): the text GtkSourceView's loader writes into the read's
  buffer -- a file's, standard input's, a location's whose file system
  tells no size, a gzip's as it is unpacked --, the bytes the document
  reads itself through GIO for a conversion or to show their codes, and
  the text they become -- what ISO 8859-1 or the codes grow it to counted
  before it is built. Past it the read is stopped, the loader
  cancelled, and refused with `TOO_BIG` and what was read; the text stays
  as it was (R12.6). A file's size refuses it before a byte is read only
  where the size is told. Upstream read standard input and any file its
  size let pass whole.
- A line longer than `weight::LINE_BOUND` characters, the model's one
  bound on a line shown (R12.7), is broken every `LINE_BOUND` characters
  as the read moves the text in (`weight::Wrapping`), and where the
  breaks stand is kept (`weight::Wrapped`): the document is in the
  large-file mode `Wrapped`, whose banner says it is read-only and
  wrapped with its longest line's length and has no button, for only a
  read ends it; a language chosen meanwhile is kept for the session. No
  edit goes in but a read's, so the breaks stay where they were put; the
  draft, a save to its file and a copy elsewhere write the text as it
  was read, the breaks taken out (`Document::saved_text`, and a copy
  without them that GtkSourceView's saver writes). Ctrl+C, cut and
  copy-all copy the text as read; a position given or shown is the
  file's -- the command line's `file:LINE:COL`, the go-to-line bar, the
  cursor's line and column on the page and in the status bar, a column
  there counted in characters, as a line shown in parts has no column on
  screen -- and a selection's count leaves the breaks out
  (`Document::read_place`). Still open (M12.130): a search across a break
  finds nothing and the gutter's numbers count the lines shown, both left
  to the editor's own view (09-uiporteditor1), which wraps without breaks;
  the primary selection (a middle click) and drag and drop carry the
  breaks; a paste may put a line past the bound into a document that is
  not wrapped, the bound being a read's; a save holds a second copy of
  the text while it writes. GTK lays a line out whole as one paragraph;
  upstream gave it a line of any length, which measurement 0202 found to
  cost about 170 bytes a character held and half a microsecond a
  character a keystroke.
- A text is shown once it is read (the desktop's rule R12.6, measurement
  0418; the coordinator's decision of 2026-12-26 on the review of block
  largefilewindow). Every read -- a file's, a draft's, standard input's,
  one in an encoding named -- writes into a buffer no view shows
  (`Document::scratch`), and once it has ended its text is moved into the
  document a quarter mebibyte or 8,192 lines a step, whichever is less
  (`Document::moved_in`; the lines' bound since measurement 0483, where a
  step of 52,429 short lines held the loop 23 to 25 ms); until then
  the page shows the text it held before and the read's progress, and the
  window answers. A read that fails or is cancelled leaves the text as it was,
  and a person's edit while a read runs is stopped (`is_locked`), its end
  replacing the text: one way for fast and slow sources, without a time
  constant. The read's steps and the move's are dispatched at
  `document::READ_PRIORITY`, after GDK's frames (`GDK_PRIORITY_REDRAW`)
  and before GtkTextView's background validation
  (`GTK_TEXT_VIEW_PRIORITY_VALIDATE`); a read in an encoding named reads
  and converts on GIO's threads (`gio::CharsetConverter`), where it read
  the file at the default priority and converted it on the main thread;
  it reads U+0000, which GTK's buffer refuses, as the escape `\00` the
  loader writes for the byte 0, and says so as the loader does, by the
  conversion fallback (the review of block largedocument: the step that
  held one was lost without a word).
  Upstream's loader, at `G_PRIORITY_LOW` (`editor-document.c:1790`), wrote
  into the page as it read, and every 8 KiB step waited until the page's
  views had laid out all that was read before it: 10 MiB of C took 4.5 s
  to read into a page, up to 38 s on a loaded machine, where a document
  without a page reads it in 0.12 s (item 114). A page now opens it in
  0.31 s, its longest dispatch 12 to 16 ms.

### 2.4 Style schemes

The page draws in GtkSourceView's own schemes, following the desktop's
style: Adwaita and Adwaita-dark (`style::scheme`). Upstream's
high-contrast style is not carried, because atomos offers no
high-contrast style or text-size setting (the owner, 2026-12-26,
D-20261226-1638). Upstream's `printing` scheme is compiled
into the program's GResource (`data/resources/text-editor.gresource`,
decision 0109), whose `resource:///de/ts13/atomos/TextEditor/styles` the
start prepends to the scheme manager's path (`resources`), the tests'
start as the program's: the image lays no file of it. The same resource
holds the program's own language definitions -- nftables, systemd's
units, OpenSSH's configuration (roadmap M12.22) -- prepended to the
language manager's path as `resource:///de/ts13/atomos/TextEditor/language-specs`.

### 2.5 Editing and saving (new in the port)

The owner's wishes of 2026-12-20 (roadmap M12.22; desktop unification
§5.5, its quality-of-life table; Q13):

- **Duplicating lines** (`buffer.duplicate-line`, Shift+Ctrl+D, and
  upstream's Ctrl+Alt+D beside it). Upstream's "Copy current line down"
  inserted a copy of the selected text before it, or of the cursor's line
  above it. The port duplicates whole lines: the cursor's, or every line
  the selection touches -- a selection that ends at a line's first column
  does not take that line -- the copy below them, the selection or the
  cursor moved onto the copy at the same place, one step to undo. Which
  lines and where everything goes is the model's
  (`atomos_text_editor_model::editing::touched`, `duplicated`), property
  tested; Ctrl+D stays Delete Line.
- **Trimming trailing whitespace.** Upstream trims nothing. The port has a
  command, "Trim Trailing Whitespace", in the text view's context menu
  (`buffer.trim-trailing-whitespace`), and trims on saving where the page's
  setting `trim-trailing-whitespace` says so: the preference "Trim Trailing
  Whitespace on Save" (GSettings `trim-trailing-whitespace`), off by
  default, for Markdown's hard line break is two trailing spaces; an
  `.editorconfig`'s `trim_trailing_whitespace` answers it for its files
  (Q13), and what the person chose for the page answers it before both, as
  for every setting (section 2.1). A line's trailing whitespace is its
  trailing spaces and tabs (`editing::trailing_blanks`): the specification
  does not define whitespace, and Visual Studio Code, Vim's EditorConfig
  support and the JetBrains editors take those two alone; a no-break space
  or a form feed is kept. Trimming is one step to undo, the last line first;
  the cursor stays, or goes to its line's new end where it stood among the
  blanks. A save by hand trims every line, as every editor does; a save by
  itself trims every line but those the cursor and the selection occupy
  (`editing::occupied`: from the selection's first line to its last, the
  last held where the selection ends at its first column), one step to undo
  that moves no cursor, as Visual Studio Code spares the cursor's lines on
  its own saves (the coordinator, 2026-12-22, on the review's decision 4):
  without it, a person who never saves by hand would leave the blanks a
  project's `.editorconfig` forbids. The cost is stated: an undo that takes
  a trim back changes the text, which the next save by itself trims again,
  and the step to redo goes with it. A draft is never trimmed: it keeps the
  text as typed. A text whose read failed is written as it stands (item
  862's lock).
- **`end_of_line` and `charset`**, which upstream ignored (item 76), are
  what the document is written with: once its file is read, and whenever
  its `.editorconfig` files are read again, the document's line ends and
  encoding are set to those the files name (`PageSettings`), so that the
  properties show them and the save writes them; a choice of the person's
  after that, in the properties or the save dialog, stands until the files
  are read again. `latin1` is ISO 8859-1, which GtkSourceView's loader,
  trying ISO 8859-15 first, never detects by itself; `utf-16be` and
  `utf-16le` are GtkSourceView's encodings of those names, written without
  a byte order mark. GtkSourceView 5.16's loader keeps a UTF-8 file's byte
  order mark as the text's first character, U+FEFF, and its saver writes it
  as any other (measured on a build machine, 2026-12-22): the port writes
  `utf-8-bom` by putting the mark there before the save where it is
  missing, and `utf-8` and `latin1` by taking it away -- ISO 8859-1 has no
  character for it -- one step to undo, and on a save by hand alone, as
  trimming; with `utf-16be` and `utf-16le`, of which the
  specification says nothing, a mark read is kept. The encoding is not used
  to read the file: the loader detects it from the bytes, and a declared
  set that contradicts them would read them wrongly without a word, where
  the loader falls back visibly. One exception keeps a Latin-1 file's
  bytes: a file of `latin1` the loader read as ISO 8859-15 -- its fallback
  for text of eight bits that is no UTF-8, which reads eight of Latin-1's
  bytes (`A4 A6 A8 B4 B8 BC BD BE`) as the euro sign, S, s, Z and z with
  caron, OE, oe and Y with diaeresis, none of which ISO 8859-1 can write
  back -- or with a conversion's fallback is read again as ISO 8859-1,
  where every byte is a character, before the person edits it. All of this
  applies only while the preferences discover settings, as the other
  properties; without, the document is written as it was read, its byte
  order mark too.
- **Saving automatically** (`page::autosave`; upstream saves drafts alone).
  "Save Automatically" (GSettings `autosave`), off by default: a document
  that has a file is saved to it the delay after its last edit, each edit
  starting the wait again (`auto-save-delay`, `settings::auto_save_delay`,
  the delay a draft's write begins within too, so that a save after a
  pause never comes before the draft of its last edit is due; the timers
  are the model's `keeping`) and at once
  when its window loses the focus with a save due. It saves itself only
  where a save by hand would write what the person sees over what they opened and no decision of theirs is open:
  its file read whole, no draft restored over it (the info bar asks the
  person about that), no read running, the file the person's to write, no
  question about its changes open -- the window's or the tab's "Save
  changes?", Discard Changes's -- whose Discard would find them written
  (the save due is dropped as the question opens, and made a pause after
  a Cancel), its page in a window that is shown -- a window closed, its
  changes perhaps discarded, saves nothing -- and its file not changed by
  another program since it was read or written. The watch tells that late
  (a monitor's event, then a query), so the document asks the file's
  entity tag itself just before it writes: a file found changed is not
  written over, and the info bar asks the person; once they answer it --
  the file read again, or saved by hand -- the document saves itself
  again. GtkSourceView's saver could compare the file's modification time
  instead, but keeps it only for a file its loader read, not for one read
  in an encoding the person chose. A save by itself trims as above, beside
  the lines the cursor and the selection occupy, and only once the file is
  known to be the one it read; it puts or takes no byte order mark, a save
  by hand's. One that fails
  otherwise is said once, in a banner over the text and in the journal,
  and the document saves itself no more until a save by hand succeeds, so
  that no failure repeats at every pause. Drafts are kept as before (R22.13):
  the draft keeps the text as typed, the file what was saved.

## 3. Windows and dialogs

Each a template in `data/ui/` (R5.1), with upstream's widgets except where
noted:

- **Window** (`window.ui`): `AdwApplicationWindow` with `AdwTabOverview`
  as its content, then `AdwToastOverlay` and `AdwToolbarView`, header bar
  (open button with the open popover, new tab, the tab button below the
  narrow width, title with the modified mark, the main menu with the zoom
  row), `AdwTabBar` and `AdwTabView`, `AdwOverlaySplitView` with the properties
  panel, `AdwMultiLayoutView` and `AdwBottomSheet` for the narrow layout,
  the Vim status bar, shown only while Vim's keys are on, and an
  `AdwStatusPage` when no tab is open. Fullscreen hides the bars through
  `AdwToolbarView`'s reveal properties instead of `EditorFullscreenBox`.
  The main menu's last section holds the actions apps offer on the file
  the page shows (decision 0329, R23.17), filled as the menu opens from
  the windows' catalogue of the installed apps' declarations
  (`src/file_actions.rs`, `Windows::file_actions`): those that take the
  file's type, guessed from its name as Files types its items, three
  shown and the rest under "More Actions", none for a draft; one chosen
  hands the app that file alone, checked as the action declares, and a
  failure is a toast. Upstream offered no app's action on its file. As
  the window goes, it moves its pages to a tab view of its own and tells
  the properties' panel it shows none: libadwaita 1.7 keeps the tab view
  of a window whose narrow layout once took it in, with the tab overview
  following it, and the panel's binding to the visible page ends as the
  window begins to go, so a window narrowed once kept every page, view
  and document it showed (roadmap M22.450). Its open popover stops
  following the session's recent documents as well, which the window's
  kept bars would otherwise rank again at every change.
- **Page** (`page.ui`): the source view in a scrolled window with the map,
  the go-to-line bar (its entry named by its label, item 78), the search
  bar in a revealer, the progress bar, the position label, and the info
  bar. `GtkInfoBar` is deprecated; the info bar is a `GtkRevealer` around an
  `AdwViewStack` of wrap boxes styled `info-bar` (`data/style.css`), one for each
  state upstream relabels its bars for: could not open (with Retry where a
  read again may succeed), the encoding to check -- bytes shown as their
  codes, or a file read in ISO 8859-1 last (naming the encoding read,
  with Reopen With Encoding) --, changed on disk (once a save by hand was refused over the change,
  with a sentence that says so and Save a Copy, item 7), draft restored,
  draft changes restored. A file the person may not write is said in a banner
  over the text (R13.2), with Save a Copy. Each bar is an `AdwWrapBox`, laid out as
  `AdwBanner` lays out its title and button (rulebook R23.7): its words and
  buttons side by side where they fit, the buttons below the words where
  they do not, one above the other where they do not fit side by side
  either, and each button's label wrapping where it alone is wider than
  the window. Upstream's `GtkInfoBar` keeps its buttons beside its words
  in a row that cannot wrap; so did the port until 2026-12-26, when the
  bars were wider than 360 in 39 of the 46 shipped languages (roadmap
  M22.436). `AdwBanner` itself holds one title and one button, not a
  bar's message, second button or close button.
- **Search bar**: search and replace entries, previous/next, replace mode,
  options menu (case, whole word, regular expression), close; the
  occurrence count in the entry.
- **Open popover**: search entry, the recent documents in a `GtkListView`,
  each row with a remove button; "Browse" opens `GtkFileDialog`.
- **Preferences** (`AdwPreferencesDialog`): appearance (a sample of the
  page in the desktop's scheme, font, line height), behaviour (discover
  settings, restore session, Vim keys), editing (indentation, tab width,
  margin), view (line numbers, map, current line, wrap, draw spaces).
- **Properties panel**: file location, the encoding the file was read or
  saved in with Reopen With Encoding, line ends, indentation, syntax,
  statistics.
- **Language and encoding dialogs**: `AdwDialog` with a searchable list.
- **Save changes**: `AdwAlertDialog` listing the unsaved documents, with
  Save, Discard (Discard All for several) and Cancel.
- **About**: the kit's, with upstream's credits (R23.12).
- **Shortcuts**: the kit's (R7.4).

CSS: upstream's `style.css` minus the rules for what is dropped; window
selectors use the app's own class, `window.text-editor`, instead of
`window.org-gnome-TextEditor`. Upstream's high contrast rule recoloured
the window and went with the recolouring.

Icons (R10.3): every icon the templates and the code name is in the Adwaita
theme of Debian 13. A tab shows unsaved changes as its icon, as upstream's
(`editor-window.c:1250-1255`; `window::Window::add_page`); nothing is
reached as the administrator, whose indicator went with it (M22.706).
Upstream's own and missing ones are substituted:
`emblem-system-symbolic` by `preferences-system-symbolic`,
`document-modified-symbolic` by `document-edit-symbolic`; no icon of the
app's own is needed, and its GResource holds only its language
definitions and printing scheme (section 2.4).

### 3.1 The folder pane (new in the port)

The owner's wish of 2026-12-20 (roadmap M12.22; desktop unification
§5.5): a window opens a folder -- "Open Folder" in the open popover,
Shift+Ctrl+O, or a folder named on the command line or handed over by the
desktop -- and shows it as a tree in a utility pane at the start of the
window, below the header bar: beside the text above the two-column width,
over it below that width and a bottom sheet from the narrow width down,
where it starts hidden and closes once it has opened a file. F9
toggles it, as the HIG's side-pane key; the properties moved from F9 to
Alt+Return, the HIG's Properties key. One folder per window; the session
keeps it with the window and restores it (`folder` of a window in the
session file).

The pane is the kit's utility pane (`atomos_desktop_kit::utility_pane`,
R23.7, roadmap M22.184), as the properties are, not the kit's
`kit::sidebar`, which roadmap M12.22's change of 2026-12-20 named:
`kit::sidebar` is `AdwSidebar`'s flat list of places with one selection,
and a folder is a tree (the coordinator's amendment of 2026-12-22, as
M12.19 found for the Calculator's history). The pane's content is a widget
of its own (`FolderPane`), which the kit's pane holds; until 2026-12-24 it
was an `AdwOverlaySplitView` of the window's own, which overlaid the text
below the narrow width. The window has no layouts of its own: one toolbar
view holds the header bar, the tab bar and the two panes, the folder's
around the properties' around the text, and a window shows one of them
over the text at a time.

- **The tree** (`folder_pane`) is a `GtkListView` over a `GtkTreeListModel`
  whose every level is a directory's own listing (below): listed without
  waiting, a directory only when it is expanded, and followed by GIO's
  file monitor, so that a file made, removed or renamed shows by itself.
  Folders come first, then files, each in the desktop's one order of
  names (`atomos_matching::compare_names` through the kit's
  `order::names`, decision 0205 item 5: `a2` before `a10`, `B` after `a`).
  A collapsed directory lets its listing, monitors and rules go.
- **Hidden and ignored entries** are left out, each shown by a toggle of
  the pane's menu ("Show Hidden Files", "Show Ignored Files"), remembered
  for the application (`folder-show-hidden`, `folder-show-ignored`).
  Ignoring is gitignore(5)'s, read by the model's own matcher
  (`atomos_text_editor_model::gitignore`, gitignore(5) as Git 2.47 has it,
  read as dir.c reads lines and matched as wildmatch.c matches, byte by
  byte, its quirks included): every `.gitignore` from the opened folder
  down, the last matching pattern of the nearest file deciding, and
  nothing below an excluded directory taken back. Files and names are
  bytes, as Git reads them: a `.gitignore` need not be UTF-8, and a name
  is matched by its bytes on the disk, so that `?` is one byte of a
  Latin-1 name. Matching never backtracks: a pattern of m bytes against a
  path of n takes at most n(m+1) steps, within the bounds of 64 KiB a file,
  16,384 patterns and 4,096 bytes a pattern; the rules in force for a
  directory, every file's from the opened folder down, are bounded as one
  file is (16,384 patterns, 64 KiB of patterns), so that a folder nested
  deep with a hostile file at every level costs an entry no more than one
  file at the bounds: a file that would take them past is not taken, the
  rules above it stand, and the journal says why. `git check-ignore` is
  the tests' differential oracle, on a table of hard cases, on names and
  files beyond UTF-8 and on generated folders; the reader is fuzzed as
  `read_gitignore`. No Git program is asked
  and no `.git` directory, `info/exclude` or `core.excludesFile` read
  (the owner, 2026-12-20, "no Git at all"). Each directory's `.gitignore`
  is read on GIO's pool, bounded, and only where it is a regular file and
  no symbolic link, as Git reads it since 2.32 (`worker::regular_file`,
  which the `.editorconfig` reader shares, links followed there and the
  bytes required to be UTF-8, as its specification says), and
  read again when the directory's monitor says it changed. A symbolic
  link to a directory is weighed as no directory, as Git weighs it, so
  that `build/` leaves a link named `build` shown. Entries are
  weighed against the rules on GIO's pool, as the matcher's worst case at
  its bounds is tens of milliseconds an entry; until a directory's entries
  have been weighed against the rules read it shows none of them while
  ignored ones are hidden, so that none shows for a moment and goes. When
  the rules change, the rules in force are made anew -- which asks the
  rules above whether the directory itself is ignored, as costly as an
  entry -- and every entry weighed against them, both on the pool, so that
  no matcher call holds the window; an entry listed or changed meanwhile
  waits for that weighing's end and is weighed against the rules it made,
  so that a folder listed in several of GIO's batches while its rules are
  read loses no entry and keeps none weighed by rules replaced. A weighing
  begun again, or of a directory collapsed, stops at its next entry. A
  weighing whose worker panicked is said in the journal and its entries
  stay as they were filtered (R12.2).
- **Listing**: the pane lists directories itself (`folder_pane::listing`,
  GIO's enumeration and one directory monitor) rather than through
  `GtkDirectoryList`, which in GTK 4.18.6 stops following a directory for
  good once an entry made or changed is gone before GTK has asked about it
  (a file made, its mode changed and removed at once, as a build's
  temporary files are), and from then on shows nothing made or removed
  there; the pane's test `the_tree_follows_files_and_rules_as_they_change`
  holds the case. What the monitor says of a name is newer than what the
  enumeration, begun earlier, found of it, and decides it; an answer about
  a name is taken only where no later event about it came meanwhile.
- **Activating** a regular file opens it in the window; a folder expands or
  collapses; a FIFO or a device is passed over, as reading one would wait
  for good.
- **Not here**: making, renaming, moving and removing files are Files's
  work; the pane's menu opens the folder there, by the kit's
  `file_manager` in the app that opens folders, and says in a toast where
  it cannot. Project search across files, symbols and Git are
  an IDE's (the owner).
- **Not yet**: typing into the tree to filter it by name (desktop
  unification §5.5) waits for the central matching of nested lists
  (`atomos-matching` over a tree, 23-onematching); the window does not
  show the folder's name as its subtitle, the subtitle being the visible
  document's place.

## 4. Settings

Schema `de.ts13.atomos.TextEditor`, path `/de/ts13/atomos/TextEditor/`,
`gettext-domain` `atomos-text-editor`, in
`data/de.ts13.atomos.TextEditor.gschema.xml`: upstream's keys without
`spellcheck`, `style-variant`, `style-scheme`, `recolor-window` and
`show-grid` (21 keys), with upstream's defaults:

- enumerations `IndentStyle` (tab, space), `Keybindings` (default, vim);
  flags `DrawSpaces`;
- `auto-save-delay` defaults to 2 s, not upstream's 3 s, and times the
  save by itself too (section 2.5): R22.13 (Q-616, DQ-5) asks a draft at
  most 2 s after an edit. The draft's timer is armed at the first edit no
  draft holds and moved by no edit after it (the coordinator's ruling on
  speed-r11 Q1 (a), 2026-12-30), so that typing without a pause is drafted
  all along, never only once it stops; it is GLib's precise timer, armed
  to the millisecond, not upstream's whole-second one, whose moment GLib
  moves to a whole second of its own, up to three quarters of a second
  later (`g_timeout_set_expiration`) (the model's `keeping`;
  texteditordraft, 2026-12-31). The figure is the moment the draft's
  write begins; the write itself takes its time on the disk.
- the port's own `trim-trailing-whitespace` and `autosave`, both off
  (section 2.5).

Each setting is written when it changes (rules §8); upstream does the
same. A compiled fixture for the window tests is
`tests/fixtures/settings/gschemas.compiled`, made by GLib's compiler in
the oracle test that holds it (rules R8.4).

## 5. Actions and keys

One table, `keys::TABLE` (R7.3), each row with its action, keys, scope,
section and title:

- **Application**: accelerators on the application;
- **Page** and **View**: widget-class bindings, active only where the page
  or the view has focus (Escape, Ctrl+I, Ctrl+D, Ctrl+L, Shift+Ctrl+D and
  Ctrl+Alt+D, Ctrl+G and Ctrl+Shift+G);
- **Built**: keys GtkSourceView, GtkTextView or `AdwTabView` bind
  themselves, listed so that the dialog shows them.

Every key is listed in the shortcuts dialog. Alt+1 to Alt+9 are left to
`AdwTabView`'s built-in shortcuts, and upstream's `page.change` action is
not ported. Ctrl+Shift+Page Up and Page Down, `AdwTabView`'s own, move a
tab (item 105).

Ctrl+W closes the tab, and the window with its last, as R23.3 has it: the
program names `win.close-page-or-window` as its close action
(`application::PROGRAM`), and the kit gives it the key.

Ctrl+Shift+A ("Increment number", item 80) is taken by GtkTextView's own
select-none binding upstream; the port's view takes it first, in a key
controller of the capture phase (`source_view::SourceView::key_pressed`),
outside Vim mode and while the view is editable.

## 6. Command line

The command line is declared as its tree in `atomos-arguments`' model, in
the model crate (`command_line::COMMAND_LINE`, D-20261223-0659-4): GNU's
`getopt_long` grammar -- options before, between or after the files,
clustered (`-in`), long names by any unambiguous prefix, `--` ending
them --, `-i`/`--ignore-session`, `-n`/`--new-window`,
`-s`/`--standalone` and the operands `[FILE]...`, each word of which the
model reads as today (`arguments::Arguments::of`: a file or an address,
`-` for standard input, `+`, `+N`, `+N:M` beside a file; an empty word a
file too). `--help` is written from the tree, in English as every atomos
command line's (CLI-074); the version is GNU's `--version` alone, which
the reader answers. What a command line read by the tree asks is the
model's `command_line::launch`, without the toolkit: the process
(`Process::Shared`, keeping the session unless `--ignore-session`, or
`Process::Apart` for `--standalone` and for standard input), the
application's actions in order -- one that opens a file's word at its
target for each position, `new-window` for `--new-window` without files --,
the files, whether they open in a new window (the hint `new-window`), and
whether standard input was named twice. The tree is what the program will
read its command line by, and the launch what it will hand its first
instance, once the desktop's own application library takes that
hand-over (05-uiapplication1); until then GLib reads the command line as
described below. What the tree changes, then:

- The version only as GNU's `--version`, read anywhere on the line
  (`--standalone --version` answers it too); `--help` lists the tree's
  options in English rather than GOption's translated ones.
- Upstream's hidden `--exit-after-startup` and GLib's own options
  (`--gapplication-service`, `--help-all`) are refused in GNU's words with
  status 2.
- A position goes to the running instance by an action of its own (new:
  its name the own application library's to give, 05-uiapplication1),
  before the files are opened: opening files carries files and a hint alone.
- `--new-window` is taken only from a process that shares the instance;
  the instance is to honour it only where it shows a window already (a
  launch it is handed, not its own first), as upstream's
  first instance ignored it (`editor_application_command_line` honours
  it only from a remote command line, `editor-application.c:562-568`).
- Standard input (`-`) is read by a process apart, as `--standalone` runs,
  which neither restores nor writes the shared session; the launching
  process says "Standard input was requested multiple times" itself.
  Upstream's opens it in the running instance; this needs a file
  descriptor passed over the bus, which `org.freedesktop.Application`
  has not; the own application library (05-uiapplication1) may carry it.

Today the program reads upstream's options through GApplication: `-i`/`--ignore-session`,
`-n`/`--new-window`, `-s`/`--standalone` (read with the local options,
before registration, where the kit's `program::separate` makes the
instance `NON_UNIQUE` -- upstream pre-scans `argv` for it), `--version`;
files and URIs, `-` for standard input, and `+N`, `+N:M` and `+` (the
end) before or after a file (`arguments::Arguments::of`, items 95, 96).
A process started with `--standalone` or `--ignore-session` neither restores nor writes the
session (item 38). `--new-window` without files opens a new window with a
new document, as upstream's `new-window` action (the desktop entry's New
Window, `Windows::command`). Upstream's hidden `--exit-after-startup` is not ported;
the window tests start the application directly
(`application::prepared`). Standard input is read asynchronously to its end
and opened as a new draft, without upstream's 500 ms timer (item 93), its
loader given `/dev/stdin` as location (item 110).

## 7. Tests

Upstream has none beyond validating the desktop entry and metainfo. The
port's:

- model: unit tests per module and the targets `tests/defaults.rs`,
  `editing.rs`, `editorconfig.rs`, `modeline.rs`, `path.rs`, `session.rs`,
  `settings.rs` and `statistics.rs`, with table fixtures under
  `tests/fixtures/`; `editorconfig` against the EditorConfig core test
  suite (`editorconfig-core-test` commit `895b3a65`, BSD-2-Clause) as the
  197 rows of `tests/fixtures/editorconfig/core.tsv`; Python oracles
  (`oracle.py`, `make-fixtures.py`) for `path` and `statistics`;
  property tests in every target but `defaults`; fuzz targets
  `scan_modeline`, `read_editorconfig`, `read_session`, `read_position`
  and `sniff_text_file` (`fuzz/Cargo.toml`);
- app: `tests/window.rs` with its parts in `tests/window/*.rs`, a
  `harness = false` target on a headless display: the window in English,
  dark, with Vim's status bar, in German and without documents (no
  high-contrast or large-text test is made, as no such style is carried,
  section 2.4); the keyboard walk; the properties panel,
  the preferences, the language and encoding dialogs, the search bar and
  the shortcuts dialog; every key of the table reaching an action and none
  of the system's taken; the desktop's schemes; every enumeration nick against
  the schema; the command line through the built binary (`--version`); the
  compiled schema fixture against `glib-compile-schemas` (an oracle, run by
  the mechanism stage); documents typed, opened at a position, opened
  twice, saved with their encoding and line ends, saved as, changed on
  disk, gone through by line, closed and reopened, set by a modeline and an
  `.editorconfig` file, read from standard input, and unreadable; lines
  duplicated by their key, trailing blanks trimmed by the context menu and
  on saving as the preference and an `.editorconfig` decide, every
  `EditorConfig` property's values from the file to the view and the bytes
  written, a Latin-1 file's bytes kept, and documents saving themselves,
  after a pause, on losing the focus, in a new window, not when off, once
  only when it fails, never over a file another program changed, a
  restored draft, a file the person may not write, or while a closing
  question is open (`tests/window/editing.rs`); a draft
  kept and restored, and the recent documents; the actions apps offer on
  the file shown, offered by its type and handed it alone
  (`tests/window/file_actions.rs`, with apps of the tests' own under
  `tests/fixtures/file-actions/`); and the session's
  ViewModel without a window, in its unit tests (`session::tests`: the
  session file deciding the windows restored and the drafts kept, a refused
  file set aside, a session not kept, the last window closing, a window's
  documents refilling the open popover, the languages offered first, a
  session alone quitting nothing). Reference pictures and
  accessibility trees are under `tests/golden/<topic>/`: pictures and trees
  for `window`, `dark`, `vim`, `empty`, `german` and `search`, trees for
  `preferences`, `properties`, `shortcuts`, `language-dialog` and
  `encoding-dialog`;
- translations: `tests/translations.rs` holds the template to the sources,
  every catalogue to the template, `po/untranslated.tsv` to the template's
  order and `po/LINGUAS` to the desktop's languages (section 8);
- data: `desktop-file-validate` and `appstreamcli validate` as oracles, as
  upstream: **open**, no test runs them yet.

## 8. Translations

- Domain `atomos-text-editor`; template `po/atomos-text-editor.pot`, held
  to the sources by a test (R9.4): 281 messages, of which 12 are new in
  the port.
- Catalogues from upstream's 59 languages (`po/*.po`: ab ar be bg ca cs da
  de el en_GB eo es eu fa fi fr fur gl he hi hr hu id ie is it ja ka kab
  kk ko lt lv mi mjw nb ne nl nn oc pa pl pt pt_BR ro ru sk sl sr
  sr@latin sv th tr ug uk uz vi zh_CN zh_TW), the template's messages with
  translations taken by context and identifier.
- Completeness against the port's template (msgfmt): 46 languages
  translate all 269 messages, and
  `po/LINGUAS` names them (ar be bg ca cs da de el en_GB eo es eu fa fr fur
  gl he hu id it ja ka kk ko lt nb nl nn oc pl pt pt_BR ro ru sk sl sr
  sr@latin sv th tr ug uk vi zh_CN zh_TW). Not shipped, translated of the
  269: ab 29, fi 261, hi 230, hr 191, ie 163 (11 fuzzy), is 196, kab 186,
  lv 230, mi 38, mjw 53, ne 222, pa 253 (1 fuzzy), uz 264 (2 fuzzy).
  *(Amended 2026-12-30, block desktoplanguages:)* `po/LINGUAS` names
  the desktop's languages, `atomos_gettext::languages` (D-20261227-2016; R9.5), each translating every message; the
  catalogues of other languages are gone.
- Messages that go with what is dropped: spell checking ("Check Spelling",
  "Languages", the spelling menu), "Help", the diagnostic data, the macOS
  menu items, `--exit-after-startup`.
- New messages, which every language of `po/LINGUAS` translates as
  R9.5 says: "Close"
  (the info bar's close button), "Loading" (the progress bar's name),
  "Document Modified" (the modified mark's name), "Keyboard Shortcuts",
  "The document could not be printed", "The folder could not be opened",
  "The session could not be saved", "Today", "Move to tab by its number",
  "Print" and "Quit" in the shortcuts context, and the reworded metainfo
  summary ("Text Editor is a simple text editor focused on a pleasing
  default experience."). Which languages ship is the owner's, decided
  for every app at once (D-20261227-2016).

## 9. Dropped, and why

- **Spell checking**, for now. Upstream uses libspelling, which has no
  Rust binding; Debian 13 has it (`libspelling-1-dev` 0.4.8, read
  2026-12-20; this page first said otherwise). The owner decided
  (2026-12-20): Debian's libspelling through bindings of atomos's own,
  `unsafe` only in a named boundary crate, with dictionaries for the
  shipped languages. It comes with step 4 of the desktop's unification.
- **The GNOME user manual** (`app.help` opened it): F1 and the menu's
  Help open the manual's page `desktop/text-editor`, installed with
  atomos (R23.11).
- **Upstream's style selector, its colour schemes and its recolouring**
  (`editor-theme-selector`, `style-variant`, `style-scheme`,
  `recolor-window`, `show-grid`, the Builder and Peninsula schemes): no
  app of the atomos Desktop sets its own colour scheme (the owner,
  2026-12-20). The page follows the desktop: Adwaita and Adwaita-dark
  (`style::scheme`). The grid went with the view settings no one asked
  for.
- **Diagnostic data in About** (`editor-application-actions.c:132-150`): it
  dumps every setting and the Documents path with the user name (item 86).
- **macOS and Windows code** (`data/macos/`, `win32.rc.in`, `#ifdef`
  branches).
- **GVfs metadata** for cursor, syntax and spelling: replaced by the
  session file (section 2.2).
- **`AdwShortcutsDialog`**: libadwaita 1.8; the kit's dialog instead
  (R7.4).
- **`page.change`** (Alt+1..9): `AdwTabView`'s own shortcuts do this.
- **`page.move-left` and `page.move-right`** and their tab menu items: the
  rulebook's tab menu has no "left" or "right" (R23.3); `AdwTabView`'s own
  keys still move a tab (item 105).
- **`--exit-after-startup`**: a hidden option for upstream's profiling.
- **The frame-clock animation engine**: libadwaita's animations instead.

## 10. Rules still pending

- **R14.2** is marked proposed. It no longer concerns this port: the
  system monospace font is libadwaita's
  `adw::StyleManager::monospace_font_name()`, followed through its notify
  signal (libadwaita 1.7; `style::system_font`, `style::connect_changed`),
  and the program serves and asks nothing on the bus beyond what
  `GApplication` does itself, as the Calculator (item 92). The folder of a
  document is opened by `gtk::FileLauncher`, GTK's own.
- **Messages type.** Resolved: `atomos_gettext::Message` is the one
  definition, which `messages.rs` uses.
- **R22.13**: met by the Text Editor at its default delay (stage 3 open), a draft's write begun within 2 s of every edit; see section 4.
- **R16.1**: start-up and memory are measured against Debian's
  `gnome-text-editor` 48.3, which neither build VM has installed yet.
- **R22.14, R22.15**: its app profile is laid with every section at the
  closed end ([the app profile](../app-profile.md)); no right in it and no
  seccomp list until the sandbox (M22.3), as for the Calculator.

## 11. Improvement list

Legend: **F** = fixed without asking (a bug, no visible design change);
**D** = a change a person would see, so upstream's behaviour is kept until
it is decided. Numbers 1-103 are the research's
(<https://gitlab.gnome.org/GNOME/gnome-text-editor/-/issues/N> for `#N`;
"insp." = found by reading 51.0); 104-112 were found while porting. Each
port line says what the code does; **open** marks an F item the code does
not fix, or fixes only in part; **differs** marks a D item where the code
departs from upstream.

### 11.1 Documents and files

1. **F** #862 a valid UTF-16LE file with a BOM fails as "invalid byte
   sequence" yet a partial buffer is editable. Port: the failure is shown
   in the info bar with its Retry (`page::Page::update_info_bar`). A read
   that fails leaves the text the document held before (section 2.3), which
   is not the file's: while the last load or reload failed
   (`document::Document::read_failed`), and while a read runs, a person's
   edits are stopped by the document: an insertion or deletion within a user action -- typing, an
   input method, the clipboard -- has its signal's emission stopped before
   any handler sees it (`document::imp::Document::constructed`), and an
   undo or a redo, which is no user action, is not run
   (`document::imp::Document::undo`), while the program's own edits pass;
   the view stays editable, as upstream keeps it
   for input methods (#454, `editor-page.c:270-275`). A conversion
   fallback reads every character, those of no encoding as escapes: it is
   no such failure, and its text stays editable under the invalid
   characters bar, as upstream. `document::Document::save` refuses to
   write over the document's own file (a partial input error, said in the
   save's alert); a save as elsewhere is still allowed. Such a save keeps
   the document's draft, which may hold the person's text, and the
   failure: the text stays locked and undrafted after it, since lifting the
   lock would let the next autosave write the text held over that draft; the
   person reads the text again with Retry, or discards the draft. A load
   or reload that succeeds clears the failure. A file the person may not
   write (`access(2)`'s `W_OK`, GIO's `access::can-write`) is locked the
   same way from its read on, said in a banner with Save a Copy (M22.706).
2. **F** #821 choosing an encoding in the properties panel changes only
   the next save, under the word of the dialog's re-read. Port: the row
   says the encoding the file was read or saved in and reads it again
   ("Reopen With Encoding", `properties`); the save encoding is chosen in
   Save As alone (M22.706).
3. **F** #754 choosing an encoding in the dialog reloads at once and drops
   unsaved edits. Port: `Document::reload` takes a `consent::Consent`,
   made only where nothing is lost or by the person's answer to the
   question upstream main asks since 9383f5c (2026-11-13), in this port's
   words (`consent::ask`, M22.706).
4. **F** #873 the detected encoding is adopted without notification.
   Port: `charset` is a notifying property
   (`document::imp::Document::set_charset`).
5. **F** the detected encoding becomes the only candidate on restore.
   Port: a restored encoding is never a loader candidate: a file is read
   with GtkSourceView's detection (`Document::read_file`), a chosen one by
   conversion (`Document::read_converted`) within that same read, so that
   a file opened in an encoding the file dialog names is read as any other:
   its language guessed or the one remembered, the large-file guard, the
   read-only mark (`Document::load_in`). The session writes every page's
   character set, not only a chosen one (`session::kept_window`); it
   survives only as a restored draft's save encoding.
6. **F** a save in an encoding that cannot hold a character fails after
   the fact with iconv's words ("Invalid byte sequence in conversion
   input"; `IGNORE_INVALID_CHARS` covers only the codes a fallback read
   shows, which are written as shown). Port: the page asks first, naming
   how many characters, with Save as UTF-8, and the document refuses such
   a save made unasked (`Page::encodable`, `Document::unencodable`,
   M22.706); a text that shows codes is never saved over its file, and a
   copy of it asks first (`Page::codes_saved_as_asked`). Which
   characters a set holds is the model's table of iconv's, for every
   offered single-byte set (`encoding::holds`, held by a test to
   iconv's answers, frozen once).
   **Open:** the sets of many bytes a character, TCVN 5712 and
   Windows-1258 have no table and are not asked about: their save still
   fails after the fact, the text kept, until the encodings leaf
   (uisource5) judges them.
7. **F** (first listed as D) saves pass `IGNORE_MODIFICATION_TIME`, so a
   Save wrote over a file another program changed without a word: the info
   bar's one act, Discard Changes and Reload, drops the person's text, so a
   person who wants to keep it presses Save, the very act the bar was to
   warn of (clarity rounds 35, 37 and 46) -- data lost, not a design. Port:
   a save that names no file -- Save, the Save of the question before
   closing, a save by itself -- asks the one check of every read, by the
   file's stamp -- its entity tag, its size, and a local file's device and
   inode, so that a file put in its place with the same time and size is
   told too (`Document::changed_elsewhere`) --, and where another program
   changed the file it writes and edits nothing: the text stays modified,
   and the file is marked changed elsewhere. A save by hand refused so is
   said before any other state of the info bar: its state of a file changed
   elsewhere adds that the changes were not saved and offers Save a Copy
   beside Discard Changes and Reload (`Document::overwrite_refused`,
   `Page::update_info_bar`), as no failure (`Page::saved`); the question
   before closing then keeps the window open on that page. A file the person
   names in Save As, its own name included, is written: GTK's file chooser
   asks before it replaces one, which is their word. A file gone since is
   written anew by a save by hand, as upstream, and not by itself; a file
   that cannot be asked is not written by hand, the error said in the save's
   alert; one whose file system answers that it cannot be asked at all is
   read and saved without a stamp, as before. A read that showed some bytes
   as escapes keeps the file's stamp and starts the watch as any read does
   (it kept neither, so that the check found every such file changed). A
   draft restored over its file is held to the same word: the session lists
   each draft with its file's stamp as the person last read or saved it
   (`Draft::stamp`), the read of the draft compares the file with it
   (`Document::read_draft`), and a file changed while the program was closed
   -- a package update over a configuration file -- is told as one changed
   while it is open, Save refused over it, and in no second dialog; a draft
   listed without a stamp, its file there, counts as changed (upstream took
   the file as it found it at the restore, so that Save wrote over the
   update). The session format gained the field and no reader of its old
   form (before 1.0): a draft a session written before lists without it is
   read without a stamp, its file told changed. The flag stays
   (`Document::write_to`): GtkSourceView's own check compares a modification
   time only its loader keeps, so it would refuse a changed file the loader
   read and pass one read in an encoding a person chose. GtkSourceView's
   saver refuses by default, and Kate asks first ("Possible Data Loss");
   upstream passes the flag on every save. A file another program renamed
   within its folder is not written again at its old name (block
   texteditorguard after clarity round 57; upstream's Save made a second
   file there, the window still naming the old one): the watch follows
   moves (`WATCH_MOVES`), a rename naming the new name; a file not under
   its name is sought in its folder (`Document::renamed_within`): the
   rename's new name first, matched by the device and inode the stamp
   holds, else every file of the folder, matched by the whole stamp, so
   that a move no event names is found too and a new file in a freed inode
   is not; where it is there, the document is marked renamed
   (`Document::renamed_to`): the changed bar says to which name, and a save
   that names no file is refused as over a change, by hand or by itself. It
   is refused rather than followed, for the window would otherwise edit,
   under a name the person did not choose, a file another program just
   placed there; the person chooses by Save a Copy, or by Discard Changes
   and Reload, which reads the file under its new name and makes it the
   document's. A file moved to another folder, the trash among them, is
   gone, and written anew as a removed one; a rename onto the document's
   name, its own save's temporary file or another program's save, is a
   change told by the stamps, not a rename. A write of the document's own
   file that fails part way -- a full disk, where GIO writes in place: a
   file reached through a symbolic link, with a second hard link, or in a
   folder the person may not write in -- leaves the file cut by the editor
   itself, not by another program: the document keeps the stamp the file
   then has, where its device and inode are still those it wrote into or the
   write made it anew (a file gone since), so that the next Save writes the
   whole text and the bar offers no Discard Changes and Reload, which would
   read the cut file over the person's text (`Document::failed_on_own_file`;
   clarity round 68, V68-2; M22.785). A change another program makes after
   it is told and refused as any; a write refused before it began -- the
   administrator's password cancelled -- takes no stamp, so that a change
   made while the password was asked stays refused. A failed Save As to
   another name of the same file -- its second hard link, or the target of a
   symbolic link -- is told by path as no write of the document's own
   (clarity round 68, N68-1), so that a cut it leaves is still taken for
   another program's, as before the port's mend; a rare case, named in
   M22.785's Left.
8. **F** a draft write pauses the change watch and clears its state, so the
   banner vanishes. Port: draft writes do not touch the watch
   (`Document::write_draft_once`).
9. **F** unpausing recreates the monitor without comparing etags. Port:
   the watch is never paused; every event queries the etag asynchronously
   (`Document::watch`, `Document::check_changed`).
10. **F** the etag baseline comes from the draft or the last save. Port:
    from the file at every read (`read_file`, in whichever encoding, and
    `read_draft`, which asks the file's own) and after every save
    (`Document::save`).
11. **F** `g_file_monitor_file` blocks and fails silently. Port: **open**
    in part. A failure is said to the journal; only native files are
    watched, as upstream (`Document::watch`). The call stays on the main
    thread (R12.4 departs): GIO has no asynchronous form of it, and its
    monitor is no object a worker thread may hand over without unsafe code;
    for a native file it adds a kernel watch and reads nothing. Without a
    cancellable GIO gives no error: it asks a file's own monitor with no
    error to fill and polls where that fails (`g_file_monitor_file`, GLib
    2.84 `gio/gfile.c:6064-6076`), so the journal's line is not reached.
12. **F** a stale etag query can mark the document changed. Port: queries
    are counted, and an outdated answer or one during a load or save is
    ignored (`etag_queries`, `Document::check_changed`).
13. **F** (first listed as D) #615 a rename shows "changed on disk" and
    Reload reloads the old path. Port: a rename within the file's folder is
    told as such, naming the new name, and no save that names no file
    writes the old name anew; Discard Changes and Reload reads the file
    under its new name, which is the document's from then on (item 7, block
    texteditorguard). A move to another folder is told as a removal, as
    before; following one is not offered, for the window would then edit,
    under a name the person did not choose, a file another program placed.
14. **D** #852 an unmounted location reads as "changed". Kept;
    recommendation: a separate "unreachable" info bar.
15. **D** a draft always wins over a newer file. Kept (`Document::read`);
    recommendation: compare times and ask when the file is newer.
16. **F** a failed file load also skips the draft, and the next autosave
    overwrites it. Port: the draft is read first (`Document::read`), so a
    failing file no longer skips it; and no draft is written for a document
    whose read failed (`Document::read_failed`): the autosave is not
    queued (`session::Session::queue_draft`), one queued before the failure
    does not write, and quitting skips it (`Session::quit`).
17. **F** (first listed as D) saving is allowed after a failed load, which
    writes the partial text read over the file and loses the rest of it --
    data lost, not a design. Port: a failed read leaves the text held
    before, none read in part (section 2.3), and `document::Document::save`
    refuses to write over the document's own file after its read failed
    (`Document::read_failed`); a save as elsewhere is allowed, keeps the
    draft and leaves the text locked (item 1).
18. **F** a mount failure leaves the page busy forever. Port: every path of
    `Document::load` unmarks busy and keeps the error, the mount's included.
    One read or save runs at a time: the document refuses another while it
    is busy, with a busy error (`Document::idle`, before any state changes);
    two reads side by side let the first to end mark the document read while
    the second still wrote its text in, whose changes then counted as the
    person's and were drafted half read. Upstream asserts that no load runs
    (`_editor_document_load_async`) but offers its reads regardless; the
    port offers Retry, Reopen With Encoding, Discard Changes, Save As and
    Print only while the document is idle (`Page::update_actions`, whose
    rules are `page::actions::enabled`); Discard Changes besides only where
    upstream offers it, for a file's changes or a file changed elsewhere,
    never a draft's -- the changed bar's Discard Changes and Reload is the
    same action, asking first as the menu's does (R23.8, block
    texteditorguard after clarity round 79; upstream reloaded at once) --,
    Retry only while its bar shows, asking first where text was typed since
    the read failed, and Reset Zoom only while the view is zoomed
    (`_editor_window_actions_update`). Every read of a file takes a
    `consent::Consent` (`Document::load_in`, M22.706). What a person asked
    of a document that became busy after the asking -- a save before
    closing, a save as answered, an encoding chosen while a save runs --
    waits until it is idle and then runs at once, unrefused
    (`Document::until_idle`); the encoding and line ends of a save as are
    set only then.
19. **F** text typed during a save gets no draft. Port: every change
    outside a load sets `needs_draft` and counts one change
    (`document::imp`), and a change during a draft write causes one more.
    `Document::save` notes the count when it starts; where it differs when
    the file is written, the document is marked modified again (the saver
    marked it unmodified), `needs_draft` stays set and the draft is kept,
    so the text typed meanwhile is saved by the next save and drafted by
    the next draft. The view stays editable while the document is busy,
    for input methods (item 1), but a person's edit during a read is
    stopped (`Document::is_locked`): the read writes into a buffer of its
    own and its end replaces the document's text (section 2.3), which
    would lose the edit. The text read from standard input is drafted as
    its read ends (item 45), and so is the text a page holds whose read
    finds nothing to put in -- a draft listed that is gone, a file named
    that is not there yet -- or the text an earlier read that failed left,
    Retry finding its draft and its file gone since: held nowhere else, it
    is then modified too (`Document::load_in`, M12.96), and is a remnant
    until it is saved or read from its file (`Document::remnant`): a
    banner over the text says that the file could be read only in part
    and is gone, and so does its row in the question at closing; it is not
    saved by itself; its draft is listed as a remnant's, the list's entry
    following the state, and read back -- at the next start, from the open
    popover, by its file's name -- it is a remnant again, but for the
    drafts of a refused session file, which are offered untitled and as no
    remnant's (`session::adopt_drafts`); a draft's and a file's text are
    the read's alone.
20. **F** #578 no binary, FIFO or device check. Port: a folder, a pipe, a
    socket and a device are refused by their kind, and bytes with a NUL in
    their first 8,000 (Git's bound) without a UTF-16 or UTF-32 mark by their
    type, before a byte is shown, in an encoding chosen too, and with no
    Retry (`worker::examine`, `document::refused`, M22.706); a gzip file
    whose GIO content type is not `application/gzip` itself, a tar packed by
    gzip say, is refused as not text (the coordinator's ruling (a) of
    2026-12-28). A file whose type is text -- `text/plain` or a type under
    it, a `.txt` by its name -- refused for a zero byte says what it holds
    and that a text in UTF-16 or UTF-32 without its mark, which holds such
    bytes, opens when that encoding is chosen in the Open dialog, not "not
    text (Plain text document)" (`Refusal::ZeroByte`, block texteditorguard
    after clarity round 79). **Open:** any other compressed file is judged
    by its packed bytes, which pass, and one of no local path is not looked
    at; a gzip file named `.txt` is refused as "not text (Plain text
    document)" too, its type read from its name; "Open anyway" is not
    offered.
21. **F** a temporary `GtkSourceFile` loses the compression. Port: the
    document's own file is read (`Document::read_file`).
22. **F** #330 no `access::can-write` check; a denied save retries as
    `admin://` and moves the location there. Port: a file the person may
    not write is said read-only as it opens and takes no edit; the
    program turns to the administrator by itself nowhere -- the `admin://`
    read, the silent retry and Open As Administrator are removed: system
    changes come from the configuration, and a desktop program writes
    nothing as the administrator (R23.8; M22.706, the coordinator's ruling
    (a) of 2026-12-28: the editor edits a person's files, the system's come
    from the configuration, and `GVfs` leaves the images anyway). An
    `admin://` address the person names (a command line, a session) is
    refused before it is read, with a sentence that says why
    (`Refusal::Administrator`).
23. **F** `use_admin` builds the URI unescaped. Gone with the
    administrator's way (item 22).
24. **F** #677 saving into the document portal fails. Port: **open**. A
    file in the portal is saved through GtkSourceView's saver like any
    other (`Document::write_to`); nothing is done for the portal, and no
    test writes into one.
25. **D** #692 saves replace the file and lose its creation time, hard
    links and attributes. Kept.
26. **D** the implicit trailing newline is on and mixed line ends are
    normalised. Kept (`document::imp::Document::constructed`,
    `Document::write_to`).
27. **D** #738 asks to save an empty document. Kept
    (`window::Window::close_page_requested` asks for every modified page);
    recommendation: no question for a draft that is empty.
28. **D** "Save" in the close dialog writes an untitled document to
    `~/Documents/<title>.txt` without asking. Kept: `Page::save_on_closing`
    saves a draft to `save_changes::target` without a further question
    (`Window::close_page_requested`, `Window::close_after_asking`); where it
    writes is item 113.
29. **F** that path crashes without an XDG documents directory. Port: the
    home directory as fallback (`save_changes::documents_folder`).
30. **F** a failed save while closing is dropped and the window closes.
    Port: the close stops and the error is shown in an alert
    (`Window::close_after_asking`, `Window::close_page_requested`,
    `Page::saved`). The pages left checked are saved first; only once all
    are saved are the changes of the unchecked ones dropped and the window
    closed, so that a failed save leaves every page as it was, its draft
    too (`Window::close_answered`). The answer stands for the text as it
    was: the pages take no edit while they are saved (the tab view, or the
    page of a tab, insensitive; the alert of a failure stays answerable);
    an unchecked page whose text changed or was read again meanwhile keeps
    it, and a page modified once the saves end -- any page -- is asked
    about again, as every closing asks (`Document::revision`). A tab whose
    text changed again once its save wrote it stays open
    (`Window::page_answered`). From the question to the end of the saves a
    further close request -- the close button, its key -- asks nothing: one
    question and one round of saves at a time (`window::imp::Window`'s
    `answering`, cleared however the round ends).
113. **F** (insp.) that path writes over a file of the same name already in
    the Documents folder (`editor-save-changes-dialog.c:337`,
    `_editor_document_suggest_file`, then a replacing save): an unrelated
    document of the person's is lost. Port: `save_changes::target`
    reserves the first name no file holds -- `name.txt`, else
    `name (2).txt` up to `name (100).txt` -- by making the file, empty,
    only where none is: a name a file takes meanwhile is passed over, and
    the save replaces nothing but the empty file reserved. A reservation
    the draft was not saved to, its save having failed, goes again, while
    it is the empty file made -- an empty regular file of the entity tag GIO
    gave it when it was made, so that another program's empty file put in
    its place meanwhile stays -- asked of GIO without blocking
    (`save_changes::Reservation::release`, R12.4). Between the question and
    the delete a file could still be swapped in; GIO offers no delete
    conditional on a tag, and the window is the time of one local delete.
    Where GIO gives no entity tag -- a file system without one -- the
    reservation goes on its name and its emptiness alone (an empty regular
    file), which another program's empty file of that name meets too.
    Where no name is free or none can be
    made in the folder, the save fails, which stops the closing.
31. **F** an untitled document's location is set before its save. Port:
    `FileSaver::with_target` sets it on success (`Document::write_to`).
32. **F** #857 restored remote files get no highlighting. Port: the
    language is guessed from the name and content type for every file
    (`Document::guess_language`).
33. **F** #539 the spelling language is lost on `davs://`. Port: no GVfs
    metadata; the session file keeps per-file state (`session`; spelling
    itself is dropped).
34. **F** #318 an unreadable path opens as an empty document. Port: the
    "could not open" info bar with the error (`Page::update_info_bar`).

### 11.2 Session and drafts

35. **D** #869 drafts are written even with Restore Session off. Kept
    (`Session::queue_draft`); recommendation: keep crash recovery, say it in
    the preferences.
36. **F** orphaned drafts are never deleted; **D** for an expiry. Port: a
    draft the session file does not name is offered in the open popover,
    untitled, at every start of a kept session (`State::unnamed_drafts`,
    `session::adopt_drafts`), and goes only as the person deletes it; no
    expiry: nothing typed is lost to a rule of the program's
    (D-20261224-1434-7). The store's sweep removes only what a write cut
    short left.
37. **F** a corrupt session file leads to every draft being deleted. Port:
    a file that cannot be read -- its information asked with any error but
    its absence (a link that loops, say), its bytes, its form -- or is
    refused, is said once in the journal and set aside as
    `session.json.refused`, replacing an older one (`Session::read_state`,
    `Session::set_aside`, `session::REFUSED_FILE_NAME`), so the next write
    does not replace it; that start deletes no draft, and lists every draft
    of the directory in the open popover instead (`session::adopt_drafts`),
    since which of them a page needed is not known; past the most a list
    takes, the rest stay in their directory for the run, and the journal
    says how many. Where the file cannot be set aside, every write tries
    again and writes nothing while it stays in its place
    (`Session::write_once`, `session::Error::Refused`): the file is kept for
    the person, its drafts offered again at the next start, and a quit says
    that the session could not be saved. Nor is a session file written
    over before it is read (block draftskept, 2026-12-31): until the read
    the session holds `session::Held::Unread`, whose write
    (`Held::written`) is nothing, or -- where windows are being opened, a
    command's files -- a pending session in the file's own form, written
    beside it as `session.json.pending-` and 16 hexadecimal digits of the
    process's own (`session::pending_name`); a quit, or the last window's
    closing, never waits for the read. No draft is put into the store
    before it (`Session::queue_draft`), nor is the store listed for the
    drafts no session names until the session is read and its pending
    sessions taken in (`Session::restoration`). The next start takes every pending session
    into the session it reads (`State::merge`: each window after the
    session's, its files opened as a command's would be, within the
    session's bounds), deletes each once the session file is written, and
    sets one it cannot read aside as its name and `.refused`, said in the
    journal (`text-editor-pending-not-taken`). A New Window asked of a
    program the desktop starts for it alone waits for the start
    (`Windows::new_window`), and the open popover's entries can be
    forgotten only from the start on (`app.remove-recent` follows
    `Session:started`). A write after the last window's closing, no
    window open since -- a quit's, the program held a moment by its
    writes -- keeps what that closing wrote (`Session::closing_last`,
    `Session::kept_windows`): before, a quit then wrote a session of no
    window over the one that kept the window's pages.
38. **F** #455 `--standalone` instances share one session file. Port: a
    standalone instance neither restores nor writes the session
    (`application::local_options`).
39. **D** #630 missing files are skipped silently and stay in recents.
    Kept (`Session::restored_documents`); recommendation: show them as
    missing.
40. **F** #842 one synchronous existence check per restored file. Port:
    asynchronous queries only (`session::exists`).
41. **F** pages still loading are left out of the session at quit. Port:
    a page with a file is kept while it loads; a page of a draft alone
    whose draft is still being read -- restored, or opened from the open
    popover -- is kept with its draft (`session::kept_window`, the
    session's drafts being read); an empty new document is left out.
42. **F** a late autosave overwrites the shutdown save. Port: the session
    file is written one write at a time (`Session::write`): a write asked
    while another runs waits for it and then writes the session as it is
    then. The shutdown write -- at quit, or as the last window closes --
    keeps the windows open as it is asked: the last window's pages are
    taken before the window leaves, as upstream's
    (`editor-session.c:1035-1053`), so the next start restores them
    (`Session::window_closed`, `Session::kept_windows`). It
    cancels the pending one-second write, and no autosave is queued after
    it until a window opens again (`Session::quit`, `write_now`,
    `queue_write`); an autosave that waited for its turn while the shutdown
    write was asked writes nothing (`Session::write`).
43. **F** recents are NULL on first start. Port: an empty list (the
    model's `History`).
44. **F** drafts are world-readable. Port: `FileCreateFlags::PRIVATE` and a
    0700 directory, set so where it was there already
    (`Document::write_draft_once`, `document::private_directory`, the one
    function the session and printing make their directory with too).
45. **F** draft writes are not serialised. Port: serial writes
    (`Document::write_draft`); a write asked while one runs waits for it,
    which writes the text changed meanwhile, and answers as it ends, so a
    quit finds every draft written. A draft discarded while it is written --
    the document saved, read again or its changes discarded meanwhile -- is
    deleted once written and its writing not told
    (`Document::write_draft_once`). A file's document no longer modified --
    its text undone back to the file's -- has its draft deleted, as upstream
    (`editor-document.c:1132-1140`), and so it does where its page closes,
    its window closes or the program quits within the auto-save delay,
    before that write comes: upstream closed such a page unasked and left
    its draft listed, so the file opened again as changes restored. A
    document with nothing to draft -- a file's text that is the file's, or
    an empty draft -- read whole and not being read has its draft deleted
    and taken off the list then (`session::discard_stale_draft`, from
    `Session::document_closed`, `Session::window_closed` and
    `Session::quit`). No draft is written or deleted while its document is
    being read or after its read failed (`Document::write_draft`): the
    read's end replaces the text, and a failed read leaves a text that is
    not the file's, which would replace a draft that may hold the person's.
    So the autosave whose delay ends during a read -- read again with
    Retry, say -- writes
    nothing (`Session::queue_draft`), and a quit while a large restored
    draft is still being read keeps that draft on disk whole and its page
    in the session written as ended (`Session::quit`), as does any page
    being read -- Retry, say -- whose text is not in yet
    (`session::kept_window`, from `Document::loading`). A draft write
    taken by a read begun while it makes its folder writes nothing
    (`Document::write_draft_once`). As a read ends, a draft due then is
    queued (`Session::reading_changed`, from `Document::read_ended`): the
    text of standard input, held nowhere else, a person's edits stopped
    while it was read, or what a page holds whose read found neither draft
    nor file; a restored draft read whole is not written again. Before a
    document's first draft is written the session file lists it (`Session::list_first_draft`): a
    crash between the two leaves no draft the next start deletes as no
    one's. The application is held while the autosave writes a draft. A
    draft that cannot be written is said in a banner over its page until a
    write succeeds or the draft is discarded
    (`page::Page::update_draft_banner`, R13.2), the journal saying each
    failure; a draft the full list cannot take keeps its page at quit (item
    108) until a later write lists it, the list having room again
    (`Session::list_draft`).
46. **F** `delete_unused` deletes temporary files and newer drafts. Port:
    the program deletes no draft by its name: the store's sweep removes
    only what a write cut short left -- a part no index names, a file
    under the store's own staging name, a draft whose first index was never
    named -- under the store's lock, which every write holds too, so no
    newer draft is touched; a file of any other name is left alone; no age
    is checked.
47. **D** #503 no question after an unclean shutdown. Kept
    (`State::restoration` restores without asking).
48. **D** #764 positions are kept with restore off. Kept
    (`Session::remember`); the history leaves the file only where
    `remember-recent-files` is off, as upstream
    (`State::without_history`). The desktop's privacy settings are opened
    once, through the kit, their schema asked first (R8.2); where it is not
    installed the journal says so, and recent files are remembered, as
    upstream (`session::privacy_settings`); recommendation: keep nothing when
    "remember recent files" is off.
49. **F** leaks. Port: Rust ownership (by construction).
50. **F** an empty restored window can overwrite the default size with 0.
    Port: the session keeps no size at all; the compositor keeps every
    window's place and size (R23.13, decision 0361). A window the
    compositor keeps nothing of opens at upstream's 700 by 520
    (`data/ui/window.ui`), not at what its content would take.

### 11.3 Search

51. **F** #867 Ctrl+F does not refocus an open search bar. Port:
    `search_bar::SearchBar::begin` takes the focus back while shown.
52. **F** #868 Ctrl+H does not switch modes. Port: `SearchBar::begin` sets
    the mode every time.
53. **F** Replace and Replace All unescape differently. Port: one path
    (`SearchBar::replacement`).
54. **F** the selection is copied into the entry unescaped. Port: escaped
    for the mode (`SearchBar::begin`).
55. **D** #833 plain search interprets backslash escapes. Kept
    (`SearchBar::apply_search_text`).
56. **D** no message for an invalid regular expression. Kept; the entry is
    marked invalid for assistive technology (R11.3); recommendation: show
    GLib's message under the entry.
57. **D** #861 Enter closes the bar instead of moving to the next match.
    Kept (`SearchBar::activate_search`).
58. **F** every cursor move during a search rescans the whole buffer.
    Port: the current match is updated once per idle moment, and its tag
    removed only where it lies (`SearchBar::schedule_update`,
    `SearchBar::clear_current`).
59. **F** #877 fast clicks on Replace reach the window handle. Port:
    **open**. A first version claimed every click no control takes. Only
    a pointer's press gives the claim an event sequence to act on, and the
    test kit's headless display has no pointer: emitting `pressed` by hand
    runs the line and changes nothing a test can assert. A line no test
    asserts is not kept (the coverage rule), so the claim went with the
    adoption; it returns with pointer input in the test kit.
60. **F** backward search finishes with the forward call. Port: moves use
    GtkSourceView's search of the scanned region, forward or backward,
    once the count is known (`SearchBar::make_move`).
61. **F** tags and handlers leak when a tab moves windows. Port: the tag
    and handlers belong to the search, made by `SearchBar::start` and
    removed by `SearchBar::stop`.
62. **F** a toggle during the reveal animation attaches the context twice.
    Port: a context is made only where none exists (`SearchBar::begin`).

### 11.4 Settings discovery

63. **F** provider values are not range-checked. Port: `settings` holds
    every value to its range by its type (model).
64. **D** language defaults override the user's settings. Kept
    (`settings::resolve`); recommendation: the user's explicit settings
    above the defaults.
65. **F** `atoi` in the modeline parser. Port: a number's leading digits,
    as `atoi` reads them, bounded to the setting's range; one past 32 bits
    is no number (`modeline`).
66. **F** (first listed as D) Kate `indent-width` is ignored: upstream
    parses and stores the value but omits the `MODELINE_SET_INDENT_WIDTH`
    flag that each neighbouring option sets (`modeline-parser.c:486-489`
    against `:476-484`), a slip rather than a design. Port: `modeline` sets
    the indent width from it (`tests/fixtures/modeline/rows.tsv:76`).
67. **F** off-by-one in the tail lines; **D** for Vim's count of 5. Port:
    the off-by-one fixed, upstream's counts kept
    (`modeline::scanned_lines`).
68. **F** `nots=4`, `sw=0`, `ex:` at a line start parsed wrongly; **D** for
    the newer Vim forms. Port: fixed (`sw=0` is the tab width, a colon ends
    the `set` form); new forms not added (`modeline`).
69. **D** Emacs quirks and missing `Local Variables:`. Kept.
70. **F** modelines scanned on the main thread over unbounded lines. Port:
    at most 21 lines are scanned, and a line longer than 4096 bytes
    (`modeline::MAXIMUM_LINE_LENGTH`) is passed over: the program measures
    each line's length in the buffer and copies only those the model reads
    (`page_settings::PageSettings::read_modelines`), so no scanned line is
    copied beyond 4096 bytes.
71. **D** a modeline overrides a language chosen by hand; **F** the stale
    indent-width flag. Port: the answer is the document's alone
    (`modeline`); the override kept (`PageSettings::read_modelines`).
72. **F** EditorConfig integers misread. Port: whole numbers within the
    setting's range (`editorconfig`).
73. **F** EditorConfig booleans and `unset`. Port: a value the
    specification does not define is ignored, and `unset` leaves the
    default (`editorconfig`).
74. **F** libeditorconfig blocks the main thread. Port: files read on
    `gio::spawn_blocking`, parsed by the model, an overtaken read dropped
    (`page_settings::PageSettings::read_editorconfig`); a worker that
    panicked, or a document's path the files cannot be matched against,
    is said to the journal and answers nothing (R12.2,
    `page_settings::editorconfig_answered`). A file that is there but
    cannot be opened, read as UTF-8 or parsed is passed over and said to
    the journal with its whole cause (R13.2), the others still read
    (`page_settings::editorconfig_read`). Each file is opened without
    waiting (`O_NONBLOCK`), never as a controlling terminal (`O_NOCTTY`),
    and its type read of the open file, so that no FIFO -- found there, or
    put in a regular file's place after a look at its name -- holds a
    worker (`page_settings::editorconfig_text`).
75. **F** stale values after a reload. Port: every read starts empty
    (`editorconfig`, `PageSettings::read_editorconfig`).
76. **D** `end_of_line`, `charset` and `trim_trailing_whitespace` ignored
    (`max_line_length` is read, as upstream). Port (roadmap M12.22): all
    three honoured -- the line ends and the encoding a document is written
    with, a byte order mark among them, and the trimming of trailing
    blanks on saving by hand (section 2.5), a Latin-1 file read as ISO
    8859-1 so that its bytes are written back unchanged; `max_line_length`
    the right margin's column, as upstream.
77. **D** lookup by the opened path, not the symlink target. Kept; the
    rule is documented in `editorconfig`.

### 11.5 Interface and accessibility

78. **F** the go-to-line entry has no accessible name. Port: labelled by
    its label (`data/ui/page.ui`).
79. **F** the custom-font switch has no accessible label. Port: named by
    its row's title (`preferences`).
80. **F** #623 Ctrl+Shift+A is taken by GtkTextView. Port: the view takes
    it first (`source_view::SourceView::key_pressed`; section 5).
81. **F** #840 the compose key does not work until focus returns. Port:
    **open**: nothing in the port addresses it; to be checked on the build
    VM.
82. **F** go-to-line takes a character offset, the label shows a visual
    column. Port: the position label and the status bar show the visual
    column (`visual_column`), and go-to-line and the command line's
    `+line:column` place the cursor at that visual column
    (`Document::place_cursor_at`): tabs count to the next multiple of the
    tab width the page draws with (the document's `tab-width`, bound from
    the page's settings), a column within a tab is the tab's start, and one
    past the line its end. A reload keeps the cursor's character offset.
83. **F** #874 tab stops narrower than a space [GTK]. Port: **open**, not
    checked yet.
84. **F** #721 Home does not scroll into the padding. Port:
    `SourceView::reveal_padding`.
85. **F** #385 CJK text shifts [GTK]. Port: **open**, not checked yet.
86. **F** #853 the diagnostic data leaks the user name. Port: dropped; the
    kit's About.
87. **D** #770 layout at minimum width. Kept; libadwaita breakpoints as
    upstream (`window.ui`).

Found while the window tests were written:

111. **F** (insp.) `src/style.css` uses `@media (prefers-contrast: more)`,
     which GTK 4.18 does not read ("Unknown @ rule"): the high contrast
     rule of the scheme previews never applies there. Port: gone with the
     scheme previews (section 9); the high-contrast style is not carried
     (section 2.4).
112. **D** (insp.) the position over the text after a jump shows only while
     line numbers are shown (`editor-page.c:302`); with line numbers and the
     status bar both hidden (the defaults) a jump shows no position at all.
     Kept (`page::Page::show_position` reads the application's
     `show-line-numbers` setting, as upstream, so line numbers a modeline
     gives the page alone do not show it); recommendation: show it on every
     jump.

### 11.6 Start-up and performance

88. **D** no long-line guard. Port: fixed (M12.22, measurement 0202): a
    line of more than 5,000 characters puts the document in the large-file
    mode (section 2.3), its language set aside; a keystroke on a line of
    10,000 characters of C is answered in 6.7 ms instead of 189 ms
    highlighted. Lines past 30,000 characters still cost GTK's own layout
    beyond R20.2's 8 ms a frame (33 ms at 100,000), which no mode of the
    editor's changes.
89. **F** #879 memory not returned after closing tabs. Port: **open**: not
    measured, no `malloc_trim`.
90. **F** #533 hangs on some files [GSV]. Port: **open**, not checked yet.
91. **F** #858 spell checking lags. Port: spell checking dropped.
92. **F** the portal is read synchronously at start-up. Port: no portal
    call of the program's own: libadwaita's
    `StyleManager::monospace_font_name` and its notify
    (`style::system_font`; section 10).
93. **F** standard input after a 500 ms timer. Port: read asynchronously
    (`Windows::read_standard_input`, `Document::load_stream`), into a
    window shown before it is read, as upstream's; neither the window nor
    the application is held while it is read, so a window closed meanwhile
    goes with its page (`Windows::command`).
94. **F** synchronous draft-directory creation and deletion. Port:
    `spawn_blocking` and `delete_future` (`Document::write_draft_once`,
    `Document::discard_draft`).
114. **F** (insp.) upstream's loader runs at `G_PRIORITY_LOW`
    (`editor-document.c:1790-1791`) and writes into the page as it reads:
    every 8 KiB step waits until the page's views have laid out all that
    was read before it, so 10 MiB of C takes 4.5 s to open in a page where
    the read takes 0.12 s, and up to 38 s on a loaded machine (measurement
    0418). Port: every read writes into a buffer no view shows and its text
    is moved in once read, a quarter mebibyte a step, the read's steps and
    the move's at `document::READ_PRIORITY`, between GDK's frames and
    GtkTextView's validation (section 2.3, the desktop's rule R12.6): the
    page opens it in 0.31 s, its longest dispatch 12 to 16 ms.

### 11.7 Command line, printing, platform

95. **F** `+N` leaves the column uninitialised. Port: `position::read`.
96. **F** #810 `+3 file` opens a file named `+3`. Port: a position
    before or after its file (`arguments::Arguments::of`).
97. **F** a `%` in the file name is expanded in the print header. Port:
    escaped (`print::literal`); the display name, and a remote address
    without its user name (`print::shown_address`).
98. **D** #798 the whole print settings are kept. Kept (`print::keep`);
    recommendation: keep only paper and printer.
99. **F** the print state directory is 0770. Port: 0700, set so where it
    was there already, files readable by the owner alone
    (`document::private_directory`, `print::write`).
100. **F** printing composes from the live document. Port: a copy made when
     printing begins (`print::copied`).
101. **D** #660 header and footer always printed. Kept (`print::composed`).
102. **D** #737 unsaved documents inhibit logout. Kept, on the kit's
     inhibitor (R23.15, decision 0209): a window holds `Unsaved` -- the
     session's end, through `gtk_application_inhibit` -- while one of its
     pages is modified, with upstream's reason "There are unsaved
     documents", and lets go when none is or the window goes away
     (`window::Window::update_inhibit`, as `editor_window_update_inhibit`,
     `editor-window.c:1152`). On Wayland GTK answers a cookie of its own
     whatever the session manager answered (GTK 4.18
     `gtk/gtkapplication-wayland.c:151-176`), so a refusal holds nothing
     and nothing is given back to the session; the inhibitor is let go
     when no page is modified and asked anew at the next change.
103. **F** a latent wrong cast in `_editor_document_guess_language_finish`.
     Port: not ported.
104. **F** `add_closed_document` compares `GFile` and draft-id pointers
     (`editor-window.c:79-85`), so a document closed twice is listed twice
     for "undo close". Port: files are compared with `gio::File::equal`, and
     a file already open is skipped (`Session::document_closed`,
     `Session::reopenable`); a draft is not listed, as it closes only
     once saved or discarded.
105. **F** the tab menu advertises Ctrl+Shift+Alt+Page Up for "Move Left"
     (`editor-window.ui:429-430`), a key nothing binds. Port: the tab menu
     has no Move Left and Move Right (R23.3); `AdwTabView`'s own
     Ctrl+Shift+Page Up and Page Down reorder tabs and are listed.
106. **F** a failed print is only a warning, with a `TODO` for a dialog
     (`editor-page.c:1396-1401`). Port: an alert, translated, headed by
     what happened (`print::Error::heading`): "The document could not be
     printed" over GTK's reason with every cause, or, where GTK gave none
     or one without a message, "The printing system gave no reason"; where the document was printed
     but its settings could not be kept, "Print settings not kept" over
     that it was printed, and why (`Page::print`, `print::Error::told`). No
     heading contradicts its body, and no body is empty. An alert, not a
     toast (R13.2): the window has no toast overlay, the properties panel
     says its own failure in an alert too, and the reason is a whole error
     chain, which a toast's moment would cut short.
107. **F** `gtk_print_operation_run` runs without `allow-async`, blocking
     the window in a nested main loop, and the result is handled twice,
     once in `done` and once after `run` (`editor-page.c:1412-1450`). Port:
     asynchronous, handled once (`print::print`, `print::finished`).
108. **F** a session that cannot be saved at quit is only a warning, and the
     program quits (`editor-session.c:1016-1022`). Port: the drafts are
     written first, each waiting for one being written. Where a draft cannot
     be written, the full list cannot take one, or the session cannot be
     written, each failure is said to the journal and in one alert ("The
     session could not be saved"; its body each unkept draft by its title
     and why, and the session's cause in GIO's or the system's words,
     `session::Error::told`), and the program stays, its pages open
     (`Session::quit`, `Session::drafted_at_quit`, the alert in
     `Windows::quit`).
109. **F** deprecated `GtkInfoBar` and per-widget `GtkStyleContext`
     providers. Port: the info bar of `page.ui` (section 3), and a provider
     on the display per view whose rule names the view's own class
     (`source_view`).
110. **F** (insp.) GtkSourceView 5.16's `gtk_source_file_loader_load_finish`
     reads the path of a stream load's absent location for its profiler
     mark: two GLib criticals per standard-input load, which upstream
     (`editor-session.c:2576`) inherits. Port: the loader is given a
     location naming `/dev/stdin`, which a stream load otherwise ignores
     (`Document::load_stream`). To be reported to GtkSourceView.

The print preview is the program's own (`print::Preview`, M12.22).
Upstream left the preview to GTK, whose own writes the pages to a PDF
and starts the program its setting `gtk-print-preview-command` names,
Evince by default: an app that starts another program, which R22.16
forbids. The port answers the operation's `preview` signal itself and
shows the pages in a libadwaita dialog over the window, drawn by GTK's
`GtkPrintOperationPreview` from the same `begin-print`, `paginate` and
`draw-page` handlers as the print, so that there is one drawing for
both: the print context is given a cairo context at 72 dots an inch,
the resolution GTK prints and exports at, so that GtkSourceView's
compositor lays the document out as for the print, and only the drawing
is scaled to the dialog. The pages shown are those the print settings
select, one at a time on white paper, turned by the buttons under them
or Page Up, Page Down, Home and End, "Page N of M" in the bar and as the
page's accessible name. Closing the dialog ends the preview (a preview
closed before its pages are laid out ends once they are), and a preview
the operation ends closes the dialog. The dialog has no Print button:
an operation is spent once its preview ends, and the window's Print
starts the print again with the settings the preview kept.

## 12. Product questions

- Spell checking: decided (section 9); it comes with step 4.
- Which languages ship, and how the new messages get translated: decided
  (D-20261227-2016, R9.5): the desktop's languages, each translated
  whole.
- Ctrl+W for closing a tab: settled by R23.3 (section 5).
- The D items above, each with its recommendation. Items 17 and 66, first
  listed as D, are fixes (a partial load written over its file, a flag
  upstream forgot), and are confirmed or returned with the rest.
- The visible departures the port made as fixes, outside the D list: a
  document is printed in the font the page shows and, where highlighted,
  with the printing scheme (`print`); a recent document's row shows how
  long ago it was used, "Today" included (`recent`); a search of the open
  popover that matches nothing says "No Results Found" (`open_popover`).
  Each is to be confirmed or returned to upstream's behaviour.

## 13. Interaction review

The app against the rulebook's §23 and against upstream `main`'s current
layout (as the coordinator's survey of the GNOME apps read it on
2026-12-20), step 1 of the desktop's unification. Renewed at each GNOME
release (R23.14).

| Pattern | Upstream `main` | The port now | Departure, and why |
|---|---|---|---|
| Header bar (R23.1) | start: the labelled Open menu button with the recent documents, New Tab; centre: the two-line title with the modified mark and the path; end: Leave Fullscreen while fullscreen, the main menu, the properties' toggle (F9) | the same, the properties' toggle on Alt+Return, and at the start the folder pane's toggle (F9) while the window has a folder; below the narrow width the tab button joins the end, below the compact width Open is its icon and New Tab and the properties' toggle leave the header, both kept in the menu or by their keys | The labelled Open stays: the app's single defining action, which R23.1 allows |
| Window layout (R23.1, R23.3) | `AdwTabBar` under the header; `AdwTabOverview` from the menu's "Show Open Tabs" | `AdwTabOverview` is the window's content, as libadwaita asks, and the toast overlay the root of what it shows closed; below the narrow width the tab bar gives way to `AdwTabButton`, which opens the overview; the overview's own new-tab button is off, a new document coming from the menu, the header and Ctrl+T | R23.1 names the toast overlay as the root; a tabbed app's root is the overview, written into R23.1 |
| Primary menu (R23.2) | the style selector, the zoom row, New Window, Show Open Tabs, Save, Save As, Discard Changes, Find/Replace, Print, Fullscreen, then Preferences, Keyboard Shortcuts, About (no Help) | the zoom row; _New Window, New _Tab; _Save, Save _As, _Discard Changes, _Find/Replace, P_rint, F_ullscreen (no entry ends in an ellipsis, R23.6) (hidden in fullscreen, where the header's button leaves it); the file actions' _More Actions (filled as the menu opens); the kit's _Preferences, _Keyboard Shortcuts, _Help, A_bout Text Editor | The style selector is gone (R23.10). Show Open Tabs gives way to the tab button. The zoom row is a custom row the rulebook now names (R23.2). P_rint takes R, as the kit's _Preferences takes P in the same popover (R9.5: no two items of a menu, its sections together, share a key) |
| Tab menu (R23.3) | Move Left, Move Right, Move to New Window, Close Other Tabs, Close | Move to New Window, Close Other Tabs, Close | Move Left and Right dropped: no "left" or "right" (R23.3); `AdwTabView`'s keys move a tab |
| Keys (R7.3, R23.9) | an accelerator per action; F1 still opens help | the app's table (`keys::TABLE`), in the kit's `Shortcut` type, each row scoped (`shortcuts::Scope`): the application's accelerators, the keys the page and the editing view bind (`Shortcut::bound`) and GTK's own; F10 a capture-phase shortcut of the window, ahead of GtkWindow's own, so that it opens the primary menu over the tabs' overview too; the common keys with the kit's: Ctrl+N New Window, Ctrl+T a document, Ctrl+W the tab and the window with its last, F1 Help, Ctrl+, Preferences, F9 the folder pane and Alt+Return the properties (the HIG's side-pane and Properties keys, roadmap M12.22), Shift+Ctrl+O Open Folder, F11 fullscreen, Ctrl+F, Ctrl+G, Shift+Ctrl+G, Ctrl+H find and replace | Ctrl+L keeps upstream's Select Line: the editor has no location to edit |
| Breakpoints (R23.7) | narrow at 650sp: the properties in a bottom sheet; compact at 400sp | the desktop's widths (`atomos_layout::Breakpoint`): narrow at `600sp` (the tab button), compact at `400sp` (Open as an icon, New Tab and the properties' toggle out of the header); the folder and the properties are the kit's utility panes, laid out by the room they are given at the kit's widths by themselves: beside the text above the two-column width, over it below that, bottom sheets from the narrow width down (roadmap M22.184); the properties go by the room the folder leaves them, so from 721 to about 1000 px a shown folder moves them over the text, and both are 280 to 360 `sp` wide where the window's former split views gave the properties at least 350 and the folder 220 | Fixed. The kit's pane scrolls a hidden pane sideways where libadwaita lays it out narrower than itself while a breakpoint changes (R23.7) |
| Smallest size (R23.7) | 360 by 294 | 360 by 294 with one document and with two and the search bar, nothing warned of; pictures at 360 by 294 and at 1280 by 800 (`tests/golden/one-document`, `two-documents`) | Fixed |
| Search (R23.4) | a find and replace bar in the page | the same, Ctrl+F, Ctrl+G, Shift+Ctrl+G, Ctrl+H | None |
| Long work (R23.5) | a progress bar over the page while a document loads | the same | The kit's operations indicator does not exist yet (`[pending]` in R23.5); loading and saving become its operations with step 4 |
| States (R23.6) | a status page when no document is open; info bars for a failed load, a change on disk, restored drafts | the same | None |
| Dialogs (R23.8) | save changes as an alert; the language and encoding choosers as dialogs | the same, `AdwAlertDialog` and `AdwDialog`, each fitting 360 | None |
| Preferences (R23.10) | the style scheme previews, the font, the editor's behaviour and view | the font and the editor's behaviour and view; the sample of the page follows the desktop's scheme | Fixed: the schemes, the recolouring and the grid are gone (section 9) |
| Help (R23.11) | Help left the menu in 2025; F1 opens the GNOME manual in Yelp | F1 and the menu's Help open the manual's page `desktop/text-editor`, installed with atomos, offline | Fixed |
| About (R23.12) | upstream's dialog, with diagnostic data | the kit's dialog: Nick Hildebrandt, upstream's developers, designers and documenters, upstream's copyright and GPL-3.0-or-later beside the port's, GtkSourceView among the libraries | Fixed |
| Window state (R23.13) | each window's size and maximised state in the session | the session file keeps each window's pages and the folder its pane shows; its place, size and maximised state are the compositor's, which keeps every window's (decision 0361) | Fixed: one place for every app's windows |
