# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-text-editor | git+https://gitlab.gnome.org/GNOME/gnome-text-editor | 51.0 | 51.0 | GPL-3.0-or-later |

This crate, the Text Editor of the atomos Desktop, is a port of **GNOME
Text Editor** (<https://apps.gnome.org/TextEditor/>, repository
<https://gitlab.gnome.org/GNOME/gnome-text-editor>) to Rust. GNOME is named
here as the origin only; the product is "Text Editor" of the atomos Desktop.

It ports the application in `src/*.c` -- the window, the pages, the
document, the session, the search bar, the open popover, the properties,
the dialogs, the preferences, the printing, the status bar, the position
label and the map -- to Rust in `src/`; what needs no toolkit is ported in
the sibling crate `atomos-text-editor-model`, which carries its own
`ATTRIBUTION.md`. It takes upstream's interface definitions, `src/*.ui`, as
GtkBuilder XML in `data/ui/`; the stylesheet `src/style.css` with the
dialogs' and the view's rules as `data/style.css`; the printing scheme of
`src/styles/` in `data/resources/styles/`, compiled into the program's
resource; the app icons `org.gnome.TextEditor.svg` and
`org.gnome.TextEditor-symbolic.svg` under `data/icons/`; the settings
schema, the desktop entry and the AppStream metainfo, in `data/`; and
upstream's `po/*.po`, whose messages this crate's `po/` keeps by (context,
msgid).

## Licence

GNOME Text Editor is licensed GPL-3.0-or-later (`COPYING`, `meson.build`).
This crate is GPL-3.0-or-later accordingly; the text is in
`LICENSES/GPL-3.0-or-later.txt`.

`src/editor-source-iter.c`, whose word boundaries `source_view` ports, is
licensed LGPL-2.1-or-later, which lets a port carry it under the GPL
(LGPL-2.1 section 3).

### Authors, as upstream lists them

- Developers (the about dialog, `src/editor-application-actions.c`):
  Christian Hergert, Christopher Davis, Günther Wagner, Lukáš Tyrychtr,
  Matthias Clasen, Michael Catanzaro, Nick Richards, scootergrisen,
  vanadiae.
- Designers (the same dialog): Allan Day, Jakub Steiner, Tobias Bernard.
- Documenters (the same dialog): Anders Jonsson, Christian Hergert, Günther
  Wagner.
- Copyright holders named in the headers of the `src/*.c` ported here:
  Christian Hergert (2010-2025), Paolo Borelli (2015, the printing) and
  Sébastien Wilmet (2014, 2016, the word boundaries of
  `src/editor-source-iter.c`).
- The printing style scheme: Christian Hergert (2022), as its header
  names him.
- The AppStream metainfo: the GNOME Project, as its `<developer>` names it.
- The translations: the translators named in the header of each upstream
  `po/*.po`.

The about dialog states the whole as upstream does: "© 2020–2025 Christian
Hergert, et al.".

### Files under another licence than the crate's

- `data/resources/styles/printing.xml`, and its compiled copy in
  `data/resources/text-editor.gresource`: LGPL-2.1-or-later, as its header
  says (`LICENSES/LGPL-2.1-or-later.txt`). The e-mail address of its copyright
  line is left out; the name and year are kept.
- `data/de.ts13.atomos.TextEditor.metainfo.xml.in`: CC0-1.0, as upstream's
  `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).

### Icons

The two app icons carry no licence of their own in upstream's tree and are
therefore taken under the project's GPL-3.0-or-later.

## What atomos changed

- No app of the atomos Desktop sets its own colours: the page follows the
  desktop in GtkSourceView's own schemes, Adwaita and Adwaita-dark, and the
  system's monospace font is libadwaita's, asked of no bus.
- `app.help` opens atomos's manual, not the Mallard help pages.
- The about dialog carries no diagnostic data, which held the user's name.
- A document's cursor, language and spelling are kept in the session file,
  not in GVfs metadata.
- libadwaita's animations, GTK's `GtkFileLauncher` and libadwaita's
  `AdwToolbarView` stand where upstream's frame-clock animation engine,
  its FileManager1 client and its full-screen box stood.
- The tab menu has no Move Left and Move Right (the rulebook, R23.3);
  `AdwTabView`'s own keys move a tab.
- The keys are one table, from which the kit's shortcuts dialog is built
  (R7.3, R7.4).
- New in the port: the folder pane, a document saved to its file by itself
  (roadmap M12.22), the actions installed apps offer on the file shown
  (decision 0329), a print preview of the program's own (R22.16), and
  GtkSourceView language definitions of nftables, systemd's units and
  OpenSSH's configuration.
- Spell checking is not there yet: libspelling has no Rust binding yet.
- The Adwaita icon theme's action icons stand for upstream's own.
- No macOS or Windows code, no Devel icon, screenshots or release history.

## Not taken

- `gnome-text-editor:help/` -- the Mallard help pages: `app.help` opens atomos's manual
- `gnome-text-editor:src/editor-theme-selector.c` -- the style selector, with the Builder and Peninsula schemes of `src/styles/` and the stylesheet's high-contrast and scheme rules: no app of the atomos Desktop sets its own colours, and the page follows the desktop in GtkSourceView's own schemes
- `gnome-text-editor:src/editor-recoloring.c` -- the window recoloured after the style scheme: no app of the atomos Desktop sets its own colours
- `gnome-text-editor:src/editor-animation.c` -- the frame-clock animation engine: libadwaita's animations instead
- `gnome-text-editor:src/editor-frame-source.c` -- the animation engine's frame source: libadwaita's animations instead
- `gnome-text-editor:src/editor-file-manager.c` -- "Show in Files" over the FileManager1 D-Bus interface: the desktop kit's `file_manager` opens a file's folder in the app that opens folders (the file not yet marked in it)
- `gnome-text-editor:src/editor-fullscreen-box.c` -- the bars of a full-screen window: libadwaita's `AdwToolbarView` reveals them
- `gnome-text-editor:src/editor-joined-menu.c` -- the joined menu: one menu model with the zoom row as its one custom item
- `gnome-text-editor:src/editor-focus-chain.c` -- the search bar's focus chain: GTK's own focus order and the entry's keys
- `gnome-text-editor:src/editor-preferences-font.c` -- a preferences row: libadwaita's rows bound to the settings
- `gnome-text-editor:src/editor-preferences-radio.c` -- a preferences row: libadwaita's rows bound to the settings
- `gnome-text-editor:src/editor-preferences-row.c` -- a preferences row: libadwaita's rows bound to the settings
- `gnome-text-editor:src/editor-preferences-spin.c` -- a preferences row: libadwaita's rows bound to the settings
- `gnome-text-editor:src/editor-preferences-switch.c` -- a preferences row: libadwaita's rows bound to the settings
- `gnome-text-editor:data/icons/hicolor/scalable/actions/` -- the four action icons: the Adwaita icon theme's own are used
- `gnome-text-editor:data/macos/` -- the macOS build: atomos builds for Linux alone

## Files

- `gnome-text-editor:src/main.c` -> `src/application/mod.rs` -- the options, `--standalone` and `--version`: a standalone process neither restores nor writes the shared session (#455)
- `gnome-text-editor:src/editor-application.c` -> `src/application/mod.rs` -- the application and its command line: the kit opens the settings first, so a missing schema is said on the command line rather than aborting
- `gnome-text-editor:src/editor-application-actions.c` -> `src/application/mod.rs` -- the application's actions and the about dialog's credits: no diagnostic data, which held the user's name
- `gnome-text-editor:src/editor-session.c` -> `src/application/windows.rs` -- the window half of the session, the windows and pages made, files opened and the quit run: split from the session so that the `ViewModel` holds no widget (R4.2)
- own -> `src/consent.rs`
- `gnome-text-editor:src/editor-document.c` -> `src/document/imp.rs` -- `EditorDocument`'s instance, its file, draft, encoding and line ends: a gtk-rs subclass
- `gnome-text-editor:src/editor-document.c` -> `src/document/mod.rs` -- loading, saving and drafts: read through the document's own `GtkSourceFile` (#21), drafts written by the document and readable by their owner alone (#44, #45, #94)
- `gnome-text-editor:src/editor-buffer-monitor.c` -> `src/document/mod.rs` -- the watch for changes of the file: part of the document, which asks the file again before a save writes
- own -> `src/drafts.rs`
- `gnome-text-editor:src/editor-encoding-dialog.c` -> `src/encoding_dialog/imp.rs` -- the dialog's instance: a gtk-rs subclass
- `gnome-text-editor:src/editor-encoding-dialog.c` -> `src/encoding_dialog/mod.rs` -- the dialog and its search: the mark follows the document's character set (#873), the search folded by the desktop's one folding (decision 0205)
- `gnome-text-editor:src/editor-encoding-model.c` -> `src/encoding_dialog/mod.rs` -- the encodings listed: ordered as the person's language sorts their names, where upstream compared bytes
- `gnome-text-editor:src/editor-encoding-row.c` -> `src/encoding_dialog/row/imp.rs` -- the row's instance: a gtk-rs subclass
- `gnome-text-editor:src/editor-encoding-row.c` -> `src/encoding_dialog/row/mod.rs` -- an encoding's name, character set and mark: kept as upstream shows them
- own -> `src/file_actions.rs` -- the actions installed apps offer on the file shown (decision 0329)
- own -> `src/folder_pane/directory.rs` -- the folder pane, new in the port (roadmap M12.22)
- own -> `src/folder_pane/imp.rs` -- the folder pane, new in the port (roadmap M12.22)
- own -> `src/folder_pane/listing.rs` -- a directory followed by a file monitor, in place of `GtkDirectoryList`
- own -> `src/folder_pane/mod.rs` -- the folder pane, new in the port (roadmap M12.22)
- own -> `src/journal.rs`
- own -> `src/keeping.rs`
- `gnome-text-editor:src/shortcuts-dialog.ui` -> `src/keys.rs` -- the shortcuts dialog's sections and titles: one table the keys are set and the kit's dialog is built from (R7.3)
- `gnome-text-editor:src/editor-window.c` -> `src/keys.rs` -- the window's accelerators: in the one table (R7.3)
- `gnome-text-editor:src/editor-page.c` -> `src/keys.rs` -- the page's bindings: in the one table, bound to the page's class (R7.3)
- `gnome-text-editor:src/editor-source-view.c` -> `src/keys.rs` -- the view's bindings: in the one table, `Ctrl+Shift+A` taken before `GtkTextView`'s own (#623)
- `gnome-text-editor:src/editor-language-dialog.c` -> `src/language_dialog/imp.rs` -- the dialog's instance: a gtk-rs subclass
- `gnome-text-editor:src/editor-language-dialog.c` -> `src/language_dialog/mod.rs` -- the dialog and its recent languages: Enter chooses the first row shown, the recent ones included, and only a person's choice is remembered
- `gnome-text-editor:src/editor-window-actions.c` -> `src/language_dialog/mod.rs` -- `editor_window_actions_change_language_cb`, which opens it: kept as upstream opens it
- `gnome-text-editor:src/editor-language-dialog.c` -> `src/language_dialog/query.rs` -- `editor_language_dialog_filter`, the search's pattern: folded by the desktop's one folding where upstream lowers (decision 0205)
- `gnome-text-editor:src/editor-language-row.c` -> `src/language_dialog/query.rs` -- `_editor_language_row_match`: a row's identifier and name folded alike (decision 0205)
- `gnome-text-editor:src/editor-language-row.c` -> `src/language_dialog/row/imp.rs` -- the row's instance: a gtk-rs subclass
- `gnome-text-editor:src/editor-language-row.c` -> `src/language_dialog/row/mod.rs` -- a language's name and mark: kept as upstream shows them
- own -> `src/lib.rs` -- the crate's modules
- own -> `src/main.rs` -- the program's entry, which runs the application
- `gnome-text-editor:src/shortcuts-dialog.ui` -> `src/messages.rs` -- the shortcuts dialog's headings and titles, upstream's msgids and contexts: the desktop's one message type (CONTRIBUTING §5d rule 28)
- `gnome-text-editor:src/editor-open-popover.c` -> `src/open_popover/imp.rs` -- the popover's instance: a gtk-rs subclass
- `gnome-text-editor:src/editor-open-popover.c` -> `src/open_popover/mod.rs` -- the popover, its search and its keys: "No Results Found" where a search finds nothing, the matches highlighted
- `gnome-text-editor:src/editor-search-model.c` -> `src/open_popover/mod.rs` -- the ranked documents set in one change: the ranking the model crate's (`search::ranked`)
- `gnome-text-editor:src/editor-page-actions.c` -> `src/page/actions.rs` -- the page's actions: one group of the page's own, which the window inserts for its visible page
- `gnome-text-editor:src/editor-window-actions.c` -> `src/page/actions.rs` -- the `page.*` actions upstream's window installs for its visible page: the page's own group in their place
- own -> `src/page/autosave.rs` -- a document saved to its file by itself, new in the port (roadmap M12.22)
- `gnome-text-editor:src/editor-page.c` -> `src/page/imp.rs` -- the page's instance, its template and properties: a gtk-rs subclass
- `gnome-text-editor:src/editor-page-actions.c` -> `src/page/imp.rs` -- its actions: the page's own group
- `gnome-text-editor:src/editor-info-bar.c` -> `src/page/imp.rs` -- the info bar's parts: a revealer around a stack, in place of the deprecated `GtkInfoBar` (R5.5)
- `gnome-text-editor:src/editor-page.c` -> `src/page/mod.rs` -- one tab, saving, discarding and reading again: the page a view of its document and its settings
- `gnome-text-editor:src/editor-info-bar.c` -> `src/page/mod.rs` -- the info bar's states: one page of a stack each, in place of the deprecated `GtkInfoBar` (R5.5)
- `gnome-text-editor:src/editor-page-settings.c` -> `src/page_settings.rs` -- the page's settings as a `GObject`: the layering is the model's, and writing a property sets the person's choice for the page
- `gnome-text-editor:src/editor-page-gsettings.c` -> `src/page_settings.rs` -- the preferences bound in: the last layer of the model's resolution
- `gnome-text-editor:src/editor-position-label.c` -> `src/position_label/imp.rs` -- the label's instance: a gtk-rs subclass
- `gnome-text-editor:src/editor-position-label.c` -> `src/position_label/mod.rs` -- the label: kept as upstream shows it
- `gnome-text-editor:src/editor-utils.c` -> `src/position_label/mod.rs` -- `_editor_widget_hide_with_fade_delay`: the kit's fade out, which follows the desktop's choice to reduce animation (R20.6)
- `gnome-text-editor:src/editor-preferences-dialog.c` -> `src/preferences/imp.rs` -- the dialog's instance: a gtk-rs subclass
- `gnome-text-editor:src/editor-preferences-dialog.c` -> `src/preferences/mod.rs` -- the preferences: libadwaita's rows bound to the settings, the scheme chooser and the grid dropped, the custom font's switch named (#79)
- `gnome-text-editor:src/editor-utils.c` -> `src/preferences/mod.rs` -- `_editor_font_description_to_css`: a font's style, stretches and fractional sizes written as CSS spells them, each family quoted
- `gnome-text-editor:src/editor-print-operation.c` -> `src/print/mod.rs` -- printing through GtkSourceView's compositor: run without blocking, the text copied when printing begins (#100), the header literal (#97), a failure said
- `gnome-text-editor:src/editor-page.c` -> `src/print/mod.rs` -- `_editor_page_print`: kept as upstream starts it
- own -> `src/print/preview.rs` -- the program's own print preview, where upstream left it to GTK's external program (R22.16)
- `gnome-text-editor:src/editor-properties.c` -> `src/properties/imp.rs` -- the properties' instance: a gtk-rs subclass
- `gnome-text-editor:src/editor-properties.c` -> `src/properties/mod.rs` -- the visible page's properties: the indentation written to the page's settings, one adjustment for each width
- `gnome-text-editor:src/editor-properties-panel.c` -> `src/properties/mod.rs` -- what the panel edits: bound to the page shown
- `gnome-text-editor:src/editor-indent-model.c` -> `src/properties/mod.rs` -- the indentation's choices: a list of translated names
- `gnome-text-editor:src/editor-newline-model.c` -> `src/properties/mod.rs` -- the line ends' choices: a list of translated names
- `gnome-text-editor:src/editor-properties-panel.c` -> `src/properties/panel/imp.rs` -- the panel's instance: a gtk-rs subclass
- `gnome-text-editor:src/editor-properties-panel.c` -> `src/properties/panel/mod.rs` -- the panel: its location row through the desktop kit's `file_manager`, a failure said in an alert
- `gnome-text-editor:src/editor-document-statistics.c` -> `src/properties/statistics/imp.rs` -- the statistics' instance: a gtk-rs subclass
- `gnome-text-editor:src/editor-document-statistics.c` -> `src/properties/statistics/mod.rs` -- the counts kept current on GIO's pool: the counting the model's, a document counted only while the panel shows it
- `gnome-text-editor:src/editor-sidebar-item.c` -> `src/recent/imp.rs` -- the item's instance: a gtk-rs subclass
- `gnome-text-editor:src/editor-sidebar-item.c` -> `src/recent/mod.rs` -- a recent document as a `ViewModel`: when it was used handed in by the session and shown, no portal asked
- `gnome-text-editor:src/editor-utils.c` -> `src/recent/mod.rs` -- `_editor_date_time_format`, the age: calendar days in local time, "Today" for earlier the same day
- `gnome-text-editor:src/editor-sidebar-row.c` -> `src/recent_row/imp.rs` -- the row's instance: a gtk-rs subclass
- `gnome-text-editor:src/editor-sidebar-row.c` -> `src/recent_row/mod.rs` -- a recent document's row: bound to its item in the template, the age shown
- own -> `src/resources.rs` -- the program's GResource of language definitions and upstream's printing scheme (decision 0109)
- `gnome-text-editor:src/editor-save-changes-dialog.c` -> `src/save_changes.rs` -- the question before closing: a draft saved under a name no file holds (#113), the home folder where no Documents folder is configured (#29), a failed save stopping the closing (#30)
- `gnome-text-editor:src/editor-search-entry.c` -> `src/search_bar/entry/imp.rs` -- the entry's instance: a gtk-rs subclass
- `gnome-text-editor:src/editor-search-entry.c` -> `src/search_bar/entry/mod.rs` -- the entry and its count: "0 of 0" said in text and by the `Invalid` state, not by colour alone (R11.3)
- `gnome-text-editor:src/editor-search-bar.c` -> `src/search_bar/imp.rs` -- the bar's instance: a gtk-rs subclass
- `gnome-text-editor:src/editor-search-bar.c` -> `src/search_bar/mod.rs` -- search and replace: moves once the buffer is scanned (#60), the tag cleared only where it lies (#58), the selection escaped (#54), its handlers the search's (#61)
- `gnome-text-editor:src/editor-session.c` -> `src/session/imp.rs` -- the session's instance: a gtk-rs subclass
- `gnome-text-editor:src/editor-session.c` -> `src/session/mod.rs` -- documents, drafts and recent documents, without the windows: one JSON file in place of four stores, a file that cannot be read set aside
- own -> `src/session/window_state/imp.rs` -- what the session knows of one window, new in the port (upstream read its windows)
- own -> `src/session/window_state/mod.rs` -- what the session knows of one window, new in the port (upstream read its windows)
- `gnome-text-editor:data/org.gnome.TextEditor.gschema.xml` -> `src/settings.rs` -- the schema's identifier and keys: string keys with a list of choices as enumerations (R8.1)
- `gnome-text-editor:src/editor-source-map.c` -> `src/source_map/imp.rs` -- the map's instance: a gtk-rs subclass
- `gnome-text-editor:src/editor-source-map.c` -> `src/source_map/mod.rs` -- the map and its background: one buffer followed at a time, a scheme without a text background leaving the map's own
- `gnome-text-editor:src/editor-source-view.c` -> `src/source_view/imp.rs` -- the view's instance: a gtk-rs subclass
- `gnome-text-editor:src/editor-source-view.c` -> `src/source_view/mod.rs` -- the view, its zoom, font and line actions: the font a rule of the display's stylesheet in place of the deprecated style context (R5.5), the zoom bounded and counted from the font shown
- `gnome-text-editor:src/editor-source-iter.c` -> `src/source_view/mod.rs` -- the word selection: from at most `WORD_REACH` characters on each side (#742)
- `gnome-text-editor:src/editor-page.c` -> `src/source_view/mod.rs` -- the white space drawn: kept as upstream draws it
- `gnome-text-editor:src/editor-page-vim.c` -> `src/source_view/mod.rs` -- the Vim input method's set-up: kept as upstream sets it up
- `gnome-text-editor:src/editor-utils.c` -> `src/source_view/mod.rs` -- the font's CSS: a style, stretches and fractional sizes written as CSS spells them
- `gnome-text-editor:src/editor-statusbar.c` -> `src/statusbar/imp.rs` -- the bar's instance: a gtk-rs subclass
- `gnome-text-editor:src/editor-statusbar.c` -> `src/statusbar/mod.rs` -- Vim's command line, the selection and the position: empty while the document loads
- `gnome-text-editor:src/editor-application.c` -> `src/style.rs` -- the style followed: the desktop's style chooses Adwaita or Adwaita-dark, no app sets its own colours (R23.2, R23.10)
- `gnome-text-editor:src/editor-page-settings.c` -> `src/style.rs` -- the system's monospace font: libadwaita's, asked of no bus (#92)
- `gnome-text-editor:src/editor-window-actions.c` -> `src/window/actions.rs` -- the window's actions: found before the visible page's own group
- `gnome-text-editor:src/editor-window.c` -> `src/window/actions.rs` -- the actions the window installs itself: found before the visible page's own group
- `gnome-text-editor:src/editor-window.c` -> `src/window/imp.rs` -- the window's instance and its close: a gtk-rs subclass
- `gnome-text-editor:src/editor-window.c` -> `src/window/mod.rs` -- the window, its tabs and panes: the kit's utility panes, `AdwTabButton` and `AdwTabOverview` below the narrow width
- `gnome-text-editor:src/editor-window-actions.c` -> `src/window/mod.rs` -- what the window's actions do to its pages: the session owns the documents, the window shows them
- `gnome-text-editor:src/editor-window-dnd.c` -> `src/window/mod.rs` -- files dropped on the window: kept as upstream opens them
- own -> `src/worker.rs` -- work on GIO's pool, and the program's own files replaced whole
