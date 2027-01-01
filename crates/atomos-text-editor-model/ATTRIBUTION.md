# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-text-editor | git+https://gitlab.gnome.org/GNOME/gnome-text-editor | 51.0 | 51.0 | GPL-3.0-or-later |

This crate, the model of the Text Editor of the atomos Desktop, ports the
parts of **GNOME Text Editor** (repository
<https://gitlab.gnome.org/GNOME/gnome-text-editor>) that need no toolkit to
Rust, and replaces the C library libeditorconfig that upstream links. GNOME
is named here as the origin only; the product is "Text Editor" of the atomos
Desktop.

## Licence

GNOME Text Editor is licensed GPL-3.0-or-later (`COPYING`, `meson.build`).
This crate is GPL-3.0-or-later accordingly; the text is in
`LICENSES/GPL-3.0-or-later.txt`.

`src/modelines/modeline-parser.c` is licensed GPL-2.0-or-later, which its
"or later" lets this port carry under GPL-3.0-or-later.

Two parts are ported from libraries upstream links, each licensed
LGPL-2.1-or-later, which lets a port carry them under the GPL (LGPL-2.1
section 3):

- Pango's word starts and ends, `default_break` (`pango/break.c`) ->
  `statistics`.
- GLib's path joining, `g_build_path_va` (`glib/gfileutils.c`) -> `path`.

The table of `statistics::categories` is generated from GLib 2.84's
answers for every character (`g_unichar_type`, `glib/guniprop.c`), which
are Unicode 16.0's character data; the program that generates it stands in
its module's documentation.

### Copyright lines of the files ported

The copyright line of each upstream file's header, as upstream writes it:

- `src/editor-application.c` and `src/main.c`: Copyright 2020 Christian
  Hergert.
- `src/editor-page-actions.c`: Copyright 2020 Christian Hergert.
- `src/defaults/editor-page-defaults.c`: Copyright 2020 Christian Hergert.
- `src/editor-page-settings.c`, `src/editor-page-gsettings.c` and
  `src/editor-page-settings-provider.h`: Copyright 2020 Christian Hergert.
- `src/modelines/modeline-parser.c`: Copyright 2005-2007 - Steve
  Frécinaux; `src/modelines/editor-modeline-settings-provider.c`:
  Copyright 2020 Christian Hergert.
- `src/editorconfig/editor-page-editorconfig.c`: Copyright 2020 Christian
  Hergert.
- `src/editor-document.c`: Copyright 2020-2023 Christian Hergert.
- `src/editor-session.c`: Copyright 2020 Christian Hergert;
  `src/editor-sidebar-model.c`: Copyright 2020-2023 Christian Hergert;
  `src/editor-sidebar-item.c`: Copyright 2020 Christian Hergert.
- `src/editor-search-model.c`: Copyright 2025 Christian Hergert.
- `src/editor-path.c`: Copyright 2020 Christian Hergert.
- `src/editor-document-statistics.c`: Copyright 2025 Christian Hergert;
  `src/line-reader-private.h`: Copyright 2015-2023 Christian Hergert.

### Files under another licence than the crate's

- `tests/fixtures/editorconfig/core/`: the EditorConfig core test suite,
  BSD-2-Clause, its licence beside it in `LICENSE.txt`.
  `tests/editorconfig.rs` runs it
  (<https://github.com/editorconfig/editorconfig-core-test>, commit
  `895b3a65`; Copyright (c) 2011-2018 EditorConfig Team), its cases kept in
  `tests/fixtures/editorconfig/core/` and listed in
  `tests/fixtures/editorconfig/core.tsv`.

## What atomos changed

- libeditorconfig's C code is not taken: the crate reads `.editorconfig`
  files itself, after the EditorConfig specification 0.17.2
  (<https://spec.editorconfig.org/>, its repository at commit `f5805131`),
  in `editorconfig` and `editorconfig::glob`, held to the EditorConfig core
  test suite.
- The session is one JSON document (`session`), in place of upstream's
  `GVariant` file `session.gvariant`, its `recently-used.xbel` and the GIO
  metadata kept beside them; no compatibility with upstream's files is kept.
- The open popover's search matches by the desktop's one matching,
  `atomos-matching` (Apache-2.0, atomos's own; decision 0205), in place of
  GtkSourceView's fuzzy match and GLib's case folding; only upstream's two
  keywords and its stable order are taken, into `search`.
- The `gitignore` module is atomos's own, written from the gitignore(5)
  manual page of Git 2.47 and from the behaviour of `git check-ignore`,
  which the tests ask as their oracle; Git's own matching (`dir.c`,
  `wildmatch.c`, GPL-2.0-only) is not taken, nor any Git code (the owner:
  "no Git at all").
- Every input is bounded and every value typed: a width, an indent and a
  margin cannot be held outside the range GtkSourceView takes, and a
  session's words refuse what they may not hold.
- The editing of whole lines (`editing`) is new: duplicating the lines a
  selection touches, and trimming the blanks lines end in.
- Upstream has no test suite of its own. The tests hold the modules to
  upstream's behaviour, read from its code; oracle tests hold them to
  Debian's GLib and Pango themselves.

## Not taken

None.

## Files

- `gnome-text-editor:src/editor-application.c` -> `src/arguments.rs` -- `editor_application_command_line`'s files and positions, a position belonging to the file before it or after it: upstream opened `+12 file` as a file named `+12` (#810)
- `gnome-text-editor:src/main.c` -> `src/arguments.rs` -- `check_early_opts`, whether standard input is read into a document: kept as upstream decides it
- own -> `src/command_line.rs`
- `gnome-text-editor:src/defaults/editor-page-defaults.c` -> `src/defaults.rs` -- the table of a language's defaults, row for row, its values typed: a width outside GtkSourceView's range cannot be held
- own -> `src/editing.rs` -- duplicating whole lines and trimming trailing blanks, the owner's (roadmap M12.22)
- own -> `src/editorconfig/glob.rs` -- a section name's glob, written after the EditorConfig specification in place of libeditorconfig's matcher
- `gnome-text-editor:src/editorconfig/editor-page-editorconfig.c` -> `src/editorconfig/mod.rs` -- the properties of an `.editorconfig` turned into a page's settings, the files read without blocking: the program reads them on a thread of its own and may cancel
- `gnome-text-editor:src/editorconfig/editorconfig-glib.c` -> `src/editorconfig/mod.rs` -- the lookup of the files above a document and the properties that apply to it, by a reader of the crate's own: libeditorconfig is replaced, every file bounded
- own -> `src/encoding/mod.rs`
- own -> `src/encoding/tables.rs`
- own -> `src/gitignore/mod.rs` -- the folder pane's `.gitignore` files, written from gitignore(5) with no Git code (the owner)
- own -> `src/gitignore/pattern.rs` -- one `.gitignore` pattern matched without backtracking, written from gitignore(5) with no Git code (the owner)
- own -> `src/keeping.rs`
- own -> `src/lib.rs` -- the crate's modules
- `gnome-text-editor:src/modelines/modeline-parser.c` -> `src/modeline.rs` -- Vim's, Emacs's and Kate's modelines and their options: every number bounded, Kate's `indent-width` used, Vim's `sw=0` read as Vim reads it, and a colon ending Vim's `set` form, each a defect of upstream's
- `gnome-text-editor:src/modelines/language-mappings` -> `src/modeline.rs` -- the editors' language names mapped to GtkSourceView's: kept as upstream maps them
- `gnome-text-editor:src/modelines/editor-modeline-settings-provider.c` -> `src/modeline.rs` -- the lines read and the settings answered: the answer is the document's alone, where upstream's provider kept an indent width a removed modeline had set
- `gnome-text-editor:src/editor-path.c` -> `src/path.rs` -- `_editor_path_collapse` and `_editor_path_expand`, with GLib's `g_build_filename` joining: `~` is expanded, and a home directory is a prefix only before a separator, so a collapsed path collapses to itself
- `gnome-text-editor:src/editor-page-actions.c` -> `src/position.rs` -- the go-to-line bar's `line:column`: every number bounded and the whole text read, where `sscanf` wrapped and stopped early
- `gnome-text-editor:src/editor-application.c` -> `src/position.rs` -- `parse_line_and_offset`, the command line's `+line:column`: a missing column is said as one, where upstream left it uninitialised
- `gnome-text-editor:src/editor-sidebar-item.c` -> `src/search.rs` -- an entry's two keywords and whether it matches: matched by the desktop's one matching in place of GLib's case folding and GtkSourceView's fuzzy match (decision 0205)
- `gnome-text-editor:src/editor-search-model.c` -> `src/search.rs` -- the matches best first, those alike in their order: one score for every list of the desktop (decision 0205)
- `gnome-text-editor:src/editor-session.c` -> `src/session/drafts.rs` -- the session's drafts, added, removed and found for a file: a list of the session's one JSON document in place of its `GVariant`
- `gnome-text-editor:src/editor-sidebar-model.c` -> `src/session/drafts.rs` -- a draft offered in the open popover without asking the file system: kept as upstream lists it
- `gnome-text-editor:src/editor-session.c` -> `src/session/history.rs` -- the documents opened, most recent first: kept in the session's file in place of `recently-used.xbel`, with five of upstream's defects mended
- `gnome-text-editor:src/editor-document.c` -> `src/session/history.rs` -- a document's cursor, language and spelling: kept with its visit in place of GIO's metadata, which only a gvfs daemon stored
- `gnome-text-editor:src/editor-document.c` -> `src/session/identifiers.rs` -- a draft's identifier and file: a type that refuses a path, where upstream's unchecked identifier could delete a file outside the drafts
- `gnome-text-editor:src/editor-session.c` -> `src/session/identifiers.rs` -- the words a session restores: each a type with its bound, where upstream trusted bare strings
- `gnome-text-editor:src/editor-session.c` -> `src/session/mod.rs` -- the windows, pages, drafts and recent documents kept between runs: one JSON document written atomically, in place of four stores
- `gnome-text-editor:src/editor-sidebar-model.c` -> `src/session/mod.rs` -- the order of the open popover: kept as upstream orders it
- `gnome-text-editor:src/editor-sidebar-item.c` -> `src/session/mod.rs` -- an entry of the open popover: made from the session's own records
- `gnome-text-editor:src/editor-document.c` -> `src/session/mod.rs` -- the drafts' and the metadata's handling: kept in the session's file in place of GIO's metadata
- `gnome-text-editor:src/editor-session.c` -> `src/session/windows.rs` -- `add_window_state` and `editor_session_restore_v1`, a window's pages: without its size and maximised state, which the compositor keeps (decision 0361)
- `gnome-text-editor:src/editor-document.c` -> `src/session/windows.rs` -- a page's draft as `editor_document_init` makes it: kept as upstream makes it
- `gnome-text-editor:src/editor-page-settings.c` -> `src/settings.rs` -- a page's settings and their resolution: every value typed and held to its range, a setting no layer answers taking the preference
- `gnome-text-editor:src/editor-page-settings-provider.h` -> `src/settings.rs` -- the providers' order and their answers: a layer whose every field may be left unanswered
- `gnome-text-editor:src/editor-page-gsettings.c` -> `src/settings.rs` -- the person's preferences as the last layer: they answer every setting, `implicit-trailing-newline` too
- own -> `src/statistics/categories.rs` -- the characters' classes, generated from GLib's own answers
- `gnome-text-editor:src/editor-document-statistics.c` -> `src/statistics/mod.rs` -- the counts of the properties panel: counted in one pass without Pango, a line's attributes no longer read by its bytes nor a CRLF counted as printable
- `gnome-text-editor:src/line-reader-private.h` -> `src/statistics/mod.rs` -- what a line is: kept as upstream's `LineReader` counts it
- `gnome-text-editor:src/editor-document.c` -> `src/title.rs` -- `editor_document_dup_title` and `_editor_document_suggest_filename`: the script classifier handed in by the program, so the model keeps the rule and the program the table
- own -> `src/weight.rs` -- what the large-file policy weighs of a text, its characters and its longest line, counted while it is read (measurement 0202)
