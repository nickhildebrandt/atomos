# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| file-roller | git+https://gitlab.gnome.org/GNOME/file-roller | 44.8 | 44.8 | GPL-2.0-or-later |

This crate, the Archive Manager of the atomos Desktop, is a port of
**File Roller** (<https://apps.gnome.org/FileRoller/>, repository
<https://gitlab.gnome.org/GNOME/file-roller>) to Rust. GNOME is named here
as the origin only; the product is "Archive Manager" of the atomos Desktop.

It takes upstream's application in `src/*.c` -- the window, its actions,
the dialogs (extract, add, delete, new archive, rename, overwrite,
properties, errors), the command line and the batch operations -- ported to
Rust in `src/`; the archive engine went to the sibling crate
`atomos-archive-manager-model`, and the reading of an archive to the helper
`atomos-archive-reader`, each of which carries its own `ATTRIBUTION.md`.
Beside the code it takes the interface definitions, `src/ui/*.ui` and the
menus of `src/ui/menus.ui` and `src/ui/gears-menu.ui`, rewritten for GTK 4
and libadwaita in `data/ui/`; the app icons `org.gnome.FileRoller.svg` and
`org.gnome.FileRoller-symbolic.svg` under `data/icons/`; the settings schema
(the keys kept), the desktop entry and the AppStream metainfo, in `data/`;
and upstream's translations, `po/*.po`, whose messages this crate's `po/`
keeps by (context, msgid). The porting record is
`docs/desktop/ports/file-roller.md`.

## Licence

File Roller is licensed GPL-2.0-or-later (`COPYING`, `meson.build`). This
crate takes it under the GPL's "or any later version" as GPL-3.0-or-later,
the licence of every crate of the atomos Desktop (decision 0103); the text
is in `LICENSES/GPL-3.0-or-later.txt`.

### Authors, as upstream lists them

- Developer (the about dialog, `src/fr-application-menu.c`): Paolo
  Bacchilega; the contributors `AUTHORS` names.
- Documenters (the same dialog): Alexander Kirillov, Breda McColgan.
- Copyright holder named in the headers of `src/*.c` and `src/*.h`: the Free
  Software Foundation, Inc. (2001-2023); the about dialog states the whole
  as "© 2001–2023 Free Software Foundation, Inc.".
- The AppStream metainfo: Richard Hughes and Paolo Bacchilega (2014).
- The application icons: the GNOME Design Team, as the metadata of both
  icons names it.
- The translations: the translators named in the header of each upstream
  `po/*.po`.

### Files under another licence than the crate's

- `data/de.ts13.atomos.ArchiveManager.metainfo.xml.in`: CC0-1.0, as
  upstream's `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).
- `data/icons/hicolor/scalable/apps/de.ts13.atomos.ArchiveManager.svg` and
  `data/icons/hicolor/symbolic/apps/de.ts13.atomos.ArchiveManager-symbolic.svg`:
  CC-BY-SA-4.0, as the Creative Commons metadata inside each file declares;
  the files are taken unchanged but for their names. Creative Commons
  declares CC-BY-SA-4.0 one-way compatible with the GPL, version 3, alone,
  so the program they ship with is conveyed under GPL-3.0-only (CONTRIBUTING
  §11); the deps stage does not compute the licence of a file inside a
  crate yet, so this file says it.

## What atomos changed

- The program runs no archiver program and has no back end to choose: the
  engine reads and writes a fixed set of types, the same on every machine,
  and a confined helper of its own reads every archive (decisions 0114 and
  0139).
- The window is laid out as the desktop's apps of locations are: the
  archive's folders in the kit's sidebar, its files in a `GtkColumnView`,
  the kit's path bar, which becomes the search, its View Options and its
  operations indicator, where upstream had a location bar, a tree sidebar,
  a search bar and a progress dialog (the rulebook, R23.1, R23.4, R23.5).
- Every operation runs off the main thread with Cancel in the operations
  indicator; nothing blocks the window, and closing it stops only the work
  of its view.
- The dialogs are `AdwDialog`s and `AdwAlertDialog`s; folders and files are
  chosen by `GtkFileDialog`, where upstream had a file chooser with an
  options widget and a file browser of its own (the porting record, D10,
  D11).
- Results are toasts, where upstream asked in dialogs; a failure reaches the
  journal whole and the person as an alert with upstream's heading and the
  reason in words (the rulebook, R13).
- One process serves every launch, reached by its name on the session bus
  (decision 0239); the window's size and whether it is maximised are the
  compositor's to keep (decision 0361).
- The keys are one table, from which the accelerators and the kit's
  shortcuts dialog are both built (the rulebook, R7.3).
- A member opened in an application is extracted into a folder of its own,
  readable by its owner alone, and held to a regular file first (upstream
  issue 282).

## Not taken

- `file-roller:src/dlg-ask-password.c` -- encryption and passwords: atomos writes no encrypted archive yet and lists an encrypted ZIP entry with its data refused (the porting record, D3).
- `file-roller:src/dlg-password.c` -- the archive's password, with the encryption it served (D3).
- `file-roller:src/ui/password.ui` -- the password dialog, with the encryption it served (D3).
- `file-roller:src/ui/ask-password.ui` -- the password question, with the encryption it served (D3).
- `file-roller:src/dlg-update.c` -- updating an archive after an opened member was edited: a member opened is a copy of its own, never written back (D7).
- `file-roller:src/ui/update.ui` -- the update dialog, with the updating it served (D7).
- `file-roller:src/dlg-package-installer.c` -- the PackageKit installer of missing archivers: the engine runs no program, so there is nothing to install.
- `file-roller:src/fr-file-selector-dialog.c` -- the add dialog's own file browser: `GtkFileDialog` (D11).
- `file-roller:src/ui/file-selector.ui` -- the add dialog's own file browser: `GtkFileDialog` (D11).
- `file-roller:src/ui/add-dialog-options.ui` -- the add dialog's option sets: `GtkFileDialog` (D11).
- `file-roller:src/ui/add-options.ui` -- the add dialog's option sets: `GtkFileDialog` (D11).
- `file-roller:src/dlg-open-with.c` -- the `GtkAppChooserDialog`: `GtkFileLauncher` with `always-ask` instead.
- `file-roller:src/gtk-utils.c` -- `_gtk_dialog_run` and the error dialogs: `adw::AlertDialog` and the journal instead (decision 0256).
- `file-roller:src/ui/progress-dialog.ui` -- the progress dialog: the kit's operations indicator, each operation with Cancel (the rulebook, R23.5; decision 0140).
- `file-roller:src/ui/request-dialog.ui` -- the question dialog: `adw::AlertDialog`.
- `file-roller:src/fr-location-bar.c` -- the location bar: the kit's path bar in the content header (M12.18).
- `file-roller:src/fr-location-button.c` -- the folder button: `GtkFileDialog` for folders.
- `file-roller:src/ui/app.css` -- its classes: the one the port's templates used, `locationbar`, went with the location bar into the kit's path bar; `data/style.css` holds no rule.
- `file-roller:src/rar-utils.c` -- RAR's program helpers: RAR is not served (D2), and atomos runs no archiver program (the rulebook, R22.16).
- `file-roller:src/java-utils.c` -- `.jar` package-path rewriting: Java archives are read and extracted, not changed (D1).
- `file-roller:src/test-server.c` -- the D-Bus service `org.gnome.ArchiveManager1` and its test: R14.2's GDBus amendment is pending, and Nautilus, its client, is not on the atomos Desktop.
- `file-roller:nautilus/` -- the Nautilus extension: Nautilus is not part of the atomos Desktop.
- `file-roller:help/` -- the Mallard help pages: Help opens this app's page of the manual installed on the machine (the rulebook, R23.11).

## Files

- own -> `src/answer.rs` -- a dialog's answer awaited, as `adw::AlertDialog::choose` is
- `file-roller:src/fr-application.c` -> `src/application.rs` -- the application, its options and its windows, `--service` left out: one process reached on the session bus serves every launch, decision 0239
- `file-roller:src/fr-application-menu.c` -> `src/application.rs` -- the application's actions beyond the kit's, the about dialog the kit's: the rulebook, R23.12
- `file-roller:src/main.c` -> `src/application.rs` -- the program's start, the settings opened by the kit: a missing schema is said on the command line rather than GLib aborting
- `file-roller:src/fr-application.c` -> `src/batch.rs` -- `fr_application_command_line`'s batch operations, run in a process apart: a batch ends the process with its work
- `file-roller:src/fr-window.c` -> `src/batch.rs` -- the `fr_window_batch__*` functions, a failure said in the window, which stays open: the person must read it
- `file-roller:src/dlg-batch-add.c` -> `src/batch.rs` -- the archive's name and folder for `--add`, made at home where the folder cannot be written: as upstream, so that `--add` behaves as it did
- `file-roller:README_COMMANDLINE` -> `src/batch.rs` -- the options, kept but for `--service`: the D-Bus service is not ported
- own -> `src/clock.rs` -- the engine's clock in the local time zone, as GLib knows it
- `file-roller:src/dlg-delete.c` -> `src/delete_dialog/imp.rs` -- the delete dialog's subclass, its template's children: GTK 4's template subclass
- `file-roller:src/ui/delete.ui` -> `src/delete_dialog/imp.rs` -- the children of the template rewritten from it: GTK 4 and libadwaita
- `file-roller:src/dlg-delete.c` -> `src/delete_dialog/mod.rs` -- all, selected or a pattern, the selected chosen where there are any and Delete the default only then: upstream issue 130
- `file-roller:src/ui/delete.ui` -> `src/delete_dialog/mod.rs` -- the dialog's rows, an `AdwDialog`: GTK 4 and libadwaita
- `file-roller:src/dlg-extract.c` -> `src/extract_dialog/imp.rs` -- the extract dialog's subclass, its template's children: GTK 4's template subclass
- `file-roller:src/ui/extract-dialog-options.ui` -> `src/extract_dialog/imp.rs` -- the children of the template rewritten from it: GTK 4 and libadwaita
- `file-roller:src/dlg-extract.c` -> `src/extract_dialog/mod.rs` -- where to, which entries and how, the folder a row that opens `GtkFileDialog`: GTK 4.10 deprecated `GtkFileChooserDialog`, the porting record's D10
- `file-roller:src/ui/extract-dialog-options.ui` -> `src/extract_dialog/mod.rs` -- the options, the dialog's own rather than a chooser's extra widget: the porting record's D10
- `file-roller:src/fr-window.c` -> `src/item/imp.rs` -- the row object's subclass and properties: a list model's item in place of a `GtkListStore` row, GTK 4
- `file-roller:src/fr-window.c` -> `src/item/mod.rs` -- what a row's columns show of an `FrFileData`: a list model's item in place of a `GtkListStore` row, GTK 4
- own -> `src/journal.rs`
- `file-roller:src/fr-application-menu.c` -> `src/keys.rs` -- the application's accelerators, in one table: the rulebook, R7.3
- `file-roller:src/fr-window-actions-entries.h` -> `src/keys.rs` -- the window's accelerators, in the same table: the rulebook, R7.3
- `file-roller:src/ui/help-overlay.ui` -> `src/keys.rs` -- the shortcuts window's sections and titles, the kit's shortcuts dialog built of the table: the rulebook, R7.3 and R23.9
- own -> `src/lib.rs` -- the crate's root, a library so that the window tests build the same widgets
- own -> `src/main.rs` -- the program, which runs `application::run`
- `file-roller:src/ui/help-overlay.ui` -> `src/messages.rs` -- the shortcuts' titles, untranslated, in one place: one way a message is translated
- `file-roller:src/fr-error.c` -> `src/messages.rs` -- the engine's errors worded in upstream's words, the engine's errors typed values: the porting record, 1.2
- `file-roller:src/fr-new-archive-dialog.c` -> `src/new_archive/imp.rs` -- the new archive dialog's subclass, its template's children: GTK 4's template subclass
- `file-roller:src/ui/new-archive-dialog.ui` -> `src/new_archive/imp.rs` -- the children of the template rewritten from it, without encryption and volumes: the porting record, D3 and D4
- `file-roller:src/fr-new-archive-dialog.c` -> `src/new_archive/mod.rs` -- name, extension and folder, a folder that cannot be written said at once: encryption and volumes left out, D3 and D4
- `file-roller:src/ui/new-archive-dialog.ui` -> `src/new_archive/mod.rs` -- the dialog's rows, an `AdwDialog`: GTK 4 and libadwaita
- `file-roller:src/dlg-prop.c` -> `src/properties/imp.rs` -- the properties dialog's subclass, its template's children: GTK 4's template subclass
- `file-roller:src/ui/properties.ui` -> `src/properties/imp.rs` -- the children of the template rewritten from it: GTK 4 and libadwaita
- `file-roller:src/dlg-prop.c` -> `src/properties/mod.rs` -- the archive's properties, the date in the locale's form: upstream issue 74
- `file-roller:src/ui/properties.ui` -> `src/properties/mod.rs` -- the dialog's rows, an `AdwDialog`: GTK 4 and libadwaita
- `file-roller:src/fr-window.c` -> `src/session/imp.rs` -- `FrWindow`'s state as the view model's properties: the rulebook, R4
- `file-roller:src/fr-archive.c` -> `src/session/imp.rs` -- the archive held and its work as properties: the rulebook, R4
- `file-roller:src/fr-window.c` -> `src/session/mod.rs` -- the archive a window shows, its folder, history and rows, as a view model: the rulebook, R4
- `file-roller:src/fr-archive.c` -> `src/session/mod.rs` -- the asynchronous operations, each off the main thread with a control and Cancel: the porting record's F39, the rulebook's R23.5
- `file-roller:data/org.gnome.FileRoller.gschema.xml` -> `src/settings.rs` -- the keys and enumerations kept, five schemas made one, the window's size left out: the porting record, 4; decision 0361
- `file-roller:src/preferences.c` -> `src/settings.rs` -- the settings' keys, as constants: one schema read by its nick
- `file-roller:src/fr-window-actions-entries.h` -> `src/window/actions.rs` -- the window's actions, those dropped with cut, copy, paste and passwords left out: D3 and D8
- `file-roller:src/fr-window-actions-callbacks.c` -> `src/window/actions.rs` -- what each action does and when it can act, nothing that changes a read-only archive offered: upstream issue 187
- `file-roller:src/fr-window.c` -> `src/window/imp.rs` -- `FrWindow` as a template's subclass, where upstream built the window in code: GTK 4's templates
- `file-roller:src/fr-window-actions-entries.h` -> `src/window/imp.rs` -- the window's actions installed on the class: GTK 4's class actions
- `file-roller:src/fr-window.c` -> `src/window/mod.rs` -- the window: the list, its columns and sort, the folder view, search, the breakpoints: laid out as the desktop's apps of locations, the rulebook's R23.1, R23.4 and R23.5
- `file-roller:src/fr-places-sidebar.c` -> `src/window/mod.rs` -- the folders beside the list, as the kit's sidebar's sections, the archive's top folders alone: the kit's sidebar, K9 and R2.3
- `file-roller:src/fr-window.c` -> `src/window/operations.rs` -- each operation's flow, its questions and its end said in a toast: the rulebook, R13 and R23.5
- `file-roller:src/open-file.c` -> `src/window/operations.rs` -- a member opened in an application, extracted into a folder of its own and held to a regular file first: upstream issue 282, the porting record's F4
