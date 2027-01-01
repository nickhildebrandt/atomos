// SPDX-License-Identifier: GPL-3.0-or-later

//! What the window's actions do to the archive: each asks what it needs --
//! a dialog, a file chooser, a question -- runs the engine through the
//! session, and says its end or its failure (File Roller 44.8's
//! `src/fr-window.c` operations and `src/dlg-*.c`). A failure reaches the
//! journal whole and the person as an alert with upstream's heading and the
//! reason in words (the rulebook, R13).

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use adw::prelude::*;
use atomos_archive::name::Name;
use atomos_archive_manager_model::control::Limits;
use atomos_archive_manager_model::destination::{Destination, Kind};
use atomos_archive_manager_model::error::Error;
use atomos_archive_manager_model::extraction::{self, Replace, Request};
use atomos_archive_manager_model::format;
use atomos_archive_manager_model::naming;
use atomos_archive_manager_model::reading::{self, Archive};
use atomos_archive_manager_model::sources;
use atomos_archive_manager_model::writing;
use atomos_desktop_kit::operations::Scope;
use atomos_desktop_kit::{file_manager, label};
use atomos_gettext::Message;
use atomos_journal::Priority;
use atomos_journal::message::archive_manager::{
    ARCHIVE_MANAGER_NOT_OPENED, ARCHIVE_MANAGER_OPERATION_FAILED,
};

use super::Window;
use crate::clock::Local;
use crate::delete_dialog::DeleteDialog;
use crate::extract_dialog::{ExtractChoice, ExtractDialog, Selection};
use crate::item::Item;
use crate::messages::{self, counted, filled, translated};
use crate::properties::Properties;
use crate::session::{Failure, Task, probe, probe_io};
use crate::settings::{self, CompressionLevel, keys};

/// Which entries a dialog chose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Which {
    /// Every entry.
    All,
    /// The rows selected, folders with what they hold.
    Selected,
    /// The entries whose names match the patterns.
    Pattern(String),
}

/// The positions of `archive` that `which` names in `window`; every
/// position for [`Which::All`].
#[must_use]
pub fn chosen(window: &Window, archive: &Archive, which: &Which) -> Vec<usize> {
    let session = window.session();
    match which {
        Which::All => archive.listing.all(),
        Which::Selected => {
            let paths: Vec<Name> = window.selected().iter().map(Item::path).collect();
            session.positions(&paths)
        }
        Which::Pattern(patterns) => archive
            .listing
            .entries()
            .iter()
            .filter(|entry| naming::matches_patterns(&entry.path.file_name(), patterns))
            .map(|entry| entry.position)
            .collect(),
    }
}

/// The name a person reads of a file.
fn display_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy()
        .into_owned()
}

/// The level new data is compressed at, as the settings say.
fn level(window: &Window) -> atomos_archive_manager_model::codec::Level {
    settings::enumerated::<CompressionLevel>(&window.settings(), keys::COMPRESSION_LEVEL).level()
}

/// Says a failure: whole in the journal, under what failed by its kind
/// (`journaled`); in words to the person under `heading`, filled with
/// `arguments` -- the archive's name, which the journal never holds. A
/// stopped operation is no failure.
pub fn failed(window: &Window, heading: Message, arguments: &[&str], failure: &Failure) {
    let body = match failure {
        Failure::Engine(Error::Cancelled) | Failure::Closed => return,
        Failure::Engine(error) => messages::failure(error),
        Failure::Panicked => translated(messages::OPERATION_FAILED),
    };
    atomos_journal::say(
        Priority::Warning,
        &ARCHIVE_MANAGER_OPERATION_FAILED,
        format_args!(
            "{}: {}",
            journaled(heading),
            atomos_desktop_kit::journal::said(failure)
        ),
    );
    alert(window, &filled(heading, arguments), &body);
}

/// What the journal says failed under `heading`: the heading's English
/// words where they name nothing, and words of their kind without the
/// archive's name where it fills them (CONTRIBUTING §12d, "No entry holds a
/// person's content"; REQ-SEC-250). A heading with a placeholder of
/// another's is said by the failure's kind alone.
fn journaled(heading: Message) -> &'static str {
    match heading {
        messages::COULD_NOT_OPEN => "Could not open an archive",
        messages::SAVING_FAILED => "Could not save an archive",
        named if named.identifier.contains('%') => "An operation on an archive failed",
        unnamed => unnamed.identifier,
    }
}

/// An alert with one response, closing it.
pub fn alert(window: &Window, heading: &str, body: &str) {
    let dialog = adw::AlertDialog::new(Some(heading), Some(body));
    label::add_responses(&dialog, &[("close", messages::CLOSE)], translated);
    dialog.present(Some(window));
}

/// Opens the archive at `path` in `window`.
pub fn open(window: &Window, path: &Path) {
    let path = path.to_owned();
    glib::spawn_future_local(glib::clone!(
        #[weak]
        window,
        async move {
            let name = display_name(&path);
            let result = window
                .session()
                .open(&path, &filled(messages::LOADING, &[&name]), &Name::root())
                .await;
            if let Err(failure) = result {
                failed(&window, messages::COULD_NOT_OPEN, &[&name], &failure);
            }
            window.update_actions();
        }
    ));
}

/// Reads the archive again, staying in the folder shown.
pub fn reload(window: &Window) {
    let session = window.session();
    let Some(path) = session.archive().map(|archive| archive.path.clone()) else {
        return;
    };
    let folder = session.folder();
    glib::spawn_future_local(glib::clone!(
        #[weak]
        window,
        async move {
            let name = display_name(&path);
            let result = window
                .session()
                .open(&path, &filled(messages::LOADING, &[&name]), &folder)
                .await;
            if let Err(failure) = result {
                failed(&window, messages::COULD_NOT_OPEN, &[&name], &failure);
            }
            window.update_actions();
        }
    ));
}

/// Asks where and what to extract, then extracts it: the selection where
/// there is one and the extract button was not pressed, where upstream
/// offered every file (its issue 315; the porting specification, F33).
pub fn extract(window: &Window, all_by_default: bool) {
    let session = window.session();
    let Some(archive) = session.archive() else {
        return;
    };
    let settings = window.settings();
    let selection = if window.selected().is_empty() {
        Selection::Absent
    } else if all_by_default {
        Selection::Offered
    } else {
        Selection::Chosen
    };
    let folder = archive
        .path
        .parent()
        .map_or_else(PathBuf::new, Path::to_path_buf);
    let dialog = ExtractDialog::new(&folder, selection, &settings);
    let asked = dialog.choose(window);
    let window = window.clone();
    glib::spawn_future_local(async move {
        let Some(choice) = asked.await else {
            return;
        };
        let settings = window.settings();
        let _ = settings.set_boolean(keys::RECREATE_FOLDERS, choice.keep_structure);
        let _ = settings.set_boolean(keys::SKIP_NEWER, choice.skip_newer);
        let Some(request) = requested(&window, &archive, &choice) else {
            return;
        };
        if extract_into(&window, request, &choice.destination, false, Scope::Write).await {
            extracted(&window, &choice.destination);
        }
    });
}

/// What extracting `choice` from `archive` asks of the engine; nothing
/// where it chooses no entry.
#[must_use]
pub fn requested(window: &Window, archive: &Archive, choice: &ExtractChoice) -> Option<Request> {
    let positions = chosen(window, archive, &choice.which);
    let session = window.session();
    // The rows of one folder keep their paths under it; those of every
    // file or of a search span folders, and keep their paths whole.
    let base =
        if choice.which == Which::Selected && !session.all_files() && session.query().is_empty() {
            session.folder()
        } else {
            Name::root()
        };
    (!positions.is_empty()).then_some(Request {
        positions,
        base,
        keep_structure: choice.keep_structure,
        skip_newer: choice.skip_newer,
        replace: Replace::Nothing,
    })
}

/// The end of an extraction from the window: said in a toast, with the
/// files a click away.
fn extracted(window: &Window, destination: &Path) {
    let folder = gio::File::for_path(destination);
    window.toast_with(
        &translated(messages::EXTRACTED),
        messages::SHOW_FILES,
        glib::clone!(
            #[weak]
            window,
            move || shown_in_files(&window, &folder)
        ),
    );
}

/// Opens `folder` in Files -- the app that opens folders --, by the kit's
/// one way (`atomos_desktop_kit::file_manager`); a failure is said in a
/// toast.
fn shown_in_files(window: &Window, folder: &gio::File) {
    let folder = folder.clone();
    glib::spawn_future_local(glib::clone!(
        #[weak]
        window,
        async move {
            let parent = window.upcast_ref::<gtk::Window>();
            if let Err(error) = file_manager::show_folder(Some(parent), &folder).await {
                atomos_journal::say(
                    Priority::Warning,
                    &ARCHIVE_MANAGER_NOT_OPENED,
                    atomos_desktop_kit::journal::said(&error),
                );
                window.toast(&translated(messages::UNLAUNCHED));
            }
        }
    ));
}

/// Opens `file` in its application, or in one the person chooses; a
/// failure is said in a toast.
fn launch(window: &Window, file: &gio::File, choose: bool) {
    let launcher = gtk::FileLauncher::new(Some(file));
    launcher.set_always_ask(choose);
    launcher.launch(
        Some(window),
        gio::Cancellable::NONE,
        glib::clone!(
            #[weak]
            window,
            move |result| {
                if let Err(error) = result {
                    atomos_journal::say(
                        Priority::Warning,
                        &ARCHIVE_MANAGER_NOT_OPENED,
                        format_args!(
                            "a file could not be opened: {}",
                            atomos_desktop_kit::journal::said(&error)
                        ),
                    );
                    window.toast(&translated(messages::UNLAUNCHED));
                }
            }
        ),
    );
}

/// What the person answered to a file already there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// Leave it.
    Skip,
    /// Replace it.
    Replace,
    /// Replace it and every other.
    All,
    /// Leave it and every other.
    Nothing,
}

/// Asks whether a file already in `folder` is replaced.
async fn ask_replace(window: &Window, target: &Name, folder: &Path) -> Answer {
    let dialog = adw::AlertDialog::new(
        Some(&filled(messages::REPLACE_FILE, &[&target.file_name()])),
        Some(&filled(
            messages::REPLACE_FILE_DETAIL,
            &[&display_name(&folder.join(target.parent().to_string()))],
        )),
    );
    label::add_responses(
        &dialog,
        &[
            ("nothing", messages::REPLACE_NOTHING),
            ("all", messages::REPLACE_ALL),
            ("skip", messages::SKIP),
            ("replace", messages::REPLACE),
        ],
        translated,
    );
    dialog.set_response_appearance("replace", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("skip"));
    dialog.set_close_response("skip");
    match dialog.choose_future(Some(window)).await.as_str() {
        "replace" => Answer::Replace,
        "all" => Answer::All,
        "nothing" => Answer::Nothing,
        _ => Answer::Skip,
    }
}

/// Asks whether a destination folder that is not there is made.
async fn ask_create(window: &Window, destination: &Path) -> bool {
    let dialog = adw::AlertDialog::new(
        Some(&translated(messages::EXTRACTION_NOT_PERFORMED)),
        Some(&filled(
            messages::CREATE_DESTINATION,
            &[&destination.display().to_string()],
        )),
    );
    label::add_responses(
        &dialog,
        &[
            ("cancel", messages::CANCEL),
            ("create", messages::CREATE_FOLDER),
        ],
        translated,
    );
    dialog.set_default_response(Some("create"));
    dialog.set_close_response("cancel");
    dialog.choose_future(Some(window)).await == "create"
}

/// Makes the missing folder `destination`, asked first unless `force`;
/// whether it was made.
async fn made(window: &Window, destination: &Path, force: bool) -> bool {
    if !force && !ask_create(window, destination).await {
        return false;
    }
    let folder = destination.to_owned();
    let Err(error) = probe_io(move || std::fs::create_dir_all(folder)).await else {
        return true;
    };
    atomos_journal::say(
        Priority::Warning,
        &ARCHIVE_MANAGER_OPERATION_FAILED,
        format_args!(
            "the destination folder could not be made: {}",
            atomos_desktop_kit::journal::said(&error)
        ),
    );
    alert(
        window,
        &translated(messages::EXTRACTION_NOT_PERFORMED),
        &filled(messages::DESTINATION_UNMADE, &[&atomos_error::said(&error)]),
    );
    false
}

/// Extracts what `request` says into `destination`: the folder made where
/// missing -- asked first, unless `force` -- every file already there
/// asked about, then the files written, which run on after the window
/// closed or end with it, as `scope` says. Whether it ended.
pub async fn extract_into(
    window: &Window,
    mut request: Request,
    destination: &Path,
    force: bool,
    scope: Scope,
) -> bool {
    let session = window.session();
    let Some(archive) = session.archive() else {
        return false;
    };
    let probed = destination.to_owned();
    if probe(move || probed.is_dir()).await != Some(true) && !made(window, destination, force).await
    {
        return false;
    }
    let name = display_name(&archive.path);
    let message = filled(messages::EXTRACTING, &[&name]);
    if request.replace != Replace::All {
        let asked = asked_replacements(window, &archive, &request, destination, &message);
        let Some(replaced) = asked.await else {
            return false;
        };
        request.replace = Replace::Chosen(replaced);
    }
    let place = destination.to_owned();
    let report = session
        .run(scope, Task::Extracting, &message, move |control| {
            let destination = Destination::open(&place)?;
            extraction::extract(&archive, &request, &destination, &Local, control)
        })
        .await;
    window.update_actions();
    match report {
        Ok(report) => {
            if !report.skipped.is_empty() {
                let skipped = u64::try_from(report.skipped.len()).unwrap_or(u64::MAX);
                window.toast(&counted(messages::SKIPPED, skipped));
            }
            true
        }
        Err(failure) => {
            failed(window, messages::EXTRACTING_FAILED, &[], &failure);
            false
        }
    }
}

/// The files already in `destination` the person chose to replace, asked
/// one by one; nothing where the conflicts could not be found.
async fn asked_replacements(
    window: &Window,
    archive: &Arc<Archive>,
    request: &Request,
    destination: &Path,
    message: &str,
) -> Option<BTreeSet<Name>> {
    let session = window.session();
    let archive = archive.clone();
    let place = destination.to_owned();
    let asked = request.clone();
    let conflicts = session
        .run(Scope::View, Task::Extracting, message, move |control| {
            let destination = Destination::open(&place)?;
            let found = extraction::conflicts(&archive, &asked, &destination, &Local)?;
            // Stopped, or its window closed, while it looked: nothing is
            // asked, and nothing extracted.
            control.checked()?;
            Ok(found)
        })
        .await;
    let conflicts = match conflicts {
        Ok(conflicts) => conflicts,
        Err(failure) => {
            failed(window, messages::EXTRACTING_FAILED, &[], &failure);
            return None;
        }
    };
    let mut replaced = BTreeSet::new();
    let mut every: Option<bool> = None;
    for conflict in conflicts
        .iter()
        .filter(|conflict| !(conflict.newer && request.skip_newer))
    {
        let replace = match every {
            Some(replace) => replace,
            None => match ask_replace(window, &conflict.target, destination).await {
                Answer::Replace => true,
                Answer::Skip => false,
                Answer::All => *every.insert(true),
                Answer::Nothing => *every.insert(false),
            },
        };
        if replace {
            replaced.insert(conflict.target.clone());
        }
    }
    Some(replaced)
}

/// Asks which files to add, then adds them to the folder shown.
pub fn add_files(window: &Window) {
    let dialog = gtk::FileDialog::builder()
        .title(translated(messages::ADD_FILES_TITLE))
        .modal(true)
        .build();
    dialog.open_multiple(
        Some(window),
        gio::Cancellable::NONE,
        glib::clone!(
            #[weak]
            window,
            move |chosen| add_chosen(&window, chosen)
        ),
    );
}

/// Asks which folders to add, then adds them with what they hold.
pub fn add_folders(window: &Window) {
    let dialog = gtk::FileDialog::builder()
        .title(translated(messages::ADD_FILES_TITLE))
        .modal(true)
        .build();
    dialog.select_multiple_folders(
        Some(window),
        gio::Cancellable::NONE,
        glib::clone!(
            #[weak]
            window,
            move |chosen| add_chosen(&window, chosen)
        ),
    );
}

/// Adds the files a file chooser chose; nothing where it was dismissed.
pub fn add_chosen(window: &Window, chosen: Result<gio::ListModel, glib::Error>) {
    let Ok(files) = chosen else {
        return;
    };
    let paths: Vec<PathBuf> = (0..files.n_items())
        .filter_map(|position| files.item(position).and_downcast::<gio::File>())
        .filter_map(|file| file.path())
        .collect();
    let window = window.clone();
    glib::spawn_future_local(async move { add_paths(&window, paths).await });
}

/// Adds `paths` to the folder shown: into the archive, or into a new one,
/// which they make. Whether it ended.
pub async fn add_paths(window: &Window, paths: Vec<PathBuf>) -> bool {
    let session = window.session();
    let level = level(window);
    let into = session.folder();
    let reader = session.reader();
    let (result, heading) = if let Some((target, format)) = session.pending() {
        let message = filled(messages::CREATING, &[&display_name(&target)]);
        let result = session
            .run(Scope::Write, Task::Creating, &message, move |control| {
                let additions = sources::gathered(&paths, &into, &Limits::default(), control)?;
                // A special file the walk left out is not added, as before.
                writing::create(
                    &target,
                    format,
                    level,
                    &additions.additions,
                    &Local,
                    control,
                )?;
                reading::open(&reader, &target, &Limits::default(), control)
            })
            .await;
        (result, messages::COULD_NOT_CREATE)
    } else if let Some(archive) = session.archive() {
        let message = filled(messages::ADDING, &[&display_name(&archive.path)]);
        let result = session
            .run(Scope::Write, Task::Adding, &message, move |control| {
                // An archive the window would not change -- a type read
                // alone, one the person may not write -- is not changed
                // when the command line asks either (D1, F18).
                if !archive.modifiable {
                    return Err(Error::NotModifiable {
                        format: archive.format,
                    });
                }
                let additions = sources::gathered(&paths, &into, &Limits::default(), control)?;
                writing::add(&archive, &additions.additions, level, &Local, control)?;
                reading::open(&reader, &archive.path, &Limits::default(), control)
            })
            .await;
        (result, messages::ADDING_FAILED)
    } else {
        return false;
    };
    window.update_actions();
    match result {
        Ok(archive) => {
            session.rewritten(archive);
            true
        }
        Err(failure) => {
            failed(window, heading, &[], &failure);
            false
        }
    }
}

/// Asks which files to delete, then deletes them.
pub fn delete(window: &Window) {
    let Some(archive) = window.session().archive() else {
        return;
    };
    let selected = !window.selected().is_empty();
    let asked = DeleteDialog::new(selected).choose(window);
    let window = window.clone();
    glib::spawn_future_local(async move {
        let Some(which) = asked.await else {
            return;
        };
        let positions = chosen(&window, &archive, &which);
        if !positions.is_empty() {
            delete_positions(&window, archive, positions).await;
        }
    });
}

/// Deletes the entries at `positions`.
async fn delete_positions(window: &Window, archive: Arc<Archive>, positions: Vec<usize>) {
    let session = window.session();
    let level = level(window);
    let reader = session.reader();
    let message = filled(messages::DELETING, &[&display_name(&archive.path)]);
    let result = session
        .run(Scope::Write, Task::Deleting, &message, move |control| {
            writing::delete(&archive, &positions, level, &Local, control)?;
            reading::open(&reader, &archive.path, &Limits::default(), control)
        })
        .await;
    window.update_actions();
    match result {
        Ok(archive) => session.rewritten(archive),
        Err(failure) => failed(window, messages::DELETING_FAILED, &[], &failure),
    }
}

/// Asks the selected row's new name, then renames it.
pub fn rename(window: &Window) {
    let Some(archive) = window.session().archive() else {
        return;
    };
    let Some(item) = window.selected().into_iter().next() else {
        return;
    };
    let folder = item.folder();
    let entry = adw::EntryRow::builder()
        .title(translated(if folder {
            messages::NEW_FOLDER_NAME
        } else {
            messages::NEW_FILE_NAME
        }))
        .use_underline(true)
        .text(item.name())
        .activates_default(true)
        .build();
    let fields = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .css_classes(["boxed-list"])
        .build();
    fields.append(&entry);
    let dialog = adw::AlertDialog::new(Some(&translated(messages::RENAME)), None);
    dialog.set_extra_child(Some(&fields));
    label::add_responses(
        &dialog,
        &[
            ("cancel", messages::CANCEL),
            ("rename", messages::RENAME_RESPONSE),
        ],
        translated,
    );
    dialog.set_response_appearance("rename", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("rename"));
    dialog.set_close_response("cancel");
    dialog.connect_response(
        Some("rename"),
        glib::clone!(
            #[weak]
            window,
            #[weak]
            entry,
            #[strong]
            item,
            move |_, _| {
                let name = entry.text().to_string();
                let item = item.clone();
                let archive = archive.clone();
                glib::spawn_future_local(async move {
                    renamed(&window, archive, &item, &name).await;
                });
            }
        ),
    );
    // The entry is the dialog's focus, with its stem selected, as upstream.
    // GTK selects an entry's whole text each time its focus is taken, and
    // the dialog takes it as it is shown, a frame after it is mapped: so the
    // stem is selected once the focus has come, after GTK's selection --
    // never at a moment of the window's own, which the whole name's
    // selection followed on a quick machine and preceded on a loaded one
    // (2026-12-23: the rename picture, 42 of 300 runs at twice the
    // processors).
    let name = item.name();
    let stem = i32::try_from(selected_part(&name, folder).chars().count()).unwrap_or(-1);
    // Once: the focus that comes back to the window later finds what the
    // person typed, never the stem of the name as it was.
    let focus = gtk::EventControllerFocus::new();
    focus.connect_enter(glib::clone!(
        #[weak]
        entry,
        move |focus| {
            glib::idle_add_local_once(glib::clone!(
                #[weak]
                entry,
                #[weak]
                focus,
                move || {
                    entry.select_region(0, stem);
                    entry.remove_controller(&focus);
                }
            ));
        }
    ));
    entry.add_controller(focus);
    AdwDialogExt::set_focus(&dialog, Some(&entry));
    dialog.present(Some(window));
}

/// How much of a name a rename selects at first: a folder's whole name,
/// a file's without its extension -- both of `.tar.gz` -- as upstream.
fn selected_part(name: &str, folder: bool) -> &str {
    if folder {
        return name;
    }
    let archived = format::stem(name);
    if archived.len() < name.len() {
        return archived;
    }
    match name.rfind('.') {
        Some(dot) if dot > 0 => &name[..dot],
        _ => name,
    }
}

/// Renames `item` to `name`, saying why not where it cannot be.
async fn renamed(window: &Window, archive: Arc<Archive>, item: &Item, name: &str) {
    let heading = if item.folder() {
        messages::RENAMING_FOLDER_FAILED
    } else {
        messages::RENAMING_FILE_FAILED
    };
    let refusal = if name.is_empty() {
        Some(translated(messages::NAME_VOID))
    } else if name == item.name() {
        Some(translated(messages::NAME_SAME))
    } else if name.contains('/') {
        Some(filled(messages::NAME_INVALID, &[name, "/"]))
    } else {
        None
    };
    if let Some(refusal) = refusal {
        alert(window, &translated(heading), &refusal);
        return;
    }
    let session = window.session();
    let level = level(window);
    let from = item.path();
    let new_name = name.to_owned();
    let reader = session.reader();
    let message = filled(messages::RENAMING, &[&display_name(&archive.path)]);
    let result = session
        .run(Scope::Write, Task::Renaming, &message, move |control| {
            writing::rename(&archive, &from, &new_name, level, &Local, control)?;
            reading::open(&reader, &archive.path, &Limits::default(), control)
        })
        .await;
    window.update_actions();
    match result {
        Ok(archive) => session.rewritten(archive),
        Err(Failure::Engine(Error::NameTaken { path })) => {
            // The name is the person's, shown to them alone.
            let taken = if session
                .archive()
                .is_some_and(|archive| archive.listing.is_folder(&path))
            {
                messages::FOLDER_EXISTS
            } else {
                messages::FILE_EXISTS
            };
            let request = translated(messages::USE_DIFFERENT_NAME);
            alert(
                window,
                &translated(heading),
                &filled(taken, &[&path.file_name(), &request]),
            );
        }
        Err(failure) => failed(window, heading, &[], &failure),
    }
}

/// Asks where to save the archive, and as what type its name says; then
/// writes it there.
pub fn save_as(window: &Window) {
    let Some(archive) = window.session().archive() else {
        return;
    };
    let dialog = gtk::FileDialog::builder()
        .title(translated(messages::SAVE))
        .initial_name(display_name(&archive.path))
        .modal(true)
        .build();
    dialog.save(
        Some(window),
        gio::Cancellable::NONE,
        glib::clone!(
            #[weak]
            window,
            move |chosen| save_chosen(&window, chosen)
        ),
    );
}

/// Saves the archive where a file chooser chose; nothing where it was
/// dismissed.
pub fn save_chosen(window: &Window, chosen: Result<gio::File, glib::Error>) {
    let Some(target) = chosen.ok().and_then(|file| file.path()) else {
        return;
    };
    let window = window.clone();
    glib::spawn_future_local(async move { saved_as(&window, &target).await });
}

/// Writes the archive anew at `target`, in the type its name says.
pub async fn saved_as(window: &Window, target: &Path) -> bool {
    let session = window.session();
    let Some(archive) = session.archive() else {
        return false;
    };
    let name = display_name(target);
    let found = format::by_name(&name)
        .map(|(found, _)| found)
        .filter(|found| found.creatable);
    let Some(found) = found else {
        alert(
            window,
            &filled(messages::SAVING_FAILED, &[&name]),
            &translated(messages::NOT_SUPPORTED),
        );
        return false;
    };
    let level = level(window);
    let place = target.to_owned();
    let format = found.format;
    let result = session
        .run(
            Scope::Write,
            Task::Saving,
            &filled(messages::SAVING, &[&name]),
            move |control| writing::convert(&archive, &place, format, level, &Local, control),
        )
        .await;
    window.update_actions();
    match result {
        Ok(()) => {
            created(window, target);
            true
        }
        Err(failure) => {
            failed(window, messages::SAVING_FAILED, &[&name], &failure);
            false
        }
    }
}

/// Says a new archive was written in a toast, with it a click away.
fn created(window: &Window, target: &Path) {
    let target = target.to_owned();
    window.toast_with(
        &filled(messages::CREATED, &[&display_name(&target)]),
        messages::OPEN_ARCHIVE,
        glib::clone!(
            #[weak]
            window,
            move || open(&window, &target)
        ),
    );
}

/// Reads every entry through and says what was found.
pub fn test(window: &Window) {
    let window = window.clone();
    glib::spawn_future_local(async move {
        let session = window.session();
        let Some(archive) = session.archive() else {
            return;
        };
        let name = display_name(&archive.path);
        let result = session
            .run(
                Scope::View,
                Task::Testing,
                &filled(messages::TESTING, &[&name]),
                move |control| reading::test(&archive, control),
            )
            .await;
        window.update_actions();
        match result {
            Ok(()) => alert(
                &window,
                &translated(messages::TEST_RESULT),
                &translated(messages::TEST_PASSED),
            ),
            Err(failure) => failed(&window, messages::TESTING_FAILED, &[], &failure),
        }
    });
}

/// Shows the archive's properties.
pub fn properties(window: &Window) {
    if let Some(archive) = window.session().archive() {
        Properties::new(&archive).present(Some(window));
    }
}

/// Extracts a file of the archive into a fresh folder of its own beneath
/// the window's ([`Window::member_folder`]) and opens it in its
/// application, or in one the person chooses: the member's name is read
/// beneath that folder as every extraction's is, so that it never leaves it
/// (upstream issue 282). What is opened is held to a regular file first,
/// found through no link beneath the folder ([`Destination::kind`]): a
/// member that is a symbolic link -- to a key in `~/.ssh`, say -- would
/// hand the file it names to the application, and is refused with a
/// toast, as is any other member that is no file. The folder is made for
/// this opening alone, readable by its owner alone, and never written
/// again, so the file found is the file the application opens, for as long
/// as it keeps it.
pub fn open_member(window: &Window, item: &Item, choose: bool) {
    let path = item.path();
    let request = Request {
        positions: window.session().positions(std::slice::from_ref(&path)),
        base: Name::root(),
        keep_structure: true,
        skip_newer: false,
        replace: Replace::All,
    };
    let name = item.name();
    let window = window.clone();
    glib::spawn_future_local(async move {
        let Some(folder) = window.member_folder().await else {
            return;
        };
        // The member is the window's, in its folder removed with it.
        if !extract_into(&window, request, &folder, true, Scope::View).await {
            return;
        }
        let (looked, member) = (folder.clone(), path.clone());
        let found = probe_io(move || {
            Destination::open(&looked)
                .map_err(io::Error::other)?
                .kind(&member)
        })
        .await;
        match found {
            Ok(Kind::File) => {
                let target = folder.join(OsStr::from_bytes(path.as_bytes()));
                launch(&window, &gio::File::for_path(&target), choose);
            }
            Ok(Kind::Link) => window.toast(&filled(messages::MEMBER_IS_LINK, &[&name])),
            // A folder, a device, or nothing where extraction skipped a
            // special member.
            other => {
                let _ = other.inspect_err(|error| {
                    atomos_journal::say(
                        Priority::Info,
                        &ARCHIVE_MANAGER_NOT_OPENED,
                        format_args!(
                            "a member opened is not there: {}",
                            atomos_desktop_kit::journal::said(error)
                        ),
                    );
                });
                window.toast(&filled(messages::MEMBER_NOT_FILE, &[&name]));
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::journaled;
    use crate::messages;

    /// Verifies: REQ-SEC-250. Technique: partition -- every heading a
    /// failure of the window is said under, the two the archive's name
    /// fills and those it does not, and a heading of another placeholder.
    /// Oracle: the journal's content rule (CONTRIBUTING §12d): what the
    /// journal says failed is exactly the heading's English words, or words
    /// of their kind where a name would fill them.
    #[test]
    fn a_failure_is_journaled_under_no_archive_s_name() {
        let said = [
            (messages::COULD_NOT_OPEN, "Could not open an archive"),
            (messages::SAVING_FAILED, "Could not save an archive"),
            (
                messages::EXTRACTING_FAILED,
                "An error occurred while extracting files.",
            ),
            (messages::COULD_NOT_CREATE, "Could not create the archive"),
            (
                messages::ADDING_FAILED,
                "Could not add the files to the archive",
            ),
            (
                messages::DELETING_FAILED,
                "An error occurred while deleting files from the archive.",
            ),
            (messages::RENAMING_FILE_FAILED, "Could not rename the file"),
            (
                messages::RENAMING_FOLDER_FAILED,
                "Could not rename the folder",
            ),
            (
                messages::TESTING_FAILED,
                "An error occurred while testing archive.",
            ),
            (messages::LOADING, "An operation on an archive failed"),
        ];
        for (heading, text) in said {
            assert_eq!(journaled(heading), text, "{heading:?}");
        }
    }
}
