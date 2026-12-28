// SPDX-License-Identifier: GPL-3.0-or-later

//! Every operation the window runs on an archive, as a person asks it:
//! extract, add, delete, rename, save as, test, the properties and opening
//! a member; the questions each asks, how each runs as an operation of
//! the kit's indicator and is cancelled there, what runs on after its
//! window closed, and how each result and failure is said; and the
//! pictures of names refused and of work running.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use adw::prelude::*;
use atomos_archive::name::{Bounds, Form, Name};
use atomos_archive_manager::application;
use atomos_archive_manager::delete_dialog::DeleteDialog;
use atomos_archive_manager::extract_dialog::ExtractDialog;
use atomos_archive_manager::messages;
use atomos_archive_manager::properties::Properties;
use atomos_archive_manager::session::{Failure, Session, Task};
use atomos_archive_manager::settings::keys as setting;
use atomos_archive_manager::window::Window;
use atomos_archive_manager::window::operations::{self, Which};
use atomos_archive_manager_model::error::Error;
use atomos_archive_manager_model::extraction::{Replace, Request};
use atomos_desktop_kit::inhibit::Reason;
use atomos_desktop_kit::operations::{Indicator, Operation, Operations, Scope, State};
use atomos_desktop_testkit::activation::Handler;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::session::{self, Services};
use atomos_desktop_testkit::wait::{completed, ran_for};
use atomos_journal::Priority;
use atomos_journal::message::archive_manager::ARCHIVE_MANAGER_NOT_OPENED;
use atomos_syscall_process::replacement::{self, Existing, moved};
use atomos_testkit::timeout::Timeout;

use super::{
    act, activate_row, alert, close_chooser, descendants, dialog, dialog_compared, dismissed,
    drained, enabled, laid_out, made, made_of, names, opened, part, registered, respond, said,
    scratch, select, toasted, until, until_telling, window,
};

/// The tests of this module.
pub(crate) fn operation_tests() -> Vec<Test> {
    vec![
        Test::new("the_extract_dialog_extracts_what_it_names", extracted),
        Test::new(
            "an_extraction_asks_to_make_the_folder_and_to_replace",
            extraction_questions,
        ),
        Test::new("an_extraction_s_failures_are_said", extraction_failures),
        Test::new("files_and_folders_are_added_to_the_archive", added),
        Test::new("the_delete_dialog_deletes_what_it_names", deleted),
        Test::new(
            "a_write_ends_in_the_folder_shown_by_then",
            written_elsewhere,
        ),
        Test::new(
            "a_newer_result_s_toast_takes_the_older_s_place",
            toasts_replaced,
        ),
        Test::new("a_row_is_renamed_unless_the_name_is_refused", renamed),
        Test::new("the_archive_is_saved_as_another_type", saved_as),
        Test::new("the_archive_is_tested_and_the_result_said", tested),
        Test::new("the_properties_describe_the_archive", properties),
        Test::new("a_member_is_opened_from_a_folder_of_its_own", members),
        Test::new("a_member_that_is_no_file_is_never_opened", unopened_members),
        Test::new(
            "work_is_cancelled_in_the_indicator_and_a_panic_is_said",
            stopped,
        ),
        Test::new(
            "a_closed_window_s_views_stop_and_its_writes_run_on",
            closed_with_work,
        ),
        Test::new(
            "closing_with_writes_running_may_cancel_them",
            closed_and_cancelled,
        ),
        Test::new("a_read_only_archive_offers_no_change", read_only),
        Test::new(
            "entries_with_refused_names_are_left_out_and_said",
            refused_names,
        ),
        Test::new(
            "without_an_archive_the_operations_do_nothing",
            without_archive,
        ),
        Test::new("a_reload_reads_the_archive_as_it_is_now", reloaded),
        Test::new(
            "refused_names_are_drawn_in_a_bar_over_the_list",
            refused_drawn,
        ),
        Test::new("running_work_is_drawn_at_the_sidebar_s_bottom", work_drawn),
    ]
}

/// A window showing the archive `name`, made under a scratch folder.
fn operated(name: &str) -> (Window, tempfile::TempDir, PathBuf) {
    let root = scratch("operated-");
    let path = made(root.path(), name);
    let window = window();
    opened(&window, &path);
    (window, root, path)
}

/// Runs the main context until the session's work has ended.
#[track_caller]
fn idle(window: &Window) {
    until_telling(
        "the work ends",
        || !window.session().busy(),
        || super::state(window),
    );
}

/// Waits until the window says an extraction ended, and closes the toast,
/// so that the next one said is a new one.
#[track_caller]
fn said_extracted(window: &Window) {
    toasted(window, "Extraction completed successfully");
    dismiss_toasts(window);
    idle(window);
}

/// The extract dialog shown now.
fn extract_dialog(window: &Window) -> ExtractDialog {
    dialog(window)
}

/// The extract dialog: every entry, the selected ones beneath the folder
/// shown, and those the patterns name; the switches written to the
/// settings; the end said with the files a click away.
fn extracted() {
    let (window, root, _path) = operated("project.tar.gz");
    act(&window, "win.extract-files", None);
    let asked = extract_dialog(&window);
    dialog_compared(&asked, "extract", root.path());
    let into = root.path().join("all");
    asked.set_destination(&into);
    let switch: adw::SwitchRow = part(&asked, "newer_row");
    switch.set_active(true);
    asked.chosen();
    respond(&window, "Create _Folder");
    said_extracted(&window);
    for (name, _) in super::FILES {
        assert!(into.join(name).is_file(), "{name}");
    }
    assert!(window.settings().boolean(setting::SKIP_NEWER));
    // The selected rows, beneath the folder shown.
    activate_row(&window, "docs");
    select(&window, &["guide"]);
    act(&window, "win.extract-files", None);
    let asked = extract_dialog(&window);
    assert_eq!(asked.choice().which, Which::Selected);
    let into = root.path().join("selected");
    std::fs::create_dir(&into).unwrap_or_else(|error| panic!("{}", said(&error)));
    asked.set_destination(&into);
    asked.chosen();
    said_extracted(&window);
    assert!(into.join("guide/intro.txt").is_file());
    assert!(!into.join("readme.txt").exists());
    // Rows of every file span folders: each keeps its whole path.
    act(&window, "win.list-mode", Some(&"all-files".to_variant()));
    select(&window, &["intro.txt", "notes.txt"]);
    act(&window, "win.extract-files", None);
    let asked = extract_dialog(&window);
    let into = root.path().join("spanning");
    std::fs::create_dir(&into).unwrap_or_else(|error| panic!("{}", said(&error)));
    asked.set_destination(&into);
    asked.chosen();
    said_extracted(&window);
    assert!(into.join("docs/guide/intro.txt").is_file());
    assert!(into.join("notes.txt").is_file());
    act(&window, "win.list-mode", Some(&"as-folder".to_variant()));
    // The extract button chooses every entry, the selection offered.
    select(&window, &["guide"]);
    act(&window, "win.extract-all-by-default", None);
    let asked = extract_dialog(&window);
    assert_eq!(asked.choice().which, Which::All);
    // By pattern, without the folders.
    let pattern: gtk::CheckButton = part(&asked, "pattern_check");
    pattern.set_active(true);
    let entry: gtk::Entry = part(&asked, "pattern_entry");
    entry.set_text("*.txt;main*");
    let keep: adw::SwitchRow = part(&asked, "keep_row");
    keep.set_active(false);
    let into = root.path().join("pattern");
    std::fs::create_dir(&into).unwrap_or_else(|error| panic!("{}", said(&error)));
    asked.set_destination(&into);
    asked.chosen();
    idle(&window);
    toast_answered(&window, "_Show in Files");
    toasted(&window, "could not be opened");
    // With an app that opens folders, the destination opens there -- Files
    // on the desktop (oracle: the folder it is asked to open, by D-Bus
    // activation's `Open`).
    let folders = Handler::folders().unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.extract-all-by-default", None);
    let asked = extract_dialog(&window);
    let shown = root.path().join("shown");
    std::fs::create_dir(&shown).unwrap_or_else(|error| panic!("{}", said(&error)));
    asked.set_destination(&shown);
    asked.chosen();
    idle(&window);
    toast_answered(&window, "_Show in Files");
    assert_eq!(folders.opened(1), [vec![address(&shown)]]);
    drop(folders);
    let mut found: Vec<String> = std::fs::read_dir(&into)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    found.sort();
    assert_eq!(
        found,
        ["intro.txt", "main.rs", "notes.txt", "readme.txt"].map(String::from)
    );
    assert!(!window.settings().boolean(setting::RECREATE_FOLDERS));
    // A pattern that names nothing extracts nothing, and asks nothing.
    act(&window, "win.extract-files", None);
    let asked = extract_dialog(&window);
    part::<gtk::CheckButton>(&asked, "pattern_check").set_active(true);
    part::<gtk::Entry>(&asked, "pattern_entry").set_text("*.none");
    asked.chosen();
    drained();
    assert!(window.visible_dialog().is_none());
    // Cancelled, and closed, nothing is extracted.
    act(&window, "win.extract-files", None);
    let asked = extract_dialog(&window);
    let cancel = super::descendants(asked.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.label().as_deref() == Some("_Cancel"))
        .unwrap_or_else(|| panic!("no cancel"));
    cancel.emit_clicked();
    drained();
    assert!(window.visible_dialog().is_none());
    act(&window, "win.extract-files", None);
    dismissed(&window);
    window.destroy();
}

/// The folder chooser of the extract dialog: a folder chosen is taken, a
/// dismissed chooser changes nothing.
fn folder_chosen(asked: &ExtractDialog, folder: &Path) {
    asked.folder_chosen(Err(glib::Error::new(
        gtk::DialogError::Dismissed,
        "dismissed",
    )));
    assert_ne!(asked.choice().destination, folder);
    asked.folder_chosen(Ok(gio::File::for_path(folder)));
    assert_eq!(asked.choice().destination, folder);
}

/// Extracting where the files are already: each asked about, replaced or
/// left, every one at once, and the newer ones left unasked where the
/// switch says; a folder that is not there made after a question, or not.
fn extraction_questions() {
    let (window, root, _path) = operated("project.zip");
    let into = root.path().join("into");
    // Declined, the folder is not made.
    act(&window, "win.extract-files", None);
    let asked = extract_dialog(&window);
    folder_chosen(&asked, &into);
    let location: adw::ActionRow = part(&asked, "destination_row");
    location.emit_by_name::<()>("activated", &[]);
    drained();
    close_chooser();
    asked.chosen();
    respond(&window, "_Cancel");
    assert!(!into.exists());
    let request = || Request {
        positions: Vec::new(),
        base: Name::root(),
        keep_structure: true,
        skip_newer: false,
        replace: Replace::Nothing,
    };
    assert!(extract_answering(&window, request(), &into, &[]));
    let notes = into.join("notes.txt");
    std::fs::write(&notes, "changed").unwrap_or_else(|error| panic!("{}", said(&error)));
    // Skip, then Replace, then Replace All.
    let answers = ["_Skip", "_Replace", "Replace _All"];
    let ended = extract_answering(&window, request(), &into, &answers);
    assert!(ended);
    assert_eq!(
        std::fs::read_to_string(&notes).unwrap_or_default(),
        "Notes.\n"
    );
    // Leave every one, at once.
    std::fs::write(&notes, "changed").unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(extract_answering(
        &window,
        request(),
        &into,
        &["Replace _Nothing"]
    ));
    assert_eq!(
        std::fs::read_to_string(&notes).unwrap_or_default(),
        "changed"
    );
    // Newer files are left without a question where the switch says so.
    let newer = Request {
        skip_newer: true,
        ..request()
    };
    assert!(extract_answering(&window, newer, &into, &["Replace _All"]));
    assert_eq!(
        std::fs::read_to_string(&notes).unwrap_or_default(),
        "changed"
    );
    // Replace All up front asks nothing.
    let all = Request {
        replace: Replace::All,
        ..request()
    };
    assert!(extract_answering(&window, all, &into, &[]));
    assert_eq!(
        std::fs::read_to_string(&notes).unwrap_or_default(),
        "Notes.\n"
    );
    window.destroy();
}

/// Runs an extraction into `destination`, answering its questions with
/// `answers` in turn; whether it ended.
#[track_caller]
fn extract_answering(
    window: &Window,
    request: Request,
    destination: &Path,
    answers: &[&str],
) -> bool {
    let ended = std::rc::Rc::new(std::cell::Cell::new(None));
    let held = ended.clone();
    let shown = window.clone();
    let place = destination.to_owned();
    glib::spawn_future_local(async move {
        held.set(Some(
            operations::extract_into(&shown, request, &place, true, Scope::Write).await,
        ));
    });
    for answer in answers {
        respond(window, answer);
    }
    until_telling(
        "the extraction ends",
        || ended.get().is_some(),
        || super::state(window),
    );
    ended.get().unwrap_or(false)
}

/// The failures of an extraction: a folder that cannot be made, a
/// destination that cannot be written, conflicts that cannot be read; each
/// said in an alert and in the journal as a warning.
fn extraction_failures() {
    let (window, root, _path) = operated("project.tar.gz");
    let file = root.path().join("a-file");
    std::fs::write(&file, "").unwrap_or_else(|error| panic!("{}", said(&error)));
    let request = Request {
        positions: Vec::new(),
        base: Name::root(),
        keep_structure: true,
        skip_newer: false,
        replace: Replace::All,
    };
    assert!(!extract_answering(
        &window,
        request.clone(),
        &file.join("below"),
        &[]
    ));
    let (heading, body) = alert(&window);
    assert_eq!(heading, "Extraction not performed");
    assert!(
        body.starts_with("Could not create the destination folder"),
        "{body}"
    );
    let unmade = journal::awaited(Sought::Failure("the destination folder could not be made"));
    assert_eq!(unmade.priority, Priority::Warning);
    respond(&window, "_Close");
    let locked = root.path().join("locked");
    std::fs::create_dir(&locked).unwrap_or_else(|error| panic!("{}", said(&error)));
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the folder this test just made, closed to provoke"
    )]
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(!extract_answering(&window, request.clone(), &locked, &[]));
    assert_eq!(
        alert(&window).0,
        "An error occurred while extracting files."
    );
    let extracting = Sought::Failure("An error occurred while extracting files.");
    let unwritten = journal::awaited(extracting);
    assert_eq!(unwritten.priority, Priority::Warning);
    assert_eq!(journal::count(extracting), 1, "one entry an extraction");
    respond(&window, "_Close");
    let asking = Request {
        replace: Replace::Nothing,
        ..request
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the folder this test made, closed to provoke"
    )]
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(!extract_answering(&window, asking, &locked, &[]));
    assert_eq!(
        alert(&window).0,
        "An error occurred while extracting files."
    );
    let unread = journal::awaited(extracting);
    assert_eq!(unread.priority, Priority::Warning);
    assert_eq!(journal::count(extracting), 2, "one entry an extraction");
    respond(&window, "_Close");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the folder this test made, opened again"
    )]
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
}

/// Files and folders added: into the folder shown, through the file
/// chooser's list; into a new archive, which they make; and the failures
/// said.
fn added() {
    let (window, root, path) = operated("project.tar.gz");
    let more = root.path().join("more");
    std::fs::create_dir_all(more.join("folder")).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(more.join("added.txt"), "added")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(more.join("folder/inner.txt"), "inner")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    activate_row(&window, "src");
    let chosen = gio::ListStore::new::<gio::File>();
    chosen.append(&gio::File::for_path(more.join("added.txt")));
    chosen.append(&gio::File::for_path(more.join("folder")));
    operations::add_chosen(&window, Ok(chosen.upcast()));
    until("the files are added", || names(&window).len() == 3);
    assert_eq!(
        names(&window),
        ["folder", "added.txt", "main.rs"].map(String::from)
    );
    assert_eq!(window.session().location(), "/src");
    operations::add_chosen(
        &window,
        Err(glib::Error::new(gtk::DialogError::Dismissed, "dismissed")),
    );
    for action in ["win.add-files", "win.add-folders"] {
        act(&window, action, None);
        close_chooser();
    }
    // A file that is not there.
    assert!(!completed("the operation", {
        let window = window.clone();
        let missing = more.join("missing");
        async move { operations::add_paths(&window, vec![missing]).await }
    }));
    assert_eq!(alert(&window).0, "Could not add the files to the archive");
    respond(&window, "_Close");
    // A new archive is made by its first files.
    let target = root.path().join("new.zip");
    window.session().start(
        &target,
        atomos_archive_manager_model::format::by_name("new.zip")
            .map_or_else(|| panic!("no zip"), |(found, _)| found.format),
    );
    drained();
    assert!(window.session().pending().is_some());
    assert_eq!(window.session().path(), Some(target.clone()));
    assert!(enabled(&window, "win.add-files"));
    assert!(!enabled(&window, "win.extract-files"));
    assert!(completed("the operation", {
        let window = window.clone();
        let file = more.join("added.txt");
        async move { operations::add_paths(&window, vec![file]).await }
    }));
    assert!(target.is_file());
    assert_eq!(names(&window), ["added.txt"].map(String::from));
    // A new archive that cannot be written.
    let unwritable = root.path().join("missing/new.tar");
    window.session().start(
        &unwritable,
        atomos_archive_manager_model::format::by_name("new.tar")
            .map_or_else(|| panic!("no tar"), |(found, _)| found.format),
    );
    assert!(!completed("the operation", {
        let window = window.clone();
        let file = more.join("added.txt");
        async move { operations::add_paths(&window, vec![file]).await }
    }));
    assert_eq!(alert(&window).0, "Could not create the archive");
    respond(&window, "_Close");
    // Without an archive, nothing is added.
    let empty = window_without_archive();
    assert!(!completed("the operation", {
        let window = empty.clone();
        async move { operations::add_paths(&window, Vec::new()).await }
    }));
    empty.destroy();
    let _ = path;
    window.destroy();
}

/// A window with no archive.
fn window_without_archive() -> Window {
    window()
}

/// The delete dialog: the selected rows by default, every entry, or those
/// the patterns name; cancelled, nothing.
fn deleted() {
    let (window, root, _path) = operated("project.tar.gz");
    select(&window, &["notes.txt"]);
    act(&window, "win.delete", None);
    let asked: DeleteDialog = dialog(&window);
    dialog_compared(&asked, "delete", root.path());
    assert!(
        descendants(asked.upcast_ref())
            .iter()
            .filter_map(|widget| widget.downcast_ref::<adw::PreferencesGroup>())
            .any(|group| group.description().as_deref() == Some("This cannot be undone.")),
        "the deletion is said to be final"
    );
    assert_eq!(asked.choice(), Which::Selected);
    // The selection chosen: Enter deletes it.
    assert!(asked.default_widget().is_some());
    asked.chosen();
    until("the file is deleted", || names(&window).len() == 3);
    assert_eq!(
        names(&window),
        ["docs", "src", "data.bin"].map(String::from)
    );
    act(&window, "win.delete", None);
    let asked: DeleteDialog = dialog(&window);
    assert_eq!(asked.choice(), Which::All);
    // Every file chosen: Enter deletes nothing, and Cancel has the focus.
    assert!(asked.default_widget().is_none());
    assert_eq!(
        asked
            .focus()
            .and_downcast::<gtk::Button>()
            .and_then(|button| button.label())
            .as_deref(),
        Some("_Cancel")
    );
    part::<gtk::CheckButton>(&asked, "pattern_check").set_active(true);
    part::<gtk::Entry>(&asked, "pattern_entry").set_text("*.rs");
    assert_eq!(asked.choice(), Which::Pattern("*.rs".to_owned()));
    asked.chosen();
    until("the source is deleted", || {
        window.session().archive().is_some_and(|archive| {
            archive
                .listing
                .entries()
                .iter()
                .all(|entry| entry.path.file_name() != "main.rs")
        })
    });
    act(&window, "win.delete", None);
    let asked: DeleteDialog = dialog(&window);
    part::<gtk::CheckButton>(&asked, "pattern_check").set_active(true);
    part::<gtk::Entry>(&asked, "pattern_entry").set_text("*.none");
    asked.chosen();
    drained();
    act(&window, "win.delete", None);
    let asked: DeleteDialog = dialog(&window);
    let cancel = super::descendants(asked.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.label().as_deref() == Some("_Cancel"))
        .unwrap_or_else(|| panic!("no cancel"));
    cancel.emit_clicked();
    drained();
    act(&window, "win.delete", None);
    let asked: DeleteDialog = dialog(&window);
    part::<gtk::CheckButton>(&asked, "all_check").set_active(true);
    asked.chosen();
    until("everything is deleted", || names(&window).is_empty());
    // An archive gone from its place cannot be changed.
    let gone = scratch("gone-");
    let path = made(gone.path(), "gone.tar");
    opened(&window, &path);
    std::fs::remove_file(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.delete", None);
    let asked: DeleteDialog = dialog(&window);
    part::<gtk::CheckButton>(&asked, "pattern_check").set_active(true);
    part::<gtk::Entry>(&asked, "pattern_entry").set_text("*.txt");
    asked.chosen();
    assert_eq!(
        alert(&window).0,
        "An error occurred while deleting files from the archive."
    );
    respond(&window, "_Close");
    window.destroy();
}

/// The rename dialog, once it is shown: the window not presented again,
/// which would give the entry the focus anew and select all of it.
#[track_caller]
fn rename_dialog(window: &Window) -> adw::AlertDialog {
    until("the rename dialog shows", || {
        window
            .visible_dialog()
            .and_downcast::<adw::AlertDialog>()
            .is_some_and(|shown| shown.is_mapped())
    });
    window
        .visible_dialog()
        .and_downcast::<adw::AlertDialog>()
        .unwrap_or_else(|| panic!("no rename dialog"))
}

/// Asks a write by `ask` and goes to `folder` the moment it runs -- as the
/// session says it is busy, before the write can end -- then waits for it
/// to end: the folder gone to stays shown.
fn moved_on_while_writing(window: &Window, folder: &str, ask: impl FnOnce()) {
    let session = window.session();
    let path = Name::read(
        folder.trim_start_matches('/').as_bytes(),
        Form::Normalised,
        Bounds::default(),
    )
    .unwrap_or_else(|refusal| panic!("{refusal:?}"));
    let moved = std::rc::Rc::new(std::cell::Cell::new(false));
    let handler = session.connect_busy_notify({
        let window = window.downgrade();
        let moved = moved.clone();
        move |session| {
            if session.busy()
                && !moved.replace(true)
                && let Some(window) = window.upgrade()
            {
                window.show_folder(&path);
            }
        }
    });
    ask();
    until("the write ends", || moved.get() && !session.busy());
    session.disconnect(handler);
    assert_eq!(session.location(), folder, "the folder moved on to");
}

/// A delete, an addition and a rename that end while another folder is
/// shown than the one they started in leave that one shown, Back leading
/// where it did.
fn written_elsewhere() {
    let (window, root, _path) = operated("project.tar.gz");
    let session = window.session();
    select(&window, &["notes.txt"]);
    act(&window, "win.delete", None);
    let asked: DeleteDialog = dialog(&window);
    moved_on_while_writing(&window, "/docs", || asked.chosen());
    assert!(session.can_go_back(), "Back is lost");
    session.go_back();
    assert_eq!(
        names(&window),
        ["docs", "src", "data.bin"].map(String::from),
        "the file is deleted"
    );
    let more = root.path().join("more.txt");
    std::fs::write(&more, "more").unwrap_or_else(|error| panic!("{}", said(&error)));
    moved_on_while_writing(&window, "/src", || {
        glib::spawn_future_local({
            let window = window.clone();
            async move { operations::add_paths(&window, vec![more]).await }
        });
    });
    session.go_back();
    assert!(names(&window).contains(&"more.txt".to_owned()), "added");
    select(&window, &["more.txt"]);
    moved_on_while_writing(&window, "/docs", || rename_to(&window, "most.txt"));
    session.go_back();
    assert!(names(&window).contains(&"most.txt".to_owned()), "renamed");
    window.destroy();
}

/// Asks a rename of the row selected and answers it with `name`.
fn rename_to(window: &Window, name: &str) {
    act(window, "win.rename", None);
    let asked: adw::AlertDialog = dialog(window);
    let entry = super::descendants(asked.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<adw::EntryRow>().ok())
        .unwrap_or_else(|| panic!("no name entry"));
    entry.set_text(name);
    respond(window, "_Rename");
}

/// A rename: refused for no name, the same name and a slash; refused for a
/// name a file or a folder has; done otherwise; cancelled, nothing.
fn renamed() {
    let (window, root, _path) = operated("project.tar.gz");
    select(&window, &["notes.txt"]);
    act(&window, "win.rename", None);
    let asked = rename_dialog(&window);
    let entry = super::descendants(asked.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<adw::EntryRow>().ok())
        .unwrap_or_else(|| panic!("no name entry"));
    assert_eq!(entry.text(), "notes.txt");
    until("the stem is selected", || {
        entry.selection_bounds() == Some((0, 5))
    });
    respond(&window, "_Cancel");
    // A folder's name is selected whole, an archive's without both of its
    // extensions, a name without one whole.
    let more = root.path().join("more");
    std::fs::create_dir(&more).unwrap_or_else(|error| panic!("{}", said(&error)));
    for name in ["old.tar.gz", "README", ".hidden"] {
        std::fs::write(more.join(name), name).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    assert!(completed("the operation", {
        let window = window.clone();
        let paths = ["old.tar.gz", "README", ".hidden"]
            .map(|name| more.join(name))
            .to_vec();
        async move { operations::add_paths(&window, paths).await }
    }));
    // A hidden file's name is selected whole as well, once it is shown.
    let _ = window.settings().set_boolean(setting::SHOW_HIDDEN, true);
    for (name, bounds) in [
        ("docs", (0, 4)),
        ("old.tar.gz", (0, 3)),
        ("README", (0, 6)),
        (".hidden", (0, 7)),
    ] {
        select(&window, &[name]);
        act(&window, "win.rename", None);
        let asked = rename_dialog(&window);
        let entry = super::descendants(asked.upcast_ref())
            .into_iter()
            .find_map(|widget| widget.downcast::<adw::EntryRow>().ok())
            .unwrap_or_else(|| panic!("no name entry"));
        until("the part is selected", || {
            entry.selection_bounds() == Some(bounds)
        });
        respond(&window, "_Cancel");
    }
    select(&window, &["notes.txt"]);
    for (name, body) in [
        ("", "New name is void, please type a name."),
        (
            "notes.txt",
            "New name is the same as old one, please type other name.",
        ),
        (
            "a/b",
            "Name “a/b” is not valid because it contains at least one of the following characters: /, please type other name.",
        ),
        (
            "data.bin",
            "A file named “data.bin” already exists.\n\nPlease use a different name.",
        ),
        (
            "docs",
            "A folder named “docs” already exists.\n\nPlease use a different name.",
        ),
    ] {
        rename_to(&window, name);
        let (heading, said) = alert(&window);
        assert_eq!(heading, "Could not rename the file", "{name:?}");
        assert_eq!(said, body, "{name:?}");
        respond(&window, "_Close");
    }
    rename_to(&window, "letters.txt");
    until("the file is renamed", || {
        names(&window).contains(&"letters.txt".to_owned())
    });
    select(&window, &["src"]);
    rename_to(&window, "");
    assert_eq!(alert(&window).0, "Could not rename the folder");
    respond(&window, "_Close");
    rename_to(&window, "code");
    until("the folder is renamed", || {
        names(&window).contains(&"code".to_owned())
    });
    // The archive gone from its place: the rename fails as any failure.
    let path = window.session().path().unwrap_or_default();
    std::fs::remove_file(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    select(&window, &["code"]);
    rename_to(&window, "sources");
    assert_eq!(alert(&window).0, "Could not rename the folder");
    respond(&window, "_Close");
    window.destroy();
}

/// Save as: another type by the name, the new archive a click away; a
/// name of no type refused; a place that cannot be written said.
fn saved_as() {
    let (window, root, _path) = operated("project.tar.gz");
    act(&window, "win.save-as", None);
    close_chooser();
    operations::save_chosen(
        &window,
        Err(glib::Error::new(gtk::DialogError::Dismissed, "dismissed")),
    );
    let target = root.path().join("copy.zip");
    operations::save_chosen(&window, Ok(gio::File::for_path(&target)));
    until("the copy is written", || !window.session().busy());
    toasted(&window, "“copy.zip” created successfully");
    toast_answered(&window, "_Open the Archive");
    until("the copy opens", || {
        window
            .session()
            .archive()
            .is_some_and(|archive| archive.path == target)
    });
    assert!(!completed("the operation", {
        let window = window.clone();
        let target = root.path().join("copy.rar");
        async move { operations::saved_as(&window, &target).await }
    }));
    let (heading, body) = alert(&window);
    assert_eq!(heading, "Could not save the archive “copy.rar”");
    assert_eq!(body, "Archive type not supported.");
    respond(&window, "_Close");
    assert!(!completed("the operation", {
        let window = window.clone();
        let target = root.path().join("missing/copy.tar");
        async move { operations::saved_as(&window, &target).await }
    }));
    assert_eq!(alert(&window).0, "Could not save the archive “copy.tar”");
    respond(&window, "_Close");
    window.destroy();
}

/// The test of an archive: passed, and a damaged archive's failure, said
/// in an alert and in the journal as a warning.
fn tested() {
    let (window, root, _path) = operated("project.tar.gz");
    act(&window, "win.test-archive", None);
    let (heading, body) = alert(&window);
    assert_eq!(heading, "Test Result");
    assert_eq!(body, "No errors were found in the archive.");
    respond(&window, "_Close");
    // The data damaged after the archive was read.
    let path = made(root.path(), "damaged.zip");
    opened(&window, &path);
    let mut bytes = std::fs::read(&path).unwrap_or_default();
    let middle = bytes.len() / 3;
    for byte in &mut bytes[middle..middle + 16] {
        *byte ^= 0xff;
    }
    std::fs::write(&path, &bytes).unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.test-archive", None);
    assert_eq!(alert(&window).0, "An error occurred while testing archive.");
    let failure = journal::awaited(Sought::Failure("An error occurred while testing archive."));
    assert_eq!(failure.priority, Priority::Warning);
    respond(&window, "_Close");
    window.destroy();
}

/// The properties of the archive `window` shows, presented over it.
fn described(window: &Window) -> Properties {
    let archive = window
        .session()
        .archive()
        .unwrap_or_else(|| panic!("no archive"));
    let shown = Properties::new(&archive);
    shown.present(Some(window));
    shown
}

/// The properties of an archive, and its folder opened from them.
fn properties() {
    let (window, root, path) = operated("project.tar.gz");
    act(&window, "win.view-properties", None);
    let shown: Properties = dialog(&window);
    let modified: adw::ActionRow = part(&shown, "date_row");
    assert_ne!(modified.subtitle().unwrap_or_default(), "");
    modified.set_subtitle("DATE");
    dialog_compared(&shown, "properties", root.path());
    // The location row shows the archive in its folder: where no app opens
    // folders, the journal says why; with one, the folder opens there
    // (oracle: the folder it is asked to open, by D-Bus activation's
    // `Open`, and the program's message).
    let location: adw::ActionRow = part(&shown, "location_row");
    location.emit_by_name::<()>("activated", &[]);
    let unopened = journal::awaited(Sought::Message(&ARCHIVE_MANAGER_NOT_OPENED));
    assert_eq!(unopened.priority, Priority::Warning);
    let folders = Handler::folders().unwrap_or_else(|error| panic!("{}", said(&error)));
    location.emit_by_name::<()>("activated", &[]);
    assert_eq!(folders.opened(1), [vec![address(root.path())]]);
    drop(folders);
    drained();
    dismissed(&window);
    // A ZIP named otherwise is described by what it is; an empty archive
    // has no ratio; an archive gone keeps the date it was read with, not
    // looked up again.
    let odd = root.path().join("odd.tar");
    std::fs::copy(made(root.path(), "inner.zip"), &odd)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    opened(&window, &odd);
    let empty = made_of(root.path(), "empty.tar", &[]);
    for (archive, kind) in [(&odd, "application/zip"), (&empty, "application/x-tar")] {
        opened(&window, archive);
        let shown = described(&window);
        assert_eq!(
            part::<adw::ActionRow>(&shown, "type_row")
                .subtitle()
                .as_deref(),
            Some(kind)
        );
        dismissed(&window);
    }
    std::fs::remove_file(&empty).unwrap_or_else(|error| panic!("{}", said(&error)));
    let shown = described(&window);
    assert_eq!(
        part::<adw::ActionRow>(&shown, "ratio_row")
            .subtitle()
            .as_deref(),
        Some("0.00")
    );
    assert_ne!(
        part::<adw::ActionRow>(&shown, "date_row")
            .subtitle()
            .as_deref(),
        Some("")
    );
    dismissed(&window);
    let _ = path;
    window.destroy();
}

/// A member opened: extracted into the window's own folder, launched
/// there; chosen an application for; and said where the folder cannot be
/// made.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the folders this test and its program made in the scratch home"
)]
fn members() {
    let (window, _root, _path) = operated("project.tar.gz");
    activate_row(&window, "notes.txt");
    toasted(&window, "could not be opened");
    let folder = glib::MainContext::default()
        .block_on(window.opened_folder())
        .unwrap_or_else(|| panic!("no folder"));
    assert!(opened_member(&folder, "notes.txt").is_some_and(|file| file.is_file()));
    activate_row(&window, "docs");
    select(&window, &["readme.txt"]);
    act(&window, "win.view-selection", None);
    until("the member is extracted", || {
        opened_member(&folder, "docs/readme.txt").is_some_and(|file| file.is_file())
    });
    act(&window, "win.open-with", None);
    toasted(&window, "could not be opened");
    // A member's own folder cannot be made in a window folder locked.
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o500))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let refused = glib::MainContext::default().block_on(window.member_folder());
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(refused, None);
    toasted(&window, "could not be opened");
    // The folder of opened members cannot be made under a locked cache.
    let cache = glib::user_cache_dir().join(messages::DOMAIN);
    std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o500))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let other = window_without_archive();
    opened(&other, &window.session().path().unwrap_or_default());
    activate_row(&other, "notes.txt");
    toasted(&other, "could not be opened");
    assert_eq!(
        glib::MainContext::default().block_on(other.opened_folder()),
        None
    );
    std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    // A member of an archive gone from its place cannot be opened.
    std::fs::remove_file(window.session().path().unwrap_or_default())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.go-home", None);
    activate_row(&window, "notes.txt");
    assert_eq!(
        alert(&window).0,
        "An error occurred while extracting files."
    );
    respond(&window, "_Close");
    other.destroy();
    // A dialog over the window takes its close request: the window, its
    // folder and its work stay.
    let described = Properties::new(
        &window
            .session()
            .archive()
            .unwrap_or_else(|| panic!("no archive")),
    );
    described.present(Some(&window));
    let _: Properties = dialog(&window);
    window.close();
    drained();
    assert!(window.is_visible(), "the dialog closed, not the window");
    assert!(!window.session().is_closed());
    assert!(folder.exists());
    window.close();
    until("the folder goes with its window", || !folder.exists());
    // Work asked once the window closed never starts.
    let late = glib::MainContext::default().block_on(window.session().run(
        Scope::Write,
        Task::Adding,
        "late",
        |_| Ok(()),
    ));
    assert!(matches!(late, Err(Failure::Closed)));
    // A folder made as the window closed is removed, not kept.
    assert_eq!(
        glib::MainContext::default().block_on(window.opened_folder()),
        None
    );
    // Two members opened at once make two folders: one kept, the other
    // removed.
    let twice = window_without_archive();
    let found = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    for _ in 0..2 {
        let (asking, held) = (twice.clone(), found.clone());
        glib::spawn_future_local(async move {
            let folder = asking.opened_folder().await;
            held.borrow_mut().push(folder);
        });
    }
    until("both folders are asked for", || found.borrow().len() == 2);
    let kept = found.borrow()[0]
        .clone()
        .unwrap_or_else(|| panic!("no folder"));
    assert_eq!(found.borrow()[1].as_ref(), Some(&kept));
    let cache = glib::user_cache_dir().join(messages::DOMAIN);
    let prefix = atomos_archive_manager::application::opened_prefix();
    until("the other folder is removed", || {
        std::fs::read_dir(&cache).map_or(0, |entries| {
            entries
                .flatten()
                .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
                .count()
        }) == 1
    });
    twice.close();
    until("the kept folder goes with its window", || !kept.exists());
}

/// A member that is a symbolic link -- to a secret key outside the archive
/// -- is never handed to an application, by Open or by Open With: a toast
/// says what it is and how to see it. A special member, which extraction
/// skips, is said as no file; a regular one, of another archive, still
/// opens.
fn unopened_members() {
    // The kit's directory (§5d rule 31), whose path is short wherever it
    // lies: the secret's path is the members' link, which a tar header
    // holds to 100 bytes, and under CARGO_TARGET_TMPDIR it is as long as
    // the checkout's.
    let root = atomos_testkit::shallow::directory("unopened")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let secret = root.path().join("id_ed25519");
    std::fs::write(&secret, b"secret").unwrap_or_else(|error| panic!("{}", said(&error)));
    let path = root.path().join("links.tar");
    tar_with(
        &path,
        &[
            ("notes.pdf", b'2', &secret.to_string_lossy()),
            ("pipe", b'6', ""),
            ("Tom & Jerry <b>.pdf", b'2', &secret.to_string_lossy()),
        ],
    );
    let window = window();
    opened(&window, &path);
    activate_row(&window, "notes.pdf");
    toasted(
        &window,
        "\u{201c}notes.pdf\u{201d} is a link; extract it to see where it points.",
    );
    dismiss_toasts(&window);
    select(&window, &["notes.pdf"]);
    act(&window, "win.open-with", None);
    toasted(&window, "is a link");
    dismiss_toasts(&window);
    // A name is said as it is, never read as markup.
    activate_row(&window, "Tom & Jerry <b>.pdf");
    until("the name said as it is", || {
        toast_says(&window, "\u{201c}Tom & Jerry <b>.pdf\u{201d} is a link")
    });
    dismiss_toasts(&window);
    activate_row(&window, "pipe");
    // The extraction says first that it skipped the pipe.
    until("a toast saying the pipe is no file", || {
        toast_says(
            &window,
            "\u{201c}pipe\u{201d} is not a file; extract it to see what it is.",
        ) || {
            dismiss_shown(&window);
            false
        }
    });
    dismiss_toasts(&window);
    // Nothing was launched: a launch fails here, and would be said within
    // the window.
    ran_for(std::time::Duration::from_millis(500));
    assert!(!toast_says(&window, "could not be opened"));
    // The link stays a link, and the key is untouched.
    let folder = glib::MainContext::default()
        .block_on(window.opened_folder())
        .unwrap_or_else(|| panic!("no folder"));
    assert!(
        opened_member(&folder, "notes.pdf")
            .and_then(|link| std::fs::symlink_metadata(link).ok())
            .is_some_and(|metadata| metadata.file_type().is_symlink())
    );
    assert_eq!(std::fs::read(&secret).ok(), Some(b"secret".to_vec()));
    // A regular member is handed on: its launch fails here, and is said.
    opened(&window, &made(root.path(), "project.tar.gz"));
    activate_row(&window, "notes.txt");
    toasted(&window, "could not be opened");
    dismiss_toasts(&window);
    let handed = opened_member(&folder, "notes.txt").unwrap_or_else(|| panic!("no member"));
    // Another archive opened in the window, its member of the same name a
    // link to the key: the file handed on is never replaced by the link.
    let swapped = root.path().join("swapped.tar");
    tar_with(&swapped, &[("notes.txt", b'2', &secret.to_string_lossy())]);
    opened(&window, &swapped);
    activate_row(&window, "notes.txt");
    toasted(&window, "is a link");
    assert_eq!(std::fs::read(&handed).ok(), Some(b"Notes.\n".to_vec()));
    assert!(
        std::fs::symlink_metadata(&handed).is_ok_and(|metadata| metadata.file_type().is_file())
    );
    window.destroy();
}

/// Where the member `name` was opened beneath the window's folder: in the
/// folder made last, by the folder's own time, of those that hold it.
fn opened_member(folder: &Path, name: &str) -> Option<PathBuf> {
    let mut found: Vec<(Option<std::time::SystemTime>, PathBuf)> = std::fs::read_dir(folder)
        .ok()?
        .flatten()
        .filter(|entry| std::fs::symlink_metadata(entry.path().join(name)).is_ok())
        .map(|entry| {
            let made = entry
                .metadata()
                .and_then(|metadata| metadata.created())
                .ok();
            (made, entry.path().join(name))
        })
        .collect();
    found.sort();
    found.pop().map(|(_, path)| path)
}

/// Whether a toast the window shows says `words`, as it is drawn.
fn toast_says(window: &Window, words: &str) -> bool {
    toasts(window)
        .iter()
        .flat_map(super::descendants)
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .any(|label| label.text().contains(words))
}

/// The toasts the window shows now, each libadwaita's widget of one.
fn toasts(window: &Window) -> Vec<gtk::Widget> {
    super::descendants(window.upcast_ref())
        .into_iter()
        .filter(|widget| widget.type_().name() == "AdwToastWidget")
        .collect()
}

/// Closes every toast the window shows, by its close button, and those
/// queued behind it as they come, until none is left: a toast after is a
/// new one.
fn dismiss_toasts(window: &Window) {
    until("no toast is shown", || {
        dismiss_shown(window);
        toasts(window).is_empty()
    });
}

/// Closes the toast the window shows now, by its close button: the one
/// without a label, the other being the toast's action.
fn dismiss_shown(window: &Window) {
    toasts(window)
        .iter()
        .flat_map(super::descendants)
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .filter(|button| button.label().is_none())
        .for_each(|button| button.emit_clicked());
}

/// A result's toast gives way to a newer result's at once, its action
/// with it (decision 0140): the latest result is the one read, never queued
/// behind an older one.
fn toasts_replaced() {
    let (window, _root, _path) = operated("project.tar.gz");
    let followed = std::rc::Rc::new(std::cell::Cell::new(false));
    window.toast_with("Extraction completed successfully", messages::SHOW_FILES, {
        let followed = followed.clone();
        move || followed.set(true)
    });
    until("the first result shown", || {
        toast_says(&window, "Extraction completed")
    });
    window.toast("\u{201c}new.zip\u{201d} created successfully");
    until("the newer result alone", || {
        toast_says(&window, "created successfully") && !toast_says(&window, "Extraction completed")
    });
    let actions: Vec<String> = toasts(&window)
        .iter()
        .flat_map(super::descendants)
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .filter(gtk::prelude::WidgetExt::is_visible)
        .filter_map(|button| button.label().map(String::from))
        .filter(|label| !label.is_empty())
        .collect();
    assert_eq!(
        actions,
        Vec::<String>::new(),
        "the older result's action stays"
    );
    assert!(!followed.get());
    dismiss_toasts(&window);
    window.destroy();
}

/// Clicks the action of the toast the window shows, the button labelled
/// `label`, once it shows.
#[track_caller]
fn toast_answered(window: &Window, label: &str) {
    let action = || {
        toasts(window)
            .iter()
            .flat_map(super::descendants)
            .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
            .find(|button| button.label().as_deref() == Some(label))
    };
    until(&format!("a toast's {label:?}"), || action().is_some());
    action()
        .unwrap_or_else(|| panic!("no {label}"))
        .emit_clicked();
    drained();
}

/// The kit's operations of the application.
fn operations_of_application() -> Operations {
    Operations::of(&registered()).unwrap_or_else(|| panic!("no operations"))
}

/// The operation of the indicator titled `title`, once it shows: the kit
/// shows work that runs on after its delay.
#[track_caller]
fn shown_operation(operations: &Operations, title: &str) -> Operation {
    let found = || {
        let model = operations.model();
        (0..model.n_items())
            .filter_map(|index| model.item(index).and_downcast::<Operation>())
            .find(|operation| operation.title() == title)
    };
    until(&format!("the indicator shows {title:?}"), || {
        found().is_some()
    });
    found().unwrap_or_else(|| panic!("no {title}"))
}

/// Runs `work`, the `task` it does, in `session`'s scope `scope` as
/// `title`, its result put in the cell returned once it ends.
fn started<T: Send + 'static>(
    session: &atomos_archive_manager::session::Session,
    scope: Scope,
    task: Task,
    title: &'static str,
    work: impl FnOnce(&atomos_archive_manager_model::control::Control) -> Result<T, Error>
    + Send
    + 'static,
) -> std::rc::Rc<std::cell::RefCell<Option<Result<T, Failure>>>> {
    let ended = std::rc::Rc::new(std::cell::RefCell::new(None));
    let held = ended.clone();
    let running = session.clone();
    glib::spawn_future_local(async move {
        held.replace(Some(running.run(scope, task, title, work).await));
    });
    ended
}

/// A gate work waits at until the test opens it: a flag under a lock, and
/// the condition variable that wakes the work when the flag is set.
#[derive(Clone, Default)]
struct Gate(std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);

impl Gate {
    /// Opens the gate, waking every work waiting at it.
    fn open(&self) {
        let (open, opened) = &*self.0;
        *open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        opened.notify_all();
    }

    /// Waits until the gate is open, an answer's bound at most.
    fn passed(&self) {
        let (open, opened) = &*self.0;
        let (_held, waited) = opened
            .wait_timeout_while(
                open.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                Timeout::Answer.duration(),
                |open| !*open,
            )
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(!waited.timed_out(), "the gate was not opened in time");
    }
}

/// Work waiting until it is cancelled, a quarter of it done: woken by the
/// cancel, a whole case's bound at most -- the cancel comes after the
/// case's own waits, each an answer's.
fn waiting(control: &atomos_archive_manager_model::control::Control) -> Result<(), Error> {
    control.begin(4);
    control.advance(1);
    assert!(
        control.cancelled_within(Timeout::Scenario.duration()),
        "the work was not cancelled within a case's bound"
    );
    control.checked()
}

/// Work runs as an operation of the kit's indicator, at the sidebar's
/// bottom while the sidebar shows: its progress read from the engine's
/// control, the window's changes off while it runs, cancelled by the
/// indicator's Cancel and said by nothing else. A panic in the work is
/// said as a fault, by the alert, by the operation and by the journal as a
/// warning.
fn stopped() {
    let (window, _root, _path) = operated("project.tar.gz");
    let session = window.session();
    let operations = operations_of_application();
    let ended = started(&session, Scope::View, Task::Testing, "waiting", waiting);
    until("the work runs", || session.busy());
    assert!(!enabled(&window, "win.delete"));
    assert!(
        enabled(&window, "win.find"),
        "the archive is searched while work runs"
    );
    let operation = shown_operation(&operations, "waiting");
    until("its progress is read", || operation.determinate());
    assert!((operation.fraction() - 0.25).abs() < f64::EPSILON);
    assert!(part::<Indicator>(&window, "sidebar_indicator").is_visible());
    assert!(
        !part::<Indicator>(&window, "content_indicator").is_visible(),
        "the content's indicator is the sidebar's while it shows"
    );
    operation.cancel();
    until("the work ends", || ended.borrow().is_some());
    let result = ended.take().unwrap_or_else(|| panic!("no result"));
    assert!(matches!(result, Err(Failure::Engine(Error::Cancelled))));
    assert_eq!(operation.state(), State::Cancelled);
    operations::failed(
        &window,
        messages::TESTING_FAILED,
        &[],
        &Failure::Engine(Error::Cancelled),
    );
    drained();
    assert!(window.visible_dialog().is_none(), "a cancel is no failure");
    assert!(enabled(&window, "win.delete"));
    let panicked = completed("the operation", {
        let session = session.clone();
        async move {
            session
                .run(
                    Scope::View,
                    Task::Testing,
                    "panicking",
                    |_| -> Result<(), Error> { panic!("on purpose") },
                )
                .await
        }
    });
    assert!(matches!(panicked, Err(Failure::Panicked)));
    operations::failed(
        &window,
        messages::TESTING_FAILED,
        &[],
        &panicked.err().unwrap_or(Failure::Panicked),
    );
    let (heading, body) = alert(&window);
    assert_eq!(heading, "An error occurred while testing archive.");
    assert_eq!(body, "An error occurred.");
    let fault = journal::awaited(Sought::Failure("An error occurred while testing archive."));
    assert_eq!(fault.priority, Priority::Warning);
    assert_eq!(
        fault.text,
        "An error occurred while testing archive.: the operation's thread ended in a panic"
    );
    respond(&window, "_Close");
    // The engine's failure is said in the operation, in words.
    let fail = Gate::default();
    let failing = fail.clone();
    let failed = started(
        &session,
        Scope::View,
        Task::Testing,
        "failing",
        move |_| -> Result<(), Error> {
            failing.passed();
            Err(Error::AddedToItself)
        },
    );
    let operation = shown_operation(&operations, "failing");
    fail.open();
    until("the work fails", || failed.borrow().is_some());
    assert!(matches!(
        failed.take(),
        Some(Err(Failure::Engine(Error::AddedToItself)))
    ));
    assert_eq!(operation.state(), State::Failed);
    assert_eq!(
        operation.status(),
        messages::translated(messages::ADDED_TO_ITSELF)
    );
    panicked_said(&session, &operations);
    window.destroy();
}

/// Work that panicked fails its operation in the general words.
fn panicked_said(session: &Session, operations: &Operations) {
    let gate = Gate::default();
    let opened = gate.clone();
    let fell = started(
        session,
        Scope::View,
        Task::Testing,
        "falling",
        move |_| -> Result<(), Error> {
            opened.passed();
            panic!("on purpose")
        },
    );
    let operation = shown_operation(operations, "falling");
    gate.open();
    until("the work panics", || fell.borrow().is_some());
    assert!(matches!(fell.take(), Some(Err(Failure::Panicked))));
    assert_eq!(operation.state(), State::Failed);
    assert_eq!(
        operation.status(),
        messages::translated(messages::OPERATION_FAILED)
    );
}

/// A window closed while work runs: what it shows -- a look at the archive
/// -- stops with it, what it writes runs on, the application held, until
/// it ends; neither says anything in the closed window, and work asked
/// after never starts.
fn closed_with_work() {
    let (window, _root, _path) = operated("project.tar.gz");
    let session = window.session();
    let operations = operations_of_application();
    let release = Gate::default();
    let released = release.clone();
    let written = started(&session, Scope::Write, Task::Adding, "writing", move |_| {
        released.passed();
        Ok(7)
    });
    let failing_release = release.clone();
    let failed = started(&session, Scope::Write, Task::Adding, "failing", move |_| {
        failing_release.passed();
        Err::<(), _>(Error::AddedToItself)
    });
    let looked = started(&session, Scope::View, Task::Testing, "looking", waiting);
    let writing = shown_operation(&operations, "writing");
    let failing = shown_operation(&operations, "failing");
    let looking = shown_operation(&operations, "looking");
    // The last window asks first, naming the writes alone; Back keeps it
    // open with all of its work.
    window.close();
    let asked = question(&operations);
    assert_eq!(asked.heading().as_deref(), Some("Operations Still Running"));
    assert_eq!(listed(&asked), ["writing", "failing"]);
    answer(&asked, "_Back");
    until("the question gone", || operations.asking().is_none());
    drained();
    assert!(window.is_visible());
    assert!(looking.running() && writing.running());
    // Kept running: the window closes, its views stop, its writes run on,
    // and the session's end and sleep are held off for them.
    let services = Services::get().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let held = session::Inhibition {
        application: application::PROGRAM.identifier.word().to_owned(),
        why: "Operations are running".to_owned(),
        flags: Reason::Writing.flags().bits(),
    };
    until("the session holds the writes' inhibition", || {
        services.held() == [held.clone()]
    });
    window.close();
    answer(&question(&operations), "_Keep Running");
    until("the window closed", || !window.is_visible());
    assert_eq!(
        services.held(),
        [held],
        "let go with the window while its writes run"
    );
    until("the look stops", || looked.borrow().is_some());
    assert!(matches!(looked.take(), Some(Err(Failure::Closed))));
    assert_eq!(looking.state(), State::Cancelled);
    assert!(writing.running(), "the write runs on");
    assert!(operations.holds(), "the application waits for it");
    release.open();
    until("the writes end", || {
        written.borrow().is_some() && failed.borrow().is_some()
    });
    assert!(matches!(written.take(), Some(Err(Failure::Closed))));
    assert_eq!(writing.state(), State::Finished);
    // A write that failed after its window closed is said by the
    // operation -- the notification's words -- and the journal, not by an
    // alert nobody sees.
    assert!(matches!(failed.take(), Some(Err(Failure::Closed))));
    assert_eq!(failing.state(), State::Failed);
    assert_eq!(
        failing.status(),
        messages::translated(messages::ADDED_TO_ITSELF)
    );
    // The journal says the task by its kind, never the operation's title,
    // which names the archive (REQ-SEC-250).
    let unwritten = journal::awaited(Sought::Failure(Task::Adding.failed()));
    assert_eq!(unwritten.priority, Priority::Warning);
    assert_eq!(
        unwritten.text,
        "files could not be added to an archive after its window closed: an archive cannot \
         be added to itself"
    );
    assert!(!session.busy());
    until("the session lets it go", || services.held().is_empty());
}

/// The question the kit asks of the closing window, once asked.
fn question(operations: &Operations) -> adw::AlertDialog {
    until("the question asked", || operations.asking().is_some());
    operations.asking().unwrap_or_else(|| panic!("no question"))
}

/// The titles of the work `question` lists.
fn listed(question: &adw::AlertDialog) -> Vec<String> {
    question.extra_child().map_or_default(|list| {
        super::descendants(&list)
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
            .filter(|label| label.is_visible() && label.has_css_class("heading"))
            .map(|label| label.label().to_string())
            .collect()
    })
}

/// Answers `question` by its button labelled `label`, as a person does.
fn answer(question: &adw::AlertDialog, label: &str) {
    super::descendants(question.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.label().as_deref() == Some(label))
        .unwrap_or_else(|| panic!("no button {label:?}"))
        .emit_clicked();
}

/// Closing the window while a write runs, and cancelling it: the engine's
/// control is cancelled, the write ends as the window's close, and the
/// window closes.
///
/// The close is the cause, so the session has it before the work hears
/// of the cancel: the work's end, however soon it comes, finds the window
/// closed. Under load, with the cancel sent first, a write that ended
/// before the window's close ran came back as the engine's cancel.
fn closed_and_cancelled() {
    let (window, _root, _path) = operated("project.tar.gz");
    let session = window.session();
    let operations = operations_of_application();
    let written = started(&session, Scope::Write, Task::Adding, "cancelled", waiting);
    let writing = shown_operation(&operations, "cancelled");
    // The cancel comes from the question's answer, on this thread.
    let closed_when_cancelled = std::rc::Rc::new(std::cell::Cell::new(None));
    writing.cancellable().connect_cancelled_local({
        let seen = std::rc::Rc::clone(&closed_when_cancelled);
        let session = session.downgrade();
        move |_| seen.set(session.upgrade().map(|session| session.is_closed()))
    });
    window.close();
    let asked = question(&operations);
    assert_eq!(asked.heading().as_deref(), Some("Operation Still Running"));
    assert_eq!(listed(&asked), ["cancelled"]);
    answer(&asked, "_Cancel Operation");
    until("the window closed", || !window.is_visible());
    until("the write stops", || written.borrow().is_some());
    assert_eq!(
        closed_when_cancelled.get(),
        Some(true),
        "the session had the window's close before the work heard of the cancel"
    );
    assert!(matches!(written.take(), Some(Err(Failure::Closed))));
    assert_eq!(writing.state(), State::Cancelled);
    until("the application let go", || !operations.holds());
}

/// A read-only archive: nothing that would change it is on.
fn read_only() {
    let root = scratch("read-only-");
    let path = made(root.path(), "project.tar.gz");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the archive this test just made, read-only"
    )]
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window();
    opened(&window, &path);
    assert!(!window.session().modifiable());
    for action in [
        "win.add-files",
        "win.add-folders",
        "win.delete",
        "win.rename",
    ] {
        assert!(!enabled(&window, action), "{action}");
    }
    let add: gtk::MenuButton = part(&window, "add_button");
    assert!(!add.is_sensitive());
    assert!(enabled(&window, "win.extract-files"));
    // A single compressed file is read, but never changed.
    let single = root.path().join("notes.txt.gz");
    let _ = laid_out(root.path());
    let _ = made_of(
        root.path(),
        "notes.txt.gz",
        &[root.path().join("project/notes.txt")],
    );
    opened(&window, &single);
    assert!(!window.session().modifiable());
    // A Java archive is a ZIP read alone, as upstream's MIME types say.
    let zip = made(root.path(), "library.zip");
    let jar = root.path().join("library.jar");
    moved(
        replacement::Name::path(&zip),
        replacement::Name::path(&jar),
        Existing::Refused,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    opened(&window, &jar);
    assert!(!window.session().modifiable());
    assert!(!enabled(&window, "win.delete"));
    // A writable archive in a folder that is not: its replacement could
    // not be made beside it.
    let locked = scratch("locked-");
    let inside = made(locked.path(), "project.zip");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch folder, closed to provoke"
    )]
    std::fs::set_permissions(locked.path(), std::fs::Permissions::from_mode(0o555))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    opened(&window, &inside);
    let modifiable = window.session().modifiable();
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch folder, opened again"
    )]
    std::fs::set_permissions(locked.path(), std::fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(!modifiable);
    window.destroy();
}

/// A tar archive of `members` -- each a name, a type flag and a link's
/// target -- with no data, its headers written by hand.
fn tar_with(path: &Path, members: &[(&str, u8, &str)]) {
    let mut bytes = Vec::new();
    for (name, kind, link) in members {
        assert!(
            name.len() <= 100 && link.len() <= 100,
            "a tar header holds a name and a link of 100 bytes each: {name:?}, {link:?}"
        );
        let mut header = [0_u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0001750\0");
        header[116..124].copy_from_slice(b"0001750\0");
        header[124..136].copy_from_slice(b"00000000000\0");
        header[136..148].copy_from_slice(b"14577276600\0");
        header[156] = *kind;
        header[157..157 + link.len()].copy_from_slice(link.as_bytes());
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        header[148..156].copy_from_slice(b"        ");
        let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        bytes.extend_from_slice(&header);
    }
    bytes.extend_from_slice(&[0_u8; 1024]);
    std::fs::write(path, bytes).unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// Entries whose names lead outside the archive are left out, the banner
/// says how many, and the archive is not changed.
fn refused_names() {
    let root = scratch("refused-");
    let path = root.path().join("evil.tar");
    tar_with(
        &path,
        &[
            ("../evil.txt", b'0', ""),
            ("fine.txt", b'0', ""),
            ("deep/../../climb.txt", b'0', ""),
        ],
    );
    let window = window();
    opened(&window, &path);
    assert_eq!(names(&window), ["fine.txt"].map(String::from));
    let banner: adw::Banner = part(&window, "refused_banner");
    assert!(banner.is_revealed());
    assert_eq!(window.session().refused(), 2);
    assert!(banner.title().contains('2'), "{}", banner.title());
    window.destroy();
}

/// Every operation on a window without an archive does nothing.
fn without_archive() {
    let window = window_without_archive();
    for operation in [
        operations::delete,
        operations::rename,
        operations::save_as,
        operations::test,
        operations::properties,
        operations::reload,
    ] {
        operation(&window);
    }
    operations::extract(&window, false);
    drained();
    assert!(window.visible_dialog().is_none());
    let request = Request {
        positions: Vec::new(),
        base: Name::root(),
        keep_structure: true,
        skip_newer: false,
        replace: Replace::All,
    };
    let place = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    assert!(!completed("the operation", {
        let window = window.clone();
        let place = place.clone();
        async move { operations::extract_into(&window, request, &place, true, Scope::Write).await }
    }));
    assert!(!completed("the operation", {
        let window = window.clone();
        async move { operations::saved_as(&window, &place.join("copy.zip")).await }
    }));
    window.destroy();
}

/// A reload stays in the folder shown while the archive still has it, goes
/// to the top where it does not, and says an archive gone.
fn reloaded() {
    let (window, root, path) = operated("project.tar.gz");
    let session = window.session();
    activate_row(&window, "docs");
    act(&window, "win.reload", None);
    until("the archive is read again", || !session.busy());
    assert_eq!(session.location(), "/docs");
    assert!(session.can_go_back());
    let other = made_of(
        root.path(),
        "other.tar.gz",
        &[root.path().join("project/notes.txt")],
    );
    // The archive replaced by another under its name, as a person's other
    // program may.
    moved(
        replacement::Name::path(&other),
        replacement::Name::path(&path),
        Existing::Replaced,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.reload", None);
    until("the other archive is read", || {
        names(&window) == ["notes.txt"]
    });
    assert_eq!(session.location(), "/");
    assert!(!session.can_go_back(), "the way back led into what is gone");
    std::fs::remove_file(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.reload", None);
    assert_eq!(
        alert(&window).0,
        "Could not open \u{201c}project.tar.gz\u{201d}"
    );
    respond(&window, "_Close");
    window.destroy();
}

/// An archive whose names climb out of it, drawn: the bar over the list
/// says how many names were left out, and the list shows the rest.
fn refused_drawn() {
    let root = scratch("refused-");
    let path = root.path().join("download.tar");
    tar_with(
        &path,
        &[
            ("../../.bashrc", b'0', ""),
            ("readme.txt", b'0', ""),
            ("docs/../../climb.txt", b'0', ""),
        ],
    );
    let window = super::pictured();
    opened(&window, &path);
    assert_eq!(names(&window), ["readme.txt"].map(String::from));
    let banner: adw::Banner = part(&window, "refused_banner");
    assert!(banner.is_revealed());
    super::compared(&window, "refused");
    window.destroy();
}

/// Work that runs past a second is listed at the sidebar's bottom, each
/// operation by its name and a pie of how far it is.
fn work_drawn() {
    let root = scratch("working-");
    let path = made(root.path(), "project.tar.gz");
    let window = super::pictured();
    opened(&window, &path);
    let operations = operations_of_application();
    let started: Vec<Operation> = [
        (
            messages::filled(messages::EXTRACTING, &["photos.zip"]),
            0.25,
        ),
        (messages::filled(messages::ADDING, &["project.tar.gz"]), 0.5),
    ]
    .iter()
    .map(|(title, fraction)| {
        let operation = operations.start(title, Scope::Write);
        operation.progress(*fraction);
        operation
    })
    .collect();
    until("the work is listed", || operations.model().n_items() == 2);
    assert!(part::<Indicator>(&window, "sidebar_indicator").is_visible());
    super::compared(&window, "operations");
    for operation in &started {
        operation.finish();
    }
    // Ended work stays listed a while: gone before the next test's window.
    until("the work is gone", || operations.model().n_items() == 0);
    window.destroy();
}

/// The address of the folder at `path`, as a launcher hands it over.
fn address(path: &Path) -> String {
    gio::File::for_path(path).uri().to_string()
}
