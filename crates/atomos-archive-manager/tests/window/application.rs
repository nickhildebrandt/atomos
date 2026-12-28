// SPDX-License-Identifier: GPL-3.0-or-later

//! The application run as the program runs it: its command line and the
//! batch operations it asks, the archives given, a new archive, opening
//! one, the manual, and translations refused.

use std::cell::RefCell;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use adw::prelude::*;
use atomos_activation::Request;
use atomos_archive_manager::application;
use atomos_archive_manager::batch;
use atomos_archive_manager::extract_dialog::ExtractDialog;
use atomos_archive_manager::new_archive::NewArchive;
use atomos_archive_manager::settings::keys as setting;
use atomos_archive_manager::window::Window;
use atomos_archive_manager_model::command_line::Batch;
use atomos_archive_manager_model::register::{self, Partial};
use atomos_desktop_testkit::activation;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::wait::until_undrained;
use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_HELP_NOT_SHOWN;

use super::{
    alert, dialog, dialog_compared, dismissed, drained, fresh_settings, laid_out, linked_reader,
    made, made_of, names, opened, part, program_path, registered, respond, said, scratch, toasted,
    until, window,
};

/// The test of the application before anything gave it its settings: the
/// first of the run, since the window tests give the kit the settings
/// their windows keep their size in.
pub(crate) fn unlaunched_tests() -> Vec<Test> {
    vec![Test::new(
        "before_the_command_line_nothing_opens",
        before_the_command_line,
    )]
}

/// The tests of this module.
pub(crate) fn application_tests() -> Vec<Test> {
    vec![
        Test::new("the_archives_given_open_each_in_a_window", archives_given),
        Test::new("the_options_ask_a_batch_or_none", options),
        Test::new("a_new_archive_is_named_checked_and_started", new_archive),
        Test::new("an_archive_chosen_opens_in_a_free_window", open_chosen),
        Test::new("the_batch_adds_files_to_an_archive", batch_added),
        Test::new("the_batch_extracts_archives_where_asked", batch_extracted),
        Test::new("the_batch_s_failures_keep_the_window", batch_failures),
        Test::new("the_manual_that_cannot_open_is_said", manual),
        Test::new("quitting_closes_every_window_which_saves", quit),
        Test::new(
            "a_setting_s_action_follows_its_key_in_the_next_window_after_one_closed",
            setting_followed,
        ),
        Test::new("folders_left_by_ended_processes_are_swept", sweep),
        Test::new(
            "refused_translations_leave_the_messages_english",
            translations,
        ),
    ]
}

/// The windows of the application.
fn windows(application: &adw::Application) -> Vec<Window> {
    application
        .windows()
        .into_iter()
        .filter_map(|shown| shown.downcast::<Window>().ok())
        .collect()
}

/// Runs the application with `arguments`, and calls `body` once its first
/// window is added; the run ends when every window is closed. The exit
/// code.
fn run(arguments: &[&str], body: impl FnOnce(&adw::Application) + 'static) -> glib::ExitCode {
    let application = registered();
    assert!(
        windows(&application).is_empty(),
        "windows left by earlier tests"
    );
    let held = application.clone();
    let body = RefCell::new(Some(body));
    let handler = application.connect_window_added(move |_, _| {
        if let Some(body) = body.borrow_mut().take() {
            let held = held.clone();
            glib::idle_add_local_once(move || body(&held));
        }
    });
    let mut all = vec!["atomos-archive-manager"];
    all.extend_from_slice(arguments);
    let code = application.run_with_args(&all);
    application.disconnect(handler);
    code
}

/// Closes every window of the application, and waits until they are gone.
fn closed_all(application: &adw::Application) {
    for shown in application.windows() {
        shown.close();
    }
    until_undrained("the windows closed", || application.windows().is_empty());
}

/// Before the command line is read, an activation opens no window, and
/// the actions that need a window do nothing.
fn before_the_command_line() {
    let application = registered();
    application.activate();
    for action in ["new", "open", "help"] {
        application.activate_action(action, None);
    }
    drained();
    assert_eq!(
        windows(&application),
        [] as [atomos_archive_manager::window::Window; 0]
    );
}

/// The one run of the application this process may make (`GApplication`
/// parses a command line once): each archive given opens in a window of
/// its own; an archive a launcher hands over the bus (`Open`, decision
/// 0239) opens in a window of its own too; and an activation then
/// presents the window shown last, and opens none; an archive a launcher
/// hands again while it is open presents its window again, read by the one
/// reader it has.
fn archives_given() {
    let root = scratch("given-");
    let first = made(root.path(), "first.tar.gz");
    let second = made(root.path(), "second.zip");
    let launched = made(root.path(), "launched.tar.gz");
    let uri = gio::File::for_path(&launched).uri().to_string();
    // The first archive again, by another spelling of its path.
    let again = gio::File::for_path(root.path().join(".").join("first.tar.gz"))
        .uri()
        .to_string();
    let seen = Rc::new(RefCell::new(Vec::new()));
    let held = seen.clone();
    let code = run(
        &[&first.to_string_lossy(), &second.to_string_lossy()],
        move |application| {
            until("both windows", || windows(application).len() == 2);
            for shown in windows(application) {
                until("the archive opens", || shown.session().archive().is_some());
                held.borrow_mut()
                    .push(shown.title().unwrap_or_default().to_string());
            }
            activation::ask(
                application::PROGRAM.identifier.word(),
                Request::Open(std::slice::from_ref(&uri)),
                Some(activation::TOKEN),
            )
            .unwrap_or_else(|error| panic!("{}", said(&error)));
            until("the launcher's archive's window", || {
                windows(application).len() == 3
            });
            for shown in windows(application) {
                until("the archive opens", || shown.session().archive().is_some());
            }
            // An archive asked for again while it is open: its window is
            // presented again, and no second window -- no second reader --
            // reads it again.
            let read = |application: &adw::Application| -> Vec<_> {
                windows(application)
                    .iter()
                    .map(|shown| {
                        shown
                            .session()
                            .archive()
                            .map(|archive| Arc::as_ptr(&archive))
                    })
                    .collect()
            };
            let before = read(application);
            activation::ask(
                application::PROGRAM.identifier.word(),
                Request::Open(std::slice::from_ref(&again)),
                Some(activation::TOKEN),
            )
            .unwrap_or_else(|error| panic!("{}", said(&error)));
            drained();
            held.borrow_mut().push(format!(
                "again: {} windows, {}",
                windows(application).len(),
                if read(application) == before {
                    "none read again"
                } else {
                    "read again"
                }
            ));
            application.activate();
            drained();
            held.borrow_mut().push(format!(
                "{} windows, {} empty",
                windows(application).len(),
                windows(application)
                    .iter()
                    .filter(|shown| !shown.session().loaded())
                    .count()
            ));
            // With no window left, an activation opens an empty one.
            let kept = application.hold();
            closed_all(application);
            application.activate();
            drained();
            held.borrow_mut().push(format!(
                "after closing: {} windows, {} empty",
                windows(application).len(),
                windows(application)
                    .iter()
                    .filter(|shown| !shown.session().loaded())
                    .count()
            ));
            drop(kept);
            closed_all(application);
        },
    );
    assert_eq!(code, glib::ExitCode::SUCCESS);
    let mut seen = seen.borrow().clone();
    seen.sort();
    assert_eq!(
        seen,
        [
            "3 windows, 0 empty",
            "after closing: 1 windows, 1 empty",
            "again: 3 windows, none read again",
            "first.tar.gz",
            "second.zip"
        ]
        .map(String::from)
    );
}

/// The program run as a person runs it, for a batch that asks nothing --
/// this program linked under the program's name, which runs the Archive
/// Manager's own run with the reader the tests built, as the program runs
/// it with the installed one, which an image alone carries: its exit code.
fn program(arguments: &[&str]) -> Option<i32> {
    atomos_testkit::run::Run::new(program_path())
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .status
        .code()
}

/// The options read: a batch where one is asked, none otherwise.
fn options() {
    let options = glib::VariantDict::new(None);
    assert_eq!(batch::from_options(&options), None);
    options.insert_value("force", &true.to_variant());
    assert_eq!(
        batch::from_options(&options),
        None,
        "--force asks nothing alone"
    );
    let folder = PathBuf::from("/srv/out");
    options.insert_value("extract-to", &folder.to_variant());
    assert_eq!(
        batch::from_options(&options),
        Some(Batch {
            extract_to: Some(folder),
            force: true,
            ..Batch::default()
        })
    );
    for (option, asked) in [
        (
            "add",
            Batch {
                add: true,
                ..Batch::default()
            },
        ),
        (
            "extract",
            Batch {
                extract: true,
                ..Batch::default()
            },
        ),
        (
            "extract-here",
            Batch {
                extract_here: true,
                ..Batch::default()
            },
        ),
    ] {
        let options = glib::VariantDict::new(None);
        options.insert_value(option, &true.to_variant());
        assert_eq!(batch::from_options(&options), Some(asked), "{option}");
    }
    assert!(
        Batch {
            add: true,
            ..Batch::default()
        }
        .adds()
    );
    assert!(
        !Batch {
            extract: true,
            ..Batch::default()
        }
        .adds()
    );
}

/// Runs `batch` on `paths` in a window of its own, as the command line
/// does, calls `body` with the window, and waits until it is closed.
fn batched(batch: &Batch, paths: &[PathBuf], body: impl FnOnce(&Window)) {
    let application = registered();
    let before = windows(&application);
    batch::run(
        &application,
        &fresh_settings(),
        &linked_reader(),
        batch,
        paths,
    );
    let shown = windows(&application)
        .into_iter()
        .find(|shown| !before.contains(shown))
        .unwrap_or_else(|| panic!("no window for the batch"));
    body(&shown);
    until("the batch's window closes", || {
        !windows(&application).contains(&shown)
    });
}

/// A new archive: its name, type and folder asked; a missing name, a
/// folder that cannot be written and a file already there said or asked;
/// then shown, empty, in the free window, and its type remembered.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the files and folders of this test's scratch tree"
)]
fn new_archive() {
    let root = scratch("new-");
    let application = registered();
    let window = window();
    window.present();
    application.activate_action("new", None);
    let asked: NewArchive = dialog(&window);
    dialog_compared(&asked, "new-archive", &glib::home_dir());
    asked.folder_chosen(Err(glib::Error::new(
        gtk::DialogError::Dismissed,
        "dismissed",
    )));
    asked.folder_chosen(Ok(gio::File::for_path(root.path())));
    let location: adw::ActionRow = part(&asked, "location_row");
    location.emit_by_name::<()>("activated", &[]);
    drained();
    super::close_chooser();
    let name: adw::EntryRow = part(&asked, "name_row");
    let kind: adw::ComboRow = part(&asked, "extension_row");
    name.set_text("  ");
    asked.chosen();
    assert_eq!(alert(&window).1, "You have to specify an archive name.");
    respond(&window, "_Close");
    // The extensions offered: the ZIP's is chosen.
    let extensions = kind.model().unwrap_or_else(|| panic!("no extensions"));
    let zip = (0..extensions.n_items())
        .find(|position| {
            extensions
                .item(*position)
                .and_downcast::<gtk::StringObject>()
                .is_some_and(|offered| offered.string() == ".zip")
        })
        .unwrap_or_else(|| panic!("no .zip"));
    kind.set_selected(zip);
    name.set_text("made");
    assert_eq!(asked.path(), root.path().join("made.zip"));
    name.set_text("made.ZIP");
    assert_eq!(asked.path(), root.path().join("made.ZIP"));
    name.set_text("made");
    // A folder that cannot be written.
    let locked = root.path().join("locked");
    std::fs::create_dir(&locked).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o500))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    asked.set_folder(&locked);
    asked.chosen();
    assert_eq!(
        alert(&window).1,
        "You don’t have permission to create an archive in this folder"
    );
    respond(&window, "_Close");
    asked.set_folder(root.path());
    // A file already there: asked, kept, then replaced.
    std::fs::write(root.path().join("made.zip"), "")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    asked.chosen();
    assert_eq!(
        alert(&window).0,
        "A file named “made.zip” already exists.  Do you want to replace it?"
    );
    respond(&window, "_Cancel");
    asked.chosen();
    respond(&window, "_Replace");
    until("the new archive is started", || {
        window.session().pending().is_some()
    });
    assert_eq!(window.title().as_deref(), Some("made.zip"));
    assert!(window.session().loaded());
    assert_eq!(window.settings().string(setting::DEFAULT_EXTENSION), ".zip");
    // Now this window shows an archive: the next new one gets a window of
    // its own, and Cancel and closing give nothing.
    application.activate_action("new", None);
    let asked: NewArchive = dialog(&window);
    let cancel = super::descendants(asked.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.label().as_deref() == Some("_Cancel"))
        .unwrap_or_else(|| panic!("no cancel"));
    cancel.emit_clicked();
    drained();
    application.activate_action("new", None);
    dismissed(&window);
    application.activate_action("new", None);
    let asked: NewArchive = dialog(&window);
    asked.set_folder(root.path());
    part::<adw::EntryRow>(&asked, "name_row").set_text("second");
    asked.chosen();
    until("a second window", || windows(&application).len() == 2);
    let second = windows(&application)
        .into_iter()
        .find(|shown| shown != &window)
        .unwrap_or_else(|| panic!("no second window"));
    assert!(second.session().pending().is_some());
    second.destroy();
    window.destroy();
    // An extension the types lack chooses the first.
    let odd = NewArchive::new(root.path(), "odd", ".none");
    assert_eq!(
        odd.extension(),
        NewArchive::new(root.path(), "odd", "").extension()
    );
    std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// An archive chosen in the file chooser: opened in the active window
/// where it shows none, in a new one where it does; a dismissed chooser
/// opens nothing.
fn open_chosen() {
    let root = scratch("chosen-");
    let path = made(root.path(), "chosen.tar.xz");
    let application = registered();
    application::open_chosen(&application, Ok(gio::File::for_path(&path)));
    drained();
    assert!(windows(&application).is_empty(), "no window to open it in");
    let window = window();
    window.present();
    application.activate_action("open", None);
    super::close_chooser();
    application::open_chosen(
        &application,
        Err(glib::Error::new(gtk::DialogError::Dismissed, "dismissed")),
    );
    application::open_chosen(&application, Ok(gio::File::for_path(&path)));
    until("the archive opens", || window.session().archive().is_some());
    application::open_chosen(&application, Ok(gio::File::for_path(&path)));
    until("a second window", || windows(&application).len() == 2);
    for shown in windows(&application) {
        shown.destroy();
    }
    // An archive that cannot be read is said.
    let window = super::window();
    let broken = root.path().join("broken.zip");
    std::fs::write(&broken, "no archive").unwrap_or_else(|error| panic!("{}", said(&error)));
    window.open(&broken);
    assert_eq!(alert(&window).0, "Could not open “broken.zip”");
    respond(&window, "_Close");
    let missing = root.path().join("missing.zip");
    window.open(&missing);
    assert_eq!(alert(&window).1, "Archive not found");
    respond(&window, "_Close");
    window.destroy();
}

/// `--add-to` adds the files to the archive, made where it is not there;
/// `--add` asks the archive's name first; a notification at the end where
/// asked; the window closes once done; the program does so alone.
fn batch_added() {
    let root = scratch("batch-add-");
    let project = laid_out(root.path());
    let target = root.path().join("bundle.tar.gz");
    let file = project.join("notes.txt");
    let adding = Batch {
        add_to: Some(target.clone()),
        notify: true,
        ..Batch::default()
    };
    batched(&adding, std::slice::from_ref(&file), |_| ());
    assert!(target.is_file());
    batched(&adding, &[project.join("data.bin")], |_| ());
    let window = window();
    opened(&window, &target);
    assert_eq!(names(&window), ["data.bin", "notes.txt"].map(String::from));
    window.destroy();
    // `--add`: the name asked, in the folder of the first file.
    let asking = Batch {
        add: true,
        ..Batch::default()
    };
    batched(&asking, &[project.join("src")], |shown| {
        let asked: NewArchive = dialog(shown);
        asked.chosen();
    });
    assert!(project.join("src.tar.gz").is_file());
    // Cancelled, the window closes and nothing is made.
    let elsewhere = Batch {
        add: true,
        default_dir: Some(root.path().to_owned()),
        ..Batch::default()
    };
    batched(&elsewhere, std::slice::from_ref(&file), |shown| {
        let asked: NewArchive = dialog(shown);
        assert_eq!(asked.path(), root.path().join("notes.txt.tar.gz"));
        dismissed(shown);
    });
    assert!(!root.path().join("notes.txt.tar.gz").exists());
    // Many files: named after their folder, made there.
    batched(
        &asking,
        &[file.clone(), project.join("data.bin")],
        |shown| {
            let asked: NewArchive = dialog(shown);
            assert_eq!(asked.path(), project.join("project.tar.gz"));
            dismissed(shown);
        },
    );
    // A folder that cannot be written: made at home.
    let locked = root.path().join("locked");
    std::fs::create_dir(&locked).unwrap_or_else(|error| panic!("{}", said(&error)));
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the folder this test just made, closed to provoke"
    )]
    std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o500))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let locked_batch = Batch {
        add: true,
        default_dir: Some(locked.clone()),
        ..Batch::default()
    };
    batched(&locked_batch, std::slice::from_ref(&file), |shown| {
        let asked: NewArchive = dialog(shown);
        assert_eq!(asked.path(), glib::home_dir().join("notes.txt.tar.gz"));
        dismissed(shown);
    });
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the folder this test made, opened again"
    )]
    std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    // The program's application, from its command line.
    let made = root.path().join("program.zip");
    assert_eq!(
        program(&["--add-to", &made.to_string_lossy(), &file.to_string_lossy()]),
        Some(0)
    );
    assert!(made.is_file());
}

/// `--extract-to` extracts into the folder named, made where `--force`
/// says; `--extract-here` beside the archive, in a folder of its own where
/// it holds more than one thing; `--extract` asks where.
fn batch_extracted() {
    let root = scratch("batch-extract-");
    let path = made(root.path(), "project.tar.gz");
    let into = root.path().join("to");
    let forced = Batch {
        extract_to: Some(into.clone()),
        force: true,
        ..Batch::default()
    };
    batched(&forced, std::slice::from_ref(&path), |_| ());
    assert!(into.join("docs/readme.txt").is_file());
    let here = Batch {
        extract_here: true,
        ..Batch::default()
    };
    for _ in 0..2 {
        batched(&here, std::slice::from_ref(&path), |_| ());
    }
    assert!(root.path().join("project/docs/readme.txt").is_file());
    assert!(root.path().join("project (2)/docs/readme.txt").is_file());
    // One thing at the top goes beside the archive.
    let beside = root.path().join("beside");
    std::fs::create_dir(&beside).unwrap_or_else(|error| panic!("{}", said(&error)));
    let single = made_of(
        &beside,
        "single.zip",
        &[root.path().join("project/notes.txt")],
    );
    batched(&here, &[single], |_| ());
    assert!(beside.join("notes.txt").is_file());
    // `--extract`: asked where, from the default folder.
    let asked_into = root.path().join("asked");
    std::fs::create_dir(&asked_into).unwrap_or_else(|error| panic!("{}", said(&error)));
    let asking = Batch {
        extract: true,
        default_dir: Some(root.path().to_owned()),
        ..Batch::default()
    };
    batched(&asking, std::slice::from_ref(&path), |shown| {
        let asked: ExtractDialog = dialog(shown);
        assert_eq!(asked.choice().destination, root.path());
        asked.set_destination(&asked_into);
        asked.chosen();
    });
    assert!(asked_into.join("notes.txt").is_file());
    // What the dialog chose is what is extracted: the files its pattern
    // names, without their folders.
    let flat = root.path().join("flat");
    std::fs::create_dir(&flat).unwrap_or_else(|error| panic!("{}", said(&error)));
    batched(&asking, std::slice::from_ref(&path), |shown| {
        let asked: ExtractDialog = dialog(shown);
        asked.set_destination(&flat);
        part::<gtk::CheckButton>(&asked, "pattern_check").set_active(true);
        part::<gtk::Entry>(&asked, "pattern_entry").set_text("*.txt");
        part::<adw::SwitchRow>(&asked, "keep_row").set_active(false);
        asked.chosen();
    });
    assert!(flat.join("readme.txt").is_file());
    assert!(flat.join("notes.txt").is_file());
    assert!(!flat.join("docs").exists());
    assert!(!flat.join("data.bin").exists());
    // A pattern that names nothing extracts nothing, and the batch ends.
    batched(&asking, std::slice::from_ref(&path), |shown| {
        let asked: ExtractDialog = dialog(shown);
        asked.set_destination(&flat);
        part::<gtk::CheckButton>(&asked, "pattern_check").set_active(true);
        part::<gtk::Entry>(&asked, "pattern_entry").set_text("*.none");
        asked.chosen();
    });
    let plain = Batch {
        extract: true,
        ..Batch::default()
    };
    batched(&plain, std::slice::from_ref(&path), |shown| {
        let _: ExtractDialog = dialog(shown);
        dismissed(shown);
    });
    // No archive given: the window is shown as it is.
    batched(&plain, &[], |shown| {
        assert!(!shown.session().loaded());
        shown.close();
    });
    // The program's application, from its command line.
    let program_into = root.path().join("program");
    assert_eq!(
        program(&[
            "--extract-to",
            &program_into.to_string_lossy(),
            "--force",
            &path.to_string_lossy()
        ]),
        Some(0)
    );
    assert!(program_into.join("notes.txt").is_file());
}

/// A batch that fails says why and keeps its window, until the person
/// closes it.
fn batch_failures() {
    let root = scratch("batch-failed-");
    let project = laid_out(root.path());
    let file = project.join("notes.txt");
    let zip = made(root.path(), "project.zip");
    // A Java archive is read alone, whatever the command line asks.
    let jar = root.path().join("library.jar");
    std::fs::copy(&zip, &jar).unwrap_or_else(|error| panic!("{}", said(&error)));
    let cases = [
        (
            Batch {
                add_to: Some(jar.clone()),
                ..Batch::default()
            },
            file.clone(),
            "Could not add the files to the archive",
        ),
        (
            Batch {
                add_to: Some(root.path().join("bundle.rar")),
                ..Batch::default()
            },
            file.clone(),
            "Could not create the archive",
        ),
        (
            Batch {
                add_to: Some(file.clone()),
                ..Batch::default()
            },
            file.clone(),
            "Could not open \u{201c}notes.txt\u{201d}",
        ),
        (
            Batch {
                add_to: Some(root.path().join("bundle.tar")),
                ..Batch::default()
            },
            root.path().join("missing"),
            "Could not create the archive",
        ),
        (
            Batch {
                extract_here: true,
                ..Batch::default()
            },
            file.clone(),
            "Could not open \u{201c}notes.txt\u{201d}",
        ),
        (
            Batch {
                extract_to: Some(file.join("below")),
                force: true,
                ..Batch::default()
            },
            zip,
            "Extraction not performed",
        ),
    ];
    for (failing, path, heading) in cases {
        batched(&failing, &[path], |shown| {
            assert_eq!(alert(shown).0, heading, "{failing:?}");
            respond(shown, "_Close");
            shown.close();
        });
    }
    assert_eq!(
        std::fs::read(&jar).ok(),
        std::fs::read(root.path().join("project.zip")).ok(),
        "the Java archive is unchanged"
    );
}

/// The manual, where the system cannot open it, is said in a toast, and
/// in the journal as a warning.
fn manual() {
    let application = registered();
    let window = window();
    window.present();
    application.activate_action("help", None);
    toasted(&window, "manual");
    let failure = journal::awaited(Sought::Message(&APP_HELP_NOT_SHOWN));
    assert_eq!(failure.priority, Priority::Warning);
    window.destroy();
}

/// Quitting closes each window, so that each writes what it keeps.
fn quit() {
    let application = registered();
    let first = window();
    first.present();
    let second = window();
    second.present();
    // Both windows hold the schema's name column width; a value written
    // now is overwritten by theirs as they close.
    let settings = first.settings();
    let _ = settings.set_int(setting::NAME_COLUMN_WIDTH, 1);
    // Dialogs over a window, one over the other, go with it.
    application.activate_action("shortcuts", None);
    let _: adw::Dialog = dialog(&second);
    NewArchive::new(&glib::home_dir(), "stacked", ".zip").present(Some(&second));
    let _: NewArchive = dialog(&second);
    application.activate_action("quit", None);
    until("every window is closed", || {
        windows(&application).is_empty()
    });
    assert_eq!(settings.int(setting::NAME_COLUMN_WIDTH), 250);
}

/// A setting's action follows its key in the window opened after one
/// closed: the key written once the first window is gone reaches the next
/// window's action, and the application runs on (camerafeatures' M22.181,
/// a handler the settings' own action left behind).
fn setting_followed() {
    let first = window();
    let settings = first.settings();
    first.close();
    first.destroy();
    settings
        .set_boolean(setting::SHOW_HIDDEN, true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let second = Window::new(&registered(), &settings, &linked_reader());
    second.present();
    drained();
    assert_eq!(
        second.action_state(setting::SHOW_HIDDEN),
        Some(true.to_variant())
    );
    settings
        .set_boolean(setting::SHOW_HIDDEN, false)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(
        second.action_state(setting::SHOW_HIDDEN),
        Some(false.to_variant())
    );
    second.destroy();
    fresh_settings();
}

/// The folders members were opened into by a process that ended, and the
/// partial files its register names, are removed as the next starts; those
/// of a running one, and every other folder, are left, and one that cannot
/// be removed, or a register that cannot be read, is said.
fn sweep() {
    let cache = scratch("cache-");
    let made = |name: &str| {
        let folder = cache.path().join(name);
        std::fs::create_dir_all(&folder).unwrap_or_else(|error| panic!("{}", said(&error)));
        folder
    };
    // No process has the largest IDs: the kernel's limit is far below.
    let ended = made("opened-4294967295-ended");
    let running = made(&format!("{}kept", application::opened_prefix()));
    let other = made("thumbnails");
    let unnumbered = made("opened-many-x");
    let undashed = made("opened-12");
    let stuck = made("opened-4294967294-stuck/locked");
    std::fs::write(stuck.join("member.txt"), b"")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let permitted = |folder: &Path, mode| {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: a folder of the test's own cache, closed to provoke"
        )]
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    permitted(&stuck, 0o555);
    // A partial file a killed holder left wherever it wrote, its folder
    // listed in its mark, which no lock holds; and one a living holder
    // writes in the same folder.
    let written = made("written");
    let abandoned = written.join(format!(
        "{}{:016x}",
        Partial::Extracted.prefix("4294967295.00000000000000d1"),
        0
    ));
    std::fs::write(&abandoned, b"half").unwrap_or_else(|error| panic!("{}", said(&error)));
    let marks = made("partials");
    let listed = register::mark_entry(&written)
        .unwrap_or_else(|| panic!("{} is no entry of a mark", written.display()));
    std::fs::write(marks.join("4294967295.00000000000000d1"), &listed)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let living = application::register(cache.path());
    let token = living
        .marked(&written)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let writing = written.join(format!("{}{:016x}", Partial::Archive.prefix(&token), 1));
    std::fs::write(&writing, b"half").unwrap_or_else(|error| panic!("{}", said(&error)));
    application::swept(cache.path());
    permitted(&stuck, 0o755);
    assert!(!ended.exists());
    assert!(!abandoned.exists());
    assert!(!marks.join("4294967295.00000000000000d1").exists());
    assert!(marks.join(&token).exists());
    for kept in [&running, &other, &unnumbered, &undashed, &stuck, &writing] {
        assert!(kept.exists(), "{}", kept.display());
    }
    application::swept(&cache.path().join("absent"));
    // A register that cannot be read is said, and the rest swept all the same.
    let blocked = scratch("cache-");
    std::fs::write(blocked.path().join("partials"), b"")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let left = blocked.path().join("opened-4294967295-left");
    std::fs::create_dir_all(&left).unwrap_or_else(|error| panic!("{}", said(&error)));
    application::swept(blocked.path());
    assert!(!left.exists());
}

/// A directory the C library cannot take leaves the messages as written.
fn translations() {
    application::PROGRAM.translate_from(Path::new("in\0valid"));
    assert_eq!(
        atomos_archive_manager::messages::translated(
            atomos_archive_manager::messages::ARCHIVE_MANAGER
        ),
        "Archive Manager"
    );
}
