// SPDX-License-Identifier: GPL-3.0-or-later

//! The Archive Manager on a headless display: its window empty and with an
//! archive, as a person and a screen reader meet it; the folders walked,
//! every operation asked and run, the dialogs, the settings, the
//! translations, the command line and its batch operations.
//!
//! The reference pictures and the accessibility trees are under
//! `tests/golden/<topic>/`; `ATOMOS_BLESS=1` writes them anew. Every archive
//! a test opens is made by the test, through the engine, under the target
//! directory.
//!
//! No test starts another program to open a file: the person's default
//! handler of every type a test opens is made a program only the session
//! bus could start, and this bus cannot -- each launch fails, as it is
//! meant to be seen failing.
//!
//! The archives are read by the archive reader itself: this program,
//! linked under the reader's name, is the reader (`main`), confined as the
//! installed one confines itself; linked under the program's name, it is
//! the Archive Manager as a person starts it, reading by that reader.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::SystemTime;

use adw::prelude::*;
use atomos_archive_manager::application;
use atomos_archive_manager::clock::Local;
use atomos_archive_manager::delete_dialog::DeleteDialog;
use atomos_archive_manager::extract_dialog::{ExtractDialog, Selection};
use atomos_archive_manager::keys;
use atomos_archive_manager::new_archive::NewArchive;
use atomos_archive_manager::properties::Properties;
use atomos_archive_manager::settings::{
    self, CompressionLevel, ListMode, SortMethod, SortType, keys as setting,
};
use atomos_archive_manager::window::Window;
use atomos_archive_manager_model::codec::Level;
use atomos_archive_manager_model::control::{Control, Limits};
use atomos_archive_manager_model::format;
use atomos_archive_manager_model::path::EntryPath;
use atomos_archive_manager_model::reading::Reader;
use atomos_archive_manager_model::sources;
use atomos_archive_manager_model::writing;
use atomos_desktop_kit::empty_state::{EmptyState, Kind};
use atomos_desktop_kit::program;
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::main_loop::{settled, until, until_telling};
use atomos_desktop_testkit::session::Services;
use atomos_desktop_testkit::{accessibility, picture, translations};
use glib::translate::IntoGlib;

#[path = "window/application.rs"]
mod application_run;
#[path = "window/interaction.rs"]
mod interaction;
#[path = "window/navigation.rs"]
mod navigation;
#[path = "window/operations.rs"]
mod operations;

/// The reader's name: this program, started under it, is the archive
/// reader.
const READER: &str = "atomos-archive-reader";

/// The program's name: this program, started under it, is the Archive
/// Manager, reading its archives by the reader linked from it.
const PROGRAM: &str = "atomos-archive-manager";

fn main() -> ExitCode {
    let named = std::env::current_exe().ok().and_then(|path| {
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
    });
    match named.as_deref() {
        Some(READER) => reader(),
        Some(PROGRAM) => {
            let code = application::run_with(&linked_reader());
            std::process::exit(i32::from(code));
        }
        _ => {}
    }
    let mut tests = vec![
        Test::new("an_empty_window_is_drawn_and_named", empty),
        Test::new("an_opened_archive_is_drawn_and_named", opened_archive),
        Test::new(
            "the_keyboard_reaches_every_control_of_the_window",
            keyboard_walk,
        ),
        Test::new("the_shortcuts_dialog_lists_every_key_set", shortcuts),
        Test::new("the_window_speaks_german", german),
        Test::new("the_dark_style_is_drawn", dark),
        Test::new("every_dialog_is_drawn_in_english_and_german", dialogs_drawn),
        Test::new("the_high_contrast_style_is_drawn", high_contrast),
        Test::new("the_mirrored_enumerations_are_the_schema_s", enumerations),
        Test::new("every_template_is_indented_by_its_depth", indented),
        Test::new(
            "the_documentation_is_wrapped_at_80_columns",
            documentation_wrapped,
        ),
        Test::new("the_command_line_answers_alone", command_line),
        Test::ignored(
            "the_compiled_schema_fixture_is_glib_s",
            "an oracle: needs glib-compile-schemas, and the mechanism stage runs it",
            compiled_schema,
        ),
    ];
    tests.extend(navigation::navigation_tests());
    tests.extend(operations::operation_tests());
    tests.extend(application_run::application_tests());
    tests.extend(interaction::interaction_tests());
    Harness::new(tests)
        .language(atomos_archive_manager::application::translate_from)
        .schemas(fixture("settings"))
        .data(concat!(env!("CARGO_MANIFEST_DIR"), "/data"))
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The reader's `main`, as `atomos-archive-reader` runs it.
fn reader() -> ! {
    let given = atomos_archive_reader::given();
    atomos_archive_reader::confine();
    atomos_archive_reader::work(&given);
    std::process::exit(0);
}

/// This program linked under the reader's name, in the target directory:
/// the reader the tests' windows start.
fn reader_path() -> PathBuf {
    linked_as(READER)
}

/// This program linked under the program's name: the Archive Manager, as
/// a person starts it, its archives read by the reader linked from it.
fn program_path() -> PathBuf {
    linked_as(PROGRAM)
}

/// This program linked under `name`, in the target directory.
fn linked_as(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("linked-{}", std::process::id()))
        .join(name);
    if !path.exists() {
        let program = std::env::current_exe().unwrap_or_else(|error| panic!("{}", said(&error)));
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder).unwrap_or_else(|error| panic!("{}", said(&error)));
        }
        // A hard link, never a copy: a copy written by this process could
        // be held open for writing by a fork on another thread when it is
        // started (§5d rule 36). The target directory is one file system.
        std::fs::hard_link(&program, &path).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    path
}

/// The reader the tests' windows read their archives by: the one linked
/// from this program.
fn linked_reader() -> Reader {
    Reader::at(reader_path())
}

/// A fixture directory of this target's.
fn fixture(topic: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(topic)
}

/// A golden of this target's.
fn golden(topic: &str, file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(topic)
        .join(file)
}

/// An error said whole.
fn said(error: &dyn std::error::Error) -> String {
    atomos_error::said(error)
}

thread_local! {
    /// The Archive Manager: one per process, as `GApplication` exports one
    /// object per identifier on the bus.
    static APPLICATION: adw::Application = application::application(&linked_reader());
}

/// The Archive Manager, registered: its startup has run. The icons the
/// image installs are found where the crate keeps them, its `data/` being
/// the first of the tests' data directories.
fn registered() -> adw::Application {
    // the session manager's and the notification server's fakes, before GTK looks for the
    // session manager as the application starts up.
    let _ = Services::get().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    unreachable_handlers();
    application
}

/// The settings, reset to their defaults.
fn fresh_settings() -> gio::Settings {
    let settings = gio::Settings::new(settings::SCHEMA);
    if let Some(schema) = settings.settings_schema() {
        for key in schema.list_keys() {
            settings.reset(&key);
        }
    }
    settings
}

/// The MIME types a test may open -- the manual's page among them, where
/// the machine has the manual installed -- each one's default handler one
/// that can never start.
const OPENED_TYPES: [&str; 6] = [
    "text/html",
    "inode/directory",
    "text/plain",
    "application/octet-stream",
    "application/x-compressed-tar",
    "application/zip",
];

/// Makes the person's default handler of every type a test opens a program
/// only the session bus could start, which this bus cannot.
fn unreachable_handlers() {
    let data = glib::user_data_dir().join("applications");
    std::fs::create_dir_all(&data).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(
        data.join("de.ts13.atomos.Unreachable.desktop"),
        format!(
            "[Desktop Entry]\nType=Application\nName=Unreachable\nExec=true %u\n\
             DBusActivatable=true\nMimeType={};\n",
            OPENED_TYPES.join(";")
        ),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let config = glib::user_config_dir();
    std::fs::create_dir_all(&config).unwrap_or_else(|error| panic!("{}", said(&error)));
    let defaults = OPENED_TYPES
        .map(|kind| format!("{kind}=de.ts13.atomos.Unreachable.desktop\n"))
        .concat();
    std::fs::write(
        config.join("mimeapps.list"),
        format!("[Default Applications]\n{defaults}"),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// A window of the Archive Manager, presented and drawn, its settings
/// fresh; `prepared` changes them first.
fn window_with(prepared: impl FnOnce(&gio::Settings)) -> Window {
    let application = registered();
    let settings = fresh_settings();
    prepared(&settings);
    let window = Window::new(&application, &settings, &linked_reader());
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
    window
}

/// A window with fresh settings.
fn window() -> Window {
    window_with(|_| ())
}

/// Every widget under `root`, depth first.
fn descendants(root: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut found = Vec::new();
    let mut child = root.first_child();
    while let Some(widget) = child {
        child = widget.next_sibling();
        found.extend(descendants(&widget));
        found.push(widget);
    }
    found
}

/// A part of a widget's template, by its identifier.
#[track_caller]
fn part<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>, identifier: &str) -> T {
    // The kit's widgets have parts of their own, which may share an
    // identifier: the first of the type asked is the one.
    let found = descendants(root.upcast_ref())
        .into_iter()
        .filter(|widget| widget.buildable_id().as_deref() == Some(identifier))
        .find_map(|widget| widget.downcast::<T>().ok());
    let Some(found) = found else {
        panic!("no {identifier}");
    };
    found
}

/// A directory of the test's own under the target directory, removed
/// when it ends (CONTRIBUTING.md section 5d, rule 31).
fn scratch(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// Runs the main context until a toast of the window says `words`, an
/// answer's timeout at most.
#[track_caller]
fn toasted(window: &Window, words: &str) {
    let overlay = descendants(window.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<adw::ToastOverlay>().ok())
        .unwrap_or_else(|| panic!("no toast overlay"));
    until_telling(
        &format!("a toast saying {words:?}"),
        || {
            descendants(overlay.upcast_ref())
                .into_iter()
                .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
                .any(|label| label.label().contains(words))
        },
        || state(window),
    );
}

/// How `window` stands, as a wait that ran out says it: whether its work
/// runs, the dialog it shows, and the words of the toasts it shows.
fn state(window: &Window) -> String {
    let work = if window.session().busy() {
        "its work runs"
    } else {
        "its work has ended"
    };
    let dialog = window.visible_dialog().map_or_else(
        || String::from("no dialog"),
        |dialog| {
            let heading = dialog
                .downcast_ref::<adw::AlertDialog>()
                .and_then(adw::AlertDialog::heading)
                .map_or_default(|heading| format!(" {heading:?}"));
            format!("the dialog {}{heading}", dialog.type_().name())
        },
    );
    let toasts: Vec<String> = descendants(window.upcast_ref())
        .into_iter()
        .filter(|widget| widget.type_().name() == "AdwToastWidget")
        .flat_map(|toast| descendants(&toast))
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .map(|label| label.label().to_string())
        .collect();
    format!("the window: {work}, {dialog}, toasts {toasts:?}")
}

/// The dialog `window` shows now, of type `T`, once it shows one.
#[track_caller]
fn dialog<T: IsA<adw::Dialog>>(window: &Window) -> T {
    until_telling(
        &format!("a dialog {}", T::static_type().name()),
        || window.visible_dialog().and_downcast::<T>().is_some(),
        || state(window),
    );
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window
        .visible_dialog()
        .and_downcast::<T>()
        .unwrap_or_else(|| panic!("no such dialog"))
}

/// The alert `window` shows now: its heading and body.
#[track_caller]
fn alert(window: &Window) -> (String, String) {
    let shown = dialog::<adw::AlertDialog>(window);
    (
        shown.heading().map_or_default(String::from),
        shown.body().to_string(),
    )
}

/// Answers the alert `window` shows by the button labelled `label`.
#[track_caller]
fn respond(window: &Window, label: &str) {
    let shown = dialog::<adw::AlertDialog>(window);
    descendants(shown.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.label().as_deref() == Some(label))
        .unwrap_or_else(|| panic!("no button {label}"))
        .emit_clicked();
    settled();
}

/// Closes the dialog `window` shows, as Escape does, and waits until it is
/// gone.
#[track_caller]
fn dismissed(window: &Window) {
    if let Some(shown) = window.visible_dialog() {
        shown.close();
    }
    until("the dialog closes", || window.visible_dialog().is_none());
}

/// Cancels the file chooser GTK shows without a portal.
#[track_caller]
fn close_chooser() {
    until("the file chooser shows", || !choosers().is_empty());
    // Cancelled, as its Cancel button cancels it: GtkFileDialog hears
    // the response.
    for shown in choosers() {
        shown.emit_by_name::<()>("response", &[&gtk::ResponseType::Cancel.into_glib()]);
    }
    until("the file chooser closes", || choosers().is_empty());
}

/// The file choosers GTK shows without a portal.
fn choosers() -> Vec<gtk::Window> {
    gtk::Window::list_toplevels()
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Window>().ok())
        .filter(|shown| shown.is_visible() && shown.type_().name() == "GtkFileChooserDialog")
        .collect()
}

/// Activates one of the window's actions.
#[track_caller]
fn act(window: &Window, action: &str, target: Option<&glib::Variant>) {
    WidgetExt::activate_action(window, action, target)
        .unwrap_or_else(|error| panic!("{action}: {}", said(&error)));
    settled();
}

/// Whether one of the window's actions is on: a button of the action,
/// put in the content's header for the question, is sensitive as the
/// action is enabled.
#[track_caller]
fn enabled(window: &Window, action: &str) -> bool {
    let header: gtk::Box = part(window, "unsided");
    let probe = gtk::Button::builder().action_name(action).build();
    header.append(&probe);
    settled();
    let on = probe.is_sensitive();
    header.remove(&probe);
    on
}

/// The files of the archives the tests open, under `project/`: two folders,
/// one of them nested, and three files.
const FILES: [(&str, &str); 5] = [
    ("docs/readme.txt", "Read me first.\n"),
    ("docs/guide/intro.txt", "An introduction.\n"),
    ("src/main.rs", "fn main() {}\n"),
    ("notes.txt", "Notes.\n"),
    ("data.bin", "\u{0}\u{1}\u{2}"),
];

/// The time every file of the project was last changed: 2024-03-01 12:00
/// UTC.
fn changed() -> SystemTime {
    let seconds = glib::DateTime::from_utc(2024, 3, 1, 12, 0, 0.0)
        .ok()
        .and_then(|time| u64::try_from(time.to_unix()).ok())
        .unwrap_or_else(|| panic!("no such time"));
    SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds)
}

/// The modes the project's files and folders are given, whatever the
/// umask the test runs under: an archive keeps each member's mode, and a
/// file made under umask 022 rather than 002 made the archive the
/// Properties dialog sizes a byte longer than its golden (the flake hunt,
/// 2026-12-21).
const FILE_MODE: u32 = 0o664;
/// The folders' mode, likewise.
const FOLDER_MODE: u32 = 0o775;

/// Lays out the project under `root` and returns its folder.
fn laid_out(root: &Path) -> PathBuf {
    let project = root.join("project");
    for (name, contents) in FILES {
        let path = project.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap_or_else(|error| panic!("{}", said(&error)));
        }
        std::fs::write(&path, contents).unwrap_or_else(|error| panic!("{}", said(&error)));
        std::fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|file| {
                file.set_modified(changed())?;
                file.set_permissions(std::fs::Permissions::from_mode(FILE_MODE))
            })
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    // The folders too, deepest first, so that every archive of the
    // project is the same, byte for byte -- their times, and every mode,
    // which the mask of whoever runs the tests would choose otherwise: the
    // CI runs them under 022 (decision 0200), a person's shell often 002.
    for folder in ["docs/guide", "docs", "src", ""] {
        std::fs::File::open(project.join(folder))
            .and_then(|opened| {
                opened.set_modified(changed())?;
                opened.set_permissions(std::fs::Permissions::from_mode(FOLDER_MODE))
            })
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    project
}

/// Writes an archive named `name` under `root` holding `paths`, through
/// the engine.
fn made_of(root: &Path, name: &str, paths: &[PathBuf]) -> PathBuf {
    let target = root.join(name);
    let (found, _) = format::by_name(name).unwrap_or_else(|| panic!("no type for {name}"));
    let control = Control::new();
    let additions = sources::gathered(paths, &EntryPath::root(), &Limits::default(), &control)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    writing::create(
        &target,
        found.format,
        Level::default(),
        &additions.additions,
        &Local,
        &control,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    target
}

/// The archive `name` under `root`, holding the project's files at its top.
fn made(root: &Path, name: &str) -> PathBuf {
    let project = laid_out(root);
    let paths: Vec<PathBuf> = ["docs", "src", "notes.txt", "data.bin"]
        .iter()
        .map(|name| project.join(name))
        .collect();
    made_of(root, name, &paths)
}

/// Opens the archive at `path` in `window`, waits for that open's own end
/// -- the session said busy, then idle again -- and asserts it shows what
/// that open read.
///
/// A state is no sign of the open's end: with `path` shown already and
/// nothing running, it held before the open began, so the wait ended at
/// once and the open ran on beside the next one, which it could outlast.
/// For the same reason the archive shown must be a new one: the one shown
/// before has the same path where an open of it again failed.
#[track_caller]
fn opened(window: &Window, path: &Path) {
    let session = window.session();
    let before = session.archive();
    let (began, ended) = (
        std::rc::Rc::new(std::cell::Cell::new(false)),
        std::rc::Rc::new(std::cell::Cell::new(false)),
    );
    let handler = session.connect_busy_notify({
        let (began, ended) = (began.clone(), ended.clone());
        move |session| {
            if session.busy() {
                began.set(true);
            } else if began.get() {
                ended.set(true);
            }
        }
    });
    window.open(path);
    until("the archive opens", || ended.get());
    session.disconnect(handler);
    let shown = session
        .archive()
        .unwrap_or_else(|| panic!("no archive shown after opening {}", path.display()));
    assert_eq!(shown.path, path, "the archive shown");
    assert!(
        before.is_none_or(|before| !std::sync::Arc::ptr_eq(&before, &shown)),
        "{} shown as before: its open failed",
        path.display()
    );
}

/// The names the list shows, in its order.
fn names(window: &Window) -> Vec<String> {
    (0..)
        .map_while(|position| window.row(position))
        .map(|item| item.name())
        .collect()
}

/// Selects the list's rows named `chosen`, and only them.
#[track_caller]
fn select(window: &Window, chosen: &[&str]) {
    let list: gtk::ColumnView = part(window, "list");
    let model = list.model().unwrap_or_else(|| panic!("no model"));
    model.unselect_all();
    for (position, name) in names(window).iter().enumerate() {
        if chosen.contains(&name.as_str()) {
            model.select_item(u32::try_from(position).unwrap_or(0), false);
        }
    }
    settled();
}

/// Activates the list's row named `name`, as a double click does.
#[track_caller]
fn activate_row(window: &Window, name: &str) {
    let position = names(window)
        .iter()
        .position(|shown| shown == name)
        .unwrap_or_else(|| panic!("no row {name}"));
    let list: gtk::ColumnView = part(window, "list");
    list.emit_by_name::<()>("activate", &[&u32::try_from(position).unwrap_or(0)]);
    settled();
}

/// The window drawn and its tree, compared with the goldens of `topic`,
/// with no control unnamed.
#[track_caller]
fn compared(window: &Window, topic: &str) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "window.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    let tree = accessibility::tree(window);
    accessibility::compare(&tree, &golden(topic, "tree.txt"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    assert_eq!(
        accessibility::unnamed(window),
        Vec::<String>::new(),
        "{topic}"
    );
}

/// A dialog's tree compared with `golden(topic, "tree.txt")`, the
/// scratch folder `under` written as `<scratch>`; no control unnamed.
#[track_caller]
fn dialog_compared(
    shown: &(impl IsA<adw::Dialog> + IsA<gtk::Accessible>),
    topic: &str,
    under: &Path,
) {
    let tree = accessibility::tree(shown).replace(&*under.to_string_lossy(), "<scratch>");
    accessibility::compare(&tree, &golden(topic, "tree.txt"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    assert_eq!(
        accessibility::unnamed(shown),
        Vec::<String>::new(),
        "{topic}"
    );
}

/// The window with no archive: the kit's empty state, which opens one, its
/// icon the app's own symbolic one; its picture and its tree.
fn empty() {
    let window = window();
    assert!(!window.session().loaded());
    assert_eq!(window.title().as_deref(), Some("Archive Manager"));
    let start: EmptyState = part(&window, "empty_state");
    assert_eq!(
        (
            start.kind(),
            start.icon_name(),
            start.title(),
            start.description(),
            start.label(),
            start.action_name()
        ),
        (
            Kind::Empty,
            String::from("de.ts13.atomos.ArchiveManager-symbolic"),
            String::from("No Archive Opened"),
            String::from("Open an archive or create a new one."),
            String::from("_Open"),
            Some(String::from("app.open"))
        )
    );
    assert!(
        start.button().is_drawable(),
        "the empty state's button shows"
    );
    let theme = gtk::IconTheme::for_display(&WidgetExt::display(&window));
    assert!(
        theme.has_icon(&start.icon_name()),
        "the icon theme finds {}",
        start.icon_name()
    );
    compared(&window, "empty");
    assert!(
        !part::<gtk::Widget>(&window, "path_bar").is_mapped(),
        "no location without an archive"
    );
    window.destroy();
}

/// The window laid out for its pictures: the sidebar shown, and the times
/// hidden, which the machine's time zone writes.
fn pictured() -> Window {
    window_with(|settings| {
        let _ = settings.set_boolean(setting::VIEW_SIDEBAR, true);
        let _ = settings.set_boolean(setting::SHOW_TIME, false);
    })
}

/// A window showing an archive: the folders first, in the sidebar too, and
/// the header's Extract button labelled as every button is, without an
/// ellipsis (the rulebook, R23.6).
fn opened_archive() {
    let root = scratch("drawn-");
    let path = made(root.path(), "project.tar.gz");
    let window = pictured();
    opened(&window, &path);
    assert_eq!(window.title().as_deref(), Some("project.tar.gz"));
    assert_eq!(
        names(&window),
        ["docs", "src", "data.bin", "notes.txt"].map(String::from)
    );
    let extract = part::<gtk::Button>(&window, "extract_button")
        .child()
        .and_downcast::<adw::ButtonContent>()
        .unwrap_or_else(|| panic!("the Extract button shows an icon and a label"));
    assert_eq!(
        (extract.label(), extract.uses_underline()),
        (glib::GString::from("_Extract"), true)
    );
    compared(&window, "archive");
    window.destroy();
}

/// Whether a widget is a control a person acts on, shown and enabled.
fn is_control(widget: &gtk::Widget) -> bool {
    accessibility::CONTROLS.contains(&widget.accessible_role())
        && widget.is_visible()
        && widget.is_sensitive()
        && widget.is_child_visible()
        && widget.is_focusable()
        && widget.can_focus()
}

/// The controls under a widget, shown and enabled.
fn controls(root: &gtk::Widget, found: &mut Vec<gtk::Widget>) {
    if !root.is_visible() || !root.is_child_visible() {
        return;
    }
    if is_control(root) && root.is_mapped() {
        found.push(root.clone());
    }
    let mut child = root.first_child();
    while let Some(widget) = child {
        controls(&widget, found);
        child = widget.next_sibling();
    }
}

/// The widgets directly under `parent`.
fn children(parent: &gtk::Widget) -> Vec<gtk::Widget> {
    std::iter::successors(parent.first_child(), gtk::Widget::next_sibling).collect()
}

/// Tabs around `window` once: every control is reached.
fn walked(window: &Window, what: &str) {
    let mut wanted = Vec::new();
    controls(window.upcast_ref(), &mut wanted);
    let mut reached: Vec<gtk::Widget> = Vec::new();
    // A list box's row Tab leaves in an active window, but a test's window
    // has no seat's focus, and GTK's row, asking whether it has the focus,
    // takes it again: once Tab stays on a row, its list's rows are left out
    // of the walk, as Tab leaves them, until the walk ends.
    let mut passed: Vec<gtk::Widget> = Vec::new();
    let mut before: Option<gtk::Widget> = None;
    for _ in 0..2000 {
        if !window.child_focus(gtk::DirectionType::TabForward) {
            GtkWindowExt::set_focus(window, None::<&gtk::Widget>);
            continue;
        }
        settled();
        let Some(focused) = GtkWindowExt::focus(window) else {
            continue;
        };
        if before.as_ref() == Some(&focused) && focused.is::<gtk::ListBoxRow>() {
            let rows = focused
                .parent()
                .map_or_else(Vec::new, |list| children(&list));
            for row in &rows {
                row.set_focusable(false);
            }
            passed.extend(rows);
        }
        before = Some(focused.clone());
        let control = std::iter::successors(Some(focused), gtk::Widget::parent)
            .find(|widget| wanted.contains(widget));
        if let Some(control) = control.filter(|control| !reached.contains(control)) {
            reached.push(control);
        }
        if reached.len() == wanted.len() {
            break;
        }
    }
    for row in &passed {
        row.set_focusable(true);
    }
    let missed: Vec<String> = wanted
        .iter()
        .filter(|widget| !reached.contains(widget))
        .map(|widget| format!("{} {:?}", widget.type_().name(), widget.buildable_id()))
        .collect();
    assert!(missed.is_empty(), "{what}: not reached by Tab: {missed:?}");
}

/// Tab reaches every control, of the empty window and of one showing an
/// archive.
fn keyboard_walk() {
    let window = pictured();
    walked(&window, "empty");
    let root = scratch("walked-");
    let path = made(root.path(), "project.zip");
    opened(&window, &path);
    walked(&window, "archive");
    window.destroy();
}

/// Every accelerator the table sets is in the shortcuts dialog, and every
/// key it writes out.
fn shortcuts() {
    let application = registered();
    let window = window();
    application.activate_action("shortcuts", None);
    let shown: adw::Dialog = dialog(&window);
    let tree = accessibility::tree(&shown);
    accessibility::compare(&tree, &golden("shortcuts", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for row in keys::TABLE {
        if let Some(action) = row.action {
            assert_eq!(
                application
                    .accels_for_action(action)
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                row.keys
                    .iter()
                    .map(|key| (*key).to_owned())
                    .collect::<Vec<_>>(),
                "{action}"
            );
        }
        let first = row
            .keys
            .first()
            .unwrap_or_else(|| panic!("a row without keys"));
        let (key, modifiers) =
            gtk::accelerator_parse(*first).unwrap_or_else(|| panic!("{first} is no accelerator"));
        let label = gtk::accelerator_get_label(key, modifiers);
        assert!(
            tree.contains(&label.escape_default().to_string()),
            "{first} ({label}) is not in the dialog"
        );
    }
    dismissed(&window);
    window.destroy();
}

/// The window showing an archive, in German: its picture and its tree.
fn german() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_archive_manager::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    application::translate_from(compiled.path());
    let root = scratch("german-");
    let path = made(root.path(), "project.tar.gz");
    let window = pictured();
    opened(&window, &path);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window);
    let tree = accessibility::tree(&window);
    window.destroy();
    application::translate_from(Path::new(program::LOCALE_DIRECTORY));
    let drawn = drawn.unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("german", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    accessibility::compare(&tree, &golden("german", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// Every dialog drawn over the window showing an archive, in English and in
/// German, each held to its reference picture (the rulebook, R15.3 and
/// R15.4: a dialog is drawn as part of its window). The paths are fixed
/// and the time left unsaid, so that no machine's folders or time zone
/// reach a picture.
fn dialogs_drawn() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_archive_manager::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let root = scratch("dialogs-");
    let path = made(root.path(), "project.tar.gz");
    let application = registered();
    let folder = Path::new("/srv/archives");
    for (language, picture) in [
        (Path::new(program::LOCALE_DIRECTORY), "window.png"),
        (compiled.path(), "german.png"),
    ] {
        application::translate_from(language);
        let window = pictured();
        opened(&window, &path);
        let archive = window
            .session()
            .archive()
            .unwrap_or_else(|| panic!("no archive"));
        let shown = Properties::new(&archive);
        let dialogs: [(&str, adw::Dialog); 4] = [
            (
                "extract",
                ExtractDialog::new(folder, Selection::Offered, &window.settings()).upcast(),
            ),
            ("delete", DeleteDialog::new(true).upcast()),
            (
                "new-archive",
                NewArchive::new(folder, "Archive", ".tar.gz").upcast(),
            ),
            ("properties", shown.upcast()),
        ];
        for (topic, dialog) in dialogs {
            dialog.present(Some(&window));
            // The archive's properties as they would read of it in a
            // folder of the same name on every machine, and of no date: an
            // archive owns its reader, and is not copied to be described
            // elsewhere.
            if let Some(properties) = dialog.downcast_ref::<Properties>() {
                part::<adw::ActionRow>(properties, "location_row")
                    .set_subtitle(&folder.display().to_string());
                part::<adw::ActionRow>(properties, "date_row").set_subtitle("");
            }
            drawn(&window, topic, picture);
            dialog.force_close();
            settled();
        }
        application.activate_action("shortcuts", None);
        let keys: adw::Dialog = dialog(&window);
        drawn(&window, "shortcuts", picture);
        keys.force_close();
        settled();
        select(&window, &["notes.txt"]);
        act(&window, "win.rename", None);
        let rename: adw::AlertDialog = dialog(&window);
        drawn(&window, "rename", picture);
        // Its tree once, in the language it was written in.
        if picture == "window.png" {
            dialog_compared(&rename, "rename", root.path());
        }
        rename.force_close();
        window.destroy();
    }
    application::translate_from(Path::new(program::LOCALE_DIRECTORY));
}

/// `window` drawn as it is now, held to `golden(topic, picture)`.
#[track_caller]
fn drawn(window: &Window, topic: &str, picture: &str) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, picture))
        .unwrap_or_else(|error| panic!("{topic} {picture}: {}", said(&error)));
}

/// The window with an archive, drawn in a style, compared with its golden.
fn drawn_in(topic: &str) {
    let root = scratch("styled-");
    let path = made(root.path(), "project.tar.gz");
    let window = pictured();
    opened(&window, &path);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
    picture::compare(&drawn, &golden(topic, "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The dark style.
fn dark() {
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    settled();
    assert!(styles.is_dark());
    drawn_in("dark");
    styles.set_color_scheme(adw::ColorScheme::Default);
    settled();
}

/// The high contrast style, which libadwaita reads from the desktop's own
/// setting without a portal.
fn high_contrast() {
    let settings = gio::Settings::new("org.gnome.desktop.a11y.interface");
    settings
        .set_boolean("high-contrast", true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
    assert!(adw::StyleManager::default().is_high_contrast());
    drawn_in("high-contrast");
    settings.reset("high-contrast");
    settled();
}

/// The nicks and values of an enumeration of the schema.
fn schema_enumeration(schema: &str, identifier: &str) -> Vec<(String, i32)> {
    let start = schema
        .find(&format!("<enum id=\"{identifier}\">"))
        .unwrap_or_else(|| panic!("no enum {identifier}"));
    let body = &schema[start
        ..schema[start..]
            .find("</enum>")
            .map_or(schema.len(), |end| start + end)];
    body.split("<value ")
        .skip(1)
        .map(|value| {
            let attribute = |name: &str| {
                let from = value
                    .find(&format!("{name}=\""))
                    .unwrap_or_else(|| panic!("no {name}"))
                    + name.len()
                    + 2;
                value[from..value[from..]
                    .find('"')
                    .map_or(value.len(), |end| from + end)]
                    .to_owned()
            };
            (
                attribute("nick"),
                attribute("value")
                    .parse()
                    .unwrap_or_else(|_| panic!("a value that is no number")),
            )
        })
        .collect()
}

/// The nicks and values of a mirrored enumeration.
/// The lines of the template `text` whose tag is not indented two spaces
/// for each element it is in, by number; a `CDATA` section's lines, which
/// are another document's, are left as they are.
fn misindented(text: &str) -> Vec<usize> {
    let mut depth = 0_usize;
    let mut quoted = false;
    let mut found = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let tag = line.trim_start();
        if quoted {
            if let Some((_, after)) = line.split_once("]]>") {
                quoted = false;
                if after.trim_start().starts_with("</") {
                    depth = depth.saturating_sub(1);
                }
            }
            continue;
        }
        if !tag.starts_with('<') || tag.starts_with("<?") {
            continue;
        }
        let closing = tag.starts_with("</");
        if closing {
            depth = depth.saturating_sub(1);
        }
        if line.len() - tag.len() != 2 * depth {
            found.push(number + 1);
        }
        if closing || tag.starts_with("<!--") {
            continue;
        }
        quoted = tag.contains("<![CDATA[") && !tag.contains("]]>");
        let name: String = tag[1..]
            .chars()
            .take_while(|character| character.is_alphanumeric() || *character == '-')
            .collect();
        if !tag.ends_with("/>") && !tag.contains(&format!("</{name}>")) {
            depth += 1;
        }
    }
    found
}

/// Every template of the app is indented two spaces for each element a tag
/// is in, so that its nesting reads as it is.
fn indented() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/ui");
    let mut templates: Vec<PathBuf> = std::fs::read_dir(&folder)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "ui"))
        .collect();
    templates.sort();
    assert!(templates.len() >= 5, "{templates:?}");
    for template in &templates {
        let text = std::fs::read_to_string(template)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            misindented(&text),
            Vec::<usize>::new(),
            "{}",
            template.display()
        );
    }
    // A tag out of its place is found, a quoted document's lines are not.
    assert_eq!(
        misindented("<a>\n<b/>\n  <c><![CDATA[\n<x>\n]]></c>\n    <d/>\n</a>\n"),
        [2, 6]
    );
}

/// The documentation lines of the crate's sources wider than 80 columns,
/// each as `file:line`, for `rustfmt` wraps code and not prose.
fn wide_documentation(folder: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut folders = vec![folder.to_owned()];
    while let Some(folder) = folders.pop() {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&folder)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .flatten()
            .map(|entry| entry.path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                folders.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let text = std::fs::read_to_string(&path)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                found.extend(
                    text.lines()
                        .enumerate()
                        .filter(|(_, line)| {
                            let prose = line.trim_start();
                            (prose.starts_with("///") || prose.starts_with("//!"))
                                && line.chars().count() > 80
                        })
                        .map(|(number, _)| format!("{}:{}", path.display(), number + 1)),
                );
            }
        }
    }
    found
}

/// The crate's documentation is wrapped at 80 columns, as `rustfmt` leaves
/// it to the writer.
fn documentation_wrapped() {
    let crate_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for folder in ["src", "tests"] {
        assert_eq!(
            wide_documentation(&crate_root.join(folder)),
            Vec::<String>::new()
        );
    }
    let scratch = scratch("wide-");
    std::fs::write(
        scratch.path().join("wide.rs"),
        format!("/// {}\n// {}\n", "x".repeat(80), "y".repeat(90)),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        wide_documentation(scratch.path()),
        [format!("{}:1", scratch.path().join("wide.rs").display())]
    );
}

fn mirrored<T: glib::prelude::StaticType>() -> Vec<(String, i32)> {
    let class =
        glib::EnumClass::with_type(T::static_type()).unwrap_or_else(|| panic!("no enumeration"));
    class
        .values()
        .iter()
        .map(|value| (value.nick().to_owned(), value.value()))
        .collect()
}

/// Each enumeration the program mirrors has the schema's nicks and values
/// (the rulebook, R8.1), and a value the schema lacks reads as the
/// default.
fn enumerations() {
    let schema = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("data/de.ts13.atomos.ArchiveManager.gschema.xml"),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let id = |name: &str| format!("de.ts13.atomos.ArchiveManager.{name}");
    assert_eq!(
        mirrored::<SortMethod>(),
        schema_enumeration(&schema, &id("SortMethod"))
    );
    assert_eq!(
        mirrored::<SortType>(),
        schema_enumeration(&schema, &id("SortType"))
    );
    assert_eq!(
        mirrored::<ListMode>(),
        schema_enumeration(&schema, &id("ListMode"))
    );
    assert_eq!(
        mirrored::<CompressionLevel>(),
        schema_enumeration(&schema, &id("CompressionLevel"))
    );
    for (level, engine) in [
        (CompressionLevel::VeryFast, Level::VeryFast),
        (CompressionLevel::Fast, Level::Fast),
        (CompressionLevel::Normal, Level::Normal),
        (CompressionLevel::Maximum, Level::Maximum),
    ] {
        assert_eq!(level.level(), engine);
    }
}

/// The program, as a person starts it: `--version` and `--help` answer
/// without a display; without its schema it says so and fails.
fn command_line() {
    let program = env!("CARGO_BIN_EXE_atomos-archive-manager");
    let run = |arguments: &[&str], schemas: Option<&Path>| {
        let run = atomos_testkit::run::Run::new(program)
            .args(arguments)
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY");
        match schemas {
            Some(schemas) => run.env("GSETTINGS_SCHEMA_DIR", schemas),
            None => run,
        }
        .output()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
    };
    let version = run(&["--version"], None);
    assert_eq!(version.status.code(), Some(0), "{version:?}");
    assert!(String::from_utf8_lossy(&version.stdout).starts_with("atomos-archive-manager "));
    let help = run(&["--help"], None);
    assert_eq!(help.status.code(), Some(0), "{help:?}");
    let help = String::from_utf8_lossy(&help.stdout);
    for option in [
        "--add-to=ARCHIVE",
        "--add",
        "--extract-to=FOLDER",
        "--extract-here",
        "--default-dir=FOLDER",
        "--force",
        "--notify",
    ] {
        assert!(help.contains(option), "{option} in {help}");
    }
    let empty = scratch("schemas-");
    let unset = run(&[], Some(empty.path()));
    assert_eq!(unset.status.code(), Some(1), "{unset:?}");
    assert!(
        String::from_utf8_lossy(&unset.stderr).contains(settings::SCHEMA),
        "{}",
        String::from_utf8_lossy(&unset.stderr)
    );
}

/// The committed compiled schema is what `glib-compile-schemas` makes of
/// the schema.
fn compiled_schema() {
    let directory = scratch("schemas-");
    let status = atomos_testkit::run::command("/usr/bin/glib-compile-schemas")
        .arg("--strict")
        .arg("--targetdir")
        .arg(directory.path())
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("data"))
        .status()
        .unwrap_or_else(|error| {
            panic!(
                "glib-compile-schemas could not be started: {}",
                said(&error)
            )
        });
    assert!(status.success(), "glib-compile-schemas: {status}");
    let compiled = |path: &Path| {
        std::fs::read(path).unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)))
    };
    assert!(
        compiled(&directory.path().join("gschemas.compiled"))
            == compiled(&fixture("settings").join("gschemas.compiled")),
        "the committed gschemas.compiled is not the schema's: run tests/fixtures/settings/make-fixtures.sh"
    );
}
