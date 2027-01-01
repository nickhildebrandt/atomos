// SPDX-License-Identifier: GPL-3.0-or-later

//! Files on a headless display: its window over a folder, as a person and
//! a screen reader meet it; the places walked, the views, the grid's layout
//! at every width, the search, every operation run and undone, the trash,
//! the starred files, the files opened with their apps, the thumbnails, the
//! settings, the translations, the command line and the actions the
//! person's search service activates.
//!
//! The reference pictures and the accessibility trees are under
//! `tests/golden/<topic>/`; `ATOMOS_BLESS=1` writes them anew. Every folder
//! a test browses is made by the test under the target directory, or under
//! the home folder the harness gives it.
//!
//! The thumbnails are made by the decode helper's stand-in
//! (`atomos_desktop_testkit::decode_helper`): this program, linked under
//! the helper's name, speaks the helper's protocol and decodes nothing: it
//! answers the frame each test's picture carries (`image`, `main`). What
//! the helper itself makes of a picture is held by its own tests, Files's
//! call against its program among them.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::OnceLock;
use std::time::SystemTime;

use adw::prelude::*;
use atomos_desktop_kit::menu;
use atomos_desktop_kit::operations::Operations;
use atomos_desktop_testkit::decode_helper::{Carried, Layout};
use atomos_desktop_testkit::harness::Harness;
use atomos_desktop_testkit::wait::{drained, until};
use atomos_desktop_testkit::{accessibility, decode_helper, picture};
use atomos_files::application::Machine;
use atomos_files::browser::Browser;
use atomos_files::history::History;
use atomos_files::item::Item;
use atomos_files::settings;
use atomos_files::window::Window;
use atomos_files_model::location::Location;
use atomos_system_clock::SystemClock;
use atomos_trash::Trash;
use jiff::Timestamp;
use jiff::tz::TimeZone;

#[path = "window/actions.rs"]
mod actions;
#[path = "window/application.rs"]
mod application;
#[path = "window/browsing.rs"]
mod browsing;
#[path = "window/drawn.rs"]
mod drawn;
#[path = "window/file_actions.rs"]
mod file_actions;
#[path = "window/grid.rs"]
mod grid;
#[path = "window/index.rs"]
mod index;
#[path = "window/operations.rs"]
mod operations;
#[path = "window/reread.rs"]
mod reread;
#[path = "window/tabs.rs"]
mod tabs;
#[path = "window/versions.rs"]
mod versions;

fn main() -> ExitCode {
    // Started under the decode helper's name, this program is the
    // helper's stand-in, which makes the thumbnails.
    decode_helper::served();
    let mut tests = application::first_tests();
    tests.extend(drawn::drawn_tests());
    tests.extend(grid::grid_tests());
    tests.extend(browsing::browsing_tests());
    tests.extend(operations::operation_tests());
    tests.extend(application::application_tests());
    tests.extend(file_actions::file_action_tests());
    tests.extend(versions::version_tests());
    tests.extend(tabs::tab_tests());
    tests.extend(reread::reread_tests());
    // After the command line's one run, whose settings a window an action
    // opens is made with.
    tests.extend(actions::action_tests());
    Harness::new(tests)
        // One zone for every test, in which a test writes out the times it
        // expects (review finding 6 of versionwording): what the window
        // writes of a moment is compared with words, never with GLib's own
        // writing of it.
        .environment("TZ", "Europe/Berlin")
        .language(|directory| atomos_files::application::PROGRAM.translate_from(directory))
        .schemas(fixture("settings"))
        .data(concat!(env!("CARGO_MANIFEST_DIR"), "/data"))
        // The apps whose file actions the menus offer (decision 0329).
        .data(fixture("file-actions"))
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// This program linked under the decode helper's name, in the target
/// directory: the decode helper's stand-in the tests' windows start
/// (`atomos_desktop_testkit::decode_helper`).
fn decode_helper_path() -> PathBuf {
    static LINKED: OnceLock<PathBuf> = OnceLock::new();
    LINKED
        .get_or_init(|| {
            let folder = Path::new(env!("CARGO_TARGET_TMPDIR"))
                .join(format!("decode-helper-{}", std::process::id()));
            std::fs::create_dir_all(&folder).unwrap_or_else(|error| panic!("{}", said(&error)));
            // The target directory is one file system, as a hard link
            // needs.
            decode_helper::linked(&folder).unwrap_or_else(|error| panic!("{}", said(&error)))
        })
        .clone()
}

/// The machine the tests' windows read: the decode helper linked from this
/// program, a mount table of the tests' own, in which one drive is
/// mounted, `/media/stick`, the same on every machine, beside one put
/// where a dot hides it, `/media/.hidden`, which the sidebar leaves out;
/// and the apps of the tests' own installed, which offer actions on files;
/// no backup; and a clock of the tests' own ([`clock`]).
fn machine() -> Machine {
    Machine {
        decode_helper: decode_helper_path(),
        mount_table: fixture("mounts").join("mountinfo"),
        installed: fixture("file-actions"),
        backup: fixture("no-backup"),
        clock: clock(),
    }
}

/// The instant the tests' clocks stand at: 2026-12-21 10:30 UTC, a Monday.
const NOW: Timestamp = Timestamp::constant(1_797_849_000, 0);

/// A clock that stands at [`NOW`] in UTC, telling Files what happens as a
/// test moves it, as the system's tells it.
fn clock() -> SystemClock {
    SystemClock::fixed(
        NOW,
        std::time::Duration::ZERO,
        TimeZone::UTC,
        atomos_files::application::told(std::rc::Rc::default()),
    )
}

/// A fixture directory of this target's.
fn fixture(topic: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(topic)
}

/// The person's trash as the tests' windows find it: by their mount table,
/// whose disks are not there, so that no test reaches a trash of the
/// machine's own disks.
fn person_trash() -> Trash {
    Trash::of_this_process(&glib::user_data_dir(), &fixture("mounts").join("mountinfo"))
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
    /// Files: one per process, as `GApplication` exports one object per
    /// identifier on the bus.
    static APPLICATION: adw::Application = atomos_files::application::application(&machine());
    /// The undo history the tests' windows share, as the application's
    /// windows share theirs.
    static HISTORY: History = History::new();
}

/// Files, registered, with an empty command line read, as its run reads one
/// before it registers: its settings opened, from which its activation and
/// its `Open` make their windows. The one test of the application before
/// any command line runs first.
fn launched() -> adw::Application {
    let application = registered();
    assert!(
        atomos_desktop_testkit::activation::command_line_read(&application),
        "Files read an empty command line and ended"
    );
    application
}

/// Files, registered: its startup has run.
fn registered() -> adw::Application {
    index::not_walked();
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    application
}

/// The tests' undo history, emptied.
fn history() -> History {
    let history = HISTORY.with(Clone::clone);
    while history.take_undo().is_some() {}
    while history.take_redo().is_some() {}
    history
}

/// The settings, reset to their defaults.
fn fresh_settings() -> gio::Settings {
    let settings = gio::Settings::new(settings::SCHEMA.word());
    if let Some(schema) = settings.settings_schema() {
        for key in schema.list_keys() {
            settings.reset(&key);
        }
    }
    settings
}

/// A window of Files at `place`, presented and drawn, its settings fresh;
/// `prepared` changes them first.
fn window_at(place: Location, prepared: impl FnOnce(&gio::Settings)) -> Window {
    window_over(&machine(), place, prepared)
}

/// A window of Files at `place` that reads `machine`, presented and drawn,
/// its settings fresh; `prepared` changes them first.
fn window_over(
    machine: &Machine,
    place: Location,
    prepared: impl FnOnce(&gio::Settings),
) -> Window {
    let application = registered();
    let settings = fresh_settings();
    prepared(&settings);
    let window = Window::new(&application, &settings, &history(), machine, place);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    loaded(&window);
    window
}

/// Runs the main context until the application's operations indicator is
/// empty, so that no earlier test's operation is in a picture: neither
/// one that ended, which the indicator keeps for
/// [`LINGER`](atomos_desktop_kit::operations::LINGER), nor one that still
/// runs, which [`atomos_desktop_testkit::operations::settled`] leaves
/// shown on purpose. Measured with the window program starved as the
/// flakes stage's row 7 starves it: a picture that waited for neither drew
/// an earlier test's ended work at the sidebar's bottom (2026-12-30, 48 of
/// 208 runs); at the 14,976 windows made for pictures in 208 runs, ended
/// work was shown 26 times and running work never (2026-12-31). The wait
/// for running work is the base's own, kept as a precaution.
fn unoccupied() {
    let shown = Operations::of(&registered())
        .unwrap_or_else(|| panic!("no operations"))
        .model();
    until(
        "the operations of an earlier test leave the indicator",
        || shown.n_items() == 0,
    );
}

/// A window of Files at `place`, laid out for its picture: the sidebar
/// shown, every other setting its default where `prepared` does not
/// change it, and no earlier test's operation in it ([`pictured_over`]).
fn pictured_at(place: Location, prepared: impl FnOnce(&gio::Settings)) -> Window {
    pictured_over(&machine(), place, prepared)
}

/// A window of Files at `place` that reads `machine`, laid out for its
/// picture: the sidebar shown, every other setting its default where
/// `prepared` does not change it. It is made only once the indicator shows
/// no earlier test's operation ([`unoccupied`]); every window a test draws
/// is made here.
fn pictured_over(
    machine: &Machine,
    place: Location,
    prepared: impl FnOnce(&gio::Settings),
) -> Window {
    unoccupied();
    window_over(machine, place, |chosen| {
        let _ = chosen.set_boolean(settings::keys::SIDEBAR, true);
        prepared(chosen);
    })
}

/// A window of Files over `folder`, its settings fresh.
fn window_in(folder: &Path) -> Window {
    window_at(Location::Folder(folder.to_path_buf()), |_| ())
}

/// The place the window's tab shown shows, its items and its history.
#[track_caller]
fn browser_of(window: &Window) -> Browser {
    window
        .browser()
        .unwrap_or_else(|| panic!("the window shows no tab"))
}

/// Runs the main context until the window's place is read.
#[track_caller]
fn loaded(window: &Window) {
    let place = browser_of(window).place();
    until(&format!("{place:?} read"), || {
        browser_of(window).state() != atomos_files::browser::State::Loading
    });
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

/// The context menu `window` shows now, once it shows one: held by the
/// host around its views, which presents it as it is allocated
/// (`atomos_desktop_kit::menu::Host`).
fn popover(window: &Window) -> gtk::PopoverMenu {
    let host: adw::Bin = part(window, "menu_host");
    until("a context menu", || menu::shown(&host).is_some());
    menu::shown(&host).unwrap_or_else(|| panic!("no context menu"))
}

/// Closes `menu` and waits until `window`'s host of its menus holds it no
/// more.
fn menu_closed(menu: &gtk::PopoverMenu, window: &Window) {
    menu.popdown();
    let host: gtk::Widget = part::<adw::Bin>(window, "menu_host").upcast();
    until("the context menu goes", || {
        menu.parent().as_ref() != Some(&host)
    });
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
    until(&format!("a toast saying {words:?}"), || {
        descendants(overlay.upcast_ref())
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
            .any(|label| label.label().contains(words))
    });
}

/// What the toasts under `toasts` say: the labels of its toasts shown.
fn toasts_said(toasts: &gtk::Widget) -> Vec<String> {
    descendants(toasts)
        .into_iter()
        .filter(|widget| widget.type_().name() == "AdwToastWidget")
        .flat_map(|toast| descendants(&toast))
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .filter(WidgetExt::is_mapped)
        .map(|label| label.label().to_string())
        .collect()
}

/// The dialog `window` shows now, of type `T`, once it shows one.
#[track_caller]
fn dialog<T: IsA<adw::Dialog>>(window: &Window) -> T {
    until("a dialog", || {
        window.visible_dialog().and_downcast::<T>().is_some()
    });
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window
        .visible_dialog()
        .and_downcast::<T>()
        .unwrap_or_else(|| panic!("no such dialog"))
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

/// Activates one of the window's actions.
#[track_caller]
fn act(window: &Window, action: &str, target: Option<&glib::Variant>) {
    WidgetExt::activate_action(window, action, target)
        .unwrap_or_else(|error| panic!("{action}: {}", said(&error)));
    drained();
}

/// Whether one of the window's actions is on: a button of the action,
/// put in the content's header for the question, is sensitive as the
/// action is enabled.
#[track_caller]
fn enabled(window: &Window, action: &str) -> bool {
    let header: gtk::Box = part(window, "unsided");
    let probe = gtk::Button::builder().action_name(action).build();
    header.append(&probe);
    drained();
    let on = probe.is_sensitive();
    header.remove(&probe);
    on
}

/// The files of the folder the tests browse, under `project/`: two
/// folders, one of them nested, a hidden file, and four files.
const FILES: [(&str, &str); 7] = [
    ("docs/readme.txt", "Read me first.\n"),
    ("docs/guide/intro.txt", "An introduction.\n"),
    ("src/main.rs", "fn main() {}\n"),
    ("notes.txt", "Notes.\n"),
    ("data.bin", "\u{0}\u{1}\u{2}"),
    ("Zebra.txt", "Stripes, a little longer than the notes.\n"),
    (".hidden", "Not shown.\n"),
];

/// The time every file of the project was last changed: 2024-03-01 12:00
/// UTC, in the zone of the tests' [`clock`], which the window writes the
/// day in -- the first of March whatever zone the test runs in, as the
/// goldens show it. (Placed in the process's zone instead, it was the
/// second of March in UTC, written from Etc/GMT+12, and the flakes stage's
/// zones failed the goldens.)
fn changed() -> SystemTime {
    let noon = TimeZone::UTC
        .to_timestamp(jiff::civil::date(2024, 3, 1).at(12, 0, 0, 0))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let seconds =
        u64::try_from(noon.as_second()).unwrap_or_else(|error| panic!("{}", said(&error)));
    SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds)
}

/// Sets the time `path` was last changed to [`changed`].
fn aged(path: &Path) {
    std::fs::File::open(path)
        .and_then(|opened| opened.set_modified(changed()))
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)));
}

/// Lays out the project under `root` and returns its folder.
fn laid_out(root: &Path) -> PathBuf {
    let project = root.join("project");
    for (name, contents) in FILES {
        let path = project.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap_or_else(|error| panic!("{}", said(&error)));
        }
        std::fs::write(&path, contents).unwrap_or_else(|error| panic!("{}", said(&error)));
        aged(&path);
    }
    for folder in ["docs/guide", "docs", "src", ""] {
        aged(&project.join(folder));
    }
    project
}

/// A folder under the home folder the harness gives the tests, removed
/// when it is dropped: a place whose path bar and title read the same on
/// every machine, "Home" and the folder's name.
struct AtHome(PathBuf);

impl AtHome {
    /// The project laid out under the home folder, in `project/`.
    fn project() -> Self {
        let home = glib::home_dir();
        let laid = Self(home.join("project"));
        laid_out(&home);
        laid
    }

    /// The project's folder.
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for AtHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A PNG image of `width` by `height` pixels, a two-colour diagonal,
/// opaque, at `path`, carrying its pixels for the decode helper's stand-in
/// (`decode_helper::png`).
fn image(path: &Path, width: u32, height: u32) {
    let mut samples = Vec::new();
    for y in 0..u64::from(height) {
        for x in 0..u64::from(width) {
            let colour = if x * u64::from(height) > y * u64::from(width) {
                [0x35, 0x84, 0xe4, 0xff]
            } else {
                [0xf6, 0xd3, 0x2d, 0xff]
            };
            samples.extend(colour);
        }
    }
    let png = decode_helper::png(&Carried {
        width,
        height,
        layout: Layout::Rgba,
        samples: &samples,
    })
    .unwrap_or_else(|| panic!("a frame of its sides"));
    std::fs::write(path, png).unwrap_or_else(|error| panic!("{}", said(&error)));
    aged(path);
}

/// The names the view shows, in its order.
fn names(window: &Window) -> Vec<String> {
    let items = browser_of(window).items();
    (0..items.n_items())
        .filter_map(|position| items.item(position).and_downcast::<Item>())
        .map(|item| item.name())
        .collect()
}

/// Selects the items named `chosen`, and only them.
#[track_caller]
fn select(window: &Window, chosen: &[&str]) {
    let items = browser_of(window).items();
    let paths: Vec<PathBuf> = (0..items.n_items())
        .filter_map(|position| items.item(position).and_downcast::<Item>())
        .filter(|item| chosen.contains(&item.name().as_str()))
        .map(|item| item.path())
        .collect();
    assert_eq!(
        paths.len(),
        chosen.len(),
        "{chosen:?} in {:?}",
        names(window)
    );
    window.select_paths(&paths);
    drained();
}

/// Goes to `place` and waits until it is read.
#[track_caller]
fn went(window: &Window, place: Location) {
    browser_of(window).go(place);
    drained();
    loaded(window);
}

/// Breaks the person's trash so that it cannot be listed: its information
/// folder an empty file, beside a folder of files (made where there is
/// none, so that the trash is there to be read). [`mended_trash`] puts the
/// folder back.
fn broken_trash() {
    let trash = person_trash();
    std::fs::create_dir_all(trash.home().files())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    if let Err(error) = std::fs::remove_dir_all(trash.home().info())
        && error.kind() != std::io::ErrorKind::NotFound
    {
        panic!("{}", said(&error));
    }
    std::fs::write(trash.home().info(), "").unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// Mends the trash [`broken_trash`] broke: its information folder an empty
/// folder again.
fn mended_trash() {
    let info = person_trash().home().info();
    std::fs::remove_file(&info).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::create_dir(&info).unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The window drawn and its tree once no work that ended shows in it
/// ([`atomos_desktop_testkit::operations::settled`]), compared with the
/// goldens of `topic`, with no control unnamed; `under` is written
/// `<scratch>` in the tree.
#[track_caller]
fn compared(window: &Window, topic: &str, under: &Path) {
    atomos_desktop_testkit::operations::settled(window);
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "window.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    let tree = accessibility::tree(window).replace(&*under.to_string_lossy(), "<scratch>");
    accessibility::compare(&tree, &golden(topic, "tree.txt"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    assert_eq!(
        accessibility::unnamed(window),
        Vec::<String>::new(),
        "{topic}"
    );
}
