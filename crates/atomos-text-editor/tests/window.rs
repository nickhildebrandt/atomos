// SPDX-License-Identifier: GPL-3.0-or-later

//! The Text Editor on a headless display: its window as a person and a
//! screen reader meet it, in the light and dark styles and in German;
//! documents opened, typed, saved, changed on disk, searched and gone
//! through by line; the session's drafts kept and restored; the settings a
//! document discovers; the dialogs; the keys; and the command line.
//!
//! The reference pictures and the accessibility trees are under
//! `tests/golden/<topic>/`; `ATOMOS_BLESS=1` writes them anew.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use adw::prelude::*;
use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::program;
use atomos_desktop_kit::shortcuts::Scope;
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::wait::{completed, drained, until, until_within};
use atomos_desktop_testkit::{accessibility, picture, translations};
use atomos_text_editor::application::{self, Windows};
use atomos_text_editor::document::Document;
use atomos_text_editor::keys;
use atomos_text_editor::messages::shortcuts as title;
use atomos_text_editor::page::Page;
use atomos_text_editor::session::Session;
use atomos_text_editor::settings::{self, IndentStyle, Keybindings, keys as setting};
use atomos_text_editor::statusbar::Statusbar;
use atomos_text_editor::style;
use atomos_text_editor::window::Window;
use atomos_text_editor_model::arguments::Target;
use atomos_text_editor_model::position::Position;
use sourceview5::prelude::*;

#[path = "window/announcement.rs"]
mod announcement;
#[path = "window/dialogs.rs"]
mod dialogs;
#[path = "window/documents.rs"]
mod documents;
#[path = "window/editing.rs"]
mod editing;
#[path = "window/encodings.rs"]
mod encodings;
#[path = "window/file_actions.rs"]
mod file_actions;
#[path = "window/folder.rs"]
mod folder;
#[path = "window/interaction.rs"]
mod interaction;
#[path = "window/session.rs"]
mod kept;
#[path = "window/languages.rs"]
mod languages;
#[path = "window/large_files.rs"]
mod large_files;
#[path = "window/launched.rs"]
mod launched;
#[path = "window/overwrite.rs"]
mod overwrite;
#[path = "window/pages.rs"]
mod pages;
#[path = "window/panels.rs"]
mod panels;
#[path = "window/print_preview.rs"]
mod print_preview;
#[path = "window/read_bound.rs"]
mod read_bound;
#[path = "window/restoring.rs"]
mod restoring;
#[path = "window/shell.rs"]
mod shell;
#[path = "window/views.rs"]
mod views;

fn main() -> ExitCode {
    let mut tests = vec![
        Test::new("a_new_window_is_drawn_and_named", new_window),
        Test::new("the_dark_style_is_drawn", dark),
        Test::new("the_status_bar_comes_with_vim_s_keys", vim),
        Test::new("the_window_speaks_german", german),
        Test::new("a_window_without_documents_says_how_to_start", empty),
        Test::new("the_keyboard_reaches_every_control", keyboard_walk),
        Test::new("the_properties_are_shown_beside_the_text", properties),
        Test::new(
            "the_properties_panel_is_drawn_beside_the_text",
            properties_drawn,
        ),
        Test::new("the_preferences_are_drawn_and_named", preferences),
        Test::new(
            "the_preferences_dialog_is_drawn_over_the_window",
            preferences_drawn,
        ),
        Test::new("the_language_dialog_chooses_plain_text", language_dialog),
        Test::new("the_encoding_dialog_is_named", encoding_dialog),
        Test::new("the_search_bar_is_drawn_and_finds", search),
        Test::new("the_shortcuts_dialog_lists_every_key_set", shortcuts),
        Test::new("every_key_of_the_table_reaches_an_action", key_actions),
        Test::new("no_key_of_the_system_is_taken", reserved_keys),
        Test::new(
            "the_pages_are_drawn_in_the_scheme_of_the_desktop_s_style",
            schemes,
        ),
        Test::new("the_mirrored_enumerations_are_the_schema_s", enumerations),
        Test::new("the_command_line_answers", command_line),
        Test::ignored(
            "the_compiled_schema_fixture_is_glib_s",
            "an oracle: needs glib-compile-schemas, and the mechanism stage runs it",
            compiled_schema,
        ),
    ];
    tests.extend(documents::document_tests());
    tests.extend(editing::editing_tests());
    tests.extend(encodings::encoding_tests());
    tests.extend(file_actions::file_action_tests());
    tests.extend(folder::folder_tests());
    tests.extend(interaction::interaction_tests());
    tests.extend(languages::language_tests());
    tests.extend(large_files::large_file_tests());
    tests.extend(overwrite::overwrite_tests());
    tests.extend(kept::kept_session_tests());
    tests.extend(dialogs::dialog_tests());
    tests.extend(panels::panel_tests());
    tests.extend(pages::page_tests());
    tests.extend(print_preview::print_preview_tests());
    tests.extend(read_bound::read_bound_tests());
    tests.extend(restoring::restoring_tests());
    tests.extend(shell::shell_tests());
    tests.extend(views::view_tests());
    Harness::new(tests)
        .language(|directory| atomos_text_editor::application::PROGRAM.translate_from(directory))
        .schemas(fixture("settings"))
        .data(Path::new(env!("CARGO_MANIFEST_DIR")).join("data"))
        .data(fixture("file-actions"))
        .run()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// A fixture directory of this target's.
fn fixture(topic: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(topic)
}

/// How a person reads a moment a restored bar names, the specification
/// the tests judge the program by: the weekday, the day unpadded, the month
/// and the year, and the time of day, as Files writes the moment a version
/// was kept ("Friday, 1 January 2027, 01:28"). Written here, not read from
/// the program, so that a form the program changes is seen.
const MOMENT_AS_READ: &str = "%A, %-e %B %Y, %R";

/// A golden of this target's.
fn golden(topic: &str, file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(topic)
        .join(file)
}

/// The bytes of the file at `path`.
fn bytes(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The stamp of the file at `path` as it is now: what the session lists
/// with a draft of it, which a draft restored over the file as the person
/// left it is given (`Document::restored`).
fn file_stamp(path: &Path) -> Option<String> {
    let file = gio::File::for_path(path);
    completed("the file's stamp", async move {
        atomos_text_editor::document::stamp(&file).await
    })
}

/// An error said whole.
fn said(error: &dyn std::error::Error) -> String {
    atomos_error::said(error)
}

/// The application, its windows and their session, made once per process:
/// `GApplication` exports one object per identifier on the bus. The session
/// is kept under a directory of the test's own.
struct Running {
    /// The application, registered.
    application: adw::Application,
    /// Its windows, and through them its session.
    windows: Windows,
    /// Where the session is kept.
    directory: tempfile::TempDir,
}

thread_local! {
    static RUNNING: Running = start();
}

/// Starts the application with fresh settings; its start puts the
/// program's own languages and printing scheme on GtkSourceView's search
/// paths, as the program's does.
fn start() -> Running {
    // `g_application_run` names the program after its binary; the tests
    // never run the application, and GTK's recent files want the name.
    glib::set_prgname(Some(env!("CARGO_PKG_NAME")));
    let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("{}", said(&error)));
    let settings = fresh_settings();
    let (application, windows) = application::prepared(
        &settings,
        directory.path(),
        &drafts_of(directory.path()),
        true,
        &fixture("file-actions"),
    );
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    // The session starts at the first activation: its window is closed
    // again, each test making its own.
    windows.activate();
    until("the session's start", || !windows.list().is_empty());
    for window in windows.list() {
        window.destroy();
    }
    Running {
        application,
        windows,
        directory,
    }
}

/// The application, registered.
fn registered() -> adw::Application {
    RUNNING.with(|running| running.application.clone())
}

/// The application's windows.
fn windows() -> Windows {
    RUNNING.with(|running| running.windows.clone())
}

/// The session of the application's windows.
fn session() -> Session {
    windows().session()
}

/// Where the session is kept.
fn session_directory() -> PathBuf {
    RUNNING.with(|running| running.directory.path().to_owned())
}

/// The directory of the store of unsaved work of a session kept under
/// `directory`, as the tests keep it.
fn drafts_of(directory: &Path) -> PathBuf {
    directory.join("drafts")
}

/// A session of `settings` kept under `directory`, its drafts in the store
/// beside it ([`drafts_of`]).
fn session_under(settings: &gio::Settings, directory: &Path) -> Session {
    Session::new(settings, directory, &drafts_of(directory))
}

/// The store's name of the draft `id`.
fn draft_name(id: &str) -> atomos_drafts::DraftName {
    id.parse()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// `text` written as the draft `id` in the store in `drafts`, as the
/// program writes a document's.
fn seeded(drafts: &Path, id: &str, text: &[u8]) {
    let label = atomos_text_editor::drafts::TEXT
        .parse()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    atomos_drafts::Store::in_directory(drafts.to_owned())
        .write(
            &draft_name(id),
            &atomos_drafts::Version::new().with(label, atomos_drafts::Content::New(text)),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The text of the draft `id` in the store in `drafts`; none where the
/// store holds no such draft or cannot read it.
fn draft_text(drafts: &Path, id: &str) -> Option<Vec<u8>> {
    let label = atomos_text_editor::drafts::TEXT
        .parse()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let kept = atomos_drafts::Store::in_directory(drafts.to_owned())
        .read(&draft_name(id), u64::MAX)
        .ok()??;
    kept.first(&label).map(<[u8]>::to_vec)
}

/// [`draft_text`] as UTF-8.
fn draft_string(drafts: &Path, id: &str) -> Option<String> {
    draft_text(drafts, id).and_then(|text| String::from_utf8(text).ok())
}

/// Whether the store in `drafts` holds the draft `id`.
fn draft_held(drafts: &Path, id: &str) -> bool {
    atomos_drafts::Store::in_directory(drafts.to_owned())
        .holds(&draft_name(id))
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// A draft of a store of the tests': where it is asked about.
struct DraftAt {
    /// The directory of its store.
    drafts: PathBuf,
    /// Its name.
    id: String,
}

impl DraftAt {
    /// Whether its store holds it.
    fn exists(&self) -> bool {
        draft_held(&self.drafts, &self.id)
    }

    /// Its text, where its store holds it.
    fn text(&self) -> Option<Vec<u8>> {
        draft_text(&self.drafts, &self.id)
    }

    /// Its text as UTF-8, where its store holds it.
    fn string(&self) -> Option<String> {
        draft_string(&self.drafts, &self.id)
    }

    /// Writes `text` as its version.
    fn write(&self, text: &[u8]) {
        seeded(&self.drafts, &self.id, text);
    }
}

/// The draft `id` of the store in `drafts`.
fn draft_at(drafts: &Path, id: &str) -> DraftAt {
    DraftAt {
        drafts: drafts.to_owned(),
        id: id.to_owned(),
    }
}

/// The store in `drafts` held by the test alone, so that every read and
/// write of the program waits until the lock is dropped.
fn store_held(drafts: &Path) -> atomos_syscall_process::locked::Locked {
    std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o700)
        .create(drafts)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let file = atomos_syscall_process::locked::opened(&drafts.join(".lock"), true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    atomos_syscall_process::locked::Locked::exclusive(file)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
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

/// Closes every window of the session without asking: their documents are
/// marked saved first.
fn closed_all() {
    for window in windows().list() {
        for page in window.pages() {
            page.document().set_modified(false);
        }
        window.destroy();
    }
    drained();
}

/// A new window with one new document, presented at a fixed size: given
/// before it is first shown, as the window opens at the size the
/// compositor keeps, never one the session gave the window before.
fn window() -> Window {
    registered();
    closed_all();
    let windows = windows();
    let window = windows.empty_window();
    window.set_default_size(800, 600);
    windows.new_draft(&window);
    window.present();
    drained();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    window
}

/// A scratch directory of the test's own, the person's alone whatever
/// the umask: a test that keeps drafts in it keeps them where the store
/// takes them, as nobody else may write there.
fn scratch() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// Every descendant of `root` of the type `T`, depth first.
fn of_type<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>) -> Vec<T> {
    descendants(root.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<T>().ok())
        .collect()
}

/// Answers an alert as a person does, by its button `label`.
fn respond(dialog: &adw::AlertDialog, label: &str) {
    of_type::<gtk::Button>(dialog)
        .into_iter()
        .find(|button| button.label().as_deref() == Some(label))
        .unwrap_or_else(|| panic!("no button {label}"))
        .emit_clicked();
    drained();
}

/// The window's visible page.
fn page(window: &Window) -> Page {
    window
        .visible_page()
        .unwrap_or_else(|| panic!("the window shows no page"))
}

/// The widget's picture and accessibility tree held to the goldens of
/// `topic`, and no control unnamed.
fn drawn_and_named(widget: &(impl IsA<gtk::Widget> + IsA<gtk::Accessible>), topic: &str) {
    if let Some(window) = widget.dynamic_cast_ref::<gtk::Window>() {
        picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let drawn = picture::rendered(widget).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "window.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    named(widget, topic);
}

/// The widget's accessibility tree held to the golden of `topic`, and no
/// control unnamed.
fn named(widget: &(impl IsA<gtk::Widget> + IsA<gtk::Accessible>), topic: &str) {
    let tree = accessibility::tree(widget);
    accessibility::compare(&tree, &golden(topic, "tree.txt"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    assert_eq!(
        accessibility::unnamed(widget),
        Vec::<String>::new(),
        "{topic}"
    );
}

/// Every descendant of `root`, depth first.
fn descendants(root: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut found = Vec::new();
    let mut child = root.first_child();
    while let Some(widget) = child {
        found.push(widget.clone());
        found.extend(descendants(&widget));
        child = widget.next_sibling();
    }
    found
}

/// Activates `action` from `widget`.
fn activate(widget: &impl IsA<gtk::Widget>, action: &str) {
    WidgetExt::activate_action(widget, action, None)
        .unwrap_or_else(|error| panic!("{action}: {}", said(&error)));
    drained();
}

/// The banners over `page`'s text that are revealed, by their titles.
fn revealed_banners(page: &Page) -> Vec<String> {
    descendants(page.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<adw::Banner>().ok())
        .filter(adw::Banner::is_revealed)
        .map(|banner| banner.title().to_string())
        .collect()
}

/// The window with a new document: drawn and named.
fn new_window() {
    let window = window();
    drawn_and_named(&window, "window");
    let page = page(&window);
    assert_eq!(page.title(), "New Document");
    assert_eq!(page.subtitle(), "Draft");
    window.destroy();
}

/// The window in the desktop's dark style.
fn dark() {
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    let window = window();
    let page = page(&window);
    page.document()
        .insert_at_cursor("fn main() {\n    println!(\"dark\");\n}\n");
    if let Some(rust) = sourceview5::LanguageManager::default().language("rust") {
        page.document().choose_language(Some(&rust));
    }
    drained();
    assert!(adw::StyleManager::default().is_dark());
    drawn_and_named(&window, "dark");
    page.document().set_modified(false);
    window.destroy();
    styles.set_color_scheme(adw::ColorScheme::Default);
    drained();
}

/// The status bar, which carries Vim's command and mode, comes with Vim's
/// keys alone; with them the window is drawn and named.
fn vim() {
    let window = window();
    let statusbar = descendants(window.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<Statusbar>().ok())
        .unwrap_or_else(|| panic!("the window has no status bar"));
    assert!(
        !statusbar.is_visible(),
        "the status bar is shown without Vim's keys"
    );
    let settings = fresh_settings();
    settings
        .set_string(setting::KEYBINDINGS, "vim")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the status bar showing", || statusbar.is_visible());
    drawn_and_named(&window, "vim");
    fresh_settings();
    until("the status bar hiding", || !statusbar.is_visible());
    window.destroy();
}

/// The window in German: its picture and its tree.
fn german() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_text_editor::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    application::PROGRAM.translate_from(compiled.path());
    let window = window();
    let drawn = picture::rendered(&window);
    let tree = accessibility::tree(&window);
    window.destroy();
    application::PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
    let drawn = drawn.unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("german", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    accessibility::compare(&tree, &golden("german", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// A window whose last document closed says how to start one.
fn empty() {
    let window = window();
    activate(&window, "win.close-current-page");
    until("the page closing", || window.pages().is_empty());
    assert!(window.visible_page().is_none());
    drawn_and_named(&window, "empty");
    // The hint names the keys the table has: a new tab's and Open's, never
    // a key written into the text by hand.
    let status = descendants(window.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<adw::StatusPage>().ok())
        .unwrap_or_else(|| panic!("the empty page shows no status page"));
    assert_eq!(
        status.description().as_deref(),
        Some("Create a new document (Ctrl+T), or open an existing one (Ctrl+O)")
    );
    assert_eq!(
        (
            keys::key_label(title::NEW_TAB),
            keys::key_label(title::OPEN)
        ),
        ("Ctrl+T".to_owned(), "Ctrl+O".to_owned())
    );
    assert_eq!(keys::key_label(Label::new("No Such Row")), "");
    activate(&window, "session.new-draft");
    assert_eq!(window.pages().len(), 1);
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

/// Tab from the window around: every control is reached.
fn keyboard_walk() {
    let window = window();
    let mut wanted = Vec::new();
    controls(window.upcast_ref(), &mut wanted);
    let mut reached: Vec<gtk::Widget> = Vec::new();
    for _ in 0..500 {
        if !window.child_focus(gtk::DirectionType::TabForward) {
            GtkWindowExt::set_focus(&window, None::<&gtk::Widget>);
            continue;
        }
        drained();
        let Some(focused) = GtkWindowExt::focus(&window) else {
            continue;
        };
        let mut widget = Some(focused);
        while let Some(current) = widget {
            if !reached.contains(&current) {
                reached.push(current.clone());
            }
            widget = current.parent();
        }
    }
    let missed: Vec<String> = wanted
        .iter()
        .filter(|widget| !reached.contains(widget))
        .map(|widget| format!("{} {:?}", widget.type_().name(), widget.accessible_role()))
        .collect();
    assert_eq!(missed, Vec::<String>::new());
    window.destroy();
}

/// The properties beside the text, named.
fn properties() {
    let window = window();
    properties_shown(&window);
    named(&window, "properties");
    activate(&window, "win.toggle-properties");
    assert!(!window.properties_utility_pane().open());
    page(&window).document().set_modified(false);
    window.destroy();
}

/// The properties beside the text, drawn as a person sees them.
fn properties_drawn() {
    let window = window();
    properties_shown(&window);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("properties", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    page(&window).document().set_modified(false);
    window.destroy();
}

/// Two lines typed into the window's page and its properties shown beside
/// them, their counts made.
fn properties_shown(window: &Window) {
    page(window)
        .document()
        .insert_at_cursor("one two three\nfour\n");
    activate(window, "win.toggle-properties");
    assert!(window.properties_utility_pane().open());
    // The counts are made on a worker thread: their lines shown before the
    // tree is read.
    let statistics = of_type::<atomos_text_editor::properties::Panel>(window)
        .pop()
        .unwrap_or_else(|| panic!("the window has no properties panel"))
        .properties()
        .statistics();
    // The view's scrollbars show while its width changes, and rest after.
    let shown = page(window);
    until("the statistics, and the scrollbars at rest", || {
        statistics.n_lines() == 2
            && of_type::<gtk::Scrollbar>(&shown)
                .iter()
                .all(|bar| !(bar.is_visible() && bar.is_child_visible()))
    });
}

/// The preferences dialog: named, and writing the settings.
fn preferences() {
    let window = window();
    activate(&window, "app.preferences");
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no preferences dialog"));
    named(&dialog, "preferences");
    dialog.close();
    drained();
    window.destroy();
}

/// The preferences dialog over the window, drawn in the light style.
fn preferences_drawn() {
    let window = window();
    activate(&window, "app.preferences");
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no preferences dialog"));
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("preferences", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    dialog.close();
    drained();
    window.destroy();
}

/// The language dialog: named; choosing plain text is kept as a choice.
fn language_dialog() {
    let window = window();
    let page = page(&window);
    activate(&page, "page.change-language");
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no language dialog"));
    named(&dialog, "language-dialog");
    dialog.close();
    drained();
    page.document().choose_language(None);
    assert!(page.document().language().is_none());
    assert_eq!(
        page.document().language_choice(),
        Some(atomos_text_editor_model::session::Language::Plain)
    );
    window.destroy();
}

/// The encoding dialog: named.
fn encoding_dialog() {
    let window = window();
    let page = page(&window);
    atomos_text_editor::encoding_dialog::choose(&page, &page.document());
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no encoding dialog"));
    named(&dialog, "encoding-dialog");
    dialog.close();
    drained();
    window.destroy();
}

/// The search bar: shown with the selection as its text, drawn, named, and
/// moving the cursor to the next match.
fn search() {
    let window = window();
    let page = page(&window);
    let document = page.document();
    document.set_text("alpha beta\ngamma beta\nbeta");
    let (start, _) = document.bounds();
    let mut end = start;
    end.forward_chars(5);
    let mut beta = start;
    beta.forward_chars(6);
    let mut beta_end = beta;
    beta_end.forward_chars(4);
    document.select_range(&beta, &beta_end);
    activate(&page, "page.begin-search");
    until("the search bar", || {
        descendants(page.upcast_ref()).iter().any(|widget| {
            widget
                .css_classes()
                .iter()
                .any(|class| class == "searchbar")
                && widget.is_mapped()
        })
    });
    drawn_and_named(&window, "search");
    WidgetExt::activate_action(&page, "search.move-next", Some(&false.to_variant()))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the next match", || document.cursor().line == 2);
    activate(&page, "search.hide");
    document.set_modified(false);
    window.destroy();
}

/// The shortcuts dialog lists every key of the table, named; that the
/// application has exactly the table's keys is the kit's conformance check
/// (`interaction`).
fn shortcuts() {
    let application = registered();
    let window = window();
    application.activate_action("shortcuts", None);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no shortcuts dialog"));
    named(&dialog, "shortcuts");
    dialog.close();
    drained();
    window.destroy();
}

/// Every action the key table names exists where its scope says: the
/// application's and the window's on the window, the page's on the page,
/// the view's on the view.
fn key_actions() {
    let window = window();
    let page = page(&window);
    for row in keys::TABLE {
        let Some(detailed) = row.action else {
            continue;
        };
        let (name, _) = gio::Action::parse_detailed_name(detailed)
            .unwrap_or_else(|error| panic!("{detailed}: {}", said(&error)));
        let from: gtk::Widget = match row.scope {
            Scope::Application => window.clone().upcast(),
            Scope::Widget(keys::PAGE) => page.clone().upcast(),
            Scope::Widget(keys::VIEW) => page.view().upcast(),
            Scope::Widget(other) => panic!("{other} is no class of the editor's"),
            Scope::Built => continue,
        };
        let found = from.activate_action(&name, None).is_ok()
            || (name.starts_with("search.")
                && page
                    .activate_action(&name, Some(&false.to_variant()))
                    .is_ok());
        assert!(found, "{name} is reached from no {:?} widget", row.scope);
        drained();
        for dialog in [window.visible_dialog()].into_iter().flatten() {
            dialog.close();
        }
        drained();
    }
    page.document().set_modified(false);
    if let Some(window) = windows().list().pop() {
        window.destroy();
    }
    closed_all();
}

/// No key of the table is one the system takes: Alt+Tab, Alt+F4, or one
/// with the Super or Meta key.
fn reserved_keys() {
    for row in keys::TABLE {
        for written in row.keys {
            let (key, modifiers) = gtk::accelerator_parse(written.to_string())
                .unwrap_or_else(|| panic!("{written} is no accelerator"));
            let alt = modifiers == gtk::gdk::ModifierType::ALT_MASK;
            assert!(
                !(alt && (key == gtk::gdk::Key::Tab || key == gtk::gdk::Key::F4)),
                "{written}"
            );
            assert!(
                !modifiers.intersects(
                    gtk::gdk::ModifierType::SUPER_MASK | gtk::gdk::ModifierType::META_MASK
                ),
                "{written}"
            );
        }
    }
}

/// The scheme a page is drawn in, of the style libadwaita draws: Adwaita
/// in the light style and Adwaita-dark in the dark; the page follows the
/// style as it changes.
fn schemes() {
    let window = window();
    let document = page(&window).document();
    let drawn = || {
        drained();
        document
            .style_scheme()
            .map_or_default(|scheme| scheme.id().to_string())
    };
    let styles = adw::StyleManager::default();
    assert_eq!(drawn(), style::LIGHT_SCHEME);
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    assert_eq!(drawn(), style::DARK_SCHEME);
    styles.set_color_scheme(adw::ColorScheme::Default);
    assert_eq!(drawn(), style::LIGHT_SCHEME);
    window.destroy();
}

/// The nicks of a mirrored enumeration.
fn mirrored<T: glib::types::StaticType>() -> Vec<String> {
    let class =
        glib::EnumClass::with_type(T::static_type()).unwrap_or_else(|| panic!("no enumeration"));
    class
        .values()
        .iter()
        .map(|value| value.nick().to_owned())
        .collect()
}

/// The nicks of a schema's enumeration, in its order.
fn schema_values(schema: &str, kind: &str, id: &str) -> Vec<String> {
    let start = schema
        .find(&format!("<{kind} id=\"{id}\">"))
        .unwrap_or_else(|| panic!("no {kind} {id}"));
    let end = schema[start..]
        .find(&format!("</{kind}>"))
        .unwrap_or_else(|| panic!("{id} unclosed"))
        + start;
    schema[start..end]
        .split("nick=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .map(str::to_owned)
        .collect()
}

/// The program's enumerations are the schema's, nick by nick.
fn enumerations() {
    let schema = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("data/de.ts13.atomos.TextEditor.gschema.xml"),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        mirrored::<IndentStyle>(),
        schema_values(&schema, "enum", "de.ts13.atomos.TextEditor.IndentStyle")
    );
    assert_eq!(
        mirrored::<Keybindings>(),
        schema_values(&schema, "enum", "de.ts13.atomos.TextEditor.Keybindings")
    );
    let flags = glib::FlagsClass::with_type(settings::DrawSpaces::static_type())
        .unwrap_or_else(|| panic!("no flags"));
    let nicks: Vec<String> = flags
        .values()
        .iter()
        .map(|value| value.nick().to_owned())
        .collect();
    assert_eq!(
        nicks,
        schema_values(&schema, "flags", "de.ts13.atomos.TextEditor.DrawSpaces")
    );
}

/// The program prints its version and ends, without a display.
fn command_line() {
    let program = env!("CARGO_BIN_EXE_atomos-text-editor");
    let output = atomos_testkit::run::Run::new(program)
        .args(["--version"])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).starts_with("atomos-text-editor "),
        "{output:?}"
    );
}

/// The committed compiled schema is what `glib-compile-schemas` makes of
/// the schema.
fn compiled_schema() {
    atomos_desktop_testkit::compiled::schemas(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("data"),
        &fixture("settings"),
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")),
    );
}

/// A document's page in a new window: `text` written to a file of a scratch
/// directory, opened and read.
fn opened(window: &Window, scratch: &Path, name: &str, contents: &[u8]) -> (Page, gio::File) {
    let path = scratch.join(name);
    std::fs::write(&path, contents).unwrap_or_else(|error| panic!("{}", said(&error)));
    let file = gio::File::for_path(&path);
    windows().open(window, &file, None);
    until("the document opening", || {
        window.visible_page().is_some_and(|page| {
            let document = page.document();
            document.file().is_some_and(|shown| shown.equal(&file))
                && !document.busy()
                && document.char_count() > 0
        })
    });
    (page(window), file)
}

/// Starts reading `document` again from a stream that gives more than
/// GtkSourceView's loader reads at a time and then waits, as a slow address
/// does, and waits until the loader wrote what it read first: it asks for
/// its second step once its first is written. The text is the one before
/// until the read ends. The stream's writer is returned, whose closing ends
/// the read.
fn half_read(document: &Document) -> std::io::PipeWriter {
    let before = text_of(document);
    let (writer, steps) = stream_read(document);
    until("the half read", || steps.load(Ordering::SeqCst) >= 2);
    assert!(document.loading(), "the read ended before its input did");
    assert_eq!(
        text_of(document),
        before,
        "the text half read was shown before the read ended"
    );
    writer
}

/// Begins reading `document` again from a stream as [`half_read`] does,
/// without waiting for it: the stream's writer is returned.
fn read_begun(document: &Document) -> std::io::PipeWriter {
    stream_read(document).0
}

/// A pipe's reader that counts the reads asked of it, as each begins.
struct Counted {
    /// The pipe read.
    reader: std::io::PipeReader,
    /// How many reads were asked.
    reads: Arc<AtomicU32>,
}

impl std::io::Read for Counted {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.reader.read(buffer)
    }
}

/// Begins reading `document` again from a pipe holding more than
/// GtkSourceView's loader reads at a time: the pipe's writer, and how many
/// reads the loader asked of it.
fn stream_read(document: &Document) -> (std::io::PipeWriter, Arc<AtomicU32>) {
    let (reader, mut writer) = std::io::pipe().unwrap_or_else(|error| panic!("{}", said(&error)));
    writer
        .write_all("half\n".repeat(4096).as_bytes())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let reads = Arc::new(AtomicU32::new(0));
    let counted = Counted {
        reader,
        reads: Arc::clone(&reads),
    };
    glib::spawn_future_local({
        let document = document.clone();
        async move {
            let stream = gio::ReadInputStream::new(counted).upcast::<gio::InputStream>();
            let _ = document.load_stream(&stream).await;
        }
    });
    (writer, reads)
}

/// The document's whole text.
fn text_of(document: &Document) -> String {
    let (start, end) = document.bounds();
    document.text(&start, &end, true).to_string()
}

/// A position the go-to-line bar or the command line names.
const fn at(line: u32, column: Option<u32>) -> Target {
    Target::At(Position { line, column })
}
