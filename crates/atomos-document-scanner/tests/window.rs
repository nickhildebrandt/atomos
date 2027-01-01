// SPDX-License-Identifier: GPL-3.0-or-later

//! The Document Scanner on a headless display, scanning from a scan service
//! of the tests' own (`tests/window/service.rs`): the scanners searched for,
//! chosen and remembered; scans of a page, of the feeder and of a batch,
//! stopped and refused in every way the service refuses; a scanner's key
//! confirmed; the pages turned, cropped, dragged, moved, deleted and
//! reordered, and a page's context menu; the document saved, begun anew and closed; its draft kept
//! and read back; the preferences; the keys, the dialogs and the command
//! line; and the window held to the rulebook's interaction patterns (§23).
//!
//! Its pages are decoded through the decode helper's protocol, as the
//! app's are, by the helper's stand-in
//! (`atomos_desktop_testkit::decode_helper`): this program, started under
//! the helper's name, speaks the protocol and decodes nothing: it answers
//! the frame each test's page carries (`window/service.rs`). What the
//! helper itself makes of a page is held by its own tests, the Scanner's
//! call against its program among them.
//!
//! The reference pictures and the accessibility trees are under
//! `tests/golden/<topic>/`; `ATOMOS_BLESS=1` writes them anew.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::OnceLock;

use adw::prelude::*;
use atomos_desktop_testkit::chooser::Chooser;
use atomos_desktop_testkit::harness::Harness;
use atomos_desktop_testkit::session::Services;
use atomos_document_scanner::application;
use atomos_document_scanner::messages;
use atomos_document_scanner::page_view::PageView;
use atomos_document_scanner::scanning::Scanning;
use atomos_document_scanner::settings::SCHEMA;
use atomos_document_scanner::window::Window;
use atomos_document_scanner_model::pixels::Helper;
use atomos_document_scanner_model::text::Text;
use atomos_quantity_notation::paper::Paper;
use atomos_testkit::timeout::Timeout;

use crate::service::ScanService;

pub(crate) use atomos_desktop_testkit::wait::{drained, until};

#[path = "window/application.rs"]
mod application_run;
#[path = "window/document.rs"]
mod document;
#[path = "window/drawn.rs"]
mod drawn;
#[path = "window/editing.rs"]
mod editing;
#[path = "window/page_menu.rs"]
mod page_menu;
#[path = "window/preferences.rs"]
mod preferences_dialog;
#[path = "window/refusals.rs"]
mod refusals;
#[path = "window/scans.rs"]
mod scans;
#[path = "window/service.rs"]
mod service;
#[path = "window/startup.rs"]
mod startup;

/// The socket the application's own window scans through: in a directory
/// of the process's, made as it starts.
static APPLICATION_SOCKET: OnceLock<PathBuf> = OnceLock::new();

/// This program linked under the decode helper's name, in a directory of
/// the process's under the target directory: the helper's stand-in the
/// windows' pages are decoded by.
static DECODE_HELPER_PATH: OnceLock<PathBuf> = OnceLock::new();

fn main() -> ExitCode {
    // Started under the decode helper's name, this program is the
    // helper's stand-in, which decodes the pages.
    atomos_desktop_testkit::decode_helper::served();
    // The application's window connects to its scan service by the path it
    // is given (CONTRIBUTING.md section 5d, rule 31).
    let directory = atomos_testkit::shallow::directory("document-scanner")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let _ = APPLICATION_SOCKET.set(directory.path().join("scanner"));
    let helpers = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    // The target directory is one file system, as a hard link needs.
    let linked = atomos_desktop_testkit::decode_helper::linked(helpers.path())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let _ = DECODE_HELPER_PATH.set(linked);
    let mut tests = Vec::new();
    tests.extend(application_run::before_window_tests());
    tests.extend(document::before_saving_tests());
    tests.extend(startup::startup_tests());
    tests.extend(scans::scans_tests());
    tests.extend(refusals::refusals_tests());
    tests.extend(editing::editing_tests());
    tests.extend(page_menu::page_menu_tests());
    tests.extend(document::document_tests());
    tests.extend(preferences_dialog::preferences_tests());
    tests.extend(drawn::drawn_tests());
    tests.extend(application_run::application_tests());
    // The app's own data first, where its icons are found.
    let code = Harness::new(tests)
        .language(|directory| {
            atomos_document_scanner::application::PROGRAM.translate_from(directory);
        })
        .schemas(fixture("settings"))
        .data(concat!(env!("CARGO_MANIFEST_DIR"), "/data"))
        .run()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drop(directory);
    drop(helpers);
    code
}

/// The decode helper the tests' pages are decoded by: this program under
/// the helper's name, the helper's stand-in, given a helper's answer's
/// time for a page.
pub(crate) fn decode_helper() -> Helper {
    let program = DECODE_HELPER_PATH
        .get()
        .unwrap_or_else(|| panic!("the decode helper is linked as the tests start"));
    Helper::new(program, Timeout::Answer.duration())
}

/// A decode helper at the stand-in's name in `directory`, given a helper's
/// answer's time for a page: one that cannot be started until a test links
/// the stand-in there (`decode_helper::linked`).
pub(crate) fn decode_helper_in(directory: &Path) -> Helper {
    let name = DECODE_HELPER_PATH
        .get()
        .and_then(|program| program.file_name())
        .unwrap_or_else(|| panic!("the decode helper is linked as the tests start"));
    Helper::new(&directory.join(name), Timeout::Answer.duration())
}

/// Scanning through the scan service at `socket`, its pages decoded by the
/// tests' decode helper ([`decode_helper`]).
pub(crate) fn scanning_at(socket: &Path) -> Scanning {
    Scanning::at(socket).decoding_by(decode_helper())
}

/// A fixture directory of this target's.
pub(crate) fn fixture(topic: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(topic)
}

/// A golden of this target's.
pub(crate) fn golden(topic: &str, file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(topic)
        .join(file)
}

/// An error said whole.
pub(crate) fn said(error: &dyn std::error::Error) -> String {
    atomos_error::said(error)
}

/// The socket the application's own window scans through.
pub(crate) fn application_socket() -> PathBuf {
    APPLICATION_SOCKET
        .get()
        .cloned()
        .unwrap_or_else(|| panic!("the application's socket is set as the tests start"))
}

thread_local! {
    /// The Document Scanner: one per process, as `GApplication` exports one
    /// object per identifier on the bus. Its windows are the tests'.
    static APPLICATION: adw::Application =
        application::application(scanning_at(&application_socket()), &clock());
}

/// The machine's clock, as the program makes it: in the zone the machine
/// is in, followed.
pub(crate) fn clock() -> atomos_system_clock::SystemClock {
    application::clock(jiff::tz::TimeZone::system())
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The Document Scanner, registered: its startup has run.
pub(crate) fn registered() -> adw::Application {
    // The session manager's fake, before GTK looks for the session manager
    // as the application starts up.
    let _ = Services::get().unwrap_or_else(|error| panic!("{}", said(&error)));
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    // The crop button's icon is the app's own: Adwaita has none.
    let theme = gtk::IconTheme::for_display(
        &gtk::gdk::Display::default().unwrap_or_else(|| panic!("the harness's display")),
    );
    let actions = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/icons/hicolor/symbolic/actions");
    if !theme.search_path().contains(&actions) {
        theme.add_search_path(&actions);
    }
    application
}

/// The display's Documents folder, once it is named.
static DOCUMENTS: OnceLock<PathBuf> = OnceLock::new();

/// Names a Documents folder in the display's home, as `xdg-user-dirs`
/// names one -- in `user-dirs.dirs` under the display's own configuration
/// directory -- and makes it.
fn documents_named() -> PathBuf {
    let documents = display_variable("HOME").join("Documents");
    std::fs::create_dir_all(&documents).unwrap_or_else(|error| panic!("{}", said(&error)));
    let configuration = display_variable("XDG_CONFIG_HOME");
    std::fs::create_dir_all(&configuration).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(
        configuration.join("user-dirs.dirs"),
        "XDG_DOCUMENTS_DIR=\"$HOME/Documents\"\n",
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    // GLib reads the folders once, unless it is told to read them anew.
    glib::reload_user_special_dirs_cache();
    documents
}

/// The path the display gives the environment variable `name`.
pub(crate) fn display_variable(name: &str) -> PathBuf {
    std::env::var_os(name).map_or_else(|| panic!("the display sets {name}"), PathBuf::from)
}

/// The display's Documents folder.
pub(crate) fn documents() -> PathBuf {
    DOCUMENTS.get_or_init(documents_named).clone()
}

/// The settings, reset to their defaults.
pub(crate) fn fresh_settings() -> gio::Settings {
    let settings = gio::Settings::new(SCHEMA.word());
    if let Some(schema) = settings.settings_schema() {
        for key in schema.list_keys() {
            settings.reset(&key);
        }
    }
    settings
}

/// A window of fresh settings scanning through `service`, shown, once it
/// waits for nothing.
pub(crate) fn opened(service: &ScanService) -> Window {
    opened_with(service, &fresh_settings())
}

/// A window of `settings` scanning through `service`, shown, once it waits
/// for nothing.
pub(crate) fn opened_with(service: &ScanService, settings: &gio::Settings) -> Window {
    opened_by(service, settings, clock())
}

/// [`opened_with`], dating a document saved by `clock`.
pub(crate) fn opened_by(
    service: &ScanService,
    settings: &gio::Settings,
    clock: atomos_system_clock::SystemClock,
) -> Window {
    let window = Window::new(
        &registered(),
        settings,
        scanning_at(service.socket()),
        clock,
    );
    window.present();
    idle(&window);
    window
}

/// Waits until `window` waits for nothing: no scan, no answer, no picture.
pub(crate) fn idle(window: &Window) {
    until("the window waits for nothing", || !window.is_busy());
}

/// Scans as the scan button's `word` says -- `current`, `single`, `adf` or
/// `batch` -- and waits until the scan is done.
pub(crate) fn scanned(window: &Window, word: &str) {
    act(window, "win.scan", Some(&word.to_variant()));
    idle(window);
}

/// Activates `action` of `window` with `target`.
#[track_caller]
pub(crate) fn act(window: &Window, action: &str, target: Option<&glib::Variant>) {
    WidgetExt::activate_action(window, action, target)
        .unwrap_or_else(|error| panic!("{action}: {}", said(&error)));
    drained();
}

/// `message`, as the app says it.
pub(crate) fn text(message: atomos_gettext::Message) -> String {
    messages::translated(message)
}

/// `said`, a model's text, as the app says it.
pub(crate) fn advice_text(said: &Text) -> String {
    messages::text(said)
}

/// Presses `key` with `modifiers` in `window` as GTK 4.18 delivers a key
/// press, over the shortcuts of the controllers its widgets really hold:
/// the press goes to the window's focus (`gtk/gtkmain.c`,
/// `handle_key_event`, 1560-1570); it runs the capture phase from the
/// window down to the focus, then the target phase on the focus and the
/// bubble phase from the focus up (`gtk_propagate_event_internal`,
/// 1909ff; `gtk/gtkwidget.c` 4861-4876 and 4895-4907), each widget's
/// controllers of that phase in turn (`gtk_widget_run_controllers`,
/// 4673ff), until one takes it. Only a controller of the local scope
/// takes a key itself (`gtk/gtkshortcutcontroller.c` 454); the managed
/// and global ones -- the application's accelerators among them, a
/// capture-phase controller of the window (`gtk/gtkwindow.c` 2882-2886)
/// -- are taken through the window's shortcut manager's own controllers
/// (`gtk/gtkshortcutmanager.c` 50-60). Whether a shortcut took the key.
pub(crate) fn pressed(window: &Window, accelerator: &str) -> bool {
    let (key, modifiers) = gtk::accelerator_parse(accelerator)
        .unwrap_or_else(|| panic!("{accelerator} is no accelerator"));
    let root: gtk::Widget = window.clone().upcast();
    let target = gtk::prelude::RootExt::focus(window).unwrap_or_else(|| root.clone());
    let mut path = vec![target.clone()];
    while let Some(parent) = path.last().and_then(WidgetExt::parent) {
        path.push(parent);
    }
    let capture = path
        .iter()
        .rev()
        .map(|widget| (widget, gtk::PropagationPhase::Capture));
    let bubble = path.iter().flat_map(|widget| {
        let own = (*widget == target).then_some((widget, gtk::PropagationPhase::Target));
        own.into_iter()
            .chain([(widget, gtk::PropagationPhase::Bubble)])
    });
    let taken = capture
        .chain(bubble)
        .any(|(widget, phase)| shortcut_taken(widget, phase, key, modifiers));
    drained();
    taken
}

/// Whether a shortcut of `widget`'s local-scope controllers of `phase`
/// took `key` with `modifiers`.
fn shortcut_taken(
    widget: &gtk::Widget,
    phase: gtk::PropagationPhase,
    key: gtk::gdk::Key,
    modifiers: gtk::gdk::ModifierType,
) -> bool {
    widget
        .observe_controllers()
        .iter::<glib::Object>()
        .flatten()
        .filter_map(|controller| controller.downcast::<gtk::ShortcutController>().ok())
        .filter(|controller| {
            controller.scope() == gtk::ShortcutScope::Local
                && controller.propagation_phase() == phase
        })
        .flat_map(|controller| {
            controller
                .iter::<glib::Object>()
                .flatten()
                .filter_map(|shortcut| shortcut.downcast::<gtk::Shortcut>().ok())
                .collect::<Vec<_>>()
        })
        .filter(|shortcut| {
            shortcut
                .trigger()
                .is_some_and(|trigger| triggered(&trigger, key, modifiers))
        })
        .any(|shortcut| {
            shortcut.action().is_some_and(|action| {
                action.activate(
                    gtk::ShortcutActionFlags::EXCLUSIVE,
                    widget,
                    shortcut.arguments().as_ref(),
                )
            })
        })
}

/// Whether `trigger` is `key` with `modifiers`: a key's own, or either of
/// an alternative's.
fn triggered(
    trigger: &gtk::ShortcutTrigger,
    key: gtk::gdk::Key,
    modifiers: gtk::gdk::ModifierType,
) -> bool {
    if let Some(alternative) = trigger.downcast_ref::<gtk::AlternativeTrigger>() {
        return triggered(&alternative.first(), key, modifiers)
            || triggered(&alternative.second(), key, modifiers);
    }
    trigger
        .downcast_ref::<gtk::KeyvalTrigger>()
        .is_some_and(|keyed| keyed.keyval() == key && keyed.modifiers() == modifiers)
}

/// Every widget under `root`, depth first.
pub(crate) fn descendants(root: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut found = Vec::new();
    let mut child = root.first_child();
    while let Some(widget) = child {
        child = widget.next_sibling();
        found.extend(descendants(&widget));
        found.push(widget);
    }
    found
}

/// The first widget of type `T` under `root`.
#[track_caller]
pub(crate) fn first<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>) -> T {
    descendants(root.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<T>().ok())
        .unwrap_or_else(|| panic!("no {}", T::static_type().name()))
}

/// The texts of every label drawn under `root`, in order.
pub(crate) fn labels(root: &impl IsA<gtk::Widget>) -> Vec<String> {
    descendants(root.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .filter(WidgetExt::is_drawable)
        .map(|label| label.label().to_string())
        .collect()
}

/// The list of `window`'s pages: the list view of the class `page-list`,
/// not the scanners' drop-down's own.
#[track_caller]
pub(crate) fn page_list(window: &Window) -> gtk::ListView {
    descendants(window.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::ListView>().ok())
        .find(|list| list.has_css_class("page-list"))
        .unwrap_or_else(|| panic!("no list of pages"))
}

/// The page views of `window`'s list, in the order they are drawn, once the
/// window is drawn.
pub(crate) fn page_views(window: &Window) -> Vec<PageView> {
    atomos_desktop_testkit::picture::presented(window)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut views: Vec<PageView> = descendants(window.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<PageView>().ok())
        .filter(|view| view.item().is_some() && view.is_mapped() && view.width() > 0)
        .collect();
    let at = |view: &PageView| {
        view.compute_point(window, &gtk::graphene::Point::zero())
            .map_or(0.0, |point| point.x())
    };
    views.sort_by(|one, other| at(one).total_cmp(&at(other)));
    views
}

/// Selects the page at `index` of `window`'s list.
pub(crate) fn select(window: &Window, index: u32) {
    page_list(window)
        .model()
        .and_downcast::<gtk::SingleSelection>()
        .unwrap_or_else(|| panic!("the pages are chosen one at a time"))
        .set_selected(index);
    drained();
}

/// The index of the page selected in `window`'s list.
pub(crate) fn selected(window: &Window) -> u32 {
    page_list(window)
        .model()
        .and_downcast::<gtk::SingleSelection>()
        .unwrap_or_else(|| panic!("the pages are chosen one at a time"))
        .selected()
}

/// Whether `action` of `window` is enabled now, as the widgets that
/// activate it show: sensitive or not.
#[track_caller]
pub(crate) fn enabled(window: &Window, action: &str) -> bool {
    descendants(window.upcast_ref())
        .into_iter()
        .find(|widget| {
            widget
                .dynamic_cast_ref::<gtk::Actionable>()
                .and_then(gtk::prelude::ActionableExt::action_name)
                .is_some_and(|name| name == action)
        })
        .unwrap_or_else(|| panic!("no widget activates {action}"))
        .is_sensitive()
}

/// The dialog `window` shows now, of type `T`, waited for.
#[track_caller]
pub(crate) fn dialog_of<T: IsA<adw::Dialog>>(window: &Window) -> T {
    until(&format!("a {} shows", T::static_type().name()), || {
        window.visible_dialog().and_downcast::<T>().is_some()
    });
    window
        .visible_dialog()
        .and_downcast::<T>()
        .unwrap_or_else(|| panic!("no {}", T::static_type().name()))
}

/// The alert `window` shows: its heading and its body.
#[track_caller]
pub(crate) fn alert(window: &Window) -> (String, String) {
    let shown = dialog_of::<adw::AlertDialog>(window);
    (
        shown.heading().map_or_else(String::new, String::from),
        shown.body().to_string(),
    )
}

/// Answers the dialog `window` shows by its button labelled `label`, and
/// waits until it is gone.
#[track_caller]
pub(crate) fn respond(window: &Window, label: &str) {
    let shown = dialog_of::<adw::AlertDialog>(window);
    descendants(shown.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.label().as_deref() == Some(label))
        .unwrap_or_else(|| panic!("no button {label}"))
        .emit_clicked();
    let answered: adw::Dialog = shown.upcast();
    until("the dialog closes", || {
        window.visible_dialog().as_ref() != Some(&answered)
    });
}

/// Closes the alert `window` shows by its Close.
#[track_caller]
pub(crate) fn dismissed(window: &Window) {
    respond(window, &text(messages::CLOSE.message()));
}

/// Destroys `window`, and holds that nothing it held is left: its
/// action of the document's type -- which the window's settings notify --
/// is freed with it, and so is every dialog it showed.
#[track_caller]
pub(crate) fn closed_whole(window: Window, dialogs: &[glib::WeakRef<adw::Dialog>]) {
    let action = window
        .lookup_action("document-type")
        .unwrap_or_else(|| panic!("the window has the document's type"))
        .downgrade();
    window.destroy();
    drop(window);
    until("the window's action is freed", || {
        action.upgrade().is_none()
    });
    for dialog in dialogs {
        until("the window's dialog is freed", || {
            dialog.upgrade().is_none()
        });
    }
}

/// A directory of the test's own under the target directory, removed
/// when it ends (CONTRIBUTING.md section 5d, rule 31).
pub(crate) fn scratch(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// What a file chooser offered: the name, and the folder it began in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Offered {
    /// The name.
    pub(crate) name: String,
    /// The folder.
    pub(crate) folder: Option<PathBuf>,
}

/// Answers the file chooser GTK shows without a portal with `response`,
/// moved to `folder` and given the name `name` where they are given, each
/// once it shows what it was asked before (the test kit's `chooser`);
/// returns what it offered.
pub(crate) fn chooser_answered(
    response: gtk::ResponseType,
    folder: Option<&Path>,
    name: Option<&str>,
) -> Offered {
    let shown = Chooser::only();
    let offered = Offered {
        name: shown.name(),
        folder: shown.folder().path(),
    };
    if let Some(folder) = folder {
        shown.moved(folder);
    }
    if let Some(name) = name {
        shown.named(name);
    }
    shown.answered(response);
    offered
}

/// The paper of the catalogue named `name` (PWG 5101.1).
pub(crate) fn catalogued(name: &str) -> Paper {
    Paper::named(name).unwrap_or_else(|| panic!("{name} is in the catalogue"))
}
