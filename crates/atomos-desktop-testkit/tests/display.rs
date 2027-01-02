// SPDX-License-Identifier: Apache-2.0

//! The harness on its own display: where a test's process draws, what it
//! sees of the machine, a widget held to its reference picture, its
//! accessibility tree read, a language compiled for it, the palette's
//! accents held to libadwaita's, and GTK's file chooser answered.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use atomos_dbus::address::{self, Bus};
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::description::Object;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{self, Kind, Message};
use atomos_dbus::served::PROPERTIES_CHANGED;
use atomos_dbus::specified::{ACCESS_DENIED, INTROSPECTABLE, PROPERTIES, UNKNOWN_METHOD};
use atomos_dbus::value::Value;
use atomos_desktop_kit::label::{self, Label};
use atomos_desktop_testkit::activation::{self, App};
use atomos_desktop_testkit::chooser::Chooser;
use atomos_desktop_testkit::harness::{self, Harness, Test};
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::session::{
    Answer, Ending, Inhibition, Request, SESSION_MANAGER, Services,
};
use atomos_desktop_testkit::{
    accessibility, colour, display, emitted, picture, translations, wait, warnings,
};
use atomos_journal::Priority;
use atomos_journal::entry::Entry;
use atomos_journal::message::desktop::APP_RESOURCES_NOT_REGISTERED;
use atomos_journal::message::journal::ENTRIES_LEFT_OUT;
use atomos_notifications_interface::freedesktop;
use atomos_palette::Accent;
use atomos_portal_interface::{Direction, controls};
use atomos_session_manager_interface::session::{self, Abilities, Ability, End, Mode};
use atomos_session_manager_interface::{Flags, gnome};
use atomos_testkit::timeout::Timeout;
use gtk::{gio, glib};

/// The variable that makes this target's blessing test write a reference
/// picture where it names, in a process of its own started with
/// `ATOMOS_BLESS=1`.
const REFERENCE: &str = "ATOMOS_DESKTOP_TEST_REFERENCE";

/// The variable that makes this target's test of a failed comparison's
/// pictures compare, in a process of its own started with `ATOMOS_CI_RUN`.
const EVIDENCE: &str = "ATOMOS_DESKTOP_TEST_EVIDENCE";

/// The variable that makes this target's test of what a run leaves behind
/// end as it names -- `passes`, `fails` or `exits` -- in a run of its own,
/// on a display of its own.
const OUTCOME: &str = "ATOMOS_DESKTOP_TEST_OUTCOME";

/// The variable that makes this target's two tests of a failed test's
/// windows the failing one and the one after it, in a run of their own.
const FAILED: &str = "ATOMOS_DESKTOP_TEST_FAILED";

/// [`FAILED`]'s value for the run of the two whose harness has no language
/// to bind again: what the harness puts back after a failed test is what
/// it has.
const BARE: &str = "bare";

/// What the two tests of a failed test's windows share in their names, and
/// a run of them alone is filtered by.
const FAILED_TESTS: &str = "a_failed_test_s_window";

/// What the test that ends as [`OUTCOME`] names writes first: the runtime
/// directory its display made, after this.
const RUNTIME: &str = "runtime directory ";

/// The one name the run's system bus lets this target's tests own.
const SYSTEM_SERVICE: &str = "de.ts13.atomos.DisplayTest";

/// The cache directory this target names in place of the display's.
const CACHE: &str = concat!(env!("CARGO_TARGET_TMPDIR"), "/display-cache");

thread_local! {
    /// The directory the harness last bound this target's language from,
    /// as an app's binding would bind it.
    static SPOKEN: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

/// This target's binding of its language: what an app's
/// `application::translate_from` is to its harness.
fn spoken(directory: &Path) {
    SPOKEN.with_borrow_mut(|spoken| *spoken = Some(directory.to_owned()));
}

fn main() -> ExitCode {
    let harness = Harness::new(tests())
        .environment("XDG_CACHE_HOME", CACHE)
        .system_bus(atomos_testkit::bus::Configuration::system().owning(SYSTEM_SERVICE));
    if std::env::var_os(FAILED).is_some_and(|mode| mode == BARE) {
        harness
    } else {
        harness.language(spoken)
    }
    .run()
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// This target's tests, in the order they run.
fn tests() -> Vec<Test> {
    [drawing_tests(), tree_and_bus_tests(), emission_tests()].concat()
}

/// The tests of drawing, the display and what a run sees of the machine.
fn drawing_tests() -> Vec<Test> {
    let mut tests = vec![
        Test::new("the_tests_draw_on_the_headless_display", headless),
        Test::new(
            "what_the_app_says_to_its_journal_is_waited_for_from_any_thread",
            journalled,
        ),
        Test::new(
            "a_window_s_title_bar_shows_its_close_button_alone_at_its_right",
            close_alone,
        ),
        Test::new(
            "in_arabic_and_hebrew_the_close_button_stands_at_the_right_and_the_rest_mirrors",
            close_at_the_right_either_way,
        ),
        Test::new("a_label_is_drawn_as_its_reference", label_drawn),
        Test::new("a_changed_label_differs_from_its_reference", label_changed),
        Test::new("a_reference_of_another_size_is_refused", other_size),
        Test::new("pictures_that_cannot_be_kept_are_said", unkept),
        Test::new(
            "a_failed_comparison_keeps_its_pictures_in_the_run",
            kept_in_the_run,
        ),
        Test::new(
            "a_failed_comparison_of_the_same_reference_keeps_its_own",
            kept_by_each_test,
        ),
        Test::new(
            "a_missing_reference_is_said_with_the_remedy",
            missing_reference,
        ),
        Test::new("a_widget_never_drawn_draws_nothing", nothing_drawn),
        Test::new(
            "a_shown_box_without_content_draws_nothing",
            nothing_of_its_own,
        ),
        Test::new(
            "a_widget_changed_after_its_window_settled_is_drawn_as_it_is_now",
            changed_after_settling,
        ),
        Test::new("a_window_given_no_time_has_not_settled", unsettled),
        Test::new(
            "a_widget_s_next_frame_is_awaited_on_its_clock",
            next_frame_awaited,
        ),
        Test::new(
            "a_widget_that_no_frame_draws_is_refused_a_frame_s_wait",
            next_frame_unrealised,
        ),
        Test::new(
            "a_frame_that_never_paints_fails_its_wait_by_the_bound",
            next_frame_never_painted,
        ),
        Test::new(
            "a_property_changed_by_a_later_dispatch_is_awaited",
            notify_awaited,
        ),
        Test::new("a_widget_given_no_time_is_not_drawn", unpainted),
        Test::new("a_dialog_is_open_once_it_holds_the_focus", dialog_open),
        Test::new("a_dialog_given_no_time_has_not_opened", dialog_unopened),
    ];
    tests.extend(chooser_tests());
    tests.push(Test::new("blessing_writes_the_reference", blessing));
    tests
}

/// The tests of the accessible tree, the languages, the buses and what a
/// run leaves.
fn tree_and_bus_tests() -> Vec<Test> {
    vec![
        Test::new("the_tree_names_each_accessible_and_what_it_shows", tree),
        Test::new("a_control_without_a_name_is_found", unnamed),
        Test::new(
            "a_composite_control_s_part_its_control_does_not_name_is_found",
            unnamed_parts,
        ),
        Test::new(
            "a_split_button_s_arrow_and_its_toggle_are_named_by_the_kit",
            split_arrows,
        ),
        Test::new("a_tree_is_held_to_its_golden", tree_golden),
        Test::new("a_language_is_compiled_for_the_test_s_locale", compiled),
        Test::new("a_catalogue_that_cannot_be_compiled_is_said", uncompiled),
        Test::new("the_bus_starts_no_program_of_the_machine", unactivated),
        Test::new("the_system_bus_the_target_asks_for_is_its_own", system_bus),
        Test::new(
            "the_session_manager_s_fake_answers_as_told_and_records_each_request_in_order",
            session_manager,
        ),
        Test::new(
            "the_session_manager_s_fake_answers_the_session_s_end_once_served_as_set",
            session_ending,
        ),
        Test::new(
            "the_session_manager_s_fake_answers_session1_through_its_interface_s_calls",
            session1,
        ),
        Test::new(
            "the_notification_server_s_fake_records_each_notification",
            notifications,
        ),
        Test::new(
            "each_fake_serves_the_one_description_of_its_service_s_interface",
            described,
        ),
        Test::new(
            "what_a_peer_or_the_bus_answered_is_taken_in_with_their_pings",
            answered,
        ),
        Test::new(
            "every_accent_s_bytes_are_the_colour_libadwaita_draws_it_in",
            accents,
        ),
        Test::new("a_run_leaves_no_display_behind", nothing_left),
        Test::new(
            "a_command_line_is_answered_before_any_display",
            answered_first,
        ),
        // In this order: the first fails, in the run the second starts.
        Test::new("a_failed_test_s_window_is_presented", failing_window),
        Test::new("a_failed_test_s_windows_go_with_it", failed_windows),
        Test::new(
            "a_variable_the_target_names_replaces_the_display_s",
            environment,
        ),
    ]
}

/// The tests of `atomos_desktop_testkit::chooser`.
fn chooser_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_chooser_s_answer_is_taken_once_it_shows_its_folder",
            chooser_answered_once_begun,
        ),
        Test::new(
            "a_chooser_is_moved_once_it_shows_its_first_folder",
            chooser_moved_once_begun,
        ),
        Test::new(
            "a_chooser_to_save_given_no_folder_begins_in_the_working_directory",
            chooser_begun_without_a_folder,
        ),
        Test::new(
            "a_chooser_to_open_given_no_folder_begins_in_recent_and_a_file_is_chosen_there",
            chooser_begun_in_recent,
        ),
    ]
}

/// The tests of a signal emitted by name for the object it returns.
fn emission_tests() -> Vec<Test> {
    vec![
        Test::new(
            "an_emitted_object_comes_back_with_a_reference_of_its_own",
            emitted_object_kept,
        ),
        Test::new(
            "an_emission_that_returns_no_object_is_none",
            emitted_nothing,
        ),
        Test::new(
            "an_emission_whose_return_is_no_object_is_refused",
            emitted_no_object,
        ),
        Test::new(
            "an_emitted_object_of_another_type_is_refused",
            emitted_other_type,
        ),
    ]
}

/// A golden of this target's.
fn golden(id: &str, file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(id)
        .join(file)
}

/// A directory of the test's own (§5d rule 31).
fn directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("display-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A window holding `child`, presented and drawn.
fn shown(child: &impl IsA<gtk::Widget>) -> gtk::Window {
    let window = gtk::Window::builder().child(child).build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    window
}

/// A label's window, drawn.
fn label(text: &str) -> gtk::gdk::Texture {
    let window = shown(&gtk::Label::new(Some(text)));
    let drawn =
        picture::rendered(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    window.destroy();
    drawn
}

/// What the process says to its journal while a test runs is kept for it
/// alone, and waited for on the main loop: a failure said on the
/// main thread, found by what failed, and an identified entry a worker says
/// only once the wait has begun -- found as it is said, since its entry
/// wakes the main loop, never at the wait's bound (oracle: the entries as
/// recorded; state transition: kept, then found).
fn journalled() {
    assert_eq!(
        journal::recorded().entries,
        [],
        "a test begins with nothing said"
    );
    let gone = std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
    atomos_journal::say(
        Priority::Warning,
        &APP_RESOURCES_NOT_REGISTERED,
        format_args!(
            "the test's file could not be read: {}",
            atomos_error::said(&gone)
        ),
    );
    let failure = journal::awaited(Sought::Failure("the test's file could not be read"));
    assert_eq!(
        journal::count(Sought::Failure("the test's file could not be read")),
        1
    );
    assert_eq!(failure.priority, Priority::Warning);
    assert_eq!(failure.text, "the test's file could not be read: gone");
    let (waiting, heard) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        heard.recv_timeout(Timeout::Answer.duration()).ok()?;
        let (message, said) = (&ENTRIES_LEFT_OUT, "said by a worker");
        // The line the entry is made on, as its place says it.
        let (entry, at) = (Entry::new(Priority::Notice, message, said), line!());
        atomos_journal::record(&entry);
        Some(at)
    });
    // Dispatched by the wait itself, which then blocks in its poll.
    glib::idle_add_local_once(move || {
        let _ = waiting.send(());
    });
    let identified = journal::awaited(Sought::Message(&ENTRIES_LEFT_OUT));
    let said_at = worker
        .join()
        .unwrap_or_else(|_| panic!("the worker ended by a panic"));
    assert_eq!(identified.text, "said by a worker");
    assert_eq!(identified.line, said_at);
    let recorded = journal::recorded();
    assert_eq!(
        recorded.said(),
        ["app-resources-not-registered", "entries-left-out"]
    );
    assert_eq!(recorded.entries, [failure, identified]);
}

/// A window's title bar shows the close button alone, at its right, as
/// the session's windows do -- not GTK's own default, which shows minimise
/// and maximise beside it.
fn close_alone() {
    let header = gtk::HeaderBar::new();
    let window = gtk::Window::builder()
        .titlebar(&header)
        .child(&gtk::Label::new(Some("Body")))
        .build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let display = gtk::gdk::Display::default().unwrap_or_else(|| panic!("no display"));
    assert_eq!(
        gtk::Settings::for_display(&display)
            .gtk_decoration_layout()
            .as_deref(),
        Some(harness::DECORATION_LAYOUT)
    );
    let mut sides = Vec::new();
    let mut unseen = vec![header.clone().upcast::<gtk::Widget>()];
    while let Some(widget) = unseen.pop() {
        if let Some(controls) = widget.downcast_ref::<gtk::WindowControls>() {
            let mut buttons = Vec::new();
            let mut button = controls.first_child();
            while let Some(shown) = button {
                buttons.push(
                    ["close", "minimize", "maximize", "icon"]
                        .into_iter()
                        .filter(|class| shown.has_css_class(class))
                        .collect::<Vec<_>>(),
                );
                button = shown.next_sibling();
            }
            sides.push((controls.side(), buttons));
        }
        let mut child = widget.first_child();
        while let Some(found) = child {
            child = found.next_sibling();
            unseen.push(found);
        }
    }
    sides.sort_by_key(|(side, _)| *side == gtk::PackType::End);
    window.destroy();
    assert_eq!(
        sides,
        [
            (gtk::PackType::Start, vec![]),
            (gtk::PackType::End, vec![vec!["close"]])
        ]
    );
}

/// In a session whose language is written right to left -- Arabic, Hebrew
/// -- GTK lays a header bar out from the right: its start, a back button,
/// at the right, its end, a menu button, at the left. The layout the
/// portal tells every app of such a session puts the close button at the
/// window's top right all the same, right of everything else, as it stands
/// in German; the window's other parts mirror as they did before.
///
/// Verifies: R21.7, R23.1 (D-20261223-0742, "the close button always top
/// right"). Technique: partition (German, Arabic, Hebrew). Oracle:
/// specification.
fn close_at_the_right_either_way() {
    let began = gtk::Widget::default_direction();
    for locale in ["de_DE.UTF-8", "ar_EG.UTF-8", "he_IL.UTF-8"] {
        let direction = Direction::of_locale(locale);
        gtk::Widget::set_default_direction(match direction {
            Direction::LeftToRight => gtk::TextDirection::Ltr,
            Direction::RightToLeft => gtk::TextDirection::Rtl,
        });
        let header = gtk::HeaderBar::builder()
            .decoration_layout(controls(direction).layout())
            .title_widget(&gtk::Label::new(Some("Title")))
            .build();
        let back = gtk::Button::from_icon_name("go-previous-symbolic");
        let menu = gtk::Button::from_icon_name("open-menu-symbolic");
        header.pack_start(&back);
        header.pack_end(&menu);
        let window = gtk::Window::builder()
            .titlebar(&header)
            .default_width(480)
            .child(&gtk::Label::new(Some("Body")))
            .build();
        picture::presented(&window)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let close = buttons(&header, "close");
        assert_eq!(close.len(), 1, "{locale}: one close button");
        let left = |widget: &gtk::Widget| {
            widget
                .compute_bounds(&header)
                .unwrap_or_else(|| panic!("{locale}: a widget laid out in the header bar"))
                .x()
        };
        let title = header
            .title_widget()
            .unwrap_or_else(|| panic!("{locale}: a title"));
        let (back, title, menu, close) = (
            left(back.upcast_ref()),
            left(&title),
            left(menu.upcast_ref()),
            left(&close[0]),
        );
        window.destroy();
        // The close button is right of every other part, whichever way
        // the language is written; the start and the end swap sides.
        assert!(close > back && close > menu && close > title, "{locale}");
        match direction {
            Direction::LeftToRight => assert!(back < title && title < menu, "{locale}"),
            Direction::RightToLeft => assert!(menu < title && title < back, "{locale}"),
        }
    }
    gtk::Widget::set_default_direction(began);
}

/// The window controls' buttons of `class` under `root`.
fn buttons(root: &gtk::HeaderBar, class: &str) -> Vec<gtk::Widget> {
    let mut found = Vec::new();
    let mut unseen = vec![root.clone().upcast::<gtk::Widget>()];
    while let Some(widget) = unseen.pop() {
        if widget.has_css_class(class)
            && widget
                .parent()
                .is_some_and(|parent| parent.is::<gtk::WindowControls>())
        {
            found.push(widget.clone());
        }
        let mut child = widget.first_child();
        while let Some(next) = child {
            child = next.next_sibling();
            unseen.push(next);
        }
    }
    found
}

fn headless() {
    let display = gtk::gdk::Display::default().unwrap_or_else(|| panic!("no display"));
    assert_eq!(display.type_().name(), "GdkWaylandDisplay");
    let runtime =
        std::env::var_os("XDG_RUNTIME_DIR").unwrap_or_else(|| panic!("no runtime directory"));
    // The runtime directory is its owner's alone (XDG Base Directory
    // Specification).
    let metadata = std::fs::metadata(&runtime)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mode = std::os::unix::fs::PermissionsExt::mode(&metadata.permissions());
    assert_eq!(mode & 0o7777, 0o700, "{mode:o}");
    // The data below where the runtime directory lies, not below the kit's
    // short link: only the runtime directory, where the sockets are, is
    // named by the link. Whatever links the host's own directories pass
    // through are the host's, and judged by neither.
    let lies = std::fs::canonicalize(&runtime)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let resolved = |path: &Path| {
        std::fs::canonicalize(path).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    // The home in a directory of its own in the temporary directory, never
    // in the runtime directory, which lies in /dev/shm by rule 31 -- a mount
    // GIO keeps no trash on, unless the home lies on it.
    let home = std::env::var_os("HOME").unwrap_or_else(|| panic!("no home"));
    assert!(
        !Path::new(&home).starts_with(&runtime),
        "{} under {}",
        Path::new(&home).display(),
        Path::new(&runtime).display()
    );
    assert_eq!(
        std::env::var_os("LC_MESSAGES"),
        Some(display::LOCALE.into())
    );
    // Neither GTK nor libadwaita asks a portal for its settings.
    assert_eq!(
        std::env::var_os("GDK_DEBUG"),
        Some("default-settings:no-portals".into())
    );
    assert_eq!(std::env::var_os("ADW_DISABLE_PORTAL"), Some("1".into()));
    assert_eq!(std::env::var_os("LANGUAGE"), None);
    assert_eq!(
        gtk::glib::language_names()
            .first()
            .map(ToString::to_string)
            .as_deref(),
        Some(display::LOCALE)
    );
    // The system's data, its themes and MIME database, and none of the
    // programs the machine has installed.
    let data = std::env::var_os("XDG_DATA_DIRS").unwrap_or_else(|| panic!("no data directories"));
    let data = Path::new(&data);
    assert!(
        !data.starts_with(&runtime),
        "{} below the link {}",
        data.display(),
        Path::new(&runtime).display()
    );
    assert_eq!(resolved(data), lies.join("share"));
    assert!(data.join("icons").is_dir());
    assert!(data.join("mime").is_dir());
    assert!(!data.join("applications").exists());
    assert_eq!(
        gtk::gio::AppInfo::default_for_type("text/html", false).map(|info| info.id()),
        None
    );
}

fn label_drawn() {
    picture::compare(&label("atomos"), &golden("picture", "label.png"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

fn label_changed() {
    let (drawn, changed) = (label("atomos"), label("at0mos"));
    let difference = picture::difference(&drawn, &changed).unwrap_or_else(|| panic!("one size"));
    assert!(
        difference.pixels > 0 && difference.largest > picture::TOLERANCE,
        "{difference:?}"
    );
    // The two labels differ in their third letter alone: the region holds
    // it, away from the window's edges, and its first pixel is where the
    // two do.
    let region = difference
        .region
        .unwrap_or_else(|| panic!("a region: {difference:?}"));
    let (width, height) = (
        u32::try_from(drawn.width())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        u32::try_from(drawn.height())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    );
    assert!(
        region.left > 0 && region.left <= region.first.0 && region.first.0 <= region.right,
        "{region:?}"
    );
    assert!(
        region.right < width - 1 && region.top > 0 && region.bottom < height - 1,
        "{region:?}"
    );
    assert_eq!(region.top, region.first.1, "{region:?}");
    assert!(
        region
            .drawn
            .iter()
            .zip(region.reference)
            .any(|(drawn, reference)| drawn.abs_diff(reference) > picture::TOLERANCE),
        "{region:?}"
    );
    assert_eq!(
        picture::difference(&drawn, &drawn),
        Some(picture::Difference::default())
    );
    let evidence = directory();
    let reference = golden("picture", "label.png");
    let differs = picture::compare_keeping(&changed, &reference, evidence.path())
        .map(|()| "the same")
        .expect_err("a changed label");
    let picture::Error::Differs {
        pixels,
        kept: picture::Kept::At(kept),
        ..
    } = &differs
    else {
        panic!("{differs:?}");
    };
    let said = atomos_error::said(&differs);
    assert!(said.contains("ATOMOS_BLESS=1"), "{said}");
    assert!(said.contains(&kept.display().to_string()), "{said}");
    // Kept in the process's own directory and the test's, below the
    // reference's path from its package's parent, the three pictures side
    // by side.
    let place = kept_place(
        evidence.path(),
        "a_changed_label_differs_from_its_reference",
    );
    assert_eq!(*kept, place.join("label.drawn.png"));
    assert_eq!(
        files(&place),
        [
            "label.difference.png",
            "label.drawn.png",
            "label.reference.png"
        ]
    );
    assert_eq!(
        picture::difference(&texture(kept), &changed),
        Some(picture::Difference::default())
    );
    assert_eq!(
        std::fs::read(place.join("label.reference.png")).ok(),
        std::fs::read(&reference).ok()
    );
    // The difference is red where the pictures differ, and nowhere else.
    let marks = texture(&place.join("label.difference.png"));
    assert_eq!(
        (marks.width(), marks.height()),
        (changed.width(), changed.height())
    );
    assert_eq!(red(&marks), *pixels);
    let all = usize::try_from(marks.width() * marks.height()).unwrap_or(0);
    assert_eq!(
        red(&marks) + pale(&marks),
        all,
        "every other pixel pale grey"
    );
}

/// Where this process keeps the pictures of the label's reference in
/// `evidence` for its test `test`.
fn kept_place(evidence: &Path, test: &str) -> PathBuf {
    evidence
        .join(std::process::id().to_string())
        .join(test)
        .join("atomos-desktop-testkit/tests/golden/picture")
}

/// The names of the files in `directory`, in order.
fn files(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// The picture at `path`.
#[expect(
    clippy::disallowed_methods,
    reason = "a picture the kit kept in the test, read back by GDK as its oracle"
)]
fn texture(path: &Path) -> gtk::gdk::Texture {
    gtk::gdk::Texture::from_filename(path)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// How many pixels of `picture` are opaque red.
fn red(picture: &gtk::gdk::Texture) -> usize {
    counted(picture, |pixel| pixel == [255, 0, 0, 255])
}

/// How many pixels of `picture` are an opaque grey three quarters of the
/// way to white or paler.
fn pale(picture: &gtk::gdk::Texture) -> usize {
    counted(picture, |[red, green, blue, alpha]| {
        red == green && green == blue && red >= 191 && alpha == 255
    })
}

/// How many pixels of `picture` are `such`.
fn counted(picture: &gtk::gdk::Texture, such: impl Fn([u8; 4]) -> bool) -> usize {
    let mut downloader = gtk::gdk::TextureDownloader::new(picture);
    downloader.set_format(gtk::gdk::MemoryFormat::R8g8b8a8);
    let (bytes, stride) = downloader.download_bytes();
    let row = usize::try_from(picture.width()).unwrap_or(0) * 4;
    bytes
        .chunks(stride)
        .flat_map(|line| line[..row].as_chunks::<4>().0.to_vec())
        .filter(|pixel| such(*pixel))
        .count()
}

fn other_size() {
    let wider = label("atomos, a label far wider than the window its reference shows");
    assert_eq!(picture::difference(&wider, &label("atomos")), None);
    let evidence = directory();
    let refused =
        picture::compare_keeping(&wider, &golden("picture", "label.png"), evidence.path())
            .map(|()| "the same")
            .expect_err("another size");
    let picture::Error::Size {
        kept: picture::Kept::At(kept),
        ..
    } = &refused
    else {
        panic!("{refused:?}");
    };
    // Of two sizes, there is no difference to keep.
    let place = kept_place(evidence.path(), "a_reference_of_another_size_is_refused");
    assert_eq!(*kept, place.join("label.drawn.png"));
    assert_eq!(files(&place), ["label.drawn.png", "label.reference.png"]);
    assert_eq!(
        picture::difference(&texture(kept), &wider),
        Some(picture::Difference::default())
    );
}

/// Pictures that cannot be written are said as not kept, with why, and the
/// comparison's failure is said all the same.
fn unkept() {
    let evidence = directory();
    let file = evidence.path().join("file");
    std::fs::write(&file, "").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let differs =
        picture::compare_keeping(&label("at0mos"), &golden("picture", "label.png"), &file)
            .map(|()| "the same")
            .expect_err("a changed label");
    assert!(
        matches!(
            differs,
            picture::Error::Differs {
                kept: picture::Kept::Not(picture::Unwritten::Directory(_)),
                ..
            }
        ),
        "{differs:?}"
    );
    let said = atomos_error::said(&differs);
    assert!(
        said.ends_with(&format!(
            "{}: the pictures could not be kept: its directory could not be made: Not a \
             directory (os error 20)",
            atomos_testkit::golden::REMEDY
        )),
        "{said}"
    );
}

/// A comparison that fails under the CI driver keeps its pictures in the
/// run's directory, `ATOMOS_CI_RUN`, and outside a run -- the variable
/// unset or empty -- says it kept none: in the process this test starts;
/// in this one, starts it each way and reads what each said and kept.
fn kept_in_the_run() {
    if std::env::var_os(EVIDENCE).is_some() {
        let differs = picture::compare(&label("at0mos"), &golden("picture", "label.png"))
            .map(|()| "the same")
            .expect_err("a changed label");
        panic!("{}", atomos_error::said(&differs));
    }
    let failed = |run: Option<&Path>| {
        failed_in(
            &[
                "--exact",
                "a_failed_comparison_keeps_its_pictures_in_the_run",
            ],
            run,
        )
    };
    let run = directory();
    let said = failed(Some(run.path()));
    // Kept in the directory of the process that compared, its id.
    let pictures = run.path().join("atomos-pictures");
    let [process] = files(&pictures)
        .try_into()
        .unwrap_or_else(|names| panic!("one process's pictures: {names:?}"));
    assert!(process.parse::<u32>().is_ok(), "{process}");
    let kept = pictures
        .join(process)
        .join("a_failed_comparison_keeps_its_pictures_in_the_run")
        .join("atomos-desktop-testkit/tests/golden/picture/label.drawn.png");
    assert!(
        said.contains(&format!("kept at {}", kept.display())),
        "{said}"
    );
    assert_eq!(
        picture::difference(&texture(&kept), &label("at0mos")),
        Some(picture::Difference::default())
    );
    // Outside a run, and with a run of no name, nothing is kept.
    for run in [None, Some(Path::new(""))] {
        let said = failed(run);
        assert!(
            said.contains(
                "the pictures are not kept outside a run of the CI driver: set ATOMOS_CI_RUN"
            ),
            "{said}"
        );
    }
}

/// What the tests `arguments` name, started as a process of their own in
/// the run `run` -- none: outside a run -- each comparing in that process,
/// said on its standard output.
fn failed_in(arguments: &[&str], run: Option<&Path>) -> String {
    let binary =
        std::env::current_exe().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut command = atomos_testkit::run::command(binary);
    command.args(arguments).env(EVIDENCE, "1");
    match run {
        Some(run) => command.env(atomos_testkit::driver_run::VARIABLE, run),
        None => command.env_remove(atomos_testkit::driver_run::VARIABLE),
    };
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!output.status.success());
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Two tests of one target fail against one reference in one process --
/// a window target's tests share it -- and each keeps its pictures under
/// its own name, so that neither overwrites the other's (roadmap M0.254,
/// widened 2026-12-24): in the process this test starts, both tests
/// compare; in this one, it reads what each kept.
fn kept_by_each_test() {
    if std::env::var_os(EVIDENCE).is_some() {
        let differs = picture::compare(&label("at0mos"), &golden("picture", "label.png"))
            .map(|()| "the same")
            .expect_err("a changed label");
        panic!("{}", atomos_error::said(&differs));
    }
    let run = directory();
    // Both tests' names begin so, and no other's.
    let said = failed_in(&["a_failed_comparison_"], Some(run.path()));
    let pictures = run.path().join("atomos-pictures");
    let [process] = files(&pictures)
        .try_into()
        .unwrap_or_else(|names| panic!("one process's pictures: {names:?}"));
    let mut tests = files(&pictures.join(&process));
    tests.sort();
    assert_eq!(
        tests,
        [
            "a_failed_comparison_keeps_its_pictures_in_the_run",
            "a_failed_comparison_of_the_same_reference_keeps_its_own",
        ],
        "{said}"
    );
    for test in tests {
        let kept = pictures
            .join(&process)
            .join(&test)
            .join("atomos-desktop-testkit/tests/golden/picture/label.drawn.png");
        assert_eq!(
            picture::difference(&texture(&kept), &label("at0mos")),
            Some(picture::Difference::default()),
            "{test}"
        );
    }
}

fn missing_reference() {
    let directory = directory();
    let missing = picture::compare(&label("atomos"), &directory.path().join("none.png"))
        .map(|()| "the same")
        .expect_err("no reference");
    assert!(
        matches!(
            missing,
            picture::Error::Golden(atomos_testkit::golden::Error::Missing { .. })
        ),
        "{missing:?}"
    );
    let said = atomos_error::said(&missing);
    assert!(
        said.contains("none.png is not there; if the change is meant, ATOMOS_BLESS=1 writes it"),
        "{said}"
    );
}

fn nothing_drawn() {
    let empty = picture::rendered(&gtk::Label::new(Some("never shown")))
        .map(|_| "drawn")
        .expect_err("never drawn");
    assert!(matches!(empty, picture::Error::Empty), "{empty:?}");
}

/// A box shown without children or style draws nothing in the frame that
/// draws it.
fn nothing_of_its_own() {
    let empty = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    empty.set_size_request(20, 20);
    let window = shown(&empty);
    let nothing = picture::rendered(&empty)
        .map(|_| "drawn")
        .expect_err("a box draws nothing");
    window.destroy();
    assert!(matches!(nothing, picture::Error::Empty), "{nothing:?}");
}

/// A widget that queues a draw after its window settled -- as a source the
/// main loop runs between two frames does -- drops the render nodes the
/// last frame left, its own and its window's; the window is still drawn,
/// as it is now: a picture taken between frames was nothing.
fn changed_after_settling() {
    let text = gtk::Label::new(Some("atomos"));
    let window = shown(&text);
    text.queue_draw();
    let drawn =
        picture::rendered(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    picture::compare(&drawn, &golden("picture", "label.png"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    text.set_text("at0mos");
    let changed =
        picture::rendered(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    window.destroy();
    assert_eq!(
        picture::difference(&changed, &label("at0mos")),
        Some(picture::Difference::default())
    );
}

/// A widget shown is drawn again for its picture, and no frame comes
/// within no time.
fn unpainted() {
    let window = shown(&gtk::Label::new(Some("atomos")));
    let unpainted = picture::rendered_within(&window, Duration::ZERO)
        .map(|_| "drawn")
        .expect_err("no time");
    window.destroy();
    assert!(
        matches!(unpainted, picture::Error::Unpainted(_)),
        "{unpainted:?}"
    );
    assert!(atomos_error::said(&unpainted).contains("no frame drew the widget"));
}

/// State transition of a frame, oracle GDK's frame clock (its
/// `after-paint` ends every frame it paints): the next frame of a shown
/// widget is awaited -- a draw of it queued, the frame painted -- and each
/// arrival takes one frame, so a second waits for a later one.
/// Verifies: STD-TEST-12
fn next_frame_awaited() {
    let label = gtk::Label::new(Some("atomos"));
    let window = shown(&label);
    let _ = warnings::taken();
    let mut frame = wait::next_frame(&label);
    frame.arrived("the label's next frame");
    assert!(frame.heard() >= 1);
    label.queue_draw();
    frame.arrived("a later frame of the label");
    assert!(frame.heard() >= 2, "{}", frame.heard());
    // The window's frame clock goes with it, and its handlers: the wait
    // dropped after it disconnects nothing GLib has destroyed, which GLib
    // would refuse with a critical.
    window.destroy();
    drop(frame);
    assert_eq!(warnings::taken(), Vec::<String>::new());
}

/// A tab view whose `create-window` is answered by gtk-rs's typed
/// handler with `answer`, as Files' and the Text Editor's windows answer
/// it.
fn asking_for_windows(answer: Option<adw::TabView>) -> adw::TabView {
    let view = adw::TabView::new();
    view.connect_create_window(move |_| answer.clone());
    view
}

/// What an emission by name of `signal` refused, in its panic's words.
fn emission_refused<T: IsA<glib::Object>>(
    emitter: &impl IsA<glib::Object>,
    signal: &str,
) -> String {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        drop(emitted::object::<T>(emitter, signal));
    }))
    .map(|()| "returned")
    .expect_err("an emission whose return is refused")
    .downcast::<String>()
    .map_or_else(|_| String::new(), |said| *said)
}

/// Equivalence class of a typed handler's borrowed object, oracle
/// GObject's reference count: the object `create-window`'s handler returns
/// comes back with a reference of the caller's own, and letting it go
/// leaves the count as the handler's owner had it, nothing logged -- an emission by name let go of it one reference short
/// (`g_signal_emitv`; Files' torn tab, 2026-12-30).
/// Verifies: STD-TEST-12
fn emitted_object_kept() {
    let made = adw::TabView::new();
    let view = asking_for_windows(Some(made.clone()));
    let _ = warnings::taken();
    let counted = made.ref_count();
    let returned = emitted::object::<adw::TabView>(&view, "create-window")
        .unwrap_or_else(|| panic!("no tab view for a tab dragged out"));
    assert_eq!(returned, made);
    assert_eq!(made.ref_count(), counted + 1);
    drop(returned);
    assert_eq!(made.ref_count(), counted);
    drop(view);
    wait::drained();
    assert_eq!(warnings::taken(), Vec::<String>::new());
}

/// Equivalence class of no object, oracle the signals' declarations: a
/// handler that returns none, and a signal that returns nothing, are none.
/// Verifies: STD-TEST-12
fn emitted_nothing() {
    let view = asking_for_windows(None);
    assert_eq!(
        emitted::object::<adw::TabView>(&view, "create-window"),
        None
    );
    let window = gtk::Window::new();
    assert_eq!(
        emitted::object::<glib::Object>(&window, "activate-default"),
        None
    );
    window.destroy();
}

/// Error guessing, oracle the panic's words: a signal whose return is a
/// value and no object, `close-request`'s, is refused, naming the signal.
/// Verifies: STD-TEST-12
fn emitted_no_object() {
    let window = gtk::Window::new();
    let said = emission_refused::<glib::Object>(&window, "close-request");
    window.destroy();
    assert!(
        said.starts_with("close-request returned no object: "),
        "{said}"
    );
}

/// Error guessing, oracle the panic's words: an object of another type than
/// the one asked for is refused, naming both, and the object returned
/// keeps its count.
/// Verifies: STD-TEST-12
fn emitted_other_type() {
    let made = adw::TabView::new();
    let view = asking_for_windows(Some(made.clone()));
    let counted = made.ref_count();
    let said = emission_refused::<gtk::Window>(&view, "create-window");
    assert_eq!(said, "create-window returned a AdwTabView, not a GtkWindow");
    assert_eq!(made.ref_count(), counted);
}

/// Error guessing, oracle the panic's words: a widget never realised has
/// no frame clock, and a wait for its frame is refused at once, naming
/// why, rather than waited out.
/// Verifies: STD-TEST-12
fn next_frame_unrealised() {
    let label = gtk::Label::new(Some("atomos"));
    let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        drop(wait::next_frame(&label));
    }))
    .map(|()| "armed")
    .expect_err("a frame armed for a widget no frame draws");
    let said = refused
        .downcast::<String>()
        .map_or_else(|_| String::new(), |said| *said);
    assert_eq!(
        said,
        "GtkLabel has no frame clock: it is not realised, and no frame draws it"
    );
}

/// Breaker of a frame's wait, oracle GDK's frame clock (a surface no
/// longer mapped has its updates frozen, and paints no frame): a label of a
/// window shown and then hidden keeps its frame clock, no frame paints it,
/// and the wait for its next frame fails by the liveness bound, saying what
/// it waited for.
/// Verifies: STD-TEST-12
fn next_frame_never_painted() {
    let label = gtk::Label::new(Some("atomos"));
    let window = shown(&label);
    window.set_visible(false);
    wait::drained();
    let mut frame = wait::next_frame(&label);
    let missed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        frame.arrived("the hidden label's frame");
    }))
    .map(|()| "painted")
    .expect_err("a frame of a label no frame draws");
    let said = missed
        .downcast::<String>()
        .map_or_else(|_| String::new(), |said| *said);
    window.destroy();
    assert_eq!(
        said,
        "the hidden label's frame did not happen within 30s, Answer's bound"
    );
    assert_eq!(frame.heard(), 0);
}

/// State transition of a property, oracle GObject's `notify` contract: a
/// property a later dispatch changes -- an idle, as a reply would -- is
/// awaited, and the value read after the wait is the changed one.
/// Verifies: STD-TEST-12
fn notify_awaited() {
    let label = gtk::Label::new(Some("before"));
    let mut changed = wait::for_notify(&label, "label");
    glib::idle_add_local_once({
        let label = label.clone();
        move || label.set_label("after")
    });
    assert_eq!(label.label(), "before");
    changed.arrived("the label's change");
    assert_eq!(label.label(), "after");
}

/// A window that presents dialogs over itself, and a dialog of a button
/// presented over it: neither run, so not yet open.
fn presented_dialog() -> (adw::Window, adw::Dialog) {
    let window = adw::Window::builder()
        .content(&gtk::Label::new(Some("atomos")))
        .default_width(360)
        .default_height(294)
        .build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let dialog = adw::Dialog::builder()
        .title("atomos")
        .child(&labelled_button("atomos"))
        .build();
    dialog.present(Some(&window));
    (window, dialog)
}

/// Whether `window`'s focus is `dialog` or in it.
fn focused_in(window: &adw::Window, dialog: &adw::Dialog) -> bool {
    GtkWindowExt::focus(window).is_some_and(|focus| {
        focus == *dialog.upcast_ref::<gtk::Widget>() || focus.is_ancestor(dialog)
    })
}

/// A dialog just presented holds no focus yet; once it is open, it does.
fn dialog_open() {
    let (window, dialog) = presented_dialog();
    assert!(!focused_in(&window, &dialog), "open before a frame");
    picture::dialog_opened(&dialog)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        focused_in(&window, &dialog),
        "{:?}",
        GtkWindowExt::focus(&window)
    );
    window.destroy();
}

/// A dialog given no time to open has not, and says so.
fn dialog_unopened() {
    let (window, dialog) = presented_dialog();
    let unopened = picture::dialog_opened_within(&dialog, Duration::ZERO)
        .map(|()| "open")
        .expect_err("no time");
    window.destroy();
    assert!(
        matches!(unopened, picture::Error::Unopened(_)),
        "{unopened:?}"
    );
    assert!(atomos_error::said(&unopened).contains("never took the focus"));
}

fn unsettled() {
    let window = gtk::Window::new();
    let undrawn = picture::presented_within(&window, Duration::ZERO)
        .map(|()| "settled")
        .expect_err("no time");
    assert!(
        matches!(
            undrawn,
            picture::Error::Undrawn {
                frames: 0,
                difference: None,
                ..
            }
        ),
        "{undrawn:?}"
    );
    assert_eq!(
        atomos_error::said(&undrawn),
        "the window did not settle within 0ns: 0 frames drawn"
    );
    window.destroy();
}

/// `reference` blessed by this target run again as a child with
/// `ATOMOS_BLESS=1`, its test `blessing_writes_the_reference` alone: whether
/// it succeeded, and what it said.
fn blessed(reference: &Path) -> (bool, String) {
    let binary =
        std::env::current_exe().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let output = atomos_testkit::run::command(binary)
        .args(["--exact", "blessing_writes_the_reference"])
        .env(atomos_testkit::golden::VARIABLE, "1")
        .env(REFERENCE, reference)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

/// The bytes and the time of `reference`.
fn kept(reference: &Path) -> (Vec<u8>, std::time::SystemTime) {
    std::fs::read(reference)
        .and_then(|bytes| Ok((bytes, std::fs::metadata(reference)?.modified()?)))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// `reference` dated to the epoch: its bytes and its time then.
fn dated_back(reference: &Path) -> (Vec<u8>, std::time::SystemTime) {
    let back = std::time::SystemTime::UNIX_EPOCH;
    std::fs::File::options()
        .write(true)
        .open(reference)
        .and_then(|file| file.set_modified(back))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    kept(reference)
}

/// Writes the reference `REFERENCE` names -- a picture, or a tree where it
/// ends in `.txt` -- with `ATOMOS_BLESS=1`, in the process this test
/// starts; and in this one, starts it for references in a new directory,
/// for the same again, which are then their outputs byte for byte and are
/// left as they are, their times too, and for references under a file,
/// that are a directory, that are the root and that are links into a
/// directory that is not there, and holds what each did.
fn blessing() {
    if let Some(reference) = std::env::var_os(REFERENCE) {
        let reference = Path::new(&reference);
        if reference
            .extension()
            .is_some_and(|extension| extension == "txt")
        {
            accessibility::compare("Generic GtkBox\n", reference)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        } else {
            picture::compare(&label("atomos"), reference)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        return;
    }
    let directory = directory();
    let file = directory.path().join("file");
    std::fs::write(&file, "").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let picture = directory.path().join("new/label.png");
    let (blessed_picture, said) = blessed(&picture);
    assert!(blessed_picture, "{said}");
    picture::compare(&label("atomos"), &picture)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let tree = directory.path().join("new/tree.txt");
    let (blessed_tree, said) = blessed(&tree);
    assert!(blessed_tree, "{said}");
    accessibility::compare("Generic GtkBox\n", &tree)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Blessed again, each is its output byte for byte, and is left as it
    // is: its bytes, and its time, dated to the epoch first, which a write
    // would move to now.
    for reference in [&picture, &tree] {
        let before = dated_back(reference);
        let (blessed_again, said) = blessed(reference);
        assert!(blessed_again, "{said}");
        assert!(
            kept(reference) == before,
            "{} was written again",
            reference.display()
        );
    }
    // Links to a place in a directory that is not there: no reference to
    // read, and none to be written through them.
    let [linked_picture, linked_tree] = ["linked.png", "linked.txt"].map(|name| {
        let link = directory.path().join(name);
        std::os::unix::fs::symlink(directory.path().join("nowhere").join(name), &link)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        link
    });
    let unread = "could not be read";
    let unwritten = "could not be written";
    for (reference, failed, why) in [
        (
            file.join("label.png"),
            unread,
            "Not a directory (os error 20)",
        ),
        (
            directory.path().to_owned(),
            unread,
            "Is a directory (os error 21)",
        ),
        (PathBuf::from("/"), unread, "Is a directory (os error 21)"),
        (
            file.join("tree.txt"),
            unread,
            "Not a directory (os error 20)",
        ),
        (
            linked_picture,
            unwritten,
            "No such file or directory (os error 2)",
        ),
        (
            linked_tree,
            unwritten,
            "No such file or directory (os error 2)",
        ),
    ] {
        let (succeeded, said) = blessed(&reference);
        let expected = format!("{} {failed}: {why}", reference.display());
        assert!(!succeeded && said.contains(&expected), "{expected}: {said}");
    }
}

#[expect(
    clippy::disallowed_types,
    reason = "a test makes a stack to prove what the accessibility tree tells of its pages"
)]
fn tree() {
    let column = gtk::Box::new(gtk::Orientation::Vertical, 6);
    column.append(&gtk::Label::new(Some("Result")));
    // A direction mark nobody sees and a letter outside ASCII, escaped.
    column.append(&gtk::Label::new(Some("\u{200e}\u{3c0}")));
    column.append(&labelled_button("Solve"));
    let entry = gtk::Entry::new();
    entry.set_text("1+1");
    column.append(&entry);
    let described = labelled_button("Clear");
    described.update_property(&[gtk::accessible::Property::Description("Clears the display")]);
    column.append(&described);
    let pages = gtk::Stack::new();
    pages.add_titled(&gtk::Label::new(Some("Basic")), Some("basic"), "Basic");
    // The other page's content is kept out of sight by its stack, and so
    // is not told; the page itself is, as GTK tells it.
    pages.add_titled(
        &gtk::Label::new(Some("Advanced")),
        Some("advanced"),
        "Advanced",
    );
    column.append(&pages);
    let hidden = labelled_button("Hidden");
    hidden.set_visible(false);
    column.append(&hidden);
    let window = shown(&column);
    let read = accessibility::tree(&column);
    window.destroy();
    assert_eq!(
        read,
        "Generic GtkBox\n\
         \x20 Label GtkLabel \"Result\" [named]\n\
         \x20 Label GtkLabel \"\\u{200e}\\u{3c0}\" [named]\n\
         \x20 Button GtkButton \"Solve\" [named]\n\
         \x20   Label GtkLabel \"Solve\" [named]\n\
         \x20 TextBox GtkEntry \"1+1\"\n\
         \x20   None GtkText \"1+1\"\n\
         \x20 Button GtkButton \"Clear\" [named] [described]\n\
         \x20   Label GtkLabel \"Clear\" [named]\n\
         \x20 Group GtkStack\n\
         \x20   TabPanel GtkStackPage [named]\n\
         \x20     Label GtkLabel \"Basic\" [named]\n\
         \x20   TabPanel GtkStackPage [named]\n"
    );
}

fn unnamed() {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let icon = gtk::Button::from_icon_name("edit-clear-symbolic");
    icon.set_widget_name("clear");
    row.append(&icon);
    let labelled = gtk::Button::from_icon_name("edit-undo-symbolic");
    labelled.update_property(&[gtk::accessible::Property::Label("Undo")]);
    row.append(&labelled);
    row.append(&labelled_button("Solve"));
    let texted = gtk::Button::new();
    texted.set_child(Some(&gtk::Label::new(Some("Bit 3"))));
    row.append(&texted);
    let window = shown(&row);
    let found = accessibility::unnamed(&row);
    window.destroy();
    assert_eq!(found, ["Button GtkButton \"clear\""]);
}

fn unnamed_parts() {
    let builder = gtk::Builder::from_string(
        "<interface><object class=\"GtkBox\" id=\"row\">\
         <child><object class=\"GtkMenuButton\" id=\"bare\">\
           <property name=\"icon-name\">open-menu-symbolic</property>\
           <accessibility><property name=\"label\">Main Menu</property></accessibility>\
         </object></child>\
         <child><object class=\"GtkMenuButton\" id=\"named\">\
           <property name=\"icon-name\">view-more-symbolic</property>\
           <accessibility><property name=\"label\">More</property></accessibility>\
         </object></child>\
         <child><object class=\"GtkMenuButton\" id=\"nameless\">\
           <property name=\"icon-name\">view-more-symbolic</property>\
         </object></child>\
         <child><object class=\"GtkMenuButton\" id=\"texted\">\
           <property name=\"label\">Open</property>\
         </object></child>\
         <child><object class=\"GtkMenuButton\" id=\"worded\">\
           <property name=\"label\">x</property>\
           <accessibility><property name=\"label\">Variables</property></accessibility>\
         </object></child>\
         <child><object class=\"GtkMenuButton\" id=\"placed\">\
           <property name=\"child\"><object class=\"GtkLabel\" id=\"place\">\
             <property name=\"label\">Oslo</property>\
           </object></property>\
           <accessibility><relation name=\"labelled-by\">place</relation></accessibility>\
         </object></child>\
         <child><object class=\"GtkColorDialogButton\" id=\"swatch\">\
           <accessibility><property name=\"label\">Colour</property></accessibility>\
         </object></child>\
         <child><object class=\"GtkColorDialogButton\" id=\"chosen\">\
           <accessibility><property name=\"label\">Colour</property></accessibility>\
         </object></child>\
         <child><object class=\"GtkToggleButton\" id=\"alone\">\
           <property name=\"icon-name\">edit-find-symbolic</property>\
         </object></child>\
         <child><object class=\"GtkStack\"><child><object class=\"GtkStackPage\">\
           <property name=\"title\">Basic</property>\
           <property name=\"child\"><object class=\"GtkLabel\"/></property>\
         </object></child></object></child>\
         </object></interface>",
    );
    let object = |id: &str| {
        builder
            .object::<gtk::Widget>(id)
            .unwrap_or_else(|| panic!("no {id}"))
    };
    for id in ["named", "nameless"] {
        atomos_desktop_kit::accessible::name_toggle(
            &object(id)
                .downcast()
                .unwrap_or_else(|_| panic!("{id} is no menu button")),
        );
    }
    atomos_desktop_kit::accessible::name_colour_button(
        &object("chosen")
            .downcast()
            .unwrap_or_else(|_| panic!("chosen is no colour button")),
    );
    let row = object("row");
    let window = shown(&row);
    let found = accessibility::unnamed(&row);
    window.destroy();
    // The part of a named control the helper labels, a part showing text
    // of its own where its control has no label of its own -- none, or a
    // relation to that very text -- and a stack's page, an accessible that
    // is no widget, pass; a part whose control has a label of its own the
    // helper did not give it -- with no text, or a text the label replaces
    // -- is said, as are a control without a name and a toggle of no
    // control's that has no name.
    assert_eq!(
        found,
        [
            "ToggleButton GtkToggleButton \"GtkToggleButton\" of GtkMenuButton \"bare\": \
             not labelled by it",
            "Button GtkMenuButton \"GtkMenuButton\"",
            "ToggleButton GtkToggleButton \"GtkToggleButton\" of GtkMenuButton \"nameless\": \
             labelled by it, which has no name",
            "ToggleButton GtkToggleButton \"GtkToggleButton\" of GtkMenuButton \"worded\": \
             not labelled by it",
            "Button GtkButton \"GtkButton\" of GtkColorDialogButton \"swatch\": not labelled by it",
            "ToggleButton GtkToggleButton \"GtkToggleButton\"",
        ]
    );
}

#[expect(
    clippy::disallowed_methods,
    reason = "the test builds the split buttons whose arrows it reads, as GTK lets any app (ci/owners.tsv)"
)]
fn split_arrows() {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    let split = |tooltip: Option<&str>, named: bool| {
        let button = adw::SplitButton::builder().label("Scan").build();
        if let Some(tooltip) = tooltip {
            button.set_dropdown_tooltip(tooltip);
        }
        if named {
            atomos_desktop_kit::accessible::name_split_button(&button);
        }
        row.append(&button);
    };
    split(Some("Scan Options"), true);
    split(Some("Scan Options"), false);
    split(None, true);
    split(None, false);
    // An arrow whose tooltip is taken away gives the helper no words.
    let silent = adw::SplitButton::builder().label("Scan").build();
    std::iter::successors(silent.first_child(), WidgetExt::next_sibling)
        .find_map(|child| child.downcast::<gtk::MenuButton>().ok())
        .unwrap_or_else(|| panic!("the split button holds no arrow"))
        .set_tooltip_text(None);
    atomos_desktop_kit::accessible::name_split_button(&silent);
    row.append(&silent);
    let window = shown(&row);
    let found = accessibility::unnamed(&row);
    window.destroy();
    // An arrow the helper names by its tooltip -- the app's, or
    // libadwaita's own where the app gives none -- passes with its toggle;
    // an arrow the helper did not reach is said with its toggle, whatever
    // tooltip it shows; an arrow without a tooltip stays unnamed, and its
    // toggle is said as labelled by it.
    assert_eq!(
        found,
        [
            "Button GtkMenuButton \"GtkMenuButton\"",
            "ToggleButton GtkToggleButton \"GtkToggleButton\" of GtkMenuButton \"\": \
             not labelled by it",
            "Button GtkMenuButton \"GtkMenuButton\"",
            "ToggleButton GtkToggleButton \"GtkToggleButton\" of GtkMenuButton \"\": \
             not labelled by it",
            "Button GtkMenuButton \"GtkMenuButton\"",
            "ToggleButton GtkToggleButton \"GtkToggleButton\" of GtkMenuButton \"\": \
             labelled by it, which has no name",
        ]
    );
}

fn compiled() {
    let directory = directory();
    let po = directory.path().join("de.po");
    std::fs::write(
        &po,
        "msgid \"\"\nmsgstr \"Content-Type: text/plain; charset=UTF-8\\n\"\n\nmsgid \"Solve\"\nmsgstr \"L\u{f6}sen\"\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let locale = translations::compiled(&po, "atomos-testkit-test", directory.path())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mo = locale
        .path()
        .join(display::LOCALE)
        .join("LC_MESSAGES/atomos-testkit-test.mo");
    let written =
        std::fs::read(&mo).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let read =
        translations::read(&po).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(written, read.mo());
    // German has a catalogue of the one writer of quantities, compiled
    // beside the program's; a language it has none of, only the program's.
    assert_eq!(
        catalogues_laid(&locale),
        ["atomos-quantity-notation.mo", "atomos-testkit-test.mo"]
    );
    let unknown = directory.path().join("x-unknown.po");
    std::fs::read(&po)
        .and_then(|bytes| std::fs::write(&unknown, bytes))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let alone = translations::compiled(&unknown, "atomos-testkit-test", directory.path())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(catalogues_laid(&alone), ["atomos-testkit-test.mo"]);
}

/// The catalogues a compiled language holds, by name.
fn catalogues_laid(locale: &tempfile::TempDir) -> Vec<String> {
    let mut names: Vec<String> =
        std::fs::read_dir(locale.path().join(display::LOCALE).join("LC_MESSAGES"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .map(|entry| {
                entry
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
    names.sort();
    names
}

fn uncompiled() {
    let directory = directory();
    let absent = translations::compiled(&directory.path().join("absent.po"), "x", directory.path())
        .map(|_| ())
        .expect_err("no file");
    assert!(
        matches!(absent, translations::Error::Unreadable { .. }),
        "{absent:?}"
    );
    let broken = directory.path().join("broken.po");
    std::fs::write(&broken, "msgid \"unterminated\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unread = translations::compiled(&broken, "x", directory.path())
        .map(|_| ())
        .expect_err("no PO file");
    assert!(
        matches!(unread, translations::Error::Catalogue { .. }),
        "{unread:?}"
    );
    let po = directory.path().join("empty.po");
    std::fs::write(&po, "").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unwritten = translations::compiled(&po, "x", &directory.path().join("absent"))
        .map(|_| ())
        .expect_err("no directory");
    assert!(
        matches!(unwritten, translations::Error::Unwritten { .. }),
        "{unwritten:?}"
    );
}

fn tree_golden() {
    let directory = directory();
    let golden = directory.path().join("tree.txt");
    let missing = accessibility::compare("Generic GtkBox\n", &golden)
        .map(|()| "the same")
        .expect_err("no golden");
    assert!(
        matches!(
            missing,
            accessibility::Error::Golden(atomos_testkit::golden::Error::Missing { .. })
        ),
        "{missing:?}"
    );
    std::fs::write(&golden, "Generic GtkBox\n  Button GtkButton\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    accessibility::compare("Generic GtkBox\n  Button GtkButton\n", &golden)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // A line changed, a line cut off, and the last line's end: each shown
    // as `diff -u` shows it, the golden the old text.
    for (tree, hunk) in [
        (
            "Generic GtkBox\n  Label GtkLabel\n",
            "@@ -1,2 +1,2 @@\n Generic GtkBox\n-  Button GtkButton\n+  Label GtkLabel\n",
        ),
        (
            "Generic GtkBox\n",
            "@@ -1,2 +1 @@\n Generic GtkBox\n-  Button GtkButton\n",
        ),
        (
            "Generic GtkBox\n  Button GtkButton",
            "@@ -1,2 +1,2 @@\n Generic GtkBox\n-  Button GtkButton\n+  Button GtkButton\n\
             \\ No newline at end of file\n",
        ),
    ] {
        let differs = accessibility::compare(tree, &golden)
            .map(|()| "the same")
            .expect_err(tree);
        let accessibility::Error::Golden(atomos_testkit::golden::Error::Differs {
            difference, ..
        }) = &differs
        else {
            panic!("{differs:?}");
        };
        assert_eq!(
            difference.as_str(),
            format!("--- {}\n+++ the output\n{hunk}", golden.display()),
            "{tree:?}"
        );
        assert!(atomos_error::said(&differs).contains("ATOMOS_BLESS=1 writes it"));
    }
}

/// The error of a call to the desktop portal's settings, which a bus that
/// activated the machine's services answered by starting the portal -- and
/// with it the document portal, whose file system kept the display's
/// directory.
fn portal_asked() -> gtk::glib::Error {
    let bus = gtk::gio::bus_get_sync(gtk::gio::BusType::Session, gtk::gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    bus.call_sync(
        Some("org.freedesktop.portal.Desktop"),
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.Settings",
        "ReadOne",
        Some(&("org.freedesktop.appearance", "color-scheme").to_variant()),
        None,
        gtk::gio::DBusCallFlags::NONE,
        -1,
        gtk::gio::Cancellable::NONE,
    )
    .map(|answer| answer.to_string())
    .expect_err("no portal on the display's bus")
}

fn unactivated() {
    let bus = gtk::gio::bus_get_sync(gtk::gio::BusType::Session, gtk::gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let activatable = bus
        .call_sync(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "ListActivatableNames",
            None,
            Some(
                gtk::glib::VariantTy::new("(as)")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            ),
            gtk::gio::DBusCallFlags::NONE,
            -1,
            gtk::gio::Cancellable::NONE,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .child_value(0)
        .get::<Vec<String>>();
    assert_eq!(activatable, Some(vec!["org.freedesktop.DBus".to_owned()]));
    let refused = portal_asked();
    assert!(
        refused.matches(gtk::gio::DBusError::ServiceUnknown),
        "{}",
        atomos_error::said(&refused)
    );
}

/// The system bus the target asked for is the run's own, configured as
/// the machine's: the name it lists may be owned on it, and no other.
fn system_bus() {
    let address = std::env::var("DBUS_SYSTEM_BUS_ADDRESS")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_ne!(address, atomos_testkit::bus::CLOSED);
    let bus = gtk::gio::bus_get_sync(gtk::gio::BusType::System, gtk::gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let requested = |name: &str| {
        bus.call_sync(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "RequestName",
            Some(&(name, 0_u32).to_variant()),
            Some(
                gtk::glib::VariantTy::new("(u)")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            ),
            gtk::gio::DBusCallFlags::NONE,
            -1,
            gtk::gio::Cancellable::NONE,
        )
        .map(|answer| answer.child_value(0).get::<u32>())
    };
    assert_eq!(
        requested(SYSTEM_SERVICE).map_err(|error| atomos_error::said(&error)),
        Ok(Some(1)),
        "the primary owner"
    );
    let refused = requested("org.freedesktop.PolicyKit1").expect_err("a name it does not list");
    assert!(
        refused.matches(gtk::gio::DBusError::AccessDenied),
        "{}",
        atomos_error::said(&refused)
    );
}

/// Ends as [`OUTCOME`] names, in the run this test starts; and in this one,
/// starts the target again for this test alone, once for each way a test
/// ends, each run on a display of its own under a temporary directory of
/// its own, and holds that the run made its display there and left
/// nothing behind.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn nothing_left() {
    if let Some(outcome) = std::env::var_os(OUTCOME) {
        let runtime =
            std::env::var_os("XDG_RUNTIME_DIR").unwrap_or_else(|| panic!("no runtime directory"));
        // Where it lies: its path is the kit's short one, a link in /tmp to
        // the directory itself.
        let runtime = std::fs::canonicalize(&runtime)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        println!("{RUNTIME}{}", runtime.display());
        // What a test's process leaves in the directory, and what started
        // the services that kept it.
        let home = std::env::var_os("HOME").unwrap_or_else(|| panic!("no home"));
        std::fs::write(Path::new(&home).join("written"), "a test's file")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let _ = portal_asked();
        match outcome.to_str() {
            Some("passes") => {}
            Some("fails") => assert_eq!(outcome, "passes", "the test fails as asked"),
            _ => std::process::exit(3),
        }
        return;
    }
    let binary =
        std::env::current_exe().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for (outcome, code, said) in [
        ("passes", 0, "1 passed"),
        ("fails", 101, "the test fails as asked"),
        ("exits", 3, RUNTIME),
    ] {
        // The kit's directory, not CARGO_TARGET_TMPDIR (§5d rule 31), whose
        // path is short wherever it lies: the display's sockets are bound by
        // path under it, and a socket's path is cut at 108 bytes. The
        // display's own is made in it: named to the run as the driver names
        // a job's (`atomos_testkit::shallow::VARIABLE`), and as its
        // temporary directory.
        let temporary = atomos_testkit::shallow::directory("runs")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // The environment written whole: this process is a child of the
        // harness, and the run it starts is a harness's own -- under
        // setpriv, so that it dies with this one.
        let output = atomos_testkit::run::cleared(atomos_testkit::run::SETPRIV)
            .args(["--pdeathsig", "KILL", "--"])
            .arg(&binary)
            .args(["--exact", "a_run_leaves_no_display_behind"])
            .envs(std::env::vars_os().filter(|(name, _)| name == "LLVM_PROFILE_FILE"))
            .env("TMPDIR", temporary.path())
            .env(atomos_testkit::shallow::VARIABLE, temporary.path())
            .env(OUTCOME, outcome)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let written = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.status.code(), Some(code), "{outcome}: {written}");
        assert!(written.contains(said), "{outcome}: {written}");
        let runtime = written
            .lines()
            // After libtest's own `test ... ` on the line.
            .find_map(|line| line.split_once(RUNTIME).map(|(_, path)| path))
            .unwrap_or_else(|| panic!("{outcome}: no display: {written}"));
        // The run's display lay where the directory lies.
        let place = std::fs::canonicalize(temporary.place())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(
            Path::new(runtime).starts_with(&place),
            "{outcome}: {runtime} not under {}",
            place.display()
        );
        let left: Vec<_> = std::fs::read_dir(temporary.place())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<Result<_, _>>()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(left.is_empty(), "{outcome}: left {left:?}: {written}");
    }
}

/// Verifies: REQ-TEST-854. Technique: partition (a refused word, the
/// version). Oracle: specification (the harness answers its command line
/// before it starts a display: GNU's report on standard error and the
/// usage status 2, or the version's line and 0; no test run).
fn answered_first() {
    let binary =
        std::env::current_exe().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for (word, code, said) in [
        ("--frobnicate", 2, "unrecognized option '--frobnicate'"),
        ("--version", 0, "atomos-test-harness"),
    ] {
        // The environment written whole, as a target is started afresh,
        // under setpriv, so that it dies with this one.
        let output = atomos_testkit::run::cleared(atomos_testkit::run::SETPRIV)
            .args(["--pdeathsig", "KILL", "--"])
            .arg(&binary)
            .arg(word)
            .envs(std::env::vars_os().filter(|(name, _)| name == "LLVM_PROFILE_FILE"))
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let written = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.status.code(), Some(code), "{word}: {written}");
        assert!(written.contains(said), "{word}: {written}");
        assert!(!written.contains("running"), "{word}: {written}");
    }
}

/// A window presented is a toplevel of the process until it is destroyed;
/// in the run [`failed_windows`] starts, the test fails with it presented
/// -- the failing test that one needs.
fn failing_window() {
    let window = shown(&gtk::Label::new(Some("left")));
    assert!(gtk::Window::list_toplevels().contains(window.upcast_ref()));
    // What a test of a style and a language changes of the process, which
    // the harness puts back once the test failed before it did.
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    gtk::Widget::set_default_direction(gtk::TextDirection::Rtl);
    spoken(Path::new("/elsewhere"));
    assert!(
        std::env::var_os(FAILED).is_none(),
        "the test fails as asked"
    );
    styles.set_color_scheme(adw::ColorScheme::Default);
    gtk::Widget::set_default_direction(gtk::TextDirection::Ltr);
    window.destroy();
    assert!(!gtk::Window::list_toplevels().contains(window.upcast_ref()));
}

/// The windows a test left as it failed are gone before the next test runs:
/// in a run of the two tests alone, the first fails with its window
/// presented, and the second, this one, finds no window -- and the style,
/// the text direction and the language put back, the language where the
/// harness has one to bind again: in the bare run ([`BARE`]) it has none.
fn failed_windows() {
    if let Some(mode) = std::env::var_os(FAILED) {
        let bare = mode == BARE;
        let left: Vec<String> = gtk::Window::list_toplevels()
            .iter()
            .map(|window| window.type_().name().to_owned())
            .collect();
        assert!(left.is_empty(), "windows left: {left:?}");
        assert_eq!(
            adw::StyleManager::default().color_scheme(),
            adw::ColorScheme::Default
        );
        let spoken = if bare {
            Path::new("/elsewhere")
        } else {
            Path::new(atomos_desktop_kit::program::LOCALE_DIRECTORY)
        };
        assert_eq!(SPOKEN.with_borrow(Clone::clone).as_deref(), Some(spoken));
        assert_eq!(gtk::Widget::default_direction(), gtk::TextDirection::Ltr);
        return;
    }
    let binary =
        std::env::current_exe().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The run with the harness's language, and the bare one.
    for mode in ["1", BARE] {
        // Under the system's temporary directory (`nothing_left`, above), in a
        // run of the harness's own that dies with this one.
        let temporary = tempfile::Builder::new()
            .prefix("display-")
            .tempdir()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let output = atomos_testkit::run::cleared(atomos_testkit::run::SETPRIV)
            .args(["--pdeathsig", "KILL", "--"])
            .arg(&binary)
            .arg(FAILED_TESTS)
            .envs(std::env::vars_os().filter(|(name, _)| name == "LLVM_PROFILE_FILE"))
            .env("TMPDIR", temporary.path())
            .env(FAILED, mode)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let written = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.status.code(), Some(101), "{mode}: {written}");
        let after = written
            .lines()
            .find(|line| line.starts_with("test a_failed_test_s_windows_go_with_it "));
        assert!(
            written.contains("the test fails as asked")
                && after.is_some_and(|line| line.ends_with(" ok"))
                && written.contains("1 passed; 1 failed"),
            "{written}"
        );
        // The run says the failed test by its name as well, in the line the
        // gate's summary reads.
        assert!(
            written
                .lines()
                .any(|line| line == "FAILED: a_failed_test_s_window_is_presented"),
            "{written}"
        );
    }
}

/// A variable the target names is the tests' process's, in place of the
/// display's own of the name.
fn environment() {
    assert_eq!(
        std::env::var_os("XDG_CACHE_HOME"),
        Some(std::ffi::OsString::from(CACHE))
    );
}

/// A connection of the test's own to the display's session bus, by
/// atomos's own client: what asks the fakes as their callers do.
fn session_bus() -> Connection {
    let address = address::of_the_process(Bus::Session)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    Connection::open(&address, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// `call`, made, asked over `bus`: its answer, or the refusal as the
/// connection says it.
fn asked(
    bus: &mut Connection,
    call: Result<Message, message::Error>,
) -> Result<Message, connection::Error> {
    let call = call.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    bus.call(&call, Timeout::Answer.duration())
}

/// `call`, made and asked over `bus`, answered.
fn answered_by(bus: &mut Connection, call: Result<Message, message::Error>) -> Message {
    asked(bus, call).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The name of the error a call was refused with.
fn refusal(answer: Result<Message, connection::Error>) -> String {
    match answer {
        Err(connection::Error::Refused { name, .. }) => name,
        Err(error) => panic!("{}", atomos_error::said(&error)),
        Ok(_) => panic!("answered, where a refusal was due"),
    }
}

/// The call of `member` of the object at `path` of `name`'s `interface`,
/// with `arguments`: a call the interface crates make none of -- the
/// standard interfaces', and the session's end's methods of GNOME's name,
/// which the session manager's interface crate does not describe.
fn plain_call(
    name: &str,
    path: &str,
    interface: atomos_namespace::ReverseDomainName,
    member: &str,
    arguments: Vec<Value>,
) -> Result<Message, message::Error> {
    Message::method_call(path, member)?
        .with_interface(interface)?
        .with_destination(name)?
        .with_body(arguments)
}

/// An inhibition of `de.example.Test`'s, of what `flags` hold off, asked of
/// the session manager over `bus` with `why`: its answer.
fn inhibit(bus: &mut Connection, why: &str, flags: Flags) -> Result<Message, connection::Error> {
    let asked_for = gnome::Inhibit {
        application: "de.example.Test".to_owned(),
        toplevel: 0,
        reason: why.to_owned(),
        flags,
    };
    asked(bus, asked_for.call())
}

/// The cookie an inhibition asked over `bus` with `why` was answered.
fn cookie(bus: &mut Connection, why: &str, flags: Flags) -> u32 {
    let answer =
        inhibit(bus, why, flags).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    gnome::cookie(&answer).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Whether anything holds off what `flags` name, as the session manager
/// answered over `bus`.
fn is_inhibited(bus: &mut Connection, flags: Flags) -> bool {
    let answer = answered_by(bus, gnome::is_inhibited(flags));
    gnome::inhibited(&answer).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The session manager's fake, asked over the display's session bus as GTK
/// asks it, by the session manager's interface crate: each inhibition
/// answered as the test tells it -- held with the next cookie, answered
/// with none, refused -- and every request recorded in the order it came,
/// until forgotten; and whether an inhibition held holds off what it is
/// asked after.
fn session_manager() {
    let services = Services::get().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    services.forget();
    let before = services.cookie();
    let mut bus = session_bus();
    assert_eq!(cookie(&mut bus, "held", Flags::SUSPEND), before + 1);
    assert!(
        is_inhibited(&mut bus, Flags::SUSPEND),
        "held: the suspend is held off"
    );
    services.answer(Answer::Unheld);
    assert_eq!(cookie(&mut bus, "unheld", Flags::SUSPEND), 0);
    services.answer(Answer::Refused);
    assert_eq!(
        refusal(inhibit(&mut bus, "refused", Flags::SUSPEND)),
        ACCESS_DENIED.word(),
        "a refused inhibition is an error"
    );
    services.answer(Answer::Held);
    answered_by(&mut bus, gnome::uninhibit(before + 1));
    let inhibition = |why: &str| Inhibition {
        application: "de.example.Test".to_owned(),
        why: why.to_owned(),
        flags: Flags::SUSPEND.bits(),
    };
    assert_eq!(
        services.requests(),
        [
            Request::Inhibit {
                inhibition: inhibition("held"),
                cookie: before + 1
            },
            Request::Inhibit {
                inhibition: inhibition("unheld"),
                cookie: 0
            },
            Request::Inhibit {
                inhibition: inhibition("refused"),
                cookie: 0
            },
            Request::Uninhibit(before + 1),
        ]
    );
    assert_eq!(
        services.inhibited(),
        [
            inhibition("held"),
            inhibition("unheld"),
            inhibition("refused")
        ]
    );
    assert_eq!(services.uninhibited(), [before + 1]);
    let held = services.held();
    assert!(
        !held
            .iter()
            .any(|held| held.application == "de.example.Test"),
        "{held:?}"
    );
    // Given back: held off only where another inhibition still holds it.
    let still = held
        .iter()
        .any(|held| held.flags & Flags::SUSPEND.bits() != 0);
    assert_eq!(is_inhibited(&mut bus, Flags::SUSPEND), still);
    services.forget();
    assert_eq!(services.requests(), []);
}

/// The call of the session's end's method `member` of GNOME's name, with
/// `arguments`.
fn ending_call(member: &str, arguments: Vec<Value>) -> Result<Message, message::Error> {
    plain_call(
        gnome::NAME.word(),
        gnome::PATH,
        gnome::NAME,
        member,
        arguments,
    )
}

/// The session manager's fake refuses the session's end of GNOME's name as
/// a session manager without it does, `UnknownMethod`, until the test
/// serves it; served, it answers each question as told, `u` by
/// gnome-session's `ActionAvailability`; and logind's refusal is passed on
/// as `AccessDenied` -- every method asked written down, served or not
/// (technique: decision table, each ending; oracle: the D-Bus
/// Specification's refusal of an unknown method, gnome-session's answers).
fn session_ending() {
    let services = Services::get().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    services.forget();
    let mut bus = session_bus();
    assert_eq!(
        refusal(asked(&mut bus, ending_call("CanShutdown", Vec::new()))),
        UNKNOWN_METHOD.word()
    );
    services.end(Ending::Served {
        suspend: 1,
        reboot: 2,
        shutdown: 3,
    });
    let can = answered_by(&mut bus, ending_call("CanShutdown", Vec::new()));
    assert_eq!(can.returned("u"), Ok(&[Value::Uint32(3)][..]));
    answered_by(&mut bus, ending_call("Logout", vec![Value::Uint32(0)]));
    services.end(Ending::Refused);
    assert_eq!(
        refusal(asked(&mut bus, ending_call("CanSuspend", Vec::new()))),
        ACCESS_DENIED.word()
    );
    assert_eq!(
        services.asked_to_end(),
        [
            "CanShutdown()",
            "CanShutdown()",
            "Logout(uint32 0,)",
            "CanSuspend()"
        ]
    );
    services.forget();
    assert_eq!(services.asked_to_end(), Vec::<String>::new());
}

/// What the machine can do, as the session manager's fake answered over
/// `bus`.
fn abilities(bus: &mut Connection) -> Abilities {
    let answer = answered_by(bus, session::abilities());
    Abilities::read(&answer).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The inhibitions Session1's `Inhibitions` lists, as the fake answered
/// `Properties.Get` over `bus`.
fn inhibitions(bus: &mut Connection) -> Vec<session::Inhibition> {
    let get = plain_call(
        session::NAME.word(),
        session::PATH,
        PROPERTIES,
        "Get",
        vec![
            session::NAME.word().into(),
            session::INHIBITIONS.name().into(),
        ],
    );
    let answer = answered_by(bus, get);
    let value = answer
        .returned("v")
        .ok()
        .and_then(<[Value]>::first)
        .and_then(Value::variant)
        .unwrap_or_else(|| panic!("Get answered no variant"));
    session::read_inhibitions(value)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Session1 of the session manager's fake, the interface described and
/// tested against the fake alone until the session manager serves it,
/// asked by the interface crate's calls and read by its readers: the
/// session's end, the suspend and the answer to the end's question written
/// down; what the machine can do answered as the test tells it; and the
/// inhibitions held listed, each change of them announced (technique:
/// state transition; oracle: the interface crate's description).
fn session1() {
    let services = Services::get().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    services.forget();
    let mut bus = session_bus();
    answered_by(&mut bus, session::end(End::Logout, Mode::Normal));
    answered_by(&mut bus, session::suspend());
    answered_by(&mut bus, session::answer_end(3, true));
    assert_eq!(
        services.asked_to_end(),
        ["End(logout, normal)", "Suspend()", "AnswerEnd(3, true)"]
    );
    let everything = Abilities {
        power_off: Ability::Available,
        restart: Ability::Available,
        suspend: Ability::Available,
    };
    assert_eq!(abilities(&mut bus), everything);
    let refused = Abilities {
        suspend: Ability::Refused {
            error: "org.freedesktop.login1.NotSupported".to_owned(),
            text: "Sleep verb not supported".to_owned(),
        },
        ..everything.clone()
    };
    services.can(refused.clone());
    assert_eq!(abilities(&mut bus), refused);
    services.forget();
    assert_eq!(abilities(&mut bus), everything);
    // The inhibitions held, listed, and announced as they change.
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .interface(PROPERTIES.word())
        .and_then(|rule| rule.member(PROPERTIES_CHANGED))
        .and_then(|rule| rule.path(session::PATH))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    bus.add_match(&rule, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let held = session::Inhibition {
        id: cookie(&mut bus, "Listed", Flags::IDLE),
        unit: String::new(),
        application: "de.example.Test".to_owned(),
        reason: "Listed".to_owned(),
        asked: Flags::IDLE,
        holding: Flags::IDLE,
    };
    assert!(inhibitions(&mut bus).contains(&held));
    let announced = std::iter::from_fn(|| bus.receive(Timeout::Answer.duration()).ok().flatten())
        .find(|message| {
            message.member().map(ToString::to_string).as_deref() == Some(PROPERTIES_CHANGED)
        })
        .unwrap_or_else(|| panic!("no change of the inhibitions announced"));
    let listed = announced
        .body()
        .ok()
        .and_then(|body| body.get(1))
        .and_then(Value::array)
        .and_then(|changed| changed.entry(session::INHIBITIONS.name()))
        .and_then(Value::variant)
        .and_then(|value| session::read_inhibitions(value).ok());
    assert!(
        listed.is_some_and(|listed| listed.contains(&held)),
        "the change announced lists the inhibition held"
    );
    answered_by(&mut bus, gnome::uninhibit(held.id));
    assert!(!inhibitions(&mut bus).contains(&held));
    services.forget();
}

/// The notification server's fake, asked over the display's session bus by
/// the notification interface crate: each notification's summary and body
/// recorded, until forgotten, and each answered with an id of its own; its
/// capabilities none, its server's words four, and a close taken.
fn notifications() {
    let services = Services::get().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    services.forget();
    let mut bus = session_bus();
    let mut notify = |summary: &str| {
        let notice = freedesktop::Notify {
            app_name: "Test".to_owned(),
            summary: summary.to_owned(),
            body: "A body".to_owned(),
            ..freedesktop::Notify::default()
        };
        let answer = answered_by(&mut bus, notice.call());
        freedesktop::notified(&answer)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let first = notify("A summary");
    assert_ne!(first, 0, "no notification's id is 0");
    assert_eq!(notify("Another"), first + 1, "each its own id");
    assert_eq!(
        services.notified(),
        [
            ("A summary".to_owned(), "A body".to_owned()),
            ("Another".to_owned(), "A body".to_owned())
        ]
    );
    answered_by(&mut bus, freedesktop::close(first));
    let asked_of_the_server = |bus: &mut Connection, method: &str| {
        let call = plain_call(
            freedesktop::NAME.word(),
            freedesktop::PATH,
            freedesktop::NAME,
            method,
            Vec::new(),
        );
        answered_by(bus, call)
    };
    let capabilities = asked_of_the_server(&mut bus, freedesktop::GET_CAPABILITIES.name());
    assert_eq!(
        capabilities
            .returned("as")
            .ok()
            .and_then(<[Value]>::first)
            .and_then(Value::array)
            .map(|listed| listed.items().len()),
        Some(0)
    );
    let information = asked_of_the_server(&mut bus, freedesktop::GET_SERVER_INFORMATION.name());
    assert_eq!(information.returned("ssss").map(<[Value]>::len), Ok(4));
    services.forget();
    assert_eq!(services.notified(), []);
}

/// Each object of the fakes answers `Introspect` with the document of the
/// interface it is described by, never one of its own: GNOME's name's,
/// the session manager's interface crate's three methods -- the same
/// constants -- then the session's end's; Session1's and the notification
/// specification's whole, as their interface crates describe them
/// (technique: example; oracle: the interface crates' descriptions,
/// written by atomos-dbus).
fn described() {
    let _services =
        Services::get().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut bus = session_bus();
    for (name, path, interface) in [
        (gnome::NAME, gnome::PATH, &SESSION_MANAGER),
        (session::NAME, session::PATH, &session::DESCRIBED),
        (
            freedesktop::NAME,
            freedesktop::PATH,
            &freedesktop::DESCRIBED,
        ),
    ] {
        let introspect = plain_call(name.word(), path, INTROSPECTABLE, "Introspect", Vec::new());
        let answer = answered_by(&mut bus, introspect);
        let object = Object::new(&[interface])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            answer
                .returned("s")
                .ok()
                .and_then(<[Value]>::first)
                .and_then(Value::string),
            Some(object.document()),
            "{name}"
        );
    }
    for method in gnome::DESCRIBED.methods() {
        assert_eq!(SESSION_MANAGER.method(method.name()), Some(method));
    }
}

/// The fake app [`answered`] asks.
const ANSWERING: &str = "org.atomos.DisplayTest.Answering";

/// State transition of a call -- asked, answered, taken in -- for each of
/// the two that answer, a peer whose handler runs on the test's main
/// context and the bus in place of a peer gone from it, and of a peer --
/// served, gone -- and a ping to a name nobody owns; oracle the D-Bus
/// Specification's order of one connection's messages, and the refusals
/// each gives: what a peer answered, and what the bus refused in place of
/// a peer gone from it, is taken in once the pings after it are answered,
/// the event a judgement waits on where an answer is to change nothing;
/// a ping the bus refuses fails the test where it waited, saying why; an
/// action asked of the app is read back with its parameter and its
/// activation token.
/// Verifies: STD-TEST-12
fn answered() {
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let app =
        App::served(ANSWERING).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    app.refuse(true);
    let answers: Rc<RefCell<Vec<Result<(), glib::Error>>>> = Rc::default();
    let ask = |name: &str| {
        let kept = Rc::clone(&answers);
        bus.call(
            Some(name),
            &format!("/{}", name.replace('.', "/")),
            "org.freedesktop.Application",
            "Activate",
            Some(&(BTreeMap::<String, glib::Variant>::new(),).to_variant()),
            None,
            gio::DBusCallFlags::NONE,
            -1,
            gio::Cancellable::NONE,
            move |answered| kept.borrow_mut().push(answered.map(drop)),
        );
    };
    // The app's refusal, made by its handler on this main context, which
    // GIO runs after it has answered a ping: asked, refused and taken in
    // by the time the app's pings are answered.
    ask(ANSWERING);
    let name = app
        .connection()
        .unique_name()
        .unwrap_or_else(|| panic!("the app's connection has no name"));
    wait::answered_through(&bus, &name);
    assert_eq!(app.activated().len(), 1);
    // GIO's text of a remote refusal: the error's name, then its message.
    assert!(
        answers.borrow()[..]
            .iter()
            .map(|answer| answer.as_ref().map_err(glib::Error::message))
            .eq([Err(
                "GDBus.Error:org.freedesktop.DBus.Error.Failed: Refused by the test."
            )]),
        "{:?}",
        answers.borrow()
    );
    // An action asked of the app answering again, with a parameter and an
    // activation token: read back as it was asked.
    app.refuse(false);
    let acted: Rc<RefCell<Vec<Result<(), glib::Error>>>> = Rc::default();
    let kept = Rc::clone(&acted);
    let data = BTreeMap::from([("activation-token".to_owned(), "a-token".to_variant())]);
    bus.call(
        Some(ANSWERING),
        &format!("/{}", ANSWERING.replace('.', "/")),
        "org.freedesktop.Application",
        "ActivateAction",
        Some(&("open", vec!["file:///a".to_variant()], data).to_variant()),
        None,
        gio::DBusCallFlags::NONE,
        -1,
        gio::Cancellable::NONE,
        move |answered| kept.borrow_mut().push(answered.map(drop)),
    );
    wait::answered_through(&bus, &name);
    assert!(
        matches!(acted.borrow()[..], [Ok(())]),
        "{:?}",
        acted.borrow()
    );
    assert_eq!(
        app.action_parameters(),
        [("open".to_owned(), Some("file:///a".to_variant()))]
    );
    assert_eq!(
        app.action_data()
            .iter()
            .map(activation::tokens)
            .collect::<Vec<_>>(),
        [(Some("a-token".to_owned()), None)]
    );
    // The app let go and gone from the bus, as the bus says: the bus
    // refuses a call to its name, and the refusal is taken in with the
    // bus's own pings.
    let leaving = wait::followed(&bus, ANSWERING);
    drop(app);
    leaving.until_gone();
    ask(ANSWERING);
    wait::answered_through(&bus, wait::BUS);
    assert_eq!(answers.borrow().len(), 2);
    assert!(
        answers.borrow()[1]
            .as_ref()
            .is_err_and(|error| error.matches(gio::DBusError::ServiceUnknown)),
        "{:?}",
        answers.borrow()[1]
    );
    // A peer that cannot be pinged fails the test where it waited, saying
    // the bus's refusal.
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        wait::answered_through(&bus, ANSWERING);
    }))
    .expect_err("a ping to a name nobody owns is refused");
    let said = failed
        .downcast_ref::<String>()
        .unwrap_or_else(|| panic!("a panic that says no text"));
    assert!(
        said.starts_with(&format!(
            "{ANSWERING} refused its ping: GDBus.Error:org.freedesktop.DBus.Error.ServiceUnknown"
        )),
        "{said}"
    );
}

/// Requirement: one palette of libadwaita's accents (decision 0267; the
/// rulebook's R23.16): the bytes the compositor draws an accent in and the
/// portal tells apps are the colour libadwaita draws it in. Technique:
/// differential test, on the harness's thread, where libadwaita is
/// initialised. Oracle: libadwaita's own `adw_accent_color_to_rgba`, of
/// the library the desktop links.
fn accents() {
    for accent in Accent::ALL {
        let drawn = colour::channels(&colour::libadwaita(accent).to_rgba()).map(f64::round);
        assert_eq!(drawn, accent.srgb().map(f64::from), "{accent:?}");
    }
}

/// A button labelled `text`, untranslated: the tests read no catalogue.
fn labelled_button(text: &'static str) -> gtk::Button {
    let button = gtk::Button::new();
    label::set_button(&button, Label::new(text), |message| {
        message.identifier.to_owned()
    });
    button
}

/// What a file dialog answers, once it has: the file chosen, or why there
/// is none.
type Saved = Rc<RefCell<Option<Result<gio::File, glib::Error>>>>;

/// Asks to save `name` -- in `folder` first, where one is given -- over
/// `parent`, as an app's `GtkFileDialog` asks: GTK shows its own chooser,
/// in this turn of the main loop, where no portal answers. What the dialog
/// answers is kept in the slot returned.
fn saving(parent: Option<&gtk::Window>, folder: Option<&Path>, name: &str) -> Saved {
    let dialog = gtk::FileDialog::builder().initial_name(name).build();
    if let Some(folder) = folder {
        dialog.set_initial_folder(Some(&gio::File::for_path(folder)));
    }
    let answer: Saved = Rc::new(RefCell::new(None));
    let kept = Rc::clone(&answer);
    dialog.save(parent, gio::Cancellable::NONE, move |answered| {
        kept.replace(Some(answered));
    });
    answer
}

/// The path of the file `answer` chose, once the dialog has answered.
#[track_caller]
fn chosen(answer: &Saved) -> Option<PathBuf> {
    wait::until("the dialog answers", || answer.borrow().is_some());
    answer.borrow_mut().take().and_then(|answered| {
        answered
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .path()
    })
}

/// Whether `answer` says the dialog was dismissed, once it has answered.
#[track_caller]
fn dismissed(answer: &Saved) -> bool {
    wait::until("the dialog answers", || answer.borrow().is_some());
    matches!(
        answer.borrow_mut().take(),
        Some(Err(error)) if error.matches(gtk::DialogError::Dismissed)
    )
}

/// The one chooser shown, as the dialog that asked showed it, in this turn
/// of the main loop: no wait could pass GIO's answer for its folder first.
#[track_caller]
fn shown_at_once() -> Chooser {
    let mut shown = Chooser::shown();
    assert_eq!(shown.len(), 1, "the dialog showed its chooser at once");
    shown
        .pop()
        .unwrap_or_else(|| panic!("the dialog showed no chooser"))
}

/// Verifies: STD-TEST-12. Technique: state-transition. Oracle: reference.
/// GTK's chooser drops an accepting answer given before it has taken its
/// first folder, as it reads the name against no folder; the kit's answer,
/// given once the chooser shows the folder, is taken, and the dialog
/// answers the file named there (roadmap M0.351). The first answer is
/// given in the very turn of the main loop that showed the chooser, where
/// GIO's answer for its folder cannot have been dispatched; its half is an
/// oracle check of GTK 4.18 (`response_cb`, `check_save_entry`), the
/// behaviour the kit's waits are built on, kept so that a GTK that changes
/// it is seen (CONTRIBUTING §7a rule 17, kept with its reason).
fn chooser_answered_once_begun() {
    use glib::translate::IntoGlib as _;
    let folder = directory();
    let answer = saving(None, Some(folder.path()), "early.txt");
    let early = shown_at_once();
    early
        .window()
        .emit_by_name::<()>("response", &[&gtk::ResponseType::Accept.into_glib()]);
    let begun = early.folder();
    assert!(
        begun.equal(&gio::File::for_path(folder.path())),
        "{:?}",
        begun.path()
    );
    assert!(
        early.window().is_visible(),
        "the chooser closed on the early answer"
    );
    assert!(
        answer.borrow().is_none(),
        "the dialog heard the early answer"
    );
    assert_eq!(early.name(), "early.txt");
    early.answered(gtk::ResponseType::Accept);
    assert_eq!(chosen(&answer), Some(folder.path().join("early.txt")));
}

/// Verifies: STD-TEST-12. Technique: state-transition. Oracle: reference.
/// The kit's move, made once the chooser shows its first folder, shows the
/// folder moved to, a move to the folder shown asks nothing, no window of
/// GTK's says a folder could not be shown, and the dialog answers the file
/// named in the folder moved to (roadmap M0.351). A folder set before the
/// first is taken, which the kit's `moved` waits past, is read in GTK
/// 4.18's source, not run: GTK cancels the question for the first and
/// takes the cancelled answer for a folder it cannot show
/// (`update_current_folder_get_info_cb`), and a chooser so moved may still
/// be asking GIO as it is let go (measurement 0461).
fn chooser_moved_once_begun() {
    let root = directory();
    let [first, second] = ["first", "second"].map(|name| root.path().join(name));
    for folder in [&first, &second] {
        std::fs::create_dir(folder)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    let visible = || {
        gtk::Window::list_toplevels()
            .into_iter()
            .filter_map(|toplevel| toplevel.downcast::<gtk::Window>().ok())
            .filter(WidgetExt::is_visible)
            .count()
    };
    let before = visible();
    let answer = saving(None, Some(&first), "moved.txt");
    let chooser = Chooser::only();
    chooser.moved(&first);
    chooser.moved(&second);
    chooser.named("named.txt");
    chooser.answered(gtk::ResponseType::Accept);
    assert_eq!(chosen(&answer), Some(second.join("named.txt")));
    assert_eq!(
        visible(),
        before,
        "the windows shown are not those shown before the kit's answers"
    );
}

/// Verifies: STD-TEST-12. Technique: partition. Oracle: reference.
/// A chooser to save that was given no first folder begins in the working
/// directory, over the window it was asked over; cancelled once it has
/// begun, it closes, and the dialog answers that it was dismissed (oracle:
/// GTK 4.18's `switch_to_cwd`, and the dialog's error).
fn chooser_begun_without_a_folder() {
    let window = gtk::Window::new();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let answer = saving(Some(&window), None, "nowhere.txt");
    let shown = Chooser::over(&window);
    let working =
        std::env::current_dir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let begun = shown.folder();
    assert!(
        begun.equal(&gio::File::for_path(&working)),
        "{:?}",
        begun.path()
    );
    assert!(!shown.in_recent());
    shown.answered(gtk::ResponseType::Cancel);
    assert!(
        dismissed(&answer),
        "the cancelled chooser was not heard dismissed"
    );
    window.destroy();
}

/// Verifies: STD-TEST-12. Technique: partition. Oracle: reference.
/// A chooser to open that was given no first folder begins in Recent, as
/// GTK's settings say by their default, and has begun there, where the kit
/// asked for its folder says it shows none; cancelled, it closes; asked
/// again, a file selected in it is chosen, its folder shown first (oracle:
/// GTK 4.18's `set_startup_mode` and `operation_mode_set_recent`, and the
/// file the dialog answers).
fn chooser_begun_in_recent() {
    let folder = directory();
    let path = folder.path().join("chosen.txt");
    std::fs::write(&path, "chosen\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let opening = || {
        let answer: Saved = Rc::new(RefCell::new(None));
        let kept = Rc::clone(&answer);
        gtk::FileDialog::new().open(
            None::<&gtk::Window>,
            gio::Cancellable::NONE,
            move |answered| {
                kept.replace(Some(answered));
            },
        );
        answer
    };
    let answer = opening();
    let recent = Chooser::only();
    recent.begun();
    assert!(recent.in_recent());
    let asked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| recent.folder()));
    assert_eq!(
        asked
            .err()
            .as_ref()
            .and_then(|said| said.downcast_ref::<&str>())
            .copied(),
        Some("the file chooser shows Recent, no folder")
    );
    recent.answered(gtk::ResponseType::Cancel);
    assert!(
        dismissed(&answer),
        "the cancelled chooser was not heard dismissed"
    );
    let answer = opening();
    let chooser = Chooser::only();
    chooser.selected(&path);
    chooser.answered(gtk::ResponseType::Accept);
    assert_eq!(chosen(&answer), Some(path));
}
