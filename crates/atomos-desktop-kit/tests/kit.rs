// SPDX-License-Identifier: Apache-2.0

//! The kit on a headless display: an app made of a program, its actions and
//! their keys, its primary menu, its help, its about and shortcuts dialogs,
//! its windows' state, its stylesheet, its settings and its translations,
//! each as a person and a screen reader meet them; and the proof of the
//! workspace's ban of in-process picture decoders (`kit/decoders.rs`).

mod common;
#[path = "kit/decoders.rs"]
mod decoders;
#[path = "common/language.rs"]
mod language;
#[path = "common/line.rs"]
mod line;
#[path = "common/pictures.rs"]
mod pictures;
#[path = "common/shortcut_rows.rs"]
mod shortcut_rows;

use std::cell::{Cell, RefCell};
use std::ops::ControlFlow;
use std::path::Path;
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use adw::prelude::*;
use atomos_desktop_kit::label::{self, Label};
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program, Source, WindowState};
use atomos_desktop_kit::shortcuts::Shortcut;
use atomos_desktop_kit::{
    about, help, menu, order, pointer, settings, shortcuts, toast, translation, window_state,
};
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::wait::{LIVENESS, until_undrained, waited};
use atomos_desktop_testkit::window_state as reopening;
use atomos_desktop_testkit::{accessibility, keys, picture, translations, warnings};
use atomos_gettext::Message;
use atomos_journal::Priority;

use common::fixture;
use pictures::golden;
use shortcut_rows::actions_with_keys;

/// The sections of the test app's shortcuts dialog: the kit's own, which
/// its general keys join, and one of its own.
const GENERAL: Message = translation::SECTION_GENERAL;
const NOTHING: Message = Message::new("Nothing");

/// The test app's own keys, after the kit's common rows: keys written
/// out, an action without keys and keys nobody can read.
static KEYS: [Shortcut; 3] = [
    Shortcut::focused(GENERAL, Label::new("Undo"), &["<Control>z"]),
    Shortcut::action(NOTHING, Label::new("No keys"), "app.nothing", &[]),
    Shortcut::focused(NOTHING, Label::new("Unreadable keys"), &["<Bogus"]),
];

/// The program the tests make an app of.
static PROGRAM: Program = Program {
    identifier: atomos_namespace::name!("KitTest"),
    name: "Kit Test",
    summary: "Tests the kit",
    about: Label::new("_About Kit Test"),
    domain: "atomos-kit-test",
    stylesheet: ".kit-test { color: rgb(255, 0, 0); }",
    licence: Licence::Apache20,
    origin: Origin {
        project: "Upstream",
        version: "1.0",
        copyright: "Copyright The Upstream Authors",
        authors: &["First Author", "Second Author"],
        licence: Licence::Gpl2OrLater,
    },
    sources: &[Source {
        name: "Data Provider",
        notice: "Data licensed under the <a href=\"%s\">Creative Commons Attribution 4.0</a>.",
        licence: "CC-BY-4.0",
    }],
    manual: "desktop/kit-test",
    preferences: Some(preferences),
    close: program::CLOSE_WINDOW,
    keys: &KEYS,
    keyboard: Keyboard::Application,
    window_state: WindowState::Settings,
    command_line: &line::LINE,
};

/// The program whose app the test shuts down: its schema keeps nothing.
static QUITTING: Program = Program {
    identifier: atomos_namespace::name!("KitTest", "Quitting"),
    ..PROGRAM
};

/// The program without preferences.
static PLAIN: Program = Program {
    identifier: atomos_namespace::name!("KitTest", "Plain"),
    preferences: None,
    ..PROGRAM
};

/// The program with tabs, whose own action closes a tab.
static TABBED: Program = Program {
    identifier: atomos_namespace::name!("KitTest", "Tabbed"),
    close: "win.close-tab",
    ..PROGRAM
};

/// A terminal, whose keys every program in it may read but Shift+Ctrl's.
static TERMINAL: Program = Program {
    identifier: atomos_namespace::name!("KitTest", "Terminal"),
    close: "win.close-tab",
    keyboard: Keyboard::Terminal,
    command_line: &line::LINE,
    ..PROGRAM
};

/// The app the tests launch as a person does, with options and a command
/// line: its schema holds a window's state alone.
static LAUNCHED: Program = Program {
    identifier: atomos_namespace::name!("KitTest", "Launched"),
    ..PROGRAM
};

/// An app whose windows keep their size in its session.
static SESSIONED: Program = Program {
    identifier: atomos_namespace::name!("KitTest", "Sessioned"),
    window_state: WindowState::Session,
    ..PROGRAM
};

/// An app that handles its command line in its primary process.
static COMMANDED: Program = Program {
    identifier: atomos_namespace::name!("KitTest", "Commanded"),
    ..PROGRAM
};

/// An app whose schema is not installed.
static UNINSTALLED: Program = Program {
    identifier: atomos_namespace::name!("KitTest", "Uninstalled"),
    ..PROGRAM
};

/// The test app's preferences: an empty dialog over the window.
fn preferences(window: &gtk::Window) {
    adw::PreferencesDialog::new().present(Some(window));
}

fn main() -> ExitCode {
    let mut tests = vec![
        Test::new(
            "the_application_has_the_common_actions_and_their_keys",
            common_actions,
        ),
        Test::new("a_tabbed_app_s_ctrl_w_closes_its_tab", tabbed),
        Test::new(
            "a_terminal_leaves_control_keys_and_f1_to_its_programs",
            terminal,
        ),
        Test::new(
            "the_about_dialog_names_atomos_its_developer_and_the_origin",
            about_dialog,
        ),
        Test::new(
            "every_licence_is_named_with_its_text_on_the_machine",
            licences,
        ),
        Test::new(
            "the_about_dialog_is_in_the_user_s_language",
            about_translated,
        ),
        Test::new(
            "the_shortcuts_dialog_shows_the_keys_the_application_has",
            shortcuts_dialog,
        ),
        Test::new(
            "the_shortcuts_dialog_shows_headings_and_rows_as_written",
            shortcuts_written,
        ),
        Test::new("the_stylesheets_are_on_the_display", stylesheets),
        Test::new(
            "settings_open_an_installed_schema_and_say_a_missing_one",
            settings_opened,
        ),
        Test::new(
            "every_command_s_label_is_set_from_a_label_as_translated",
            labels_set,
        ),
        Test::new(
            "every_window_s_primary_menu_ends_with_the_standard_group_and_each_toggle_is_named",
            menu_completed,
        ),
        Test::new(
            "a_menu_is_completed_once_and_a_window_without_one_is_left",
            menu_edges,
        ),
        Test::new(
            "the_window_s_menu_is_completed_and_not_its_tab_overview_s",
            menu_under_overview,
        ),
        Test::new(
            "a_menu_shown_in_a_popover_menu_of_the_app_s_is_completed",
            menu_in_popover,
        ),
        Test::new("a_missing_manual_is_said_in_a_toast", help_missing),
        Test::new(
            "a_manual_nothing_can_show_is_said_in_a_toast",
            help_unopened,
        ),
        Test::new("f1_looks_for_the_installed_manual", help_installed),
        Test::new("a_window_without_a_toast_overlay_shows_none", toastless),
        Test::new(
            "preferences_are_shown_over_the_active_window",
            preferences_shown,
        ),
        Test::new(
            "quitting_closes_every_window_through_its_close_request",
            quitting,
        ),
        Test::new("every_window_stops_gtk_s_made_up_motion", motion_stopped),
        Test::new(
            "a_window_s_size_is_remembered_when_it_closes",
            window_remembered,
        ),
        Test::new(
            "a_schema_without_a_window_s_keys_is_refused",
            window_unremembered,
        ),
        Test::new(
            "a_domain_the_c_library_cannot_take_is_refused",
            refused_domain,
        ),
        Test::ignored(
            "the_compiled_schema_fixture_is_glib_s",
            "an oracle: needs glib-compile-schemas, and the mechanism stage runs it",
            compiled_schema,
        ),
    ];
    tests.extend(translation_tests());
    tests.extend(watchdog_tests());
    tests.extend(decoders::decoders_tests());
    tests.extend(launch_tests());
    tests.extend(order_tests());
    Harness::new(tests)
        .language(|directory| language::bound(PROGRAM.domain, directory))
        .schemas(fixture("settings"))
        .data(fixture("help/broken"))
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The tests of an app's messages, translated in its domain.
fn translation_tests() -> Vec<Test> {
    vec![
        Test::new("messages_are_translated_in_the_domain", messages),
        Test::new(
            "a_catalogue_whose_plural_rule_does_not_read_counts_in_english_and_says_so_once",
            unreadable_plural_rule,
        ),
    ]
}

/// The tests of an app's watchdog: what it hears first, that it stops with
/// the app, and what its thread costs in wakeups (roadmap M7.81).
fn watchdog_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_watchdog_hears_a_window_s_input_first_and_lets_it_go_on",
            watched,
        ),
        Test::new("an_app_s_watchdog_stops_as_the_app_shuts_down", shut_down),
        Test::ignored(
            "the_watchdog_s_thread_wakes_at_rest_and_under_a_window_drawing_every_frame",
            "a measurement: run it with --ignored when the watchdog's cost in wakeups is in question (roadmap M7.81)",
            watchdog_wakeups,
        ),
    ]
}

/// The tests of an app launched as a person launches it: its options, its
/// settings, its windows' size, its rows and its settings' actions.
fn launch_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_version_is_printed_as_the_line_of_every_atomos_program",
            launch_version,
        ),
        Test::new(
            "a_launch_without_its_schema_says_so_and_ends_with_one",
            launch_uninstalled,
        ),
        Test::new(
            "a_launch_hands_every_start_the_settings_it_opened",
            launch_settings,
        ),
        Test::new(
            "the_kit_gives_a_main_window_the_size_its_last_one_closed_at",
            launch_window_state,
        ),
        Test::new(
            "an_app_of_sessions_keeps_its_windows_sizes_itself",
            session_window_state,
        ),
        Test::new("every_app_s_table_begins_with_the_common_rows", common_rows),
        Test::new(
            "a_row_a_widget_binds_is_shown_as_written_and_set_by_no_accelerator",
            widget_rows,
        ),
        Test::new(
            "a_setting_s_action_follows_its_key_while_its_window_lives",
            setting_action,
        ),
    ]
}

thread_local! {
    /// The test app: one per process, as `GApplication` exports one object
    /// per identifier on the bus.
    static APPLICATION: adw::Application =
        program::application(&PROGRAM, gio::ApplicationFlags::NON_UNIQUE);
}

/// The test app, registered: its startup has run.
fn registered() -> adw::Application {
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| {
            panic!(
                "the test app could not be registered: {}",
                atomos_error::said(&error)
            )
        });
    application
}

/// A window of the test app, presented and drawn.
fn window(application: &adw::Application) -> adw::ApplicationWindow {
    let window = adw::ApplicationWindow::builder()
        .application(application)
        .default_width(800)
        .default_height(640)
        .build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    window
}

/// The dialog an action shows over `window`, once it is drawn.
fn shown(
    application: &adw::Application,
    window: &adw::ApplicationWindow,
    action: &str,
) -> adw::Dialog {
    application.activate_action(action, None);
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("app.{action} showed no dialog over the window"));
    picture::presented(window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    dialog
}

/// Verifies: R16.5. Technique: scenario. Oracle: specification.
///
/// Every window of an app of the kit carries its watchdog's controllers --
/// keys, presses and scrolls -- in the capture phase, before any widget of
/// the app's hears what they hear. On a window watched by a watchdog that
/// says to the test, once it drew a frame, each lets a key pressed and
/// released, a press and its release, and a scroll go on to the app, and
/// each names its work: the main loop held past a quarter second in it --
/// the test's main thread blocking there --, the watchdog says the
/// handler it was marked with, as it hangs and again as it answers; a
/// frame held in its layout, `frame`; a worker's report held in its
/// receiving, the watchdog the main loop's, `worker-report`. A press made
/// by no touch is a button's.
fn watched() {
    use std::rc::Rc;

    use atomos_desktop_kit::watchdog::{self, Watchdog};
    use gtk::gdk::{Key, ModifierType};

    let application = registered();
    let its = window(&application);
    assert_eq!(watching(its.upcast_ref()).len(), 3, "the app's window's");
    its.destroy();
    let (said, heard) = std::sync::mpsc::channel();
    let heard = Rc::new(heard);
    let main = atomos_syscall::thread::gettid().expect("the main thread's ID");
    let watchdog = Rc::new(
        Watchdog::start("org.example.Watched", main, Heard(said)).expect("its watchdog started"),
    );
    let window = gtk::Window::builder()
        .default_width(320)
        .default_height(240)
        .build();
    watchdog::watch_window(&window, &watchdog);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let controllers = watching(&window);
    assert_eq!(controllers.len(), 3, "the watchdog's controllers");
    assert!(
        controllers
            .iter()
            .all(|controller| controller.propagation_phase() == gtk::PropagationPhase::Capture),
        "in the capture phase"
    );
    // Each of them, held past a quarter second in what it was given.
    let keys = controllers
        .iter()
        .find_map(|controller| controller.downcast_ref::<gtk::EventControllerKey>())
        .expect("the keys' controller");
    let key = [&Key::a as &dyn ToValue, &0_u32, &ModifierType::empty()];
    let handled = keys.emit_by_name::<bool>("key-pressed", &key);
    assert!(!handled, "a key pressed goes on to the app");
    said_doing(&heard, "key", "a key pressed");
    keys.emit_by_name::<()>("key-released", &key);
    said_doing(&heard, "key", "a key released");
    let presses = controllers
        .iter()
        .find_map(|controller| controller.downcast_ref::<gtk::GestureClick>())
        .expect("the presses' controller");
    assert_eq!(presses.button(), 0, "every button's press");
    for signal in ["pressed", "released"] {
        presses.emit_by_name::<()>(signal, &[&1_i32, &10.0_f64, &10.0_f64]);
        said_doing(&heard, "button", signal);
    }
    let scrolls = controllers
        .iter()
        .find_map(|controller| controller.downcast_ref::<gtk::EventControllerScroll>())
        .expect("the scrolls' controller");
    let handled = scrolls.emit_by_name::<bool>("scroll", &[&0.0_f64, &1.0_f64]);
    assert!(!handled, "a scroll goes on to the app");
    said_doing(&heard, "scroll", "a scroll");
    a_frame_held(&window, &heard);
    a_report_held(&watchdog, &heard);
    window.destroy();
    watchdog.stop();
}

/// The threads of this process, by their IDs.
fn threads() -> Vec<String> {
    std::fs::read_dir("/proc/self/task")
        .expect("the process's threads")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect()
}

/// How often the thread `thread` of this process was switched out, by its
/// own wait or by the scheduler: `proc(5)`'s `voluntary_ctxt_switches` and
/// `nonvoluntary_ctxt_switches`, together -- each a wakeup it had.
fn switches(thread: &str) -> u64 {
    std::fs::read_to_string(format!("/proc/self/task/{thread}/status"))
        .expect("the thread's status")
        .lines()
        .filter_map(|line| {
            line.strip_prefix("voluntary_ctxt_switches:")
                .or_else(|| line.strip_prefix("nonvoluntary_ctxt_switches:"))
        })
        .map(|count| count.trim().parse::<u64>().expect("a count"))
        .sum()
}

/// Verifies: R16.5, R22.5. Technique: scenario. Oracle: observation.
///
/// A measurement (roadmap M7.81; the coordinator's ruling on hangmeasure2's
/// review, finding 4): how often the watchdog's own thread wakes, read from
/// the kernel's count of its switches, while its window is shown and
/// nothing happens -- ten seconds by the main loop's own timer -- and while
/// the window draws every frame its display asks for -- Weston's headless
/// display, at its 60 Hz -- for 600 frames, each a wait the watchdog marks.
/// Said, never judged: the numbers go into the roadmap's row.
#[expect(
    clippy::print_stdout,
    reason = "a measurement's own lines, which the test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn watchdog_wakeups() {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::Instant;

    use atomos_desktop_kit::watchdog::{self, Watchdog};

    let _application = registered();
    let (said, _heard) = std::sync::mpsc::channel();
    let main = atomos_syscall::thread::gettid().expect("the main thread's ID");
    let before = threads();
    let watchdog = Rc::new(
        Watchdog::start("org.example.Measured", main, Heard(said)).expect("its watchdog started"),
    );
    let thread = threads()
        .into_iter()
        .find(|thread| !before.contains(thread))
        .expect("the watchdog's thread");
    let window = gtk::Window::builder()
        .default_width(320)
        .default_height(240)
        .build();
    watchdog::watch_window(&window, &watchdog);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let context = glib::MainContext::default();
    // At rest: the window shown, nothing asked of it.
    let rested = Rc::new(Cell::new(false));
    let resting = Rc::clone(&rested);
    let _rest = glib::timeout_add_local_once(std::time::Duration::from_secs(10), move || {
        resting.set(true);
    });
    let (from, started) = (switches(&thread), Instant::now());
    while !rested.get() {
        let _dispatched = context.iteration(true);
    }
    let at_rest = (switches(&thread) - from, started.elapsed());
    // Drawing every frame: a tick callback asks for the next one.
    let clock = window.frame_clock().expect("the window's frame clock");
    let first = clock.frame_counter();
    let _ticking = window.add_tick_callback(|window, _| {
        window.queue_draw();
        glib::ControlFlow::Continue
    });
    let (from, started) = (switches(&thread), Instant::now());
    while clock.frame_counter() < first + 600 {
        let _dispatched = context.iteration(true);
    }
    let drawing = (switches(&thread) - from, started.elapsed());
    let frames = clock.frame_counter() - first;
    // A count a second, in hundredths, over `took`.
    let per_second = |count: u128, took: std::time::Duration| {
        let hundredths = count * 100_000 / took.as_millis().max(1);
        format!("{}.{:02} a second", hundredths / 100, hundredths % 100)
    };
    for (what, (woken, took), frames) in [
        ("at rest", at_rest, None),
        ("drawing every frame", drawing, Some(frames)),
    ] {
        let rate = frames.map_or_default(|frames| {
            let frames = u128::try_from(frames).unwrap_or_default();
            format!(", {frames} frames, {}", per_second(frames, took))
        });
        println!(
            "the watchdog's thread {what}: {woken} wakeups in {} ms, {}{rate}",
            took.as_millis(),
            per_second(u128::from(woken), took)
        );
    }
    assert!(frames >= 600, "the frames drawn: {frames}");
    window.destroy();
    watchdog.stop();
}

/// A frame of `window` held in its layout: its watchdog, saying to
/// `heard`, says it drew a frame.
fn a_frame_held(window: &gtk::Window, heard: &std::rc::Rc<std::sync::mpsc::Receiver<Said>>) {
    use std::cell::Cell;
    use std::rc::Rc;

    let held = Rc::new(Cell::new(None));
    let holding = Rc::new(Cell::new(true));
    let clock = window.frame_clock().expect("the window's frame clock");
    {
        let (heard, held, holding) = (Rc::clone(heard), Rc::clone(&held), Rc::clone(&holding));
        clock.connect_layout(move |_| {
            if holding.replace(false) {
                held.set(Some(held_doing(&heard, "frame")));
            }
        });
    }
    clock.request_phase(gtk::gdk::FrameClockPhase::LAYOUT);
    until_undrained("a frame drawn", || held.get().is_some());
    assert_eq!(held.get(), Some(true), "a frame: said as it hangs");
    assert!(
        answered_doing(heard, "frame"),
        "a frame: said as it answers"
    );
}

/// A worker's report held in its receiving, `watchdog` the main loop's,
/// saying to `heard`: it says it handled a worker's report.
fn a_report_held(
    watchdog: &std::rc::Rc<atomos_desktop_kit::watchdog::Watchdog>,
    heard: &std::rc::Rc<std::sync::mpsc::Receiver<Said>>,
) {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use atomos_desktop_kit::watchdog;

    let before = watchdog::watch_main_loop(Some(Rc::clone(watchdog)));
    let held = Rc::new(Cell::new(None));
    let receiving = (Rc::clone(heard), Rc::clone(&held));
    let ran = glib::MainContext::default().block_on(atomos_desktop_kit::worker::run(
        Arc::new(AtomicBool::new(false)),
        |sender| sender.send(1_u32),
        move |_report| {
            receiving
                .1
                .set(Some(held_doing(&receiving.0, "worker-report")));
            std::ops::ControlFlow::Continue(())
        },
    ));
    let _ours = watchdog::watch_main_loop(before);
    assert!(ran.is_ok(), "the work ran");
    assert_eq!(
        held.get(),
        Some(true),
        "a worker's report: said as it hangs"
    );
    assert!(
        answered_doing(heard, "worker-report"),
        "a worker's report: said as it answers"
    );
}

/// The main loop held past a quarter second in what it was just given,
/// then let answer: its watchdog, saying to `heard`, says `handler`'s
/// work as it hangs and as it answers; `what` named where it does not.
fn said_doing(heard: &std::sync::mpsc::Receiver<Said>, handler: &str, what: &str) {
    assert!(held_doing(heard, handler), "{what}: said as it hangs");
    assert!(answered_doing(heard, handler), "{what}: said as it answers");
}

/// The watchdog's controllers among `window`'s.
fn watching(window: &gtk::Window) -> Vec<gtk::EventController> {
    use atomos_desktop_kit::watchdog::CONTROLLER;

    let controllers = window.observe_controllers();
    (0..controllers.n_items())
        .filter_map(|position| {
            controllers
                .item(position)
                .and_downcast::<gtk::EventController>()
        })
        .filter(|controller| controller.name().as_deref() == Some(CONTROLLER))
        .collect()
}

/// An entry a watchdog said, as the test reads it back: its fields, by
/// name.
type Said = Vec<(String, String)>;

/// A journal that hands each entry's fields to the test.
struct Heard(std::sync::mpsc::Sender<Said>);

impl atomos_journal::Journal for Heard {
    fn record(&mut self, entry: &atomos_journal::entry::Entry<'_>) {
        let _ = self.0.send(
            entry
                .fields
                .iter()
                .map(|(name, value)| (name.word().to_owned(), (*value).to_owned()))
                .collect(),
        );
    }
}

/// Whether `said` says the main loop did not answer doing `handler`'s
/// work, `answered` at last (`yes`) or not yet (`no`).
fn says(said: &Said, handler: &str, answered: &str) -> bool {
    let field = |name: &str| {
        said.iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    };
    field("ATOMOS_HANDLER") == Some(handler) && field("ATOMOS_ANSWERED") == Some(answered)
}

/// Holds the main loop -- the main thread blocks here, in what the loop
/// dispatches -- until its watchdog says, as a quarter second passes, that
/// it has not answered yet doing `handler`'s work: whether it said so, each
/// entry heard within the time something running here answers in.
fn held_doing(heard: &std::sync::mpsc::Receiver<Said>, handler: &str) -> bool {
    std::iter::from_fn(|| atomos_testkit::waited::received(heard, LIVENESS).ok())
        .any(|said| says(&said, handler, "no"))
}

/// Lets the main loop answer -- what is pending dispatched, its answer
/// first, at `G_PRIORITY_HIGH` -- and waits until its watchdog says, from
/// its own thread, that it answered at last doing `handler`'s work:
/// whether it did, each entry heard within the time something running
/// here answers in.
fn answered_doing(heard: &std::sync::mpsc::Receiver<Said>, handler: &str) -> bool {
    atomos_desktop_testkit::wait::drained();
    std::iter::from_fn(|| atomos_testkit::waited::received(heard, LIVENESS).ok())
        .any(|said| says(&said, handler, "yes"))
}

/// Verifies: R16.5. Technique: scenario. Oracle: specification.
///
/// An app's watchdog stops as the app shuts down, before its quitting's
/// work: run -- quitting at once, with no window --, its watchdog, the
/// main loop's from its start on, opens no wait any more once the run
/// ended, though it would have once a frame was drawn, and the app still
/// lives.
fn shut_down() {
    use atomos_desktop_kit::watchdog::{self, Handler};

    let application = program::application(&QUITTING, gio::ApplicationFlags::NON_UNIQUE);
    let before = watchdog::watch_main_loop(None);
    let ended = application.run_with_args::<&str>(&[]);
    assert_eq!(ended, glib::ExitCode::SUCCESS, "its run");
    let its = watchdog::watch_main_loop(before).expect("its watchdog, started with it");
    its.drawn();
    assert!(
        !its.dispatching(Handler::Key),
        "its watchdog stopped as it shut down"
    );
    drop(application);
}

fn tabbed() {
    // Ctrl+W is the tab's; the title bar's window.close keeps no key.
    let application = program::application(&TABBED, gio::ApplicationFlags::NON_UNIQUE);
    assert!(actions_with_keys(&TABBED).contains(&("win.close-tab", &["<Control>w"][..])));
    assert_eq!(
        application.accels_for_action("win.close-tab"),
        ["<Control>w"]
    );
    assert_eq!(
        application.accels_for_action(program::CLOSE_WINDOW),
        Vec::<glib::GString>::new()
    );
}

fn terminal() {
    // Ctrl+Q, Ctrl+W and F1 are the programs'; Shift+Ctrl closes and
    // quits, and Ctrl+F1, which a terminal sends no program, opens the
    // manual (the owner's decision of 2026-12-22).
    let application = program::application(&TERMINAL, gio::ApplicationFlags::NON_UNIQUE);
    assert_eq!(
        actions_with_keys(&TERMINAL),
        [
            ("app.shortcuts", &["<Control>question"][..]),
            ("app.commands", &["<Shift><Control>p"]),
            ("app.help", &["<Control>F1"]),
            ("app.preferences", &["<Control>comma"]),
            ("win.close-tab", &["<Shift><Control>w"]),
            ("app.quit", &["<Shift><Control>q"]),
        ]
    );
    for (action, keys) in actions_with_keys(&TERMINAL) {
        assert_eq!(application.accels_for_action(action), keys, "{action}");
    }
}

fn common_actions() {
    let application = registered();
    for action in [
        "quit",
        "about",
        "shortcuts",
        "commands",
        "help",
        "preferences",
    ] {
        assert!(application.has_action(action), "app.{action}");
    }
    assert_eq!(
        actions_with_keys(&PROGRAM),
        [
            ("app.shortcuts", &["<Control>question"][..]),
            ("app.commands", &["<Shift><Control>p"]),
            ("app.help", &["F1"]),
            ("app.preferences", &["<Control>comma"]),
            ("window.close", &["<Control>w"]),
            ("app.quit", &["<Control>q"]),
        ]
    );
    for (action, keys) in actions_with_keys(&PROGRAM) {
        assert_eq!(application.accels_for_action(action), keys, "{action}");
    }
    let whole = shortcuts::table(&PROGRAM);
    let table: Vec<keys::Row<'_>> = whole
        .iter()
        .map(|row| (row.accelerated(), row.keys))
        .collect();
    // The whole table keeps the rules but for the test's unreadable key.
    assert_eq!(
        keys::violations(&application, &table),
        ["a key without an action: \"<Bogus\" is no key"]
    );
    application.activate_action("quit", None);
}

fn about_dialog() {
    let application = registered();
    let window = window(&application);
    let dialog = shown(&application, &window, "about");
    let about = dialog
        .downcast_ref::<adw::AboutDialog>()
        .unwrap_or_else(|| panic!("app.about showed a {}", dialog.type_().name()));
    assert_eq!(about.application_name(), "Kit Test");
    assert_eq!(
        about.comments(),
        "Tests the kit\n\nPart of the atomos Desktop."
    );
    assert_eq!(about.application_icon(), PROGRAM.identifier.word());
    // The release alone, as every GNOME app shows its version; the commit
    // it was built from is the debug info's.
    assert_eq!(about.version(), atomos_version::VERSION);
    assert!(
        !about.version().contains('(') && !about.version().contains("dirty"),
        "{}",
        about.version()
    );
    assert_eq!(about.developer_name(), "Nick Hildebrandt");
    assert_eq!(about.developers(), ["Nick Hildebrandt"]);
    assert_eq!(about.copyright(), "\u{a9} 2026 Nick Hildebrandt");
    assert_eq!(about.website(), about::WEBSITE);
    assert_eq!(about.license_type(), gtk::License::Custom);
    assert_eq!(
        about.license(),
        "This program comes with absolutely no warranty. You may share and change it under the terms of the \
         <a href=\"file:///usr/share/common-licenses/Apache-2.0\">Apache License, Version 2.0</a>."
    );
    let debug = about.debug_info();
    assert!(
        debug.starts_with(&format!(
            "atomos {}\nde.ts13.atomos.KitTest\nGTK 4.",
            atomos_version::STATED
        )),
        "{debug}"
    );
    assert!(debug.contains("\nlibadwaita 1."), "{debug}");
    // The exact build is there, for a bug report: the commit and its day
    // after the version, as every atomos program says them.
    assert!(
        debug.starts_with(&format!("atomos {} (", atomos_version::VERSION)),
        "{debug}"
    );
    // Untranslated, the language has no translator to credit.
    assert_eq!(about.translator_credits(), "");
    // The credits and the legal notices are drawn on pages of their own:
    // every notice is a label of the dialog's.
    let shown: Vec<String> = labels(about.upcast_ref());
    for expected in [
        "Authors of Upstream",
        "First Author",
        "Upstream 1.0",
        "Copyright The Upstream Authors",
        "Licensed under the <a href=\"file:///usr/share/common-licenses/GPL-2\">GNU General Public License, version 2 or later</a>. \
         The atomos Desktop changed it in 2026, and the changed version is licensed under the \
         <a href=\"file:///usr/share/common-licenses/Apache-2.0\">Apache License, Version 2.0</a>.",
        "GTK",
        "libadwaita",
        "GLib",
        "Graphene",
        "Its licences and authors are named in <a href=\"file:///usr/share/doc/libgtk-4-1/copyright\">its copyright file</a>.",
        "Data Provider",
        "Data licensed under the <a href=\"file:///usr/share/common-licenses/CC-BY-4.0\">Creative Commons Attribution 4.0</a>.",
    ] {
        assert!(
            shown.iter().any(|label| label.contains(expected)),
            "{expected:?} is not in {shown:#?}"
        );
    }
    // Every library's copyright file is where the notice points: the
    // toolkit's, and each that an app of atomos's table links.
    for library in program::TOOLKIT.iter().chain(&program::NAMES) {
        let file = about::copyright_file(library);
        assert!(
            Path::new(file.trim_start_matches("file://")).is_file(),
            "{file}"
        );
    }
    // And every source's licence is where its notice points.
    for source in PROGRAM.sources {
        let file = source.uri();
        assert!(
            Path::new(file.trim_start_matches("file://")).is_file(),
            "{file}"
        );
    }
    assert!(dialog.close());
    window.destroy();
}

/// The text of every label under `root`, as it is written: markup where it
/// has any.
fn labels(root: &gtk::Widget) -> Vec<String> {
    let mut found = Vec::new();
    let mut child = root.first_child();
    while let Some(widget) = child {
        if let Some(label) = widget.downcast_ref::<gtk::Label>() {
            found.push(label.label().to_string());
        }
        found.extend(labels(&widget));
        child = widget.next_sibling();
    }
    found
}

fn licences() {
    let all = [
        (
            Licence::Gpl2OrLater,
            "GPL-2.0-or-later",
            "GPL-2",
            "GNU General Public License, version 2 or later",
        ),
        (
            Licence::Gpl3OrLater,
            "GPL-3.0-or-later",
            "GPL-3",
            "GNU General Public License, version 3 or later",
        ),
        (
            Licence::Lgpl2OrLater,
            "LGPL-2.0-or-later",
            "LGPL-2",
            "GNU Library General Public License, version 2 or later",
        ),
        (
            Licence::Lgpl21OrLater,
            "LGPL-2.1-or-later",
            "LGPL-2.1",
            "GNU Lesser General Public License, version 2.1 or later",
        ),
        (
            Licence::Lgpl3OrLater,
            "LGPL-3.0-or-later",
            "LGPL-3",
            "GNU Lesser General Public License, version 3 or later",
        ),
        (
            Licence::Apache20,
            "Apache-2.0",
            "Apache-2.0",
            "Apache License, Version 2.0",
        ),
    ];
    for (licence, spdx, file, name) in all {
        assert_eq!(licence.spdx(), spdx);
        assert_eq!(licence.file(), file);
        assert_eq!(licence.name().identifier, name);
        assert_eq!(
            licence.uri(),
            format!("file:///usr/share/common-licenses/{file}")
        );
        // Debian's base-files installs every one of them.
        assert!(
            Path::new(program::COMMON_LICENCES).join(file).is_file(),
            "{file}"
        );
        assert!(translation::MESSAGES.contains(&licence.name()), "{name}");
    }
}

fn about_translated() {
    let german = translations::compiled(
        &fixture("translation").join("de.po"),
        PROGRAM.domain,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    translation::bind(PROGRAM.domain, german.path())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let about = atomos_desktop_kit::about::dialog(&PROGRAM);
    let read = (
        about.application_name(),
        about.comments(),
        about.translator_credits(),
    );
    // Bound back to where the image keeps it -- no catalogue there -- so
    // that the tests after this one read English.
    translation::bind(PROGRAM.domain, Path::new(program::LOCALE_DIRECTORY))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        (read.0.as_str(), read.1.as_str(), read.2.as_str()),
        (
            "Kit-Test",
            "Testet den Bausatz\n\nTeil des atomos-Desktops.",
            "Die \u{dc}bersetzer"
        )
    );
}

fn shortcuts_dialog() {
    let application = registered();
    let window = window(&application);
    let dialog = shown(&application, &window, "shortcuts");
    assert_eq!(dialog.title(), "Keyboard Shortcuts");
    let tree = accessibility::tree(&dialog);
    accessibility::compare(&tree, &golden("shortcuts", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for key in [
        "Ctrl+?", "F1", "F10", "Ctrl+,", "Ctrl+W", "Ctrl+Q", "Ctrl+Z",
    ] {
        assert!(tree.contains(&format!("\"{key}\"")), "{key} in {tree}");
    }
    assert!(
        !tree.contains("No keys") && !tree.contains("Unreadable keys"),
        "{tree}"
    );
    assert_eq!(accessibility::unnamed(&dialog), Vec::<String>::new());
    // A dialog is drawn as part of its window, over the window dimmed.
    let drawn =
        picture::rendered(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    picture::compare(&drawn, &golden("shortcuts", "dialog.png"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(dialog.close());
    window.destroy();
}

/// A heading and a row are plain text, shown as written, whatever
/// characters markup would read otherwise -- `&` and `<` -- and nothing is
/// warned of (an `AdwPreferencesGroup`'s title and an `AdwActionRow`'s are
/// markup unless the kit says otherwise).
fn shortcuts_written() {
    let application = registered();
    // What was logged before is another step's.
    let _ = warnings::taken();
    let heading = "Windows & <Tabs>";
    let row = "Open & <Close>";
    let sections = [shortcuts::Section {
        title: heading.to_owned(),
        items: vec![shortcuts::Item {
            title: row.to_owned(),
            keys: shortcuts::Keys::Written(vec!["<Control>t".to_owned()]),
        }],
    }];
    let window = window(&application);
    let dialog = shortcuts::dialog("Keys", &sections, &application);
    // A dialog builds what it shows as it is presented.
    dialog.present(Some(&window));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut texts = Vec::new();
    let mut unseen: Vec<gtk::Widget> = vec![dialog.clone().upcast()];
    while let Some(widget) = unseen.pop() {
        if let Some(label) = widget.downcast_ref::<gtk::Label>() {
            texts.push(label.text().to_string());
        }
        let mut child = widget.first_child();
        while let Some(next) = child {
            child = next.next_sibling();
            unseen.push(next);
        }
    }
    assert!(texts.iter().any(|text| text == heading), "{texts:?}");
    assert!(texts.iter().any(|text| text == row), "{texts:?}");
    assert_eq!(warnings::taken(), Vec::<String>::new());
    assert!(dialog.close());
    window.destroy();
}

fn stylesheets() {
    let _application = registered();
    let label = gtk::Label::builder()
        .label("styled")
        .css_classes(["kit-test"])
        .build();
    let window = gtk::Window::builder().child(&label).build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let colour = label.color();
    assert_eq!(
        (colour.red(), colour.green(), colour.blue()),
        (1.0, 0.0, 0.0)
    );
    let key = gtk::Label::builder()
        .label("Ctrl")
        .css_classes(["keycap"])
        .build();
    window.set_child(Some(&key));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        key.height() >= 25,
        "a key cap is at least 25 pixels high: {}",
        key.height()
    );
    window.destroy();
}

fn settings_opened() {
    let opened = settings::open(atomos_namespace::name!("KitTest"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(opened.int("accuracy"), 9);
    opened.set_int("accuracy", 12).unwrap_or_else(|error| {
        panic!(
            "the accuracy could not be set: {}",
            atomos_error::said(&error)
        )
    });
    assert_eq!(opened.int("accuracy"), 12);
    assert!(!opened.boolean("show-zeroes"));
    // At their defaults alone: a memory backend of their own, which holds
    // nothing of what was set above.
    let defaults = settings::open_at_defaults(atomos_namespace::name!("KitTest"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(defaults.int("accuracy"), 9);
    assert_eq!(
        settings::open_at_defaults(atomos_namespace::name!("Absent")).map(|_| ()),
        Err(settings::Error::Missing {
            schema: "de.ts13.atomos.Absent".to_owned()
        })
    );
    assert_eq!(
        settings::open(atomos_namespace::name!("Absent")).map(|_| ()),
        Err(settings::Error::Missing {
            schema: "de.ts13.atomos.Absent".to_owned()
        })
    );
    assert_eq!(
        settings::open(atomos_namespace::name!("KitTest", "Relocatable")).map(|_| ()),
        Err(settings::Error::Relocatable {
            schema: "de.ts13.atomos.KitTest.Relocatable".to_owned()
        })
    );
}

/// Every way the kit sets a command's label takes a [`Label`] and shows
/// it as the translation it is handed words it (R23.6): a dialog's
/// responses, a button, a file dialog's accepting button, a toast's and a
/// banner's button, a menu's entry and a submenu's.
fn labels_set() {
    let worded = |message: Message| format!("<{}>", message.identifier);
    let dialog = adw::AlertDialog::new(None, None);
    label::add_responses(
        &dialog,
        &[("keep", Label::new("_Keep")), ("drop", Label::new("_Drop"))],
        worded,
    );
    label::set_response_label(&dialog, "drop", Label::new("_Discard"), worded);
    assert_eq!(dialog.response_label("keep"), "<_Keep>");
    assert_eq!(dialog.response_label("drop"), "<_Discard>");
    let button = gtk::Button::new();
    label::set_button(&button, Label::new("_Open"), worded);
    assert_eq!(button.label().as_deref(), Some("<_Open>"));
    let chooser = gtk::FileDialog::new();
    label::set_accept_label(&chooser, Label::new("_Select"), worded);
    assert_eq!(chooser.accept_label().as_deref(), Some("<_Select>"));
    let toast = adw::Toast::new("Done");
    label::set_toast_button(&toast, Label::new("_Undo"), worded);
    assert_eq!(toast.button_label().as_deref(), Some("<_Undo>"));
    let banner = adw::Banner::new("Large");
    label::set_banner_button(&banner, Label::new("_Show"), worded);
    assert_eq!(banner.button_label().as_deref(), Some("<_Show>"));
    let menu = gio::Menu::new();
    label::append_entry(&menu, Label::new("_New"), "app.new", worded);
    let submenu = gio::Menu::new();
    label::append_submenu(&menu, Label::new("_Sort"), &submenu, worded);
    let attribute = |index: i32, name: &str| {
        menu.item_attribute_value(index, name, None)
            .and_then(|value| value.get::<String>())
    };
    assert_eq!(attribute(0, "label").as_deref(), Some("<_New>"));
    assert_eq!(attribute(0, "action").as_deref(), Some("app.new"));
    assert_eq!(attribute(1, "label").as_deref(), Some("<_Sort>"));
    assert_eq!(
        menu.item_link(1, "submenu").as_ref(),
        Some(submenu.upcast_ref::<gio::MenuModel>())
    );
}

fn messages() {
    let german = translations::compiled(
        &fixture("translation").join("de.po"),
        PROGRAM.domain,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    translation::bind(PROGRAM.domain, german.path())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let matches = Message {
        context: Some("search"),
        identifier: "%d match",
        plural: Some("%d matches"),
    };
    let hits = Message {
        context: Some("search"),
        identifier: "%d hit",
        plural: Some("%d hits"),
    };
    let read = [
        translation::text(PROGRAM.domain, "Open"),
        translation::in_context(PROGRAM.domain, "menu", "Open"),
        translation::text(PROGRAM.domain, "Not in the catalogue"),
        translation::plural(PROGRAM.domain, "%d result", "%d results", 1),
        translation::plural(PROGRAM.domain, "%d result", "%d results", 2),
        translation::message(PROGRAM.domain, &translation::MENU_HELP.message()),
        translation::message(PROGRAM.domain, &Message::in_context("menu", "Open")),
        translation::message(PROGRAM.domain, &Message::counted("%d result", "%d results")),
        translation::counted(PROGRAM.domain, &matches, 1),
        translation::counted(PROGRAM.domain, &matches, 2),
        translation::counted(PROGRAM.domain, &hits, 1),
        translation::counted(PROGRAM.domain, &hits, 2),
        translation::counted(PROGRAM.domain, &Message::new("Open"), 2),
    ];
    translation::bind(PROGRAM.domain, Path::new(program::LOCALE_DIRECTORY))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        read,
        [
            "Offen",
            "\u{d6}ffnen",
            "Not in the catalogue",
            "%d Ergebnis",
            "%d Ergebnisse",
            "_Hilfe",
            "\u{d6}ffnen",
            "%d Ergebnis",
            "%d Treffer",
            "%d Treffer insgesamt",
            "%d hit",
            "%d hits",
            "Offen",
        ]
    );
    // Every message with placeholders tells its translators what they are.
    for message in translation::MESSAGES {
        assert_eq!(
            translation::note(&message).is_some(),
            message.identifier.contains('%'),
            "{message:?}"
        );
    }
    assert_eq!(translation::text(PROGRAM.domain, "Open"), "Open");
}

/// Verifies: R9.5. Technique: error guessing -- a catalogue's
/// `Plural-Forms` mangled. Oracle: glibc's plural-exp.c, which takes the
/// Germanic rule where the field does not read.
///
/// The C library would say "%d Ergebnisse" for one: the counted messages
/// of a catalogue whose plural rule does not read are English, those
/// without a plural still translated, and the journal says why once for
/// the catalogue, at warning, however often a count is said.
fn unreadable_plural_rule() {
    const DOMAIN: &str = "atomos-kit-test-unreadable";
    let catalogue = atomos_gettext::read(
        "msgid \"\"\nmsgstr \"\"\n\"Content-Type: text/plain; charset=UTF-8\\n\"\n\"Language: de\\n\"\n\"Plural-Forms: nplurals=2; plural=n x;\\n\"\n\n\
         msgid \"Open\"\nmsgstr \"Offen\"\n\n\
         msgid \"%d result\"\nmsgid_plural \"%d results\"\nmsgstr[0] \"%d Ergebnis\"\nmsgstr[1] \"%d Ergebnisse\"\n"
            .as_bytes(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let german =
        translations::compiled_from(&catalogue, DOMAIN, Path::new(env!("CARGO_TARGET_TMPDIR")))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    translation::bind(DOMAIN, german.path())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let results = Message::counted("%d result", "%d results");
    let read = [
        translation::text(DOMAIN, "Open"),
        translation::counted(DOMAIN, &results, 1),
        translation::counted(DOMAIN, &results, 2),
        translation::message(DOMAIN, &results),
    ];
    translation::bind(PROGRAM.domain, Path::new(program::LOCALE_DIRECTORY))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(read, ["Offen", "%d result", "%d results", "%d result"]);
    let what = format!(
        "the plural rule of the catalogue of {DOMAIN} does not read, and its counted messages are said in English"
    );
    let entry = journal::awaited(Sought::Failure(&what));
    assert_eq!(
        entry.priority,
        Priority::Warning,
        "{}",
        journal::said(&entry)
    );
    assert!(
        entry.text.ends_with("does not read at byte 2"),
        "{}",
        journal::said(&entry)
    );
    assert_eq!(journal::count(Sought::Failure(&what)), 1, "said once");
}

fn refused_domain() {
    for domain in ["", "atomos\0kit"] {
        let error = translation::bind(domain, Path::new(program::LOCALE_DIRECTORY))
            .map(|()| "bound")
            .expect_err(domain);
        assert!(
            matches!(&error.source, atomos_textdomain::Error::Domain { domain: named } if named == domain),
            "{}",
            atomos_error::said(&error)
        );
    }
    let error = translation::bind(PROGRAM.domain, Path::new("/usr/share/\0locale"))
        .map(|()| "bound")
        .expect_err("a directory with a zero byte");
    assert!(
        matches!(error.source, atomos_textdomain::Error::Directory { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        atomos_error::said(&error),
        "the app's translations could not be bound: the directory \"/usr/share/\\0locale\" holds \
         a zero byte, which the C library cannot be told",
        "each name said once"
    );
}

fn compiled_schema() {
    atomos_desktop_testkit::compiled::schemas(
        &fixture("settings"),
        &fixture("settings"),
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")),
    );
}

/// A window of the test app whose header holds a primary menu showing
/// `menu`, under a toast overlay.
fn menu_window(application: &adw::Application, menu: &gio::Menu) -> adw::ApplicationWindow {
    let header = adw::HeaderBar::new();
    let button = gtk::MenuButton::builder()
        .icon_name("open-menu-symbolic")
        .tooltip_text("Main Menu")
        .primary(true)
        .menu_model(menu)
        .build();
    button.update_property(&[gtk::accessible::Property::Label("Main Menu")]);
    header.pack_end(&button);
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    let overlay = adw::ToastOverlay::new();
    overlay.set_child(Some(&view));
    adw::ApplicationWindow::builder()
        .application(application)
        .content(&overlay)
        .build()
}

/// The actions of `menu`'s last group.
fn last_group(menu: &gio::Menu) -> Vec<String> {
    let last = menu
        .item_link(menu.n_items() - 1, gio::MENU_LINK_SECTION)
        .unwrap_or_else(|| panic!("the menu's last item is no group"));
    (0..last.n_items())
        .map(|index| {
            last.item_attribute_value(index, gio::MENU_ATTRIBUTE_ACTION, None)
                .and_then(|action| action.get::<String>())
                .unwrap_or_default()
        })
        .collect()
}

fn menu_completed() {
    let application = registered();
    let menu = gio::Menu::new();
    let first = gio::Menu::new();
    label::append_entry(
        &first,
        Label::new("_New Window"),
        "app.new-window",
        |message| message.identifier.to_owned(),
    );
    menu.append_section(None, &first);
    // A window of the application has its menu completed before it is
    // first drawn.
    let window = menu_window(&application, &menu);
    assert_eq!(menu.n_items(), 1);
    // A view not shown yet has its own header and primary button, with the
    // one menu.
    let other = gtk::MenuButton::builder()
        .icon_name("open-menu-symbolic")
        .primary(true)
        .menu_model(&menu)
        .build();
    other.update_property(&[gtk::accessible::Property::Label("Main Menu")]);
    let footer = adw::HeaderBar::builder().visible(false).build();
    footer.pack_end(&other);
    window
        .content()
        .and_downcast::<adw::ToastOverlay>()
        .and_then(|overlay| overlay.child())
        .and_downcast::<adw::ToolbarView>()
        .unwrap_or_else(|| panic!("no toolbar view"))
        .add_bottom_bar(&footer);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Every primary button's toggle is labelled by its button: the one
    // shown, which the window's check holds, and the other's.
    assert_eq!(accessibility::unnamed(&window), Vec::<String>::new());
    let toggle = other
        .first_child()
        .and_downcast::<gtk::ToggleButton>()
        .unwrap_or_else(|| panic!("the menu button holds no toggle first"));
    assert!(gtk::test_accessible_has_relation(
        &toggle,
        gtk::AccessibleRelation::LabelledBy
    ));
    assert_eq!(
        last_group(&menu),
        ["app.preferences", "app.shortcuts", "app.help", "app.about"]
    );
    assert_eq!(
        atomos_desktop_testkit::menu::violations(&window),
        Vec::<String>::new()
    );
    // The kit's own commands are labelled as every app's (R23.6): the
    // standard group's entries here, and what its templates declare.
    assert_eq!(
        atomos_desktop_testkit::label::violations(&window),
        Vec::<String>::new()
    );
    assert_eq!(
        atomos_desktop_testkit::label::declared(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("data/ui")
        ),
        Vec::<String>::new()
    );
    let standard = menu::standard(&PLAIN);
    let labelled: Vec<String> = (0..standard.n_items())
        .map(|index| {
            standard
                .item_attribute_value(index, gio::MENU_ATTRIBUTE_LABEL, None)
                .and_then(|label| label.get::<String>())
                .unwrap_or_default()
        })
        .collect();
    assert_eq!(
        labelled,
        ["_Keyboard Shortcuts", "_Help", "_About Kit Test"]
    );
    window.destroy();
}

fn menu_under_overview() {
    let application = registered();
    let menu = gio::Menu::new();
    let first = gio::Menu::new();
    label::append_entry(
        &first,
        Label::new("_New Window"),
        "app.new-window",
        |message| message.identifier.to_owned(),
    );
    menu.append_section(None, &first);
    let window = menu_window(&application, &menu);
    let content = window
        .content()
        .unwrap_or_else(|| panic!("the window has no content"));
    let tabs = adw::TabView::new();
    let overview = adw::TabOverview::builder().view(&tabs).build();
    // The overview's own primary button stands before the window's in a
    // breadth-first search; its menu is another than the window's.
    let own = gio::Menu::new();
    overview.set_secondary_menu(Some(&own));
    window.set_content(Some(&overview));
    overview.set_child(Some(&content));
    let found = menu::primary(&window).unwrap_or_else(|| panic!("no primary menu"));
    assert!(!menu::in_tab_overview(&found));
    assert_eq!(found.menu_model(), Some(menu.clone().upcast()));
    assert!(
        atomos_desktop_testkit::menu::violations(&window)
            .contains(&"the tab overview shows a menu other than the primary menu".to_owned())
    );
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        last_group(&menu),
        ["app.preferences", "app.shortcuts", "app.help", "app.about"]
    );
    assert_eq!(own.n_items(), 0, "the overview's menu was completed");
    // Its button, which libadwaita gives no words, and the button's toggle
    // are labelled by the window's primary menu button: the check, run on
    // the button the open overview shows, finds each labelled (GTK tells a
    // test that a relation is set, not to what). An overview opens on a
    // view with a page.
    tabs.append(&adw::Bin::new());
    overview.set_open(true);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let buttons = overview_buttons(window.upcast_ref());
    assert!(!buttons.is_empty(), "the overview holds no primary button");
    for button in buttons {
        assert!(
            button.is_mapped(),
            "the open overview does not show its primary button"
        );
        assert_eq!(accessibility::unnamed(&button), Vec::<String>::new());
    }
    window.destroy();
}

/// The tab overviews' own primary buttons under `root`.
fn overview_buttons(root: &gtk::Widget) -> Vec<gtk::MenuButton> {
    let mut found = Vec::new();
    let mut child = root.first_child();
    while let Some(widget) = child {
        found.extend(
            widget
                .downcast_ref::<gtk::MenuButton>()
                .filter(|button| button.is_primary() && menu::in_tab_overview(button))
                .cloned(),
        );
        found.extend(overview_buttons(&widget));
        child = widget.next_sibling();
    }
    found
}

fn menu_in_popover() {
    let application = registered();
    let window = menu_window(&application, &gio::Menu::new());
    let button = menu::primary(&window).unwrap_or_else(|| panic!("no primary menu"));
    let menu = gio::Menu::new();
    button.set_popover(Some(&gtk::PopoverMenu::from_model(Some(&menu))));
    assert_eq!(button.menu_model(), None);
    assert_eq!(menu::model(&button), Some(menu.clone().upcast()));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        last_group(&menu),
        ["app.preferences", "app.shortcuts", "app.help", "app.about"]
    );
    // A popover that is no menu shows none.
    button.set_popover(Some(&gtk::Popover::new()));
    assert_eq!(menu::model(&button), None);
    window.destroy();
}

fn menu_edges() {
    let application = registered();
    let menu = gio::Menu::new();
    let window = menu_window(&application, &menu);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Once is enough: a menu that ends with About is left as it is.
    let items = menu.n_items();
    assert_eq!(items, 1);
    menu::complete(&window, &PROGRAM);
    assert_eq!(menu.n_items(), items);
    // A menu whose last item is no group, or an empty group, is completed.
    for last in ["item", "empty group"] {
        let other = gio::Menu::new();
        if last == "item" {
            label::append_entry(&other, Label::new("_Loose"), "app.loose", |message| {
                message.identifier.to_owned()
            });
        } else {
            other.append_section(None, &gio::Menu::new());
        }
        let button = menu::primary(&window).unwrap_or_else(|| panic!("no primary menu"));
        button.set_menu_model(Some(&other));
        menu::complete(&window, &PROGRAM);
        assert_eq!(
            last_group(&other),
            ["app.preferences", "app.shortcuts", "app.help", "app.about"],
            "{last}"
        );
    }
    window.destroy();
    // A window without a primary menu, or with one without a menu, is left
    // as it is.
    let plain = adw::ApplicationWindow::builder()
        .application(&application)
        .build();
    assert_eq!(menu::primary(&plain), None);
    menu::complete(&plain, &PROGRAM);
    plain.set_content(Some(&gtk::MenuButton::builder().primary(true).build()));
    menu::complete(&plain, &PROGRAM);
    plain.destroy();
}

/// The toasts `window` shows, by their titles.
fn toasted(window: &impl IsA<gtk::Widget>, title: &str) -> bool {
    labels(window.upcast_ref())
        .iter()
        .any(|label| label == title)
}

fn help_missing() {
    let application = registered();
    let window = menu_window(&application, &gio::Menu::new());
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let page = help::page(&fixture("help/absent"), &PROGRAM);
    assert_eq!(page, fixture("help/absent/desktop/kit-test.html"));
    glib::MainContext::default().block_on(help::said(
        Some(window.clone().upcast()),
        &PROGRAM,
        page,
    ));
    if let Err(missed) = waited(LIVENESS, || toasted(&window, "The manual is not installed")) {
        panic!(
            "the manual's absence toasted {}: {:#?}",
            atomos_error::said(&missed),
            labels(window.upcast_ref())
        );
    }
    unshown_help("is not installed");
    window.destroy();
    // Without a window, the journal alone says it.
    glib::MainContext::default().block_on(help::said(
        None,
        &PROGRAM,
        help::page(&fixture("help/absent"), &PROGRAM),
    ));
    unshown_help("is not installed");
}

/// Waits for the journal's entry of a manual's page not shown, at
/// warning, whose cause after the page's name `cause` begins.
#[track_caller]
fn unshown_help(cause: &str) {
    let entry = journal::awaited(Sought::Failure("help"));
    assert_eq!(entry.priority, Priority::Warning);
    let page = entry
        .text
        .strip_prefix("help: the manual's page ")
        .unwrap_or_else(|| panic!("the entry names the page: {}", journal::said(&entry)));
    assert!(
        page.contains(&format!(" {cause}: ")),
        "{}",
        journal::said(&entry)
    );
}

fn help_unopened() {
    let application = registered();
    let window = menu_window(&application, &gio::Menu::new());
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let page = help::page(&fixture("help/manual"), &PROGRAM);
    let opened =
        glib::MainContext::default().block_on(help::opened(Some(window.upcast_ref()), &page));
    let error = opened
        .map(|()| "opened")
        .expect_err("the browser cannot start");
    assert_eq!(error.message(), translation::MANUAL_UNOPENED);
    assert!(
        atomos_error::said(&error).starts_with("the manual's page file://"),
        "{}",
        atomos_error::said(&error)
    );
    glib::MainContext::default().block_on(help::said(
        Some(window.clone().upcast()),
        &PROGRAM,
        page,
    ));
    until_undrained("the manual's failure toasted", || {
        toasted(&window, "The manual could not be opened")
    });
    unshown_help("could not be opened");
    window.destroy();
}

fn help_installed() {
    let application = registered();
    let window = menu_window(&application, &gio::Menu::new());
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        help::page(Path::new(help::DIRECTORY), &PROGRAM),
        Path::new("/usr/share/doc/atomos/html/desktop/kit-test.html")
    );
    // The machine the tests run on has no manual of the test app: F1 looks
    // where an image installs it, and says that it is not there.
    window.present();
    application.activate_action("help", None);
    until_undrained("the manual's absence toasted", || {
        toasted(&window, "The manual is not installed")
    });
    window.destroy();
}

fn toastless() {
    let window = gtk::Window::new();
    assert!(!toast::show(&window, "nowhere"));
    let overlay = adw::ToastOverlay::new();
    window.set_child(Some(&overlay));
    // Text, never markup: an ampersand is shown as it is.
    assert!(toast::show(&window, "Tom & Jerry <here>"));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    if let Err(missed) = waited(LIVENESS, || toasted(&window, "Tom & Jerry <here>")) {
        panic!(
            "the toast {}: {:#?}",
            atomos_error::said(&missed),
            labels(window.upcast_ref())
        );
    }
    window.destroy();
}

fn preferences_shown() {
    let application = registered();
    for window in application.windows() {
        window.destroy();
    }
    // With no window, there is nothing to show them over.
    application.activate_action("preferences", None);
    let window = window(&application);
    let dialog = shown(&application, &window, "preferences");
    assert!(
        dialog.is::<adw::PreferencesDialog>(),
        "{}",
        dialog.type_().name()
    );
    assert!(dialog.close());
    window.destroy();
}

fn quitting() {
    let application = registered();
    let closed = window(&application);
    // Dialogs over a window, one over the other, go with it.
    adw::AlertDialog::new(Some("Below"), None).present(Some(&closed));
    adw::AlertDialog::new(Some("Above"), None).present(Some(&closed));
    let refusing = window(&application);
    refusing.connect_close_request(|_| glib::Propagation::Stop);
    // A plain GTK window, with no dialogs of libadwaita's, is closed too.
    let plain = gtk::Window::builder().application(&application).build();
    picture::presented(&plain).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    application.activate_action("quit", None);
    assert!(!closed.is_visible());
    assert_eq!(closed.dialogs().n_items(), 0);
    assert!(!plain.is_visible());
    // A window that refuses to close keeps itself, and the application.
    assert!(refusing.is_visible());
    refusing.destroy();
}

/// Verifies: M22.426, R22.11. Technique: example, an app's window and a
/// plain GTK window of it. Oracle: the window's own list of controllers.
/// That the controller stops GTK's own motion is the compositor's test
/// `a_page_whose_values_change_under_a_resting_pointer_shows_no_scrollbar`,
/// which has a pointer to rest.
fn motion_stopped() {
    let application = registered();
    let shown = window(&application);
    let plain = gtk::Window::builder().application(&application).build();
    for window in [shown.upcast_ref::<gtk::Window>(), &plain] {
        let stoppers: Vec<gtk::PropagationPhase> = window
            .observe_controllers()
            .iter::<glib::Object>()
            .flatten()
            .filter_map(|object| object.downcast::<gtk::EventController>().ok())
            .filter(|controller| controller.name().as_deref() == Some(pointer::CONTROLLER))
            .map(|controller| controller.propagation_phase())
            .collect();
        assert_eq!(stoppers, [gtk::PropagationPhase::Capture]);
    }
    shown.destroy();
    plain.destroy();
}

fn window_remembered() {
    let settings = settings::open(atomos_namespace::name!("KitTest"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let first = gtk::Window::builder()
        .default_width(400)
        .default_height(300)
        .build();
    window_state::remember(&first, &settings)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Never written, the window keeps its own size.
    assert_eq!(first.default_size(), (400, 300));
    first.set_default_size(520, 410);
    picture::presented(&first).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    first.close();
    assert_eq!(
        (
            settings.int(window_state::WIDTH),
            settings.int(window_state::HEIGHT),
            settings.boolean(window_state::MAXIMIZED)
        ),
        (520, 410, false)
    );
    settings
        .set_boolean(window_state::MAXIMIZED, true)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let second = gtk::Window::new();
    window_state::remember(&second, &settings)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(second.default_size(), (520, 410));
    picture::presented(&second).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    until_undrained("a window remembered maximised maximised", || {
        second.is_maximized()
    });
    second.destroy();
    for key in [
        window_state::WIDTH,
        window_state::HEIGHT,
        window_state::MAXIMIZED,
    ] {
        settings.reset(key);
    }
}

fn window_unremembered() {
    let settings = gio::Settings::with_path(
        "de.ts13.atomos.KitTest.Relocatable",
        "/de/ts13/atomos/KitTest/Relocatable/",
    );
    let window = gtk::Window::new();
    let error = window_state::remember(&window, &settings)
        .map(|()| "remembered")
        .expect_err("the schema has no window keys");
    assert_eq!(
        atomos_error::said(&error),
        "the settings schema de.ts13.atomos.KitTest.Relocatable has no key window-width, which a window's state is kept in"
    );
    window.destroy();
}

/// The tests of the one order of names a list's sorter keeps.
fn order_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_list_s_sorter_of_names_orders_in_the_desktop_s_one_order",
            names_sorted,
        ),
        Test::ignored(
            "a_sort_of_many_names_by_each_sorter",
            "a measurement: run it with --ignored when measurement 0393 is taken again, alone, in a release build",
            names_sorted_measured,
        ),
    ]
}

/// Verifies: R23.4. Technique: partition. Oracle: specification (the one
/// order of names, decision 0205: numbers by value, accents and case after
/// the letters, lower case first); an item without a text as an empty one.
fn names_sorted() {
    let store = gio::ListStore::new::<glib::Object>();
    for name in ["file10", "\u{C9}t\u{E9}", "file2", "ete", "Ete"] {
        store.append(&gtk::StringObject::new(name));
    }
    store.append(&glib::Object::new::<glib::Object>());
    let expression = gtk::ClosureExpression::with_callback(
        [] as [gtk::Expression; 0],
        |values: &[glib::Value]| {
            values
                .first()
                .and_then(|value| value.get::<gtk::StringObject>().ok())
                .map(|text| text.string().to_string())
        },
    );
    let sorted = gtk::SortListModel::new(Some(store), Some(order::names(expression)));
    let names: Vec<String> = (0..sorted.n_items())
        .filter_map(|index| sorted.item(index))
        .map(|item| {
            item.downcast_ref::<gtk::StringObject>()
                .map_or_default(|text| text.string().to_string())
        })
        .collect();
    assert_eq!(
        names,
        ["", "ete", "Ete", "\u{C9}t\u{E9}", "file2", "file10"]
    );
    // A value of another type is no text: every item is alike, and the
    // list keeps the order it came in (GTK's sort is stable).
    let store = gio::ListStore::new::<gtk::StringObject>();
    for name in ["b", "a"] {
        store.append(&gtk::StringObject::new(name));
    }
    let sorted = gtk::SortListModel::new(
        Some(store),
        Some(order::names(gtk::ConstantExpression::new(7_u32))),
    );
    let names: Vec<String> = (0..sorted.n_items())
        .filter_map(|index| sorted.item(index).and_downcast::<gtk::StringObject>())
        .map(|text| text.string().to_string())
        .collect();
    assert_eq!(names, ["b", "a"]);
}

/// The distinct names of the files beneath `directory`, gathered into
/// `names`.
fn gathered(directory: &Path, names: &mut std::collections::BTreeSet<String>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            names.insert(name.to_owned());
        }
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            gathered(&entry.path(), names);
        }
    }
}

/// How long sorting a list of `names` by `sorter` takes: the shortest of
/// five sorts, in milliseconds.
fn sort_time(names: &[String], sorter: &gtk::Sorter) -> f64 {
    let store = gio::ListStore::new::<gtk::StringObject>();
    let objects: Vec<gtk::StringObject> = names
        .iter()
        .map(|name| gtk::StringObject::new(name))
        .collect();
    store.extend_from_slice(&objects);
    (0..5)
        .map(|_| {
            let started = std::time::Instant::now();
            let model = gtk::SortListModel::new(Some(store.clone()), Some(sorter.clone()));
            let elapsed = started.elapsed().as_secs_f64() * 1000.0;
            assert_eq!(model.n_items(), store.n_items());
            elapsed
        })
        .fold(f64::INFINITY, f64::min)
}

/// Measurement 0393: a list of the names beneath `/usr/share` and
/// `/usr/lib`, in an order of its own, sorted by GTK's string sorter as
/// the lists had it, by a sorter that compares the names in the one order,
/// and by the kit's sorter of names; each sorted list in the one order.
#[expect(
    clippy::print_stdout,
    reason = "a measurement's own lines, which the test harness shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn names_sorted_measured() {
    let mut gathered_names = std::collections::BTreeSet::new();
    for directory in ["/usr/share", "/usr/lib"] {
        gathered(Path::new(directory), &mut gathered_names);
    }
    let mut names: Vec<String> = gathered_names.into_iter().collect();
    // An order of its own, the same in every run: a Fisher-Yates shuffle
    // by a xorshift generator.
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for index in (1..names.len()).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let bound = u64::try_from(index + 1).unwrap_or(u64::MAX);
        let other = usize::try_from(state % bound).unwrap_or(0);
        names.swap(index, other);
    }
    let text = gtk::PropertyExpression::new(
        gtk::StringObject::static_type(),
        None::<&gtk::Expression>,
        "string",
    );
    let glib_sorter: gtk::Sorter = gtk::StringSorter::new(Some(text.clone())).upcast();
    let comparing = {
        let text = text.clone();
        gtk::CustomSorter::new(move |one, other| {
            let name = |item: &glib::Object| {
                text.evaluate(Some(item))
                    .and_then(|value| value.get::<Option<String>>().ok().flatten())
                    .unwrap_or_default()
            };
            atomos_matching::compare_names(&name(one), &name(other)).into()
        })
        .upcast::<gtk::Sorter>()
    };
    let kit = order::names(&text);
    println!("names {}", names.len());
    for count in [1_000, 50_000, names.len()] {
        let some = names.get(..count).unwrap_or(&names);
        println!(
            "{count} names: string sorter {:.1} ms, comparing sorter {:.1} ms, kit sorter {:.1} ms",
            sort_time(some, &glib_sorter),
            sort_time(some, &comparing),
            sort_time(some, &kit),
        );
    }
    // The kit's sorter keeps the one order.
    let store = gio::ListStore::new::<gtk::StringObject>();
    for name in &names {
        store.append(&gtk::StringObject::new(name));
    }
    let sorted = gtk::SortListModel::new(Some(store), Some(kit));
    let listed: Vec<String> = (0..sorted.n_items())
        .filter_map(|index| sorted.item(index).and_downcast::<gtk::StringObject>())
        .map(|text| text.string().to_string())
        .collect();
    names.sort_by(|one, other| atomos_matching::compare_names(one, other));
    assert_eq!(listed, names);
}

thread_local! {
    /// The app the tests launch and register, one per process as
    /// [`APPLICATION`], with what each of its starts was handed, in order.
    static LAUNCHED_APPLICATION: (adw::Application, Rc<RefCell<Vec<String>>>) = launchable();
}

/// An app of [`LAUNCHED`] that records what each of its starts was handed,
/// in order. `GApplication` reads a command line once in its life: a test
/// that launches it again makes another, which ends before it registers.
fn launchable() -> (adw::Application, Rc<RefCell<Vec<String>>>) {
    let application = program::application(
        &LAUNCHED,
        gio::ApplicationFlags::NON_UNIQUE | gio::ApplicationFlags::HANDLES_OPEN,
    );
    application.add_main_option(
        "refused",
        glib::Char::from(0),
        glib::OptionFlags::NONE,
        glib::OptionArg::None,
        "Ends the launch with 3",
        None,
    );
    let seen: Rc<RefCell<Vec<String>>> = Rc::default();
    program::connect_local_options(&application, {
        let seen = seen.clone();
        move |_, options, settings| {
            seen.borrow_mut()
                .push(format!("options {}", schema_of(settings)));
            if options.contains("refused") {
                ControlFlow::Break(glib::ExitCode::from(3))
            } else {
                ControlFlow::Continue(())
            }
        }
    });
    program::connect_startup(&application, {
        let seen = seen.clone();
        move |_, settings| {
            seen.borrow_mut()
                .push(format!("startup {}", schema_of(settings)));
        }
    });
    program::connect_activate(&application, {
        let seen = seen.clone();
        move |_, settings| {
            seen.borrow_mut()
                .push(format!("activate {}", schema_of(settings)));
        }
    });
    program::connect_open(&application, {
        let seen = seen.clone();
        move |_, settings, files, _| {
            let names: Vec<String> = files
                .iter()
                .filter_map(gio::File::basename)
                .map(|name| name.display().to_string())
                .collect();
            seen.borrow_mut()
                .push(format!("open {} {}", schema_of(settings), names.join(" ")));
        }
    });
    (application, seen)
}

/// The identifier of `settings`' schema.
fn schema_of(settings: &gio::Settings) -> String {
    settings.schema_id().map_or_else(String::new, String::from)
}

/// What `run` printed on the standard output and the standard error,
/// through GLib's print handlers, which the kit says a launch's words by.
fn printed(run: impl FnOnce() -> glib::ExitCode) -> (glib::ExitCode, String, String) {
    let output = Arc::new(Mutex::new(String::new()));
    let error = Arc::new(Mutex::new(String::new()));
    let written = |into: &Arc<Mutex<String>>| {
        let into = into.clone();
        move |text: &str| {
            if let Ok(mut into) = into.lock() {
                into.push_str(text);
            }
        }
    };
    glib::set_print_handler(written(&output));
    glib::set_printerr_handler(written(&error));
    let code = run();
    glib::unset_print_handler();
    glib::unset_printerr_handler();
    let taken = |from: &Arc<Mutex<String>>| {
        from.lock()
            .map_or_else(|_| String::new(), |text| text.clone())
    };
    (code, taken(&output), taken(&error))
}

fn launch_version() {
    let (application, seen) = launchable();
    let (code, output, error) =
        printed(|| application.run_with_args(&["atomos-kit-test", "--version"]));
    assert_eq!(code, glib::ExitCode::SUCCESS);
    // The one line of decision 0068, the program named by its domain.
    assert_eq!(
        output,
        format!("{}\n", atomos_version::Identity::of("atomos-kit-test"))
    );
    assert!(
        output.starts_with(&format!("atomos-kit-test {} (", atomos_version::VERSION)),
        "{output}"
    );
    assert_eq!(error, "");
    // The launch ended before the app's own options were read.
    assert_eq!(*seen.borrow(), Vec::<String>::new());
}

fn launch_uninstalled() {
    let application = program::application(&UNINSTALLED, gio::ApplicationFlags::NON_UNIQUE);
    let reached = Rc::new(Cell::new(false));
    program::connect_local_options(&application, {
        let reached = reached.clone();
        move |_, _, _| {
            reached.set(true);
            ControlFlow::Continue(())
        }
    });
    let (code, output, error) = printed(|| application.run_with_args(&["atomos-kit-test"]));
    assert_eq!(code, glib::ExitCode::FAILURE);
    assert_eq!(output, "");
    assert_eq!(
        error,
        "the settings schema de.ts13.atomos.KitTest.Uninstalled is not installed\n"
    );
    assert!(!reached.get(), "the app's own options were read");
    assert!(!application.is_registered());
    assert_eq!(program::settings(&application), None);
}

fn launch_settings() {
    // A start-up, an activation or an open before any launch opened the
    // settings serves nothing: an app of the kit's, registered, and never
    // launched.
    let unlaunched = program::application(
        &UNINSTALLED,
        gio::ApplicationFlags::NON_UNIQUE | gio::ApplicationFlags::HANDLES_OPEN,
    );
    let served: Rc<RefCell<Vec<String>>> = Rc::default();
    program::connect_activate(&unlaunched, {
        let served = served.clone();
        move |_, settings| served.borrow_mut().push(schema_of(settings))
    });
    program::connect_startup(&unlaunched, {
        let served = served.clone();
        move |_, settings| {
            served
                .borrow_mut()
                .push(format!("startup {}", schema_of(settings)));
        }
    });
    program::connect_open(&unlaunched, {
        let served = served.clone();
        move |_, settings, files, _| {
            served
                .borrow_mut()
                .push(format!("open {} {}", schema_of(settings), files.len()));
        }
    });
    unlaunched
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    unlaunched.activate();
    unlaunched.open(&[gio::File::for_path("asked.txt")], "");
    assert_eq!(*served.borrow(), Vec::<String>::new());
    // An application not of the kit's holds no settings it is given.
    let foreign = gtk::Application::new(
        Some("de.ts13.atomos.KitTest.Foreign"),
        gio::ApplicationFlags::NON_UNIQUE,
    );
    program::set_settings(&foreign, &launched_settings());
    assert_eq!(
        program::settings(&foreign).map(|settings| schema_of(&settings)),
        None
    );
    // Given settings, as a test gives them in place of a launch, the next
    // activation is handed them.
    program::set_settings(&unlaunched, &launched_settings());
    unlaunched.activate();
    assert_eq!(*served.borrow(), ["de.ts13.atomos.KitTest.Launched"]);
    // A launch the app's own options end, ends with their code, after the
    // settings were opened and handed to them.
    let launched = "de.ts13.atomos.KitTest.Launched";
    let (refused, seen) = launchable();
    assert_eq!(
        refused.run_with_args(&["atomos-kit-test", "--refused"]),
        glib::ExitCode::from(3)
    );
    assert_eq!(*seen.borrow(), [format!("options {launched}")]);
    // A launch opens the settings and hands them to the app's own options,
    // to its start-up, and then to the files it asks for.
    let (application, seen) = LAUNCHED_APPLICATION.with(Clone::clone);
    seen.borrow_mut().clear();
    assert_eq!(
        application.run_with_args(&["atomos-kit-test", "asked.txt"]),
        glib::ExitCode::SUCCESS
    );
    assert_eq!(
        *seen.borrow(),
        [
            format!("options {launched}"),
            format!("startup {launched}"),
            format!("open {launched} asked.txt"),
        ]
    );
    assert_eq!(
        program::settings(&application).map(|settings| schema_of(&settings)),
        Some(launched.to_owned())
    );
    // A command line is handed to the primary process with the settings,
    // and the launch ends with what it answers.
    let commanded = program::application(
        &COMMANDED,
        gio::ApplicationFlags::NON_UNIQUE | gio::ApplicationFlags::HANDLES_COMMAND_LINE,
    );
    let handed: Rc<RefCell<Vec<String>>> = Rc::default();
    program::connect_command_line(&commanded, {
        let handed = handed.clone();
        move |_, settings, line| {
            handed.borrow_mut().push(format!(
                "{} {:?}",
                schema_of(settings),
                line.arguments()
                    .iter()
                    .map(|argument| argument.to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
            ));
            glib::ExitCode::from(4)
        }
    });
    assert_eq!(
        commanded.run_with_args(&["atomos-kit-test", "word"]),
        glib::ExitCode::from(4)
    );
    assert_eq!(
        *handed.borrow(),
        ["de.ts13.atomos.KitTest.Commanded [\"atomos-kit-test\", \"word\"]"]
    );
}

/// The launched app's settings, on a memory backend of their own, so that
/// what a test writes is its own.
fn launched_settings() -> gio::Settings {
    let source = gio::SettingsSchemaSource::default()
        .unwrap_or_else(|| panic!("the fixture's schemas are not installed"));
    let schema = source
        .lookup(LAUNCHED.identifier.word(), true)
        .unwrap_or_else(|| panic!("no schema {}", LAUNCHED.identifier));
    gio::Settings::new_full(&schema, Some(&gio::memory_settings_backend_new()), None)
}

fn launch_window_state() {
    let (application, _) = LAUNCHED_APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let settings = launched_settings();
    let main = || {
        // A template's size is the window's before it joins the
        // application, as a template's is.
        adw::ApplicationWindow::builder()
            .default_width(400)
            .default_height(300)
            .application(&application)
            .build()
            .upcast::<gtk::Window>()
    };
    assert_eq!(
        reopening::reopened(&application, &settings, main),
        Vec::<String>::new()
    );
    // A window maximised when it closed opens maximised.
    let first = main();
    picture::presented(&first).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    first.maximize();
    until_undrained("the window was maximised", || first.is_maximized());
    first.close();
    first.destroy();
    assert!(settings.boolean(window_state::MAXIMIZED));
    let second = main();
    picture::presented(&second).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    until_undrained("a window closed maximised opens maximised", || {
        second.is_maximized()
    });
    second.destroy();
    // Settings without a window's keys -- the journal says so -- leave a
    // main window the size it was made with.
    program::set_settings(
        &application,
        &gio::Settings::with_path(
            "de.ts13.atomos.KitTest.Relocatable",
            "/de/ts13/atomos/KitTest/Relocatable/",
        ),
    );
    let unkept = main();
    assert_eq!(unkept.default_size(), (400, 300));
    unkept.destroy();
    program::set_settings(&application, &settings);
    // A window that is no main window -- a plain GTK window of the app's --
    // keeps the size it was made with.
    let plain = gtk::Window::builder()
        .application(&application)
        .default_width(321)
        .default_height(234)
        .build();
    assert_eq!(plain.default_size(), (321, 234));
    plain.destroy();
    // An app whose main window the kit does not see -- here a plain GTK
    // window -- breaks R23.13, and the test kit says how.
    settings.reset(window_state::WIDTH);
    settings.reset(window_state::HEIGHT);
    let unseen = || {
        gtk::Window::builder()
            .application(&application)
            .default_width(400)
            .default_height(300)
            .build()
    };
    assert_eq!(
        reopening::reopened(&application, &settings, unseen),
        [
            "the window closed at (731, 517) left (-1, -1) in the settings",
            "the window opened after one closed at (731, 517) opens at (400, 300)",
        ]
    );
}

fn session_window_state() {
    // The app of sessions' windows keep the size they are made with; and
    // closing one writes nothing, the settings keep theirs.
    let application = program::application(&SESSIONED, gio::ApplicationFlags::NON_UNIQUE);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let settings = launched_settings();
    settings
        .set_int(window_state::WIDTH, 700)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    settings
        .set_int(window_state::HEIGHT, 500)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    program::set_settings(&application, &settings);
    let window = adw::ApplicationWindow::builder()
        .application(&application)
        .default_width(400)
        .default_height(300)
        .build();
    assert_eq!(window.default_size(), (400, 300));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    window.set_default_size(410, 310);
    window.close();
    window.destroy();
    assert_eq!(
        (
            settings.int(window_state::WIDTH),
            settings.int(window_state::HEIGHT)
        ),
        (700, 500)
    );
}

/// The titles and keys of `rows`, in English.
fn rows_of(
    rows: &[Shortcut],
) -> Vec<(
    &'static str,
    &'static str,
    Option<&'static str>,
    Vec<&'static str>,
)> {
    rows.iter()
        .map(|row| {
            (
                row.section.identifier,
                row.title.message().identifier,
                row.action,
                row.keys.to_vec(),
            )
        })
        .collect()
}

fn common_rows() {
    // Each common action once, in the kit's words, in the General section
    // the app's own general rows join; F10 written out.
    assert_eq!(
        rows_of(&shortcuts::common(&PROGRAM)),
        [
            (
                "General",
                "Keyboard Shortcuts",
                Some("app.shortcuts"),
                vec!["<Control>question"]
            ),
            (
                "General",
                "Search Commands",
                Some("app.commands"),
                vec!["<Shift><Control>p"]
            ),
            ("General", "Show Help", Some("app.help"), vec!["F1"]),
            ("General", "Main Menu", None, vec!["F10"]),
            (
                "General",
                "Show Preferences",
                Some("app.preferences"),
                vec!["<Control>comma"]
            ),
            (
                "General",
                "Close Window",
                Some("window.close"),
                vec!["<Control>w"]
            ),
            ("General", "Quit", Some("app.quit"), vec!["<Control>q"]),
        ]
    );
    // No preferences, no row; a tab's close says so; a terminal's keys.
    assert_eq!(
        rows_of(&shortcuts::common(&PLAIN))
            .iter()
            .map(|row| row.1)
            .collect::<Vec<_>>(),
        [
            "Keyboard Shortcuts",
            "Search Commands",
            "Show Help",
            "Main Menu",
            "Close Window",
            "Quit"
        ]
    );
    assert_eq!(
        rows_of(&shortcuts::common(&TERMINAL))[5..],
        [
            (
                "General",
                "Close Tab",
                Some("win.close-tab"),
                vec!["<Shift><Control>w"]
            ),
            (
                "General",
                "Quit",
                Some("app.quit"),
                vec!["<Shift><Control>q"]
            ),
        ]
    );
    assert_eq!(
        rows_of(&shortcuts::common(&TERMINAL))[2],
        (
            "General",
            "Show Help",
            Some("app.help"),
            vec!["<Control>F1"]
        )
    );
    // The whole table: the common rows, then the app's own; the dialog's
    // first section holds both the common rows and the app's general one.
    let whole = shortcuts::table(&PROGRAM);
    assert_eq!(rows_of(&whole[..7]), rows_of(&shortcuts::common(&PROGRAM)));
    assert_eq!(rows_of(&whole[7..]), rows_of(&KEYS));
    let sections = shortcuts::sections(PROGRAM.domain, &whole);
    assert_eq!(
        sections
            .iter()
            .map(|section| (section.title.as_str(), section.items.len()))
            .collect::<Vec<_>>(),
        [("General", 8), ("Nothing", 2)]
    );
    // Every common message is the kit's, which every app's template lists.
    for row in shortcuts::common(&PROGRAM) {
        assert!(
            translation::MESSAGES.contains(&row.title.message()),
            "{:?}",
            row.title
        );
        assert!(
            translation::MESSAGES.contains(&row.section),
            "{:?}",
            row.section
        );
    }
}

fn widget_rows() {
    // A row of a widget's class holds its parts, and says the application
    // holds no accelerator for it; an application's row says its action.
    let bound = Shortcut::bound(
        NOTHING,
        Label::new("Duplicate the line"),
        "view",
        "view.duplicate-line",
        &["<Control>d"],
    );
    assert_eq!(bound.section, NOTHING);
    assert_eq!(bound.title, Label::new("Duplicate the line"));
    assert_eq!(bound.scope, shortcuts::Scope::Widget("view"));
    assert_eq!(bound.action, Some("view.duplicate-line"));
    assert_eq!(bound.keys, &["<Control>d"]);
    assert_eq!(bound.accelerated(), None);
    let undo = Shortcut::action(NOTHING, Label::new("Undo"), "win.undo", &["<Control>z"]);
    assert_eq!(undo.scope, shortcuts::Scope::Application);
    assert_eq!(undo.accelerated(), Some("win.undo"));
    let escape = Shortcut::focused(NOTHING, Label::new("Leave"), &["Escape"]);
    assert_eq!(escape.scope, shortcuts::Scope::Built);
    assert_eq!(escape.accelerated(), None);
    // The kit sets the application's row as accelerators, and the widget's
    // row as none: the class binds it, where the focus is inside it.
    let application = gtk::Application::new(
        Some("de.ts13.atomos.KitTest.Scoped"),
        gio::ApplicationFlags::NON_UNIQUE,
    );
    shortcuts::set(&application, &[undo, bound, escape]);
    assert_eq!(application.accels_for_action("win.undo"), ["<Control>z"]);
    assert_eq!(
        application.accels_for_action("view.duplicate-line"),
        Vec::<glib::GString>::new()
    );
    // The dialog shows the application's keys for its row, and the keys as
    // written for the widget's and the built one.
    let sections = shortcuts::sections(PROGRAM.domain, &[undo, bound, escape]);
    assert_eq!(
        sections[0]
            .items
            .iter()
            .map(|item| item.keys.clone())
            .collect::<Vec<_>>(),
        [
            shortcuts::Keys::Action("win.undo".to_owned()),
            shortcuts::Keys::Written(vec!["<Control>d".to_owned()]),
            shortcuts::Keys::Written(vec!["Escape".to_owned()]),
        ]
    );
    assert_eq!(
        shortcuts::labels(&sections[0].items[1], &application),
        ["Ctrl+D"]
    );
}

fn setting_action() {
    let application = registered();
    let opened = settings::open(atomos_namespace::name!("KitTest"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for key in ["show-zeroes", "accuracy"] {
        opened.reset(key);
    }
    let window = adw::ApplicationWindow::builder()
        .application(&application)
        .build();
    let zeroes = settings::action(&window, &opened, "show-zeroes");
    let accuracy = settings::action(&window, &opened, "accuracy");
    // Each is the window's, under its key's name, its state the key's.
    assert!(window.lookup_action("show-zeroes").is_some());
    assert_eq!(zeroes.state(), Some(false.to_variant()));
    assert_eq!(zeroes.parameter_type(), None);
    assert_eq!(accuracy.state(), Some(9.to_variant()));
    assert_eq!(
        accuracy.parameter_type().as_deref(),
        Some(glib::VariantTy::INT32)
    );
    // A boolean's activation turns it; another's sets the parameter; a
    // change of state writes the key; a key written elsewhere is followed.
    zeroes.activate(None);
    assert!(opened.boolean("show-zeroes"));
    assert_eq!(zeroes.state(), Some(true.to_variant()));
    accuracy.activate(Some(&15.to_variant()));
    assert_eq!(opened.int("accuracy"), 15);
    assert_eq!(accuracy.state(), Some(15.to_variant()));
    zeroes.change_state(&false.to_variant());
    assert!(!opened.boolean("show-zeroes"));
    opened
        .set_int("accuracy", 20)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(accuracy.state(), Some(20.to_variant()));
    // Enabled while the key can be written, as every key of a memory
    // backend can.
    assert!(opened.is_writable("accuracy"));
    assert!(accuracy.is_enabled());
    // The window gone -- destroyed and let go, so disposed -- the key
    // changes on, and the action keeps the state it had when its window
    // went (camerafeatures' M22.181 crash).
    window.destroy();
    drop(window);
    opened
        .set_int("accuracy", 30)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(accuracy.state(), Some(20.to_variant()));
    assert_eq!(opened.int("accuracy"), 30);
    for key in ["show-zeroes", "accuracy"] {
        opened.reset(key);
    }
}
