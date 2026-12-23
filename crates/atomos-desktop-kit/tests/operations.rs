// SPDX-License-Identifier: Apache-2.0

//! The operations of an app and their indicator on a headless display
//! (the desktop's rulebook, R23.5): when an operation shows and leaves,
//! what it says, its Cancel, the application held and the session's end
//! and sleep held off in the session while work that writes runs, the one notification of work that ended with no window open, the
//! indicator in a header bar and at a sidebar's bottom, as a person and a
//! screen reader meet it, the aggregate weighted by bytes and told to the
//! dock, and the question closing the last window asks while work writes
//! (decision 0209).
//!
//! The session manager and the notification server are the test kit's
//! fakes on the display's own session bus (`session::Services`).

mod common;
#[path = "common/language.rs"]
mod language;
#[path = "common/line.rs"]
mod line;
#[path = "common/pictures.rs"]
mod pictures;
#[path = "common/widgets.rs"]
mod widgets;

use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

use adw::prelude::*;
use atomos_desktop_kit::empty_state::{EmptyState, Kind};
use atomos_desktop_kit::inhibit::Reason;
use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::operations::{
    DELAY, Indicator, LINGER, Operation, Operations, Placement, Scope, State, closing, launcher,
};
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program, WindowState};
use atomos_desktop_kit::translation;
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::session::{Inhibition, Services};
use atomos_desktop_testkit::wait::{ran_for, until_undrained};
use atomos_desktop_testkit::{accessibility, layout, picture, translations};

use common::fixture;
use pictures::golden;
use widgets::descendants;

/// The program the tests make an app of.
static PROGRAM: Program = Program {
    identifier: "de.ts13.atomos.KitTest.Operations",
    name: "Operations Test",
    summary: "Tests the operations",
    about: Label::new("_About Operations Test"),
    domain: "atomos-kit-operations-test",
    stylesheet: "",
    licence: Licence::Apache20,
    origin: Origin {
        project: "Upstream",
        version: "1.0",
        copyright: "Copyright The Upstream Authors",
        authors: &["An Author"],
        licence: Licence::Gpl2OrLater,
    },
    sources: &[],
    manual: "desktop/operations-test",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &[],
    keyboard: Keyboard::Application,
    window_state: WindowState::Settings,
    command_line: &line::LINE,
};

fn main() -> ExitCode {
    let tests = vec![
        Test::new(
            "an_operation_shows_after_a_second_and_leaves_after_it_ends",
            shown_and_left,
        ),
        Test::new("work_under_a_second_is_never_shown", never_shown),
        Test::new(
            "progress_and_status_are_said_while_it_runs_and_not_after",
            progress_said,
        ),
        Test::new(
            "the_aggregate_is_the_mean_of_the_shown_work_that_knows",
            aggregate,
        ),
        Test::new(
            "cancel_asks_the_work_and_cancelled_ends_it_in_the_app_s_words",
            cancelling,
        ),
        Test::new(
            "the_application_is_held_and_the_session_held_off_while_work_writes",
            held_and_inhibited,
        ),
        Test::new(
            "work_that_ends_with_no_window_is_told_in_one_notification",
            notified,
        ),
        Test::new(
            "quitting_with_work_running_cancels_it_and_ends_with_it",
            quit_with_work,
        ),
        Test::new(
            "operations_whose_application_is_gone_start_and_end",
            orphaned,
        ),
        Test::new(
            "the_header_indicator_shows_while_work_is_shown",
            header_indicator,
        ),
        Test::new(
            "the_sidebar_face_lists_three_operations_and_an_ellipsis",
            sidebar_indicator,
        ),
        Test::new(
            "a_row_s_cancel_cancels_its_operation_and_goes_when_it_ends",
            row_cancelled,
        ),
        Test::new(
            "an_indicator_outside_an_app_s_window_shows_nothing",
            outside,
        ),
        Test::new("the_indicator_speaks_the_app_s_language", german),
        Test::new(
            "an_indicator_whose_window_gets_its_app_later_shows_its_work",
            late_application,
        ),
        Test::new("the_indicator_is_drawn_in_both_placements", pictures),
        Test::new("the_aggregate_weighs_each_operation_by_its_bytes", by_bytes),
        Test::new(
            "the_dock_is_told_the_weighted_progress_in_whole_percent",
            dock,
        ),
        Test::new(
            "closing_the_last_window_with_work_that_writes_asks_first",
            asked_on_close,
        ),
        Test::new(
            "keep_running_closes_the_window_and_the_work_runs_on",
            kept_running,
        ),
        Test::new(
            "with_animations_on_keep_running_closes_the_window_as_well",
            faded,
        ),
        Test::new(
            "cancel_operations_cancels_the_work_and_closes",
            cancelled_on_close,
        ),
        Test::new(
            "work_for_a_view_or_another_window_open_closes_unasked",
            unasked,
        ),
        Test::new("work_that_ends_while_asked_makes_the_question_moot", moot),
        Test::new(
            "quitting_with_work_that_writes_asks_over_the_last_window",
            quit_asks,
        ),
        Test::new(
            "the_question_counts_the_work_in_the_app_s_language",
            question_german,
        ),
        Test::new("the_question_is_drawn", question_drawn),
        Test::new(
            "a_view_s_load_shows_the_loading_state_while_the_indicator_lists_it",
            view_loading,
        ),
    ];
    Harness::new(tests)
        .language(|directory| language::bound(PROGRAM.domain, directory))
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

thread_local! {
    /// The test app: one per process, as `GApplication` exports one object
    /// per identifier on the bus.
    static APPLICATION: adw::Application =
        program::application(&PROGRAM, gio::ApplicationFlags::NON_UNIQUE);
}

/// The test app, registered after the fakes started: GTK looks for the
/// session manager as the application starts up.
fn test_app() -> adw::Application {
    let _ = Services::get().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("not registered: {}", atomos_error::said(&error)));
    application
}

/// The test app's operations.
fn operations() -> Operations {
    Operations::of(&test_app()).unwrap_or_else(|| panic!("the kit's app has no operations"))
}

/// Ends every operation still shown and waits until none is: a test
/// leaves the indicator as it found it.
fn emptied(operations: &Operations) {
    let shown: Vec<Operation> = operations.model().iter::<Operation>().flatten().collect();
    for operation in &shown {
        operation.finish();
    }
    until_undrained("the indicator emptied", || !operations.active());
}

/// The widgets of type `T` under `root`, depth first.
fn all<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>) -> Vec<T> {
    descendants(root.as_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<T>().ok())
        .collect()
}

/// A window of the test app with `indicator` at its header bar's end, as
/// wide as `width`, presented.
fn window_with(indicator: &Indicator, width: i32) -> adw::ApplicationWindow {
    let header = adw::HeaderBar::new();
    header.pack_end(indicator);
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.set_content(Some(&gtk::Label::new(Some("Content"))));
    let window = adw::ApplicationWindow::builder()
        .application(&test_app())
        .default_width(width)
        .default_height(294)
        .width_request(360)
        .height_request(294)
        .content(&view)
        .build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    window
}

/// A window of the test app with a sidebar whose bottom holds `indicator`,
/// as wide as `width`, presented.
fn sidebar_window(indicator: &Indicator, width: i32) -> adw::ApplicationWindow {
    let sidebar = adw::ToolbarView::new();
    sidebar.add_top_bar(&adw::HeaderBar::new());
    sidebar.set_content(Some(&gtk::Label::new(Some("Places"))));
    sidebar.add_bottom_bar(indicator);
    let content = adw::ToolbarView::new();
    content.add_top_bar(&adw::HeaderBar::new());
    content.set_content(Some(&gtk::Label::new(Some("Content"))));
    let split = adw::OverlaySplitView::builder()
        .sidebar(&sidebar)
        .content(&content)
        .build();
    let window = adw::ApplicationWindow::builder()
        .application(&test_app())
        .default_width(width)
        .default_height(400)
        .content(&split)
        .build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    window
}

fn shown_and_left() {
    let operations = operations();
    let operation = operations.start("Extracting “photos.zip”", Scope::View);
    assert_eq!(operation.title(), "Extracting “photos.zip”");
    assert_eq!(operations.count(), 1);
    assert!(!operations.active(), "shown before a second");
    assert_eq!(operations.model().n_items(), 0);
    let started = Instant::now();
    until_undrained("the operation shown", || operations.active());
    assert!(started.elapsed() >= DELAY.saturating_sub(DELAY / 10));
    assert_eq!(operations.model().n_items(), 1);
    operation.finish();
    assert_eq!(operation.state(), State::Finished);
    assert!(!operation.running());
    assert_eq!(operation.icon_name(), "object-select-symbolic");
    assert_eq!(operation.status(), "Finished");
    assert_eq!(operations.count(), 0);
    assert!(operations.active(), "gone at once after it ended");
    let ended = Instant::now();
    until_undrained("the operation gone", || !operations.active());
    assert!(ended.elapsed() >= LINGER.saturating_sub(LINGER / 10));
    assert_eq!(operations.model().n_items(), 0);
}

fn never_shown() {
    let operations = operations();
    let operation = operations.start("Opening “small.zip”", Scope::View);
    operation.fail("“small.zip” could not be read");
    assert_eq!(operation.state(), State::Failed);
    assert_eq!(operation.icon_name(), "dialog-warning-symbolic");
    ran_for(DELAY * 2);
    assert!(!operations.active());
    assert_eq!(operations.model().n_items(), 0);
}

fn progress_said() {
    let operations = operations();
    let operation = operations.start("Saving", Scope::View);
    assert!(!operation.determinate());
    assert_eq!(State::Running.icon_name(), "");
    operation.progress(0.5);
    assert!(operation.determinate());
    assert!((operation.fraction() - 0.5).abs() < f64::EPSILON);
    operation.progress(0.5);
    operation.progress(f64::NAN);
    assert!(operation.fraction().abs() < f64::EPSILON);
    operation.progress(1.7);
    assert!((operation.fraction() - 1.0).abs() < f64::EPSILON);
    operation.progress(-1.0);
    assert!(operation.fraction().abs() < f64::EPSILON);
    operation.say("12 MB of 40 MB");
    operation.say("12 MB of 40 MB");
    assert_eq!(operation.status(), "12 MB of 40 MB");
    operation.finish();
    operation.progress(0.9);
    operation.say("later");
    operation.fail("too late");
    assert_eq!(operation.state(), State::Finished);
    assert_eq!(operation.status(), "Finished");
    assert!(operation.fraction().abs() < f64::EPSILON);
    ran_for(DELAY * 2);
}

fn aggregate() {
    let operations = operations();
    let known = operations.start("Known", Scope::View);
    let unknown = operations.start("Unknown", Scope::View);
    until_undrained("both shown", || operations.model().n_items() == 2);
    assert!(!operations.determinate());
    assert!(operations.fraction().abs() < f64::EPSILON);
    known.progress(0.2);
    assert!(operations.determinate());
    assert!((operations.fraction() - 0.2).abs() < f64::EPSILON);
    unknown.progress(0.6);
    assert!((operations.fraction() - 0.4).abs() < f64::EPSILON);
    known.finish();
    assert!((operations.fraction() - 0.6).abs() < f64::EPSILON);
    unknown.finish();
    assert!(!operations.determinate());
    assert!(operations.fraction().abs() < f64::EPSILON);
    emptied(&operations);
}

fn cancelling() {
    let operations = operations();
    let one = operations.start("One", Scope::View);
    let other = operations.start("Other", Scope::View);
    one.cancel();
    assert!(one.cancellable().is_cancelled());
    assert!(!other.cancellable().is_cancelled());
    assert_eq!(one.state(), State::Running, "running until the work stops");
    one.cancelled();
    assert_eq!(one.state(), State::Cancelled);
    assert_eq!(one.status(), "Cancelled");
    assert_eq!(one.icon_name(), "process-stop-symbolic");
    operations.cancel_all();
    assert!(other.cancellable().is_cancelled());
    other.cancelled();
    assert_eq!(operations.count(), 0);
    ran_for(DELAY * 2);
}

/// The inhibition the session holds for the test app's work that writes.
fn writing_inhibition() -> Inhibition {
    Inhibition {
        application: PROGRAM.identifier.to_owned(),
        why: "Operations are running".to_owned(),
        flags: Reason::Writing.flags().bits(),
    }
}

fn held_and_inhibited() {
    let services = Services::get().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let operations = operations();
    services.forget();
    // Work under a second is held for, but never asks the session to wait.
    assert!(!operations.holds());
    let short = operations.start("Short", Scope::Write);
    assert!(operations.holds());
    short.finish();
    assert!(!operations.holds());
    ran_for(DELAY * 2);
    assert_eq!(
        services.inhibited(),
        [],
        "inhibited for work under a second"
    );
    // Work for a view, shown, holds nothing off: it only reads.
    let reading = operations.start("Reading", Scope::View);
    until_undrained("the reading shown", || operations.active());
    ran_for(DELAY / 5);
    assert!(!operations.inhibits());
    assert_eq!(
        services.inhibited(),
        [],
        "inhibited for work that only reads"
    );
    // Work that writes, once shown, holds the session's end and sleep off,
    // once however much of it there is.
    let first = operations.start("First", Scope::Write);
    let second = operations.start("Second", Scope::Write);
    assert!(!operations.inhibits(), "inhibited before work is shown");
    until_undrained("both shown", || operations.model().n_items() == 3);
    assert!(operations.inhibits());
    assert_eq!(services.held(), [writing_inhibition()]);
    assert_eq!(services.inhibited(), [writing_inhibition()]);
    let cookie = services.cookie();
    first.finish();
    reading.finish();
    assert!(
        operations.inhibits(),
        "let go with work that writes running"
    );
    // The session is told over D-Bus: a while for a wrong release to come.
    ran_for(DELAY / 5);
    assert_eq!(services.held(), [writing_inhibition()]);
    assert_eq!(services.uninhibited(), Vec::<u32>::new());
    second.fail("The disk is full");
    assert!(!operations.inhibits());
    assert!(!operations.holds());
    until_undrained("the session lets it go", || services.held().is_empty());
    assert_eq!(services.uninhibited(), [cookie]);
    emptied(&operations);
}

fn notified() {
    let services = Services::get().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let operations = operations();
    services.forget();
    // One operation ended with no window: its title and result are told.
    operations
        .start("Extracting “photos.zip”", Scope::Write)
        .fail("The disk is full");
    until_undrained("told of one", || services.notified().len() == 1);
    assert_eq!(
        services.notified(),
        [(
            "Extracting “photos.zip”".to_owned(),
            "The disk is full".to_owned()
        )]
    );
    // Two ended: how many is told, once, as the last ends.
    let one = operations.start("One", Scope::Write);
    let two = operations.start("Two", Scope::Write);
    one.finish();
    two.fail("");
    until_undrained("told of two", || services.notified().len() == 2);
    assert_eq!(
        services.notified()[1],
        (
            "Operations Test".to_owned(),
            "2 operations have ended".to_owned()
        )
    );
    // Cancelled work is not told: the person cancelled it, or the app quit.
    let cancelled = operations.start("Cancelled", Scope::Write);
    cancelled.cancel();
    cancelled.cancelled();
    ran_for(DELAY);
    assert_eq!(services.notified().len(), 2);
    // Work that ends while a window is shown is seen, and told of by the
    // app's own toast, not a notification.
    let window = window_with(&Indicator::default(), 600);
    operations.start("Seen", Scope::Write).finish();
    ran_for(DELAY);
    assert_eq!(services.notified().len(), 2);
    window.destroy();
    emptied(&operations);
}

fn quit_with_work() {
    let application = test_app();
    let operations = operations();
    let window = window_with(&Indicator::default(), 600);
    let operation = operations.start("Running on", Scope::View);
    program::quit(&application);
    assert!(!window.is_visible());
    assert!(operation.cancellable().is_cancelled());
    assert!(operations.holds(), "held until the work has ended");
    operation.cancelled();
    assert!(!operations.holds());
    emptied(&operations);
}

fn orphaned() {
    static GONE: Program = Program {
        identifier: "de.ts13.atomos.KitTest.Operations.Gone",
        ..PROGRAM
    };
    let application = program::application(&GONE, gio::ApplicationFlags::NON_UNIQUE);
    let operations =
        Operations::of(&application).unwrap_or_else(|| panic!("the kit's app has no operations"));
    let weak = application.downgrade();
    drop(application);
    assert!(weak.upgrade().is_none(), "the application lives on");
    let services = Services::get().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    services.forget();
    let operation = operations.start("Alone", Scope::Write);
    assert!(!operations.holds());
    // Shown, it asks no session to wait: there is no app to ask through.
    until_undrained("the operation shown", || operations.active());
    ran_for(DELAY / 5);
    assert!(!operations.inhibits());
    assert_eq!(services.inhibited(), [], "inhibited with no app");
    operation.finish();
    assert_eq!(operations.count(), 0);
    emptied(&operations);
    assert!(Operations::of(&gtk::Application::default()).is_none());
    // A window of an application the kit did not make is given operations
    // of its own, which hold no application; one of the kit's, its app's.
    let own = Operations::for_windows(&gtk::Application::default());
    let work = own.start("Alone", Scope::View);
    assert!(!own.holds());
    work.finish();
    let made = program::application(&GONE, gio::ApplicationFlags::NON_UNIQUE);
    assert_eq!(Some(Operations::for_windows(&made)), Operations::of(&made));
}

fn header_indicator() {
    let operations = operations();
    let indicator = Indicator::new(Placement::Header);
    let window = window_with(&indicator, 600);
    assert_eq!(indicator.operations(), Some(operations.clone()));
    assert_eq!(indicator.placement(), Placement::Header);
    assert!(!indicator.is_visible());
    let operation = operations.start("Saving “notes.txt”", Scope::View);
    operation.progress(0.25);
    until_undrained("the indicator shown", || indicator.is_visible());
    let button = all::<gtk::MenuButton>(&indicator)
        .pop()
        .unwrap_or_else(|| panic!("no button"));
    assert_eq!(button.tooltip_text().as_deref(), Some("Operations"));
    indicator.popup();
    let popover = all::<gtk::Popover>(&indicator)
        .pop()
        .unwrap_or_else(|| panic!("no popover"));
    // The headless compositor grants no popup a grab: the popover is shown,
    // not mapped.
    assert!(popover.is_visible());
    let titles: Vec<String> = all::<gtk::Label>(&popover)
        .iter()
        .filter(|label| label.is_visible())
        .map(|label| label.label().to_string())
        .collect();
    assert_eq!(
        titles,
        ["Saving “notes.txt”", ""],
        "the row's title and status"
    );
    operation.say("1 MB of 4 MB");
    let titles: Vec<String> = all::<gtk::Label>(&popover)
        .iter()
        .filter(|label| label.is_visible())
        .map(|label| label.label().to_string())
        .collect();
    assert_eq!(titles, ["Saving “notes.txt”", "1 MB of 4 MB"]);
    // Its pie is a progress bar to assistive technology, named by the
    // operation's title, with how far the work is.
    let bars: Vec<gtk::Widget> = descendants(popover.upcast_ref())
        .into_iter()
        .filter(|widget| widget.accessible_role() == gtk::AccessibleRole::ProgressBar)
        .collect();
    let [bar] = bars.as_slice() else {
        panic!("{} progress bars", bars.len());
    };
    let has = |property| gtk::test_accessible_has_property(bar, property);
    assert!(gtk::test_accessible_has_relation(
        bar,
        gtk::AccessibleRelation::LabelledBy
    ));
    assert!(has(gtk::AccessibleProperty::ValueMin) && has(gtk::AccessibleProperty::ValueMax));
    assert!(has(gtk::AccessibleProperty::ValueNow), "how far, unsaid");
    popover.popdown();
    assert_eq!(accessibility::unnamed(&window), Vec::<String>::new());
    // The button's own pie is drawn, not told: the button is named. (The
    // sidebar's face, not drawn here, tells each operation's.)
    let faces: Vec<gtk::AccessibleRole> = descendants(button.upcast_ref())
        .iter()
        .filter(|widget| widget.is_drawable() && !widget.is_ancestor(&popover))
        .map(gtk::prelude::AccessibleExt::accessible_role)
        .filter(|role| *role == gtk::AccessibleRole::ProgressBar)
        .collect();
    assert_eq!(faces, [], "an unnamed progress bar on the button");
    operation.finish();
    until_undrained("the indicator gone", || !indicator.is_visible());
    // Taken out of its window, it lets the operations go.
    indicator
        .ancestor(adw::HeaderBar::static_type())
        .and_downcast::<adw::HeaderBar>()
        .unwrap_or_else(|| panic!("no header bar"))
        .remove(&indicator);
    assert_eq!(indicator.operations(), None);
    window.destroy();
}

fn sidebar_indicator() {
    let operations = operations();
    let indicator = Indicator::new(Placement::Sidebar);
    let window = sidebar_window(&indicator, 1024);
    assert!(indicator.has_css_class("sidebar"));
    // Work that knows how far it is: nothing turns in the window. The first
    // has done nothing yet: its pie is drawn empty.
    let started: Vec<Operation> = (1..=4)
        .map(|number| {
            let operation = operations.start(&format!("Operation {number}"), Scope::View);
            operation.progress(if number == 1 { 0.0 } else { 0.5 });
            operation
        })
        .collect();
    until_undrained("four shown", || operations.model().n_items() == 4);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let drawn: Vec<String> = all::<gtk::Label>(&indicator)
        .iter()
        .filter(|label| label.is_drawable())
        .map(|label| label.label().to_string())
        .collect();
    assert_eq!(
        drawn,
        ["Operation 1", "Operation 2", "Operation 3", "…"],
        "the face's labels"
    );
    // The ellipsis is drawn, not told: the popover lists every operation.
    let ellipsis: Vec<gtk::AccessibleRole> = all::<gtk::Label>(&indicator)
        .iter()
        .filter(|label| label.label() == "…")
        .map(gtk::prelude::AccessibleExt::accessible_role)
        .collect();
    assert_eq!(ellipsis, [gtk::AccessibleRole::Presentation]);
    started[3].finish();
    until_undrained("one left out", || operations.model().n_items() == 3);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        !all::<gtk::Label>(&indicator)
            .iter()
            .any(|label| label.is_drawable() && label.label() == "…"),
        "the ellipsis with three shown"
    );
    indicator.set_placement(Placement::Header);
    assert!(!indicator.has_css_class("sidebar"));
    indicator.set_placement(Placement::Header);
    for operation in &started {
        operation.finish();
    }
    emptied(&operations);
    window.destroy();
}

fn row_cancelled() {
    let operations = operations();
    let indicator = Indicator::new(Placement::Header);
    let window = window_with(&indicator, 600);
    let operation = operations.start("Printing", Scope::View);
    operation.progress(0.5);
    let unknown = operations.start("Counting", Scope::View);
    until_undrained("both shown", || operations.model().n_items() == 2);
    let popover = all::<gtk::Popover>(&indicator)
        .pop()
        .unwrap_or_else(|| panic!("no popover"));
    // Work that does not know how far it is has a progress bar with its
    // range and no value, as GTK's own while it pulses.
    let bars: Vec<bool> = descendants(popover.upcast_ref())
        .iter()
        .filter(|widget| widget.accessible_role() == gtk::AccessibleRole::ProgressBar)
        .map(|bar| gtk::test_accessible_has_property(bar, gtk::AccessibleProperty::ValueNow))
        .collect();
    assert_eq!(bars, [true, false], "how far each is, said");
    unknown.finish();
    let cancel = all::<gtk::Button>(&popover)
        .into_iter()
        .find(|button| button.action_name().as_deref() == Some("operation.cancel"))
        .unwrap_or_else(|| panic!("no Cancel"));
    assert_eq!(cancel.tooltip_text().as_deref(), Some("Cancel"));
    // Its own visibility: the popover around it is not shown.
    assert!(cancel.get_visible());
    assert!(cancel.activate_action("operation.cancel", None).is_ok());
    assert!(operation.cancellable().is_cancelled());
    operation.cancelled();
    assert!(!cancel.get_visible(), "a Cancel once it ended");
    emptied(&operations);
    window.destroy();
}

fn outside() {
    let indicator = Indicator::default();
    let window = gtk::Window::builder().child(&indicator).build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(indicator.operations(), None);
    assert!(!indicator.is_visible());
    let button = all::<gtk::MenuButton>(&indicator)
        .pop()
        .unwrap_or_else(|| panic!("no button"));
    assert_eq!(button.tooltip_text().as_deref(), Some("Operations"));
    window.destroy();
}

fn german() {
    let german = translations::compiled(
        &fixture("operations").join("de.po"),
        PROGRAM.domain,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    translation::bind(PROGRAM.domain, german.path())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let operations = operations();
    let indicator = Indicator::new(Placement::Header);
    let window = window_with(&indicator, 600);
    let operation = operations.start("Arbeit", Scope::View);
    operation.progress(0.5);
    until_undrained("the indicator shown", || indicator.is_visible());
    operation.cancelled();
    let button = all::<gtk::MenuButton>(&indicator)
        .pop()
        .unwrap_or_else(|| panic!("no button"));
    let read = (button.tooltip_text(), operation.status());
    let cancel = all::<gtk::Popover>(&indicator)
        .pop()
        .and_then(|popover| {
            all::<gtk::Button>(&popover)
                .into_iter()
                .find(|button| button.action_name().as_deref() == Some("operation.cancel"))
        })
        .and_then(|button| button.tooltip_text());
    emptied(&operations);
    window.destroy();
    // Bound back to where the image keeps it -- no catalogue there -- so
    // that the tests after this one read English.
    translation::bind(PROGRAM.domain, Path::new(program::LOCALE_DIRECTORY))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(read.0.as_deref(), Some("Aufgaben"));
    assert_eq!(read.1, "Abgebrochen");
    assert_eq!(cancel.as_deref(), Some("Abbrechen"));
}

/// An indicator rooted in a window before the window has its application
/// -- as a window made of a template roots its widgets -- shows the app's
/// work once the window gets it, lets the window go as it leaves it, and
/// never keeps the window alive.
fn late_application() {
    let operations = operations();
    let indicator = Indicator::new(Placement::Header);
    let header = adw::HeaderBar::new();
    header.pack_end(&indicator);
    let window = adw::ApplicationWindow::builder()
        .default_width(600)
        .content(&header)
        .build();
    assert_eq!(indicator.operations(), None, "no app yet");
    window.set_application(Some(&test_app()));
    assert_eq!(indicator.operations().as_ref(), Some(&operations));
    let operation = operations.start("Late", Scope::View);
    operation.progress(0.5);
    until_undrained("the indicator shown", || indicator.get_visible());
    header.remove(&indicator);
    assert_eq!(indicator.operations(), None, "left with its window");
    window.set_application(None::<&gtk::Application>);
    operation.finish();
    emptied(&operations);
    window.destroy();
    // A window that keeps its indicator to its end is let go: the
    // indicator watches it, and holds it only weakly.
    let header = adw::HeaderBar::new();
    header.pack_end(&Indicator::new(Placement::Header));
    let window = adw::ApplicationWindow::builder().content(&header).build();
    window.set_application(Some(&test_app()));
    let gone = window.downgrade();
    window.destroy();
    drop((window, header));
    assert!(gone.upgrade().is_none(), "the window lives on");
}

/// `widget` drawn as it is now, held to `golden(topic, picture)`.
#[track_caller]
fn drawn(widget: &impl IsA<gtk::Widget>, topic: &str, picture: &str) {
    let drawn =
        picture::rendered(widget).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    picture::compare(&drawn, &golden(topic, picture))
        .unwrap_or_else(|error| panic!("{topic} {picture}: {}", atomos_error::said(&error)));
}

fn pictures() {
    let operations = operations();
    // Work that knows how far it is, so that nothing turns in a picture.
    let fractions = [0.25, 0.5, 0.75, 1.0];
    let started: Vec<Operation> = fractions
        .iter()
        .enumerate()
        .map(|(index, fraction)| {
            let operation = operations.start(
                &format!("Extracting “archive-{index}.tar.xz”"),
                Scope::Write,
            );
            operation.progress(*fraction);
            operation.say(&format!("{} MB of 40 MB", fraction * 40.0));
            operation
        })
        .collect();
    until_undrained("all shown", || operations.model().n_items() == 4);
    started[3].finish();
    let header = Indicator::new(Placement::Header);
    let narrow = window_with(&header, 360);
    assert_eq!(layout::fits(&narrow, 360, 294), Vec::<String>::new());
    drawn(&narrow, "operations-header", "narrowest.png");
    header.popup();
    let popover = all::<gtk::Popover>(&header)
        .pop()
        .unwrap_or_else(|| panic!("no popover"));
    accessibility::compare(
        &accessibility::tree(&popover),
        &golden("operations-header", "tree.txt"),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(accessibility::unnamed(&popover), Vec::<String>::new());
    popover.popdown();
    narrow.destroy();
    let sidebar = Indicator::new(Placement::Sidebar);
    let wide = sidebar_window(&sidebar, 1024);
    drawn(&wide, "operations-sidebar", "window.png");
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    picture::presented(&wide).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drawn(&wide, "operations-sidebar", "dark.png");
    styles.set_color_scheme(adw::ColorScheme::Default);
    let contrast = gio::Settings::new("org.gnome.desktop.a11y.interface");
    contrast
        .set_boolean("high-contrast", true)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    until_undrained("high contrast", || styles.is_high_contrast());
    picture::presented(&wide).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drawn(&wide, "operations-sidebar", "high-contrast.png");
    contrast.reset("high-contrast");
    until_undrained("normal contrast", || !styles.is_high_contrast());
    for operation in &started {
        operation.finish();
    }
    emptied(&operations);
    wide.destroy();
}

fn by_bytes() {
    let operations = operations();
    // A gigabyte a quarter done beside a kilobyte all done: the gigabyte is
    // what the person waits for.
    let large = operations.start("Large", Scope::Write);
    let small = operations.start("Small", Scope::Write);
    large.progress_in_bytes(1 << 28, 1 << 30);
    small.progress_in_bytes(1 << 10, 1 << 10);
    assert_eq!(large.size(), 1 << 30);
    assert!((large.fraction() - 0.25).abs() < f64::EPSILON);
    until_undrained("both shown", || operations.model().n_items() == 2);
    let expected = f64::from((1_u32 << 28) + (1 << 10)) / f64::from((1_u32 << 30) + (1 << 10));
    assert!(
        (operations.fraction() - expected).abs() < 1e-9,
        "{}",
        operations.fraction()
    );
    // Beyond the total is all done; a total of nothing says nothing.
    small.progress_in_bytes(1 << 20, 1 << 10);
    assert!((small.fraction() - 1.0).abs() < f64::EPSILON);
    small.progress_in_bytes(5, 0);
    assert_eq!(small.size(), 1 << 10);
    // An operation of unknown size weighs the mean known size.
    let unknown = operations.start("Unknown", Scope::View);
    unknown.progress(1.0);
    until_undrained("the third shown", || operations.model().n_items() == 3);
    let mean = f64::from((1_u32 << 30) + (1 << 10)) / 2.0;
    let expected = (f64::from((1_u32 << 28) + (1 << 10)) + mean)
        / (f64::from((1_u32 << 30) + (1 << 10)) + mean);
    assert!(
        (operations.fraction() - expected).abs() < 1e-9,
        "{}",
        operations.fraction()
    );
    // Ended, it says no more.
    large.finish();
    large.progress_in_bytes(1, 2);
    assert!((large.fraction() - 0.25).abs() < f64::EPSILON);
    small.finish();
    unknown.finish();
    emptied(&operations);
}

/// What the dock was told, in order: each `Update`'s object, entry,
/// progress and whether it shows.
type Told = std::rc::Rc<std::cell::RefCell<Vec<(String, String, f64, bool)>>>;

/// Listens as a dock does, on a connection of its own, to every app's
/// `Update`.
fn listening_dock() -> (gio::SignalSubscription, Told) {
    let address = gio::dbus_address_get_for_bus_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let connection = gio::DBusConnection::for_address_sync(
        &address,
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        gio::Cancellable::NONE,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let told: Told = Told::default();
    let held = told.clone();
    let subscription = connection.subscribe_to_signal(
        None,
        Some(launcher::INTERFACE),
        Some(launcher::SIGNAL),
        None,
        None,
        gio::DBusSignalFlags::NONE,
        move |signal| {
            // A panic cannot cross GLib's callback: what is wrong is told,
            // and the test fails on it. Read as the API's `(sa{sv})`
            // alone, as the shell's dock reads it.
            let read = signal.parameters.get::<(String, glib::VariantDict)>().map(
                |(entry, properties)| {
                    let progress = properties.lookup::<f64>(launcher::PROGRESS).ok().flatten();
                    let shown = properties
                        .lookup::<bool>(launcher::PROGRESS_VISIBLE)
                        .ok()
                        .flatten();
                    (entry, progress, shown)
                },
            );
            let told = match read {
                Some((entry, Some(progress), Some(shown))) => {
                    (signal.object_path.to_owned(), entry, progress, shown)
                }
                _ => (signal.parameters.to_string(), String::new(), -1.0, false),
            };
            held.borrow_mut().push(told);
        },
    );
    // The bus has the match rule once a round trip on the connection has
    // been answered.
    connection
        .call_sync(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "GetId",
            None,
            None,
            gio::DBusCallFlags::NONE,
            -1,
            gio::Cancellable::NONE,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (subscription, told)
}

fn dock() {
    static OFF_THE_BUS: Program = Program {
        identifier: "de.ts13.atomos.KitTest.Operations.OffTheBus",
        ..PROGRAM
    };
    let application = test_app();
    let operations = operations();
    let (_subscription, told) = listening_dock();
    let path = application
        .dbus_object_path()
        .unwrap_or_else(|| panic!("the app is on no bus"));
    let entry = "application://de.ts13.atomos.KitTest.Operations.desktop".to_owned();
    // An app that is not on the bus tells nobody.
    let unregistered = program::application(&OFF_THE_BUS, gio::ApplicationFlags::NON_UNIQUE);
    let theirs =
        Operations::of(&unregistered).unwrap_or_else(|| panic!("the kit's app has no operations"));
    let silent = theirs.start("Off the bus", Scope::Write);
    silent.progress_in_bytes(1, 2);
    until_undrained("shown off the bus", || theirs.active());
    assert!((theirs.fraction() - 0.5).abs() < f64::EPSILON);
    ran_for(DELAY / 5);
    assert_eq!(told.borrow().len(), 0, "an app off the bus told the dock");
    silent.finish();
    emptied(&theirs);
    // Work that does not know how far it is shows no progress: the dock is
    // told nothing.
    let unknown = operations.start("Unknown", Scope::View);
    until_undrained("shown", || operations.active());
    ran_for(DELAY / 5);
    assert_eq!(
        told.borrow().len(),
        0,
        "the dock told of indeterminate work"
    );
    unknown.finish();
    emptied(&operations);
    // Two writes of 100 and 300 bytes: what the dock is told is the bytes
    // done of all the work shown, in whole percent -- the small one's 1 %
    // alone while it is the only one shown, then 151 of 400 bytes.
    let small = operations.start("Small", Scope::Write);
    let large = operations.start("Large", Scope::Write);
    small.progress_in_bytes(1, 100);
    large.progress_in_bytes(150, 300);
    let last = || told.borrow().last().cloned();
    let shown = |progress: f64| Some((path.to_string(), entry.clone(), progress, true));
    until_undrained("told of both", || last() == shown(0.38));
    assert_eq!(
        told.borrow()[0],
        (path.to_string(), entry.clone(), 0.01, true)
    );
    let count = told.borrow().len();
    // The same percent is not told again.
    small.progress_in_bytes(2, 100);
    ran_for(DELAY / 5);
    assert_eq!(told.borrow().len(), count, "{:?}", told.borrow());
    large.progress_in_bytes(300, 300);
    until_undrained("told again", || last() == shown(0.76));
    // The first to end leaves the other's progress; the last to end takes
    // the progress away.
    small.finish();
    until_undrained("told on the first end", || last() == shown(1.0));
    large.finish();
    until_undrained("the progress taken away", || {
        last() == Some((path.to_string(), entry.clone(), 0.0, false))
    });
    assert!(
        told.borrow()
            .iter()
            .all(|(object, said, _, _)| object == path.as_str() && *said == entry),
        "{:?}",
        told.borrow()
    );
    emptied(&operations);
}

/// The question the test app asks of a closing window, once asked.
fn question(operations: &Operations) -> adw::AlertDialog {
    until_undrained("the question asked", || operations.asking().is_some());
    operations.asking().unwrap_or_else(|| panic!("no question"))
}

/// Answers `question` as a person does: by its button labelled `label`.
fn answered(question: &adw::AlertDialog, label: &str) {
    all::<gtk::Button>(question)
        .into_iter()
        .find(|button| button.label().as_deref() == Some(label))
        .unwrap_or_else(|| panic!("no button {label:?}"))
        .emit_clicked();
}

/// What `question` says: its heading, its body, and the titles of the
/// work it lists.
fn said(question: &adw::AlertDialog) -> (String, String, Vec<String>) {
    let titles = question.extra_child().map_or_default(|list| {
        all::<gtk::Label>(&list)
            .iter()
            .filter(|label| label.is_visible() && label.has_css_class("heading"))
            .map(|label| label.label().to_string())
            .collect()
    });
    (
        question.heading().map_or_default(String::from),
        question.body().to_string(),
        titles,
    )
}

fn asked_on_close() {
    let operations = operations();
    let window = window_with(&Indicator::default(), 600);
    let writing = operations.start("Extracting “photos.zip”", Scope::Write);
    writing.progress_in_bytes(1, 4);
    window.close();
    let asked = question(&operations);
    assert!(window.is_visible(), "closed before the answer");
    assert_eq!(
        said(&asked),
        (
            "Operation Still Running".to_owned(),
            "It can keep running after the window closes, and a notification tells when it has ended."
                .to_owned(),
            vec!["Extracting “photos.zip”".to_owned()],
        )
    );
    let labels: Vec<String> = [closing::BACK, closing::CANCEL, closing::KEEP]
        .iter()
        .map(|response| asked.response_label(response).to_string())
        .collect();
    assert_eq!(labels, ["_Back", "_Cancel Operation", "_Keep Running"]);
    assert_eq!(asked.default_response().as_deref(), Some(closing::KEEP));
    assert_eq!(asked.close_response(), closing::BACK);
    assert_eq!(
        asked.response_appearance(closing::CANCEL),
        adw::ResponseAppearance::Destructive
    );
    assert_eq!(
        asked.response_appearance(closing::KEEP),
        adw::ResponseAppearance::Suggested
    );
    // The pie of the listed work is its progress.
    let pie = all::<gtk::Widget>(&asked)
        .into_iter()
        .find(|widget| widget.accessible_role() == gtk::AccessibleRole::ProgressBar)
        .unwrap_or_else(|| panic!("no progress listed"));
    assert!(pie.is_visible());
    // A second close request while it is asked closes the question, as
    // libadwaita closes the dialog over a window: Back.
    window.close();
    until_undrained("the question gone", || operations.asking().is_none());
    ran_for(DELAY / 5);
    assert!(window.is_visible());
    // Asked again, Back leaves the window open and the work running.
    window.close();
    let again = question(&operations);
    assert_ne!(again, asked, "the question gone is asked anew");
    answered(&again, "_Back");
    until_undrained("the question gone", || operations.asking().is_none());
    ran_for(DELAY / 5);
    assert!(window.is_visible());
    assert!(writing.running());
    assert!(!writing.cancellable().is_cancelled());
    writing.finish();
    window.close();
    until_undrained("closed unasked once the work ended", || {
        !window.is_visible()
    });
    assert!(operations.asking().is_none());
    emptied(&operations);
}

/// With animations on, as on a desktop, the question fades out: Keep
/// Running closes the window all the same, the work running on.
fn faded() {
    let settings = gtk::Settings::default().unwrap_or_else(|| panic!("no settings"));
    settings.set_gtk_enable_animations(true);
    let operations = operations();
    let window = window_with(&Indicator::default(), 600);
    let writing = operations.start("Saving notes", Scope::Write);
    window.close();
    let asked = question(&operations);
    assert!(adw::is_animations_enabled(&asked));
    answered(&asked, "_Keep Running");
    until_undrained("closed as the question faded out", || !window.is_visible());
    settings.set_gtk_enable_animations(false);
    assert!(operations.asking().is_none());
    assert!(writing.running());
    writing.finish();
    emptied(&operations);
}

fn kept_running() {
    let services = Services::get().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    services.forget();
    let operations = operations();
    let window = window_with(&Indicator::default(), 600);
    let writing = operations.start("Saving “notes.txt”", Scope::Write);
    let previewing = operations.start("Previewing", Scope::View);
    until_undrained("shown", || operations.active());
    until_undrained("the session holds the inhibitor", || {
        services.held() == [writing_inhibition()]
    });
    window.close();
    answered(&question(&operations), "_Keep Running");
    until_undrained("the window closed", || !window.is_visible());
    // The work that writes runs on, the application held and the session's
    // end and sleep still held off, with no window; the work for the view
    // is cancelled with its window.
    assert!(writing.running());
    assert!(!writing.cancellable().is_cancelled());
    assert!(
        previewing.cancellable().is_cancelled(),
        "work for a view ran on with no window"
    );
    assert!(operations.holds());
    assert!(operations.inhibits());
    assert_eq!(services.held(), [writing_inhibition()]);
    // A view's work that ends all the same is nobody's news: only the
    // write's end is told.
    previewing.finish();
    writing.finish();
    assert!(!operations.holds());
    until_undrained("the session lets it go", || services.held().is_empty());
    until_undrained("its end told", || services.notified().len() == 1);
    assert_eq!(
        services.notified(),
        [("Saving “notes.txt”".to_owned(), "Finished".to_owned())]
    );
    emptied(&operations);
}

fn cancelled_on_close() {
    let operations = operations();
    let window = window_with(&Indicator::default(), 600);
    let first = operations.start("First", Scope::Write);
    let second = operations.start("Second", Scope::Write);
    let reading = operations.start("Reading", Scope::View);
    // The close is the cause: the window's own close request -- where an
    // app records that its window closed -- has run before any operation
    // hears of its cancel, so that work ending at once still finds its
    // window closed.
    let close_ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    window.connect_close_request({
        let close_ran = close_ran.clone();
        move |_| {
            close_ran.store(true, std::sync::atomic::Ordering::SeqCst);
            glib::Propagation::Proceed
        }
    });
    let heard = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    for operation in [&first, &second, &reading] {
        let (close_ran, heard, title) = (close_ran.clone(), heard.clone(), operation.title());
        operation.cancellable().connect_cancelled(move |_| {
            heard
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((
                    title.clone(),
                    close_ran.load(std::sync::atomic::Ordering::SeqCst),
                ));
        });
    }
    window.close();
    let asked = question(&operations);
    assert_eq!(said(&asked).0, "Operations Still Running");
    assert_eq!(asked.response_label(closing::CANCEL), "_Cancel Operations");
    answered(&asked, "_Cancel Operations");
    until_undrained("the window closed", || !window.is_visible());
    for operation in [&first, &second, &reading] {
        assert!(
            operation.cancellable().is_cancelled(),
            "{}",
            operation.title()
        );
    }
    let mut heard = heard
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    heard.sort();
    assert_eq!(
        heard,
        [
            ("First".to_owned(), true),
            ("Reading".to_owned(), true),
            ("Second".to_owned(), true),
        ],
        "each cancel heard after the window's close request ran"
    );
    // The application ends as the last has stopped.
    assert!(operations.holds());
    for operation in [&first, &second, &reading] {
        operation.cancelled();
    }
    assert!(!operations.holds());
    emptied(&operations);
}

fn unasked() {
    let application = test_app();
    let operations = operations();
    // Work for a view: the window closes at once, and the work, which
    // nobody is left to see, is cancelled.
    let reading = operations.start("Reading", Scope::View);
    let window = window_with(&Indicator::default(), 600);
    window.close();
    assert!(!window.is_visible(), "asked about work for a view");
    assert!(operations.asking().is_none());
    assert!(
        reading.cancellable().is_cancelled(),
        "work for a view ran on with no window"
    );
    reading.cancelled();
    // A window hidden, not closed -- as an app that hides its window on
    // close does -- leaves the work for a view as unseen as a closed one.
    let hiding = window_with(&Indicator::default(), 600);
    let listing = operations.start("Listing", Scope::View);
    hiding.set_visible(false);
    assert!(
        listing.cancellable().is_cancelled(),
        "work for a view ran on behind a hidden window"
    );
    listing.cancelled();
    hiding.destroy();
    // Another window open: the work stays in sight there, the view's work
    // included.
    let writing = operations.start("Writing", Scope::Write);
    let looking = operations.start("Looking", Scope::View);
    let one = window_with(&Indicator::default(), 600);
    let other = window_with(&Indicator::default(), 600);
    one.close();
    assert!(!one.is_visible(), "asked with another window open");
    assert!(operations.asking().is_none());
    assert!(!looking.cancellable().is_cancelled(), "cancelled in sight");
    // A window of the app's that is not shown is no window the work is in
    // sight in: the last one shown still asks.
    let unshown = gtk::Window::new();
    application.add_window(&unshown);
    other.close();
    answered(&question(&operations), "_Back");
    until_undrained("the question gone", || operations.asking().is_none());
    assert!(other.is_visible());
    assert!(!looking.cancellable().is_cancelled(), "cancelled by Back");
    writing.finish();
    other.close();
    until_undrained("closed", || !other.is_visible());
    assert!(looking.cancellable().is_cancelled());
    looking.cancelled();
    unshown.destroy();
    emptied(&operations);
}

fn moot() {
    let operations = operations();
    let window = window_with(&Indicator::default(), 600);
    let first = operations.start("First", Scope::Write);
    let second = operations.start("Second", Scope::Write);
    window.close();
    let asked = question(&operations);
    assert_eq!(said(&asked).2, ["First", "Second"]);
    // One ends: the question names the one left.
    first.finish();
    assert_eq!(
        said(&asked),
        (
            "Operation Still Running".to_owned(),
            "It can keep running after the window closes, and a notification tells when it has ended."
                .to_owned(),
            vec!["Second".to_owned()],
        )
    );
    assert_eq!(asked.response_label(closing::CANCEL), "_Cancel Operation");
    // The last ends: nothing is left to ask about, and the window closes as
    // the person asked.
    second.fail("The disk is full");
    until_undrained("the window closed", || !window.is_visible());
    assert!(operations.asking().is_none());
    // Work that writes started as the question went moot, before its
    // window closed, is asked about anew rather than closed over.
    let window = window_with(&Indicator::default(), 600);
    let last = operations.start("Last", Scope::Write);
    window.close();
    let asked = question(&operations);
    last.finish();
    let started = operations.start("Started", Scope::Write);
    until_undrained("the moot question gone", || {
        operations.asking().as_ref() != Some(&asked)
    });
    let again = question(&operations);
    assert_eq!(said(&again).2, ["Started"]);
    assert!(window.is_visible(), "closed over work that writes");
    answered(&again, "_Back");
    until_undrained("the question gone", || operations.asking().is_none());
    started.finish();
    window.close();
    until_undrained("the window closed", || !window.is_visible());
    emptied(&operations);
}

fn quit_asks() {
    let application = test_app();
    let operations = operations();
    let one = window_with(&Indicator::default(), 600);
    let other = window_with(&Indicator::default(), 600);
    let writing = operations.start("Writing", Scope::Write);
    let reading = operations.start("Reading", Scope::View);
    program::quit(&application);
    // The first closes; the last asks about the work that writes alone,
    // and nothing is cancelled yet.
    let first = question(&operations);
    assert_eq!(said(&first).2, ["Writing"]);
    let last = [&one, &other]
        .into_iter()
        .find(|window| window.is_visible())
        .unwrap_or_else(|| panic!("no window left"))
        .clone();
    assert!(!(one.is_visible() && other.is_visible()), "both open");
    assert!(!writing.cancellable().is_cancelled());
    // Quitting again while it is asked closes the question, and the last
    // window's close request asks it anew: one question over the window.
    program::quit(&application);
    until_undrained("asked anew", || {
        operations.asking().is_some_and(|asked| asked != first)
    });
    until_undrained("one question shown", || last.dialogs().n_items() == 1);
    assert!(last.is_visible());
    assert!(!writing.cancellable().is_cancelled());
    let asked = question(&operations);
    answered(&asked, "_Keep Running");
    until_undrained("every window closed", || {
        !one.is_visible() && !other.is_visible()
    });
    // Kept running: the work runs on with no window.
    assert!(!writing.cancellable().is_cancelled());
    assert!(writing.running());
    writing.finish();
    reading.finish();
    assert!(!operations.holds());
    emptied(&operations);
}

fn question_german() {
    let german = translations::compiled(
        &fixture("operations").join("de.po"),
        PROGRAM.domain,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    translation::bind(PROGRAM.domain, german.path())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let operations = operations();
    let window = window_with(&Indicator::default(), 600);
    let first = operations.start("Entpacken", Scope::Write);
    let second = operations.start("Speichern", Scope::Write);
    window.close();
    let asked = question(&operations);
    let several = (
        said(&asked),
        asked.response_label(closing::CANCEL).to_string(),
    );
    first.finish();
    let one = (
        said(&asked),
        [closing::BACK, closing::CANCEL, closing::KEEP]
            .map(|response| asked.response_label(response).to_string()),
    );
    second.finish();
    until_undrained("the window closed", || !window.is_visible());
    emptied(&operations);
    translation::bind(PROGRAM.domain, Path::new(program::LOCALE_DIRECTORY))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(several.0.0, "Aufgaben noch aktiv");
    assert_eq!(
        several.0.1,
        "Sie laufen weiter, wenn das Fenster geschlossen wird, und eine Benachrichtigung meldet ihr Ende."
    );
    assert_eq!(several.1, "Aufgaben _abbrechen");
    assert_eq!(one.0.0, "Aufgabe noch aktiv");
    assert_eq!(
        one.1,
        [
            "Fenster _offen lassen",
            "Aufgabe _abbrechen",
            "_Weiterlaufen lassen"
        ]
    );
}

fn question_drawn() {
    let operations = operations();
    let writing = operations.start("Extracting “photos.zip”", Scope::Write);
    writing.progress_in_bytes(3, 4);
    writing.say("30 MB of 40 MB");
    let other = operations.start("Saving “notes.txt”", Scope::Write);
    other.progress_in_bytes(1, 4);
    other.say("1 MB of 4 MB");
    // The work is shown -- a second after it began, `DELAY` -- before any
    // window is drawn, so that each picture has the header's indicator
    // whatever the drawing before it took: a picture taken within that
    // second had none, and one of a slow run its pie.
    until_undrained("the work shown", || operations.model().n_items() == 2);
    // In a window of a usual height libadwaita stacks the answers; at the
    // smallest size it has no height for that, and shortens them side by
    // side.
    for (width, height, picture) in [(600, 600, "window.png"), (360, 294, "narrowest.png")] {
        let window = window_with(&Indicator::default(), width);
        window.set_default_size(width, height);
        window.close();
        let asked = question(&operations);
        picture::presented(&window)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(layout::fits(&window, width, height), Vec::<String>::new());
        if width == 600 {
            accessibility::compare(
                &accessibility::tree(&asked),
                &golden("closing-question", "tree.txt"),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(accessibility::unnamed(&asked), Vec::<String>::new());
        }
        drawn(&window, "closing-question", picture);
        answered(&asked, "_Back");
        until_undrained("the question gone", || operations.asking().is_none());
        window.destroy();
    }
    writing.finish();
    other.finish();
    emptied(&operations);
}

/// R23.5 and R23.6 (the brief's addendum, archreview-r10 C-4): a view's
/// load is one operation for the view, and the view shows the kit's
/// loading state in its place while it runs -- a spinner and the
/// operation's title, no hint, no button -- so that the indicator lists
/// the same work, by the same words. The operation drives the state: as it
/// ends -- done, failed or cancelled -- the state shows its kind again by
/// itself, with the app's own title and hint, which following left as they
/// were. Oracle: the rulebook's two items; technique: state-transition
/// testing over the operation's running and ended states.
fn view_loading() {
    let operations = operations();
    let indicator = Indicator::new(Placement::Header);
    let window = window_with(&indicator, 600);
    let state = glib::Object::builder::<EmptyState>()
        .property("icon-name", "weather-symbolic")
        .property("title", "No Places")
        .property("description", "Add a place to see its weather.")
        .property("label", "_Add Place")
        .property("action-name", "win.add")
        .build();
    let view = window
        .content()
        .and_downcast::<adw::ToolbarView>()
        .unwrap_or_else(|| panic!("the window shows no toolbar view"));
    view.set_content(Some(&state));
    let page = state.status_page();
    // The kind's own shape, before and after each load.
    let own = |state: &EmptyState| {
        let page = state.status_page();
        assert_eq!(state.operation(), None);
        assert_eq!(page.paintable(), None);
        assert_eq!(page.icon_name().as_deref(), Some("weather-symbolic"));
        assert_eq!(page.title(), "No Places");
        assert_eq!(
            page.description().as_deref(),
            Some("Add a place to see its weather.")
        );
        assert!(state.button().is_visible());
    };
    own(&state);
    let operation = operations.start("Loading the Forecast", Scope::View);
    assert_eq!(operations.running(), std::slice::from_ref(&operation));
    state.follow(&operation);
    assert_eq!(state.operation(), Some(operation.clone()));
    assert_eq!(page.title(), "Loading the Forecast");
    assert_eq!(page.description().unwrap_or_default(), "");
    assert!(
        page.paintable()
            .is_some_and(|paintable| paintable.is::<adw::SpinnerPaintable>()),
        "a spinner in the icon's place"
    );
    assert_eq!(page.icon_name(), None);
    assert!(!state.button().is_visible(), "a load has nothing to do");
    // Following writes none of the app's own words.
    assert_eq!(
        (state.title(), state.description()),
        (
            "No Places".to_owned(),
            "Add a place to see its weather.".to_owned()
        )
    );
    // The indicator lists the work the view shows, once it has run a
    // second, under the title the view shows.
    until_undrained("the indicator shown", || indicator.is_visible());
    let listed: Vec<String> = operations
        .model()
        .iter::<Operation>()
        .flatten()
        .map(|shown| shown.title())
        .collect();
    assert_eq!(listed, ["Loading the Forecast"]);
    // The load ends: the state shows its kind again by itself.
    operation.finish();
    own(&state);
    // A load that fails ends it alike, and so does one cancelled.
    let failing = operations.start("Loading Again", Scope::View);
    state.follow(&failing);
    assert_eq!(page.title(), "Loading Again");
    failing.fail("The service did not answer.");
    own(&state);
    let cancelled = operations.start("Loading Once More", Scope::View);
    state.follow(&cancelled);
    cancelled.cancel();
    cancelled.cancelled();
    own(&state);
    // A load the app ends by what it found: its kind set while it runs.
    let found = operations.start("Loading at Last", Scope::View);
    state.follow(&found);
    state.set_kind(Kind::Failed);
    assert_eq!(state.operation(), None);
    assert_eq!(page.title(), "No Places");
    // The state let it go: its end changes nothing any more.
    state.set_kind(Kind::Empty);
    found.finish();
    own(&state);
    // A state followed anew lets the operation before go.
    let first = operations.start("Loading First", Scope::View);
    let second = operations.start("Loading Second", Scope::View);
    state.follow(&first);
    state.follow(&second);
    first.finish();
    assert_eq!(state.operation(), Some(second.clone()));
    assert_eq!(page.title(), "Loading Second");
    second.finish();
    own(&state);
    // An operation that has already ended is never shown as loading.
    let ended = operations.start("Loading Again", Scope::View);
    ended.cancelled();
    assert_eq!(operations.running(), Vec::<Operation>::new());
    state.follow(&ended);
    assert_eq!(state.kind(), Kind::Empty);
    own(&state);
    emptied(&operations);
    window.destroy();
}
