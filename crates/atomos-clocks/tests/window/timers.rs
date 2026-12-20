// SPDX-License-Identifier: GPL-3.0-or-later

//! The timers: the setup and its quick starts, the fields' carry, the rows
//! and their actions, the countdown on the clock, the end, the blink of a
//! paused timer, the dialog of one more, Escape, and the timers the alarm
//! service holds -- each start, pause, reset and title asked of it, and
//! what it says shown.

use adw::prelude::*;
use atomos_clocks::alarm_service::AlarmService;
use atomos_clocks::clock::Clock;
use atomos_clocks::settings::keys as setting;
use atomos_clocks::timer_face::TimerFace;
use atomos_clocks::timer_item::TimerItem;
use atomos_clocks::timer_row::TimerRow;
use atomos_clocks::timer_setup::TimerSetup;
use atomos_clocks::timer_setup_dialog::TimerSetupDialog;
use atomos_clocks::window::Window;
use atomos_clocks_interface::interface::Call;
use atomos_clocks_model::record;
use atomos_clocks_model::timer::{State, Timer};
use atomos_desktop_testkit::harness::Test;

use crate::stopwatch::pictured;
use crate::{
    SECOND, TENTH, act, advance, clock, dialog, engine, fresh_settings, key_pressed, narrowest,
    of_type, part, said, settled, test, window_with,
};

/// The tests of the timers.
pub(crate) fn timer_tests() -> Vec<Test> {
    vec![
        test("a_quick_start_starts_a_timer", quick_started),
        test(
            "the_timer_fields_carry_and_start_needs_a_duration",
            fields_carried,
        ),
        test("a_timer_counts_down_to_its_end", counted_down),
        test(
            "a_timer_row_pauses_resumes_resets_and_blinks_while_paused",
            row_actions,
        ),
        test(
            "a_paused_timer_blinks_on_after_the_list_sorts_anew",
            blink_follows_the_state,
        ),
        test("a_timer_is_deleted_by_its_row", deleted),
        test("the_timer_dialog_starts_one_more_timer", dialog_started),
        test("escape_pauses_every_running_timer", escape_pauses_timers),
        test("the_timers_are_the_alarm_services", timers_held),
        test(
            "a_timer_wakes_every_second_only_while_its_row_shows",
            wakes_while_shown,
        ),
        test(
            "a_timer_face_without_a_clock_starts_nothing",
            unattached_timer_face,
        ),
        test("the_timers_are_drawn_and_named", timers_drawn),
        test(
            "while_the_time_since_boot_is_withheld_the_timers_stand_as_they_were",
            timers_without_boot,
        ),
    ]
}

/// A window showing the timers, with `settings`, and its clock.
fn opened_with(settings: &gio::Settings) -> (Window, Clock) {
    settings
        .set_string(setting::PANEL, "timer")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let clock = clock();
    (window_with(&clock, settings), clock)
}

/// A window showing the timers, its settings fresh, and its clock.
fn timer_window() -> (Window, Clock) {
    opened_with(&fresh_settings())
}

/// The rows of the timers, in the list's order.
fn rows(face: &TimerFace) -> Vec<TimerRow> {
    of_type(face)
}

/// The row of a timer.
fn row_of_timer(face: &TimerFace, item: &TimerItem) -> TimerRow {
    rows(face)
        .into_iter()
        .find(|row| row.item() == *item)
        .unwrap_or_else(|| panic!("no row of {}", item.identifier()))
}

/// The page a stack shows.
fn page(stack: &impl IsA<gtk::Widget>) -> String {
    stack
        .property::<Option<String>>("visible-child-name")
        .unwrap_or_default()
}

/// Starts a timer of `seconds` on the face, as the setup does.
fn started(face: &TimerFace, seconds: u32, name: &str) -> TimerItem {
    let timer = Timer::new(seconds, name.to_owned());
    face.start(&timer);
    settled();
    face.item(&timer.id)
        .unwrap_or_else(|| panic!("the timer {} was not started", timer.id))
}

/// The timer the alarm service holds of an identifier.
fn held_timer(identifier: &str) -> Timer {
    engine()
        .schedule()
        .timers()
        .iter()
        .find(|timer| timer.id == identifier)
        .cloned()
        .unwrap_or_else(|| panic!("the service holds no {identifier}"))
}

/// GTK's animations on while it lives: the harness turns them off, so that
/// a picture is drawn the same every time, and a blink then never plays.
struct Animated;

impl Animated {
    /// Turns the animations on.
    fn on() -> Self {
        set_animations(true);
        Self
    }
}

impl Drop for Animated {
    fn drop(&mut self) {
        set_animations(false);
    }
}

/// Turns GTK's animations on or off on the display.
fn set_animations(on: bool) {
    if let Some(display) = gtk::gdk::Display::default() {
        gtk::Settings::for_display(&display).set_gtk_enable_animations(on);
    }
}

/// A countdown's text.
fn countdown(hours: u32, minutes: u32, seconds: u32) -> String {
    format!("{hours:02} \u{2236} {minutes:02} \u{2236} {seconds:02}")
}

/// A quick start starts a timer of its minutes, the list is shown, and the
/// header offers one more.
fn quick_started() {
    let (window, _clock) = timer_window();
    let face = window.timer();
    let new_button: gtk::Button = part(&window, "new_button");
    assert!(!face.has_timers());
    assert!(!new_button.is_visible(), "no new timer before the first");
    let stack: adw::ViewStack = part(&face, "stack");
    assert_eq!(page(&stack), "empty");
    let setup: TimerSetup = part(&face, "timer_setup");
    act(
        &setup,
        "timer-setup.start-timer",
        Some(&65_i32.to_variant()),
    );
    let timers = face.timers();
    assert_eq!(timers.len(), 1);
    assert_eq!(held_timer(&timers[0].identifier()).state(), State::Running);
    assert_eq!(timers[0].state(), State::Running);
    assert_eq!(timers[0].countdown(), countdown(1, 5, 0));
    assert!(face.has_timers());
    assert!(face.running());
    assert_eq!(page(&stack), "timers");
    assert!(new_button.is_visible());
    assert_eq!(new_button.tooltip_text().as_deref(), Some("New Timer"));
    assert_eq!(face.item(&timers[0].identifier()), Some(timers[0].clone()));
    assert_eq!(face.item("timer-none"), None);
    window.destroy();
}

/// Minutes and seconds beyond 59 carry into the larger fields, a number
/// too long to read counts as 0, and Start needs a duration.
fn fields_carried() {
    let (window, _clock) = timer_window();
    let face = window.timer();
    let setup: TimerSetup = part(&face, "timer_setup");
    let start: gtk::Button = part(&face, "start_button");
    let hours: gtk::SpinButton = part(&setup, "h_spinbutton");
    let minutes: gtk::SpinButton = part(&setup, "m_spinbutton");
    let seconds: gtk::SpinButton = part(&setup, "s_spinbutton");
    assert!(!start.is_sensitive(), "Start needs a duration");
    assert_eq!(minutes.text(), "00", "the fields show two digits");
    minutes.set_text("75");
    minutes.update();
    settled();
    assert_eq!((hours.value_as_int(), minutes.value_as_int()), (1, 15));
    assert!(start.is_sensitive());
    seconds.set_text("3725");
    seconds.update();
    settled();
    assert_eq!(
        (
            hours.value_as_int(),
            minutes.value_as_int(),
            seconds.value_as_int()
        ),
        (2, 17, 5)
    );
    assert_eq!(setup.duration(), 2 * 3600 + 17 * 60 + 5);
    seconds.set_text("99999999999999999999999");
    seconds.update();
    settled();
    assert_eq!(seconds.value_as_int(), 0, "a number too long counts as 0");
    minutes.set_text("99999999999999999999999");
    minutes.update();
    settled();
    assert_eq!(minutes.value_as_int(), 0);
    assert_eq!(setup.duration(), 2 * 3600);
    // A field emptied while it has the focus says the duration it leaves.
    setup.set_fields(0, 0, 0);
    settled();
    assert!(!start.is_sensitive());
    setup.set_fields(0, 0, 30);
    settled();
    assert!(start.is_sensitive());
    seconds.grab_focus();
    settled();
    seconds.set_text("");
    settled();
    assert!(!start.is_sensitive(), "an emptied field leaves no duration");
    seconds.set_text("12");
    settled();
    assert!(start.is_sensitive());
    let title: gtk::Entry = part(&setup, "title_entry");
    title.set_text("Tea");
    act(&face, "timer.start", None);
    let timers = face.timers();
    assert_eq!(timers.len(), 1);
    assert_eq!(timers[0].name(), "Tea");
    assert_eq!(timers[0].timer().duration, 12);
    window.destroy();
}

/// A running timer counts down by the clock and ends stopped, as the
/// service says; started again it runs. A face outside a window shows the
/// end alike.
fn counted_down() {
    let (window, clock) = timer_window();
    let face = window.timer();
    let item = started(&face, 2, "Eggs");
    assert_eq!(item.countdown(), countdown(0, 0, 2));
    let row = row_of_timer(&face, &item);
    let label: gtk::Label = part(&row, "countdown_label");
    assert_eq!(label.label(), countdown(0, 0, 2));
    assert!(label.has_css_class("accent"));
    advance(&clock, TENTH * 15);
    assert_eq!(item.countdown(), countdown(0, 0, 1));
    assert_eq!(label.label(), countdown(0, 0, 1));
    advance(&clock, TENTH * 5);
    assert_eq!(held_timer(&item.identifier()).state(), State::Stopped);
    assert_eq!(item.state(), State::Stopped);
    assert_eq!(item.countdown(), countdown(0, 0, 2));
    assert_eq!(item.wakes(), (false, false));
    assert!(!face.running());
    act(&row_of_timer(&face, &item), "timer-row.start", None);
    assert_eq!(held_timer(&item.identifier()).state(), State::Running);
    assert_eq!(item.state(), State::Running);
    item.reset();
    settled();
    // A face outside a window.
    let alone: TimerFace = glib::Object::new();
    alone.attach(&clock, &AlarmService::session());
    let lone = started(&alone, 1, "");
    advance(&clock, SECOND);
    assert_eq!(lone.state(), State::Stopped);
    window.destroy();
}

/// Pause, Resume and Reset of a row: the timer's state, the row's pages,
/// the title, and the blink while it is paused.
fn row_actions() {
    let _animated = Animated::on();
    let (window, clock) = timer_window();
    let face = window.timer();
    let item = started(&face, 90, "Bread");
    settled();
    let row = row_of_timer(&face, &item);
    let delete_stack: gtk::Stack = part(&row, "delete_stack");
    let reset_stack: gtk::Stack = part(&row, "reset_stack");
    let start_stack: gtk::Stack = part(&row, "start_stack");
    let name_stack: gtk::Stack = part(&row, "name_stack");
    let name_revealer: gtk::Revealer = part(&row, "name_revealer");
    let label: gtk::Label = part(&row, "countdown_label");
    let pages = || {
        (
            page(&delete_stack),
            page(&reset_stack),
            page(&start_stack),
            page(&name_stack),
        )
    };
    assert_eq!(
        pages(),
        (
            "empty".into(),
            "empty".into(),
            "pause".into(),
            "display".into()
        )
    );
    assert!(name_revealer.reveals_child());
    assert!(!row.is_blinking());
    advance(&clock, SECOND * 30);
    act(&row, "timer-row.pause", None);
    assert_eq!(held_timer(&item.identifier()).state(), State::Paused);
    assert_eq!(item.state(), State::Paused);
    assert_eq!(
        pages(),
        (
            "button".into(),
            "button".into(),
            "start".into(),
            "display".into()
        )
    );
    assert!(row.is_blinking());
    assert_eq!(item.countdown(), countdown(0, 1, 0));
    assert_eq!(item.wakes(), (false, false), "a paused timer sleeps");
    advance(&clock, SECOND * 30);
    assert_eq!(
        item.countdown(),
        countdown(0, 1, 0),
        "a paused timer keeps its time"
    );
    act(&row, "timer-row.start", None);
    assert_eq!(item.state(), State::Running);
    assert!(!row.is_blinking());
    act(&row, "timer-row.pause", None);
    act(&row, "timer-row.reset", None);
    assert_eq!(held_timer(&item.identifier()).state(), State::Stopped);
    assert_eq!(item.state(), State::Stopped);
    assert!(!row.is_blinking());
    assert!(label.has_css_class("dimmed"));
    assert!(!label.has_css_class("accent"));
    assert_eq!(item.countdown(), countdown(0, 1, 30));
    assert_eq!(
        pages(),
        (
            "button".into(),
            "empty".into(),
            "start".into(),
            "edit".into()
        )
    );
    assert!(
        name_revealer.reveals_child(),
        "a stopped timer's title is edited"
    );
    // A title set again as it is changes nothing; another reaches the
    // service.
    item.set_name(item.name());
    item.set_name(String::new());
    settled();
    assert_eq!(held_timer(&item.identifier()).name, "");
    // A running timer without a title hides it.
    act(&row, "timer-row.start", None);
    assert!(!name_revealer.reveals_child());
    window.destroy();
}

/// A paused timer's row blinks on when the list sorts its timers anew and
/// makes its row again (F24).
fn blink_follows_the_state() {
    let _animated = Animated::on();
    let (window, clock) = timer_window();
    let face = window.timer();
    let paused = started(&face, 300, "Paused");
    let running = started(&face, 600, "Running");
    advance(&clock, SECOND * 5);
    act(&row_of_timer(&face, &paused), "timer-row.pause", None);
    assert!(row_of_timer(&face, &paused).is_blinking());
    // The other timer stops, and the list sorts anew.
    act(&row_of_timer(&face, &running), "timer-row.pause", None);
    act(&row_of_timer(&face, &running), "timer-row.reset", None);
    settled();
    assert_eq!(
        rows(&face)[0].item(),
        paused,
        "a paused timer before a stopped one"
    );
    assert!(row_of_timer(&face, &paused).is_blinking());
    assert!(!row_of_timer(&face, &running).is_blinking());
    window.destroy();
}

/// Delete removes a timer from the service and the list, its wake-ups
/// gone; the last one gone, the setup is shown again, and the header
/// offers no new timer.
fn deleted() {
    let (window, clock) = timer_window();
    let face = window.timer();
    let item = started(&face, 60, "");
    act(&row_of_timer(&face, &item), "timer-row.pause", None);
    advance(&clock, SECOND);
    let row = row_of_timer(&face, &item);
    let delete: gtk::Button = part(&row, "delete_button");
    delete.emit_clicked();
    settled();
    assert_eq!(face.timers().len(), 0);
    assert_eq!(engine().schedule().timers(), &[]);
    assert_eq!(item.wakes(), (false, false));
    assert!(!face.has_timers());
    let stack: adw::ViewStack = part(&face, "stack");
    assert_eq!(page(&stack), "empty");
    let new_button: gtk::Button = part(&window, "new_button");
    assert!(!new_button.is_visible());
    // An unknown timer is not there to remove.
    act(&face, "timer.remove", Some(&"timer-none".to_variant()));
    assert_eq!(face.timers().len(), 0);
    window.destroy();
}

/// `win.new` beside timers opens the dialog, whose Start needs a duration
/// and starts one more timer; a quick start in it does too.
fn dialog_started() {
    let (window, _clock) = timer_window();
    let face = window.timer();
    let _first = started(&face, 60, "");
    settled();
    act(&window, "win.new", None);
    let opened: TimerSetupDialog = dialog(&window);
    let start: gtk::Button = part(&opened, "start_button");
    assert!(!start.is_sensitive());
    opened.setup().set_fields(0, 2, 0);
    settled();
    assert!(start.is_sensitive());
    assert_eq!(opened.timer().duration, 120);
    pictured(&window, "timer-dialog");
    act(&opened, "timer-dialog.start", None);
    settled();
    assert_eq!(face.timers().len(), 2);
    assert!(window.visible_dialog().is_none(), "the dialog closes");
    act(&window, "win.new", None);
    let again: TimerSetupDialog = dialog(&window);
    act(
        &again.setup(),
        "timer-setup.start-timer",
        Some(&3_i32.to_variant()),
    );
    settled();
    assert_eq!(face.timers().len(), 3);
    assert!(window.visible_dialog().is_none());
    // A dialog made on its own starts with nothing to start.
    let alone = TimerSetupDialog::default();
    assert_eq!(alone.setup().duration(), 0);
    window.destroy();
}

/// Escape pauses every running timer, and is left to others where none
/// runs.
fn escape_pauses_timers() {
    let (window, _clock) = timer_window();
    let face = window.timer();
    let one = started(&face, 60, "");
    let two = started(&face, 120, "");
    let stopped = started(&face, 30, "");
    stopped.reset();
    settled();
    let escape = || {
        key_pressed(
            &window,
            gtk::gdk::Key::Escape,
            gtk::gdk::ModifierType::empty(),
        )
    };
    assert!(escape());
    assert_eq!((one.state(), two.state()), (State::Paused, State::Paused));
    assert_eq!(held_timer(&one.identifier()).state(), State::Paused);
    assert_eq!(stopped.state(), State::Stopped);
    assert!(!escape(), "nothing runs");
    window.destroy();
}

/// The timers are the service's: one started is held with its duration
/// and title, a title changed in its row too; one another client sets or
/// starts is shown, counting down by the wall clock where the service's
/// clocks are of another boot, and one it removes goes.
fn timers_held() {
    let (window, clock) = timer_window();
    let face = window.timer();
    let item = started(&face, 90, "Pasta");
    item.reset();
    settled();
    let title: gtk::Entry = part(&row_of_timer(&face, &item), "title");
    title.set_text("Rice");
    settled();
    assert_eq!(item.name(), "Rice");
    let kept = held_timer(&item.identifier());
    assert_eq!((kept.duration, kept.name.as_str()), (90, "Rice"));
    // Another client's timer, started there.
    let engine = engine();
    let other = Timer::new(600, "Bread".to_owned());
    let now = engine
        .clocks()
        .reading()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .moment;
    let _ = engine.call(Call::SetTimer(record::timer_record(&other, &now)));
    let _ = engine.call(Call::StartTimer(other.id.clone()));
    advance(&clock, SECOND * 61);
    let shown = face
        .item(&other.id)
        .unwrap_or_else(|| panic!("the other client's timer is not shown"));
    assert_eq!(shown.state(), State::Running);
    assert_eq!(shown.countdown(), countdown(0, 8, 59));
    let _ = engine.call(Call::RemoveTimer(other.id.clone()));
    settled();
    assert!(face.item(&other.id).is_none());
    assert_eq!(shown.wakes(), (false, false), "a timer gone sleeps");
    assert_eq!(face.timers(), vec![item]);
    window.destroy();
}

/// A running timer wakes at its end, and every second only while its row
/// is shown (F8).
fn wakes_while_shown() {
    let (window, clock) = timer_window();
    let face = window.timer();
    let item = started(&face, 5, "");
    assert!(item.visible());
    assert_eq!(item.wakes(), (true, true));
    item.set_visible(true);
    assert_eq!(
        item.wakes(),
        (true, true),
        "shown again as it is, it is as it was"
    );
    act(&window, "win.set-page", Some(&"world".to_variant()));
    assert!(!item.visible());
    assert_eq!(item.wakes(), (true, false));
    advance(&clock, SECOND * 2);
    assert_eq!(
        item.countdown(),
        countdown(0, 0, 5),
        "a hidden countdown is not redrawn"
    );
    act(&window, "win.set-page", Some(&"timer".to_variant()));
    assert_eq!(item.wakes(), (true, true));
    assert_eq!(
        item.countdown(),
        countdown(0, 0, 3),
        "shown again, it is redrawn"
    );
    window.destroy();
}

/// A face never attached to a clock opens no dialog and starts no timer;
/// an item of no service changes nothing.
fn unattached_timer_face() {
    let face: TimerFace = glib::Object::new();
    assert!(face.activate_new().is_none());
    face.start(&Timer::new(5, String::new()));
    face.remove("timer-none");
    assert!(!face.escape());
    assert!(!face.is_read());
    assert_eq!(face.timers().len(), 0);
    // An item of no service asks nothing.
    let item = TimerItem::new(Timer::new(5, String::new()), &clock(), None);
    item.start();
    item.set_name("Tea".to_owned());
    assert_eq!(item.state(), State::Stopped);
}

/// The list of a running, a paused and a stopped timer.
fn timers_drawn() {
    let (window, clock) = timer_window();
    let face = window.timer();
    let running = started(&face, 3600, "Bread");
    let paused = started(&face, 600, "Tea");
    let stopped = started(&face, 90, "");
    stopped.reset();
    advance(&clock, SECOND * 61);
    paused.pause();
    settled();
    assert_eq!(running.countdown(), countdown(0, 58, 59));
    pictured(&window, "timer-list");
    narrowest(&window, "timer-list");
    window.destroy();
}

/// While the kernel would not say the time since boot, no timer is started
/// and the service's changes wait; once it says it again, the timers shown
/// are the service's.
fn timers_without_boot() {
    let (window, clock) = timer_window();
    let face = window.timer();
    clock.withhold_boot(true);
    let refused = Timer::new(60, "Eggs".to_owned());
    face.start(&refused);
    settled();
    assert!(face.item(&refused.id).is_none(), "started without a time");
    let engine = engine();
    let other = Timer::new(600, "Bread".to_owned());
    let now = engine
        .clocks()
        .reading()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .moment;
    let _ = engine.call(Call::SetTimer(record::timer_record(&other, &now)));
    settled();
    assert!(face.item(&other.id).is_none(), "read without a time");
    clock.withhold_boot(false);
    let item = started(&face, 90, "Pasta");
    assert_eq!(item.state(), State::Running);
    assert!(
        face.item(&other.id).is_some(),
        "the service's timer is shown"
    );
    let _ = engine.call(Call::RemoveTimer(other.id.clone()));
    window.destroy();
}
