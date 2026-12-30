// SPDX-License-Identifier: GPL-3.0-or-later

//! The timers: the empty page, the dialog that adds one with its quick
//! starts, the fields' carry, its name and colour, the rows and their
//! actions beside them, the countdown on the clock, the end, the blink of a
//! paused timer, deleting with Undo, Escape, and the timers the alarm
//! service holds -- each start, pause, reset, name and colour asked of it,
//! and what it says shown (decision 0267).

#![expect(
    clippy::disallowed_types,
    reason = "a test reads the stacks of an app's templates (rulebook R20.8)"
)]

use adw::prelude::*;
use atomos_clocks::alarm_service::AlarmService;
use atomos_clocks::clock::Clock;
use atomos_clocks::colour;
use atomos_clocks::settings::keys as setting;
use atomos_clocks::timer_face::TimerFace;
use atomos_clocks::timer_item::TimerItem;
use atomos_clocks::timer_row::TimerRow;
use atomos_clocks::timer_setup_dialog::TimerSetupDialog;
use atomos_clocks::window::Window;
use atomos_clocks_interface::interface::Call;
use atomos_clocks_model::record;
use atomos_clocks_model::timer::{State, Timer};
use atomos_desktop_kit::empty_state::EmptyState;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::motion;
use atomos_palette::Accent;

use crate::stopwatch::pictured;
use crate::{
    SECOND, TENTH, act, advance, bus_drained, clock, dialog, engine, fresh_settings, key_pressed,
    narrowest, of_type, part, said, test, toasted, undo, window_with,
};

/// The tests of the timers.
pub(crate) fn timer_tests() -> Vec<Test> {
    vec![
        test(
            "without_timers_the_page_offers_one_and_a_quick_start_in_its_dialog_starts_it",
            quick_started,
        ),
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
        test(
            "a_timer_is_deleted_by_its_row_and_undo_brings_it_back_counting",
            deleted,
        ),
        test(
            "the_timer_dialog_starts_a_named_and_coloured_timer",
            dialog_started,
        ),
        test(
            "activating_a_timer_s_row_names_and_colours_it",
            timer_edited,
        ),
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
    let timer = Timer::new(crate::new_id(), seconds, name.to_owned());
    face.start(&timer);
    bus_drained();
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

/// A countdown's text, as the desktop's one writer of a running face
/// writes it: its hours from an hour on.
fn countdown(hours: u32, minutes: u32, seconds: u32) -> String {
    if hours > 0 {
        format!("{hours}\u{2236}{minutes:02}\u{2236}{seconds:02}")
    } else {
        format!("{minutes}\u{2236}{seconds:02}")
    }
}

/// Without timers the page is the kit's empty state, whose button, as the
/// header's "+", opens the dialog; a quick start in it starts a timer of
/// its minutes at once, named and coloured as the dialog says, and the
/// list is shown.
fn quick_started() {
    let (window, _clock) = timer_window();
    let face = window.timer();
    let new_button: gtk::Button = part(&window, "new_button");
    assert!(new_button.is_visible(), "the header adds a timer always");
    assert_eq!(new_button.tooltip_text().as_deref(), Some("New Timer"));
    let stack: adw::ViewStack = part(&face, "stack");
    assert_eq!(page(&stack), "empty");
    let empty: EmptyState = part(&face, "empty_view");
    assert_eq!(
        (empty.title(), empty.label(), empty.action_name()),
        (
            "No Timers".to_owned(),
            "_Add Timer".to_owned(),
            Some("win.new".to_owned())
        )
    );
    empty.button().emit_clicked();
    bus_drained();
    let opened: TimerSetupDialog = dialog(&window);
    opened.name_entry().set_text(" Eggs ");
    colour::choose(&opened.colour_row(), Some(Accent::Yellow));
    act(
        &opened.setup(),
        "timer-setup.start-timer",
        Some(&65_i32.to_variant()),
    );
    let timers = face.timers();
    assert_eq!(timers.len(), 1);
    let held = held_timer(&timers[0].identifier());
    assert_eq!(held.state(), State::Running);
    assert_eq!(
        (held.name.as_str(), held.colour),
        ("Eggs", Some(Accent::Yellow))
    );
    assert_eq!(timers[0].state(), State::Running);
    assert_eq!(timers[0].countdown(), countdown(1, 5, 0));
    assert_eq!(timers[0].colour(), "yellow");
    assert!(face.running());
    assert_eq!(page(&stack), "timers");
    assert!(window.visible_dialog().is_none(), "the dialog closes");
    assert_eq!(face.item(&timers[0].identifier()), Some(timers[0].clone()));
    assert_eq!(face.item("timer-none"), None);
    window.destroy();
}

/// Minutes and seconds beyond 59 carry into the larger fields, a number
/// too long to read counts as 0, and Start needs a duration.
fn fields_carried() {
    let (window, _clock) = timer_window();
    let face = window.timer();
    act(&window, "win.new", None);
    let opened: TimerSetupDialog = dialog(&window);
    // Typed into once it is drawn, as a person types into it: a spin
    // button realized writes its value over its text (GtkSpinButton's
    // `realize` emits `output`), and a dialog drawn only after the fields
    // were typed into -- at the next frame, late on a loaded machine --
    // put the 30 seconds set below back over the field emptied
    // (2026-12-24/25, six lanes' coverage stages).
    atomos_desktop_testkit::picture::presented(&window)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let setup = opened.setup();
    let start: gtk::Button = part(&opened, "start_button");
    let hours: gtk::SpinButton = part(&setup, "h_spinbutton");
    let minutes: gtk::SpinButton = part(&setup, "m_spinbutton");
    let seconds: gtk::SpinButton = part(&setup, "s_spinbutton");
    assert!(!start.is_sensitive(), "Start needs a duration");
    assert_eq!(minutes.text(), "00", "the fields show two digits");
    minutes.set_text("75");
    minutes.update();
    bus_drained();
    assert_eq!((hours.value_as_int(), minutes.value_as_int()), (1, 15));
    assert!(start.is_sensitive());
    seconds.set_text("3725");
    seconds.update();
    bus_drained();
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
    bus_drained();
    assert_eq!(seconds.value_as_int(), 0, "a number too long counts as 0");
    minutes.set_text("99999999999999999999999");
    minutes.update();
    bus_drained();
    assert_eq!(minutes.value_as_int(), 0);
    assert_eq!(setup.duration(), 2 * 3600);
    // A field emptied while it has the focus says the duration it leaves.
    setup.set_fields(0, 0, 0);
    bus_drained();
    assert!(!start.is_sensitive());
    setup.set_fields(0, 0, 30);
    bus_drained();
    assert!(start.is_sensitive());
    assert!(seconds.grab_focus(), "the seconds take the focus");
    bus_drained();
    assert!(
        seconds.delegate().is_some_and(|text| text.is_focus()),
        "the seconds keep the focus"
    );
    seconds.set_text("");
    bus_drained();
    assert!(!start.is_sensitive(), "an emptied field leaves no duration");
    seconds.set_text("12");
    bus_drained();
    assert!(start.is_sensitive());
    opened.name_entry().set_text("Tea");
    act(&opened, "timer-dialog.start", None);
    let timers = face.timers();
    assert_eq!(timers.len(), 1);
    assert_eq!(timers[0].name(), "Tea");
    assert_eq!(timers[0].colour(), "", "no colour chosen, none");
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
    bus_drained();
    // A face outside a window.
    let alone: TimerFace = glib::Object::new();
    alone.attach(&clock, &AlarmService::session());
    let lone = started(&alone, 1, "");
    advance(&clock, SECOND);
    assert_eq!(lone.state(), State::Stopped);
    window.destroy();
}

/// Pause, Resume and Reset beside a row: the timer's state, the row's
/// buttons, its title and duration, and the blink while it is paused --
/// with animations on, as on a desktop: the harness has them off, so that
/// a picture is drawn the same every time, and a blink then never plays.
fn row_actions() {
    motion::animated(|| {
        let (window, clock) = timer_window();
        let face = window.timer();
        let item = started(&face, 90, "Bread");
        bus_drained();
        let row = row_of_timer(&face, &item);
        let reset: gtk::Button = part(&row, "reset_button");
        let start_stack: gtk::Stack = part(&row, "start_stack");
        let delete: gtk::Button = part(&row, "delete_button");
        let title: gtk::Label = part(&row, "timer_name");
        let duration: gtk::Label = part(&row, "duration_label");
        let label: gtk::Label = part(&row, "countdown_label");
        let shown = || (reset.is_visible(), page(&start_stack), delete.is_visible());
        assert_eq!(shown(), (false, "pause".into(), true));
        assert_eq!(title.label(), "Bread");
        assert_eq!(duration.label(), countdown(0, 1, 30));
        assert!(!row.is_blinking());
        advance(&clock, SECOND * 30);
        act(&row, "timer-row.pause", None);
        assert_eq!(held_timer(&item.identifier()).state(), State::Paused);
        assert_eq!(item.state(), State::Paused);
        assert_eq!(shown(), (true, "start".into(), true));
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
        assert_eq!(shown(), (false, "start".into(), true));
        assert!(!row.is_blinking());
        assert!(label.has_css_class("dimmed"));
        assert!(!label.has_css_class("accent"));
        assert_eq!(item.countdown(), countdown(0, 1, 30));
        // A timer without a name is titled "Timer".
        item.edit("", None);
        bus_drained();
        assert_eq!(held_timer(&item.identifier()).name, "");
        assert_eq!(title.label(), "Timer");
        window.destroy();
    });
}

/// A paused timer's row blinks on when the list sorts its timers anew and
/// makes its row again (F24), with animations on, as on a desktop.
fn blink_follows_the_state() {
    motion::animated(|| {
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
        bus_drained();
        assert_eq!(
            rows(&face)[0].item(),
            paused,
            "a paused timer before a stopped one"
        );
        assert!(row_of_timer(&face, &paused).is_blinking());
        assert!(!row_of_timer(&face, &running).is_blinking());
        window.destroy();
    });
}

/// Delete removes a timer from the service and the list, its wake-ups
/// gone, in a toast whose Undo sets it again as it was, still counting; the
/// last one gone, the empty page is shown.
fn deleted() {
    let (window, clock) = timer_window();
    let face = window.timer();
    let item = started(&face, 60, "Tea");
    let identifier = item.identifier();
    advance(&clock, SECOND);
    let row = row_of_timer(&face, &item);
    let delete: gtk::Button = part(&row, "delete_button");
    delete.emit_clicked();
    bus_drained();
    assert_eq!(face.timers().len(), 0);
    assert_eq!(engine().schedule().timers(), &[]);
    assert_eq!(item.wakes(), (false, false));
    let stack: adw::ViewStack = part(&face, "stack");
    assert_eq!(page(&stack), "empty");
    toasted(&window, "1 timer deleted");
    // Undo: the timer is back, running, as far on as the clock went.
    assert!(face.delete(&[]).is_none(), "nothing deleted, no toast");
    undo(&window);
    let back = face
        .item(&identifier)
        .unwrap_or_else(|| panic!("Undo brought the timer back"));
    assert_eq!(back.state(), State::Running);
    advance(&clock, SECOND);
    assert_eq!(back.countdown(), countdown(0, 0, 58));
    assert_eq!(page(&stack), "timers");
    // An unknown timer is not there to remove.
    act(&face, "timer.remove", Some(&"timer-none".to_variant()));
    assert_eq!(face.timers().len(), 1);
    window.destroy();
}

/// `win.new` beside timers opens the dialog, whose Start needs a duration
/// and starts one more timer with its name and colour; a quick start in it
/// does too, and Cancel starts none.
fn dialog_started() {
    let (window, _clock) = timer_window();
    let face = window.timer();
    let _first = started(&face, 60, "");
    bus_drained();
    act(&window, "win.new", None);
    let opened: TimerSetupDialog = dialog(&window);
    let start: gtk::Button = part(&opened, "start_button");
    assert!(!start.is_sensitive());
    opened.setup().set_fields(0, 2, 0);
    opened.name_entry().set_text("Pizza");
    colour::choose(&opened.colour_row(), Some(Accent::Red));
    bus_drained();
    assert!(start.is_sensitive());
    let described = opened.timer(crate::new_id());
    assert_eq!(
        (
            described.duration,
            described.name.as_str(),
            described.colour
        ),
        (120, "Pizza", Some(Accent::Red))
    );
    pictured(&window, "timer-dialog");
    act(&opened, "timer-dialog.start", None);
    bus_drained();
    assert_eq!(face.timers().len(), 2);
    assert!(window.visible_dialog().is_none(), "the dialog closes");
    act(&window, "win.new", None);
    let again: TimerSetupDialog = dialog(&window);
    act(
        &again.setup(),
        "timer-setup.start-timer",
        Some(&3_i32.to_variant()),
    );
    bus_drained();
    assert_eq!(face.timers().len(), 3);
    assert!(window.visible_dialog().is_none());
    act(&window, "win.new", None);
    let cancelled: TimerSetupDialog = dialog(&window);
    cancelled.setup().set_fields(0, 1, 0);
    act(&cancelled, "timer-dialog.cancel", None);
    assert!(window.visible_dialog().is_none());
    assert_eq!(face.timers().len(), 3, "Cancel starts nothing");
    // A dialog made on its own starts with nothing to start.
    let alone = TimerSetupDialog::new(None);
    assert_eq!(alone.setup().duration(), 0);
    window.destroy();
}

/// Activating a timer's row opens the dialog with its name and colour
/// alone, and Done; what it says reaches the service, the row and the
/// shell's live item the service serves (decision 0262), the countdown
/// kept.
fn timer_edited() {
    let (window, _clock) = timer_window();
    let face = window.timer();
    let item = started(&face, 300, "Tea");
    let row = row_of_timer(&face, &item);
    row.emit_activate();
    bus_drained();
    let opened: TimerSetupDialog = dialog(&window);
    assert_eq!(opened.title(), "Edit Timer");
    let duration: adw::PreferencesGroup = part(&opened, "duration_group");
    assert!(!duration.is_visible(), "the duration is not edited");
    let done: gtk::Button = part(&opened, "start_button");
    assert_eq!(done.label().as_deref(), Some("_Done"));
    assert!(done.is_sensitive());
    assert_eq!(opened.name_entry().text(), "Tea");
    assert_eq!(colour::chosen(&opened.colour_row()), None);
    pictured(&window, "timer-edit");
    opened.name_entry().set_text("Green tea");
    colour::choose(&opened.colour_row(), Some(Accent::Green));
    act(&opened, "timer-dialog.start", None);
    bus_drained();
    assert!(window.visible_dialog().is_none());
    let held = held_timer(&item.identifier());
    assert_eq!(
        (held.name.as_str(), held.colour, held.state()),
        ("Green tea", Some(Accent::Green), State::Running)
    );
    let title: gtk::Label = part(&row_of_timer(&face, &item), "timer_name");
    assert_eq!(title.label(), "Green tea");
    let content: gtk::Box = part(&row_of_timer(&face, &item), "content");
    assert!(content.has_css_class("colour-green"));
    let swatch: gtk::Box = part(&row_of_timer(&face, &item), "swatch");
    assert!(swatch.is_visible());
    let live = live_timers();
    let id = format!("timer-{}", item.identifier());
    assert_eq!(live.len(), 1, "{live:?}");
    assert_eq!(
        (live[0].id.as_str(), live[0].title.as_str(), live[0].colour),
        (id.as_str(), "Green tea", Some(Accent::Green))
    );
    // The colour taken away in the dialog leaves the shell's item without
    // one.
    row_of_timer(&face, &item).emit_activate();
    bus_drained();
    let opened: TimerSetupDialog = dialog(&window);
    colour::choose(&opened.colour_row(), None);
    act(&opened, "timer-dialog.start", None);
    bus_drained();
    let uncoloured = live_timers();
    assert_eq!(uncoloured.len(), 1, "{uncoloured:?}");
    assert_eq!(
        (uncoloured[0].id.as_str(), uncoloured[0].colour),
        (id.as_str(), None)
    );
    window.destroy();
}

/// The live items of the timers the alarm service serves the shell,
/// asked over the bus as the shell asks them.
fn live_timers() -> Vec<atomos_shell_model::provided::Item> {
    crate::provider::asked_of(
        atomos_clocks_interface::interface::NAME.word(),
        &crate::service_path(),
        atomos_shell_model::provided::LIVE_ITEMS.word(),
    )
    .into_iter()
    .filter(|item| item.id.starts_with("timer-"))
    .collect()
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
    bus_drained();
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
/// and title, a title changed in its dialog too; one another client sets
/// or starts is shown, counting down by the wall clock where the service's
/// clocks are of another boot, and one it removes goes.
fn timers_held() {
    let (window, clock) = timer_window();
    let face = window.timer();
    let item = started(&face, 90, "Pasta");
    item.reset();
    bus_drained();
    item.edit("Rice", Some(Accent::Teal));
    bus_drained();
    assert_eq!((item.name(), item.colour()), ("Rice".into(), "teal".into()));
    let kept = held_timer(&item.identifier());
    assert_eq!(
        (kept.duration, kept.name.as_str(), kept.colour),
        (90, "Rice", Some(Accent::Teal))
    );
    // Another client's timer, started there.
    let engine = engine();
    let other = Timer::new(crate::new_id(), 600, "Bread".to_owned());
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
    // Its duration changed there, stopped: the row's line under the
    // countdown follows it.
    let mut longer = other.clone();
    longer.duration = 900;
    let _ = engine.call(Call::SetTimer(record::timer_record(&longer, &now)));
    bus_drained();
    let line: gtk::Label = part(&row_of_timer(&face, &shown), "duration_label");
    assert_eq!(line.label(), countdown(0, 15, 0));
    let _ = engine.call(Call::RemoveTimer(other.id.clone()));
    bus_drained();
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
    face.start(&Timer::new(crate::new_id(), 5, String::new()));
    face.remove("timer-none");
    assert!(!face.escape());
    assert!(!face.is_read());
    assert_eq!(face.timers().len(), 0);
    assert!(face.delete(&[]).is_none(), "outside a window, no toast");
    // An item of no service asks nothing.
    let item = TimerItem::new(
        Timer::new(crate::new_id(), 5, String::new()),
        &clock(),
        None,
    );
    assert!(
        face.delete(std::slice::from_ref(&item)).is_none(),
        "nothing to delete it from"
    );
    assert!(face.edit(&item).is_none());
    item.start();
    item.edit("Tea", Some(Accent::Blue));
    assert_eq!(item.state(), State::Stopped);
    assert_eq!(item.name(), "", "nothing asked, nothing named");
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
    bus_drained();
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
    let refused = Timer::new(crate::new_id(), 60, "Eggs".to_owned());
    face.start(&refused);
    bus_drained();
    assert!(face.item(&refused.id).is_none(), "started without a time");
    let engine = engine();
    let other = Timer::new(crate::new_id(), 600, "Bread".to_owned());
    let now = engine
        .clocks()
        .reading()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .moment;
    let _ = engine.call(Call::SetTimer(record::timer_record(&other, &now)));
    bus_drained();
    assert!(face.item(&other.id).is_none(), "read without a time");
    clock.withhold_boot(false);
    let item = started(&face, 90, "Pasta");
    assert_eq!(item.state(), State::Running);
    assert!(
        face.item(&other.id).is_some(),
        "the service's timer is shown"
    );
    let _ = engine.call(Call::RemoveTimer(other.id.clone()));
    // Deleted, and its Undo taken while the kernel would not say the time
    // since boot again: nothing is set, as a running timer's end is told
    // by it.
    assert!(face.delete(std::slice::from_ref(&item)).is_some());
    toasted(&window, "1 timer deleted");
    clock.withhold_boot(true);
    undo(&window);
    assert!(
        engine
            .schedule()
            .timers()
            .iter()
            .all(|timer| timer.id != item.identifier()),
        "set again without a time"
    );
    clock.withhold_boot(false);
    window.destroy();
}
