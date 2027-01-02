// SPDX-License-Identifier: GPL-3.0-or-later

//! The alarms: the dialog that sets one up or edits it, the day picker and
//! the sound chooser, the rows and their switches, the ringing page, the
//! notification's actions, the toast that says when an alarm rings, and
//! what the alarm service holds -- on the fixed clocks, moved by the tests.
//! Every change reaches the service, and what the service says is shown;
//! a face whose service cannot be reached shows nothing and says so.

#![expect(
    clippy::disallowed_types,
    reason = "a test reads the stacks of an app's templates (rulebook R20.8)"
)]

use std::cell::Cell;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_clocks::alarm_face::AlarmFace;
use atomos_clocks::alarm_item::AlarmItem;
use atomos_clocks::alarm_row::AlarmRow;
use atomos_clocks::alarm_service::AlarmService;
use atomos_clocks::alarm_setup::AlarmSetup;
use atomos_clocks::application;
use atomos_clocks::bell::Bell;
use atomos_clocks::clock::Clock;
use atomos_clocks::day_picker_row::DayPickerRow;
use atomos_clocks::panel::Panel;
use atomos_clocks::ringing_panel::RingingPanel;
use atomos_clocks::settings::keys as setting;
use atomos_clocks::sound_chooser::SoundChooser;
use atomos_clocks::sound_item::SoundItem;
use atomos_clocks::sound_row::SoundRow;
use atomos_clocks::timer_face::TimerFace;
use atomos_clocks::window::Window;
use atomos_clocks_interface::interface::{self, Call};
use atomos_clocks_interface::records;
use atomos_clocks_model::alarm::{Alarm, State};
use atomos_clocks_model::clock_face::Period;
use atomos_clocks_model::record::{self, Record, Value};
use atomos_clocks_model::sound::Sound;
use atomos_clocks_model::timer::Timer;
use atomos_clocks_model::weekdays::Weekdays;
use atomos_clocks_model::{TimeZone, Timestamp, Weekday};
use atomos_dbus::message::Message;
use atomos_desktop_kit::carried;
use atomos_desktop_kit::program;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::{motion, picture, translations};
use atomos_journal::Priority;
use atomos_journal::message::clocks::CLOCKS_BELL_NOT_RUNG;

use crate::{
    MINUTE, START, act, advance, bus_drained, clock, dialog, engine, fresh_settings, looks,
    narrowest, of_type, part, registered, said, serve, test, toasted, until, until_undrained,
    window_with,
};

/// The tests of the alarms.
pub(crate) fn alarm_tests() -> Vec<Test> {
    vec![
        test(
            "a_new_alarm_is_set_up_added_kept_and_toasted",
            set_up_and_added,
        ),
        test(
            "the_sound_chooser_plays_stops_and_names_its_sounds",
            sounds_chosen,
        ),
        test(
            "the_sounds_are_in_the_desktop_s_one_order_of_names",
            sounds_ordered,
        ),
        test(
            "the_twelve_hour_format_shows_and_toggles_the_half_of_the_day",
            twelve_hour,
        ),
        test(
            "a_time_another_alarm_takes_on_some_day_is_refused",
            taken_times,
        ),
        test(
            "an_alarm_is_edited_cancelled_and_removed_through_its_dialog",
            edited_and_removed,
        ),
        test(
            "the_switch_turns_an_alarm_off_and_on_and_the_toast_follows",
            switched,
        ),
        test(
            "an_alarm_rings_is_snoozed_and_stopped_from_the_application",
            rings_snoozed_stopped,
        ),
        test("an_unanswered_alarm_is_missed_and_said_so", missed),
        test(
            "a_removed_ringing_alarm_stops_and_leaves_its_page",
            removed_while_ringing,
        ),
        test(
            "two_alarms_ringing_keep_the_page_until_both_are_answered",
            two_ringing,
        ),
        test("a_waiting_alarm_follows_a_new_zone", rezoned),
        test(
            "the_alarm_list_shows_active_repeating_off_and_missed_alarms",
            listed,
        ),
        test("a_record_that_does_not_read_is_left_out", unread_records),
        test("a_stranger_s_changed_is_not_heard", stranger_s_changed),
        test(
            "a_forged_owner_change_of_the_service_is_not_heard",
            forged_owner_change,
        ),
        test(
            "a_name_of_the_service_come_to_an_owner_is_read_anew",
            new_owner,
        ),
        test(
            "a_call_on_a_bus_gone_is_refused_without_a_name",
            bus_gone_under_a_call,
        ),
        test("a_silent_alarm_rings_without_a_bell", silent),
        test(
            "a_face_outside_a_window_or_unattached_does_nothing_amiss",
            face_alone,
        ),
        test("the_day_picker_orders_names_and_counts_days", day_picker),
        test(
            "a_bell_that_cannot_ring_tells_its_ringer_once_and_stops",
            bell_failing,
        ),
        test(
            "a_bell_whose_stream_fails_rings_no_longer_and_says_so_once",
            bell_stream_failing,
        ),
        test(
            "a_preview_that_fails_loses_its_mark_and_is_toasted",
            preview_failing,
        ),
        test("the_ringing_page_is_drawn_and_named", ringing_drawn),
        test("a_row_made_without_an_item_shows_nothing", rows_alone),
        test(
            "a_face_outside_a_window_rings_without_notifying",
            rings_outside_a_window,
        ),
        test("a_row_gone_leaves_its_alarm_unwatched", row_gone),
        test("an_alarm_edited_takes_its_place_anew", resorted),
        test(
            "without_an_alarm_service_the_faces_show_nothing_and_say_so",
            unserved,
        ),
    ]
}

/// A window on `clock` showing the alarms, its settings fresh.
fn alarm_window(clock: &Clock) -> Window {
    let settings = fresh_settings();
    settings
        .set_string(setting::PANEL, "alarm")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window_with(clock, &settings)
}

/// An alarm at a time, named, set to ring from the clock's time.
fn set(clock: &Clock, hour: u8, minute: u8, name: &str) -> Alarm {
    let mut alarm = Alarm::new(crate::new_id(), hour, minute);
    name.clone_into(&mut alarm.name);
    alarm.reset(&clock.now());
    alarm
}

/// Adds an alarm to the face, as the dialog does, and returns its item.
fn alarm_added(face: &AlarmFace, alarm: Alarm) -> AlarmItem {
    let identifier = alarm.id.clone();
    face.add(alarm);
    bus_drained();
    face.item(&identifier)
        .unwrap_or_else(|| panic!("the alarm {identifier} was not added"))
}

/// The row of an alarm.
fn row_of_alarm(window: &Window, item: &AlarmItem) -> AlarmRow {
    of_type::<AlarmRow>(window)
        .into_iter()
        .find(|row| row.item().as_ref() == Some(item))
        .unwrap_or_else(|| panic!("no row of {}", item.identifier()))
}

/// A time as the clocks write it in the 24-hour format.
fn written(hour: u8, minute: u8) -> String {
    format!("{hour:02}\u{200e}\u{2236}{minute:02}")
}

/// The window, its dialog laid out and drawn, held to the goldens of
/// `topic`: the window's picture, the dialog's tree.
fn looks_with_dialog(window: &Window, topic: &str) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    looks(window, topic);
}

/// A window on `clock` showing the alarms, the alarm service holding
/// `alarms`, set as another client sets them: each set to ring, and one
/// without a ring time switched off.
fn window_of_alarms(clock: &Clock, alarms: &[Alarm]) -> Window {
    let window = alarm_window(clock);
    let engine = engine();
    for alarm in alarms {
        let _ = engine.call(Call::SetAlarm(record::alarm_record(alarm)));
        if alarm.ring_time().is_none() {
            let _ = engine.call(Call::SetAlarmActive(alarm.id.clone(), false));
        }
    }
    bus_drained();
    window
}

/// A catalogue, in the language of the tests, that names seven sounds so
/// that the one order of names and a collation of code points -- GLib's
/// in the build machines' C locale -- put them apart.
const ORDERED_NAMES: &str = concat!(
    "msgid \"\"\nmsgstr \"\"\n",
    "\"Content-Type: text/plain; charset=UTF-8\\n\"\n",
    "\"Plural-Forms: nplurals=2; plural=(n != 1);\\n\"\n\n",
    "msgid \"Beep-Beep\"\nmsgstr \"file10\"\n\n",
    "msgid \"Bird\"\nmsgstr \"file2\"\n\n",
    "msgid \"Bonfire\"\nmsgstr \"b\"\n\n",
    "msgid \"Boudoir\"\nmsgstr \"B\"\n\n",
    "msgid \"Bouncing\"\nmsgstr \"a\"\n\n",
    "msgid \"Cautious Steps\"\nmsgstr \"\u{C9}\"\n\n",
    "msgid \"Chirping\"\nmsgstr \"e\"\n",
);

/// Verifies: R23.4. Technique: partition, names apart by case, accent and
/// number. Oracle: specification (decision 0205 item 5: the lower case
/// first, an accent beside its letter, numbers by their value; GLib's
/// collation in the C locale would put `B` before `a`, `file10` before
/// `file2` and `\u{C9}` last).
fn sounds_ordered() {
    let catalogue = Path::new(env!("CARGO_TARGET_TMPDIR")).join("ordered-sounds.po");
    std::fs::write(&catalogue, ORDERED_NAMES).unwrap_or_else(|error| panic!("{}", said(&error)));
    let compiled = translations::compiled(
        &catalogue,
        atomos_clocks::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    application::PROGRAM.translate_from(compiled.path());
    let clock = clock();
    let window = alarm_window(&clock);
    let setup = new_dialog(&window);
    let labels: Vec<String> = chooser_of(&setup)
        .items()
        .iter()
        .map(SoundItem::label)
        .collect();
    window.destroy();
    application::PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
    let named = ["a", "b", "B", "e", "\u{C9}", "file2", "file10"];
    let ordered: Vec<&str> = labels
        .iter()
        .map(String::as_str)
        .filter(|label| named.contains(label))
        .collect();
    assert_eq!(ordered, named, "{labels:?}");
    assert_eq!(labels.first().map(String::as_str), Some("Silent"));
}

/// The new alarm's dialog, opened by `win.new`.
fn new_dialog(window: &Window) -> AlarmSetup {
    act(window, "win.new", None);
    dialog::<AlarmSetup>(window)
}

/// The sound chooser page of a dialog.
fn chooser_of(setup: &AlarmSetup) -> SoundChooser {
    of_type::<adw::NavigationView>(setup)
        .first()
        .and_then(|view| view.find_page("sound-chooser"))
        .and_downcast::<SoundChooser>()
        .unwrap_or_else(|| panic!("no sound chooser"))
}

/// The application's action `name` on an alarm, as its notification's
/// buttons activate it.
fn answer(name: &str, item: &AlarmItem) {
    registered().activate_action(name, Some(&item.identifier().to_variant()));
    bus_drained();
}

/// The alarms the alarm service holds.
fn held_alarms() -> Vec<Alarm> {
    engine().schedule().alarms().to_vec()
}

/// The alarm the alarm service holds of an identifier.
fn held_alarm(identifier: &str) -> Alarm {
    held_alarms()
        .into_iter()
        .find(|alarm| alarm.id == identifier)
        .unwrap_or_else(|| panic!("the service holds no {identifier}"))
}

/// The page of a ringing alarm.
fn ringing_panel(window: &Window) -> RingingPanel {
    of_type::<RingingPanel>(window)
        .pop()
        .unwrap_or_else(|| panic!("no ringing page"))
}

/// The dialog of a new alarm: its fields filled and added; the alarm
/// reaches the service, is on the list, and the toast says when it rings.
fn set_up_and_added() {
    let clock = clock();
    let window = alarm_window(&clock);
    let setup = new_dialog(&window);
    assert_eq!(setup.title(), "New Alarm");
    assert!(!part::<adw::PreferencesGroup>(&setup, "delete_group").is_visible());
    assert_eq!(
        setup.period(),
        None,
        "the 24-hour format has no half of the day"
    );
    // A new alarm starts at the clock's time.
    let hours = part::<gtk::SpinButton>(&setup, "h_spinbutton");
    let minutes = part::<gtk::SpinButton>(&setup, "m_spinbutton");
    assert_eq!((hours.value_as_int(), minutes.value_as_int()), (9, 41));
    assert_eq!(hours.text(), "09");
    looks_with_dialog(&window, "alarm-setup");
    hours.set_value(11.0);
    minutes.set_value(30.0);
    assert_eq!(minutes.text(), "30");
    let picker = part::<DayPickerRow>(&setup, "repeats");
    for (day, toggle) in picker.toggles() {
        if matches!(day, Weekday::Monday | Weekday::Friday) {
            toggle.set_active(true);
        }
    }
    part::<adw::EntryRow>(&setup, "name_entry").set_text("Wake");
    part::<adw::ComboRow>(&setup, "ring_duration").set_selected(2);
    part::<adw::ComboRow>(&setup, "snooze_duration").set_selected(0);
    chooser_of(&setup).set_sound("bird");
    bus_drained();
    assert!(!setup.is_taken());
    act(&setup, "setup.toggle-period", None);
    assert_eq!(
        setup.period(),
        None,
        "the 24-hour format has no half to toggle"
    );
    act(&setup, "setup.add", None);
    assert!(window.visible_dialog().is_none(), "the dialog closes");
    let face = window.alarm();
    let items = face.alarms();
    assert_eq!(items.len(), 1);
    let item = &items[0];
    let alarm = item.alarm();
    assert_eq!((alarm.hour, alarm.minute), (11, 30));
    assert_eq!(alarm.name, "Wake");
    assert_eq!(
        alarm.days,
        Weekdays::NONE
            .with(Weekday::Monday, true)
            .with(Weekday::Friday, true)
    );
    assert_eq!((alarm.ring_minutes, alarm.snooze_minutes), (10, 1));
    assert_eq!(alarm.sound, Sound::Bird);
    assert!(item.active());
    assert_eq!(item.time_label(), written(11, 30));
    assert_eq!(item.days_label(), "Mon, Fri");
    assert!(item.repeating());
    assert_eq!(item.title(), "Wake");
    // Tuesday 09:41 to Friday 11:30.
    assert_eq!(
        face.toast_title().as_deref(),
        Some("Alarm set for 3 days, 1 hour, 49 minutes from now")
    );
    assert_eq!(held_alarms(), vec![alarm]);
    window.destroy();
}

/// The chooser: silence first, then the sounds by their names; choosing
/// plays, choosing again stops and plays again, silence plays nothing,
/// and leaving the page stops the preview. The dialog's row names the
/// sound chosen.
fn sounds_chosen() {
    let clock = clock();
    let window = alarm_window(&clock);
    let setup = new_dialog(&window);
    let chooser = chooser_of(&setup);
    let items = chooser.items();
    assert_eq!(items.len(), Sound::ALL.len());
    assert_eq!(items[0].sound(), Sound::Silent);
    let labels: Vec<String> = items[1..].iter().map(SoundItem::label).collect();
    let mut sorted = labels.clone();
    sorted.sort();
    assert_eq!(labels, sorted, "the sounds are in the order of their names");
    assert_eq!(chooser.chosen(), Sound::Toys, "a new alarm's sound");
    let sound_label = part::<gtk::Label>(&setup, "sound_label");
    assert_eq!(sound_label.label(), "Toys");
    WidgetExt::activate(&part::<adw::ActionRow>(&setup, "sound_row"));
    bus_drained();
    looks_with_dialog(&window, "alarm-sounds");
    let item = |word: &str| {
        chooser
            .items()
            .into_iter()
            .find(|item| item.word() == word)
            .unwrap_or_else(|| panic!("no {word}"))
    };
    let row = |word: &str| {
        of_type::<SoundRow>(&chooser)
            .into_iter()
            .find(|row| row.item().is_some_and(|item| item.word() == word))
            .unwrap_or_else(|| panic!("no row of {word}"))
    };
    act(&row("bird"), "sound.choose", Some(&"bird".to_variant()));
    assert_eq!(chooser.chosen(), Sound::Bird);
    assert!(item("bird").selected() && item("bird").ringing());
    assert!(!item("toys").selected() && !item("toys").ringing());
    assert_eq!(sound_label.label(), "Bird");
    let bird_row = row("bird");
    assert!(gtk::test_accessible_has_state(
        &bird_row,
        gtk::AccessibleState::Checked
    ));
    assert!(gtk::test_accessible_has_state(
        &bird_row,
        gtk::AccessibleState::Selected
    ));
    // Again: the preview stops; once more: it plays.
    chooser.choose("bird");
    assert!(item("bird").selected() && !item("bird").ringing());
    chooser.choose("bird");
    assert!(item("bird").ringing());
    chooser.choose("silent");
    assert!(item("silent").selected() && !item("silent").ringing());
    assert_eq!(sound_label.label(), "Silent");
    assert!(!gtk::test_accessible_has_state(
        &bird_row,
        gtk::AccessibleState::Checked
    ));
    chooser.choose("sonar");
    assert!(item("sonar").ringing());
    // Leaving the page stops the preview.
    of_type::<adw::NavigationView>(&setup)[0].pop();
    bus_drained();
    assert!(!item("sonar").ringing());
    assert_eq!(chooser.chosen(), Sound::Sonar);
    // An unknown word is the default sound.
    chooser.set_sound("nothing");
    assert_eq!(chooser.chosen(), Sound::default());
    act(&setup, "setup.cancel", None);
    assert!(
        window.alarm().alarms().is_empty(),
        "a cancelled dialog adds nothing"
    );
    window.destroy();
}

/// The 12-hour format: the hour from 1 to 12, the toggle of the half of
/// the day, and the rows' times with their half.
fn twelve_hour() {
    let clock = clock();
    let window = window_of_alarms(
        &clock,
        &[alarm_of(
            21,
            5,
            "",
            Weekdays::NONE,
            Some(START + 11 * 3600 + 24 * 60),
        )],
    );
    let face = window.alarm();
    let item = face.alarms().remove(0);
    clock.set_twelve_hour(true);
    bus_drained();
    assert_eq!(item.time_label(), "09\u{200e}\u{2236}05\u{2009}PM");
    let setup = new_dialog(&window);
    assert_eq!(setup.period(), Some(Period::Am));
    let hours = part::<gtk::SpinButton>(&setup, "h_spinbutton");
    assert_eq!(hours.value_as_int(), 9);
    assert!(part::<gtk::Button>(&setup, "period_button").is_visible());
    let stack = part::<gtk::Stack>(&setup, "period_stack");
    assert_eq!(stack.visible_child_name().as_deref(), Some("am"));
    assert_eq!(motion::violations(&setup), Vec::<String>::new());
    assert_eq!(part::<gtk::Label>(&setup, "am_label").label(), "AM");
    assert_eq!(part::<gtk::Label>(&setup, "pm_label").label(), "PM");
    looks_with_dialog(&window, "alarm-setup-12h");
    act(&setup, "setup.toggle-period", None);
    assert_eq!(setup.period(), Some(Period::Pm));
    assert_eq!(stack.visible_child_name().as_deref(), Some("pm"));
    assert_eq!(setup.alarm().hour, 21);
    act(&setup, "setup.toggle-period", None);
    assert_eq!(setup.alarm().hour, 9);
    hours.set_value(12.0);
    assert_eq!(setup.alarm().hour, 0, "12 AM is midnight");
    act(&setup, "setup.cancel", None);
    // Editing an alarm of the afternoon shows its half.
    let editing = face
        .edit(&item.identifier())
        .unwrap_or_else(|| panic!("no dialog"));
    bus_drained();
    assert_eq!(editing.period(), Some(Period::Pm));
    act(&editing, "setup.cancel", None);
    clock.set_twelve_hour(false);
    bus_drained();
    assert_eq!(item.time_label(), written(21, 5));
    window.destroy();
}

/// A time another alarm rings at on a day of the new one's is refused, by
/// the banner and an insensitive "Add" (F17); other days are not.
fn taken_times() {
    let clock = clock();
    let window = alarm_window(&clock);
    let face = window.alarm();
    let mut monday = set(&clock, 10, 0, "Monday");
    monday.days = Weekdays::NONE.with(Weekday::Monday, true);
    monday.reset(&clock.now());
    let item = alarm_added(&face, monday);
    let setup = new_dialog(&window);
    let banner = part::<adw::Banner>(&setup, "banner");
    assert!(!banner.is_revealed(), "09:41 is free");
    part::<gtk::SpinButton>(&setup, "h_spinbutton").set_value(10.0);
    part::<gtk::SpinButton>(&setup, "m_spinbutton").set_value(0.0);
    // An alarm that rings once rings on any day: Monday's too.
    assert!(setup.is_taken());
    assert!(banner.is_revealed());
    assert!(!part::<gtk::Button>(&setup, "ok_button").is_sensitive());
    let picker = part::<DayPickerRow>(&setup, "repeats");
    let toggle = |wanted: Weekday| {
        picker
            .toggles()
            .into_iter()
            .find(|(day, _)| *day == wanted)
            .map_or_else(|| panic!("no toggle"), |(_, toggle)| toggle)
    };
    toggle(Weekday::Tuesday).set_active(true);
    bus_drained();
    assert!(!setup.is_taken(), "Tuesdays are free");
    assert!(!banner.is_revealed());
    assert!(part::<gtk::Button>(&setup, "ok_button").is_sensitive());
    toggle(Weekday::Monday).set_active(true);
    bus_drained();
    assert!(setup.is_taken());
    // The name changes nothing, but is checked as upstream checks it.
    part::<adw::EntryRow>(&setup, "name_entry").set_text("Again");
    bus_drained();
    assert!(setup.is_taken());
    act(&setup, "setup.cancel", None);
    // Editing the alarm itself does not refuse its own time.
    let editing = face
        .edit(&item.identifier())
        .unwrap_or_else(|| panic!("no dialog"));
    bus_drained();
    assert!(!editing.is_taken());
    // Switched off, it takes no time.
    act(&editing, "setup.cancel", None);
    item.set_active(false);
    bus_drained();
    let setup = new_dialog(&window);
    part::<gtk::SpinButton>(&setup, "h_spinbutton").set_value(10.0);
    part::<gtk::SpinButton>(&setup, "m_spinbutton").set_value(0.0);
    assert!(!setup.is_taken());
    act(&setup, "setup.cancel", None);
    window.destroy();
}

/// The row edits its alarm: the edit dialog says so, keeps the edit and
/// sets the alarm on; cancelled it changes nothing; "Remove Alarm"
/// removes it from the list and the service.
fn edited_and_removed() {
    let clock = clock();
    let window = alarm_window(&clock);
    let face = window.alarm();
    let item = alarm_added(&face, set(&clock, 10, 0, "Tea"));
    item.set_active(false);
    bus_drained();
    let row = row_of_alarm(&window, &item);
    WidgetExt::activate(&row);
    bus_drained();
    let setup = dialog::<AlarmSetup>(&window);
    assert_eq!(setup.title(), "Edit Alarm");
    assert_eq!(
        part::<gtk::Button>(&setup, "ok_button").label().as_deref(),
        Some("_Done")
    );
    assert!(part::<adw::PreferencesGroup>(&setup, "delete_group").is_visible());
    assert_eq!(part::<adw::EntryRow>(&setup, "name_entry").text(), "Tea");
    part::<gtk::SpinButton>(&setup, "m_spinbutton").set_value(15.0);
    act(&setup, "setup.cancel", None);
    assert_eq!(item.alarm().minute, 0, "cancelled, nothing changes");
    let setup = face
        .edit(&item.identifier())
        .unwrap_or_else(|| panic!("no dialog"));
    bus_drained();
    part::<gtk::SpinButton>(&setup, "m_spinbutton").set_value(15.0);
    part::<adw::EntryRow>(&setup, "name_entry").set_text("Coffee");
    act(&setup, "setup.add", None);
    let alarm = item.alarm();
    assert_eq!(
        (alarm.hour, alarm.minute, alarm.name.as_str()),
        (10, 15, "Coffee")
    );
    assert!(item.active(), "an edited alarm is on");
    assert_eq!(item.name(), "Coffee");
    assert_eq!(
        face.toast_title().as_deref(),
        Some("Alarm set for 34 minutes from now")
    );
    assert_eq!(held_alarms(), vec![alarm]);
    let setup = face
        .edit(&item.identifier())
        .unwrap_or_else(|| panic!("no dialog"));
    bus_drained();
    act(&setup, "setup.remove", None);
    assert!(window.visible_dialog().is_none());
    assert_eq!(face.alarms(), Vec::<AlarmItem>::new());
    assert_eq!(held_alarms(), Vec::<Alarm>::new());
    assert!(face.edit("nothing").is_none(), "no alarm, no dialog");
    window.destroy();
}

/// The switch: off, the alarm keeps no ring time and its toast goes; on, it
/// is set again and toasted. Another alarm's toast stays.
fn switched() {
    let clock = clock();
    let window = alarm_window(&clock);
    let face = window.alarm();
    let first = alarm_added(&face, set(&clock, 10, 0, ""));
    let row = row_of_alarm(&window, &first);
    assert!(row.has_css_class("active"));
    let switch = part::<gtk::Switch>(&row, "toggle");
    assert!(switch.is_active());
    switch.set_active(false);
    bus_drained();
    assert!(!first.active());
    assert!(!row.has_css_class("active"));
    assert_eq!(face.toast_title(), None, "its toast is dismissed");
    assert_eq!(held_alarm(&first.identifier()).ring_time(), None);
    switch.set_active(true);
    bus_drained();
    assert!(first.active());
    assert_eq!(
        face.toast_title().as_deref(),
        Some("Alarm set for 19 minutes from now")
    );
    let second = alarm_added(&face, set(&clock, 11, 0, ""));
    assert_eq!(
        face.toast_title().as_deref(),
        Some("Alarm set for 1 hour, 19 minutes from now")
    );
    first.set_active(false);
    bus_drained();
    assert_eq!(
        face.toast_title().as_deref(),
        Some("Alarm set for 1 hour, 19 minutes from now"),
        "another alarm's toast stays"
    );
    // Switched on and off again before the service's word: the last
    // switch is what the service holds.
    switch.set_active(true);
    switch.set_active(false);
    switch.set_active(true);
    bus_drained();
    assert!(first.active() && switch.is_active());
    assert!(held_alarm(&first.identifier()).ring_time().is_some());
    first.set_active(false);
    bus_drained();
    // The rows are sorted by their times.
    let rows = of_type::<AlarmRow>(&window);
    assert_eq!(rows[0].item(), Some(first.clone()));
    assert_eq!(rows[1].item(), Some(second.clone()));
    // The delete button removes the alarm.
    part::<gtk::Button>(&row_of_alarm(&window, &second), "delete_button").emit_clicked();
    bus_drained();
    assert_eq!(face.alarms(), vec![first]);
    window.destroy();
}

/// At its time an alarm rings, as the service says: the ringing page, the
/// bell, the window's title; snoozed from the page it rings again ten
/// minutes later, its title saying so; stopped from the page, a one-time
/// alarm is off. Each answer reaches the service; one it refuses is said
/// in a toast.
fn rings_snoozed_stopped() {
    let clock = clock();
    let window = alarm_window(&clock);
    window.set_page("world");
    let face = window.alarm();
    let item = alarm_added(&face, set(&clock, 9, 45, "Tea"));
    assert_eq!(
        face.toast_title().as_deref(),
        Some("Alarm set for 4 minutes from now")
    );
    advance(&clock, MINUTE * 4);
    assert_eq!(held_alarm(&item.identifier()).state(), State::Ringing);
    assert!(engine().is_ringing(), "the service rings its bell");
    assert!(item.ringing());
    assert_eq!(window.page(), "ringing");
    assert_eq!(
        window.panel(),
        Panel::Alarm,
        "the alarms are shown under it"
    );
    assert_eq!(window.title().as_deref(), Some("Alarm"));
    assert!(
        !window.is_deletable(),
        "a ringing alarm cannot be closed away"
    );
    let panel = ringing_panel(&window);
    assert_eq!(panel.item().as_ref(), Some(&item));
    assert_eq!(part::<gtk::Label>(&panel, "title_label").label(), "Tea");
    assert_eq!(
        part::<gtk::Label>(&panel, "time_label").label(),
        written(9, 45)
    );
    let stop = part::<gtk::Button>(&panel, "stop_button");
    assert_eq!(stop.action_name().as_deref(), Some("app.stop-alarm"));
    assert_eq!(
        stop.action_target_value(),
        Some(item.identifier().to_variant())
    );
    part::<gtk::Button>(&panel, "snooze_button").emit_clicked();
    bus_drained();
    assert_eq!(held_alarm(&item.identifier()).state(), State::Snoozing);
    assert!(!engine().is_ringing());
    assert!(item.snoozing());
    assert_eq!(window.page(), "main");
    assert_eq!(
        item.title(),
        format!("Tea: Snoozed until {}", written(9, 55))
    );
    assert_eq!(
        face.toast_title().as_deref(),
        Some("Alarm set for 10 minutes from now")
    );
    assert_eq!(panel.item(), None);
    assert_eq!(stop.action_name(), None, "no alarm, no action");
    advance(&clock, MINUTE * 10);
    assert!(item.ringing());
    assert_eq!(window.page(), "ringing");
    assert_eq!(
        part::<gtk::Label>(&panel, "time_label").label(),
        written(9, 45),
        "the page names the set time, as upstream's, after a snooze too"
    );
    part::<gtk::Button>(&panel, "stop_button").emit_clicked();
    bus_drained();
    assert_eq!(held_alarm(&item.identifier()).state(), State::Ready);
    assert!(!item.ringing() && !item.active());
    assert_eq!(item.alarm().state(), State::Ready);
    assert_eq!(item.title(), "Tea");
    assert_eq!(window.page(), "main");
    // An unnamed alarm, snoozed as its notification's button does.
    let unnamed = alarm_added(&face, set(&clock, 10, 0, ""));
    advance(&clock, MINUTE * 5);
    assert!(unnamed.ringing());
    answer("snooze-alarm", &unnamed);
    assert_eq!(
        unnamed.title(),
        format!("Snoozed until {}", written(10, 10))
    );
    // An alarm that does not ring is not snoozed, nor toasted.
    face.snooze(&item.identifier());
    bus_drained();
    assert_eq!(held_alarm(&item.identifier()).state(), State::Ready);
    // An identifier of no alarm is no answer: the service refuses it, and
    // the window says so.
    face.stop("nothing");
    face.snooze("nothing");
    registered().activate_action("stop-alarm", Some(&"nothing".to_variant()));
    bus_drained();
    toasted(&window, "Alarms and timers could not be changed");
    assert!(unnamed.snoozing());
    window.destroy();
}

/// Unanswered for its minutes, an alarm is missed: its title says so, in
/// the error style, and the row is invalid for assistive technologies;
/// switched on again it is not.
fn missed() {
    let clock = clock();
    let window = alarm_window(&clock);
    let face = window.alarm();
    let named = alarm_added(&face, set(&clock, 9, 42, "Tea"));
    let unnamed = alarm_added(&face, set(&clock, 9, 42, ""));
    advance(&clock, MINUTE);
    assert!(named.ringing() && unnamed.ringing());
    advance(&clock, MINUTE * 5);
    assert!(named.missed() && !named.ringing() && !named.active());
    assert_eq!(named.title(), "Alarm Tea was missed");
    assert_eq!(unnamed.title(), "Alarm was missed");
    assert_eq!(window.page(), "main");
    let row = row_of_alarm(&window, &named);
    let title = part::<gtk::Label>(&row, "title");
    assert!(title.has_css_class("error"));
    assert!(gtk::test_accessible_has_state(
        &row,
        gtk::AccessibleState::Invalid
    ));
    named.set_active(true);
    bus_drained();
    assert!(!named.missed());
    assert!(!title.has_css_class("error"));
    assert!(!gtk::test_accessible_has_state(
        &row,
        gtk::AccessibleState::Invalid
    ));
    window.destroy();
}

/// Removing an alarm while it rings stops the service's bell and leaves
/// the ringing page (F15, F18).
fn removed_while_ringing() {
    let clock = clock();
    let window = alarm_window(&clock);
    let face = window.alarm();
    let item = alarm_added(&face, set(&clock, 9, 45, ""));
    advance(&clock, MINUTE * 4);
    assert!(engine().is_ringing());
    assert_eq!(window.page(), "ringing");
    act(&face, "alarm.remove", Some(&item.identifier().to_variant()));
    assert!(!engine().is_ringing());
    assert!(!item.ringing());
    assert_eq!(window.page(), "main");
    assert_eq!(face.alarms(), Vec::<AlarmItem>::new());
    assert_eq!(held_alarms(), Vec::<Alarm>::new());
    window.destroy();
}

/// Two alarms ringing at once: stopping the first shows the second; the
/// page leaves with the last.
fn two_ringing() {
    let clock = clock();
    let window = alarm_window(&clock);
    let face = window.alarm();
    let first = alarm_added(&face, set(&clock, 9, 45, "First"));
    let second = alarm_added(&face, set(&clock, 9, 45, "Second"));
    advance(&clock, MINUTE * 4);
    assert!(first.ringing() && second.ringing());
    let panel = ringing_panel(&window);
    let shown = panel.item().unwrap_or_else(|| panic!("no alarm shown"));
    let other = if shown == first { &second } else { &first };
    answer("stop-alarm", &shown);
    assert_eq!(window.page(), "ringing");
    assert_eq!(panel.item().as_ref(), Some(other));
    answer("stop-alarm", other);
    assert_eq!(window.page(), "main");
    window.destroy();
}

/// A zone change sets a waiting alarm for its wall-clock time in the new
/// zone (F6): the service's, as the window shows it.
fn rezoned() {
    let clock = clock();
    let window = alarm_window(&clock);
    let face = window.alarm();
    let item = alarm_added(&face, set(&clock, 10, 0, ""));
    let at = |text: &str| {
        text.parse::<Timestamp>()
            .unwrap_or_else(|error| panic!("{}", said(&error)))
    };
    assert_eq!(item.alarm().ring_time(), Some(at("2024-03-05T09:00:00Z")));
    let london = TimeZone::get("Europe/London").unwrap_or_else(|error| panic!("{}", said(&error)));
    clock.set_zone(london.clone());
    engine().clocks().set_zone(london);
    bus_drained();
    assert_eq!(item.alarm().ring_time(), Some(at("2024-03-05T10:00:00Z")));
    assert_eq!(item.time_label(), written(10, 0));
    window.destroy();
}

/// An alarm at a time, with a ring time where it is on.
fn alarm_of(hour: u8, minute: u8, name: &str, days: Weekdays, ring: Option<i64>) -> Alarm {
    let mut alarm = Alarm::new(crate::new_id(), hour, minute);
    name.clone_into(&mut alarm.name);
    alarm.days = days;
    alarm.ring_minutes = 1;
    alarm.restore(
        ring.map(|second| {
            Timestamp::from_second(second).unwrap_or_else(|error| panic!("{}", said(&error)))
        }),
        State::Ready,
    );
    alarm
}

/// The list of an alarm off, one repeating on weekdays, one on, and one
/// missed while nobody answered it, as the service holds them.
fn listed() {
    // Twelve minutes before the clocks' start, so that the last is missed
    // by then.
    let clock = clock();
    let earlier =
        Timestamp::from_second(START - 12 * 60).unwrap_or_else(|error| panic!("{}", said(&error)));
    let early = Clock::fixed(
        earlier,
        clock.zone(),
        crate::BOOT,
        clock.words(),
        crate::identifiers(),
    );
    let alarms = vec![
        alarm_of(18, 0, "Gym", Weekdays::NONE, None),
        alarm_of(
            7,
            30,
            "Wake",
            Weekdays::WORKDAYS,
            Some(START + 22 * 3600 - 11 * 60),
        ),
        alarm_of(12, 15, "", Weekdays::NONE, Some(START + 2 * 3600 + 34 * 60)),
        alarm_of(9, 30, "Call", Weekdays::NONE, Some(START - 11 * 60)),
    ];
    let window = window_of_alarms(&early, &alarms);
    advance(&early, MINUTE * 12);
    let items = window.alarm().alarms();
    assert_eq!(items.len(), 4);
    assert!(!items[0].active() && !items[0].missed());
    assert!(items[1].active() && items[1].repeating());
    assert_eq!(items[1].days_label(), "Weekdays");
    assert!(items[2].active());
    assert_eq!(items[2].title(), "Alarm", "an alarm without a name");
    assert!(items[3].missed(), "its ringing ended unanswered");
    assert_eq!(
        window.alarm().toast_title(),
        None,
        "alarms another set are not toasted"
    );
    looks(&window, "alarm-list");
    narrowest(&window, "alarm-list");
    window.destroy();
}

/// A record that does not read is left out, the others read; what is not
/// the service's records is no change at all.
fn unread_records() {
    let clock = clock();
    let window = alarm_window(&clock);
    let mut broken = record::alarm_record(&alarm_of(8, 0, "", Weekdays::NONE, None));
    broken[0].1 = Value::Text("not an identifier".to_owned());
    let kept = record::alarm_record(&alarm_of(8, 0, "Kept", Weekdays::NONE, None));
    let unread: Record = vec![("id".to_owned(), Value::Text("timer-1".to_owned()))];
    let said_records = |body: Vec<atomos_dbus::value::Value>| {
        let connection = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let signal = Message::signal(interface::PATH, interface::INTERFACE, interface::CHANGED)
            .and_then(|signal| signal.with_body(body))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        carried::send(&connection, &signal).unwrap_or_else(|error| panic!("{}", said(&error)));
        bus_drained();
    };
    said_records(vec![
        records::written(&[broken, kept]),
        records::written(&[unread]),
    ]);
    let items = window.alarm().alarms();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].name(), "Kept");
    assert_eq!(window.timer().timers().len(), 0);
    said_records(vec![atomos_dbus::value::Value::from("not records")]);
    assert_eq!(
        window.alarm().alarms().len(),
        1,
        "what does not read is no change"
    );
    window.destroy();
}

/// A stranger on the bus -- a connection that does not own the service's
/// name -- says the service's `Changed` from its path: the Clocks do not
/// hear it. Breaker: subscribing to `Changed` of any sender
/// (`carried::subscribe` in `AlarmService::follow` given `None`) shows the
/// stranger's alarm.
fn stranger_s_changed() {
    let clock = clock();
    serve(&clock);
    let window = alarm_window(&clock);
    until_undrained("the service read", || window.alarm().alarms().is_empty());
    let stranger = atomos_desktop_testkit::activation::App::served("test.atomos.Stranger")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let kept = record::alarm_record(&alarm_of(8, 0, "Forged", Weekdays::NONE, None));
    let signal =
        interface::changed(&[kept], &[]).unwrap_or_else(|error| panic!("{}", said(&error)));
    carried::send(stranger.connection(), &signal)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let name = stranger
        .connection()
        .unique_name()
        .unwrap_or_else(|| panic!("the stranger has no name"));
    atomos_desktop_testkit::wait::answered_through(
        &gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        &name,
    );
    bus_drained();
    assert_eq!(window.alarm().alarms().len(), 0);
    window.destroy();
}

/// A stranger says, in a `NameOwnerChanged` of its own, that the alarm
/// service's name came to it and that its owner left it: the Clocks read
/// the service neither again nor less for it -- their listeners are told
/// nothing. Breaker: a subscription that took `NameOwnerChanged` of any
/// sender (`carried::subscribe` in `AlarmService::follow` given `None` for
/// the bus's name) asks `Get` again and tells its listeners once more.
fn forged_owner_change() {
    let clock = clock();
    serve(&clock);
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let client = AlarmService::on(Some(bus.clone()), interface::NAME.word());
    let told = Rc::new(Cell::new(0_u32));
    let counted = Rc::clone(&told);
    client.connect_changed(move |_| counted.set(counted.get() + 1));
    // Told twice, the service read and the boot's identity read, each
    // once: the second comes of a task of its own, at a time of its own.
    until_undrained("the service and the boot read", || {
        client.is_read() && told.get() == 2
    });
    bus_drained();
    let before = told.get();
    let stranger = atomos_desktop_testkit::activation::App::served("test.atomos.Forger")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let forger = stranger
        .connection()
        .unique_name()
        .unwrap_or_else(|| panic!("the stranger has no name"));
    let owner = bus
        .unique_name()
        .unwrap_or_else(|| panic!("the service has no name"));
    for (old, new) in [("", forger.as_str()), (owner.as_str(), "")] {
        let change = Message::signal(
            atomos_dbus::specified::BUS_PATH,
            atomos_dbus::specified::BUS,
            "NameOwnerChanged",
        )
        .and_then(|signal| {
            signal.with_body(vec![interface::NAME.word().into(), old.into(), new.into()])
        })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        carried::send(stranger.connection(), &change)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    atomos_desktop_testkit::wait::answered_through(&bus, &forger);
    bus_drained();
    assert_eq!(told.get(), before, "told again for a forged owner change");
    assert!(client.is_read());
}

/// The client of a service whose name no one owns, then owned: the bus
/// says the name came to an owner, and the client asks it `Get` anew --
/// the refusal kept is the new owner's, no longer the bus's that no one
/// owned it. Breaker: no subscription to `NameOwnerChanged` in
/// `AlarmService::follow` (or one of the name gone, not come) leaves the
/// bus's refusal kept.
fn new_owner() {
    const LATER: &str = "test.atomos.AlarmsLater";
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let client = AlarmService::on(Some(bus), LATER);
    until_undrained("the call to a name of no owner refused", || {
        client.failure().is_some()
    });
    let unknown = client.failure().unwrap_or_default();
    assert!(
        unknown.contains("org.freedesktop.DBus.Error.ServiceUnknown"),
        "{unknown}"
    );
    assert_eq!(
        journal::awaited(Sought::Text(&unknown)).priority,
        Priority::Warning
    );
    let taker = atomos_desktop_testkit::activation::App::served(LATER)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("read anew", || client.failure() != Some(unknown.clone()));
    let refusal = client.failure().unwrap_or_default();
    assert!(
        refusal.starts_with("the alarm service did not take Get: org.freedesktop.DBus.Error."),
        "{refusal}"
    );
    assert!(!refusal.contains("ServiceUnknown"), "{refusal}");
    assert_eq!(
        journal::awaited(Sought::Text(&refusal)).priority,
        Priority::Warning
    );
    assert!(!client.is_read());
    drop(taker);
}

/// The client's own connection to the bus closed after it read the
/// service: a change asked then is refused -- its caller told, the
/// failure kept without an error's name, as the bus gave none. Breaker:
/// naming every failure as a refusal of the service's (`named` in
/// `AlarmService::asked` without its other arm) says a name no one gave.
fn bus_gone_under_a_call() {
    let clock = clock();
    serve(&clock);
    let address = gio::dbus_address_get_for_bus_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let own = gio::DBusConnection::for_address_sync(
        &address,
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        gio::Cancellable::NONE,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let client = AlarmService::on(Some(own.clone()), interface::NAME.word());
    until_undrained("the service read", || client.is_read());
    own.close_sync(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let refused = Rc::new(Cell::new(false));
    let told = Rc::clone(&refused);
    client.call_or(&Call::RemoveAlarm("none".to_owned()), move || {
        told.set(true);
    });
    until_undrained("the call refused", || refused.get());
    let failure = client.failure().unwrap_or_default();
    assert!(
        failure.starts_with("the alarm service did not take RemoveAlarm: "),
        "{failure}"
    );
    assert_eq!(
        journal::awaited(Sought::Text(&failure)).priority,
        Priority::Warning
    );
}

/// An alarm without a sound rings, without the bell.
fn silent() {
    let clock = clock();
    let window = alarm_window(&clock);
    let mut alarm = set(&clock, 9, 42, "");
    alarm.sound = Sound::Silent;
    let item = alarm_added(&window.alarm(), alarm);
    advance(&clock, MINUTE);
    assert!(item.ringing());
    assert!(!engine().is_ringing());
    item.stop();
    bus_drained();
    assert!(!item.ringing());
    window.destroy();
}

/// A face nobody attached knows no alarm and opens nothing; attached
/// outside a window, it shows the service's alarms but has nowhere to
/// toast.
fn face_alone() {
    let face = glib::Object::new::<AlarmFace>();
    let clock = clock();
    face.add(set(&clock, 10, 0, ""));
    assert_eq!(face.alarms(), Vec::<AlarmItem>::new());
    assert!(!face.is_read());
    assert!(face.item("nothing").is_none());
    assert!(face.activate_new().is_none());
    assert!(face.edit("nothing").is_none());
    face.remove("nothing");
    face.stop("nothing");
    face.snooze("nothing");
    assert_eq!(face.toast_title(), None);
    serve(&clock);
    face.attach(&clock, &AlarmService::session());
    bus_drained();
    assert!(face.is_read());
    let item = alarm_added(&face, set(&clock, 10, 0, ""));
    assert_eq!(face.toast_title(), None, "outside a window, no toast");
    let other = alarm_added(&face, Alarm::new(crate::new_id(), 7, 0));
    assert!(other.active(), "an alarm added is set to ring");
    assert_eq!(held_alarms().len(), 2);
    face.remove(&other.identifier());
    bus_drained();
    assert!(item.conflicts(&set(&clock, 10, 0, "")));
    assert!(!item.conflicts(&set(&clock, 10, 1, "")));
    assert_eq!(held_alarms().len(), 1);
    // Ringing outside a window is said to whoever listens.
    let rang = Rc::new(Cell::new(false));
    face.connect_closure(
        "ring",
        false,
        glib::closure_local!(
            #[strong]
            rang,
            move |_: AlarmFace, _: AlarmItem| rang.set(true)
        ),
    );
    advance(&clock, MINUTE * 19);
    assert!(rang.get());
    face.stop(&item.identifier());
    bus_drained();
    assert!(!engine().is_ringing());
    face.remove(&item.identifier());
    bus_drained();
    assert_eq!(face.alarms(), Vec::<AlarmItem>::new());
}

/// The day picker: the toggles from the locale's first weekday, each with
/// its letter, named by its day; a toggle counts its day.
fn day_picker() {
    let clock = clock();
    let window = alarm_window(&clock);
    let setup = new_dialog(&window);
    let picker = part::<DayPickerRow>(&setup, "repeats");
    let toggles = picker.toggles();
    let days: Vec<Weekday> = toggles.iter().map(|(day, _)| *day).collect();
    assert_eq!(
        days,
        [
            Weekday::Sunday,
            Weekday::Monday,
            Weekday::Tuesday,
            Weekday::Wednesday,
            Weekday::Thursday,
            Weekday::Friday,
            Weekday::Saturday
        ]
    );
    let (_, sunday) = &toggles[0];
    assert_eq!(sunday.label().as_deref(), Some("S"));
    assert_eq!(sunday.tooltip_text().as_deref(), Some("Sunday"));
    assert!(gtk::test_accessible_has_property(
        sunday,
        gtk::AccessibleProperty::Label
    ));
    let changes = std::rc::Rc::new(std::cell::Cell::new(0));
    picker.connect_days_changed(glib::clone!(
        #[strong]
        changes,
        move |_| changes.set(changes.get() + 1)
    ));
    sunday.set_active(true);
    toggles[6].1.set_active(true);
    bus_drained();
    assert_eq!(picker.days(), Weekdays::WEEKEND);
    assert_eq!(changes.get(), 2);
    sunday.set_active(false);
    assert_eq!(picker.days(), Weekdays::NONE.with(Weekday::Saturday, true));
    assert_eq!(setup.alarm().days, picker.days());
    act(&setup, "setup.cancel", None);
    window.destroy();
}

/// A counter of the calls of a bell's `then`, and the `then` that counts.
fn told() -> (Rc<Cell<u32>>, impl Fn() + 'static) {
    let count = Rc::new(Cell::new(0));
    let then = glib::clone!(
        #[strong]
        count,
        move || count.set(count.get() + 1)
    );
    (count, then)
}

/// A failure planted in a stream, as a media backend reports one.
fn planted() -> glib::Error {
    glib::Error::new(glib::FileError::Io, "a planted failure")
}

/// A bell of a sound the resource does not hold: the bell tells whoever
/// rang it, once, rings no longer, and is stopped and rung again all the
/// same.
///
/// Verifies: R13.2. Technique: fault-injection -- a sound the resource
/// does not hold, the failure GTK reports itself. Oracle: specification --
/// the ringer told once, the bell not ringing, its stream holding the
/// error.
fn bell_failing() {
    let bell = Bell::new();
    assert!(!bell.is_ringing());
    let (count, then) = told();
    bell.ring("no-such-sound.oga", false, then);
    until("the failure of a sound the resource does not hold", || {
        count.get() > 0
    });
    let context = glib::MainContext::default();
    while context.iteration(false) {}
    assert_eq!(count.get(), 1, "the ringer is told once");
    assert!(!bell.is_ringing(), "a failed bell rings no longer");
    assert!(
        bell.stream().and_then(|stream| stream.error()).is_some(),
        "the bell keeps the failed stream until it is stopped"
    );
    bell.stop();
    assert_eq!(bell.stream(), None);
    let (_, then) = told();
    bell.ring("complete.oga", true, then);
    assert!(bell.is_ringing());
    drop(bell);
}

/// A stream that fails while it plays: GTK pauses it and leaves it not
/// ended (`gtk_media_stream_gerror`), so the bell reads the error itself,
/// says it once, in the journal as a warning, and rings no longer.
///
/// Verifies: R13.2, R22.18. Technique: fault-injection -- an error
/// planted in a playing stream, then a second one. Oracle: observation --
/// GTK's own stream's state; specification -- the ringer told once.
fn bell_stream_failing() {
    let bell = Bell::new();
    let (count, then) = told();
    bell.ring("complete.oga", true, then);
    let stream = bell
        .stream()
        .unwrap_or_else(|| panic!("a rung bell has a stream"));
    assert!(stream.is_playing(), "a rung stream plays");
    assert!(bell.is_ringing());
    stream.set_error(planted());
    // What GTK does with a stream that fails, which the bell relies on.
    assert_eq!(
        stream.error().map(|error| error.to_string()).as_deref(),
        Some("a planted failure"),
        "the stream holds its error"
    );
    assert!(!stream.is_playing(), "GTK pauses a stream that fails");
    assert!(
        !stream.is_ended(),
        "GTK leaves a stream that fails not ended, so ended alone cannot tell it"
    );
    assert!(!bell.is_ringing(), "a failed bell rings no longer");
    assert_eq!(count.get(), 1, "the ringer is told when it fails");
    let unrung = Sought::Message(&CLOCKS_BELL_NOT_RUNG);
    let failure = journal::awaited(unrung);
    assert_eq!(failure.priority, Priority::Warning);
    // GLib's error by its code's name: its text withheld, as it may name
    // the sound's file (CONTRIBUTING §12d).
    assert_eq!(
        failure.text,
        "a sound could not be played: G_FILE_ERROR_IO (its text withheld)"
    );
    // GTK keeps the first error; a second neither replaces it nor tells
    // the ringer again.
    stream.set_error(glib::Error::new(glib::FileError::Noent, "a second"));
    assert_eq!(
        stream.error().map(|error| error.to_string()).as_deref(),
        Some("a planted failure")
    );
    assert_eq!(count.get(), 1, "the ringer is told once");
    assert_eq!(journal::count(unrung), 1, "the journal is told once");
    bell.stop();
    assert_eq!(bell.stream(), None);
}

/// The sound chooser's preview through its states: silent, ringing when a
/// sound is chosen, failed when its stream fails -- its mark gone and a
/// toast saying so -- ringing again when it is chosen again, and stopped
/// by choosing it once more.
///
/// Verifies: R13.2. Technique: state-transition -- silent to ringing,
/// ringing to failed, failed to ringing, ringing to stopped. Oracle:
/// specification -- the items' marks, the stream's state and the toast's
/// words.
fn preview_failing() {
    let clock = clock();
    let window = alarm_window(&clock);
    let setup = new_dialog(&window);
    let chooser = chooser_of(&setup);
    WidgetExt::activate(&part::<adw::ActionRow>(&setup, "sound_row"));
    bus_drained();
    let item = |word: &str| {
        chooser
            .items()
            .into_iter()
            .find(|item| item.word() == word)
            .unwrap_or_else(|| panic!("no {word}"))
    };
    // Silent: the chosen sound is marked, and nothing plays.
    assert!(item("toys").selected() && !item("toys").ringing());
    assert_eq!(chooser.preview(), None);
    // Silent to ringing: a sound chosen plays.
    chooser.choose("bird");
    assert!(item("bird").selected() && item("bird").ringing());
    // Ringing to failed: the stream fails, the mark goes, a toast says so.
    let stream = chooser
        .preview()
        .unwrap_or_else(|| panic!("a sound chosen has a preview"));
    stream.set_error(planted());
    assert!(item("bird").selected(), "the failed sound stays chosen");
    assert!(!item("bird").ringing(), "the failed preview's mark is gone");
    toasted(&window, "The sound could not be played");
    // Failed to ringing: chosen again, it plays again, on a new stream.
    chooser.choose("bird");
    assert!(item("bird").ringing());
    let again = chooser
        .preview()
        .unwrap_or_else(|| panic!("a sound chosen again has a preview"));
    assert_ne!(again, stream, "a new stream plays");
    assert!(again.error().is_none() && again.is_playing());
    // Ringing to stopped: chosen once more, the preview stops.
    chooser.choose("bird");
    assert!(item("bird").selected() && !item("bird").ringing());
    assert_eq!(chooser.preview(), None);
    act(&setup, "setup.cancel", None);
    window.destroy();
}

/// The ringing page as a person and a screen reader meet it.
fn ringing_drawn() {
    let clock = clock();
    let window = window_of_alarms(
        &clock,
        &[alarm_of(
            9,
            42,
            "Morning run",
            Weekdays::NONE,
            Some(START + 60),
        )],
    );
    let item = window.alarm().alarms().remove(0);
    advance(&clock, MINUTE);
    assert_eq!(window.page(), "ringing");
    looks(&window, "alarm-ringing");
    item.stop();
    bus_drained();
    window.destroy();
}

/// An alarm whose time is edited takes its place in the list anew.
fn resorted() {
    let clock = clock();
    let window = alarm_window(&clock);
    let face = window.alarm();
    let eight = alarm_added(&face, set(&clock, 8, 0, "Eight"));
    let ten = alarm_added(&face, set(&clock, 10, 0, "Ten"));
    // The list's order, which the list box keeps apart from its
    // children's.
    let list = of_type::<gtk::ListBox>(&face).remove(0);
    let order = || -> Vec<String> {
        (0..)
            .map_while(|index| list.row_at_index(index))
            .filter_map(|row| row.downcast::<AlarmRow>().ok())
            .filter_map(|row| row.item().map(|item| item.name()))
            .collect()
    };
    let at = |item: &AlarmItem, hour: u8| {
        let mut alarm = item.alarm();
        alarm.hour = hour;
        face.add(alarm);
        bus_drained();
    };
    assert_eq!(order(), ["Eight", "Ten"]);
    at(&ten, 6);
    assert_eq!(order(), ["Ten", "Eight"]);
    at(&eight, 9);
    assert_eq!(order(), ["Ten", "Eight"]);
    window.destroy();
}

/// A row that is gone leaves no handler on its alarm: the list makes and
/// drops rows as it is sorted and filtered.
fn row_gone() {
    let clock = clock();
    let item = AlarmItem::new(set(&clock, 7, 0, ""), &clock, None);
    let notify = glib::subclass::SignalId::lookup("notify", glib::Object::static_type())
        .unwrap_or_else(|| panic!("no notify signal"));
    let watched = |property: &str| {
        glib::signal::signal_has_handler_pending(
            &item,
            notify,
            Some(glib::Quark::from_str(property)),
            true,
        )
    };
    let row = AlarmRow::new(&item);
    assert!(watched("missed"));
    drop(row);
    assert!(!watched("missed"));
    assert!(!watched("active"));
    // An item of no service asks nothing; switched as it is, it does not
    // ask at all.
    item.set_active(true);
    item.set_active(false);
    item.snooze();
    item.stop();
    assert!(item.active(), "nothing changes but what the service says");
}

/// A face outside a window says that an alarm rings once, as the service
/// says it, and stops it.
fn rings_outside_a_window() {
    let clock = clock();
    serve(&clock);
    let face: AlarmFace = glib::Object::new();
    face.attach(&clock, &AlarmService::session());
    let rung = Rc::new(Cell::new(0_u32));
    let counted = rung.clone();
    face.connect_closure(
        "ring",
        false,
        glib::closure_local!(move |_: AlarmFace, _: AlarmItem| counted.set(counted.get() + 1)),
    );
    let item = alarm_added(&face, set(&clock, 9, 42, ""));
    advance(&clock, MINUTE);
    assert!(item.ringing());
    assert_eq!(rung.get(), 1, "the face says it rings");
    // A face attached while the alarm rings says so at once.
    let late: AlarmFace = glib::Object::new();
    let told = Rc::new(Cell::new(false));
    late.connect_closure(
        "ring",
        false,
        glib::closure_local!(
            #[strong]
            told,
            move |_: AlarmFace, _: AlarmItem| told.set(true)
        ),
    );
    late.attach(&clock, &AlarmService::session());
    bus_drained();
    assert!(told.get());
    face.stop(&item.identifier());
    bus_drained();
    assert!(!item.ringing());
    assert_eq!(rung.get(), 1);
}

/// No alarm service to reach -- none owns its name, or there is no bus:
/// the faces show nothing, ask in vain, and say so, in the journal as a
/// warning; nothing breaks.
fn unserved() {
    let clock = clock();
    let connection = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let nobody = AlarmService::on(Some(connection), "de.ts13.atomos.Clocks.Alarms.Nobody");
    let refused = Rc::new(Cell::new(0_u32));
    nobody.connect_refused(glib::clone!(
        #[strong]
        refused,
        move || refused.set(refused.get() + 1)
    ));
    let alarms: AlarmFace = glib::Object::new();
    alarms.attach(&clock, &nobody);
    let timers: TimerFace = glib::Object::new();
    timers.attach(&clock, &nobody);
    until_undrained("the failed reading", || nobody.failure().is_some());
    let reading = nobody.failure().unwrap_or_default();
    let unread = journal::awaited(Sought::Text(&reading));
    assert_eq!(unread.priority, Priority::Warning);
    assert_eq!(refused.get(), 0, "a reading is no change a person asked");
    assert!(!alarms.is_read() && !timers.is_read());
    alarms.add(set(&clock, 10, 0, ""));
    timers.start(&Timer::new(crate::new_id(), 5, String::new()));
    until_undrained("the changes refused", || refused.get() == 3);
    assert!(alarms.alarms().is_empty() && timers.timers().is_empty());
    let failure = nobody.failure().unwrap_or_default();
    assert!(failure.contains("StartTimer"), "{failure}");
    assert!(
        failure.ends_with(": org.freedesktop.DBus.Error.ServiceUnknown (its text withheld)"),
        "{failure}"
    );
    let untaken = journal::awaited(Sought::Text(&failure));
    assert_eq!(untaken.priority, Priority::Warning);
    assert!(format!("{nobody:?}").contains("Nobody"));
    // A switch is shown at once, and as the service holds it again where
    // the service did not take it.
    let switched = AlarmItem::new(set(&clock, 10, 0, ""), &clock, Some(&nobody));
    assert!(switched.active());
    switched.switch(false);
    assert!(!switched.active(), "shown at once");
    until_undrained("the switch shown as held again", || switched.active());
    // An item gone before the service's word is shown no more.
    let before = refused.get();
    let gone = AlarmItem::new(set(&clock, 11, 0, ""), &clock, Some(&nobody));
    gone.switch(false);
    drop(gone);
    until_undrained("the switch of an item gone refused", || {
        refused.get() == before + 1
    });
    // No bus at all.
    let unbussed = AlarmService::on(None, interface::NAME.word());
    assert!(unbussed.failure().is_some());
    let unreached = unbussed.failure().unwrap_or_default();
    let unasked = journal::awaited(Sought::Text(&unreached));
    assert_eq!(unasked.priority, Priority::Warning);
    let counted = Rc::new(Cell::new(0_u32));
    unbussed.connect_refused(glib::clone!(
        #[strong]
        counted,
        move || counted.set(counted.get() + 1)
    ));
    unbussed.call(&Call::RemoveAlarm("alarm-none".to_owned()));
    assert_eq!(counted.get(), 1);
    assert!(
        unbussed
            .failure()
            .is_some_and(|failure| failure.starts_with("RemoveAlarm"))
    );
    let removal = unbussed.failure().unwrap_or_default();
    let unremoved = journal::awaited(Sought::Text(&removal));
    assert_eq!(unremoved.priority, Priority::Warning);
    let alone = AlarmItem::new(set(&clock, 10, 0, ""), &clock, Some(&unbussed));
    alone.switch(false);
    assert!(alone.active(), "no bus: shown as held again at once");
    assert_eq!(counted.get(), 2);
    alone.switch(true);
    assert_eq!(
        counted.get(),
        2,
        "switched as it is shown, nothing is asked"
    );
    bus_drained();
}

/// A row made without its item, as a template would make it, binds
/// nothing and shows nothing.
fn rows_alone() {
    let alarm_row = glib::Object::new::<AlarmRow>();
    assert_eq!(alarm_row.item(), None);
    assert!(!alarm_row.has_css_class("active"));
    let sound_row = glib::Object::new::<SoundRow>();
    assert_eq!(sound_row.item(), None);
    assert_eq!(sound_row.action_name(), None);
}
