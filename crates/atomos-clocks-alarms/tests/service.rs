// SPDX-License-Identifier: GPL-3.0-or-later

//! The alarm service (decision 0138), on a bus of its own: the engine on
//! fixed clocks and a silent bell -- an alarm rung, stopped, snoozed and
//! missed, a timer ended, both kept across a restart, the clocks set and
//! the zone changed, the wake asked of a broker the test plays -- the
//! service's interface and notifications on the bus, and the program
//! itself, started as the session would start it, ringing a timer while
//! no Clocks runs and gone once it is idle.
//!
//! The harness runs every test on one thread with the main context, as
//! the service runs (decision 0104); the bus is the harness's private one,
//! and the notification server on it is the test's.

use std::cell::{Cell, RefCell};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_clocks_alarms::bell::{Bell, Sink};
use atomos_clocks_alarms::clocks::Clocks;
use atomos_clocks_alarms::engine::{self, Engine, Outside};
use atomos_clocks_alarms::live;
use atomos_clocks_alarms::service::{Service, Setup};
use atomos_clocks_alarms::store;
use atomos_clocks_alarms::wake::{self, Waker};
use atomos_clocks_interface::interface::{self, Call, Refusal};
use atomos_clocks_interface::{files, records};
use atomos_clocks_model::alarm::{self, Alarm};
use atomos_clocks_model::moment::Moment;
use atomos_clocks_model::record::{self, Value};
use atomos_clocks_model::schedule::{ALARM_LIMIT, WAKE_LEAD};
use atomos_clocks_model::timer::{self, Timer};
use atomos_clocks_model::{SignedDuration, TimeZone, Timestamp};
use atomos_dbus::description::Object;
use atomos_dbus::message::Message;
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::wait::{ran_for, until, until_within};
use atomos_desktop_testkit::warnings;
use atomos_journal::Priority;
use atomos_journal::message::clocks_alarms::ALARMS_SERVICE_NOT_STARTED;
use atomos_notifications_interface::freedesktop;
use atomos_palette::Accent;
use atomos_shell_interface::interface::{GET_ITEMS, ITEMS_CHANGED};
use atomos_shell_model::provided::{Item, LIVE_ITEMS, Time};
use atomos_testkit::timeout::Timeout;
use atomos_wake_interface::protocol::Request;
use gio::prelude::*;

/// A second, the unit the tests move their clocks and spans by.
const SECOND: Duration = Duration::from_secs(1);

/// A day, after which the tests' alarm, set for every day, rings again.
const DAY: Duration = Duration::from_hours(24);

fn main() -> ExitCode {
    // GStreamer first, before the harness starts GTK or GLib's loop, as the
    // program's own main starts it (atomos_gstreamer). It starts in both of
    // the harness's processes: in the one that holds the display, before
    // its first other thread, at the cost of one start.
    atomos_gstreamer::start();
    // In this order: the tests that register on the bus at the interface's
    // path come before the one that leaves the service registered there.
    Harness::new([engine_tests(), service_tests()].concat())
        .run()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The tests of the engine, on fixed clocks.
fn engine_tests() -> Vec<Test> {
    vec![
        Test::new(
            "an_alarm_rings_at_its_time_and_stops_when_stopped",
            an_alarm_rings_at_its_time_and_stops_when_stopped,
        ),
        Test::new(
            "a_snoozed_alarm_rings_again_after_its_snooze_minutes",
            a_snoozed_alarm_rings_again_after_its_snooze_minutes,
        ),
        Test::new(
            "an_alarm_rung_unanswered_is_missed_after_its_ring_minutes",
            an_alarm_rung_unanswered_is_missed_after_its_ring_minutes,
        ),
        Test::new(
            "a_timer_ends_once_rings_once_and_lets_the_service_go",
            a_timer_ends_once_rings_once_and_lets_the_service_go,
        ),
        Test::new(
            "alarms_and_timers_are_kept_across_a_restart_of_the_machine",
            alarms_and_timers_are_kept_across_a_restart_of_the_machine,
        ),
        Test::new(
            "an_alarm_ringing_as_the_service_ended_is_said_and_rung_again",
            an_alarm_ringing_as_the_service_ended_is_said_and_rung_again,
        ),
        Test::new(
            "a_change_of_zone_while_the_service_did_not_run_moves_the_alarms",
            a_change_of_zone_while_the_service_did_not_run_moves_the_alarms,
        ),
        Test::new(
            "a_file_that_cannot_be_read_stops_the_start_and_is_left_alone",
            a_file_that_cannot_be_read_stops_the_start_and_is_left_alone,
        ),
        Test::new(
            "the_program_ends_failed_rather_than_write_over_a_file_it_cannot_read",
            the_program_ends_failed_rather_than_write_over_a_file_it_cannot_read,
        ),
        Test::new(
            "the_program_ends_failed_where_no_state_directory_is_named",
            the_program_ends_failed_where_no_state_directory_is_named,
        ),
        Test::new(
            "a_setting_of_the_time_and_a_change_of_zone_move_the_alarms",
            a_setting_of_the_time_and_a_change_of_zone_move_the_alarms,
        ),
        Test::new(
            "commands_on_nothing_and_malformed_records_are_refused",
            commands_on_nothing_and_malformed_records_are_refused,
        ),
        Test::new(
            "the_wake_is_asked_of_the_broker_and_asked_again_after_it_left",
            the_wake_is_asked_of_the_broker_and_asked_again_after_it_left,
        ),
    ]
}

/// The tests of the engine where something fails, of the waker, the
/// service and the program.
fn service_tests() -> Vec<Test> {
    vec![
        Test::new(
            "clocks_that_cannot_be_read_refuse_every_command_and_ring_nothing",
            clocks_that_cannot_be_read_refuse_every_command_and_ring_nothing,
        ),
        Test::new(
            "a_failed_write_is_said_and_the_schedule_kept_as_it_changed",
            a_failed_write_is_said_and_the_schedule_kept_as_it_changed,
        ),
        Test::new(
            "a_kept_record_that_does_not_read_is_left_out_and_the_rest_kept",
            a_kept_record_that_does_not_read_is_left_out_and_the_rest_kept,
        ),
        Test::new(
            "the_records_on_the_wire_are_the_bytes_gdbus_wrote",
            the_records_on_the_wire_are_the_bytes_gdbus_wrote,
        ),
        Test::new(
            "the_bell_goes_on_for_another_alarm_and_one_sound_rings_for_timers_ending_together",
            the_bell_goes_on_for_another_alarm_and_one_sound_rings_for_timers_ending_together,
        ),
        Test::new(
            "a_change_while_an_alarm_rings_leaves_its_bell_ringing",
            a_change_while_an_alarm_rings_leaves_its_bell_ringing,
        ),
        Test::new(
            "the_service_refuses_calls_before_it_starts_and_starts_once",
            the_service_refuses_calls_before_it_starts_and_starts_once,
        ),
        Test::new(
            "a_service_whose_object_is_taken_on_the_bus_does_not_register",
            a_service_whose_object_is_taken_on_the_bus_does_not_register,
        ),
        Test::new(
            "a_refused_wake_is_kept_and_one_that_could_not_be_sent_is_asked_again",
            a_refused_wake_is_kept_and_one_that_could_not_be_sent_is_asked_again,
        ),
        Test::new(
            "a_broker_not_there_yet_is_reached_by_a_later_try_with_the_wake_wanted_then",
            a_broker_not_there_yet_is_reached_by_a_later_try_with_the_wake_wanted_then,
        ),
        Test::new(
            "an_alarm_whose_sound_is_silence_never_takes_the_bell",
            an_alarm_whose_sound_is_silence_never_takes_the_bell,
        ),
        Test::new(
            "the_service_serves_its_timers_and_its_ringing_and_next_alarms_as_live_items",
            the_service_serves_its_timers_and_its_ringing_and_next_alarms_as_live_items,
        ),
        Test::new(
            "the_service_answers_its_interface_and_notifies_on_the_bus",
            the_service_answers_its_interface_and_notifies_on_the_bus,
        ),
        Test::new(
            "the_program_rings_a_timer_with_no_clocks_open_and_then_exits",
            the_program_rings_a_timer_with_no_clocks_open_and_then_exits,
        ),
        Test::new(
            "the_program_answers_its_command_line_as_its_tree_says",
            the_program_answers_its_command_line_as_its_tree_says,
        ),
    ]
}

/// The boot every fixed clock is in.
const BOOT: &str = "6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b";

/// Another boot, after a restart.
const NEXT_BOOT: &str = "00000000-1111-2222-3333-444444444444";

/// The instant every fixed clock starts at: Monday, 2 March 2026, 05:59
/// UTC, 06:59 in Berlin -- a minute before the tests' alarm.
const START: i64 = 1_772_431_140;

/// The time since boot every fixed clock starts at: an hour.
const SINCE_BOOT: Duration = SECOND.saturating_mul(3_600);

/// A minute.
const MINUTE: Duration = Duration::from_mins(1);

/// The identifier of the tests' alarm.
const ALARM: &str = "0123456789abcdef0123456789abcdef";

/// The identifier of the tests' timer.
const TIMER: &str = "fedcba9876543210fedcba9876543210";

/// An error said whole.
fn said(error: &dyn std::error::Error) -> String {
    atomos_error::said(error)
}

/// Berlin.
fn berlin() -> TimeZone {
    TimeZone::get("Europe/Berlin").unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// A fixed clock at [`START`] in Berlin.
fn fixed() -> Clocks {
    let wall = Timestamp::from_second(START).unwrap_or_else(|error| panic!("{}", said(&error)));
    Clocks::fixed(BOOT, wall, SINCE_BOOT, berlin())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The record of the tests' alarm: 07:00 every day, snoozed for 5
/// minutes, ringing for 5, its sound `sound`.
fn alarm_record(sound: &str) -> record::Record {
    let mut alarm = Alarm::new(ALARM.to_owned(), 7, 0);
    alarm.days = atomos_clocks_model::weekdays::Weekdays::from_iso_numbers(&[1, 2, 3, 4, 5, 6, 7])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    alarm.snooze_minutes = 5;
    alarm.ring_minutes = 5;
    alarm.sound = atomos_clocks_model::sound::Sound::of_word(sound)
        .unwrap_or_else(|| panic!("{sound} is a sound"));
    record::alarm_record(&alarm)
}

/// `record` with the name `name`.
fn named(mut record: record::Record, name: &str) -> record::Record {
    record.retain(|(key, _)| key != "name");
    record.push(("name".to_owned(), Value::Text(name.to_owned())));
    record
}

/// The record of the tests' timer, stopped, of `seconds`.
fn timer_record(seconds: u32) -> record::Record {
    let timer = Timer::new(TIMER.to_owned(), seconds, "Tea".to_owned());
    let now = Moment {
        boot: BOOT.to_owned(),
        since_boot: SINCE_BOOT,
        wall: Timestamp::UNIX_EPOCH,
    };
    record::timer_record(&timer, &now)
}

/// What the engine did outside.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Happened {
    /// A notification shown, by its identifier.
    Notified(String),
    /// A ringing alarm's notification shown, which the person answers, by
    /// its identifier.
    Rang(String),
    /// A notification withdrawn, by its identifier.
    Withdrawn(String),
    /// The clients told, with how many alarms and timers.
    Changed(usize, usize),
    /// The service held or let go.
    Held(bool),
}

/// What the engine did outside, recorded.
#[derive(Debug, Clone, Default)]
struct Recorded(Rc<RefCell<Vec<Happened>>>);

impl Recorded {
    /// What happened since this was last asked.
    fn taken(&self) -> Vec<Happened> {
        self.0.take()
    }
}

impl Outside for Recorded {
    fn notify(&self, id: &str, _: &gio::Notification) {
        self.0.borrow_mut().push(Happened::Notified(id.to_owned()));
    }

    fn rings(&self, id: &str, _: &gio::Notification) {
        self.0.borrow_mut().push(Happened::Rang(id.to_owned()));
    }

    fn withdraw(&self, id: &str) {
        self.0.borrow_mut().push(Happened::Withdrawn(id.to_owned()));
    }

    fn changed(&self, alarms: &[record::Record], timers: &[record::Record]) {
        self.0
            .borrow_mut()
            .push(Happened::Changed(alarms.len(), timers.len()));
    }

    fn hold(&self, held: bool) {
        self.0.borrow_mut().push(Happened::Held(held));
    }
}

/// An engine on `clocks`, silent, keeping its schedule in `file`, asking
/// the broker at `wake`, and what it does outside.
fn engine_on(clocks: Clocks, file: Option<PathBuf>, wake: Option<&Path>) -> (Rc<Engine>, Recorded) {
    engine_ringing(clocks, file, wake, &Rc::new(Bell::new(Sink::Silent)))
}

/// An engine as [`engine_on`] makes it, ringing `bell`.
fn engine_ringing(
    clocks: Clocks,
    file: Option<PathBuf>,
    wake: Option<&Path>,
    bell: &Rc<Bell>,
) -> (Rc<Engine>, Recorded) {
    let recorded = Recorded::default();
    let engine = Engine::started(
        clocks,
        Rc::clone(bell),
        wake.map(Waker::new),
        file,
        Box::new(recorded.clone()),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    (engine, recorded)
}

/// Carries out `call`, which is to be taken.
fn carried(engine: &Engine, call: Call) {
    if let Err((refusal, why)) = engine.call(call) {
        panic!("{refusal:?}: {why}");
    }
}

/// The tests' alarm, as the engine holds it.
fn the_alarm(engine: &Engine) -> Alarm {
    engine
        .schedule()
        .alarm(ALARM)
        .cloned()
        .unwrap_or_else(|| panic!("the alarm is held"))
}

/// A directory of the test's own.
fn directory() -> tempfile::TempDir {
    tempfile::TempDir::new().unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// A directory of the test's own for a socket: the test kit's, reached by
/// its short link wherever the temporary directory lies (§5d rule 31).
fn socket_directory() -> atomos_testkit::shallow::Directory {
    atomos_testkit::shallow::directory("clocks-broker")
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

fn an_alarm_rings_at_its_time_and_stops_when_stopped() {
    let (engine, recorded) = engine_on(fixed(), None, None);
    assert_eq!(recorded.taken(), Vec::new(), "nothing held, nothing said");
    let shown = format!("{engine:?}");
    assert!(
        shown.starts_with("Engine { schedule: RefCell { value: Schedule {"),
        "{shown}"
    );
    carried(&engine, Call::SetAlarm(alarm_record("beep-beep")));
    assert_eq!(
        recorded.taken(),
        vec![Happened::Changed(1, 0), Happened::Held(true)],
        "an alarm on holds the service"
    );
    // A second before its time, nothing.
    engine.clocks().pass(59 * SECOND);
    assert_eq!(the_alarm(&engine).state(), alarm::State::Ready);
    assert!(!engine.is_ringing());
    engine.clocks().pass(SECOND);
    assert_eq!(the_alarm(&engine).state(), alarm::State::Ringing);
    assert!(engine.is_ringing(), "the bell rings");
    let notification = engine::alarm_notification(ALARM);
    assert_eq!(
        recorded.taken(),
        vec![
            Happened::Rang(notification.clone()),
            Happened::Changed(1, 0)
        ]
    );
    // The records say it rings, as a client reads them.
    let answer = engine
        .call(Call::Get)
        .ok()
        .flatten()
        .unwrap_or_else(|| panic!("Get answers the records"));
    let read = answer.first().map_or_else(Vec::new, records::read);
    assert_eq!(
        read.first()
            .and_then(|kept| record::alarm(kept).ok())
            .map(|alarm| alarm.state()),
        Some(alarm::State::Ringing)
    );
    carried(&engine, Call::StopAlarm(ALARM.to_owned()));
    assert!(!engine.is_ringing(), "stopped, the bell is silent");
    assert_eq!(the_alarm(&engine).state(), alarm::State::Ready);
    assert_eq!(
        the_alarm(&engine).ring_time(),
        Timestamp::from_second(START + 60 + 86_400).ok(),
        "set for the next day"
    );
    assert_eq!(
        recorded.taken(),
        vec![Happened::Withdrawn(notification), Happened::Changed(1, 0)]
    );
    // Off, nothing is pending: the service is let go.
    carried(&engine, Call::SetAlarmActive(ALARM.to_owned(), false));
    assert_eq!(
        recorded.taken(),
        vec![Happened::Changed(1, 0), Happened::Held(false)]
    );
    carried(&engine, Call::RemoveAlarm(ALARM.to_owned()));
    assert_eq!(engine.schedule().alarms(), &[]);
}

fn a_snoozed_alarm_rings_again_after_its_snooze_minutes() {
    let (engine, recorded) = engine_on(fixed(), None, None);
    carried(&engine, Call::SetAlarm(alarm_record("bird")));
    engine.clocks().pass(MINUTE);
    assert!(engine.is_ringing());
    carried(&engine, Call::SnoozeAlarm(ALARM.to_owned()));
    assert_eq!(the_alarm(&engine).state(), alarm::State::Snoozing);
    assert!(!engine.is_ringing());
    recorded.taken();
    engine.clocks().pass((5 * 60 - 1) * SECOND);
    assert!(!engine.is_ringing(), "not before its snooze minutes");
    engine.clocks().pass(SECOND);
    assert!(engine.is_ringing(), "again after them");
    assert_eq!(
        recorded.taken(),
        vec![
            Happened::Rang(engine::alarm_notification(ALARM)),
            Happened::Changed(1, 0)
        ]
    );
}

fn an_alarm_rung_unanswered_is_missed_after_its_ring_minutes() {
    let (engine, recorded) = engine_on(fixed(), None, None);
    carried(&engine, Call::SetAlarm(alarm_record("toys")));
    engine.clocks().pass(MINUTE);
    assert!(engine.is_ringing());
    recorded.taken();
    engine.clocks().pass(5 * MINUTE);
    assert_eq!(the_alarm(&engine).state(), alarm::State::Missed);
    assert!(!engine.is_ringing(), "the bell stops with its ringing");
    assert_eq!(
        recorded.taken(),
        vec![
            Happened::Withdrawn(engine::alarm_notification(ALARM)),
            Happened::Changed(1, 0)
        ]
    );
}

fn a_timer_ends_once_rings_once_and_lets_the_service_go() {
    let (engine, recorded) = engine_on(fixed(), None, None);
    carried(&engine, Call::SetTimer(timer_record(90)));
    assert_eq!(
        recorded.taken(),
        vec![Happened::Changed(0, 1)],
        "stopped, nothing held"
    );
    carried(&engine, Call::StartTimer(TIMER.to_owned()));
    assert_eq!(
        recorded.taken(),
        vec![Happened::Changed(0, 1), Happened::Held(true)]
    );
    engine.clocks().pass(30 * SECOND);
    carried(&engine, Call::PauseTimer(TIMER.to_owned()));
    assert_eq!(
        recorded.taken(),
        vec![Happened::Changed(0, 1)],
        "paused, still held: its live item stands in the top bar"
    );
    engine.clocks().pass(10 * MINUTE);
    assert!(!engine.is_ringing(), "a paused timer does not end");
    carried(&engine, Call::StartTimer(TIMER.to_owned()));
    recorded.taken();
    engine.clocks().pass(60 * SECOND);
    assert_eq!(
        engine.schedule().timer(TIMER).map(Timer::state),
        Some(timer::State::Stopped),
        "ended, set to its whole duration again"
    );
    assert!(engine.is_ringing(), "the timer's sound, once");
    assert_eq!(
        recorded.taken(),
        vec![
            Happened::Notified(engine::TIMER_NOTIFICATION.to_owned()),
            Happened::Changed(0, 1)
        ]
    );
    // Played to its end, the bell falls silent and the service is let go.
    until("the timer's sound to end", || !engine.is_ringing());
    assert_eq!(recorded.taken(), vec![Happened::Held(false)]);
    carried(&engine, Call::ResetTimer(TIMER.to_owned()));
    carried(&engine, Call::RemoveTimer(TIMER.to_owned()));
    assert_eq!(engine.schedule().timers(), &[]);
}

fn alarms_and_timers_are_kept_across_a_restart_of_the_machine() {
    let state = directory();
    let file = files::path(state.path(), files::ALARMS);
    {
        let (engine, _) = engine_on(fixed(), Some(file.clone()), None);
        carried(&engine, Call::SetAlarm(alarm_record("beep-beep")));
        carried(&engine, Call::SetTimer(timer_record(600)));
        carried(&engine, Call::StartTimer(TIMER.to_owned()));
    }
    assert!(file.exists(), "kept in its file");
    // Restarted 2 minutes later by the wall clock, 30 s into a new boot:
    // the timer counts on by the wall clock, and the alarm whose time came
    // while the machine was off rings now.
    let wall =
        Timestamp::from_second(START + 120).unwrap_or_else(|error| panic!("{}", said(&error)));
    let later = Clocks::fixed(NEXT_BOOT, wall, 30 * SECOND, berlin())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (engine, recorded) = engine_on(later, Some(file), None);
    assert_eq!(
        engine.schedule().timer(TIMER).and_then(Timer::deadline),
        Some((30 + 600 - 120) * SECOND)
    );
    assert_eq!(the_alarm(&engine).state(), alarm::State::Ringing);
    assert!(
        recorded
            .taken()
            .contains(&Happened::Rang(engine::alarm_notification(ALARM)))
    );
}

fn an_alarm_ringing_as_the_service_ended_is_said_and_rung_again() {
    let state = directory();
    let file = files::path(state.path(), files::ALARMS);
    {
        let (engine, _) = engine_on(fixed(), Some(file.clone()), None);
        carried(&engine, Call::SetAlarm(alarm_record("beep-beep")));
        engine.clocks().pass(MINUTE);
        assert_eq!(the_alarm(&engine).state(), alarm::State::Ringing);
    }
    // Started again within its ring minutes: it still rings, and its
    // notification with Stop and Snooze is shown again.
    let wall =
        Timestamp::from_second(START + 90).unwrap_or_else(|error| panic!("{}", said(&error)));
    let again = Clocks::fixed(BOOT, wall, SINCE_BOOT + 90 * SECOND, berlin())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (engine, recorded) = engine_on(again, Some(file), None);
    assert_eq!(the_alarm(&engine).state(), alarm::State::Ringing);
    assert!(engine.is_ringing(), "the bell rings again");
    assert_eq!(
        recorded.taken(),
        vec![
            Happened::Rang(engine::alarm_notification(ALARM)),
            Happened::Held(true),
        ],
        "said, and nothing changed"
    );
    carried(&engine, Call::StopAlarm(ALARM.to_owned()));
    assert!(!engine.is_ringing());
}

fn a_change_of_zone_while_the_service_did_not_run_moves_the_alarms() {
    let state = directory();
    let file = files::path(state.path(), files::ALARMS);
    let first = {
        let (engine, _) = engine_on(fixed(), Some(file.clone()), None);
        carried(&engine, Call::SetAlarm(alarm_record("beep-beep")));
        the_alarm(&engine).ring_time()
    };
    // Started again in London, where 07:00 is an hour later.
    let wall = Timestamp::from_second(START).unwrap_or_else(|error| panic!("{}", said(&error)));
    let london = TimeZone::get("Europe/London").unwrap_or_else(|error| panic!("{}", said(&error)));
    let (engine, recorded) = engine_on(
        Clocks::fixed(BOOT, wall, SINCE_BOOT, london)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        Some(file),
        None,
    );
    assert_eq!(
        the_alarm(&engine).ring_time(),
        first.and_then(|at| at.checked_add(SignedDuration::from_hours(1)).ok())
    );
    assert_eq!(
        recorded.taken(),
        vec![Happened::Changed(1, 0), Happened::Held(true)],
        "kept and said"
    );
}

fn a_file_that_cannot_be_read_stops_the_start_and_is_left_alone() {
    let state = directory();
    let file = files::path(state.path(), files::ALARMS);
    // A directory where the file is: it is there, no regular file, and is
    // not opened.
    std::fs::create_dir_all(&file).unwrap_or_else(|error| panic!("{}", said(&error)));
    let started = Engine::started(
        fixed(),
        Rc::new(Bell::new(Sink::Silent)),
        None,
        Some(file.clone()),
        Box::new(Recorded::default()),
    );
    let error = started.err();
    assert!(
        matches!(error, Some(engine::Error::Kept(store::Error::NoFile))),
        "{:?}",
        error.as_ref().map(|error| said(error))
    );
    assert_eq!(
        error.map(|error| said(&error)),
        Some(
            "the alarms and timers kept could not be read: the alarms' store is no regular file"
                .to_owned()
        )
    );
    assert!(file.is_dir(), "left alone");
    // A file not in its normal form is written anew.
    std::fs::remove_dir(&file).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(&file, b"no variant").unwrap_or_else(|error| panic!("{}", said(&error)));
    let (engine, _) = engine_on(fixed(), Some(file.clone()), None);
    assert_eq!(engine.schedule().alarms(), &[]);
    carried(&engine, Call::SetAlarm(alarm_record("beep-beep")));
    let written = std::fs::read(&file).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(files::alarms(&written).is_ok());
}

fn a_setting_of_the_time_and_a_change_of_zone_move_the_alarms() {
    let (engine, recorded) = engine_on(fixed(), None, None);
    carried(&engine, Call::SetAlarm(alarm_record("beep-beep")));
    let first = the_alarm(&engine).ring_time();
    recorded.taken();
    // The zone is now London's: 07:00 there is an hour later.
    engine.clocks().set_zone(
        TimeZone::get("Europe/London").unwrap_or_else(|error| panic!("{}", said(&error))),
    );
    assert_eq!(
        the_alarm(&engine).ring_time(),
        first.and_then(|at| at.checked_add(SignedDuration::from_hours(1)).ok())
    );
    assert_eq!(recorded.taken(), vec![Happened::Changed(1, 0)]);
    // The clock set back a day: the alarm takes the sooner 07:00.
    engine.clocks().set_wall(SignedDuration::from_hours(-24));
    assert_eq!(
        the_alarm(&engine).ring_time(),
        first.and_then(|at| at.checked_add(SignedDuration::from_hours(-23)).ok())
    );
    assert_eq!(recorded.taken(), vec![Happened::Changed(1, 0)]);
}

fn commands_on_nothing_and_malformed_records_are_refused() {
    let (engine, recorded) = engine_on(fixed(), None, None);
    let refusal = |call| {
        engine
            .call(call)
            .map(|_| ())
            .err()
            .map(|(refusal, _)| refusal)
    };
    for call in [
        Call::RemoveAlarm(ALARM.to_owned()),
        Call::SetAlarmActive(ALARM.to_owned(), true),
        Call::StopAlarm(ALARM.to_owned()),
        Call::SnoozeAlarm(ALARM.to_owned()),
        Call::RemoveTimer(TIMER.to_owned()),
        Call::StartTimer(TIMER.to_owned()),
        Call::PauseTimer(TIMER.to_owned()),
        Call::ResetTimer(TIMER.to_owned()),
    ] {
        assert_eq!(refusal(call), Some(Refusal::Unknown));
    }
    let malformed = vec![("id".to_owned(), Value::Text("x".to_owned()))];
    assert_eq!(
        refusal(Call::SetAlarm(malformed.clone())),
        Some(Refusal::Malformed)
    );
    assert_eq!(refusal(Call::SetTimer(malformed)), Some(Refusal::Malformed));
    let why = engine.call(Call::StopAlarm(ALARM.to_owned())).err();
    assert_eq!(
        why.map(|(_, why)| why),
        Some(format!("no alarm or timer is {ALARM:?}"))
    );
    // An alarm that waits is neither stopped nor snoozed.
    carried(&engine, Call::SetAlarm(alarm_record("bird")));
    let waiting = engine.schedule();
    recorded.taken();
    assert_eq!(
        refusal(Call::StopAlarm(ALARM.to_owned())),
        Some(Refusal::NotRinging)
    );
    assert_eq!(
        refusal(Call::SnoozeAlarm(ALARM.to_owned())),
        Some(Refusal::NotRinging)
    );
    assert_eq!(engine.schedule(), waiting);
    assert_eq!(recorded.taken(), Vec::new(), "nothing refused was said");
    carried(&engine, Call::RemoveAlarm(ALARM.to_owned()));
    for number in 0..ALARM_LIMIT {
        let mut alarm = Alarm::new(format!("{number:032x}"), 7, 0);
        alarm.name = String::new();
        carried(&engine, Call::SetAlarm(record::alarm_record(&alarm)));
    }
    assert!(!recorded.taken().is_empty(), "what was taken was said");
    let full = engine.schedule();
    assert_eq!(
        refusal(Call::SetAlarm(alarm_record("beep-beep"))),
        Some(Refusal::Full)
    );
    assert_eq!(engine.schedule(), full, "the refused alarm was not taken");
    assert_eq!(recorded.taken(), Vec::new(), "nothing refused was said");
    // `Get` answers both lists.
    let answer = engine.call(Call::Get).ok().flatten();
    assert_eq!(
        answer.map(|answer| {
            answer
                .iter()
                .map(|value| value.type_of().to_string())
                .collect::<String>()
        }),
        Some("aa{sv}aa{sv}".to_owned())
    );
}

fn clocks_that_cannot_be_read_refuse_every_command_and_ring_nothing() {
    let (engine, recorded) = engine_on(fixed(), None, None);
    carried(&engine, Call::SetAlarm(alarm_record("bird")));
    recorded.taken();
    engine.clocks().refuse(true);
    let unread = Some((Refusal::Failed, "the clocks could not be read".to_owned()));
    assert_eq!(engine.call(Call::Get).err(), unread);
    assert_eq!(
        engine.call(Call::RemoveAlarm(ALARM.to_owned())).err(),
        unread
    );
    // Its time comes, unread, and the clock is set meanwhile: nothing
    // rings, nothing is said -- until the clocks are read again a while
    // later, once, and what came is caught up with.
    engine.clocks().pass(MINUTE);
    engine.clocks().set_wall(SignedDuration::ZERO);
    assert_eq!(the_alarm(&engine).state(), alarm::State::Ready);
    assert!(!engine.is_ringing());
    assert_eq!(recorded.taken(), Vec::new());
    engine.clocks().refuse(false);
    let began = Instant::now();
    until("the clocks read again", || {
        the_alarm(&engine).state() == alarm::State::Ringing
    });
    assert!(
        began.elapsed() >= engine::REREAD.saturating_sub(SECOND),
        "{:?}",
        began.elapsed()
    );
    assert!(engine.is_ringing());
    assert_eq!(
        recorded
            .taken()
            .iter()
            .filter(|happened| **happened == Happened::Rang(engine::alarm_notification(ALARM)))
            .count(),
        1,
        "its ringing said once"
    );
    assert!(engine.call(Call::Get).is_ok(), "read again, it answers");
    // Started on clocks that cannot be read: without a file it waits; with
    // one, it does not start rather than read it at no time.
    let refusing = fixed();
    refusing.refuse(true);
    let (waiting, _) = engine_on(refusing, None, None);
    assert_eq!(waiting.schedule().alarms(), &[]);
    let state = directory();
    let file = files::path(state.path(), files::ALARMS);
    {
        let (keeping, _) = engine_on(fixed(), Some(file.clone()), None);
        carried(&keeping, Call::SetAlarm(alarm_record("bird")));
    }
    let refusing = fixed();
    refusing.refuse(true);
    let started = Engine::started(
        refusing,
        Rc::new(Bell::new(Sink::Silent)),
        None,
        Some(file),
        Box::new(Recorded::default()),
    );
    assert_eq!(
        started.err().map(|error| said(&error)),
        Some(
            "the clocks could not be read: the system's clock could not be used: the time since boot could not be read: Invalid argument (os error 22)"
                .to_owned()
        )
    );
}

fn a_failed_write_is_said_and_the_schedule_kept_as_it_changed() {
    let state = directory();
    let file = files::path(state.path(), files::ALARMS);
    let (engine, recorded) = engine_on(fixed(), Some(file.clone()), None);
    // A directory where the file is to be written: the write fails.
    std::fs::create_dir_all(&file).unwrap_or_else(|error| panic!("{}", said(&error)));
    carried(&engine, Call::SetAlarm(alarm_record("bird")));
    assert_eq!(engine.schedule().alarms().len(), 1, "kept in memory");
    assert!(
        recorded.taken().contains(&Happened::Changed(1, 0)),
        "and said to the clients"
    );
    let unkept = journal::awaited(Sought::Failure("the alarms and timers could not be kept"));
    assert_eq!(unkept.priority, Priority::Error);
    assert!(file.is_dir(), "nothing written over it");
}

fn a_kept_record_that_does_not_read_is_left_out_and_the_rest_kept() {
    let state = directory();
    let file = files::path(state.path(), files::ALARMS);
    let unread = vec![("id".to_owned(), Value::Text("x".to_owned()))];
    let kept = (vec![alarm_record("bird"), unread.clone()], vec![unread]);
    store::write(&file, &kept).unwrap_or_else(|error| panic!("{}", said(&error)));
    let (engine, _) = engine_on(fixed(), Some(file), None);
    assert_eq!(engine.schedule().alarms().len(), 1);
    assert_eq!(engine.schedule().timers(), &[]);
}

/// The body of the message `bytes`: its last bytes, as many as its
/// header's length of the body (the D-Bus specification's header, the
/// length at its fifth to eighth byte, little-endian as both write it).
fn body_of(bytes: &[u8]) -> &[u8] {
    let length = bytes
        .get(4..8)
        .and_then(|length| <[u8; 4]>::try_from(length).ok())
        .map_or(0, u32::from_le_bytes);
    let length = usize::try_from(length).unwrap_or(usize::MAX);
    bytes
        .get(bytes.len().saturating_sub(length)..)
        .unwrap_or_default()
}

/// A record as GDBus wrote it before the move to atomos-dbus: an `a{sv}`,
/// each value boxed in a variant of its own type, a value of a type the
/// model never writes left out (the recorded writer of `records`).
fn gdbus_record(record: &record::Record) -> glib::Variant {
    let entries = record.iter().filter_map(|(key, value)| {
        let boxed = match value {
            Value::Text(text) => text.to_variant(),
            Value::Integer(integer) => integer.to_variant(),
            Value::Integers(integers) => integers.to_variant(),
            Value::Other(_) => return None,
        };
        Some(glib::Variant::from_dict_entry(
            &key.to_variant(),
            &glib::Variant::from_variant(&boxed),
        ))
    });
    glib::Variant::array_from_iter_with_type(glib::VariantTy::VARDICT.element(), entries)
}

/// The list of records as GDBus wrote it: an `aa{sv}`.
fn gdbus_records(records: &[record::Record]) -> glib::Variant {
    glib::Variant::array_from_iter_with_type(
        glib::VariantTy::VARDICT,
        records.iter().map(gdbus_record),
    )
}

/// `Changed` and `Get`'s answer as atomos-dbus writes them hold the very
/// body GDBus wrote of the same records -- every kind of value the model
/// writes, a value it never writes left out, an empty record and an empty
/// list -- and each reads the other's back equal: the clients of before
/// and after read one another.
///
/// Verifies: R14.1. Technique: differential (GDBus's writer). Oracle:
/// reference implementation.
fn the_records_on_the_wire_are_the_bytes_gdbus_wrote() {
    let alarms = vec![
        vec![
            ("days".to_owned(), Value::Integers(vec![1, 5])),
            ("ends".to_owned(), Value::Integer(i64::MAX)),
            ("hour".to_owned(), Value::Integer(7)),
            ("name".to_owned(), Value::Text("Wake \u{e4}".to_owned())),
            ("other".to_owned(), Value::Other("a truth".to_owned())),
        ],
        Vec::new(),
        vec![("days".to_owned(), Value::Integers(Vec::new()))],
    ];
    let timers = vec![vec![("duration".to_owned(), Value::Integer(-300))]];
    for (alarms, timers) in [(alarms.as_slice(), timers.as_slice()), (&[][..], &[][..])] {
        let ours = interface::changed(alarms, timers)
            .and_then(|message| message.encode(NonZeroU32::MIN))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let gdbus = gio::DBusMessage::new_signal(
            interface::PATH,
            interface::INTERFACE.word(),
            interface::CHANGED,
        );
        gdbus.set_body(&glib::Variant::tuple_from_iter([
            gdbus_records(alarms),
            gdbus_records(timers),
        ]));
        gdbus.set_serial(1);
        let theirs = gdbus
            .to_blob(gio::DBusCapabilityFlags::empty())
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(body_of(&ours), body_of(&theirs));
        let read = Message::read(&theirs).unwrap_or_else(|error| panic!("{}", said(&error)));
        let said_back = read.body().map(interface::said).ok().flatten();
        let plain = |records: &[record::Record]| -> Vec<record::Record> {
            records
                .iter()
                .map(|record| {
                    record
                        .iter()
                        .filter(|(_, value)| !matches!(value, Value::Other(_)))
                        .cloned()
                        .collect()
                })
                .collect()
        };
        assert_eq!(said_back, Some((plain(alarms), plain(timers))));
        assert_eq!(
            gio::DBusMessage::from_blob(&ours, gio::DBusCapabilityFlags::empty())
                .ok()
                .and_then(|message| message.body()),
            gdbus.body()
        );
    }
}

fn the_bell_goes_on_for_another_alarm_and_one_sound_rings_for_timers_ending_together() {
    let bell = Rc::new(Bell::new(Sink::Silent));
    let (engine, recorded) = engine_ringing(fixed(), None, None, &bell);
    let mut other = Alarm::new("00112233445566778899aabbccddeeff".to_owned(), 7, 0);
    other.name = String::new();
    carried(&engine, Call::SetAlarm(record::alarm_record(&other)));
    carried(&engine, Call::SetAlarm(alarm_record("bird")));
    engine.clocks().pass(MINUTE);
    assert!(engine.is_ringing());
    // The one rung for stopped, the other still rings, and so does the bell.
    carried(&engine, Call::StopAlarm(ALARM.to_owned()));
    assert!(engine.is_ringing(), "for the other alarm");
    carried(&engine, Call::StopAlarm(other.id.clone()));
    assert!(!engine.is_ringing());
    // Two timers end a second apart: one sound, not started again.
    let second = Timer::new(
        "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f".to_owned(),
        91,
        String::new(),
    );
    let now = Moment {
        boot: BOOT.to_owned(),
        since_boot: Duration::ZERO,
        wall: Timestamp::UNIX_EPOCH,
    };
    carried(&engine, Call::SetTimer(timer_record(90)));
    carried(&engine, Call::SetTimer(record::timer_record(&second, &now)));
    carried(&engine, Call::StartTimer(TIMER.to_owned()));
    carried(&engine, Call::StartTimer(second.id.clone()));
    recorded.taken();
    engine.clocks().pass(90 * SECOND);
    assert!(engine.is_ringing());
    let plays = bell.plays();
    engine.clocks().pass(SECOND);
    assert!(engine.is_ringing(), "the first end's sound goes on");
    assert_eq!(bell.plays(), plays, "not started again");
    assert_eq!(
        recorded
            .taken()
            .iter()
            .filter(
                |happened| **happened == Happened::Notified(engine::TIMER_NOTIFICATION.to_owned())
            )
            .count(),
        2,
        "each end is said"
    );
}

fn an_alarm_whose_sound_is_silence_never_takes_the_bell() {
    let (engine, _) = engine_on(fixed(), None, None);
    let mut audible = Alarm::new("00112233445566778899aabbccddeeff".to_owned(), 7, 0);
    audible.sound = atomos_clocks_model::sound::Sound::of_word("bird")
        .unwrap_or_else(|| panic!("bird is a sound"));
    // Both ring at once, the silent one last: the other's sound is heard.
    carried(&engine, Call::SetAlarm(record::alarm_record(&audible)));
    carried(&engine, Call::SetAlarm(alarm_record("silent")));
    engine.clocks().pass(MINUTE);
    assert_eq!(the_alarm(&engine).state(), alarm::State::Ringing);
    assert!(engine.is_ringing(), "the audible alarm's sound");
    // The audible one stopped, the silent one rings on, without a sound.
    carried(&engine, Call::StopAlarm(audible.id.clone()));
    assert_eq!(the_alarm(&engine).state(), alarm::State::Ringing);
    assert!(!engine.is_ringing(), "silence for the silent alarm");
    // A timer that ends while it rings is heard.
    carried(&engine, Call::SetTimer(timer_record(90)));
    carried(&engine, Call::StartTimer(TIMER.to_owned()));
    engine.clocks().pass(90 * SECOND);
    assert_eq!(the_alarm(&engine).state(), alarm::State::Ringing);
    assert!(engine.is_ringing(), "the timer's sound");
}

fn a_change_while_an_alarm_rings_leaves_its_bell_ringing() {
    let (engine, _) = engine_on(fixed(), None, None);
    carried(&engine, Call::SetAlarm(alarm_record("bird")));
    engine.clocks().pass(MINUTE);
    assert!(engine.is_ringing());
    carried(&engine, Call::SetTimer(timer_record(90)));
    assert!(engine.is_ringing(), "the alarm still rings");
    assert_eq!(the_alarm(&engine).state(), alarm::State::Ringing);
}

fn the_service_refuses_calls_before_it_starts_and_starts_once() {
    let _ = warnings::taken();
    let service = Service::new(
        "de.ts13.atomos.Clocks.Alarms.Early",
        Setup {
            clocks: fixed(),
            sink: Sink::Silent,
            wake: None,
            file: None,
        },
    );
    assert_eq!(
        service.called(Call::Get).err(),
        Some((Refusal::Failed, "the service has not started".to_owned()))
    );
    // Started -- here without a bus -- it starts its engine once.
    service.emit_by_name::<()>("startup", &[]);
    let engine = service.engine().unwrap_or_else(|| panic!("started"));
    service.emit_by_name::<()>("startup", &[]);
    assert!(
        service
            .engine()
            .is_some_and(|again| Rc::ptr_eq(&again, &engine))
    );
    carried(&engine, Call::SetAlarm(alarm_record("bird")));
    // Shut down off the bus, it keeps its engine.
    service.emit_by_name::<()>("shutdown", &[]);
    assert!(service.engine().is_some());
    // Gone while its engine lives on: the engine rings its alarm, stops it
    // and lets go, with nothing outside to reach. (A service never
    // registered, as here, has no notification to send: rung while it
    // lived, its alarm's was GIO's critical, an application sends one only
    // once registered; the service on the bus rings below.)
    drop(service);
    engine.clocks().pass(MINUTE);
    assert_eq!(the_alarm(&engine).state(), alarm::State::Ringing);
    assert!(engine.is_ringing());
    carried(&engine, Call::StopAlarm(ALARM.to_owned()));
    assert!(!engine.is_ringing());
    carried(&engine, Call::RemoveAlarm(ALARM.to_owned()));
    assert_eq!(engine.schedule().alarms(), &[]);
    // A timer that ends then rings, its notification shown nowhere.
    carried(&engine, Call::SetTimer(timer_record(90)));
    carried(&engine, Call::StartTimer(TIMER.to_owned()));
    engine.clocks().pass(90 * SECOND);
    assert!(engine.is_ringing());
    assert_eq!(engine.schedule().timers()[0].state(), timer::State::Stopped);
    // And an alarm that rings the next day, its notification shown nowhere
    // and nothing opened for it.
    carried(&engine, Call::RemoveTimer(TIMER.to_owned()));
    carried(&engine, Call::SetAlarm(alarm_record("bird")));
    engine.clocks().pass(DAY);
    assert_eq!(the_alarm(&engine).state(), alarm::State::Ringing);
    carried(&engine, Call::StopAlarm(ALARM.to_owned()));
    assert_eq!(the_alarm(&engine).state(), alarm::State::Ready);
    assert_eq!(warnings::taken(), Vec::<String>::new());
}

fn a_service_whose_object_is_taken_on_the_bus_does_not_register() {
    let connection = bus();
    let object = interface::object().unwrap_or_else(|error| panic!("{}", said(&error)));
    let info = gio::DBusNodeInfo::for_xml(object.document())
        .ok()
        .and_then(|node| node.lookup_interface(interface::INTERFACE.word()))
        .unwrap_or_else(|| panic!("the interface describes itself"));
    let taken = connection
        .register_object(interface::PATH, &info)
        .build()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let service = Service::new(
        "de.ts13.atomos.Clocks.Alarms.Taken",
        Setup {
            clocks: fixed(),
            sink: Sink::Silent,
            wake: None,
            file: None,
        },
    );
    let registered = service.register(gio::Cancellable::NONE);
    assert!(
        registered
            .as_ref()
            .is_err_and(|error| error.matches(gio::IOErrorEnum::Exists)),
        "{registered:?}"
    );
    connection
        .unregister_object(taken)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    std::mem::forget(service);
    // The live items' object taken at the service's own path: the alarms'
    // interface, served first, is withdrawn again, and the service does not
    // register.
    let live = atomos_shell_interface::interface::Interface::LiveItems
        .object()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let live_info = gio::DBusNodeInfo::for_xml(live.document())
        .ok()
        .and_then(|node| node.lookup_interface(LIVE_ITEMS.word()))
        .unwrap_or_else(|| panic!("the live items describe themselves"));
    let taken = connection
        .register_object("/de/ts13/atomos/Clocks/Alarms/LiveTaken", &live_info)
        .build()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let service = Service::new(
        "de.ts13.atomos.Clocks.Alarms.LiveTaken",
        Setup {
            clocks: fixed(),
            sink: Sink::Silent,
            wake: None,
            file: None,
        },
    );
    let registered = service.register(gio::Cancellable::NONE);
    assert!(
        registered
            .as_ref()
            .is_err_and(|error| error.matches(gio::IOErrorEnum::Exists)),
        "{registered:?}"
    );
    // Withdrawn: the alarms' path is free again.
    let again = connection
        .register_object(interface::PATH, &info)
        .build()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for registration in [taken, again] {
        connection
            .unregister_object(registration)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    std::mem::forget(service);
}

/// A broker the test plays: a listening socket, its connections and what
/// each said.
struct Broker {
    /// The listening socket.
    listener: gio::Socket,
    /// Its path.
    path: PathBuf,
    /// The connection taken, while one is.
    connection: Option<gio::Socket>,
    /// Keeps the socket's directory.
    _directory: atomos_testkit::shallow::Directory,
}

impl Broker {
    /// A broker listening.
    fn new() -> Self {
        Self::in_directory(socket_directory())
    }

    /// A broker listening at `socket` in `directory`.
    fn in_directory(directory: atomos_testkit::shallow::Directory) -> Self {
        let path = directory.path().join("socket");
        let listener = gio::Socket::new(
            gio::SocketFamily::Unix,
            gio::SocketType::Seqpacket,
            gio::SocketProtocol::Default,
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        listener
            .bind(&gio::UnixSocketAddress::new(&path), false)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        listener
            .listen()
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        listener.set_blocking(false);
        Self {
            listener,
            path,
            connection: None,
            _directory: directory,
        }
    }

    /// The connection the service made, taken.
    fn accepted(&mut self) {
        let mut taken = None;
        until("the service to connect", || {
            taken = self.listener.accept(gio::Cancellable::NONE).ok();
            taken.is_some()
        });
        if let Some(connection) = &taken {
            connection.set_blocking(false);
        }
        self.connection = taken;
    }

    /// The next message on the connection: its bytes, empty where the
    /// service closed it.
    fn message(&self) -> Vec<u8> {
        let Some(connection) = &self.connection else {
            panic!("no connection to read");
        };
        let mut bytes = [0_u8; 16];
        let mut read = None;
        until("a message", || {
            read = connection.receive(&mut bytes, gio::Cancellable::NONE).ok();
            read.is_some()
        });
        bytes[..read.unwrap_or_default()].to_vec()
    }

    /// Whether the service sent nothing more: its sources have run for
    /// twice a message's gap -- what waits for the gap would have gone --
    /// and no message waits on the connection.
    fn silent(&self) -> bool {
        let Some(connection) = &self.connection else {
            panic!("no connection to read");
        };
        ran_for(2 * wake::GAP);
        let mut bytes = [0_u8; 16];
        connection
            .receive(&mut bytes, gio::Cancellable::NONE)
            .is_err_and(|error| error.matches(gio::IOErrorEnum::WouldBlock))
    }

    /// Answers on the connection.
    fn answer(&self, byte: u8) {
        if let Some(connection) = &self.connection {
            connection
                .send([byte], gio::Cancellable::NONE)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
        }
    }

    /// Ends the connection, as a broker that restarts does.
    fn hang_up(&mut self) {
        if let Some(connection) = self.connection.take() {
            connection
                .close()
                .unwrap_or_else(|error| panic!("{}", said(&error)));
        }
    }
}

fn the_wake_is_asked_of_the_broker_and_asked_again_after_it_left() {
    let mut broker = Broker::new();
    let (engine, _) = engine_on(fixed(), None, Some(&broker.path));
    carried(&engine, Call::SetAlarm(alarm_record("beep-beep")));
    broker.accepted();
    // The alarm is a minute away: the wake is asked its lead before it.
    let asked = (SINCE_BOOT + MINUTE).saturating_sub(WAKE_LEAD);
    assert_eq!(
        broker.message(),
        Request::from(Some(asked)).encoded().to_vec()
    );
    broker.answer(0);
    // The same wake is not asked twice.
    carried(&engine, Call::SetAlarmActive(ALARM.to_owned(), true));
    assert!(broker.silent(), "the same wake asked again");
    // The broker ends the connection, and a timer ending sooner is started
    // before it is asked again: what is asked is the wake wanted then.
    broker.hang_up();
    carried(&engine, Call::SetTimer(timer_record(10)));
    carried(&engine, Call::StartTimer(TIMER.to_owned()));
    let began = Instant::now();
    broker.accepted();
    assert!(
        began.elapsed() >= wake::RETRY.saturating_sub(SECOND),
        "{:?}",
        began.elapsed()
    );
    let ends = SINCE_BOOT + 10 * SECOND;
    assert_eq!(
        broker.message(),
        Request::from(Some(ends)).encoded().to_vec()
    );
    // Nothing waits: no wake is asked over the connection kept, no sooner
    // than a message a second.
    carried(&engine, Call::ResetTimer(TIMER.to_owned()));
    carried(&engine, Call::SetAlarmActive(ALARM.to_owned(), false));
    assert_eq!(broker.message(), Request::from(None).encoded().to_vec());
    assert!(broker.silent(), "the burst asked once");
    // Without a broker, nothing waits for one.
    let (alone, _) = engine_on(fixed(), None, Some(Path::new("/nonexistent/socket")));
    carried(&alone, Call::SetAlarm(alarm_record("beep-beep")));
    assert_eq!(the_alarm(&alone).state(), alarm::State::Ready);
    carried(&alone, Call::RemoveAlarm(ALARM.to_owned()));
    assert_eq!(alone.schedule().alarms(), &[]);
}

fn a_refused_wake_is_kept_and_one_that_could_not_be_sent_is_asked_again() {
    let mut broker = Broker::new();
    let waker = Waker::new(&broker.path);
    waker.ask(Some(MINUTE));
    broker.accepted();
    assert_eq!(
        broker.message(),
        Request::from(Some(MINUTE)).encoded().to_vec()
    );
    // Too often, the broker answers: kept, and said.
    broker.answer(3);
    until("the answer", || !waker.answers().is_empty());
    assert_eq!(waker.answers(), vec![3]);
    assert!(waker.is_connected());
    // The broker gone before the service heard of it: the next wake, sent
    // at once, fails, and is asked of the broker back a while later.
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): the waker's quiet time, a gap after its last message on the monotonic clock, let pass so that the next wake is sent at once; the event would be the waker's clock in the test's hands, which the waker does not take"
    )]
    std::thread::sleep(wake::GAP);
    broker.hang_up();
    waker.ask(Some(2 * MINUTE));
    broker.accepted();
    assert_eq!(
        broker.message(),
        Request::from(Some(2 * MINUTE)).encoded().to_vec()
    );
    assert!(waker.is_connected());
}

fn a_broker_not_there_yet_is_reached_by_a_later_try_with_the_wake_wanted_then() {
    let directory = socket_directory();
    let path = directory.path().join("socket");
    let waker = Waker::new(&path);
    waker.ask(Some(MINUTE));
    let began = Instant::now();
    assert!(!waker.is_connected(), "no broker to reach");
    waker.ask(None);
    waker.ask(Some(2 * MINUTE));
    // The try at the retry fails too, and the wait doubles.
    ran_for((wake::RETRY + wake::GAP).saturating_sub(began.elapsed()));
    assert!(!waker.is_connected(), "still no broker to reach");
    let mut broker = Broker::in_directory(directory);
    broker.accepted();
    assert!(
        began.elapsed() >= (3 * wake::RETRY).saturating_sub(SECOND),
        "tried again at twice the retry after the second try, not before: {:?}",
        began.elapsed()
    );
    assert_eq!(
        broker.message(),
        Request::from(Some(2 * MINUTE)).encoded().to_vec()
    );
    assert!(waker.is_connected());
    assert!(broker.silent(), "the wake asked once");
}

/// A notification server the test plays on the bus: what each `Notify`
/// was asked, summary and body and actions.
#[derive(Debug, Clone, Default)]
struct Notifications(Rc<RefCell<Vec<Shown>>>);

/// A notification shown: its summary, its body and its actions.
type Shown = (String, String, Vec<String>);

impl Notifications {
    /// The server, serving on `connection` and owning its name there until
    /// the guard returned is dropped.
    fn served(connection: &gio::DBusConnection) -> (Self, Served) {
        let notifications = Self::default();
        // The interface as its crate describes it, so that a call the
        // service makes of none of its methods or signatures is refused.
        let document = Object::new(&[&freedesktop::DESCRIBED])
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .document()
            .to_owned();
        let node = gio::DBusNodeInfo::for_xml(&document)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let info = node
            .lookup_interface(freedesktop::NAME.word())
            .unwrap_or_else(|| panic!("the interface"));
        let kept = notifications.clone();
        let registration = connection
            .register_object(freedesktop::PATH, &info)
            .method_call(move |_, _, _, _, method, parameters, invocation| {
                let answer = match method {
                    "Notify" => {
                        let summary = parameters.child_value(3).str().unwrap_or("").to_owned();
                        let body = parameters.child_value(4).str().unwrap_or("").to_owned();
                        let actions = parameters
                            .child_value(5)
                            .get::<Vec<String>>()
                            .unwrap_or_default();
                        kept.0.borrow_mut().push((summary, body, actions));
                        let id = u32::try_from(kept.0.borrow().len()).unwrap_or(u32::MAX);
                        Some((id,).to_variant())
                    }
                    "GetCapabilities" => Some((vec!["actions", "body"],).to_variant()),
                    "GetServerInformation" => Some(("test", "atomos", "1", "1.2").to_variant()),
                    _ => None,
                };
                invocation.return_value(answer.as_ref());
            })
            .build()
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let owner = gio::bus_own_name_on_connection(
            connection,
            freedesktop::NAME.word(),
            gio::BusNameOwnerFlags::NONE,
            |_, _| {},
            |_, _| {},
        );
        let served = Served {
            connection: connection.clone(),
            registration: Some(registration),
            owner: Some(owner),
        };
        (notifications, served)
    }

    /// The notifications shown so far.
    fn shown(&self) -> Vec<Shown> {
        self.0.borrow().clone()
    }
}

/// The Clocks app the test plays on the bus: how often its
/// `org.freedesktop.Application` was activated.
#[derive(Debug, Clone, Default)]
struct ClocksPlayed(Rc<std::cell::Cell<usize>>);

/// As much of `org.freedesktop.Application` as is asked.
const APPLICATION: &str = r#"<node>
  <interface name="org.freedesktop.Application">
    <method name="Activate">
      <arg type="a{sv}" direction="in"/>
    </method>
  </interface>
</node>"#;

impl ClocksPlayed {
    /// The Clocks served on `connection` under their name, until what
    /// comes back second is dropped.
    fn served(connection: &gio::DBusConnection) -> (Self, Served) {
        let clocks = Self::default();
        let node = gio::DBusNodeInfo::for_xml(APPLICATION)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let info = node
            .lookup_interface("org.freedesktop.Application")
            .unwrap_or_else(|| panic!("the interface"));
        let kept = clocks.clone();
        let registration = connection
            .register_object(
                &atomos_activation::object_path(interface::CLOCKS.word()),
                &info,
            )
            .method_call(move |_, _, _, _, method, _, invocation| {
                if method == "Activate" {
                    kept.0.set(kept.0.get() + 1);
                }
                invocation.return_value(None);
            })
            .build()
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let owner = gio::bus_own_name_on_connection(
            connection,
            interface::CLOCKS.word(),
            gio::BusNameOwnerFlags::NONE,
            |_, _| {},
            |_, _| {},
        );
        let served = Served {
            connection: connection.clone(),
            registration: Some(registration),
            owner: Some(owner),
        };
        (clocks, served)
    }

    /// How often they were activated.
    fn activated(&self) -> usize {
        self.0.get()
    }
}

/// What is served on the bus, until it is dropped.
struct Served {
    /// The connection it is served on.
    connection: gio::DBusConnection,
    /// Its object's registration.
    registration: Option<gio::RegistrationId>,
    /// Its name's.
    owner: Option<gio::OwnerId>,
}

impl Drop for Served {
    fn drop(&mut self) {
        if let Some(registration) = self.registration.take() {
            let _ = self.connection.unregister_object(registration);
        }
        if let Some(owner) = self.owner.take() {
            gio::bus_unown_name(owner);
        }
    }
}

/// `body` as GDBus reads it off the wire: atomos-dbus's writing of it,
/// in a message GDBus reads, as a tuple of GDBus's.
fn variant(body: Vec<atomos_dbus::value::Value>) -> glib::Variant {
    let bytes = Message::signal("/", interface::INTERFACE, "Carried")
        .and_then(|message| message.with_body(body))
        .and_then(|message| message.encode(NonZeroU32::MIN))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    gio::DBusMessage::from_blob(&bytes, gio::DBusCapabilityFlags::empty())
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .body()
        .unwrap_or_else(|| glib::Variant::tuple_from_iter(Vec::<glib::Variant>::new()))
}

/// A tuple of GDBus's, `parameters`, as atomos-dbus reads it off the
/// wire: GDBus's writing of it, in a message atomos-dbus reads.
fn values(parameters: &glib::Variant) -> Vec<atomos_dbus::value::Value> {
    let message = gio::DBusMessage::new_signal("/", interface::INTERFACE.word(), "Carried");
    message.set_body(parameters);
    message.set_serial(1);
    let bytes = message
        .to_blob(gio::DBusCapabilityFlags::empty())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    Message::read(&bytes)
        .and_then(|message| message.body().map(<[_]>::to_vec))
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The session bus.
fn bus() -> gio::DBusConnection {
    gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// Calls `method` of the service at `name` with `parameters`, running the
/// main context until it answers: its answer, or the D-Bus error's name.
fn asked(
    connection: &gio::DBusConnection,
    name: &str,
    method: &str,
    parameters: Option<&glib::Variant>,
) -> Result<glib::Variant, String> {
    let answer = Rc::new(RefCell::new(None));
    let kept = answer.clone();
    connection.call(
        Some(name),
        interface::PATH,
        interface::INTERFACE.word(),
        method,
        parameters,
        None,
        gio::DBusCallFlags::NONE,
        i32::try_from(Timeout::Answer.duration().as_millis()).unwrap_or(i32::MAX),
        gio::Cancellable::NONE,
        move |result| {
            kept.replace(Some(result.map_err(|error| {
                gio::DBusError::remote_error(&error)
                    .map_or_else(|| error.message().to_owned(), |name| name.to_string())
            })));
        },
    );
    until(method, || answer.borrow().is_some());
    answer.take().unwrap_or_else(|| panic!("{method} answered"))
}

/// The live items the service at `name` serves at its object path `path`,
/// asked over `connection` as the shell asks them.
fn live_items(connection: &gio::DBusConnection, name: &str, path: &str) -> Vec<Item> {
    let answer = Rc::new(RefCell::new(None));
    let kept = answer.clone();
    connection.call(
        Some(name),
        path,
        LIVE_ITEMS.word(),
        GET_ITEMS,
        None,
        None,
        gio::DBusCallFlags::NONE,
        i32::try_from(Timeout::Answer.duration().as_millis()).unwrap_or(i32::MAX),
        gio::Cancellable::NONE,
        move |result| {
            kept.replace(Some(result));
        },
    );
    until(GET_ITEMS, || answer.borrow().is_some());
    let answered = answer
        .take()
        .unwrap_or_else(|| panic!("answered"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let list = values(&answered);
    let items = list.first().unwrap_or_else(|| panic!("the items answered"));
    atomos_shell_interface::items::read(items).unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The tests' running timer, coloured in the Clocks as their dialog sends
/// it, then its colour taken away: each change said at once by
/// `ItemsChanged`, counted in `said_items`, and its item, asked of the
/// service at `at` -- a connection, its name and its path -- carrying the
/// colour while it runs on to `end`.
fn recoloured(
    engine: &Engine,
    said_items: &RefCell<usize>,
    at: (&gio::DBusConnection, &str, &str),
    end: i64,
) {
    let (connection, name, path) = at;
    for colour in [Some(Accent::Teal), None] {
        let before = *said_items.borrow();
        let mut edited = engine.schedule().timers()[0].clone();
        edited.colour = colour;
        let now = engine
            .clocks()
            .reading()
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .moment;
        carried(engine, Call::SetTimer(record::timer_record(&edited, &now)));
        let recoloured = live_items(connection, name, path);
        assert_eq!(recoloured[0].colour, colour);
        assert_eq!(recoloured[0].time, Some(Time::CountsDownTo(end)));
        // Each change is said by ItemsChanged, which the shell follows: it
        // never asks GetItems again.
        until(ITEMS_CHANGED, || *said_items.borrow() > before);
    }
}

fn the_service_serves_its_timers_and_its_ringing_and_next_alarms_as_live_items() {
    let connection = bus();
    let name = "de.ts13.atomos.Clocks.Alarms.Live";
    let path = "/de/ts13/atomos/Clocks/Alarms/Live";
    let service = Service::new(
        name,
        Setup {
            clocks: fixed(),
            sink: Sink::Silent,
            wake: None,
            file: None,
        },
    );
    service
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let said_items = Rc::new(RefCell::new(0_usize));
    let kept = said_items.clone();
    let subscription = connection.subscribe_to_signal(
        Some(name),
        Some(LIVE_ITEMS.word()),
        Some(ITEMS_CHANGED),
        Some(path),
        None,
        gio::DBusSignalFlags::NONE,
        move |_| *kept.borrow_mut() += 1,
    );
    assert!(
        live_items(&connection, name, path).is_empty(),
        "nothing runs"
    );
    let engine = service.engine().unwrap_or_else(|| panic!("started"));
    // A timer started: its item counts down to its end on the boot clock.
    carried(&engine, Call::SetTimer(timer_record(90)));
    carried(&engine, Call::StartTimer(TIMER.to_owned()));
    until(ITEMS_CHANGED, || *said_items.borrow() > 0);
    let started = live_items(&connection, name, path);
    assert_eq!(started.len(), 1, "{started:?}");
    assert_eq!(started[0].title, "Tea");
    let end = i64::try_from((SINCE_BOOT + 90 * SECOND).as_nanos()).unwrap_or(i64::MAX);
    assert_eq!(started[0].time, Some(Time::CountsDownTo(end)));
    assert_eq!(started[0].colour, None, "no colour given");
    recoloured(&engine, &said_items, (&connection, name, path), end);
    // Its Pause, as the shell runs it: the service's own action.
    let pause = &started[0].buttons[0].action;
    assert_eq!(pause.name, live::PAUSE_ACTION);
    service.activate_action(
        &pause.name,
        pause.target.as_ref().map(ToVariant::to_variant).as_ref(),
    );
    assert_eq!(engine.schedule().timers()[0].state(), timer::State::Paused);
    let paused = live_items(&connection, name, path);
    assert_eq!(paused[0].time, Some(Time::StandsAt(90_000_000_000)));
    assert_eq!(paused[0].buttons[0].action.name, live::START_ACTION);
    service.activate_action(live::START_ACTION, Some(&TIMER.to_variant()));
    assert_eq!(engine.schedule().timers()[0].state(), timer::State::Running);
    service.activate_action(live::RESET_ACTION, Some(&TIMER.to_variant()));
    assert_eq!(engine.schedule().timers()[0].state(), timer::State::Stopped);
    assert!(
        live_items(&connection, name, path).is_empty(),
        "a reset timer"
    );
    // An action on no timer changes nothing, and is said to the journal.
    service.activate_action(live::PAUSE_ACTION, Some(&ALARM.to_variant()));
    assert_eq!(engine.schedule().timers()[0].state(), timer::State::Stopped);
    // An alarm that rings: urgent, with Stop and Snooze, in the colour the
    // person gave it.
    let mut purple = alarm_record("bird");
    purple.push(("colour".to_owned(), Value::Text("purple".to_owned())));
    carried(&engine, Call::SetAlarm(purple));
    engine.clocks().pass(MINUTE);
    let ringing = live_items(&connection, name, path);
    assert_eq!(ringing.len(), 1, "{ringing:?}");
    assert!(ringing[0].urgent);
    assert_eq!(ringing[0].colour, Some(Accent::Purple));
    assert_eq!(ringing[0].buttons[0].action.name, engine::STOP_ACTION);
    carried(&engine, Call::StopAlarm(ALARM.to_owned()));
    // Stopped, the daily alarm is the next one: the moment it rings again,
    // a time of day, with no buttons.
    let next = live_items(&connection, name, path);
    let ring = engine.schedule().alarms()[0]
        .ring_time()
        .unwrap_or_else(|| panic!("on"));
    assert_eq!(next.len(), 1, "{next:?}");
    assert_eq!(next[0].id, format!("next-alarm-{ALARM}"));
    assert_eq!(next[0].time, Some(Time::At(ring.as_second())));
    assert_eq!(next[0].colour, Some(Accent::Purple));
    assert!(!next[0].urgent);
    assert_eq!(next[0].buttons, []);
    assert!(*said_items.borrow() >= 4, "each change said");
    drop(subscription);
    // Shut down as the program's run ends it, so that the interface's path
    // is free for the test after it; not finalised while it is registered,
    // as the program does not finalise it either (`src/main.rs`).
    service.emit_by_name::<()>("shutdown", &[]);
    std::mem::forget(service);
}

fn the_service_answers_its_interface_and_notifies_on_the_bus() {
    let connection = bus();
    let (notifications, served) = Notifications::served(&connection);
    let (clocks, clocks_served) = ClocksPlayed::served(&connection);
    let name = "de.ts13.atomos.Clocks.Alarms.Test";
    let state = directory();
    let service = Service::new(
        name,
        Setup {
            clocks: fixed(),
            sink: Sink::Silent,
            wake: None,
            file: Some(files::path(state.path(), files::ALARMS)),
        },
    );
    service
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let changed = Rc::new(RefCell::new(Vec::new()));
    let kept = changed.clone();
    let subscription = connection.subscribe_to_signal(
        Some(name),
        Some(interface::INTERFACE.word()),
        Some(interface::CHANGED),
        Some(interface::PATH),
        None,
        gio::DBusSignalFlags::NONE,
        move |signal| {
            kept.borrow_mut()
                .push(signal.parameters.type_().to_string());
        },
    );
    let empty = asked(&connection, name, "Get", None).unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(empty.type_().as_str(), "(aa{sv}aa{sv})");
    assert_eq!(
        interface::said(&values(&empty)).map(|(alarms, _)| alarms.len()),
        Some(0)
    );
    let record = records::dictionary(&named(alarm_record("beep-beep"), "Tea"));
    asked(&connection, name, "SetAlarm", Some(&variant(vec![record])))
        .unwrap_or_else(|why| panic!("{why}"));
    until("Changed", || !changed.borrow().is_empty());
    assert_eq!(
        changed.borrow().first().map(String::as_str),
        Some("(aa{sv}aa{sv})")
    );
    let refused = asked(&connection, name, "StopAlarm", Some(&(TIMER,).to_variant()));
    assert_eq!(
        refused.err(),
        Some(Refusal::Unknown.name().word().to_owned())
    );
    let mistyped = asked(&connection, name, "StopAlarm", Some(&(7_i32,).to_variant()));
    assert_eq!(
        mistyped.err(),
        Some("org.freedesktop.DBus.Error.InvalidArgs".to_owned())
    );
    // The alarm rings: its notification, with its buttons, on the bus.
    let engine = service.engine().unwrap_or_else(|| panic!("started"));
    engine.clocks().pass(MINUTE);
    until("the alarm's notification", || {
        !notifications.shown().is_empty()
    });
    let (summary, body, actions) = notifications.shown().remove(0);
    assert_eq!(summary, "Alarm");
    assert_eq!(body, "Tea", "its name");
    assert!(actions.contains(&"Stop".to_owned()), "{actions:?}");
    assert!(actions.contains(&"Snooze".to_owned()), "{actions:?}");
    // A button's action without the alarm's identifier does nothing.
    let stop = service
        .lookup_action(engine::STOP_ACTION)
        .and_downcast::<gio::SimpleAction>()
        .unwrap_or_else(|| panic!("the Stop action"));
    stop.emit_by_name::<()>("activate", &[&None::<glib::Variant>]);
    assert_eq!(the_alarm(&engine).state(), alarm::State::Ringing);
    // Its Stop button, as the notification server activates it.
    service.activate_action(engine::STOP_ACTION, Some(&ALARM.to_variant()));
    assert_eq!(the_alarm(&engine).state(), alarm::State::Ready);
    service.activate_action(engine::SNOOZE_ACTION, Some(&TIMER.to_variant()));
    assert_eq!(
        the_alarm(&engine).state(),
        alarm::State::Ready,
        "nothing to snooze"
    );
    // Activated -- its notification's body clicked -- it shows nothing and
    // keeps what it holds.
    service.activate();
    assert_eq!(the_alarm(&engine).state(), alarm::State::Ready);
    // A notification server ran: the Clocks were not opened. The bus
    // answered the service's question before it answers what the test
    // asks after it, on the one connection.
    asked(&connection, name, "Get", None).unwrap_or_else(|why| panic!("{why}"));
    asked(&connection, name, "Get", None).unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(clocks.activated(), 0, "opened beside a notification server");
    // None runs as the alarm rings the next day: the Clocks are opened,
    // whose ringing page has Stop and Snooze (the stand-in until M22.382).
    drop(served);
    engine.clocks().pass(DAY);
    until("the Clocks opened", || clocks.activated() > 0);
    assert_eq!(the_alarm(&engine).state(), alarm::State::Ringing);
    assert_eq!(
        notifications.shown().len(),
        1,
        "shown nowhere the second time"
    );
    service.activate_action(engine::STOP_ACTION, Some(&ALARM.to_variant()));
    drop(subscription);
    drop(clocks_served);
    // Not finalised while it is registered, as the program does not
    // finalise it either (`src/main.rs`).
    std::mem::forget(service);
}

/// The program, built by Cargo.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-clocks-alarms");

/// The program started for the test to drive while it runs: its end waited
/// for within a bound, however the test ends -- killed where it has not
/// ended by then -- and reaped.
struct Driven(Option<std::process::Child>);

impl Driven {
    /// Its status, where it ended within `within`; none where it did not,
    /// and it is killed.
    fn ended(&mut self, within: Timeout) -> Option<std::process::ExitStatus> {
        let mut child = self.0.take()?;
        let ended = atomos_testkit::run::ended(&child, within).unwrap_or(false);
        let status = child.wait().ok();
        status.filter(|_| ended)
    }
}

impl Drop for Driven {
    fn drop(&mut self) {
        let _ = self.ended(Timeout::Answer);
    }
}

fn the_program_rings_a_timer_with_no_clocks_open_and_then_exits() {
    let connection = bus();
    let (notifications, served) = Notifications::served(&connection);
    let state = directory();
    let mut program = Driven(Some(
        atomos_testkit::run::command(PROGRAM)
            .env("XDG_STATE_HOME", state.path())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .unwrap_or_else(|error| panic!("{}", said(&error))),
    ));
    // On the bus once it owns its name, which GApplication asks for after
    // it registered its objects.
    let appeared = Rc::new(Cell::new(false));
    let watch = gio::bus_watch_name_on_connection(
        &connection,
        interface::NAME.word(),
        gio::BusNameWatcherFlags::NONE,
        glib::clone!(
            #[strong]
            appeared,
            move |_, _, _| appeared.set(true)
        ),
        |_, _| (),
    );
    until_within("the program on the bus", Timeout::Start, || appeared.get());
    gio::bus_unwatch_name(watch);
    asked(&connection, interface::NAME.word(), "Get", None).unwrap_or_else(|why| panic!("{why}"));
    let record = records::dictionary(&timer_record(1));
    asked(
        &connection,
        interface::NAME.word(),
        "SetTimer",
        Some(&variant(vec![record])),
    )
    .unwrap_or_else(|why| panic!("{why}"));
    asked(
        &connection,
        interface::NAME.word(),
        "StartTimer",
        Some(&(TIMER,).to_variant()),
    )
    .unwrap_or_else(|why| panic!("{why}"));
    until("the timer's notification", || {
        !notifications.shown().is_empty()
    });
    assert_eq!(
        notifications
            .shown()
            .first()
            .map(|shown| (shown.0.clone(), shown.1.clone())),
        Some((
            "Time is up!".to_owned(),
            "Timer countdown finished".to_owned()
        ))
    );
    assert!(
        files::path(state.path(), files::ALARMS).exists(),
        "kept in the person's state directory"
    );
    // Idle, it goes: its idle time after the bell fell silent.
    let status = program.ended(Timeout::Start);
    assert!(status.is_some_and(|status| status.success()), "{status:?}");
    drop(served);
}

fn the_program_ends_failed_rather_than_write_over_a_file_it_cannot_read() {
    let _connection = bus();
    let state = directory();
    let file = files::path(state.path(), files::ALARMS);
    std::fs::create_dir_all(&file).unwrap_or_else(|error| panic!("{}", said(&error)));
    let output = atomos_testkit::run::Run::new(PROGRAM)
        .env("XDG_STATE_HOME", state.path())
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(file.is_dir(), "left alone");
}

/// Where neither `XDG_STATE_HOME` nor `HOME` names an absolute path, the
/// alarms have no place to be kept, and the program says so and ends
/// failed rather than keep them nowhere.
///
/// Verifies: REQ-DIRECTORIES-1. Technique: partition. Oracle: specification.
fn the_program_ends_failed_where_no_state_directory_is_named() {
    let output = atomos_testkit::run::Run::new(PROGRAM)
        .env("XDG_STATE_HOME", "state")
        .env_remove("HOME")
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(&format!(
            "<3>[{}] there is no place to keep the alarms and timers: \
             neither XDG_STATE_HOME nor HOME names an absolute path\n",
            ALARMS_SERVICE_NOT_STARTED.id
        )),
        "{output:?}"
    );
}

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help`
/// and a word it does not know. Oracle: specification (its tree,
/// `atomos_clocks_alarms::command_line::COMMAND_LINE`: the help, the
/// version line of decision 0068, GNU's refusal with the usage status).
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit::command_line::unanswered(
            Path::new(PROGRAM),
            &atomos_clocks_alarms::command_line::COMMAND_LINE
        ),
        Vec::<String>::new()
    );
}
