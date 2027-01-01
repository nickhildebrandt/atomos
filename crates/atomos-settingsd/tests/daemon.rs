// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon at work on a machine laid out for it (decision 0215): its
//! two buses with logind and systemd and a notification server played on
//! them, the power service on a socket, the compositor over a socket pair
//! and a backlight in a directory. What it does is read from what those
//! were asked -- logind's calls, the panel's file, the notifications --
//! and from what it publishes and says.

mod common;

use std::ffi::OsString;
use std::time::{Duration, Instant};

use atomos_dbus::address::Unnamed;
use atomos_dbus::connection;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::Kind;
use atomos_dbus::specified::{BUS, PROPERTIES};
use atomos_dbus::value::Value;
use atomos_journal::Priority;
use atomos_journal::message::settingsd::{
    SETTINGSD_BACKLIGHT_PASSED_OVER, SETTINGSD_CALL_REFUSED, SETTINGSD_DELAYS_CHANGED,
    SETTINGSD_DOCKED_UNKNOWN, SETTINGSD_IDLE_PHASE_REACHED, SETTINGSD_IDLENESS_UNWATCHED,
    SETTINGSD_INHIBITORS_CHANGED, SETTINGSD_INHIBITORS_UNKNOWN, SETTINGSD_LID_MOVED,
    SETTINGSD_LOCK_HEARD, SETTINGSD_LOCK_UNKNOWN, SETTINGSD_LOGIND_MOVED,
    SETTINGSD_LOGIND_READ_AGAIN, SETTINGSD_LOGIND_UNREAD, SETTINGSD_MACHINE_SUSPENDING,
    SETTINGSD_MACHINE_WOKE, SETTINGSD_NO_PANEL_BACKLIGHT, SETTINGSD_PANEL_BACKLIGHT_CHOSEN,
    SETTINGSD_PANEL_LEVEL_NOT_SET, SETTINGSD_POWER_SERVICE_ABSENT, SETTINGSD_POWER_SERVICE_LOST,
    SETTINGSD_POWER_STATE_PASSED_OVER, SETTINGSD_POWER_SUBSCRIBED_AGAIN, SETTINGSD_SERVING,
    SETTINGSD_SESSION_LOCKING, SETTINGSD_VIRTUALISATION_UNKNOWN,
};
use atomos_settingsd::interface::{INTERFACE, PATH};
use atomos_settingsd::program::{Error, Places};
use atomos_syscall::io::Inheritance;
use atomos_testkit::timeout::Timeout;

use common::awaited;
use common::compositor::{Offered, Order as Compositor};
use common::logind::{Lost, Said, manager_changed, prepare_for_sleep, session_changed};
use common::machine::{Holder, Machine, Setup, Socket, UID};
use common::power::{Order as Power, answered_an_error, laptop, replied, saving};

/// The notifications of the GNOME delays, in milliseconds: dim, lock,
/// blank, warning and suspend.
const DIM: u32 = 150_000;
const LOCK: u32 = 300_000;
const BLANK: u32 = 330_000;
const WARNING: u32 = 450_000;
const SUSPEND: u32 = 900_000;

/// The daemon's `Display`, as a word.
fn display(machine: &mut Machine) -> String {
    machine
        .property("Display")
        .string()
        .expect("a word")
        .to_owned()
}

/// The daemon's `Brightness`.
fn brightness(machine: &mut Machine) -> i32 {
    match machine.property("Brightness") {
        Value::Int32(percent) => percent,
        other => panic!("an int32, not {other:?}"),
    }
}

/// The int32 an answer carries.
fn percent(answer: Result<atomos_dbus::message::Message, connection::Error>) -> i32 {
    match answer.expect("answered").body().expect("a body") {
        [Value::Int32(percent)] => *percent,
        other => panic!("an int32, not {other:?}"),
    }
}

/// The name of the error a call was refused with.
fn refused(answer: Result<atomos_dbus::message::Message, connection::Error>) -> String {
    match answer {
        Err(connection::Error::Refused { name, .. }) => name,
        other => panic!("refused, not {other:?}"),
    }
}

/// The summaries of the notifications shown.
fn summaries(machine: &Machine) -> Vec<String> {
    machine
        .notified("Notify")
        .iter()
        .map(|body| body[3].string().expect("a summary").to_owned())
        .collect()
}

/// A machine serving, its compositor asked for the five phases.
fn laptop_serving() -> Machine {
    let machine = Machine::serving(Setup::laptop());
    awaited("five notifications", || {
        machine.compositor.asked().len() == 5
    });
    machine
}

#[test]
fn the_panel_s_brightness_is_published_stepped_and_set_through_logind() {
    let mut machine = laptop_serving();
    assert_eq!(
        machine.journal.count(
            &SETTINGSD_PANEL_BACKLIGHT_CHOSEN,
            "intel_backlight (firmware, 990 levels above a floor of 10, scale unknown), at level 505"
        ),
        1,
        "{:?}",
        machine.journal.said()
    );
    assert_eq!(brightness(&mut machine), 50);
    assert_eq!(display(&mut machine), "on");
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .path(PATH)
        .and_then(|rule| rule.member("PropertiesChanged"))
        .expect("a rule");
    machine
        .client
        .add_match(&rule, Timeout::Answer.duration())
        .expect("matched");
    assert_eq!(percent(machine.call(INTERFACE, "StepUp", Vec::new())), 55);
    assert_eq!(machine.level("intel_backlight"), 555);
    assert_eq!(
        machine.logind.bodies("SetBrightness"),
        [vec![
            Value::from("backlight"),
            "intel_backlight".into(),
            555_u32.into()
        ]]
    );
    // The bus's own NameAcquired comes first, unasked.
    let signal = std::iter::from_fn(|| {
        machine
            .client
            .receive(Timeout::Answer.duration())
            .expect("the bus")
    })
    .find(|message| {
        message
            .member()
            .is_some_and(|member| -> bool { &**member == "PropertiesChanged" })
    })
    .expect("the change announced");
    let body = signal.body().expect("a body");
    assert_eq!(body[0].string(), Some(INTERFACE.word()));
    let changed = body[1].array().expect("the changed");
    assert_eq!(
        changed.entry("Brightness").and_then(Value::variant),
        Some(&Value::Int32(55))
    );
    assert_eq!(brightness(&mut machine), 55);
    assert_eq!(percent(machine.call(INTERFACE, "StepDown", Vec::new())), 50);
    assert_eq!(machine.level("intel_backlight"), 505);
    let set = machine.call(
        PROPERTIES,
        "Set",
        vec![
            INTERFACE.word().into(),
            "Brightness".into(),
            Value::Variant(Box::new(80_i32.into())),
        ],
    );
    set.expect("set");
    assert_eq!(machine.level("intel_backlight"), 802);
    assert_eq!(brightness(&mut machine), 80);
}

#[test]
fn an_absence_dims_locks_darkens_warns_and_suspends_and_the_return_undoes_it() {
    let mut machine = laptop_serving();
    machine.compositor.order(Compositor::Idle(DIM));
    awaited("the dim", || machine.level("intel_backlight") < 505);
    assert_eq!(display(&mut machine), "dimmed");
    // The person's brightness is published, not the dimmed one.
    assert_eq!(brightness(&mut machine), 50);
    machine.compositor.order(Compositor::Idle(LOCK));
    awaited("the lock and the idle hint", || {
        machine.logind.bodies("Lock").len() == 1
            && machine.logind.bodies("SetIdleHint") == [vec![Value::from(true)]]
    });
    machine.compositor.order(Compositor::Idle(BLANK));
    awaited("the dark", || display(&mut machine) == "off");
    machine.compositor.order(Compositor::Idle(WARNING));
    awaited("the warning", || {
        summaries(&machine) == ["Automatic Suspend"]
    });
    machine.compositor.order(Compositor::Idle(SUSPEND));
    awaited("the suspend", || {
        machine.logind.bodies("Suspend") == [vec![Value::from(false)]]
    });
    machine.compositor.order(Compositor::Resume);
    awaited("the return", || machine.level("intel_backlight") == 505);
    awaited("the warning withdrawn", || {
        machine.notified("CloseNotification") == [vec![Value::from(1_u32)]]
    });
    awaited("the idle hint withdrawn", || {
        machine.logind.bodies("SetIdleHint").len() == 2
    });
    assert_eq!(
        machine.logind.bodies("SetIdleHint")[1],
        [Value::from(false)]
    );
    assert_eq!(display(&mut machine), "on");
    let said = machine.journal.said();
    for (message, priority, data) in [
        (&SETTINGSD_IDLE_PHASE_REACHED, Priority::Info, "idle: dim"),
        (&SETTINGSD_SESSION_LOCKING, Priority::Info, ""),
        (&SETTINGSD_MACHINE_SUSPENDING, Priority::Notice, ""),
    ] {
        assert!(
            said.of(message)
                .iter()
                .any(|entry| entry.priority == priority && entry.text.ends_with(data)),
            "{} in {said:?}",
            message.id
        );
    }
}

#[test]
fn the_person_s_inhibitors_the_lock_the_session_and_the_lid_move_the_phases() {
    let machine = laptop_serving();
    // Another person's idle inhibitor holds nothing of this session back;
    // their sleep inhibitor holds the machine's suspend.
    machine.inhibit(&[("idle:sleep", UID + 1)]);
    machine
        .journal
        .awaited(&SETTINGSD_INHIBITORS_CHANGED, "idle false, sleep true");
    awaited("the dim, lock and blank alone", || {
        machine.compositor.asked() == [DIM, LOCK, BLANK]
    });
    machine.inhibit(&[("idle:sleep", UID)]);
    machine
        .journal
        .awaited(&SETTINGSD_INHIBITORS_CHANGED, "idle true, sleep true");
    machine.journal.awaited(
        &SETTINGSD_DELAYS_CHANGED,
        "after never, never, never, never, never",
    );
    awaited("nothing asked", || machine.compositor.asked().is_empty());
    // The lid closed, the machine not docked: the session locked.
    machine
        .logind
        .send(manager_changed("LidClosed", true.into()));
    machine.journal.awaited(&SETTINGSD_LID_MOVED, "closed");
    awaited("the lock", || machine.logind.bodies("Lock").len() == 1);
    // Locked, as the compositor says, the blank comes thirty seconds on;
    // inhibited, no suspend.
    machine.lock_said(true);
    awaited("the blank's alone", || {
        machine.compositor.asked() == [30_000]
    });
    machine.logind.send(session_changed("Active", false.into()));
    awaited("nothing asked", || machine.compositor.asked().is_empty());
    machine
        .logind
        .send(manager_changed("LidClosed", false.into()));
    machine.journal.awaited(&SETTINGSD_LID_MOVED, "opened");
    // Unlocked and docked, the lid closing is no absence: nothing locks.
    machine.lock_said(false);
    machine.logind.change(|state| state.docked = true);
    machine
        .logind
        .send(manager_changed("LidClosed", true.into()));
    // A property the daemon does not follow changes nothing; the session
    // active again asks for what an unlocked, inhibited one has: nothing.
    machine.logind.send(manager_changed("Docked", true.into()));
    machine.logind.send(session_changed("Active", true.into()));
    machine.journal.heard(&SETTINGSD_LID_MOVED, "closed", 2);
    machine.inhibit(&[]);
    awaited("everything asked again", || {
        machine.compositor.asked().len() == 5
    });
    assert_eq!(machine.logind.bodies("Lock").len(), 1);
}

/// Verifies: REQ-LOGIN-191. Technique: state-transition (unlocked, the
/// hint said true; the lid closed; the idle phases reached). Oracle:
/// D-20261230-1224-2 -- logind's `LockedHint` is an output only, which a
/// process of the person sets without polkit.
///
/// Breaker: the hint read as the lock, which schedules no idle lock and
/// leaves the closed lid's lock out.
#[test]
fn a_hint_set_true_at_an_unlocked_session_stops_neither_lock() {
    let machine = laptop_serving();
    machine
        .logind
        .send(session_changed("LockedHint", true.into()));
    machine
        .logind
        .send(manager_changed("LidClosed", true.into()));
    machine.journal.awaited(&SETTINGSD_LID_MOVED, "closed");
    awaited("the lid's lock", || {
        machine.logind.bodies("Lock").len() == 1
    });
    machine
        .logind
        .send(manager_changed("LidClosed", false.into()));
    machine.journal.awaited(&SETTINGSD_LID_MOVED, "opened");
    machine.compositor.order(Compositor::Idle(DIM));
    machine.compositor.order(Compositor::Idle(LOCK));
    awaited("the idle lock", || machine.logind.bodies("Lock").len() == 2);
}

/// Verifies: REQ-LOGIN-191. Technique: state-transition (the start; the
/// compositor's change). Oracle: the module's documentation -- the lock is
/// the compositor's word, said at the start, and its changes move the
/// phases.
///
/// Breaker: the lock read once at the start, which never hears the change.
#[test]
fn the_compositor_s_word_of_the_lock_is_said_and_followed() {
    let machine = laptop_serving();
    machine.journal.awaited(
        &SETTINGSD_LOCK_HEARD,
        "the session is unlocked as the compositor :",
    );
    machine.lock_said(true);
    awaited("the blank thirty seconds on", || {
        machine.compositor.asked().contains(&30_000)
    });
}

/// Verifies: REQ-LOGIN-191. Technique: state-transition (nobody holds the
/// compositor's name, then the session's leader takes it). Oracle:
/// archreview-r145 R145-1 -- the holder is judged as it takes the name.
///
/// Breaker: the holder judged at the daemon's start alone, which never
/// hears the lock of a compositor started after it.
#[test]
fn a_compositor_that_takes_its_name_later_is_judged_and_heard() {
    let mut machine = Machine::serving(Setup {
        lock: Holder::Absent,
        ..Setup::laptop()
    });
    machine.journal.awaited(
        &SETTINGSD_LOCK_UNKNOWN,
        "nobody holds de.ts13.atomos.Compositor",
    );
    machine.compositor_appears();
    machine.journal.awaited(
        &SETTINGSD_LOCK_HEARD,
        "the session is unlocked as the compositor :",
    );
}

/// Verifies: REQ-LOGIN-191. Technique: error guessing (another connection
/// of the person's signals the lock's change while the leader holds the
/// name). Oracle: atomos-dbus's owner rule -- only the holder speaks as
/// the name -- and archreview-r145 R145-1.
///
/// Breaker: the lock's signal taken from any sender, which says unlocked.
#[test]
fn a_change_of_the_lock_signalled_by_another_than_its_holder_is_no_word_of_it() {
    let machine = laptop_serving();
    machine
        .journal
        .awaited(&SETTINGSD_LOCK_HEARD, "the session is unlocked");
    machine.lock_said(true);
    machine
        .journal
        .awaited(&SETTINGSD_LOCK_HEARD, "the session is locked");
    let mut stranger = machine.session.connect();
    let forged = atomos_dbus::message::Message::signal(
        atomos_settingsd::lock::PATH,
        atomos_settingsd::lock::INTERFACE,
        atomos_settingsd::lock::CHANGED,
    )
    .and_then(|signal| signal.with_body(vec![false.into()]))
    .expect("a signal");
    stranger
        .send(&forged, Timeout::Answer.duration())
        .expect("sent");
    // Once the bus answered the stranger, it has handed the daemon the
    // signal: what the holder says next comes after it.
    let _owner = stranger
        .name_owner("org.freedesktop.DBus", Timeout::Answer.duration())
        .expect("the bus answers");
    machine.lock_said(true);
    machine
        .journal
        .heard(&SETTINGSD_LOCK_HEARD, "the session is locked", 2);
    assert_eq!(
        machine
            .journal
            .count(&SETTINGSD_LOCK_HEARD, "the session is unlocked"),
        1
    );
}

/// Verifies: REQ-LOGIN-191. Technique: error guessing (the compositor's
/// word that the session locked let go on the session's bus while a call
/// of the daemon's waited, behind a flood past what it keeps). Oracle:
/// atomos-dbus's `Connection::let_go` -- a program that follows state by
/// signals asks for it again -- and the coordinator's ruling of
/// 2027-01-01 on lockedsessionend: until the compositor answers again, the
/// session counts as locked.
///
/// Breaker: the session bus's let-go count never read, which leaves the
/// session taken as unlocked.
#[test]
fn a_lock_let_go_on_the_session_s_bus_while_a_call_waited_is_asked_again() {
    let mut machine = laptop_serving();
    machine
        .journal
        .awaited(&SETTINGSD_LOCK_HEARD, "the session is unlocked");
    machine.lock_lost_behind_a_notice();
    // Its name taken anew, the compositor is judged and asked again.
    machine
        .journal
        .heard(&SETTINGSD_LOCK_HEARD, "the session is unlocked", 2);
    let power = machine.power.take().expect("the power service");
    awaited("the subscription", || {
        // Ordering: Relaxed -- a count whose own value is all that is read.
        power.subscribed.load(std::sync::atomic::Ordering::Relaxed) == 1
    });
    // The low battery's notice asked, and answered behind the flood that
    // lets the compositor's word go.
    power.order(Power::State(laptop(false, 15, false)));
    machine.journal.awaited(
        &SETTINGSD_LOCK_UNKNOWN,
        "messages on the session's bus were let go while a call waited",
    );
    machine
        .journal
        .awaited(&SETTINGSD_LOCK_HEARD, "the session is locked");
}

#[test]
fn a_return_after_the_phases_moved_while_away_is_heard() {
    let mut machine = laptop_serving();
    machine.compositor.order(Compositor::Idle(DIM));
    machine.compositor.order(Compositor::Idle(LOCK));
    awaited("the lock", || machine.logind.bodies("Lock").len() == 1);
    // The session locked: the dim and the lock, gone idle, are let go of
    // and the blank asked thirty seconds on.
    machine.lock_said(true);
    awaited("the blank thirty seconds on", || {
        machine.compositor.asked().contains(&30_000)
    });
    machine.compositor.order(Compositor::Resume);
    awaited("the return", || machine.level("intel_backlight") == 505);
    awaited("the idle hint withdrawn", || {
        machine.logind.bodies("SetIdleHint").len() == 2
    });
    assert_eq!(display(&mut machine), "on");
    // What was kept for the return is let go of once it came.
    awaited("the locked session's phases alone", || {
        machine.compositor.asked() == [30_000, WARNING, SUSPEND]
    });
}

#[test]
fn waking_reads_the_panel_s_level_anew() {
    let mut machine = laptop_serving();
    // A wake that finds the panel as it was leaves it as it was.
    machine.logind.send(prepare_for_sleep(true));
    machine.logind.send(prepare_for_sleep(false));
    machine.journal.awaited(&SETTINGSD_MACHINE_WOKE, "");
    assert_eq!(brightness(&mut machine), 50);
    machine.logind.send(prepare_for_sleep(true));
    // Firmware set the panel anew while the machine slept.
    common::backlight(
        &machine.directory.path().join("classes").join("backlight"),
        "intel_backlight",
        "firmware",
        1000,
        802,
    );
    machine.logind.send(prepare_for_sleep(false));
    awaited("the level read anew", || brightness(&mut machine) == 80);
}

#[test]
fn a_wake_after_a_dim_brings_the_person_s_level_back_and_counts_again() {
    let mut machine = laptop_serving();
    machine.compositor.order(Compositor::Idle(DIM));
    awaited("the dim", || machine.level("intel_backlight") < 505);
    let dimmed = machine.level("intel_backlight");
    machine.logind.send(prepare_for_sleep(true));
    machine.logind.send(prepare_for_sleep(false));
    // The dimmed level read at the wake is not the person's.
    awaited("the person's level", || {
        machine.level("intel_backlight") == 505
    });
    assert_eq!(brightness(&mut machine), 50);
    // Nobody touched anything since: the count starts again, and dims.
    machine.compositor.order(Compositor::Idle(DIM));
    awaited("the dim again", || {
        machine.level("intel_backlight") == dimmed
    });
}

#[test]
fn the_battery_warns_low_then_critical_and_the_mains_withdraws_it() {
    let mut machine = laptop_serving();
    let power = machine.power.take().expect("the power service");
    awaited("the subscription", || {
        // Ordering: Relaxed -- a count whose own value is all that is read: the calls read after it
        // are behind their own mutex, the orders go to it by channel.
        power.subscribed.load(std::sync::atomic::Ordering::Relaxed) == 1
    });
    let call = power.calls.lock().expect("the calls")[0].clone();
    assert!(
        call.contains("\"de.ts13.atomos.Power.Subscribe\""),
        "{call}"
    );
    assert!(call.contains("\"more\":true"), "{call}");
    power.order(Power::State(laptop(false, 15, false)));
    awaited("the low battery", || summaries(&machine) == ["Low Battery"]);
    let low = &machine.notified("Notify")[0];
    assert_eq!(low[1], Value::from(0_u32));
    // The power service placed power-saver for it: said in the one notice.
    assert_eq!(
        low[4],
        Value::from("15% battery remaining. Power Saver is on.")
    );
    // Published for the shell's battery indicator.
    let read = |machine: &mut Machine| {
        ["Battery", "Charging", "OnBattery", "Warning"].map(|name| machine.property(name))
    };
    assert_eq!(
        read(&mut machine),
        [Value::Int32(15), false.into(), true.into(), "low".into()]
    );
    power.order(Power::State(laptop(false, 4, false)));
    awaited("the critical battery", || summaries(&machine).len() == 2);
    let critical = &machine.notified("Notify")[1];
    assert_eq!(critical[3], Value::from("Battery Almost Empty"));
    // In place of the low battery's.
    assert_eq!(critical[1], Value::from(1_u32));
    power.order(Power::State(laptop(true, 4, true)));
    awaited("the warning withdrawn", || {
        machine.notified("CloseNotification") == [vec![Value::from(2_u32)]]
    });
    assert_eq!(
        read(&mut machine),
        [Value::Int32(4), true.into(), false.into(), "none".into()]
    );
    // The power saver the person chose dims after thirty seconds.
    power.order(Power::State(saving(60)));
    awaited("the power saver's dim", || {
        machine.compositor.asked().first() == Some(&30_000)
    });
    assert_eq!(brightness(&mut machine), 50);
}

#[test]
fn mains_plugged_in_while_away_shows_the_panel_a_while() {
    let mut machine = laptop_serving();
    let power = machine.power.as_ref().expect("the power service");
    power.order(Power::State(laptop(false, 15, false)));
    awaited("the low battery", || summaries(&machine) == ["Low Battery"]);
    // Power-saver placed for it: the dim after thirty seconds.
    awaited("the power saver's dim", || {
        machine.compositor.asked().first() == Some(&30_000)
    });
    machine.compositor.order(Compositor::Idle(30_000));
    awaited("the dim", || machine.level("intel_backlight") < 505);
    let dimmed = machine.level("intel_backlight");
    let power = machine.power.as_ref().expect("the power service");
    power.order(Power::State(laptop(true, 15, true)));
    // The panel shown, and after the showing the absence's dim again: as
    // logind was asked, however short the showing looked to the test.
    let set = |machine: &Machine| -> Vec<Value> {
        machine
            .logind
            .bodies("SetBrightness")
            .into_iter()
            .map(|call| call[2].clone())
            .collect()
    };
    awaited("shown, then dimmed again", || {
        set(&machine) == [Value::from(dimmed), 505_u32.into(), dimmed.into()]
    });
    assert_eq!(display(&mut machine), "dimmed");
    assert_eq!(
        machine.notified("CloseNotification"),
        [vec![Value::from(1_u32)]]
    );
}

/// The battery as the daemon publishes it: `Battery`, `Charging`,
/// `OnBattery` and `Warning`. Each read is a call the daemon answers in a
/// round of its own, after whatever it was doing when the call came.
fn battery(machine: &mut Machine) -> [Value; 4] {
    ["Battery", "Charging", "OnBattery", "Warning"].map(|name| machine.property(name))
}

/// How many connections the played power service has had, every one
/// waiting on its socket counted.
fn connections(machine: &Machine) -> usize {
    machine
        .power
        .as_ref()
        .expect("the power service")
        .connections()
}

/// The battery not known, as the daemon publishes it.
fn not_known() -> [Value; 4] {
    [Value::Int32(-1), false.into(), false.into(), "none".into()]
}

/// Requirement: the daemon subscribes on the socket systemd holds for the
/// power service, and a service started for that connection is waited
/// for, not asked again (decision 0215 as amended 2026-12-24, roadmap
/// M12.50). Technique: scenario -- the socket bound and listening before
/// the daemon starts, the played service started on it only once the
/// daemon subscribed. Oracle: systemd.socket(5), a listening socket
/// queues a connection until it is accepted; the battery the service
/// said, published; the service's connections, one.
#[test]
fn a_power_service_started_for_the_daemon_s_connection_is_waited_for() {
    let mut machine = Machine::serving(Setup {
        power: Socket::Held,
        ..Setup::laptop()
    });
    // The daemon says it serves once it subscribed: its connection waits
    // in the socket's queue, as systemd's waits while the service starts.
    let held = machine.held.take().expect("the socket systemd holds");
    machine.power = Some(common::power::Power::over(held));
    let power = machine.power.as_ref().expect("the power service");
    power.order(Power::State(laptop(false, 15, false)));
    awaited("the battery published", || {
        battery(&mut machine) == [Value::Int32(15), false.into(), true.into(), "low".into()]
    });
    assert_eq!(connections(&machine), 1);
    let power = machine.power.as_ref().expect("the power service");
    let calls = power.calls.lock().expect("the calls").clone();
    assert_eq!(calls.len(), 1);
    assert!(
        calls[0].contains("\"de.ts13.atomos.Power.Subscribe\""),
        "{calls:?}"
    );
}

/// Requirement: a subscription that ends after its connection brought a
/// state is made again at once, the battery kept as last said until the
/// new state replaces it; where the socket is then gone, that is said
/// once, the battery is not known, and nothing is asked again (decision
/// 0215 as amended 2026-12-24). Technique: state transitions of the
/// follower -- subscribed, ended after a state, subscribed again and
/// served, ended with its socket removed. Oracle: the Varlink
/// specification, a call with `more` answered by replies until one does
/// not continue or the connection ends; the published battery and
/// notices, the journal's lines counted, the service's connections
/// counted.
#[test]
fn a_subscription_ended_after_a_state_is_made_again_at_once() {
    let mut machine = laptop_serving();
    let power = machine.power.as_ref().expect("the power service");
    power.order(Power::State(laptop(false, 15, false)));
    awaited("the low battery", || summaries(&machine) == ["Low Battery"]);
    // The service stopped or started again: its connection ends.
    let power = machine.power.as_ref().expect("the power service");
    power.order(Power::End);
    machine.journal.awaited(
        &SETTINGSD_POWER_SUBSCRIBED_AGAIN,
        "the power service's subscription ended (it ended the connection): subscribed again at once, the battery as it last said until it says its state",
    );
    // Meanwhile the battery as it last said: the warning stays shown.
    assert_eq!(
        battery(&mut machine),
        [Value::Int32(15), false.into(), true.into(), "low".into()]
    );
    assert_eq!(
        machine.notified("CloseNotification"),
        Vec::<Vec<Value>>::new()
    );
    assert_eq!(connections(&machine), 2);
    // The next service's state takes its place.
    let power = machine.power.as_ref().expect("the power service");
    power.order(Power::State(laptop(false, 30, false)));
    awaited("the next service's state", || {
        battery(&mut machine) == [Value::Int32(30), false.into(), true.into(), "none".into()]
    });
    // The socket gone -- its unit stopped or failed -- and the stream ended:
    // the connect fails, and is said once.
    std::fs::remove_file(machine.directory.path().join("power")).expect("the socket removed");
    let power = machine.power.as_ref().expect("the power service");
    power.order(Power::End);
    machine.journal.awaited(
        &SETTINGSD_POWER_SERVICE_ABSENT,
        "the power service is not there (No such file or directory (os error 2)): the battery \
         is not known, asked no more",
    );
    assert_eq!(battery(&mut machine), not_known());
    assert_eq!(
        [
            machine.journal.count(
                &SETTINGSD_POWER_SUBSCRIBED_AGAIN,
                "subscribed again at once"
            ),
            machine.journal.count(&SETTINGSD_POWER_SERVICE_ABSENT, ""),
        ],
        [2, 1],
        "{}",
        machine.journal.text()
    );
    assert_eq!(connections(&machine), 2);
}

/// Requirement: a connection that ends before it brought a state -- the
/// service stopped under the subscription -- is subscribed to once more;
/// a second that ends so is a service that cannot serve: said once, the
/// battery not known, asked no more -- a failing service is bounded by its
/// unit's `Restart=` and start limit, and one that ends every connection
/// so is not asked as fast as the daemon turns (decision 0215 as amended
/// 2026-12-24). Technique: scenario, a state the daemon cannot read -- no
/// state -- and the connection ended, twice in a row. Oracle: the
/// journal's lines, each said once; the published battery; the service's
/// connections, two.
#[test]
fn a_connection_ended_before_a_state_is_made_once_more_and_a_second_asks_no_more() {
    let mut machine = laptop_serving();
    let power = machine.power.as_ref().expect("the power service");
    power.order(Power::Raw(
        b"{\"parameters\":{\"state\":{}},\"continues\":true}\0".to_vec(),
    ));
    machine
        .journal
        .awaited(&SETTINGSD_POWER_STATE_PASSED_OVER, "");
    power.order(Power::End);
    machine.journal.awaited(
        &SETTINGSD_POWER_SUBSCRIBED_AGAIN,
        "the power service's subscription ended (it ended the connection) before it said its state: subscribed once more",
    );
    // The line is said before the connect it names (`subscribe`), and no
    // call to the daemon follows it here to wait that connect out.
    awaited("the second subscription", || connections(&machine) == 2);
    let power = machine.power.as_ref().expect("the power service");
    power.order(Power::End);
    machine.journal.awaited(
        &SETTINGSD_POWER_SERVICE_LOST,
        "the power service is gone (it ended the connection) before it said its state: the battery is not known, asked no more",
    );
    assert_eq!(battery(&mut machine), not_known());
    assert_eq!(
        [
            machine.journal.count(&SETTINGSD_POWER_SUBSCRIBED_AGAIN, ""),
            machine.journal.count(&SETTINGSD_POWER_SERVICE_LOST, ""),
        ],
        [1, 1],
        "{}",
        machine.journal.text()
    );
    assert_eq!(connections(&machine), 2);
}

/// Requirement: whether an end is a restart's is judged by the connection
/// that ended: a new subscription a garbled message ends before its own
/// state is a service that cannot serve, though the one before it brought
/// a state;
/// the battery is then not known, and a warning shown withdrawn (decision
/// 0215 as amended 2026-12-24). Technique: state transitions -- served,
/// ended after a state, subscribed again, ended by a message garbled
/// before a state. Oracle: the notification server's withdrawal of the
/// warning, the published battery, the service's connections counted.
#[test]
fn a_new_subscription_that_ends_before_its_own_state_is_asked_no_more() {
    let mut machine = laptop_serving();
    let power = machine.power.as_ref().expect("the power service");
    power.order(Power::State(laptop(false, 15, false)));
    awaited("the low battery", || summaries(&machine) == ["Low Battery"]);
    let power = machine.power.as_ref().expect("the power service");
    power.order(Power::End);
    machine.journal.awaited(
        &SETTINGSD_POWER_SUBSCRIBED_AGAIN,
        "the power service's subscription ended (it ended the connection)",
    );
    // Answered in a round after the one that subscribed again.
    assert_eq!(
        battery(&mut machine),
        [Value::Int32(15), false.into(), true.into(), "low".into()]
    );
    assert_eq!(connections(&machine), 2);
    let power = machine.power.as_ref().expect("the power service");
    power.order(Power::Raw(b"not a message\0".to_vec()));
    machine.journal.awaited(
        &SETTINGSD_POWER_SERVICE_LOST,
        ") before it said its state: the battery is not known, asked no more",
    );
    awaited("the warning withdrawn", || {
        machine.notified("CloseNotification") == [vec![Value::from(1_u32)]]
    });
    assert_eq!(battery(&mut machine), not_known());
    assert_eq!(connections(&machine), 2);
}

/// Requirement: where the power service's socket is not there at the
/// start -- the service not on the machine, its socket unit failed -- that
/// is said once, the battery is not known, and the daemon asks no more
/// (decision 0215 as amended 2026-12-24). Technique: scenario, no socket at
/// the start, a service listening there afterwards. Oracle: the journal's
/// line, word for word and once; the published battery; the later
/// service's connections, none.
#[test]
fn a_power_service_without_its_socket_is_said_once_and_asked_no_more() {
    let mut machine = Machine::serving(Setup {
        power: Socket::Left,
        ..Setup::laptop()
    });
    let place = machine.directory.path().join("power");
    let said = "the power service is not there (No such file or directory (os error 2)): the \
                battery is not known, asked no more";
    assert_eq!(
        machine.journal.count(&SETTINGSD_POWER_SERVICE_ABSENT, said),
        1,
        "{}",
        machine.journal.text()
    );
    assert_eq!(battery(&mut machine), not_known());
    machine.power = Some(common::power::Power::start(&place));
    // A round of the daemon's after the socket came, answered.
    assert_eq!(battery(&mut machine), not_known());
    assert_eq!(connections(&machine), 0);
}

#[test]
fn a_session_less_person_a_refusing_logind_or_a_name_held_end_the_start() {
    let mut no_session = Setup::laptop();
    no_session.said.logind.users[0].display = None;
    assert!(matches!(
        Machine::start(no_session).ended(),
        Error::NoSession
    ));
    // The person neither logged in nor lingering: logind keeps no record of
    // them, and no display session is named.
    let mut no_user = Setup::laptop();
    no_user.said.logind.users.clear();
    assert!(matches!(Machine::start(no_user).ended(), Error::NoSession));
    let mut refusing = Setup::laptop();
    refusing.said.refused = vec!["Active"];
    assert!(matches!(
        Machine::start(refusing).ended(),
        Error::Bus { bus: "system", .. }
    ));
    let taken = Setup {
        taken: true,
        ..Setup::laptop()
    };
    assert!(matches!(Machine::start(taken).ended(), Error::Taken { .. }));
}

#[test]
fn a_virtual_machine_never_suspends_and_an_unsaid_one_is_taken_as_none() {
    let mut virtual_machine = Setup::laptop();
    virtual_machine.said.virtualisation = Some("kvm");
    let machine = Machine::serving(virtual_machine);
    machine.journal.awaited(
        &SETTINGSD_SERVING,
        "after 150 s, 300 s, 330 s, never, never",
    );
    let mut unsaid = Setup::laptop();
    unsaid.said.virtualisation = None;
    let machine = Machine::serving(unsaid);
    machine
        .journal
        .awaited(&SETTINGSD_VIRTUALISATION_UNKNOWN, "taken as not");
    machine.journal.awaited(
        &SETTINGSD_SERVING,
        "after 150 s, 300 s, 330 s, 450 s, 900 s",
    );
}

#[test]
fn a_compositor_without_the_notifier_leaves_the_brightness_served() {
    let mut machine = Machine::serving(Setup {
        offered: Offered {
            seat: true,
            notifier: false,
        },
        ..Setup::laptop()
    });
    machine
        .journal
        .awaited(&SETTINGSD_IDLENESS_UNWATCHED, "ext_idle_notifier_v1");
    assert_eq!(percent(machine.call(INTERFACE, "StepUp", Vec::new())), 55);
    machine.inhibit(&[("sleep", 0)]);
    machine.journal.awaited(
        &SETTINGSD_DELAYS_CHANGED,
        "after 150 s, 300 s, 330 s, never, never",
    );
    // A wake has no count to start again, and brings the level back all
    // the same.
    machine.logind.send(prepare_for_sleep(false));
    machine.journal.awaited(&SETTINGSD_MACHINE_WOKE, "");
    assert_eq!(brightness(&mut machine), 55);
}

#[test]
fn the_compositor_or_a_bus_gone_ends_the_daemon() {
    let mut machine = laptop_serving();
    machine.compositor.order(Compositor::End);
    assert!(matches!(machine.ended(), Error::Compositor(_)));
    let mut machine = laptop_serving();
    machine.system.stop();
    assert!(matches!(machine.ended(), Error::Bus { bus: "system", .. }));
    let mut machine = laptop_serving();
    machine.session.stop();
    assert!(matches!(machine.ended(), Error::Bus { bus: "session", .. }));
}

#[test]
fn a_machine_without_a_backlight_refuses_the_steps() {
    let mut machine = Machine::serving(Setup {
        backlights: vec![("odd_backlight", "odd", 1000, 500)],
        ..Setup::laptop()
    });
    machine
        .journal
        .awaited(&SETTINGSD_BACKLIGHT_PASSED_OVER, "odd_backlight");
    machine.journal.awaited(&SETTINGSD_NO_PANEL_BACKLIGHT, "");
    assert_eq!(brightness(&mut machine), -1);
    assert_eq!(
        refused(machine.call(INTERFACE, "StepUp", Vec::new())),
        "de.ts13.atomos.SettingsDaemon.Error.NoBacklight"
    );
}

#[test]
fn logind_s_and_the_notification_server_s_refusals_are_said() {
    let mut setup = Setup {
        notifications: false,
        ..Setup::laptop()
    };
    // The session another user's, whose lock polkit denies: logind's own
    // refusals of the panel's level and of the lock. What logind refuses
    // no caller -- its inhibitors listed, the dock read -- the test does.
    setup.said.logind.sessions[0].foreign = true;
    setup.said.logind.denied = vec!["Lock".to_owned()];
    setup.said.refused = vec!["ListInhibitors", "Docked"];
    let mut machine = Machine::serving(setup);
    machine
        .journal
        .awaited(&SETTINGSD_INHIBITORS_UNKNOWN, "none taken as held");
    awaited("five notifications", || {
        machine.compositor.asked().len() == 5
    });
    assert_eq!(
        refused(machine.call(INTERFACE, "StepUp", Vec::new())),
        "de.ts13.atomos.SettingsDaemon.Error.Failed"
    );
    machine
        .journal
        .awaited(&SETTINGSD_PANEL_LEVEL_NOT_SET, "level to 555");
    let refusals = |machine: &Machine| machine.journal.count(&SETTINGSD_PANEL_LEVEL_NOT_SET, "");
    machine.compositor.order(Compositor::Idle(DIM));
    awaited("the dim refused", || refusals(&machine) == 2);
    machine.compositor.order(Compositor::Idle(LOCK));
    machine
        .journal
        .awaited(&SETTINGSD_CALL_REFUSED, "Lock was refused");
    machine.compositor.order(Compositor::Idle(WARNING));
    machine
        .journal
        .awaited(&SETTINGSD_CALL_REFUSED, "Notify was refused");
    // Whether docked not said: taken as not, and the lid's lock asked.
    machine
        .logind
        .send(manager_changed("LidClosed", true.into()));
    machine
        .journal
        .awaited(&SETTINGSD_DOCKED_UNKNOWN, "taken as not");
    machine
        .journal
        .heard(&SETTINGSD_CALL_REFUSED, "Lock was refused", 2);
    machine.compositor.order(Compositor::Resume);
    // The undim refused too; nothing was shown, so nothing is withdrawn.
    awaited("the undim refused", || refusals(&machine) == 3);
    assert_eq!(machine.level("intel_backlight"), 505);
}

#[test]
fn a_signal_sent_to_the_daemon_alone_is_no_word_of_logind_s() {
    let mut machine = laptop_serving();
    let daemon = machine.logind.callers("ListInhibitors")[0].clone();
    // Any peer on the system bus may send the daemon a signal of its own,
    // saying what logind would: the session gone to the background.
    let mut peer = machine.system.connect();
    let spoofed = session_changed("Active", false.into())
        .with_destination(&daemon)
        .expect("addressed");
    peer.send(&spoofed, Timeout::Answer.duration())
        .expect("sent");
    // Once the bus answered the peer, it has handed the daemon the
    // signal: what logind says next comes after it.
    let ping =
        atomos_dbus::message::Message::method_call(atomos_dbus::specified::BUS_PATH, "GetId")
            .and_then(|call| call.with_interface(BUS))
            .and_then(|call| call.with_destination("org.freedesktop.DBus"))
            .expect("a call");
    peer.call(&ping, Timeout::Answer.duration())
        .expect("answered");
    machine.inhibit(&[("sleep", 0)]);
    machine.journal.awaited(
        &SETTINGSD_DELAYS_CHANGED,
        "after 150 s, 300 s, 330 s, never, never",
    );
    assert_eq!(display(&mut machine), "on");
}

#[test]
fn an_unreachable_session_bus_or_a_compositor_gone_ends_the_start() {
    let unreachable = Setup {
        session_reachable: false,
        ..Setup::laptop()
    };
    assert!(matches!(
        Machine::start(unreachable).ended(),
        Error::Bus { bus: "session", .. }
    ));
    let gone = Setup {
        compositor_gone: true,
        ..Setup::laptop()
    };
    assert!(matches!(Machine::start(gone).ended(), Error::Compositor(_)));
}

#[test]
fn a_call_from_the_power_service_is_passed_over_and_a_message_cut_short_ends_it() {
    let machine = laptop_serving();
    let power = machine.power.as_ref().expect("the power service");
    awaited("the subscription", || {
        // Ordering: Relaxed -- a count whose own value is all that is read: nothing the service
        // wrote is read on seeing it, the orders going to it by channel.
        power.subscribed.load(std::sync::atomic::Ordering::Relaxed) == 1
    });
    power.order(Power::Raw(
        b"{\"method\":\"de.ts13.atomos.Power.GetState\"}\0".to_vec(),
    ));
    power.order(Power::State(laptop(false, 15, false)));
    awaited("the low battery", || summaries(&machine) == ["Low Battery"]);
    power.order(Power::Raw(b"{\"parameters\":".to_vec()));
    power.order(Power::End);
    // Ended in the middle of a message: a failure, not the end between
    // two; after the state, subscribed to again.
    machine.journal.awaited(
        &SETTINGSD_POWER_SUBSCRIBED_AGAIN,
        "the power service's subscription ended (the peer ended the connection in the middle of a message): subscribed again at once",
    );
    awaited("the second subscription", || {
        // Ordering: Relaxed -- a count whose own value is all that is read; nothing the service
        // wrote is read on seeing it.
        power.subscribed.load(std::sync::atomic::Ordering::Relaxed) == 2
    });
}

#[test]
fn the_machine_s_places_are_the_environment_s_or_the_conventions() {
    let named = |name: &str| Some(OsString::from(format!("unix:path=/test/{name}")));
    let places = Places::of(1000, named, None).expect("named");
    assert_eq!(places.system_bus, "unix:path=/test/DBUS_SYSTEM_BUS_ADDRESS");
    assert_eq!(
        places.session_bus,
        "unix:path=/test/DBUS_SESSION_BUS_ADDRESS"
    );
    // The session bus at `bus` in the person's runtime directory, as
    // systemd's user manager puts it; the directory's name escaped as the
    // D-Bus Specification has an address's value escaped.
    let runtime = |directory: &'static str| {
        move |name: &str| (name == "XDG_RUNTIME_DIR").then(|| OsString::from(directory))
    };
    let places = Places::of(1000, runtime("/run/user/1000"), None).expect("named");
    assert_eq!(places.system_bus, "unix:path=/run/dbus/system_bus_socket");
    assert_eq!(places.session_bus, "unix:path=/run/user/1000/bus");
    assert_eq!(
        places.power,
        std::path::Path::new("/run/atomos-power/de.ts13.atomos.Power")
    );
    assert_eq!(
        places.backlights,
        std::path::Path::new("/sys/class/backlight")
    );
    assert!(places.compositor.is_none());
    assert_eq!(places.uid, 1000);
    // Bluetooth's socket in the daemon's own directory there, its callers
    // read in `/proc`; with no runtime directory, none.
    assert_eq!(
        places.bluetooth,
        Some(atomos_settingsd::bluetooth::Place {
            socket: std::path::PathBuf::from(
                "/run/user/1000/atomos-settingsd/de.ts13.atomos.Bluetooth"
            ),
            processes: std::path::PathBuf::from("/proc"),
        })
    );
    assert_eq!(
        Places::of(1000, named, None).expect("named").bluetooth,
        None
    );
    // The runtime directory, where PipeWire's socket is; with no runtime
    // directory, none.
    assert_eq!(
        places.sound.as_deref(),
        Some(std::path::Path::new("/run/user/1000"))
    );
    assert_eq!(Places::of(1000, named, None).expect("named").sound, None);
    let escaped = Places::of(1000, runtime("/run/a user,1"), None).expect("named");
    assert_eq!(escaped.session_bus, "unix:path=/run/a%20user%2C1/bus");
    // Neither names it, or a directory that is no absolute path: no guess.
    for unnamed in [
        Places::of(1000, |_| None, None),
        Places::of(1000, runtime("run/user"), None),
    ] {
        assert!(
            matches!(unnamed, Err(Error::Unnamed(Unnamed::Session))),
            "{unnamed:?}"
        );
    }
}

/// Technique: partition (a connection handed; one that could not be
/// taken); oracle: R22.34 -- the daemon speaks to the compositor on the
/// connection it was handed -- and CONTRIBUTING §6a: one that could not be
/// taken is said with why. The taking itself is atomos-syscall's.
#[test]
fn a_compositor_s_connection_is_the_daemon_s_and_one_not_taken_is_said() {
    let (ours, theirs) = std::os::unix::net::UnixStream::pair().expect("a connection");
    let runtime =
        |name: &str| (name == "XDG_RUNTIME_DIR").then(|| OsString::from("/run/user/1000"));
    let places = Places::of(1000, runtime, Some(theirs.into())).expect("named");
    let mut compositor = places.compositor.expect("the compositor's");
    std::io::Write::write_all(&mut compositor, b"c").expect("written");
    let mut heard = [0_u8; 1];
    std::io::Read::read_exact(&mut &ours, &mut heard).expect("heard");
    assert_eq!(&heard, b"c");
    assert_eq!(
        atomos_error::said(&Error::Handed(Inheritance::Number {
            variable: "WAYLAND_SOCKET",
            value: "wayland-0".to_owned(),
        })),
        "the compositor's connection (WAYLAND_SOCKET) could not be taken: WAYLAND_SOCKET=\"wayland-0\" names no descriptor a process is handed"
    );
}

/// Requirement: an error answered, or a reply that does not continue,
/// after the connection brought a state ends the subscription, which is
/// made again at once; the battery is kept as last said meanwhile, and a
/// last reply's state is taken (decision 0215 as amended 2026-12-24).
/// Technique: scenario, each end as the service's own code writes it.
/// Oracle: the Varlink specification, an error reply and a reply without
/// `continues` each the call's last; the published battery and notices,
/// the service's connections counted.
#[test]
fn an_error_or_a_last_reply_after_a_state_is_subscribed_to_again_the_battery_kept() {
    let mut machine = laptop_serving();
    let power = machine.power.as_ref().expect("the power service");
    power.order(Power::State(laptop(false, 15, false)));
    awaited("the low battery", || summaries(&machine) == ["Low Battery"]);
    // An error, as the service writes one.
    let power = machine.power.as_ref().expect("the power service");
    power.order(Power::Raw(answered_an_error()));
    machine.journal.awaited(
        &SETTINGSD_POWER_SUBSCRIBED_AGAIN,
        "the power service's subscription ended (it answered the error de.ts13.atomos.Power.ProfileNotOffered): subscribed again at once",
    );
    // Kept as last said: the warning stays.
    assert_eq!(
        battery(&mut machine),
        [Value::Int32(15), false.into(), true.into(), "low".into()]
    );
    assert_eq!(
        machine.notified("CloseNotification"),
        Vec::<Vec<Value>>::new()
    );
    assert_eq!(connections(&machine), 2);
    // The new subscription runs, and a reply that does not continue, as
    // the service writes the last, ends it.
    let power = machine.power.as_ref().expect("the power service");
    power.order(Power::State(laptop(false, 15, false)));
    power.order(Power::Raw(replied(laptop(false, 4, false), false)));
    machine.journal.awaited(
        &SETTINGSD_POWER_SUBSCRIBED_AGAIN,
        "the power service's subscription ended (it ended the subscription): subscribed again at once",
    );
    // Its last state was taken all the same.
    assert_eq!(summaries(&machine), ["Low Battery", "Battery Almost Empty"]);
    assert_eq!(
        battery(&mut machine),
        [
            Value::Int32(4),
            false.into(),
            true.into(),
            "critical".into()
        ]
    );
    assert_eq!(connections(&machine), 3);
}

#[test]
fn logind_s_state_is_read_again_where_its_signals_were_let_go_during_a_call() {
    let mut machine = laptop_serving();
    machine.inhibit(&[("idle", UID)]);
    machine
        .journal
        .awaited(&SETTINGSD_INHIBITORS_CHANGED, "idle true, sleep false");
    awaited("nothing asked", || machine.compositor.asked().is_empty());
    // logind answers the step behind a flood past what the daemon keeps,
    // and its announcement that the inhibitor is gone is lost in it.
    machine.lose(Lost::Inhibitors);
    assert_eq!(percent(machine.call(INTERFACE, "StepUp", Vec::new())), 55);
    machine.journal.awaited(
        &SETTINGSD_LOGIND_READ_AGAIN,
        "messages on the system bus were let go while a call waited",
    );
    // Read again, the inhibitors are none: every phase asked anew.
    awaited("everything asked again", || {
        machine.compositor.asked().len() == 5
    });
    assert_eq!(machine.logind.bodies("Lock").len(), 0);
    // The bus asked again names the same holder: no change, and none said.
    let said = machine.journal.text();
    assert!(!said.contains("logind's name is held by"), "{said}");
}

#[test]
fn logind_gone_while_the_bus_s_word_of_it_was_let_go_is_met_as_if_signalled() {
    let mut machine = laptop_serving();
    // logind gives its name up behind a flood past what the daemon keeps:
    // the bus's word of it is let go, and only asking again tells it.
    machine.lose(Lost::Name);
    assert_eq!(percent(machine.call(INTERFACE, "StepUp", Vec::new())), 55);
    machine.journal.awaited(
        &SETTINGSD_LOGIND_READ_AGAIN,
        "messages on the system bus were let go while a call waited",
    );
    // The one reaction to the name changing hands, as where the bus
    // signalled it: said once, and nothing else said of the holder.
    let said = machine.journal.text();
    assert_eq!(
        said.matches("logind's name is held by").count(),
        1,
        "{said}"
    );
    assert!(said.contains("logind's name is held by nobody\n"), "{said}");
}

#[test]
fn a_lid_closed_while_its_announcement_was_let_go_locks_the_session_and_counts_again() {
    let mut machine = laptop_serving();
    machine.compositor.order(Compositor::Idle(DIM));
    awaited("the dim", || display(&mut machine) == "dimmed");
    machine.lose(Lost::Lid);
    assert_eq!(percent(machine.call(INTERFACE, "StepUp", Vec::new())), 55);
    // The lid's announcement never reached the daemon; logind's state read
    // again, the lid closed locks the session all the same.
    awaited("the lock", || machine.logind.bodies("Lock").len() == 1);
    machine.journal.awaited(&SETTINGSD_SESSION_LOCKING, "");
    assert_eq!(
        machine.journal.count(&SETTINGSD_LID_MOVED, ""),
        0,
        "{:?}",
        machine.journal.said()
    );
    // A wake may have gone unheard too: the count starts again, and the
    // compositor's next absence dims the panel anew.
    awaited("the panel back", || display(&mut machine) == "on");
    machine.compositor.order(Compositor::Idle(DIM));
    awaited("the dim again", || display(&mut machine) == "dimmed");
}

#[test]
fn logind_unreadable_after_a_loss_locks_the_session() {
    let mut machine = laptop_serving();
    machine.lose(Lost::Unreadable);
    assert_eq!(percent(machine.call(INTERFACE, "StepUp", Vec::new())), 55);
    machine.journal.awaited(&SETTINGSD_LOGIND_UNREAD, "");
    awaited("the lock", || machine.logind.bodies("Lock").len() == 1);
    // The daemon serves on.
    assert_eq!(percent(machine.call(INTERFACE, "StepDown", Vec::new())), 50);
}

#[test]
fn a_stranger_saying_what_logind_would_is_not_heard() {
    let mut machine = laptop_serving();
    let daemon = machine.logind.callers("ListInhibitors")[0].clone();
    let mut stranger = machine.system.connect();
    let unique = stranger.unique_name().to_string();
    // The bus's word that the stranger holds logind's name, sent by the
    // stranger itself; then logind's words, to everybody and to the daemon.
    let moved = || {
        atomos_dbus::message::Message::signal(
            atomos_dbus::specified::BUS_PATH,
            BUS,
            "NameOwnerChanged",
        )
        .and_then(|signal| {
            signal.with_body(vec![
                "org.freedesktop.login1".into(),
                "".into(),
                unique.as_str().into(),
            ])
        })
        .expect("a signal")
    };
    for signal in [
        moved().with_destination(&daemon).expect("addressed"),
        moved(),
        manager_changed("LidClosed", true.into()),
        manager_changed("LidClosed", true.into())
            .with_destination(&daemon)
            .expect("addressed"),
        prepare_for_sleep(false),
    ] {
        stranger
            .send(&signal, Timeout::Answer.duration())
            .expect("sent");
    }
    // Once the bus answered the stranger, it has handed the daemon all it
    // hands it: what logind says next comes after.
    let ping =
        atomos_dbus::message::Message::method_call(atomos_dbus::specified::BUS_PATH, "GetId")
            .and_then(|call| call.with_interface(BUS))
            .and_then(|call| call.with_destination("org.freedesktop.DBus"))
            .expect("a call");
    stranger
        .call(&ping, Timeout::Answer.duration())
        .expect("answered");
    machine.inhibit(&[("sleep", 0)]);
    machine.journal.awaited(
        &SETTINGSD_DELAYS_CHANGED,
        "after 150 s, 300 s, 330 s, never, never",
    );
    let said = machine.journal.said();
    for unheard in [
        &SETTINGSD_LOGIND_MOVED,
        &SETTINGSD_LID_MOVED,
        &SETTINGSD_MACHINE_WOKE,
    ] {
        assert_eq!(said.of(unheard).len(), 0, "{} in {said:?}", unheard.id);
    }
    assert_eq!(machine.logind.bodies("Lock").len(), 0);
    assert_eq!(display(&mut machine), "on");
}

/// logind's name changing hands is the bus's word, never logind's own:
/// logind saying its name went to nobody -- to everyone, which the
/// daemon's rule for logind's signals lets through, and to the daemon by
/// name -- moves nothing, and logind is heard after it.
#[test]
fn logind_saying_its_name_changed_hands_is_not_heard() {
    let machine = laptop_serving();
    let daemon = machine.logind.callers("ListInhibitors")[0].clone();
    let gone = || {
        atomos_dbus::message::Message::signal(
            atomos_dbus::specified::BUS_PATH,
            BUS,
            "NameOwnerChanged",
        )
        .and_then(|signal| {
            signal.with_body(vec!["org.freedesktop.login1".into(), "".into(), "".into()])
        })
        .expect("a signal")
    };
    machine.logind.send(gone());
    machine
        .logind
        .send(gone().with_destination(&daemon).expect("addressed"));
    // logind's own word after it, over the same connection: heard only
    // where logind is still the one the daemon heeds.
    machine
        .logind
        .send(manager_changed("LidClosed", true.into()));
    machine.journal.awaited(&SETTINGSD_LID_MOVED, "closed");
    assert_eq!(
        machine.journal.count(&SETTINGSD_LOGIND_MOVED, ""),
        0,
        "{}",
        machine.journal.text()
    );
}

#[test]
fn a_lid_closed_before_the_start_locks_the_session_unless_docked() {
    let closed = |docked: bool| {
        let mut said = Said::laptop();
        said.logind.lid_closed = true;
        said.logind.docked = docked;
        Machine::serving(Setup {
            said,
            ..Setup::laptop()
        })
    };
    // Closed while no daemon watched: the start locks the session.
    let machine = closed(false);
    assert_eq!(machine.logind.bodies("Lock").len(), 1);
    // Docked, a closed lid is no absence.
    let machine = closed(true);
    let docked: Vec<Value> = vec!["org.freedesktop.login1.Manager".into(), "Docked".into()];
    assert!(
        machine.logind.bodies("Get").contains(&docked),
        "the dock read"
    );
    assert_eq!(machine.logind.bodies("Lock").len(), 0);
}

#[test]
fn a_daemon_started_again_after_its_end_locks_a_lid_closed_meanwhile() {
    let mut machine = laptop_serving();
    machine.compositor.order(Compositor::End);
    assert!(matches!(machine.ended(), Error::Compositor(_)));
    // The lid closes while no daemon watches: nobody hears it announced.
    machine.logind.announce(|state| {
        state.lid_closed = true;
        vec![manager_changed("LidClosed", true.into())]
    });
    // systemd starts the daemon again, on the same logind's word.
    let again = Machine::serving(Setup {
        said: Said {
            logind: machine.logind.state(),
            ..Said::laptop()
        },
        ..Setup::laptop()
    });
    assert_eq!(again.logind.bodies("Lock").len(), 1);
    assert_eq!(machine.logind.bodies("Lock").len(), 0);
}

#[test]
fn a_lid_said_as_no_boolean_locks_the_session() {
    let machine = Machine::serving(Setup {
        said: Said {
            lid_garbled: true,
            ..Said::laptop()
        },
        ..Setup::laptop()
    });
    machine
        .journal
        .awaited(&SETTINGSD_LOGIND_UNREAD, "logind's LidClosed is no boolean");
    assert_eq!(machine.logind.bodies("Lock").len(), 1);
}

#[test]
fn a_restarted_logind_is_followed_and_read_again() {
    let mut machine = laptop_serving();
    machine.logind.stop();
    machine
        .journal
        .awaited(&SETTINGSD_LOGIND_MOVED, "held by nobody");
    let said = Said {
        logind: machine.logind.state(),
        ..Said::laptop()
    };
    machine.logind = common::logind::logind(&machine.system, &said, &machine.losses);
    machine
        .journal
        .awaited(&SETTINGSD_LOGIND_READ_AGAIN, "logind came back");
    // What the new logind says is heard: its lid closed locks the session.
    machine
        .logind
        .send(manager_changed("LidClosed", true.into()));
    machine.journal.awaited(&SETTINGSD_LID_MOVED, "closed");
    awaited("the lock", || machine.logind.bodies("Lock").len() == 1);
}

#[test]
fn a_level_the_firmware_moved_is_published_dimmed_from_and_brought_back() {
    let mut machine = laptop_serving();
    assert_eq!(brightness(&mut machine), 50);
    // The firmware's keys move the panel; the daemon reads it when asked.
    machine.moved("intel_backlight", 100);
    assert_eq!(brightness(&mut machine), 9);
    // Lower still, then away: the dim never brightens the panel, and the
    // return brings back the person's level, not the one first read.
    machine.moved("intel_backlight", 80);
    machine.compositor.order(Compositor::Idle(DIM));
    awaited("the dim", || display(&mut machine) == "dimmed");
    assert_eq!(machine.level("intel_backlight"), 80);
    machine.compositor.order(Compositor::Resume);
    awaited("the return", || display(&mut machine) == "on");
    assert_eq!(machine.level("intel_backlight"), 80);
    assert_eq!(
        machine.logind.bodies("SetBrightness"),
        Vec::<Vec<Value>>::new()
    );
}

#[test]
fn the_watchdog_hears_the_daemon_alive_at_half_its_time_and_no_more_often() {
    let beat = Duration::from_millis(100);
    let started = Instant::now();
    let watched = Machine::serving(Setup {
        watchdog: Some(beat * 2),
        ..Setup::laptop()
    });
    watched
        .told
        .awaited_where("three beats", Timeout::Answer.duration(), |states| {
            states.len() >= 3
        })
        .expect("three beats");
    let elapsed = started.elapsed();
    // Every beat told by the time the clock was read.
    let told = watched.told.states();
    assert!(told.iter().all(|state| state == "WATCHDOG=1"), "{told:?}");
    // Nothing changing, the daemon wakes for it alone: once a half.
    let most = usize::try_from(elapsed.as_millis() / beat.as_millis()).unwrap_or(usize::MAX) + 1;
    assert!(told.len() <= most, "{} beats in {elapsed:?}", told.len());
    // Unwatched, nothing is told and nothing wakes it.
    let unwatched = laptop_serving();
    assert_eq!(unwatched.told.states(), Vec::<String>::new());
}
