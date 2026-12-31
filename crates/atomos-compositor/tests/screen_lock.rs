// SPDX-License-Identifier: GPL-3.0-or-later

//! The session's own lock: a session that grants the lock role carries out
//! its screen lock's acts (`atomos_compositor::screen_lock`) against logind
//! of the test's own -- it locks on logind's `Lock`, before the machine
//! sleeps, on Super+L and as it leaves the front of its seat
//! (D-20261230-0127, L14), holds a `delay` inhibitor of sleep until a frame
//! of the lock was presented, tells logind `LockedHint` only then, refuses
//! logind's `Unlock`, and unlocks only once the person was authenticated
//! and an inhibitor is held again (roadmap M22.109; lock-screen.md, the
//! tests L7 and L12). The oracles are logind's own record -- the
//! inhibitors it handed out and which are still held, the hint it was
//! told -- and the frames the screen drew, read back.

mod common;

use std::cell::RefCell;
use std::rc::Rc;

use atomos_compositor::desktop::Desktop;
use atomos_compositor::headless::Headless;
use atomos_compositor::kiosk::Kiosk;
use atomos_compositor::lock_record::{Handed, LOCKED, Record, UNLOCKED};
use atomos_compositor::paint::View;
use atomos_compositor::scene::Painted;
use atomos_compositor::session::{Error, Head, Rendered, Screen, Session};
use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_LOCKED_HINT_NOT_TOLD, COMPOSITOR_SCREEN_LOCKED, COMPOSITOR_SCREEN_NOT_LOCKED,
    COMPOSITOR_SCREEN_UNLOCKED, COMPOSITOR_SESSION_AWAY, COMPOSITOR_SESSION_IN_FRONT,
    COMPOSITOR_SLEEP_NOT_DELAYED, COMPOSITOR_SWITCH_NOT_MADE, COMPOSITOR_UNLOCK_REFUSED,
    COMPOSITOR_UNLOCK_WAITS,
};
use atomos_monotonic::Now;
use proptest::prelude::*;

use common::keyboard::us;
use common::lock::{Locker, lock_client, lock_screen};
use common::logind::{Bus, Keeping, LogindStandIn, Say, said_by_logind_until, seat, system_bus};
use common::named;
use common::record::holding;
use common::world::{HEIGHT, WIDTH, Window, World, drawn, stepped_headless};

/// The window's colour, ARGB, and as the screen reads it back, RGBA.
const RED: u32 = 0xffff_0000;
const RED_READ: [u8; 4] = [0xff, 0, 0, 0xff];

/// The kernel's numbers of the keys the tests press.
const KEY_L: u32 = 38;
const KEY_LEFTMETA: u32 = 125;
const KEY_LEFTCTRL: u32 = 29;
const KEY_LEFTALT: u32 = 56;
const KEY_F3: u32 = 61;
const KEY_F4: u32 = 62;

/// A desktop's session on a seat the test's logind keeps as `keeping`,
/// granted the lock role and its lock kept, with a red window shown: the
/// bus, logind, the world and the window.
fn locking_world(keeping: Keeping) -> (Bus, LogindStandIn, World, Window) {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, keeping);
    let mut world = World::on_seat(seat(&bus));
    world.session.grant_lock_role();
    world.session.keep_lock(Record::default());
    let window = world.shown(100, 80, RED);
    (bus, stand_in, world, window)
}

/// Whether any pixel of the picture `frame`, RGBA, is the window's.
fn shows_the_window(frame: &[u8]) -> bool {
    frame.as_chunks::<4>().0.contains(&RED_READ)
}

/// logind says `said`, and the session reads it, with what follows from
/// it: logind's word comes in its order, so the session's refusal of an
/// `Unlock` said after it shows it read `said` first. The session's lines,
/// as [`named`] gives them.
fn read_after<S: Screen>(
    world: &mut World<S>,
    stand_in: &LogindStandIn,
    said: Say,
) -> Vec<(Priority, &'static str, String)> {
    stand_in.say(said);
    stand_in.say(Say::Unlock);
    named(said_by_logind_until(
        &mut world.session,
        &COMPOSITOR_UNLOCK_REFUSED,
    ))
}

/// Super+L pressed and let go.
fn super_l<S: Screen>(world: &mut World<S>) {
    world.key(KEY_LEFTMETA, true);
    world.tap(KEY_L);
    world.key(KEY_LEFTMETA, false);
}

/// The session's lines, as [`named`] gives them, of `message` alone.
fn lines_said_as(
    said: &[(Priority, &'static str, String)],
    message: &str,
) -> Vec<(Priority, String)> {
    said.iter()
        .filter(|(_, name, _)| *name == message)
        .map(|(priority, _, text)| (*priority, text.clone()))
        .collect()
}

/// Verifies: R22.36, R22.48. Technique: state-transition. Oracle: specification.
///
/// L12 and L7: logind's `Lock` engages the lock at once, from the next
/// frame on, and logind is told `LockedHint` and let go of the inhibitor
/// only once a frame of the lock was presented -- never a false "locked".
/// Breaker: an inhibitor let go, or a hint told, as the lock engages turns
/// the first look red.
#[test]
fn logind_s_lock_locks_and_lets_sleep_go_only_once_a_lock_frame_was_presented() {
    let (_bus, stand_in, mut world, _window) = locking_world(Keeping::default());
    assert!(world.session.locks_itself());
    // In front and unlocked: sleep is held up.
    assert_eq!(stand_in.inhibitors(), (1, 1));
    assert!(!stand_in.locked_hint());
    stand_in.say(Say::Lock);
    let said = named(said_by_logind_until(
        &mut world.session,
        &COMPOSITOR_SCREEN_LOCKED,
    ));
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_SCREEN_LOCKED.name),
        [(
            Priority::Notice,
            "the screen locks as logind asked".to_owned()
        )]
    );
    assert!(world.session.desktop().is_locked());
    // Engaged, no frame of it presented yet: still held, not hinted.
    assert_eq!(stand_in.inhibitors(), (1, 1));
    assert!(!stand_in.locked_hint());
    world.until_session(|_| stand_in.locked_hint(), "the hint told");
    assert_eq!(stand_in.inhibitors(), (1, 0));
    assert!(!shows_the_window(
        &world.session.screen().read().expect("read back")
    ));
    assert!(stand_in.calls().contains(&"SetLockedHint 1".to_owned()));
}

/// Verifies: R22.48, R22.36. Technique: state-transition, boundary. Oracle: specification.
///
/// L7: `PrepareForSleep(true)` locks, and the inhibitor goes only after a
/// lock frame was presented, within 200 ms of the session's time; woken,
/// the session is still locked and holds nothing.
#[test]
fn the_machine_about_to_sleep_is_locked_within_200_ms_and_waits_for_the_frame() {
    let (_bus, stand_in, mut world, _window) = locking_world(Keeping::default());
    stand_in.say(Say::Sleep(true));
    let read_us = world.now_us();
    let said = named(said_by_logind_until(
        &mut world.session,
        &COMPOSITOR_SCREEN_LOCKED,
    ));
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_SCREEN_LOCKED.name),
        [(
            Priority::Notice,
            "the screen locks before the machine sleeps".to_owned()
        )]
    );
    assert_eq!(stand_in.inhibitors(), (1, 1));
    world.until_session(|_| stand_in.inhibitors() == (1, 0), "sleep let go");
    assert!(stand_in.locked_hint());
    assert!(
        world.now_us() - read_us <= 200_000,
        "{}",
        world.now_us() - read_us
    );
    assert!(!shows_the_window(
        &world.session.screen().read().expect("read back")
    ));
    // Woken: still locked; nothing asked of logind.
    let calls = stand_in.calls().len();
    let _said = read_after(&mut world, &stand_in, Say::Sleep(false));
    world.pump();
    assert!(world.session.desktop().is_locked());
    assert_eq!(stand_in.calls().len(), calls);
    assert_eq!(stand_in.inhibitors(), (1, 0));
}

/// Verifies: R22.36. Technique: state-transition. Oracle: specification.
///
/// Super+L locks, and the key reaches no client; a second Super+L while
/// locked is the lock screen's, and locks nothing more.
#[test]
fn super_l_locks_the_screen_and_reaches_no_client() {
    let (_bus, stand_in, mut world, _window) = locking_world(Keeping::default());
    let _seat = world.seat();
    world.told.take_heard();
    super_l(&mut world);
    let said = named(world.session.take_said());
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_SCREEN_LOCKED.name),
        [(
            Priority::Notice,
            "the screen locks as Super+L asked".to_owned()
        )]
    );
    assert!(world.session.desktop().is_locked());
    assert!(
        !world
            .told
            .take_heard()
            .contains(&"key 38 pressed".to_owned()),
        "Super+L reached the window"
    );
    world.until_session(|_| stand_in.locked_hint(), "the hint told");
    super_l(&mut world);
    assert_eq!(
        lines_said_as(
            &named(world.session.take_said()),
            COMPOSITOR_SCREEN_LOCKED.name
        ),
        []
    );
}

/// Verifies: R22.36. Technique: state-transition. Oracle: specification.
///
/// lock-screen.md F2: logind's `Unlock`, which any process of the
/// person's may ask, is said and refused, locked or not. Breaker: an
/// `Unlock` obeyed leaves the session unlocked, and this red.
#[test]
fn logind_s_unlock_is_said_and_refused() {
    let (_bus, stand_in, mut world, _window) = locking_world(Keeping::default());
    let refused = (
        Priority::Warning,
        "logind asked the session to unlock, which only the person's authentication does: \
         refused"
            .to_owned(),
    );
    // Unlocked: refused all the same, and nothing changes.
    stand_in.say(Say::Unlock);
    let said = named(said_by_logind_until(
        &mut world.session,
        &COMPOSITOR_UNLOCK_REFUSED,
    ));
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_UNLOCK_REFUSED.name),
        std::slice::from_ref(&refused)
    );
    assert!(!world.session.desktop().is_locked());
    super_l(&mut world);
    world.until_session(|_| stand_in.locked_hint(), "the hint told");
    stand_in.say(Say::Unlock);
    let said = named(said_by_logind_until(
        &mut world.session,
        &COMPOSITOR_UNLOCK_REFUSED,
    ));
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_UNLOCK_REFUSED.name),
        [refused]
    );
    world.pump();
    assert!(world.session.desktop().is_locked());
    assert!(stand_in.locked_hint());
    assert!(!shows_the_window(
        &world.session.screen().read().expect("read back")
    ));
}

/// Verifies: R22.36, R22.48. Technique: state-transition. Oracle: specification.
///
/// lock-screen.md F8: the person's authentication during a sleep keeps the
/// lock, and starts the lock screen again; woken, it unlocks once logind
/// holds an inhibitor again, and the window is drawn again.
#[test]
fn an_unlock_during_a_sleep_keeps_the_lock_and_after_it_waits_for_the_inhibitor() {
    let (_bus, stand_in, mut world, window) = locking_world(Keeping::default());
    super_l(&mut world);
    world.until_session(|_| stand_in.locked_hint(), "the hint told");
    let _said = world.session.take_said();
    let _said = read_after(&mut world, &stand_in, Say::Sleep(true));
    world
        .session
        .person_authenticated(world.now_us())
        .expect("logind read");
    let said = named(world.session.take_said());
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_SCREEN_LOCKED.name),
        [(
            Priority::Notice,
            "the screen locks again: it was unlocked as the machine went to sleep".to_owned()
        )]
    );
    assert_eq!(lines_said_as(&said, COMPOSITOR_SCREEN_UNLOCKED.name), []);
    assert!(world.session.desktop().is_locked());
    // Nothing asked of logind while it sleeps.
    assert_eq!(stand_in.inhibitors(), (1, 0));
    let _said = read_after(&mut world, &stand_in, Say::Sleep(false));
    world
        .session
        .person_authenticated(world.now_us())
        .expect("logind read");
    let said = named(world.session.take_said());
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_SCREEN_UNLOCKED.name),
        [(
            Priority::Notice,
            "the screen unlocks: the person was authenticated".to_owned()
        )]
    );
    assert!(!world.session.desktop().is_locked());
    // The inhibitor first, then the unlock; logind told unlocked.
    assert_eq!(stand_in.inhibitors(), (2, 1));
    assert!(!stand_in.locked_hint());
    drawn(&mut world, &window.surface);
    assert_eq!(world.pixel(160, 120), RED_READ);
}

/// Verifies: R22.36, R22.48. Technique: state-transition. Oracle: specification.
///
/// An unlock as a sleep begins, logind's `PrepareForSleep(true)` not yet
/// read: logind refuses the inhibitor as the sleep runs, and the lock
/// stays; nothing of the session is drawn.
#[test]
fn an_unlock_as_a_sleep_begins_unread_is_undone_by_logind_s_refusal() {
    let (_bus, stand_in, mut world, _window) = locking_world(Keeping::default());
    super_l(&mut world);
    world.until_session(|_| stand_in.locked_hint(), "the hint told");
    let _said = world.session.take_said();
    // The sleep runs; its word is not sent yet.
    stand_in.sleep_unsaid();
    world
        .session
        .person_authenticated(world.now_us())
        .expect("logind read");
    let said = named(world.session.take_said());
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_SCREEN_LOCKED.name),
        [(
            Priority::Notice,
            "the screen locks again: it was unlocked as the machine went to sleep".to_owned()
        )]
    );
    assert_eq!(lines_said_as(&said, COMPOSITOR_SLEEP_NOT_DELAYED.name), []);
    assert!(
        stand_in.calls().contains(
            &"Inhibit sleep atomos Desktop The screen is locked before the machine sleeps delay"
                .to_owned()
        )
    );
    world.pump();
    assert!(world.session.desktop().is_locked());
    assert!(!shows_the_window(
        &world.session.screen().read().expect("read back")
    ));
}

/// Verifies: R22.48. Technique: state-transition. Oracle: specification.
///
/// A session that starts as a sleep runs is refused its inhibitor, as
/// logind refuses one then, and locks at once.
#[test]
fn a_session_started_as_a_sleep_runs_locks_at_once() {
    let bus = system_bus();
    let _stand_in = LogindStandIn::start(
        &bus,
        Keeping {
            sleeping: true,
            ..Keeping::default()
        },
    );
    let mut world = World::on_seat(seat(&bus));
    world.session.grant_lock_role();
    world.session.keep_lock(Record::default());
    assert!(world.session.desktop().is_locked());
    assert_eq!(
        lines_said_as(
            &named(world.session.take_said()),
            COMPOSITOR_SCREEN_LOCKED.name
        ),
        [(
            Priority::Notice,
            "the screen locks before the machine sleeps".to_owned()
        )]
    );
}

/// Verifies: R22.36. Technique: state-transition, fault-injection. Oracle: specification.
///
/// An inhibitor logind's policy refuses is said, and asked for again at
/// each step; the lock goes on, and the person's authentication unlocks
/// without it.
#[test]
fn an_inhibitor_logind_s_policy_refuses_is_said_and_the_lock_goes_on_without_it() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(
        &bus,
        Keeping {
            denied: &["Inhibit"],
            ..Keeping::default()
        },
    );
    let mut world = World::on_seat(seat(&bus));
    world.session.grant_lock_role();
    world.session.keep_lock(Record::default());
    let not_delayed = (
        Priority::Warning,
        "sleep is not delayed until the screen is locked: logind did not let the compositor \
         delay sleep: the call was refused as org.freedesktop.DBus.Error.AccessDenied: \
         Permission denied"
            .to_owned(),
    );
    assert_eq!(
        lines_said_as(
            &named(world.session.take_said()),
            COMPOSITOR_SLEEP_NOT_DELAYED.name
        ),
        std::slice::from_ref(&not_delayed)
    );
    assert_eq!(stand_in.inhibitors(), (0, 0));
    super_l(&mut world);
    world.until_session(|_| stand_in.locked_hint(), "the hint told");
    let _said = world.session.take_said();
    world
        .session
        .person_authenticated(world.now_us())
        .expect("logind read");
    let said = named(world.session.take_said());
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_SLEEP_NOT_DELAYED.name),
        [not_delayed]
    );
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_SCREEN_UNLOCKED.name).len(),
        1
    );
    assert!(!world.session.desktop().is_locked());
    assert!(!stand_in.locked_hint());
}

/// Verifies: R22.36. Technique: fault-injection. Oracle: specification.
///
/// A hint logind refuses is said; the lock is shown all the same.
#[test]
fn a_hint_logind_refuses_is_said() {
    let (_bus, stand_in, mut world, _window) = locking_world(Keeping::default());
    stand_in.hand_to_another();
    super_l(&mut world);
    let said = world.said_until(&COMPOSITOR_LOCKED_HINT_NOT_TOLD, "logind was not told");
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_LOCKED_HINT_NOT_TOLD.name),
        [(
            Priority::Warning,
            "logind was not told the session is locked: logind did not take whether the \
             session is locked: the call was refused as \
             org.freedesktop.DBus.Error.AccessDenied: Only owner of session may set locked \
             hint"
                .to_owned()
        )]
    );
    assert!(!stand_in.locked_hint());
    assert!(world.session.desktop().is_locked());
}

/// Verifies: REQ-LOGIN-180, REQ-LOGIN-182, R22.48. Technique: state-transition. Oracle: specification (D-20261230-0127; L14).
///
/// A session that leaves the front -- here by a switch nobody announced,
/// logind's `Active` turning false with no key read -- is locked at that
/// moment, and logind told so then, the inhibitor let go: away, nothing of
/// it is lit, and nothing is drawn. A sleep away waits for nothing. Back
/// in front without an unlock, nothing is held up, the session is still
/// locked and its first frame is the lock's (L14); the person's
/// authentication in front unlocks it. Breakers: a lock only on switches
/// the compositor starts leaves it unlocked; the hint told only at the
/// return turns the first look red; the session's own frame first shows
/// the window.
#[test]
fn a_session_that_leaves_the_front_is_locked_then_and_comes_back_to_the_lock() {
    let (_bus, stand_in, mut world, film, window) = filmed_world(Keeping::default());
    assert_eq!(stand_in.inhibitors(), (1, 1));
    let left = film.borrow().len();
    stand_in.say(Say::Active(false, true));
    let said = named(said_by_logind_until(
        &mut world.session,
        &COMPOSITOR_SESSION_AWAY,
    ));
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_SCREEN_LOCKED.name),
        [(
            Priority::Notice,
            "the screen locks as the session left the front".to_owned()
        )]
    );
    assert!(world.session.desktop().is_locked());
    assert!(stand_in.locked_hint());
    assert_eq!(stand_in.inhibitors(), (1, 0));
    // Asleep and woken away: still locked, nothing held.
    let _said = read_after(&mut world, &stand_in, Say::Sleep(true));
    let _said = read_after(&mut world, &stand_in, Say::Sleep(false));
    assert_eq!(stand_in.inhibitors(), (1, 0));
    assert_eq!(film.borrow().len(), left);
    stand_in.say(Say::Active(true, true));
    let said = named(said_by_logind_until(
        &mut world.session,
        &COMPOSITOR_SESSION_IN_FRONT,
    ));
    assert_eq!(lines_said_as(&said, COMPOSITOR_SCREEN_UNLOCKED.name), []);
    world.until_session(|_| film.borrow().len() > left, "a frame back in front");
    assert!(!shows_the_window(&film.borrow()[left]));
    assert!(world.session.desktop().is_locked());
    assert!(stand_in.locked_hint());
    assert_eq!(stand_in.inhibitors(), (1, 0));
    world
        .session
        .person_authenticated(world.now_us())
        .expect("logind read");
    assert!(!world.session.desktop().is_locked());
    assert!(!stand_in.locked_hint());
    assert_eq!(stand_in.inhibitors(), (2, 1));
    let unlocked = film.borrow().len();
    drawn(&mut world, &window.surface);
    assert!(
        film.borrow()[unlocked..]
            .iter()
            .any(|frame| shows_the_window(frame))
    );
}

/// Verifies: REQ-LOGIN-181. Technique: state-transition. Oracle: specification (decision 0269 point 5; D-20261230-0127).
///
/// A switch by key locks the session before logind is asked to switch:
/// one logind refuses leaves it locked in front, its lock said before the
/// refusal; one logind makes is locked from the key on, not yet shown --
/// nothing is drawn once logind said yes -- and logind is told so as the
/// session leaves, the lock said once. Breakers: the switch asked first
/// says the refusal before the lock, and a lock only on logind's yes
/// leaves the refused switch's session unlocked.
#[test]
fn a_switch_by_key_locks_before_logind_is_asked() {
    let (_bus, stand_in, mut world, _film, _window) = filmed_world(Keeping::default());
    let _said = world.session.take_said();
    world.key(KEY_LEFTCTRL, true);
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_F4);
    world.key(KEY_LEFTALT, false);
    world.key(KEY_LEFTCTRL, false);
    let said: Vec<(&str, String)> = named(world.session.take_said())
        .into_iter()
        .filter(|(_, name, _)| {
            [
                COMPOSITOR_SCREEN_LOCKED.name,
                COMPOSITOR_SWITCH_NOT_MADE.name,
            ]
            .contains(name)
        })
        .map(|(_, name, text)| (name, text))
        .collect();
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(
        said[0],
        (
            COMPOSITOR_SCREEN_LOCKED.name,
            "the screen locks before the virtual terminal is switched".to_owned()
        )
    );
    assert_eq!(said[1].0, COMPOSITOR_SWITCH_NOT_MADE.name);
    assert!(world.session.is_in_front());
    assert!(world.session.desktop().is_locked());
    world.until_session(|_| stand_in.locked_hint(), "the hint told");
    world
        .session
        .person_authenticated(world.now_us())
        .expect("logind read");
    assert!(!world.session.desktop().is_locked());
    assert_eq!(stand_in.inhibitors(), (2, 1));
    // Made: locked at the key, the hint told once the session left.
    world.key(KEY_LEFTCTRL, true);
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_F3);
    world.key(KEY_LEFTALT, false);
    world.key(KEY_LEFTCTRL, false);
    assert!(stand_in.calls().contains(&"SwitchTo 3".to_owned()));
    assert!(world.session.desktop().is_locked());
    assert!(!stand_in.locked_hint());
    let mut said = named(world.session.take_said());
    stand_in.say(Say::Active(false, true));
    said.extend(named(said_by_logind_until(
        &mut world.session,
        &COMPOSITOR_SESSION_AWAY,
    )));
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_SCREEN_LOCKED.name),
        [(
            Priority::Notice,
            "the screen locks before the virtual terminal is switched".to_owned()
        )]
    );
    assert!(stand_in.locked_hint());
    assert_eq!(stand_in.inhibitors(), (2, 0));
}

/// Verifies: REQ-LOGIN-180. Technique: state-transition. Oracle: specification (L14).
///
/// A lock client's lock asked while the session is away -- on an inactive
/// terminal -- is accepted, and told `locked` only once a frame of it was
/// presented, back in front: none is drawn away, and the first back is the
/// lock's. Breaker: `locked` sent as the lock is accepted turns the look
/// away red.
#[test]
fn a_lock_asked_away_from_the_front_is_told_locked_only_once_shown_back() {
    let (_bus, stand_in, mut world, film, _window) = filmed_world(Keeping::default());
    stand_in.say(Say::Active(false, true));
    let _said = said_by_logind_until(&mut world.session, &COMPOSITOR_SESSION_AWAY);
    let left = film.borrow().len();
    // Its lock surface waits for nothing: the solid colour is the lock's
    // frame where none is shown, and away no frame passes to show one.
    let mut locker = lock_client(&mut world);
    world.as_guest(&mut locker.guest, |world| {
        for _ in 0..8 {
            world.reach(world.now_us() + 50_000);
            world.pump();
        }
        assert_eq!(world.told.lock, Vec::<&str>::new());
    });
    // Accepted away, and waiting for its frame.
    assert!(world.session.desktop().lock_client_holds());
    assert!(world.session.desktop().awaits_lock_frame());
    assert_eq!(film.borrow().len(), left);
    stand_in.say(Say::Active(true, true));
    let _said = said_by_logind_until(&mut world.session, &COMPOSITOR_SESSION_IN_FRONT);
    world.as_guest(&mut locker.guest, |world| {
        world.until(|told| told.lock == ["locked"], "the lock told locked");
    });
    assert!(film.borrow().len() > left);
    assert!(!shows_the_window(&film.borrow()[left]));
    assert!(world.session.desktop().is_locked());
}

/// Verifies: REQ-LOGIN-182, R22.36. Technique: state-transition. Oracle: specification (D-20261230-0127; R22.36 as amended 2026-12-29; F8).
///
/// Only a word the lock takes waits for a lock client's lock: an
/// authentication waiting for it is given up as the session leaves the
/// front, and one that comes while the session is away, or while the
/// machine sleeps, is undone at once and never waits; each lock client's
/// unlock after it leaves the session locked. Breakers: the waiting word
/// kept across the leaving, or a word away or asleep left waiting, unlocks
/// the session at the client's unlock.
#[test]
fn an_authentication_away_or_asleep_never_waits_for_a_lock_client_s_lock() {
    let (_bus, stand_in, mut world, _window) = locking_world(Keeping::default());
    let away_and_back =
        |world: &mut World, stand_in: &LogindStandIn, between: &mut dyn FnMut(&mut World)| {
            stand_in.say(Say::Active(false, true));
            let _said = said_by_logind_until(&mut world.session, &COMPOSITOR_SESSION_AWAY);
            between(world);
            stand_in.say(Say::Active(true, true));
            let _said = said_by_logind_until(&mut world.session, &COMPOSITOR_SESSION_IN_FRONT);
        };
    let let_go = |world: &mut World, locker: &mut Locker| {
        let lock = locker.lock.clone();
        world.as_guest(&mut locker.guest, |world| {
            lock.unlock_and_destroy();
            world.pump();
        });
        world.pump();
    };
    // Authenticated in front, waiting for the client's lock; then away and
    // back.
    let mut locker = lock_client(&mut world);
    let _surface = lock_screen(&mut world, &mut locker);
    world
        .session
        .person_authenticated(world.now_us())
        .expect("logind read");
    away_and_back(&mut world, &stand_in, &mut |_| {});
    let_go(&mut world, &mut locker);
    assert!(world.session.desktop().is_locked());
    assert!(stand_in.locked_hint());
    // Authenticated away: undone, and said.
    let mut locker = lock_client(&mut world);
    let _surface = lock_screen(&mut world, &mut locker);
    let mut said = Vec::new();
    away_and_back(&mut world, &stand_in, &mut |world| {
        world
            .session
            .person_authenticated(world.now_us())
            .expect("logind read");
        said = named(world.session.take_said());
    });
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_SCREEN_LOCKED.name),
        [(
            Priority::Notice,
            "the screen locks again: it was unlocked while the session was away from the front"
                .to_owned()
        )]
    );
    assert_eq!(lines_said_as(&said, COMPOSITOR_UNLOCK_WAITS.name), []);
    let_go(&mut world, &mut locker);
    assert!(world.session.desktop().is_locked());
    // Authenticated asleep: undone, and said.
    let mut locker = lock_client(&mut world);
    let _surface = lock_screen(&mut world, &mut locker);
    let _said = world.session.take_said();
    let _said = read_after(&mut world, &stand_in, Say::Sleep(true));
    world
        .session
        .person_authenticated(world.now_us())
        .expect("logind read");
    let said = named(world.session.take_said());
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_SCREEN_LOCKED.name),
        [(
            Priority::Notice,
            "the screen locks again: it was unlocked as the machine went to sleep".to_owned()
        )]
    );
    let _said = read_after(&mut world, &stand_in, Say::Sleep(false));
    let_go(&mut world, &mut locker);
    assert!(world.session.desktop().is_locked());
    assert!(stand_in.locked_hint());
    // In front and awake, no client's lock holding: the word unlocks.
    world
        .session
        .person_authenticated(world.now_us())
        .expect("logind read");
    assert!(!world.session.desktop().is_locked());
}

/// Verifies: REQ-LOGIN-180. Technique: partition. Oracle: specification (D-20261230-0127; the lock record's starts).
///
/// A compositor started again while the session is away from the front locks a
/// session its predecessor left unlocked, at its start, and tells logind so:
/// the session left the front while no compositor read logind. A session that
/// opens away from the front -- a person's, behind the login screen -- opens
/// unlocked. Breaker: a start away that reads the record alone leaves the first
/// session unlocked.
#[test]
fn a_compositor_started_again_away_from_the_front_locks_a_session_left_unlocked() {
    let away = || {
        let bus = system_bus();
        let stand_in = LogindStandIn::start(
            &bus,
            Keeping {
                active: false,
                ..Keeping::default()
            },
        );
        let mut world = World::on_seat(seat(&bus));
        world.session.grant_lock_role();
        (bus, stand_in, world)
    };
    let (_bus, stand_in, mut world) = away();
    let record = Record::kept(None, None, Handed::read(holding(UNLOCKED))).expect("kept");
    world.session.keep_lock(record);
    assert!(world.session.desktop().is_locked());
    assert!(stand_in.locked_hint());
    assert_eq!(stand_in.inhibitors(), (0, 0));
    assert_eq!(
        lines_said_as(
            &named(world.session.take_said()),
            COMPOSITOR_SCREEN_LOCKED.name
        ),
        [(
            Priority::Notice,
            "the screen locks as the session left the front".to_owned()
        )]
    );
    let (_bus, stand_in, mut world) = away();
    world.session.keep_lock(Record::default());
    assert!(!world.session.desktop().is_locked());
    assert!(!stand_in.locked_hint());
}

/// Verifies: REQ-LOGIN-180, REQ-LOGIN-181. Technique: partition. Oracle: specification (D-20261230-0127; D6 of lock-screen.md).
///
/// Leaving the front locks only a session that locks itself: a desktop's
/// without the lock role, a kiosk's and a greeter's stay as they are, and
/// a session with no terminal of its own, whose switch logind is never
/// asked, is not locked by the key. Breaker: a lock on every session.
#[test]
fn leaving_the_front_locks_only_a_session_that_locks_itself() {
    let left_unlocked = |mut world: World, stand_in: &LogindStandIn| {
        stand_in.say(Say::Active(false, true));
        let said = named(said_by_logind_until(
            &mut world.session,
            &COMPOSITOR_SESSION_AWAY,
        ));
        assert_eq!(lines_said_as(&said, COMPOSITOR_SCREEN_LOCKED.name), []);
        assert!(!world.session.desktop().is_locked());
        assert!(!stand_in.locked_hint());
    };
    // A desktop's without the role.
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let mut world = World::on_seat(seat(&bus));
    world.session.keep_lock(Record::default());
    left_unlocked(world, &stand_in);
    // A kiosk's and a greeter's, the role granted and the lock kept first.
    for greeter in [false, true] {
        let bus = system_bus();
        let stand_in = LogindStandIn::start(&bus, Keeping::default());
        let (screen, clock) = stepped_headless(WIDTH, HEIGHT, 60_000);
        let mut session = Session::new(screen, us(), Some(seat(&bus))).expect("a session");
        session.grant_lock_role();
        session.keep_lock(Record::default());
        let world = if greeter {
            World::greeter(session, clock)
        } else {
            World::kiosk_stepped(session, Kiosk::default(), clock)
        };
        assert!(!world.session.locks_itself());
        left_unlocked(world, &stand_in);
    }
    // A desktop's with the role but no terminal: the key asks nothing.
    let (_bus, stand_in, mut world, _window) = locking_world(Keeping {
        terminal: 0,
        ..Keeping::default()
    });
    let _said = world.session.take_said();
    world.key(KEY_LEFTCTRL, true);
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_F3);
    world.key(KEY_LEFTALT, false);
    world.key(KEY_LEFTCTRL, false);
    assert!(!world.session.desktop().is_locked());
    assert_eq!(
        lines_said_as(
            &named(world.session.take_said()),
            COMPOSITOR_SCREEN_LOCKED.name
        ),
        []
    );
    assert!(
        !stand_in
            .calls()
            .iter()
            .any(|call| call.starts_with("SwitchTo"))
    );
}

/// Verifies: R22.36, R22.39. Technique: state-transition. Oracle: specification.
///
/// A compositor that comes back to a session left locked holds the lock
/// as its own: a lock client's lock and its `unlock_and_destroy` leave it
/// locked, the solid colour shown, and only the person's authentication
/// lets it go. R22.36 as amended 2026-12-29: where a lock client's lock
/// still holds it as the person is authenticated, the session waits for
/// that lock, locked and hinted locked, and unlocks once it lets go.
/// Breaker: the authentication followed at once tells logind `false` while
/// the client's lock holds, which the second half's look turns red.
#[test]
fn a_session_that_comes_back_locked_holds_the_lock_as_its_own() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let mut world = World::on_seat(seat(&bus));
    world.session.grant_lock_role();
    let record = Record::kept(None, None, Handed::read(holding(LOCKED))).expect("kept");
    world.session.keep_lock(record);
    assert_eq!(
        lines_said_as(
            &named(world.session.take_said()),
            COMPOSITOR_SCREEN_LOCKED.name
        ),
        [(
            Priority::Notice,
            "the screen locks as the compositor before this one left it".to_owned()
        )]
    );
    let mut locker = lock_client(&mut world);
    let _surface = lock_screen(&mut world, &mut locker);
    world.until_session(|_| stand_in.locked_hint(), "the hint told");
    // The lock client unlocks: the session stays locked.
    let lock = locker.lock.clone();
    world.as_guest(&mut locker.guest, |world| {
        lock.unlock_and_destroy();
        world.pump();
    });
    world.pump();
    assert!(world.session.desktop().is_locked());
    let _said = world.session.take_said();
    world
        .session
        .person_authenticated(world.now_us())
        .expect("logind read");
    assert!(!world.session.desktop().is_locked());
    assert_eq!(
        lines_said_as(
            &named(world.session.take_said()),
            COMPOSITOR_SCREEN_UNLOCKED.name
        ),
        [(
            Priority::Notice,
            "the screen unlocks: the person was authenticated".to_owned()
        )]
    );
    // Locked again, with a lock client's lock holding it as well: the
    // person's authentication waits for that lock, the session locked and
    // logind told so.
    super_l(&mut world);
    let mut second = lock_client(&mut world);
    let _surface = lock_screen(&mut world, &mut second);
    world.until_session(|_| stand_in.locked_hint(), "the hint told again");
    let _said = world.session.take_said();
    let calls = stand_in.calls().len();
    world
        .session
        .person_authenticated(world.now_us())
        .expect("logind read");
    world.pump();
    assert!(world.session.desktop().is_locked());
    assert!(stand_in.locked_hint());
    assert_eq!(stand_in.calls().len(), calls);
    let said = named(world.session.take_said());
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_UNLOCK_WAITS.name),
        [(
            Priority::Notice,
            "the person was authenticated: the screen unlocks once the lock screen's lock \
             lets go"
                .to_owned()
        )]
    );
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_SCREEN_UNLOCKED.name),
        Vec::new()
    );
    // The lock client unlocks: nothing holds the session any more.
    let lock = second.lock.clone();
    world.as_guest(&mut second.guest, |world| {
        lock.unlock_and_destroy();
        world.until_session(|session| !session.desktop().is_locked(), "the unlock");
    });
    assert!(!stand_in.locked_hint());
    assert_eq!(
        lines_said_as(
            &named(world.session.take_said()),
            COMPOSITOR_SCREEN_UNLOCKED.name
        ),
        [(
            Priority::Notice,
            "the screen unlocks: the person was authenticated".to_owned()
        )]
    );
}

/// Verifies: R22.36. Technique: state-transition. Oracle: specification.
///
/// R22.36 as amended 2026-12-29: a lock client's lock taken on its own
/// locks the session's policy too -- logind told the session is locked
/// once a frame of it was shown --, and its client's unlock ends its own
/// lock alone; an authentication waiting for a lock client's lock is given
/// up by a sleep, and the person's authentication after it unlocks.
/// Breakers: a client's lock the policy does not follow leaves the hint
/// false at the first look; a waiting authentication a sleep keeps unlocks
/// at the client's unlock.
#[test]
fn a_lock_client_s_lock_holds_the_session_until_the_person_is_authenticated() {
    let (_bus, stand_in, mut world, _window) = locking_world(Keeping::default());
    let mut locker = lock_client(&mut world);
    let _surface = lock_screen(&mut world, &mut locker);
    world.until_session(|_| stand_in.locked_hint(), "the hint told");
    assert_eq!(stand_in.inhibitors(), (1, 0));
    assert_eq!(
        lines_said_as(
            &named(world.session.take_said()),
            COMPOSITOR_SCREEN_LOCKED.name
        ),
        [(
            Priority::Notice,
            "the screen locks as a lock client asked".to_owned()
        )]
    );
    // Authenticated while the client's lock holds: waits; a sleep gives it
    // up, and the client's unlock then ends its own lock alone.
    world
        .session
        .person_authenticated(world.now_us())
        .expect("logind read");
    let _said = read_after(&mut world, &stand_in, Say::Sleep(true));
    let _said = read_after(&mut world, &stand_in, Say::Sleep(false));
    let lock = locker.lock.clone();
    world.as_guest(&mut locker.guest, |world| {
        lock.unlock_and_destroy();
        world.pump();
    });
    world.pump();
    assert!(world.session.desktop().is_locked());
    assert!(stand_in.locked_hint());
    // Authenticated again, no lock client's lock holding: unlocked.
    world
        .session
        .person_authenticated(world.now_us())
        .expect("logind read");
    assert!(!world.session.desktop().is_locked());
    assert!(!stand_in.locked_hint());
    assert_eq!(stand_in.inhibitors(), (2, 1));
}

/// Verifies: R22.36. Technique: state-transition. Oracle: specification.
///
/// A session without a seat -- no logind to hold sleep up or to tell --
/// locks itself all the same: Super+L locks, from the next frame on, and
/// the person's authentication unlocks; nothing is said of logind.
#[test]
fn a_session_without_a_seat_locks_and_unlocks_without_logind() {
    let mut world = World::new(60_000);
    world.session.grant_lock_role();
    world.session.keep_lock(Record::default());
    assert!(world.session.locks_itself());
    let _window = world.shown(100, 80, RED);
    super_l(&mut world);
    assert!(world.session.desktop().is_locked());
    world.until_session(
        |session| !session.desktop().awaits_lock_frame(),
        "the lock shown",
    );
    assert!(!shows_the_window(
        &world.session.screen().read().expect("read back")
    ));
    world
        .session
        .person_authenticated(world.now_us())
        .expect("nothing to read");
    assert!(!world.session.desktop().is_locked());
    let said = named(world.session.take_said());
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_SCREEN_LOCKED.name),
        [(
            Priority::Notice,
            "the screen locks as Super+L asked".to_owned()
        )]
    );
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_SCREEN_UNLOCKED.name),
        [(
            Priority::Notice,
            "the screen unlocks: the person was authenticated".to_owned()
        )]
    );
    for message in [
        &COMPOSITOR_SLEEP_NOT_DELAYED,
        &COMPOSITOR_LOCKED_HINT_NOT_TOLD,
    ] {
        assert_eq!(lines_said_as(&said, message.name), Vec::new());
    }
}

/// Verifies: R22.36. Technique: partition. Oracle: specification.
///
/// D6 of lock-screen.md and roadmap M22.109: a session locks itself only
/// where it grants the lock role -- a desktop's whose image gives a unit
/// the role --; a kiosk's has none, nor a greeter's, nor a desktop's
/// without the role, and each says it is not locked, and why, once: the
/// first time it is asked. A kiosk's and a greeter's are made so after
/// their lock is kept, as `main` makes them, and give their own lock up --
/// a session left locked stays locked. Breakers: the role decided at
/// `keep_lock` alone leaves the kiosk locking itself; a line said at each
/// ask says three for the desktop.
#[test]
fn only_a_session_that_grants_the_lock_role_locks_itself() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    // A desktop's without the role.
    let mut world = World::on_seat(seat(&bus));
    world.session.keep_lock(Record::default());
    assert!(!world.session.locks_itself());
    assert_eq!(stand_in.inhibitors(), (0, 0));
    stand_in.say(Say::Lock);
    let said = read_after(&mut world, &stand_in, Say::Sleep(true));
    let mut said = lines_said_as(&said, COMPOSITOR_SCREEN_NOT_LOCKED.name);
    let _said = read_after(&mut world, &stand_in, Say::Sleep(false));
    super_l(&mut world);
    said.extend(lines_said_as(
        &named(world.session.take_said()),
        COMPOSITOR_SCREEN_NOT_LOCKED.name,
    ));
    assert_eq!(
        said,
        [(
            Priority::Notice,
            "the screen is not locked as logind asked: the screen cannot be locked in this \
             version yet"
                .to_owned()
        )]
    );
    assert!(!world.session.desktop().is_locked());
    // Nothing to unlock: the person's authentication changes nothing.
    world
        .session
        .person_authenticated(world.now_us())
        .expect("logind read");
    assert!(!world.session.desktop().is_locked());
    drop(world);
    // A kiosk's and a greeter's, the role granted and the lock kept first,
    // as `main` keeps it before it makes the session either.
    let (screen, clock) = stepped_headless(WIDTH, HEIGHT, 60_000);
    let mut session = Session::new(screen, us(), Some(seat(&bus))).expect("a session");
    session.grant_lock_role();
    session.keep_lock(Record::default());
    assert!(session.locks_itself());
    let mut kiosk = World::kiosk_stepped(session, Kiosk::default(), clock);
    assert!(!kiosk.session.locks_itself());
    kiosk.until_session(|_| stand_in.inhibitors() == (1, 0), "the inhibitor let go");
    stand_in.say(Say::Lock);
    let said = read_after(&mut kiosk, &stand_in, Say::Lock);
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_SCREEN_NOT_LOCKED.name),
        [(
            Priority::Notice,
            "the screen is not locked as logind asked: a kiosk's session is never locked"
                .to_owned()
        )]
    );
    drop(kiosk);
    // The greeter's left locked by the compositor before: still locked,
    // held by no lock, its own given up.
    let (screen, clock) = stepped_headless(WIDTH, HEIGHT, 60_000);
    let mut session = Session::new(screen, us(), Some(seat(&bus))).expect("a session");
    session.grant_lock_role();
    let record = Record::kept(None, None, Handed::read(holding(LOCKED))).expect("kept");
    session.keep_lock(record);
    assert!(session.locks_itself());
    let mut greeter = World::greeter(session, clock);
    assert!(!greeter.session.locks_itself());
    assert!(greeter.session.desktop().is_locked());
    assert!(!greeter.session.desktop().awaits_lock_frame());
    greeter.until_session(|_| stand_in.inhibitors() == (2, 0), "the inhibitor let go");
    let said = read_after(&mut greeter, &stand_in, Say::Sleep(true));
    assert_eq!(
        lines_said_as(&said, COMPOSITOR_SCREEN_NOT_LOCKED.name),
        [(
            Priority::Notice,
            "the screen is not locked before the machine sleeps: the login screen has no \
             session to lock"
                .to_owned()
        )]
    );
    let _said = read_after(&mut greeter, &stand_in, Say::Sleep(false));
    drop(greeter);
    // A desktop's with the role.
    let mut world = World::on_seat(seat(&bus));
    world.session.grant_lock_role();
    world.session.keep_lock(Record::default());
    assert!(world.session.locks_itself());
    assert_eq!(stand_in.inhibitors(), (3, 1));
}

/// The frames a screen drew, each as RGBA rows from the top.
type Film = Rc<RefCell<Vec<Vec<u8>>>>;

/// A headless screen that keeps every frame it drew, and draws none while
/// the session is away from the front, as a monitor another session has.
#[derive(Debug)]
struct Filmed {
    inner: Headless,
    film: Film,
    active: bool,
}

impl Screen for Filmed {
    fn now_us(&self) -> Result<i64, atomos_syscall_process::Errno> {
        self.inner.now_us()
    }

    fn clock(&self) -> Rc<dyn Now> {
        self.inner.clock()
    }

    fn heads(&self) -> Vec<Head> {
        self.inner.heads()
    }

    fn renderer(&mut self) -> &mut atomos_graphics::Renderer {
        self.inner.renderer()
    }

    fn render(
        &mut self,
        head: usize,
        desktop: &mut Desktop,
        view: &View,
        interval_us: i64,
        presentation_us: Option<i64>,
    ) -> Result<Rendered, Error> {
        let rendered = self
            .inner
            .render(head, desktop, view, interval_us, presentation_us)?;
        if rendered != Rendered::Unchanged {
            self.film.borrow_mut().push(self.inner.read()?);
        }
        Ok(rendered)
    }

    fn painted(&self, head: usize) -> Painted {
        self.inner.painted(head)
    }

    fn is_busy(&self, head: usize) -> bool {
        !self.active || self.inner.is_busy(head)
    }

    fn set_active(&mut self, active: bool) {
        self.active = active;
    }

    fn invalidate(&mut self) {
        self.inner.invalidate();
    }

    fn blank(&mut self) -> Result<(), Error> {
        self.inner.blank()
    }

    fn unblank(&mut self) {
        self.inner.unblank();
    }
}

/// [`locking_world`] on a screen that keeps every frame it draws: the bus,
/// logind, the world, the frames and the window.
fn filmed_world(keeping: Keeping) -> (Bus, LogindStandIn, World<Filmed>, Film, Window) {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, keeping);
    let film: Film = Rc::new(RefCell::new(Vec::new()));
    let (inner, clock) = stepped_headless(WIDTH, HEIGHT, 60_000);
    let screen = Filmed {
        inner,
        film: Rc::clone(&film),
        active: true,
    };
    let session = Session::new(screen, us(), Some(seat(&bus))).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    world.session.grant_lock_role();
    world.session.keep_lock(Record::default());
    let window = world.shown(100, 80, RED);
    (bus, stand_in, world, film, window)
}

/// Whether the last frame `film` holds shows nothing of the window.
fn last_hides(film: &Film) -> bool {
    film.borrow()
        .last()
        .is_none_or(|frame| !shows_the_window(frame))
}

/// One thing that happens to a session that locks itself.
#[derive(Debug, Clone, Copy)]
enum Happening {
    /// The window draws anew.
    Draw,
    /// logind's `Lock`.
    Lock,
    /// Super+L.
    Keys,
    /// `PrepareForSleep(true)`.
    Sleep,
    /// `PrepareForSleep(false)`.
    Wake,
    /// The person was authenticated.
    Authenticated,
    /// logind's `Active` turned false: the session left the front.
    Away,
    /// logind's `Active` turned true: the session is in front again.
    Back,
}

proptest! {
    // Each case builds a whole session on a seat logind keeps, a window
    // and up to nine steps, each drawn and pumped: 12 keep it among the
    // window tests' durations rather than a parser's.
    #![proptest_config(atomos_testkit::properties::with_cases(12))]

    /// Verifies: R22.36, R22.48, REQ-LOGIN-180, REQ-LOGIN-182. Technique: property. Oracle: invariant.
    ///
    /// L7, L14 and D-20261230-0127 over interleavings of draws, locks,
    /// sleeps, wakes, leaving the front and coming back, and the person's
    /// authentication: no frame drawn once the session read
    /// `PrepareForSleep(true)` or left the front shows a pixel of the
    /// window until it is unlocked in front after waking; an
    /// authentication while the machine sleeps or the session is away
    /// leaves it locked; away, it is locked, logind holds it so and no
    /// inhibitor is held; and whenever logind holds the session hinted
    /// locked, or is let go of the inhibitor while it is locked, the last
    /// frame drawn shows nothing of the window.
    #[test]
    fn no_frame_shows_a_window_from_the_sleep_or_the_leaving_on(steps in prop::collection::vec(
        prop_oneof![
            Just(Happening::Draw),
            Just(Happening::Lock),
            Just(Happening::Keys),
            Just(Happening::Sleep),
            Just(Happening::Wake),
            Just(Happening::Authenticated),
            Just(Happening::Away),
            Just(Happening::Back),
        ],
        1..10,
    )) {
        let (_bus, stand_in, mut world, film, window) = filmed_world(Keeping::default());
        let mut sleeping = false;
        let mut front = true;
        // From which frame on none may show the window, until an unlock.
        let mut hidden_from: Option<usize> = None;
        for step in steps {
            match step {
                Happening::Draw if front => world.committed(&window.surface, 100, 80, RED),
                Happening::Draw => {
                    // Away, no frame passes: the commit alone.
                    let buffer = world.buffer(100, 80, RED);
                    window.surface.attach(Some(&buffer), 0, 0);
                    window.surface.damage_buffer(0, 0, 100, 80);
                    window.surface.commit();
                }
                Happening::Lock => {
                    let _said = read_after(&mut world, &stand_in, Say::Lock);
                }
                Happening::Keys if front => super_l(&mut world),
                Happening::Away if front => {
                    hidden_from.get_or_insert(film.borrow().len());
                    stand_in.say(Say::Active(false, true));
                    let _said = said_by_logind_until(&mut world.session, &COMPOSITOR_SESSION_AWAY);
                    front = false;
                }
                Happening::Back if !front => {
                    stand_in.say(Say::Active(true, true));
                    let _said =
                        said_by_logind_until(&mut world.session, &COMPOSITOR_SESSION_IN_FRONT);
                    front = true;
                }
                // Away, the devices are another session's; and a session
                // already where it is asked to go stays.
                Happening::Keys | Happening::Away | Happening::Back => {}
                Happening::Sleep => {
                    hidden_from.get_or_insert(film.borrow().len());
                    let _said = read_after(&mut world, &stand_in, Say::Sleep(true));
                    sleeping = true;
                }
                Happening::Wake => {
                    let _said = read_after(&mut world, &stand_in, Say::Sleep(false));
                    sleeping = false;
                }
                Happening::Authenticated => {
                    world.session.person_authenticated(world.now_us()).expect("logind read");
                    if sleeping || !front {
                        prop_assert!(world.session.desktop().is_locked());
                    } else {
                        prop_assert!(!world.session.desktop().is_locked());
                        // Frames from here on may show it again.
                        if let Some(from) = hidden_from.take() {
                            let film = film.borrow();
                            prop_assert!(!film[from..].iter().any(|frame| shows_the_window(frame)));
                        }
                    }
                }
            }
            if front {
                world.until_session(
                    |session| !session.desktop().awaits_lock_frame(),
                    "the lock shown",
                );
            } else {
                world.pump();
                prop_assert!(world.session.desktop().is_locked());
                prop_assert!(stand_in.locked_hint());
                prop_assert_eq!(stand_in.inhibitors().1, 0);
            }
            if let Some(from) = hidden_from {
                prop_assert!(!film.borrow()[from..].iter().any(|frame| shows_the_window(frame)));
            }
            // In front, what the screen shows is the session's last frame.
            if front {
                prop_assert!(!stand_in.locked_hint() || last_hides(&film));
                let let_go = stand_in.inhibitors().1 == 0;
                prop_assert!(!(let_go && world.session.desktop().is_locked()) || last_hides(&film));
            }
        }
    }
}
