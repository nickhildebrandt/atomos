// SPDX-License-Identifier: GPL-3.0-or-later

//! The session's own lock: a session that grants the lock role carries out
//! its screen lock's acts (`atomos_compositor::screen_lock`) against logind
//! of the test's own -- it locks on logind's `Lock`, before the machine
//! sleeps and on Super+L, holds a `delay` inhibitor of sleep until a frame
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
use atomos_compositor::lock_record::{Handed, LOCKED, Record};
use atomos_compositor::paint::View;
use atomos_compositor::scene::Painted;
use atomos_compositor::session::{Error, Head, Rendered, Screen, Session};
use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_LOCKED_HINT_NOT_TOLD, COMPOSITOR_SCREEN_LOCKED, COMPOSITOR_SCREEN_NOT_LOCKED,
    COMPOSITOR_SCREEN_UNLOCKED, COMPOSITOR_SESSION_AWAY, COMPOSITOR_SESSION_IN_FRONT,
    COMPOSITOR_SLEEP_NOT_DELAYED, COMPOSITOR_UNLOCK_REFUSED, COMPOSITOR_UNLOCK_WAITS,
};
use atomos_monotonic::Now;
use proptest::prelude::*;

use common::keyboard::us;
use common::lock::{lock_client, lock_screen};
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

/// Verifies: R22.48. Technique: state-transition. Oracle: specification.
///
/// A session away from the front has nothing on the screen to hide: it
/// holds no inhibitor, and a sleep locks it waiting for nothing; back in
/// front, sleep is held up until its first frame, the lock's, was shown.
#[test]
fn a_session_away_from_the_front_holds_no_inhibitor_and_still_locks() {
    let (_bus, stand_in, mut world, film, _window) = filmed_world(Keeping::default());
    assert_eq!(stand_in.inhibitors(), (1, 1));
    stand_in.say(Say::Active(false, true));
    let _said = said_by_logind_until(&mut world.session, &COMPOSITOR_SESSION_AWAY);
    assert_eq!(stand_in.inhibitors(), (1, 0));
    stand_in.say(Say::Sleep(true));
    let _said = said_by_logind_until(&mut world.session, &COMPOSITOR_SCREEN_LOCKED);
    assert!(world.session.desktop().is_locked());
    assert_eq!(stand_in.inhibitors(), (1, 0));
    let _said = read_after(&mut world, &stand_in, Say::Sleep(false));
    stand_in.say(Say::Active(true, true));
    let _said = said_by_logind_until(&mut world.session, &COMPOSITOR_SESSION_IN_FRONT);
    assert_eq!(stand_in.inhibitors(), (2, 1));
    assert!(!stand_in.locked_hint());
    world.until_session(|_| stand_in.locked_hint(), "the hint told");
    assert_eq!(stand_in.inhibitors(), (2, 0));
    assert!(last_hides(&film));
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
}

proptest! {
    // Each case builds a whole session on a seat logind keeps, a window
    // and up to seven steps, each drawn and pumped: 12 keep it among the
    // window tests' durations rather than a parser's.
    #![proptest_config(atomos_testkit::properties::with_cases(12))]

    /// Verifies: R22.36, R22.48. Technique: property. Oracle: invariant.
    ///
    /// L7 over interleavings of draws, locks, sleeps, wakes and the
    /// person's authentication: no frame drawn once the session read
    /// `PrepareForSleep(true)` shows a pixel of the window until it is
    /// unlocked after waking; an authentication while the machine sleeps
    /// leaves it locked; and whenever logind holds the session hinted
    /// locked, or is let go of the inhibitor while it is locked, the last
    /// frame drawn shows nothing of the window.
    #[test]
    fn no_frame_shows_a_window_from_the_sleep_on(steps in prop::collection::vec(
        prop_oneof![
            Just(Happening::Draw),
            Just(Happening::Lock),
            Just(Happening::Keys),
            Just(Happening::Sleep),
            Just(Happening::Wake),
            Just(Happening::Authenticated),
        ],
        1..8,
    )) {
        let (_bus, stand_in, mut world, film, window) = filmed_world(Keeping::default());
        let mut sleeping = false;
        // From which frame on none may show the window, until an unlock.
        let mut hidden_from: Option<usize> = None;
        for step in steps {
            match step {
                Happening::Draw => world.committed(&window.surface, 100, 80, RED),
                Happening::Lock => {
                    let _said = read_after(&mut world, &stand_in, Say::Lock);
                }
                Happening::Keys => super_l(&mut world),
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
                    if sleeping {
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
            world.until_session(
                |session| !session.desktop().awaits_lock_frame(),
                "the lock shown",
            );
            if let Some(from) = hidden_from {
                prop_assert!(!film.borrow()[from..].iter().any(|frame| shows_the_window(frame)));
            }
            prop_assert!(!stand_in.locked_hint() || last_hides(&film));
            let let_go = stand_in.inhibitors().1 == 0;
            prop_assert!(!(let_go && world.session.desktop().is_locked()) || last_hides(&film));
        }
    }
}
