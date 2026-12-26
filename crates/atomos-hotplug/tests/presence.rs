// SPDX-License-Identifier: Apache-2.0

//! Whether a person is present, as the relay hears logind on a test's own
//! system bus and the latch takes what it tells (decision 0310, the study's
//! B5.1 and B5.2): logind played by the test, and a stranger on the bus who
//! sends the same signals, never believed.

mod common;

use std::sync::atomic::Ordering;

use atomos_hotplug::presence::logind::{self, LOGIND, Logind, told};
use atomos_hotplug::presence::{Heard, Latch};
use atomos_testkit::bus::{Bus, Configuration};
use atomos_testkit::timeout::Timeout;

use common::logind::{self as played, SESSION, Seat, hint, lock, sleep};

/// Whether a person is present now, as the relay asks `logind` and tells
/// `latch` what it heard -- as the service hears the relay's call.
fn present(logind: &mut Logind, latch: &mut Latch) -> Result<bool, logind::Error> {
    let mut heard = Vec::new();
    let (session, sleeping) = logind.state(&mut heard)?;
    latch.told(&heard, sleeping);
    Ok(latch.present(session.as_ref()))
}

/// Asks `logind` with `latch` until it says `present`, within the answer's
/// bound.
fn settles(logind: &mut Logind, latch: &mut Latch, present_now: bool) -> bool {
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while std::time::Instant::now() < deadline {
        if present(logind, latch).expect("asked") == present_now {
            return true;
        }
        std::thread::yield_now();
    }
    false
}

/// Verifies: REQ-PERIPHERAL-5, REQ-PERIPHERAL-16, REQ-PERIPHERAL-17. Technique: state-transition. Oracle: specification.
/// logind's signals on a bus -- unlocked, a stranger's `Lock` ignored,
/// sleep and wake, logind's `Lock`, the hint shown and taken away, no
/// session; the study's B5.1 and B5.2, the owner's rule, item 4.
#[test]
fn logind_s_lock_latches_and_only_its_own_signals_count() {
    let bus = Bus::configured("hotplug-presence", Configuration::system().owning(LOGIND));
    let seat = Seat::unlocked();
    let logind = played::Logind::start(&bus, seat.clone());
    let mut heard = Logind::connect(bus.address(), "seat0").expect("connected");
    let mut latch = Latch::default();
    assert!(present(&mut heard, &mut latch).expect("asked"), "unlocked");

    // A stranger's Lock is not logind's. Its call to the bus after the
    // signal returns once the bus has passed the signal on, so a present
    // asked then has it to hear, and does not believe it.
    let mut stranger = bus.connect();
    stranger
        .send(&lock(), Timeout::Answer.duration())
        .expect("sent");
    stranger
        .name_owner(LOGIND, Timeout::Answer.duration())
        .expect("a round trip");
    assert!(
        present(&mut heard, &mut latch).expect("asked"),
        "a stranger's Lock"
    );
    logind.send(sleep(true));
    assert!(settles(&mut heard, &mut latch, false), "asleep");
    logind.send(sleep(false));
    assert!(
        settles(&mut heard, &mut latch, false),
        "woke, the lock not yet taken away"
    );
    seat.locked.store(true, Ordering::SeqCst);
    logind.send(hint(true));
    assert!(
        settles(&mut heard, &mut latch, false),
        "shown locked after the wake"
    );
    seat.locked.store(false, Ordering::SeqCst);
    logind.send(hint(false));
    assert!(
        settles(&mut heard, &mut latch, true),
        "the unlock after the wake is heard"
    );

    logind.send(lock());
    assert!(
        settles(&mut heard, &mut latch, false),
        "latched by logind's Lock"
    );
    seat.locked.store(true, Ordering::SeqCst);
    logind.send(hint(true));
    assert!(settles(&mut heard, &mut latch, false), "shown locked");
    seat.locked.store(false, Ordering::SeqCst);
    logind.send(hint(false));
    assert!(
        settles(&mut heard, &mut latch, true),
        "taken away by the password"
    );

    *seat.active.lock().expect("the seat") = "/";
    assert!(
        !present(&mut heard, &mut latch).expect("asked"),
        "no session on the seat"
    );
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-17. Technique: state-transition. Oracle: specification.
/// A connection made while the machine prepares for sleep: logind is asked
/// at once, not waited for, and the wake is heard; the owner's rule, item 4.
#[test]
fn a_connection_made_while_the_machine_goes_to_sleep_is_absent() {
    let bus = Bus::configured("hotplug-asleep", Configuration::system().owning(LOGIND));
    let seat = Seat::unlocked();
    seat.sleeping.store(true, Ordering::SeqCst);
    let logind = played::Logind::start(&bus, seat.clone());
    let mut heard = Logind::connect(bus.address(), "seat0").expect("connected");
    let mut latch = Latch::default();
    assert!(!present(&mut heard, &mut latch).expect("asked"), "asleep");
    seat.sleeping.store(false, Ordering::SeqCst);
    logind.send(sleep(false));
    assert!(settles(&mut heard, &mut latch, true), "woke");
    logind.stop();
}

/// Verifies: REQ-PERIPHERAL-5. Technique: state-transition. Oracle: specification.
/// State transition of logind's name -- let go, then taken by another process; only the unique name
/// that holds logind's name now is believed.
#[test]
fn logind_started_again_is_believed_under_its_new_name() {
    let bus = Bus::configured("hotplug-owner", Configuration::system().owning(LOGIND));
    let seat = Seat::unlocked();
    let first = played::Logind::start(&bus, seat.clone());
    let mut heard = Logind::connect(bus.address(), "seat0").expect("connected");
    let mut latch = Latch::default();
    first.stop();
    let second = played::Logind::start(&bus, seat);
    second.send(lock());
    assert!(
        settles(&mut heard, &mut latch, false),
        "the new logind's Lock is heard"
    );
    second.stop();
}

/// Verifies: REQ-PERIPHERAL-16. Technique: fault-injection. Oracle: specification.
/// Fault injection -- a bus with nobody holding logind's name, and each of the facts read answered
/// in a shape logind never gives; no session and an error, never a presence.
#[test]
fn a_bus_without_logind_or_a_logind_of_another_shape_is_no_presence() {
    let bus = Bus::configured("hotplug-nobody", Configuration::system().owning(LOGIND));
    let mut nobody = Logind::connect(bus.address(), "seat0").expect("connected");
    let mut latch = Latch::default();
    assert!(
        !present(&mut nobody, &mut latch).expect("asked"),
        "nobody holds logind's name"
    );
    let seat = Seat::unlocked();
    let logind = played::Logind::start(&bus, seat.clone());
    let mut heard = Logind::connect(bus.address(), "seat0").expect("connected");
    for (garbled, said) in [
        (
            "ActiveSession",
            "logind's seat's ActiveSession is not what systemd's logind answers",
        ),
        (
            "Class",
            "logind's Class is not what systemd's logind answers",
        ),
        (
            "Remote",
            "logind's Remote is not what systemd's logind answers",
        ),
    ] {
        *seat.garbled.lock().expect("the seat") = Some(garbled);
        let error = present(&mut heard, &mut latch).expect_err("another shape");
        assert_eq!(error.to_string(), said);
    }
    *seat.garbled.lock().expect("the seat") = Some("PreparingForSleep");
    let mut fresh = Logind::connect(bus.address(), "seat0").expect("connected");
    assert_eq!(
        present(&mut fresh, &mut latch)
            .expect_err("another shape")
            .to_string(),
        "logind's PreparingForSleep is not what systemd's logind answers"
    );
    logind.stop();
    assert!(
        !matches!(present(&mut heard, &mut latch), Ok(true)),
        "logind gone: no session, or an error"
    );
}

/// Verifies: REQ-PERIPHERAL-5, REQ-PERIPHERAL-17. Technique: partition. Oracle: specification.
/// Equivalence partitioning of the signals logind sends; systemd 257's logind introspection: `Lock`
/// of a session, `PrepareForSleep(b)` of the manager, `LockedHint` in a session's
/// `PropertiesChanged`.
#[test]
fn each_of_logind_s_signals_tells_the_latch_what_it_says() {
    let hinted = hint(true);
    let body = hinted.body().expect("its body").to_vec();
    assert_eq!(
        told(Some("PropertiesChanged"), Some(SESSION), &body),
        [Heard::LockedHint(SESSION.to_owned(), true)]
    );
    assert_eq!(
        told(Some("Lock"), Some(SESSION), &[]),
        [Heard::Lock(SESSION.to_owned())]
    );
    assert_eq!(
        told(
            Some("PrepareForSleep"),
            Some("/org/freedesktop/login1"),
            &[true.into()]
        ),
        [Heard::Sleep(true)]
    );
    for (member, path) in [
        (Some("Lock"), Some("/org/freedesktop/login1")),
        (Some("Unlock"), Some(SESSION)),
        (Some("PrepareForSleep"), Some(SESSION)),
        (Some("PropertiesChanged"), Some("/org/freedesktop/login1")),
        (None, Some(SESSION)),
        (Some("Lock"), None),
    ] {
        assert_eq!(told(member, path, &body), [], "{member:?} {path:?}");
    }
    assert_eq!(told(Some("PropertiesChanged"), Some(SESSION), &[]), []);
}
