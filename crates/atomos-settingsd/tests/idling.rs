// SPDX-License-Identifier: GPL-3.0-or-later

//! The compositor's count over `ext-idle-notify-v1` (decision 0215),
//! against a compositor played over a socket pair: one notification per
//! phase due, asked anew only where its delay moved, `idled` and `resumed`
//! heard, and a compositor without the protocol, a silent one and one gone
//! each reported.

mod common;

use std::os::unix::net::UnixStream;
use std::time::Duration;

use atomos_settingsd::idle::{Conditions, Phase, Timings, delays};
use atomos_settingsd::idling::{Error, FIRST_ANSWER, Heard, Idling};

use common::compositor::{Compositor, Offered, Order};
use common::{awaited, plain};

/// A compositor offering a seat and the notifier.
const FULL: Offered = Offered {
    seat: true,
    notifier: true,
};

/// What the compositor says, heard until `count` have come.
fn heard(idling: &mut Idling, count: usize) -> Vec<Heard> {
    let mut heard = Vec::new();
    awaited("the compositor's events", || {
        heard.extend(idling.heard().expect("the compositor is there"));
        heard.len() >= count
    });
    heard
}

#[test]
fn every_phase_due_is_asked_for_with_its_delay() {
    let (compositor, stream) = Compositor::start(FULL);
    let mut idling = Idling::over(stream).expect("the count");
    idling
        .ask(&delays(&Timings::GNOME, &plain()))
        .expect("asked");
    awaited("five notifications", || compositor.asked().len() == 5);
    assert_eq!(
        compositor.asked(),
        [150_000, 300_000, 330_000, 450_000, 900_000]
    );
    let seconds = |phase| Duration::from_secs(phase);
    assert_eq!(
        idling.asked(),
        [
            (Phase::Dim, seconds(150)),
            (Phase::Lock, seconds(300)),
            (Phase::Blank, seconds(330)),
            (Phase::Warning, seconds(450)),
            (Phase::Suspend, seconds(900)),
        ]
    );
}

#[test]
fn only_the_phases_that_moved_are_asked_anew() {
    let (compositor, stream) = Compositor::start(FULL);
    let mut idling = Idling::over(stream).expect("the count");
    idling
        .ask(&delays(&Timings::GNOME, &plain()))
        .expect("asked");
    awaited("five notifications", || compositor.asked().len() == 5);
    let locked = Conditions {
        locked: true,
        ..plain()
    };
    idling
        .ask(&delays(&Timings::GNOME, &locked))
        .expect("asked");
    // Locked: no dim, no lock, the blank thirty seconds on; the warning
    // and the suspend keep counting.
    awaited("three notifications", || {
        compositor.asked() == [30_000, 450_000, 900_000]
    });
    let inhibited = Conditions {
        sleep_inhibited: true,
        ..locked
    };
    idling
        .ask(&delays(&Timings::GNOME, &inhibited))
        .expect("asked");
    awaited("the blank's alone", || compositor.asked() == [30_000]);
    assert_eq!(idling.asked(), [(Phase::Blank, Duration::from_secs(30))]);
}

#[test]
fn idled_and_resumed_are_heard_by_phase() {
    let (compositor, stream) = Compositor::start(FULL);
    let mut idling = Idling::over(stream).expect("the count");
    assert_eq!(idling.heard().expect("nothing yet"), []);
    idling
        .ask(&delays(&Timings::GNOME, &plain()))
        .expect("asked");
    awaited("five notifications", || compositor.asked().len() == 5);
    compositor.order(Order::Idle(150_000));
    compositor.order(Order::Idle(300_000));
    assert_eq!(
        heard(&mut idling, 2),
        [Heard::Idled(Phase::Dim), Heard::Idled(Phase::Lock)]
    );
    // The two gone idle are written by their count: an object's
    // identifier has no order to write them in.
    let written = format!("{idling:?}");
    assert!(written.contains("idle: 2,"), "{written}");
    compositor.order(Order::Resume);
    // Said to the two that went idle, as the protocol says it.
    let resumed = heard(&mut idling, 2);
    assert!(
        resumed.iter().all(|heard| *heard == Heard::Resumed),
        "{resumed:?}"
    );
    let written = format!("{idling:?}");
    assert!(written.contains("idle: 0,"), "{written}");
}

#[test]
fn a_compositor_without_the_seat_or_the_notifier_is_reported() {
    for (offered, missing) in [
        (
            Offered {
                seat: false,
                notifier: true,
            },
            "seat",
        ),
        (
            Offered {
                seat: true,
                notifier: false,
            },
            "ext_idle_notifier_v1",
        ),
    ] {
        let (_compositor, stream) = Compositor::start(offered);
        match Idling::over(stream) {
            Err(Error::Missing(what)) => assert_eq!(what, missing),
            other => panic!("{missing} missing, not {other:?}"),
        }
    }
}

#[test]
fn a_compositor_gone_is_an_error_when_next_heard() {
    let (compositor, stream) = Compositor::start(FULL);
    let mut idling = Idling::over(stream).expect("the count");
    compositor.order(Order::End);
    awaited("the connection's end", || idling.heard().is_err());
}

#[test]
fn a_compositor_that_never_answers_is_given_up_on() {
    let (daemon, _silent) = UnixStream::pair().expect("a socket pair");
    match Idling::over(daemon) {
        Err(Error::TimedOut(after)) => assert_eq!(after, FIRST_ANSWER),
        other => panic!("given up on, not {other:?}"),
    }
}

#[test]
fn a_second_seat_and_its_withdrawal_change_nothing() {
    let (compositor, stream) = Compositor::start(FULL);
    let mut idling = Idling::over(stream).expect("the count");
    idling
        .ask(&delays(&Timings::GNOME, &plain()))
        .expect("asked");
    awaited("five notifications", || compositor.asked().len() == 5);
    compositor.order(Order::Withdraw);
    compositor.order(Order::Idle(150_000));
    assert_eq!(heard(&mut idling, 1), [Heard::Idled(Phase::Dim)]);
}

#[test]
fn a_notification_let_go_of_while_idle_is_kept_until_it_resumes() {
    let (compositor, stream) = Compositor::start(FULL);
    let mut idling = Idling::over(stream).expect("the count");
    idling
        .ask(&delays(&Timings::GNOME, &plain()))
        .expect("asked");
    awaited("five notifications", || compositor.asked().len() == 5);
    compositor.order(Order::Idle(150_000));
    assert_eq!(heard(&mut idling, 1), [Heard::Idled(Phase::Dim)]);
    // Locked: no dim any more, but the dim went idle -- kept, so that the
    // return is heard.
    let locked = Conditions {
        locked: true,
        ..plain()
    };
    idling
        .ask(&delays(&Timings::GNOME, &locked))
        .expect("asked");
    awaited("the blank asked beside the kept dim", || {
        compositor.asked() == [30_000, 150_000, 450_000, 900_000]
    });
    assert_eq!(idling.asked().len(), 3);
    compositor.order(Order::Resume);
    assert_eq!(heard(&mut idling, 1), [Heard::Resumed]);
    awaited("the dim let go of", || {
        compositor.asked() == [30_000, 450_000, 900_000]
    });
}

#[test]
fn a_restart_asks_every_notification_anew() {
    let (compositor, stream) = Compositor::start(FULL);
    let mut idling = Idling::over(stream).expect("the count");
    let plain_delays = delays(&Timings::GNOME, &plain());
    idling.ask(&plain_delays).expect("asked");
    awaited("five notifications", || compositor.asked().len() == 5);
    compositor.order(Order::Idle(150_000));
    assert_eq!(heard(&mut idling, 1), [Heard::Idled(Phase::Dim)]);
    // The dim, idle, would never go idle again; asked anew, it does.
    idling
        .ask(&delays(
            &Timings::GNOME,
            &Conditions {
                locked: true,
                ..plain()
            },
        ))
        .expect("asked");
    idling.restart(&plain_delays).expect("restarted");
    awaited("five notifications again", || {
        compositor.asked() == [150_000, 300_000, 330_000, 450_000, 900_000]
    });
    compositor.order(Order::Idle(150_000));
    assert_eq!(heard(&mut idling, 1), [Heard::Idled(Phase::Dim)]);
}
