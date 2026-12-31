// SPDX-License-Identifier: Apache-2.0

//! The power-off's call (roadmap M22.73, decision 0327) over a system bus
//! the test holds: the bus reached and the manager's answer read within
//! one wait, so that the greeting leaves the call only what is left of the
//! wait, and the service is held no longer than its bound
//! ([`ANSWER`](atomos_power::poweroff::ANSWER)) by one attempt; a bus
//! silent for the whole of it is said as such.

mod common;

use std::time::Duration;

use atomos_power::poweroff::{Error, power_off};
use atomos_testkit_bus::bus::Scripted;

use common::manager::{Answer, JOB, Manager, Silent};

#[test]
fn the_connection_and_the_call_share_one_wait() {
    // Greeted at once, the call read and never answered: the call is left
    // what the greeting did not take of the one wait, not a wait of its
    // own.
    let within = Duration::from_secs(3);
    let bus = Scripted::serve(|client| {
        client.authenticate(true);
        client.welcome();
        let call = client.message();
        assert_eq!(call.member().map(AsRef::as_ref), Some("StartUnit"));
        // The client gives up and closes: nothing more comes.
        assert_eq!(client.read_some(), Vec::<u8>::new());
    });
    match power_off(bus.address(), within) {
        Err(Error::Unanswered {
            within: bound,
            left,
            ..
        }) => {
            assert_eq!(bound, within);
            assert!(left < within, "the call waited {left:?}");
        }
        other => panic!("{other:?}"),
    }
    bus.ended();
}

#[test]
fn a_bus_that_greets_nobody_is_said_unanswered_within_the_bound() {
    // Equivalence class of a bus that hangs: a connection taken and never
    // authenticated, so that the greeting holds the whole wait.
    let mut silent = Silent::start();
    let address = silent.address();
    let asking = std::thread::spawn(move || power_off(&address, Duration::from_secs(3)));
    assert_eq!(silent.hold(), 1);
    let answered = asking
        .join()
        .unwrap_or_else(|_| panic!("the call's thread panicked"));
    match answered {
        Err(error @ Error::Unanswered { .. }) => assert_eq!(
            atomos_error::said(&error),
            format!(
                "systemd's manager did not answer on the bus at {} within 3 s",
                silent.address()
            )
        ),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_wait_longer_than_the_clock_reaches_is_waited_whole() {
    let manager = Manager::start(&[Answer::Job]);
    match power_off(&manager.address(), Duration::MAX) {
        Ok(job) => assert_eq!(job, JOB),
        other => panic!("{other:?}"),
    }
}
