// SPDX-License-Identifier: Apache-2.0

//! The power-off's call (roadmap M22.73) to a systemd manager the test
//! plays: the manager reached and its answer read within one wait, so
//! that a manager slow to take the connection leaves its call only what
//! is left of the wait, and the service is held no longer than
//! [`ANSWER`](atomos_power::poweroff::ANSWER) by one attempt.

mod common;

use std::time::Duration;

use atomos_dbus::connection;
use atomos_power::poweroff::{Error, power_off};

use common::manager::{Answer, JOB, Manager};

#[test]
fn the_connection_and_the_call_share_one_wait() {
    // Taken up after 2 s and answered 2 s later: within 3 s each, and not
    // within 3 s both.
    let within = Duration::from_secs(3);
    let manager = Manager::start(&[Answer::Late(Duration::from_secs(2))]);
    match power_off(&manager.address(), within) {
        Err(Error::Refused(atomos_systemd_client::Error::Bus(connection::Error::TimedOut(
            left,
        )))) => {
            assert!(left < within, "the call waited {left:?}");
        }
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
