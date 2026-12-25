// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon's connection to a sound server driven as its loop drives it
//! -- waited on in `poll(2)` until its descriptor is ready or its next due
//! comes, then served --, for the tests that hold a connection of their
//! own.

use std::time::Instant;

use atomos_settingsd::sound::Published;
use atomos_settingsd::sound::connection::Connection;
use atomos_syscall::event::PollFd;
use atomos_syscall::time::Timespec;
use atomos_testkit::own_time::Within;
use atomos_testkit::timeout::Timeout;

use super::Journal;

/// `connection` served as the daemon's loop serves it -- each time its
/// descriptor is ready or its next due comes -- until what it publishes
/// holds `done`, within the bound of an answer; `what` said where it never
/// does, with the daemon's `log`.
pub(crate) fn served_until(
    connection: &mut Connection,
    journal: &mut Journal,
    what: &str,
    log: &dyn Fn() -> String,
    done: impl Fn(&Published) -> bool,
) -> Published {
    served_until_it(connection, journal, what, log, |connection| {
        done(&Published::of(connection.snapshot()))
    });
    Published::of(connection.snapshot())
}

/// `connection` served as [`served_until`] serves it, until it holds
/// `done`.
pub(crate) fn served_until_it(
    connection: &mut Connection,
    journal: &mut Journal,
    what: &str,
    log: &dyn Fn() -> String,
    done: impl Fn(&Connection) -> bool,
) {
    let within = Within::new(Timeout::Answer.duration());
    loop {
        connection.serve(Instant::now(), journal);
        if done(connection) {
            return;
        }
        let published = Published::of(connection.snapshot());
        assert!(
            !within.passed(),
            "waited in vain for {what}: {published:?}\n{}\n{}",
            journal.text(),
            log()
        );
        let wait = connection
            .longest(Instant::now())
            .unwrap_or(Timeout::Answer.duration());
        let timeout = Timespec {
            tv_sec: i64::try_from(wait.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(wait.subsec_nanos()),
        };
        let watched = connection.watched();
        let mut waited: Vec<PollFd<'_>> = watched
            .iter()
            .map(|(descriptor, flags)| PollFd::new(descriptor, *flags))
            .collect();
        atomos_syscall::io::retry_on_intr(|| {
            atomos_syscall::event::poll(&mut waited, Some(&timeout))
        })
        .expect("the wait");
    }
}
