// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon's connection to a sound server driven as its loop drives it
//! -- waited on in `poll(2)` until its descriptor is ready or its next due
//! comes, then served --, for the tests that hold a connection of their
//! own.

use std::time::Instant;

use atomos_settingsd::sound::connection::Connection;
use atomos_settingsd::sound::published;
use atomos_settingsd_interface::sound::Sound;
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
    done: impl Fn(&Sound) -> bool,
) -> Sound {
    served_until_it(connection, journal, what, log, |connection| {
        done(&published(connection.snapshot()))
    });
    published(connection.snapshot())
}

/// `connection` served as [`served_until`] serves it, until it holds
/// `done`.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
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
        let shown = published(connection.snapshot());
        assert!(
            !within.passed(),
            "waited in vain for {what}: {shown:?}\n{}\n{}",
            journal.text(),
            log()
        );
        let wait = connection
            .longest(Instant::now())
            .unwrap_or(Timeout::Answer.duration());
        let timeout = Timespec::from(wait);
        let watched = connection.watched();
        let mut waited: Vec<PollFd<'_>> = watched
            .iter()
            .map(|(descriptor, flags)| PollFd::new(descriptor, *flags))
            .collect();
        atomos_syscall::event::poll(&mut waited, Some(&timeout)).expect("the wait");
    }
}
