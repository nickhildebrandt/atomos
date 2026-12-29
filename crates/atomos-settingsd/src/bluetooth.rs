// SPDX-License-Identifier: GPL-3.0-or-later

//! Bluetooth, hosted (decision 0226, roadmap M22.19): the session's one
//! client of BlueZ and its one pairing agent, `atomos-bluetooth`'s, served
//! to Settings and the shell over Varlink (`de.ts13.atomos.Bluetooth`) on a
//! socket in the person's runtime directory, [`SOCKET`] -- the daemon's
//! own directory there, the person's alone.
//!
//! The client's descriptor and the service's are waited on in the daemon's
//! one `poll(2)`, no longer than the client's next wake and not at all
//! while the service is ready; whatever woke it, a round follows
//! ([`atomos_bluetooth::service::Service::round`]).
//!
//! **Nothing pairs while nobody may.** The session locked, or not the
//! active one of its seat -- another person's at the machine, or nobody's
//! --, is held as locked: what could bond a device is withdrawn, and
//! refused until the session is the person's again (Q-594).
//!
//! **What fails, and what it does then.** The socket that cannot be
//! bound, or the system bus that cannot be reached for BlueZ, is said
//! once, and the daemon serves the rest without Bluetooth: Settings says
//! its page's service cannot be reached. A round whose client failed --
//! the bus did, or what BlueZ said could not be read -- is said, and
//! the next waits [`REST`], since a failure that repeats would come again
//! at once.

use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::fs::{DirBuilderExt as _, FileTypeExt as _};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_bluetooth::client::Bluetooth;
use atomos_bluetooth::service::{Askers, SETTINGS, Service};
use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::entry::Entry;
use atomos_journal::message::settingsd::{
    SETTINGSD_BLUETOOTH_NOT_SERVED, SETTINGSD_BLUETOOTH_PAIRING_NOT_WITHDRAWN,
    SETTINGSD_BLUETOOTH_ROUND_FAILED, SETTINGSD_BLUETOOTH_SERVED,
};
use atomos_syscall::event::PollFlags;

/// The socket, under the person's runtime directory.
pub const SOCKET: &str = concat!(
    "atomos-settingsd/",
    atomos_namespace::reverse_domain!("Bluetooth")
);

/// How long the rounds rest after one whose client failed.
pub const REST: Duration = Duration::from_secs(5);

/// Where Bluetooth is served and its callers are read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// The socket's path: [`SOCKET`] under the runtime directory.
    pub socket: PathBuf,
    /// Where a caller's control group is read: `/proc` on a machine.
    pub processes: PathBuf,
}

/// The client and the service.
#[derive(Debug)]
pub struct Hosted {
    bluetooth: Bluetooth,
    service: Service,
    /// Until when the rounds rest, after one whose client failed.
    resting: Option<Instant>,
}

impl Hosted {
    /// Bluetooth served at `place` to user `person`, BlueZ asked on the
    /// system bus at `system_bus`; `None`, said to `journal`, where the
    /// socket cannot be bound or the bus not reached.
    pub fn start(
        place: &Place,
        system_bus: &str,
        person: u32,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Option<Self> {
        let askers = Askers {
            person,
            pairing: SETTINGS,
            processes: place.processes.clone(),
        };
        let hosted = bound(&place.socket)
            .and_then(|listener| {
                Service::listening(
                    listener,
                    askers,
                    ("atomos-settingsd", env!("CARGO_PKG_VERSION")),
                )
            })
            .map_err(|error| format!("its socket {}: {}", place.socket.display(), said(&error)))
            .and_then(|service| {
                Bluetooth::open(system_bus)
                    .map(|bluetooth| Self {
                        bluetooth,
                        service,
                        resting: None,
                    })
                    .map_err(|error| format!("BlueZ's bus: {}", said(&error)))
            });
        match hosted {
            Ok(hosted) => {
                journal.say(
                    Priority::Info,
                    &SETTINGSD_BLUETOOTH_SERVED,
                    format_args!(
                        "serving {} at {}",
                        atomos_bluetooth::service::INTERFACE,
                        place.socket.display()
                    ),
                );
                Some(hosted)
            }
            Err(why) => {
                journal.say(
                    Priority::Warning,
                    &SETTINGSD_BLUETOOTH_NOT_SERVED,
                    format_args!("Bluetooth is not served: {why}"),
                );
                None
            }
        }
    }

    /// The descriptors to wait on, and for what: none while the rounds
    /// rest.
    #[must_use]
    pub fn watched(&self) -> Vec<(BorrowedFd<'_>, PollFlags)> {
        if self.resting.is_some() {
            return Vec::new();
        }
        let mut watched = vec![(self.bluetooth.as_fd(), PollFlags::IN)];
        watched.extend(self.service.watched());
        watched
    }

    /// How long the wait may last at most, from `now`: none where nothing
    /// is due -- no rest ends, no invitation's time is up --, nothing at
    /// all where a round is ready.
    #[must_use]
    pub fn longest(&self, now: Instant) -> Option<Duration> {
        if let Some(until) = self.resting {
            return Some(until.saturating_duration_since(now));
        }
        self.service.longest(&self.bluetooth, now)
    }

    /// One round, where the rounds do not rest, at `now`: what came
    /// answered, and what happened said.
    pub fn serve(&mut self, now: Instant, journal: &mut dyn atomos_journal::Journal) {
        if self.resting.is_some_and(|until| until > now) {
            return;
        }
        let round = self.service.round(&mut self.bluetooth);
        self.resting =
            failed(journal, &SETTINGSD_BLUETOOTH_ROUND_FAILED, "", round).then_some(now + REST);
        self.said(journal);
    }

    /// The session held as locked, or not: as it is locked, what could
    /// bond a device withdrawn.
    pub fn lock(&mut self, locked: bool, journal: &mut dyn atomos_journal::Journal) {
        let withdrawn = self.service.lock(locked, &mut self.bluetooth);
        failed(
            journal,
            &SETTINGSD_BLUETOOTH_PAIRING_NOT_WITHDRAWN,
            "a pairing could not be withdrawn as the session was locked: ",
            withdrawn,
        );
        self.said(journal);
    }

    /// What the service has to say, said, each from the place that made
    /// it: each spends its own share of the journal's limit (decision 0256
    /// §3, amended 2026-12-28).
    fn said(&mut self, journal: &mut dyn atomos_journal::Journal) {
        for note in self.service.notes() {
            let text = format!("Bluetooth: {}", note.text);
            journal.record(&Entry::new(note.priority, note.identity, &text).at(note.location));
        }
    }
}

/// Whether `outcome` failed, said to `journal` where it did as `message`,
/// after `what`.
#[track_caller]
fn failed(
    journal: &mut dyn atomos_journal::Journal,
    message: &'static atomos_journal::message::Message,
    what: &str,
    outcome: Result<(), atomos_bluetooth::client::Error>,
) -> bool {
    let Err(error) = outcome else {
        return false;
    };
    journal.say(
        Priority::Warning,
        message,
        format_args!("Bluetooth: {what}{}", said(&error)),
    );
    true
}

/// A socket bound at `path`, in its directory made the person's alone: a
/// socket an earlier daemon left there removed first, and nothing else.
fn bound(path: &Path) -> Result<UnixListener, std::io::Error> {
    // The directory the socket is in: its path with no file name.
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path.with_file_name(""))?;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) | Err(_) => {}
    }
    UnixListener::bind(path)
}
