// SPDX-License-Identifier: Apache-2.0

//! Who a connection is, beyond what its socket says: the unit of the
//! system's service manager its process runs in, judged by `atomos-peer`
//! -- the one reader of a process's control group (decision 0216) -- when
//! the connection is accepted, before its `Hello` is answered (research
//! `dbus-broker.md` §4.1).
//!
//! **Judged once, by one function.** [`judged`] is the judgment: the
//! launcher calls it for every connection the broker hands it over its
//! controller ([`crate::controller`]), and a bus a test runs in its own
//! process calls it for each connection it accepts
//! ([`crate::event_loop::Local`]). The broker itself reads no file: it is
//! handed the verdict, an [`Identity`] or why there is none
//! ([`Unidentified`]), and holds the connection's `Hello` until then.
//!
//! **What it holds.** The unit is the system manager's whose own group
//! holds the process (`atomos_peer::unit::system`): fail closed, a group
//! below a unit -- one a unit that delegates made -- is no unit's own, and
//! its process is judged as of no unit. What kind of unit it is -- an
//! app's, a terminal's shell -- is `atomos-peer`'s to say of the
//! [`Placement`] ([`Placement::app`]), where a policy asks it: the facts
//! are handed on as they were read, never judged a second time here.
//!
//! **A process gone is refused alone.** A process that ended before the
//! bus could name it (no pidfd) or while it was judged is no identity:
//! its connection is refused, and the bus goes on -- never ended, as
//! `dbus-broker` ended itself where it could not name a peer
//! (CVE-2026-16730, decision 0228).

use std::os::fd::OwnedFd;
use std::path::Path;

use atomos_peer::Refusal;
use atomos_peer::unit::Placement;

use crate::broker::Credentials;

/// A connection's facts, settled: what the bus's policy judges it by
/// beyond its user and groups, which its socket said.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Identity {
    /// The unit of the system's service manager whose own group holds
    /// the connection's process: `None` for a process in no unit's own
    /// group -- the root, a slice, or a group below a unit.
    pub unit: Option<Placement>,
}

impl Identity {
    /// The unit, as the journal names it: `-` for none.
    #[must_use]
    pub fn unit_name(&self) -> &str {
        self.unit
            .as_ref()
            .map_or("-", |placement| placement.unit.as_str())
    }
}

/// Why a connection has no identity: it is refused, alone.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unidentified {
    /// The kernel named no process at the other end: it ended before the
    /// connection was accepted.
    #[error("its process ended before the bus could name it")]
    Unnamed,
    /// `atomos-peer` refused to place the process, with what it said: the
    /// process ended while it was judged, or its group did not read.
    #[error("its process could not be placed: {0}")]
    Refused(String),
    /// No verdict came within [`crate::program::IDENTIFICATION`].
    #[error("no verdict on who it is came in time")]
    Late,
}

/// The process of `credentials` judged, its files read under `processes`
/// (`/proc` on a machine): its [`Identity`], or why it has none.
///
/// # Errors
///
/// [`Unidentified::Unnamed`] where the socket named no process,
/// [`Unidentified::Refused`] where `atomos-peer` could not place it.
pub fn judged(credentials: &Credentials, processes: &Path) -> Result<Identity, Unidentified> {
    let pidfd = credentials.pidfd.as_ref().ok_or(Unidentified::Unnamed)?;
    placed(pidfd, processes).map_err(|refusal| Unidentified::Refused(atomos_error::said(&refusal)))
}

/// The process of `pidfd` placed, its files read under `processes`: its
/// [`Identity`]. The launcher judges each connection by it, the broker
/// having named the process.
///
/// # Errors
///
/// `atomos-peer`'s [`Refusal`] where it could not place the process.
pub fn placed(pidfd: &OwnedFd, processes: &Path) -> Result<Identity, Refusal> {
    atomos_peer::unit::system(pidfd, processes).map(|unit| Identity { unit })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Identity, Placement, Unidentified, judged};
    use crate::broker::Credentials;

    /// The credentials of this process, as a socket to it would say them.
    fn own(pidfd: bool) -> Credentials {
        Credentials {
            uid: atomos_syscall::process::getuid().as_raw(),
            gids: atomos_bus_policy::Groups::default(),
            pid: Some(std::process::id()),
            pidfd: pidfd.then(|| {
                atomos_syscall::process::pidfd_open(
                    atomos_syscall::process::getpid().expect("this process's ID"),
                    atomos_syscall::process::PidfdFlags::empty(),
                )
                .expect("this process's pidfd")
                .into()
            }),
        }
    }

    /// Requirement: no pidfd, no identity (CVE-2026-16730's rule).
    /// Technique: partition, the invalid class. Oracle: decision 0228.
    #[test]
    fn a_connection_whose_process_cannot_be_named_is_refused() {
        assert_eq!(
            judged(&own(false), Path::new("/proc")),
            Err(Unidentified::Unnamed)
        );
    }

    /// Requirement: a live process is placed by its group (decision 0216).
    /// Technique: partition, a unit's group and one below it. Oracle:
    /// systemd's control group layout.
    #[test]
    fn a_live_process_is_placed_as_its_control_group_file_says() {
        // The test's own process, read under a root of the test's own: a
        // system service's own group.
        let processes = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        let directory = processes.path().join(std::process::id().to_string());
        std::fs::create_dir(&directory).expect("the process's directory");
        std::fs::write(
            directory.join("cgroup"),
            "0::/system.slice/atomos-example.service\n",
        )
        .expect("its group");
        let identity = judged(&own(true), processes.path()).expect("placed");
        assert_eq!(
            identity,
            Identity {
                unit: Some(Placement {
                    slices: vec!["system.slice".to_owned()],
                    unit: "atomos-example.service".to_owned(),
                }),
            }
        );
        assert_eq!(identity.unit_name(), "atomos-example.service");
        // A group below a unit -- one the unit delegated -- is no unit's
        // own: of no unit, fail closed.
        std::fs::write(
            directory.join("cgroup"),
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-x.service\n",
        )
        .expect("its group");
        let below = judged(&own(true), processes.path()).expect("placed");
        assert_eq!(below, Identity { unit: None });
        assert_eq!(below.unit_name(), "-");
    }

    /// Requirement: a group that cannot be read refuses, saying why.
    /// Technique: fault injection, no `/proc` entry. Oracle: atomos-peer's
    /// refusal.
    #[test]
    fn a_group_that_does_not_read_refuses_with_what_atomos_peer_said() {
        let processes = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        let refused = judged(&own(true), processes.path());
        assert!(
            matches!(&refused, Err(Unidentified::Refused(said)) if said.contains("could not be read")),
            "{refused:?}"
        );
    }

    /// Requirement: every refusal says its cause (§5d rule 22). Technique:
    /// partition, one of each variant. Oracle: the text.
    #[test]
    fn every_refusal_says_why() {
        assert_eq!(
            Unidentified::Unnamed.to_string(),
            "its process ended before the bus could name it"
        );
        assert_eq!(
            Unidentified::Refused("gone".to_owned()).to_string(),
            "its process could not be placed: gone"
        );
        assert_eq!(
            Unidentified::Late.to_string(),
            "no verdict on who it is came in time"
        );
    }
}
