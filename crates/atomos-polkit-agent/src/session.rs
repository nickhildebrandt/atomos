// SPDX-License-Identifier: GPL-3.0-or-later

//! The agent's session, and whether a request's subject is of it.
//!
//! **The agent's own session.** The compositor starts the agent in the
//! person's session, so the agent's process is in the session's scope: it
//! is found as `atomos-peer` finds a process of a session (decision 0216),
//! in an open session of the agent's own user, of class `user`, opened
//! through the PAM service `atomos-desktop` ([`KIND`]). An agent in no such
//! session does not start: polkitd would refuse to register it for a
//! session it is not in, and a person's agent outside their desktop
//! session is none of theirs.
//!
//! **A request's subject.** polkitd hands a request to the agent of the
//! subject's session, which it finds by the process's group
//! (`sd_pid_get_session(3)`), or, for a process of the person's own
//! service manager, by the person's display session
//! (`sd_uid_get_display(3)`). The agent places the subject the same way,
//! from the kernel's word on its group (`/proc/<pid>/cgroup`), read by
//! `atomos-peer`'s one reader of that file ([`atomos_peer::unit::group`]:
//! a session's scope, or a unit of the person's manager), and shows the
//! dialog only for a subject in its
//! own session's scope, or in its person's manager while its session is
//! the display session. Anything else -- another session of the person's,
//! another person's process, a system service, a subject polkitd did not
//! name -- is refused: a dialog asks a password only for what the person
//! in front of it started (decision 0244).
//!
//! The judgment is polkitd's own made again, as defence in depth: polkitd,
//! running as its own account (`polkitd`, not root), is the only caller
//! the agent answers. A process ID can be taken by another process once
//! its own has ended; what is judged is the process that has the number
//! when the request arrives.

use std::path::PathBuf;

use atomos_peer::admission::Unplaced;
use atomos_peer::unit;
use atomos_peer::{Roots, SessionKind};

/// The kind of session the agent belongs to: a person's desktop session
/// ([`atomos_peer::DESKTOP_SESSION`]).
pub const KIND: SessionKind<'static> = atomos_peer::DESKTOP_SESSION;

/// Where the agent reads who is where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The control groups and logind's records.
    pub peer: Roots,
    /// The processes' directories, `/proc` on a machine: `<pid>/cgroup`
    /// under it.
    pub processes: PathBuf,
}

impl Places {
    /// The machine's own.
    #[must_use]
    pub fn machine() -> Self {
        Self {
            peer: Roots::machine(),
            processes: PathBuf::from("/proc"),
        }
    }
}

/// The agent's session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// The person's user.
    uid: u32,
    /// Its ID, which polkitd registers the agent for: its scope is
    /// `session-<id>.scope`.
    id: String,
}

atomos_error::error! {
    /// Why the agent has no session: its process is in no open desktop
    /// session of its user's.
    #[error("the agent is in no open desktop session of its user's")]
    #[derive(Debug)]
    pub struct Sessionless(#[source] pub atomos_peer::Refusal);
}

atomos_error::error! {
    /// Why a request's subject is not of the agent's session.
    #[derive(Debug)]
    pub enum Foreign {
        /// polkitd named no process.
        #[error("the request names no process to authenticate for")]
        Unnamed,
        /// The process's groups could not be read: it ended, or is hidden.
        #[error("the groups of process {pid} could not be read")]
        Unreadable {
            /// The process.
            pid: u32,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The process's groups do not read.
        #[error("the groups of process {pid} do not read")]
        Unplaced {
            /// The process.
            pid: u32,
            /// Why.
            #[source]
            source: unit::Error,
        },
        /// The process is in a group of its person's manager that is no
        /// unit's: a slice, or the manager itself (decision 0244).
        #[error("process {pid} is in its person's manager, and in none of its units")]
        Unitless {
            /// The process.
            pid: u32,
            /// Where.
            #[source]
            source: unit::Error,
        },
        /// logind's record of the process's person, which names their display
        /// session, does not read: where the process is is not told.
        #[error("process {pid}'s person's record could not be read")]
        Unrecorded {
            /// The process.
            pid: u32,
            /// What reading it said.
            #[source]
            source: Box<atomos_peer::Refusal>,
        },
        /// The process is of another session, another person, or the system.
        #[error("process {pid} is not of this session")]
        Elsewhere {
            /// The process.
            pid: u32,
        },
    }
}

impl Session {
    /// The session of process `pid`, running as `uid`, as the files under
    /// `places` say: logind's record of it names its scope (`SCOPE=`), whose
    /// processes `atomos-peer` read to find the agent's.
    ///
    /// # Errors
    ///
    /// [`Sessionless`] where the process is in no open session of
    /// [`KIND`].
    pub fn of(places: &Places, uid: u32, pid: u32) -> Result<Self, Sessionless> {
        let found = atomos_peer::judged_session_process(uid, pid, &places.peer, KIND)
            .map_err(Sessionless)?;
        Ok(Self { id: found.id, uid })
    }

    /// Its ID.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The person's user.
    #[must_use]
    pub fn uid(&self) -> u32 {
        self.uid
    }

    /// Whether the subject `pid` is of this session, as polkitd places it.
    ///
    /// # Errors
    ///
    /// [`Foreign`] for a subject not named, not placed, or placed
    /// elsewhere.
    pub fn judge(&self, places: &Places, pid: Option<u32>) -> Result<(), Foreign> {
        let pid = pid.ok_or(Foreign::Unnamed)?;
        let path = places.processes.join(pid.to_string()).join("cgroup");
        let text =
            std::fs::read_to_string(&path).map_err(|source| Foreign::Unreadable { pid, source })?;
        let group = unit::group(&text).map_err(|source| Foreign::Unplaced { pid, source })?;
        // In a session's scope, the process is that session's; in its
        // person's manager, the display session's (sd_uid_get_display(3)):
        // atomos-peer's one placement, as polkitd makes it.
        let session = atomos_peer::admission::placed_session(&group, self.uid, &places.peer.users)
            .map_err(|unplaced| match unplaced {
                Unplaced::Unit(source) => Foreign::Unitless { pid, source },
                Unplaced::Record(source) => Foreign::Unrecorded { pid, source },
            })?;
        if session.as_deref() == Some(self.id.as_str()) {
            Ok(())
        } else {
            Err(Foreign::Elsewhere { pid })
        }
    }
}
