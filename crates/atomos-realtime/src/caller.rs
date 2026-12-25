// SPDX-License-Identifier: Apache-2.0

//! Who may ask, judged by the caller's pidfd as the bus hands it over and
//! never by a number the caller says (R22.35, decision 0216): two callers,
//! each of the person at a seat's screen, and nobody else.
//!
//! - **The compositor** of the session in the foreground of a seat: the
//!   leader of a logind session of class `user` opened through the PAM
//!   service `atomos-desktop` -- the desktop session's unit's main process
//!   -- and that session the one the seat shows (`SEAT=`, `ACTIVE=1`). Its
//!   KMS thread commits the frames (R22.47).
//!   It is granted priority 1 at most ([`COMPOSITOR_PRIORITY`], R22.47):
//!   a frame waits on no sound.
//! - **The sound server** of that person: a process of `pipewire.service`
//!   or of `pipewire-pulse.service` -- PipeWire, and its server of
//!   PulseAudio's protocol, whose data threads carry the sound of every
//!   PulseAudio program -- in `session.slice` of the person's own service
//!   manager, the person having a session in the foreground of a seat
//!   (`ACTIVE_SEATS=`). Its data threads move the sound (M22.150), at up to
//!   [`crate::grant::MOST_PRIORITY`]. WirePlumber, which asks as well,
//!   decides where sound goes and moves none: it is refused.
//!
//! A login over SSH is at no seat, and neither its processes nor its
//! person's sound server, if that person is at no screen, are granted. The
//! sound server's unit is a hurdle within its person's processes, not a
//! boundary (atomos-peer, "What it holds"): any process of the person may
//! move itself into its group, and pass as it. What it gains is what the
//! person's sound server is given, bounded alike; the boundary is the
//! person at the screen.

use std::os::fd::AsFd;

use atomos_peer::{Refusal as Judged, Roots, SessionKind, UserUnit};

/// The desktop's sessions, as the desktop module's session unit opens them
/// (its PAM service) and the login daemon judges them.
pub const DESKTOP_SESSION: SessionKind<'static> = SessionKind {
    class: "user",
    service: "atomos-desktop",
};

/// The sound server, PipeWire's own unit as Debian installs it.
pub const SOUND_SERVER: UserUnit<'static> = UserUnit {
    slice: "session.slice",
    name: "pipewire.service",
};

/// PipeWire's server of PulseAudio's protocol, its unit as Debian installs
/// it.
pub const PULSE_SERVER: UserUnit<'static> = UserUnit {
    slice: "session.slice",
    name: "pipewire-pulse.service",
};

/// The highest priority the compositor is granted: its KMS thread's,
/// R22.47's.
pub const COMPOSITOR_PRIORITY: u32 = 1;

/// Who asks, one that may.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asker {
    /// The compositor of the session in the foreground of its seat.
    Compositor {
        /// The session's ID.
        session: String,
    },
    /// The sound server of a person at a seat's screen.
    SoundServer,
}

impl Asker {
    /// What it is, for the journal.
    #[must_use]
    pub fn who(&self) -> String {
        match self {
            Self::Compositor { session } => format!("the compositor of session {session}"),
            Self::SoundServer => "the sound server".to_owned(),
        }
    }

    /// What it is, as a word a reader of the journal matches:
    /// `compositor` or `sound-server`.
    #[must_use]
    pub const fn word(&self) -> &'static str {
        match self {
            Self::Compositor { .. } => "compositor",
            Self::SoundServer => "sound-server",
        }
    }

    /// The highest priority it is granted.
    #[must_use]
    pub const fn most_priority(&self) -> u32 {
        match self {
            Self::Compositor { .. } => COMPOSITOR_PRIORITY,
            Self::SoundServer => crate::grant::MOST_PRIORITY,
        }
    }
}

/// Why a caller may not ask.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    /// A process of the desktop's session that is not its leader.
    #[error("process {process} is not the leader of session {session}, its compositor")]
    NotLeader {
        /// The process.
        process: u32,
        /// The session.
        session: String,
    },
    /// The compositor of a session not in the foreground of a seat.
    #[error("session {session} is not in the foreground of a seat")]
    Behind {
        /// The session.
        session: String,
    },
    /// The sound server of a person at no seat's screen.
    #[error("user {uid} is at no seat's screen")]
    Unseated {
        /// The person's user.
        uid: u32,
    },
    /// Anybody else.
    #[error(
        "process {process} of user {uid} is neither the compositor of a session at a seat's \
         screen nor that person's sound server"
    )]
    Neither {
        /// The process.
        process: u32,
        /// Its user.
        uid: u32,
    },
    /// What says who the caller is could not be read, or the caller ended
    /// while it was judged.
    #[error("who the caller is could not be told")]
    Untold(#[source] Judged),
}

/// Who the caller `pidfd` names, process `process` running as `uid`, is,
/// as the files under `roots` say: the compositor or the sound server of
/// the person at a seat's screen.
///
/// # Errors
///
/// [`Refusal`] for anybody else, and where it cannot be told.
pub fn asker(pidfd: &impl AsFd, process: u32, uid: u32, roots: &Roots) -> Result<Asker, Refusal> {
    match atomos_peer::judged_session_pidfd(pidfd, uid, roots, &[DESKTOP_SESSION]) {
        Ok(found) if !found.leader => Err(Refusal::NotLeader {
            process,
            session: found.id,
        }),
        Ok(found) if !found.foreground => Err(Refusal::Behind { session: found.id }),
        Ok(found) => Ok(Asker::Compositor { session: found.id }),
        Err(Judged::Sessionless { .. }) => sound_server(pidfd, process, uid, roots),
        Err(other) => Err(Refusal::Untold(other)),
    }
}

/// [`asker`] for a process in no desktop session: the sound server, or
/// nobody that may ask.
fn sound_server(
    pidfd: &impl AsFd,
    process: u32,
    uid: u32,
    roots: &Roots,
) -> Result<Asker, Refusal> {
    let seated = atomos_peer::seated(uid, roots).map_err(Refusal::Untold)?;
    match atomos_peer::judged_pidfd(pidfd, uid, roots, &[SOUND_SERVER, PULSE_SERVER]) {
        Ok(_) if seated => Ok(Asker::SoundServer),
        Ok(_) => Err(Refusal::Unseated { uid }),
        Err(Judged::Outside { .. } | Judged::NotLoggedIn { .. }) => {
            Err(Refusal::Neither { process, uid })
        }
        Err(other) => Err(Refusal::Untold(other)),
    }
}
