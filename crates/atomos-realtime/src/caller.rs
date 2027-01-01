// SPDX-License-Identifier: Apache-2.0

//! Who may ask, judged by the caller's pidfd as the bus hands it over and
//! never by a number the caller says (R22.35, decision 0216): two callers,
//! each of the person at a seat's screen, and nobody else.
//!
//! - **The compositor** of the session in the foreground of a seat: the
//!   leader of a logind session of class `user` opened through the PAM
//!   service `atomos-desktop` -- the desktop session's unit's main process
//!   -- and that session in front of the machine: in the foreground of a
//!   seat, opened at the machine (atomos-peer's
//!   [`Rule::ActiveLocalSession`], the one judgment of the person in front,
//!   decision 0216 as amended 2026-12-23). Its KMS thread commits the
//!   frames (R22.47).
//!   It is granted priority 1 at most ([`COMPOSITOR_PRIORITY`], R22.47):
//!   a frame waits on no sound.
//! - **The sound server** of the person in front: a process of PipeWire's
//!   unit or of its server of PulseAudio's protocol -- PipeWire, and the
//!   server whose data threads carry the sound of every PulseAudio program
//!   -- each the person's instance of its session service, a unit of the
//!   system's manager run as the person directly in the person's session
//!   slice (`pipewire@<uid>.service`, `pipewire-pulse@<uid>.service` in
//!   `user-<uid>-session.slice`, the media module's), while a session of
//!   theirs, whichever, is in front of the machine: in the foreground of a
//!   seat, opened at the machine ([`Rule::ActiveLocalUser`]). A text
//!   console's counts as the desktop's: it is the same person at the same
//!   machine, and a sound server that asked while they were at the console
//!   would run without its priority once they return (decision 0253, as the
//!   coordinator ruled on 2026-12-28). Its data threads move the sound
//!   (M22.150), at up to
//!   [`crate::grant::MOST_PRIORITY`]. WirePlumber, which asks as well,
//!   decides where sound goes and moves none: it is refused.
//!
//! A login over SSH is at no seat, and neither its processes nor its
//! person's sound server, if that person is at no screen, are granted. The
//! sound server's group is root's, in a slice of root's: no process of the
//! person's can join it (cgroups(7): moving a process takes write access
//! to the target's `cgroup.procs`), so a process that passes as the sound
//! server is one the system's manager started as it.

use std::os::fd::AsFd;

use atomos_peer::unit::{PIPEWIRE, PIPEWIRE_PULSE};
use atomos_peer::{DESKTOP_SESSION, Refusal as Judged, Roots, Rule, SystemUnit};

/// The sound server: the person's instance of PipeWire's session service
/// in the person's session slice, by the one name of it the media module
/// writes its unit by ([`PIPEWIRE`]).
pub const SOUND_SERVER: SystemUnit<'static> = SystemUnit::Person(PIPEWIRE);

/// PipeWire's server of PulseAudio's protocol: the person's instance of
/// its session service in the person's session slice ([`PIPEWIRE_PULSE`]).
pub const PULSE_SERVER: SystemUnit<'static> = SystemUnit::Person(PIPEWIRE_PULSE);

/// The sound server's units, PipeWire's and its server of PulseAudio's
/// protocol.
pub const SOUND_SERVERS: [Rule<'static>; 2] = [
    Rule::SystemUnit(SOUND_SERVER),
    Rule::SystemUnit(PULSE_SERVER),
];

/// The process of the person in front of the machine: the one rule of
/// atomos-peer's that says it, the compositor's.
pub const IN_FRONT: [Rule<'static>; 1] = [Rule::ActiveLocalSession];

/// The person in front of the machine, whichever process of theirs asks:
/// the one rule of atomos-peer's that says it, the sound server's.
pub const PERSON_IN_FRONT: [Rule<'static>; 1] = [Rule::ActiveLocalUser];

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

atomos_error::error! {
    /// Why a caller may not ask.
    #[derive(Debug)]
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
}

/// Who the caller `pidfd` names, process `process` running as `uid`, is,
/// as the files under `roots` say: the compositor or the sound server of
/// the person at a seat's screen.
///
/// # Errors
///
/// [`Refusal`] for anybody else, and where it cannot be told.
pub fn asker(pidfd: &impl AsFd, process: u32, uid: u32, roots: &Roots) -> Result<Asker, Refusal> {
    match atomos_peer::judged_session_pidfd(pidfd, uid, roots, DESKTOP_SESSION) {
        Ok(found) if !found.leader => Err(Refusal::NotLeader {
            process,
            session: found.id,
        }),
        Ok(found) => {
            let behind = Refusal::Behind {
                session: found.id.clone(),
            };
            in_front(pidfd, uid, roots, &IN_FRONT, behind)
                .map(|()| Asker::Compositor { session: found.id })
        }
        Err(Judged::Sessionless { .. }) => sound_server(pidfd, process, uid, roots),
        Err(other) => Err(Refusal::Untold(other)),
    }
}

/// Whether the process `pidfd` names, running as `uid`, is admitted by
/// `rules` -- [`IN_FRONT`] or [`PERSON_IN_FRONT`]; `away` where not.
fn in_front(
    pidfd: &impl AsFd,
    uid: u32,
    roots: &Roots,
    rules: &[Rule<'_>],
    away: Refusal,
) -> Result<(), Refusal> {
    match atomos_peer::admitted_pidfd(pidfd, uid, roots, rules) {
        Ok(_) => Ok(()),
        Err(Judged::Unadmitted { .. }) => Err(away),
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
    match atomos_peer::admitted_pidfd(pidfd, uid, roots, &SOUND_SERVERS) {
        Ok(_) => in_front(
            pidfd,
            uid,
            roots,
            &PERSON_IN_FRONT,
            Refusal::Unseated { uid },
        )
        .map(|()| Asker::SoundServer),
        Err(Judged::Unadmitted { .. }) => Err(Refusal::Neither { process, uid }),
        Err(other) => Err(Refusal::Untold(other)),
    }
}
