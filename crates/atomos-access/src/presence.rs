// SPDX-License-Identifier: Apache-2.0

//! Whether the person is present to be asked (permissionseverywhere
//! section 6): one function over facts its caller read, each from a source
//! the requester cannot write -- logind's records through sd-login, the
//! compositor's own state, the kernel's process identities -- and never
//! from a hint the session's owner may set (`LockedHint`, `IdleHint`, an
//! `XDG_SESSION_*` variable).
//!
//! A question is put to a person only where all five clauses hold:
//!
//! 1. the requester's person has an **active, local, seated session of
//!    class `user`**, which no SSH login is: logind's `Remote` is false for
//!    an SSH login from the machine itself, so the session's PAM service
//!    tells it ([`SSH`]);
//! 2. that session is **unlocked and shown, as the compositor says**, and
//!    no remote-input session drives it;
//! 3. the requester is **in the person's foreground**: the client whose
//!    surface holds the keyboard focus, by its process's identity (the
//!    compositor's connection's pidfd), or a command in the foreground
//!    process group of the focused Console tab's terminal (the `terminal:`
//!    rule). A background unit, a timer's service, a process without a
//!    window is none of these, and is never asked;
//! 4. the question is put in the protected dialog, **never on the
//!    requester's own terminal or standard input**, which the requester
//!    can answer itself;
//! 5. **the protected dialog is there**, started and intact.
//!
//! Every fact is an `Option`: one the caller could not read is `None`, and
//! is never presence ([`Absence::Unknown`]). Presence is a [`Present`]
//! value only [`presence`] makes, which [`crate::verdict::Verdict::ask`]
//! takes: no question is asked without it.

/// logind's word for the PAM service of an SSH login (`SERVICE=sshd`):
/// such a session is never present, wherever it comes from.
pub const SSH: &str = "sshd";

/// The class of a person's own session, logind's `CLASS=user`.
pub const USER: &str = "user";

/// The requester's session, as logind's record of it says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Session<'a> {
    /// The user it is of.
    pub uid: u32,
    /// Its class, `CLASS=`.
    pub class: &'a str,
    /// The PAM service it was opened through, `SERVICE=`.
    pub service: &'a str,
    /// Whether logind says it is remote, `REMOTE=`.
    pub remote: bool,
    /// Whether it is at a seat, `SEAT=`.
    pub seated: bool,
    /// Whether it is the active one of its seat, `ACTIVE=`.
    pub active: bool,
}

/// The session's screen, as the compositor says: its own state, never a
/// hint the session's owner may set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Screen {
    /// Whether the compositor's lock is up.
    pub locked: bool,
    /// Whether another session is shown in its place.
    pub switched_away: bool,
    /// Whether a remote-input session -- screen sharing with input --
    /// drives it.
    pub remote_input: bool,
}

/// What holds the keyboard focus, as the compositor says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus<P> {
    /// A client's surface: the identity of the client's process, by the
    /// pidfd of its connection.
    Client(P),
    /// A Console tab: its terminal's session and its foreground process
    /// group (`tcgetpgrp(3)` on the master the Console holds).
    Terminal {
        /// The session the terminal is the controlling terminal of.
        session: u32,
        /// Its foreground process group.
        group: u32,
    },
}

/// The process that asks, as the kernel names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Requester<P> {
    /// Its identity, as the caller names a process.
    pub process: P,
    /// Its user.
    pub uid: u32,
    /// Its session, `getsid(2)`.
    pub session: u32,
    /// Its process group, `getpgid(2)`.
    pub group: u32,
}

/// Where the question would be put.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    /// The protected dialog (decision 0297 point 1).
    Dialog,
    /// The requester's own terminal or standard input.
    Requester,
}

/// What a caller hands in: each fact it read, `None` for one it could not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts<'a, P> {
    /// The process that asks.
    pub requester: Requester<P>,
    /// Its person's session on the seat.
    pub session: Option<Session<'a>>,
    /// The session's screen.
    pub screen: Option<Screen>,
    /// What holds the keyboard focus.
    pub focus: Option<Focus<P>>,
    /// Where the question would be put.
    pub channel: Option<Channel>,
    /// Whether the protected dialog is there, started and intact.
    pub dialog: Option<bool>,
}

/// A fact of the five clauses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fact {
    /// The session, clause 1.
    Session,
    /// The screen, clause 2.
    Screen,
    /// The focus, clause 3.
    Focus,
    /// The channel, clause 4.
    Channel,
    /// The dialog, clause 5.
    Dialog,
}

impl Fact {
    /// The word for it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Screen => "screen",
            Self::Focus => "focus",
            Self::Channel => "channel",
            Self::Dialog => "dialog",
        }
    }
}

atomos_error::error! {
    /// Why the person is not present to be asked: the first clause that does
    /// not hold, in the clauses' order.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Absence {
        /// A fact the caller could not read.
        #[error("the {} is not known", .0.word())]
        Unknown(Fact),
        /// The session is another user's.
        #[error("the session is another user's")]
        Stranger,
        /// The session is no person's own: a greeter's, a manager's, a
        /// background one.
        #[error("the session is of class {0:?}, not a person's own")]
        Class(String),
        /// The session is an SSH login.
        #[error("the session is an SSH login")]
        Ssh,
        /// logind says the session is remote.
        #[error("the session is remote")]
        Remote,
        /// The session is at no seat.
        #[error("the session is at no seat")]
        Unseated,
        /// The session is not the active one of its seat.
        #[error("the session is not the active one of its seat")]
        Inactive,
        /// The compositor's lock is up.
        #[error("the screen is locked")]
        Locked,
        /// Another session is shown.
        #[error("another session is shown")]
        SwitchedAway,
        /// A remote-input session drives the screen.
        #[error("a remote-input session drives the screen")]
        RemoteInput,
        /// The requester is not in the person's foreground.
        #[error("the requester is not in the foreground")]
        Background,
        /// The question would be put on the requester's own input.
        #[error("the question would be put on the requester's own input")]
        OwnInput,
        /// The protected dialog is not there.
        #[error("the protected dialog is not there")]
        NoDialog,
    }
}

/// The proof that the person was present when [`presence`] was asked: the
/// one value a question is asked with
/// ([`crate::verdict::Verdict::ask`]). Only [`presence`] makes one, and
/// it is neither copied nor cloned: each question is asked on a judgement
/// of its own, and the dialog asks again when the answer comes.
#[derive(Debug, PartialEq, Eq)]
pub struct Present {
    /// Nothing outside this module makes one.
    _judged: (),
}

/// Whether the person is present to be asked, by `facts`: [`Present`]
/// where all five clauses hold, else the first that does not.
///
/// # Errors
///
/// [`Absence`]: a fact not known, or the clause it fails.
pub fn presence<P: Eq>(facts: &Facts<'_, P>) -> Result<Present, Absence> {
    let requester = &facts.requester;
    let session = facts.session.ok_or(Absence::Unknown(Fact::Session))?;
    let screen = facts.screen.ok_or(Absence::Unknown(Fact::Screen))?;
    let focus = facts.focus.as_ref().ok_or(Absence::Unknown(Fact::Focus))?;
    let channel = facts.channel.ok_or(Absence::Unknown(Fact::Channel))?;
    let dialog = facts.dialog.ok_or(Absence::Unknown(Fact::Dialog))?;
    // 1. An active, local, seated session of the person's own.
    if session.uid != requester.uid {
        return Err(Absence::Stranger);
    }
    if session.class != USER {
        return Err(Absence::Class(abridged(session.class)));
    }
    if session.service == SSH {
        return Err(Absence::Ssh);
    }
    if session.remote {
        return Err(Absence::Remote);
    }
    if !session.seated {
        return Err(Absence::Unseated);
    }
    if !session.active {
        return Err(Absence::Inactive);
    }
    // 2. Unlocked and shown, as the compositor says.
    if screen.locked {
        return Err(Absence::Locked);
    }
    if screen.switched_away {
        return Err(Absence::SwitchedAway);
    }
    if screen.remote_input {
        return Err(Absence::RemoteInput);
    }
    // 3. The requester in the foreground.
    let foreground = match focus {
        Focus::Client(client) => *client == requester.process,
        Focus::Terminal { session, group } => {
            *session == requester.session && *group == requester.group
        }
    };
    if !foreground {
        return Err(Absence::Background);
    }
    // 4. Not the requester's own input.
    if channel == Channel::Requester {
        return Err(Absence::OwnInput);
    }
    // 5. The dialog there.
    if !dialog {
        return Err(Absence::NoDialog);
    }
    Ok(Present { _judged: () })
}

/// The most characters of what logind wrote an absence repeats.
const ABRIDGED: usize = 32;

/// `text`'s first [`ABRIDGED`] characters.
fn abridged(text: &str) -> String {
    text.chars().take(ABRIDGED).collect()
}
