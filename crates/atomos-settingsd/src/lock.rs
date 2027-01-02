// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether the session is locked, as the compositor says it (the
//! coordinator's ruling r144-2, D-20261230-1224-2): the compositor's own
//! lock state, the one producer of "locked", read over its interface
//! `de.ts13.atomos.Compositor.Lock` on the session's bus -- `Locked()` at
//! the start and at each change of the name's holder, the signal
//! `Changed(b)` between.
//!
//! **Never logind's `LockedHint`.** systemd lets the session's owner set
//! the hint without polkit, so any process of the person could say the
//! screen locked at an unlocked machine -- no idle lock, no lid lock would
//! ever lock it -- or unlocked at a locked one, and Bluetooth would pair.
//!
//! **The holder is judged, not the name.** Any process of the person may
//! own a name on the person's bus. The daemon heeds the unique name that
//! holds `de.ts13.atomos.Compositor` only where the bus's word of its
//! process -- its pidfd, `GetConnectionCredentials`' `ProcessFD` -- is the
//! leader of the person's desktop session, the session the daemon acts
//! for: `atomos_peer`'s judgment of a session's process, its role
//! `Leader`, as the login daemon judges the compositor
//! (`Rule::Session(DESKTOP_SESSION, Role::Leader)`). The leader is the
//! system unit's main process that opened the session, in the session's
//! scope, which is not delegated: no process of the person can be it.
//! Never a member of the scope (the compositor's own children), a unit of
//! the person's own service manager, whose groups the person writes, or
//! the uid alone. Only the judged holder's answers and signals count
//! ([`atomos_dbus::owner`]: only the owner speaks as the name).
//!
//! **Not known is said, and is no lock.** Where nobody holds the name, or
//! its holder is refused, or does not answer, the lock is not known: the
//! daemon says why, holds Bluetooth as locked -- nothing pairs while it
//! cannot say nobody may -- and runs the idle lock and the lid lock as for
//! an unlocked session, which locks one that is locked already no further.

use std::time::Duration;

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::matching::{self, MatchRule};
use atomos_dbus::message::{self, Kind, Message};
use atomos_dbus::names::BusName;
use atomos_dbus::owner::{Followed, Heard};
use atomos_dbus::value::Value;
use atomos_namespace::ReverseDomainName;
use atomos_peer::{PersonService, Refusal, Roots, Rule, SessionKind};

/// The compositor's name on the session's bus.
pub const COMPOSITOR: ReverseDomainName = atomos_namespace::name!("Compositor");

/// The compositor's object.
pub const PATH: &str = atomos_namespace::reverse_domain_path!("Compositor");

/// The compositor's interface of its lock.
pub const INTERFACE: ReverseDomainName = atomos_namespace::name!("Compositor", "Lock");

/// The method that says whether the session is locked.
pub const LOCKED: &str = "Locked";

/// The signal of each change of the lock.
pub const CHANGED: &str = "Changed";

/// A person's desktop sessions, as the desktop module's session unit opens
/// them (its PAM service) and the login daemon judges them.
pub const DESKTOP_SESSION: SessionKind<'static> = SessionKind {
    class: "user",
    service: "atomos-desktop",
};

atomos_error::error! {
    /// Why the lock is not known.
    #[derive(Debug)]
    pub enum Unknown {
        /// Nobody holds the compositor's name.
        #[error("nobody holds {COMPOSITOR} on the session's bus")]
        Absent,
        /// The bus did not say who holds it, or its holder did not answer.
        #[error("the session's bus did not answer")]
        Bus(#[source] connection::Error),
        /// A message could not be made or read.
        #[error("a message could not be made or read")]
        Message(#[from] message::Error),
        /// Its holder is not of the session's person: atomos-peer's bound of a
        /// person's own service refused it.
        #[error("its holder is not of the session's person")]
        Stranger(#[source] Refusal),
        /// Its holder is no process of a desktop session of the person's.
        #[error("its holder is no process of the person's desktop session")]
        Sessionless(#[source] atomos_peer::Refusal),
        /// Its holder is a process of another desktop session.
        #[error("its holder is a process of the session {0}, not of the session {1}")]
        OtherSession(String, String),
        /// Its holder is a process of the session, but not its leader.
        #[error("its holder is a process of the session, not its leader")]
        NotLeader,
        /// Its holder's word is no boolean.
        #[error("its holder said no boolean")]
        Garbled,
        /// Messages were let go on the session's bus while a call waited: its
        /// word of the lock may have been among them, and the last one heard
        /// is none until the holder is asked again ([`Lock::asked_again`]).
        #[error("{0} messages on the session's bus were let go while a call waited")]
        LetGo(u64),
    }
}

/// Where the holder is judged: the files of the processes and sessions,
/// the daemon's own user, and the session it acts for.
#[derive(Debug, Clone)]
pub struct Place {
    /// The control groups and logind's records, as `atomos_peer` reads
    /// them.
    pub roots: Roots,
    /// The user the daemon runs as: the session's person.
    pub uid: u32,
    /// The ID of the session the daemon acts for.
    pub session: String,
}

/// The compositor's name followed, and the holder judged to speak for the
/// lock.
#[derive(Debug)]
pub struct Lock {
    followed: Followed,
    judged: Option<BusName>,
    place: Place,
}

impl Lock {
    /// The lock followed on `connection` at `place`, each call waited for
    /// `within`: the bus asked to send the lock's changes and the name's,
    /// then the holder judged and asked. The lock as the holder says it, or
    /// why it is not known.
    ///
    /// # Errors
    ///
    /// What failed on the connection while the name was followed.
    pub fn follow(
        connection: &mut Connection,
        place: Place,
        within: Duration,
    ) -> Result<(Self, Result<bool, Unknown>), connection::Error> {
        connection.add_match(&changes().map_err(connection::Error::Rule)?, within)?;
        let followed = Followed::follow(connection, COMPOSITOR.word(), within)?;
        let mut lock = Self {
            followed,
            judged: None,
            place,
        };
        let known = lock.judged_again(connection, within);
        Ok((lock, known))
    }

    /// The unique name heeded for the lock, where its holder was judged.
    #[must_use]
    pub const fn holder(&self) -> Option<&BusName> {
        self.judged.as_ref()
    }

    /// What `message`, the next `connection` handed on, says of the lock:
    /// a change the judged holder signalled, or the holder's judgment and
    /// answer where the name changed hands; nothing for anything else. The
    /// follower hears every message, in order.
    pub fn heard(
        &mut self,
        connection: &mut Connection,
        message: &Message,
        within: Duration,
    ) -> Option<Result<bool, Unknown>> {
        match self.followed.heard(message) {
            Heard::Owner(_) => Some(self.judged_again(connection, within)),
            Heard::FromOwner if self.judged.is_some() && changed(message) => Some(said(message)),
            Heard::FromOwner | Heard::Other => None,
        }
    }

    /// The name's holder asked of the bus again, judged anew and asked its
    /// word: where messages were let go on `connection` while a call
    /// waited, the holder's change or its word of the lock may have been
    /// among them, and the last word heard is no word of it. None heeded
    /// until it is.
    ///
    /// # Errors
    ///
    /// [`Unknown`] for the reason the lock is not known: the bus or the
    /// holder did not answer, or the holder may not speak for it.
    pub fn asked_again(
        &mut self,
        connection: &mut Connection,
        within: Duration,
    ) -> Result<bool, Unknown> {
        self.judged = None;
        self.followed
            .ask_again(connection, within)
            .map_err(Unknown::Bus)?;
        self.judged_again(connection, within)
    }

    /// The holder judged anew and asked: none heeded until it is.
    fn judged_again(
        &mut self,
        connection: &mut Connection,
        within: Duration,
    ) -> Result<bool, Unknown> {
        self.judged = None;
        let holder = self.followed.owner().cloned().ok_or(Unknown::Absent)?;
        let credentials = connection
            .credentials(holder.as_ref(), within)
            .map_err(Unknown::Bus)?;
        judged(&credentials.process, credentials.uid, &self.place)?;
        let asked = Message::method_call(PATH, LOCKED)?
            .with_interface(INTERFACE)?
            .with_destination(holder.as_ref())?;
        let answer = connection.call(&asked, within).map_err(Unknown::Bus)?;
        let locked = said(&answer)?;
        self.judged = Some(holder);
        Ok(locked)
    }
}

/// Whether the process `pidfd` names, running as `uid`, may speak for the
/// lock of the session at `place`: the leader of that desktop session of
/// the daemon's own person.
///
/// # Errors
///
/// [`Unknown`] for the reason it may not.
pub fn judged(pidfd: &impl std::os::fd::AsFd, uid: u32, place: &Place) -> Result<(), Unknown> {
    // The person's bound, as every service of a person's states it; the
    // session and its leader are judged after it.
    PersonService::new(place.uid, &[Rule::AnyUser])
        .admitted_pidfd(pidfd, uid, &place.roots)
        .map_err(Unknown::Stranger)?;
    let in_session = atomos_peer::judged_session_pidfd(pidfd, uid, &place.roots, DESKTOP_SESSION)
        .map_err(Unknown::Sessionless)?;
    if in_session.id != place.session {
        return Err(Unknown::OtherSession(in_session.id, place.session.clone()));
    }
    if !in_session.leader {
        return Err(Unknown::NotLeader);
    }
    Ok(())
}

/// The rule that has the bus send the lock's changes, whoever sends them:
/// the follower tells the holder's from a stranger's.
///
/// # Errors
///
/// None for the names here, which are the interface's own.
pub fn changes() -> Result<MatchRule, matching::Error> {
    MatchRule::new()
        .kind(Kind::Signal)
        .interface(INTERFACE.word())?
        .member(CHANGED)?
        .path(PATH)
}

/// Whether `message` is the lock's signal of a change.
#[must_use]
pub fn changed(message: &Message) -> bool {
    message.kind() == Kind::Signal
        && message.interface().is_some_and(|name| *name == INTERFACE)
        && message.member().is_some_and(|member| *member == CHANGED)
        && message.path().is_some_and(|path| *path == PATH)
}

/// The lock `message` says, its first value.
///
/// # Errors
///
/// [`Unknown::Garbled`] where it says no boolean.
fn said(message: &Message) -> Result<bool, Unknown> {
    message
        .body()?
        .first()
        .and_then(Value::boolean)
        .ok_or(Unknown::Garbled)
}

#[cfg(test)]
mod tests {
    use atomos_dbus::message::Message;
    use atomos_dbus::value::Value;
    use atomos_namespace::ReverseDomainName;
    use atomos_peer::{Refusal, Roots};

    use super::{CHANGED, COMPOSITOR, INTERFACE, PATH, Place, Unknown, changed, judged, said};

    /// A signal of `member` of `interface` at `path`, saying `body`.
    fn signal(path: &str, interface: ReverseDomainName, member: &str, body: Vec<Value>) -> Message {
        Message::signal(path, interface, member)
            .and_then(|signal| signal.with_body(body))
            .expect("a signal")
    }

    /// Verifies: REQ-LOGIN-191. Technique: partition (the lock's signal;
    /// another member, interface, object; a method call). Oracle: the
    /// compositor's interface (`de.ts13.atomos.Compositor.xml`).
    ///
    /// Breaker: a test of the member alone takes another interface's
    /// `Changed`.
    #[test]
    fn the_lock_s_signal_alone_is_a_change_of_it() {
        assert!(changed(&signal(
            PATH,
            INTERFACE,
            CHANGED,
            vec![true.into()]
        )));
        assert!(!changed(&signal(
            PATH,
            INTERFACE,
            "Locked",
            vec![true.into()]
        )));
        assert!(!changed(&signal(
            PATH,
            COMPOSITOR,
            CHANGED,
            vec![true.into()]
        )));
        assert!(!changed(&signal(
            "/elsewhere",
            INTERFACE,
            CHANGED,
            vec![true.into()]
        )));
        let call = Message::method_call(PATH, CHANGED)
            .and_then(|call| call.with_interface(INTERFACE))
            .expect("a call");
        assert!(!changed(&call));
    }

    /// Verifies: REQ-LOGIN-191. Technique: partition (true, false, no
    /// boolean, nothing). Oracle: the interface's signature `b`.
    ///
    /// Breaker: a missing value taken as unlocked passes the last case.
    #[test]
    fn the_lock_said_is_the_first_value_and_no_boolean_is_none() {
        assert!(said(&signal(PATH, INTERFACE, CHANGED, vec![true.into()])).expect("said"));
        assert!(!said(&signal(PATH, INTERFACE, CHANGED, vec![false.into()])).expect("said"));
        assert!(matches!(
            said(&signal(PATH, INTERFACE, CHANGED, vec![Value::Uint32(1)])),
            Err(Unknown::Garbled)
        ));
        assert!(matches!(
            said(&signal(PATH, INTERFACE, CHANGED, Vec::new())),
            Err(Unknown::Garbled)
        ));
    }

    /// Verifies: REQ-LOGIN-191. Technique: error guessing (another user's
    /// process). Oracle: the module's rule -- the holder runs as the
    /// session's person; the stranger is refused before its files are read.
    ///
    /// Breaker: a judgment by the session alone reads the files first, which
    /// are not there.
    #[test]
    fn a_holder_of_another_user_is_refused_before_anything_is_read() {
        let pidfd = atomos_syscall::process::pidfd_open(
            atomos_syscall::process::getpid().expect("this process's ID"),
            atomos_syscall::process::PidfdFlags::empty(),
        )
        .expect("this process's pidfd");
        let place = Place {
            roots: Roots {
                groups: "/nonexistent/groups".into(),
                users: "/nonexistent/users".into(),
                sessions: "/nonexistent/sessions".into(),
            },
            uid: 1000,
            session: "c1".to_owned(),
        };
        assert!(matches!(
            judged(&pidfd, 1001, &place),
            Err(Unknown::Stranger(Refusal::Unserved { .. }))
        ));
    }

    /// Verifies: REQ-LOGIN-191. Technique: partition (the leader of the
    /// session the daemon acts for; the leader of another desktop session
    /// of the person's). Oracle: the module's rule -- the holder leads the
    /// session the daemon acts for.
    ///
    /// Breaker: a judgment of the session's kind alone, which takes the
    /// other session's leader.
    #[test]
    fn the_leader_of_another_session_of_the_person_s_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let uid = atomos_testkit::peers::own_uid();
        let pid = std::process::id();
        let written =
            atomos_testkit::peers::written(directory.path(), (uid, 0), &[], Some("active"));
        atomos_testkit::peers::session(
            &written,
            "c2",
            uid,
            &format!("CLASS=user\nSERVICE=atomos-desktop\nLEADER={pid}\nSTATE=active\n"),
            &[pid],
        );
        let pidfd = atomos_syscall::process::pidfd_open(
            atomos_syscall::process::getpid().expect("this process's ID"),
            atomos_syscall::process::PidfdFlags::empty(),
        )
        .expect("this process's pidfd");
        let place = |session: &str| Place {
            roots: Roots {
                groups: written.groups.clone(),
                users: written.users.clone(),
                sessions: written.sessions.clone(),
            },
            uid,
            session: session.to_owned(),
        };
        assert!(matches!(
            judged(&pidfd, uid, &place("c1")),
            Err(Unknown::OtherSession(found, wanted)) if found == "c2" && wanted == "c1"
        ));
        assert!(judged(&pidfd, uid, &place("c2")).is_ok());
    }
}
