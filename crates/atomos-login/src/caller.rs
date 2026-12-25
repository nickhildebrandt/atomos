// SPDX-License-Identifier: Apache-2.0

//! Who is at the other end of the socket, as the kernel and logind say it,
//! never as the caller says: the process by its pidfd and the user it ran
//! as, and the logind session it belongs to (atomos-peer, decision 0216).
//!
//! The greeter and a person's desktop are system units that open their
//! session through PAM (`PAMName=`, desktop-quality DQ-3). Their processes
//! do not stay in the unit's control group: `pam_systemd` moves the unit's
//! main process into the session's scope, and everything it starts -- the
//! compositor's role clients among them -- is born there (measurement 0042;
//! the DQ-3 spike). So a caller is judged by its session: of which class,
//! opened through which PAM service, whose, and whether the process is the
//! one that opened it.
//!
//! Three callers are answered. Two of them only as **their session's
//! leader** -- the unit's main process, the compositor:
//!
//! - **the greeter**: the leader of a session of class `greeter` opened
//!   through the PAM service `atomos-greeter`, running as the greeter's
//!   account;
//! - **a lock screen**: the leader of a session of class `user` opened
//!   through `atomos-desktop`, running as a person of this machine, who
//!   may authenticate that one person and nobody else.
//!
//! The third is **root**: a program of the machine's own that PAM runs for
//! the text console's `login`, polkit's helper and every other service of
//! Debian's (`atomos-login verify`, which `pam_exec` starts), so that every
//! way a person types their password at the machine goes through this
//! daemon -- one normal form, one list, one throttle (decision 0270). Root
//! may authenticate any person and start no session: the program that
//! asked opens its own. Root reads the passwords' hashes anyway; what it
//! gains here is nothing it lacks, and every guess it hands is counted.
//!
//! The roles themselves -- the greeter's window, the lock screen -- are
//! not the leader: the compositor connects, and hands the connection to
//! the role it starts (desktop-quality SE-17, as it hands each role its
//! own pre-connected Wayland socket). A process the session started on its
//! own -- the panel, an input method, an app -- is not the leader, and is
//! refused: none of them may spend the machine's guesses. No person's
//! process can become a session's leader: logind names it once, when the
//! session opens, and the pidfd names that one process, whatever reuses its
//! number.

use atomos_peer::{InSession, SessionKind};

use crate::people::Listed;

/// The greeter's account, a service user of its own (CONTRIBUTING §12b).
pub const GREETER_ACCOUNT: &str = "atomos-greeter";

/// The greeter's sessions.
pub const GREETER_SESSION: SessionKind<'static> = SessionKind {
    class: "greeter",
    service: "atomos-greeter",
};

/// A person's desktop sessions.
pub const DESKTOP_SESSION: SessionKind<'static> = SessionKind {
    class: "user",
    service: "atomos-desktop",
};

/// The sessions whose leaders are answered, in the order [`of`] reads
/// their index.
pub const SESSIONS: [SessionKind<'static>; 2] = [GREETER_SESSION, DESKTOP_SESSION];

/// The user whose processes are answered as [`Caller::Root`]: root's.
pub const ROOT: u32 = 0;

/// The session unit's template, whose instance is the person's account.
pub const SESSION_TEMPLATE: &str = "atomos-desktop@";

/// Who is calling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    /// The greeter.
    Greeter,
    /// A lock screen in the session of the account.
    Session {
        /// The person's account.
        account: String,
    },
    /// Root: PAM's own program for a service of the machine's -- the
    /// console's `login`, polkit's helper.
    Root,
    /// Anybody else.
    Other,
}

impl Caller {
    /// The caller's kind in a word, as the journal's `ATOMOS_CALLER` says
    /// it: `greeter`, `session` for a session's lock screen, `root` for a
    /// service of the machine's through PAM, `other`.
    #[must_use]
    pub const fn word(&self) -> &'static str {
        match self {
            Self::Greeter => "greeter",
            Self::Session { .. } => "session",
            Self::Root => "root",
            Self::Other => "other",
        }
    }

    /// Who the caller is, for the journal.
    #[must_use]
    pub fn who(&self) -> &'static str {
        match self {
            Self::Greeter => "the greeter",
            Self::Session { .. } => "a lock screen",
            Self::Root => "a service of the machine's, through PAM",
            Self::Other => "a caller of no kind answered",
        }
    }

    /// The caller's own account, as PAM is told who asks: the greeter's,
    /// the person's whose lock screen it is, or root's.
    #[must_use]
    pub fn account(&self) -> &str {
        match self {
            Self::Greeter => GREETER_ACCOUNT,
            Self::Session { account } => account,
            Self::Root => "root",
            Self::Other => "",
        }
    }
}

/// The session unit of `account`.
#[must_use]
pub fn session_unit(account: &str) -> String {
    format!("{SESSION_TEMPLATE}{account}.service")
}

/// The caller a process is, found `in` a session of one of [`SESSIONS`]
/// and running as `uid`, as `listed` names the greeter's account and the
/// persons who may log in: asked only of a session's leader of a kind
/// answered, so that no other process makes the daemon ask the user
/// database.
#[must_use]
pub fn of(found: &InSession, uid: u32, listed: &dyn Fn() -> Listed) -> Caller {
    if !found.leader {
        return Caller::Other;
    }
    match found.kind {
        0 if listed().greeter == Some(uid) => Caller::Greeter,
        1 => listed()
            .people
            .unwrap_or_default()
            .into_iter()
            .find(|person| person.uid == uid)
            .map_or(Caller::Other, |person| Caller::Session {
                account: person.person.account,
            }),
        _ => Caller::Other,
    }
}

#[cfg(test)]
mod tests {
    use atomos_peer::InSession;

    use super::{Caller, DESKTOP_SESSION, GREETER_SESSION, SESSIONS, of, session_unit};
    use crate::people::{Account, Listed};
    use crate::protocol::Person;

    /// alice, a person, listed; the greeter's account's uid `greeter`.
    fn people(greeter: Option<u32>) -> impl Fn() -> Listed {
        move || Listed {
            people: Some(vec![Account {
                person: Person {
                    account: "alice".to_owned(),
                    name: "Alice".to_owned(),
                },
                uid: 1000,
            }]),
            greeter,
        }
    }

    /// A listing the test holds is never asked.
    fn unasked() -> Listed {
        panic!("asked of the user database")
    }

    /// Found in a session of the kind `kind`, as its leader or not.
    fn found(kind: usize, leader: bool) -> InSession {
        InSession {
            kind,
            id: "c1".to_owned(),
            leader,
            foreground: true,
        }
    }

    /// Verifies: REQ-LOGIN-36. Technique: partition. Oracle: specification (the classes and
    /// PAM services the requirement names).
    #[test]
    fn each_caller_has_a_word_of_its_own_for_the_journal() {
        let words = [
            Caller::Greeter,
            Caller::Session {
                account: "alice".to_owned(),
            },
            Caller::Root,
            Caller::Other,
        ]
        .map(|caller| caller.word());
        assert_eq!(words, ["greeter", "session", "root", "other"]);
    }

    #[test]
    fn the_sessions_answered_are_the_greeter_s_and_the_desktop_s() {
        assert_eq!(SESSIONS, [GREETER_SESSION, DESKTOP_SESSION]);
        assert_eq!(
            (GREETER_SESSION.class, GREETER_SESSION.service),
            ("greeter", "atomos-greeter")
        );
        assert_eq!(
            (DESKTOP_SESSION.class, DESKTOP_SESSION.service),
            ("user", "atomos-desktop")
        );
    }

    /// Verifies: REQ-LOGIN-36. Technique: decision-table. Oracle: specification.
    #[test]
    fn the_greeter_is_its_account_leading_a_greeter_s_session() {
        assert_eq!(
            of(&found(0, true), 990, &people(Some(990))),
            Caller::Greeter
        );
        // Another account leading it, an image without the greeter's
        // account, and a process the leader started -- which asks nothing.
        assert_eq!(of(&found(0, true), 1000, &people(Some(990))), Caller::Other);
        assert_eq!(of(&found(0, true), 990, &people(None)), Caller::Other);
        assert_eq!(of(&found(0, false), 990, &unasked), Caller::Other);
        // A database that does not answer, the greeter's uid kept from its
        // last answer: the greeter still.
        let kept = || Listed {
            people: None,
            greeter: Some(990),
        };
        assert_eq!(of(&found(0, true), 990, &kept), Caller::Greeter);
    }

    /// Verifies: REQ-LOGIN-36. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_lock_screen_is_a_person_leading_a_desktop_session() {
        assert_eq!(
            of(&found(1, true), 1000, &people(Some(990))),
            Caller::Session {
                account: "alice".to_owned()
            }
        );
        // Somebody who is no person of this machine; a role, an input
        // method or an app the session started, which asks nothing; the
        // greeter's account.
        assert_eq!(of(&found(1, true), 1001, &people(Some(990))), Caller::Other);
        assert_eq!(of(&found(1, false), 1000, &unasked), Caller::Other);
        assert_eq!(of(&found(1, true), 990, &people(Some(990))), Caller::Other);
        // A kind of no index answered, which asks nothing.
        assert_eq!(of(&found(2, true), 1000, &unasked), Caller::Other);
        // A database that does not answer names no person.
        let unlisted = || Listed {
            people: None,
            greeter: Some(990),
        };
        assert_eq!(of(&found(1, true), 1000, &unlisted), Caller::Other);
    }

    /// Verifies: REQ-LOGIN-53. Technique: partition. Oracle: specification (the account
    /// PAM is told asks: root, the greeter's account or the person's).
    #[test]
    fn each_caller_is_said_as_what_it_is() {
        assert_eq!(Caller::Greeter.who(), "the greeter");
        let lock = Caller::Session {
            account: "alice".to_owned(),
        };
        assert_eq!(lock.who(), "a lock screen");
        assert_eq!(Caller::Other.who(), "a caller of no kind answered");
        assert_eq!(
            Caller::Root.who(),
            "a service of the machine's, through PAM"
        );
        assert_eq!(Caller::Greeter.account(), "atomos-greeter");
        assert_eq!(lock.account(), "alice");
        assert_eq!(Caller::Root.account(), "root");
        assert_eq!(Caller::Other.account(), "");
    }

    /// Verifies: REQ-LOGIN-40. Technique: partition. Oracle: specification.
    #[test]
    fn a_person_s_session_unit_is_the_template_s_instance() {
        assert_eq!(session_unit("alice"), "atomos-desktop@alice.service");
    }
}
