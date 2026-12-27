// SPDX-License-Identifier: Apache-2.0

//! Who is at the other end of the socket, as the kernel, the control
//! groups and logind say it, never as the caller says: the process by its
//! pidfd and the user it ran as, and the unit or the logind session it
//! runs in (atomos-peer, decision 0216).
//!
//! Three callers are answered:
//!
//! - **the greeter** -- the login screen, `atomos-greeter` -- by its unit:
//!   a process of the system unit the image runs it in,
//!   [`greeter_unit`], directly in the greeter's account's session slice
//!   (`atomos_peer::unit::session_group`), running as the greeter's
//!   account ([`GREETER_ACCOUNT`]). It connects to the daemon itself, as
//!   every part of the desktop is a unit of the system's service manager
//!   and granted what its part may by its unit's name (block greeterunit;
//!   the coordinator's ruling of 2026-12-23 22:23, Q-652 answered);
//! - **a lock screen**, as its session's leader -- the person's
//!   compositor, the main process of a system unit that opened a session
//!   of class `user` through the PAM service `atomos-desktop`
//!   (desktop-quality DQ-3), running as a person of this machine, who may
//!   authenticate that one person and nobody else. `pam_systemd` moves the
//!   unit's main process into the session's scope, and everything it
//!   starts is born there (measurement 0042), so the leader is told from
//!   the rest of its session by logind's record alone. The lock role's own
//!   way to the daemon is its blocks' (lockclient1, loginforms);
//! - **root**: a program of the machine's own that PAM runs for the text
//!   console's `login`, polkit's helper and every other service of
//!   Debian's (`atomos-login verify`, which `pam_exec` starts), so that
//!   every way a person types their password at the machine goes through
//!   this daemon -- one normal form, one list, one throttle (decision
//!   0270). Root may authenticate any person and start no session: the
//!   program that asked opens its own. Root reads the passwords' hashes
//!   anyway; what it gains here is nothing it lacks, and every guess it
//!   hands is counted.
//!
//! **Why only the login screen is the greeter** -- what session
//! leadership held, held by the unit:
//!
//! - *Another process of the greeter's account* -- its compositor, a
//!   program a fault of the login screen's started, one of root's started
//!   as that account by hand -- runs in another group, and a system unit's
//!   group that delegates nothing, its `cgroup.procs` among it, is root's:
//!   no process of that account moves itself into the login screen's. The
//!   login screen starts no program of its own, so its group holds the
//!   login screen alone.
//! - *A unit of the same name elsewhere* -- in another account's session
//!   slice, in a person's own service manager, a transient one -- is in
//!   another group: the group read is the one path of the account the
//!   kernel names, never the caller's word. Only root makes or changes a
//!   system unit, and no image has a polkitd to let anybody else.
//! - *Another account* -- a person's process, an app -- is no greeter
//!   whatever unit it runs in: the user is the kernel's word.
//! - *A process that ended*, whose number another took, was never what was
//!   judged: the pidfd names the process that connected, and it is
//!   judged only where it is still there after.
//! - *A trace of the login screen* by another process of its account is
//!   refused by the kernel (`kernel.yama.ptrace_scope=2`), as before.
//! - *A second greeter session on the seat* is never opened: the login
//!   screen's unit opens no session (no `PAMName=`); the greeter's session
//!   is its compositor's, the one unit with `PAMName=atomos-greeter`.
//!
//! What session leadership held beyond that -- the compositor deciding
//! which of its processes speaks for the greeter -- falls away: the
//! compositor no longer connects for anybody, and starts no program.

use atomos_peer::{InSession, SessionKind};

use crate::people::Listed;

/// The greeter's account, a service user of its own (CONTRIBUTING §12b).
pub const GREETER_ACCOUNT: &str = "atomos-greeter";

/// A person's desktop sessions.
pub const DESKTOP_SESSION: SessionKind<'static> = SessionKind {
    class: "user",
    service: "atomos-desktop",
};

/// The sessions whose leaders are answered: a person's desktop's, whose
/// leader a lock screen speaks for.
pub const SESSIONS: [SessionKind<'static>; 1] = [DESKTOP_SESSION];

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

/// The unit the greeter, the login screen, runs in: its program's own,
/// directly in the greeter's account's session slice
/// (`atomos_peer::unit::session_program`, the one writer of the name the
/// image's unit is written by).
#[must_use]
pub fn greeter_unit() -> String {
    atomos_peer::unit::session_program(atomos_programs::GREETER.name)
}

/// The session unit of `account`.
#[must_use]
pub fn session_unit(account: &str) -> String {
    format!("{SESSION_TEMPLATE}{account}.service")
}

<<<<<<< HEAD
/// The caller a process is, found `in` a session of one of [`SESSIONS`]
/// and running as `uid`, as `listed` names the greeter's account and the
/// persons who may log in: asked only of a session's leader of a kind
/// answered, so that no other process makes the daemon ask the user
/// database.
||||||| 342d21d3e4d
/// The caller a process is, found `in` a session of one of [`SESSIONS`]
/// and running as `uid`: `greeter` is the greeter's account's uid, where
/// the image has the account, and `people` the persons who may log in.
=======
/// The caller a process is that `found` leads or is in a session of
/// [`SESSIONS`], running as `uid`, `people` the persons who may log in: a
/// lock screen where it is the session's leader and a person of this
/// machine, nobody otherwise.
>>>>>>> 6465ca1304e
#[must_use]
<<<<<<< HEAD
pub fn of(found: &InSession, uid: u32, listed: &dyn Fn() -> Listed) -> Caller {
    if !found.leader {
||||||| 342d21d3e4d
pub fn of(found: &InSession, uid: u32, greeter: Option<u32>, people: &[Account]) -> Caller {
    if !found.leader {
=======
pub fn of(found: &InSession, uid: u32, people: &[Account]) -> Caller {
    if !found.leader || found.kind != 0 {
>>>>>>> 6465ca1304e
        return Caller::Other;
    }
<<<<<<< HEAD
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
||||||| 342d21d3e4d
    match found.kind {
        0 if greeter == Some(uid) => Caller::Greeter,
        1 => people
            .iter()
            .find(|person| person.uid == uid)
            .map_or(Caller::Other, |person| Caller::Session {
                account: person.person.account.clone(),
            }),
        _ => Caller::Other,
    }
=======
    people
        .iter()
        .find(|person| person.uid == uid)
        .map_or(Caller::Other, |person| Caller::Session {
            account: person.person.account.clone(),
        })
>>>>>>> 6465ca1304e
}

#[cfg(test)]
mod tests {
    use atomos_peer::InSession;

<<<<<<< HEAD
    use super::{Caller, DESKTOP_SESSION, GREETER_SESSION, SESSIONS, of, session_unit};
    use crate::people::{Account, Listed};
||||||| 342d21d3e4d
    use super::{Caller, DESKTOP_SESSION, GREETER_SESSION, SESSIONS, of, session_unit};
    use crate::people::Account;
=======
    use super::{Caller, DESKTOP_SESSION, SESSIONS, greeter_unit, of, session_unit};
    use crate::people::Account;
>>>>>>> 6465ca1304e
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
    fn the_sessions_answered_are_the_desktop_s() {
        assert_eq!(SESSIONS, [DESKTOP_SESSION]);
        assert_eq!(
            (DESKTOP_SESSION.class, DESKTOP_SESSION.service),
            ("user", "atomos-desktop")
        );
    }

<<<<<<< HEAD
    /// Verifies: REQ-LOGIN-36. Technique: decision-table. Oracle: specification.
||||||| 342d21d3e4d
=======
    /// Requirement: the greeter is answered by the unit the image runs the
    /// login screen in (block greeterunit). Technique: reference. Oracle:
    /// the login screen's program's name, `atomos-greeter`, and the unit
    /// named after it.
>>>>>>> 6465ca1304e
    #[test]
    fn the_greeter_s_unit_is_the_login_screen_s_program_s() {
        assert_eq!(greeter_unit(), "atomos-greeter.service");
        assert_eq!(
<<<<<<< HEAD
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
||||||| 342d21d3e4d
            of(&found(0, true), 990, Some(990), &people()),
            Caller::Greeter
        );
        // Another account leading it, an image without the greeter's
        // account, and a process the leader started.
        assert_eq!(
            of(&found(0, true), 1000, Some(990), &people()),
            Caller::Other
        );
        assert_eq!(of(&found(0, true), 990, None, &people()), Caller::Other);
        assert_eq!(
            of(&found(0, false), 990, Some(990), &people()),
            Caller::Other
        );
=======
            greeter_unit(),
            format!("{}.service", atomos_programs::GREETER.name)
        );
>>>>>>> 6465ca1304e
    }

    /// Verifies: REQ-LOGIN-36. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_lock_screen_is_a_person_leading_a_desktop_session() {
        assert_eq!(
<<<<<<< HEAD
            of(&found(1, true), 1000, &people(Some(990))),
||||||| 342d21d3e4d
            of(&found(1, true), 1000, Some(990), &people()),
=======
            of(&found(0, true), 1000, &people()),
>>>>>>> 6465ca1304e
            Caller::Session {
                account: "alice".to_owned()
            }
        );
<<<<<<< HEAD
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
||||||| 342d21d3e4d
        // Somebody who is no person of this machine; a role, an input
        // method or an app the session started; the greeter's account.
        assert_eq!(
            of(&found(1, true), 1001, Some(990), &people()),
            Caller::Other
        );
        assert_eq!(
            of(&found(1, false), 1000, Some(990), &people()),
            Caller::Other
        );
        assert_eq!(
            of(&found(1, true), 990, Some(990), &people()),
            Caller::Other
        );
        // A kind of no index answered.
        assert_eq!(
            of(&found(2, true), 1000, Some(990), &people()),
            Caller::Other
        );
=======
        // Somebody who is no person of this machine; a part, an input
        // method or an app the session started.
        assert_eq!(of(&found(0, true), 1001, &people()), Caller::Other);
        assert_eq!(of(&found(0, false), 1000, &people()), Caller::Other);
        // A kind of no index answered.
        assert_eq!(of(&found(1, true), 1000, &people()), Caller::Other);
>>>>>>> 6465ca1304e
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
