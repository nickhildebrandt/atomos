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
//!   refused by the kernel: `kernel.yama.ptrace_scope` is 1 on a machine
//!   with a desktop session (Q-577), under which a process traces only
//!   what it started, or what runs in a user namespace it holds
//!   `CAP_SYS_PTRACE` in, and PID 1 starts the login screen in the
//!   machine's user namespace, and it starts no program of its own.
//! - *A second greeter session on the seat* is never opened: the login
//!   screen's unit opens no session (no `PAMName=`); the greeter's session
//!   is its compositor's, the one unit with `PAMName=atomos-greeter`.
//!
//! What session leadership held beyond that -- the compositor deciding
//! which of its processes speaks for the greeter -- falls away: the
//! compositor no longer connects for anybody, and starts no program.

use atomos_peer::{DESKTOP_SESSION, Role, Rule, SystemUnit};

use crate::people::Listed;

/// The greeter's account, a service user of its own (CONTRIBUTING §12b).
pub const GREETER_ACCOUNT: &str = "atomos-greeter";

/// The user whose processes are answered as [`Caller::Root`]: root's.
pub const ROOT: u32 = 0;

/// The rule of [`rules`] that admits root's processes.
pub const ROOT_RULE: usize = 0;

/// The rule of [`rules`] that admits the login screen's unit.
pub const GREETER_RULE: usize = 1;

/// The rule of [`rules`] that admits the leader of a desktop session.
pub const DESKTOP_RULE: usize = 2;

/// Who the daemon answers, in the order [`of`] reads the verdict: the
/// processes of `root` -- [`ROOT`] but in a test --, the login screen's
/// unit `greeter` -- [`greeter_unit`] -- in its account's session slice,
/// and the leader of a person's desktop session (`atomos-peer`'s one
/// admission rule, decision 0216).
#[must_use]
pub fn rules(root: u32, greeter: &str) -> [Rule<'_>; 3] {
    [
        Rule::User(root),
        Rule::SystemUnit(SystemUnit::Own(greeter)),
        Rule::Session(DESKTOP_SESSION, Role::Leader),
    ]
}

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

    /// Who the caller is, as a word: the journal's field of it
    /// (`atomos_journal::message::login::CALLER`), which a reader matches.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            Self::Greeter => "greeter",
            Self::Session { .. } => "lock-screen",
            Self::Root => "root",
            Self::Other => "other",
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

/// The caller a process is, admitted by the rule of [`rules`] at `rule`
/// and running as `uid`, as `named` names the greeter's account and the
/// person `uid` is -- one record of the user database, asked only of a
/// process a rule other than root's admitted, so that no other process
/// makes the daemon ask the database to tell who it is (decision 0317); a
/// `Begin` asks it anew, root's too. The greeter's account is the greeter by its
/// unit alone, and never a lock screen, whatever session it leads and
/// whoever the persons are; where the database does not answer, nobody is
/// a lock screen.
#[must_use]
pub fn of(rule: usize, uid: u32, named: &dyn Fn(u32) -> Listed) -> Caller {
    match rule {
        ROOT_RULE => Caller::Root,
        GREETER_RULE if named(uid).greeter == Some(uid) => Caller::Greeter,
        DESKTOP_RULE => {
            let Listed { people, greeter } = named(uid);
            people
                .filter(|_| greeter != Some(uid))
                .unwrap_or_default()
                .into_iter()
                .find(|person| person.uid == uid)
                .map_or(Caller::Other, |person| Caller::Session {
                    account: person.person.account,
                })
        }
        _ => Caller::Other,
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use atomos_peer::{Role, Rule, SystemUnit};

    use super::{
        Caller, DESKTOP_RULE, DESKTOP_SESSION, GREETER_RULE, ROOT_RULE, greeter_unit, of, rules,
        session_unit,
    };
    use crate::people::{Account, Listed};
    use crate::protocol::Person;

    /// The database's listing: alice, and the greeter's account's uid
    /// `greeter`.
    fn people(greeter: Option<u32>) -> impl Fn(u32) -> Listed {
        move |_| Listed {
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

    /// The listing of [`people`], counting in `asked` how often it is
    /// asked: root, and a rule of no index, ask it never.
    fn counted(asked: &Cell<usize>) -> impl Fn(u32) -> Listed + '_ {
        move |uid| {
            asked.set(asked.get() + 1);
            people(Some(990))(uid)
        }
    }

    /// Verifies: REQ-PERM-168. Technique: partition. Oracle: specification.
    ///
    /// The login daemon's rules admit root, the login screen's unit and
    /// the desktop's leader, each answered as its own caller.
    #[test]
    fn the_callers_answered_are_root_the_login_screen_and_the_desktop_s_leader() {
        let screen = greeter_unit();
        assert_eq!(
            rules(0, &screen),
            [
                Rule::User(0),
                Rule::SystemUnit(SystemUnit::Own("atomos-greeter.service")),
                Rule::Session(DESKTOP_SESSION, Role::Leader),
            ]
        );
        assert_eq!(rules(7, &screen)[ROOT_RULE], Rule::User(7));
        let asked = Cell::new(0);
        assert_eq!(of(ROOT_RULE, 0, &counted(&asked)), Caller::Root);
        assert_eq!(asked.get(), 0);
        assert_eq!(
            (DESKTOP_SESSION.class, DESKTOP_SESSION.service),
            ("user", "atomos-desktop")
        );
    }

    /// Requirement: the greeter is answered by the unit the image runs the
    /// login screen in (block greeterunit). Technique: reference. Oracle:
    /// the login screen's program's name, `atomos-greeter`, and the unit
    /// named after it.
    #[test]
    fn the_greeter_s_unit_is_the_login_screen_s_program_s() {
        assert_eq!(greeter_unit(), "atomos-greeter.service");
        assert_eq!(
            greeter_unit(),
            format!("{}.service", atomos_programs::GREETER.name)
        );
    }

    #[test]
    fn the_greeter_is_its_account_in_the_login_screen_s_unit() {
        assert_eq!(of(GREETER_RULE, 990, &people(Some(990))), Caller::Greeter);
        // Another account in a unit of that name, and an image without the
        // greeter's account (another process of the account is no rule's:
        // rules()).
        assert_eq!(of(GREETER_RULE, 1000, &people(Some(990))), Caller::Other);
        assert_eq!(of(GREETER_RULE, 990, &people(None)), Caller::Other);
        // A database that does not answer, the greeter's uid kept from its
        // last answer: the greeter still.
        let kept = |_| Listed {
            people: None,
            greeter: Some(990),
        };
        assert_eq!(of(GREETER_RULE, 990, &kept), Caller::Greeter);
    }

    #[test]
    fn a_lock_screen_is_a_person_leading_a_desktop_session() {
        assert_eq!(
            of(DESKTOP_RULE, 1000, &people(Some(990))),
            Caller::Session {
                account: "alice".to_owned()
            }
        );
        // Somebody who is no person of this machine; the greeter's account,
        // even where the persons name its uid.
        assert_eq!(of(DESKTOP_RULE, 1001, &people(Some(990))), Caller::Other);
        assert_eq!(of(DESKTOP_RULE, 990, &people(Some(990))), Caller::Other);
        assert_eq!(of(DESKTOP_RULE, 1000, &people(Some(1000))), Caller::Other);
        // A rule of no index answered, which asks nothing; the desktop's
        // leader asks the database once.
        let asked = Cell::new(0);
        assert_eq!(of(3, 1000, &counted(&asked)), Caller::Other);
        assert_eq!(asked.get(), 0);
        assert_eq!(
            of(DESKTOP_RULE, 1000, &counted(&asked)),
            Caller::Session {
                account: "alice".to_owned()
            }
        );
        assert_eq!(asked.get(), 1);
        // A database that does not answer names no person.
        let unlisted = |_| Listed {
            people: None,
            greeter: Some(990),
        };
        assert_eq!(of(DESKTOP_RULE, 1000, &unlisted), Caller::Other);
    }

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
        assert_eq!(
            [&Caller::Greeter, &lock, &Caller::Root, &Caller::Other].map(Caller::word),
            ["greeter", "lock-screen", "root", "other"]
        );
    }

    #[test]
    fn a_person_s_session_unit_is_the_template_s_instance() {
        assert_eq!(session_unit("alice"), "atomos-desktop@alice.service");
    }
}
