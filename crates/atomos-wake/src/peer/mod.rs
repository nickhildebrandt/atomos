// SPDX-License-Identifier: Apache-2.0

//! Who may ask the broker (rulebook R22.35, decision 0138): the alarm
//! service of a person who is logged in, and nobody else.
//!
//! A connection is judged once, when it is accepted, before a byte of it is
//! read:
//!
//! 1. the kernel names the process at the other end by a pidfd
//!    (`SO_PEERPIDFD`), which names that process for as long as it is open,
//!    whatever reuses its number, and the user it ran as when it connected
//!    (`SO_PEERCRED`);
//! 2. logind says the person is logged in ([`logind`]);
//! 3. the process is one of the control group that is exactly the unit
//!    [`SERVICE`] in [`SLICE`] of that person's own service manager
//!    ([`group_of`]), as the group's `cgroup.procs` lists them
//!    ([`members`]) -- everyone's to read, so that the broker sees no
//!    other user's `/proc` (`ProtectProc=invisible` kept);
//! 4. the process is still there after all of that: its pidfd is not yet
//!    readable, as a pidfd is once its process ends. A process that ended
//!    while it was judged, whose number another may have taken, was never
//!    what was judged.
//!
//! **What it holds, and what it does not.** The boundary is the user: a
//! connection speaks for the user the kernel names, and the table holds one
//! wake per user, so that no person sets, moves or ends another's. Within
//! one user, the group is a hurdle, not a boundary. The person's service
//! manager is delegated its subtree (`Delegate=yes`), the person owns every
//! `cgroup.procs` in it, and any process of theirs may move itself into the
//! alarm service's group while that unit runs, and then pass. Nor does the
//! broker see a user unit's fragment and drop-ins, which the person's own
//! service manager and home hold: a unit of the same name the person wrote
//! passes too. What any of them gains is what the person may ask of the
//! service anyway: a wake at a time of their choosing, one at a time, at
//! most eight days ahead. Nothing a process of the same user can show the
//! broker is beyond that user's reach -- the user manager and its
//! `MainPID` are the person's too -- so no check tells the person's own
//! service from another process of theirs (decision 0138, "What it
//! costs").
//!
//! The files are read under [`Roots`], the control groups' file system and
//! logind's directory on a machine, a test's own directories in a test.

pub mod fdinfo;
pub mod logind;
pub mod members;

use std::path::{Path, PathBuf};

use logind::State;

/// The one unit the broker answers.
pub const SERVICE: &str = "atomos-clocks-alarms.service";

/// The slice of the person's service manager the unit runs in: the
/// desktop's infrastructure (rulebook R22.46).
pub const SLICE: &str = "session.slice";

/// Where the broker reads who asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roots {
    /// The control groups, `/sys/fs/cgroup` on a machine: a group's
    /// `cgroup.procs` under its path.
    pub groups: PathBuf,
    /// logind's records of the people, `/run/systemd/users`: `<uid>` under
    /// it.
    pub users: PathBuf,
}

impl Roots {
    /// The machine's own.
    #[must_use]
    pub fn machine() -> Self {
        Self {
            groups: PathBuf::from("/sys/fs/cgroup"),
            users: PathBuf::from("/run/systemd/users"),
        }
    }
}

/// Why a connection is not answered.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    /// The kernel could not say who is at the other end.
    #[error("the kernel could not say who connected")]
    Untold(#[source] std::io::Error),
    /// A file that says who it is could not be read.
    #[error("{path} could not be read")]
    Unreadable {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The pidfd's information names no process to judge.
    #[error("the process that connected cannot be named")]
    Unnamed(#[source] fdinfo::Error),
    /// The alarm service's processes do not read.
    #[error("the processes of user {uid}'s alarm service do not read")]
    Unlisted {
        /// The person's user.
        uid: u32,
        /// Why.
        #[source]
        source: members::Error,
    },
    /// logind's record of the person does not read.
    #[error("logind's record of user {uid} does not read")]
    Unrecorded {
        /// The person's user.
        uid: u32,
        /// Why.
        #[source]
        source: logind::Error,
    },
    /// The person is not logged in.
    #[error("user {uid} is not logged in: logind says {}", state.word())]
    NotLoggedIn {
        /// The person's user.
        uid: u32,
        /// What logind says.
        state: State,
    },
    /// The process is not one of the alarm service of the person's manager.
    #[error("process {pid} of user {uid} is not in user {uid}'s alarm service")]
    Outside {
        /// The process.
        pid: u32,
        /// Its user.
        uid: u32,
    },
    /// The process ended while it was judged.
    #[error("the process that connected ended while it was judged")]
    Gone,
}

/// The control group of the alarm service of user `uid`'s manager.
#[must_use]
pub fn group_of(uid: u32) -> String {
    format!("/user.slice/user-{uid}.slice/user@{uid}.service/{SLICE}/{SERVICE}")
}

/// Whether process `pid`, running as user `uid`, may ask: the person
/// logged in and the process in their alarm service, as the files under
/// `roots` say. What the kernel says of the connection -- the user, the
/// process and that it is still there -- is the caller's to ask
/// ([`crate::serving::judged`]).
///
/// # Errors
///
/// [`Refusal`]: a file that cannot be read or does not read, a person not
/// logged in, a process in another unit.
pub fn judged(uid: u32, pid: u32, roots: &Roots) -> Result<(), Refusal> {
    // logind keeps a record of every person whose manager runs, and none of
    // anybody else.
    let state = match present(read(&roots.users.join(uid.to_string())))? {
        Some(record) => {
            logind::read(&record).map_err(|source| Refusal::Unrecorded { uid, source })?
        }
        None => State::Offline,
    };
    if !state.logged_in() {
        return Err(Refusal::NotLoggedIn { uid, state });
    }
    // A unit that does not run has no group: none of its processes.
    let group = roots
        .groups
        .join(group_of(uid).trim_start_matches('/'))
        .join("cgroup.procs");
    let listed = present(read(&group))?.unwrap_or_default();
    let members = members::read(&listed).map_err(|source| Refusal::Unlisted { uid, source })?;
    if !members.contains(&pid) {
        return Err(Refusal::Outside { pid, uid });
    }
    Ok(())
}

/// A file's text, or none where it is not there.
fn present(read: Result<String, Refusal>) -> Result<Option<String>, Refusal> {
    match read {
        Ok(text) => Ok(Some(text)),
        Err(Refusal::Unreadable { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(None)
        }
        Err(refusal) => Err(refusal),
    }
}

/// A file's text.
///
/// # Errors
///
/// [`Refusal::Unreadable`], with the file's path.
pub(crate) fn read(path: &Path) -> Result<String, Refusal> {
    std::fs::read_to_string(path).map_err(|source| Refusal::Unreadable {
        path: path.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_journal::said;

    use super::logind::State;
    use super::{Refusal, Roots, group_of, judged};

    /// Roots of a test: a person `1000` with `state`, and the alarm
    /// service of each person in `groups` with process `42`.
    fn rooted(at: &Path, state: Option<&str>, groups: &[&str]) -> Roots {
        let roots = Roots {
            groups: at.join("cgroup"),
            users: at.join("users"),
        };
        std::fs::remove_dir_all(at).ok();
        std::fs::create_dir_all(&roots.users).expect("logind's directory");
        if let Some(state) = state {
            std::fs::write(
                roots.users.join("1000"),
                format!("NAME=ada\nSTATE={state}\n"),
            )
            .expect("a record");
        }
        for group in groups {
            let directory = roots.groups.join(group.trim_start_matches('/'));
            std::fs::create_dir_all(&directory).expect("a group");
            std::fs::write(directory.join("cgroup.procs"), "7\n42\n").expect("its processes");
        }
        roots
    }

    #[test]
    fn the_machine_s_roots_are_the_control_groups_and_logind_s_directory() {
        let machine = Roots::machine();
        assert_eq!(machine.groups, Path::new("/sys/fs/cgroup"));
        assert_eq!(machine.users, Path::new("/run/systemd/users"));
    }

    #[test]
    fn the_alarm_service_of_a_logged_in_person_may_ask() {
        assert_eq!(
            group_of(1000),
            "/user.slice/user-1000.slice/user@1000.service/session.slice/atomos-clocks-alarms.service"
        );
        let at = tempfile::tempdir().expect("a directory");
        for state in ["active", "online"] {
            let roots = rooted(at.path(), Some(state), &[&group_of(1000)]);
            assert!(judged(1000, 42, &roots).is_ok(), "{state}");
            assert!(judged(1000, 7, &roots).is_ok(), "{state}");
        }
    }

    #[test]
    fn a_person_not_logged_in_is_refused() {
        let at = tempfile::tempdir().expect("a directory");
        for (state, expected) in [
            (Some("lingering"), State::Lingering),
            (Some("closing"), State::Closing),
            (Some("offline"), State::Offline),
            (None, State::Offline),
        ] {
            let roots = rooted(at.path(), state, &[&group_of(1000)]);
            let refusal = judged(1000, 42, &roots).expect_err("refused");
            assert!(
                matches!(refusal, Refusal::NotLoggedIn { uid: 1000, state } if state == expected),
                "{}",
                said(&refusal)
            );
        }
        let roots = rooted(at.path(), Some("lingering"), &[]);
        assert_eq!(
            judged(1000, 42, &roots).map_err(|refusal| said(&refusal)),
            Err("user 1000 is not logged in: logind says lingering".to_owned())
        );
    }

    #[test]
    fn a_process_outside_the_person_s_alarm_service_is_refused() {
        let at = tempfile::tempdir().expect("a directory");
        let at = at.path().join("roots");
        // Process 42 in every other group, and none in the alarm service's
        // of user 1000; and a service that does not run at all.
        let others: [&[&str]; 2] = [
            &[
                "/user.slice/user-1000.slice/user@1000.service/app.slice/atomos-clocks-alarms.service",
                "/user.slice/user-1000.slice/user@1000.service/session.slice/impostor.service",
                "/user.slice/user-1001.slice/user@1001.service/session.slice/atomos-clocks-alarms.service",
                "/user.slice/user-1000.slice/session-3.scope",
                "/system.slice/atomos-clocks-alarms.service",
            ],
            &[],
        ];
        for groups in others {
            let roots = rooted(&at, Some("active"), groups);
            let refusal = judged(1000, 42, &roots).expect_err("refused");
            assert_eq!(
                said(&refusal),
                "process 42 of user 1000 is not in user 1000's alarm service"
            );
        }
        // Process 43 is not one of the service's.
        let roots = rooted(&at, Some("active"), &[&group_of(1000)]);
        assert!(matches!(
            judged(1000, 43, &roots),
            Err(Refusal::Outside { pid: 43, uid: 1000 })
        ));
    }

    #[test]
    fn a_record_or_a_group_that_does_not_read_is_refused_and_said_whole() {
        let at = tempfile::tempdir().expect("a directory");
        let at = at.path().join("roots");
        let roots = rooted(&at, Some("asleep"), &[&group_of(1000)]);
        assert_eq!(
            judged(1000, 42, &roots).map_err(|refusal| said(&refusal)),
            Err(
                "logind's record of user 1000 does not read: logind's record of the person \
                 says the state \"asleep\", which is none of logind's"
                    .to_owned()
            )
        );
        let roots = rooted(&at, Some("active"), &[&group_of(1000)]);
        let procs = roots
            .groups
            .join(group_of(1000).trim_start_matches('/'))
            .join("cgroup.procs");
        std::fs::write(&procs, "42\nforty-two\n").expect("written");
        assert_eq!(
            judged(1000, 42, &roots).map_err(|refusal| said(&refusal)),
            Err(
                "the processes of user 1000's alarm service do not read: the line \
                 \"forty-two\" of the group's processes is no process ID"
                    .to_owned()
            )
        );
        // A list that is there and cannot be read: a directory.
        std::fs::remove_file(&procs).expect("removed");
        std::fs::create_dir(&procs).expect("a directory in its place");
        let refusal = judged(1000, 42, &roots).expect_err("refused");
        assert!(
            matches!(&refusal, Refusal::Unreadable { path, .. } if path.ends_with("cgroup.procs")),
            "{}",
            said(&refusal)
        );
        // logind's record that is there and cannot be read: a directory.
        std::fs::remove_file(roots.users.join("1000")).expect("removed");
        std::fs::create_dir(roots.users.join("1000")).expect("a directory in its place");
        let refusal = judged(1000, 42, &roots).expect_err("refused");
        assert!(
            matches!(&refusal, Refusal::Unreadable { path, .. } if path.ends_with("users/1000")),
            "{}",
            said(&refusal)
        );
    }

    #[test]
    fn the_refusals_the_kernel_side_makes_say_what_failed() {
        assert_eq!(
            said(&Refusal::Untold(std::io::Error::from_raw_os_error(9))),
            "the kernel could not say who connected: Bad file descriptor (os error 9)"
        );
        assert_eq!(
            said(&Refusal::Unnamed(super::fdinfo::Error::Ended)),
            "the process that connected cannot be named: the process has ended"
        );
        assert_eq!(
            said(&Refusal::Gone),
            "the process that connected ended while it was judged"
        );
    }
}
