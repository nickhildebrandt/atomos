// SPDX-License-Identifier: Apache-2.0

//! A peer judged by its pidfd (rulebook R22.35, decision 0216): whether the
//! process at the other end of a Unix socket is one of the units of a
//! person's own service manager that a system service lets ask it, the
//! person logged in. The one way every such service judges who connected:
//! the broker that wakes the machine (decision 0138) and the location
//! service (decision 0201).
//!
//! A connection is judged once, when it is accepted, before a byte of it is
//! read:
//!
//! 1. the kernel names the process at the other end by a pidfd
//!    (`SO_PEERPIDFD`), which names that process for as long as it is open,
//!    whatever reuses its number, and the user it ran as when it connected
//!    (`SO_PEERCRED`, [`user_of`]);
//! 2. logind says the person is logged in ([`logind`]);
//! 3. the process is one of the control group that is exactly one of the
//!    units allowed, a [`UserUnit`] of that person's own service manager
//!    ([`group_of`]), as the group's `cgroup.procs` lists them
//!    ([`members`]) -- everyone's to read, so that the service sees no
//!    other user's `/proc` (`ProtectProc=invisible` kept);
//! 4. the process is still there after all of that: its pidfd is not yet
//!    readable, as a pidfd is once its process ends. A process that ended
//!    while it was judged, whose number another may have taken, was never
//!    what was judged.
//!
//! **What it holds, and what it does not.** The boundary is the user: a
//! connection speaks for the user the kernel names, and a service that
//! keeps what it is asked per user keeps no person from another's. Within
//! one user, the group is a hurdle, not a boundary. The person's service
//! manager is delegated its subtree (`Delegate=yes`), the person owns every
//! `cgroup.procs` in it, and any process of theirs may move itself into the
//! group of a unit allowed while that unit runs, and then pass. Nor does a
//! system service see a user unit's fragment and drop-ins, which the
//! person's own service manager and home hold: a unit of the same name the
//! person wrote passes too. What any of them gains is what the person may
//! ask of the service anyway, so a service lets a unit ask only what the
//! person may. Nothing a process of the same user can show the service is
//! beyond that user's reach -- the user manager and its `MainPID` are the
//! person's too -- so no check tells the person's own unit from another
//! process of theirs (decision 0138, "What it costs").
//!
//! The files are read under [`Roots`], the control groups' file system and
//! logind's directory on a machine, a test's own directories in a test.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod fdinfo;
pub mod logind;
pub mod members;
pub mod unit;

use std::os::fd::{AsFd, AsRawFd as _};
use std::path::{Path, PathBuf};

use atomos_syscall::Errno;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;

use logind::State;

/// Where a service reads who asks.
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

/// A unit of a person's own service manager, in a slice of it: one a
/// service lets ask it. Its slice and its name are each one component of
/// a path under the control groups' root: neither empty, `.` nor `..`, and
/// with neither `/` nor NUL in it -- a unit that is not so is refused
/// before any file is read ([`Refusal::Unnamable`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserUnit<'a> {
    /// The slice of the person's service manager the unit runs in, as
    /// `session.slice`.
    pub slice: &'a str,
    /// The unit's name, as `atomos-clocks-alarms.service`.
    pub name: &'a str,
}

/// Why a connection is not answered.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    /// A unit allowed whose slice or name is no unit's: it would name
    /// another group than its own, or none.
    #[error("{unit:?} is no unit's name")]
    Unnamable {
        /// The slice or the name.
        unit: String,
    },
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
    /// The processes of a unit allowed do not read.
    #[error("the processes of user {uid}'s {unit} do not read")]
    Unlisted {
        /// The person's user.
        uid: u32,
        /// The unit's name.
        unit: String,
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
    /// The process is in none of the units allowed of the person's manager.
    #[error("process {pid} of user {uid} is in none of the units that may ask")]
    Outside {
        /// The process.
        pid: u32,
        /// Its user.
        uid: u32,
    },
    /// The process ended while it was judged.
    #[error("the process that connected ended while it was judged")]
    Gone,
    /// The process's control group does not read.
    #[error("the control group of the process that connected does not read")]
    Unplaced(#[source] unit::Error),
}

/// The control group of `unit` of user `uid`'s manager.
#[must_use]
pub fn group_of(uid: u32, unit: &UserUnit<'_>) -> String {
    format!(
        "/user.slice/user-{uid}.slice/user@{uid}.service/{}/{}",
        unit.slice, unit.name
    )
}

/// The user the process at the other end of `stream` ran as when it
/// connected, as the kernel keeps it (`SO_PEERCRED`): the user a connection
/// speaks for, and what [`judged`] is told.
///
/// # Errors
///
/// [`Refusal::Untold`] where the kernel cannot say, as for a descriptor
/// that is no socket.
pub fn user_of(stream: &impl AsFd) -> Result<u32, Refusal> {
    let credentials = atomos_syscall::net::sockopt::socket_peercred(stream).map_err(untold)?;
    Ok(credentials.uid.as_raw())
}

/// Whether the process at the other end of `stream`, running as `uid`, may
/// ask, and as which unit: named by its pidfd, judged under `roots` against
/// the units `allowed` ([`judged_process`]), and still there. The unit is
/// its index in `allowed`. `uid` is what the
/// kernel says of the connection ([`user_of`]), the caller's to ask --
/// before it, as a service that bounds what each user may ask does.
///
/// # Errors
///
/// [`Refusal`] for anything that is not a unit allowed of a person who is
/// logged in, or that cannot be told; [`Refusal::Unnamable`] for a unit
/// allowed that is none, before anything is read.
pub fn judged(
    stream: &impl AsFd,
    uid: u32,
    roots: &Roots,
    allowed: &[UserUnit<'_>],
) -> Result<usize, Refusal> {
    named(allowed)?;
    let pidfd = atomos_syscall::net::sockopt::socket_peerpidfd(stream).map_err(untold)?;
    judged_pidfd(&pidfd, uid, roots, allowed)
}

/// Whether the process `pidfd` names, running as `uid`, may ask, and as
/// which unit: [`judged`] for a pidfd had otherwise than from the socket
/// itself -- one a bus hands over as a message's sender's
/// (`GetConnectionCredentials`' `ProcessFD`), the bus's word for who sent
/// it. Judged under `roots` against the units `allowed`
/// ([`judged_process`]), and still there.
///
/// # Errors
///
/// As [`judged`]'s; [`Refusal::Unnamed`] for a descriptor that is no pidfd,
/// whose information names no process.
pub fn judged_pidfd(
    pidfd: &impl AsFd,
    uid: u32,
    roots: &Roots,
    allowed: &[UserUnit<'_>],
) -> Result<usize, Refusal> {
    named(allowed)?;
    let text = read(&Path::new("/proc/self/fdinfo").join(pidfd.as_fd().as_raw_fd().to_string()))?;
    let pid = fdinfo::read(&text).map_err(Refusal::Unnamed)?;
    let unit = listed(uid, pid, roots, allowed)?;
    // The pidfd is readable once its process ended: what was judged was the
    // process that connected only if it is still there now.
    let mut watched = [PollFd::new(pidfd, PollFlags::IN)];
    let nought = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    atomos_syscall::event::poll(&mut watched, Some(&nought)).map_err(untold)?;
    if watched[0].revents().is_empty() {
        Ok(unit)
    } else {
        Err(Refusal::Gone)
    }
}

/// Whether process `pid`, running as user `uid`, may ask, and as which
/// unit: the person logged in and the process in the group of one of the
/// units `allowed`, as the files under `roots` say. The units are read in
/// their order, and the first that lists the process admits it, its index
/// in `allowed` the answer; a unit that does not run has no group, and
/// lists nobody. What the kernel says of the connection
/// -- the user, the process and that it is still there -- is the caller's
/// to ask ([`judged`]).
///
/// # Errors
///
/// [`Refusal`]: a unit allowed that is none, before any file is read; a
/// file that cannot be read or does not read, a person not logged in, a
/// process in none of the units allowed.
pub fn judged_process(
    uid: u32,
    pid: u32,
    roots: &Roots,
    allowed: &[UserUnit<'_>],
) -> Result<usize, Refusal> {
    named(allowed)?;
    listed(uid, pid, roots, allowed)
}

/// Every unit of `allowed` one whose slice and name each name one
/// component of a path: what [`UserUnit`] says.
fn named(allowed: &[UserUnit<'_>]) -> Result<(), Refusal> {
    let unnamable = allowed
        .iter()
        .flat_map(|unit| [unit.slice, unit.name])
        .find(|word| matches!(*word, "" | "." | "..") || word.contains(['/', '\0']));
    match unnamable {
        Some(word) => Err(Refusal::Unnamable {
            unit: word.to_owned(),
        }),
        None => Ok(()),
    }
}

/// [`judged_process`] of units already [`named`].
fn listed(uid: u32, pid: u32, roots: &Roots, allowed: &[UserUnit<'_>]) -> Result<usize, Refusal> {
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
    for (index, unit) in allowed.iter().enumerate() {
        // A unit that does not run has no group: none of its processes.
        let group = roots
            .groups
            .join(group_of(uid, unit).trim_start_matches('/'))
            .join("cgroup.procs");
        let listed = present(read(&group))?.unwrap_or_default();
        let members = members::read(&listed).map_err(|source| Refusal::Unlisted {
            uid,
            unit: unit.name.to_owned(),
            source,
        })?;
        if members.contains(&pid) {
            return Ok(index);
        }
    }
    Err(Refusal::Outside { pid, uid })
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
fn read(path: &Path) -> Result<String, Refusal> {
    std::fs::read_to_string(path).map_err(|source| Refusal::Unreadable {
        path: path.to_owned(),
        source,
    })
}

/// What the kernel answered where it was asked who connected.
fn untold(errno: Errno) -> Refusal {
    Refusal::Untold(errno.into())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_journal::said;
    use atomos_testkit::peers::written;

    use super::logind::State;
    use super::{Refusal, Roots, UserUnit, group_of, judged_process};

    /// The unit the tests allow, of the desktop's infrastructure.
    const ASKING: UserUnit<'static> = UserUnit {
        slice: "session.slice",
        name: "atomos-asking.service",
    };

    /// A second unit, of the person's applications.
    const APPLICATION: UserUnit<'static> = UserUnit {
        slice: "app.slice",
        name: "atomos-application.service",
    };

    /// Roots of a test, anew at `at`: a person `1000` with `state`, and
    /// each group of `groups` with process `42`.
    fn rooted(at: &Path, state: Option<&str>, groups: &[&str]) -> Roots {
        std::fs::remove_dir_all(at).ok();
        let written = written(at, (1000, 42), groups, state);
        Roots {
            groups: written.groups,
            users: written.users,
        }
    }

    #[test]
    fn the_machine_s_roots_are_the_control_groups_and_logind_s_directory() {
        let machine = Roots::machine();
        assert_eq!(machine.groups, Path::new("/sys/fs/cgroup"));
        assert_eq!(machine.users, Path::new("/run/systemd/users"));
    }

    #[test]
    fn a_unit_s_group_is_its_slice_of_the_person_s_own_manager() {
        assert_eq!(
            group_of(1000, &ASKING),
            "/user.slice/user-1000.slice/user@1000.service/session.slice/atomos-asking.service"
        );
        assert_eq!(
            group_of(1001, &APPLICATION),
            "/user.slice/user-1001.slice/user@1001.service/app.slice/atomos-application.service"
        );
    }

    #[test]
    fn a_unit_allowed_of_a_logged_in_person_may_ask() {
        let at = tempfile::tempdir().expect("a directory");
        for state in ["active", "online"] {
            let roots = rooted(at.path(), Some(state), &[&group_of(1000, &ASKING)]);
            // Every process the group lists.
            std::fs::write(
                roots
                    .groups
                    .join(group_of(1000, &ASKING).trim_start_matches('/'))
                    .join("cgroup.procs"),
                "7\n42\n",
            )
            .expect("its processes");
            assert!(
                matches!(judged_process(1000, 42, &roots, &[ASKING]), Ok(0)),
                "{state}"
            );
            assert!(
                matches!(judged_process(1000, 7, &roots, &[ASKING]), Ok(0)),
                "{state}"
            );
        }
    }

    #[test]
    fn a_process_in_the_second_of_two_units_allowed_may_ask() {
        let at = tempfile::tempdir().expect("a directory");
        let at = at.path().join("roots");
        // The first unit allowed does not run; the second lists the process.
        let roots = rooted(&at, Some("active"), &[&group_of(1000, &APPLICATION)]);
        assert!(matches!(
            judged_process(1000, 42, &roots, &[ASKING, APPLICATION]),
            Ok(1)
        ));
        // The first runs and lists others: the second is still read.
        let roots = rooted(
            &at,
            Some("active"),
            &[&group_of(1000, &APPLICATION), &group_of(1000, &ASKING)],
        );
        std::fs::write(
            roots
                .groups
                .join(group_of(1000, &ASKING).trim_start_matches('/'))
                .join("cgroup.procs"),
            "8\n",
        )
        .expect("others");
        assert!(matches!(
            judged_process(1000, 42, &roots, &[ASKING, APPLICATION]),
            Ok(1)
        ));
        // In both, the first that lists it.
        assert!(matches!(
            judged_process(1000, 42, &roots, &[APPLICATION, ASKING]),
            Ok(0)
        ));
        // The control: the same process, the second unit not allowed.
        assert!(matches!(
            judged_process(1000, 42, &roots, &[ASKING]),
            Err(Refusal::Outside { pid: 42, uid: 1000 })
        ));
    }

    #[test]
    fn a_process_in_a_unit_not_allowed_is_refused_and_said() {
        let at = tempfile::tempdir().expect("a directory");
        let at = at.path().join("roots");
        let roots = rooted(&at, Some("active"), &[&group_of(1000, &APPLICATION)]);
        assert_eq!(
            judged_process(1000, 42, &roots, &[ASKING]).map_err(|refusal| said(&refusal)),
            Err("process 42 of user 1000 is in none of the units that may ask".to_owned())
        );
        // No unit allowed: nobody may ask.
        let roots = rooted(&at, Some("active"), &[&group_of(1000, &ASKING)]);
        assert!(matches!(
            judged_process(1000, 42, &roots, &[]),
            Err(Refusal::Outside { pid: 42, uid: 1000 })
        ));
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
            let roots = rooted(at.path(), state, &[&group_of(1000, &ASKING)]);
            let refusal = judged_process(1000, 42, &roots, &[ASKING]).expect_err("refused");
            assert!(
                matches!(refusal, Refusal::NotLoggedIn { uid: 1000, state } if state == expected),
                "{}",
                said(&refusal)
            );
        }
        let roots = rooted(at.path(), Some("lingering"), &[]);
        assert_eq!(
            judged_process(1000, 42, &roots, &[ASKING]).map_err(|refusal| said(&refusal)),
            Err("user 1000 is not logged in: logind says lingering".to_owned())
        );
    }

    #[test]
    fn a_process_outside_the_person_s_unit_is_refused() {
        let at = tempfile::tempdir().expect("a directory");
        let at = at.path().join("roots");
        // Process 42 in every other group, and none in the unit's group of
        // user 1000; and a unit that does not run at all.
        let others: [&[&str]; 2] = [
            &[
                "/user.slice/user-1000.slice/user@1000.service/app.slice/atomos-asking.service",
                "/user.slice/user-1000.slice/user@1000.service/session.slice/impostor.service",
                "/user.slice/user-1001.slice/user@1001.service/session.slice/atomos-asking.service",
                "/user.slice/user-1000.slice/session-3.scope",
                "/system.slice/atomos-asking.service",
            ],
            &[],
        ];
        for groups in others {
            let roots = rooted(&at, Some("active"), groups);
            let refusal = judged_process(1000, 42, &roots, &[ASKING]).expect_err("refused");
            assert_eq!(
                said(&refusal),
                "process 42 of user 1000 is in none of the units that may ask"
            );
        }
        // Process 43 is not one of the unit's.
        let roots = rooted(&at, Some("active"), &[&group_of(1000, &ASKING)]);
        assert!(matches!(
            judged_process(1000, 43, &roots, &[ASKING]),
            Err(Refusal::Outside { pid: 43, uid: 1000 })
        ));
    }

    #[test]
    fn a_record_or_a_group_that_does_not_read_is_refused_and_said_whole() {
        let at = tempfile::tempdir().expect("a directory");
        let at = at.path().join("roots");
        let roots = rooted(&at, Some("asleep"), &[&group_of(1000, &ASKING)]);
        assert_eq!(
            judged_process(1000, 42, &roots, &[ASKING]).map_err(|refusal| said(&refusal)),
            Err(
                "logind's record of user 1000 does not read: logind's record of the person \
                 says the state \"asleep\", which is none of logind's"
                    .to_owned()
            )
        );
        let roots = rooted(&at, Some("active"), &[&group_of(1000, &ASKING)]);
        let procs = roots
            .groups
            .join(group_of(1000, &ASKING).trim_start_matches('/'))
            .join("cgroup.procs");
        std::fs::write(&procs, "42\nforty-two\n").expect("written");
        assert_eq!(
            judged_process(1000, 42, &roots, &[ASKING]).map_err(|refusal| said(&refusal)),
            Err(
                "the processes of user 1000's atomos-asking.service do not read: the line \
                 \"forty-two\" of the group's processes is no process ID"
                    .to_owned()
            )
        );
        // A unit allowed after one that does not read is never reached: the
        // process in it is refused, not admitted past a list nobody read.
        let other = roots
            .groups
            .join(group_of(1000, &APPLICATION).trim_start_matches('/'));
        std::fs::create_dir_all(&other).expect("a group");
        std::fs::write(other.join("cgroup.procs"), "42\n").expect("its processes");
        assert!(matches!(
            judged_process(1000, 42, &roots, &[ASKING, APPLICATION]),
            Err(Refusal::Unlisted { uid: 1000, unit, .. }) if unit == "atomos-asking.service"
        ));
        assert!(matches!(
            judged_process(1000, 42, &roots, &[APPLICATION, ASKING]),
            Ok(0)
        ));
        // A list that is there and cannot be read: a directory.
        std::fs::remove_file(&procs).expect("removed");
        std::fs::create_dir(&procs).expect("a directory in its place");
        let refusal = judged_process(1000, 42, &roots, &[ASKING]).expect_err("refused");
        assert!(
            matches!(&refusal, Refusal::Unreadable { path, .. } if path.ends_with("cgroup.procs")),
            "{}",
            said(&refusal)
        );
        // logind's record that is there and cannot be read: a directory.
        std::fs::remove_file(roots.users.join("1000")).expect("removed");
        std::fs::create_dir(roots.users.join("1000")).expect("a directory in its place");
        let refusal = judged_process(1000, 42, &roots, &[ASKING]).expect_err("refused");
        assert!(
            matches!(&refusal, Refusal::Unreadable { path, .. } if path.ends_with("users/1000")),
            "{}",
            said(&refusal)
        );
    }

    #[test]
    fn a_unit_whose_slice_or_name_is_no_component_is_refused_before_anything_is_read() {
        let at = tempfile::tempdir().expect("a directory");
        let at = at.path().join("roots");
        // Logind's record and every group a word could reach are there to
        // be read: a refusal is the name's, not a file's.
        let roots = rooted(&at, Some("active"), &[&group_of(1000, &ASKING)]);
        for word in ["", ".", "..", "a/b", "/", "a\0b"] {
            for unit in [
                UserUnit {
                    slice: word,
                    name: ASKING.name,
                },
                UserUnit {
                    slice: ASKING.slice,
                    name: word,
                },
            ] {
                // Allowed after a unit that lists the process, and before.
                for allowed in [[ASKING, unit], [unit, ASKING]] {
                    let refusal = judged_process(1000, 42, &roots, &allowed).expect_err("refused");
                    assert!(
                        matches!(&refusal, Refusal::Unnamable { unit } if unit == word),
                        "{word:?}: {}",
                        said(&refusal)
                    );
                }
            }
        }
        // Nothing is read: logind's record, which cannot be read, refuses
        // only a unit that is named.
        std::fs::remove_file(roots.users.join("1000")).expect("removed");
        std::fs::create_dir(roots.users.join("1000")).expect("a directory in its place");
        let unnamed = UserUnit {
            slice: "..",
            name: ASKING.name,
        };
        assert_eq!(
            judged_process(1000, 42, &roots, &[unnamed]).map_err(|refusal| said(&refusal)),
            Err("\"..\" is no unit's name".to_owned())
        );
        assert!(matches!(
            judged_process(1000, 42, &roots, &[ASKING]),
            Err(Refusal::Unreadable { .. })
        ));
        let roots = rooted(&at, Some("active"), &[&group_of(1000, &ASKING)]);
        // The control: a dot inside a word is a name's, as `session.slice`.
        let dotted = UserUnit {
            slice: "session.slice",
            name: "a..b.service",
        };
        assert!(matches!(
            judged_process(1000, 42, &roots, &[dotted]),
            Err(Refusal::Outside { pid: 42, uid: 1000 })
        ));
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
