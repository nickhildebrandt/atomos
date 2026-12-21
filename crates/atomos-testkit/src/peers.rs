// SPDX-License-Identifier: Apache-2.0

//! What a test of a service that judges its callers by their pidfds stands
//! the machine in by (atomos-peer, rulebook R22.35, decision 0216): the
//! files that say who a process is, written under the test's own directory
//! -- a control group's processes, logind's record of a person -- and a
//! run of the test's own binary that connects to a socket and ends, a
//! process that connected and is gone: started through [`crate::run`],
//! the one way the testkit starts a program -- and the wait, within a
//! [`Timeout`], for a descriptor to become readable: a connection waiting
//! on a listener, a pidfd whose process ended.
//!
//! The service's tests read their judgment's roots from [`Written`]; the
//! testkit knows no service, and no type of atomos-peer's.

use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;

use crate::run::Run;
use crate::timeout::Timeout;

/// Where the files are written: the control groups' root and logind's
/// directory of the people, as a service's judgment reads them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// The control groups, as `/sys/fs/cgroup` on a machine.
    pub groups: PathBuf,
    /// logind's records of the people, as `/run/systemd/users` on a
    /// machine.
    pub users: PathBuf,
    /// logind's records of the sessions, as `/run/systemd/sessions` on a
    /// machine: none written here, the directory there for a test's own.
    pub sessions: PathBuf,
}

/// The files under `directory` that say process `pid` runs in each control
/// group of `groups` (a path from the hierarchy's root), and that the person
/// `uid` is in logind's `state` -- with no record at all for `None`.
///
/// # Panics
///
/// Where a file cannot be written: the test's own directory.
#[must_use]
pub fn written(
    directory: &Path,
    (uid, pid): (u32, u32),
    groups: &[&str],
    state: Option<&str>,
) -> Written {
    let written = Written {
        groups: directory.join("cgroup"),
        users: directory.join("users"),
        sessions: directory.join("sessions"),
    };
    for group in groups {
        let listed = written.groups.join(group.trim_start_matches('/'));
        std::fs::create_dir_all(&listed).expect("a group");
        std::fs::write(listed.join("cgroup.procs"), format!("{pid}\n")).expect("its process");
    }
    std::fs::create_dir_all(&written.users).expect("logind's directory");
    std::fs::create_dir_all(&written.sessions).expect("logind's sessions' directory");
    if let Some(state) = state {
        std::fs::write(
            written.users.join(uid.to_string()),
            format!("STATE={state}\n"),
        )
        .expect("a record");
    }
    written
}

/// This process's user.
#[must_use]
pub fn own_uid() -> u32 {
    atomos_syscall::process::getuid().as_raw()
}

/// This test binary run for the test `test` alone, with `variable` set to
/// `socket`, within [`Timeout::Start`]: the test, finding it set, connects
/// there and ends -- a connection to a listening socket is taken into its
/// backlog, so the run ends before anybody accepts it. Whether it ended
/// well.
///
/// # Panics
///
/// Where the run cannot be started or outlasts its bound.
#[must_use]
pub fn connected_and_ended(test: &str, variable: &str, socket: &Path) -> bool {
    Run::new(std::env::current_exe().expect("this test"))
        .args(["--exact", test, "--test-threads=1"])
        .env(variable, socket)
        .timeout(Timeout::Start)
        .output()
        .expect("run")
        .status
        .success()
}

/// Whether a connection waits on `listener` within [`Timeout::Start`]: a
/// child that failed to connect fails the test, not hangs it.
///
/// # Panics
///
/// Where the wait itself fails.
#[must_use]
pub fn waiting(listener: &impl AsFd) -> bool {
    readable(listener, Timeout::Start)
}

/// Whether `descriptor` is readable within `within` (`poll(2)`): a
/// connection waiting on a listener, a pidfd once its process ended, a
/// record on a socket. A descriptor that is not is waited for the whole
/// category, whole seconds of it.
///
/// # Panics
///
/// Where the wait itself fails.
#[must_use]
pub fn readable(descriptor: &impl AsFd, within: Timeout) -> bool {
    let bound = Timespec {
        tv_sec: i64::try_from(within.duration().as_secs()).expect("seconds"),
        tv_nsec: 0,
    };
    let mut watched = [PollFd::new(descriptor, PollFlags::IN)];
    atomos_syscall::event::poll(&mut watched, Some(&bound)).expect("waited") == 1
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::net::{UnixListener, UnixStream};

    use super::{Written, connected_and_ended, own_uid, readable, waiting, written};
    use crate::timeout::Timeout;

    /// The variable that makes this test binary's child connect.
    const CHILD: &str = "ATOMOS_TESTKIT_PEERS_CHILD";

    #[test]
    fn the_files_say_the_process_in_each_group_and_the_person_s_state() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = written(
            directory.path(),
            (1000, 42),
            &["/user.slice/a.service", "/user.slice/b.service"],
            Some("active"),
        );
        assert_eq!(
            at,
            Written {
                groups: directory.path().join("cgroup"),
                users: directory.path().join("users"),
                sessions: directory.path().join("sessions"),
            }
        );
        // logind's directory of sessions, with none in it.
        assert_eq!(
            std::fs::read_dir(&at.sessions)
                .expect("a directory")
                .count(),
            0
        );
        for group in ["a", "b"] {
            assert_eq!(
                std::fs::read_to_string(
                    at.groups
                        .join(format!("user.slice/{group}.service/cgroup.procs"))
                )
                .expect("listed"),
                "42\n"
            );
        }
        assert_eq!(
            std::fs::read_to_string(at.users.join("1000")).expect("a record"),
            "STATE=active\n"
        );
        // No state: logind's directory, and no record in it.
        let other = tempfile::tempdir().expect("a directory");
        let at = written(other.path(), (1000, 42), &[], None);
        assert!(at.users.is_dir());
        assert!(!at.users.join("1000").exists());
        assert!(!at.groups.exists());
    }

    #[test]
    fn the_user_is_the_one_this_process_runs_as() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("mine");
        std::fs::write(&file, "").expect("a file");
        let owner =
            std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&file).expect("its owner"));
        assert_eq!(own_uid(), owner);
    }

    /// The child's part: connect to the socket its variable names, and end.
    #[test]
    fn a_child_connects_where_its_variable_says() {
        if let Some(socket) = std::env::var_os(CHILD) {
            UnixStream::connect(socket).expect("connected");
        }
    }

    #[test]
    fn a_run_that_connected_has_ended_and_its_connection_waits() {
        let directory = tempfile::tempdir().expect("a directory");
        let socket = directory.path().join("socket");
        let listener = UnixListener::bind(&socket).expect("listening");
        assert!(connected_and_ended(
            "peers::tests::a_child_connects_where_its_variable_says",
            CHILD,
            &socket
        ));
        assert!(waiting(&listener));
        listener.accept().expect("its connection");
    }

    #[test]
    fn a_descriptor_with_something_to_read_is_readable_at_once() {
        let (mut ours, theirs) = UnixStream::pair().expect("a pair");
        ours.write_all(b"x").expect("written");
        assert!(readable(&theirs, Timeout::Answer));
    }
}
