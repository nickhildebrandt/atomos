// SPDX-License-Identifier: Apache-2.0

//! What a test of a service that judges its callers by their pidfds stands
//! the machine in by (atomos-peer, rulebook R22.35, decision 0216): the
//! files that say who a process is, written under the test's own directory
//! -- a control group's processes ([`listed`]), logind's record of a person and of a
//! session ([`session`]), a process's
//! own control group ([`placed`]) -- and a
//! run of the test's own binary that connects to a socket and ends, a
//! process that connected and is gone: started through [`crate::run`],
//! the one way the testkit starts a program -- and the wait, within a
//! [`Timeout`], for a descriptor to become readable: a connection waiting
//! on a listener, a pidfd whose process ended -- with a look at it now
//! ([`readable_now`]) and the wait for its hang-up ([`hung_up`]), the kit's
//! one look at a descriptor, which a test takes in place of a poll of its
//! own (decision 0149).
//!
//! **A connection handed over by a process that ended** ([`handed_over`])
//! is the case a judgment by a process's number gets wrong: a process
//! connects, hands its end to another (`SCM_RIGHTS`), and ends, and once
//! it was waited for its number is free for whatever takes it next -- a
//! process of the unit the service allows, as the test's files say. The
//! test holds the connection and reads what the service answered it.
//!
//! The service's tests read their judgment's roots from [`Written`]; the
//! testkit knows no service, and no type of atomos-peer's.
//!
//! **A service that reads the machine's own files** -- a program run as
//! it runs on a machine, which reads its callers' groups under `/proc` --
//! tells the test's own process by where the test's runner placed it: a
//! gate's unit, a scope `systemd-run --user --scope` makes in `app.slice`,
//! a terminal's shell. A service rightly refuses some of them (decision
//! 0227: what runs in `app.slice` as no app is nobody), so a test that
//! depends on its runner's place passes under one runner and is refused
//! under another (the flakes stage's scope, 2026-12-27). Such a target's
//! `main` is [`run_rooted`]: its process is given a control group
//! namespace of its own, rooted at its own group ([`rooted`]), and every
//! program it starts inherits it, so that a service it starts reads each
//! of the test's processes at the root, `0::/` -- outside every person's
//! service manager, the host --, wherever the runner stands.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::{AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketType};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::thread::UnshareFlags;

use crate::namespaces::{self, Failure, Test, harnessed};
use crate::run::{Run, ended, test_started};
use crate::timeout::Timeout;

/// What `/proc/<pid>/cgroup` says of a process at the root of its reader's
/// control group namespace -- every process of a target [`run_rooted`]
/// runs, to every other --: the unified hierarchy's line, its path the
/// root. Its one line on a machine of the unified hierarchy alone, as
/// atomos's are; a hybrid one lists the former hierarchies' beside it.
pub const AT_THE_ROOT: &str = "0::/";

/// Why the process is not at the root of a control group namespace of its
/// own: the step that failed, and what the kernel said.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no control group namespace of the process's own: {step}: {why}")]
pub struct Unrooted {
    /// What was asked: the namespaces, a map of `/proc/self`, the
    /// capabilities given up.
    pub step: String,
    /// What the kernel answered.
    pub why: String,
}

impl From<Failure> for Unrooted {
    fn from(Failure { step, why }: Failure) -> Self {
        Self { step, why }
    }
}

/// The `main` of a `harness = false` target whose tests start a service
/// that tells its callers by their groups under the machine's `/proc`:
/// libtest's arguments read, the process [`rooted`] -- unless the tests
/// are only listed -- and `tests` run by the harness of decision 0104,
/// each failing with the reason where it could not be rooted, never run
/// where the runner placed it.
pub fn run_rooted(tests: &[Test]) -> ExitCode {
    harnessed(tests, rooted)
}

/// The calling process, which has no other thread yet, given a user and a
/// control group namespace of its own -- its user and group mapped to
/// themselves, as [`crate::network_namespace::entered`] maps them --,
/// rooted at the group it runs in: its own group, and every group of the
/// programs it starts, which inherit the namespace and are born in its
/// group, reads [`AT_THE_ROOT`] to them all (`cgroup_namespaces(7)`). Its
/// every capability is then given up, so that it holds no more than it
/// would on the machine; the network it runs in is its runner's. A
/// process run as root is mapped to root, and a program it starts regains
/// root's: the tests run as a user, as every gate does.
///
/// # Errors
///
/// [`Unrooted`] at the step that failed: the namespaces, for a process
/// with threads, before anything else is changed; the map of its user or
/// group; its capabilities given up.
pub fn rooted() -> Result<(), Unrooted> {
    namespaces::mapped(
        UnshareFlags::NEWCGROUP,
        "a user and a control group namespace",
    )?;
    Ok(namespaces::capabilities_given_up()?)
}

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

/// Writes, under `written`, logind's record of session `id` of user `uid`
/// -- its `UID=` and `SCOPE=` lines, then `lines` -- and its scope,
/// `session-<id>.scope` in the person's slice, listing `pids` as its
/// processes: a session as logind keeps it (`session_save()`, systemd
/// 263). Written anew where it was there.
///
/// # Panics
///
/// Where a file cannot be written: the test's own directory.
pub fn session(written: &Written, id: &str, uid: u32, lines: &str, pids: &[u32]) {
    std::fs::write(
        written.sessions.join(id),
        format!("UID={uid}\nSCOPE=session-{id}.scope\n{lines}"),
    )
    .expect("a record");
    listed(
        written,
        &format!("/user.slice/user-{uid}.slice/session-{id}.scope"),
        pids,
    );
}

/// Writes, under `written`, that the control group `group` (a path from
/// the hierarchy's root) holds the processes `pids` of its own, as its
/// `cgroup.procs` lists them: written anew where it was there, so that a
/// test may move a process from one group to another.
///
/// # Panics
///
/// Where a file cannot be written: the test's own directory.
pub fn listed(written: &Written, group: &str, pids: &[u32]) {
    let directory = written.groups.join(group.trim_start_matches('/'));
    std::fs::create_dir_all(&directory).expect("a group");
    let procs: String = pids.iter().map(|pid| pid.to_string() + "\n").collect();
    std::fs::write(directory.join("cgroup.procs"), procs).expect("its processes");
}

/// Writes, under `directory` -- a test's own in place of `/proc` --, that
/// process `pid` runs in the control group `group` (a path from the
/// hierarchy's root): its `cgroup` file, as the kernel writes the unified
/// hierarchy's line. Written anew where it was there: a test may move the
/// process between units.
///
/// # Panics
///
/// Where the file cannot be written: the test's own directory.
pub fn placed(directory: &Path, pid: u32, group: &str) {
    let process = directory.join(pid.to_string());
    std::fs::create_dir_all(&process).expect("the process's directory");
    std::fs::write(process.join("cgroup"), format!("0::{group}\n")).expect("its group");
}

/// A connection to `socket` that a run of this test binary made and handed
/// over before it ended, and the number that run had -- ended and waited
/// for, so free for any process, which the files may place anywhere. The
/// run is the test `test` alone, with `variable` set; the test, finding it
/// set, does its part by [`hand_over_where_asked`]: connects to `socket`,
/// its end bound to the abstract `name` where one is given (as systemd
/// names the end it asks a credential on), and hands that end over on a
/// socket in `directory`. `directory` and `socket` are short paths: the run
/// reaches them by name (`sun_path`, 108 bytes).
///
/// # Panics
///
/// Where the run cannot be started, does not hand a connection over within
/// [`Timeout::Start`], or does not end well.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "a debt of ci/listeners.tsv, 06-servingusers6's to move (decision 0381)"
)]
pub fn handed_over(
    (test, variable): (&str, &str),
    socket: &Path,
    name: Option<&str>,
    directory: &Path,
) -> (UnixStream, u32) {
    let handing = directory.join("handing");
    let listener = std::os::unix::net::UnixListener::bind(&handing).expect("bound");
    let asked = format!(
        "{}\n{}\n{}",
        socket.display(),
        name.unwrap_or_default(),
        handing.display()
    );
    let mut child = test_started(test, variable, asked).expect("started");
    assert!(waiting(&listener), "the run handed nothing over");
    let (from, _) = listener.accept().expect("the run's connection");
    assert!(
        readable(&from, Timeout::Start),
        "the run handed nothing over"
    );
    let mut byte = [0_u8; 1];
    let received = atomos_syscall::net::recvmsg(&from, &mut byte, RecvFlags::empty())
        .expect("what it handed over");
    let connection: OwnedFd = received
        .descriptors
        .into_iter()
        .next()
        .expect("its end of the connection");
    assert!(
        ended(&child, Timeout::Start).expect("waited for"),
        "the run ended"
    );
    assert!(
        child.wait().expect("waited for").success(),
        "the run ended well"
    );
    (UnixStream::from(connection), child.id())
}

/// The run's part of [`handed_over`]: where `variable` is set, connect as it
/// says, hand the end over, and end the process; nothing where it is not.
///
/// # Panics
///
/// Where it cannot: the run ends with the failure, which the test that
/// started it finds.
pub fn hand_over_where_asked(variable: &str) {
    let Some(asked) = std::env::var_os(variable) else {
        return;
    };
    let asked = asked.into_string().expect("text");
    let mut lines = asked.lines();
    let (socket, name, handing) = (
        lines.next().expect("the socket"),
        lines.next().expect("the name"),
        lines.next().expect("where to hand it"),
    );
    let end = atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::STREAM, None)
        .expect("a socket");
    if !name.is_empty() {
        let named = SocketAddrUnix::new_abstract_name(name.as_bytes()).expect("a name");
        atomos_syscall::net::bind(&end, &named).expect("bound");
    }
    let address = SocketAddrUnix::new(Path::new(socket)).expect("an address");
    atomos_syscall::net::connect(&end, &address).expect("connected");
    let to = UnixStream::connect(handing).expect("connected to the test");
    atomos_syscall::net::sendmsg(&to, b"x", &[end.as_fd()], SendFlags::empty())
        .expect("handed over");
    std::process::exit(0);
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
/// category.
///
/// # Panics
///
/// Where the wait itself fails.
#[must_use]
pub fn readable(descriptor: &impl AsFd, within: Timeout) -> bool {
    readable_within(descriptor, within.duration())
}

/// Whether `descriptor` is readable within `within`, a span the test
/// computed -- the rest of a pause it holds the code to, say -- rather than
/// a category of its own.
///
/// # Panics
///
/// Where the wait itself fails.
#[must_use]
pub fn readable_within(descriptor: &impl AsFd, within: Duration) -> bool {
    !told(descriptor, PollFlags::IN, &Timespec::from(within)).is_empty()
}

/// Whether `descriptor` is writable, waited on within `within` until it is
/// readable or writable: a peer's connection that holds posted calls waits
/// for room to write them and for its peer's answer at once, and writes
/// what it holds where this says so.
///
/// # Panics
///
/// Where the wait itself fails.
#[must_use]
pub fn writable_within(descriptor: &impl AsFd, within: Duration) -> bool {
    told(
        descriptor,
        PollFlags::IN | PollFlags::OUT,
        &Timespec::from(within),
    )
    .contains(PollFlags::OUT)
}

/// Which of `descriptors` are readable, waited on within `within` until
/// one of them is: a test that turns several peers at once -- a producer
/// and its consumer, each woken by its own descriptor -- waits on all of
/// them in one look, each in the order given.
///
/// # Panics
///
/// Where the wait itself fails.
#[must_use]
pub fn readable_among(descriptors: &[BorrowedFd<'_>], within: Duration) -> Vec<bool> {
    told_among(descriptors, PollFlags::IN, &Timespec::from(within))
        .into_iter()
        .map(|told| told.contains(PollFlags::IN))
        .collect()
}

/// Whether `descriptor` is readable now, asked without a wait: what a
/// thread, the kernel or a peer told it before the look.
///
/// # Panics
///
/// Where the look itself fails.
#[must_use]
pub fn readable_now(descriptor: &impl AsFd) -> bool {
    readable_within(descriptor, Duration::ZERO)
}

/// Whether every writer of `descriptor` -- a pipe's or a socket's reading
/// end -- is gone within `within`: its hang-up waited for alone, whatever
/// is still there to read. One that is not is waited for the whole
/// category.
///
/// # Panics
///
/// Where the wait itself fails.
#[must_use]
pub fn hung_up(descriptor: &impl AsFd, within: Timeout) -> bool {
    told(
        descriptor,
        PollFlags::empty(),
        &Timespec::from(within.duration()),
    )
    .contains(PollFlags::HUP)
}

/// What `poll(2)` says of `descriptor`, asked for `events` within `bound`:
/// the kit's one look at a descriptor's readiness, which its tests and the
/// workspace's take in place of a poll of their own.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until 05-programpolls takes it onto `poll_until`, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
fn told_among(
    descriptors: &[BorrowedFd<'_>],
    events: PollFlags,
    bound: &Timespec,
) -> Vec<PollFlags> {
    let mut watched: Vec<PollFd<'_>> = descriptors
        .iter()
        .map(|descriptor| PollFd::new(descriptor, events))
        .collect();
    atomos_syscall::event::poll(&mut watched, Some(bound)).expect("waited");
    watched.iter().map(PollFd::revents).collect()
}

/// What `poll(2)` says of `descriptor` alone ([`told_among`]).
fn told(descriptor: &impl AsFd, events: PollFlags, bound: &Timespec) -> PollFlags {
    told_among(&[descriptor.as_fd()], events, bound)
        .pop()
        .unwrap_or_else(PollFlags::empty)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::net::{UnixListener, UnixStream};

    use super::{
        Unrooted, Written, connected_and_ended, hand_over_where_asked, handed_over, hung_up,
        own_uid, placed, readable, readable_among, readable_now, readable_within, rooted, waiting,
        writable_within, written,
    };
    use crate::timeout::Timeout;

    /// The variable that makes this test binary's child connect.
    const CHILD: &str = "ATOMOS_TESTKIT_PEERS_CHILD";

    #[test]
    fn a_process_with_threads_is_given_no_control_group_namespace_and_says_why() {
        // libtest's harness runs this test on a thread of its own.
        let made = rooted();
        assert_eq!(
            made,
            Err(Unrooted {
                step: "a user and a control group namespace".to_owned(),
                why: "Invalid argument (os error 22)".to_owned(),
            })
        );
        assert_eq!(
            made.map_err(|error| error.to_string()),
            Err(
                "no control group namespace of the process's own: a user and a control group \
                 namespace: Invalid argument (os error 22)"
                    .to_owned()
            )
        );
    }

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

    // Requirement: a test stands a process in a group as the kernel says it
    // (cgroups(7), "/proc/pid/cgroup"). Technique: one write and one
    // rewrite; oracle: the file the kernel's format names.
    #[test]
    fn a_process_is_placed_in_its_group_as_the_kernel_writes_it_and_moved() {
        let directory = tempfile::tempdir().expect("a directory");
        placed(directory.path(), 42, "/system.slice/a.service");
        let file = directory.path().join("42/cgroup");
        assert_eq!(
            std::fs::read_to_string(&file).expect("written"),
            "0::/system.slice/a.service\n"
        );
        placed(directory.path(), 42, "/system.slice/b.service");
        assert_eq!(
            std::fs::read_to_string(&file).expect("written"),
            "0::/system.slice/b.service\n"
        );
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

    /// The variable that makes this test binary's child hand a connection
    /// over.
    const HANDING: &str = "ATOMOS_TESTKIT_PEERS_HANDING";

    /// The child's part of [`handed_over`].
    #[test]
    fn a_child_hands_a_connection_over_where_its_variable_says() {
        hand_over_where_asked(HANDING);
    }

    // Requirement: a test holds a connection whose connecting process ended
    // and was waited for (the pid reuse case, R22.35). Technique: one run
    // handing over, named and unnamed; oracle: the kernel's credentials of
    // the connection (SO_PEERCRED) name the run's number, and the abstract
    // name its end took.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_connection_a_run_made_is_handed_over_and_the_run_has_ended() {
        use std::io::{Read as _, Write as _};
        use std::os::linux::net::SocketAddrExt as _;
        let directory = crate::shallow::directory("peers").expect("a directory of the test's own");
        let socket = directory.path().join("socket");
        let listener = UnixListener::bind(&socket).expect("listening");
        let named = format!("atomos-testkit-handed-{}", std::process::id());
        for name in [Some(named.as_str()), None] {
            let at = crate::shallow::directory("peers-at").expect("a directory of the test's own");
            let (mut connection, run) = handed_over(
                (
                    "peers::tests::a_child_hands_a_connection_over_where_its_variable_says",
                    HANDING,
                ),
                &socket,
                name,
                at.path(),
            );
            let (mut accepted, address) = listener.accept().expect("its connection");
            assert_eq!(
                address.as_abstract_name(),
                name.map(str::as_bytes),
                "{name:?}"
            );
            let credentials =
                atomos_syscall::net::sockopt::socket_peercred(&accepted).expect("its credentials");
            assert_eq!(
                credentials
                    .pid
                    .map(|pid| pid.as_raw_nonzero().get().unsigned_abs()),
                Some(run)
            );
            // The connection is the test's now: what one end writes, the
            // other reads.
            connection.write_all(b"held").expect("written");
            let mut read = [0_u8; 4];
            accepted.read_exact(&mut read).expect("read");
            assert_eq!(&read, b"held");
        }
    }

    /// The child's part: connect to the socket its variable names, and end.
    #[test]
    fn a_child_connects_where_its_variable_says() {
        if let Some(socket) = std::env::var_os(CHILD) {
            UnixStream::connect(socket).expect("connected");
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_run_that_connected_has_ended_and_its_connection_waits() {
        let directory = crate::shallow::directory("peers").expect("a directory of the test's own");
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

    #[test]
    fn a_descriptor_is_readable_now_once_something_was_written_to_it_alone() {
        let (mut ours, theirs) = UnixStream::pair().expect("a pair");
        assert!(!readable_now(&theirs));
        ours.write_all(b"x").expect("written");
        assert!(readable_now(&theirs));
    }

    #[test]
    fn a_descriptor_is_readable_within_a_span_once_something_is_written_to_it() {
        let (mut ours, theirs) = UnixStream::pair().expect("a pair");
        ours.write_all(b"x").expect("written");
        assert!(readable_within(&theirs, Timeout::Answer.duration()));
    }

    #[test]
    fn of_several_descriptors_those_with_something_to_read_are_readable() {
        use std::os::fd::AsFd as _;
        let (mut ours, theirs) = UnixStream::pair().expect("a pair");
        let (_quiet, silent) = UnixStream::pair().expect("a pair");
        ours.write_all(b"x").expect("written");
        assert_eq!(
            readable_among(
                &[silent.as_fd(), theirs.as_fd()],
                Timeout::Answer.duration()
            ),
            [false, true]
        );
    }

    #[test]
    fn a_reading_end_is_hung_up_once_its_writer_is_gone_whatever_is_left_to_read() {
        let (mut ours, theirs) = UnixStream::pair().expect("a pair");
        ours.write_all(b"x").expect("written");
        drop(ours);
        assert!(hung_up(&theirs, Timeout::Answer));
        assert!(readable_now(&theirs));
    }

    /// Verifies: the kit's wait for room to write. Technique: partition, a
    /// socket with room and one whose peer filled it, asked with nothing to
    /// read. Oracle: specification (`poll(2)`: `POLLOUT` where a write would
    /// not block).
    #[test]
    fn a_socket_with_room_is_writable_and_a_full_one_is_not_within_its_wait() {
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        assert!(writable_within(&ours, Timeout::Answer.duration()));
        ours.set_nonblocking(true).expect("not blocking");
        let mut filled = &ours;
        while filled.write(&[0; 4096]).is_ok() {}
        assert!(!writable_within(&ours, std::time::Duration::ZERO));
    }
}
