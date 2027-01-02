// SPDX-License-Identifier: Apache-2.0

//! A peer judged on a socket of the kernel's: the process at the other end
//! named by its pidfd, judged by the files under the roots, and still there
//! -- or refused, each case with a control that shows what the judgement
//! stopped.
//!
//! The files a peer is judged by -- a control group's `cgroup.procs` and
//! logind's record -- are the test's own directories, which say that the
//! process at the other end runs in a unit allowed of a person logged in,
//! or that it does not. What the kernel says -- the pidfd and whether its
//! process is still there -- is the kernel's.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use atomos_error::said;
use atomos_peer::{
    Caller, InSession, Refusal, Role, Roots, Rule, SessionKind, User, UserUnit, admitted_pidfd,
    group_of, judged_process, judged_session_pidfd,
};
use atomos_syscall::net::{AddressFamily, SocketAddrUnix, SocketType};
use atomos_syscall::process::PidfdFlags;
use atomos_syscall_process::process::Pid;
use atomos_testkit::peers::{connected_and_ended, own_uid, waiting, written};
use atomos_testkit::run::{ended, test_started};
use atomos_testkit::timeout::Timeout;

/// The variable that makes this test binary a client that connects to the
/// socket it names and ends at once: a process that connected and is gone.
const CHILD: &str = "ATOMOS_PEER_JUDGED_CHILD";

/// The test that is the child's part.
const CONNECTING: &str = "a_connecting_child_connects_and_ends_when_it_is_one";

/// The unit the tests allow.
const ASKING: UserUnit<'static> = UserUnit {
    slice: "session.slice",
    name: "atomos-asking.service",
};

/// A unit the tests do not allow.
const OTHER: UserUnit<'static> = UserUnit {
    slice: "app.slice",
    name: "atomos-other.service",
};

/// A test's socket and files. The directory is the kit's (§5d rule 31),
/// whose path is short wherever it lies: a child connects to the socket by
/// its path, which has to fit an address (`sun_path`, 108 bytes).
struct Place {
    /// The directory.
    directory: atomos_testkit::shallow::Directory,
}

impl Place {
    /// A new place.
    fn new() -> Self {
        Self {
            directory: atomos_testkit::shallow::directory("peer-judged")
                .expect("a directory of the test's own"),
        }
    }

    /// The socket's path.
    fn socket(&self) -> PathBuf {
        self.directory.path().join("socket")
    }

    /// A listening socket at [`Place::socket`].
    fn listening(&self) -> OwnedFd {
        let socket = atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::STREAM, None)
            .expect("a socket");
        let address = SocketAddrUnix::new(self.socket()).expect("an address");
        atomos_syscall::net::bind(&socket, &address).expect("bound");
        atomos_syscall::net::listen(&socket, 8).expect("listening");
        socket
    }

    /// Roots that say process `pid` runs in `unit`, and that the person
    /// `uid` is in `state` (no record for `None`).
    fn roots(&self, uid: u32, pid: u32, unit: &UserUnit<'_>, state: Option<&str>) -> Roots {
        let written = written(
            self.directory.path(),
            (uid, pid),
            &[&group_of(uid, unit)],
            state,
        );
        Roots {
            groups: written.groups,
            users: written.users,
            sessions: written.sessions,
        }
    }
}

/// Rules that admit a process of each of `units`, in their order.
fn units<'a>(units: &[UserUnit<'a>]) -> Vec<Rule<'a>> {
    units.iter().copied().map(Rule::PersonUnit).collect()
}

/// Whether the files under `roots` list process `pid` in `unit` of user
/// `uid`'s manager: the control a judgment by the pidfd is held against.
fn listed(roots: &Roots, uid: u32, unit: &UserUnit<'_>, pid: u32) -> bool {
    let procs = roots
        .groups
        .join(group_of(uid, unit).trim_start_matches('/'))
        .join("cgroup.procs");
    atomos_peer::members::read(&std::fs::read_to_string(procs).expect("its processes"))
        .expect("read")
        .contains(&pid)
}

/// The caller at the other end of `stream`, as the kernel names it.
fn caller(stream: &impl std::os::fd::AsFd) -> Caller {
    Caller::of(stream).expect("the kernel names the peer")
}

/// The child's part: connect to the socket its variable names, and end.
#[test]
fn a_connecting_child_connects_and_ends_when_it_is_one() {
    if let Some(path) = std::env::var_os(CHILD) {
        let socket = atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::STREAM, None)
            .expect("a socket");
        let address = SocketAddrUnix::new(Path::new(&path)).expect("an address");
        atomos_syscall::net::connect(&socket, &address).expect("connected");
        drop(socket);
        std::process::exit(0);
    }
}

#[test]
fn a_peer_in_a_unit_allowed_of_a_logged_in_person_passes() {
    // Both ends of a socket pair are this process's: the peer is this
    // process, still there.
    let place = Place::new();
    let uid = own_uid();
    let (ours, _theirs) = UnixStream::pair().expect("a pair");
    let roots = place.roots(uid, std::process::id(), &ASKING, Some("active"));
    assert!(matches!(
        caller(&ours)
            .admitted(&roots, &units(&[ASKING]))
            .map(|judged| judged.rule()),
        Ok(0)
    ));
    // As which unit: its index among those allowed.
    assert!(matches!(
        caller(&ours)
            .admitted(&roots, &units(&[OTHER, ASKING]))
            .map(|judged| judged.rule()),
        Ok(1)
    ));
}

#[test]
fn a_peer_in_a_unit_not_allowed_or_of_a_person_not_logged_in_is_refused() {
    let uid = own_uid();
    let pid = std::process::id();
    let (ours, _theirs) = UnixStream::pair().expect("a pair");
    // Each case, and its control: the same but for the one thing the
    // judgement refuses -- the unit allowed, or the person logged in.
    for (unit, state, why) in [
        (
            OTHER,
            Some("active"),
            format!(
                "process {pid} of user {uid} is admitted by none of the rules: not in \
                 atomos-asking.service"
            ),
        ),
        (
            ASKING,
            Some("lingering"),
            format!(
                "process {pid} of user {uid} is admitted by none of the rules: user {uid} is \
                 not logged in: logind says lingering"
            ),
        ),
        (
            ASKING,
            None,
            format!(
                "process {pid} of user {uid} is admitted by none of the rules: user {uid} is \
                 not logged in: logind says offline"
            ),
        ),
    ] {
        let place = Place::new();
        let roots = place.roots(uid, pid, &unit, state);
        assert_eq!(
            caller(&ours)
                .admitted(&roots, &units(&[ASKING]))
                .map_err(|refusal| said(&refusal)),
            Err(why.clone())
        );
        let place = Place::new();
        let roots = place.roots(uid, pid, &ASKING, Some("active"));
        assert!(
            caller(&ours).admitted(&roots, &units(&[ASKING])).is_ok(),
            "{why}: the control"
        );
    }
}

// Requirement: a caller is named by the kernel alone (R22.35, decision
// 0216). Technique: error guessing, a descriptor of another kind; oracle:
// socket(7)'s ENOTSOCK.
#[test]
fn a_descriptor_that_is_no_socket_names_nobody() {
    let file = std::fs::File::open("/dev/null").expect("a file");
    assert_eq!(
        Caller::of(&file)
            .map_err(|refusal| said(&refusal))
            .map(|caller| caller.user().uid()),
        Err(
            "the kernel could not say who connected: Socket operation on non-socket (os error 88)"
                .to_owned()
        )
    );
}

// Requirement: a unit allowed that names no group is refused before any
// file is read or the process is asked about (decision 0216, point 1).
// Technique: a caller whose process is gone -- asked first, it would refuse
// as gone; oracle: the refusal is the name's.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_unit_allowed_that_is_none_is_refused_before_the_process_is_asked() {
    let place = Place::new();
    let listener = place.listening();
    let uid = own_uid();
    assert!(connected_and_ended(CONNECTING, CHILD, &place.socket()));
    assert!(waiting(&listener), "the child connected");
    let accepted = atomos_syscall::net::accept(&listener).expect("the child's connection");
    let roots = place.roots(uid, std::process::id(), &ASKING, Some("active"));
    let unnamed = UserUnit {
        slice: "session.slice",
        name: "../escape.service",
    };
    assert_eq!(
        caller(&accepted)
            .admitted(&roots, &units(&[ASKING, unnamed]))
            .map_err(|refusal| said(&refusal)),
        Err("\"../escape.service\" is no unit's name".to_owned())
    );
    // The control: on a socket of this process, every unit named, it passes.
    let (ours, _theirs) = UnixStream::pair().expect("a pair");
    assert!(matches!(
        caller(&ours)
            .admitted(&roots, &units(&[ASKING]))
            .map(|judged| judged.rule()),
        Ok(0)
    ));
    assert!(matches!(
        caller(&ours).admitted(&roots, &units(&[ASKING, unnamed])),
        Err(Refusal::Unnamable { .. })
    ));
}

// Requirement: a connection speaks for the user its process ran as when it
// connected (decision 0136 point 6), named alike by the user alone and with
// the process. Technique: both ends of a pair; oracle: getuid(2).
#[test]
fn the_user_of_a_connection_is_the_one_its_process_ran_as() {
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    for end in [&ours, &theirs] {
        assert_eq!(User::of(end).expect("named").uid(), own_uid());
        assert_eq!(caller(end).user(), User::of(end).expect("named"));
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_process_that_connected_and_ended_is_refused_though_its_number_passes() {
    // The child connects and ends before the connection is accepted. Its
    // number may be another process's by then, and the files under the
    // roots say that number is in the unit allowed: only the pidfd, which
    // names the process that connected, tells the two apart.
    let place = Place::new();
    let listener = place.listening();
    let uid = own_uid();
    // Started, not run to its end: unwaited until it is judged.
    let mut child = test_started(CONNECTING, CHILD, place.socket()).expect("started");
    let pid = child.id();
    // Ended and not yet waited for, the child is a zombie.
    assert!(
        ended(&child, Timeout::Start).expect("waited for"),
        "the child ended"
    );
    assert!(waiting(&listener), "the child connected");
    let roots = place.roots(uid, pid, &ASKING, Some("active"));
    // The control: by its number, the process is in the unit allowed.
    assert!(listed(&roots, uid, &ASKING, pid));
    let accepted = atomos_syscall::net::accept(&listener).expect("the child's connection");
    assert_eq!(
        caller(&accepted)
            .admitted(&roots, &units(&[ASKING]))
            .map_err(|refusal| said(&refusal)),
        Err("the process that connected ended while it was judged".to_owned())
    );
    // Judged by the program it runs, the files saying that number runs the
    // compositor in a system unit, it is refused the same: the link read
    // under its number is no answer once the process is gone.
    let processes = place.directory.path().join("processes");
    std::fs::create_dir_all(processes.join(pid.to_string())).expect("the process's");
    std::fs::write(
        processes.join(pid.to_string()).join("cgroup"),
        "0::/system.slice/atomos-compositor.service\n",
    )
    .expect("written");
    std::os::unix::fs::symlink(
        "/usr/bin/atomos-compositor",
        processes.join(pid.to_string()).join("exe"),
    )
    .expect("linked");
    assert!(matches!(
        caller(&accepted).system_unit_running(&processes),
        Err(Refusal::Gone)
    ));
    assert!(child.wait().expect("waited for").success());
}

/// Verifies: R22.35. Technique: partition. Oracle: observation.
///
/// A caller keeps the number its process connected with, as the kernel
/// gave it then (coretech-r23 F-5, R-P1): the key of a bound held per
/// process, whether the process lives, ended or was waited for, while its
/// pidfd alone says which. The partition: this process at both ends of a
/// pair, a child that connected and ended unwaited, and one waited for;
/// observed against getpid(2) and the child's own number.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_caller_keeps_the_number_its_process_connected_with_whether_it_lives_or_ended() {
    let own = atomos_syscall::process::getpid().expect("this process's number");
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    for end in [&ours, &theirs] {
        let living = caller(end);
        assert_eq!(living.pid(), Some(own));
        assert!(living.pidfd().is_ok(), "a process that lives has its pidfd");
    }
    // Ended and not yet waited for: its number, and its pidfd.
    let place = Place::new();
    let listener = place.listening();
    let mut child = test_started(CONNECTING, CHILD, place.socket()).expect("started");
    let number = child.id();
    assert!(ended(&child, Timeout::Start).expect("waited for"));
    assert!(waiting(&listener), "the child connected");
    let accepted = atomos_syscall::net::accept(&listener).expect("the child's connection");
    let ended_unwaited = caller(&accepted);
    assert_eq!(
        ended_unwaited
            .pid()
            .map(|pid| pid.as_raw_nonzero().get().unsigned_abs()),
        Some(number)
    );
    assert!(ended_unwaited.pidfd().is_ok(), "a zombie is named still");
    assert!(child.wait().expect("waited for").success());
    // Waited for before it was named: its number kept, its pidfd none.
    let place = Place::new();
    let listener = place.listening();
    assert!(connected_and_ended(CONNECTING, CHILD, &place.socket()));
    assert!(waiting(&listener), "the child connected");
    let accepted = atomos_syscall::net::accept(&listener).expect("the child's connection");
    let waited = caller(&accepted);
    assert!(waited.pid().is_some_and(|pid| pid != own));
    assert!(matches!(waited.pidfd(), Err(Refusal::Gone)));
}

// Requirement: a process whose number is free for any other is never
// judged by that number (R22.35). Technique: the peer waited for before
// it is named -- its number reusable --, the files saying that number is
// in the unit allowed; oracle: the kernel names no process, and the user
// that connected still speaks for the connection.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_peer_that_was_waited_for_is_named_by_nobody_but_its_user_remains() {
    let place = Place::new();
    let listener = place.listening();
    let uid = own_uid();
    assert!(connected_and_ended(CONNECTING, CHILD, &place.socket()));
    assert!(waiting(&listener), "the child connected");
    let accepted = atomos_syscall::net::accept(&listener).expect("the child's connection");
    // Its number, as the kernel kept it when the child connected.
    let pid = atomos_syscall::net::sockopt::socket_peercred(&accepted)
        .expect("its credentials")
        .pid
        .expect("a process of this namespace")
        .as_raw_nonzero()
        .get()
        .unsigned_abs();
    let roots = place.roots(uid, pid, &ASKING, Some("active"));
    // The control: by its number, the process is in the unit allowed.
    assert!(listed(&roots, uid, &ASKING, pid));
    assert_eq!(caller(&accepted).user().uid(), uid);
    for refusal in [
        caller(&accepted)
            .admitted(&roots, &units(&[ASKING]))
            .expect_err("refused"),
        caller(&accepted)
            .admitted(&roots, &[Rule::Session(DESKTOP, Role::Member)])
            .expect_err("refused"),
        caller(&accepted)
            .system_unit(Path::new("/proc"))
            .expect_err("refused"),
        caller(&accepted)
            .system_unit_running(Path::new("/proc"))
            .expect_err("refused"),
        caller(&accepted)
            .placed(Path::new("/proc"))
            .expect_err("refused"),
    ] {
        assert!(matches!(refusal, Refusal::Gone), "{}", said(&refusal));
    }
}

/// A pidfd of the process numbered `pid`, as a bus hands one over.
fn pidfd_of(pid: u32) -> OwnedFd {
    let pid = Pid::from_raw(i32::try_from(pid).expect("a process number")).expect("not zero");
    atomos_syscall::process::pidfd_open(pid, PidfdFlags::empty()).expect("a pidfd")
}

#[test]
fn a_pidfd_handed_over_is_judged_as_a_socket_peer_is() {
    // A bus hands over the sender's pidfd (`GetConnectionCredentials`'
    // `ProcessFD`): this process, still there, in the unit allowed.
    let place = Place::new();
    let uid = own_uid();
    let pid = std::process::id();
    let roots = place.roots(uid, pid, &ASKING, Some("active"));
    let pidfd = pidfd_of(pid);
    assert!(matches!(
        admitted_pidfd(&pidfd, uid, &roots, &units(&[OTHER, ASKING])),
        Ok(1)
    ));
    // In none of the units allowed, it is refused as a socket's peer is.
    assert_eq!(
        admitted_pidfd(&pidfd, uid, &roots, &units(&[OTHER])).map_err(|refusal| said(&refusal)),
        Err(format!(
            "process {pid} of user {uid} is admitted by none of the rules: not in \
             atomos-other.service"
        ))
    );
    // A unit allowed that is none is refused before anything is read.
    let unnamed = UserUnit {
        slice: "..",
        name: ASKING.name,
    };
    assert!(matches!(
        admitted_pidfd(&pidfd, uid, &roots, &units(&[unnamed])),
        Err(Refusal::Unnamable { .. })
    ));
}

#[test]
fn a_pidfd_of_a_process_that_ended_is_refused_though_its_number_passes() {
    let place = Place::new();
    let listener = place.listening();
    let uid = own_uid();
    let mut child = test_started(CONNECTING, CHILD, place.socket()).expect("started");
    let pid = child.id();
    // Opened while the child runs or is a zombie: it names that process.
    let pidfd = pidfd_of(pid);
    assert!(
        ended(&child, Timeout::Start).expect("waited for"),
        "the child ended"
    );
    let roots = place.roots(uid, pid, &ASKING, Some("active"));
    // The control: by its number, the process is in the unit allowed.
    assert!(listed(&roots, uid, &ASKING, pid));
    assert_eq!(
        admitted_pidfd(&pidfd, uid, &roots, &units(&[ASKING])).map_err(|refusal| said(&refusal)),
        Err("the process that connected ended while it was judged".to_owned())
    );
    assert!(child.wait().expect("waited for").success());
    drop(listener);
}

#[test]
fn a_descriptor_that_is_no_pidfd_names_no_process() {
    let place = Place::new();
    let uid = own_uid();
    let roots = place.roots(uid, std::process::id(), &ASKING, Some("active"));
    let file = std::fs::File::open("/dev/null").expect("a file");
    let refusal = admitted_pidfd(&file, uid, &roots, &units(&[ASKING])).expect_err("refused");
    assert!(matches!(refusal, Refusal::Unnamed(_)), "{}", said(&refusal));
}

/// The session kind the tests allow.
const DESKTOP: SessionKind<'static> = SessionKind {
    class: "user",
    service: "atomos-desktop",
};

/// Writes, under `roots`, logind's record of session `c1` of `uid`, of
/// [`DESKTOP`]'s kind, led by `leader`, its scope holding `leader`.
fn in_a_session(roots: &Roots, uid: u32, leader: u32) {
    std::fs::write(
        roots.sessions.join("c1"),
        format!(
            "UID={uid}\nCLASS=user\nSERVICE=atomos-desktop\nSCOPE=session-c1.scope\n\
             LEADER={leader}\nSTATE=active\n"
        ),
    )
    .expect("a record");
    let scope = roots
        .groups
        .join(format!("user.slice/user-{uid}.slice/session-c1.scope"));
    std::fs::create_dir_all(&scope).expect("a scope");
    std::fs::write(scope.join("cgroup.procs"), format!("{leader}\n")).expect("its processes");
}

#[test]
fn a_peer_that_leads_a_session_allowed_passes_as_its_leader() {
    let place = Place::new();
    let uid = own_uid();
    let roots = place.roots(uid, std::process::id(), &ASKING, Some("active"));
    let (ours, _theirs) = UnixStream::pair().expect("a pair");
    let leading = [Rule::Session(DESKTOP, Role::Leader)];
    // The control: in no session yet, it is refused.
    assert!(matches!(
        caller(&ours).admitted(&roots, &leading),
        Err(Refusal::Unadmitted { pid: Some(_), .. })
    ));
    in_a_session(&roots, uid, std::process::id());
    assert_eq!(
        caller(&ours)
            .admitted(&roots, &leading)
            .ok()
            .map(|judged| (judged.rule(), judged.pid())),
        Some((0, Some(std::process::id())))
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_session_s_process_that_connected_and_ended_is_refused_though_its_number_passes() {
    let place = Place::new();
    let listener = place.listening();
    let uid = own_uid();
    let mut child = test_started(CONNECTING, CHILD, place.socket()).expect("started");
    let pid = child.id();
    assert!(
        ended(&child, Timeout::Start).expect("waited for"),
        "the child ended"
    );
    assert!(waiting(&listener), "the child connected");
    let roots = place.roots(uid, pid, &ASKING, Some("active"));
    in_a_session(&roots, uid, pid);
    // The control: by its number, the process leads the session allowed.
    assert_eq!(
        judged_process(uid, pid, &roots, &[Rule::Session(DESKTOP, Role::Leader)]).ok(),
        Some(0)
    );
    let accepted = atomos_syscall::net::accept(&listener).expect("the child's connection");
    assert_eq!(
        caller(&accepted)
            .admitted(&roots, &[Rule::Session(DESKTOP, Role::Leader)])
            .map_err(|refusal| said(&refusal)),
        Err("the process that connected ended while it was judged".to_owned())
    );
    assert!(child.wait().expect("waited for").success());
}

#[test]
fn a_pidfd_handed_over_is_judged_by_its_session_as_a_socket_peer_is() {
    // A bus hands over the sender's pidfd: this process, still there,
    // leading a session allowed -- in front of its seat, and then behind
    // another, which the person in front's rule tells apart.
    let place = Place::new();
    let uid = own_uid();
    let pid = std::process::id();
    let roots = place.roots(uid, pid, &ASKING, Some("active"));
    in_a_session(&roots, uid, pid);
    let record = roots.sessions.join("c1");
    let text = std::fs::read_to_string(&record).expect("the record");
    std::fs::write(&record, format!("{text}SEAT=seat0\nREMOTE=0\n")).expect("on its seat");
    let pidfd = pidfd_of(pid);
    assert_eq!(
        judged_session_pidfd(&pidfd, uid, &roots, DESKTOP).ok(),
        Some(InSession {
            id: "c1".to_owned(),
            leader: true,
        })
    );
    let in_front = [Rule::ActiveLocalSession];
    assert_eq!(admitted_pidfd(&pidfd, uid, &roots, &in_front).ok(), Some(0));
    let behind = text.replace("STATE=active", "STATE=online");
    std::fs::write(&record, format!("{behind}SEAT=seat0\nREMOTE=0\n")).expect("behind");
    assert!(judged_session_pidfd(&pidfd, uid, &roots, DESKTOP).is_ok());
    assert!(matches!(
        admitted_pidfd(&pidfd, uid, &roots, &in_front),
        Err(Refusal::Unadmitted { .. })
    ));
    // A descriptor that is no pidfd names no process.
    let file = std::fs::File::open("/dev/null").expect("a file");
    assert!(matches!(
        judged_session_pidfd(&file, uid, &roots, DESKTOP),
        Err(Refusal::Unnamed(_))
    ));
}

#[test]
fn a_session_s_pidfd_of_a_process_that_ended_is_refused_though_its_number_passes() {
    let place = Place::new();
    let listener = place.listening();
    let uid = own_uid();
    let mut child = test_started(CONNECTING, CHILD, place.socket()).expect("started");
    let pid = child.id();
    let pidfd = pidfd_of(pid);
    assert!(
        ended(&child, Timeout::Start).expect("waited for"),
        "the child ended"
    );
    let roots = place.roots(uid, pid, &ASKING, Some("active"));
    in_a_session(&roots, uid, pid);
    // The control: by its number, the process leads the session allowed.
    assert_eq!(
        judged_process(uid, pid, &roots, &[Rule::Session(DESKTOP, Role::Leader)]).ok(),
        Some(0)
    );
    assert_eq!(
        judged_session_pidfd(&pidfd, uid, &roots, DESKTOP).map_err(|refusal| said(&refusal)),
        Err("the process that connected ended while it was judged".to_owned())
    );
    assert!(child.wait().expect("waited for").success());
    drop(listener);
}

/// Verifies: REQ-PERM-169. Technique: partition. Oracle: observation.
///
/// A rule of the user alone reads nothing of the process, so a connection
/// whose process ended still speaks for its user (decision 0136 point 6,
/// decision 0216 as amended 2026-12-23); a rule that reads the process
/// refuses it: a peer that connected and was waited for before it was
/// named, judged by getuid(2) for the user and the kernel's pidfd.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_rule_of_the_user_admits_a_connection_whose_process_ended_and_one_of_the_process_does_not() {
    let place = Place::new();
    let listener = place.listening();
    let uid = own_uid();
    assert!(connected_and_ended(CONNECTING, CHILD, &place.socket()));
    assert!(waiting(&listener), "the child connected");
    let accepted = atomos_syscall::net::accept(&listener).expect("the child's connection");
    let roots = place.roots(uid, std::process::id(), &ASKING, Some("active"));
    let ended = caller(&accepted);
    for (rules, index) in [
        (vec![Rule::AnyUser], 0),
        (vec![Rule::User(uid.wrapping_add(1)), Rule::User(uid)], 1),
    ] {
        let judged = ended
            .admitted(&roots, &rules)
            .expect("admitted by its user");
        assert_eq!(
            (judged.rule(), judged.pid(), judged.user().uid()),
            (index, None, uid)
        );
    }
    // A rule of the process before the user's: the process is asked first,
    // and is gone.
    let refusal = ended
        .admitted(&roots, &[Rule::ActiveLocalSession, Rule::AnyUser])
        .expect_err("refused");
    assert!(matches!(refusal, Refusal::Gone), "{}", said(&refusal));
    // Another user's rule alone: refused without a process read.
    assert_eq!(
        ended
            .admitted(&roots, &[Rule::User(uid.wrapping_add(1))])
            .map_err(|refusal| said(&refusal)),
        Err(format!(
            "a process of user {uid} is admitted by none of the rules: not user {}",
            uid.wrapping_add(1)
        ))
    );
}

/// Verifies: REQ-PERM-170. Technique: partition. Oracle: specification.
///
/// The person in front of the machine is admitted by the process's session
/// in the foreground of a seat, opened at the machine (decision 0202 as
/// amended 2026-12-23): this process, alive, in a session's scope whose
/// record says each state, judged by logind's record format (systemd 263,
/// `session_save()`).
#[test]
fn a_peer_in_the_session_in_front_of_the_machine_passes_and_one_from_afar_does_not() {
    let place = Place::new();
    let uid = own_uid();
    let pid = std::process::id();
    let roots = place.roots(uid, pid, &ASKING, Some("active"));
    let (ours, _theirs) = UnixStream::pair().expect("a pair");
    let rules = [Rule::User(uid.wrapping_add(1)), Rule::ActiveLocalSession];
    for (lines, admitted) in [
        ("STATE=active\nSEAT=seat0\nREMOTE=0\n", true),
        ("STATE=active\nREMOTE=1\n", false),
        ("STATE=online\nSEAT=seat0\nREMOTE=0\n", false),
    ] {
        in_a_session(&roots, uid, pid);
        let record = roots.sessions.join("c1");
        let text = std::fs::read_to_string(&record).expect("its record");
        std::fs::write(&record, text.replace("STATE=active\n", lines)).expect("rewritten");
        let judged = caller(&ours).admitted(&roots, &rules);
        assert_eq!(
            judged
                .as_ref()
                .map(|judged| (judged.rule(), judged.pid()))
                .ok(),
            admitted.then_some((1, Some(pid))),
            "{lines}"
        );
    }
}
