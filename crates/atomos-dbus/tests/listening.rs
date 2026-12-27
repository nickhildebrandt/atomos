// SPDX-License-Identifier: Apache-2.0

//! A bus opened by a program that may start before it
//! ([`Connection::open_when_listening`], decision 0032 as amended
//! 2026-12-28): the client waits for the bus's socket by an inotify(7)
//! event, as sd-bus's watch bind waits, and connects once it listens -- the
//! bus there before, its socket made after, bound first and listening only
//! later as systemd's socket units do, and in a directory not made yet --,
//! greeted by atomos's own broker, the bus the images run.

use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use atomos_dbus::address::Address;
use atomos_dbus::connection::{Connection, Error};
use atomos_syscall::fs::{AtFlags, CWD, Timestamps};
use atomos_syscall::net::{AddressFamily, SocketAddrUnix, SocketType};
use atomos_syscall::time::Timespec;
use atomos_testkit::bus::{Bus, Configuration};
use atomos_testkit::timeout::Timeout;

/// How long an answer, and a connection once its bus listens, is waited
/// for.
const PATIENCE: Duration = Timeout::Answer.duration();

/// An opening of a bus on a thread of its own, as a program that starts
/// before its bus opens it.
struct Opening {
    /// What it said before it waited, once: why the socket did not take
    /// the connection.
    waited: mpsc::Receiver<String>,
    /// What it opened.
    opened: mpsc::Receiver<Result<Connection, Error>>,
}

impl Opening {
    /// The bus at `address`, opened.
    fn of(address: String) -> Self {
        let (said, waited) = mpsc::channel();
        let (done, opened) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(Connection::open_when_listening(&address, PATIENCE, |why| {
                let _ = said.send(atomos_error::said(why));
            }));
        });
        Self { waited, opened }
    }

    /// Why it waits, once it says so.
    fn waiting(&self) -> String {
        self.waited
            .recv_timeout(PATIENCE)
            .expect("the opening says that it waits")
    }

    /// What it opened, once it has.
    fn opened(&self) -> Result<Connection, Error> {
        self.opened
            .recv_timeout(PATIENCE)
            .expect("the opening ends once its socket listens")
    }

    /// The connection it opened, greeted by the bus: a unique name of the
    /// bus's -- and said once at most that it waited.
    fn greeted(self) -> Connection {
        let connection = self
            .opened()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(connection.unique_name().is_unique());
        assert!(
            self.waited.try_recv().is_err(),
            "said once at most that it waited"
        );
        connection
    }
}

/// A directory of the test's own named after `topic`, the kit's (§5d rule
/// 31), whose path is short wherever it lies: the client is given its
/// bus's socket by its path, and watches the way to it by that path, and
/// the bus binds it there.
fn directory(topic: &str) -> atomos_testkit::shallow::Directory {
    atomos_testkit::shallow::directory(topic).expect("a directory of the test's own")
}

/// `path`'s metadata changed, as systemd's touch(3) of a socket's file
/// right after listen(2) changes it (`socket_address_listen`,
/// src/shared/socket-label.c:126-129 of systemd v257.13).
fn touched(path: &Path) {
    let now = Timespec {
        tv_sec: 1_700_000_000,
        tv_nsec: 0,
    };
    atomos_syscall::fs::utimensat(
        CWD,
        path,
        &Timestamps {
            last_access: now,
            last_modification: now,
        },
        AtFlags::empty(),
    )
    .expect("touched");
}

/// Verifies: REQ-BUS-153. Technique: state-transition -- the bus there
/// before the opening. Oracle: specification -- the D-Bus Specification's
/// `Hello`, answered with a unique name.
#[test]
fn a_bus_that_listens_already_is_connected_to_at_once_and_nothing_is_waited_for() {
    let bus = Bus::start("listening-before");
    let opening = Opening::of(bus.address().to_owned());
    opening.greeted();
}

/// Verifies: REQ-BUS-153. Technique: state-transition -- the socket made
/// after the opening began to wait. Oracle: specification -- connect(2)'s
/// `ENOENT`, and the bus's `Hello` once it listens.
#[test]
fn a_bus_whose_socket_is_made_later_is_waited_for_and_connected_to_once_it_listens() {
    let at = directory("listening-after");
    let socket = at.path().join("bus");
    let opening = Opening::of(Address::of_socket(&socket).to_string());
    let why = opening.waiting();
    assert!(why.contains("No such file or directory"), "{why}");
    let listener = UnixListener::bind(&socket).expect("the bus's socket, listening");
    let _bus = Bus::serving(at, listener.into(), Configuration::session());
    opening.greeted();
}

/// Verifies: REQ-BUS-153. Technique: state-transition -- the socket bound
/// before the opening and listening after it began to wait, as systemd's
/// socket units bind, listen and touch. Oracle: specification --
/// connect(2)'s `ECONNREFUSED` on a socket nothing listens on, and the
/// bus's `Hello` once it listens.
#[test]
fn a_socket_bound_before_it_listens_is_waited_for_and_connected_to_once_it_listens() {
    let at = directory("listening-bound");
    let socket = at.path().join("bus");
    let bound: OwnedFd = atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::STREAM, None)
        .expect("a socket");
    atomos_syscall::net::bind(&bound, &SocketAddrUnix::new(&socket).expect("an address"))
        .expect("bound");
    let opening = Opening::of(Address::of_socket(&socket).to_string());
    let why = opening.waiting();
    assert!(why.contains("Connection refused"), "{why}");
    atomos_syscall::net::listen(&bound, 128).expect("listening");
    touched(&socket);
    let _bus = Bus::serving(at, bound, Configuration::session());
    opening.greeted();
}

/// Verifies: REQ-BUS-153. Technique: state-transition -- the socket's
/// directory, and the one above it, not there when the opening began to
/// wait, made one after the other before the socket. Oracle: specification
/// -- connect(2)'s `ENOENT`, and the bus's `Hello` once it listens.
#[test]
fn a_bus_whose_directory_is_not_there_yet_is_waited_for_through_its_making() {
    let base = directory("listening-made");
    let socket = base.path().join("run/dbus/bus");
    let opening = Opening::of(Address::of_socket(&socket).to_string());
    let why = opening.waiting();
    assert!(why.contains("No such file or directory"), "{why}");
    std::fs::create_dir(base.path().join("run")).expect("made");
    std::fs::create_dir(base.path().join("run/dbus")).expect("made");
    let _bus = Bus::at(&socket, Configuration::session());
    opening.greeted();
}

/// Verifies: REQ-BUS-153. Technique: partition -- what is no socket that
/// does not listen yet: an abstract socket nobody listens on, which no file
/// stands for; a path through a file, which no socket can ever be at; and
/// an address the client cannot read. Oracle: specification -- connect(2)'s
/// `ECONNREFUSED` and `ENOTDIR`, and the D-Bus Specification's addresses.
#[test]
fn what_never_comes_to_listen_by_a_watch_is_refused_at_once() {
    let mut waited = false;
    let mut refused = |address: &str| {
        Connection::open_when_listening(address, PATIENCE, |_| waited = true)
            .err()
            .map(|error| atomos_error::said(&error))
    };
    let abstract_name = refused("unix:abstract=atomos-no-bus-listens-here").expect("refused");
    assert!(
        abstract_name.contains("Connection refused"),
        "{abstract_name}"
    );
    let through_a_file =
        refused("unix:path=/dev/null/atomos-no-bus-listens-here").expect("refused");
    assert!(
        through_a_file.contains("Not a directory"),
        "{through_a_file}"
    );
    let unread = refused("tcp:host=localhost").expect("refused");
    assert!(unread.contains("names nothing to connect to"), "{unread}");
    assert!(!waited, "nothing was waited for");
}

/// Verifies: REQ-BUS-153. Technique: fault-injection -- a socket's
/// directory the client may pass through but not read, whose watch the
/// kernel refuses. Oracle: specification -- `inotify_add_watch(2)`'s
/// `EACCES`, which needs the file read, where connect(2) needs it searched
/// alone.
#[test]
fn a_way_to_the_socket_that_cannot_be_watched_is_said_and_not_waited_on() {
    if atomos_syscall::process::geteuid().is_root() {
        // Root reads whatever the mode says, and is told of it.
        return;
    }
    let base = directory("listening-shut");
    let passed = base.path().join("passed");
    std::fs::create_dir(&passed).expect("made");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the directory it just made to all but a search"
    )]
    std::fs::set_permissions(&passed, std::fs::Permissions::from_mode(0o100)).expect("searched");
    let opened = Connection::open_when_listening(
        &Address::of_socket(&passed.join("bus")).to_string(),
        PATIENCE,
        |_| panic!("not waited for"),
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own directory again, to be removed"
    )]
    std::fs::set_permissions(&passed, std::fs::Permissions::from_mode(0o700))
        .expect("its own again, to be removed");
    let error = opened.expect_err("refused");
    let said = atomos_error::said(&error);
    assert!(
        matches!(&error, Error::Unwatched { path, .. } if *path == passed.join("bus")),
        "{said}"
    );
    assert!(said.contains("Permission denied"), "{said}");
}
