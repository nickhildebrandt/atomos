// SPDX-License-Identifier: Apache-2.0

//! The program as systemd starts it (`sd_listen_fds(3)`): its one listening
//! socket handed at descriptor 3, `LISTEN_PID` its own process and
//! `LISTEN_FDS` one -- the socket it then serves, each connection accepted
//! and acted on, until systemd's stop signal ends it in order or the
//! socket is shut; and two sockets handed, which it refuses.
//!
//! A test binary of its own: the sockets are handed by being inherited,
//! not close-on-exec, and a program another test of the same binary
//! started meanwhile would inherit them too.

use std::io::{Read, Write as _};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Child, Stdio};

use atomos_syscall::event::{self, PollFd, PollFlags};
use atomos_syscall::io::{FdFlags, fcntl_setfd};
use atomos_syscall::net::{self, Shutdown};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::run::{self, Run};
use atomos_testkit::timeout::Timeout;

/// The program under test.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-instance-listener");

/// A listening socket at `name` in `directory`, made to be inherited.
fn listening(directory: &std::path::Path, name: &str) -> OwnedFd {
    let socket = OwnedFd::from(UnixListener::bind(directory.join(name)).expect("bound"));
    fcntl_setfd(&socket, FdFlags::empty()).expect("inherited by the program");
    socket
}

/// The shell's words that start the program as systemd does: its own
/// process ID in `LISTEN_PID`, which only the process knows before it runs
/// the program -- a shell that executes it in its place keeps it -- and
/// the descriptors given, `$1` on, at 3 on.
fn as_systemd(handed: &[&OwnedFd]) -> Vec<String> {
    let moved: Vec<String> = (0..handed.len())
        .map(|at| format!("{}<&\"${}\"", 3 + at, at + 1))
        .collect();
    let mut words = vec![
        "-c".to_owned(),
        format!(
            "LISTEN_PID=$$; export LISTEN_PID; exec \"$0\" {}",
            moved.join(" ")
        ),
        PROGRAM.to_owned(),
    ];
    words.extend(handed.iter().map(|fd| fd.as_raw_fd().to_string()));
    words
}

/// The program started on `socket`, as systemd starts it, its lines kept.
fn started(socket: &OwnedFd) -> Child {
    run::command("sh")
        .args(as_systemd(&[socket]))
        .env("LISTEN_FDS", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the program started")
}

/// A connection on the socket at `path`, which the program accepts and
/// acts on: a peer of no vsock address, closed unread -- once the program
/// has closed it.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn refused(path: &std::path::Path) {
    let mut caller = UnixStream::connect(path).expect("connected");
    caller.write_all(b"atomos-instance").expect("sent");
    // Its close waited for within a bound, then read.
    let mut closed = [PollFd::new(&caller, PollFlags::IN)];
    let waited = event::poll(
        &mut closed,
        Some(&Timespec::from(Timeout::Answer.duration())),
    );
    assert_eq!(waited, Ok(1), "the program did not close the connection");
    // Closed with the bytes sent still unread: unix(7) resets the
    // connection.
    let mut heard = Vec::new();
    assert_eq!(
        caller.read_to_end(&mut heard).map_err(|error| error.kind()),
        Err(std::io::ErrorKind::ConnectionReset)
    );
    assert_eq!(heard, Vec::<u8>::new());
}

/// The program's end, waited for within a bound: its status and its
/// lines.
fn ended(mut program: Child) -> (Option<i32>, String) {
    assert!(run::ended(&program, Timeout::Answer).expect("its end waited for"));
    let status = program.wait().expect("its status");
    let mut said = String::new();
    program
        .stderr
        .take()
        .expect("its lines")
        .read_to_string(&mut said)
        .expect("read");
    (status.code(), said)
}

/// Verifies: REQ-IDENTITY-311, REQ-IDENTITY-330. Technique: scenario,
/// partition. Oracle: observation.
#[test]
fn the_program_serves_the_one_socket_systemd_hands_it_and_refuses_two() {
    // The test's caller connects to the program's socket by its path
    // (§5d rule 31).
    let directory = atomos_testkit::shallow::directory("instance-handed").expect("a directory");
    let path = directory.path().join("listening");
    let socket = listening(directory.path(), "listening");
    // systemd's stop: the program ends in order, with status 0.
    let program = started(&socket);
    refused(&path);
    let pid = Pid::from_child(program.id()).expect("its process");
    kill_process(pid, Signal::TERM).expect("stopped");
    let (status, said) = ended(program);
    assert_eq!(status, Some(0), "{said}");
    assert!(
        said.contains(
            "[instance-connection-refused] a connection is refused: the peer has no vsock address\n"
        ),
        "{said}"
    );
    // The socket shut: the program ends, and says why.
    let program = started(&socket);
    refused(&path);
    net::shutdown(&socket, Shutdown::Read).expect("shut");
    let (status, said) = ended(program);
    assert_eq!(status, Some(1), "{said}");
    assert!(
        said.contains(
            "[instance-socket-failed] the listener ends: the instance channel's socket: the \
             socket was shut for reading"
        ),
        "{said}"
    );
    // Two sockets handed: the program takes neither, and says so.
    let second = listening(directory.path(), "second");
    assert!(
        socket.as_raw_fd() < second.as_raw_fd(),
        "the shell moves the first to 3 before the second to 4"
    );
    let out = Run::new("sh")
        .args(as_systemd(&[&socket, &second]))
        .env("LISTEN_FDS", "2")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(
        said.contains(
            "[instance-listener-not-handed] it is started by its one socket alone, and \
             systemd handed it none or more than one\n"
        ),
        "{said}"
    );
}
