// SPDX-License-Identifier: Apache-2.0

//! The program as systemd starts it (`sd_listen_fds(3)`): its one listening
//! socket handed at descriptor 3, `LISTEN_PID` its own process and
//! `LISTEN_FDS` one -- the socket it then serves, each connection accepted
//! and acted on, until the socket fails; and two sockets handed, which it
//! refuses.
//!
//! A test binary of its own: the sockets are handed by being inherited,
//! not close-on-exec, and a program another test of the same binary
//! started meanwhile would inherit them too.

use std::io::{Read, Write as _};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::Stdio;

use atomos_syscall::event::{self, PollFd, PollFlags};
use atomos_syscall::io::{FdFlags, fcntl_setfd};
use atomos_syscall::net::{self, Shutdown};
use atomos_syscall::time::Timespec;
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

/// Verifies: REQ-IDENTITY-311. Technique: scenario, partition. Oracle:
/// observation.
#[test]
fn the_program_serves_the_one_socket_systemd_hands_it_and_refuses_two() {
    // The test's caller connects to the program's socket by its path
    // (§5d rule 31).
    let directory = atomos_testkit::shallow::directory("instance-handed").expect("a directory");
    let socket = listening(directory.path(), "listening");
    let mut started = run::command("sh")
        .args(as_systemd(&[&socket]))
        .env("LISTEN_FDS", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the program started");
    // A connection on the socket the program was handed, accepted and
    // acted on: a peer of no vsock address, closed unread.
    let mut caller = UnixStream::connect(directory.path().join("listening")).expect("connected");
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
    // The socket failed: the program ends, and says why.
    net::shutdown(&socket, Shutdown::Read).expect("shut");
    assert!(run::ended(&started, Timeout::Answer).expect("its end waited for"));
    let status = started.wait().expect("its status");
    let mut said = String::new();
    started
        .stderr
        .take()
        .expect("its lines")
        .read_to_string(&mut said)
        .expect("read");
    assert_eq!(status.code(), Some(1), "{said}");
    for line in [
        "[instance-connection-refused] a connection is refused: the peer has no vsock address\n",
        "[instance-socket-failed] its socket takes no connection: ",
    ] {
        assert!(said.contains(line), "{line}: {said}");
    }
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
