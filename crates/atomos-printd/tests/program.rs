// SPDX-License-Identifier: Apache-2.0

//! What `atomos-printd` does run as a program: says its version, as every
//! atomos program does (decision 0068); takes no other argument; refuses
//! to start on anything but the Unix socket systemd hands it as its
//! standard input, or without the state directory systemd names; tells
//! systemd it is ready, answers IPP on that socket, and ends, said, once
//! the socket is shut down.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::process::Stdio;
use std::sync::mpsc;

use atomos_cryptography::tls::Uninterrupted;
use atomos_ipp::message::{self, Attribute, Group, Message, Tag, Value};
use atomos_syscall::net::{AddressFamily, SocketType};
use atomos_syscall::process::{Resource, Rlimit};
use atomos_syscall_process::process::Pid;
use atomos_testkit::timeout::Timeout;
use atomos_user_database::Database;

/// Verifies: decision 0068. Technique: specification based. Oracle: the
/// identity line every atomos program says.
#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-printd"))
        .args(["--version"])
        .output()
        .expect("the program runs");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-printd"))
    );
}

/// Verifies: §6 (a program says why it refuses). Technique: equivalence
/// partitioning of what it is started with. Oracle: its exit status and
/// its line.
#[test]
fn the_program_refuses_an_argument_a_missing_socket_and_a_missing_state_directory() {
    let out = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-printd"))
        .args(["--print"])
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "<3>atomos-printd: it takes no argument but --version, and was given --print\n"
    );
    // Its standard input a pipe, no socket.
    let out = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-printd"))
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "<3>atomos-printd: systemd's socket is not there: Socket operation on non-socket (os error 88)\n"
    );
    // A socket of another family: a datagram socket of the internet.
    let other = atomos_syscall::net::socket(AddressFamily::INET, SocketType::DGRAM, None)
        .expect("a socket");
    let out = atomos_testkit::run::command(env!("CARGO_BIN_EXE_atomos-printd"))
        .stdin(Stdio::from(other))
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "<3>atomos-printd: systemd's socket is not there: it is no Unix socket\n"
    );
    // Its socket, and no state directory named.
    let directory = tempfile::tempdir().expect("a directory");
    let listener = UnixListener::bind(directory.path().join("socket")).expect("a socket");
    let out = atomos_testkit::run::command(env!("CARGO_BIN_EXE_atomos-printd"))
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(listener)))
        .env_remove("STATE_DIRECTORY")
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "<3>atomos-printd: it keeps its jobs' documents in the state directory systemd names, and \
         systemd named none (STATE_DIRECTORY)\n"
    );
    // A state directory that is a file: its spool cannot be made.
    let listener = UnixListener::bind(directory.path().join("other")).expect("a socket");
    let file = directory.path().join("file");
    std::fs::write(&file, b"").expect("a file");
    let out = atomos_testkit::run::command(env!("CARGO_BIN_EXE_atomos-printd"))
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(listener)))
        .env("STATE_DIRECTORY", &file)
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!(
            "<3>atomos-printd: {}/jobs could not be made: Not a directory (os error 20)\n",
            file.display()
        )
    );
}

/// Verifies: M12.72 (the service started by its socket, ready, answering
/// IPP on it; a connection the kernel cannot hand it for want of
/// descriptors -- lowered from outside by `prlimit(2)` -- waited out, said,
/// and answered after; ended once the socket is shut down). Technique:
/// state transition of the program's run, and fault injection. Oracle:
/// systemd's notification, the IPP answers, the lines said, its status.
#[test]
fn the_program_serves_its_socket_until_it_is_shut_down() {
    // Under the system's temporary directory: systemd's notification
    // socket is named to the program by its path, which has to fit an
    // address (§5d rule 31).
    let directory = tempfile::tempdir().expect("a directory");
    let notify = UnixDatagram::bind(directory.path().join("notify")).expect("a socket");
    let mut notify = Uninterrupted::new(notify, Timeout::Answer.duration());
    let path = directory.path().join("socket");
    let listener = UnixListener::bind(&path).expect("a socket");
    let ours = listener.try_clone().expect("a copy");
    let state = directory.path().join("state");
    std::fs::create_dir(&state).expect("a state directory");
    let mut child = atomos_testkit::run::command(env!("CARGO_BIN_EXE_atomos-printd"))
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(listener)))
        .env("NOTIFY_SOCKET", directory.path().join("notify"))
        .env("STATE_DIRECTORY", &state)
        .stderr(Stdio::piped())
        .spawn()
        .expect("started");
    let pid = child.id();
    let (lines, said) = mpsc::channel();
    let journal = BufReader::new(child.stderr.take().expect("its journal"));
    let mut child = Driven(Some(child));
    std::thread::spawn(move || {
        for line in journal.lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    let mut ready = [0_u8; 64];
    let length = notify
        .received(|socket| socket.recv(&mut ready))
        .expect("told");
    assert_eq!(&ready[..length], b"READY=1");
    assert!(state.join("jobs").is_dir());
    // CUPS-Get-Printers, as libcups asks it: the machine's directory hands
    // this machine no printer, so none is listed -- to a caller the
    // machine's user database names by an account's name, which the program
    // asks (decision 0317); where it names none, or does not answer, as on
    // a host without `systemd-userdbd`, the caller is refused.
    let uid = atomos_syscall::process::getuid().as_raw();
    let expected = match atomos_peer::accounts::named(&Database::machine(), uid) {
        Ok(Some(_)) => 0x0000,
        _ => 0x0401,
    };
    let listed = |connection: UnixStream| {
        let mut connection = Uninterrupted::new(connection, Timeout::Answer.duration());
        connection.write_all(&cups_get_printers()).expect("sent");
        let mut answer = Vec::new();
        connection.read_to_end(&mut answer).expect("answered");
        let at = answer
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("a head");
        assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n"));
        let read = message::read(&answer[at + 4..]).expect("an IPP answer");
        assert_eq!(read.code, expected);
        assert_eq!(read.request, 1);
    };
    listed(UnixStream::connect(&path).expect("connected"));
    // The first line the program says that `matches`, skipping others: a
    // run of failures is said at its 1st, 2nd, 4th... failure.
    let seen = |matches: &dyn Fn(&str) -> bool| loop {
        let line = said
            .recv_timeout(Timeout::Answer.duration())
            .expect("a line in time");
        if matches(&line) {
            return line;
        }
    };
    // No descriptor left for the next connection: the kernel refuses it,
    // and the service says so and waits it out.
    limited(pid, 1);
    let waiting = UnixStream::connect(&path).expect("connected");
    // Past what the machine's user database said of the caller, where it
    // said anything.
    assert_eq!(
        seen(&|line| line.contains("a connection could not be accepted")),
        "<3>atomos-printd: /run/atomos-printd/ipp: a connection could not be accepted, 1 time(s) \
         in a row: Too many open files (os error 24); asked again in 10 ms"
    );
    seen(&|line| line.contains("a connection could not be accepted, 4 time(s) in a row"));
    limited(pid, 1024);
    seen(&|line| {
        line.starts_with("<6>atomos-printd: /run/atomos-printd/ipp: accepting again, after ")
    });
    // The connection that waited is answered.
    listed(waiting);
    UnixStream::from(std::os::fd::OwnedFd::from(ours))
        .shutdown(std::net::Shutdown::Both)
        .expect("shut down");
    let line = seen(&|line| line.starts_with("<3>"));
    assert_eq!(line, "<3>atomos-printd: its socket was shut down");
    assert_eq!(
        child
            .ended(Timeout::Answer)
            .and_then(|status| status.code()),
        Some(1)
    );
}

/// CUPS-Get-Printers posted as libcups posts it, the connection closed
/// after its answer.
fn cups_get_printers() -> Vec<u8> {
    let mut request = Message::new(0x4002, 1);
    request.groups.push(Group {
        tag: Tag::Operation,
        attributes: vec![
            Attribute::new(
                "attributes-charset",
                vec![Value::Charset("utf-8".to_owned())],
            ),
            Attribute::new(
                "attributes-natural-language",
                vec![Value::NaturalLanguage("en".to_owned())],
            ),
        ],
    });
    let bytes = request.bytes().expect("a request");
    let mut sent = format!(
        "POST / HTTP/1.1\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    )
    .into_bytes();
    sent.extend_from_slice(&bytes);
    sent
}

/// The program `pid` limited to descriptors below `current`, at most the
/// limit it inherited.
fn limited(pid: u32, current: u64) {
    let inherited = atomos_syscall::process::getrlimit(Resource::Nofile).expect("ours");
    atomos_syscall::process::prlimit(
        Some(Pid::from_child(pid).expect("a child")),
        Resource::Nofile,
        Rlimit {
            current: Some(current),
            maximum: inherited.maximum,
        },
    )
    .expect("set");
}

/// The program started for the test to drive while it runs: its end waited
/// for within a bound, however the test ends -- killed where it has not
/// ended by then -- and reaped.
struct Driven(Option<std::process::Child>);

impl Driven {
    /// Its status, where it ended within `within`; none where it did not,
    /// and it is killed.
    fn ended(&mut self, within: Timeout) -> Option<std::process::ExitStatus> {
        let mut child = self.0.take()?;
        let ended = atomos_testkit::run::ended(&child, within).unwrap_or(false);
        let status = child.wait().ok();
        status.filter(|_| ended)
    }
}

impl Drop for Driven {
    fn drop(&mut self) {
        let _ = self.ended(Timeout::Answer);
    }
}
