// SPDX-License-Identifier: Apache-2.0

//! The program: its command line, the socket it binds and opens to every
//! account, a connection of a process that is neither the greeter nor a
//! lock screen closed unanswered, and its end on SIGTERM. What it says on
//! its standard error -- text, as no journal listens -- is read by each
//! line's priority and its message's name, and the data it names.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::process::Stdio;
use std::sync::mpsc;

use atomos_cryptography::tls::Uninterrupted;
use atomos_journal::message::Message;
use atomos_journal::message::login::{
    LOGIN_ATTEMPTS_UNREAD, LOGIN_ATTEMPTS_UNREAD_UNWRITTEN, LOGIN_CONNECTION_NOT_ANSWERED,
    LOGIN_ENDING, LOGIN_NOT_SERVING, LOGIN_SERVING,
};
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::run::{self, Run};
use atomos_testkit::timeout::Timeout;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-login");

/// `line`, as atomos-journal writes an entry on a stream, read: the text
/// after its priority and its message's name, where it is an entry of
/// `message` at `level`; a failure naming the line otherwise.
fn text_of<'a>(line: &'a str, level: u8, message: &Message) -> &'a str {
    line.strip_prefix(&format!("<{level}>[{}] ", message.name))
        .unwrap_or_else(|| panic!("not an entry of {} at {level}: {line}", message.name))
}

/// What the attempts' file is when the program starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failures {
    /// None yet: no failure at all.
    Missing,
    /// Something that is no list of runs: every account waits, and the file
    /// is written anew.
    Broken,
    /// A directory where the file belongs: every account waits, and it is
    /// not to be written anew.
    Directory,
}

#[test]
fn it_serves_closes_on_anybody_else_and_ends_on_sigterm() {
    for failures in [Failures::Missing, Failures::Broken, Failures::Directory] {
        served(failures);
    }
}

/// The program started with `failures`, connected to and ended.
#[expect(
    clippy::disallowed_methods,
    reason = "the test's connection to the program, read by the standard library's read_to_end, which makes an interrupted read again; a program that never closes it fails the test at the timeout (CONTRIBUTING.md §5d rule 38)"
)]
fn served(failures: Failures) {
    let directory = tempfile::Builder::new()
        .prefix("atomos-login-")
        .tempdir()
        .expect("a directory");
    let socket = directory.path().join("socket");
    let kept = directory.path().join("attempts");
    // A stale socket of an earlier run is taken away.
    std::fs::write(&socket, "stale").expect("stale");
    match failures {
        Failures::Missing => {}
        Failures::Broken => std::fs::write(&kept, "not a run\n").expect("broken"),
        Failures::Directory => std::fs::create_dir(&kept).expect("a directory"),
    }
    // systemd's side of the readiness protocol, the test's.
    let notified = UnixDatagram::bind(directory.path().join("notify")).expect("bound");
    let mut child = atomos_testkit::run::command(PROGRAM)
        .arg("--socket")
        .arg(&socket)
        .arg("--attempts")
        .arg(&kept)
        .env("NOTIFY_SOCKET", directory.path().join("notify"))
        .stderr(Stdio::piped())
        .spawn()
        .expect("started");
    let stderr = child.stderr.take().expect("its standard error");
    let (lines, said) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let _ = lines.send(line.expect("a line"));
        }
    });
    if failures != Failures::Missing {
        let first = said
            .recv_timeout(Timeout::Start.duration())
            .expect("a line");
        let (level, message) = if failures == Failures::Broken {
            (4, &LOGIN_ATTEMPTS_UNREAD)
        } else {
            (3, &LOGIN_ATTEMPTS_UNREAD_UNWRITTEN)
        };
        let text = text_of(&first, level, message);
        assert!(text.contains(&kept.display().to_string()), "{first}");
    }
    let serving = said
        .recv_timeout(Timeout::Start.duration())
        .expect("a line");
    let text = text_of(&serving, 6, &LOGIN_SERVING);
    assert!(
        text.contains(atomos_login::protocol::INTERFACE)
            && text.ends_with(&socket.display().to_string()),
        "{serving}"
    );
    // Ready once serving, and not before.
    let mut ready = [0; 64];
    let count = Uninterrupted::new(&notified, Timeout::Start.duration())
        .received(|socket| socket.recv(&mut ready))
        .expect("told");
    assert_eq!(&ready[..count], b"READY=1");
    let mode = std::fs::metadata(&socket)
        .expect("bound")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o666);
    // This test is no greeter and no lock screen: closed, unanswered, each
    // time it connects.
    for _ in 0..3 {
        let mut stream = UnixStream::connect(&socket).expect("connected");
        stream
            .set_read_timeout(Some(Timeout::Answer.duration()))
            .expect("a timeout");
        let _ = stream.write_all(b"{\"method\":\"de.ts13.atomos.Login.ListPeople\"}\0");
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer);
        assert_eq!(answer, Vec::<u8>::new());
    }
    // And why, as logind's sessions say it: this test leads none answered.
    // Said once, not three times: the next line is the daemon's last.
    let why = said
        .recv_timeout(Timeout::Answer.duration())
        .expect("a line");
    let text = text_of(&why, 6, &LOGIN_CONNECTION_NOT_ANSWERED);
    assert!(
        text.contains(&format!("process {} ", std::process::id()))
            && text.contains(" is admitted by none of the rules: not user ")
            && text.ends_with(" by atomos-desktop"),
        "{why}"
    );
    ended_by_sigterm_telling_its_stop(child, &said, &notified);
}

/// The daemon `child` ended by SIGTERM: its last line said on `said`, once
/// it told systemd on `notified` that it stops, so that the line keeps its
/// unit (decision 0256 §1) -- the datagram queued by the time it ended.
fn ended_by_sigterm_telling_its_stop(
    mut child: std::process::Child,
    said: &mpsc::Receiver<String>,
    notified: &UnixDatagram,
) {
    let pid = Pid::from_child(child.id()).expect("its id");
    kill_process(pid, Signal::TERM).expect("signalled");
    assert!(
        run::ended(&child, Timeout::Answer).expect("waited for"),
        "it did not end"
    );
    let status = child.wait().expect("reaped");
    assert!(status.success(), "{status:?}");
    let ending = said
        .recv_timeout(Timeout::Answer.duration())
        .expect("a line");
    assert!(
        text_of(&ending, 6, &LOGIN_ENDING).ends_with(" 15"),
        "{ending}"
    );
    notified.set_nonblocking(true).expect("not waiting");
    let mut told = [0; 64];
    let count = notified.recv(&mut told).expect("told it stops");
    assert_eq!(&told[..count], b"STOPPING=1");
}

#[test]
fn a_command_line_not_as_it_is_to_be_is_refused() {
    for arguments in [
        &[][..],
        &["--socket", "/a"][..],
        &["--attempts", "/a", "--socket", "/b"][..],
        &["verify"][..],
        &["verify", "--attempts", "/a"][..],
    ] {
        let out = Run::new(PROGRAM)
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.status.code(), Some(1), "{arguments:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(lines.len(), 1, "{said}");
        // The usage, which names both ways it is run.
        let text = text_of(lines[0], 3, &LOGIN_NOT_SERVING);
        assert!(
            text.contains("--attempts PATH") && text.contains("verify --socket PATH"),
            "{said}"
        );
    }
}

#[test]
fn a_socket_that_cannot_be_bound_is_said() {
    let directory = tempfile::tempdir().expect("a directory");
    // A directory with something in it where the socket belongs, and a
    // directory that is not there.
    std::fs::create_dir(directory.path().join("taken")).expect("made");
    std::fs::write(directory.path().join("taken").join("x"), "").expect("made");
    // systemd's side of the readiness protocol, the test's: a daemon that
    // ends on its error tells it stops before its last line, which then
    // goes by its stream and keeps its unit (decision 0256 §1).
    let notify = directory.path().join("notify");
    let notified = UnixDatagram::bind(&notify).expect("bound");
    notified.set_nonblocking(true).expect("not waiting");
    for socket in [
        directory.path().join("taken"),
        directory.path().join("missing").join("socket"),
    ] {
        let out = Run::new(PROGRAM)
            .args([
                "--socket".as_ref(),
                socket.as_os_str(),
                "--attempts".as_ref(),
                directory.path().join("attempts").as_os_str(),
            ])
            .env("NOTIFY_SOCKET", &notify)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.status.code(), Some(1));
        let said = String::from_utf8_lossy(&out.stderr);
        let text = text_of(said.trim_end(), 3, &LOGIN_NOT_SERVING);
        assert!(text.contains(&socket.display().to_string()), "{said}");
        let mut told = [0; 64];
        let count = notified.recv(&mut told).expect("told it stops");
        assert_eq!(&told[..count], b"STOPPING=1");
    }
}
