// SPDX-License-Identifier: Apache-2.0

//! The program: its command line, the socket systemd hands it -- served,
//! and a start without it or with a hand-over that cannot be taken ended,
//! said --, a connection of a process that is neither the greeter nor a
//! lock screen closed unanswered, and its end on SIGTERM. What it says on
//! its standard error -- text, as no journal listens -- is read by each
//! line's priority and its message's name, and the data it names.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixStream};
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

/// Whether `line` is an entry of atomos-journal's, written on a stream --
/// the daemon's --, and not a line of `systemd-socket-activate`'s.
fn is_entry(line: &str) -> bool {
    line.starts_with('<')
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

/// Where the socket systemd hands the daemon listens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// At a path, as its socket unit's does.
    Path,
    /// In the abstract namespace of unix(7), at no path: the daemon names
    /// it as one with no path.
    Abstract,
}

/// Requirement: the daemon serves the socket systemd hands it and binds
/// none itself (D-20261226-1701, study stopgaps A-10). Technique: one case
/// per state of the attempts' file, and a socket at no path. Oracle:
/// `sd_listen_fds(3)`, as systemd's own `systemd-socket-activate` hands a
/// socket, and `sd_notify(3)`'s `READY=1`.
#[test]
fn it_serves_the_socket_systemd_hands_it_closes_on_anybody_else_and_ends_on_sigterm() {
    for (failures, place) in [
        (Failures::Missing, Place::Path),
        (Failures::Broken, Place::Path),
        (Failures::Directory, Place::Path),
        (Failures::Missing, Place::Abstract),
    ] {
        served(failures, place);
    }
}

/// The program started with `failures` by `systemd-socket-activate` at the
/// first connection to its socket at `place`, connected to and ended.
fn served(failures: Failures, place: Place) {
    let directory = tempfile::Builder::new()
        .prefix("atomos-login-")
        .tempdir()
        .expect("a directory");
    let socket = directory.path().join("socket");
    // The abstract socket's name, the test process's own.
    let name = format!("atomos-login-{}", std::process::id());
    let (listen, named) = match place {
        Place::Path => (socket.display().to_string(), socket.display().to_string()),
        Place::Abstract => (format!("@{name}"), "a socket with no path".to_owned()),
    };
    let address = match place {
        Place::Path => SocketAddr::from_pathname(&socket),
        Place::Abstract => SocketAddr::from_abstract_name(name.as_bytes()),
    }
    .expect("an address");
    let kept = directory.path().join("attempts");
    match failures {
        Failures::Missing => {}
        Failures::Broken => std::fs::write(&kept, "not a run\n").expect("broken"),
        Failures::Directory => std::fs::create_dir(&kept).expect("a directory"),
    }
    // systemd's side of the readiness protocol, the test's.
    let notify = directory.path().join("notify");
    let notified = UnixDatagram::bind(&notify).expect("bound");
    let (mut child, said) = activated(&[&listen], &notify, &kept);
    // This test is no greeter and no lock screen: closed, unanswered, each
    // time it connects -- the first connection starts the daemon.
    for _ in 0..3 {
        closed_unanswered(&address);
    }
    // Ready once serving.
    let mut ready = [0; 64];
    let count = Uninterrupted::new(&notified, Timeout::Start.duration())
        .received(|socket| socket.recv(&mut ready))
        .expect("told");
    assert_eq!(&ready[..count], b"READY=1");
    let pid = Pid::from_child(child.id()).expect("its id");
    kill_process(pid, Signal::TERM).expect("signalled");
    assert!(
        run::ended(&child, Timeout::Answer).expect("waited for"),
        "it did not end"
    );
    let status = child.wait().expect("reaped");
    assert!(status.success(), "{status:?}");
    // Everything the daemon said, its standard error closed at its end.
    let entries: Vec<String> = said.iter().filter(|line| is_entry(line)).collect();
    said_while_served(&entries, failures, (&kept, &named));
}

/// The daemon started by `systemd-socket-activate` listening at each of
/// `listens`, once it says it listens: told to tell its readiness at `notify` and to
/// keep its attempts at `kept`; and every line it and the daemon say on
/// their standard error, as they say them. The daemon's environment is the
/// variables named here and the protocol's, as a service's is its
/// manager's; a build measured for coverage keeps its place to count in,
/// where it has one.
fn activated(
    listens: &[&str],
    notify: &std::path::Path,
    kept: &std::path::Path,
) -> (std::process::Child, mpsc::Receiver<String>) {
    let mut child = run::orphanless("systemd-socket-activate")
        .args(listens.iter().map(|listen| format!("--listen={listen}")))
        .arg(format!("--setenv=NOTIFY_SOCKET={}", notify.display()))
        .arg("--setenv=LLVM_PROFILE_FILE")
        .arg("--")
        .arg(PROGRAM)
        .arg("--attempts")
        .arg(kept)
        // What systemd-socket-activate says goes to its standard error,
        // whatever the test runs under.
        .env("SYSTEMD_LOG_TARGET", "console")
        .env_remove("JOURNAL_STREAM")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("systemd-socket-activate, of Debian's systemd");
    let stderr = child.stderr.take().expect("its standard error");
    let (lines, said) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else { return };
            if lines.send(line).is_err() {
                return;
            }
        }
    });
    // Nothing runs behind the socket until it listens and is connected to:
    // systemd-socket-activate says it listens before anybody connects.
    let mut before = Vec::new();
    while !before
        .last()
        .is_some_and(|line: &String| line.starts_with("Listening on "))
    {
        before.push(
            said.recv_timeout(Timeout::Start.duration())
                .unwrap_or_else(|_| panic!("not said it listens: {before:?}")),
        );
    }
    (child, said)
}

/// A connection to the daemon at `address`, asking it to list the people,
/// closed unanswered: this test is neither the greeter nor a lock screen.
#[expect(
    clippy::disallowed_methods,
    reason = "the test's connection to the program, read by the standard library's read_to_end, which makes an interrupted read again; a program that never closes it fails the test at the timeout (CONTRIBUTING.md §5d rule 38)"
)]
fn closed_unanswered(address: &SocketAddr) {
    let mut stream = UnixStream::connect_addr(address).expect("connected");
    stream
        .set_read_timeout(Some(Timeout::Start.duration()))
        .expect("a timeout");
    let _ = stream.write_all(b"{\"method\":\"de.ts13.atomos.Login.ListPeople\"}\0");
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    assert_eq!(answer, Vec::<u8>::new());
}

/// The daemon's `entries`, once it ended, for a start with `failures` in
/// the attempts' file `kept` and its socket `named` as it says it: the
/// attempts' file unread where it was, serving on the socket handed, why
/// this test was not answered, and the end.
fn said_while_served(
    entries: &[String],
    failures: Failures,
    (kept, named): (&std::path::Path, &str),
) {
    let mut entries = entries.iter().map(String::as_str);
    if failures != Failures::Missing {
        let first = entries.next().expect("a line");
        let (level, message) = if failures == Failures::Broken {
            (4, &LOGIN_ATTEMPTS_UNREAD)
        } else {
            (3, &LOGIN_ATTEMPTS_UNREAD_UNWRITTEN)
        };
        let text = text_of(first, level, message);
        assert!(text.contains(&kept.display().to_string()), "{first}");
    }
    let rest: Vec<&str> = entries.collect();
    // Serving on the socket handed, named by its path, or as one with none;
    // and why this test is not answered, as logind's sessions say it --
    // said once, not three times --, the two in either order, as two
    // threads say them; the end last.
    let [between @ .., ending] = rest.as_slice() else {
        panic!("no entry: {rest:?}")
    };
    assert_eq!(between.len(), 2, "{rest:?}");
    let at = between
        .iter()
        .position(|line| line.starts_with(&format!("<6>[{}] ", LOGIN_SERVING.name)))
        .unwrap_or_else(|| panic!("not said serving: {rest:?}"));
    let (serving, why) = (between[at], between[1 - at]);
    let text = text_of(serving, 6, &LOGIN_SERVING);
    assert!(
        text.contains(atomos_login::protocol::INTERFACE) && text.ends_with(&format!(" on {named}")),
        "{serving}"
    );
    let text = text_of(why, 6, &LOGIN_CONNECTION_NOT_ANSWERED);
    assert!(
        text.contains(&format!("process {} ", std::process::id()))
            && text.contains(" is admitted by none of the rules: not user ")
            && text.ends_with(" by atomos-desktop"),
        "{why}"
    );
    assert!(
        text_of(ending, 6, &LOGIN_ENDING).ends_with(" 15"),
        "{ending}"
    );
}

/// What the program said on its standard error, started with `arguments`
/// as `sh` starts it after `shell` -- the shell setting the variables of
/// a hand-over in the process that becomes the program --, the variables
/// `LISTEN_FDS` given: its status, and each entry's text of
/// [`LOGIN_NOT_SERVING`] at error.
fn not_served(shell: &str, fds: Option<&str>, arguments: &[&str]) -> (Option<i32>, Vec<String>) {
    let started = Run::new("sh")
        .args(["-c", &format!("{shell}exec \"$0\" \"$@\""), PROGRAM])
        .args(arguments)
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .env_remove("LISTEN_FDNAMES");
    let started = match fds {
        Some(fds) => started.env("LISTEN_FDS", fds),
        None => started,
    };
    let out = started
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stderr);
    let texts = said
        .lines()
        .map(|line| text_of(line, 3, &LOGIN_NOT_SERVING).to_owned())
        .collect();
    (out.status.code(), texts)
}

/// Requirement: a daemon started without the socket its socket unit hands
/// it ends, and says why (CONTRIBUTING §6a). Technique: partition, no
/// hand-over at all. Oracle: `sd_listen_fds(3)`: no `LISTEN_PID`, no
/// socket.
#[test]
fn a_start_without_its_socket_ends_and_says_so() {
    let directory = tempfile::tempdir().expect("a directory");
    let kept = directory.path().join("attempts");
    let kept = kept.to_str().expect("a path of text");
    let (status, texts) = not_served("", None, &["--attempts", kept]);
    assert_eq!(status, Some(1));
    assert_eq!(
        texts,
        ["it is started by its socket alone, and systemd handed it none"]
    );
}

/// Requirement: a daemon handed more sockets than the one its socket unit
/// hands it serves none and ends, saying so in the words every service
/// started by its one socket says it (`Inherited::one_listening`).
/// Technique: partition, two sockets handed. Oracle: `sd_listen_fds(3)`,
/// `LISTEN_FDS=2` as `systemd-socket-activate` hands two `--listen`s.
#[test]
fn a_start_handed_two_sockets_serves_neither_and_ends() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-login-")
        .tempdir()
        .expect("a directory");
    let first = directory.path().join("first");
    let second = directory.path().join("second");
    let listens = [
        first.to_str().expect("a path of text"),
        second.to_str().expect("a path of text"),
    ];
    let notify = directory.path().join("notify");
    let (mut child, said) = activated(&listens, &notify, &directory.path().join("attempts"));
    // A connection, so that a daemon started for the first one starts.
    let _connected = UnixStream::connect(&first).expect("connected");
    assert!(
        run::ended(&child, Timeout::Answer).expect("waited for"),
        "it did not end"
    );
    let status = child.wait().expect("reaped");
    assert_eq!(status.code(), Some(1), "{status:?}");
    let texts: Vec<String> = said
        .iter()
        .filter(|line| is_entry(line))
        .map(|line| text_of(&line, 3, &LOGIN_NOT_SERVING).to_owned())
        .collect();
    assert_eq!(
        texts,
        ["it is started by its socket alone, and systemd handed it none"]
    );
}

/// Requirement: a hand-over that cannot be taken is said, and the daemon
/// ends as one started without its socket (CONTRIBUTING §6a). Technique:
/// partition, a count systemd's protocol cannot have handed: one
/// descriptor counted, none open at 3. Oracle: `sd_listen_fds(3)`.
#[test]
fn a_hand_over_that_cannot_be_taken_is_said_and_ends_the_daemon() {
    let directory = tempfile::tempdir().expect("a directory");
    let kept = directory.path().join("attempts");
    let kept = kept.to_str().expect("a path of text");
    // The shell sets `LISTEN_PID` to its own ID and is the program then,
    // as systemd sets it in the process it starts.
    let (status, texts) = not_served(
        "LISTEN_PID=$$; export LISTEN_PID; ",
        Some("1"),
        &["--attempts", kept],
    );
    assert_eq!(status, Some(1));
    assert_eq!(
        texts,
        [
            "what systemd handed it could not be taken: descriptor 3 is not open",
            "it is started by its socket alone, and systemd handed it none",
        ]
    );
}

#[test]
fn a_command_line_not_as_it_is_to_be_is_refused() {
    for arguments in [
        &[][..],
        &["--socket", "/a"][..],
        // The socket is systemd's to hand, never the command line's to name.
        &["--socket", "/a", "--attempts", "/b"][..],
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
