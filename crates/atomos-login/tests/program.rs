// SPDX-License-Identifier: Apache-2.0

//! The program: its command line, the socket it binds and opens to every
//! account, a connection of a process that is neither the greeter nor a
//! lock screen closed unanswered, and its end on SIGTERM; and which list of
//! compromised passwords it carries: the common one every machine has, of
//! the three `atomos-password-policy` ships (decision 0270's amendment of
//! 2026-12-23).

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::process::Stdio;
use std::sync::mpsc;

use atomos_cryptography::tls::Uninterrupted;
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::run::{self, Run};
use atomos_testkit::timeout::Timeout;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-login");

/// The lists `atomos-password-policy` ships, by their files.
const LISTS: [&str; 3] = ["common", "extensive", "extensive-standard"];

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

/// Verifies: REQ-LOGIN-57, REQ-LOGIN-16, REQ-LOGIN-36, REQ-LOGIN-54. Technique: partition.
/// Oracle: observation (systemd's notify socket, the socket's mode and the program's journal
/// lines).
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
        let first = atomos_testkit::waited::received(&said, Timeout::Start).expect("a line");
        let (priority, end) = if failures == Failures::Broken {
            (
                4,
                "every account waits an hour, and the file is written anew so",
            )
        } else {
            (3, "Is a directory (os error 21)")
        };
        assert!(
            first.starts_with(&format!(
                "<{priority}>atomos-login: the failed attempts in "
            )) && first.ends_with(end),
            "{first}"
        );
    }
    let serving = atomos_testkit::waited::received(&said, Timeout::Start).expect("a line");
    assert_eq!(
        serving,
        format!(
            "<6>atomos-login: serving de.ts13.atomos.Login on {}",
            socket.display()
        )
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
    let why = atomos_testkit::waited::received(&said, Timeout::Answer).expect("a line");
    assert!(
        why.starts_with("<6>atomos-login: a connection is not answered: process ")
            && why.contains(" is admitted by none of the rules: not user ")
            && why.ends_with(" by atomos-desktop"),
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
    let status = run::reaped(&mut child, Timeout::Answer).expect("reaped");
    assert!(status.success(), "{status:?}");
    let ending = atomos_testkit::waited::received(said, Timeout::Answer).expect("a line");
    assert_eq!(ending, "<6>atomos-login: ending on signal 15");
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
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "<3>atomos-login: usage: atomos-login --socket PATH --attempts PATH | atomos-login \
             verify --socket PATH\n"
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
        assert!(
            said.starts_with(&format!(
                "<3>atomos-login: the socket {} could not be bound",
                socket.display()
            )),
            "{said}"
        );
        let mut told = [0; 64];
        let count = notified.recv(&mut told).expect("told it stops");
        assert_eq!(&told[..count], b"STOPPING=1");
    }
}

#[test]
fn it_carries_the_common_list_of_compromised_passwords_alone() {
    // The lists' crate, wherever it lies: the folder whose manifest names
    // it.
    let policy = atomos_testkit::workspace::crate_directories(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates"),
    )
    .expect("the crates listed")
    .into_iter()
    .find(|directory| {
        std::fs::read_to_string(directory.join("Cargo.toml")).is_ok_and(|manifest| {
            manifest
                .lines()
                .any(|line| line == "name = \"atomos-password-policy\"")
        })
    })
    .expect("atomos-password-policy's folder");
    // A list is known by its first 40 bytes, its magic and its SHA-256; the
    // linker keeps the one list the daemon calls.
    let program = std::fs::read(PROGRAM).expect("the program");
    let carried: Vec<&str> = LISTS
        .into_iter()
        .filter(|name| {
            let list = std::fs::read(policy.join("data").join(name)).expect("the list");
            program.windows(40).any(|window| *window == list[..40])
        })
        .collect();
    assert_eq!(carried, ["common"]);
}
