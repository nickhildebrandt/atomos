// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon as systemd starts it (`sd_listen_fds(3)`): the terminal's
//! controlling side handed at descriptor 3 under the name `controller`,
//! `LISTEN_PID` its own process and `LISTEN_FDS` one; the test the
//! terminal's program, on the terminal side. And what it refuses: nothing
//! handed, and a descriptor handed that is no controlling side; and its
//! answer to `--version`.
//!
//! A test binary of its own: a descriptor is handed by being inherited, not
//! close-on-exec, and a program any other test started meanwhile would
//! inherit it too. Its own tests may hand each other's programs theirs:
//! a descriptor inherited beside the one at 3 is never read or written by
//! the daemon, and a daemon that holds another's controlling side open
//! changes nothing the tests see, as the program's end is its terminal
//! side's closing.

use std::io::{Read as _, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::process::{Child, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use atomos_monotonic::{Monotonic, Now as _};
use atomos_syscall::io::{FdFlags, fcntl_setfd};
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_syscall_process::termios::{self, InputModes, LocalModes, OptionalActions, OutputModes};
use atomos_testkit::run::{self, Run};
use atomos_testkit::timeout::Timeout;

/// The program under test.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-terminald");

/// What a program writes while no view is attached in the measurement: the
/// study rustterminal's 81,155,268 bytes (section 4).
const MEASURED: usize = 81_155_268;

/// What a program writes while no view is attached in the test: 8 MiB,
/// some 600 times what the terminal holds unread (12 KiB to 20 KiB), so
/// that a daemon that read it late, or stopped reading, would hold the
/// program's writes; a tenth of the measurement's, as the test runs
/// unoptimised.
const WRITTEN: usize = 8 * 1024 * 1024;

/// The shell's words that start the program as systemd does: its own
/// process ID in `LISTEN_PID`, which only the process knows before it runs
/// the program -- a shell that executes it in its place keeps it -- and
/// `handed`, `$1`, at 3, or nothing open at 3 where nothing is handed.
fn as_systemd(handed: Option<&OwnedFd>) -> Vec<String> {
    let Some(handed) = handed else {
        return vec![
            "-c".to_owned(),
            "LISTEN_PID=$$; export LISTEN_PID; exec \"$0\" 3<&-".to_owned(),
            PROGRAM.to_owned(),
        ];
    };
    vec![
        "-c".to_owned(),
        "LISTEN_PID=$$; export LISTEN_PID; exec \"$0\" 3<&\"$1\"".to_owned(),
        PROGRAM.to_owned(),
        handed.as_raw_fd().to_string(),
    ]
}

/// `descriptor` made to be inherited by the program.
fn inherited(descriptor: OwnedFd) -> OwnedFd {
    fcntl_setfd(&descriptor, FdFlags::empty()).expect("inherited by the program");
    descriptor
}

/// The program started on `handed`, named `controller`, as systemd starts
/// it -- or told one descriptor is handed where none is --, its lines
/// kept.
fn started(handed: Option<&OwnedFd>) -> Child {
    run::command("sh")
        .args(as_systemd(handed))
        .env("LISTEN_FDS", "1")
        .env("LISTEN_FDNAMES", "controller")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the program started")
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

/// The terminal side of the pseudo-terminal at `path`, as a full-screen
/// program holds it: raw, no echo, nothing translated.
fn raw_side(path: &std::path::Path) -> std::fs::File {
    let side = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("the terminal side");
    let was = termios::tcgetattr(&side).expect("its settings");
    let raw = was
        .with_local_modes(
            was.local_modes()
                - LocalModes::ECHO
                - LocalModes::ICANON
                - LocalModes::ISIG
                - LocalModes::IEXTEN,
        )
        .with_input_modes(was.input_modes() - InputModes::ICRNL - InputModes::IXON)
        .with_output_modes(was.output_modes() - OutputModes::OPOST);
    termios::tcsetattr(&side, OptionalActions::Flush, &raw).expect("raw");
    side
}

/// The daemon started on a new terminal, and the terminal's side as its
/// program holds it.
fn daemon_and_program() -> (Child, std::fs::File) {
    let terminal = atomos_syscall::pseudo_terminal::open().expect("a pseudo-terminal");
    let path = terminal.path();
    let controller = inherited(terminal.controller);
    let program = started(Some(&controller));
    drop(controller);
    (program, raw_side(&path))
}

/// `written` bytes written on `side` by a thread of the program's, in
/// lines of plain text, of SGR colours and of UTF-8 with wide characters
/// and emoji, then the screen cleared, a word, and a question for the
/// cursor's place: how long from the first byte to the answer, which is
/// the cursor's place after the word, as the answer comes only once the
/// daemon read all before it. Each write, and the answer, is waited for
/// within a bound.
fn written_while_detached(side: std::fs::File, written: usize) -> Duration {
    let mut writer = side.try_clone().expect("the program's output");
    let began = Monotonic.now();
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        let lines = [
            "cargo build: compiling atomos-terminald v0.1.0, warning: unused, note: see\r\n",
            "\x1b[1;32m   Compiling\x1b[0m atomos-\x1b[33mterminal\x1b[0m-emulator \x1b[2m(crates)\x1b[0m\r\n",
            "Gr\u{fc}\u{df}e \u{65e5}\u{672c}\u{8a9e}\u{7aef}\u{672b} \u{1f642}\u{1f680} na\u{ef}ve fa\u{e7}ade e\u{301}\r\n",
        ]
        .concat();
        let mut left = written;
        while left > 0 {
            let part = &lines.as_bytes()[..left.min(lines.len())];
            writer.write_all(part).expect("written");
            left -= part.len();
        }
        writer.write_all(b"\x1b[H\x1b[2Jend\x1b[6n").expect("asked");
        done.send(()).expect("told");
    });
    finished
        .recv_timeout(Timeout::Start.duration())
        .expect("the program never waits for long");
    // The answer read by a thread of its own, waited for within a bound.
    let (said, heard) = mpsc::channel();
    std::thread::spawn(move || {
        let mut answer = [0; 6];
        let read = (&side).read_exact(&mut answer).map(|()| answer);
        said.send(read.map_err(|error| atomos_error::said(&error)))
            .expect("told");
    });
    let answer = heard
        .recv_timeout(Timeout::Answer.duration())
        .expect("an answer");
    let took = Monotonic.now().saturating_duration_since(began);
    assert_eq!(answer, Ok(*b"\x1b[1;4R"));
    took
}

/// Verifies: REQ-TERMINAL-11. Technique: scenario, 8 MiB written with no
/// view attached. Oracle: specification -- every write of the program
/// completes -- and the answer to a question after the last byte, which
/// comes only once everything before it was read.
///
/// A program writes 8 MiB into a terminal no view shows: every write
/// completes, as the daemon reads whatever is written, and the question
/// it asks after the last byte is answered from the screen they left.
/// systemd's stop then ends the daemon in order.
#[test]
fn megabytes_written_while_no_view_is_attached_are_read_and_every_write_completes() {
    let (program, side) = daemon_and_program();
    written_while_detached(side, WRITTEN);
    let pid = Pid::from_child(program.id()).expect("its process");
    kill_process(pid, Signal::TERM).expect("stopped");
    let (status, said) = ended(program);
    assert_eq!(status, Some(0), "{said}");
    assert_eq!(said, "");
}

/// The study rustterminal's budget "81 MB written detached in <= 2 s"
/// (section 5), on the wall clock: a measurement (CONTRIBUTING §5d rule
/// 45), run by hand, in release, on a quiet machine:
///
/// `cargo test --release -p atomos-terminald --test program -- --ignored --nocapture`
#[test]
#[ignore = "a measurement: run it with --ignored when the daemon's read of what a program writes is to be timed, built for release on a quiet machine"]
fn a_measurement_of_81_megabytes_written_while_no_view_is_attached() {
    let mut took = Vec::new();
    for _ in 0..5 {
        let (program, side) = daemon_and_program();
        took.push(written_while_detached(side, MEASURED));
        let pid = Pid::from_child(program.id()).expect("its process");
        kill_process(pid, Signal::TERM).expect("stopped");
        assert_eq!(ended(program).0, Some(0));
    }
    took.sort_unstable();
    println!(
        "81,155,268 bytes written while no view is attached, read in: {took:?}, median {:?}",
        took[2]
    );
}

/// Verifies: REQ-TERMINAL-13. Technique: partition -- nothing handed, one
/// descriptor said to be handed and none open, and a descriptor handed
/// that is no controlling side (a pipe; the terminal side of a
/// pseudo-terminal). Oracle: specification.
///
/// A daemon handed no controlling side under its name serves nothing: it
/// says why and ends with a failure.
#[test]
fn a_daemon_handed_no_controlling_side_says_so_and_ends_failing() {
    let out = Run::new(PROGRAM)
        .env_remove("LISTEN_FDS")
        .env_remove("LISTEN_PID")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert_eq!(
        said,
        "<3>[terminald-ended] no descriptor was handed as controller\n"
    );
    let (status, said) = ended(started(None));
    assert_eq!(status, Some(1), "{said}");
    assert_eq!(
        said,
        "<3>[terminald-ended] the descriptors systemd handed in could not be taken: descriptor 3 \
         is not open\n"
    );
    let (reading, _writing) = std::io::pipe().expect("a pipe");
    let terminal = atomos_syscall::pseudo_terminal::open().expect("a pseudo-terminal");
    let side = std::fs::File::open(terminal.path()).expect("the terminal side");
    for handed in [OwnedFd::from(reading), OwnedFd::from(side)] {
        let (status, said) = ended(started(Some(&inherited(handed))));
        assert_eq!(status, Some(1), "{said}");
        assert_eq!(
            said,
            "<3>[terminald-ended] what was handed as controller is no pseudo-terminal's controlling \
             side: Inappropriate ioctl for device (os error 25)\n"
        );
    }
}

/// Verifies: REQ-BUILD-5. Technique: scenario, `--version`. Oracle:
/// specification, decision 0068's line.
///
/// Asked for its version, the daemon says the one line every atomos program
/// says and ends, taking no descriptor.
#[test]
fn the_daemon_says_its_version_and_the_commit_it_was_built_from() {
    let out = Run::new(PROGRAM)
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-terminald"))
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}
