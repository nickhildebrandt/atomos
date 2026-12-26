// SPDX-License-Identifier: GPL-3.0-or-later

//! The program: served in the test's process until it is ended or its
//! connection is lost (the oracle: its exit code, what it said, what the
//! daemon's end read), the end a signal asks for, the connection taken by
//! its number, and the built binary started as the compositor starts it --
//! with the connection at descriptor 3, with nothing there, with something
//! else there, and without a display (its exit codes and its lines).

use std::cell::Cell;
use std::ffi::{CStr, CString};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::ExitCode;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_desktop_testkit::harness::Test;
use atomos_greeter::program::{self, Settings};
use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_TOOLKIT_NOT_STARTED;
use atomos_journal::message::greeter::{
    GREETER_CONNECTION_LOST, GREETER_NOT_CONNECTED, GREETER_POWER_MENU_NOT_OFFERED,
};
use atomos_login_client::connection::{self, REPLY_WITHIN};
use atomos_syscall::process::{ChildStatus, pidfd_send_signal, waitid_pidfd};
use atomos_syscall::spawn::{Descriptor, pidfd_spawn};
use atomos_syscall_process::process::{Signal, WaitIdOptions};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use crate::fakes::{Said, connection, fixed_clock};
use crate::{drained, until};

pub(crate) fn program_tests() -> Vec<Test> {
    vec![
        Test::new(
            "program::the_greeter_serves_until_it_is_ended",
            the_greeter_serves_until_it_is_ended,
        ),
        Test::new(
            "program::a_lost_connection_ends_the_greeter_unavailable",
            a_lost_connection_ends_the_greeter_unavailable,
        ),
        Test::new(
            "program::the_end_is_asked_by_a_signal",
            the_end_is_asked_by_a_signal,
        ),
        Test::new("program::the_socket_is_taken", the_socket_is_taken),
        Test::new(
            "program::the_built_program_ends_saying_why",
            the_built_program_ends_saying_why,
        ),
        Test::new(
            "program::the_program_says_its_version",
            the_program_says_its_version,
        ),
        Test::new(
            "program::the_machine_s_settings_are_the_greeter_s",
            the_machine_s_settings_are_the_greeter_s,
        ),
        Test::new(
            "program::a_binding_refused_leaves_the_messages_english",
            a_binding_refused_leaves_the_messages_english,
        ),
    ]
}

/// The settings of a test: its journal `said`, the run's system bus or none.
fn settings(said: &Said, bus: bool) -> Settings {
    Settings {
        within: Timeout::Answer.duration(),
        journal: said.journal(),
        now: fixed_clock(),
        bus: if bus {
            Box::pin(async { Ok(connection()) })
        } else {
            Box::pin(async { Err(glib::Error::new(gio::IOErrorEnum::NotFound, "no bus here")) })
        },
        fullscreen: bus,
    }
}

/// The daemon's end in a thread of its own: the first call read and
/// answered with an empty list. What it read.
fn answering(ours: UnixStream) -> std::thread::JoinHandle<Vec<u8>> {
    // No bound of its own: the greeter's end closes as the program ends,
    // and the read with it.
    std::thread::spawn(move || {
        let mut frame = Vec::new();
        BufReader::new(&ours)
            .read_until(0, &mut frame)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (&ours)
            .write_all(b"{\"parameters\":{\"people\":[]}}\0")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        frame
    })
}

fn the_greeter_serves_until_it_is_ended() {
    for bus in [false, true] {
        let (ours, theirs) =
            UnixStream::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let daemon = answering(ours);
        let said = Said::default();
        let code = program::serve(
            settings(&said, bus),
            theirs,
            glib::timeout_future(Duration::from_millis(500)),
        );
        assert_eq!(code, ExitCode::SUCCESS);
        let frame = daemon
            .join()
            .unwrap_or_else(|_| panic!("the daemon's end ended"));
        assert_eq!(
            frame,
            b"{\"method\":\"de.ts13.atomos.Login.ListPeople\",\"parameters\":{}}\0"
        );
        // Without the bus, the power menu offers nothing, which is said,
        // first, with the bus's error.
        let entries = said.entries();
        assert_eq!(
            said.holds(&GREETER_POWER_MENU_NOT_OFFERED, "no bus here"),
            !bus,
            "{entries:?}"
        );
        if !bus {
            assert_eq!(said.said()[0], GREETER_POWER_MENU_NOT_OFFERED.name);
            assert_eq!(entries[0].priority, Priority::Notice);
        }
    }
}

fn a_lost_connection_ends_the_greeter_unavailable() {
    let (ours, theirs) =
        UnixStream::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drop(ours);
    let said = Said::default();
    let started = Instant::now();
    let code = program::serve(settings(&said, false), theirs, std::future::pending());
    assert_eq!(code, ExitCode::from(program::UNAVAILABLE));
    // "Authentication error" was read first.
    assert!(started.elapsed() >= atomos_greeter_model::conversation::SHORTEST_READING);
    assert!(
        said.holds(
            &GREETER_CONNECTION_LOST,
            "the login daemon's connection failed"
        ),
        "{:?}",
        said.entries()
    );
}

fn the_end_is_asked_by_a_signal() {
    for signal in ["TERM", "INT"] {
        let ended = Rc::new(Cell::new(false));
        let kept = ended.clone();
        let waiting = program::ended_by_signal();
        glib::MainContext::default().spawn_local(async move {
            waiting.await;
            kept.set(true);
        });
        // Waited for, so that GLib holds the signals before one is sent.
        drained();
        let output = Run::new("kill")
            .args(["-s", signal, &std::process::id().to_string()])
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(output.status.success(), "kill -s {signal}");
        until(&format!("SIG{signal} ends the greeter"), || ended.get());
    }
}

fn the_socket_is_taken() {
    // A number other than 3 is refused before anything is taken.
    for value in ["seven", "2", "03", ""] {
        assert!(matches!(
            connection::taken(value),
            Err(connection::Error::Number { .. })
        ));
    }
    // The one descriptor taken is kept where it is a Unix socket.
    let (ours, theirs) =
        UnixStream::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let kept = connection::socket(vec![theirs.into()])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drop(ours);
    let mut byte = [0_u8; 1];
    assert_eq!((&kept).read(&mut byte).ok(), Some(0));
    // Any other descriptor is refused, and closed; and so are none and
    // two.
    let file = std::fs::File::open("/dev/null")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        connection::socket(vec![file.into()])
            .map(drop)
            .map_err(|error| atomos_error::said(&error)),
        Err("the descriptor 3 is no Unix socket".to_owned())
    );
    assert!(matches!(
        connection::socket(Vec::new()),
        Err(connection::Error::Socket)
    ));
    let (one, two) =
        UnixStream::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(matches!(
        connection::socket(vec![one.into(), two.into()]),
        Err(connection::Error::Socket)
    ));
}

/// The binary started as the compositor starts the greeter, by
/// `pidfd_spawn`: standard input `/dev/null`, standard output the test's,
/// standard error `said`, `socket` at descriptor 3 where there is one and
/// nothing else; the test's environment with `ATOMOS_LOGIN_SOCKET=3`, less
/// the display's where `displayed` is false. Its pidfd.
#[expect(
    clippy::disallowed_methods,
    reason = "starts the greeter as the compositor starts it (ci/owners.tsv), the test's own standard output handed to it, so that what the program says reaches cargo's harness with the test: a channel handed to a child (CONTRIBUTING.md \u{a7}6b)"
)]
fn started(socket: Option<BorrowedFd<'_>>, said: BorrowedFd<'_>, displayed: bool) -> OwnedFd {
    let program =
        CString::new(env!("CARGO_BIN_EXE_atomos-greeter")).unwrap_or_else(|error| failed(&error));
    let hidden = [
        "WAYLAND_DISPLAY",
        "WAYLAND_SOCKET",
        "DISPLAY",
        "XDG_RUNTIME_DIR",
    ];
    let mut environment: Vec<CString> = std::env::vars_os()
        .filter(|(name, _)| name.as_bytes() != connection::VARIABLE.as_bytes())
        .filter(|(name, _)| {
            displayed || !hidden.iter().any(|hide| name.as_bytes() == hide.as_bytes())
        })
        .map(|(name, value)| {
            CString::new([name.as_bytes(), b"=", value.as_bytes()].concat())
                .unwrap_or_else(|error| failed(&error))
        })
        .collect();
    environment.push(
        CString::new(format!("{}={}", connection::VARIABLE, connection::NUMBER))
            .unwrap_or_else(|error| failed(&error)),
    );
    let environment: Vec<&CStr> = environment.iter().map(CString::as_c_str).collect();
    let null = std::fs::File::open("/dev/null").unwrap_or_else(|error| failed(&error));
    let output = std::io::stdout();
    let mut descriptors = vec![
        Descriptor {
            source: null.as_fd(),
            number: 0,
        },
        Descriptor {
            source: output.as_fd(),
            number: 1,
        },
        Descriptor {
            source: said,
            number: 2,
        },
    ];
    descriptors.extend(socket.map(|source| Descriptor { source, number: 3 }));
    pidfd_spawn(&program, &[program.as_c_str()], &environment, &descriptors)
        .unwrap_or_else(|error| failed(&error))
}

/// The binary started with `socket` at descriptor 3: its exit code, and
/// what it said on standard error.
fn run_started(socket: Option<BorrowedFd<'_>>, displayed: bool) -> (ChildStatus, String) {
    let (mut reader, writer) =
        std::io::pipe().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let process = started(socket, writer.as_fd(), displayed);
    drop(writer);
    // A process's pidfd is readable once it ended (pidfd_open(2)).
    if !atomos_testkit::peers::readable(&process, Timeout::Start) {
        let _ = pidfd_send_signal(&process, Signal::KILL);
        panic!("the greeter did not end in time");
    }
    let status = waitid_pidfd(&process, WaitIdOptions::EXITED | WaitIdOptions::NOHANG)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .unwrap_or_else(|| panic!("the greeter's pidfd was readable before it ended"));
    let mut said = String::new();
    reader
        .read_to_string(&mut said)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (status, said)
}

/// A failure of the test's own setting up.
fn failed<T>(error: &dyn std::error::Error) -> T {
    panic!("{}", atomos_error::said(error))
}

/// The binary run with `environment` changed: its exit code and what it
/// said on standard error.
fn run(variable: Option<&str>) -> (Option<i32>, String) {
    let mut run = Run::new(env!("CARGO_BIN_EXE_atomos-greeter")).env_remove(connection::VARIABLE);
    if let Some(value) = variable {
        run = run.env(connection::VARIABLE, value);
    }
    let output = run
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Whether `said`, what the program said on its standard error, holds an
/// entry of `message` at `priority` that names `datum`: a line that begins
/// with the entry's priority and its message's name, `<3>[name] `, as a
/// stream shows an entry -- read by its identity, never by its prose
/// (decision 0256).
fn said_as(
    said: &str,
    priority: Priority,
    message: &atomos_journal::message::Message,
    datum: &str,
) -> bool {
    let entry = format!("<{}>[{}] ", priority.level(), message.name);
    said.lines()
        .any(|line| line.starts_with(&entry) && line.contains(datum))
}

fn the_built_program_ends_saying_why() {
    let unavailable = ChildStatus::Exited(i32::from(program::UNAVAILABLE));
    let refused =
        |said: &str, datum: &str| said_as(said, Priority::Error, &GREETER_NOT_CONNECTED, datum);
    // Started by no compositor.
    let (code, said) = run(None);
    assert_eq!(code, Some(i32::from(program::UNAVAILABLE)), "{said}");
    assert!(refused(&said, "ATOMOS_LOGIN_SOCKET is not set"), "{said}");
    // A number the compositor does not place the connection at.
    let (code, said) = run(Some("4"));
    assert_eq!(code, Some(i32::from(program::UNAVAILABLE)), "{said}");
    assert!(
        refused(
            &said,
            "ATOMOS_LOGIN_SOCKET=\"4\" names no descriptor the compositor hands on: it is 3"
        ),
        "{said}"
    );
    // Named, and nothing at 3.
    let (status, said) = run_started(None, true);
    assert_eq!(status, unavailable, "{said}");
    assert!(
        refused(
            &said,
            "the descriptor 3 could not be taken: Bad file descriptor"
        ),
        "{said}"
    );
    // A file at 3 that is no socket.
    let file = std::fs::File::open("/dev/null")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (status, said) = run_started(Some(file.as_fd()), true);
    assert_eq!(status, unavailable, "{said}");
    assert!(
        refused(&said, "the descriptor 3 is no Unix socket"),
        "{said}"
    );
    // The connection, and no display to show the screen on.
    let (ours, theirs) =
        UnixStream::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (status, said) = run_started(Some(theirs.as_fd()), false);
    drop(ours);
    assert_eq!(
        status,
        ChildStatus::Exited(i32::from(program::SOFTWARE)),
        "{said}"
    );
    assert!(
        said_as(&said, Priority::Critical, &APP_TOOLKIT_NOT_STARTED, ""),
        "{said}"
    );
}

/// `--version` says the program and its version, as every atomos program
/// does (decision 0068), and opens nothing.
fn the_program_says_its_version() {
    let output = Run::new(env!("CARGO_BIN_EXE_atomos-greeter"))
        .args(["--version"])
        .env_remove(connection::VARIABLE)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-greeter"))
    );
}

fn the_machine_s_settings_are_the_greeter_s() {
    let machine = program::machine();
    assert_eq!(machine.within, REPLY_WITHIN);
    assert!(machine.fullscreen);
    assert!((machine.now)().is_some());
    assert_eq!(
        format!("{machine:?}"),
        "Settings { within: 60s, fullscreen: true, .. }"
    );
}

fn a_binding_refused_leaves_the_messages_english() {
    atomos_desktop_kit::translation::bind_or_warn(
        atomos_greeter::messages::DOMAIN,
        Path::new("/nonexistent/a\0b"),
    );
    assert_eq!(
        atomos_greeter::messages::translated(atomos_greeter_model::text::NOT_LISTED),
        "Not listed?"
    );
    atomos_desktop_kit::translation::bind_or_warn(
        atomos_greeter::messages::DOMAIN,
        Path::new(atomos_desktop_kit::program::LOCALE_DIRECTORY),
    );
}
