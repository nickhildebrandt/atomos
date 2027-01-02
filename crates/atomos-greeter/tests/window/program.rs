// SPDX-License-Identifier: GPL-3.0-or-later

//! The program: served in the test's process until it is ended or its
//! connection is lost (the oracle: its exit code, what it said, what the
//! daemon's end read), the end a signal asks for, the connection made to
//! the daemon's socket at its path, and the built binary started as its
//! unit starts it -- with `--login-socket` and a socket listening there,
//! without the option, without its path, with a relative path, with an
//! argument it does not know, and with nobody listening (its exit codes,
//! its lines, and who connected); and its command line answered as its
//! tree says.

use std::cell::Cell;
use std::ffi::{CStr, CString};
use std::io::{BufRead as _, BufReader, PipeReader, Read as _, Write as _};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_desktop_testkit::harness::Test;
use atomos_greeter::program::{self, LOGIN_SOCKET, Settings};
use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_TOOLKIT_NOT_STARTED;
use atomos_journal::message::greeter::{
    GREETER_CONNECTION_LOST, GREETER_NOT_CONNECTED, GREETER_POWER_MENU_NOT_OFFERED,
};
use atomos_login_client::connection::{self, REPLY_WITHIN};
use atomos_syscall::net::sockopt::socket_peercred;
use atomos_syscall::process::{ChildStatus, pidfd_send_signal, waitid_pidfd};
use atomos_syscall::signal::SignalSet;
use atomos_syscall::spawn::{Descriptor, ProcessGroup, pidfd_spawn};
use atomos_syscall_process::process::{Pid, Signal, WaitIdOptions, kill_process};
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
        Test::new(
            "program::the_connection_reaches_the_daemon_s_socket",
            the_connection_reaches_the_daemon_s_socket,
        ),
        Test::new(
            "program::nobody_listening_names_the_path_in_its_error",
            nobody_listening_names_the_path_in_its_error,
        ),
        Test::new(
            "program::the_built_program_ends_saying_why",
            the_built_program_ends_saying_why,
        ),
        Test::new(
            "program::the_built_program_connects_to_the_socket_named",
            the_built_program_connects_to_the_socket_named,
        ),
        Test::new(
            "program::the_program_answers_its_command_line_as_its_tree_says",
            the_program_answers_its_command_line_as_its_tree_says,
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
        told: None,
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
        // first, with the bus's error by its code's name, GLib's text
        // withheld (REQ-SEC-250).
        let entries = said.entries();
        assert_eq!(
            said.holds(
                &GREETER_POWER_MENU_NOT_OFFERED,
                "G_IO_ERROR_NOT_FOUND (its text withheld)"
            ) && !said.holds(&GREETER_POWER_MENU_NOT_OFFERED, "no bus here"),
            !bus,
            "{entries:?}"
        );
        if !bus {
            assert_eq!(said.said()[0], GREETER_POWER_MENU_NOT_OFFERED.id);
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

/// Requirement: the greeter ends at `SIGTERM`, as the service manager asks
/// it, and at `SIGINT`, each in a round of its own -- the second's sources
/// made after the first's were taken down. Technique: each signal sent to
/// the test's process by `kill(2)`, as kill(1) sends it, once the future
/// was first waited for. Oracle: the future completes, woken by the
/// signal's dispatch. The test sends the signal itself: kill(1), started
/// for it on a build machine short of memory, once spent more than an
/// answer's bound reading its own pages back from the disk (40 major
/// faults, where a start from memory has none; 2026-12-28).
fn the_end_is_asked_by_a_signal() {
    let this = Pid::from_child(std::process::id())
        .unwrap_or_else(|| panic!("the test's process has no process ID"));
    for (name, signal) in [("TERM", Signal::TERM), ("INT", Signal::INT)] {
        let ended = Rc::new(Cell::new(false));
        let kept = ended.clone();
        let waiting = program::ended_by_signal();
        glib::MainContext::default().spawn_local(async move {
            waiting.await;
            kept.set(true);
        });
        // Waited for, so that GLib holds the signals before one is sent.
        drained();
        kill_process(this, signal)
            .unwrap_or_else(|error| panic!("SIG{name}: {}", atomos_error::said(&error)));
        until(&format!("SIG{name} ends the greeter"), || ended.get());
    }
}

/// The daemon's socket in a directory of the test's own: the directory,
/// kept while the path is used, and the path, at which nothing listens
/// yet. The kit's directory (§5d rule 31), whose path is short wherever
/// it lies: a socket's path must fit an address.
fn daemon_s_socket() -> (atomos_testkit::shallow::Directory, PathBuf) {
    let directory =
        atomos_testkit::shallow::directory("greeter").unwrap_or_else(|error| failed(&error));
    let path = directory.path().join("de.ts13.atomos.Login");
    (directory, path)
}

/// The process ID of the process the pidfd `process` names, as fdinfo(5)
/// says it.
fn pid_of(process: &OwnedFd) -> i32 {
    let information = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", process.as_raw_fd()))
        .unwrap_or_else(|error| failed(&error));
    information
        .lines()
        .find_map(|line| line.strip_prefix("Pid:\t"))
        .and_then(|pid| pid.parse().ok())
        .unwrap_or_else(|| panic!("no process ID in the pidfd's information: {information}"))
}

/// Requirement: the client connects to the login daemon itself, at the
/// path of the daemon's socket it is given, as the process the daemon
/// judges by its unit; it inherits no descriptor. Technique: a worked
/// example on a socket of the test's own. Oracle: the kernel's word of who
/// connected (`SO_PEERCRED`), this process, and the bytes written read on
/// the listener's side.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn the_connection_reaches_the_daemon_s_socket() {
    let (_directory, path) = daemon_s_socket();
    let listener = UnixListener::bind(&path).unwrap_or_else(|error| failed(&error));
    let stream = connection::connected(&path).unwrap_or_else(|error| failed(&error));
    // The connection is waiting on the listener once `connect` returned.
    listener
        .set_nonblocking(true)
        .unwrap_or_else(|error| failed(&error));
    let (accepted, _) = listener.accept().unwrap_or_else(|error| failed(&error));
    let peer = socket_peercred(&accepted).unwrap_or_else(|error| failed(&error));
    assert_eq!(
        peer.pid.map(|pid| pid.as_raw_nonzero().get()),
        i32::try_from(std::process::id()).ok()
    );
    (&stream)
        .write_all(b"call")
        .unwrap_or_else(|error| failed(&error));
    let mut heard = [0; 4];
    (&accepted)
        .read_exact(&mut heard)
        .unwrap_or_else(|error| failed(&error));
    assert_eq!(&heard, b"call");
}

/// Requirement: a daemon that cannot be reached is said with the path the
/// client asked at, and the kernel's answer under it. Technique: error
/// guessing -- the path of a socket nobody bound. Oracle: the message,
/// word for word.
fn nobody_listening_names_the_path_in_its_error() {
    let (_directory, path) = daemon_s_socket();
    assert_eq!(
        connection::connected(&path)
            .map(drop)
            .map_err(|error| atomos_error::said(&error)),
        Err(format!(
            "the login daemon could not be reached at {}: No such file or directory (os error 2)",
            path.display()
        ))
    );
}

/// The binary started as its unit starts the greeter, with `--login-socket`
/// and `path`, by `pidfd_spawn`: standard input `/dev/null`, standard
/// output the test's, standard error `said`, and nothing else; the test's
/// environment less the display's, so that the program ends where GTK
/// cannot start. Its pidfd.
#[expect(
    clippy::disallowed_methods,
    reason = "starts the greeter as its unit starts it (ci/owners.tsv), the test's own standard output handed to it, so that what the program says reaches cargo's harness with the test: a channel handed to a child (CONTRIBUTING.md \u{a7}6b)"
)]
fn started(path: &Path, said: BorrowedFd<'_>) -> OwnedFd {
    let program =
        CString::new(env!("CARGO_BIN_EXE_atomos-greeter")).unwrap_or_else(|error| failed(&error));
    let option = CString::new(LOGIN_SOCKET).unwrap_or_else(|error| failed(&error));
    let socket = CString::new(path.as_os_str().as_bytes()).unwrap_or_else(|error| failed(&error));
    let hidden = ["WAYLAND_DISPLAY", "DISPLAY", "XDG_RUNTIME_DIR"];
    let environment: Vec<CString> = std::env::vars_os()
        .filter(|(name, _)| !hidden.iter().any(|hide| name.as_bytes() == hide.as_bytes()))
        .map(|(name, value)| {
            CString::new([name.as_bytes(), b"=", value.as_bytes()].concat())
                .unwrap_or_else(|error| failed(&error))
        })
        .collect();
    let environment: Vec<&CStr> = environment.iter().map(CString::as_c_str).collect();
    let null = std::fs::File::open("/dev/null").unwrap_or_else(|error| failed(&error));
    let output = std::io::stdout();
    let descriptors = [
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
    pidfd_spawn(
        &program,
        &[program.as_c_str(), option.as_c_str(), socket.as_c_str()],
        &environment,
        &descriptors,
        ProcessGroup::Inherited,
        SignalSet::empty(),
    )
    .unwrap_or_else(|error| failed(&error))
}

/// The end of the started `process`: its exit code, and what it said on
/// standard error, read from `reader`.
fn ended(process: &OwnedFd, mut reader: PipeReader) -> (ChildStatus, String) {
    // A process's pidfd is readable once it ended (pidfd_open(2)).
    if !atomos_testkit::peers::readable(process, Timeout::Start) {
        let _ = pidfd_send_signal(process, Signal::KILL);
        panic!("the greeter did not end in time");
    }
    let status = waitid_pidfd(process, WaitIdOptions::EXITED | WaitIdOptions::NOHANG)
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

/// The binary run with `arguments`: its exit code and what it said on
/// standard error.
fn run(arguments: &[&str]) -> (Option<i32>, String) {
    let output = Run::new(env!("CARGO_BIN_EXE_atomos-greeter"))
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Whether `said`, what the program said on its standard error, holds an
/// entry of `message` at `priority` that names `datum`: a line the journal
/// writes as that entry on a stream, `<3>[name] ` and its text -- read by
/// its identity, never by its prose (decision 0256), and by the journal's
/// own form of it.
fn said_as(
    said: &str,
    priority: Priority,
    message: &'static atomos_catalogue::Entry,
    datum: &str,
) -> bool {
    said.lines().any(|line| {
        line.split_once("] ").is_some_and(|(_, text)| {
            text.contains(datum)
                && atomos_journal::entry::Entry::new(priority, message, text).text()
                    == format!("{line}\n")
        })
    })
}

/// Requirement: a greeter whose command line names no absolute path of
/// the login daemon's socket, or whose daemon cannot be reached there,
/// says why to the journal and ends unavailable (69), before GTK opens
/// anything, so that its unit starts it again; a command line its tree
/// refuses -- no option, the option without its path, an option it does
/// not know, a word after the path -- ends with the usage status, 2, in
/// GNU's words, before anything else. Technique: equivalence partitioning
/// of the command line, and error guessing: an absolute path nobody
/// listens at. Oracle: the exit code, and the journal's entry by its
/// message and the reason it names; the tree's refusal.
fn the_built_program_ends_saying_why() {
    let (_directory, nobody) = daemon_s_socket();
    let nobody = nobody
        .to_str()
        .unwrap_or_else(|| panic!("the temporary directory's path is no UTF-8"));
    for arguments in [
        Vec::new(),
        vec![LOGIN_SOCKET],
        vec!["--socket", nobody],
        vec![LOGIN_SOCKET, nobody, "greet"],
    ] {
        let (code, said) = run(&arguments);
        assert_eq!(code, Some(2), "{arguments:?}: {said}");
        assert!(
            said.contains("Try '") && said.contains(" --help' for more information."),
            "{arguments:?}: {said}"
        );
    }
    for (arguments, why) in [
        (
            vec![LOGIN_SOCKET, "run/atomos-login/de.ts13.atomos.Login"],
            "--login-socket needs an absolute path, not \"run/atomos-login/de.ts13.atomos.Login\""
                .to_owned(),
        ),
        (
            vec![LOGIN_SOCKET, nobody],
            format!(
                "the login daemon could not be reached at {nobody}: No such file or directory (os error 2)"
            ),
        ),
    ] {
        let (code, said) = run(&arguments);
        assert_eq!(
            code,
            Some(i32::from(program::UNAVAILABLE)),
            "{arguments:?}: {said}"
        );
        assert!(
            said_as(&said, Priority::Error, &GREETER_NOT_CONNECTED, &why),
            "{arguments:?}: {said}"
        );
    }
}

/// Requirement: the greeter connects to the login daemon's socket its
/// command line names, itself, before GTK opens anything. Technique: a
/// worked example -- the built binary started as its unit starts it, a
/// socket of the test's own listening at the path, and no display, so
/// that the program ends once it connected and GTK could not start.
/// Oracle: the kernel's word of who connected (`SO_PEERCRED`), the started
/// program's process ID; its exit code (70) and its line.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn the_built_program_connects_to_the_socket_named() {
    let (_directory, path) = daemon_s_socket();
    let listener = UnixListener::bind(&path).unwrap_or_else(|error| failed(&error));
    let (reader, writer) = std::io::pipe().unwrap_or_else(|error| failed(&error));
    let process = started(&path, writer.as_fd());
    drop(writer);
    let pid = pid_of(&process);
    // A connection waiting makes the listener readable (poll(2)). Its peer
    // is read before the program is reaped, while its process ID is still
    // its own.
    let peer = atomos_testkit::peers::readable(&listener, Timeout::Start).then(|| {
        let (accepted, _) = listener.accept().unwrap_or_else(|error| failed(&error));
        socket_peercred(accepted).unwrap_or_else(|error| failed(&error))
    });
    let (status, said) = ended(&process, reader);
    let peer = peer.unwrap_or_else(|| panic!("the greeter did not connect: {said}"));
    assert_eq!(
        peer.pid.map(|pid| pid.as_raw_nonzero().get()),
        Some(pid),
        "{said}"
    );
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

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help`
/// and a word it does not know. Oracle: specification (its tree,
/// `atomos_greeter::command_line::COMMAND_LINE`: the help, the version
/// line of decision 0068, GNU's refusal with the usage status), each said
/// before it opens anything.
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit::command_line::unanswered(
            Path::new(env!("CARGO_BIN_EXE_atomos-greeter")),
            &atomos_greeter::command_line::COMMAND_LINE
        ),
        Vec::<String>::new()
    );
}

fn the_machine_s_settings_are_the_greeter_s() {
    let machine = program::machine();
    assert_eq!(machine.within, REPLY_WITHIN);
    assert!(machine.fullscreen);
    assert!((machine.now)().is_some());
    assert_eq!(machine.told, None);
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
