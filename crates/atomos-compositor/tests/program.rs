// SPDX-License-Identifier: GPL-3.0-or-later

//! The program as it is started: its arguments, its socket, its lines, and
//! its end on SIGTERM.

mod common;

use std::ffi::OsStr;
use std::io::{BufRead as _, BufReader, Read as _};
use std::os::unix::net::UnixStream;
use std::process::{ChildStderr, Command, Stdio};
use std::time::Duration;

use atomos_dbus::connection::Connection;
use atomos_dbus::message::Message;
use atomos_syscall::process::{Pid, Resource, Rlimit, Signal, getrlimit, kill_process, prlimit};
use atomos_testkit::run::{self, Run};
use atomos_testkit::timeout::Timeout;

use common::logind::{Bus, FakeLogind, Keeping};

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-compositor");

/// A system bus nobody serves: no test reaches the machine's own.
const NO_BUS: &str = "unix:path=/nonexistent/atomos-compositor/bus";

/// Runs the program with `arguments` to its end, its system bus the one at
/// `bus`, in logind's session 31; its exit code and its line at error
/// priority, which is what it ended on.
fn refused_on(bus: &str, arguments: &[&str]) -> (Option<i32>, String) {
    let output = Run::new(PROGRAM)
        .args(arguments)
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env("DBUS_SYSTEM_BUS_ADDRESS", bus)
        .env("XDG_SESSION_ID", "31")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let said = String::from_utf8_lossy(&output.stderr);
    let last = said
        .lines()
        .find(|line| line.starts_with("<3>"))
        .unwrap_or_else(|| panic!("no error said: {said}"));
    (output.status.code(), format!("{last}\n"))
}

/// As [`refused_on`], on a system bus nobody serves.
fn refused(arguments: &[&str]) -> (Option<i32>, String) {
    refused_on(NO_BUS, arguments)
}

#[test]
fn an_unknown_argument_is_refused_with_the_known_ones() {
    let (code, said) = refused(&["--fullscreen"]);
    assert_eq!(code, Some(1));
    assert_eq!(
        said,
        "<3>unknown argument \"--fullscreen\"; known: --headless, --device PATH\n"
    );
}

#[test]
fn a_device_needs_its_path_and_one_argument_only() {
    let (code, said) = refused(&["--device"]);
    assert_eq!(code, Some(1));
    assert_eq!(said, "<3>--device needs the path of a DRM device\n");
    let (code, said) = refused(&["--headless", "--device"]);
    assert_eq!(code, Some(1));
    assert_eq!(said, "<3>unexpected argument \"--device\"\n");
}

#[test]
fn a_device_without_a_system_bus_is_said() {
    let (code, said) = refused(&["--device", "/dev/dri/card0"]);
    assert_eq!(code, Some(1));
    assert!(
        said.starts_with("<3>the system bus could not be reached"),
        "{said}"
    );
}

#[test]
fn a_device_that_cannot_be_read_is_said() {
    let bus = Bus::start();
    let logind = FakeLogind::start(&bus, Keeping::default());
    let (code, said) = refused_on(&bus.address, &["--device", "/dev/dri/card9"]);
    assert_eq!(code, Some(1));
    assert!(
        said.starts_with("<3>the device /dev/dri/card9 could not be read: no device of the kernel's has this name"),
        "{said}"
    );
    // The seat was taken, its input devices offered and refused, before
    // the card, which is no device to ask for.
    assert!(
        logind.calls().contains(&"TakeControl 0".to_owned()),
        "{:?}",
        logind.calls()
    );
}

#[test]
fn a_device_that_is_no_drm_device_is_said() {
    // The test's logind hands over /dev/null, which answers no DRM call.
    let bus = Bus::start();
    let logind = FakeLogind::start(&bus, Keeping::default());
    let (code, said) = refused_on(&bus.address, &["--device", "/dev/null"]);
    assert_eq!(code, Some(1));
    assert!(said.starts_with("<3>the DRM device refused to "), "{said}");
    let calls = logind.calls();
    assert!(calls.contains(&"TakeControl 0".to_owned()), "{calls:?}");
    assert!(calls.contains(&"TakeDevice 1 3".to_owned()), "{calls:?}");
}

#[test]
fn without_a_runtime_directory_no_socket_is_bound() {
    let (code, said) = refused(&["--headless"]);
    assert_eq!(code, Some(1));
    assert!(said.contains("XDG_RUNTIME_DIR"), "{said}");
}

/// The program started headless in a runtime directory of its own.
struct Started {
    child: std::process::Child,
    runtime: tempfile::TempDir,
    /// The socket's name, as its serving line says it.
    name: String,
    /// Its serving line.
    serving: String,
    /// The lines it said before it.
    before: String,
    /// The lines it says after it.
    lines: BufReader<ChildStderr>,
}

fn started() -> Started {
    started_with(&[])
}

/// The program started headless, its environment's `variables` set: no
/// session's bus but one they name, so that no test reaches the machine's.
fn started_with(variables: &[(&str, &OsStr)]) -> Started {
    // Shallow (§5d rule 31): the program binds its display's socket by its
    // path in the runtime directory.
    let runtime = atomos_testkit::shallow::directory("compositor").expect("a runtime directory");
    let mut child = Command::new(PROGRAM)
        .arg("--headless")
        .env("XDG_RUNTIME_DIR", runtime.path())
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .envs(variables.iter().copied())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the program started");
    let mut lines = BufReader::new(child.stderr.take().expect("its lines"));
    // Mesa may say lines of its own first.
    let mut serving = String::new();
    let mut before = String::new();
    while !serving.starts_with("<6>serving ") {
        before.push_str(&serving);
        serving.clear();
        let read = lines.read_line(&mut serving).expect("its lines");
        assert!(read > 0, "it ended before it served");
    }
    let name = serving
        .strip_prefix("<6>serving ")
        .and_then(|rest| rest.split(' ').next())
        .unwrap_or_default()
        .to_owned();
    Started {
        child,
        runtime,
        name,
        serving: serving.trim_end().to_owned(),
        before,
        lines,
    }
}

/// Sends SIGTERM to the program and waits for its end: whether it
/// succeeded, what it said after its first line, and its runtime
/// directory, kept to be looked into.
fn stopped(started: Started) -> (bool, String, tempfile::TempDir) {
    let Started {
        mut child,
        mut lines,
        runtime,
        ..
    } = started;
    let pid = Pid::from_raw(i32::try_from(child.id()).expect("a pid")).expect("a pid");
    kill_process(pid, Signal::TERM).expect("SIGTERM sent");
    assert!(
        run::ended(&child, Timeout::Answer).expect("its end waited for"),
        "the program did not stop"
    );
    let status = child.wait().expect("its status");
    let mut said = String::new();
    lines.read_to_string(&mut said).expect("its lines read");
    (status.success(), said, runtime)
}

#[test]
fn a_refused_connection_pauses_the_socket_and_is_served_once_descriptors_are_free() {
    let program = started();
    let name = program.name.clone();
    let socket = program.runtime.path().join(&name);
    let id = program.child.id();
    let pid = Pid::from_raw(i32::try_from(id).expect("a pid")).expect("a pid");
    // Room for exactly the descriptors it holds: the next accept fails
    // with EMFILE.
    let held = std::fs::read_dir(format!("/proc/{id}/fd"))
        .expect("its descriptors")
        .count();
    let before = prlimit(
        Some(pid),
        Resource::Nofile,
        Rlimit {
            current: Some(u64::try_from(held).expect("a count")),
            // Its hard limit is the test's, inherited; None would ask for
            // no limit at all, which is refused.
            maximum: getrlimit(Resource::Nofile).expect("the limit").maximum,
        },
    )
    .expect("the limit lowered");
    let stream = UnixStream::connect(&socket).expect("a connection, queued");
    // Refusals at 0, 10, 30, 70 and 150 ms.
    std::thread::sleep(Duration::from_millis(200));
    prlimit(Some(pid), Resource::Nofile, before).expect("the limit restored");
    let connection = wayland_client::Connection::from_socket(stream).expect("a client");
    let mut queue = connection.new_event_queue::<()>();
    queue.roundtrip(&mut ()).expect("served at last");
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert!(
        said.contains(&format!(
            "<3>{name}: a connection could not be accepted, 1 time(s) in a row"
        )),
        "{said}"
    );
    assert!(said.contains(", 2 time(s) in a row"), "{said}");
    assert!(!said.contains(", 3 time(s) in a row"), "{said}");
    assert!(
        said.contains(&format!("<6>{name}: accepting again, after ")),
        "{said}"
    );
}

#[test]
fn the_headless_program_serves_until_sigterm_and_removes_its_socket() {
    let program = started();
    assert_eq!(program.name, "wayland-1");
    assert_eq!(
        program.serving,
        "<6>serving wayland-1 on HEADLESS-1, 1920x1080 at 60.000 Hz"
    );
    let socket = program.runtime.path().join(&program.name);
    // A client connects and is served: the display answers its sync.
    let stream = UnixStream::connect(&socket).expect("a connection");
    let connection = wayland_client::Connection::from_socket(stream).expect("a client");
    let mut queue = connection.new_event_queue::<()>();
    queue.roundtrip(&mut ()).expect("a round trip");
    let (succeeded, said, runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert_eq!(said, "<5>stopping, as SIGTERM asked\n");
    assert!(runtime.path().exists());
    assert!(
        !runtime.path().join("wayland-1").exists(),
        "the socket is removed"
    );
}

#[test]
fn sigterm_as_soon_as_it_serves_stops_it_cleanly_every_time() {
    // The serving line comes once SIGTERM is the loop's: however soon it
    // comes after, the program stops by itself and removes its socket.
    for _ in 0..20 {
        let program = started();
        let name = program.name.clone();
        let (succeeded, said, runtime) = stopped(program);
        assert!(succeeded, "{said}");
        assert!(
            !runtime.path().join(&name).exists(),
            "the socket is removed"
        );
    }
}

#[test]
fn a_cursor_theme_without_the_pointer_s_image_is_said_and_the_program_serves() {
    let empty = tempfile::tempdir().expect("a directory of no themes");
    let program = started_with(&[("XCURSOR_PATH", empty.path().as_os_str())]);
    // Stopped first, so that a failed check leaves no program running.
    let before = program.before.clone();
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert!(before.contains("<6>the keyboard's layout is "), "{before}");
    assert!(
        said.contains(
            "<4>the pointer has no image of its own: the cursor theme Adwaita has no cursor default\n"
        ),
        "{said}"
    );
}

#[test]
fn without_a_session_bus_the_interfaces_are_not_served_and_that_is_said() {
    let program = started();
    let before = program.before.clone();
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert!(
        before.contains(
            "<5>no session bus (DBUS_SESSION_BUS_ADDRESS): the privileged interfaces are not served\n"
        ),
        "{before}"
    );
}

/// Reads `started`'s lines until one starts with `start`, and gives it
/// back: what the program says on its own time, after it serves.
fn said_later(started: &mut Started, start: &str) -> String {
    let mut line = String::new();
    loop {
        line.clear();
        let read = started.lines.read_line(&mut line).expect("its lines");
        assert!(read > 0, "it ended before it said {start:?}");
        if line.starts_with(start) {
            return line;
        }
    }
}

#[test]
fn a_session_bus_that_cannot_be_reached_is_said_and_the_program_serves() {
    let mut program = started_with(&[("DBUS_SESSION_BUS_ADDRESS", OsStr::new(NO_BUS))]);
    let line = said_later(&mut program, "<4>");
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert!(
        line.starts_with("<4>the privileged interfaces are not served: the session's bus failed"),
        "{line}"
    );
}

#[test]
fn on_a_session_bus_the_program_holds_its_name_and_answers() {
    let bus = Bus::start();
    let mut program = started_with(&[("DBUS_SESSION_BUS_ADDRESS", OsStr::new(&bus.address))]);
    let line = said_later(&mut program, "<6>the privileged interfaces");
    assert_eq!(
        line,
        "<6>the privileged interfaces are served as de.ts13.atomos.Compositor on the session's bus\n"
    );
    // Its object answers: a ping, through the program's own loop.
    let mut client =
        Connection::open(&bus.address, Timeout::Answer.duration()).expect("a connection");
    let ping = Message::method_call("/de/ts13/atomos/Compositor", "Ping")
        .and_then(|call| call.with_interface("org.freedesktop.DBus.Peer"))
        .and_then(|call| call.with_destination("de.ts13.atomos.Compositor"))
        .expect("a call");
    let answered = client.call(&ping, Timeout::Answer.duration());
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert!(answered.is_ok(), "{answered:?}");
}
