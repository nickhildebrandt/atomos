// SPDX-License-Identifier: GPL-3.0-or-later

//! The program as it is started: its arguments, its socket, its lines, and
//! its end on SIGTERM.

use std::io::{BufRead as _, BufReader, Read as _};
use std::os::unix::net::UnixStream;
use std::process::{ChildStderr, Command, Stdio};
use std::time::{Duration, Instant};

use atomos_testkit::timeout::Timeout;
use rustix::process::{Pid, Resource, Rlimit, Signal, getrlimit, kill_process, prlimit};

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-compositor");

/// Runs the program with `arguments` to its end; its exit code and what it
/// said on its standard error.
fn refused(arguments: &[&str]) -> (Option<i32>, String) {
    let output = Command::new(PROGRAM)
        .args(arguments)
        .env_remove("XDG_RUNTIME_DIR")
        .output()
        .expect("the program run");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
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
fn a_device_that_cannot_be_opened_is_said() {
    let (code, said) = refused(&["--device", "/nonexistent/card9"]);
    assert_eq!(code, Some(1));
    assert!(
        said.starts_with("<3>the DRM device /nonexistent/card9 could not be opened"),
        "{said}"
    );
}

#[test]
fn without_a_runtime_directory_no_socket_is_bound() {
    let (code, said) = refused(&["--headless"]);
    assert_eq!(code, Some(1));
    assert!(said.starts_with("<3>"), "{said}");
}

/// The program started headless in a runtime directory of its own.
struct Started {
    child: std::process::Child,
    runtime: tempfile::TempDir,
    /// The socket's name, as its serving line says it.
    name: String,
    /// Its serving line.
    serving: String,
    /// The lines it says after it.
    lines: BufReader<ChildStderr>,
}

fn started() -> Started {
    let runtime = tempfile::tempdir().expect("a runtime directory");
    let mut child = Command::new(PROGRAM)
        .arg("--headless")
        .env("XDG_RUNTIME_DIR", runtime.path())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the program started");
    let mut lines = BufReader::new(child.stderr.take().expect("its lines"));
    // Mesa may say lines of its own first.
    let mut serving = String::new();
    while !serving.starts_with("<6>serving ") {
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
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("the program's state") {
            break status;
        }
        assert!(
            start.elapsed() < Timeout::Answer.duration(),
            "the program did not stop"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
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
            maximum: getrlimit(Resource::Nofile).maximum,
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
