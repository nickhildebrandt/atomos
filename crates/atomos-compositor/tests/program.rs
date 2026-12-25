// SPDX-License-Identifier: GPL-3.0-or-later

//! The program as it is started: its arguments, its socket, its lines, and
//! its end on SIGTERM, SIGINT or SIGHUP -- nested in a person's session,
//! her graphical session left as it is (the display server's end of it is
//! `tests/ending.rs`'s).

mod common;

use std::ffi::OsStr;
use std::io::{BufRead as _, BufReader, Read, Write as _};
use std::os::fd::AsFd;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::process::{ChildStderr, Stdio};
use std::time::{Duration, Instant};

use atomos_compositor::ending;
use atomos_dbus::connection::Connection;
use atomos_dbus::message::Message;
use atomos_journal::accepting::{FIRST_PAUSE, LONGEST_PAUSE};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::process::{Resource, Rlimit, getrlimit, prlimit};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::bus::Bus;
use atomos_testkit::run::{self, Run};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::wire;
use atomos_wayland::{clients, quota};

use common::logind::{FakeLogind, Keeping, system_bus};
use common::manager::{manager, stop_as_the_test};

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-compositor");

/// A bus nobody serves, system or session, the testkit's closed address:
/// no test reaches the machine's own.
const NO_BUS: &str = atomos_testkit::bus::CLOSED;

/// A runtime directory systemd could name, which the refused runs never
/// come as far as binding in.
const NO_RUNTIME: &str = "/nonexistent/atomos-compositor/runtime";

/// Runs the program with `arguments` to its end, its system bus the one at
/// `bus`, in logind's session 31; its exit code and its line at error
/// priority, which is what it ended on.
fn refused_on(bus: &str, arguments: &[&str]) -> (Option<i32>, String) {
    ended_with_error(
        Run::new(PROGRAM)
            .args(arguments)
            .env("RUNTIME_DIRECTORY", NO_RUNTIME)
            .env("DBUS_SYSTEM_BUS_ADDRESS", bus)
            .env("XDG_SESSION_ID", "31"),
    )
}

/// `run` run to its end: its exit code and its line at error priority.
fn ended_with_error(run: Run) -> (Option<i32>, String) {
    let output = run
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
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
        "<3>unknown argument \"--fullscreen\"; known: --headless, --device PATH, --bus ADDRESS, \
         --administrator-key CHORD, --blank-after SECONDS, --shell PATH, --kiosk\n"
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
    let bus = system_bus();
    let logind = FakeLogind::start(&bus, Keeping::default());
    let (code, said) = refused_on(bus.address(), &["--device", "/dev/dri/card9"]);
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
    let bus = system_bus();
    let logind = FakeLogind::start(&bus, Keeping::default());
    let (code, said) = refused_on(bus.address(), &["--device", "/dev/null"]);
    assert_eq!(code, Some(1));
    assert!(said.starts_with("<3>the DRM device refused to "), "{said}");
    let calls = logind.calls();
    assert!(calls.contains(&"TakeControl 0".to_owned()), "{calls:?}");
    assert!(calls.contains(&"TakeDevice 1 3".to_owned()), "{calls:?}");
}

#[test]
fn without_a_runtime_directory_from_systemd_it_does_not_start() {
    // The session's runtime directory, which PAM sets, is not the
    // program's: it binds in its unit's, which systemd names.
    let (code, said) = ended_with_error(
        Run::new(PROGRAM)
            .args(["--headless"])
            .env_remove("RUNTIME_DIRECTORY")
            .env("XDG_RUNTIME_DIR", NO_RUNTIME),
    );
    assert_eq!(code, Some(1));
    assert_eq!(
        said,
        "<3>no runtime directory: RUNTIME_DIRECTORY, which systemd sets to the directory of the \
         unit's RuntimeDirectory=, is unset\n"
    );
}

#[test]
fn a_runtime_directory_that_is_not_there_is_said_by_its_path() {
    // It binds in the directory systemd names, and says that directory
    // where it cannot.
    let (code, said) = refused(&["--headless"]);
    assert_eq!(code, Some(1));
    assert_eq!(
        said,
        format!(
            "<3>no Wayland socket could be bound: the lock file of a socket could not be made \
             in {NO_RUNTIME}\n"
        )
    );
}

/// The program started headless in a runtime directory of its own.
struct Started {
    child: Killed,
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

/// A child that is killed and waited for when it goes, unless it was
/// waited for before: a test that fails leaves no program behind, holding
/// the test's output open.
struct Killed(std::process::Child);

impl Drop for Killed {
    fn drop(&mut self) {
        // A child already waited for is not signalled again.
        run::stopped(&mut self.0);
    }
}

fn started() -> Started {
    started_with(&[])
}

/// The program started headless, its environment's `variables` set: as
/// [`started_on`], with no argument after `--headless`.
fn started_with(variables: &[(&str, &OsStr)]) -> Started {
    started_on(&[], variables)
}

/// The program started headless with `arguments` after `--headless`, in
/// the runtime directory systemd names for it, its environment's
/// `variables` set: no session's bus but one `--bus` names among
/// `arguments`, so that no test reaches the machine's.
fn started_on(arguments: &[&OsStr], variables: &[(&str, &OsStr)]) -> Started {
    // Shallow (§5d rule 31): the program binds its display's socket by its
    // path in the runtime directory.
    let runtime = atomos_testkit::shallow::directory("compositor").expect("a runtime directory");
    let mut child = atomos_testkit::run::command(PROGRAM)
        .arg("--headless")
        .args(arguments)
        .env("RUNTIME_DIRECTORY", runtime.path())
        .envs(variables.iter().copied())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the program started");
    let mut lines = BufReader::new(child.stderr.take().expect("its lines"));
    // Mesa may say lines of its own first.
    let deadline = Instant::now() + Timeout::Start.duration();
    let mut said = String::new();
    let mut before = String::new();
    let serving = loop {
        let line = next_line(&mut lines, &mut said, deadline, "<6>serving ");
        if line.starts_with("<6>serving ") {
            break line;
        }
        before.push_str(&line);
    };
    let name = serving
        .strip_prefix("<6>serving ")
        .and_then(|rest| rest.split(' ').next())
        .unwrap_or_default()
        .to_owned();
    Started {
        child: Killed(child),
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
    signalled(&started, Signal::TERM);
    its_end(started)
}

/// Sends `signal` to the program.
fn signalled(started: &Started, signal: Signal) {
    let pid = Pid::from_raw(i32::try_from(started.child.0.id()).expect("a pid")).expect("a pid");
    kill_process(pid, signal).expect("the signal sent");
}

/// Waits for the program's end: whether it succeeded, what it said after
/// its first line, and its runtime directory, kept to be looked into.
fn its_end(mut started: Started) -> (bool, String, tempfile::TempDir) {
    let child = &mut started.child.0;
    assert!(
        run::ended(child, Timeout::Answer).expect("its end waited for"),
        "the program did not stop"
    );
    let status = run::reaped(child, Timeout::Answer).expect("its status");
    let said = said_to_the_end(
        &mut started.lines,
        Instant::now() + Timeout::Answer.duration(),
    );
    (status.success(), said, started.runtime)
}

#[test]
fn a_refused_connection_pauses_the_socket_and_is_served_once_descriptors_are_free() {
    // State transition (desktop-quality ST-7, R22.33): out of descriptors,
    // a waiting connection is refused, the socket waits out each refusal
    // twice as long as the one before and says the run at each doubling;
    // with descriptors again, the connection is served and the run's end
    // said. Oracle: atomos_journal::accepting's rule, stated below.
    let mut program = started();
    let name = program.name.clone();
    let socket = program.runtime.path().join(&name);
    let pid = Pid::from_raw(i32::try_from(program.child.0.id()).expect("a pid")).expect("a pid");
    // A limit of nought: no descriptor can be had however many the program
    // closes, so every accept(2) fails with EMFILE until it is restored.
    let lowered = Instant::now();
    let before = prlimit(
        Some(pid),
        Resource::Nofile,
        Rlimit {
            current: Some(0),
            // Its hard limit is the test's, inherited; None would ask for
            // no limit at all, which is refused.
            maximum: getrlimit(Resource::Nofile).expect("the limit").maximum,
        },
    )
    .expect("the limit lowered");
    let stream = UnixStream::connect(&socket).expect("a connection, queued");
    // Restored once the second refusal is said, however long the program
    // took to come to it: the first pause was waited out before it.
    let mut said = said_to_the_line_with(&mut program.lines, ", 2 time(s) in a row");
    prlimit(Some(pid), Resource::Nofile, before).expect("the limit restored");
    let out_of_descriptors = lowered.elapsed();
    let connection = wayland_client::Connection::from_socket(stream).expect("a client");
    let mut queue = connection.new_event_queue::<()>();
    queue.roundtrip(&mut ()).expect("served at last");
    let (succeeded, rest, _runtime) = stopped(program);
    said.push_str(&rest);
    assert!(succeeded, "{said}");
    let of_the_socket: Vec<&str> = said
        .lines()
        .filter(|line| {
            line.get(3..)
                .is_some_and(|line| line.starts_with(&format!("{name}: ")))
        })
        .collect();
    let resumed = of_the_socket
        .last()
        .and_then(|line| line.strip_prefix(&format!("<6>{name}: accepting again, after ")))
        .and_then(|line| line.strip_suffix(" failure(s) in a row"))
        .and_then(|failed| failed.parse::<u32>().ok())
        .unwrap_or_else(|| panic!("the run's end said last: {said}"));
    // The run is said at its first, second, fourth ... failure, each with
    // the pause it waits, the first's doubling up to the longest; then its
    // end, once.
    let mut wanted: Vec<String> = (0..u32::BITS)
        .map(|doubling| 1_u32 << doubling)
        .take_while(|failed| *failed <= resumed)
        .map(|failed| {
            format!(
                "<3>{name}: a connection could not be accepted, {failed} time(s) in a row: {}; \
                 asked again in {} ms",
                atomos_error::said(&std::io::Error::from(Errno::MFILE)),
                pause_of(failed).as_millis()
            )
        })
        .collect();
    wanted.push(format!(
        "<6>{name}: accepting again, after {resumed} failure(s) in a row"
    ));
    assert!(resumed >= 2, "{said}");
    assert_eq!(of_the_socket, wanted, "{said}");
    // Each refusal waited its pause before the next accept(2): the pauses
    // before the last refusal all fall between the limit's lowering and its
    // restoring. A socket asked again at once would be refused thousands of
    // times in that while.
    let paused: Duration = (1..resumed).map(pause_of).sum();
    assert!(
        paused <= out_of_descriptors,
        "{resumed} refusals, {paused:?} of pauses in {out_of_descriptors:?}: {said}"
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
    // Its last word is its frame statistics.
    let lines: Vec<&str> = said.lines().collect();
    assert_eq!(lines.len(), 2, "{said}");
    assert_eq!(lines[0], "<5>stopping, as SIGTERM asked");
    assert!(lines[1].starts_with("<6>frames: "), "{said}");
    assert!(
        lines[1].contains(" late; 0 checked against them drawn whole, 0 differing; drawing p50 "),
        "{said}"
    );
    assert!(runtime.path().exists());
    assert!(
        !runtime.path().join("wayland-1").exists(),
        "the socket is removed"
    );
}

#[test]
fn it_binds_in_the_runtime_directory_systemd_names_not_in_the_session_s() {
    // As in a session's unit: PAM set the session's runtime directory and
    // bus last of all, to the person's under /run/user, hidden by the
    // unit's confinement; systemd named the unit's own. The program binds
    // and serves in the unit's, and serves its interfaces on no bus but
    // the one its command line names -- none here.
    let session = atomos_testkit::shallow::directory("session").expect("a directory");
    let bus = Bus::start("compositor-session");
    let program = started_with(&[
        ("XDG_RUNTIME_DIR", session.path().as_os_str()),
        ("DBUS_SESSION_BUS_ADDRESS", OsStr::new(bus.address())),
    ]);
    assert_eq!(
        program.serving,
        "<6>serving wayland-1 on HEADLESS-1, 1920x1080 at 60.000 Hz"
    );
    let before = program.before.clone();
    let socket = program.runtime.path().join("wayland-1");
    // A client connects there and is served.
    let _client = connected_and_served(&socket);
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert!(
        before.contains("<5>no session bus (--bus): the privileged interfaces are not served\n"),
        "{before}"
    );
    // The session's directory holds nothing of the program's.
    let made: Vec<_> = std::fs::read_dir(session.path())
        .expect("the session's directory")
        .collect();
    assert!(made.is_empty(), "{made:?}");
}

#[test]
fn sigusr1_switches_the_check_of_every_frame_on_and_off_again() {
    let mut program = started();
    let pid = Pid::from_raw(i32::try_from(program.child.0.id()).expect("a pid")).expect("a pid");
    for now in ["on", "off"] {
        kill_process(pid, Signal::USR1).expect("SIGUSR1 sent");
        let wanted = format!("<5>the check of every frame against it drawn whole is {now}");
        assert_eq!(line_after(&mut program.lines, &wanted), wanted);
    }
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert_eq!(
        said.lines().next(),
        Some("<5>stopping, as SIGTERM asked"),
        "{said}"
    );
}

#[test]
fn a_hang_up_stops_it_cleanly_as_sigterm_does() {
    // logind's scope of a session sends SIGHUP right after SIGTERM: its
    // default action would end the program before it gave anything back.
    let program = started();
    signalled(&program, Signal::HUP);
    let (succeeded, said, runtime) = its_end(program);
    assert!(succeeded, "{said}");
    // Stopped as SIGTERM stops it: its last word is its frame statistics.
    let lines: Vec<&str> = said.lines().collect();
    assert_eq!(lines.len(), 2, "{said}");
    assert_eq!(lines[0], "<5>stopping, as SIGHUP asked");
    assert!(lines[1].starts_with("<6>frames: "), "{said}");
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
fn a_systemd_that_cannot_be_told_is_said_and_the_program_serves() {
    let program = started_with(&[(
        "NOTIFY_SOCKET",
        OsStr::new("/nonexistent/atomos-compositor/notify"),
    )]);
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert!(
        said.starts_with("<4>systemd could not be told the compositor is ready: "),
        "{said}"
    );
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
        before.contains("<5>no session bus (--bus): the privileged interfaces are not served\n"),
        "{before}"
    );
}

/// The program started headless with its shell's components from a
/// program of the test's own that runs `body`.
fn started_with_shell(body: &str) -> (Started, tempfile::TempDir) {
    let directory = tempfile::tempdir().expect("a directory");
    let shell = directory.path().join("shell");
    atomos_testkit::executable::write(&shell, format!("#!/bin/sh\n{body}\n"), 0o755);
    let program = started_on(&["--shell".as_ref(), shell.as_os_str()], &[]);
    (program, directory)
}

/// The next line the program says that starts with `prefix`, the lines
/// before it skipped, without its line end.
fn line_after(lines: &mut BufReader<ChildStderr>, prefix: &str) -> String {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let mut said = String::new();
    loop {
        let line = next_line(lines, &mut said, deadline, prefix);
        if line.starts_with(prefix) {
            return line.trim_end().to_owned();
        }
    }
}

/// What the program says up to the end of the first line that contains
/// `words`, that line included.
fn said_to_the_line_with(lines: &mut BufReader<ChildStderr>, words: &str) -> String {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let mut said = String::new();
    while !next_line(lines, &mut said, deadline, words).contains(words) {}
    said
}

/// The program's next line, with its end: waited for until `deadline` at
/// most, as the line that says `awaited` is, and the test failed past it,
/// showing `said` -- what it said while it was awaited, to which the line
/// is added. The program writes each of its lines whole, in one `write(2)`.
fn next_line<R: Read + AsFd>(
    lines: &mut BufReader<R>,
    said: &mut String,
    deadline: Instant,
    awaited: &str,
) -> String {
    assert!(
        line_waits(lines, deadline),
        "{awaited:?} not said in time: {said}"
    );
    let mut line = String::new();
    let read = lines.read_line(&mut line).expect("its lines");
    assert!(read > 0, "it ended before it said {awaited:?}: {said}");
    said.push_str(&line);
    line
}

/// What is said on `lines` up to the pipe's end, which comes once every
/// process that holds its other end let go of it -- the program, and any
/// it started that outlived it -- by `deadline` at most, and the test
/// failed past it.
fn said_to_the_end<R: Read + AsFd>(lines: &mut BufReader<R>, deadline: Instant) -> String {
    let mut said = String::new();
    loop {
        assert!(
            line_waits(lines, deadline),
            "the standard error is still held open: {said}"
        );
        if lines.read_line(&mut said).expect("its lines") == 0 {
            return said;
        }
    }
}

/// Whether a line, or the pipe's end, waits on `lines` by `deadline`: at
/// once where a whole line is in the reader's buffer already.
fn line_waits<R: Read + AsFd>(lines: &BufReader<R>, deadline: Instant) -> bool {
    if lines.buffer().contains(&b'\n') {
        return true;
    }
    let left = Timespec::from(deadline.saturating_duration_since(Instant::now()));
    let mut polled = [PollFd::new(lines.get_ref(), PollFlags::IN)];
    poll(&mut polled, Some(&left)).expect("its lines waited for") > 0
}

#[test]
fn what_is_said_is_read_to_the_pipe_s_end_a_line_cut_short_included() {
    // Partition: whole lines and a last line without its end, the pipe's
    // writer gone. Oracle: the bytes written.
    let (reader, mut writer) = std::io::pipe().expect("a pipe");
    writer
        .write_all(b"<6>one\n<5>two\n<4>cut")
        .expect("written");
    drop(writer);
    let mut lines = BufReader::new(reader);
    let said = said_to_the_end(&mut lines, Instant::now() + Timeout::Answer.duration());
    assert_eq!(said, "<6>one\n<5>two\n<4>cut");
}

#[test]
#[should_panic(expected = "the standard error is still held open: <6>one\n")]
fn a_standard_error_still_held_open_fails_at_the_deadline() {
    // Boundary: the pipe's writer still held -- a process the program
    // started that outlived it -- and the deadline come. Oracle: the test
    // fails then, naming what was said, rather than waiting for the holder.
    let (reader, mut writer) = std::io::pipe().expect("a pipe");
    writer.write_all(b"<6>one\n").expect("written");
    let mut lines = BufReader::new(reader);
    let _said = said_to_the_end(&mut lines, Instant::now());
    drop(writer);
}

/// The pause the `failed`th refusal in a row waits: the first's, doubled at
/// each refusal after it, the longest at most.
fn pause_of(failed: u32) -> Duration {
    FIRST_PAUSE
        .saturating_mul(1 << (failed - 1).min(16))
        .min(LONGEST_PAUSE)
}

#[test]
fn the_shell_s_components_are_served_and_one_that_ends_comes_back() {
    // Each component asks whether its two sockets are sockets, and ends
    // with 3 where they are.
    let (mut program, _directory) = started_with_shell(
        "[ -S /proc/self/fd/$WAYLAND_SOCKET ] && [ -S /proc/self/fd/$ATOMOS_SHELL_SOCKET ] && exit 3\nexit 9",
    );
    let mut started = Vec::new();
    for _ in 0..3 {
        started.push(line_after(&mut program.lines, "<6>started the shell's "));
    }
    let components: Vec<&str> = started
        .iter()
        .map(|line| line.split(' ').nth(3).unwrap_or_default())
        .collect();
    assert_eq!(components, ["panel", "overview", "switcher"]);
    let ended = line_after(&mut program.lines, "<4>the shell's panel ended");
    assert_eq!(
        ended,
        "<4>the shell's panel ended (exit status: 3); started again in 100 ms"
    );
    // Its pidfd woke the loop, and the panel came back within its wait.
    let again = line_after(&mut program.lines, "<6>started the shell's panel");
    assert_eq!(again, "<6>started the shell's panel");
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
}

#[test]
fn the_shell_s_components_end_with_the_program() {
    // The panel says its process on the standard error it shares with the
    // program.
    let (mut program, _directory) =
        started_with_shell("[ \"$1\" = panel ] && echo \"panel's process $$\" >&2\nexec sleep 600");
    let line = line_after(&mut program.lines, "panel's process ");
    let process = line.rsplit(' ').next().unwrap_or_default().to_owned();
    assert!(
        std::path::Path::new(&format!("/proc/{process}")).exists(),
        "{line}"
    );
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    // Killed and reaped: gone, not even a zombie.
    assert!(
        !std::path::Path::new(&format!("/proc/{process}")).exists(),
        "{said}"
    );
}

#[test]
fn a_session_bus_that_cannot_be_reached_is_said_and_the_program_serves() {
    let mut program = started_on(&["--bus".as_ref(), OsStr::new(NO_BUS)], &[]);
    let line = line_after(&mut program.lines, "<4>");
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert!(
        line.starts_with("<4>the privileged interfaces are not served: the session's bus failed"),
        "{line}"
    );
}

/// A raw client of the program at `socket`: connected, its registry asked
/// for as id 2 and the round trip's callback answered; the global
/// `wl_compositor` bound as id 3, the callback's id free again.
fn hostile(socket: &std::path::Path) -> UnixStream {
    let mut client = UnixStream::connect(socket).expect("a connection");
    client
        .write_all(&[wire::get_registry(2), wire::sync(3)].concat())
        .expect("written");
    let since = Instant::now();
    let mut heard = Vec::new();
    while !heard
        .iter()
        .any(|event: &wire::Event| (event.object, event.opcode) == (wire::DISPLAY, 1))
    {
        assert!(
            since.elapsed() < Timeout::Answer.duration(),
            "no answer: {heard:?}"
        );
        std::thread::yield_now();
        heard.extend(wire::read_events(&mut client).expect("its events"));
    }
    let (name, _, _) = wire::globals(&heard, 2)
        .into_iter()
        .find(|(_, interface, _)| interface == "wl_compositor")
        .expect("a compositor announced");
    client
        .write_all(&wire::bind(2, name, "wl_compositor", 4, 3))
        .expect("written");
    client
}

/// Asks `client` for a `wl_display.sync` on the new object `callback`,
/// and waits for its answer: `None`, or the `wl_display.error` it was told
/// first.
fn round_trip_error(client: &mut UnixStream, callback: u32) -> Option<(u32, String)> {
    // Written in vain once the client was ended; the error is still read.
    let _asked = client.write_all(&wire::sync(callback));
    let since = Instant::now();
    loop {
        let heard = wire::read_events(client).expect("its events");
        if let Some(told) = wire::error(&heard) {
            return Some(told);
        }
        if heard
            .iter()
            .any(|event| (event.object, event.opcode) == (callback, 0))
        {
            return None;
        }
        assert!(since.elapsed() < Timeout::Answer.duration(), "no answer");
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the callback's done or an error, the socket read every 10 ms; the event it should wait on instead: the client's socket readable, polled with the remaining bound"
        )]
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The processor time the main thread of the process `process` used, the
/// compositor's thread that dispatches its clients: the first field of
/// `/proc/<pid>/schedstat`, in nanoseconds.
fn processor_time(process: u32) -> Duration {
    let read =
        std::fs::read_to_string(format!("/proc/{process}/schedstat")).expect("its schedstat");
    Duration::from_nanos(
        read.split_whitespace()
            .next()
            .and_then(|nanoseconds| nanoseconds.parse().ok())
            .expect("its run time"),
    )
}

/// The pid of the tests' process, which every client of theirs is.
fn this_process() -> i32 {
    i32::try_from(std::process::id()).expect("a pid")
}

#[test]
fn a_client_that_never_stops_writing_is_disconnected_and_the_others_go_on() {
    let program = started();
    let socket = program.runtime.path().join(&program.name);
    let well = wayland_client::Connection::from_socket(
        UnixStream::connect(&socket).expect("a connection"),
    )
    .expect("a client");
    let mut queue = well.new_event_queue::<()>();
    queue.roundtrip(&mut ()).expect("served");
    // A surface, and a region of a thousand rectangles set as its opaque
    // region without end: each request makes the compositor copy the
    // region, which costs it far more than writing the request costs the
    // client, so the socket never runs empty and one dispatch uses the
    // budget even on a loaded machine. None is ever answered.
    let mut client = hostile(&socket);
    let mut made = wire::message(3, 0, &[4]);
    made.extend(wire::message(3, 1, &[5]));
    for rectangle in 0..1000 {
        made.extend(wire::message(5, 1, &[rectangle * 2, 0, 1, 1]));
    }
    client.write_all(&made).expect("written");
    let opaque = wire::message(4, 4, &[5]).repeat(256);
    let writer = std::thread::spawn(move || {
        loop {
            if let Err(error) = client.write_all(&opaque) {
                return error.kind();
            }
        }
    });
    let since = Instant::now();
    while !writer.is_finished() {
        assert!(
            since.elapsed() < Timeout::Answer.duration(),
            "never disconnected"
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the flooding writer's end, its thread looked at every 10 ms; the event it should wait on instead: a channel the writer sends on as its write fails, received within the bound"
        )]
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        writer.join().expect("the writer"),
        std::io::ErrorKind::BrokenPipe
    );
    queue
        .roundtrip(&mut ())
        .expect("the other client still served");
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    // Ended by the deadline of one dispatch, or -- where a loaded machine
    // let its socket run empty between dispatches -- by its window; each
    // line names the client, the budget, and what of the time measured
    // was its own.
    let ended = format!(
        "<4>the client of process {} was disconnected: ",
        this_process()
    );
    assert!(
        said.lines().any(|line| line.starts_with(&ended)
            && (line.contains("one dispatch of its requests kept the compositor for ")
                && line.contains("past the 250 ms one dispatch may use; of the ")
                || line.contains("its dispatches kept the compositor for ")
                    && line.contains("past the 250 ms a client may use in that time; of the "))
            && line.contains(" ms were its own work and ")),
        "{said}"
    );
}

#[test]
fn a_client_past_its_objects_is_told_no_memory_and_the_others_go_on() {
    let program = started();
    let socket = program.runtime.path().join(&program.name);
    let well = wayland_client::Connection::from_socket(
        UnixStream::connect(&socket).expect("a connection"),
    )
    .expect("a client");
    let mut queue = well.new_event_queue::<()>();
    queue.roundtrip(&mut ()).expect("served");
    // wl_display, the registry, the compositor, a surface and the regions:
    // the bound filled, a socket buffer's worth at a time, each answered
    // before the next, so that no dispatch comes near the deadline; paced
    // by the compositor's processor time, so that the client is not taken
    // for one that hogs it.
    let compositor = program.child.0.id();
    let mut busy = processor_time(compositor);
    let mut client = hostile(&socket);
    client
        .write_all(&wire::message(3, 0, &[4]))
        .expect("written");
    let regions = u32::try_from(quota::OBJECTS - 4).expect("ids");
    let ids: Vec<u32> = (5..5 + regions).collect();
    for chunk in ids.chunks(clients::RECOUNT) {
        let made: Vec<u8> = chunk
            .iter()
            .flat_map(|id| wire::message(3, 1, &[*id]))
            .collect();
        client.write_all(&made).expect("written");
        let callback = chunk.last().expect("a region") + 1;
        assert_eq!(round_trip_error(&mut client, callback), None);
        if processor_time(compositor).saturating_sub(busy) >= quota::DISPATCH_TIME / 4 {
            #[expect(
                clippy::disallowed_methods,
                reason = "the case's pacing: a dispatch window's wait once a quarter of the budget is used, as a client within its quota writes"
            )]
            std::thread::sleep(quota::DISPATCH_WINDOW);
            busy = processor_time(compositor);
        }
    }
    // Messages enough that the client is counted again, each of which
    // makes nothing and gathers nothing: `wl_surface.set_buffer_scale`.
    let counted = wire::message(4, 8, &[1]).repeat(clients::RECOUNT);
    client.write_all(&counted).expect("written");
    assert_eq!(round_trip_error(&mut client, 5 + regions), None);
    // One region more is past the bound.
    let mut past = wire::message(3, 1, &[5 + regions]);
    past.extend(&counted);
    client.write_all(&past).expect("written");
    assert_eq!(
        round_trip_error(&mut client, 6 + regions),
        Some((
            2,
            "the client holds more objects than the compositor keeps for one".to_owned()
        ))
    );
    queue
        .roundtrip(&mut ())
        .expect("the other client still served");
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert!(
        said.contains(&format!(
            "<4>the client of process {} was disconnected: it held {} objects, past the {} a \
             client may\n",
            this_process(),
            quota::OBJECTS + 1,
            quota::OBJECTS
        )),
        "{said}"
    );
}

#[test]
fn on_a_session_bus_the_program_holds_its_name_and_answers() {
    let bus = Bus::start("compositor-interfaces");
    let mut program = started_on(&["--bus".as_ref(), OsStr::new(bus.address())], &[]);
    let line = line_after(&mut program.lines, "<6>the privileged interfaces");
    assert_eq!(
        line,
        "<6>the privileged interfaces are served as de.ts13.atomos.Compositor on the session's bus"
    );
    // Its object answers: a ping, through the program's own loop.
    let mut client =
        Connection::open(bus.address(), Timeout::Answer.duration()).expect("a connection");
    let ping = Message::method_call("/de/ts13/atomos/Compositor", "Ping")
        .and_then(|call| call.with_interface("org.freedesktop.DBus.Peer"))
        .and_then(|call| call.with_destination("de.ts13.atomos.Compositor"))
        .expect("a call");
    let answered = client.call(&ping, Timeout::Answer.duration());
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert!(answered.is_ok(), "{answered:?}");
}

#[test]
fn the_program_says_what_a_client_s_processor_budget_leaves_out() {
    let program = started();
    let before = program.before.clone();
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    // The machine the tests run on has its /proc; a control group with
    // memory.pressure where the kernel keeps pressure stall information.
    assert!(
        before.lines().any(|line| line.starts_with(
            "<6>a client is charged only the processor time its requests used: the \
             hypervisor's time left out, the processors' steal from /proc/stat; memory stalls \
             left out as far as the thread spent them in the kernel, the control group's \
             stalls "
        )),
        "{before}"
    );
}

#[test]
fn the_program_says_a_client_s_failure_ends_that_client_alone() {
    // The tests' build unwinds, as the release-compositor profile does.
    let program = started();
    let before = program.before.clone();
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert!(
        before.contains(
            "<6>a failure in one client's request ends that client alone: built to unwind\n"
        ),
        "{before}"
    );
}

#[test]
fn the_release_compositor_profile_is_the_release_one_unwinding() {
    let manifest =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml"))
            .expect("the workspace's manifest");
    let profile: Vec<&str> = manifest
        .lines()
        .skip_while(|line| *line != "[profile.release-compositor]")
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    assert_eq!(profile, ["inherits = \"release\"", "panic = \"unwind\""]);
}

/// The program started headless as a kiosk's, systemd's notification
/// socket bound by the test: the program, the socket, and the directory
/// the socket is in.
fn started_as_kiosk() -> (Started, UnixDatagram, tempfile::TempDir) {
    started_as_watched_kiosk(None)
}

/// [`started_as_kiosk`], watched by systemd for `watchdog`'s microseconds
/// (`WATCHDOG_USEC`) where it names some.
fn started_as_watched_kiosk(watchdog: Option<&str>) -> (Started, UnixDatagram, tempfile::TempDir) {
    let directory = tempfile::tempdir().expect("a directory");
    let notify = directory.path().join("notify");
    let systemd = UnixDatagram::bind(&notify).expect("the notification socket");
    let mut variables = vec![("NOTIFY_SOCKET", notify.as_os_str())];
    variables.extend(watchdog.map(|micros| ("WATCHDOG_USEC", OsStr::new(micros))));
    let program = started_on(
        &[
            "--blank-after".as_ref(),
            "3600".as_ref(),
            "--kiosk".as_ref(),
        ],
        &variables,
    );
    (program, systemd, directory)
}

/// What systemd was told, read without waiting, again and again until
/// told: a socket waiting with a timeout would take a signal for a failed
/// read (§5d rule 38).
fn systemd_was_told(systemd: &UnixDatagram) -> String {
    systemd.set_nonblocking(true).expect("not waiting");
    let mut told = [0_u8; 64];
    let asked = std::time::Instant::now();
    loop {
        match systemd.recv(&mut told) {
            Ok(read) => return String::from_utf8_lossy(&told[..read]).into_owned(),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(asked.elapsed() < Timeout::Answer.duration(), "never told");
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/pauses.tsv): systemd's socket read every 5 ms; the event it should wait on instead: the socket readable, polled with the remaining bound"
                )]
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
    }
}

/// A Wayland client connected to `socket`, served: the display answered
/// its round trip.
fn connected_and_served(socket: &std::path::Path) -> wayland_client::Connection {
    let stream = UnixStream::connect(socket).expect("a connection");
    let connection = wayland_client::Connection::from_socket(stream).expect("a client");
    let mut queue = connection.new_event_queue::<()>();
    queue.roundtrip(&mut ()).expect("a round trip");
    connection
}

#[test]
fn a_kiosk_tells_systemd_it_is_ready_and_serves_one_client_at_a_time_on_wayland_0() {
    let (mut program, systemd, _directory) = started_as_kiosk();
    let socket = program.runtime.path().join("wayland-0");
    assert_eq!(
        program.serving,
        format!(
            "<6>serving the kiosk on HEADLESS-1, 1920x1080 at 60.000 Hz, at {}",
            socket.display()
        )
    );
    // Ready before any client, with its socket there to connect to.
    assert_eq!(systemd_was_told(&systemd), "READY=1");
    assert!(socket.exists(), "{}", socket.display());
    let first = connected_and_served(&socket);
    assert_eq!(
        line_after(&mut program.lines, "<6>the kiosk's program "),
        "<6>the kiosk's program connected"
    );
    // A second while the first is connected: closed at once, and said.
    let mut second = UnixStream::connect(&socket).expect("a connection");
    assert_eq!(
        line_after(&mut program.lines, "<4>"),
        "<4>refused a second client of the kiosk, while one is connected"
    );
    let mut byte = [0_u8; 1];
    assert_eq!(second.read(&mut byte).expect("its end"), 0);
    // The first leaves; the next is served.
    drop(first);
    assert_eq!(
        line_after(&mut program.lines, "<6>the kiosk's program "),
        "<6>the kiosk's program left; waiting for it to connect again"
    );
    let _third = connected_and_served(&socket);
    assert_eq!(
        line_after(&mut program.lines, "<6>the kiosk's program "),
        "<6>the kiosk's program connected"
    );
    let (succeeded, said, runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert!(
        !runtime.path().join("wayland-0").exists(),
        "the socket is removed"
    );
}

/// What the main thread of the process `pid` has waited for a processor
/// since it began, as the kernel counts it (`/proc/<pid>/schedstat`, its
/// second field, in nanoseconds).
fn queued_for_a_processor(pid: u32) -> Duration {
    let schedstat = std::fs::read_to_string(format!("/proc/{pid}/schedstat"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let waited = schedstat
        .split_whitespace()
        .nth(1)
        .and_then(|nanoseconds| nanoseconds.parse().ok())
        .unwrap_or_else(|| panic!("a run queue's wait in {schedstat:?}"));
    Duration::from_nanos(waited)
}

/// Boundary of the watchdog's time, two seconds; oracle systemd's watchdog
/// (`WatchdogSec=`, `sd_watchdog_enabled(3)`): a sign of life comes before
/// `WATCHDOG_USEC` has passed, which the program sends every half of it.
/// The time between two signs is counted as the program and the test
/// spend it (CONTRIBUTING rule 45): the test's own time waiting for the second sign
/// -- the clock less what its thread waited for a processor -- less what
/// the program's main thread, its loop, waited for one meanwhile. A loop
/// that stands still, or one that sends at the watchdog's time, passes the
/// two seconds; a loaded machine's run queues do not count. That the signs
/// are half the time apart, not sent at once, is a lower bound on the
/// clock, which load only lengthens.
#[test]
fn a_watched_kiosk_tells_systemd_it_is_alive_every_half_of_the_watchdog_s_time() {
    // systemd's watchdog (WatchdogSec=, sd_watchdog_enabled(3)): told from
    // the loop, so that a loop that stands still falls silent. Two seconds
    // watched: alive every second, never as late as the two.
    let (program, systemd, _directory) = started_as_watched_kiosk(Some("2000000"));
    assert_eq!(systemd_was_told(&systemd), "READY=1");
    assert_eq!(systemd_was_told(&systemd), "WATCHDOG=1");
    let pid = program.child.0.id();
    let first = std::time::Instant::now();
    let queued_before = queued_for_a_processor(pid);
    let (told, waited) = atomos_testkit::own_time::own_time(|| systemd_was_told(&systemd));
    let queued = queued_for_a_processor(pid).saturating_sub(queued_before);
    let between = first.elapsed();
    assert_eq!(told, "WATCHDOG=1");
    assert!(
        between >= Duration::from_millis(500),
        "{between:?} between two signs of life"
    );
    let own = waited.saturating_sub(queued);
    assert!(
        own < Duration::from_secs(2),
        "{own:?} between two signs of life as the program and the test spent it: \
         {between:?} by the clock, {queued:?} of it the program's loop waited for a processor"
    );
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
}

#[test]
fn a_watchdog_of_any_length_neither_spins_nor_overflows_the_loop() {
    // The longest WATCHDOG_USEC there is: no sign of life is due for ages,
    // and the loop's next wait, its time added to now, saturates rather
    // than overflow; it serves, and stops cleanly.
    let (mut program, systemd, _directory) = started_as_watched_kiosk(Some("18446744073709551615"));
    assert_eq!(systemd_was_told(&systemd), "READY=1");
    let _client = connected_and_served(&program.runtime.path().join("wayland-0"));
    assert_eq!(
        line_after(&mut program.lines, "<6>the kiosk's program "),
        "<6>the kiosk's program connected"
    );
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
}

#[test]
fn a_kiosk_s_socket_is_its_group_s_to_connect_to_and_nobody_else_s() {
    // The program runs as an account of its own in the compositor's group
    // (CONTRIBUTING §12b): connect(2) asks write permission on the socket.
    use std::os::unix::fs::PermissionsExt as _;
    let (program, systemd, _directory) = started_as_kiosk();
    assert_eq!(systemd_was_told(&systemd), "READY=1");
    let socket = program.runtime.path().join("wayland-0");
    let mode = std::fs::metadata(&socket)
        .expect("the socket")
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o660, "{mode:o}");
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
}

#[test]
fn nested_in_a_person_s_session_ctrl_c_ends_it_and_leaves_her_graphical_session() {
    // What a compositor started headless in a terminal of a person's
    // session, told her session's bus by `--bus`, finds: logind keeping her
    // session, and her session's bus with her service manager on it.
    let system = system_bus();
    let _logind = FakeLogind::start(&system, Keeping::default());
    let bus = Bus::start("compositor-nested");
    let mut program = started_on(
        &[OsStr::new("--bus"), OsStr::new(bus.address())],
        &[
            ("DBUS_SYSTEM_BUS_ADDRESS", OsStr::new(system.address())),
            ("XDG_SESSION_ID", OsStr::new("31")),
        ],
    );
    let socket = program.runtime.path().join(&program.name);
    let asked = manager(&bus, socket.clone(), ());
    let _served = line_after(&mut program.lines, "<6>the privileged interfaces");
    let _client = connected_and_served(&socket);
    let stopping = Instant::now();
    signalled(&program, Signal::INT);
    let (succeeded, said, _runtime) = its_end(program);
    assert!(succeeded, "{said}");
    // Not its session's display server: it ends at once, its client
    // with it, and says why her graphical session goes on.
    assert!(stopping.elapsed() < ending::ENDING, "{said}");
    let lines: Vec<&str> = said.lines().collect();
    assert_eq!(lines.len(), 3, "{said}");
    assert_eq!(lines[0], "<5>stopping, as SIGINT asked");
    assert!(lines[1].starts_with("<6>frames: "), "{said}");
    assert_eq!(lines[2], format!("<6>{}", ending::NESTED));
    assert!(!socket.exists(), "the socket is still there");
    // Her manager was asked nothing by it: the first call it had is the
    // test's own, made once the program had ended.
    stop_as_the_test(&bus, "the-test.target");
    let first =
        atomos_testkit::waited::received(&asked, Timeout::Answer).expect("the manager was asked");
    assert_eq!(
        first.call.body().expect("its body"),
        ["the-test.target".into(), "replace".into()]
    );
}
