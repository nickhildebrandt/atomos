// SPDX-License-Identifier: GPL-3.0-or-later

//! The program as it is started: its arguments, its socket, its lines, and
//! its end on SIGTERM.

mod common;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::process::{ChildStderr, Command, Stdio};
use std::time::Duration;

use atomos_syscall::process::{Pid, Resource, Rlimit, Signal, getrlimit, kill_process, prlimit};
use atomos_testkit::run::{self, Run};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::wire;
use atomos_wayland::{clients, quota};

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
        let _killed = self.0.kill();
        let _waited = self.0.wait();
    }
}

fn started() -> Started {
    started_with(&[])
}

/// The program started headless, its environment's `variables` set.
fn started_with(variables: &[(&str, &std::path::Path)]) -> Started {
    // Shallow (§5d rule 31): the program binds its display's socket by its
    // path in the runtime directory.
    let runtime = atomos_testkit::shallow::directory("compositor").expect("a runtime directory");
    let mut child = Command::new(PROGRAM)
        .arg("--headless")
        .env("XDG_RUNTIME_DIR", runtime.path())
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
fn stopped(mut started: Started) -> (bool, String, tempfile::TempDir) {
    let child = &mut started.child.0;
    let pid = Pid::from_raw(i32::try_from(child.id()).expect("a pid")).expect("a pid");
    kill_process(pid, Signal::TERM).expect("SIGTERM sent");
    assert!(
        run::ended(child, Timeout::Answer).expect("its end waited for"),
        "the program did not stop"
    );
    let status = child.wait().expect("its status");
    let mut said = String::new();
    started
        .lines
        .read_to_string(&mut said)
        .expect("its lines read");
    (status.success(), said, started.runtime)
}

#[test]
fn a_refused_connection_pauses_the_socket_and_is_served_once_descriptors_are_free() {
    let program = started();
    let name = program.name.clone();
    let socket = program.runtime.path().join(&name);
    let id = program.child.0.id();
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
    let program = started_with(&[("XCURSOR_PATH", empty.path())]);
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

/// A raw client of the program at `socket`: connected, its registry asked
/// for as id 2 and the round trip's callback answered; the global
/// `wl_compositor` bound as id 3, the callback's id free again.
fn hostile(socket: &std::path::Path) -> UnixStream {
    let mut client = UnixStream::connect(socket).expect("a connection");
    client
        .write_all(&[wire::get_registry(2), wire::sync(3)].concat())
        .expect("written");
    let since = std::time::Instant::now();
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
fn answered(client: &mut UnixStream, callback: u32) -> Option<(u32, String)> {
    // Written in vain once the client was ended; the error is still read.
    let _asked = client.write_all(&wire::sync(callback));
    let since = std::time::Instant::now();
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
    let since = std::time::Instant::now();
    while !writer.is_finished() {
        assert!(
            since.elapsed() < Timeout::Answer.duration(),
            "never disconnected"
        );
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
    // let its socket run empty between dispatches -- by its window.
    let ended = format!(
        "<4>the client of process {} was disconnected: it kept the compositor reading its \
         requests for ",
        this_process()
    );
    assert!(
        said.lines().any(|line| line.starts_with(&ended)
            && (line.ends_with("250 ms of processor time, the most one dispatch may use")
                || line.ends_with("past the 250 ms a client may use in that time"))),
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
        assert_eq!(answered(&mut client, callback), None);
        if processor_time(compositor).saturating_sub(busy) >= quota::DISPATCH_TIME / 4 {
            std::thread::sleep(quota::DISPATCH_WINDOW);
            busy = processor_time(compositor);
        }
    }
    // Messages enough that the client is counted again, each of which
    // makes nothing and gathers nothing: `wl_surface.set_buffer_scale`.
    let counted = wire::message(4, 8, &[1]).repeat(clients::RECOUNT);
    client.write_all(&counted).expect("written");
    assert_eq!(answered(&mut client, 5 + regions), None);
    // One region more is past the bound.
    let mut past = wire::message(3, 1, &[5 + regions]);
    past.extend(&counted);
    client.write_all(&past).expect("written");
    assert_eq!(
        answered(&mut client, 6 + regions),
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
