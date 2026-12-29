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
use atomos_compositor::lock_record;
use atomos_compositor::starting;
use atomos_dbus::connection::Connection;
use atomos_dbus::message::Message;
use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_BUS_NOT_HERS, COMPOSITOR_CARD_NOT_SETTLED, COMPOSITOR_CLIENT_CHARGING,
    COMPOSITOR_CLIENT_DISCONNECTED, COMPOSITOR_CLIENT_FAILURES_CONTAINED,
    COMPOSITOR_CONNECTION_CLOSED_UNREAD, COMPOSITOR_DAMAGE_CHECK, COMPOSITOR_DESCRIPTORS_NOT_TAKEN,
    COMPOSITOR_DIAGNOSIS, COMPOSITOR_DMABUF_SERVED, COMPOSITOR_DRAWING_DECIDED,
    COMPOSITOR_DRAWING_NOT_WRITTEN, COMPOSITOR_FAILED, COMPOSITOR_FRAME_ATTRIBUTION,
    COMPOSITOR_FRAME_STATISTICS, COMPOSITOR_IMAGE_NOT_DRAWN, COMPOSITOR_INTERFACES_NOT_SERVED,
    COMPOSITOR_INTERFACES_SERVED, COMPOSITOR_KEYBOARD_LAYOUT, COMPOSITOR_KEYBOARD_LAYOUT_NOT_USED,
    COMPOSITOR_KEYS_COUNTED, COMPOSITOR_KIOSK_CLIENT_REFUSED, COMPOSITOR_KIOSK_PROGRAM_CONNECTED,
    COMPOSITOR_KIOSK_PROGRAM_LEFT, COMPOSITOR_LAYOUTS_NOT_READ, COMPOSITOR_NESTED,
    COMPOSITOR_SERVING, COMPOSITOR_STARTS_LOCKED, COMPOSITOR_STARTS_UNLOCKED,
    COMPOSITOR_STATE_NOT_HERS, COMPOSITOR_STOPPING, COMPOSITOR_SYSTEMD_NOT_TOLD, FRAMES_PRESENTED,
};
use atomos_journal::message::journal::{ACCEPTING_AGAIN, CONNECTION_NOT_ACCEPTED};
use atomos_journal::notify::{ALIVE, RESTING};
use atomos_serving::accepting::{FIRST_PAUSE, LONGEST_PAUSE};
use atomos_syscall_process::Errno;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, prlimit};
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::bus::Bus;
use atomos_testkit::own_time;
use atomos_testkit::retained::descriptors::{self, Descriptor};
use atomos_testkit::retained::{self, Memcheck};
use atomos_testkit::run::{self, Run};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::wire;
use atomos_wayland::{clients, quota};

use common::logind::{Keeping, LogindStandIn, system_bus};
use common::manager::{manager, stop_as_the_test};
use common::program::{Killed, PROGRAM, Started, line_waits, next_line, started_by, started_on};
use common::record::{holding, holds};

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

/// How the program's line of an entry of `message` at `priority` starts:
/// its level, then the message's name -- read off the form
/// `atomos_journal::entry::Entry::text` writes, whose priority's number is
/// the journal's own.
fn opening(priority: Priority, message: &'static atomos_catalogue::Entry) -> String {
    let text = atomos_journal::entry::Entry::new(priority, message, "-").text();
    text.strip_suffix("-\n").unwrap_or(&text).to_owned()
}

/// The text of the program's `line`: what follows its level and the name
/// of its entry's message.
fn text_of(line: &str) -> &str {
    let rest = line.get(3..).unwrap_or_default();
    rest.strip_prefix('[')
        .and_then(|named| named.split_once("] "))
        .map_or(rest, |(_, text)| text)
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

/// `run` to its end with a notification socket of the test's own, as
/// systemd's: its exit code, its standard error, and every state it told,
/// in order -- each in the socket's queue by the time the program ended.
fn ended_telling_systemd(run: Run) -> (Option<i32>, String, Vec<String>) {
    let directory = atomos_testkit::shallow::directory("compositor-notify").expect("a directory");
    let notify = directory.path().join("notify");
    let systemd = UnixDatagram::bind(&notify).expect("the notification socket");
    let output = run
        .env("NOTIFY_SOCKET", &notify)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    systemd.set_nonblocking(true).expect("not waiting");
    let mut told = Vec::new();
    let mut heard = [0_u8; 64];
    while let Ok(read) = systemd.recv(&mut heard) {
        told.push(String::from_utf8_lossy(&heard[..read]).into_owned());
    }
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        told,
    )
}

/// Requirement: a compositor that ends on its error tells systemd it
/// stops before its last line, which then goes by its stream and keeps
/// its unit, though it ends at once (decision 0256 §1). Technique: the
/// program's errors at its start, of its command line and of its drawing
/// step, on a notification socket of the test's own. Oracle: what systemd
/// was told, and the last line.
#[test]
fn a_compositor_that_ends_on_its_error_tells_systemd_it_stops_first() {
    for (arguments, last) in [
        (
            &["--fullscreen"][..],
            format!(
                "{}unknown argument \"--fullscreen\"",
                opening(Priority::Error, &COMPOSITOR_FAILED)
            ),
        ),
        (
            &["--drawing", "/nonexistent/atomos-drawing/drawing.env"][..],
            format!(
                "{}the drawing's environment could not be written",
                opening(Priority::Error, &COMPOSITOR_DRAWING_NOT_WRITTEN)
            ),
        ),
    ] {
        let (code, said, told) = ended_telling_systemd(
            Run::new(PROGRAM)
                .args(arguments)
                .env("RUNTIME_DIRECTORY", NO_RUNTIME)
                .env("DBUS_SYSTEM_BUS_ADDRESS", NO_BUS),
        );
        assert_eq!(code, Some(1), "{arguments:?}: {said}");
        assert!(
            said.lines()
                .last()
                .is_some_and(|line| line.starts_with(&last)),
            "{arguments:?}: {said}"
        );
        assert_eq!(told, ["STOPPING=1"], "{arguments:?}: {said}");
    }
}

#[test]
fn on_a_device_s_screen_a_compositor_refused_its_filter_does_not_serve() {
    // Decision 0293, rule 2: Valgrind's memcheck answers `seccomp(2)` with
    // `ENOSYS`, as a kernel would that refused the filter. Asked for a
    // device's screen, the program ends on it and says why -- its first
    // line and its only one, so no library said anything before it -- with
    // no descriptor of its own open at its end: nothing was opened before
    // the filter, the console least of all. memcheck names each descriptor
    // open at the end, beyond the three standard ones, with the stack that
    // opened it, or as inherited from the parent: those a runner of the
    // tests hands down without close-on-exec are not the program's, and
    // are passed over. Headless,
    // where there is no console to guard, it serves under memcheck all the
    // same (`tests/retained.rs`).
    let memcheck = Memcheck::new().expect("the instrument");
    let output = memcheck
        .run(PROGRAM)
        .args(["--device", "/nonexistent/atomos-compositor/card0"])
        .env("RUNTIME_DIRECTORY", NO_RUNTIME)
        .env("DBUS_SYSTEM_BUS_ADDRESS", NO_BUS)
        .env("XDG_SESSION_ID", "31")
        .timeout(retained::WITHIN)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&output.stderr);
    let log = memcheck.said();
    assert_eq!(output.status.code(), Some(1), "{said}{log}");
    assert_eq!(
        said,
        format!(
            "{}the kernel refused the filter against switching the consoles: Function not \
             implemented (os error 38)\n",
            opening(Priority::Error, &COMPOSITOR_FAILED)
        )
    );
    // Read as memcheck's answers to the instrument are read: one way of
    // judging descriptors (`atomos_testkit::retained::descriptors::read`).
    let listed = descriptors::read(&log)
        .unwrap_or_else(|error| panic!("{}: {log}", atomos_error::said(&error)));
    let opened: Vec<&Descriptor> = listed
        .iter()
        .filter(|descriptor| !descriptor.inherited)
        .collect();
    assert_eq!(opened, Vec::<&Descriptor>::new(), "{log}");
}

#[test]
fn an_unknown_argument_is_refused_with_the_known_ones() {
    let (code, said) = refused(&["--fullscreen"]);
    assert_eq!(code, Some(1));
    assert_eq!(
        said,
        format!(
            "{}unknown argument \"--fullscreen\"; known: --check-every-frame, --count-keys, \
             --headless, --device PATH, --bus ADDRESS, --session-target UNIT, \
             --state DIRECTORY, --administrator-key CHORD, --blank-after SECONDS, --kiosk, \
             --greeter, --drawing PATH\n",
            opening(Priority::Error, &COMPOSITOR_FAILED)
        )
    );
}

#[test]
fn a_device_needs_its_path_and_one_argument_only() {
    let (code, said) = refused(&["--device"]);
    assert_eq!(code, Some(1));
    assert_eq!(
        said,
        format!(
            "{}--device needs the path of a DRM device\n",
            opening(Priority::Error, &COMPOSITOR_FAILED)
        )
    );
    let (code, said) = refused(&["--headless", "--device"]);
    assert_eq!(code, Some(1));
    assert_eq!(
        said,
        format!(
            "{}unexpected argument \"--device\"\n",
            opening(Priority::Error, &COMPOSITOR_FAILED)
        )
    );
}

/// What the compositor says of a card that had not settled when it took
/// the screen: here, none of the name, one the kernel never gives
/// ([`NO_CARD`]).
fn not_settled(card: &str) -> String {
    format!(
        "{}no GPU's card settled at {card} before the screen was taken, only the firmware's \
         framebuffer or none: the compositor takes what logind hands over there\n",
        opening(Priority::Warning, &COMPOSITOR_CARD_NOT_SETTLED)
    )
}

/// `arguments` run to their end on the system bus `bus`: the exit code and
/// everything said on standard error.
fn said_on(bus: &str, arguments: &[&str]) -> (Option<i32>, String) {
    let output = Run::new(PROGRAM)
        .args(arguments)
        .env("RUNTIME_DIRECTORY", NO_RUNTIME)
        .env("DBUS_SYSTEM_BUS_ADDRESS", bus)
        .env("XDG_SESSION_ID", "31")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// That `said` warned of the card `card` not settled before it said
/// `ended`, the text of its failure: the warning first, the compositor
/// going on to ask logind for the card all the same.
fn warned_before(said: &str, card: &str, ended: &str) {
    let warned = said
        .find(&not_settled(card))
        .unwrap_or_else(|| panic!("the card not settled is not said: {said}"));
    let ended = said
        .find(&format!(
            "{}{ended}",
            opening(Priority::Error, &COMPOSITOR_FAILED)
        ))
        .unwrap_or_else(|| panic!("the end is not said: {said}"));
    assert!(warned < ended, "{said}");
}

/// A card of a name the kernel never gives (it names a DRM card `card`
/// and a number): one that settles on no machine, so that a test of it
/// does not read the machine's own card -- `/dev/dri/card0` settled on a
/// build machine with a GPU's card, and no warning was said (build8 and
/// build18, 2026-12-30); `/dev/dri/card9` is a card of a machine with ten. No numbered name is used: any `/dev/dri/cardN` is
/// a card some machine has.
const NO_CARD: &str = "/dev/dri/card-of-no-device";

#[test]
fn a_device_without_a_system_bus_is_said() {
    let (code, said) = said_on(NO_BUS, &["--device", NO_CARD]);
    assert_eq!(code, Some(1));
    // The card waited for and found not there said, as a warning, before
    // the end: the compositor goes on to ask logind for it all the same.
    warned_before(&said, NO_CARD, "the system bus could not be reached");
}

#[test]
fn a_device_that_cannot_be_read_is_said() {
    let bus = system_bus();
    let logind = LogindStandIn::start(&bus, Keeping::default());
    let (code, said) = said_on(bus.address(), &["--device", NO_CARD]);
    assert_eq!(code, Some(1));
    warned_before(
        &said,
        NO_CARD,
        &format!("the device {NO_CARD} could not be read: no device of the kernel's has this name"),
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
    let logind = LogindStandIn::start(&bus, Keeping::default());
    let (code, said) = said_on(bus.address(), &["--device", "/dev/null"]);
    assert_eq!(code, Some(1));
    warned_before(&said, "/dev/null", "the DRM device refused to ");
    let calls = logind.calls();
    assert!(calls.contains(&"TakeControl 0".to_owned()), "{calls:?}");
    assert!(calls.contains(&"TakeDevice 1 3".to_owned()), "{calls:?}");
}

#[test]
fn asked_what_the_machine_draws_with_it_writes_one_of_the_two_environments_and_says_which() {
    // Technique: the program as `atomos-drawing.service` starts it, on
    // whatever machine runs the test -- a GPU's, or none, the build
    // machines'. Oracle: the two environments the coordinator's ruling of
    // 2026-12-24 allows, and the line that names the one written.
    use atomos_compositor::drawing::SOFTWARE;
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("drawing.env");
    let (code, said, told) =
        ended_telling_systemd(Run::new(PROGRAM).args([OsStr::new("--drawing"), path.as_os_str()]));
    assert_eq!(code, Some(0), "{said}");
    // Ready once written; told it stops before its last line, which then
    // goes by its stream and keeps its unit (decision 0256 §1).
    assert_eq!(told, ["READY=1", "STOPPING=1"], "{said}");
    let written = std::fs::read_to_string(&path).expect("the environment written");
    let decided = opening(Priority::Info, &COMPOSITOR_DRAWING_DECIDED);
    let line = said
        .lines()
        .find_map(|line| line.strip_prefix(decided.as_str()))
        .unwrap_or_else(|| panic!("nothing said of the drawing: {said}"));
    if line.starts_with("the machine draws in software, as ") {
        assert_eq!(written, SOFTWARE);
        assert!(
            line.ends_with(
                ": the session's units start with GALLIUM_DRIVER=softpipe and GSK_RENDERER=cairo"
            ),
            "{line}"
        );
    } else {
        assert_eq!(written, "");
        assert!(
            line.starts_with("the machine draws on the GPU, with "),
            "{line}"
        );
    }
    // Written whole and renamed: nothing beside it.
    let left: Vec<_> = std::fs::read_dir(directory.path())
        .expect("the directory read")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    assert_eq!(left, [OsStr::new("drawing.env")]);
}

/// Verifies: REQ-SEC-250. Oracle: the journal's content rule (CONTRIBUTING
/// §12d): the file is said by its role, never by its path.
#[test]
fn an_environment_that_cannot_be_written_is_said_and_fails_the_drawing_unit() {
    let (code, said) = ended_with_error(
        Run::new(PROGRAM).args(["--drawing", "/nonexistent/atomos-drawing/drawing.env"]),
    );
    assert_eq!(code, Some(1));
    assert_eq!(
        said,
        format!(
            "{}the drawing's environment could not be written: No such file or directory (os \
             error 2)\n",
            opening(Priority::Error, &COMPOSITOR_DRAWING_NOT_WRITTEN)
        )
    );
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
        format!(
            "{}no runtime directory: RUNTIME_DIRECTORY, which systemd sets to the directory of \
             the unit's RuntimeDirectory=, is unset\n",
            opening(Priority::Error, &COMPOSITOR_FAILED)
        )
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
            "{}no Wayland socket could be bound: the lock file of a socket could not be made \
             in {NO_RUNTIME}\n",
            opening(Priority::Error, &COMPOSITOR_FAILED)
        )
    );
}

fn started() -> Started {
    started_with(&[])
}

/// The program started headless, its environment's `variables` set: as
/// [`started_on`], with no argument after `--headless`.
fn started_with(variables: &[(&str, &OsStr)]) -> Started {
    started_on(&[], variables)
}

/// Sends SIGTERM to the program and waits for its end: whether it
/// succeeded, what it said after its first line, and its runtime
/// directory, kept to be looked into.
fn stopped(started: Started) -> (bool, String, atomos_testkit::shallow::Directory) {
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
fn its_end(mut started: Started) -> (bool, String, atomos_testkit::shallow::Directory) {
    let child = &mut started.child.0;
    assert!(
        run::ended(child, Timeout::Answer).expect("its end waited for"),
        "the program did not stop"
    );
    let status = child.wait().expect("its status");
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
    // said. Oracle: atomos_serving::accepting's rule, stated below.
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
        .filter(|line| text_of(line).starts_with(&format!("{name}: ")))
        .collect();
    let again = opening(Priority::Info, &ACCEPTING_AGAIN);
    let resumed = of_the_socket
        .last()
        .and_then(|line| line.strip_prefix(&format!("{again}{name}: accepting again, after ")))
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
                "{}{name}: a connection could not be accepted, {failed} time(s) in a row: {}; \
                 asked again in {} ms",
                opening(Priority::Error, &CONNECTION_NOT_ACCEPTED),
                atomos_error::said(&std::io::Error::from(Errno::MFILE)),
                pause_of(failed).as_millis()
            )
        })
        .collect();
    wanted.push(format!(
        "{again}{name}: accepting again, after {resumed} failure(s) in a row"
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
        format!(
            "{}serving wayland-1 on HEADLESS-1, 1920x1080 at 60.000 Hz",
            opening(Priority::Info, &COMPOSITOR_SERVING)
        )
    );
    let socket = program.runtime.path().join(&program.name);
    // A client connects and is served: the display answers its sync.
    let stream = UnixStream::connect(&socket).expect("a connection");
    let connection = wayland_client::Connection::from_socket(stream).expect("a client");
    let mut queue = connection.new_event_queue::<()>();
    queue.roundtrip(&mut ()).expect("a round trip");
    let (succeeded, said, runtime) = stopped(program);
    assert!(succeeded, "{said}");
    // Its last words are its frame statistics, then its output's frame
    // record (roadmap M7.75): the first frame was drawn, and the program
    // stopped before it was shown.
    let lines: Vec<&str> = said.lines().collect();
    assert_eq!(lines.len(), 3, "{said}");
    assert_eq!(
        lines[0],
        format!(
            "{}stopping, as SIGTERM asked",
            opening(Priority::Notice, &COMPOSITOR_STOPPING)
        )
    );
    assert!(
        lines[1].starts_with(&format!(
            "{}frames: ",
            opening(Priority::Info, &COMPOSITOR_FRAME_STATISTICS)
        )),
        "{said}"
    );
    assert!(
        lines[1].contains(" late; 0 checked against them drawn whole, 0 differing; drawing p50 "),
        "{said}"
    );
    assert!(
        lines[2].starts_with(&format!(
            "{}HEADLESS-1 in ",
            opening(Priority::Info, &FRAMES_PRESENTED)
        )) && lines[2].ends_with("; no drop"),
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
        format!(
            "{}serving wayland-1 on HEADLESS-1, 1920x1080 at 60.000 Hz",
            opening(Priority::Info, &COMPOSITOR_SERVING)
        )
    );
    let before = program.before.clone();
    let socket = program.runtime.path().join("wayland-1");
    // A client connects there and is served.
    let _client = connected_and_served(&socket);
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert!(
        before.contains(&format!(
            "{}no session bus (--bus): the privileged interfaces are not served\n",
            opening(Priority::Notice, &COMPOSITOR_INTERFACES_NOT_SERVED)
        )),
        "{before}"
    );
    // The session's directory holds nothing of the program's.
    let made: Vec<_> = std::fs::read_dir(session.path())
        .expect("the session's directory")
        .collect();
    assert!(made.is_empty(), "{made:?}");
}

/// The program's first word in `said` that is no record it was asked for:
/// with `records`, what a start at debug detail (decision 0352) says at
/// the journal's debug priority -- a frame drawn, its record, a client's end -- passed
/// over, since a frame drawn between SIGTERM's sending and its handling is
/// said before the stop; every other line counts, a switch's among them.
fn first_word_but_the_records(said: &str, records: bool) -> Option<&str> {
    said.lines()
        .find(|line| !(records && line.starts_with("<7>")))
}

/// Verifies: the coordinator's ruling of 2026-12-28 on the test below.
/// Technique: fault-injection -- a switch's line planted after a frame's
/// record, as a signal that switched something would say it. Oracle: the
/// ruling: only a frame's records at debug priority are passed over; a
/// switch said is the first word, and the test is red.
#[test]
fn a_switch_said_after_a_frame_s_record_is_the_first_word_and_no_stop() {
    let frame = "<7>a frame of HEADLESS-1 drawn in 11832 us: 2073600 pixel(s) damaged, \
                 2073600 drawn, 0 element(s)";
    let switched = "<5>the check of every frame against it drawn whole is on";
    let stop = "<5>stopping, as SIGTERM asked";
    let said = format!("{frame}\n{stop}\n");
    assert_eq!(first_word_but_the_records(&said, true), Some(stop));
    // Without the records asked, a frame's line before the stop is a word.
    assert_eq!(first_word_but_the_records(&said, false), Some(frame));
    let planted = format!("{frame}\n{switched}\n{stop}\n");
    assert_eq!(first_word_but_the_records(&planted, true), Some(switched));
}

/// Verifies: the coordinator's ruling of 2026-12-27 (D-20261224-1421: no
/// signal turns work on while a program runs), roadmap M0.622 (the keys
/// counted on a test's word), and decision 0352 (the records asked by the
/// detail the program starts at). Technique: decision table -- the check
/// and the keys counted asked by their words at the start, the records by
/// systemd's `DEBUG_INVOCATION`, then every signal that once switched
/// something sent. Oracle: the ruling: the ask holds, no signal switches
/// it, and the program runs on until SIGTERM stops it; the keys counted
/// are said once, as nothing was typed -- with no seat, nothing is read.
#[test]
fn a_test_asks_the_check_the_records_or_the_key_counts_at_the_start_and_no_signal_switches_them() {
    let debug = std::ffi::OsStr::new("1");
    for (ask, variables, said, records) in [
        (
            Some("--check-every-frame"),
            &[][..],
            format!(
                "{}the check of every frame against it drawn whole is on",
                opening(Priority::Notice, &COMPOSITOR_DAMAGE_CHECK)
            ),
            false,
        ),
        (
            None,
            &[(atomos_journal::detail::SIGNAL, debug)][..],
            format!(
                "{}each frame's record and each client's end are said at debug priority",
                opening(Priority::Notice, &COMPOSITOR_DIAGNOSIS)
            ),
            true,
        ),
        (
            Some("--count-keys"),
            &[][..],
            format!(
                "{}keys counted: 0 press(es) and release(s) read from the seat's keyboards, 0 \
                 handed on to the client with the keyboard's focus",
                opening(Priority::Info, &COMPOSITOR_KEYS_COUNTED)
            ),
            false,
        ),
    ] {
        let mut command = atomos_testkit::run::command(PROGRAM);
        command.args(ask);
        let mut program = started_by(command, Timeout::Start, &[], variables);
        assert_eq!(line_after(&mut program.lines, &said), said);
        let pid =
            Pid::from_raw(i32::try_from(program.child.0.id()).expect("a pid")).expect("a pid");
        // Every signal but the three that stop it is blocked: the kernel's
        // mask of the program's blocked signals (proc_pid_status(5),
        // `SigBlk`, bit n-1 for signal n) holds both of the user's and
        // every real-time one.
        let status = std::fs::read_to_string(format!("/proc/{}/status", program.child.0.id()))
            .expect("the program's status");
        let blocked = status
            .lines()
            .find_map(|line| line.strip_prefix("SigBlk:"))
            .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
            .unwrap_or_else(|| panic!("no mask of blocked signals in {status}"));
        for signal in [Signal::USR1, Signal::USR2]
            .into_iter()
            .chain(Signal::every_realtime())
        {
            let bit = u32::try_from(signal.as_raw() - 1).expect("a signal's number");
            assert!(
                (blocked >> bit) & 1 == 1,
                "{signal} is not blocked: {blocked:x}"
            );
        }
        for signal in [
            Signal::USR1,
            Signal::USR2,
            Signal::realtime(22),
            Signal::realtime(23),
        ] {
            kill_process(pid, signal).expect("the signal sent");
        }
        let (succeeded, said, _runtime) = stopped(program);
        assert!(succeeded, "{said}");
        // Nothing switched, and nothing ended it before SIGTERM: its first
        // word after the ask -- past the frames' records it was asked for,
        // a frame drawn before SIGTERM was handled among them -- is its
        // stop.
        assert_eq!(
            first_word_but_the_records(&said, records),
            Some(
                format!(
                    "{}stopping, as SIGTERM asked",
                    opening(Priority::Notice, &COMPOSITOR_STOPPING)
                )
                .as_str()
            ),
            "{said}"
        );
    }
}

/// A start at debug detail switches the attribution of frames on with the
/// rest of the compositor's debug detail; the program's stop switches it
/// off, so that what it counted last is said.
///
/// Verifies: M22.426, decision 0352. Technique: scenario. Oracle: the
/// program's own lines.
#[test]
fn a_start_at_debug_switches_the_attribution_on_and_the_stop_switches_it_off() {
    let command = atomos_testkit::run::command(PROGRAM);
    let mut program = started_by(
        command,
        Timeout::Start,
        &[],
        &[(atomos_journal::detail::SIGNAL, std::ffi::OsStr::new("1"))],
    );
    let on = format!(
        "{}the attribution of frames to whom they are for is on",
        opening(Priority::Notice, &COMPOSITOR_FRAME_ATTRIBUTION)
    );
    assert_eq!(line_after(&mut program.lines, &on), on);
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert!(
        said.contains(&format!(
            "{}the attribution of frames to whom they are for is off\n",
            opening(Priority::Notice, &COMPOSITOR_FRAME_ATTRIBUTION)
        )),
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
    // Stopped as SIGTERM stops it: its last words are its frame
    // statistics and its output's frame record.
    let lines: Vec<&str> = said.lines().collect();
    assert_eq!(lines.len(), 3, "{said}");
    assert_eq!(
        lines[0],
        format!(
            "{}stopping, as SIGHUP asked",
            opening(Priority::Notice, &COMPOSITOR_STOPPING)
        )
    );
    assert!(
        lines[1].starts_with(&format!(
            "{}frames: ",
            opening(Priority::Info, &COMPOSITOR_FRAME_STATISTICS)
        )),
        "{said}"
    );
    assert!(
        lines[2].starts_with(&format!(
            "{}HEADLESS-1 in ",
            opening(Priority::Info, &FRAMES_PRESENTED)
        )),
        "{said}"
    );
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
        said.starts_with(&format!(
            "{}systemd could not be told the compositor is ready: ",
            opening(Priority::Warning, &COMPOSITOR_SYSTEMD_NOT_TOLD)
        )),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "{}systemd could not be told the compositor is stopping: ",
            opening(Priority::Warning, &COMPOSITOR_SYSTEMD_NOT_TOLD)
        )),
        "{said}"
    );
}

/// Requirement: asked to stop, the compositor tells systemd it stops once
/// its content is concealed, so that the units bound to its unit -- the
/// shell's parts -- are stopped then, and each session's parts begin
/// afresh (the coordinator's ruling of 2026-12-23 22:15; `sd_notify(3)`'s `STOPPING=1`). Technique: the
/// program's whole life on a notification socket of the test's own.
/// Oracle: what systemd was told, in order.
#[test]
fn asked_to_stop_it_tells_systemd_it_stops_as_it_told_it_was_ready() {
    let directory = atomos_testkit::shallow::directory("notify").expect("a directory");
    let notify = directory.path().join("notify");
    let systemd = UnixDatagram::bind(&notify).expect("the notification socket");
    let program = started_with(&[("NOTIFY_SOCKET", notify.as_os_str())]);
    assert_eq!(systemd_was_told(&systemd), "READY=1");
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert_eq!(systemd_was_told(&systemd), "STOPPING=1");
}

#[test]
fn the_state_directory_s_record_is_read_as_it_starts_and_one_unread_is_set_aside() {
    // Decision 0361: `--state` names the directory the windows' layouts
    // are kept in, read before any client. A record of another shape is
    // set aside and said, and the program serves.
    let state = tempfile::tempdir().expect("a state directory");
    std::fs::write(state.path().join("windows.json"), b"{}").expect("written");
    let program = started_on(&[OsStr::new("--state"), state.path().as_os_str()], &[]);
    let before = program.before.clone();
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    let all = format!("{before}{said}");
    assert!(
        all.contains(&format!(
            "{}the windows open as new ones: the record of their layouts",
            opening(Priority::Warning, &COMPOSITOR_LAYOUTS_NOT_READ)
        )),
        "{all}"
    );
    assert_eq!(
        std::fs::read(state.path().join("windows.json.unreadable")).expect("set aside"),
        b"{}"
    );
}

/// Requirement: a state the unit handed that is not the person's own
/// directory is neither read nor written, that is said, and the program
/// serves (decision 0361, the person's own places). Technique: `--state`
/// naming a file. Oracle: the error the program says, and the file as it
/// was, nothing made beside it.
#[test]
fn a_state_that_is_no_directory_is_said_and_kept_no_window_s_place() {
    let place = tempfile::tempdir().expect("a directory");
    let state = place.path().join("state");
    std::fs::write(&state, b"a file").expect("written");
    let program = started_on(&[OsStr::new("--state"), state.as_os_str()], &[]);
    let before = program.before.clone();
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    let all = format!("{before}{said}");
    assert!(
        all.contains(&format!(
            "{}the state directory handed is not the person's own (",
            opening(Priority::Error, &COMPOSITOR_STATE_NOT_HERS),
        )),
        "{all}"
    );
    // The directory is said by its role, never by its path, which lies in
    // the person's home (REQ-SEC-250).
    assert!(!all.contains(&*state.to_string_lossy()), "{all}");
    assert!(all.contains("so no window's place is kept\n"), "{all}");
    assert_eq!(std::fs::read(&state).expect("the file"), b"a file");
    let beside: Vec<_> = std::fs::read_dir(place.path())
        .expect("the directory")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    assert_eq!(beside, [OsStr::new("state")]);
}

/// The lines the program, started headless with its environment's
/// `variables` set and stopped, said of its keyboard and of the pointer's
/// image: what a keymap and a cursor theme it read decided.
fn keyboard_and_pointer_said(variables: &[(&str, &OsStr)]) -> Vec<String> {
    let program = started_with(variables);
    let before = program.before.clone();
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    let openings = [
        opening(Priority::Info, &COMPOSITOR_KEYBOARD_LAYOUT),
        opening(Priority::Warning, &COMPOSITOR_KEYBOARD_LAYOUT_NOT_USED),
        opening(Priority::Warning, &COMPOSITOR_IMAGE_NOT_DRAWN),
    ];
    before
        .lines()
        .chain(said.lines())
        .filter(|line| {
            openings
                .iter()
                .any(|opened| line.starts_with(opened.as_str()))
        })
        .map(str::to_owned)
        .collect()
}

/// Verifies: REQ-COMPOSITOR-20, REQ-COMPOSITOR-21. Technique: metamorphic. Oracle: relation.
///
/// Breakers: each place libxkbcommon and libXcursor look in by default,
/// laid with a file of the person's (a keymap's rules that compile nothing,
/// a cursor that is no cursor) as the person's own programs could lay it,
/// the program started without the session's confinement, which hides the
/// home; what it says of its keyboard and pointer is what the program
/// started without them says (decision 0297, point 2: it reads the
/// system's keymaps and cursors alone). Before the compositor read the
/// system's places alone, each failed: a keymap the rules of the person's
/// could not compile ended the program, and a cursor of theirs was said
/// not drawn.
#[test]
fn a_keymap_or_cursor_theme_laid_in_the_person_s_places_changes_nothing() {
    let reference = keyboard_and_pointer_said(&[]);
    let laid = tempfile::tempdir().expect("the person's places");
    let at = |path: &str| laid.path().join(path);
    for rules in [
        "config/xkb/rules/evdev",
        "home/.config/xkb/rules/evdev",
        "home/.xkb/rules/evdev",
        "extra/rules/evdev",
    ] {
        let file = at(rules);
        std::fs::create_dir_all(file.parent().expect("its directory")).expect("laid");
        std::fs::write(&file, "! this is no rule of XKB's\n").expect("laid");
    }
    for cursor in [
        "icons/Adwaita/cursors/default",
        "home/.icons/Adwaita/cursors/default",
        "home/.local/share/icons/Adwaita/cursors/default",
        "data/icons/Adwaita/cursors/default",
    ] {
        let file = at(cursor);
        std::fs::create_dir_all(file.parent().expect("its directory")).expect("laid");
        std::fs::write(&file, "no cursor").expect("laid");
    }
    let empty = at("empty");
    std::fs::create_dir(&empty).expect("laid");
    for variables in [
        &[("XDG_CONFIG_HOME", at("config"))][..],
        &[("HOME", at("home"))],
        &[("XKB_CONFIG_EXTRA_PATH", at("extra"))],
        &[("XKB_CONFIG_ROOT", empty.clone())],
        &[("XCURSOR_PATH", at("icons"))],
        &[("XDG_DATA_HOME", at("data"))],
    ] {
        let variables: Vec<(&str, &OsStr)> = variables
            .iter()
            .map(|(name, path)| (*name, path.as_os_str()))
            .collect();
        assert_eq!(
            keyboard_and_pointer_said(&variables),
            reference,
            "{variables:?}"
        );
    }
}

#[test]
fn without_a_session_bus_the_interfaces_are_not_served_and_that_is_said() {
    let program = started();
    let before = program.before.clone();
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert!(
        before.contains(&format!(
            "{}no session bus (--bus): the privileged interfaces are not served\n",
            opening(Priority::Notice, &COMPOSITOR_INTERFACES_NOT_SERVED)
        )),
        "{before}"
    );
}

/// The next line the program says of an entry of one of `messages`, each
/// at its priority, the lines before it skipped, without its line end.
fn entry_after(
    lines: &mut BufReader<ChildStderr>,
    messages: &[(Priority, &'static atomos_catalogue::Entry)],
) -> String {
    let openings: Vec<String> = messages
        .iter()
        .map(|(priority, message)| opening(*priority, message))
        .collect();
    let deadline = Instant::now() + Timeout::Answer.duration();
    let mut said = String::new();
    loop {
        let line = next_line(lines, &mut said, deadline, &openings.join(" or "));
        if openings
            .iter()
            .any(|opened| line.starts_with(opened.as_str()))
        {
            return line.trim_end().to_owned();
        }
    }
}

/// Verifies: R20.1. Technique: partition. Oracle: observation.
///
/// The headless screen says once, before it serves, what draws it and,
/// where its clients are told no render node, why; the DMA-BUF line says
/// what they are told. The partition is the machine's, read off the drawn
/// line's reason: none, so the node it names is the one served (a GPU's
/// render node); the display's device naming none (Mesa's software device,
/// every build machine's); or a software rasteriser drawing on a render
/// node (`kms_swrast` on vgem's or virtio-gpu's without 3D).
#[test]
fn the_headless_screen_says_once_what_draws_it_and_why_its_clients_are_told_no_node() {
    let program = started();
    let before = program.before.clone();
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    let drawn: Vec<&str> = before
        .lines()
        .filter(|line| text_of(line).starts_with("the headless screen is drawn by "))
        .collect();
    assert_eq!(drawn.len(), 1, "{before}");
    let served_opening = format!(
        "{}DMA-BUF buffers are served (zwp_linux_dmabuf_v1 version ",
        opening(Priority::Info, &COMPOSITOR_DMABUF_SERVED)
    );
    let told = before
        .lines()
        .find(|line| line.starts_with(&served_opening))
        .unwrap_or_default();
    let (drawn, served) = (drawn[0], told_node(told));
    match text_of(drawn).split_once(", and names its clients no render node: ") {
        None => {
            // Said at the priority of information.
            assert!(drawn.starts_with("<6>"), "{before}");
            assert_eq!(served, Some(render_node_named(drawn)), "{before}");
        }
        Some((_, reason)) => {
            assert!(
                reason == "the display's device names no DRM render node (EGL said 0x3000)"
                    || (reason.starts_with("the display's render node is drawn on by ")
                        && reason.ends_with(", a software rasteriser")
                        && drawn.contains(" on /dev/dri/renderD")),
                "{before}"
            );
            assert_eq!(served, None, "{before}");
        }
    }
}

/// Verifies: R20.1. Technique: partition. Oracle: specification.
///
/// The headless test's reading of its two lines, on the lines a GPU's
/// machine says, which no build machine does: the node served is read
/// against the node named, so a served 226:129 beside a named renderD128
/// differs, and a line at the version without feedback tells none.
#[test]
fn the_node_served_is_read_against_the_node_the_headless_screen_names() {
    let named = render_node_named(
        "<6>the headless screen is drawn by AMD Radeon 780M on /dev/dri/renderD128, of the card /dev/dri/card1",
    );
    assert_eq!(named, (226, 128));
    let served = "<6>[compositor-dmabuf-served] DMA-BUF buffers are served (zwp_linux_dmabuf_v1 version 5): 61 formats and modifiers, sampled on the DRM device";
    assert_eq!(told_node(&format!("{served} 226:128")), Some(named));
    assert_ne!(told_node(&format!("{served} 226:129")), Some(named));
    assert_eq!(
        told_node(
            "<6>[compositor-dmabuf-served] DMA-BUF buffers are served (zwp_linux_dmabuf_v1 version 3): 61 formats and modifiers, on no DRM device, so clients draw in software"
        ),
        None
    );
}

/// The DRM device the DMA-BUF line `told` says its clients are told, as
/// its major and minor number -- none where it says they are told none, at
/// the version without feedback.
fn told_node(told: &str) -> Option<(u32, u32)> {
    if told.contains(" version 3): ") {
        assert!(
            told.ends_with(" formats and modifiers, on no DRM device, so clients draw in software"),
            "{told}"
        );
        return None;
    }
    assert!(told.contains(" version 5): "), "{told}");
    let (_, device) = told
        .rsplit_once(" formats and modifiers, sampled on the DRM device ")
        .unwrap_or_else(|| panic!("no device in {told}"));
    let (major, minor) = device.split_once(':').unwrap_or_else(|| panic!("{told}"));
    Some((
        major.parse().unwrap_or_else(|_| panic!("{told}")),
        minor.parse().unwrap_or_else(|_| panic!("{told}")),
    ))
}

/// The DRM render node `drawn`, the headless screen's line, names: DRM's
/// major number and the minor its file's name carries (`renderD128` is
/// 226:128).
fn render_node_named(drawn: &str) -> (u32, u32) {
    let (_, after) = drawn
        .split_once(" on /dev/dri/renderD")
        .unwrap_or_else(|| panic!("no render node in {drawn}"));
    let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
    (226, digits.parse().unwrap_or_else(|_| panic!("{drawn}")))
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
fn a_session_bus_that_cannot_be_reached_is_said_and_the_program_serves() {
    let mut program = started_on(&["--bus".as_ref(), OsStr::new(NO_BUS)], &[]);
    let line = line_after(&mut program.lines, "<4>");
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert!(
        line.starts_with(&format!(
            "{}the privileged interfaces are not served: the session's bus failed",
            opening(Priority::Warning, &COMPOSITOR_INTERFACES_NOT_SERVED)
        )),
        "{line}"
    );
}

#[test]
fn a_bus_handed_that_is_no_socket_of_hers_is_said_and_neither_served_nor_started_on() {
    let directory = atomos_testkit::shallow::directory("bus").expect("a directory");
    // A file where the bus's socket is to be: no socket at all.
    let planted = directory.path().join("bus");
    std::fs::write(&planted, b"").expect("the file planted");
    let address = format!("unix:path={}", planted.display());
    let program = started_on(
        &[
            "--bus".as_ref(),
            OsStr::new(&address),
            "--session-target".as_ref(),
            "graphical-session.target".as_ref(),
        ],
        &[],
    );
    let before = program.before.clone();
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    let line = format!(
        "{}the bus handed at {} is not the person's own socket, so the compositor serves its \
         privileged interfaces on no bus, and does not start graphical-session.target: the \
         graphical session does not start",
        opening(Priority::Error, &COMPOSITOR_BUS_NOT_HERS),
        planted.display()
    );
    assert!(before.contains(&line), "{before}");
    assert!(
        before.contains(&format!(
            "{}no session bus (--bus): the privileged interfaces are not served\n",
            opening(Priority::Notice, &COMPOSITOR_INTERFACES_NOT_SERVED)
        )),
        "{before}"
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
/// compositor's thread that dispatches its clients: its `schedstat`, as the
/// shared reader of it reads it.
fn processor_time(process: u32) -> Duration {
    let read =
        std::fs::read_to_string(format!("/proc/{process}/schedstat")).expect("its schedstat");
    atomos_syscall_process::accounting::Scheduled::said(&read)
        .expect("its run time")
        .ran
}

/// The pid of the tests' process, which every client of theirs is.
fn this_process() -> i32 {
    i32::try_from(std::process::id()).expect("a pid")
}

/// Set in the flooding child of
/// [`a_client_that_never_stops_writing_is_disconnected_and_the_others_go_on`]:
/// the compositor's socket it floods.
const FLOODING: &str = "ATOMOS_COMPOSITOR_TEST_FLOODING";

/// The test's name, which its flooding child is run by.
const FLOOD_TEST: &str = "a_client_that_never_stops_writing_is_disconnected_and_the_others_go_on";

/// Where this is the flooding child: a surface, and a region of a thousand
/// rectangles set as its opaque region without end, written on the same
/// machine far faster than the compositor handles the requests, so the
/// socket rarely runs empty and its dispatches use their window. None is
/// ever answered. Its process said first; written until the compositor
/// closes the connection, which the write's `EPIPE` or `ECONNRESET` says.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own output, appended to past libtest's capture, which keeps no state"
)]
fn flooding_child() -> bool {
    let Some(socket) = std::env::var_os(FLOODING) else {
        return false;
    };
    // The output opened anew by its name, as a program the test runs
    // writes to it: past libtest's capture.
    std::fs::OpenOptions::new()
        .append(true)
        .open("/dev/stdout")
        .and_then(|mut said| {
            said.write_all(format!("flooding process {}\n", std::process::id()).as_bytes())
        })
        .expect("said");
    let mut client = hostile(std::path::Path::new(&socket));
    let mut made = wire::message(3, 0, &[4]);
    made.extend(wire::message(3, 1, &[5]));
    for rectangle in 0..1000 {
        made.extend(wire::message(5, 1, &[rectangle * 2, 0, 1, 1]));
    }
    client.write_all(&made).expect("written");
    let opaque = wire::message(4, 4, &[5]).repeat(256);
    let refused = loop {
        if let Err(error) = client.write_all(&opaque) {
            break error.kind();
        }
    };
    // Closed with what it wrote unread, the connection is reset; closed
    // after it read all, the pipe is broken.
    assert!(
        matches!(
            refused,
            std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
        ),
        "{refused:?}"
    );
    true
}

/// Verifies: R22.33 (F-14). Technique: scenario -- a process that floods
/// the compositor beside a client of another process. Oracle:
/// specification -- the flooding process's connection is read once a
/// dispatch, served in turns, and ended by its holder's window; the other
/// client is served on, and the line names the process, the budget, its
/// own time and what that went to.
#[test]
fn a_client_that_never_stops_writing_is_disconnected_and_the_others_go_on() {
    if flooding_child() {
        return;
    }
    let program = started();
    let socket = program.runtime.path().join(&program.name);
    let well = wayland_client::Connection::from_socket(
        UnixStream::connect(&socket).expect("a connection"),
    )
    .expect("a client");
    let mut queue = well.new_event_queue::<()>();
    queue.roundtrip(&mut ()).expect("served");
    // The flood comes from a process of its own: every connection of this
    // test's own is one holder, whose window it would share
    // (`atomos_wayland::clients`).
    let flooded =
        atomos_testkit::child_output::test_output(FLOOD_TEST, FLOODING, &socket, Timeout::Answer)
            .expect("the flooding process ran");
    assert!(flooded.status.success(), "{flooded:?}");
    let flooding: i32 = String::from_utf8_lossy(&flooded.stdout)
        .lines()
        // After libtest's own "test ... " on that line.
        .find_map(|line| line.split_once("flooding process ")?.1.parse().ok())
        .expect("its process said");
    queue
        .roundtrip(&mut ())
        .expect("the other client still served");
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    // Ended by its holder's window -- the flooding process's; the line
    // names the client, the budget, what of the time measured was its own,
    // and the kind of request its time went to most.
    let ended = format!(
        "{}the client of process {flooding} was disconnected, the one connection of process \
         {flooding}: its",
        opening(Priority::Warning, &COMPOSITOR_CLIENT_DISCONNECTED),
    );
    assert!(
        said.lines().any(|line| line.starts_with(&ended)
            && line.contains(" dispatches kept the compositor for ")
            && line.contains(
                "past the 250 ms the connections of one process, sandboxed app's instance or \
                 role may use together in that time; of the "
            )
            && line.contains(" ms were its own work and ")
            && line.contains(" ms accounted, wl_surface.set_opaque_region took ")),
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
    // before the next; paced by the compositor's processor time, so that
    // its holder -- this process -- is not taken for one that hogs it.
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
            "{}the client of process {} was disconnected: it held {} objects, past the {} a \
             client may\n",
            opening(Priority::Warning, &COMPOSITOR_CLIENT_DISCONNECTED),
            this_process(),
            quota::OBJECTS + 1,
            quota::OBJECTS
        )),
        "{said}"
    );
}

/// Verifies: 0122, R22.32 (a client the protocol ends is said, and the
/// others go on). Technique: state transition -- served, refused, gone.
/// Oracle: wayland.xml, whose `wl_surface.error` 0 is `invalid_scale`.
#[test]
fn a_client_the_protocol_ends_is_said_with_the_error_s_name_and_the_others_go_on() {
    let program = started();
    let socket = program.runtime.path().join(&program.name);
    let well = wayland_client::Connection::from_socket(
        UnixStream::connect(&socket).expect("a connection"),
    )
    .expect("a client");
    let mut queue = well.new_event_queue::<()>();
    queue.roundtrip(&mut ()).expect("served");
    let mut client = hostile(&socket);
    // A surface (4), its buffer scale set to 0: `wl_surface.invalid_scale`.
    client
        .write_all(&[wire::message(3, 0, &[4]), wire::message(4, 8, &[0])].concat())
        .expect("written");
    assert_eq!(
        round_trip_error(&mut client, 5),
        Some((0, "the buffer scale must be 1 or more".to_owned()))
    );
    queue
        .roundtrip(&mut ())
        .expect("the other client still served");
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    let line = format!(
        "{}the client of process {} was disconnected for a protocol error: \
         wl_surface.invalid_scale (0); it was told \"the buffer scale must be 1 or more\"\n",
        opening(Priority::Warning, &COMPOSITOR_CLIENT_DISCONNECTED),
        this_process()
    );
    assert_eq!(said.matches(&line).count(), 1, "{said}");
}

/// The compositor's name on the session's bus at `bus`, taken by the
/// test's own connection, which holds it while it lives: a program started
/// on that bus is refused the name, and its interfaces open nothing more --
/// the anchoring's system bus, at its fixed place, the machine's, is never
/// reached (CONTRIBUTING §7, "no test reaches the machine's buses").
fn name_held(bus: &Bus) -> Connection {
    let mut holder =
        Connection::open(bus.address(), Timeout::Answer.duration()).expect("a connection");
    // `DO_NOT_QUEUE`: the name now; 1, its primary owner.
    let taken = holder
        .request_name(
            atomos_compositor::interfaces::NAME,
            4,
            Timeout::Answer.duration(),
        )
        .expect("asked for the name");
    assert_eq!(taken, 1, "the name taken");
    holder
}

#[test]
fn on_a_session_bus_whose_name_another_holds_the_program_says_so_and_runs_on() {
    // The program's own way to its interfaces, on the bus it is handed:
    // their name is asked for first, and refused, so they are not served,
    // which it says, and the compositor runs on. That the interfaces hold
    // their name and answer, and anchor the person's manager on the system
    // bus they are handed, the library's tests hold (tests/interfaces.rs):
    // the program hands them the system bus at its fixed place, which no
    // test reaches.
    let bus = Bus::start("compositor-interfaces");
    let _holder = name_held(&bus);
    let mut program = started_on(&["--bus".as_ref(), OsStr::new(bus.address())], &[]);
    let unserved = opening(Priority::Warning, &COMPOSITOR_INTERFACES_NOT_SERVED);
    let line = line_after(&mut program.lines, &unserved);
    assert!(
        line.starts_with(&format!(
            "{unserved}the privileged interfaces are not served: "
        )) && line.contains("de.ts13.atomos.Compositor is held by another connection"),
        "{line}"
    );
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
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
        before.lines().any(|line| line.starts_with(&format!(
            "{}a client is charged only the processor time its requests used: the \
             hypervisor's time left out, the processors' steal from /proc/stat; memory stalls \
             left out as far as the thread spent them in the kernel, the control group's \
             stalls ",
            opening(Priority::Info, &COMPOSITOR_CLIENT_CHARGING)
        ))),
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
        before.contains(&format!(
            "{}a failure in one client's request ends that client alone: built to unwind\n",
            opening(Priority::Info, &COMPOSITOR_CLIENT_FAILURES_CONTAINED)
        )),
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
fn started_as_kiosk() -> (Started, UnixDatagram, atomos_testkit::shallow::Directory) {
    started_as_watched_kiosk(None)
}

/// [`started_as_kiosk`], watched by systemd for `watchdog`'s microseconds
/// (`WATCHDOG_USEC`) where it names some.
fn started_as_watched_kiosk(
    watchdog: Option<&str>,
) -> (Started, UnixDatagram, atomos_testkit::shallow::Directory) {
    let directory = atomos_testkit::shallow::directory("notify").expect("a directory");
    let notify = directory.path().join("notify");
    let systemd = UnixDatagram::bind(&notify).expect("the notification socket");
    // Each datagram stamped with the moment the kernel queued it, asked
    // before the program can send one ([`systemd_was_told_at`]).
    atomos_syscall::net::sockopt::set_socket_timestampns(&systemd, true)
        .expect("the datagrams stamped");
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

/// What systemd was told next ([`notification`]).
fn systemd_was_told(systemd: &UnixDatagram) -> String {
    notification(systemd).0
}

/// What systemd was told next, and when the kernel queued it, by the wall
/// clock as time since the epoch: the moment of the program's send, which
/// no lateness of the test's reading moves (`SO_TIMESTAMPNS`, asked by
/// [`started_as_watched_kiosk`]; `af_unix` stamps a datagram as it is sent
/// to a socket that asked).
fn systemd_was_told_at(systemd: &UnixDatagram) -> (String, Duration) {
    let (said, at) = notification(systemd);
    (said, at.expect("the datagram stamped"))
}

/// What systemd was told next, and when the kernel queued it where the
/// socket asked for the moment: the socket read without waiting, and
/// waited on until it is readable, within an answer's bound -- a read
/// that waits with a timeout would take a signal for a failure (§5d rule
/// 38), and a wait a signal cut short is waited again.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn notification(systemd: &UnixDatagram) -> (String, Option<Duration>) {
    use atomos_syscall::event::{PollFd, PollFlags, poll};
    use atomos_syscall::net::{RecvFlags, recvmsg};
    use atomos_syscall::time::Timespec;

    let mut told = [0_u8; 64];
    let asked = Instant::now();
    loop {
        match recvmsg(systemd, &mut told, RecvFlags::DONTWAIT) {
            Ok(received) => {
                let at = received.time.map(|at| {
                    Duration::new(
                        u64::try_from(at.tv_sec).expect("a moment after the epoch"),
                        u32::try_from(at.tv_nsec).expect("nanoseconds below a second"),
                    )
                });
                let said = told.get(..received.length).expect("within what was read");
                return (String::from_utf8_lossy(said).into_owned(), at);
            }
            Err(Errno::AGAIN) => {
                let left = Timeout::Answer.duration().saturating_sub(asked.elapsed());
                assert!(!left.is_zero(), "never told");
                match poll(
                    &mut [PollFd::new(systemd, PollFlags::IN)],
                    Some(&Timespec::from(left)),
                ) {
                    Ok(_) | Err(Errno::INTR) => {}
                    Err(error) => panic!("{}", atomos_error::said(&error)),
                }
            }
            Err(Errno::INTR) => {}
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
            "{}serving the kiosk on HEADLESS-1, 1920x1080 at 60.000 Hz, at {}",
            opening(Priority::Info, &COMPOSITOR_SERVING),
            socket.display()
        )
    );
    // Ready before any client, with its socket there to connect to.
    assert_eq!(systemd_was_told(&systemd), "READY=1");
    assert!(socket.exists(), "{}", socket.display());
    let first = connected_and_served(&socket);
    assert_eq!(
        entry_after(
            &mut program.lines,
            &[
                (Priority::Info, &COMPOSITOR_KIOSK_PROGRAM_CONNECTED),
                (Priority::Info, &COMPOSITOR_KIOSK_PROGRAM_LEFT),
            ]
        ),
        format!(
            "{}the kiosk's program connected",
            opening(Priority::Info, &COMPOSITOR_KIOSK_PROGRAM_CONNECTED)
        )
    );
    // A second while the first is connected: closed at once, and said.
    let mut second = UnixStream::connect(&socket).expect("a connection");
    assert_eq!(
        line_after(&mut program.lines, "<4>"),
        format!(
            "{}refused a second client of the kiosk, while one is connected",
            opening(Priority::Warning, &COMPOSITOR_KIOSK_CLIENT_REFUSED)
        )
    );
    let mut byte = [0_u8; 1];
    assert_eq!(second.read(&mut byte).expect("its end"), 0);
    // The first leaves; the next is served.
    drop(first);
    assert_eq!(
        entry_after(
            &mut program.lines,
            &[
                (Priority::Info, &COMPOSITOR_KIOSK_PROGRAM_CONNECTED),
                (Priority::Info, &COMPOSITOR_KIOSK_PROGRAM_LEFT),
            ]
        ),
        format!(
            "{}the kiosk's program left; waiting for it to connect again",
            opening(Priority::Info, &COMPOSITOR_KIOSK_PROGRAM_LEFT)
        )
    );
    let _third = connected_and_served(&socket);
    assert_eq!(
        entry_after(
            &mut program.lines,
            &[
                (Priority::Info, &COMPOSITOR_KIOSK_PROGRAM_CONNECTED),
                (Priority::Info, &COMPOSITOR_KIOSK_PROGRAM_LEFT),
            ]
        ),
        format!(
            "{}the kiosk's program connected",
            opening(Priority::Info, &COMPOSITOR_KIOSK_PROGRAM_CONNECTED)
        )
    );
    let (succeeded, said, runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert!(
        !runtime.path().join("wayland-0").exists(),
        "the socket is removed"
    );
}

/// Verifies: REQ-OBSERVE-392, R22.5. Technique: state-transition. Oracle:
/// specification, `atomos_journal::notify::Watch`.
#[test]
fn a_watched_kiosk_rests_unwoken_and_is_watched_again_first_as_a_client_comes() {
    // systemd's watchdog (WatchdogSec=, sd_watchdog_enabled(3)) as the loop
    // keeps it. Two seconds watched: it says it lives while it works -- a
    // deadline of its own comes about a second after it is ready (traced
    // on 2026-12-30: 1.02 s), which keeps it from resting just before --,
    // and once it has nothing to do it says it rests (WATCHDOG_USEC=0) half
    // of them after it last told systemd anything, never as late as the
    // two, in the loop's own time (CONTRIBUTING.md 5d, rule 45). The span
    // runs from that last word's send to the rest's, as the kernel stamped
    // them, so that the test's own reading does not move it; a loop kept from its processor says it late by that wait, as any
    // loop does, so the longest any one of the compositor's threads waited
    // for a processor since it began is taken from the span for the upper
    // bound and added to it for the lower: neither bound fails where the
    // loop kept its time, and on a quiet machine both are as strict as the
    // clock. At rest its loop's thread sleeps -- not once switched in for
    // three times the watchdog's time, by the kernel's count, from a second
    // into the rest, and woken for no work, which would have it tell
    // systemd it is watched again -- and a client that comes has it
    // watched again first: the unit's time is told by the time the
    // client's round trip is answered.
    let (program, systemd, _directory) = started_as_watched_kiosk(Some("2000000"));
    let (ready, mut last_sent) = systemd_was_told_at(&systemd);
    assert_eq!(ready, "READY=1");
    let rest_sent = loop {
        let (said, sent) = systemd_was_told_at(&systemd);
        if said == RESTING {
            break sent;
        }
        assert_eq!(said, ALIVE, "told while it worked");
        last_sent = sent;
    };
    let between = rest_sent.saturating_sub(last_sent);
    let pid = program.child.0.id();
    let queued = own_time::longest_queued_of(pid);
    assert!(
        between + queued >= Duration::from_secs(1)
            && between.saturating_sub(queued) < Duration::from_secs(2),
        "{between:?} between the last word and the rest, {queued:?} waited for a processor by \
         one of the compositor's threads at the longest"
    );
    // The rest begun: the loop's thread, which told it, goes on into its
    // wait, switched out as it blocks there -- a moment nothing says --,
    // and is counted from a second on.
    #[expect(
        clippy::disallowed_methods,
        reason = "the rest begun: the thread blocks into its wait after its word, which no event says; a second of the rest let pass before its switches are counted"
    )]
    std::thread::sleep(Duration::from_secs(1));
    let switched = switches_of(pid);
    // The rest itself, a time chosen: how long the loop sleeps unwoken.
    #[expect(
        clippy::disallowed_methods,
        reason = "the rest observed: three times the watchdog's time with nothing to wake the loop, which no event ends"
    )]
    std::thread::sleep(Duration::from_secs(6));
    assert_eq!(switches_of(pid), switched, "the resting loop's thread woke");
    assert_eq!(
        told_now(&systemd),
        Vec::<String>::new(),
        "the resting loop was woken for work"
    );
    let _client = connected_and_served(&program.runtime.path().join("wayland-0"));
    assert_eq!(
        told_now(&systemd).first().map(String::as_str),
        Some("WATCHDOG_USEC=2000000")
    );
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
}

/// How often the thread of `pid` that runs its loop -- its first, whose
/// number is the process's -- was switched in since it began, by its own
/// wait or by the scheduler: `proc(5)`'s `voluntary_ctxt_switches` and
/// `nonvoluntary_ctxt_switches`, together, each a time it ran again.
fn switches_of(pid: u32) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/status"))
        .expect("the thread's status")
        .lines()
        .filter_map(|line| {
            line.strip_prefix("voluntary_ctxt_switches:")
                .or_else(|| line.strip_prefix("nonvoluntary_ctxt_switches:"))
        })
        .map(|count| count.trim().parse::<u64>().expect("a count"))
        .sum()
}

/// Every word systemd was told that is queued now, in order, read without
/// a wait.
fn told_now(systemd: &UnixDatagram) -> Vec<String> {
    let mut told = Vec::new();
    let mut buffer = [0; 64];
    while let Ok(received) = atomos_syscall::net::recvmsg(
        systemd,
        &mut buffer,
        atomos_syscall::net::RecvFlags::DONTWAIT,
    ) {
        told.push(String::from_utf8_lossy(&buffer[..received.length]).into_owned());
    }
    told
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
        entry_after(
            &mut program.lines,
            &[
                (Priority::Info, &COMPOSITOR_KIOSK_PROGRAM_CONNECTED),
                (Priority::Info, &COMPOSITOR_KIOSK_PROGRAM_LEFT),
            ]
        ),
        format!(
            "{}the kiosk's program connected",
            opening(Priority::Info, &COMPOSITOR_KIOSK_PROGRAM_CONNECTED)
        )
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
    // session, told her session's bus by `--bus` and the session's target
    // as the desktop's unit tells it, finds: logind keeping her session,
    // and her session's bus with her service manager on it.
    let system = system_bus();
    let _logind = LogindStandIn::start(&system, Keeping::default());
    let bus = Bus::start("compositor-nested");
    // Its interfaces refused their name, so that they open no system bus:
    // the anchoring's is at its fixed place, the machine's, which no test
    // reaches; nothing here asks them.
    let _holder = name_held(&bus);
    let mut program = started_on(
        &[
            OsStr::new("--bus"),
            OsStr::new(bus.address()),
            OsStr::new("--session-target"),
            OsStr::new("atomos-desktop.target"),
        ],
        &[
            ("DBUS_SYSTEM_BUS_ADDRESS", OsStr::new(system.address())),
            ("XDG_SESSION_ID", OsStr::new("31")),
        ],
    );
    let socket = program.runtime.path().join(&program.name);
    let asked = manager(&bus, socket.clone(), ());
    // Not its session's display server: it starts nothing of her graphical
    // session, and says why, before it says its interfaces unserved.
    let served = said_to_the_line_with(
        &mut program.lines,
        &opening(Priority::Warning, &COMPOSITOR_INTERFACES_NOT_SERVED),
    );
    assert!(
        served.lines().any(|line| line
            == format!(
                "{}{}",
                opening(Priority::Info, &COMPOSITOR_NESTED),
                starting::NESTED
            )),
        "{served}"
    );
    let _client = connected_and_served(&socket);
    let stopping = Instant::now();
    signalled(&program, Signal::INT);
    let (succeeded, said, _runtime) = its_end(program);
    assert!(succeeded, "{said}");
    // Not its session's display server: it ends at once, its client
    // with it, and says why her graphical session goes on.
    assert!(stopping.elapsed() < ending::ENDING, "{said}");
    let lines: Vec<&str> = said.lines().collect();
    assert_eq!(lines.len(), 4, "{said}");
    assert_eq!(
        lines[0],
        format!(
            "{}stopping, as SIGINT asked",
            opening(Priority::Notice, &COMPOSITOR_STOPPING)
        )
    );
    assert!(
        lines[1].starts_with(&format!(
            "{}frames: ",
            opening(Priority::Info, &COMPOSITOR_FRAME_STATISTICS)
        )),
        "{said}"
    );
    assert!(
        lines[2].starts_with(&format!(
            "{}HEADLESS-1 in ",
            opening(Priority::Info, &FRAMES_PRESENTED)
        )),
        "{said}"
    );
    assert_eq!(
        lines[3],
        format!(
            "{}{}",
            opening(Priority::Info, &COMPOSITOR_NESTED),
            ending::NESTED
        )
    );
    assert!(!socket.exists(), "the socket is still there");
    // Her manager was asked nothing by it: the first call it had is the
    // test's own, made once the program had ended.
    stop_as_the_test(&bus, "the-test.target");
    let first = asked
        .recv_timeout(Timeout::Answer.duration())
        .expect("the manager was asked");
    assert_eq!(
        first.call.body().expect("its body"),
        ["the-test.target".into(), "replace".into()]
    );
}

// --- a greeter's compositor ----------------------------------------------------

/// The compositor started headless as a greeter's, its arguments `before`
/// the profile's word.
fn greeting(before: &[&OsStr]) -> Started {
    let arguments: Vec<&OsStr> = before
        .iter()
        .copied()
        .chain([OsStr::new("--greeter")])
        .collect();
    started_on(&arguments, &[])
}

/// Requirement: in greeter mode the compositor serves the login screen's
/// unit alone, and closes every other connection to its socket before a
/// byte of it is read -- this test's own process, the compositor's user
/// and of no such unit, among them; it starts no program (block
/// greeterunit). Technique: the program's own run, with a client of the
/// test's. Oracle: its socket and its lines as `main.rs` says them, and
/// the kernel's reset of a connection closed over bytes never read
/// (`unix_release_sock`).
#[test]
fn a_greeter_s_compositor_binds_its_socket_and_closes_a_connection_of_no_login_screen_unread() {
    let mut program = greeting(&[]);
    assert!(
        program.serving.starts_with(&format!(
            "{}serving {} to the greeter alone on ",
            opening(Priority::Info, &COMPOSITOR_SERVING),
            program.name
        )),
        "{}",
        program.serving
    );
    let name = program.name.clone();
    let socket = program.runtime.path().join(&name);
    // Connected and written while the program is stopped, so that the
    // bytes are there before it accepts the connection: running, it closed
    // one before the write in 7 of 400 runs under load, and the write met a
    // broken pipe (2026-12-28).
    let process = atomos_syscall::process::pidfd_open(
        Pid::from_raw(i32::try_from(program.child.0.id()).expect("a pid")).expect("a pid"),
        atomos_syscall::process::PidfdFlags::empty(),
    )
    .expect("the program's descriptor");
    atomos_syscall::process::pidfd_send_signal(&process, Signal::STOP).expect("stopped");
    assert_eq!(
        atomos_syscall::process::waitid_pidfd_stopped(&process),
        Ok(Some(Signal::STOP))
    );
    let mut client = UnixStream::connect(&socket).expect("connected");
    // The close does not wait for the bytes: when it comes first, the
    // kernel refuses them (EPIPE) and the end is a plain one.
    let written = client.write_all(b"unread").map_err(|error| error.kind());
    atomos_syscall::process::pidfd_send_signal(&process, Signal::CONT).expect("continued");
    let closed = opening(Priority::Notice, &COMPOSITOR_CONNECTION_CLOSED_UNREAD);
    let refused = line_after(&mut program.lines, &closed);
    assert_eq!(
        refused,
        format!(
            "{closed}a connection is closed unread: a greeter's compositor serves the login \
             screen's unit alone"
        )
    );
    // Closed already, as its line said: the read ends at once, reset over
    // the bytes it never read, or at their end when none came in time.
    let mut heard = Vec::new();
    let ended = client.read_to_end(&mut heard).map_err(|error| error.kind());
    match written {
        Ok(()) => assert_eq!(ended, Err(std::io::ErrorKind::ConnectionReset)),
        Err(kind) => {
            assert_eq!(kind, std::io::ErrorKind::BrokenPipe);
            assert_eq!(ended, Ok(0));
        }
    }
    // Asked to stop, it ends as any compositor does: its socket removed,
    // and no status of anybody else's.
    let (succeeded, said, runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert!(!runtime.path().join(&name).exists(), "{said}");
}

#[test]
fn a_greeter_s_compositor_on_a_session_bus_holds_no_name_there() {
    // The breaker of the greeter's one client: a bus given, the privileged
    // interfaces are still not served -- an entry says why, none says them
    // served, and the name is not held, so that a ping to it finds nobody.
    // Its twin, the
    // desktop's interfaces, hold the name and answer (tests/interfaces.rs,
    // `the_name_is_held_once_and_a_bus_that_ends_ends_the_interfaces_in_the_loop`).
    let bus = Bus::start("compositor-greeter");
    let program = greeting(&["--bus".as_ref(), OsStr::new(bus.address())]);
    let before = program.before.clone();
    let mut client =
        Connection::open(bus.address(), Timeout::Answer.duration()).expect("a connection");
    let ping = Message::method_call("/de/ts13/atomos/Compositor", "Ping")
        .and_then(|call| call.with_interface(atomos_dbus::specified::PEER))
        .and_then(|call| call.with_destination("de.ts13.atomos.Compositor"))
        .expect("a call");
    let answered = client.call(&ping, Timeout::Answer.duration());
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert!(answered.is_err(), "{answered:?}");
    let all = format!("{before}{said}");
    assert!(
        all.contains(&format!(
            "{}the privileged interfaces are not served: a greeter's compositor answers its \
             greeter alone\n",
            opening(Priority::Info, &COMPOSITOR_INTERFACES_NOT_SERVED)
        )),
        "{all}"
    );
    assert!(
        !all.contains(&opening(Priority::Info, &COMPOSITOR_INTERFACES_SERVED)),
        "{all}"
    );
}

// --- the lock kept across a restart ------------------------------------------------

#[test]
fn a_restarted_desktop_compositor_takes_back_its_lock_s_record_and_starts_as_it_says() {
    // systemd's side of S3, as the program reads it: a first start stores
    // its record once on `NOTIFY_SOCKET`, where the unit keeps a descriptor
    // (`FDSTORE`); a start handed back a record that reads as nothing known
    // (`LISTEN_PID`, `LISTEN_FDS`, `LISTEN_FDNAMES`, the descriptor at 3,
    // here empty) starts locked, and stores nothing. The socket's directory
    // is the kit's (§5d rule 31), whose path is short wherever it lies.
    let directory = atomos_testkit::shallow::directory("notify").expect("a directory");
    let path = directory.path().join("notify");
    let systemd = UnixDatagram::bind(&path).expect("systemd's socket");
    let first = started_with(&[
        ("NOTIFY_SOCKET", path.as_os_str()),
        ("FDSTORE", OsStr::new("1")),
    ]);
    let before = first.before.clone();
    let (succeeded, said, _runtime) = stopped(first);
    assert!(succeeded, "{said}");
    assert!(
        before.contains(&format!(
            "{}the session starts unlocked: no compositor ran in it before\n",
            opening(Priority::Info, &COMPOSITOR_STARTS_UNLOCKED)
        )),
        "{before}"
    );
    assert_eq!(told_to(&systemd), ["FDSTORE=1\nFDNAME=session-lock (1)"]);
    // As systemd starts its successor: the process's own ID in
    // `LISTEN_PID`, which only the process itself knows before it runs the
    // program -- a shell that executes it in its place keeps it --, the
    // program as the image lays it for its person, which the kernel starts
    // undumpable.
    let laid = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let program = laid_for_the_person(laid.path(), atomos_programs::COMPOSITOR.mode());
    let runtime = atomos_testkit::shallow::directory("compositor").expect("a runtime directory");
    let mut child = atomos_testkit::run::command("/bin/sh")
        .args([
            OsStr::new("-c"),
            OsStr::new("LISTEN_PID=$$; export LISTEN_PID; exec \"$0\" --headless 3</dev/null"),
            program.as_os_str(),
        ])
        .env("RUNTIME_DIRECTORY", runtime.path())
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env("NOTIFY_SOCKET", &path)
        .env("FDSTORE", "1")
        .env("LISTEN_FDS", "1")
        .env("LISTEN_FDNAMES", "session-lock")
        .stderr(Stdio::piped())
        .spawn()
        .expect("the program started");
    let mut lines = BufReader::new(child.stderr.take().expect("its lines"));
    let mut said = String::new();
    let deadline = Instant::now() + Timeout::Start.duration();
    let locked = starts_locked();
    while !said.contains(&locked) {
        next_line(&mut lines, &mut said, deadline, &locked);
    }
    let process = Pid::from_raw(i32::try_from(child.id()).expect("a pid")).expect("a pid");
    let mut child = Killed(child);
    kill_process(process, Signal::TERM).expect("stopped");
    assert!(run::ended(&child.0, Timeout::Answer).expect("its end waited for"));
    assert!(child.0.wait().expect("its status").success(), "{said}");
    // The record handed back is kept on: nothing stored again.
    assert_eq!(told_to(&systemd), Vec::<String>::new());
    assert!(!said.contains("could not be taken"), "{said}");
}

#[test]
fn no_other_process_of_the_person_s_reaches_the_lock_s_record() {
    // The breaker of the record's keeping: the compositor is undumpable
    // before it makes its record, so that another process of the same
    // user -- this test -- can neither list its descriptors, nor open one
    // anew for writing, nor change one's mode through `/proc/<pid>/fd`,
    // which would let it write the record unlocked and kill the compositor.
    let directory = atomos_testkit::shallow::directory("notify").expect("a directory");
    let path = directory.path().join("notify");
    let systemd = UnixDatagram::bind(&path).expect("systemd's socket");
    let program = started_with(&[
        ("NOTIFY_SOCKET", path.as_os_str()),
        ("FDSTORE", OsStr::new("1")),
    ]);
    // The record was made and stored, a descriptor the compositor holds.
    assert_eq!(told_to(&systemd), ["FDSTORE=1\nFDNAME=session-lock (1)"]);
    let id = program.child.0.id();
    let process = format!("/proc/{id}");
    let refused = |result: std::io::Result<()>| result.map_err(|error| error.kind());
    assert_eq!(
        refused(std::fs::read_dir(format!("{process}/fd")).map(drop)),
        Err(std::io::ErrorKind::PermissionDenied)
    );
    // Nor its memory, nor a copy of a descriptor of its by its pidfd: both
    // ask what `ptrace(2)`'s attaching asks.
    assert_eq!(
        refused(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(format!("{process}/mem"))
                .map(drop)
        ),
        Err(std::io::ErrorKind::PermissionDenied)
    );
    let pidfd = pidfd_of(id);
    for number in 3..64 {
        assert_eq!(
            atomos_syscall::process::pidfd_getfd(&pidfd, number).map(drop),
            Err(Errno::PERM),
            "{number}"
        );
    }
    for number in 3..64 {
        let descriptor = format!("{process}/fd/{number}");
        assert_eq!(
            refused(
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&descriptor)
                    .map(drop)
            ),
            Err(std::io::ErrorKind::PermissionDenied),
            "{descriptor}"
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the compositor this test started, whose descriptor refuses it"
        )]
        let moded = refused(std::fs::set_permissions(
            &descriptor,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        ));
        assert_eq!(
            moded,
            Err(std::io::ErrorKind::PermissionDenied),
            "{descriptor}"
        );
    }
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
}

/// Verifies: REQ-SEC-141. Technique: scenario. Oracle: specification.
///
/// The person's other process -- this test, of the compositor's user --
/// reading what it may of the compositor as it serves, against the
/// kernel's ptrace access modes (`proc(5)`: `/proc/pid/environ` and
/// `/proc/pid/maps` are governed by a `PTRACE_MODE_READ_FSCREDS` check,
/// which an undumpable process fails for another process of its user,
/// trusteddialog's measurement, row 7): the keys typed into the protected
/// dialog pass through the compositor (decision 0297, point 2), and neither
/// its environment nor the map of its memory is the person's other
/// programs' to read.
#[test]
fn neither_its_environment_nor_its_memory_s_map_is_the_person_s_other_programs_to_read() {
    let program = started();
    let process = format!("/proc/{}", program.child.0.id());
    let read = |file: &str| {
        std::fs::read(format!("{process}/{file}"))
            .map(drop)
            .map_err(|error| error.kind())
    };
    let environ = read("environ");
    let maps = read("maps");
    let (succeeded, said, _runtime) = stopped(program);
    assert!(succeeded, "{said}");
    assert_eq!(environ, Err(std::io::ErrorKind::PermissionDenied));
    assert_eq!(maps, Err(std::io::ErrorKind::PermissionDenied));
}

#[test]
fn a_desktop_whose_lock_s_record_cannot_be_stored_is_not_served() {
    // The breaker of a record kept: the unit keeps a descriptor, and its
    // socket refuses -- the compositor ends as a failure, before it serves;
    // and before it takes the screen and the seat (`--device`: the first
    // error said is the record's, not the seat's, whose system bus is one
    // nobody serves), so that a store that refuses takes no screen at each
    // restart only to let it go.
    let directory = atomos_testkit::shallow::directory("notify").expect("a directory");
    let path = directory.path().join("notify");
    // A socket's file no socket was ever bound to: one bound and closed
    // here stays bound while a neighbour test's spawn holds a copy of its
    // descriptor, until that child's exec, and took the record in 1511 of
    // 20,000 tries beside four spawning threads (2026-12-28).
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        &path,
        atomos_syscall::fs::FileType::Socket,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("a socket's file");
    let refused = format!(
        "{}the lock's record could not be kept at {}; the session is not served without it: \
         Connection refused (os error 111)\n",
        opening(Priority::Error, &COMPOSITOR_FAILED),
        path.display()
    );
    for screen in [&["--headless"][..], &["--device", "/nonexistent/card0"]] {
        let runtime =
            atomos_testkit::shallow::directory("compositor").expect("a runtime directory");
        let output = Run::new(PROGRAM)
            .args(screen)
            .env("RUNTIME_DIRECTORY", runtime.path())
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env("DBUS_SYSTEM_BUS_ADDRESS", NO_BUS)
            .env("XDG_SESSION_ID", "31")
            .env("NOTIFY_SOCKET", &path)
            .env("FDSTORE", "1")
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{screen:?}: {said}");
        let first = said
            .lines()
            .find(|line| line.starts_with("<3>"))
            .map(|line| format!("{line}\n"));
        assert_eq!(
            first.as_deref(),
            Some(refused.as_str()),
            "{screen:?}: {said}"
        );
        assert!(
            !said.contains(&opening(Priority::Info, &COMPOSITOR_SERVING)),
            "{said}"
        );
        // Nothing made where it would serve: no socket of any name -- a
        // desktop's first is `wayland-1` -- nor its lock.
        let made: Vec<_> = std::fs::read_dir(runtime.path())
            .expect("its runtime directory")
            .collect();
        assert!(made.is_empty(), "{screen:?}: {made:?}");
    }
}

#[test]
fn a_restart_whose_lock_s_record_cannot_be_taken_back_is_not_served() {
    // The breaker of a record kept on: systemd names the record among the
    // descriptors it hands back, and it cannot be taken (here, number 3 is
    // closed). The session would start locked, but no change of its lock
    // could be written to the record systemd still holds -- a later unlock
    // and lock would leave it saying unlocked. The compositor does not run.
    let runtime = atomos_testkit::shallow::directory("compositor").expect("a runtime directory");
    let output = atomos_testkit::run::command("/bin/sh")
        .args([
            OsStr::new("-c"),
            OsStr::new("LISTEN_PID=$$; export LISTEN_PID; exec \"$0\" --headless 3<&-"),
            OsStr::new(PROGRAM),
        ])
        .env("RUNTIME_DIRECTORY", runtime.path())
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env("LISTEN_FDS", "1")
        .env("LISTEN_FDNAMES", "session-lock")
        .output()
        .expect("the program ran");
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{said}");
    assert!(
        said.contains(&format!(
            "{}the lock's record systemd handed back could not be taken; the session is not \
             served without it: the descriptors systemd handed in could not be taken: descriptor \
             3 is not open\n",
            opening(Priority::Error, &COMPOSITOR_FAILED)
        )),
        "{said}"
    );
    assert!(
        !said.contains(&opening(Priority::Info, &COMPOSITOR_SERVING)),
        "{said}"
    );
}

#[test]
fn descriptors_a_greeter_was_handed_and_could_not_take_are_said() {
    // A greeter keeps no lock's record, but what systemd handed it and it
    // could not take (here number 3, closed, named other than the record)
    // is said as a desktop's would be, at its start -- before its seat, on
    // a system bus nobody serves, ends it.
    let directory = atomos_testkit::shallow::directory("compositor").expect("a directory");
    let output = atomos_testkit::run::command("/bin/sh")
        .args([
            OsStr::new("-c"),
            OsStr::new(
                "LISTEN_PID=$$; export LISTEN_PID; exec \"$0\" --device /nonexistent/card0 \
                 --greeter 3<&-",
            ),
            OsStr::new(PROGRAM),
        ])
        .env("RUNTIME_DIRECTORY", directory.path())
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env("DBUS_SYSTEM_BUS_ADDRESS", NO_BUS)
        .env("LISTEN_FDS", "1")
        .env("LISTEN_FDNAMES", "other")
        .output()
        .expect("the program ran");
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{said}");
    let handed = said
        .find(&format!(
            "{}the descriptors systemd handed in could not be taken: descriptor 3 is not open\n",
            opening(Priority::Warning, &COMPOSITOR_DESCRIPTORS_NOT_TAKEN)
        ))
        .expect("the hand-over said");
    let ended = said
        .find(&opening(Priority::Error, &COMPOSITOR_FAILED))
        .expect("the end said");
    assert!(handed < ended, "{said}");
    assert!(
        !said.contains(&opening(Priority::Info, &COMPOSITOR_SERVING)),
        "{said}"
    );
}

#[test]
fn a_restart_s_record_is_out_of_the_person_s_reach_from_the_compositor_s_exec_on() {
    // The attack of lane lockrecord: systemd hands the record in at 3 before
    // the program's first instruction, so a compositor that makes itself
    // undumpable by a call of its own leaves a moment in which another
    // process of the person's opens it anew through `/proc/<pid>/fd`,
    // writes it unlocked, and kills the compositor. Here that moment is
    // held open: the compositor's dynamic loader waits on a named pipe for
    // the test, before any instruction of the program's own. Laid as the
    // image lays it -- executable, not readable by its person -- the kernel
    // started it undumpable: every way in is refused, the record is as
    // systemd kept it, and the compositor starts locked. Each way is shown
    // to succeed by the breaker below, with the program readable.
    // Technique: state, the moment between exec and the program's first
    // step. Oracle: the kernel's ptrace access modes (`ptrace(2)`, "Ptrace
    // access mode checking"; `prctl(2)`, `PR_SET_DUMPABLE`).
    let laid = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let program = laid_for_the_person(laid.path(), atomos_programs::COMPOSITOR.mode());
    let record = holding(lock_record::LOCKED);
    let mut held = Held::start(&program, &record);
    for (way, outcome) in ways_in(held.child.0.id()) {
        assert_eq!(outcome, Err(std::io::ErrorKind::PermissionDenied), "{way}");
    }
    held.release();
    held.said_up_to(&starts_locked());
    assert_eq!(holds(&record), [lock_record::LOCKED]);
    let (succeeded, said) = held.stopped();
    assert!(succeeded, "{said}");
}

#[test]
fn a_record_handed_to_a_compositor_its_person_could_reach_is_in_doubt_and_not_served() {
    // The breaker of the record's reach: the program laid as it was before
    // lane lockrecord, readable by all (`0755`). The kernel starts it
    // dumpable, and in the moment before it could make itself undumpable,
    // a process of the person's -- the test -- opens the record anew for
    // writing through `/proc/<pid>/fd/3` and writes it unlocked: what the
    // compositor before this one left locked would read unlocked, and the
    // descriptor the attacker keeps could write it so again after any
    // later lock. The compositor reads at its first step that the kernel
    // started it dumpable, and serves no session on that record: in doubt.
    // Every other way the test above finds refused succeeds here too, so
    // that none of its refusals is another guard's (Yama's `ptrace_scope`
    // above 1 would refuse the memory and `pidfd_getfd(2)` whatever the
    // program's mode). Technique: breaker. Oracle: the kernel's ptrace
    // access modes, as above.
    let laid = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let program = laid_for_the_person(laid.path(), 0o755);
    let record = holding(lock_record::LOCKED);
    let mut held = Held::start(&program, &record);
    for (way, outcome) in ways_in(held.child.0.id()) {
        assert_eq!(outcome, Ok(()), "{way}");
    }
    let attacker = std::fs::OpenOptions::new()
        .write(true)
        .open(format!("/proc/{}/fd/3", held.child.0.id()))
        .expect("the record opened anew by another process of the person's");
    std::os::unix::fs::FileExt::write_all_at(&attacker, &[lock_record::UNLOCKED], 0)
        .expect("written unlocked");
    assert_eq!(holds(&record), [lock_record::UNLOCKED]);
    held.release();
    let child = &mut held.child.0;
    assert!(run::ended(child, Timeout::Answer).expect("its end waited for"));
    let status = child.wait().expect("its status");
    let said = said_to_the_end(&mut held.lines, Instant::now() + Timeout::Answer.duration());
    assert_eq!(status.code(), Some(1), "{said}");
    assert!(
        said.contains(&format!(
            "{}the lock's record systemd handed back is in doubt: the compositor was started \
             dumpable, its program readable by its person's other processes, which could reach \
             the record before it made itself undumpable (atomos lays the program executable \
             alone, 0711); the session is not served without it\n",
            opening(Priority::Error, &COMPOSITOR_FAILED)
        )),
        "{said}"
    );
    assert!(
        !said.contains(&opening(Priority::Info, &COMPOSITOR_SERVING)),
        "{said}"
    );
    assert!(!said.contains("the session starts"), "{said}");
}

#[test]
fn a_compositor_killed_before_its_first_step_is_followed_by_one_that_starts_locked() {
    // Killed at the worst moment, by a process of the person's: after
    // systemd handed the record in and before the program could read it
    // or anything else. The record is systemd's still, as it was -- locked
    // -- and the compositor systemd starts in its place, handed the same
    // record, starts locked. Technique: state transition, the kill in the
    // moment held open. Oracle: S3, a restart starts as the record says.
    let laid = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let program = laid_for_the_person(laid.path(), atomos_programs::COMPOSITOR.mode());
    let record = holding(lock_record::LOCKED);
    let mut held = Held::start(&program, &record);
    let process = Pid::from_raw(i32::try_from(held.child.0.id()).expect("a pid")).expect("a pid");
    kill_process(process, Signal::KILL).expect("killed");
    let child = &mut held.child.0;
    assert!(run::ended(child, Timeout::Answer).expect("its end waited for"));
    assert!(!child.wait().expect("its status").success());
    assert_eq!(holds(&record), [lock_record::LOCKED]);
    let mut successor = Held::start(&program, &record);
    successor.release();
    successor.said_up_to(&starts_locked());
    assert_eq!(holds(&record), [lock_record::LOCKED]);
    let (succeeded, said) = successor.stopped();
    assert!(succeeded, "{said}");
}

/// What a compositor says that starts locked, by its record.
fn starts_locked() -> String {
    format!(
        "{}the session starts locked: its compositor before this one left it locked, or not \
         known to be unlocked\n",
        opening(Priority::Notice, &COMPOSITOR_STARTS_LOCKED)
    )
}

/// The compositor's program as an image lays it for its person, owned by
/// root with `mode`: a copy of the test's build in `directory` whose bits
/// for its owner, group and others are each the others' of `mode` -- the
/// person's, to whom a file of root's is another's --, so that the test's
/// own user, its owner here, may read and execute it exactly as the person
/// may the image's.
fn laid_for_the_person(directory: &std::path::Path, mode: u32) -> std::path::PathBuf {
    let path = directory.join("atomos-compositor");
    // Written by a process of its own, so that no descriptor of the file
    // open for writing is inherited by a child another test starts
    // meanwhile, which would leave the copy busy at its exec (`ETXTBSY`).
    let person = mode & 0o7;
    atomos_testkit::executable::write(
        &path,
        std::fs::read(PROGRAM).expect("the program read"),
        person * 0o111,
    );
    path
}

/// Every way another process of the person's has to the record a
/// compositor `id` holds at 3, each tried and named with what came of it:
/// its descriptors listed, the record opened anew for writing, the record's
/// mode changed through its descriptor, its memory opened, and the
/// descriptor taken by `pidfd_getfd(2)`.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the compositor this test started, whose descriptor refuses it"
)]
fn ways_in(id: u32) -> [(&'static str, Result<(), std::io::ErrorKind>); 5] {
    let process = format!("/proc/{id}");
    let descriptor = format!("{process}/fd/3");
    let outcome = |result: std::io::Result<()>| result.map_err(|error| error.kind());
    [
        (
            "its descriptors listed",
            outcome(std::fs::read_dir(format!("{process}/fd")).map(drop)),
        ),
        (
            "the record opened anew for writing",
            outcome(
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&descriptor)
                    .map(drop),
            ),
        ),
        (
            "the record's mode changed through its descriptor",
            outcome(std::fs::set_permissions(
                &descriptor,
                std::os::unix::fs::PermissionsExt::from_mode(0o666),
            )),
        ),
        (
            "its memory opened",
            outcome(
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(format!("{process}/mem"))
                    .map(drop),
            ),
        ),
        (
            "its descriptor taken",
            atomos_syscall::process::pidfd_getfd(pidfd_of(id), 3)
                .map(drop)
                .map_err(Errno::kind),
        ),
    ]
}

/// A process's descriptor, `pidfd_open(2)`.
fn pidfd_of(id: u32) -> std::os::fd::OwnedFd {
    atomos_syscall::process::pidfd_open(
        Pid::from_raw(i32::try_from(id).expect("a pid")).expect("a pid"),
        atomos_syscall::process::PidfdFlags::empty(),
    )
    .expect("its pidfd")
}

/// A compositor started as systemd starts the one after a crash, held in
/// the moment between its `execve(2)` and its first instruction of its own.
struct Held {
    child: Killed,
    lines: BufReader<ChildStderr>,
    /// The named pipe's end the dynamic loader waits on, until it goes.
    pipe: Option<std::fs::File>,
    _runtime: atomos_testkit::shallow::Directory,
    _directory: atomos_testkit::shallow::Directory,
}

impl Held {
    /// `program` started headless, handed `record` at 3 under the record's
    /// name -- `LISTEN_PID` its own, which only the process knows before it
    /// runs the program: a shell executes it in its place -- and held
    /// before its first instruction: its dynamic loader opens the named
    /// pipe `LD_PRELOAD` names for the one library it is to load first,
    /// and waits there for the pipe's other end, which the test opens and
    /// keeps until [`Held::release`]. The shell has run its own loader
    /// before it names the pipe.
    fn start(program: &std::path::Path, record: &std::fs::File) -> Self {
        let directory = atomos_testkit::shallow::directory("held").expect("a directory");
        let pipe = directory.path().join("pipe");
        atomos_syscall::fs::mknodat(
            atomos_syscall::fs::CWD,
            &pipe,
            atomos_syscall::fs::FileType::Fifo,
            atomos_syscall::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("a named pipe");
        let runtime =
            atomos_testkit::shallow::directory("compositor").expect("a runtime directory");
        let child = atomos_testkit::run::command("/bin/sh")
            .args([
                OsStr::new("-c"),
                OsStr::new(
                    "LISTEN_PID=$$; LD_PRELOAD=\"$1\"; export LISTEN_PID LD_PRELOAD; \
                     exec \"$0\" --headless 3<&0 0</dev/null",
                ),
                program.as_os_str(),
                pipe.as_os_str(),
            ])
            .env("RUNTIME_DIRECTORY", runtime.path())
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env("LISTEN_FDS", "1")
            .env("LISTEN_FDNAMES", lock_record::NAME)
            .stdin(Stdio::from(record.try_clone().expect("the record")))
            .stderr(Stdio::piped())
            .spawn()
            .expect("the program started");
        // Killed and waited for however the test ends, its wait below too.
        let mut child = Killed(child);
        let lines = BufReader::new(child.0.stderr.take().expect("its lines"));
        // Opening the pipe for writing returns once the loader opened it to
        // read: the program has been executed, and runs nothing of its own.
        let (opened, waited) = std::sync::mpsc::channel();
        let path = pipe.clone();
        std::thread::spawn(move || {
            let _sent = opened.send(std::fs::OpenOptions::new().write(true).open(path));
        });
        let pipe = waited
            .recv_timeout(Timeout::Start.duration())
            .expect("the loader opened the pipe")
            .expect("the pipe opened");
        Self {
            child,
            lines,
            pipe: Some(pipe),
            _runtime: runtime,
            _directory: directory,
        }
    }

    /// The pipe closed: the loader reads its end, passes the library over
    /// as it says, and the program runs.
    fn release(&mut self) {
        drop(self.pipe.take());
    }

    /// What the program says up to `line`, which it must say.
    fn said_up_to(&mut self, line: &str) -> String {
        let deadline = Instant::now() + Timeout::Start.duration();
        let mut said = String::new();
        while !said.contains(line) {
            next_line(&mut self.lines, &mut said, deadline, line);
        }
        said
    }

    /// Stopped by SIGTERM: whether it succeeded, and what it said to its
    /// end.
    fn stopped(mut self) -> (bool, String) {
        let process =
            Pid::from_raw(i32::try_from(self.child.0.id()).expect("a pid")).expect("a pid");
        kill_process(process, Signal::TERM).expect("stopped");
        let child = &mut self.child.0;
        assert!(run::ended(child, Timeout::Answer).expect("its end waited for"));
        let status = child.wait().expect("its status");
        let said = said_to_the_end(&mut self.lines, Instant::now() + Timeout::Answer.duration());
        (status.success(), said)
    }
}

/// What `systemd` was told of a record since the last call, each message
/// with how many descriptors came beside it; its other words passed over.
fn told_to(systemd: &UnixDatagram) -> Vec<String> {
    let mut told = Vec::new();
    let mut buffer = [0; 256];
    while let Ok(received) = atomos_syscall::net::recvmsg(
        systemd,
        &mut buffer,
        atomos_syscall::net::RecvFlags::DONTWAIT,
    ) {
        let message = String::from_utf8_lossy(&buffer[..received.length]).into_owned();
        if message.starts_with("FDSTORE") {
            told.push(format!("{message} ({})", received.descriptors.len()));
        }
    }
    told
}
