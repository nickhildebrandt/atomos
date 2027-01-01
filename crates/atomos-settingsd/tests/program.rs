// SPDX-License-Identifier: GPL-3.0-or-later

//! What `atomos-settingsd` does run as a program: answers its command
//! line as its tree says, `--help` and `--version` among it; finds its
//! buses where the environment names them, as every D-Bus client does,
//! and the compositor on the connection it was handed (`WAYLAND_SOCKET`)
//! -- never on the public display (R22.34); finds the person's graphical
//! session in logind's record of them (`/run/systemd/users/<uid>`); tells
//! systemd it is ready; ends, said at error priority, when it cannot start
//! or a bus it serves on is gone, for systemd to start it again.
//!
//! logind's record is the test's own: `main` gives the test, before any
//! thread is made (which the kernel requires, and a libtest harness
//! starts its threads first), a user namespace that maps its user to
//! itself and a mount namespace of its own, and lays a tmpfs at
//! `/run/systemd` holding the one record -- every program the test starts
//! runs in them, and nothing of the build machine's logind is read or
//! needed.

mod common;

use std::ffi::OsString;
use std::io::{BufRead as _, BufReader};
use std::os::fd::AsRawFd as _;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::Path;
use std::process::{Child, ExitCode, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::Instant;

use atomos_journal::message::Message;
use atomos_journal::message::settingsd::{
    SETTINGSD_ENDED, SETTINGSD_IDLENESS_UNWATCHED, SETTINGSD_NOT_STARTED, SETTINGSD_SERVING,
};
use atomos_syscall::io::FdFlags;
use atomos_syscall::mount::{MountFlags, MountPropagationFlags};
use atomos_syscall_process::thread::UnshareFlags;
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::run::Run;
use atomos_testkit::said_lines;
use atomos_testkit::timeout::Timeout;

use common::bus::{self, Bus};
use common::compositor::{Compositor, Offered};
use common::logind::{self, Losses, Said};

/// The program as built.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-settingsd");

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help`
/// and a word it does not know. Oracle: specification (its tree,
/// `atomos_settingsd::command_line::COMMAND_LINE`: the help, the version
/// line of decision 0068, GNU's refusal with the usage status).
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit::command_line::unanswered(
            std::path::Path::new(PROGRAM),
            &atomos_settingsd::command_line::COMMAND_LINE
        ),
        Vec::<String>::new()
    );
}

fn the_program_without_its_system_bus_says_so_and_ends() {
    let out = Run::new(PROGRAM)
        .env(
            "DBUS_SYSTEM_BUS_ADDRESS",
            "unix:path=/nonexistent/atomos-settingsd/bus",
        )
        .env("XDG_RUNTIME_DIR", "/nonexistent/atomos-settingsd")
        .env_remove("WAYLAND_SOCKET")
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.starts_with(&entry(
            3,
            &SETTINGSD_NOT_STARTED,
            "the daemon could not start: the system bus failed"
        )),
        "{said}"
    );
}

/// How a line of the program's journal on a stream begins: the priority's
/// level, the name of the catalogue's `message` it is an instance of, and
/// the first words of its text.
fn entry(level: u8, message: &Message, text: &str) -> String {
    format!("<{level}>[{}] {text}", message.name)
}

/// The program started for the test to drive while it runs: its end waited
/// for within a bound, however the test ends -- killed where it has not
/// ended by then -- and reaped.
struct Driven(Option<Child>);

impl Driven {
    /// Its status, where it ended within `within`; none where it did not,
    /// and it is killed.
    fn ended(&mut self, within: Timeout) -> Option<ExitStatus> {
        let mut child = self.0.take()?;
        let ended = atomos_testkit::run::ended(&child, within).unwrap_or(false);
        let status = child.wait().ok();
        status.filter(|_| ended)
    }
}

impl Drop for Driven {
    fn drop(&mut self) {
        let _ = self.ended(Timeout::Answer);
    }
}

/// Where logind keeps its directory of the people, on a machine and in the
/// test's own namespace.
const RUN: &str = "/run/systemd";

fn main() -> ExitCode {
    atomos_test_harness::main(Threads::Asked, trials)
}

/// The program's tests, each in the namespaces entered first -- where a
/// run, not a list, is asked.
fn trials(arguments: &atomos_test_harness::Arguments) -> Vec<Trial> {
    let entered = if arguments.lists() {
        Ok(())
    } else {
        namespaces()
    };
    let tests: [(&str, fn()); 5] = [
        (
            "the_program_answers_its_command_line_as_its_tree_says",
            the_program_answers_its_command_line_as_its_tree_says,
        ),
        (
            "the_program_without_its_system_bus_says_so_and_ends",
            the_program_without_its_system_bus_says_so_and_ends,
        ),
        (
            "the_program_serves_on_the_buses_named_and_the_compositor_s_connection_handed",
            the_program_serves_on_the_buses_named_and_the_compositor_s_connection_handed,
        ),
        (
            "the_public_display_is_never_asked_for_the_idle_notifier",
            the_public_display_is_never_asked_for_the_idle_notifier,
        ),
        (
            "the_program_with_a_socket_named_but_not_handed_says_so_and_ends",
            the_program_with_a_socket_named_but_not_handed_says_so_and_ends,
        ),
    ];
    tests
        .into_iter()
        .map(|(name, test)| {
            let entered = entered.clone();
            Trial::test(name, move || {
                entered.map_err(|why| {
                    Failed::from(format!("no namespaces of the test's own: {why}"))
                })?;
                test();
                Ok(())
            })
        })
        .collect()
}

/// This process, which has no other thread yet, given a user namespace in
/// which its user and group are themselves, a mount namespace of its own,
/// every mount in it private, and logind's directory of the people at
/// [`RUN`] a tmpfs of its own holding the test's user's record: naming
/// `c1` its display session, as logind writes it. The user and group the
/// buses and the program see are the test's, as outside.
fn namespaces() -> Result<(), String> {
    let (user, group) = (
        atomos_syscall::process::geteuid().as_raw(),
        atomos_syscall::process::getegid().as_raw(),
    );
    atomos_syscall_process::thread::unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNS)
        .map_err(|errno| format!("unshare: {}", atomos_error::said(&errno)))?;
    for (file, written) in [
        ("/proc/self/setgroups", "deny".to_owned()),
        ("/proc/self/uid_map", format!("{user} {user} 1")),
        ("/proc/self/gid_map", format!("{group} {group} 1")),
    ] {
        std::fs::write(file, written)
            .map_err(|error| format!("{file}: {}", atomos_error::said(&error)))?;
    }
    atomos_syscall::mount::mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .map_err(|errno| format!("/ made private: {}", atomos_error::said(&errno)))?;
    // Where the machine has no logind of its own, `/run` itself is the
    // test's.
    let place = if Path::new(RUN).is_dir() { RUN } else { "/run" };
    atomos_syscall::mount::mount("tmpfs", place, "tmpfs", MountFlags::empty(), "mode=0755")
        .map_err(|errno| format!("{place} mounted: {}", atomos_error::said(&errno)))?;
    let users = Path::new(RUN).join("users");
    std::fs::create_dir_all(&users)
        .and_then(|()| {
            std::fs::write(
                users.join(user.to_string()),
                "NAME=ada\nSTATE=active\nDISPLAY=c1\n",
            )
        })
        .map_err(|error| {
            format!(
                "logind's record of the person: {}",
                atomos_error::said(&error)
            )
        })
}

/// The program started on `buses`, the system's and the session's, with
/// `named` in its environment and nothing else of Wayland's or systemd's:
/// driven, and its journal line by line. It reads logind's record of the
/// person the test's namespace lays ([`namespaces`]).
fn driven(buses: (&Bus, &Bus), named: &[(&str, OsString)]) -> (Driven, mpsc::Receiver<String>) {
    let mut command = atomos_testkit::run::command(PROGRAM);
    command
        .env("DBUS_SYSTEM_BUS_ADDRESS", buses.0.address())
        .env("DBUS_SESSION_BUS_ADDRESS", buses.1.address());
    for name in [
        "WAYLAND_SOCKET",
        "WAYLAND_DISPLAY",
        "NOTIFY_SOCKET",
        "WATCHDOG_USEC",
    ] {
        command.env_remove(name);
    }
    command.envs(named.iter().map(|(name, value)| (*name, value)));
    let mut child = command.stderr(Stdio::piped()).spawn().expect("started");
    let said = lines(&mut child);
    (Driven(Some(child)), said)
}

/// The program's journal, line by line as it says them.
fn lines(child: &mut Child) -> mpsc::Receiver<String> {
    let journal = BufReader::new(child.stderr.take().expect("its journal"));
    let (lines, said) = mpsc::channel();
    std::thread::spawn(move || {
        for line in journal.lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    said
}

/// Waits for the first line of `said` that starts with `prefix`, within
/// [`Timeout::Answer`] for the whole search.
fn seen(said: &mpsc::Receiver<String>, prefix: &str) -> String {
    let until = Instant::now() + Timeout::Answer.duration();
    said_lines::first_matching(said, |line| line.starts_with(prefix), until)
        .unwrap_or_else(|| panic!("{prefix} said in time"))
}

fn the_program_serves_on_the_buses_named_and_the_compositor_s_connection_handed() {
    let mut system = bus::logind_and_systemd_s_bus();
    let session = bus::the_person_s_session_bus();
    // The kit's directory (§5d rule 31), whose path is short wherever it
    // lies: systemd's socket is bound below it.
    let directory = atomos_testkit::shallow::directory("settingsd-program")
        .expect("a directory of the test's own");
    // The daemon runs as the test's user: logind keeps the session of it.
    let mut said = Said::laptop_of(atomos_syscall::process::getuid().as_raw());
    said.logind.classes = Some(directory.path().to_owned());
    let _logind = logind::logind(&system, &said, &Losses::default());
    let _systemd = logind::systemd(&system, &said);
    // The connection the compositor made for the daemon, handed across
    // its start as a compositor hands a client it starts one.
    let (compositor_side, handed) = UnixStream::pair().expect("a connection");
    atomos_syscall::io::fcntl_setfd(&handed, FdFlags::empty()).expect("inherited");
    let notify = directory.path().join("notify");
    let systemd = UnixDatagram::bind(&notify).expect("systemd's socket");
    let (mut child, said) = driven(
        (&system, &session),
        &[
            ("WAYLAND_SOCKET", handed.as_raw_fd().to_string().into()),
            ("NOTIFY_SOCKET", notify.into()),
        ],
    );
    drop(handed);
    let _compositor = Compositor::over(
        Offered {
            seat: true,
            notifier: true,
        },
        compositor_side,
    );
    seen(
        &said,
        &entry(
            6,
            &SETTINGSD_SERVING,
            "serving de.ts13.atomos.SettingsDaemon for the session /org/freedesktop/login1/session/c1: dim, lock, blank, warning and suspend after 150 s",
        ),
    );
    systemd.set_nonblocking(true).expect("not waiting");
    let mut heard = [0_u8; 16];
    let mut length = 0;
    common::awaited("systemd told it is ready", || {
        systemd.recv(&mut heard).is_ok_and(|read| {
            length = read;
            true
        })
    });
    assert_eq!(&heard[..length], b"READY=1");
    system.stop();
    seen(
        &said,
        &entry(
            3,
            &SETTINGSD_ENDED,
            "the daemon ends: the system bus failed",
        ),
    );
    assert_eq!(
        child
            .ended(Timeout::Answer)
            .and_then(|status| status.code()),
        Some(1)
    );
    // Ended, it told systemd it stops before its last line, which then
    // went by its stream and keeps its unit (decision 0256 §1): the
    // datagram is in the socket's queue by the time the program ended.
    let length = systemd.recv(&mut heard).unwrap_or_else(|error| {
        panic!(
            "systemd told it stops, before it ended: {}",
            atomos_error::said(&error)
        )
    });
    assert_eq!(&heard[..length], b"STOPPING=1");
}

#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn the_public_display_is_never_asked_for_the_idle_notifier() {
    let mut system = bus::logind_and_systemd_s_bus();
    let session = bus::the_person_s_session_bus();
    // The kit's directory (§5d rule 31), whose path is short wherever it
    // lies: the public display is bound below it.
    let directory = atomos_testkit::shallow::directory("settingsd-program")
        .expect("a directory of the test's own");
    // The daemon runs as the test's user: logind keeps the session of it.
    let mut said = Said::laptop_of(atomos_syscall::process::getuid().as_raw());
    said.logind.classes = Some(directory.path().to_owned());
    let _logind = logind::logind(&system, &said, &Losses::default());
    let _systemd = logind::systemd(&system, &said);
    // The public display, which every application reaches: listened on,
    // and never connected to.
    let display = directory.path().join("wayland-1");
    let listener = UnixListener::bind(&display).expect("the public display");
    listener.set_nonblocking(true).expect("not waiting");
    let (mut child, said) = driven(
        (&system, &session),
        &[("WAYLAND_DISPLAY", display.clone().into())],
    );
    seen(
        &said,
        &entry(
            5,
            &SETTINGSD_IDLENESS_UNWATCHED,
            "the compositor handed the daemon no connection (WAYLAND_SOCKET)",
        ),
    );
    seen(
        &said,
        &entry(
            6,
            &SETTINGSD_SERVING,
            "serving de.ts13.atomos.SettingsDaemon",
        ),
    );
    assert!(listener.accept().is_err(), "the public display asked");
    system.stop();
    seen(
        &said,
        &entry(
            3,
            &SETTINGSD_ENDED,
            "the daemon ends: the system bus failed",
        ),
    );
    assert_eq!(
        child
            .ended(Timeout::Answer)
            .and_then(|status| status.code()),
        Some(1)
    );
}

fn the_program_with_a_socket_named_but_not_handed_says_so_and_ends() {
    let out = Run::new(PROGRAM)
        .env(
            "DBUS_SYSTEM_BUS_ADDRESS",
            "unix:path=/nonexistent/atomos-settingsd/bus",
        )
        .env("XDG_RUNTIME_DIR", "/nonexistent/atomos-settingsd")
        .env("WAYLAND_SOCKET", "wayland-0")
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.starts_with(&entry(
            3,
            &SETTINGSD_NOT_STARTED,
            "the daemon could not start: the compositor's connection (WAYLAND_SOCKET) could not be taken: WAYLAND_SOCKET=\"wayland-0\" names no descriptor a process is handed"
        )),
        "{said}"
    );
}
