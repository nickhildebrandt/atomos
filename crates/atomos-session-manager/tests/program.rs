// SPDX-License-Identifier: Apache-2.0

//! What `atomos-session-manager` does run as a program: answers its
//! command line as its tree says, `--help` and `--version` among it; finds
//! its buses where the environment names them; tells systemd it is ready
//! once it holds its name, which the session's unit waits for; ends, said
//! at error priority, when it cannot start or a bus is gone, for systemd to
//! start it again.

mod common;

use std::io::{BufRead as _, BufReader};
use std::os::unix::net::UnixDatagram;
use std::process::{Child, ExitStatus, Stdio};
use std::sync::mpsc;

use atomos_journal::message::session_manager::{SESSION_MANAGER_ENDED, SESSION_MANAGER_SERVING};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_testkit::bus::{Bus, Configuration};
use atomos_testkit::changed::Changed;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use common::{Inhibitors, Said, logind};

/// The program as built.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-session-manager");

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help`
/// and a word it does not know. Oracle: specification (its tree,
/// `atomos_session_manager::command_line::COMMAND_LINE`: the help, the
/// version line of decision 0068, GNU's refusal with the usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit::command_line::unanswered(
            std::path::Path::new(PROGRAM),
            &atomos_session_manager::command_line::COMMAND_LINE
        ),
        Vec::<String>::new()
    );
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: observation.
#[test]
fn the_program_without_its_session_bus_says_so_and_ends() {
    // Nor a runtime directory, where the session bus is found otherwise.
    let out = Run::new(PROGRAM)
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env_remove("XDG_RUNTIME_DIR")
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    // One entry, the service's end at error priority, on the stream as a
    // stream shows an entry of the catalogue: its message's name first.
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(said.lines().count(), 1, "{said}");
    assert!(
        said.starts_with(&format!("<3>[{}] ", SESSION_MANAGER_ENDED.name)),
        "{said}"
    );
    assert!(said.contains("DBUS_SESSION_BUS_ADDRESS"), "{said}");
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

/// Waits for the first line of `said` that starts with `prefix`, within
/// [`Timeout::Answer`].
fn seen(said: &mpsc::Receiver<String>, prefix: &str) -> String {
    loop {
        let line = said
            .recv_timeout(Timeout::Answer.duration())
            .unwrap_or_else(|_| panic!("{prefix} said in time"));
        if line.starts_with(prefix) {
            return line;
        }
    }
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: observation.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn the_program_serves_tells_systemd_it_is_ready_and_stops_as_it_ends_with_its_bus() {
    let mut system = Bus::configured(
        "session-manager-program",
        Configuration::system().owning("org.freedesktop.login1"),
    );
    let session = Bus::configured("session-manager-program-session", Configuration::session());
    let _logind = logind(
        &system,
        &Changed::new(),
        &Said::desktop(),
        Inhibitors::default(),
    );
    // The program reaches systemd's socket by the path NOTIFY_SOCKET names,
    // so the directory is a shallow one, with room for the socket's name
    // (§5d rule 31).
    let directory = atomos_testkit::shallow::directory("session-manager-notify")
        .expect("a directory of the test's own");
    let notify = directory.path().join("notify");
    let systemd = UnixDatagram::bind(&notify).expect("systemd's socket");
    let mut command = atomos_testkit::run::command(PROGRAM);
    command
        .env("DBUS_SYSTEM_BUS_ADDRESS", system.address())
        .env("DBUS_SESSION_BUS_ADDRESS", session.address())
        .env("NOTIFY_SOCKET", &notify)
        .env_remove("WATCHDOG_USEC");
    let mut child = command.stderr(Stdio::piped()).spawn().expect("started");
    let journal = BufReader::new(child.stderr.take().expect("its journal"));
    let mut child = Driven(Some(child));
    let (lines, said) = mpsc::channel();
    std::thread::spawn(move || {
        for line in journal.lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    seen(&said, &format!("<6>[{}] ", SESSION_MANAGER_SERVING.name));
    // Waited for as the datagram comes, within one deadline: read once the
    // kernel says the socket has one, and not waited for after.
    let mut watched = [PollFd::new(&systemd, PollFlags::IN)];
    atomos_syscall::event::poll(
        &mut watched,
        Some(&Timespec::from(Timeout::Answer.duration())),
    )
    .expect("systemd's socket polled");
    systemd.set_nonblocking(true).expect("not waiting");
    let mut heard = [0_u8; 16];
    let length = systemd.recv(&mut heard).unwrap_or_else(|error| {
        panic!(
            "systemd told it is ready, in time: {}",
            atomos_error::said(&error)
        )
    });
    assert_eq!(&heard[..length], b"READY=1");
    system.stop();
    let ended = seen(&said, &format!("<3>[{}] ", SESSION_MANAGER_ENDED.name));
    assert!(ended.contains("the system bus"), "{ended}");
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
