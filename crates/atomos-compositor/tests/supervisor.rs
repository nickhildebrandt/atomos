// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell's components started, handed their two sockets at their
//! numbers and nothing else, and their environment, started again with
//! backoff when they end, given up after their sixth end in a minute, and
//! ended with the compositor -- each with a program of the test's own
//! standing in for the shell's.

use std::ffi::OsString;
use std::io::Read as _;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use atomos_compositor::session::SessionLocations;
use atomos_compositor::shell::backoff::{FIRST_DELAY_US, RESTARTS};
use atomos_compositor::shell::supervisor::{
    PASSED, PROGRAM, SHELL_SOCKET, SHELL_SOCKET_NUMBER, Started, Supervisor, WAYLAND_SOCKET,
    WAYLAND_SOCKET_NUMBER,
};
use atomos_journal::Priority;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::process::waitid_pidfd_stopped;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_testkit::run::watched;
use atomos_testkit::timeout::Timeout;
use atomos_wayland_protocols::role::ShellRole;

/// The tests' components: two of the shell's three.
const ROLES: [ShellRole; 2] = [ShellRole::Panel, ShellRole::Switcher];

/// A program at `directory/name` that runs `body` as a shell script.
fn program(directory: &Path, name: &str, body: &str) -> std::path::PathBuf {
    let path = directory.join(name);
    atomos_testkit::executable::write(&path, format!("#!/bin/sh\n{body}\n"), 0o755);
    path
}

/// Everything read from `stream` until its far end is closed.
fn read(stream: &mut UnixStream) -> String {
    let mut text = String::new();
    stream.read_to_string(&mut text).expect("read to the end");
    text
}

/// The compositor's environment as the tests give it, as PAM leaves it in
/// a session's unit: four variables a component is handed -- among them
/// how the session's unit has Mesa draw --, one it is not, and the
/// session's runtime directory and bus, which are the
/// [`SessionLocations`]' to say.
fn environment() -> Vec<(OsString, OsString)> {
    vec![
        ("HOME".into(), "/home/ada".into()),
        ("XDG_RUNTIME_DIR".into(), "/run/user/1000".into()),
        ("JOURNAL_STREAM".into(), "8:1234".into()),
        (
            "DBUS_SESSION_BUS_ADDRESS".into(),
            "unix:path=/run/user/1000/bus".into(),
        ),
        ("GALLIUM_DRIVER".into(), "softpipe".into()),
        ("MESA_SHADER_CACHE_DISABLE".into(), "true".into()),
        ("SECRET".into(), "never passed".into()),
    ]
}

/// Where the compositor's unit told it the session is: its runtime
/// directory, and the person's bus bound into it.
fn located() -> SessionLocations {
    SessionLocations {
        runtime_directory: PathBuf::from("/run/atomos-desktop"),
        bus: Some("unix:path=/run/atomos-desktop/bus".to_owned()),
    }
}

/// The supervisor reaped until `done` holds of it, or the test fails:
/// between reaps the test waits for `processes`, the pidfds of the
/// components started, each readable once its process ended -- as the
/// compositor's loop waits for them.
fn reaped_until(
    supervisor: &mut Supervisor,
    now_us: i64,
    processes: &[Arc<OwnedFd>],
    done: impl Fn(&[(Priority, String)]) -> bool,
) -> Vec<(Priority, String)> {
    let deadline = Instant::now() + Timeout::Start.duration();
    let mut running: Vec<&OwnedFd> = processes.iter().map(AsRef::as_ref).collect();
    let mut said = Vec::new();
    loop {
        supervisor.reap(now_us);
        said.extend(supervisor.take_said());
        if done(&said) {
            return said;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero() && !running.is_empty(),
            "not reaped in time: {said:?}"
        );
        let mut polled: Vec<PollFd<'_>> = running
            .iter()
            .map(|process| PollFd::new(*process, PollFlags::IN))
            .collect();
        match atomos_syscall::event::poll(&mut polled, Some(&Timespec::from(left))) {
            // A signal ends the wait early: the reap after it waits again.
            Ok(_) => {}
            Err(error) if error == Errno::INTR => {}
            Err(error) => panic!("polled: {}", atomos_error::said(&error)),
        }
        // A process that ended is waited for no more: its pidfd stays
        // readable.
        let ended: Vec<bool> = polled
            .iter()
            .map(|process| !process.revents().is_empty())
            .collect();
        running = running
            .into_iter()
            .zip(ended)
            .filter_map(|(process, ended)| (!ended).then_some(process))
            .collect();
    }
}

#[test]
fn a_component_is_handed_its_role_its_two_sockets_and_its_environment_alone() {
    let directory = tempfile::tempdir().expect("a directory");
    // Each writes its argument and environment down its own socket, and
    // one byte down GTK's.
    let shell = program(
        directory.path(),
        "shell",
        &format!("{{ echo \"$1\"; env | sort; }} >&${SHELL_SOCKET}\nprintf w >&${WAYLAND_SOCKET}"),
    );
    let mut supervisor = Supervisor::new(&shell, &ROLES, environment(), &located());
    let mut started: Vec<Started> = Vec::new();
    supervisor.start(0, &mut |component| started.push(component));
    let processes: Vec<Arc<OwnedFd>> = started
        .iter()
        .map(|component| Arc::clone(&component.process))
        .collect();
    assert_eq!(
        supervisor.take_said(),
        [
            (Priority::Info, "started the shell's panel".to_owned()),
            (Priority::Info, "started the shell's switcher".to_owned())
        ]
    );
    let roles: Vec<ShellRole> = started.iter().map(|component| component.role).collect();
    assert_eq!(roles, [ShellRole::Panel, ShellRole::Switcher]);
    let mut components = started.into_iter();
    let [mut panel_shell, mut panel_wayland] = components.next().expect("the panel").sockets;
    assert_eq!(read(&mut panel_wayland), "w");
    let told = read(&mut panel_shell);
    let mut lines = told.lines();
    assert_eq!(lines.next(), Some("panel"));
    let variables: Vec<&str> = lines
        .map(|line| line.split_once('=').map_or(line, |(name, _)| name))
        .filter(|name| !["PWD", "SHLVL", "_"].contains(name))
        .collect();
    // The shell's own (PWD, SHLVL, _) aside: what was passed, the session's
    // locations, and the two sockets.
    assert_eq!(
        variables,
        [
            "ATOMOS_SHELL_SOCKET",
            "DBUS_SESSION_BUS_ADDRESS",
            "GALLIUM_DRIVER",
            "HOME",
            "JOURNAL_STREAM",
            "MESA_SHADER_CACHE_DISABLE",
            "WAYLAND_SOCKET",
            "XDG_RUNTIME_DIR"
        ]
    );
    assert!(told.contains("HOME=/home/ada\n"));
    // The journal's stream its standard error is, the compositor's: a
    // component says its entries to journald as the compositor does.
    assert!(told.contains("JOURNAL_STREAM=8:1234\n"));
    // The runtime directory and the bus the compositor's unit told it, not
    // those its own environment names.
    assert!(
        told.contains("\nXDG_RUNTIME_DIR=/run/atomos-desktop\n"),
        "{told}"
    );
    assert!(
        told.contains("\nDBUS_SESSION_BUS_ADDRESS=unix:path=/run/atomos-desktop/bus\n"),
        "{told}"
    );
    // A component draws as the compositor does: in its confinement, which
    // hides the home, Mesa keeps no shader cache on disk.
    assert!(told.contains("GALLIUM_DRIVER=softpipe\n"));
    assert!(told.contains("MESA_SHADER_CACHE_DISABLE=true\n"));
    assert!(told.contains(&format!("{SHELL_SOCKET}={SHELL_SOCKET_NUMBER}\n")));
    assert!(told.contains(&format!("{WAYLAND_SOCKET}={WAYLAND_SOCKET_NUMBER}\n")));
    // Its shell socket held open while it writes: a component is started
    // with every signal's default action, and a write to a socket closed
    // would end it by SIGPIPE before it wrote to GTK's.
    let [mut switcher_shell, mut switcher_wayland] =
        components.next().expect("the switcher").sockets;
    assert_eq!(read(&mut switcher_wayland), "w");
    assert_eq!(read(&mut switcher_shell).lines().next(), Some("switcher"));
    let said = reaped_until(&mut supervisor, 1_000, &processes, |said| said.len() == 2);
    assert!(
        said.iter()
            .all(|(priority, line)| *priority == Priority::Warning
                && line.ends_with("ended (exit status: 0); started again in 100 ms"))
    );
    assert_eq!(supervisor.deadline(), Some(1_000 + FIRST_DELAY_US));
    // Reaped again while both wait to start again: neither is running, and
    // nothing more is said of them.
    supervisor.reap(2_000);
    assert_eq!(supervisor.take_said(), []);
    assert_eq!(supervisor.deadline(), Some(1_000 + FIRST_DELAY_US));
    supervisor.stop();
    assert_eq!(supervisor.deadline(), None);
    assert!(PASSED.contains(&"HOME") && !PASSED.contains(&"SECRET"));
    assert_eq!(PROGRAM, "/usr/lib/atomos/atomos-shell");
}

#[test]
fn a_component_of_a_session_without_a_bus_is_told_its_runtime_directory_alone() {
    // A compositor its unit named no bus -- a kiosk's, a headless run --
    // tells its components none, whatever its own environment says.
    let directory = tempfile::tempdir().expect("a directory");
    let shell = program(
        directory.path(),
        "shell",
        &format!("env | sort >&${SHELL_SOCKET}"),
    );
    let locations = SessionLocations {
        bus: None,
        ..located()
    };
    let mut supervisor = Supervisor::new(&shell, &ROLES[..1], environment(), &locations);
    let mut started: Vec<Started> = Vec::new();
    supervisor.start(0, &mut |component| started.push(component));
    assert_eq!(
        supervisor.take_said(),
        [(Priority::Info, "started the shell's panel".to_owned())]
    );
    let panel = started.pop().expect("the panel");
    let [mut told, _wayland] = panel.sockets;
    let told = read(&mut told);
    let session: Vec<&str> = told
        .lines()
        .filter(|line| line.starts_with("XDG_") || line.starts_with("DBUS_"))
        .collect();
    assert_eq!(session, ["XDG_RUNTIME_DIR=/run/atomos-desktop"], "{told}");
    reaped_until(&mut supervisor, 1_000, &[panel.process], |said| {
        said.len() == 1
    });
    supervisor.stop();
}

/// The ID of the process `pidfd` names, as its descriptor's information
/// in /proc says it, read by the compositor's own reader of it.
fn process_id(pidfd: &OwnedFd) -> u32 {
    let information = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))
        .expect("the pidfd's information");
    atomos_peer::fdinfo::read(&information).expect("its process")
}

/// The target of the symbolic link at `path`, as /proc says it.
fn target_of(path: &str) -> String {
    std::fs::read_link(path)
        .expect("what it names")
        .to_string_lossy()
        .into_owned()
}

/// The process `id`'s descriptors: their numbers, each with what it names.
fn descriptors(id: u32) -> Vec<(i32, String)> {
    let mut held: Vec<(i32, String)> = std::fs::read_dir(format!("/proc/{id}/fd"))
        .expect("its descriptors")
        .map(|entry| {
            let entry = entry.expect("a descriptor");
            let number = entry
                .file_name()
                .to_string_lossy()
                .parse()
                .expect("a number");
            (number, target_of(&entry.path().to_string_lossy()))
        })
        .collect();
    held.sort();
    held
}

#[test]
fn a_component_holds_the_standard_streams_and_its_two_sockets_and_nothing_else() {
    let directory = tempfile::tempdir().expect("a directory");
    // The test process holds many descriptors -- its harness's, the
    // directory's, other tests' sockets running beside -- none of which
    // may reach a component. The script becomes a shell that opens
    // nothing of its own -- no script file, as the first one does -- and
    // stops itself once it runs: a stopped process holds still, so that
    // its table is read whole and at rest. A program still being loaded
    // holds the loader's files (/etc/ld.so.cache, the C library) at the
    // lowest free number for a moment after its name is in /proc.
    let shell = program(directory.path(), "shell", "exec /bin/sh -c 'kill -STOP $$'");
    let mut supervisor = Supervisor::new(&shell, &ROLES[..1], environment(), &located());
    let mut started: Vec<Started> = Vec::new();
    supervisor.start(0, &mut |component| started.push(component));
    let component = started.pop().expect("the panel");
    // The script can only stop or end, and either ends the wait; a
    // component that does neither is killed at the bound, which ends it
    // too. Where it did not stop it has ended, and nothing is left behind.
    let stopped = watched(component.process.as_fd(), Timeout::Start, || {
        waitid_pidfd_stopped(component.process.as_ref())
    })
    .expect("watched");
    assert_eq!(stopped, Ok(Some(Signal::STOP)));
    // Read before the stopped component is ended, so that a failed
    // assertion leaves no stopped process behind.
    let held = descriptors(process_id(&component.process));
    let ours = [target_of("/proc/self/fd/1"), target_of("/proc/self/fd/2")];
    supervisor.stop();
    let numbers: Vec<i32> = held.iter().map(|(number, _)| *number).collect();
    assert_eq!(
        numbers,
        [0, 1, 2, SHELL_SOCKET_NUMBER, WAYLAND_SOCKET_NUMBER],
        "{held:?}"
    );
    // Standard input nothing, output and error the compositor's own.
    let [output, error] = ours;
    assert_eq!(
        held[..3],
        [(0, "/dev/null".to_owned()), (1, output), (2, error)]
    );
    let (shell_socket, wayland_socket) = (&held[3].1, &held[4].1);
    assert!(
        shell_socket.starts_with("socket:[")
            && wayland_socket.starts_with("socket:[")
            && shell_socket != wayland_socket,
        "{held:?}"
    );
}

#[test]
fn an_ending_component_comes_back_with_backoff_and_is_given_up_at_its_sixth_end() {
    let directory = tempfile::tempdir().expect("a directory");
    let shell = program(directory.path(), "shell", "exit 3");
    let mut supervisor = Supervisor::new(&shell, &ROLES[..1], environment(), &located());
    let mut starts = 0;
    let mut now = 0;
    // Each start's pidfd, which the test waits on for its end.
    let mut processes = Vec::new();
    supervisor.start(now, &mut |component| {
        starts += 1;
        processes.push(component.process);
    });
    let mut waits = Vec::new();
    for end in 1..=RESTARTS + 1 {
        let said = reaped_until(&mut supervisor, now, &processes, |said| {
            said.iter().any(|(_, line)| line.contains("ended"))
        });
        processes.clear();
        let line = &said.last().expect("a line").1;
        assert!(
            line.starts_with("the shell's panel ended (exit status: 3)"),
            "{line}"
        );
        let Some(at) = supervisor.deadline() else {
            assert_eq!(end, RESTARTS + 1);
            assert!(line.ends_with("its sixth end within a minute; it is not started again"));
            break;
        };
        waits.push(at - now);
        // Not yet at its time: not started.
        supervisor.advance(at - 1, &mut |_| starts += 1);
        assert_eq!(supervisor.deadline(), Some(at));
        now = at;
        supervisor.advance(now, &mut |component| {
            starts += 1;
            processes.push(component.process);
        });
        assert_eq!(supervisor.deadline(), None);
    }
    assert_eq!(waits, [100_000, 200_000, 400_000, 800_000, 1_600_000]);
    assert_eq!(starts, RESTARTS + 1);
    assert_eq!(supervisor.given_up(), [ShellRole::Panel]);
}

#[test]
fn a_program_that_cannot_be_started_is_tried_again_with_backoff_then_given_up() {
    let directory = tempfile::tempdir().expect("a directory");
    let missing = directory.path().join("missing");
    let mut supervisor = Supervisor::new(&missing, &ROLES[..1], environment(), &located());
    let mut inserted = 0;
    supervisor.start(0, &mut |_| inserted += 1);
    let said = supervisor.take_said();
    assert_eq!(said.len(), 1);
    assert_eq!(said[0].0, Priority::Error);
    assert!(
        said[0].1.starts_with(&format!(
            "the shell's panel could not be started from {}: ",
            missing.display()
        )) && said[0].1.ends_with("; tried again in 100 ms"),
        "{said:?}"
    );
    let mut now = 0;
    while let Some(at) = supervisor.deadline() {
        now = at;
        supervisor.advance(now, &mut |_| inserted += 1);
    }
    let said = supervisor.take_said();
    assert!(
        said.last()
            .expect("a line")
            .1
            .ends_with("; not tried again"),
        "{said:?}"
    );
    assert_eq!(said.len(), RESTARTS);
    assert_eq!(inserted, 0);
    assert_eq!(supervisor.given_up(), [ShellRole::Panel]);
    assert!(now > 0);
}

#[test]
fn a_running_component_ends_with_the_compositor() {
    let directory = tempfile::tempdir().expect("a directory");
    let shell = program(directory.path(), "shell", "exec sleep 600");
    let mut supervisor = Supervisor::new(&shell, &ROLES, environment(), &located());
    let mut near = Vec::new();
    supervisor.start(0, &mut |component| near.extend(component.sockets));
    supervisor.reap(1);
    assert_eq!(supervisor.take_said().len(), 2);
    let started = Instant::now();
    supervisor.stop();
    assert!(started.elapsed() < Timeout::Answer.duration());
    // Ended: the far ends of its sockets are closed.
    let mut byte = [0_u8; 1];
    for mut stream in near {
        assert_eq!(stream.read(&mut byte).expect("read"), 0);
    }
    assert_eq!(supervisor.given_up(), Vec::<ShellRole>::new());
}
