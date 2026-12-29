// SPDX-License-Identifier: GPL-3.0-or-later

//! The session's end as its display server ends it (roadmap M0.200): a
//! session that holds its seat through a logind of the test's own
//! (`common::logind`), as the compositor on a DRM device holds it, on a
//! session's bus with the person's service manager of the test's own
//! (`common::manager`). A headless screen stands in for the DRM device,
//! which no test machine has: the seat, not the screen, makes the display
//! server. The program nested in a session, which never ends it, is
//! `tests/program.rs`'s.
//!
//! Each test runs again in a child process of its own, given a runtime
//! directory of its own, in which the session binds its socket: the
//! environment is the process's whole, and no test sets it in another's.
//! The program is one thread, libtest's options read by atomos-test-harness:
//! the session's stop signals are blocked only in a process of one thread,
//! before the test's logind and the screen start threads of their own.

mod common;

use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::Instant;

use atomos_compositor::ending;
use atomos_compositor::headless::Headless;
use atomos_compositor::session::{self, Session};
use atomos_compositor::shell::HandedRole;
use atomos_compositor::starting;
use atomos_compositor::time::Monotonic;
use atomos_display_scale::Scale;
use atomos_event_loop::{EventLoop, RegistrationToken};
use atomos_journal::message::compositor::{
    COMPOSITOR_CLIENTS_LEFT, COMPOSITOR_CLIENTS_LEFT_CONNECTED, COMPOSITOR_MANAGER_SILENT,
    COMPOSITOR_SESSION_END_NOT_ASKED, COMPOSITOR_SESSION_ENDING,
};
use atomos_journal::{Priority, Recording};
use atomos_test_harness::{Threads, Trial};
use atomos_testkit::timeout::Timeout;
use atomos_wayland::socket::ListeningSocketSource;

use common::keyboard::us;
use common::logind::{Bus, Keeping, LogindStandIn, seat, system_bus};
use common::manager::{Asked, manager};

/// Set in the test's own process started again.
const CHILD: &str = "ATOMOS_COMPOSITOR_ENDING_CHILD";

fn main() -> ExitCode {
    let cases: [(&'static str, fn()); 5] = [
        (
            "its_display_server_ends_the_graphical_session_once_its_socket_is_gone_and_waits_for_its_clients",
            its_display_server_ends_the_graphical_session_once_its_socket_is_gone_and_waits_for_its_clients,
        ),
        (
            "a_client_that_stays_ends_with_the_display_server_at_the_bound",
            a_client_that_stays_ends_with_the_display_server_at_the_bound,
        ),
        (
            "without_a_manager_the_display_server_s_clients_end_with_it_at_once",
            without_a_manager_the_display_server_s_clients_end_with_it_at_once,
        ),
        (
            "a_component_of_the_shell_is_not_waited_for_and_the_app_is",
            a_component_of_the_shell_is_not_waited_for_and_the_app_is,
        ),
        (
            "the_debug_detail_of_the_end_is_said_from_its_own_lines_never_from_those_of_its_steps",
            the_debug_detail_of_the_end_is_said_from_its_own_lines_never_from_those_of_its_steps,
        ),
    ];
    let trials: Vec<Trial> = cases
        .into_iter()
        .map(|(name, case)| {
            Trial::test(name, move || {
                case();
                Ok(())
            })
        })
        .collect();
    // Every case on this, the program's one thread (the module's reason).
    atomos_test_harness::main(Threads::Main, |_| trials)
}

/// Whether this is the test `name` run again in its child process; where
/// it is not, runs it so, with a runtime directory of its own, and fails
/// where the child failed.
fn in_its_child(name: &str) -> bool {
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    // Shallow (§5d rule 31): the session binds its socket by its path.
    let runtime = atomos_testkit::shallow::directory("ending").expect("a runtime directory");
    common::child::in_its_child(CHILD, name, Some(runtime.path()))
}

/// A session of its logind session's display server, serving, with what
/// it needs to end.
struct Serving {
    session: Session<Headless>,
    event_loop: EventLoop<Session<Headless>>,
    listening: RegistrationToken,
    /// The socket's file.
    socket: PathBuf,
    /// The system bus and the logind on it, kept while the session is.
    _logind: (LogindStandIn, Bus),
}

/// The display server of the session the test's logind keeps: its seat
/// taken through logind, its socket bound in the runtime directory. Its
/// stop signals blocked first, while the process is one thread.
fn a_display_server() -> Serving {
    let signals = session::signals().expect("the signals");
    let system = system_bus();
    let logind = LogindStandIn::start(&system, Keeping::default());
    let screen = Headless::new(
        atomos_graphics::Size {
            width: 320,
            height: 200,
        },
        Scale::ONE,
        60_000,
        Monotonic,
    )
    .expect("a headless screen");
    let mut session = Session::new(screen, us(), Some(seat(&system))).expect("a session");
    assert!(session.is_display_server());
    let runtime =
        PathBuf::from(std::env::var_os("RUNTIME_DIRECTORY").expect("a runtime directory"));
    let socket = ListeningSocketSource::bind_free(&runtime).expect("the socket bound");
    let path = runtime.join(socket.name());
    let event_loop = session::event_loop(&mut session, signals).expect("its loop");
    let listening = session::listen(&event_loop.handle(), socket).expect("its socket listened on");
    Serving {
        session,
        event_loop,
        listening,
        socket: path,
        _logind: (logind, system),
    }
}

/// A client of `serving`, connected by a socket pair: the test's end of
/// its connection.
fn a_paired_client(serving: &mut Serving) -> UnixStream {
    let (client, served) = UnixStream::pair().expect("a socket pair");
    serving
        .session
        .insert_client(served)
        .expect("the client served");
    client
}

/// What `serving` said of its end on `bus`, how long it took, and how many
/// apps were still connected once it was over.
struct SessionEnd {
    /// The entries of its end -- those after the session's own, from the
    /// first of the graphical session's on, its debug detail left out --
    /// each its priority, the name of its message and its text.
    said: Vec<(Priority, &'static str, String)>,
    /// How long the end took.
    took: std::time::Duration,
    /// The apps connected once it was over.
    left: usize,
}

/// `serving` ended on `bus`.
fn the_end_said(serving: Serving, bus: &Bus) -> SessionEnd {
    let (journal, took, left) = the_end_recorded(serving, bus);
    let mut said: Vec<(Priority, &'static str, String)> = journal
        .entries
        .into_iter()
        .filter(|entry| entry.priority != Priority::Debug)
        .map(|entry| {
            (
                entry.priority,
                entry.message.map_or("", |message| message.name),
                entry.text,
            )
        })
        .collect();
    let ending = [
        COMPOSITOR_SESSION_ENDING.name,
        COMPOSITOR_SESSION_END_NOT_ASKED.name,
        COMPOSITOR_MANAGER_SILENT.name,
        COMPOSITOR_CLIENTS_LEFT_CONNECTED.name,
    ];
    let first = said
        .iter()
        .position(|(_, message, _)| ending.contains(message))
        .unwrap_or_else(|| panic!("nothing said of the graphical session: {said:?}"));
    SessionEnd {
        said: said.split_off(first),
        took,
        left,
    }
}

/// `serving` ended on `bus`: every entry it said to its journal, the
/// session's own and its debug detail among them, how long it took, and
/// how many apps were still connected once it was over.
fn the_end_recorded(mut serving: Serving, bus: &Bus) -> (Recording, std::time::Duration, usize) {
    let mut journal = Recording::default();
    let started = Instant::now();
    ending::end(
        &mut serving.session,
        &mut serving.event_loop,
        serving.listening,
        (Some(bus.address()), &starting::Interlock::new()),
        &mut journal,
    )
    .expect("the end");
    let took = started.elapsed();
    (journal, took, serving.session.app_count())
}

/// The manager's first call, once it came.
fn first_asked(asked: &mpsc::Receiver<Asked>) -> Asked {
    asked
        .recv_timeout(Timeout::Answer.duration())
        .expect("the manager was asked")
}

/// Verifies: roadmap M0.200 (the session ended by its display server).
/// Technique: scenario. Oracle: observation, the call the test's service
/// manager was asked and what the compositor said.
fn its_display_server_ends_the_graphical_session_once_its_socket_is_gone_and_waits_for_its_clients()
{
    if !in_its_child(
        "its_display_server_ends_the_graphical_session_once_its_socket_is_gone_and_waits_for_its_clients",
    ) {
        return;
    }
    let mut serving = a_display_server();
    let socket = serving.socket.clone();
    assert!(socket.exists(), "the socket is not there");
    // The manager stops the session's apps: the client's end goes, as an
    // app stopped by its manager leaves.
    let client = a_paired_client(&mut serving);
    let bus = Bus::start("compositor-ending");
    let asked = manager(&bus, socket.clone(), client);
    let SessionEnd { said, took, left } = the_end_said(serving, &bus);
    let Asked { call, socket_there } = first_asked(&asked);
    // The graphical session stopped, the job replacing any other of it;
    // asked once the socket was gone, so that nothing starts it again.
    assert_eq!(
        call.body().expect("its body"),
        [ending::TARGET.into(), "replace".into()]
    );
    assert_eq!(
        call.interface().map(ToString::to_string).as_deref(),
        Some("org.freedesktop.systemd1.Manager")
    );
    assert!(
        !socket_there,
        "the socket was still there when the manager was asked"
    );
    assert!(!socket.exists(), "the socket is still there");
    // Only then did the session end: once its client left, before the
    // bound, nothing said of a client left connected.
    assert_eq!(
        said.iter()
            .map(|(priority, message, line)| (*priority, *message, line.contains(ending::TARGET)))
            .collect::<Vec<_>>(),
        [
            (Priority::Info, COMPOSITOR_SESSION_ENDING.name, true),
            (Priority::Info, COMPOSITOR_CLIENTS_LEFT.name, false)
        ]
    );
    // How many left, within how long.
    assert!(
        said[1].2.starts_with("its 1 client(s) left within ") && said[1].2.ends_with(" ms"),
        "{said:?}"
    );
    assert_eq!(left, 0, "{said:?}");
    assert!(took < ending::ENDING, "{took:?}: {said:?}");
}

/// Requirement: decision 0256 (amended 2026-12-28) -- the journal's
/// limit is a line of the source's, and every line the session kept is
/// said from the line that made it, so the debug detail of a busy session
/// never spends the share of the end's steps a person and a test read.
/// Technique: the end of a session with its debug detail on, whose client
/// its manager stops. Oracle: the client's end in the journal at debug
/// priority, from a line of the source no step of the end is said from.
fn the_debug_detail_of_the_end_is_said_from_its_own_lines_never_from_those_of_its_steps() {
    if !in_its_child(
        "the_debug_detail_of_the_end_is_said_from_its_own_lines_never_from_those_of_its_steps",
    ) {
        return;
    }
    let mut serving = a_display_server();
    serving.session.set_debug_detail(true);
    let socket = serving.socket.clone();
    let client = a_paired_client(&mut serving);
    let bus = Bus::start("compositor-ending");
    let asked = manager(&bus, socket, client);
    let (journal, _took, _left) = the_end_recorded(serving, &bus);
    first_asked(&asked);
    let ended = journal
        .entries
        .iter()
        .find(|entry| entry.text.contains("ended its connection"))
        .unwrap_or_else(|| panic!("the client's end is not said: {journal:?}"));
    assert_eq!(ended.priority, Priority::Debug, "{ended:?}");
    let steps: Vec<_> = journal
        .entries
        .iter()
        .filter(|entry| entry.priority != Priority::Debug)
        .collect();
    assert!(
        steps
            .iter()
            .any(|entry| entry.message == Some(&COMPOSITOR_CLIENTS_LEFT)
                && entry.text.starts_with("its 1 client(s) left within ")),
        "{steps:?}"
    );
    assert!(ended.line.is_some(), "{ended:?}");
    assert!(
        steps
            .iter()
            .all(|entry| (&entry.file, entry.line) != (&ended.file, ended.line)),
        "the client's end {ended:?} is said from a step's line: {steps:?}"
    );
}

/// Verifies: roadmap M0.200. Technique: boundary, a client that never
/// leaves. Oracle: specification, `ending::ENDING`.
fn a_client_that_stays_ends_with_the_display_server_at_the_bound() {
    if !in_its_child("a_client_that_stays_ends_with_the_display_server_at_the_bound") {
        return;
    }
    let mut serving = a_display_server();
    let _client = a_paired_client(&mut serving);
    let bus = Bus::start("compositor-ending");
    let asked = manager(&bus, serving.socket.clone(), ());
    let SessionEnd { said, took, left } = the_end_said(serving, &bus);
    first_asked(&asked);
    assert!(took >= ending::ENDING, "{took:?}: {said:?}");
    assert_eq!(left, 1);
    let (priority, message, line) = said.last().unwrap_or_else(|| panic!("nothing said"));
    assert_eq!(
        (*priority, *message),
        (Priority::Notice, COMPOSITOR_CLIENTS_LEFT_CONNECTED.name),
        "{said:?}"
    );
    // How many of how many, after the bound.
    assert!(
        line.starts_with("1 of its 1 client(s) ") && line.contains(" 5 s "),
        "{said:?}"
    );
}

/// Verifies: roadmap M0.200. Technique: fault-injection, no service
/// manager on the bus. Oracle: observation, what the compositor said.
fn without_a_manager_the_display_server_s_clients_end_with_it_at_once() {
    if !in_its_child("without_a_manager_the_display_server_s_clients_end_with_it_at_once") {
        return;
    }
    let mut serving = a_display_server();
    let _client = a_paired_client(&mut serving);
    let bus = Bus::start("compositor-ending");
    let SessionEnd { said, took, .. } = the_end_said(serving, &bus);
    assert!(took < ending::ENDING, "{took:?}: {said:?}");
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        (said[0].0, said[0].1),
        (Priority::Notice, COMPOSITOR_SESSION_END_NOT_ASKED.name),
        "{said:?}"
    );
    // The bus's refusal, with its name.
    assert!(
        said[0].2.contains(
            "the person's service manager did not stop graphical-session.target: the call was \
             refused as org.freedesktop.DBus.Error.ServiceUnknown"
        ),
        "{said:?}"
    );
}

/// Requirement: a session's end waits for its apps alone; the shell's
/// components are not waited for, their units stopping them as the
/// compositor says it stops (`STOPPING=1`) (roadmap M0.209;
/// D-20261222-2030, the coordinator's ruling of 2026-12-23 22:15). Technique:
/// a component that never leaves beside an app the manager stops. Oracle:
/// the end's entries -- the graphical session's end and the app alone
/// counted as left -- within the bound, no app connected after.
fn a_component_of_the_shell_is_not_waited_for_and_the_app_is() {
    if !in_its_child("a_component_of_the_shell_is_not_waited_for_and_the_app_is") {
        return;
    }
    let mut serving = a_display_server();
    let (_component, served) = UnixStream::pair().expect("a socket pair");
    serving
        .session
        .insert_shell_client(served, HandedRole::Panel, None)
        .expect("the component served");
    let app = a_paired_client(&mut serving);
    assert_eq!(serving.session.app_count(), 1);
    let bus = Bus::start("compositor-ending");
    let asked = manager(&bus, serving.socket.clone(), app);
    let SessionEnd { said, took, left } = the_end_said(serving, &bus);
    first_asked(&asked);
    assert!(took < ending::ENDING, "{took:?}: {said:?}");
    assert_eq!(
        said.iter()
            .map(|(priority, message, _)| (*priority, *message))
            .collect::<Vec<_>>(),
        [
            (Priority::Info, COMPOSITOR_SESSION_ENDING.name),
            (Priority::Info, COMPOSITOR_CLIENTS_LEFT.name)
        ]
    );
    // The app alone counted.
    assert!(
        said[1].2.starts_with("its 1 client(s) left within ") && said[1].2.ends_with(" ms"),
        "{said:?}"
    );
    assert_eq!(left, 0, "the app left, the component still connected");
}
