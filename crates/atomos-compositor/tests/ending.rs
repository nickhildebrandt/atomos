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
use atomos_display_scale::Scale;
use atomos_event_loop::{EventLoop, RegistrationToken};
use atomos_journal::Priority;
use atomos_journal::entry::Entry;
use atomos_journal::message::compositor::{
    COMPOSITOR_CLIENTS_LEFT, COMPOSITOR_CLIENTS_LEFT_CONNECTED, COMPOSITOR_MANAGER_SILENT,
    COMPOSITOR_SESSION_END_NOT_ASKED, COMPOSITOR_SESSION_ENDING,
};
use atomos_monotonic::Monotonic;
use atomos_test_harness::{Threads, Trial};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::user_manager::SystemManager;
use atomos_wayland::socket::ListeningSocketSource;

use common::keyboard::us;
use common::logind::{Bus, Keeping, LogindStandIn, seat, system_bus};
use common::manager::{Asked, manager};

/// Set in the test's own process started again.
const CHILD: &str = "ATOMOS_COMPOSITOR_ENDING_CHILD";

fn main() -> ExitCode {
    let cases: [(&'static str, fn()); 8] = [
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
            "the_debug_detail_of_the_end_goes_to_the_journal_and_its_steps_through_say",
            the_debug_detail_of_the_end_goes_to_the_journal_and_its_steps_through_say,
        ),
        (
            "an_impostor_is_not_asked_to_end_the_session",
            an_impostor_is_not_asked_to_end_the_session,
        ),
        (
            "a_holder_while_the_manager_runs_no_process_is_not_asked_to_end_the_session",
            a_holder_while_the_manager_runs_no_process_is_not_asked_to_end_the_session,
        ),
        (
            "a_holder_while_no_manager_is_loaded_is_not_asked_to_end_the_session",
            a_holder_while_no_manager_is_loaded_is_not_asked_to_end_the_session,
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
    // The kit's directory (§5d rule 31), whose path is short wherever it
    // lies: the session binds its socket by its path.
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
    /// first of the graphical session's on -- each its priority, the name
    /// of its message and its text.
    said: Vec<(Priority, &'static str, String)>,
    /// How long the end took.
    took: std::time::Duration,
    /// The apps connected once it was over.
    left: usize,
}

/// `serving` ended on `bus`.
fn the_end_said(serving: Serving, bus: &Bus) -> SessionEnd {
    the_end_said_beside(serving, bus, &mut Vec::<u8>::new())
}

/// [`the_end_said`], the debug detail written to `journal` as the
/// compositor's journal takes it.
fn the_end_said_beside(
    serving: Serving,
    bus: &Bus,
    journal: &mut dyn atomos_journal::Journal,
) -> SessionEnd {
    // The system's manager of the test's own, which names the test's
    // process -- and so its manager on `bus` -- the person's.
    let system = SystemManager::played("compositor-system");
    the_end_judged_by(serving, bus, &system, journal)
}

/// [`the_end_said_beside`], the person's manager anchored by `system`.
fn the_end_judged_by(
    mut serving: Serving,
    bus: &Bus,
    system: &SystemManager,
    journal: &mut dyn atomos_journal::Journal,
) -> SessionEnd {
    let mut said = Vec::new();
    let started = Instant::now();
    ending::end(
        &mut serving.session,
        &mut serving.event_loop,
        serving.listening,
        (
            Some(bus.address()),
            system.address(),
            &starting::Interlock::new(),
        ),
        |entry: &Entry<'_>| said.push(common::entry_named(entry)),
        journal,
    )
    .expect("the end");
    let took = started.elapsed();
    let ending = [
        COMPOSITOR_SESSION_ENDING.id,
        COMPOSITOR_SESSION_END_NOT_ASKED.id,
        COMPOSITOR_MANAGER_SILENT.id,
        COMPOSITOR_CLIENTS_LEFT_CONNECTED.id,
    ];
    let first = said
        .iter()
        .position(|(_, message, _)| ending.contains(message))
        .unwrap_or_else(|| panic!("nothing said of the graphical session: {said:?}"));
    SessionEnd {
        said: said.split_off(first),
        took,
        left: serving.session.app_count(),
    }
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
            (Priority::Info, COMPOSITOR_SESSION_ENDING.id, true),
            (Priority::Info, COMPOSITOR_CLIENTS_LEFT.id, false)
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

/// Requirement: decision 0256 -- the journal's limit is a line of the
/// source's, so the debug detail of a busy session, said at a line of its
/// own, never spends the share of the end's steps a person and a test
/// read. Technique: the end of a session with its debug detail on, whose
/// client its manager stops. Oracle: the client's end in the journal at
/// debug priority, and none among the lines `say` takes.
fn the_debug_detail_of_the_end_goes_to_the_journal_and_its_steps_through_say() {
    if !in_its_child("the_debug_detail_of_the_end_goes_to_the_journal_and_its_steps_through_say") {
        return;
    }
    let mut serving = a_display_server();
    serving
        .session
        .set_detail(atomos_journal::detail::Detail::Debug);
    serving.session.set_debug_detail(true);
    let socket = serving.socket.clone();
    let client = a_paired_client(&mut serving);
    let bus = Bus::start("compositor-ending");
    let asked = manager(&bus, socket, client);
    let mut journal = atomos_journal::Detailed {
        journal: atomos_journal::Recording::default(),
        detail: atomos_journal::detail::Detail::Debug,
    };
    let SessionEnd { said, .. } = the_end_said_beside(serving, &bus, &mut journal);
    first_asked(&asked);
    let entries = &journal.journal.entries;
    assert!(
        entries
            .iter()
            .any(|entry| entry.text == "a client ended its connection"),
        "{entries:?}"
    );
    assert!(
        entries.iter().all(|entry| entry.priority.word() == "debug"),
        "{entries:?}"
    );
    assert!(
        said.iter()
            .all(|(priority, _, _)| priority.word() != "debug"),
        "{said:?}"
    );
    assert!(
        said.iter()
            .any(|(_, message, line)| *message == COMPOSITOR_CLIENTS_LEFT.id
                && line.starts_with("its 1 client(s) left within ")),
        "{said:?}"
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
        (Priority::Notice, COMPOSITOR_CLIENTS_LEFT_CONNECTED.id),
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
        (Priority::Notice, COMPOSITOR_SESSION_END_NOT_ASKED.id),
        "{said:?}"
    );
    // The bus's word that nobody holds systemd's name, with its name.
    assert!(
        said[0].2.contains(
            "the person's service manager was not anchored: the session's bus named no holder \
             of systemd's name: the call was refused as \
             org.freedesktop.DBus.Error.NameHasNoOwner"
        ),
        "{said:?}"
    );
}

/// Verifies: REQ-PERM-98 (decision 0216, amended 2026-12-30). Technique:
/// decision table -- the holder of systemd's name on the session's bus is
/// the test's manager; the system's manager names as the person's main
/// process the test's own (the first test of this file), another process
/// (the test's parent), none (`MainPID` 0), or loads no
/// `user@<uid>.service`; a row a child process each, as every display
/// server of these tests is. Oracle: specification -- a holder PID 1 does
/// not name is asked nothing: the graphical session's stop is never sent
/// to it, and the end says it was not asked, with the anchoring's refusal.
fn a_holder_pid_1_does_not_name_is_not_asked_to_end_the_session(
    name: &str,
    (main, loaded): (u32, bool),
    word: &str,
) {
    if !in_its_child(name) {
        return;
    }
    let mut serving = a_display_server();
    let socket = serving.socket.clone();
    let client = a_paired_client(&mut serving);
    let bus = Bus::start("compositor-ending");
    let asked = manager(&bus, socket, client);
    let system = SystemManager::played("compositor-system");
    system.names(main);
    system.loads(loaded);
    let SessionEnd { said, .. } = the_end_judged_by(serving, &bus, &system, &mut Vec::new());
    assert!(asked.try_recv().is_err(), "the holder was asked: {word}");
    assert_eq!(
        (said[0].0, said[0].1),
        (Priority::Notice, COMPOSITOR_SESSION_END_NOT_ASKED.id),
        "{word}: {said:?}"
    );
    assert!(
        said[0]
            .2
            .contains("the person's service manager was not anchored: "),
        "{word}: {said:?}"
    );
}

/// The row of another process: the test's parent.
fn an_impostor_is_not_asked_to_end_the_session() {
    a_holder_pid_1_does_not_name_is_not_asked_to_end_the_session(
        "an_impostor_is_not_asked_to_end_the_session",
        (std::os::unix::process::parent_id(), true),
        "impostor",
    );
}

/// The row of no main process.
fn a_holder_while_the_manager_runs_no_process_is_not_asked_to_end_the_session() {
    a_holder_pid_1_does_not_name_is_not_asked_to_end_the_session(
        "a_holder_while_the_manager_runs_no_process_is_not_asked_to_end_the_session",
        (0, true),
        "manager-stopped",
    );
}

/// The row of no unit loaded.
fn a_holder_while_no_manager_is_loaded_is_not_asked_to_end_the_session() {
    a_holder_pid_1_does_not_name_is_not_asked_to_end_the_session(
        "a_holder_while_no_manager_is_loaded_is_not_asked_to_end_the_session",
        (std::process::id(), false),
        "manager-unloaded",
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
            (Priority::Info, COMPOSITOR_SESSION_ENDING.id),
            (Priority::Info, COMPOSITOR_CLIENTS_LEFT.id)
        ]
    );
    // The app alone counted.
    assert!(
        said[1].2.starts_with("its 1 client(s) left within ") && said[1].2.ends_with(" ms"),
        "{said:?}"
    );
    assert_eq!(left, 0, "the app left, the component still connected");
}
