// SPDX-License-Identifier: GPL-3.0-or-later

//! The dock's progress in a running session (roadmap M12.33; the owner,
//! 2026-12-20, Q4 and Q-629 b): two apps of the kit, each a process of its
//! own on the session bus, run work that writes, and the dock -- the
//! shell's own state, listening on that bus as the shell listens -- shows
//! each app's progress under its own icon, weighted by bytes, and takes it
//! away when the work ends and when the app's process ends; a process
//! outside every app's own unit sends updates for one of them, and the
//! dock's entry for that app does not change, whatever it shows then.
//!
//! The apps and the forgers are this program, started under another name
//! ([`PEER`]): an app is an application of the kit's, its work
//! `Scope::Write` operations of the kit's (`atomos_desktop_kit::operations`),
//! which tell the dock their progress as every app's do, driven by the
//! actions the test asks on the bus as a launcher asks them; a forger sends
//! one update for another app's entry, in the form the kit sends it. Where
//! each runs is told by process files of the test's own, by the process
//! number the bus's pidfd names: the apps in their own units of the
//! person's service manager, the forgers in a unit of the session's, as a
//! terminal's program or the host runs. A booted machine's real units are
//! the desktop's QEMU claim's (`desktop_session::a_desktop_app_s_progress_is_told_as_its_own_and_the_host_s_sets_nothing`,
//! roadmap M22.385).
//!
//! The session manager answers each app's inhibition holding nothing
//! (`Answer::Unheld`, GTK's answer where none could be held): the testkit's
//! fake keeps what a killed app held, which atomos's session manager lets
//! go as the app leaves the bus, and the dock, not the session's end, is
//! this test's subject.

use std::cell::RefCell;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_activation::Request;
use atomos_arguments::{Command, SUCCESS, USAGE};
use atomos_attribution::{Licence, Origin, Point, Upstream};
use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::operations::{Operation, Operations, Scope, launcher};
use atomos_desktop_kit::program::{self, Keyboard, Program};
use atomos_desktop_testkit::activation;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::session::{Answer, Services};
use atomos_desktop_testkit::wait::{self, until_telling};
use atomos_journal::{Priority, Recording};
use atomos_peer::UserUnit;
use atomos_shell::app_item::AppItem;
use atomos_shell::state::{Installed, State};
use atomos_shell_model::dock::App;
use atomos_testkit::run::Kept;
use atomos_testkit::timeout::Timeout;
use atomos_testkit::{executable, peers};

use crate::{said, state, test};

/// The name this program is started under to be an app or a forger.
pub(crate) const PEER: &str = "atomos-shell-dock-peer";

/// The action that starts an app's work: an operation that writes for
/// each `(done, total)` in bytes, its progress set so.
const BEGIN: &str = "begin";

/// The action that moves an app's work on: each operation's `(done,
/// total)`, in the order they were begun.
const ADVANCE: &str = "advance";

/// The action that ends an app's work: each operation finished.
const FINISH: &str = "finish";

/// The type of [`BEGIN`]'s and [`ADVANCE`]'s parameter.
const WORK: &str = "a(tt)";

/// The slice of the person's service manager its apps run in, each in a
/// unit of its own.
const APPS: &str = "app.slice";

/// The slice of the person's service manager its session's own units run
/// in: the host, a process of no app's.
const SESSION: &str = "session.slice";

/// The progress a forger sends where it shows one: no app's work stands
/// there in this test.
const FORGED: u8 = 99;

/// The program of the app the test calls the copier.
static COPIER: Program = peer_program(
    atomos_namespace::name!("DesktopShellTest", "Copier"),
    "Copier",
);

/// The program of the app the test calls the packer.
static PACKER: Program = peer_program(
    atomos_namespace::name!("DesktopShellTest", "Packer"),
    "Packer",
);

/// A program of the kit's for an app of this test's, `identifier`, named
/// `name`.
const fn peer_program(
    identifier: atomos_namespace::ReverseDomainName,
    name: &'static str,
) -> Program {
    Program {
        identifier,
        name,
        summary: "Writes for the dock's test",
        about: Label::new("_About"),
        domain: "atomos-shell-dock-test",
        stylesheet: "",
        licence: Licence::Gpl3OrLater,
        origin: Origin {
            upstream: Upstream {
                title: "atomos",
                point: Point::Release("1.0"),
                licence: Licence::Gpl3OrLater,
            },
            copyright: "Copyright The atomos Authors",
            authors: &["The atomos Authors"],
        },
        sources: &[],
        manual: "desktop/dock-test",
        preferences: None,
        close: program::CLOSE_WINDOW,
        keys: &[],
        keyboard: Keyboard::Application,
        command_line: &PEER_LINE,
    }
}

/// The root of the dock's test apps' command line: the program alone, with
/// `--help` and `--version`.
static PEER_ROOT: Command = Command {
    exits: &[&SUCCESS, &USAGE],
    ..Command::named("atomos-shell-dock-test", "an app of the dock's test")
};

/// The dock's test apps' command line.
static PEER_LINE: atomos_arguments::Program = atomos_arguments::Program {
    root: &PEER_ROOT,
    usage: USAGE.status,
    exits: &[&SUCCESS, &USAGE],
};

pub(crate) fn dock_progress_tests() -> Vec<Test> {
    vec![test(
        "dock_progress::each_app_s_progress_shows_under_its_own_icon_and_no_other_process_sets_it",
        each_app_s_progress_shows_under_its_own_icon_and_no_other_process_sets_it,
    )]
}

/// This program as [`PEER`]: an app, `app copier` or `app packer`, or a
/// forger, `forger <app identifier> shown|hidden`. It ends only as the
/// test ends it.
pub(crate) fn peer() -> ! {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["app", "copier"] => app(&COPIER),
        ["app", "packer"] => app(&PACKER),
        ["forger", app, shown] => forger(app, shown == "shown"),
        _ => panic!("{PEER}: no such peer: {arguments:?}"),
    }
}

/// `program`'s app: an application of the kit's, registered under its
/// identifier on the session bus, whose work the test begins, moves on and
/// ends by [`BEGIN`], [`ADVANCE`] and [`FINISH`]. Registered and not run,
/// as the kit's own tests hold their app: a launch reads the app's
/// settings first, and the work and the dock need none.
fn app(program: &'static Program) -> ! {
    let application = program::application(program, gio::ApplicationFlags::empty());
    let running: Rc<RefCell<Vec<Operation>>> = Rc::default();
    let work = |parameter: Option<&glib::Variant>| -> Vec<(u64, u64)> {
        parameter
            .and_then(glib::Variant::get)
            .unwrap_or_else(|| panic!("{PEER}: work is {WORK}"))
    };
    let begin = gio::ActionEntry::builder(BEGIN)
        .parameter_type(glib::VariantTy::new(WORK).ok())
        .activate({
            let running = Rc::clone(&running);
            move |application: &adw::Application, _, parameter| {
                let operations = Operations::of(application)
                    .unwrap_or_else(|| panic!("{PEER}: the kit's app has no operations"));
                for (done, total) in work(parameter) {
                    let operation = operations.start(program.name, Scope::Write);
                    operation.progress_in_bytes(done, total);
                    running.borrow_mut().push(operation);
                }
            }
        })
        .build();
    let advance = gio::ActionEntry::builder(ADVANCE)
        .parameter_type(glib::VariantTy::new(WORK).ok())
        .activate({
            let running = Rc::clone(&running);
            move |_: &adw::Application, _, parameter| {
                for (operation, (done, total)) in running.borrow().iter().zip(work(parameter)) {
                    operation.progress_in_bytes(done, total);
                }
            }
        })
        .build();
    let finish = gio::ActionEntry::builder(FINISH)
        .activate(move |_: &adw::Application, _, _| {
            for operation in running.borrow_mut().drain(..) {
                operation.finish();
            }
        })
        .build();
    application.add_action_entries([begin, advance, finish]);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{PEER}: {}", said(&error)));
    // Its actions are answered on its main loop, until the test ends it.
    glib::MainLoop::new(None, false).run();
    std::process::exit(0);
}

/// A forger: an update of `app`'s entry sent on the session bus, in the
/// form the kit sends it -- its progress at [`FORGED`] where `shown`, or
/// taken away -- from a process that is not `app`'s.
#[expect(
    clippy::print_stdout,
    reason = "the forger's word to the test that started it, on the pipe the test reads: no tool's output (CONTRIBUTING.md §6b)"
)]
fn forger(app: &str, shown: bool) -> ! {
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{PEER}: {}", said(&error)));
    let update = glib::Variant::tuple_from_iter([
        launcher::uri(app).to_variant(),
        launcher::properties(shown.then_some(FORGED)),
    ]);
    bus.emit_signal(
        None,
        "/",
        launcher::INTERFACE,
        launcher::SIGNAL,
        Some(&update),
    )
    .and_then(|()| bus.flush_sync(gio::Cancellable::NONE))
    .unwrap_or_else(|error| panic!("{PEER}: {}", said(&error)));
    // Its name on the bus said to the test, which seeks the dock's word on
    // this sender by it.
    let name = bus
        .unique_name()
        .unwrap_or_else(|| panic!("{PEER}: a connection with no name"));
    println!("{name}");
    // Kept on the bus until the test ends it: the dock asks who sent it
    // while it runs.
    glib::MainLoop::new(None, false).run();
    std::process::exit(0);
}

/// `peer` started with `arguments`, its process told by the files under
/// `processes` to run in `unit` of the person's service manager: written
/// before the dock reads them, which it does only on the test's main loop,
/// which turns only once this has returned.
fn peer_started(peer: &Path, arguments: &[&str], processes: &Path, unit: &UserUnit<'_>) -> Kept {
    let kept = Kept::started(peer, arguments).unwrap_or_else(|error| panic!("{}", said(&error)));
    let uid = atomos_syscall::process::getuid().as_raw();
    peers::placed(processes, kept.id(), &atomos_peer::group_of(uid, unit));
    kept
}

/// A peer that is an app: its program, its process, and the unique name
/// its application took the program's identifier with.
struct Running {
    /// Its program.
    program: &'static Program,
    /// Its process.
    peer: Kept,
    /// Its connection's unique name on the bus.
    owner: String,
}

impl Running {
    /// `program`'s app, started from `peer` as `which` in its own unit, of
    /// `unit`'s name, and waited for until it owns its identifier on the
    /// bus: an app is asked only once it has said it is there (§5d rule
    /// 44).
    fn started(
        program: &'static Program,
        which: &str,
        unit: &str,
        (peer, processes): (&Path, &Path),
    ) -> Self {
        let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let owner = Rc::new(RefCell::new(None::<String>));
        let watcher = gio::bus_watch_name_on_connection(
            &bus,
            program.identifier.word(),
            gio::BusNameWatcherFlags::NONE,
            {
                let owner = Rc::clone(&owner);
                move |_, _, named| {
                    owner.replace(Some(named.to_owned()));
                }
            },
            |_, _| {},
        );
        let peer = peer_started(
            peer,
            &["app", which],
            processes,
            &UserUnit {
                slice: APPS,
                name: unit,
            },
        );
        let took = wait::waited(Timeout::Start, || owner.borrow().is_some());
        gio::bus_unwatch_name(watcher);
        let owner = owner.take().unwrap_or_else(|| {
            panic!(
                "{} took no name on the bus ({took:?})",
                program.identifier.word()
            )
        });
        Self {
            program,
            peer,
            owner,
        }
    }

    /// The app asked its `action`, with `work` where it takes work, on the
    /// bus as a launcher asks it.
    fn asked(&self, action: &str, work: Option<&[(u64, u64)]>) {
        let parameter = work.map(|work| work.to_vec().to_variant());
        activation::ask(
            self.program.identifier.word(),
            Request::Action {
                name: action,
                parameter: parameter.as_ref(),
            },
            None,
        )
        .unwrap_or_else(|error| panic!("{action}: {}", said(&error)));
    }
}

/// The desktop identifier of `program`'s app.
fn desktop_id(program: &Program) -> String {
    format!("{}.desktop", program.identifier.word())
}

/// The progress the dock shows under each of `apps`' icons, in their order:
/// in whole percent, none where it shows none.
fn progress_shown(state: &State, apps: &[&Program]) -> Vec<Option<u8>> {
    let items: Vec<AppItem> = state
        .dock()
        .iter::<AppItem>()
        .filter_map(Result::ok)
        .collect();
    apps.iter()
        .map(|program| {
            let id = desktop_id(program);
            let item = items
                .iter()
                .find(|item| item.id() == id)
                .unwrap_or_else(|| panic!("no icon of {id} on the dock"));
            item.progress_visible()
                .then(|| launcher::percent(item.progress()))
        })
        .collect()
}

/// The dock shows `expected` under the copier's and the packer's icons,
/// waited for as the apps tell it.
fn showing(state: &State, what: &str, expected: [Option<u8>; 2]) {
    let apps = [&COPIER, &PACKER];
    until_telling(
        what,
        || progress_shown(state, &apps) == expected,
        || format!("the dock shows {:?}", progress_shown(state, &apps)),
    );
}

/// A forger, started from `peer` in a unit of the session's, sends an
/// update of `app`'s entry, `shown` or taken away; the dock refuses it as
/// no app's -- said to the journal with the forger's name on the bus,
/// which the forger says -- and still shows `expected`.
fn forged(
    state: &State,
    (peer, processes): (&Path, &Path),
    (app, shown_or_hidden): (&Program, &str),
    expected: [Option<u8>; 2],
) -> Kept {
    let mut forger = peer_started(
        peer,
        &["forger", app.identifier.word(), shown_or_hidden],
        processes,
        &UserUnit {
            slice: SESSION,
            name: "dock-forger.service",
        },
    );
    let pipe = forger
        .said()
        .unwrap_or_else(|| panic!("the forger's standard output was taken"));
    let lines = gio::DataInputStream::new(&gio_unix::InputStream::take_fd(OwnedFd::from(pipe)));
    let sender = wait::completed(
        "the forger's name on the bus",
        lines.read_line_utf8_future(glib::Priority::DEFAULT),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)))
    .unwrap_or_else(|| panic!("the forger ended before it said its name"));
    let refused = journal::awaited(Sought::Text(&format!(
        "a launcher entry's update from {sender} was refused: {sender} runs as no app, \
         and only an app sets its entry"
    )));
    assert_eq!(refused.priority, Priority::Notice);
    assert_eq!(
        progress_shown(state, &[&COPIER, &PACKER]),
        expected,
        "a forged update ({shown_or_hidden}) of {}'s entry changed the dock",
        app.identifier.word()
    );
    forger
}

/// The dock told `app`'s sender as the app, by its unit: said to the
/// journal at its first update, as what a machine's dock is read by.
fn told_as_its_app(app: &Running) {
    let told = journal::awaited(Sought::Text(&format!(
        "a launcher entry's sender {} runs as the app {}",
        app.owner,
        app.program.identifier.word()
    )));
    assert_eq!(told.priority, Priority::Info);
}

/// Verifies: M12.33, REQ-PERM-97, REQ-BUS-126, R23.5. Technique: state-transition --
/// each app's entry on the dock through no work, work running, work moved
/// on, work ended and the app's process ended, and a forged update in
/// each state of the copier's entry -- none, shown, and its app gone --
/// and of the packer's once its process ended after its work.
/// Oracle: specification -- the owner's Q4 and Q-629 b: an app's progress
/// is the bytes done of all its work shown under its own icon in whole
/// percent, the dock accepts an entry only from the app whose own unit
/// sends it, and an entry goes with its sender; the broker hands each
/// sender's pidfd, by which the dock tells the app.
fn each_app_s_progress_shows_under_its_own_icon_and_no_other_process_sets_it() {
    let services = Services::get().unwrap_or_else(|error| panic!("{}", said(&error)));
    services.forget();
    services.answer(Answer::Unheld);
    let _restored = Restored(&services);
    let (state, _) = state();
    let installed = |program: &Program| Installed {
        app: App {
            id: desktop_id(program),
            name: program.name.to_owned(),
        },
        icon: atomos_shell::app_item::icon_of(None),
    };
    state.set_apps(vec![installed(&COPIER), installed(&PACKER)]);
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let processes = directory.path().join("processes");
    state.set_processes(processes.clone());
    // The dock listens on the session bus as the shell does.
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut journal = Recording::default();
    atomos_shell::application::listen_on(&state, Ok(bus.clone()), &mut journal);
    assert_eq!(journal, Recording::default(), "a bus reached says nothing");
    bus.flush_sync(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    journal::passed_over();
    let peer = executable::linked(directory.path(), PEER);
    let at = (peer.as_path(), processes.as_path());
    // Each app in its own unit: the copier's, and an instance of the
    // packer's.
    let copier = Running::started(
        &COPIER,
        "copier",
        &format!("app-{}.service", COPIER.identifier.word()),
        at,
    );
    let packer = Running::started(
        &PACKER,
        "packer",
        &format!("app-{}@1.service", PACKER.identifier.word()),
        at,
    );
    // No work: nothing shown, and a forger's progress for the copier
    // shows none.
    showing(&state, "nothing shown", [None, None]);
    let mut forgers = vec![forged(&state, at, (&COPIER, "shown"), [None, None])];
    // The copier writes 100 and 300 bytes, 20 and none of them done: 20
    // of 400 bytes are 5 % -- where the mean of the two fractions would
    // say 10 %.
    copier.asked(BEGIN, Some(&[(20, 100), (0, 300)]));
    showing(&state, "the copier's work", [Some(5), None]);
    told_as_its_app(&copier);
    // The packer writes 1000 bytes, 250 done: 25 %, under its own icon.
    packer.asked(BEGIN, Some(&[(250, 1000)]));
    showing(&state, "both apps' work", [Some(5), Some(25)]);
    told_as_its_app(&packer);
    // A forger takes the copier's progress away, and it stays.
    forgers.push(forged(&state, at, (&COPIER, "hidden"), [Some(5), Some(25)]));
    // The copier's work moves on: 100 and 60 bytes done, 160 of 400 are
    // 40 % -- where the mean of the fractions would say 60 %.
    copier.asked(ADVANCE, Some(&[(100, 100), (60, 300)]));
    showing(&state, "the copier's work moved on", [Some(40), Some(25)]);
    // The copier's process ends mid-work, as by a crash: its progress goes
    // with it, and the packer's stays.
    let Running {
        peer: mut ended, ..
    } = copier;
    ended.stop();
    showing(
        &state,
        "the copier's progress gone with it",
        [None, Some(25)],
    );
    // A forger's progress for the gone copier shows none.
    forgers.push(forged(&state, at, (&COPIER, "shown"), [None, Some(25)]));
    // The packer's work ends: its progress goes.
    packer.asked(FINISH, None);
    showing(&state, "the packer's work ended", [None, None]);
    // Its process ends after: the broker hears the packer's connection
    // close before a forger started after the packer was reaped has even
    // connected, and tells the dock's one connection of the name's leaving
    // before the forger's update. That update, for the packer, shows
    // none, and its refusal awaited says the dock has heard both.
    let Running {
        peer: mut packer, ..
    } = packer;
    packer.stop();
    forgers.push(forged(&state, at, (&PACKER, "shown"), [None, None]));
    // Every peer ended by the test.
    for mut forger in forgers {
        forger.stop();
    }
}

/// The session manager answering as it does by default again once the test
/// ends, however it ends: forgotten on its drop, so that no later test of
/// the process finds it answering this test's way.
struct Restored<'a>(&'a Services);

impl Drop for Restored<'_> {
    fn drop(&mut self) {
        self.0.forget();
    }
}
