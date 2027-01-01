// SPDX-License-Identifier: GPL-3.0-or-later

//! The host's service as the tests run it: on the harness's session bus,
//! under the real service's name and interface, reading `Open`'s options
//! with the real service's reader (`atomos_console_host::shell`). In place
//! of a unit systemd starts, it starts `/bin/sh` itself, on a
//! pseudo-terminal opened as the service opens one, in a session of its
//! own with the terminal as its controlling one (`setsid --ctty`), with
//! an environment of the test's: `PS1` is `$ `, so that every picture
//! shows the same prompt. `Inspect` answers what the test sets; as a shell
//! ends, `Exited` says how.
//!
//! The same connection owns the person's service manager's name and
//! answers the two calls the app checks the service's owner with
//! (`GetUnitByPIDFD`, the `Unit` interface's `GetAll`): the unit the test
//! sets, at first the service's own as the image installs it. The system's
//! manager on the harness's system bus (atomos-testkit's
//! [`SystemManager`]) names the test's process -- this connection's -- the
//! person's manager, as the app anchors it; a test names another process
//! for a program of the person's that took systemd's name.

use std::fs::OpenOptions;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::{Arc, Mutex, OnceLock};

use atomos_console_host::inspect::Inspection;
use atomos_console_host::shell::Request;
use atomos_console_model::interface;
use atomos_console_model::status::Status;
use atomos_console_model::unit;
use atomos_dbus::connection::Connection;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::signature::Type;
use atomos_dbus::specified;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_systemd_client::unit::{ActiveState, LoadState, Unit};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::user_manager::SystemManager;

/// The person's service manager's name.
const SYSTEMD: &str = "org.freedesktop.systemd1";

/// The harness's system bus, where the system's manager of the test's own
/// answers: the one the Console's application and windows are handed, as
/// the program hands them the system bus at its fixed place -- so that no
/// test reaches the machine's (CONTRIBUTING §7).
pub(crate) fn system_bus() -> String {
    std::env::var("DBUS_SYSTEM_BUS_ADDRESS").expect("the harness's system bus")
}

/// The object of the unit the manager places the service in.
const UNIT_PATH: &str = "/org/freedesktop/systemd1/unit/atomos_2dconsole_2dhost_2eservice";

/// How long the service waits for a call before it looks for shells that
/// ended.
const POLL: std::time::Duration = std::time::Duration::from_millis(50);

/// The service's unit as the image installs it.
pub(crate) fn installed() -> Unit {
    Unit {
        id: unit::HOST.to_owned(),
        load_state: LoadState::Loaded,
        active_state: ActiveState::Active,
        sub_state: "running".to_owned(),
        transient: false,
        fragment: format!("/usr/lib/systemd/user/{}", unit::HOST),
        drop_ins: Vec::new(),
    }
}

/// What the service was asked, and what it answers.
#[derive(Debug)]
pub(crate) struct State {
    /// Every request, in order.
    pub(crate) opened: Vec<Request>,
    /// The status `Inspect` answers, its bits.
    pub(crate) status: u32,
    /// The commands `Inspect` answers as running beside the shell.
    pub(crate) running: Vec<String>,
    /// The error `Open` answers with, where one is set.
    pub(crate) refusal: Option<String>,
    /// The error `Inspect` answers with, where one is set.
    pub(crate) inspect_refusal: Option<String>,
    /// Where it departs from the real service's answers, if anywhere.
    pub(crate) fault: Fault,
    /// The unit the manager places the service's process in.
    pub(crate) unit: Unit,
    /// The unique name the service has on the bus now.
    pub(crate) owner: String,
    /// Where it is to end and start again, with another unique name: who
    /// is told once it has, and whether it then holds systemd's name too.
    restart: Option<(std::sync::mpsc::Sender<()>, bool)>,
    /// Whether it holds systemd's name, as the person's manager does.
    manager: bool,
    /// The shells started, each with its unit.
    children: Vec<(String, Child)>,
    /// The directory a shell starts in where none is asked.
    pub(crate) home: PathBuf,
    /// The home's directory, held while the state is.
    _directory: Option<tempfile::TempDir>,
}

/// The one way the service departs from the real one's answers in a test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Fault {
    /// None: it answers as the real service does.
    #[default]
    None,
    /// `Open` hands over a descriptor that is no terminal.
    NoTerminal,
    /// `Open` names a descriptor and hands over none.
    NoDescriptor,
    /// Both methods answer in a form not the interface's.
    Malformed,
    /// `Open` is answered only once its shell has ended, after `Exited`: a
    /// command that fails at once can end before its answer is read.
    AnswerAfterEnd,
}

/// The service: its state, shared with its thread, and the system's
/// manager.
#[derive(Debug, Clone)]
pub(crate) struct Host {
    state: Arc<Mutex<State>>,
    system: Arc<SystemManager>,
}

impl Host {
    /// The service of the process, started on the first call.
    pub(crate) fn get() -> &'static Self {
        static HOST: OnceLock<Host> = OnceLock::new();
        HOST.get_or_init(start)
    }

    /// The system's manager, which names the person's manager's process.
    pub(crate) fn system(&self) -> &SystemManager {
        &self.system
    }

    /// The service's state, locked.
    pub(crate) fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Ends the service and starts it again, under another unique name;
    /// the shells it started run on, and their ends are said by the new
    /// one, as a restarted service takes them up.
    pub(crate) fn restart(&self) {
        self.started_again(true);
    }

    /// Ends the service and starts it again holding its own name alone:
    /// nobody holds systemd's name until [`Host::reset`].
    pub(crate) fn unheld(&self) {
        self.started_again(false);
    }

    /// Ends the service and starts it again under another unique name,
    /// holding systemd's name too where `manager`.
    fn started_again(&self, manager: bool) {
        let (told, restarted) = std::sync::mpsc::channel();
        let before = {
            let mut state = self.state();
            state.restart = Some((told, manager));
            state.owner.clone()
        };
        restarted
            .recv_timeout(Timeout::Answer.duration())
            .unwrap_or_else(|error| {
                panic!(
                    "the service did not start again: {}",
                    atomos_error::said(&error)
                )
            });
        assert_ne!(self.state().owner, before, "the service kept its name");
    }

    /// Back to answering as at the start: nothing runs, nothing is
    /// refused, no shell is left, and systemd's name is held.
    pub(crate) fn reset(&self) {
        if !self.state().manager {
            self.started_again(true);
        }
        let mut state = self.state();
        state.opened.clear();
        state.status = 0;
        state.running.clear();
        state.refusal = None;
        state.inspect_refusal = None;
        state.fault = Fault::None;
        state.unit = installed();
        self.system.names(std::process::id());
        self.system.loads(true);
        for (_, mut child) in state.children.drain(..) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Starts the service's thread, and waits until it owns its name.
fn start() -> Host {
    let address = std::env::var("DBUS_SESSION_BUS_ADDRESS").expect("the harness's bus");
    let directory = tempfile::Builder::new()
        .prefix("console-home-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("the shells' home");
    let state = Arc::new(Mutex::new(State {
        opened: Vec::new(),
        status: 0,
        running: Vec::new(),
        refusal: None,
        inspect_refusal: None,
        fault: Fault::None,
        unit: installed(),
        owner: String::new(),
        restart: None,
        manager: true,
        children: Vec::new(),
        home: directory.path().to_path_buf(),
        _directory: Some(directory),
    }));
    let system = system_bus();
    let host = Host {
        state: state.clone(),
        system: Arc::new(SystemManager::at(&system)),
    };
    let (owned, named) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut connection = named_on(&address, &state, true);
        owned.send(()).expect("the test waits");
        while let Ok(received) = connection.receive(POLL) {
            let restart = std::mem::take(
                &mut state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .restart,
            );
            if let Some((told, manager)) = restart {
                drop(connection);
                connection = named_on(&address, &state, manager);
                let _ = told.send(());
                continue;
            }
            let answer = received
                .filter(|call| call.kind() == Kind::MethodCall)
                .map(|call| answer(&state, &call));
            for ended in ended(&state) {
                let _ = connection.send(&ended, Timeout::Answer.duration());
            }
            if let Some(answer) = answer {
                let _ = connection.send(&answer, Timeout::Answer.duration());
            }
        }
    });
    named
        .recv_timeout(Timeout::Answer.duration())
        .expect("the service started");
    host
}

/// A connection to the bus at `address` that owns the service's name and,
/// where `manager`, the manager's, its unique name kept in `state`; taken
/// once a service before it let them go.
fn named_on(address: &str, state: &Mutex<State>, manager: bool) -> Connection {
    let mut connection =
        Connection::open(address, Timeout::Answer.duration()).expect("the service's bus");
    let names = [
        interface::NAME,
        ReverseDomainName::standard(Standard::FreeDesktop, SYSTEMD),
    ];
    for name in names.into_iter().take(1 + usize::from(manager)) {
        // No flags: queued behind a service before it that has not let go
        // yet. 1 is DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER.
        if connection
            .request_name(name, 0, Timeout::Answer.duration())
            .expect("the name")
            != 1
        {
            acquired(&mut connection, name.word());
        }
    }
    let mut state = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    state.owner = connection.unique_name().to_string();
    state.manager = manager;
    drop(state);
    connection
}

/// Waits, on `connection` queued for `name`, for the bus's word that it
/// owns it now (`NameAcquired`), given when the owner before it lets go;
/// what else comes meanwhile is for no one.
fn acquired(connection: &mut Connection, name: &str) {
    let started = std::time::Instant::now();
    loop {
        let left = Timeout::Answer
            .duration()
            .checked_sub(started.elapsed())
            .unwrap_or_default();
        let Some(message) = connection.receive(left).expect("the bus") else {
            panic!(
                "{name} was not let go within {:?}",
                Timeout::Answer.duration()
            );
        };
        let acquired = message.kind() == Kind::Signal
            && message
                .member()
                .is_some_and(|member| *member == "NameAcquired")
            && message
                .body()
                .ok()
                .and_then(|body| body.first())
                .and_then(Value::string)
                == Some(name);
        if acquired {
            return;
        }
    }
}

/// `Exited` of each shell that has ended since the last look, which is
/// no longer watched.
fn ended(state: &Mutex<State>) -> Vec<Message> {
    let mut state = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut signals = Vec::new();
    state.children.retain_mut(|(unit, child)| {
        let Ok(Some(status)) = child.try_wait() else {
            return true;
        };
        // `waitid(2)`'s code, as the host forwards it: `CLD_EXITED`, or
        // `CLD_DUMPED` (3) and `CLD_KILLED` (2) for a signal's end.
        let (code, status) = match (status.code(), status.signal()) {
            (Some(code), _) => (interface::EXITED, code),
            (None, Some(signal)) if status.core_dumped() => (3, signal),
            (None, signal) => (2, signal.unwrap_or_default()),
        };
        signals.push(
            Message::signal(
                interface::PATH,
                interface::INTERFACE,
                interface::EXITED_SIGNAL,
            )
            .and_then(|signal| {
                signal.with_body(vec![unit.as_str().into(), code.into(), status.into()])
            })
            .expect("a signal"),
        );
        false
    });
    signals
}

/// The answer to `call`.
fn answer(state: &Mutex<State>, call: &Message) -> Message {
    let mut state = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let body = call.body().expect("a body").to_vec();
    let member = call.member().map_or_default(ToString::to_string);
    // The app asks the owner it checked, by its unique name: a call to
    // the service's name could reach whoever took it since.
    let by_name = call
        .destination()
        .is_some_and(|destination| *destination == interface::NAME.word());
    let answered = match member.as_str() {
        interface::PING => Message::method_return(call),
        interface::OPEN | interface::INSPECT if by_name => Message::error(
            call,
            specified::FAILED,
            "asked by the service's name, not by the owner checked",
        ),
        "GetUnitByPIDFD" => unit_by_pidfd(call),
        "GetAll" => described(call, &state.unit),
        interface::OPEN => {
            if let Some(refusal) = state.refusal.clone() {
                return Message::error(call, specified::FAILED, &refusal).expect("an error");
            }
            if state.fault == Fault::Malformed {
                return Message::method_return(call)
                    .and_then(|answer| answer.with_body(vec!["no terminal".into()]))
                    .expect("an answer");
            }
            let request = Request::read(body.first()).expect("options of the interface's form");
            let directory = request
                .directory
                .clone()
                .unwrap_or_else(|| state.home.clone());
            let terminal = atomos_syscall::pseudo_terminal::open().expect("a terminal");
            let mut child = shell(&terminal.path(), &directory, &request.command, &state.home);
            if state.fault == Fault::AnswerAfterEnd {
                // Its status is kept, and read below by the look that
                // sends `Exited`.
                let _ = child.wait();
            }
            let unit = format!("app-test-shell-{}.service", state.opened.len());
            state.children.push((unit.clone(), child));
            state.opened.push(request);
            let handed = if state.fault == Fault::NoTerminal {
                std::fs::File::open("/dev/null").expect("/dev/null").into()
            } else {
                terminal.controller
            };
            let handed = if state.fault == Fault::NoDescriptor {
                Vec::new()
            } else {
                vec![handed]
            };
            Message::method_return(call)
                .and_then(|answer| answer.with_body(vec![Value::UnixFd(0), unit.into()]))
                .map(|answer| answer.with_fds(handed))
        }
        interface::INSPECT => {
            if let Some(refusal) = state.inspect_refusal.clone() {
                return Message::error(call, specified::FAILED, &refusal).expect("an error");
            }
            if state.fault == Fault::Malformed {
                return Message::method_return(call)
                    .and_then(|answer| answer.with_body(vec!["no status".into()]))
                    .expect("an answer");
            }
            let inspection = Inspection {
                status: Status::from_bits(state.status),
                running: state.running.clone(),
            };
            let body = inspection.reply().expect("(uas)");
            Message::method_return(call).and_then(|answer| answer.with_body(body))
        }
        _ => Message::error(call, specified::UNKNOWN_METHOD, &member),
    };
    answered.expect("an answer")
}

/// The manager's answer to `GetUnitByPIDFD`: the service's unit, for a
/// descriptor of this process -- the service's, and the app's.
fn unit_by_pidfd(call: &Message) -> Result<Message, atomos_dbus::message::Error> {
    let [process] = call.fds() else {
        panic!(
            "GetUnitByPIDFD is handed one descriptor, not {}",
            call.fds().len()
        );
    };
    let information = std::fs::read_to_string(format!(
        "/proc/self/fdinfo/{}",
        std::os::fd::AsRawFd::as_raw_fd(process)
    ))
    .expect("the descriptor's information");
    assert!(
        information.contains(&format!("\nPid:\t{}\n", std::process::id())),
        "GetUnitByPIDFD is handed a pidfd of the service: {information}"
    );
    Message::method_return(call).and_then(|answer| {
        answer.with_body(vec![
            Value::ObjectPath(ObjectPath::read(UNIT_PATH).expect("a path")),
            unit::HOST.into(),
            Value::Array(Array::new(Type::Byte, Vec::new()).expect("ay")),
        ])
    })
}

/// The manager's answer to `GetAll` of the unit's `Unit` interface: `unit`.
fn described(call: &Message, unit: &Unit) -> Result<Message, atomos_dbus::message::Error> {
    assert_eq!(
        call.path().map(ToString::to_string).as_deref(),
        Some(UNIT_PATH)
    );
    let drop_ins = Array::new(
        Type::String,
        unit.drop_ins
            .iter()
            .map(|path| path.as_str().into())
            .collect(),
    )
    .expect("as");
    let properties = Array::dictionary(
        Type::String,
        Type::Variant,
        vec![
            (
                "Id".into(),
                Value::Variant(Box::new(unit.id.as_str().into())),
            ),
            (
                "LoadState".into(),
                Value::Variant(Box::new(unit.load_state.word().into())),
            ),
            (
                "ActiveState".into(),
                Value::Variant(Box::new(unit.active_state.word().into())),
            ),
            (
                "SubState".into(),
                Value::Variant(Box::new(unit.sub_state.as_str().into())),
            ),
            (
                "Transient".into(),
                Value::Variant(Box::new(unit.transient.into())),
            ),
            (
                "FragmentPath".into(),
                Value::Variant(Box::new(unit.fragment.as_str().into())),
            ),
            (
                "DropInPaths".into(),
                Value::Variant(Box::new(Value::Array(drop_ins))),
            ),
        ],
    )
    .expect("a{sv}");
    Message::method_return(call).and_then(|answer| answer.with_body(vec![Value::Array(properties)]))
}

/// A shell, or `command`, on `terminal`, in `directory`.
fn shell(terminal: &Path, directory: &Path, command: &[String], home: &Path) -> Child {
    let open = || {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(terminal)
            .expect("the terminal opens")
    };
    let program: Vec<String> = if command.is_empty() {
        vec!["/bin/sh".to_owned()]
    } else {
        command.to_vec()
    };
    atomos_testkit::run::cleared("setsid")
        .arg("--ctty")
        .arg("--")
        .args(&program)
        .current_dir(directory)
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("TERM", "xterm-256color")
        .env("PS1", "$ ")
        .env("LANG", "C.UTF-8")
        .stdin(open())
        .stdout(open())
        .stderr(open())
        .spawn()
        .expect("the shell starts")
}
