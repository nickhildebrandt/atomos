// SPDX-License-Identifier: GPL-3.0-or-later

//! A service manager of the test's own: a connection on a thread of the
//! test that holds systemd's name on the test's bus and answers as the
//! person's systemd does -- `GetUnit`, a unit's
//! properties one by one and whole, `Subscribe` and `StartTransientUnit`,
//! whose shell it starts as systemd would, on its terminal as the
//! controlling one (`setsid --ctty`), whose job's end it announces
//! (`JobRemoved`), and whose main process's end it announces too, as
//! systemd does (`PropertiesChanged` of the unit's `Service`: `MainPID` 0,
//! `ExecMainCode` and `ExecMainStatus`). It keeps every unit it was asked
//! to start for the test to read.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::os::unix::process::ExitStatusExt as _;
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_console_host::manager;
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{self, Argument, Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{
    ACCESS_DENIED, BUS, LIMITS_EXCEEDED, PROPERTIES, UNKNOWN_METHOD, UNKNOWN_OBJECT,
    UNKNOWN_PROPERTY,
};
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_testkit::timeout::Timeout;

/// systemd's names on the bus, as `org.freedesktop.systemd1(5)` gives them:
/// the test's own, held against the client's.
pub(crate) const SYSTEMD: &str = "org.freedesktop.systemd1";
const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const MANAGER: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.Manager");
const SERVICE: &str = "org.freedesktop.systemd1.Service";
const NO_SUCH_UNIT: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.NoSuchUnit");

/// Waits on `client` until the bus says that `name` is owned -- or, where
/// `owned` is false, that it is no longer -- within `within`: whether it
/// did. The bus's `NameOwnerChanged` of the name is listened to while it
/// waits, and the owner asked once besides, for a change before the
/// listening began; what else comes to `client` meanwhile is passed over.
pub(crate) fn owner_until(
    client: &mut Connection,
    name: &str,
    owned: bool,
    within: Duration,
) -> bool {
    let started = Instant::now();
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .sender("org.freedesktop.DBus")
        .and_then(|rule| rule.member("NameOwnerChanged"))
        .and_then(|rule| rule.argument(0, name))
        .expect("a rule");
    client.add_match(&rule, within).expect("listened");
    let mut now = client.name_owner(name, within).expect("asked").is_some();
    while now != owned {
        let Some(message) = client
            .receive(within.saturating_sub(started.elapsed()))
            .expect("received")
        else {
            break;
        };
        if message.kind() == Kind::Signal && message.argument(0) == Some(Argument::Text(name)) {
            now = message.argument(2) != Some(Argument::Text(""));
        }
    }
    client
        .remove_match(&rule, within)
        .expect("no longer listened");
    now == owned
}

/// A unit the manager has loaded.
#[derive(Debug, Clone, Default)]
pub(crate) struct Unit {
    /// Whether it is transient.
    pub(crate) transient: bool,
    /// Its unit file.
    pub(crate) fragment: String,
    /// Its drop-ins.
    pub(crate) drop_ins: Vec<String>,
    /// Its control group.
    pub(crate) group: String,
}

/// What the manager holds and was asked.
#[derive(Debug, Default)]
pub(crate) struct State {
    /// Its units, by name.
    pub(crate) units: BTreeMap<String, Unit>,
    /// Every transient unit it was asked to start: its name and its
    /// properties.
    pub(crate) started: Vec<(String, BTreeMap<String, Value>)>,
    /// How a start job ends: `done` where it is empty.
    pub(crate) result: String,
    /// How long it waits before it announces a job's end.
    pub(crate) delay: Duration,
    /// The shells it started, each with its unit.
    pub(crate) children: Vec<(String, Child)>,
    /// How the main process of each unit whose shell ended ended: the
    /// code and status `waitid(2)` says.
    pub(crate) ended: BTreeMap<String, (i32, i32)>,
    /// The unit the caller's process runs in, as the kernel's files the
    /// world writes say: `GetUnit` answers for it whatever the fault.
    pub(crate) caller: Option<String>,
    /// The main process every unit names (`MainPID`).
    pub(crate) main: u32,
    /// The error `GetUnit` answers with, where one is set.
    pub(crate) busy: Option<ReverseDomainName>,
    /// The process [`Fault::EndsCaller`] ends: a pidfd of it.
    pub(crate) ending: Option<std::os::fd::OwnedFd>,
    /// Where it departs from systemd's behaviour, if anywhere.
    pub(crate) fault: Fault,
    /// Told each time it answered a listing of its units
    /// (`ListUnitsByPatterns`), the last call of a service's start.
    pub(crate) listing: Option<mpsc::Sender<()>>,
}

/// The one way the manager departs from systemd's behaviour in a test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Fault {
    /// None: it behaves as systemd does.
    #[default]
    None,
    /// It says nothing of a main process's end.
    Quiet,
    /// It never announces a job's end.
    Silent,
    /// It leaves `Subscribe` unanswered.
    Deaf,
    /// It refuses `Subscribe`.
    Unsubscribing,
    /// It lets go of its name before it answers `Subscribe`, as a manager
    /// leaving the bus does: the answer comes, and nobody holds the name
    /// any more.
    Leaving,
    /// The next `GetUnit` ends the process [`State::ending`] names, a
    /// caller of a process of its own whose group was read, before it
    /// answers.
    EndsCaller,
    /// It says each change of a unit that is no shell's, again and again,
    /// as a busy session's manager does.
    Chatty,
    /// It says nothing of a main process's end, and refuses to say which
    /// unit a name is (`GetUnit`).
    Unreadable,
    /// It says nothing of a main process's end, and unloads the unit once
    /// its main process ended, as it collects a transient unit.
    Collected,
    /// It answers `GetAll` with nothing.
    Formless,
    /// It refuses to list its units (`ListUnitsByPatterns`).
    Unlisting,
    /// It says nothing of a main process's end, and answers the next
    /// `GetUnit` of a unit other than the caller's only after the service
    /// has given up on it ([`manager::PATIENCE`]); then it is
    /// [`Fault::Quiet`].
    Late,
}

/// The manager, answering until it is dropped.
pub(crate) struct Systemd {
    /// Set to have its thread end.
    pub(crate) stop: Arc<AtomicBool>,
    /// Its thread, until it is joined.
    pub(crate) thread: Option<JoinHandle<()>>,
    /// What it holds and was asked.
    pub(crate) state: Arc<Mutex<State>>,
}

impl Systemd {
    /// The manager on the bus at `address`, its name taken once this
    /// returns.
    pub(crate) fn start(address: &str, state: State) -> Self {
        let state = Arc::new(Mutex::new(state));
        let (stop, thread) = serving(address, &state);
        Self {
            stop,
            thread: Some(thread),
            state,
        }
    }
}

/// A connection to the bus at `address` holding systemd's name, answering
/// as `state` says on a thread until it is told to stop.
pub(crate) fn serving(
    address: &str,
    state: &Arc<Mutex<State>>,
) -> (Arc<AtomicBool>, JoinHandle<()>) {
    let mut connection =
        Connection::open(address, Timeout::Answer.duration()).expect("a connection");
    assert_eq!(
        connection
            .request_name(
                const { ReverseDomainName::standard(Standard::FreeDesktop, SYSTEMD) },
                4,
                Timeout::Answer.duration(),
            )
            .expect("the name"),
        1
    );
    let stop = Arc::new(AtomicBool::new(false));
    let thread = std::thread::spawn({
        let stop = Arc::clone(&stop);
        let state = Arc::clone(state);
        move || {
            // Ordering: Relaxed -- a stop flag that is only polled and publishes no data:
            // on seeing it the thread only ends; the state is shared under its mutex.
            while !stop.load(Ordering::Relaxed) {
                match connection.receive(Duration::from_millis(20)) {
                    Ok(Some(message)) if message.kind() == Kind::MethodCall => {
                        answer(&mut connection, &state, &message);
                    }
                    Ok(_) => {}
                    Err(_) => return,
                }
                for (name, code, status) in ended(&state) {
                    let _: Result<_, connection::Error> = connection
                        .send(&main_ended(&name, code, status), Timeout::Answer.duration());
                }
                if state.lock().expect("the state").fault == Fault::Chatty {
                    let _: Result<_, connection::Error> = connection.send(
                        &main_ended("unrelated.service", 1, 0),
                        Timeout::Answer.duration(),
                    );
                }
            }
        }
    });
    (stop, thread)
}

impl Drop for Systemd {
    fn drop(&mut self) {
        // Ordering: Relaxed -- a stop flag that publishes no data: the thread that polls it only
        // ends, and `join` below synchronises with it.
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        for (_, child) in &mut self.state.lock().expect("the state").children {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The object of the unit `name`, escaped as systemd's `bus_label_escape`
/// escapes it.
fn path_of(name: &str) -> String {
    let escaped: String = name
        .bytes()
        .enumerate()
        .map(|(at, byte)| {
            if byte.is_ascii_alphabetic() || (at > 0 && byte.is_ascii_digit()) {
                char::from(byte).to_string()
            } else {
                format!("_{byte:02x}")
            }
        })
        .collect();
    format!("{MANAGER_PATH}/unit/{escaped}")
}

/// The shells whose main process ended since this was last asked, each
/// unit's with its code and status, recorded; none of them where the
/// manager is quiet, and each unit unloaded where it collects them.
fn ended(state: &Mutex<State>) -> Vec<(String, i32, i32)> {
    let mut state = state.lock().expect("the state");
    let mut found = Vec::new();
    for (name, child) in &mut state.children {
        if let Ok(Some(status)) = child.try_wait() {
            let how = match (status.code(), status.signal()) {
                (Some(code), _) => (1, code),
                (None, Some(signal)) if status.core_dumped() => (3, signal),
                (None, Some(signal)) => (2, signal),
                (None, None) => continue,
            };
            found.push((name.clone(), how.0, how.1));
        }
    }
    let mut said = Vec::new();
    for (name, code, status) in found {
        if state.ended.insert(name.clone(), (code, status)).is_none() {
            said.push((name, code, status));
        }
    }
    if state.fault == Fault::Collected {
        for (name, _, _) in &said {
            state.units.remove(name);
        }
    }
    if state.fault == Fault::Quiet
        || state.fault == Fault::Unreadable
        || state.fault == Fault::Collected
        || state.fault == Fault::Late
    {
        Vec::new()
    } else {
        said
    }
}

/// The manager's word that the main process of the unit `name` ended, as
/// `code` and `status` say.
fn main_ended(name: &str, code: i32, status: i32) -> Message {
    let changed = Array::dictionary(
        Type::String,
        Type::Variant,
        vec![
            ("MainPID".into(), Value::Variant(Box::new(0_u32.into()))),
            ("ExecMainCode".into(), Value::Variant(Box::new(code.into()))),
            (
                "ExecMainStatus".into(),
                Value::Variant(Box::new(status.into())),
            ),
        ],
    )
    .expect("a{sv}");
    Message::signal(&path_of(name), PROPERTIES, "PropertiesChanged")
        .and_then(|signal| {
            signal.with_body(vec![
                SERVICE.into(),
                Value::Array(changed),
                Value::Array(Array::new(Type::String, Vec::new()).expect("as")),
            ])
        })
        .expect("a signal")
}

/// Answers `call`.
fn answer(connection: &mut Connection, state: &Mutex<State>, call: &Message) {
    let member = call.member().map_or_default(ToString::to_string);
    let body = call.body().expect("a body").to_vec();
    let mut later = None;
    let mut silent = false;
    let mut late = false;
    let answer = {
        let mut state = state.lock().expect("the state");
        if member == "Subscribe" && state.fault == Fault::Deaf {
            return;
        }
        if member == "Subscribe" && state.fault == Fault::Leaving {
            let release = Message::method_call(atomos_dbus::specified::BUS_PATH, "ReleaseName")
                .and_then(|call| call.with_interface(BUS))
                .and_then(|call| call.with_destination(BUS.word()))
                .and_then(|call| call.with_body(vec![SYSTEMD.into()]))
                .expect("a call");
            connection
                .call(&release, Timeout::Answer.duration())
                .expect("its name let go");
        }
        // The caller's own unit, which the service asks of before it opens
        // anything, is answered at once, as `Fault::Unreadable` answers it.
        if member == "GetUnit"
            && state.fault == Fault::Late
            && state.caller.as_deref() != body[0].string()
        {
            state.fault = Fault::Quiet;
            late = true;
        }
        match member.as_str() {
            "Subscribe" if state.fault == Fault::Unsubscribing => {
                Message::error(call, ACCESS_DENIED, "not subscribed")
            }
            "Subscribe" => Message::method_return(call),
            "GetUnit" => get_unit(call, &body, &mut state),
            "Get" => get(call, &body, &state),
            "GetAll" => get_all(call, &state),
            "ListUnitsByPatterns" => list_units(call, &state),
            "StartTransientUnit" => {
                let (answer, job) = start_transient_unit(call, &body, &mut state);
                later = Some(job);
                silent = state.fault == Fault::Silent;
                answer
            }
            _ => Message::error(call, UNKNOWN_METHOD, &member),
        }
    };
    if late {
        // Past the service's patience, by a margin the service's own
        // timer cannot miss.
        #[expect(
            clippy::disallowed_methods,
            reason = "test subject: answered late on purpose: past the service's patience, the test's subject"
        )]
        std::thread::sleep(manager::PATIENCE + manager::PATIENCE / 10);
    }
    let _ = connection.send(&answer.expect("an answer"), Timeout::Answer.duration());
    if member == "ListUnitsByPatterns"
        && let Some(listing) = &state.lock().expect("the state").listing
    {
        let _ = listing.send(());
    }
    let Some((name, result, delay)) = later.filter(|_| !silent) else {
        return;
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): the stand-in manager's job, ended the delay a test gives it after its start; the event would be the test's own word that the job ends, a channel the stand-in waits on"
    )]
    std::thread::sleep(delay);
    // Another job's end comes first, as the manager's other work ends
    // meanwhile.
    for (job, unit, result) in [
        (6_u32, "other.service", "done"),
        (7, name.as_str(), result.as_str()),
    ] {
        let removed = Message::signal(MANAGER_PATH, MANAGER, "JobRemoved")
            .and_then(|signal| {
                signal.with_body(vec![
                    job.into(),
                    Value::ObjectPath(
                        atomos_dbus::names::ObjectPath::read(&format!(
                            "/org/freedesktop/systemd1/job/{job}"
                        ))
                        .expect("a path"),
                    ),
                    unit.into(),
                    result.into(),
                ])
            })
            .expect("a signal");
        let _: Result<_, connection::Error> = connection.send(&removed, Timeout::Answer.duration());
    }
}

/// The answer to `GetUnit`: the unit's path where it is loaded.
fn get_unit(call: &Message, body: &[Value], state: &mut State) -> Result<Message, message::Error> {
    let name = body[0].string().expect("a name").to_owned();
    if state.fault == Fault::EndsCaller {
        state.fault = Fault::None;
        // Placed in its unit, and ended before the answer is read; once.
        let process = state.ending.take().expect("the process to end");
        atomos_syscall::process::pidfd_send_signal(
            &process,
            atomos_syscall_process::process::Signal::KILL,
        )
        .expect("the caller ended");
        assert!(
            atomos_testkit::peers::readable(&process, Timeout::Answer),
            "the caller ends"
        );
    }
    if let Some(error) = state.busy {
        return Message::error(call, error, "the manager is busy");
    }
    if state.fault == Fault::Unreadable && state.caller.as_ref() != Some(&name) {
        Message::error(call, LIMITS_EXCEEDED, "too many")
    } else if state.units.contains_key(&name) {
        Message::method_return(call).and_then(|answer| {
            answer.with_body(vec![Value::ObjectPath(
                atomos_dbus::names::ObjectPath::read(&path_of(&name)).expect("a path"),
            )])
        })
    } else {
        Message::error(call, NO_SUCH_UNIT, &format!("Unit {name} not loaded."))
    }
}

/// The answer to `ListUnitsByPatterns`: the units of the shells whose main
/// process has not ended, each as systemd lists a unit, `(ssssssouso)`,
/// its name first. The patterns are not read: every unit it started is a
/// shell's.
fn list_units(call: &Message, state: &State) -> Result<Message, message::Error> {
    if state.fault == Fault::Unlisting {
        return Message::error(call, ACCESS_DENIED, "not listed");
    }
    let listed = state
        .children
        .iter()
        .filter(|(name, _)| !state.ended.contains_key(name))
        .map(|(name, _)| {
            Value::Struct(vec![
                name.as_str().into(),
                "".into(),
                "loaded".into(),
                "active".into(),
                "running".into(),
                "".into(),
                Value::ObjectPath(
                    atomos_dbus::names::ObjectPath::read(&path_of(name)).expect("a path"),
                ),
                0_u32.into(),
                "".into(),
                Value::ObjectPath(atomos_dbus::names::ObjectPath::read("/").expect("a path")),
            ])
        })
        .collect();
    let element = Type::Struct(vec![
        Type::String,
        Type::String,
        Type::String,
        Type::String,
        Type::String,
        Type::String,
        Type::ObjectPath,
        Type::Uint32,
        Type::String,
        Type::ObjectPath,
    ]);
    Message::method_return(call).and_then(|answer| {
        answer.with_body(vec![Value::Array(
            Array::new(element, listed).expect("a(ssssssouso)"),
        )])
    })
}

/// The answer to `GetAll` of a unit's `Unit` interface: its name, whether
/// it is transient, its file and its drop-ins; nothing where the manager
/// is formless.
fn get_all(call: &Message, state: &State) -> Result<Message, message::Error> {
    if state.fault == Fault::Formless {
        return Message::method_return(call);
    }
    let path = call.path().expect("a path").to_string();
    let Some((name, unit)) = state.units.iter().find(|(name, _)| path_of(name) == path) else {
        return Message::error(call, UNKNOWN_OBJECT, &path);
    };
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
            ("Id".into(), Value::Variant(Box::new(name.as_str().into()))),
            (
                "LoadState".into(),
                Value::Variant(Box::new("loaded".into())),
            ),
            (
                "ActiveState".into(),
                Value::Variant(Box::new("active".into())),
            ),
            (
                "SubState".into(),
                Value::Variant(Box::new("running".into())),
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

/// The answer to `Get` of a unit's property.
fn get(call: &Message, body: &[Value], state: &State) -> Result<Message, message::Error> {
    let path = call.path().expect("a path").to_string();
    let unit = state
        .units
        .iter()
        .find(|(name, _)| path_of(name) == path)
        .map(|(_, unit)| unit.clone());
    let property = body[1].string().expect("a property").to_owned();
    let ended = state
        .units
        .keys()
        .find(|name| path_of(name) == path)
        .and_then(|name| state.ended.get(name))
        .copied();
    let main = if ended.is_some() { 0 } else { state.main };
    let (code, status) = ended.unwrap_or_default();
    let value: Option<Value> = unit.and_then(|unit| match property.as_str() {
        "Transient" => Some(unit.transient.into()),
        "FragmentPath" => Some(unit.fragment.into()),
        "ControlGroup" => Some(unit.group.into()),
        "MainPID" => Some(main.into()),
        "ExecMainCode" => Some(code.into()),
        "ExecMainStatus" => Some(status.into()),
        _ => None,
    });
    match value {
        Some(value) => Message::method_return(call)
            .and_then(|answer| answer.with_body(vec![Value::Variant(Box::new(value))])),
        None => Message::error(call, UNKNOWN_PROPERTY, &property),
    }
}

/// The answer to `StartTransientUnit`, the shell started where the job
/// succeeds, and the job's name, result and delay.
fn start_transient_unit(
    call: &Message,
    body: &[Value],
    state: &mut State,
) -> (Result<Message, message::Error>, (String, String, Duration)) {
    let name = body[0].string().expect("a name").to_owned();
    let properties: BTreeMap<String, Value> = body[2]
        .array()
        .expect("properties")
        .items()
        .iter()
        .map(|property| {
            let fields = property.fields().expect("(sv)");
            (
                fields[0].string().expect("a name").to_owned(),
                fields[1].variant().expect("a value").clone(),
            )
        })
        .collect();
    let result = if state.result.is_empty() {
        "done".to_owned()
    } else {
        state.result.clone()
    };
    if result == "done" {
        let child = started(&properties);
        state.children.push((name.clone(), child));
    }
    state.units.insert(
        name.clone(),
        Unit {
            transient: true,
            fragment: String::new(),
            drop_ins: Vec::new(),
            group: format!("/app.slice/{name}"),
        },
    );
    state.started.push((name.clone(), properties));
    let answer = Message::method_return(call).and_then(|answer| {
        answer.with_body(vec![Value::ObjectPath(
            atomos_dbus::names::ObjectPath::read("/org/freedesktop/systemd1/job/7")
                .expect("a path"),
        )])
    });
    (answer, (name, result, state.delay))
}

/// The person's service manager's own environment, which a unit's
/// processes start from: a German desktop session's language and formats,
/// as the session hands them to it.
const MANAGER_ENVIRONMENT: [(&str, &str); 4] = [
    ("LANG", "de_DE.UTF-8"),
    ("LANGUAGE", "de"),
    ("LC_TIME", "de_DE.UTF-8"),
    ("LC_MESSAGES", "de_DE.UTF-8"),
];

/// The shell a transient unit's properties ask for, started as systemd
/// starts it: on its terminal, which `setsid --ctty` makes its controlling
/// one in a session of its own, in its directory, with its environment --
/// the manager's ([`MANAGER_ENVIRONMENT`]), the unit's `Environment=` over
/// it, and its `UnsetEnvironment=` last (systemd.exec(5)).
fn started(properties: &BTreeMap<String, Value>) -> Child {
    let exec = properties["ExecStart"].array().expect("a(sasb)").items()[0]
        .fields()
        .expect("(sasb)")
        .to_vec();
    let program = exec[0].string().expect("a program").to_owned();
    let arguments: Vec<String> = exec[1]
        .array()
        .expect("as")
        .items()
        .iter()
        .map(|argument| argument.string().expect("an argument").to_owned())
        .collect();
    let terminal = properties["TTYPath"].string().expect("a terminal");
    let open = || {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(terminal)
            .expect("the terminal opens")
    };
    let directory = properties["WorkingDirectory"]
        .string()
        .expect("a directory");
    let directory = directory.strip_prefix('-').unwrap_or(directory);
    let mut command = atomos_testkit::run::command("setsid");
    command
        .arg("--ctty")
        .arg("--")
        .arg(&program)
        .args(&arguments[1..])
        .stdin(open())
        .stdout(open())
        .stderr(open());
    if directory != "~" {
        command.current_dir(directory);
    }
    command.envs(MANAGER_ENVIRONMENT);
    for variable in properties["Environment"].array().expect("as").items() {
        let (key, value) = variable
            .string()
            .expect("KEY=value")
            .split_once('=')
            .expect("KEY=value");
        command.env(key, value);
    }
    for variable in properties
        .get("UnsetEnvironment")
        .and_then(Value::array)
        .map_or(&[][..], Array::items)
    {
        command.env_remove(variable.string().expect("a name"));
    }
    command.spawn().expect("the shell starts")
}
