// SPDX-License-Identifier: Apache-2.0

//! `service-manager QUESTION`: systemd's manager asked
//! through atomos's one client of it (`atomos-systemd-client`) on the
//! system bus, its answers written a line each, `Name=value`, as `systemctl
//! show` writes the same properties, so that a QEMU test holds every
//! reading to what systemd's own tools read on the same machine.
//!
//! - `unit NAME`: the unit's object as `GetUnit` answers it beside the
//!   one the client escapes itself (`Object=`, `Escaped=`), the Unit
//!   interface's properties (`GetAll`), and a service's or a timer's own --
//!   a timer's times in microseconds, as the bus carries them;
//! - `list STATE PATTERN`: `ListUnitsByPatterns`, a unit's name a line;
//! - `start NAME`: `StartUnit`, its job waited for to its end (`Job=`);
//! - `freeze NAME`, `thaw NAME`: `FreezeUnit`, `ThawUnit`, and the
//!   unit's freezer state after (`FreezerState=`);
//! - `unit-of PID`: `GetUnitByPIDFD` of the process's pidfd (`Id=`,
//!   `InvocationID=`, `Object=`).
//!
//! A refusal of the manager's is said by its type first --
//! `access-denied:`, `authorisation-required:`, `no-such-unit:` -- and the
//! program fails.

use std::collections::VecDeque;
use std::fmt::Display;
use std::time::Duration;

use atomos_arguments::{Invocation, Unreadable};
use atomos_dbus::connection::{self, Connection};
use atomos_syscall::process::{PidfdFlags, pidfd_open};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;
use atomos_systemd_client::manager::{self, Mode};
use atomos_systemd_client::unit::{self, ActiveState, UnitPath};
use atomos_systemd_client::{Error, Property, service, timer};
use atomos_testd::values::{ProcessId, State};

/// How long each call, and a job's end, may take: a unit whose program
/// sleeps has started at its exec; thirty seconds hold a machine under
/// load.
const PATIENCE: Duration = Duration::from_secs(30);

/// Why a question was not answered.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Failed {
    /// The system bus could not be reached.
    #[error("the system bus could not be reached")]
    Bus(#[source] connection::Error),
    /// The manager refused, or could not be asked.
    #[error("systemd's manager did not answer")]
    Manager(#[from] Error),
    /// A start job's end was not said in time.
    #[error("the start job's end was not said within {0:?}")]
    Unended(Duration),
    /// A start job ended otherwise than `done`.
    #[error("the start job ended as {0}")]
    Job(String),
    /// The process could not be opened.
    #[error("process {0} could not be opened")]
    Process(i32, #[source] Errno),
}

impl Failed {
    /// The type of the manager's refusal, said first: what a test reads
    /// from a run of an unprivileged caller.
    fn kind(&self) -> &'static str {
        match self {
            Self::Manager(Error::AccessDenied { .. }) => "access-denied: ",
            Self::Manager(Error::AuthorisationRequired { .. }) => "authorisation-required: ",
            Self::Manager(Error::NoSuchUnit { .. }) => "no-such-unit: ",
            _ => "",
        }
    }
}

/// A question the command line asks.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Question {
    /// A unit's object and properties.
    Unit(String),
    /// The units in a state whose name matches a pattern.
    List(ActiveState, String),
    /// A unit started.
    Start(String),
    /// A unit frozen.
    Freeze(String),
    /// A unit thawed.
    Thaw(String),
    /// The unit a process runs in.
    UnitOf(Pid),
}

impl Question {
    /// The question the command `named` beneath `service-manager` asks,
    /// with what `invocation` gives it.
    ///
    /// # Errors
    ///
    /// A command the tree does not have, or a value of a type the tree does
    /// not read it as.
    pub(crate) fn of(named: &str, invocation: &Invocation) -> Result<Self, Unreadable> {
        use crate::program::one;

        Ok(match named {
            "unit" => Self::Unit(one(invocation, 0)?),
            "list" => {
                let State(state) = one(invocation, 0)?;
                Self::List(state, one(invocation, 1)?)
            }
            "start" => Self::Start(one(invocation, 0)?),
            "freeze" => Self::Freeze(one(invocation, 0)?),
            "thaw" => Self::Thaw(one(invocation, 0)?),
            "unit-of" => {
                let ProcessId(process) = one(invocation, 0)?;
                Self::UnitOf(process)
            }
            _ => return Err(Unreadable::because("no question of the manager's")),
        })
    }
}

/// `service-manager`, run against the bus at `address`: the answer on
/// standard output, or why there is none, the refusal's type first.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn asked(address: &str, question: &Question) -> Result<(), String> {
    let lines = answered(address, question)
        .map_err(|failed| format!("{}{}", failed.kind(), atomos_error::said(&failed)))?;
    for line in lines {
        println!("{line}");
    }
    Ok(())
}

/// The lines that answer `question`, asked of the manager on the bus at
/// `address`.
fn answered(address: &str, question: &Question) -> Result<Vec<String>, Failed> {
    let mut bus = Connection::open(address, PATIENCE).map_err(Failed::Bus)?;
    match question {
        Question::Unit(name) => described(&mut bus, name),
        Question::List(state, pattern) => Ok(manager::units_by_patterns(&[*state], &[pattern])?
            .on(&mut bus, PATIENCE)?
            .into_iter()
            .map(|listed| listed.name)
            .collect()),
        Question::Start(name) => started(&mut bus, name),
        Question::Freeze(name) => {
            manager::freeze_unit(name)?.on(&mut bus, PATIENCE)?;
            Ok(vec![freezer(&mut bus, name)?])
        }
        Question::Thaw(name) => {
            manager::thaw_unit(name)?.on(&mut bus, PATIENCE)?;
            Ok(vec![freezer(&mut bus, name)?])
        }
        Question::UnitOf(process) => {
            let process = *process;
            let pidfd = pidfd_open(process, PidfdFlags::empty())
                .map_err(|errno| Failed::Process(process.as_raw_nonzero().get(), errno))?;
            let placed = manager::unit_of_process(pidfd)?.on(&mut bus, PATIENCE)?;
            Ok(vec![
                format!("Id={}", placed.id),
                format!("InvocationID={}", hex::encode(&placed.invocation)),
                format!("Object={}", placed.path),
            ])
        }
    }
}

/// The unit `name`'s object and properties, and a service's or a timer's
/// own.
fn described(bus: &mut Connection, name: &str) -> Result<Vec<String>, Failed> {
    let path = manager::unit(name)?.on(bus, PATIENCE)?;
    let unit = unit::described(&path)?.on(bus, PATIENCE)?;
    let mut lines = vec![
        format!("Object={path}"),
        format!("Escaped={}", UnitPath::of(name)),
        format!("Id={}", unit.id),
        format!("LoadState={}", unit.load_state.word()),
        format!("ActiveState={}", unit.active_state.word()),
        format!("SubState={}", unit.sub_state),
        format!("Transient={}", if unit.transient { "yes" } else { "no" }),
        format!("FragmentPath={}", unit.fragment),
        format!("DropInPaths={}", unit.drop_ins.join(" ")),
    ];
    // A unit's type is its name's suffix, which systemd spells in lower
    // case alone (systemd.unit(5)).
    match name.rsplit_once('.').map(|(_, kind)| kind) {
        Some("service") => {
            lines.push(shown(bus, &path, &service::MAIN_PID)?);
            lines.push(shown(bus, &path, &service::CONTROL_GROUP)?);
            lines.push(shown(bus, &path, &service::RESULT)?);
        }
        Some("timer") => {
            lines.push(shown(bus, &path, &timer::NEXT_ELAPSE_REALTIME)?);
            lines.push(shown(bus, &path, &timer::LAST_TRIGGER)?);
            lines.push(shown(bus, &path, &timer::RESULT)?);
        }
        _ => {}
    }
    Ok(lines)
}

/// `property` of the unit at `path`, `Name=value`.
fn shown<T: Display>(
    bus: &mut Connection,
    path: &UnitPath,
    property: &Property<T>,
) -> Result<String, Failed> {
    let value = property.of(path)?.on(bus, PATIENCE)?;
    Ok(format!("{}={value}", property.name()))
}

/// The unit `name` started, and its start job waited for to its end.
fn started(bus: &mut Connection, name: &str) -> Result<Vec<String>, Failed> {
    let removed = start_ended(bus, name, PATIENCE)?;
    if !removed.done() {
        return Err(Failed::Job(removed.result));
    }
    Ok(vec![format!("Job={}", removed.result)])
}

/// The unit `name` started on the manager on `bus` and its job's end,
/// as `JobRemoved` says it, waited for within `patience`: subscribed and
/// matched before `StartUnit`, so that an end that comes at once is not
/// missed, and the end taken from the manager's own name alone.
fn start_ended(
    bus: &mut Connection,
    name: &str,
    patience: Duration,
) -> Result<manager::JobRemoved, Failed> {
    bus.add_match(&manager::jobs_removed()?, PATIENCE)
        .map_err(Failed::Bus)?;
    manager::subscribe()?.on(bus, PATIENCE)?;
    let owner = manager::owner()?.on(bus, PATIENCE)?.to_string();
    let job = manager::start_unit(name, Mode::Replace)?.on(bus, PATIENCE)?;
    manager::ended(bus, &job, &owner, patience, &mut VecDeque::new())?
        .ok_or(Failed::Unended(patience))
}

/// How a service's run ended: its job's end, as `JobRemoved` says it, and
/// the service's own word on its run after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Run {
    /// How its job ended: `done`, `failed`, `canceled`, ...
    pub(crate) job: String,
    /// The service's `Result`: `success`, `exit-code`, `start-limit-hit`,
    /// ...
    pub(crate) result: String,
    /// The status its main process last ended with (`ExecMainStatus`).
    pub(crate) status: i32,
}

impl Run {
    /// Whether it ran to its end and ended well: its job `done` and its
    /// result `success`.
    pub(crate) fn succeeded(&self) -> bool {
        self.job == "done" && self.result == "success"
    }
}

/// The service `name` run on the manager on the bus at `address`, as
/// systemd runs jobs: `StartUnit`, which joins a start job of the unit that
/// is queued or running rather than starting it a second time; its job's
/// end waited for within `patience` (`JobRemoved`); and the service's
/// `Result` and `ExecMainStatus` read after it.
pub(crate) fn run(address: &str, name: &str, patience: Duration) -> Result<Run, Failed> {
    let mut bus = Connection::open(address, PATIENCE).map_err(Failed::Bus)?;
    let removed = start_ended(&mut bus, name, patience)?;
    let path = manager::unit(name)?.on(&mut bus, PATIENCE)?;
    Ok(Run {
        job: removed.result,
        result: service::RESULT.of(&path)?.on(&mut bus, PATIENCE)?,
        status: service::EXEC_MAIN_STATUS
            .of(&path)?
            .on(&mut bus, PATIENCE)?,
    })
}

/// The unit `name`'s freezer state, `FreezerState=`.
fn freezer(bus: &mut Connection, name: &str) -> Result<String, Failed> {
    let path = manager::unit(name)?.on(bus, PATIENCE)?;
    shown(bus, &path, &unit::FREEZER_STATE)
}

#[cfg(test)]
mod tests {
    use atomos_dbus::message::{Kind, Message};
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};
    use atomos_namespace::{ReverseDomainName, Standard};
    use atomos_syscall_process::process::Pid;
    use atomos_systemd_client::unit::{ActiveState, UnitPath};
    use atomos_testd::command_line::COMMAND_LINE;
    use atomos_testkit::bus::{Bus, Configuration};
    use atomos_testkit::timeout::Timeout;

    use super::{Failed, Question, answered, asked};

    /// The manager's name, as the specification gives it: the test's own
    /// oracle, not the client's.
    const SYSTEMD: &str = "org.freedesktop.systemd1";

    /// The job the played manager queues.
    const JOB: &str = "/org/freedesktop/systemd1/job/7";

    /// The question `words` after `service-manager` ask, read by the
    /// tree.
    fn arguments(words: &[&str]) -> Question {
        let mut line = vec!["service-manager"];
        line.extend(words);
        let invocation = atomos_testkit::command_line::started(&COMMAND_LINE, &line)
            .unwrap_or_else(|why| panic!("{why}"));
        Question::of(invocation.command().name, &invocation).expect("a question")
    }

    /// A property's value, as `Get` answers it.
    fn variant(value: Value) -> Value {
        Value::Variant(Box::new(value))
    }

    /// The Unit interface's properties of `id`, as `GetAll` answers them.
    fn unit_properties(id: &str) -> Value {
        let drop_ins = Array::new(
            Type::String,
            vec!["/run/systemd/system/a.service.d/b.conf".into()],
        )
        .expect("strings");
        Value::Array(Array::variant_dictionary([
            ("Id".to_owned(), id.into()),
            ("LoadState".to_owned(), "loaded".into()),
            ("ActiveState".to_owned(), "active".into()),
            ("SubState".to_owned(), "running".into()),
            ("Transient".to_owned(), Value::Boolean(false)),
            (
                "FragmentPath".to_owned(),
                "/usr/lib/systemd/system/a".into(),
            ),
            ("DropInPaths".to_owned(), Value::Array(drop_ins)),
        ]))
    }

    /// The timer `a.timer`, listed as `ListUnitsByPatterns` lists a unit,
    /// `(ssssssouso)`.
    fn listed() -> Value {
        let path = |text: &str| Value::ObjectPath(ObjectPath::read(text).expect("a path"));
        let unit = Value::Struct(vec![
            "a.timer".into(),
            "A timer".into(),
            "loaded".into(),
            "active".into(),
            "waiting".into(),
            "".into(),
            path(UnitPath::of("a.timer").as_ref()),
            Value::Uint32(0),
            "".into(),
            path("/"),
        ]);
        Value::Array(Array::new(unit.type_of(), vec![unit]).expect("units"))
    }

    /// What the played manager answers `call`, and the signal it sends
    /// after, by the call's member and first argument.
    fn answer_of(call: &Message, sender: &str) -> (Message, Option<Message>) {
        let member = call.member().map_or_default(ToString::to_string);
        let body = call.body().unwrap_or_default();
        let first = body.first().and_then(Value::string).unwrap_or_default();
        let reply = |values: Vec<Value>| {
            Message::method_return(call)
                .and_then(|reply| reply.with_body(values))
                .expect("an answer")
        };
        let path = |text: &str| Value::ObjectPath(ObjectPath::read(text).expect("a path"));
        let refused = |name: &'static str| {
            Message::error(
                call,
                ReverseDomainName::standard(Standard::FreeDesktop, name),
                "refused by the test",
            )
            .expect("an error")
        };
        let answer = match (member.as_str(), first) {
            ("GetUnit", "absent.service") => refused("org.freedesktop.systemd1.NoSuchUnit"),
            ("GetUnit", name) => reply(vec![path(UnitPath::of(name).as_ref())]),
            ("GetUnitByPIDFD", _) => reply(vec![
                path(UnitPath::of("a.service").as_ref()),
                "a.service".into(),
                Value::Array(Array::of_bytes(&[0xab; 16])),
            ]),
            ("GetAll", _) => reply(vec![unit_properties(
                &UnitPath::read(call.path().map_or_default(ToString::to_string).as_str())
                    .and_then(|path| path.name())
                    .unwrap_or_default(),
            )]),
            ("Get", _) => {
                let property = body.get(1).and_then(Value::string).unwrap_or_default();
                let failing = call
                    .path()
                    .is_some_and(|path| *path == *UnitPath::of("failing.service").as_ref());
                reply(vec![variant(match property {
                    "MainPID" => Value::Uint32(41),
                    "ExecMainStatus" => Value::Int32(i32::from(failing)),
                    "Result" if failing => "exit-code".into(),
                    "ControlGroup" => "/system.slice/a.service".into(),
                    "NextElapseUSecRealtime" => Value::Uint64(1_798_091_772_141_355),
                    "LastTriggerUSec" => Value::Uint64(0),
                    "FreezerState" => "frozen".into(),
                    _ => "success".into(),
                })])
            }
            ("ListUnitsByPatterns", _) => reply(vec![listed()]),
            ("StartUnit", "denied.service") => refused("org.freedesktop.DBus.Error.AccessDenied"),
            ("StartUnit", "asking.service") => {
                refused("org.freedesktop.DBus.Error.InteractiveAuthorizationRequired")
            }
            ("StartUnit", _) => reply(vec![path(JOB)]),
            // FreezeUnit, ThawUnit and Subscribe, which answer nothing.
            _ => reply(Vec::new()),
        };
        let removed = (member == "StartUnit" && answer.kind() == Kind::MethodReturn).then(|| {
            Message::signal(
                "/org/freedesktop/systemd1",
                ReverseDomainName::standard(
                    Standard::FreeDesktop,
                    "org.freedesktop.systemd1.Manager",
                ),
                "JobRemoved",
            )
            .and_then(|signal| signal.with_sender(sender))
            .and_then(|signal| {
                signal.with_body(vec![
                    Value::Uint32(7),
                    path(JOB),
                    first.into(),
                    (if first == "failing.service" {
                        "failed"
                    } else {
                        "done"
                    })
                    .into(),
                ])
            })
            .expect("a signal")
        });
        (answer, removed)
    }

    /// systemd's manager played on a system bus of the test's own, which
    /// it alone may own the manager's name on; the bus, gone with the test.
    fn played() -> Bus {
        let bus = Bus::configured("testd-manager", Configuration::system().owning(SYSTEMD));
        let patience = Timeout::Answer.duration();
        let mut manager = bus.connect();
        assert_eq!(
            manager
                .request_name(
                    const { ReverseDomainName::standard(Standard::FreeDesktop, SYSTEMD) },
                    4,
                    patience
                )
                .expect("the name"),
            1
        );
        let sender = manager.unique_name().to_string();
        std::thread::spawn(move || {
            while let Ok(received) = manager.receive(patience) {
                let Some(call) = received.filter(|call| call.kind() == Kind::MethodCall) else {
                    continue;
                };
                let (answer, after) = answer_of(&call, &sender);
                let _ = manager.send(&answer, patience);
                if let Some(signal) = after {
                    let _ = manager.send(&signal, patience);
                }
            }
        });
        bus
    }

    #[test]
    fn each_question_is_read_from_its_words_and_no_other() {
        let pid = Pid::from_raw(i32::MAX).expect("a process");
        for (words, read) in [
            (
                &["unit", "a.service"][..],
                Question::Unit("a.service".to_owned()),
            ),
            (
                &["list", "active", "*.timer"],
                Question::List(ActiveState::Active, "*.timer".to_owned()),
            ),
            (
                &["start", "a.service"],
                Question::Start("a.service".to_owned()),
            ),
            (
                &["freeze", "a.service"],
                Question::Freeze("a.service".to_owned()),
            ),
            (
                &["thaw", "a.service"],
                Question::Thaw("a.service".to_owned()),
            ),
            (&["unit-of", "2147483647"], Question::UnitOf(pid)),
        ] {
            assert_eq!(arguments(words), read, "{words:?}");
        }
        for (word, why) in [("0", "no process"), ("2147483648", "no process")] {
            assert_eq!(
                <super::ProcessId as atomos_arguments::FromArgument>::from_argument(
                    std::ffi::OsStr::new(word)
                ),
                Err(atomos_arguments::Unreadable::because(why)),
                "{word}"
            );
        }
        let invocation = atomos_testkit::command_line::started(
            &COMMAND_LINE,
            &["service-manager", "unit", "a.service"],
        )
        .unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(
            Question::of("stop", &invocation),
            Err(atomos_arguments::Unreadable::because(
                "no question of the manager's"
            ))
        );
    }

    #[test]
    fn a_unit_is_described_with_its_service_s_or_timer_s_own_properties() {
        let bus = played();
        let service =
            answered(bus.address(), &arguments(&["unit", "a.service"])).expect("answered");
        let object = UnitPath::of("a.service").to_string();
        assert_eq!(
            service,
            [
                format!("Object={object}"),
                format!("Escaped={object}"),
                "Id=a.service".to_owned(),
                "LoadState=loaded".to_owned(),
                "ActiveState=active".to_owned(),
                "SubState=running".to_owned(),
                "Transient=no".to_owned(),
                "FragmentPath=/usr/lib/systemd/system/a".to_owned(),
                "DropInPaths=/run/systemd/system/a.service.d/b.conf".to_owned(),
                "MainPID=41".to_owned(),
                "ControlGroup=/system.slice/a.service".to_owned(),
                "Result=success".to_owned(),
            ]
        );
        let timer = answered(bus.address(), &arguments(&["unit", "a.timer"])).expect("answered");
        assert_eq!(
            timer[8..],
            [
                "DropInPaths=/run/systemd/system/a.service.d/b.conf".to_owned(),
                "NextElapseUSecRealtime=1798091772141355".to_owned(),
                "LastTriggerUSec=0".to_owned(),
                "Result=success".to_owned(),
            ]
        );
        let scope = answered(bus.address(), &arguments(&["unit", "init.scope"])).expect("answered");
        assert_eq!(scope.len(), 9, "{scope:?}");
        assert_eq!(
            answered(bus.address(), &arguments(&["list", "active", "*.timer"])).expect("answered"),
            ["a.timer"]
        );
    }

    #[test]
    fn a_start_waits_for_its_job_and_a_freeze_and_a_thaw_say_the_freezer_s_state() {
        let bus = played();
        assert_eq!(
            answered(bus.address(), &arguments(&["start", "a.service"])).expect("started"),
            ["Job=done"]
        );
        assert!(matches!(
            answered(bus.address(), &arguments(&["start", "failing.service"])),
            Err(Failed::Job(result)) if result == "failed"
        ));
        for asked in ["freeze", "thaw"] {
            assert_eq!(
                answered(bus.address(), &arguments(&[asked, "a.service"])).expect("answered"),
                ["FreezerState=frozen"]
            );
        }
        let placed = answered(
            bus.address(),
            &arguments(&["unit-of", &std::process::id().to_string()]),
        )
        .expect("answered");
        assert_eq!(
            placed,
            [
                "Id=a.service".to_owned(),
                format!("InvocationID={}", "ab".repeat(16)),
                format!("Object={}", UnitPath::of("a.service")),
            ]
        );
    }

    /// Verifies: REQ-TEST-860. Technique: partition. Oracle: specification.
    /// A run that ended well, one that failed, a start refused: systemd's
    /// job model, the job's end as `JobRemoved` says it, the service's `Result` and
    /// `ExecMainStatus` after it.
    #[test]
    fn a_run_is_its_job_s_end_and_the_service_s_own_word_on_it() {
        let bus = played();
        let patience = super::PATIENCE;
        let run = super::run(bus.address(), "a.service", patience).expect("run");
        assert_eq!(
            (run.job.as_str(), run.result.as_str(), run.status),
            ("done", "success", 0)
        );
        assert!(run.succeeded());
        let run = super::run(bus.address(), "failing.service", patience).expect("run");
        assert_eq!(
            (run.job.as_str(), run.result.as_str(), run.status),
            ("failed", "exit-code", 1)
        );
        assert!(!run.succeeded());
        assert!(matches!(
            super::run(bus.address(), "denied.service", patience),
            Err(Failed::Manager(
                atomos_systemd_client::Error::AccessDenied { .. }
            ))
        ));
    }

    #[test]
    fn each_refusal_is_said_by_its_type_and_what_failed_by_its_cause() {
        let bus = played();
        let said = |words: &[&str]| asked(bus.address(), &arguments(words)).expect_err("refused");
        assert!(said(&["start", "denied.service"]).starts_with("access-denied: "));
        assert!(said(&["start", "asking.service"]).starts_with("authorisation-required: "));
        assert!(said(&["unit", "absent.service"]).starts_with("no-such-unit: "));
        // A process that is not there; no bus.
        let gone = said(&["unit-of", &i32::MAX.to_string()]);
        assert!(
            gone.starts_with(&format!("process {} could not be opened: ", i32::MAX)),
            "{gone}"
        );
        let why = asked(
            "unix:path=/dev/null/bus",
            &arguments(&["unit", "a.service"]),
        )
        .expect_err("no bus");
        assert!(
            why.starts_with("the system bus could not be reached: "),
            "{why}"
        );
        assert_eq!(
            asked(bus.address(), &arguments(&["thaw", "a.service"])),
            Ok(())
        );
        assert!(
            atomos_error::said(&Failed::Manager(atomos_systemd_client::Error::Unexpected {
                method: "GetUnit"
            }))
            .starts_with("systemd's manager did not answer: ")
        );
    }
}
