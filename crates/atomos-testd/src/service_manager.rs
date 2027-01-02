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
//! - `run NAME SECONDS`: a run of the unit's own, begun once no run of it
//!   is under way or queued and the journal's end was taken, and named
//!   once it ended (`Waited=` for each run waited out, `Cursor=`, from
//!   which the run's lines are read by its unit, `InvocationID=`;
//!   [`crate::fresh_run`]), within the seconds given, a day at most,
//!   counted once the bus is reached -- failing, as `start` does, where
//!   its job ended otherwise than `done`;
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
use atomos_systemd_client::manager::{self, Instance, Mode};
use atomos_systemd_client::unit::{self, ActiveState, UnitPath};
use atomos_systemd_client::{Error, Property, service, timer};
use atomos_testd::values::{ProcessId, State, Within};

use crate::fresh_run::fresh_run;

/// How long each call, and a job's end, may take: a unit whose program
/// sleeps has started at its exec; thirty seconds hold a machine under
/// load.
const PATIENCE: Duration = Duration::from_secs(30);

atomos_error::error! {
    /// Why a question was not answered.
    #[derive(Debug)]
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
        /// A unit started for a run of its own had a run under way or a job
        /// queued past the deadline: which, in words.
        #[error("{0}")]
        Unrested(String),
        /// A unit started for a run of its own did not name one: what it got
        /// instead, in words.
        #[error("{0}")]
        Unnamed(String),
        /// A unit whose start was waited for was still starting -- a job
        /// queued, or activating -- past the deadline: how it stood, in words.
        #[error("{0}")]
        Unstarted(String),
        /// A run's deadline lies past what the monotonic clock counts from
        /// now.
        #[error("{0:?} from now is past what the clock counts")]
        Uncounted(Duration),
        /// The journal's end, from which a run of a unit's own is read, could
        /// not be taken: why, in words.
        #[error("the journal's end could not be taken before the start: {0}")]
        Cursor(String),
    }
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
    /// A unit started for a run of its own, within the time given.
    Run(String, Duration),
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
            "run" => {
                let Within(within) = one(invocation, 1)?;
                Self::Run(one(invocation, 0)?, within)
            }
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

/// `service-manager`, run against the bus at `address` and the journal as
/// `journalctl` reads it: the answer on standard output, or why there is
/// none, the refusal's type first.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn asked(address: &str, journalctl: &str, question: &Question) -> Result<(), String> {
    answered((address, journalctl), question, &mut |line| {
        println!("{line}");
    })
    .map_err(|failed| format!("{}{}", failed.kind(), atomos_error::said(&failed)))
}

/// The lines that answer `question`, asked of the manager on the bus at
/// `address` -- and of the journal as `journalctl` reads it, for a run's
/// cursor -- each given to `said` as it comes: a run's `Waited=` while the
/// run is waited out, and its `Cursor=` before its start.
fn answered(
    (address, journalctl): (&str, &str),
    question: &Question,
    said: &mut dyn FnMut(String),
) -> Result<(), Failed> {
    let mut bus = Connection::open(address, PATIENCE).map_err(Failed::Bus)?;
    let lines = match question {
        Question::Unit(name) => described(&mut bus, name),
        Question::List(state, pattern) => {
            Ok(
                manager::units_by_patterns(Instance::System, &[*state], &[pattern])?
                    .on(&mut bus, PATIENCE)?
                    .into_iter()
                    .map(|listed| listed.name)
                    .collect(),
            )
        }
        Question::Start(name) => started(&mut bus, name),
        Question::Freeze(name) => {
            manager::freeze_unit(Instance::System, name)?.on(&mut bus, PATIENCE)?;
            Ok(vec![freezer(&mut bus, name)?])
        }
        Question::Thaw(name) => {
            manager::thaw_unit(Instance::System, name)?.on(&mut bus, PATIENCE)?;
            Ok(vec![freezer(&mut bus, name)?])
        }
        Question::UnitOf(process) => {
            let process = *process;
            let pidfd = pidfd_open(process, PidfdFlags::empty())
                .map_err(|errno| Failed::Process(process.as_raw_nonzero().get(), errno))?;
            let placed =
                manager::unit_of_process(Instance::System, pidfd)?.on(&mut bus, PATIENCE)?;
            Ok(vec![
                format!("Id={}", placed.id),
                format!(
                    "InvocationID={}",
                    atomos_hexadecimal::encode(&placed.invocation)
                ),
                format!("Object={}", placed.path),
            ])
        }
        Question::Run(name, within) => {
            let ran = fresh_run(&mut bus, (name, *within), journalctl, said)?;
            said(format!(
                "InvocationID={}",
                atomos_hexadecimal::encode(&ran.invocation)
            ));
            if ran.job == "done" {
                Ok(Vec::new())
            } else {
                Err(Failed::Job(ran.job))
            }
        }
    }?;
    for line in lines {
        said(line);
    }
    Ok(())
}

/// The unit `name`'s object and properties, and a service's or a timer's
/// own.
fn described(bus: &mut Connection, name: &str) -> Result<Vec<String>, Failed> {
    let path = manager::unit(Instance::System, name)?.on(bus, PATIENCE)?;
    let unit = unit::described(Instance::System, &path)?.on(bus, PATIENCE)?;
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
    let value = property.of(Instance::System, path)?.on(bus, PATIENCE)?;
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
    bus.add_match(&manager::jobs_removed(Instance::System)?, PATIENCE)
        .map_err(Failed::Bus)?;
    manager::subscribe(Instance::System)?.on(bus, PATIENCE)?;
    let owner = manager::owner()?.on(bus, PATIENCE)?.to_string();
    let job = manager::start_unit(Instance::System, name, Mode::Replace)?.on(bus, PATIENCE)?;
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
    let path = manager::unit(Instance::System, name)?.on(&mut bus, PATIENCE)?;
    Ok(Run {
        job: removed.result,
        result: service::RESULT
            .of(Instance::System, &path)?
            .on(&mut bus, PATIENCE)?,
        status: service::EXEC_MAIN_STATUS
            .of(Instance::System, &path)?
            .on(&mut bus, PATIENCE)?,
    })
}

/// The unit `name`'s freezer state, `FreezerState=`.
fn freezer(bus: &mut Connection, name: &str) -> Result<String, Failed> {
    let path = manager::unit(Instance::System, name)?.on(bus, PATIENCE)?;
    shown(bus, &path, &unit::FREEZER_STATE)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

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

    /// The lines answered to `words`, asked of the manager on the bus at
    /// `address` and of a journal [`journal`] plays, in the order they
    /// came.
    fn lines(address: &str, words: &[&str]) -> Result<Vec<String>, Failed> {
        let (_directory, journalctl) = journal();
        let (answer, said) = heard((address, &journalctl), words);
        answer.map(|()| said)
    }

    /// The answer to `words`, asked of the manager on the bus at `address`
    /// and of `journalctl`, and the lines said before it, in the order
    /// they came.
    fn heard(
        (address, journalctl): (&str, &str),
        words: &[&str],
    ) -> (Result<(), Failed>, Vec<String>) {
        let mut said = Vec::new();
        let answer = answered((address, journalctl), &arguments(words), &mut |line| {
            said.push(line);
        });
        (answer, said)
    }

    /// The program's answer to `words`, asked as [`lines`] asks them.
    fn said_to(address: &str, words: &[&str]) -> Result<(), String> {
        let (_directory, journalctl) = journal();
        asked(address, &journalctl, &arguments(words))
    }

    /// `journalctl` played: `--sync` answered, and `--show-cursor` with
    /// the cursor `s=` and its own count of runs, so that a cursor taken
    /// twice -- each a synchronisation and a read -- says so.
    fn journal() -> (tempfile::TempDir, String) {
        crate::journal::tests::counting(
            "journalctl",
            "case \"$*\" in *--show-cursor*) echo \"-- cursor: s=$n\" ;; esac",
        )
    }

    /// The played units that wait for a run of their own: `idle` at rest,
    /// an older run said under way before the manager answered so, `busy`
    /// in a run (1) that ends once it was asked about -- another job's end
    /// and a change of another shape said first --, `stuck` in a run that
    /// never ends, `unbegun`, whose start begins no run, `refusing`, a
    /// oneshot whose run fails, `unending`, whose start's run never ends,
    /// `queued`, at rest but for a start queued before the step's,
    /// `restarting`, waiting to be started again, and `raced`, at rest as
    /// the step first asks and in a run (3) begun before its second ask,
    /// once the cursor was taken, and `collected`, at rest and held by
    /// nothing but the step: unheld, systemd collects it before the start,
    /// which loads it anew and says its run by `UnitNew` alone, never by
    /// `PropertiesChanged` (2026-12-27, the restore check's unit).
    const RUNS: [&str; 10] = [
        "idle.service",
        "busy.service",
        "stuck.service",
        "unbegun.service",
        "refusing.service",
        "unending.service",
        "queued.service",
        "restarting.service",
        "raced.service",
        "collected.service",
    ];

    /// The job queued for `queued` as the step asks: a start another
    /// queued before it, not the step's.
    const QUEUED: u32 = 5;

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

    /// The four properties of a unit's course of runs: `active` in `sub`,
    /// job `job` queued -- none where 0 --, its run sixteen bytes of `run`.
    pub(crate) fn course(active: &str, sub: &str, job: u32, run: u8) -> [(String, Value); 4] {
        let path = |text: &str| Value::ObjectPath(ObjectPath::read(text).expect("a path"));
        [
            ("ActiveState".to_owned(), active.into()),
            ("SubState".to_owned(), sub.into()),
            (
                "Job".to_owned(),
                Value::Struct(if job == 0 {
                    vec![Value::Uint32(0), path("/")]
                } else {
                    vec![
                        Value::Uint32(job),
                        path(&format!("/org/freedesktop/systemd1/job/{job}")),
                    ]
                }),
            ),
            (
                "InvocationID".to_owned(),
                Value::Array(Array::of_bytes(&[run; 16])),
            ),
        ]
    }

    /// The manager's `PropertiesChanged` of the unit interface of `unit`,
    /// saying `said` -- its course, as [`course`] says it.
    pub(crate) fn changed(
        sender: &str,
        unit: &str,
        said: impl IntoIterator<Item = (String, Value)>,
    ) -> Message {
        Message::signal(
            UnitPath::of(unit).as_ref(),
            atomos_dbus::specified::PROPERTIES,
            "PropertiesChanged",
        )
        .and_then(|signal| signal.with_sender(sender))
        .and_then(|signal| {
            signal.with_body(vec![
                "org.freedesktop.systemd1.Unit".into(),
                Value::Array(Array::variant_dictionary(said)),
                Value::Array(Array::new(Type::String, Vec::new()).expect("as")),
            ])
        })
        .expect("a signal")
    }

    /// The Unit interface's properties of `id`, as `GetAll` answers them
    /// once it was asked `asked` times before: a unit waited out stands as
    /// its course left it.
    fn unit_properties(id: &str, asked: usize) -> Value {
        let (active, sub, job, run) = match (id, asked) {
            (
                "idle.service" | "unbegun.service" | "refusing.service" | "unending.service"
                | "collected.service",
                _,
            )
            | ("busy.service", 1..)
            | ("raced.service", 0) => ("inactive", "dead", 0, 1),
            ("queued.service", 0) => ("inactive", "dead", QUEUED, 1),
            ("queued.service", _) | ("raced.service", 2..) => ("inactive", "dead", 0, 3),
            ("raced.service", _) => ("active", "running", 0, 3),
            ("restarting.service", _) => ("activating", "auto-restart", 0, 1),
            _ => ("active", "running", 0, 1),
        };
        let drop_ins = Array::new(
            Type::String,
            vec!["/run/systemd/system/a.service.d/b.conf".into()],
        )
        .expect("strings");
        Value::Array(Array::variant_dictionary(
            [
                ("Id".to_owned(), id.into()),
                ("LoadState".to_owned(), "loaded".into()),
                ("Transient".to_owned(), Value::Boolean(false)),
                (
                    "FragmentPath".to_owned(),
                    "/usr/lib/systemd/system/a".into(),
                ),
                ("DropInPaths".to_owned(), Value::Array(drop_ins)),
            ]
            .into_iter()
            .chain(course(active, sub, job, run)),
        ))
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

    /// What the played manager answers `call`, and the signals it sends
    /// after, by the call's member and first argument, and by `asked`, how
    /// often the unit's properties were asked before.
    fn answer_of(
        call: &Message,
        sender: &str,
        (asked, held): (usize, bool),
    ) -> (Message, Vec<Message>) {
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
            ("GetUnit" | "LoadUnit", name) => reply(vec![path(UnitPath::of(name).as_ref())]),
            ("GetUnitByPIDFD", _) => reply(vec![
                path(UnitPath::of("a.service").as_ref()),
                "a.service".into(),
                Value::Array(Array::of_bytes(&[0xab; 16])),
            ]),
            ("GetAll", _) => reply(vec![unit_properties(
                &UnitPath::read(call.path().map_or_default(ToString::to_string).as_str())
                    .and_then(|path| path.name())
                    .unwrap_or_default(),
                asked,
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
        let removed = |result: &str| job_removed(sender, 7, first, result);
        let unit = UnitPath::read(call.path().map_or_default(ToString::to_string).as_str())
            .and_then(|path| path.name())
            .unwrap_or_default();
        let after = match (member.as_str(), first, asked) {
            ("GetAll", _, 0) if unit == "busy.service" => std::iter::once(removed("done"))
                .chain(stopping(sender, &unit, 1))
                .collect(),
            ("GetAll", _, 0) if unit == "queued.service" => queued_run(sender, &unit).into(),
            ("GetAll", _, 1) if unit == "raced.service" => stopping(sender, &unit, 3).into(),
            ("StartUnit", "restarting.service", _) => restarted(sender, first, removed("done")),
            // Its run's invocation said at rest first, as systemd 257 says
            // it: never the run's end.
            ("StartUnit", "unending.service", _) => vec![
                changed(sender, first, course("inactive", "dead", 7, 2)),
                changed(sender, first, course("active", "running", 7, 2)),
                removed("done"),
            ],
            // As systemd 257's system manager said the threat feed's
            // fetcher on its guest: the run's invocation said with the unit
            // still at rest and the job queued, the run begun, its job
            // ended, and the run ended. `collected` so only where the step
            // held it (`Ref`): unheld, it was collected and loaded anew by
            // the start, its run said by `UnitNew` alone, which the step
            // does not hear -- only its job's end, as any other start's.
            (
                "StartUnit",
                "idle.service" | "busy.service" | "queued.service" | "raced.service"
                | "collected.service",
                _,
            ) if held || first != "collected.service" => vec![
                changed(sender, first, course("inactive", "dead", 7, 2)),
                changed(sender, first, course("activating", "start", 7, 2)),
                changed(sender, first, course("active", "running", 7, 2)),
                removed("done"),
                changed(sender, first, course("inactive", "dead", 0, 2)),
            ],
            // A oneshot's job ends with its run, as the run ended.
            ("StartUnit", "refusing.service", _) => vec![
                changed(sender, first, course("activating", "start", 7, 2)),
                changed(sender, first, course("failed", "failed", 7, 2)),
                removed("failed"),
                changed(sender, first, course("failed", "failed", 0, 2)),
            ],
            ("StartUnit", "unbegun.service", _) => vec![
                changed(sender, first, course("inactive", "dead", 7, 1)),
                removed("canceled"),
            ],
            ("StartUnit", "failing.service", _) => vec![removed("failed")],
            ("StartUnit", _, _) if answer.kind() == Kind::MethodReturn => vec![removed("done")],
            _ => Vec::new(),
        };
        (answer, after)
    }

    /// The manager's `JobRemoved` of its job `job`, which started `unit`,
    /// ended as `result`.
    fn job_removed(sender: &str, job: u32, unit: &str, result: &str) -> Message {
        Message::signal(
            "/org/freedesktop/systemd1",
            ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.Manager"),
            "JobRemoved",
        )
        .and_then(|signal| signal.with_sender(sender))
        .and_then(|signal| {
            signal.with_body(vec![
                Value::Uint32(job),
                Value::ObjectPath(
                    ObjectPath::read(&format!("/org/freedesktop/systemd1/job/{job}"))
                        .expect("a path"),
                ),
                unit.into(),
                result.into(),
            ])
        })
        .expect("a signal")
    }

    /// The run (3) that the start queued for `queued` begins once the step
    /// asked about the unit, as systemd 257 says it: its invocation said
    /// with the unit still at rest and the job queued, begun, running, its
    /// job ended, and ended.
    fn queued_run(sender: &str, unit: &str) -> [Message; 6] {
        [
            changed(sender, unit, course("inactive", "dead", QUEUED, 3)),
            changed(sender, unit, course("activating", "start", QUEUED, 3)),
            changed(sender, unit, course("active", "running", QUEUED, 3)),
            job_removed(sender, QUEUED, unit, "done"),
            changed(sender, unit, course("active", "running", 0, 3)),
            changed(sender, unit, course("inactive", "dead", 0, 3)),
        ]
    }

    /// The start of `restarting`, which waits to be started again, as the
    /// guest's system manager said the threat feed's fetcher in
    /// `auto-restart` (2026-12-27): the start hurries the restart into a run
    /// (2) begun at the request -- `auto-restart-queued` with the start's
    /// job, then started -- its job ended, `removed`, and the run ended.
    fn restarted(sender: &str, unit: &str, removed: Message) -> Vec<Message> {
        vec![
            changed(sender, unit, course("activating", "auto-restart", 7, 1)),
            changed(
                sender,
                unit,
                course("activating", "auto-restart-queued", 7, 2),
            ),
            changed(sender, unit, course("activating", "start", 7, 2)),
            changed(sender, unit, course("active", "running", 7, 2)),
            removed,
            changed(sender, unit, course("active", "running", 0, 2)),
            changed(sender, unit, course("inactive", "dead", 0, 2)),
        ]
    }

    /// `busy`'s run under way ending once it was asked about, after the
    /// end of a job of another unit's: a change that says its state alone
    /// -- none of the four the step reads --, the run said once more under
    /// way as it stops, waited for once, and ended.
    fn stopping(sender: &str, unit: &str, run: u8) -> [Message; 3] {
        [
            changed(
                sender,
                unit,
                [("ActiveState".to_owned(), "deactivating".into())],
            ),
            changed(sender, unit, course("deactivating", "stop-sigterm", 0, run)),
            changed(sender, unit, course("inactive", "dead", 0, run)),
        ]
    }

    /// The signals the played manager sends before its answer to `call`:
    /// to `GetAll` of `idle`, a run before its last (9) said under way,
    /// older than the answer that says the unit at rest after run 1.
    fn before_of(call: &Message, sender: &str) -> Vec<Message> {
        let unit = UnitPath::read(call.path().map_or_default(ToString::to_string).as_str())
            .and_then(|path| path.name())
            .unwrap_or_default();
        if call.member().is_some_and(|member| *member == "GetAll") && unit == "idle.service" {
            vec![changed(sender, &unit, course("active", "running", 0, 9))]
        } else {
            Vec::new()
        }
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
            let mut asked = std::collections::BTreeMap::<String, usize>::new();
            // The units held by a caller (`Ref`), by their object.
            let mut held = std::collections::BTreeSet::<String>::new();
            while let Ok(received) = manager.receive(patience) {
                let Some(call) = received.filter(|call| call.kind() == Kind::MethodCall) else {
                    continue;
                };
                let times = if call.member().is_some_and(|member| *member == "GetAll") {
                    let times = asked
                        .entry(call.path().map_or_default(ToString::to_string))
                        .or_default();
                    *times += 1;
                    *times - 1
                } else {
                    0
                };
                let object = call.path().map_or_default(ToString::to_string);
                if call.member().is_some_and(|member| *member == "Ref") {
                    held.insert(object);
                }
                let started = call
                    .body()
                    .unwrap_or_default()
                    .first()
                    .and_then(Value::string)
                    .is_some_and(|name| held.contains(UnitPath::of(name).as_ref()));
                let (answer, after) = answer_of(&call, &sender, (times, started));
                for signal in before_of(&call, &sender) {
                    let _ = manager.send(&signal, patience);
                }
                let _ = manager.send(&answer, patience);
                for signal in after {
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
                &["run", "a.service", "60"],
                Question::Run("a.service".to_owned(), Duration::from_secs(60)),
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
        let service = lines(bus.address(), &["unit", "a.service"]).expect("answered");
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
        let timer = lines(bus.address(), &["unit", "a.timer"]).expect("answered");
        assert_eq!(
            timer[8..],
            [
                "DropInPaths=/run/systemd/system/a.service.d/b.conf".to_owned(),
                "NextElapseUSecRealtime=1798091772141355".to_owned(),
                "LastTriggerUSec=0".to_owned(),
                "Result=success".to_owned(),
            ]
        );
        let scope = lines(bus.address(), &["unit", "init.scope"]).expect("answered");
        assert_eq!(scope.len(), 9, "{scope:?}");
        assert_eq!(
            lines(bus.address(), &["list", "active", "*.timer"]).expect("answered"),
            ["a.timer"]
        );
    }

    #[test]
    fn a_start_waits_for_its_job_and_a_freeze_and_a_thaw_say_the_freezer_s_state() {
        let bus = played();
        assert_eq!(
            lines(bus.address(), &["start", "a.service"]).expect("started"),
            ["Job=done"]
        );
        assert!(matches!(
            lines(bus.address(), &["start", "failing.service"]),
            Err(Failed::Job(result)) if result == "failed"
        ));
        for asked in ["freeze", "thaw"] {
            assert_eq!(
                lines(bus.address(), &[asked, "a.service"]).expect("answered"),
                ["FreezerState=frozen"]
            );
        }
        let placed =
            lines(bus.address(), &["unit-of", &std::process::id().to_string()]).expect("answered");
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
    fn a_run_is_named_only_once_begun_after_the_unit_came_to_rest_and_the_cursor() {
        // The race made certain, on a played manager: `busy` is in a run
        // (1) as the step asks, which a start would join; the step waits it
        // out, says so as it begins to, takes the journal's end once it has
        // ended -- the cursor of the played journal's second run, after its
        // synchronisation -- and names the run its start began (2). `idle`
        // is at rest, as the manager answers, an older run (9) said under
        // way before the answer: neither waited for nor named. Oracle: the
        // manager's words the played manager sends, as systemd 257 sends
        // them, and the played journal's count of runs.
        let bus = played();
        let named = format!("InvocationID={}", "02".repeat(16));
        assert_eq!(
            lines(bus.address(), &["run", RUNS[1], "60"]).expect("named"),
            [
                format!("Waited={}", "01".repeat(16)),
                "Cursor=s=2".to_owned(),
                named.clone(),
            ]
        );
        assert_eq!(
            lines(bus.address(), &["run", RUNS[0], "60"]).expect("named"),
            ["Cursor=s=2".to_owned(), named.clone()]
        );
        // `queued` at rest but for a start queued before the step's, which
        // a start would join: the step waits out the job -- naming the run
        // the unit ended last (1) -- and the run it begins (3), and names
        // its own (2).
        assert_eq!(
            lines(bus.address(), &["run", RUNS[6], "60"]).expect("named"),
            [
                format!("Waited={}", "01".repeat(16)),
                format!("Waited={}", "03".repeat(16)),
                "Cursor=s=2".to_owned(),
                named.clone(),
            ]
        );
        // `restarting` waits to be started again: at rest, its start
        // hurries the restart into a run begun at the request, named.
        assert_eq!(
            lines(bus.address(), &["run", RUNS[7], "60"]).expect("named"),
            ["Cursor=s=2".to_owned(), named.clone()]
        );
        // `raced` is at rest as the step first asks, and in a run (3) once
        // the cursor was taken -- begun between the two, its first lines
        // before the cursor: the cursor taken is never said; the run is
        // waited out, the cursor taken again after it (the played journal's
        // fourth run), and the run the start began named.
        assert_eq!(
            lines(bus.address(), &["run", RUNS[8], "60"]).expect("named"),
            [
                format!("Waited={}", "03".repeat(16)),
                "Cursor=s=4".to_owned(),
                named,
            ]
        );
    }

    #[test]
    fn a_unit_nothing_else_holds_is_held_by_the_step_so_that_its_run_is_heard() {
        // `collected`, at rest and held by nothing but the step: held from
        // its loading on (`Ref`), the start finds the object the step
        // listens to, and the run it began is said there and named. Oracle:
        // the played manager, which collects a unit no caller holds, as
        // systemd does, and says its next run by `UnitNew` alone.
        let bus = played();
        assert_eq!(
            lines(bus.address(), &["run", RUNS[9], "60"]).expect("named"),
            [
                "Cursor=s=2".to_owned(),
                format!("InvocationID={}", "02".repeat(16))
            ]
        );
    }

    #[test]
    fn a_run_not_named_says_what_it_got() {
        let bus = played();
        // A run under way past the deadline: which.
        let stuck = said_to(bus.address(), &["run", RUNS[2], "3"]).expect_err("never at rest");
        assert_eq!(
            stuck,
            format!(
                "stuck.service did not come to rest within 3 s: active (running), no job \
                 queued, run {} -- its journal says what holds its run or its job",
                "01".repeat(16)
            )
        );
        // A start that began no run: what its job ended as.
        let unbegun = said_to(bus.address(), &["run", RUNS[3], "60"]).expect_err("no run");
        assert_eq!(
            unbegun,
            format!(
                "the start of unbegun.service ended as canceled and began no run: the unit \
                 inactive (dead), job 7 queued, run {}",
                "01".repeat(16)
            )
        );
        // A run begun and never ended by the deadline: which, and how far.
        let unending = said_to(bus.address(), &["run", RUNS[5], "3"]).expect_err("never ended");
        assert_eq!(
            unending,
            format!(
                "unending.service was started for a run of its own and none was named within \
                 3 s: the start's job ended as done, run {run}, begun after the start, under \
                 way; the unit active (running), job 7 queued, run {run} -- its journal says \
                 what holds its run or its job",
                run = "02".repeat(16)
            )
        );
        // A run named whose start's job failed: named, its cursor said
        // before the start, and failed as `systemctl start` fails.
        let (_directory, journalctl) = journal();
        let (refused, said) = heard((bus.address(), &journalctl), &["run", RUNS[4], "60"]);
        assert!(matches!(refused, Err(Failed::Job(result)) if result == "failed"));
        assert_eq!(
            said,
            [
                "Cursor=s=2".to_owned(),
                format!("InvocationID={}", "02".repeat(16))
            ]
        );
        // A journal whose end cannot be taken: no start, and why.
        let (_directory, failing) =
            crate::journal::tests::counting("journalctl", "echo 'no journal' >&2; exit 1");
        let (unread, said) = heard((bus.address(), &failing), &["run", RUNS[0], "60"]);
        let unread = unread.expect_err("no cursor");
        assert!(said.is_empty(), "{said:?}");
        let why = atomos_error::said(&unread);
        assert!(
            why.starts_with("the journal's end could not be taken before the start: ")
                && why.contains("--sync exited with exit status: 1")
                && why.contains("no journal"),
            "{why}"
        );
        // Seconds that are no number ask nothing, nor more than a day:
        // the tree refuses them (`command_line`'s refusals).
        for seconds in ["soon", "86401"] {
            assert!(
                atomos_testkit::command_line::started(
                    &COMMAND_LINE,
                    &["service-manager", "run", RUNS[0], seconds],
                )
                .is_err(),
                "{seconds}"
            );
        }
    }

    #[test]
    fn each_refusal_is_said_by_its_type_and_what_failed_by_its_cause() {
        let bus = played();
        let said = |words: &[&str]| said_to(bus.address(), words).expect_err("refused");
        assert!(said(&["start", "denied.service"]).starts_with("access-denied: "));
        assert!(said(&["start", "asking.service"]).starts_with("authorisation-required: "));
        assert!(said(&["unit", "absent.service"]).starts_with("no-such-unit: "));
        // A process that is not there; no bus.
        let gone = said(&["unit-of", &i32::MAX.to_string()]);
        assert!(
            gone.starts_with(&format!("process {} could not be opened: ", i32::MAX)),
            "{gone}"
        );
        let why = said_to("unix:path=/dev/null/bus", &["unit", "a.service"]).expect_err("no bus");
        assert!(
            why.starts_with("the system bus could not be reached: "),
            "{why}"
        );
        assert_eq!(said_to(bus.address(), &["thaw", "a.service"]), Ok(()));
        assert!(
            atomos_error::said(&Failed::Manager(atomos_systemd_client::Error::Unexpected {
                method: "GetUnit"
            }))
            .starts_with("systemd's manager did not answer: ")
        );
    }
}
