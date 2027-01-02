// SPDX-License-Identifier: Apache-2.0

//! The person's service manager, asked by the harness as root on its
//! private socket (roadmap M0.142, measurement 0396): whether a unit is
//! active, the moment it spawned its main process, a unit stopped once its
//! job is done, and a unit started anew once its job is done (the claim
//! `app-motion`, [`crate::apps`]). And the system's
//! manager on its own private socket, `/run/systemd/private`, the same way
//! ([`Manager::system`]): the overview's unit started anew (the claim
//! `overview-shaders`, [`crate::claims::overview_shaders`]).
//!
//! **The private socket, `/run/user/<uid>/systemd/private`**, which the
//! person's manager listens on as the system's manager does on
//! `/run/systemd/private` (out of reach of root's services, decision
//! 0327): a connection
//! authenticated with `EXTERNAL` and spoken to without a bus. systemd 257
//! takes a connection there from its own user and from root
//! (`bus_check_peercred`), and lets root manage its units
//! (`sd_bus_query_sender_privilege`: "sender is root, we are not root"),
//! so the harness, root, needs not her identity for it. An app runs in its
//! own unit, `app-<id>.service` (`atomos_app_id::app_unit`, decision
//! 0239), which her session bus starts when the app is activated
//! ([`crate::launcher`]) -- never started here: its program serves
//! `--gapplication-service`, and shows no window until it is activated.
//!
//! A job's end is the manager's `JobRemoved` signal, which it sends to a
//! connection that asked `Subscribe`: waited for, never polled. Every wait
//! is bounded ([`ANSWER`], [`JOB`]): a manager that does not answer ends
//! the claim, it never hangs it.

use std::time::{Duration, Instant};

use atomos_dbus::connection::Error as Bus;
use atomos_dbus::message::{self, Message};
use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_dbus::signature::Type;
use atomos_dbus::specified::PROPERTIES;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};

use crate::machine::Machine;

/// How long the manager is given to answer a call, its connection made and
/// authenticated too: the D-Bus reference implementation's default.
pub const ANSWER: Duration = Duration::from_secs(25);

/// How long a job is given to end: ten seconds past systemd's default for
/// a unit's start and stop, ninety (`DefaultTimeoutStartSec=`,
/// `DefaultTimeoutStopSec=`), past which the manager ends the job itself
/// and says so -- its end is waited for, not raced.
pub const JOB: Duration = Duration::from_secs(100);

/// The manager's object.
pub const PATH: &str = "/org/freedesktop/systemd1";

/// Its interface.
pub const INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.Manager");

/// Its name, which a connection to its private socket needs not, but which
/// `systemctl` writes too.
pub const NAME: &str = "org.freedesktop.systemd1";

/// The interface of a unit's object.
pub const UNIT: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.Unit");

/// The interface of a service's object.
pub const SERVICE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.Service");

/// The error the manager answers `GetUnit` with for a unit not loaded:
/// one that runs nothing.
pub const NO_SUCH_UNIT: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.NoSuchUnit");

/// The job's mode: a job of the unit that is there is replaced.
pub const MODE: &str = "replace";

/// A job's result where it did what it was asked.
pub const DONE: &str = "done";

/// The private socket of the manager of the person `uid`.
#[must_use]
pub fn private(uid: u32) -> String {
    format!("/run/user/{uid}/systemd/private")
}

/// The private socket of the system's manager, which takes a connection of
/// root's alone (`bus_check_peercred`, systemd 257).
pub const SYSTEM: &str = "/run/systemd/private";

atomos_error::error! {
    /// Why the manager could not be asked, or did not do what it was asked.
    #[derive(Debug)]
    pub enum Error {
        /// Its socket was not reached, or did not authenticate.
        #[error("the service manager at {address} was not reached")]
        Unreached {
            /// The address.
            address: String,
            /// Why not.
            #[source]
            source: Bus,
        },
        /// A call failed: refused, unanswered, or the connection lost.
        #[error("the service manager did not answer {method}")]
        Unanswered {
            /// The method.
            method: &'static str,
            /// Why not.
            #[source]
            source: Bus,
        },
        /// An answer was of another shape than its method's.
        #[error("the service manager answered {method} with no {what}")]
        Shape {
            /// The method.
            method: &'static str,
            /// What it lacked.
            what: &'static str,
        },
        /// A job ended with another result than [`DONE`].
        #[error("{unit}'s job ended {result}")]
        Job {
            /// The unit.
            unit: String,
            /// The job's result: `failed`, `timeout`, `canceled`, ...
            result: String,
        },
        /// A job did not end within [`JOB`].
        #[error("{unit}'s job did not end within its time")]
        Unended {
            /// The unit.
            unit: String,
        },
        /// A message could not be made: a unit's name that breaks D-Bus's
        /// grammar of a string, which no unit's name does.
        #[error(transparent)]
        Message(#[from] message::Error),
        /// A list could not be made of an item of another type than its
        /// element's, which a list of texts never holds.
        #[error(transparent)]
        Value(#[from] atomos_dbus::value::Error),
    }
}

/// What a claim asks a service manager: the seam its tests replace.
pub trait Units {
    /// Whether `unit` is active, activating or reloading: a unit that runs
    /// something.
    ///
    /// # Errors
    ///
    /// [`Error`] where the manager was not asked.
    fn running(&mut self, unit: &str) -> Result<bool, Error>;

    /// `unit` stopped, its job done.
    ///
    /// # Errors
    ///
    /// [`Error`] where it did not stop.
    fn stop(&mut self, unit: &str) -> Result<(), Error>;
}

/// What a claim that starts a unit itself asks its manager besides
/// ([`Units`]): the start, and the process it began.
pub trait Starts: Units {
    /// `unit` started, its job done: its main process.
    ///
    /// # Errors
    ///
    /// [`Error`] where it did not start or names no main process.
    fn start(&mut self, unit: &str) -> Result<u32, Error>;
}

/// What a claim that times an app's start asks its manager besides
/// ([`Units`]): when the start began.
pub trait Spawns: Units {
    /// The moment `unit`'s main process was spawned, in microseconds of the
    /// boot's monotonic clock: its service's
    /// `ExecMainStartTimestampMonotonic`, which the manager takes as it
    /// forks the process, before the unit's directives are laid and its
    /// `execve` -- where the desktop's start suites begin an app's start
    /// too.
    ///
    /// # Errors
    ///
    /// [`Error`] where the unit is not loaded or names no such moment.
    fn spawned(&mut self, unit: &str) -> Result<u64, Error>;
}

/// A service manager on its private socket.
#[derive(Debug)]
pub struct Manager {
    connection: PeerConnection,
    /// How long a job is given to end: [`JOB`].
    job: Duration,
}

impl Manager {
    /// The manager of the person `uid` on `machine`, connected and
    /// subscribed to its jobs' ends.
    ///
    /// # Errors
    ///
    /// [`Error::Unreached`], [`Error::Unanswered`] for `Subscribe`.
    pub fn of(machine: &Machine, uid: u32) -> Result<Self, Error> {
        Self::at(machine, &private(uid))
    }

    /// The system's manager on `machine`, connected and subscribed to its
    /// jobs' ends.
    ///
    /// # Errors
    ///
    /// As [`Manager::of`].
    pub fn system(machine: &Machine) -> Result<Self, Error> {
        Self::at(machine, SYSTEM)
    }

    /// The manager on `machine`'s private socket `socket`, connected and
    /// subscribed to its jobs' ends.
    fn at(machine: &Machine, socket: &str) -> Result<Self, Error> {
        let address = format!("unix:path={}", machine.path(socket).display());
        let connection = PeerConnection::open(&address, ANSWER)
            .map_err(|source| Error::Unreached { address, source })?;
        let mut manager = Self {
            connection,
            job: JOB,
        };
        manager.call("Subscribe", PATH, INTERFACE, Vec::new())?;
        Ok(manager)
    }

    /// `unit` started anew -- stopped and started in one job, as the
    /// person's `systemctl --user restart` asks -- its job done.
    ///
    /// # Errors
    ///
    /// [`Error`] where it was not started anew.
    pub fn restart(&mut self, unit: &str) -> Result<(), Error> {
        self.job("RestartUnit", unit)
    }

    /// The environment the manager starts every unit with, a `NAME=value`
    /// each (its `Environment`).
    ///
    /// # Errors
    ///
    /// [`Error::Unanswered`], or [`Error::Shape`] for an answer that is no
    /// list of texts.
    pub fn environment(&mut self) -> Result<Vec<String>, Error> {
        let listed = self.property(PATH, INTERFACE, "Environment")?;
        listed
            .array()
            .map(|array| array.items().iter().map(Value::string).collect())
            .and_then(|items: Option<Vec<&str>>| items)
            .map(|items| items.into_iter().map(str::to_owned).collect())
            .ok_or(Error::Shape {
                method: "Get",
                what: "environment",
            })
    }

    /// `assignment`, a `NAME=value`, made in the environment the manager
    /// starts every unit with from now on (`SetEnvironment`).
    ///
    /// # Errors
    ///
    /// [`Error::Unanswered`].
    pub fn set_environment(&mut self, assignment: &str) -> Result<(), Error> {
        self.call("SetEnvironment", PATH, INTERFACE, vec![texts(assignment)?])
            .map(drop)
    }

    /// The variable `name` taken out of the environment the manager starts
    /// every unit with (`UnsetEnvironment`).
    ///
    /// # Errors
    ///
    /// [`Error::Unanswered`].
    pub fn unset_environment(&mut self, name: &str) -> Result<(), Error> {
        self.call("UnsetEnvironment", PATH, INTERFACE, vec![texts(name)?])
            .map(drop)
    }

    /// `method` of `interface` called on `path` with `body`: its answer.
    fn call(
        &mut self,
        method: &'static str,
        path: &str,
        interface: ReverseDomainName,
        body: Vec<Value>,
    ) -> Result<Message, Error> {
        let call = Message::method_call(path, method)?
            .with_interface(interface)?
            .with_destination(NAME)?
            .with_body(body)?;
        self.connection
            .call(&call, ANSWER)
            .map_err(|source| Error::Unanswered { method, source })
    }

    /// The object of `unit`, loaded; none where it is not.
    fn unit(&mut self, unit: &str) -> Result<Option<String>, Error> {
        match self.call("GetUnit", PATH, INTERFACE, vec![Value::from(unit)]) {
            Ok(answer) => path_of(&answer, "GetUnit").map(Some),
            Err(Error::Unanswered {
                source: Bus::Refused { name, .. },
                ..
            }) if name == NO_SUCH_UNIT.word() => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The property `name` of `interface` of the object `path`.
    fn property(
        &mut self,
        path: &str,
        interface: ReverseDomainName,
        name: &str,
    ) -> Result<Value, Error> {
        let answer = self.call(
            "Get",
            path,
            PROPERTIES,
            vec![Value::from(interface.word()), Value::from(name)],
        )?;
        answer
            .body()
            .ok()
            .and_then(<[Value]>::first)
            .and_then(Value::variant)
            .cloned()
            .ok_or(Error::Shape {
                method: "Get",
                what: "variant",
            })
    }

    /// `method` -- `StopUnit` or `RestartUnit` -- of `unit`, waited for to
    /// its job's end.
    fn job(&mut self, method: &'static str, unit: &str) -> Result<(), Error> {
        let answer = self.call(
            method,
            PATH,
            INTERFACE,
            vec![Value::from(unit), Value::from(MODE)],
        )?;
        let job = path_of(&answer, method)?;
        let deadline = Instant::now() + self.job;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let said = self
                .connection
                .receive(left)
                .map_err(|source| Error::Unanswered { method, source })?;
            match said {
                None => {
                    return Err(Error::Unended {
                        unit: unit.to_owned(),
                    });
                }
                Some(signal) => {
                    if let Some(result) = removed(&signal, &job) {
                        return if result == DONE {
                            Ok(())
                        } else {
                            Err(Error::Job {
                                unit: unit.to_owned(),
                                result,
                            })
                        };
                    }
                }
            }
        }
    }
}

impl Units for Manager {
    fn running(&mut self, unit: &str) -> Result<bool, Error> {
        let Some(path) = self.unit(unit)? else {
            return Ok(false);
        };
        let state = self.property(&path, UNIT, "ActiveState")?;
        Ok(matches!(
            state.string(),
            Some("active" | "activating" | "reloading" | "refreshing" | "deactivating")
        ))
    }

    fn stop(&mut self, unit: &str) -> Result<(), Error> {
        self.job("StopUnit", unit)
    }
}

impl Starts for Manager {
    fn start(&mut self, unit: &str) -> Result<u32, Error> {
        self.job("StartUnit", unit)?;
        let path = self.unit(unit)?.ok_or(Error::Shape {
            method: "GetUnit",
            what: "unit after its start",
        })?;
        match self.property(&path, SERVICE, "MainPID")? {
            Value::Uint32(pid) if pid > 0 => Ok(pid),
            _ => Err(Error::Shape {
                method: "Get",
                what: "main process",
            }),
        }
    }
}

impl Spawns for Manager {
    fn spawned(&mut self, unit: &str) -> Result<u64, Error> {
        let path = self.unit(unit)?.ok_or(Error::Shape {
            method: "GetUnit",
            what: "unit after its start",
        })?;
        match self.property(&path, SERVICE, "ExecMainStartTimestampMonotonic")? {
            Value::Uint64(spawned) if spawned > 0 => Ok(spawned),
            _ => Err(Error::Shape {
                method: "Get",
                what: "main process's spawn",
            }),
        }
    }
}

/// A list of one text, `text`: what `SetEnvironment` and
/// `UnsetEnvironment` take (`as`).
fn texts(text: &str) -> Result<Value, Error> {
    Ok(Value::Array(Array::new(
        Type::String,
        vec![Value::from(text)],
    )?))
}

/// The object path `answer` of `method` carries first.
fn path_of(answer: &Message, method: &'static str) -> Result<String, Error> {
    match answer.body().ok().and_then(<[Value]>::first) {
        Some(Value::ObjectPath(path)) => Ok(path.to_string()),
        _ => Err(Error::Shape {
            method,
            what: "object path",
        }),
    }
}

/// The result `signal` says `job` ended with, where it is the manager's
/// `JobRemoved` of that job: `(u id, o job, s unit, s result)`.
fn removed(signal: &Message, job: &str) -> Option<String> {
    if signal.member().map(ToString::to_string).as_deref() != Some("JobRemoved") {
        return None;
    }
    match signal.body().ok()? {
        [_, Value::ObjectPath(path), _, Value::String(result)] if *path == job => {
            Some(result.clone())
        }
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::thread::JoinHandle;

    use atomos_dbus::authentication::Guid;
    use atomos_dbus::message::{Kind, Message};
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::peer_to_peer::PeerConnection;
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};

    use super::{
        ANSWER, INTERFACE, Manager, NO_SUCH_UNIT, PATH, SYSTEM, Spawns, Units, private, removed,
    };
    use crate::machine::Machine;

    /// How the played manager answers what it is asked of a unit.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Played {
        /// It runs, as its main process 4242.
        Running,
        /// It is not loaded.
        Unloaded,
        /// Its jobs end `failed`.
        Failing,
        /// Its start job is done, and its main process is none.
        NoProcess,
        /// Its jobs' answers carry a string where a path belongs.
        Garbled,
        /// Every call is refused.
        Refusing,
        /// Its subscription is answered, and every other call refused.
        Denying,
        /// Its jobs are answered, and their ends never said.
        Silent,
        /// Its connection ends once a job is answered.
        Closing,
        /// It runs, and its environment holds Mesa's shader cache off.
        Uncached,
        /// It runs, and refuses to take a variable out of its environment.
        Keeping,
    }

    /// The job the played manager names.
    const JOB: &str = "/org/freedesktop/systemd1/job/7";

    /// The unit's object the played manager names.
    const OBJECT: &str = "/org/freedesktop/systemd1/unit/app_2dx_2eservice";

    /// The person's manager played on `machine`'s socket of the person
    /// 1000: each call it was made kept, by its member, and answered as
    /// `played` says, until its connection ends.
    pub(crate) fn played(machine: &Machine, played: Played) -> JoinHandle<Vec<String>> {
        played_for(machine, 1000, played)
    }

    /// [`played`], of the person `uid`.
    pub(crate) fn played_for(
        machine: &Machine,
        uid: u32,
        played: Played,
    ) -> JoinHandle<Vec<String>> {
        played_at(machine, &private(uid), played)
    }

    /// A manager played on `machine`'s socket `at`, as [`played`] plays
    /// the person's.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    pub(crate) fn played_at(
        machine: &Machine,
        at: &str,
        played: Played,
    ) -> JoinHandle<Vec<String>> {
        let socket = machine.path(at);
        std::fs::create_dir_all(socket.parent().expect("a parent")).expect("laid out");
        let listener = UnixListener::bind(&socket).expect("bound");
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("connected");
            let mut connection =
                PeerConnection::accept(OwnedFd::from(stream), Guid::new([3; 16]), ANSWER)
                    .expect("accepted");
            let mut members = Vec::new();
            while let Ok(Some(call)) = connection.receive(ANSWER) {
                let member = call.member().map_or_default(ToString::to_string);
                members.push(member.clone());
                let answered = answers(&call, &member, played);
                let job = answered.len() > 1;
                for message in answered {
                    connection.send(&message, ANSWER).expect("sent");
                }
                if job && played == Played::Closing {
                    break;
                }
            }
            members
        })
    }

    /// What the played manager sends for `call`, `member`.
    fn answers(call: &Message, member: &str, played: Played) -> Vec<Message> {
        let path = |text: &str| Value::ObjectPath(ObjectPath::read(text).expect("a path"));
        let reply = |body: Vec<Value>| {
            Message::method_return(call)
                .and_then(|reply| reply.with_body(body))
                .expect("a reply")
        };
        if played == Played::Refusing || (played == Played::Denying && member != "Subscribe") {
            return vec![
                Message::error(call, atomos_dbus::specified::ACCESS_DENIED, "no")
                    .expect("an error"),
            ];
        }
        match member {
            "UnsetEnvironment" if played == Played::Keeping => {
                vec![
                    Message::error(call, atomos_dbus::specified::ACCESS_DENIED, "kept")
                        .expect("an error"),
                ]
            }
            "Subscribe" | "SetEnvironment" | "UnsetEnvironment" => vec![reply(Vec::new())],
            "GetUnit" if played == Played::Unloaded => {
                vec![Message::error(call, NO_SUCH_UNIT, "not loaded").expect("an error")]
            }
            "GetUnit" => vec![reply(vec![path(OBJECT)])],
            "Get" => {
                let asked = call.body().expect("a body")[1]
                    .string()
                    .unwrap_or_default()
                    .to_owned();
                let value = match (asked.as_str(), played) {
                    (_, Played::Garbled) => return vec![reply(vec![Value::from("bare")])],
                    ("ExecMainStartTimestampMonotonic", Played::NoProcess) => Value::Uint64(0),
                    ("ExecMainStartTimestampMonotonic", _) => Value::Uint64(1_234_500_000),
                    ("Environment", Played::Uncached) => Value::Array(
                        Array::new(
                            Type::String,
                            vec![
                                Value::from("LANG=C"),
                                Value::from("MESA_SHADER_CACHE_DISABLE=true"),
                            ],
                        )
                        .expect("texts"),
                    ),
                    ("Environment", Played::NoProcess) => Value::from("LANG=C"),
                    ("Environment", _) => Value::Array(
                        Array::new(Type::String, vec![Value::from("LANG=C")]).expect("texts"),
                    ),
                    _ => Value::from("active"),
                };
                vec![reply(vec![Value::Variant(Box::new(value))])]
            }
            // StopUnit and RestartUnit.
            _ => {
                if played == Played::Garbled {
                    return vec![reply(vec![Value::from("no job")])];
                }
                let result = if played == Played::Failing {
                    "failed"
                } else {
                    "done"
                };
                let removed = |job: &str| {
                    Message::signal(PATH, INTERFACE, "JobRemoved")
                        .and_then(|signal| {
                            signal.with_body(vec![
                                Value::Uint32(7),
                                path(job),
                                Value::from("app-x.service"),
                                Value::from(result),
                            ])
                        })
                        .expect("a signal")
                };
                // Another job's end and another signal first: neither is
                // the one waited for.
                let other = Message::signal(PATH, INTERFACE, "UnitNew")
                    .and_then(|signal| signal.with_body(vec![Value::from("x"), path(OBJECT)]))
                    .expect("a signal");
                let mut sent = vec![
                    removed("/org/freedesktop/systemd1/job/6"),
                    other,
                    reply(vec![path(JOB)]),
                ];
                if !matches!(played, Played::Silent | Played::Closing) {
                    sent.push(removed(JOB));
                }
                sent
            }
        }
    }

    fn shallow() -> (atomos_testkit::shallow::Directory, Machine) {
        // A socket's path holds 107 bytes: a shallow directory (§5d rule 31).
        let directory = atomos_testkit::shallow::directory("manager").expect("a directory");
        let machine = Machine::under(directory.path());
        (directory, machine)
    }

    fn members(served: JoinHandle<Vec<String>>) -> Vec<String> {
        served.join().expect("the played manager")
    }

    /// Verifies: a unit is stopped and started anew to its jobs' ends, and
    /// its state and its main process's spawn are read. Technique: state
    /// transition (the job's answer, other signals, its end). Oracle: systemd's D-Bus
    /// interface, org.freedesktop.systemd1(5).
    #[test]
    fn a_unit_is_started_and_stopped_to_its_job_s_end() {
        let (_directory, machine) = shallow();
        let served = played(&machine, Played::Running);
        let mut manager = Manager::of(&machine, 1000).expect("connected");
        assert!(manager.running("app-x.service").expect("asked"));
        assert_eq!(
            manager.spawned("app-x.service").expect("spawned"),
            1_234_500_000
        );
        manager.stop("app-x.service").expect("stopped");
        manager.restart("app-x.service").expect("started anew");
        drop(manager);
        assert_eq!(
            members(served),
            [
                "Subscribe",
                "GetUnit",
                "Get",
                "GetUnit",
                "Get",
                "StopUnit",
                "RestartUnit"
            ]
        );
    }

    /// Verifies: what the manager refuses or does not do is said, never
    /// taken for done. Technique: partition (a unit not loaded, a job
    /// failed, no main process, an answer of another shape, no job's end,
    /// a connection that ends). Oracle: org.freedesktop.systemd1(5).
    #[test]
    fn what_the_manager_does_not_do_is_said() {
        let (_directory, machine) = shallow();
        let served = played(&machine, Played::Unloaded);
        let mut manager = Manager::of(&machine, 1000).expect("connected");
        assert!(!manager.running("app-x.service").expect("asked"));
        drop(manager);
        members(served);

        let (_directory, machine) = shallow();
        let served = played(&machine, Played::Failing);
        let mut manager = Manager::of(&machine, 1000).expect("connected");
        let error = manager.stop("app-x.service").expect_err("failed");
        assert_eq!(error.to_string(), "app-x.service's job ended failed");
        drop(manager);
        members(served);

        let (_directory, machine) = shallow();
        let served = played(&machine, Played::Garbled);
        let mut manager = Manager::of(&machine, 1000).expect("connected");
        assert_eq!(
            manager
                .stop("app-x.service")
                .expect_err("garbled")
                .to_string(),
            "the service manager answered StopUnit with no object path"
        );
        drop(manager);
        members(served);

        let (_directory, machine) = shallow();
        let served = played(&machine, Played::Garbled);
        let mut manager = Manager::of(&machine, 1000).expect("connected");
        assert_eq!(
            manager
                .running("app-x.service")
                .expect_err("garbled")
                .to_string(),
            "the service manager answered Get with no variant"
        );
        drop(manager);
        members(served);

        let (_directory, machine) = shallow();
        let served = played(&machine, Played::Silent);
        let mut manager = Manager::of(&machine, 1000).expect("connected");
        manager.job = std::time::Duration::ZERO;
        assert_eq!(
            manager
                .stop("app-x.service")
                .expect_err("unended")
                .to_string(),
            "app-x.service's job did not end within its time"
        );
        drop(manager);
        members(served);

        let (_directory, machine) = shallow();
        let served = played(&machine, Played::Closing);
        let mut manager = Manager::of(&machine, 1000).expect("connected");
        assert_eq!(
            manager
                .stop("app-x.service")
                .expect_err("closed")
                .to_string(),
            "the service manager did not answer StopUnit"
        );
        drop(manager);
        members(served);
    }

    /// Verifies: the system's manager is asked on its own private socket,
    /// as the person's is on hers, and a unit of it is started anew to its
    /// job's end. Technique: example (the system's socket played, none at
    /// the person's). Oracle: systemd's D-Bus interface,
    /// org.freedesktop.systemd1(5), and systemd.exec(5)'s
    /// `/run/systemd/private`.
    #[test]
    fn the_system_s_manager_starts_a_unit_anew_on_its_own_socket() {
        let (_directory, machine) = shallow();
        let served = played_at(&machine, SYSTEM, Played::Running);
        let mut manager = Manager::system(&machine).expect("connected");
        manager
            .restart("atomos-shell-overview.service")
            .expect("started anew");
        drop(manager);
        assert_eq!(members(served), ["Subscribe", "RestartUnit"]);
        assert!(!machine.path(&private(1000)).exists());
    }

    /// Verifies: a spawn the manager does not say is said, never taken for
    /// a moment. Technique: partition (a unit not loaded, no main process,
    /// an answer of another shape). Oracle: org.freedesktop.systemd1(5)'s
    /// `ExecMainStartTimestampMonotonic`.
    #[test]
    fn a_spawn_the_manager_does_not_say_is_said() {
        for (played, said) in [
            (
                Played::Unloaded,
                "the service manager answered GetUnit with no unit after its start",
            ),
            (
                Played::NoProcess,
                "the service manager answered Get with no main process's spawn",
            ),
            (
                Played::Garbled,
                "the service manager answered Get with no variant",
            ),
        ] {
            let (_directory, machine) = shallow();
            let served = super::tests::played(&machine, played);
            let mut manager = Manager::of(&machine, 1000).expect("connected");
            assert_eq!(
                manager
                    .spawned("app-x.service")
                    .expect_err("not said")
                    .to_string(),
                said,
                "{played:?}"
            );
            drop(manager);
            members(served);
        }
    }

    /// Verifies: a manager that refuses a call, its subscription, or is
    /// not there is said. Technique: partition (a call refused, the
    /// subscription refused, no socket). Oracle: org.freedesktop.systemd1(5)
    /// and the D-Bus specification's errors.
    #[test]
    fn a_manager_that_refuses_or_is_absent_is_said() {
        let (_directory, machine) = shallow();
        let served = played(&machine, Played::Denying);
        let mut manager = Manager::of(&machine, 1000).expect("connected");
        assert_eq!(
            manager
                .running("app-x.service")
                .expect_err("denied")
                .to_string(),
            "the service manager did not answer GetUnit"
        );
        drop(manager);
        assert_eq!(members(served), ["Subscribe", "GetUnit"]);

        let (_directory, machine) = shallow();
        let served = played(&machine, Played::Refusing);
        let error = Manager::of(&machine, 1000).expect_err("refused");
        assert_eq!(
            error.to_string(),
            "the service manager did not answer Subscribe"
        );
        members(served);

        let (_directory, machine) = shallow();
        let error = Manager::of(&machine, 1000).expect_err("no manager");
        assert!(
            error
                .to_string()
                .starts_with("the service manager at unix:path="),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: the environment the manager starts its units with is
    /// read, a variable set in it and taken out again; a garbled or
    /// refused answer is said. Technique: state transition (read, set,
    /// unset); partition (an answer of another shape, a refusal). Oracle:
    /// org.freedesktop.systemd1(5)'s `Environment`, `SetEnvironment` and
    /// `UnsetEnvironment`.
    #[test]
    fn the_manager_s_environment_is_read_set_and_unset() {
        let (_directory, machine) = shallow();
        let served = played(&machine, Played::Uncached);
        let mut manager = Manager::of(&machine, 1000).expect("connected");
        assert_eq!(
            manager.environment().expect("read"),
            ["LANG=C", "MESA_SHADER_CACHE_DISABLE=true"]
        );
        manager.set_environment("A=1").expect("set");
        manager.unset_environment("A").expect("unset");
        drop(manager);
        assert_eq!(
            members(served),
            ["Subscribe", "Get", "SetEnvironment", "UnsetEnvironment"]
        );
        let (_directory, machine) = shallow();
        let served = played(&machine, Played::Keeping);
        let mut manager = Manager::of(&machine, 1000).expect("connected");
        assert_eq!(
            manager
                .unset_environment("A")
                .expect_err("kept")
                .to_string(),
            "the service manager did not answer UnsetEnvironment"
        );
        drop(manager);
        members(served);
        let (_directory, machine) = shallow();
        let served = played(&machine, Played::NoProcess);
        let mut manager = Manager::of(&machine, 1000).expect("connected");
        assert_eq!(
            manager.environment().expect_err("no list").to_string(),
            "the service manager answered Get with no environment"
        );
        drop(manager);
        members(served);
    }

    /// Verifies: only the manager's `JobRemoved` of the job waited for
    /// ends the wait. Technique: partition (another member, another job,
    /// another shape). Oracle: org.freedesktop.systemd1(5)'s signal.
    #[test]
    fn only_the_job_s_own_removal_ends_its_wait() {
        let signal = |member: &str, body: Vec<Value>| {
            Message::signal(PATH, INTERFACE, member)
                .and_then(|signal| signal.with_body(body))
                .expect("a signal")
        };
        let path = |text: &str| Value::ObjectPath(ObjectPath::read(text).expect("a path"));
        let body = |job: &str| {
            vec![
                Value::Uint32(1),
                path(job),
                Value::from("u.service"),
                Value::from("done"),
            ]
        };
        let job = "/org/freedesktop/systemd1/job/1";
        assert_eq!(
            removed(&signal("JobRemoved", body(job)), job).as_deref(),
            Some("done")
        );
        assert_eq!(removed(&signal("JobNew", body(job)), job), None);
        assert_eq!(
            removed(
                &signal("JobRemoved", body("/org/freedesktop/systemd1/job/2")),
                job
            ),
            None
        );
        assert_eq!(
            removed(&signal("JobRemoved", vec![Value::from("x")]), job),
            None
        );
        assert_eq!(signal("JobRemoved", body(job)).kind(), Kind::Signal);
        assert_eq!(private(1000), "/run/user/1000/systemd/private");
        assert!(Path::new(&private(1000)).is_absolute());
    }
}
