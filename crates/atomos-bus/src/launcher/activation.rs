// SPDX-License-Identifier: Apache-2.0

//! A person's bus's activation, the launcher's half (decision 0228,
//! amended 2026-12-26; the owner, 2026-12-23 08:02 and 08:22: no manager
//! of the person's own, the system's manager starts a person's programs):
//! the names the bus may start compiled from the image's service files,
//! and each started, when the broker asks it, as the person's unit of the
//! system's manager.
//!
//! **Compiled** ([`compiled`]): every file of [`SERVICES`], the image's
//! own directory -- read-only, root's -- read by the one reader of a
//! service file (`atomos_dbus::service`), and its unit mapped to the
//! person's instance of it by the one mapping
//! (`atomos_peer::unit::person_instance`: `SystemdService=dconf.service`
//! starts `dconf@<uid>.service`). A file either refuses is left out and
//! said, with its path and why, and so is one past the
//! `atomos_dbus::service::MOST` names a bus may start -- the image's check
//! refuses both before (`atomos_engine::audit`), so a release image has
//! none. systemd's own name is no name the person's bus starts: its file,
//! which systemd installs in the session's directory, is passed over
//! without a word, as it is no fault. Unlike
//! `dbus-daemon`, which reads a session's files also from the person's own
//! directories and `$XDG_DATA_DIRS`, the person's bus reads the image's
//! alone: what a person's own file names, the person could start directly,
//! and the bus would start it in a unit of the system's manager.
//!
//! **Started** ([`Activator`]): `StartUnit` of the name's unit, in mode
//! `replace`, on the system's manager over the system bus, through the one
//! client of systemd (`atomos_systemd_client`, D-20261223-0653), under the
//! authority entry the session's units are written with (01-sessionunits);
//! never a transient unit, never a unit of a person's own manager. The
//! launcher subscribes to the manager's signals and reads each job's end
//! (`JobRemoved`) as it comes, in its one loop, and answers the broker
//! every start it asked ([`Outcome`]): a job ended `done` or `skipped` --
//! as `dbus-broker` 37 counts both -- leaves the name to be taken; any
//! other end, a refusal of the call by the manager or the bus, a manager
//! gone from the bus, and a system bus that cannot be reached or closes
//! fail the start ([`Failure`]), and the broker answers what waited with
//! it. A manager executed anew (`daemon-reexec`) leaves the bus -- its
//! name's owner goes, and then comes under a new unique name -- and keeps
//! its jobs and its subscribers: the starts under way wait for it for
//! [`RETURN`], and it is followed to its new name; a manager gone for
//! longer fails them. Reaching the system bus holds the
//! launcher's one loop at most [`REACH`], and after it failed the launcher
//! fails each start at once for [`BACK_OFF`], so that a hung system bus
//! never keeps the person's connections from their verdicts. systemd's own refusal is passed on
//! as it said it, its error's name and its text, as `dbus-daemon` passes
//! on systemd's `ActivationFailure`; a job's end other than `done` is
//! `org.freedesktop.DBus.Error.TimedOut` for `timeout`, and
//! `org.freedesktop.DBus.Error.Spawn.Failed` for every other, the end
//! named in the text.

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_dbus::connection::Connection;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ErrorName;
use atomos_dbus::service::{self, Activation};
use atomos_dbus::specified::{BUS, SERVICE_UNKNOWN, SPAWN_FAILED, TIMED_OUT};
use atomos_monotonic::{Monotonic, Now};
use atomos_namespace::ReverseDomainName;
use atomos_syscall_process::bounded;
use atomos_systemd_client::Answer;
use atomos_systemd_client::manager::{self, Instance, Job, JobRemoved, Mode};

use crate::broker::Failed;
use crate::controller::LONGEST_TEXT;

/// Where the image lays the service files of a person's bus.
pub const SERVICES: &str = "/usr/share/dbus-1/services";

/// How long reaching the system's manager may hold the launcher's one loop
/// -- to connect to the system bus, add its rules, be told the manager's
/// owner and subscribe, all within it --, and sending it a call: 2 s, a
/// fifth of the 10 s a connection may wait for its verdict, which the loop
/// gives meanwhile to nobody; the system bus answers in milliseconds.
pub const REACH: Duration = Duration::from_secs(2);

/// How long after the system's manager could not be reached a start fails
/// at once, without trying again: 10 s, so that a hung system bus holds
/// the loop at most a fifth of the time ([`REACH`]).
pub const BACK_OFF: Duration = Duration::from_secs(10);

/// How long the system's manager may be gone from the system bus while
/// starts are under way: 10 s. A manager executed anew (`daemon-reexec`,
/// as a package's upgrade asks) frees its connection before it reads its
/// state back, and comes back under a new unique name with its jobs and
/// subscribers kept, within a second or two; one gone for longer has
/// ended its jobs with it, and every start under way fails.
pub const RETURN: Duration = Duration::from_secs(10);

/// The names a person's bus may start, each with the unit that starts it,
/// and what the compiling left out, each said with its file and why.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Activatable {
    /// Each name, and the person's unit that starts it.
    pub units: BTreeMap<String, String>,
    /// What was left out, each a line for the journal.
    pub left_out: Vec<String>,
}

/// The names the bus of `person` may start, compiled from the service
/// files in `directory`, in the order of their names.
#[must_use]
pub fn compiled(directory: &Path, person: u32) -> Activatable {
    let mut activatable = Activatable::default();
    let files = match std::fs::read_dir(directory) {
        Ok(entries) => {
            let mut files: Vec<PathBuf> = entries
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .filter(|path| {
                    path.extension()
                        .is_some_and(|extension| extension == "service")
                })
                .collect();
            files.sort();
            files
        }
        Err(error) => {
            activatable.left_out.push(format!(
                "the service files in {} could not be read, and the bus starts no name: {}",
                directory.display(),
                atomos_error::said(&error)
            ));
            return activatable;
        }
    };
    for path in files {
        match one(&path, person) {
            Ok(Some((name, _))) if activatable.units.len() >= service::MOST => {
                activatable.left_out.push(format!(
                    "{} is left out: the bus starts {} names at most, and {name} is one more",
                    path.display(),
                    service::MOST
                ));
            }
            Ok(Some((name, unit))) => {
                activatable.units.insert(name, unit);
            }
            // systemd's own name, which systemd takes by itself and no bus
            // starts: its file is in every image, and no fault to say.
            Ok(None) => {}
            Err(error) => activatable.left_out.push(format!(
                "{} is left out: {}",
                path.display(),
                atomos_error::said(&error)
            )),
        }
    }
    activatable
}

atomos_error::error! {
    /// Why a service file is left out.
    #[derive(Debug)]
    pub enum LeftOut {
        /// Its name is no UTF-8 text, and so names no bus name.
        #[error("its name is no text")]
        Named,
        /// It could not be read whole as text.
        #[error("it could not be read as text")]
        Unread(#[source] bounded::Unreadable),
        /// It is no service file a bus starts a service by.
        #[error(transparent)]
        Refused(#[from] service::Error),
        /// Its unit is none a person's instance can be made of.
        #[error(transparent)]
        Unit(#[from] atomos_peer::unit::Error),
    }
}

/// The name the service file at `path` makes activatable and the unit of
/// `person`'s that starts it; `None` for systemd's own.
fn one(path: &Path, person: u32) -> Result<Option<(String, String)>, LeftOut> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(LeftOut::Named)?;
    let longest = u64::try_from(service::LONGEST).unwrap_or(u64::MAX);
    let text = bounded::read_file_text(path, longest).map_err(|error| match error {
        bounded::Unreadable::Read(bounded::Error::Longer { .. }) => {
            LeftOut::Refused(service::Error::Long)
        }
        error => LeftOut::Unread(error),
    })?;
    let read = service::read(file_name, &text)?;
    match read.activation {
        Activation::Awaited => Ok(None),
        Activation::Unit(unit) => Ok(Some((
            read.name,
            atomos_peer::unit::person_instance(&unit, person)?,
        ))),
    }
}

/// Why a name's start failed: the error what waited for it is answered
/// with, and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The error's name: the launcher's own, or systemd's as it came.
    pub error: Failed,
    /// What it says, cut to [`LONGEST_TEXT`] bytes.
    pub text: String,
}

impl Failure {
    /// The launcher's own failure `error`, a name it coins, saying `text`,
    /// cut at a character's end.
    #[must_use]
    pub fn new(error: ReverseDomainName, text: &str) -> Self {
        Self::cut(Failed::Coined(error), text)
    }

    /// The failure systemd answered a start with, the error `error` read
    /// off its wire, relayed as it came (decision 0319), saying `text`
    /// cut at a character's end.
    #[must_use]
    pub fn relayed(error: &ErrorName, text: &str) -> Self {
        Self::cut(Failed::Relayed(error.clone()), text)
    }

    /// The failure `error`, saying `text` cut at a character's end.
    fn cut(error: Failed, text: &str) -> Self {
        Self {
            error,
            text: text[..text.floor_char_boundary(LONGEST_TEXT)].to_owned(),
        }
    }

    /// A name the launcher does not start.
    #[must_use]
    pub fn unknown(name: &str) -> Self {
        Self::new(
            SERVICE_UNKNOWN,
            &format!(
                "{name} is no name the bus starts: its service file is gone since the bus was compiled"
            ),
        )
    }
}

/// What came of a start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Its unit's start job ended as it should: the name is the unit's to
    /// take.
    Started {
        /// The name.
        name: String,
        /// Its unit.
        unit: String,
    },
    /// It failed.
    Failed {
        /// The name.
        name: String,
        /// Why.
        failure: Failure,
    },
}

/// A start under way: its name and its unit.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Starting {
    name: String,
    unit: String,
}

impl Starting {
    /// It failed with the launcher's own `error`, saying `text`.
    fn failed(self, error: ReverseDomainName, text: &str) -> Outcome {
        Outcome::Failed {
            failure: Failure::new(error, text),
            name: self.name,
        }
    }

    /// It failed as systemd said, the error `error` saying `text`.
    fn relayed(self, error: &ErrorName, text: &str) -> Outcome {
        Outcome::Failed {
            failure: Failure::relayed(error, text),
            name: self.name,
        }
    }
}

/// The starts the system's manager was asked and has not ended, and what
/// each answer and signal of the system bus ends of them: what the
/// launcher hears of the manager, apart from the connection it comes on.
#[derive(Debug)]
struct Starts {
    /// The manager's unique name, the one sender its job ends are heard
    /// from, followed to a new one where the manager is executed anew.
    owner: String,
    /// Until when the manager, gone from the bus, is waited for to come
    /// back with the starts under way ([`RETURN`]).
    awaited: Option<Instant>,
    /// The `StartUnit` calls answered not yet, by their serials.
    asked: BTreeMap<NonZeroU32, (Starting, Answer<Job>)>,
    /// The jobs queued and not yet ended, by their objects, each with every
    /// start it ends: the manager adds the start of a unit already being
    /// started to that unit's job, so that two names of one unit wait for
    /// one job.
    jobs: BTreeMap<String, Vec<Starting>>,
}

impl Starts {
    /// None yet, the manager the unique name `owner`.
    const fn new(owner: String) -> Self {
        Self {
            owner,
            awaited: None,
            asked: BTreeMap::new(),
            jobs: BTreeMap::new(),
        }
    }

    /// How long from `now` until the manager, gone from the bus, is waited
    /// for no more: none where it is there.
    fn timeout(&self, now: Instant) -> Option<Duration> {
        self.awaited
            .map(|until| until.saturating_duration_since(now))
    }

    /// The starts under way, failed where the manager has been gone from
    /// the bus for [`RETURN`] by `now`.
    fn expire(&mut self, now: Instant) -> Vec<Outcome> {
        match self.awaited {
            Some(until) if until <= now => {
                self.awaited = None;
                self.lost(&format!(
                    "the system's manager left the system bus, {} with it, and did not come back \
                     within {} s",
                    self.owner,
                    RETURN.as_secs()
                ))
            }
            _ => Vec::new(),
        }
    }

    /// What `message` ends: a `StartUnit` answered -- its job queued, or
    /// the call refused by the manager or the bus --, or a job's end;
    /// anything else, and a job's end from another than the manager, passed
    /// over. The manager gone from the bus is waited for from then on
    /// ([`Starts::expire`]), and followed to its new name where it comes
    /// back.
    fn heard(&mut self, message: &Message, now: Instant) -> Vec<Outcome> {
        if let Some(owner) = manager::owner_now(message) {
            if owner.is_empty() {
                self.awaited.get_or_insert(now + RETURN);
            } else {
                self.owner = owner;
                self.awaited = None;
            }
            return Vec::new();
        }
        if let Some(removed) = JobRemoved::read(message, &self.owner) {
            let starts = self
                .jobs
                .remove(&removed.job.path().to_string())
                .unwrap_or_default();
            return starts
                .into_iter()
                .map(|starting| match removed.result.as_str() {
                    "done" | "skipped" => Outcome::Started {
                        name: starting.name,
                        unit: starting.unit,
                    },
                    result => {
                        let text = format!(
                            "the start job of {}, which owns {}, ended {result}",
                            starting.unit, starting.name
                        );
                        let error = if result == "timeout" {
                            TIMED_OUT
                        } else {
                            SPAWN_FAILED
                        };
                        starting.failed(error, &text)
                    }
                })
                .collect();
        }
        let answered = matches!(message.kind(), Kind::MethodReturn | Kind::Error)
            && message
                .sender()
                .is_some_and(|sender| **sender == *self.owner || **sender == *BUS.word());
        let Some((starting, answer)) = message
            .reply_serial()
            .filter(|_| answered)
            .and_then(|serial| self.asked.remove(&serial))
        else {
            return Vec::new();
        };
        // An error the bus decoded names its error -- the decoder refuses one
        // without (`atomos_dbus::message`) -- and is relayed by that name.
        match (message.kind(), message.error_name(), answer.read(message)) {
            (_, _, Ok(job)) => {
                self.jobs
                    .entry(job.path().to_string())
                    .or_default()
                    .push(starting);
                Vec::new()
            }
            (Kind::Error, Some(error), Err(_)) => {
                let text = message.error_text().unwrap_or_default();
                vec![starting.relayed(error, text)]
            }
            (_, _, Err(why)) => {
                let text = format!(
                    "the system's manager did not start {}: {}",
                    starting.unit,
                    atomos_error::said(&why)
                );
                vec![starting.failed(SPAWN_FAILED, &text)]
            }
        }
    }

    /// Every start under way failed, for the reason `said`.
    fn lost(&mut self, said: &str) -> Vec<Outcome> {
        let asked = std::mem::take(&mut self.asked)
            .into_values()
            .map(|(starting, _)| starting);
        let jobs = std::mem::take(&mut self.jobs).into_values().flatten();
        asked
            .chain(jobs)
            .map(|starting| {
                let text = format!(
                    "{said} while {} was started for {}",
                    starting.unit, starting.name
                );
                starting.failed(SPAWN_FAILED, &text)
            })
            .collect()
    }
}

/// The system's manager, as the launcher asks it: its connection shared
/// with the source the launcher's loop waits on it by.
#[derive(Debug)]
struct Manager {
    connection: Rc<RefCell<Connection>>,
    starts: Starts,
}

impl Manager {
    /// The system's manager on the bus at `address`, reached within
    /// [`REACH`]: connected, told when its name changes owner and when a
    /// job ends, its owner asked, and subscribed to its signals.
    fn reached(address: &str) -> Result<Self, atomos_systemd_client::Error> {
        let deadline = Instant::now() + REACH;
        let left = || deadline.saturating_duration_since(Instant::now());
        let mut connection = Connection::open(address, left())?;
        connection.add_match(&manager::owner_changed()?, left())?;
        connection.add_match(&manager::jobs_removed(Instance::System)?, left())?;
        let owner = manager::owner()?.on(&mut connection, left())?;
        manager::subscribe(Instance::System)?.on(&mut connection, left())?;
        Ok(Self {
            connection: Rc::new(RefCell::new(connection)),
            starts: Starts::new(owner.to_string()),
        })
    }
}

/// The launcher's way to the system's manager, made when the first name is
/// to be started and again after it closed.
#[derive(Debug)]
pub struct Activator {
    /// The system bus's address.
    address: String,
    manager: Option<Manager>,
    /// Until when a start fails at once, and why: the manager could not be
    /// reached.
    backing_off: Option<(Instant, String)>,
    /// What came of starts, not yet handed on.
    outcomes: VecDeque<Outcome>,
    /// The clock its waits are reckoned on: the machine's, or a test's.
    clock: Rc<dyn Now>,
}

impl Activator {
    /// An activator that asks the manager on the bus at `address`, on the
    /// machine's clock.
    #[must_use]
    pub fn new(address: String) -> Self {
        Self::on(address, Rc::new(Monotonic))
    }

    /// An activator that asks the manager on the bus at `address`, its
    /// waits reckoned on `clock`.
    #[must_use]
    pub fn on(address: String, clock: Rc<dyn Now>) -> Self {
        Self {
            address,
            manager: None,
            backing_off: None,
            outcomes: VecDeque::new(),
            clock,
        }
    }

    /// Now, on its clock: what [`Activator::timeout`] is asked at.
    #[must_use]
    pub fn now(&self) -> Instant {
        self.clock.now()
    }

    /// The connection the manager's answers come on, while it is asked
    /// something: what the launcher's loop waits on, as a source
    /// (`atomos_dbus::waiting::Source`) that is dispatched at once while
    /// it holds an answer read with another.
    #[must_use]
    pub fn connection(&self) -> Option<&Rc<RefCell<Connection>>> {
        self.manager.as_ref().map(|manager| &manager.connection)
    }

    /// How long from `now` the launcher's loop may wait before it looks at
    /// the starts again ([`Activator::outcomes`]): until a manager gone
    /// from the bus is waited for no more; none where nothing is waited for.
    #[must_use]
    pub fn timeout(&self, now: Instant) -> Option<Duration> {
        self.manager
            .as_ref()
            .and_then(|manager| manager.starts.timeout(now))
    }

    /// Whether something is here to be handled without waiting: an
    /// outcome, or an answer read with another.
    #[must_use]
    pub fn pending(&self) -> bool {
        !self.outcomes.is_empty()
            || self
                .manager
                .as_ref()
                .is_some_and(|manager| manager.connection.borrow().pending())
    }

    /// The manager's answers cannot be waited for, as `said` says: its
    /// connection given up, and every start under way failed, as where
    /// the connection failed; it is made again for the next.
    pub fn give_up(&mut self, said: &str) {
        if let Some(manager) = self.manager.take() {
            self.given_up(manager, said);
        }
    }

    /// `manager`'s connection given up, for the reason `said`: every start
    /// under way failed with it.
    fn given_up(&mut self, mut manager: Manager, said: &str) {
        let lost = manager
            .starts
            .lost(&format!("the system bus failed: {said}"));
        self.outcomes.extend(lost);
    }

    /// `name` to be started by `unit`: `StartUnit` sent, its answer and its
    /// job's end read as they come ([`Activator::outcomes`]); a start that
    /// cannot be asked failed at once.
    pub fn start(&mut self, name: &str, unit: &str) {
        let starting = Starting {
            name: name.to_owned(),
            unit: unit.to_owned(),
        };
        let now = self.clock.now();
        if let Some((until, why)) = &self.backing_off {
            if now < *until {
                let text = format!(
                    "the system's manager could not be reached, asked again after {} s: {why}",
                    BACK_OFF.as_secs()
                );
                self.outcomes
                    .push_back(starting.failed(SPAWN_FAILED, &text));
                return;
            }
            self.backing_off = None;
        }
        let mut manager = match self.manager.take() {
            Some(manager) => manager,
            None => match Manager::reached(&self.address) {
                Ok(manager) => manager,
                Err(error) => {
                    let said = atomos_error::said(&error);
                    let text = format!("the system's manager could not be reached: {said}");
                    self.outcomes
                        .push_back(starting.failed(SPAWN_FAILED, &text));
                    self.backing_off = Some((now + BACK_OFF, said));
                    return;
                }
            },
        };
        let sent = manager::start_unit(Instance::System, unit, Mode::Replace).and_then(|call| {
            let (message, answer) = call.into_parts();
            let serial = manager.connection.borrow_mut().send(&message, REACH)?;
            Ok((serial, answer))
        });
        match sent {
            Ok((serial, answer)) => {
                manager.starts.asked.insert(serial, (starting, answer));
                self.manager = Some(manager);
            }
            Err(error) => {
                let said = atomos_error::said(&error);
                let text = format!("the system's manager could not be asked: {said}");
                self.outcomes
                    .push_back(starting.failed(SPAWN_FAILED, &text));
                // The connection given up, with every start under way.
                self.given_up(manager, &said);
            }
        }
    }

    /// What came of the starts: each answer and job's end that came read,
    /// with what came of starts before. A connection that failed fails
    /// every start under way, and is made again for the next; so does a
    /// manager gone from the bus for [`RETURN`].
    pub fn outcomes(&mut self) -> Vec<Outcome> {
        while let Some(mut manager) = self.manager.take() {
            let received = manager.connection.borrow_mut().receive(Duration::ZERO);
            match received {
                Ok(Some(message)) => {
                    let heard = manager.starts.heard(&message, self.clock.now());
                    self.outcomes.extend(heard);
                    self.manager = Some(manager);
                }
                Ok(None) => {
                    self.manager = Some(manager);
                    break;
                }
                // The connection given up, with every start under way.
                Err(error) => self.given_up(manager, &atomos_error::said(&error)),
            }
        }
        let now = self.clock.now();
        if let Some(manager) = self.manager.as_mut() {
            let expired = manager.starts.expire(now);
            self.outcomes.extend(expired);
        }
        self.outcomes.drain(..).collect()
    }
}

#[cfg(test)]
pub(in crate::launcher) mod tests {
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::rc::Rc;
    use std::time::{Duration, Instant};

    use atomos_dbus::message::Message;
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::service;
    use atomos_dbus::specified::{ACCESS_DENIED, BUS, BUS_PATH, SPAWN_FAILED, TIMED_OUT};
    use atomos_dbus::value::Value;
    use atomos_dbus::waiting::Source;
    use atomos_event_loop::{EventLoop, PostAction};
    use atomos_monotonic::{Moved, Now};
    use atomos_namespace::{ReverseDomainName, Standard};
    use atomos_systemd_client::manager::{self, Instance, Mode};
    use atomos_testkit::bus::{Client, Scripted};
    use atomos_testkit::timeout::Timeout;

    use super::{Activator, Failure, Outcome, RETURN, Starting, Starts, compiled};
    use crate::broker::Failed;
    use crate::controller::LONGEST_TEXT;

    /// The person the tests compile for.
    const PERSON: u32 = 1000;

    /// The manager's unique name in the tests.
    const MANAGER: &str = ":1.5";

    /// A service file of `name` whose group holds `lines`.
    fn service_file(directory: &Path, file: &str, lines: &str) {
        std::fs::write(directory.join(file), format!("[D-BUS Service]\n{lines}")).expect("written");
    }

    /// Requirement: the launcher compiles the names a person's bus starts
    /// from the image's service files, each the person's instance of the
    /// unit its file names, and leaves out and says every file it cannot
    /// start a name by, with why -- but systemd's own, which every image
    /// carries and is no fault, passed over without a word (the brief
    /// sessionactivation, item 1; decision 0228, amended 2026-12-26; the
    /// review of 2026-12-26, finding 4). Technique: equivalence
    /// partitioning -- a valid file, one without `SystemdService=`, a name
    /// given twice, a file not named for its name, a unit the person's
    /// instance cannot be made of, systemd's own name, a file that is no
    /// text, one too long, a file that is no service file. Oracle:
    /// `atomos_peer::unit::person_instance` and the reader's refusals.
    #[test]
    fn the_names_are_compiled_and_each_file_left_out_is_said_with_why() {
        let directory = tempfile::tempdir().expect("a directory");
        let here = directory.path();
        service_file(
            here,
            "ca.desrt.dconf.service",
            "Name=ca.desrt.dconf\nExec=/bin/false\nSystemdService=dconf.service\n",
        );
        service_file(
            here,
            "org.example.NoUnit.service",
            "Name=org.example.NoUnit\nExec=/usr/libexec/no-unit\n",
        );
        service_file(
            here,
            "org.example.Twice.service",
            "Name=org.example.Twice\nName=org.example.Twice\nSystemdService=a.service\n",
        );
        service_file(
            here,
            "org.example.Other.service",
            "Name=org.example.Misnamed\nSystemdService=a.service\n",
        );
        service_file(
            here,
            "org.example.Instance.service",
            "Name=org.example.Instance\nSystemdService=a@b.service\n",
        );
        service_file(
            here,
            "org.freedesktop.systemd1.service",
            "Name=org.freedesktop.systemd1\nExec=/bin/false\nUser=root\n",
        );
        std::fs::write(here.join("org.example.Binary.service"), [0xff, 0xfe]).expect("written");
        service_file(
            here,
            "org.example.Long.service",
            &format!(
                "Name=org.example.Long\nSystemdService=a.service\n{}",
                "#".repeat(service::LONGEST)
            ),
        );
        std::fs::write(here.join("README"), "no service file").expect("written");
        let activatable = compiled(here, PERSON);
        assert_eq!(
            activatable.units.into_iter().collect::<Vec<_>>(),
            [("ca.desrt.dconf".to_owned(), "dconf@1000.service".to_owned())]
        );
        let left_out = activatable.left_out;
        for (file, why) in [
            ("org.example.Binary.service", "it could not be read as text"),
            (
                "org.example.Instance.service",
                "is no unit a person's instance",
            ),
            ("org.example.Long.service", "it is longer than 65536 bytes"),
            (
                "org.example.NoUnit.service",
                "it names no unit (SystemdService=)",
            ),
            (
                "org.example.Other.service",
                "is not named org.example.Misnamed.service",
            ),
            ("org.example.Twice.service", "gives Name twice"),
        ] {
            let path = here.join(file);
            assert!(
                left_out.iter().any(|line| line
                    .starts_with(&format!("{} is left out: ", path.display()))
                    && line.contains(why)),
                "{file}: {left_out:?}"
            );
        }
        assert_eq!(left_out.len(), 6, "systemd's own file unsaid: {left_out:?}");
        // A directory that cannot be read starts no name, and says so.
        let gone = compiled(&here.join("gone"), PERSON);
        assert!(gone.units.is_empty());
        assert!(gone.left_out[0].contains("could not be read, and the bus starts no name"));
    }

    /// Requirement: a bus starts at most `atomos_dbus::service::MOST`
    /// names, and says each file past them (the controller's bound on
    /// starts in flight). Technique: boundary value analysis, the bound
    /// and one past it. Oracle: `service::MOST`.
    #[test]
    fn a_bus_starts_its_bound_of_names_and_says_the_one_past_it() {
        let directory = tempfile::tempdir().expect("a directory");
        for index in 0..=service::MOST {
            let name = format!("org.example.N{index:03}");
            service_file(
                directory.path(),
                &format!("{name}.service"),
                &format!("Name={name}\nSystemdService=n{index}.service\n"),
            );
        }
        let activatable = compiled(directory.path(), PERSON);
        assert_eq!(activatable.units.len(), service::MOST);
        let [past] = &activatable.left_out[..] else {
            panic!("one left out: {:?}", activatable.left_out)
        };
        assert!(past.contains(&format!(
            "the bus starts {} names at most, and org.example.N{:03} is one more",
            service::MOST,
            service::MOST
        )));
    }

    /// Requirement: what a failure says is cut to the controller's bound,
    /// at a character's end (the controller's bound on what is in flight).
    /// Technique: boundary value analysis, at the bound, one past it, and
    /// a character across it. Oracle: [`LONGEST_TEXT`].
    #[test]
    fn a_failure_s_text_is_cut_to_its_bound_at_a_character_s_end() {
        let at = "x".repeat(LONGEST_TEXT);
        assert_eq!(Failure::new(SPAWN_FAILED, &at).text, at);
        assert_eq!(Failure::new(SPAWN_FAILED, &format!("{at}y")).text, at);
        let across = format!("{}\u{e4}", "x".repeat(LONGEST_TEXT - 1));
        assert_eq!(
            Failure::new(SPAWN_FAILED, &across).text,
            "x".repeat(LONGEST_TEXT - 1)
        );
        let unknown = Failure::unknown("org.example.Gone");
        assert_eq!(
            unknown.error.word(),
            "org.freedesktop.DBus.Error.ServiceUnknown"
        );
        assert!(
            unknown
                .text
                .starts_with("org.example.Gone is no name the bus starts")
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: what a failure says is cut to the controller's
        /// bound, at a character's end. Technique: property, texts about as
        /// long as the bound ending in any characters. Oracle: invariant,
        /// the longest beginning of whole characters within the bound.
        #[test]
        fn a_failure_s_text_keeps_the_longest_whole_characters_within_its_bound(
            short in 0usize..8,
            tail in "\\PC{0,8}",
        ) {
            let text = format!("{}{tail}", "x".repeat(LONGEST_TEXT - short));
            let kept = Failure::new(SPAWN_FAILED, &text).text;
            proptest::prop_assert!(text.starts_with(&kept));
            proptest::prop_assert!(kept.len() <= LONGEST_TEXT);
            let next = text[kept.len()..].chars().next();
            proptest::prop_assert!(next.is_none_or(|next| kept.len() + next.len_utf8() > LONGEST_TEXT));
        }
    }

    /// Requirement: a start the system's manager cannot be asked for fails
    /// at once and says why, and for [`super::BACK_OFF`] after it each start
    /// fails without the system bus being tried again, so that a system bus
    /// that answers nothing holds the launcher's loop at most once
    /// (decision 0228, amended 2026-12-26). Technique: state transition,
    /// unreached to backing off. Oracle: the module's bound on reaching the
    /// system bus.
    #[test]
    fn a_start_the_manager_cannot_be_asked_for_fails_and_backs_off() {
        let mut activator = Activator::new(atomos_testkit::bus::CLOSED.to_owned());
        assert!(!activator.pending());
        activator.start("org.example.A", "a@1000.service");
        assert!(activator.pending(), "the failure is to be handled at once");
        assert!(activator.connection().is_none(), "no connection kept");
        activator.start("org.example.B", "b@1000.service");
        let outcomes = activator.outcomes();
        let texts: Vec<(&str, &str)> = outcomes
            .iter()
            .map(|outcome| match outcome {
                Outcome::Failed { name, failure } => {
                    assert_eq!(failure.error, Failed::Coined(SPAWN_FAILED));
                    (name.as_str(), failure.text.as_str())
                }
                Outcome::Started { .. } => panic!("started: {outcome:?}"),
            })
            .collect();
        let [(first, reached), (second, backed_off)] = texts[..] else {
            panic!("two failures: {outcomes:?}")
        };
        assert_eq!((first, second), ("org.example.A", "org.example.B"));
        assert!(
            reached.starts_with("the system's manager could not be reached: "),
            "{reached}"
        );
        assert!(
            backed_off
                .starts_with("the system's manager could not be reached, asked again after 10 s: "),
            "{backed_off}"
        );
        assert!(!activator.pending());
        assert_eq!(activator.outcomes(), Vec::<Outcome>::new());
        // The back-off over, as its end were now: the manager is tried
        // again, and backed off from anew.
        activator.backing_off = activator
            .backing_off
            .take()
            .map(|(_, why)| (Instant::now(), why));
        activator.start("org.example.C", "c@1000.service");
        assert!(matches!(
            &activator.outcomes()[..],
            [Outcome::Failed { name, failure }]
                if name == "org.example.C"
                    && failure.text.starts_with("the system's manager could not be reached: ")
        ));
        assert!(activator.backing_off.is_some());
    }

    /// A system bus, scripted, on which the manager is reached as
    /// [`super::Manager::reached`] reaches it: each match added, its owner
    /// said as [`MANAGER`], its signals subscribed to. The `StartUnit` that
    /// comes next, read.
    pub(in crate::launcher) fn reached(client: &mut Client) -> Message {
        client.authenticate(true);
        client.welcome();
        for member in ["AddMatch", "AddMatch", "GetNameOwner", "Subscribe"] {
            let call = client.message();
            assert_eq!(call.member().map(AsRef::as_ref), Some(member));
            let body = if member == "GetNameOwner" {
                vec![MANAGER.into()]
            } else {
                Vec::new()
            };
            client.answer(&call, body);
        }
        client.message()
    }

    /// Requirement: a system bus that fails under a start under way fails
    /// it, and every other, saying why -- whether it fails as the next
    /// start is sent or as an answer is read -- and the next start reaches
    /// the manager anew (decision 0228, amended 2026-12-26). Technique:
    /// fault injection, the bus's connection closed after `StartUnit` came.
    /// Oracle: the outcomes' errors and texts.
    #[test]
    fn a_system_bus_that_fails_under_a_start_fails_every_start_under_way() {
        // Closed before the next start is sent.
        let bus = Scripted::serve(|client| {
            let start = reached(client);
            assert_eq!(start.member().map(AsRef::as_ref), Some("StartUnit"));
        });
        let mut activator = Activator::new(bus.address().to_owned());
        activator.start("org.example.A", "a@1000.service");
        assert!(activator.connection().is_some(), "the manager is kept");
        bus.ended();
        activator.start("org.example.B", "b@1000.service");
        assert!(activator.connection().is_none(), "the manager is given up");
        let outcomes = activator.outcomes();
        assert_eq!(
            said(outcomes.clone()),
            [
                (
                    "org.example.B".to_owned(),
                    Some(SPAWN_FAILED.word().to_owned())
                ),
                (
                    "org.example.A".to_owned(),
                    Some(SPAWN_FAILED.word().to_owned())
                ),
            ]
        );
        assert!(matches!(
            &outcomes[..],
            [
                Outcome::Failed { failure: asked, .. },
                Outcome::Failed { failure: lost, .. },
            ] if asked.text.starts_with("the system's manager could not be asked: ")
                && lost.text.starts_with("the system bus failed: ")
                && lost.text.ends_with("while a@1000.service was started for org.example.A")
        ));
        // Closed as the answer is read.
        let bus = Scripted::serve(|client| {
            reached(client);
        });
        let mut activator = Activator::new(bus.address().to_owned());
        activator.start("org.example.C", "c@1000.service");
        bus.ended();
        assert!(matches!(
            &activator.outcomes()[..],
            [Outcome::Failed { name, failure }]
                if name == "org.example.C"
                    && failure.error == Failed::Coined(SPAWN_FAILED)
                    && failure.text.starts_with("the system bus failed: ")
        ));
        assert!(activator.connection().is_none(), "the manager is given up");
    }

    /// Verifies: REQ-BUS-157. Technique: boundary, the activator's clock
    /// moved to [`RETURN`] after the manager left. Oracle: the outcome, and
    /// the wait the launcher is told.
    ///
    /// A manager gone from the bus is waited for on the activator's clock:
    /// a test's, which stands still, tells a wait of exactly [`RETURN`];
    /// moved by it, every start under way fails, with no real wait.
    #[test]
    fn a_manager_gone_is_waited_for_on_the_activator_s_clock() {
        let bus = Scripted::serve(|client| {
            let _start = reached(client);
            client.send(&moved(MANAGER, ""));
            // Held open until the activator is done with it.
            let _closed = client.read_some();
        });
        let clock = Rc::new(Moved::new());
        let mut activator =
            Activator::on(bus.address().to_owned(), Rc::clone(&clock) as Rc<dyn Now>);
        activator.start("org.example.G", "g@1000.service");
        let kept = Rc::clone(activator.connection().expect("the manager is kept"));
        let mut event_loop = EventLoop::<bool>::new().expect("a loop");
        event_loop
            .handle()
            .insert_source(
                Source::new(kept).expect("a source"),
                |(), came: &mut bool| {
                    *came = true;
                    PostAction::Continue
                },
            )
            .expect("inserted");
        while activator.timeout(activator.now()).is_none() {
            let mut came = false;
            event_loop
                .dispatch(Some(Timeout::Answer.duration()), &mut came)
                .expect("a turn");
            assert!(came, "the manager said nothing more");
            assert_eq!(activator.outcomes(), Vec::<Outcome>::new());
        }
        assert_eq!(activator.timeout(activator.now()), Some(RETURN));
        clock.advance(RETURN);
        assert_eq!(activator.timeout(activator.now()), Some(Duration::ZERO));
        assert!(matches!(
            &activator.outcomes()[..],
            [Outcome::Failed { name, failure }]
                if name == "org.example.G"
                    && failure.text.starts_with("the system's manager left the system bus")
        ));
        drop(event_loop);
        drop(activator);
        bus.ended();
    }

    /// Verifies: REQ-BUS-157. Technique: state-transition -- a start
    /// asked, its job queued, its job's end. Oracle: the outcome; the
    /// starts' wait.
    ///
    /// The manager's answer and its job's end come on the connection the
    /// activator keeps, which a source of the launcher's loop waits on:
    /// read, they are the start's outcome, and nothing is left to handle
    /// or to wait for.
    #[test]
    fn a_start_s_answer_and_its_job_s_end_are_read_from_the_kept_connection() {
        let bus = Scripted::serve(|client| {
            let start = reached(client);
            client.send(&queued(&start, MANAGER, 7));
            client.send(&removed(MANAGER, 7, "a@1000.service", "done"));
            // Held open until the activator is done with it.
            let _closed = client.read_some();
        });
        let mut activator = Activator::new(bus.address().to_owned());
        activator.start("org.example.A", "a@1000.service");
        assert_eq!(
            activator.timeout(Instant::now()),
            None,
            "the manager is there"
        );
        let kept = Rc::clone(activator.connection().expect("the manager is kept"));
        let mut event_loop = EventLoop::<bool>::new().expect("a loop");
        event_loop
            .handle()
            .insert_source(
                Source::new(kept).expect("a source"),
                |(), came: &mut bool| {
                    *came = true;
                    PostAction::Continue
                },
            )
            .expect("inserted");
        let mut outcomes = Vec::new();
        while outcomes.is_empty() {
            let mut came = false;
            event_loop
                .dispatch(Some(Timeout::Answer.duration()), &mut came)
                .expect("a turn");
            assert!(came, "the manager said nothing more");
            outcomes = activator.outcomes();
        }
        assert_eq!(
            outcomes,
            [Outcome::Started {
                name: "org.example.A".to_owned(),
                unit: "a@1000.service".to_owned(),
            }]
        );
        assert!(!activator.pending());
        drop(event_loop);
        drop(activator);
        bus.ended();
    }

    /// Verifies: REQ-BUS-157. Technique: fault-injection, the manager's
    /// answers made unwaitable under a start. Oracle: the outcomes' errors
    /// and texts.
    ///
    /// A manager whose answers the launcher's loop cannot wait for -- its
    /// source could not be made -- is given up as a connection that failed
    /// is: every start under way failed and said, and the next start
    /// reaches the manager anew; with none, nothing is given up.
    #[test]
    fn a_manager_whose_answers_cannot_be_waited_for_is_given_up_with_its_starts() {
        let mut activator = Activator::new(atomos_testkit::bus::CLOSED.to_owned());
        activator.give_up("nothing reached");
        assert_eq!(activator.outcomes(), Vec::<Outcome>::new());
        let bus = Scripted::serve(|client| {
            reached(client);
        });
        let mut activator = Activator::new(bus.address().to_owned());
        activator.start("org.example.A", "a@1000.service");
        assert!(activator.connection().is_some(), "the manager is kept");
        activator.give_up("its answers cannot be waited for");
        assert!(activator.connection().is_none(), "the manager is given up");
        assert!(activator.pending(), "the failure is to be handled at once");
        assert!(matches!(
            &activator.outcomes()[..],
            [Outcome::Failed { name, failure }]
                if name == "org.example.A"
                    && failure.error == Failed::Coined(SPAWN_FAILED)
                    && failure.text
                        == "the system bus failed: its answers cannot be waited for while \
                            a@1000.service was started for org.example.A"
        ));
        bus.ended();
    }

    /// `unit` asked of the manager for `name` as the call `serial`: the
    /// call as it went.
    fn ask(starts: &mut Starts, name: &str, unit: &str, serial: u32) -> Message {
        let serial = NonZeroU32::new(serial).expect("a serial");
        let (call, answer) = manager::start_unit(Instance::System, unit, Mode::Replace)
            .expect("a call")
            .into_parts();
        let starting = Starting {
            name: name.to_owned(),
            unit: unit.to_owned(),
        };
        starts.asked.insert(serial, (starting, answer));
        Message::read(&call.encode(serial).expect("written")).expect("read")
    }

    /// The job `number`'s object.
    fn job(number: u32) -> ObjectPath {
        ObjectPath::read(&format!("/org/freedesktop/systemd1/job/{number}")).expect("a path")
    }

    /// `call` answered by `sender` with the job `number`.
    fn queued(call: &Message, sender: &str, number: u32) -> Message {
        Message::method_return(call)
            .and_then(|reply| reply.with_sender(sender))
            .and_then(|reply| reply.with_body(vec![Value::ObjectPath(job(number))]))
            .expect("a reply")
    }

    /// `call` refused by `sender` as `error`, saying `text`.
    fn refused(call: &Message, sender: &str, error: ReverseDomainName, text: &str) -> Message {
        Message::error(call, error, text)
            .and_then(|reply| reply.with_sender(sender))
            .expect("an error")
    }

    /// The job `number` of `unit` ended `result`, as `sender` says.
    fn removed(sender: &str, number: u32, unit: &str, result: &str) -> Message {
        Message::signal(
            "/org/freedesktop/systemd1",
            ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.Manager"),
            "JobRemoved",
        )
        .and_then(|signal| signal.with_sender(sender))
        .and_then(|signal| {
            signal.with_body(vec![
                Value::Uint32(number),
                Value::ObjectPath(job(number)),
                unit.into(),
                result.into(),
            ])
        })
        .expect("a signal")
    }

    /// The bus's word that systemd's name, `from`'s, is `to`'s now: `""`
    /// for none.
    fn moved(from: &str, to: &str) -> Message {
        Message::signal(BUS_PATH, BUS, "NameOwnerChanged")
            .and_then(|signal| signal.with_sender(BUS.word()))
            .and_then(|signal| {
                signal.with_body(vec![
                    "org.freedesktop.systemd1".into(),
                    from.into(),
                    to.into(),
                ])
            })
            .expect("a signal")
    }

    /// What `outcomes` say: each name, and its error where it failed.
    fn said(outcomes: Vec<Outcome>) -> Vec<(String, Option<String>)> {
        outcomes
            .into_iter()
            .map(|outcome| match outcome {
                Outcome::Started { name, .. } => (name, None),
                Outcome::Failed { name, failure } => (name, Some(failure.error.word().to_owned())),
            })
            .collect()
    }

    /// Requirement: every start the launcher asks ends once, as its job's
    /// end says -- heard only from the manager; two names of one unit,
    /// whose starts the manager makes one job, each ended by it (decision
    /// 0228, amended 2026-12-26; `org.freedesktop.systemd1(5)`). Technique:
    /// state transition over asked, queued and ended; equivalence
    /// partitioning over the job's results. Oracle: systemd's `JobRemoved`
    /// results, and `dbus-broker` 37's counting of `done` and `skipped` as
    /// started.
    #[test]
    fn every_start_ends_once_as_the_manager_says() {
        let mut starts = Starts::new(MANAGER.to_owned());
        // Two names of one unit: one job, ended for both.
        let first = ask(&mut starts, "org.example.Miner", "miner@1000.service", 3);
        let second = ask(&mut starts, "org.example.Control", "miner@1000.service", 4);
        assert_eq!(
            starts.heard(&queued(&first, MANAGER, 7), Instant::now()),
            Vec::<Outcome>::new()
        );
        assert_eq!(
            starts.heard(&queued(&second, MANAGER, 7), Instant::now()),
            Vec::<Outcome>::new()
        );
        // Not the manager's: passed over.
        assert_eq!(
            starts.heard(
                &removed(":1.9", 7, "miner@1000.service", "failed"),
                Instant::now()
            ),
            Vec::<Outcome>::new()
        );
        assert_eq!(
            said(starts.heard(
                &removed(MANAGER, 7, "miner@1000.service", "failed"),
                Instant::now()
            )),
            [
                (
                    "org.example.Miner".to_owned(),
                    Some(SPAWN_FAILED.word().to_owned())
                ),
                (
                    "org.example.Control".to_owned(),
                    Some(SPAWN_FAILED.word().to_owned())
                ),
            ]
        );
        assert!(starts.jobs.is_empty() && starts.asked.is_empty());
        // Each end of a job: done and skipped started, timeout timed out.
        for (number, result, error) in [
            (8, "done", None),
            (9, "skipped", None),
            (10, "timeout", Some(TIMED_OUT)),
            (11, "dependency", Some(SPAWN_FAILED)),
        ] {
            let call = ask(&mut starts, "org.example.A", "a@1000.service", number);
            assert_eq!(
                starts.heard(&queued(&call, MANAGER, number), Instant::now()),
                Vec::<Outcome>::new()
            );
            assert_eq!(
                said(starts.heard(
                    &removed(MANAGER, number, "a@1000.service", result),
                    Instant::now()
                )),
                [(
                    "org.example.A".to_owned(),
                    error.map(|error| error.word().to_owned())
                )],
                "{result}"
            );
        }
    }

    /// Requirement: a refusal of a start by the manager or by the bus is
    /// passed on as said, an answer by another passed over, an answer that
    /// names no job a failure (decision 0228, amended 2026-12-26).
    /// Technique: state transition over asked and answered. Oracle:
    /// `dbus-daemon` 1.16's passing on of systemd's refusal.
    #[test]
    fn a_refusal_or_an_answer_of_no_job_ends_a_start_as_said() {
        let mut starts = Starts::new(MANAGER.to_owned());
        // A refusal by the manager, and one by the bus, passed on; an
        // answer by another, passed over.
        let call = ask(&mut starts, "org.example.B", "b@1000.service", 12);
        assert_eq!(
            starts.heard(
                &refused(
                    &call,
                    ":1.9",
                    atomos_namespace::name!("Test", "Error"),
                    "not yours"
                ),
                Instant::now()
            ),
            Vec::<Outcome>::new()
        );
        assert_eq!(
            said(starts.heard(
                &refused(
                    &call,
                    "org.freedesktop.DBus",
                    ACCESS_DENIED,
                    "the policy refuses it"
                ),
                Instant::now()
            )),
            [(
                "org.example.B".to_owned(),
                Some("org.freedesktop.DBus.Error.AccessDenied".to_owned())
            )]
        );
        let call = ask(&mut starts, "org.example.C", "c@1000.service", 13);
        assert_eq!(
            said(starts.heard(
                &refused(
                    &call,
                    MANAGER,
                    ReverseDomainName::standard(
                        Standard::FreeDesktop,
                        "org.freedesktop.systemd1.NoSuchUnit"
                    ),
                    "Unit c@1000.service not found."
                ),
                Instant::now()
            )),
            [(
                "org.example.C".to_owned(),
                Some("org.freedesktop.systemd1.NoSuchUnit".to_owned())
            )]
        );
        // An answer that names no job: the start failed, saying why.
        let call = ask(&mut starts, "org.example.G", "g@1000.service", 17);
        let jobless = Message::method_return(&call)
            .and_then(|reply| reply.with_sender(MANAGER))
            .expect("a reply");
        assert!(matches!(
            &starts.heard(&jobless, Instant::now())[..],
            [Outcome::Failed { name, failure }]
                if name == "org.example.G"
                    && failure.error == Failed::Coined(SPAWN_FAILED)
                    && failure.text.starts_with("the system's manager did not start g@1000.service: ")
        ));
    }

    /// Requirement: a manager executed anew -- gone from the bus, and back
    /// under a new name, as the bus tells it -- is waited for with the
    /// starts under way and followed to its new name, its jobs kept; a
    /// manager gone for [`RETURN`] fails every start under way, asked or
    /// queued (decision 0228, amended 2026-12-26; the review of 2026-12-26,
    /// finding 1). Technique: state transition over the manager's name,
    /// there, gone and back; boundary value analysis on [`RETURN`]. Oracle:
    /// the bus's `NameOwnerChanged` of a name whose owner leaves and of one
    /// taken (the D-Bus Specification), and systemd's keeping its jobs and
    /// subscribers across `daemon-reexec`.
    #[test]
    fn a_manager_executed_anew_is_waited_for_and_one_gone_fails_its_starts() {
        let mut starts = Starts::new(MANAGER.to_owned());
        assert_eq!(starts.timeout(Instant::now()), None);
        let call = ask(&mut starts, "org.example.D", "d@1000.service", 14);
        assert_eq!(
            starts.heard(&queued(&call, MANAGER, 14), Instant::now()),
            Vec::<Outcome>::new()
        );
        // Executed anew: gone, its starts kept and waited with; then back
        // under a new name, its jobs ending from it.
        let left = Instant::now();
        assert_eq!(
            starts.heard(&moved(MANAGER, ""), Instant::now()),
            Vec::<Outcome>::new()
        );
        assert!(
            starts
                .timeout(Instant::now())
                .is_some_and(|timeout| timeout <= RETURN && !timeout.is_zero())
        );
        assert_eq!(starts.expire(left), Vec::<Outcome>::new());
        assert_eq!(
            starts.heard(&moved("", ":1.6"), Instant::now()),
            Vec::<Outcome>::new()
        );
        assert_eq!(starts.timeout(left), None);
        assert_eq!(starts.expire(left + RETURN), Vec::<Outcome>::new());
        assert_eq!(
            starts.heard(
                &removed(MANAGER, 14, "d@1000.service", "done"),
                Instant::now()
            ),
            Vec::<Outcome>::new()
        );
        assert_eq!(
            said(starts.heard(
                &removed(":1.6", 14, "d@1000.service", "done"),
                Instant::now()
            )),
            [("org.example.D".to_owned(), None)]
        );
        // Gone for longer: every start under way failed, asked or queued,
        // once.
        let asked = ask(&mut starts, "org.example.E", "e@1000.service", 15);
        let call = ask(&mut starts, "org.example.F", "f@1000.service", 16);
        assert_eq!(
            starts.heard(&queued(&call, ":1.6", 16), Instant::now()),
            Vec::<Outcome>::new()
        );
        assert_eq!(
            starts.heard(&moved(":1.6", ""), Instant::now()),
            Vec::<Outcome>::new()
        );
        let gone = starts.expire(Instant::now() + RETURN);
        assert_eq!(
            said(gone.clone()),
            [
                (
                    "org.example.E".to_owned(),
                    Some(SPAWN_FAILED.word().to_owned())
                ),
                (
                    "org.example.F".to_owned(),
                    Some(SPAWN_FAILED.word().to_owned())
                ),
            ]
        );
        assert!(matches!(
            &gone[0],
            Outcome::Failed { failure, .. }
                if failure.text.starts_with(
                    "the system's manager left the system bus, :1.6 with it, and did not come back within 10 s"
                )
        ));
        assert_eq!(starts.timeout(Instant::now()), None);
        assert_eq!(
            starts.expire(Instant::now() + RETURN),
            Vec::<Outcome>::new()
        );
        // Nothing left to end: an answer or an end that comes late is
        // passed over.
        assert_eq!(
            starts.heard(&queued(&asked, ":1.6", 15), Instant::now()),
            Vec::<Outcome>::new()
        );
        assert_eq!(starts.lost("x"), Vec::<Outcome>::new());
    }
}
