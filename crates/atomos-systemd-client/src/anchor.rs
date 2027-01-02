// SPDX-License-Identifier: Apache-2.0

//! A person's service manager on her session bus, anchored: the one
//! judgement, for every program that asks it there, of which connection
//! her manager is (attack-r19-1, decisions 0216 and 0219).
//!
//! **The name is no identity there.** systemd's user instance holds
//! `org.freedesktop.systemd1` on the person's session bus, and lets a later
//! asker replace it; the session's `dbus-daemon` lets any connection own any
//! name. A program of hers takes the name (`RequestName` with
//! `REPLACE_EXISTING`), says whatever it likes of any unit, and swallows
//! every call sent to the name; once it ends, nobody holds the name for the
//! rest of the session. What the image's manager is cannot be read on that
//! bus at all.
//!
//! **PID 1 says it.** The person's manager is the main process the system's
//! manager runs as `user@<uid>.service`, `<uid>` the asking program's own,
//! and the system's manager is asked on the system bus, whose policy lets
//! root alone hold systemd's name there. The person's manager on her bus is
//! the connection whose process, as the bus handed it when the connection
//! was made (`GetConnectionCredentials`' `ProcessFD`), is that main
//! process:
//!
//! 1. the session's bus names the holder of systemd's name by its unique
//!    name (`GetNameOwner`), and hands a pidfd of its process;
//! 2. the system's manager names `user@<uid>.service`'s object (`GetUnit`;
//!    no unit loaded is refused) and its main process (`MainPID`; 0 is
//!    refused);
//! 3. the two are compared by the process each names, never by a number:
//!    pidfs gives every process one inode for its life
//!    ([`atomos_syscall::process::pidfd_identity`]), so the pidfd the bus
//!    handed and one opened of `MainPID` name one process exactly where
//!    their inodes are equal;
//! 4. `MainPID` is read again, and the process opened is still there. The
//!    main process is a child of PID 1, which unsets `MainPID` before it
//!    reaps the child, and a number is free for another process only once
//!    its process was reaped: a `MainPID` read the same after the pidfd was
//!    opened says the pidfd names the main process, not a later holder of
//!    its number.
//!
//! The holder's unique name is then the person's manager: every later
//! question goes to it, and an answer of any other sender is passed over by
//! whoever reads it (a [`crate::manager::Instance::User`] call). Anything
//! else -- nobody holding the name, a holder that is no such process, a
//! manager changed while it was judged, a bus or a manager that does not
//! say -- is refused, each with a word of its own ([`Refusal::word`]).
//!
//! **Anchored at every judgement, nothing kept.** A manager executed anew
//! (`daemon-reexec`) keeps its process and comes back under another unique
//! name; a name kept from an earlier judgement would name nobody. So a
//! caller anchors for each judgement it makes, and keeps the
//! [`UserInstance`] no longer than that judgement. The one exception is a
//! service that follows a manager for its life -- the Console's host,
//! whose subscription and shells' rules are the followed manager's: it
//! keeps the [`UserInstance`] as the address of what it watches, and still
//! anchors anew for every call it judges. That is safe because a bus never
//! hands a unique name out twice: a kept name names that manager or
//! nobody, never a program that came after.
//!
//! **One judgement, any transport.** [`Anchoring`] holds the judgement's
//! steps and reads each answer, and says the next question and the bus it
//! goes on ([`Question`]); a program with a loop of its own, or a GLib
//! process on GDBus (decision 0150), sends each question itself, and
//! [`anchored`] sends them over two synchronous connections.

use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use atomos_dbus::connection::{self, Connection, Credentials};
use atomos_dbus::message::Message;
use atomos_dbus::names::BusName;
use atomos_dbus::specified::BUS;
use atomos_syscall::process::{PidfdFlags, pidfd_ended, pidfd_identity, pidfd_open};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

use crate::call::{Answer, Error, Transport};
use crate::manager::{self, Instance};
use crate::service;
use crate::unit::UnitPath;

/// A person's user instance of the service manager on her session bus:
/// the unique name of the one connection whose process the system's
/// manager runs as `user@<uid>.service`'s main process. Only [`Anchoring`]
/// makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserInstance {
    name: BusName,
}

impl UserInstance {
    /// Its connection's unique name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// The bus a question of the anchoring goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bus {
    /// The person's session bus, which the manager anchored is on.
    Session,
    /// The system bus, where the system's manager is asked.
    System,
}

/// A question of the anchoring: its message, and the bus it goes on. The
/// message is held apart, so that the anchoring handed on with it stays
/// small.
#[derive(Debug)]
pub struct Question {
    bus: Bus,
    message: Box<Message>,
}

impl Question {
    /// The bus it goes on.
    #[must_use]
    pub const fn bus(&self) -> Bus {
        self.bus
    }

    /// Its message.
    #[must_use]
    pub fn message(&self) -> &Message {
        &self.message
    }

    /// Its message, to send.
    #[must_use]
    pub fn into_message(self) -> Message {
        *self.message
    }
}

atomos_error::error! {
    /// Why the holder of systemd's name on a session bus is not the person's
    /// manager, or could not be judged to be.
    #[derive(Debug)]
    pub enum Refusal {
        /// The session's bus named nobody as holding systemd's name, or would
        /// not say who does.
        #[error("the session's bus named no holder of systemd's name")]
        Unheld(#[source] Error),
        /// The session's bus did not say who the holder is, or handed no pidfd
        /// of its process.
        #[error("the session's bus did not say who {holder}, holding systemd's name, is")]
        Untold {
            /// The holder's unique name.
            holder: String,
            /// What the bus answered.
            #[source]
            source: connection::Error,
        },
        /// The system's manager has no `user@<uid>.service` loaded: the person
        /// has no manager of her own.
        #[error("the system's manager has no user@{uid}.service loaded")]
        Unloaded {
            /// The asking program's user.
            uid: u32,
        },
        /// `user@<uid>.service` runs no main process.
        #[error("user@{uid}.service runs no main process")]
        Stopped {
            /// The asking program's user.
            uid: u32,
        },
        /// The system's manager, or the system bus for it, did not say what
        /// `user@<uid>.service` is.
        #[error("the system's manager did not say what user@{uid}.service runs")]
        Unasked {
            /// The asking program's user.
            uid: u32,
            /// What was answered, or what failed.
            #[source]
            source: Error,
        },
        /// The holder of systemd's name is another process than the one the
        /// system's manager runs as `user@<uid>.service`: a program that took
        /// the name.
        #[error(
            "{holder}, holding systemd's name, is not process {main}, which the system's manager \
             runs as user@{uid}.service"
        )]
        Impostor {
            /// The holder's unique name.
            holder: String,
            /// The asking program's user.
            uid: u32,
            /// `MainPID`, as the system's manager said it.
            main: u32,
        },
        /// `user@<uid>.service`'s main process ended, or another took its
        /// place, while it was judged.
        #[error("user@{uid}.service's main process changed while it was judged")]
        Changed {
            /// The asking program's user.
            uid: u32,
        },
        /// A process could not be told apart from another: a pidfd that is no
        /// file of pidfs, or one the kernel did not describe.
        #[error("the process of {holder}, holding systemd's name, could not be told apart")]
        Unidentified {
            /// The holder's unique name.
            holder: String,
            /// What the kernel answered.
            #[source]
            source: Errno,
        },
        /// A question could not be made.
        #[error("a question of who the person's manager is could not be made")]
        Unmade(#[source] Error),
    }
}

impl Refusal {
    /// Why, as a word: what a caller's entry of the refusal names in its
    /// field of the refusal's reason, read apart from its words (decision
    /// 0256 §2).
    #[must_use]
    pub const fn word(&self) -> &'static str {
        match self {
            Self::Unheld(_) => "manager-unheld",
            Self::Untold { .. } => "manager-untold",
            Self::Unloaded { .. } => "manager-unloaded",
            Self::Stopped { .. } => "manager-stopped",
            Self::Unasked { .. } => "manager-unasked",
            Self::Impostor { .. } => "impostor",
            Self::Changed { .. } => "manager-changed",
            Self::Unidentified { .. } => "manager-unidentified",
            Self::Unmade(_) => "manager-unmade",
        }
    }
}

/// What the anchoring waits on: the question asked last, and what was
/// learnt before it.
#[derive(Debug)]
enum Step {
    /// Who holds systemd's name, asked of the session's bus.
    Holder(Answer<BusName>),
    /// Who the holder is, asked of the session's bus.
    Credentials { holder: BusName },
    /// `user@<uid>.service`'s object, asked of the system's manager.
    Unit {
        holder: BusName,
        process: OwnedFd,
        reading: Answer<UnitPath>,
    },
    /// Its `MainPID`, asked of the system's manager.
    Main {
        holder: BusName,
        process: OwnedFd,
        unit: UnitPath,
        reading: Answer<u32>,
    },
    /// Its `MainPID` again, the main process opened and found to be the
    /// holder's.
    Again {
        holder: BusName,
        main: u32,
        opened: OwnedFd,
        reading: Answer<u32>,
    },
}

/// The anchoring under way: the asking program's user, and the step it
/// waits on.
#[derive(Debug)]
pub struct Anchoring {
    uid: u32,
    step: Step,
}

/// What an answer brought: the next question, or the manager anchored.
#[derive(Debug)]
pub enum Next {
    /// The anchoring goes on with the question to ask.
    Ask(Anchoring, Question),
    /// The person's manager.
    Anchored(UserInstance),
}

impl Anchoring {
    /// The anchoring of the asking program's own user's manager begun: its
    /// first question, who holds systemd's name on the session's bus.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unmade`]: never, for its fixed names.
    pub fn begin() -> Result<(Self, Question), Refusal> {
        let (message, reading) = manager::owner().map_err(Refusal::Unmade)?.into_parts();
        let anchoring = Self {
            uid: atomos_syscall::process::getuid().as_raw(),
            step: Step::Holder(reading),
        };
        Ok((anchoring, asked(Bus::Session, message)))
    }

    /// The bus its question went on.
    #[must_use]
    pub const fn bus(&self) -> Bus {
        match self.step {
            Step::Holder(_) | Step::Credentials { .. } => Bus::Session,
            Step::Unit { .. } | Step::Main { .. } | Step::Again { .. } => Bus::System,
        }
    }

    /// The answer it waits for, as a refusal for its time says it.
    #[must_use]
    pub const fn awaited(&self) -> &'static str {
        match self.step {
            Step::Holder(_) => "the bus's answer of who holds systemd's name",
            Step::Credentials { .. } => "the bus's answer of who holds systemd's name is",
            Step::Unit { .. } => "the system's manager's answer of the person's manager's unit",
            Step::Main { .. } | Step::Again { .. } => {
                "the system's manager's answer of the person's manager's process"
            }
        }
    }

    /// Whether `message`, of the question's serial on its bus, is of the
    /// one asked: on the session's bus the bus's own answer alone, which
    /// another connection may send a message of the same serial beside;
    /// on the system bus, whose policy lets no connection answer what it
    /// was not asked, the system's manager's.
    #[must_use]
    pub fn answers(&self, message: &Message) -> bool {
        match self.bus() {
            Bus::Session => message.sender().is_some_and(|sender| *sender == BUS.word()),
            Bus::System => true,
        }
    }

    /// The anchoring on by `answer` to its question -- the answer, an
    /// error among them, or why none came: its next question, or the
    /// person's manager.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] the answer is, or brings.
    pub fn answered(self, answer: Result<Message, connection::Error>) -> Result<Next, Refusal> {
        let uid = self.uid;
        let unasked = |source: Error| Refusal::Unasked { uid, source };
        match self.step {
            Step::Holder(reading) => {
                let holder = read(answer, &reading).map_err(Refusal::Unheld)?;
                let message =
                    Credentials::asked(&holder).map_err(|error| Refusal::Unmade(error.into()))?;
                Ok(next(
                    uid,
                    Step::Credentials { holder },
                    Bus::Session,
                    message,
                ))
            }
            Step::Credentials { holder } => {
                let told = answer.and_then(Credentials::told);
                let process = match told {
                    Ok(told) => told.process,
                    Err(source) => {
                        let holder = holder.to_string();
                        return Err(Refusal::Untold { holder, source });
                    }
                };
                let unit = format!("user@{uid}.service");
                let call = manager::unit(Instance::System, &unit).map_err(Refusal::Unmade)?;
                let (message, reading) = call.into_parts();
                let step = Step::Unit {
                    holder,
                    process,
                    reading,
                };
                Ok(next(uid, step, Bus::System, message))
            }
            Step::Unit {
                holder,
                process,
                reading,
            } => {
                let unit = read(answer, &reading).map_err(|source| match source {
                    Error::NoSuchUnit { .. } => Refusal::Unloaded { uid },
                    source => unasked(source),
                })?;
                let (message, reading) = main_asked(&unit)?;
                let step = Step::Main {
                    holder,
                    process,
                    unit,
                    reading,
                };
                Ok(next(uid, step, Bus::System, message))
            }
            Step::Main {
                holder,
                process,
                unit,
                reading,
            } => {
                let main = read(answer, &reading).map_err(unasked)?;
                let opened = opened(main, uid, &holder)?;
                let identity = |pidfd: &OwnedFd| {
                    pidfd_identity(pidfd).map_err(|source| Refusal::Unidentified {
                        holder: holder.to_string(),
                        source,
                    })
                };
                if identity(&process)? != identity(&opened)? {
                    let holder = holder.to_string();
                    return Err(Refusal::Impostor { holder, uid, main });
                }
                let (message, reading) = main_asked(&unit)?;
                let step = Step::Again {
                    holder,
                    main,
                    opened,
                    reading,
                };
                Ok(next(uid, step, Bus::System, message))
            }
            Step::Again {
                holder,
                main,
                opened,
                reading,
            } => {
                let again = read(answer, &reading).map_err(unasked)?;
                if again != main || pidfd_ended(&opened) != Ok(false) {
                    return Err(Refusal::Changed { uid });
                }
                Ok(Next::Anchored(UserInstance { name: holder }))
            }
        }
    }
}

/// The anchoring of user `uid`'s manager on at `step`, its question
/// `message` on `bus`.
fn next(uid: u32, step: Step, bus: Bus, message: Message) -> Next {
    Next::Ask(Anchoring { uid, step }, asked(bus, message))
}

/// The question `message` on `bus`.
fn asked(bus: Bus, message: Message) -> Question {
    Question {
        bus,
        message: Box::new(message),
    }
}

/// What `answer` answers, read by `reading`: the answer read, or the error
/// it is, or why none came.
fn read<A>(answer: Result<Message, connection::Error>, reading: &Answer<A>) -> Result<A, Error> {
    reading.read(&answer?)
}

/// The question of the `MainPID` of the unit at `unit` of the system's
/// manager, and how its answer is read.
fn main_asked(unit: &UnitPath) -> Result<(Message, Answer<u32>), Refusal> {
    let call = service::MAIN_PID
        .of(Instance::System, unit)
        .map_err(Refusal::Unmade)?;
    Ok(call.into_parts())
}

/// A pidfd of `main`, `user@<uid>.service`'s `MainPID`, judged for
/// `holder`: none runs where it is 0, and one gone by now changed.
fn opened(main: u32, uid: u32, holder: &BusName) -> Result<OwnedFd, Refusal> {
    let pid = i32::try_from(main)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or(Refusal::Stopped { uid })?;
    pidfd_open(pid, PidfdFlags::empty()).map_err(|source| match source {
        Errno::SRCH => Refusal::Changed { uid },
        source => Refusal::Unidentified {
            holder: holder.to_string(),
            source,
        },
    })
}

/// The person's manager on the session bus `session`, anchored by the
/// system's manager over `system` -- the system bus, or its private socket
/// for root --, within `within` in all.
///
/// # Errors
///
/// The [`Refusal`] the anchoring ended in; [`Refusal::Unheld`],
/// [`Refusal::Untold`] or [`Refusal::Unasked`] with
/// `connection::Error::TimedOut` where an answer did not come in time.
pub fn anchored(
    session: &mut Connection,
    system: &mut impl Transport,
    within: Duration,
) -> Result<UserInstance, Refusal> {
    let deadline = Instant::now() + within;
    let (mut anchoring, mut question) = Anchoring::begin()?;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let answer = match question.bus {
            Bus::Session => session.call(&question.message, left),
            Bus::System => system.call(&question.message, left),
        };
        match anchoring.answered(answer)? {
            Next::Ask(going, asking) => (anchoring, question) = (going, asking),
            Next::Anchored(manager) => return Ok(manager),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;
    use std::os::fd::OwnedFd;

    use atomos_dbus::connection;
    use atomos_dbus::message::Message;
    use atomos_dbus::names::BusName;
    use atomos_dbus::signature::Type;
    use atomos_dbus::specified::NAME_HAS_NO_OWNER;
    use atomos_dbus::value::{Array, Value};
    use atomos_namespace::{ReverseDomainName, Standard};
    use atomos_syscall::process::{PidfdFlags, getuid, pidfd_open};
    use atomos_syscall_process::process::Pid;
    use proptest::prelude::*;

    use super::{Anchoring, Bus, Next, Question, Refusal, UserInstance};
    use crate::Error;

    /// The bus's own name, as the specification gives it: the test's
    /// oracle, not the crate's constant.
    const BUS: &str = "org.freedesktop.DBus";

    /// The manager's unique name, as the tests' session bus names it.
    const HOLDER: &str = ":1.7";

    /// A process number no process ever has: past Linux's `PID_MAX_LIMIT`,
    /// 2^22.
    const NONE_HAS: u32 = (1 << 22) + 1;

    /// A process of the test's own besides itself, killed and reaped when
    /// dropped: another program of the person's, holding systemd's name.
    struct Other(std::process::Child);

    impl Other {
        fn started() -> Self {
            Self(
                atomos_testkit::run::command("sleep")
                    .arg("60")
                    .spawn()
                    .expect("another process"),
            )
        }

        /// Its number.
        fn pid(&self) -> u32 {
            self.0.id()
        }

        /// A pidfd of it.
        fn pidfd(&self) -> OwnedFd {
            pidfd_of(self.pid())
        }

        /// Ended and reaped: its number free for another process.
        fn reaped(mut self) {
            self.0.kill().expect("killed");
            self.0.wait().expect("reaped");
        }
    }

    impl Drop for Other {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// A pidfd of the process `pid`.
    fn pidfd_of(pid: u32) -> OwnedFd {
        let pid = Pid::from_raw(i32::try_from(pid).expect("a number")).expect("not 0");
        pidfd_open(pid, PidfdFlags::empty()).expect("a pidfd")
    }

    /// This process's number: the manager the system's manager names in
    /// the tests.
    fn own() -> u32 {
        std::process::id()
    }

    /// `question` as its asked reads it: sent, with a serial.
    fn delivered(question: &Question) -> Message {
        let bytes = question.message().encode(NonZeroU32::MIN).expect("encoded");
        Message::read(&bytes).expect("read")
    }

    /// `sender`'s answer to `question`, saying `body`, `fds` beside it.
    fn returned(question: &Question, sender: &str, body: Vec<Value>, fds: Vec<OwnedFd>) -> Message {
        Message::method_return(&delivered(question))
            .and_then(|answer| answer.with_sender(sender))
            .and_then(|answer| answer.with_body(body))
            .expect("an answer")
            .with_fds(fds)
    }

    /// `sender`'s error `name` to `question`.
    fn refused(question: &Question, sender: &str, name: &'static str) -> Message {
        let name = ReverseDomainName::standard(Standard::FreeDesktop, name);
        Message::error(&delivered(question), name, "refused")
            .and_then(|error| error.with_sender(sender))
            .expect("an error")
    }

    /// The bus's answer of who a connection is: user `uid`, the process of
    /// `process` where one is handed.
    fn credentials(question: &Question, uid: u32, process: Option<OwnedFd>) -> Message {
        let mut entries = vec![(
            "UnixUserID".into(),
            Value::Variant(Box::new(Value::Uint32(uid))),
        )];
        if process.is_some() {
            entries.push((
                "ProcessFD".into(),
                Value::Variant(Box::new(Value::UnixFd(0))),
            ));
        }
        let told = Array::dictionary(Type::String, Type::Variant, entries).expect("a{sv}");
        returned(
            question,
            BUS,
            vec![told.into()],
            process.into_iter().collect(),
        )
    }

    /// The system's manager's answer to `question`: the object of
    /// `user@<uid>.service`, or its `MainPID`, by what it asks.
    fn system(question: &Question, main: u32) -> Message {
        let asked = delivered(question);
        let body = match asked.member().map(ToString::to_string).as_deref() {
            Some("GetUnit") => {
                let path = format!(
                    "/org/freedesktop/systemd1/unit/user_40{}_2eservice",
                    getuid().as_raw()
                );
                vec![Value::ObjectPath(
                    atomos_dbus::names::ObjectPath::read(&path).expect("a path"),
                )]
            }
            _ => vec![Value::Variant(Box::new(Value::Uint32(main)))],
        };
        returned(question, ":1.0", body, Vec::new())
    }

    /// The anchoring driven to its end, each question answered by
    /// `answer`, the step's index beside it.
    fn driven(
        mut answer: impl FnMut(usize, &Question) -> Result<Message, connection::Error>,
    ) -> Result<UserInstance, Refusal> {
        let (mut anchoring, mut question) = Anchoring::begin()?;
        let mut step = 0;
        loop {
            assert_eq!(anchoring.bus(), question.bus(), "step {step}");
            match anchoring.answered(answer(step, &question))? {
                Next::Ask(going, asking) => (anchoring, question) = (going, asking),
                Next::Anchored(manager) => return Ok(manager),
            }
            step += 1;
        }
    }

    /// What a session bus and a system's manager answer, step by step.
    struct Said {
        /// Who holds systemd's name, or nobody.
        holder: Option<&'static str>,
        /// The holder's user, and its process.
        told: (u32, Option<OwnedFd>),
        /// Whether `user@<uid>.service` is loaded.
        loaded: bool,
        /// Its `MainPID`, at the first read and the second.
        main: (u32, u32),
    }

    impl Said {
        /// The manager, the test's process, running.
        fn running() -> Self {
            Self {
                holder: Some(HOLDER),
                told: (getuid().as_raw(), Some(pidfd_of(own()))),
                loaded: true,
                main: (own(), own()),
            }
        }

        /// The anchoring, answered as said; `between`, run between the
        /// first read of `MainPID` and the second.
        fn judged(mut self, mut between: impl FnMut()) -> Result<String, &'static str> {
            driven(|step, question| match step {
                0 => Ok(match self.holder {
                    Some(holder) => returned(question, BUS, vec![holder.into()], Vec::new()),
                    None => refused(question, BUS, NAME_HAS_NO_OWNER.word()),
                }),
                1 => Ok(credentials(question, self.told.0, self.told.1.take())),
                2 if !self.loaded => Ok(refused(
                    question,
                    ":1.0",
                    "org.freedesktop.systemd1.NoSuchUnit",
                )),
                2 => Ok(system(question, 0)),
                3 => Ok(system(question, self.main.0)),
                _ => {
                    between();
                    Ok(system(question, self.main.1))
                }
            })
            .map(|manager| manager.name().to_owned())
            .map_err(|refusal| refusal.word())
        }
    }

    /// Requirement: the person's manager is the connection whose
    /// bus-handed process is the main process PID 1 runs as
    /// `user@<uid>.service` (attack-r19-1; decisions 0216 and 0219;
    /// REQ-PERM-98; R22.35). Technique: decision table -- the name's holder
    /// (the manager, another program of the person's, another user's,
    /// nobody) by the manager's state (running, executed anew, `MainPID`
    /// 0, no unit, its process ended and its number reused). Oracle: the
    /// brief's verdicts, a word each.
    /// Verifies: REQ-PERM-98. Technique: error guessing -- a main
    /// process's number that names a thread of a process, not the process.
    /// Oracle: specification -- `pidfd_open(2)`: a thread's ID other than its
    /// process's is refused EINVAL; the anchoring says it could not identify
    /// the main process, with the holder's name.
    #[test]
    fn a_main_process_the_kernel_will_not_open_is_unidentified() {
        let (told, asked) = std::sync::mpsc::channel();
        let (done, waited) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            told.send(
                atomos_syscall::thread::gettid()
                    .expect("its ID")
                    .as_raw_nonzero()
                    .get(),
            )
            .expect("told");
            let _ = waited.recv();
        });
        let thread_id = asked.recv().expect("a thread's ID");
        let holder = BusName::read(":1.2").expect("a unique name");
        let refused = super::opened(u32::try_from(thread_id).expect("positive"), 1000, &holder)
            .expect_err("a thread is no process");
        drop(done);
        thread.join().expect("the thread ended");
        assert!(
            matches!(&refused, Refusal::Unidentified { holder, .. } if holder == ":1.2"),
            "{refused:?}"
        );
        assert_eq!(refused.word(), "manager-unidentified");
    }

    #[test]
    fn the_holder_of_the_name_is_the_person_s_manager_only_where_pid_1_names_its_process() {
        let uid = getuid().as_raw();
        // The manager, running.
        assert_eq!(Said::running().judged(|| {}), Ok(HOLDER.to_owned()));
        // Executed anew: the same process under another unique name, which
        // the next judgement names, nothing kept of the last.
        let reexecuted = Said {
            holder: Some(":1.9"),
            ..Said::running()
        };
        assert_eq!(reexecuted.judged(|| {}), Ok(":1.9".to_owned()));
        // Executed anew while judged: its old name has left the bus.
        assert_eq!(
            driven(|step, question| Ok(match step {
                0 => returned(question, BUS, vec![HOLDER.into()], Vec::new()),
                _ => refused(question, BUS, NAME_HAS_NO_OWNER.word()),
            }))
            .map_err(|refusal| refusal.word()),
            Err("manager-untold")
        );
        // MainPID 0, and no unit at all: no manager runs.
        let stopped = Said {
            main: (0, 0),
            ..Said::running()
        };
        assert_eq!(stopped.judged(|| {}), Err("manager-stopped"));
        let unloaded = Said {
            loaded: false,
            ..Said::running()
        };
        assert_eq!(unloaded.judged(|| {}), Err("manager-unloaded"));
        // Another program of the person's holding the name, running, with
        // no manager running, and with none loaded.
        for (main, loaded, word) in [
            ((own(), own()), true, "impostor"),
            ((0, 0), true, "manager-stopped"),
            ((own(), own()), false, "manager-unloaded"),
        ] {
            let other = Other::started();
            let impostor = Said {
                told: (uid, Some(other.pidfd())),
                main,
                loaded,
                ..Said::running()
            };
            assert_eq!(impostor.judged(|| {}), Err(word), "{word}");
        }
        // Another user's program: the bus names its user, and its process
        // is not the person's manager either.
        let other = Other::started();
        let stranger = Said {
            told: (uid.wrapping_add(1), Some(other.pidfd())),
            ..Said::running()
        };
        assert_eq!(stranger.judged(|| {}), Err("impostor"));
        // Nobody holding the name.
        let unheld = Said {
            holder: None,
            ..Said::running()
        };
        assert_eq!(unheld.judged(|| {}), Err("manager-unheld"));
        // The main process ended and was reaped between the two reads: its
        // number is free for another, and the system's manager, not yet
        // told, still says it.
        let manager = Other::started();
        let ending = Said {
            told: (uid, Some(manager.pidfd())),
            main: (manager.pid(), manager.pid()),
            ..Said::running()
        };
        let mut reaped = Some(manager);
        let verdict = ending.judged(|| reaped.take().map_or((), Other::reaped));
        assert_eq!(verdict, Err("manager-changed"));
        // Another process named the second time: the main process changed.
        let replaced = Said {
            main: (own(), NONE_HAS),
            ..Said::running()
        };
        assert_eq!(replaced.judged(|| {}), Err("manager-changed"));
        // A number no process has by the time it is opened.
        let gone = Said {
            main: (NONE_HAS, NONE_HAS),
            ..Said::running()
        };
        assert_eq!(gone.judged(|| {}), Err("manager-changed"));
    }

    /// Requirement: anything but a holder anchored is refused, a word each
    /// (the brief, item 1). Technique: one case of each further refusal --
    /// a bus that names no process or answers in another shape, a process
    /// no pidfs file names, a system's manager that refuses or answers in
    /// another shape. Oracle: the words.
    #[test]
    fn whatever_the_buses_do_not_say_is_refused_with_its_word() {
        let uid = getuid().as_raw();
        let no_process = Said {
            told: (uid, None),
            ..Said::running()
        };
        assert_eq!(no_process.judged(|| {}), Err("manager-untold"));
        // A well-known name where a unique one belongs.
        let named = driven(|_, question| {
            Ok(returned(
                question,
                BUS,
                vec!["org.freedesktop.systemd1".into()],
                Vec::new(),
            ))
        });
        assert_eq!(
            named.map_err(|refusal| refusal.word()),
            Err("manager-unheld")
        );
        // A file handed as the holder's process: no pidfd at all.
        let file: OwnedFd = std::fs::File::open("/dev/null").expect("a file").into();
        let unidentified = driven(|step, question| match step {
            0 => Ok(returned(question, BUS, vec![HOLDER.into()], Vec::new())),
            1 => Ok(credentials(question, uid, file.try_clone().ok())),
            step => Ok(system(question, if step == 2 { 0 } else { own() })),
        });
        let refusal = unidentified.expect_err("refused");
        assert!(
            matches!(
                &refusal,
                Refusal::Unidentified { holder, source }
                    if holder == HOLDER && *source == atomos_syscall_process::Errno::OPNOTSUPP
            ),
            "{refusal:?}"
        );
        // The system's manager refusing each of its questions, and
        // answering one in another shape; the system bus gone.
        for (at, answer) in [
            (2, Answer::Refused),
            (3, Answer::Refused),
            (4, Answer::Refused),
            (3, Answer::Shapeless),
            (2, Answer::Gone),
        ] {
            let verdict = driven(|step, question| match step {
                0 => Ok(returned(question, BUS, vec![HOLDER.into()], Vec::new())),
                1 => Ok(credentials(question, uid, Some(pidfd_of(own())))),
                step if step == at => match answer {
                    Answer::Refused => Ok(refused(
                        question,
                        ":1.0",
                        "org.freedesktop.DBus.Error.AccessDenied",
                    )),
                    Answer::Shapeless => {
                        Ok(returned(question, ":1.0", vec!["1".into()], Vec::new()))
                    }
                    Answer::Gone => Err(connection::Error::Closed),
                },
                step => Ok(system(question, if step == 2 { 0 } else { own() })),
            });
            let refusal = verdict.expect_err("refused");
            assert_eq!(refusal.word(), "manager-unasked", "{at} {answer:?}");
            assert!(
                matches!(refusal, Refusal::Unasked { uid: asked, .. } if asked == uid),
                "{refusal:?}"
            );
        }
    }

    /// How the system's manager answers a question in
    /// [`whatever_the_buses_do_not_say_is_refused_with_its_word`].
    #[derive(Debug, Clone, Copy)]
    enum Answer {
        Refused,
        Shapeless,
        Gone,
    }

    /// Requirement: each question goes on its bus, is answered by its
    /// asked alone, and is said by what it waits for (decision 0219 point
    /// 4). Technique: state transition over the five steps. Oracle: the
    /// D-Bus Specification's bus driver, and the steps' order in the
    /// module's text.
    #[test]
    fn each_question_goes_on_its_bus_and_only_its_asked_answers_it() {
        let (_, first) = Anchoring::begin().expect("begun");
        assert_eq!(
            first
                .into_message()
                .destination()
                .map(ToString::to_string)
                .as_deref(),
            Some(BUS)
        );
        let (anchoring, question) = Anchoring::begin().expect("begun");
        let mut said = vec![anchoring.awaited()];
        let mut asked = vec![(
            question.bus(),
            delivered(&question)
                .member()
                .map_or_default(ToString::to_string),
        )];
        let from_the_bus = returned(&question, BUS, vec![HOLDER.into()], Vec::new());
        let forged = returned(&question, ":1.99", vec![HOLDER.into()], Vec::new());
        assert!(anchoring.answers(&from_the_bus));
        assert!(!anchoring.answers(&forged));
        let mut step = anchoring.answered(Ok(from_the_bus)).expect("on");
        while let Next::Ask(anchoring, question) = step {
            said.push(anchoring.awaited());
            let message = delivered(&question);
            asked.push((
                question.bus(),
                message.member().map_or_default(ToString::to_string),
            ));
            let answer = match question.bus() {
                Bus::Session => credentials(&question, getuid().as_raw(), Some(pidfd_of(own()))),
                Bus::System => system(&question, own()),
            };
            // On the system bus, whose policy lets nobody answer what it
            // was not asked, the answer's sender is the manager's unique
            // name, which nobody asked for.
            assert!(anchoring.answers(&answer));
            if question.bus() == Bus::Session {
                assert!(!anchoring.answers(&returned(&question, ":1.99", Vec::new(), Vec::new())));
            }
            step = anchoring.answered(Ok(answer)).expect("on");
        }
        assert_eq!(
            asked,
            [
                (Bus::Session, "GetNameOwner".to_owned()),
                (Bus::Session, "GetConnectionCredentials".to_owned()),
                (Bus::System, "GetUnit".to_owned()),
                (Bus::System, "Get".to_owned()),
                (Bus::System, "Get".to_owned()),
            ]
        );
        assert_eq!(
            said,
            [
                "the bus's answer of who holds systemd's name",
                "the bus's answer of who holds systemd's name is",
                "the system's manager's answer of the person's manager's unit",
                "the system's manager's answer of the person's manager's process",
                "the system's manager's answer of the person's manager's process",
            ]
        );
    }

    /// Requirement: a refusal says why as a word of its own, read apart
    /// from its words (decision 0256 §2). Technique: one case of each
    /// reason, each word once. Oracle: the words written out.
    #[test]
    fn each_refusal_names_why_as_a_word_of_its_own() {
        let error = || Error::Unexpected { method: "Get" };
        let holder = || HOLDER.to_owned();
        let refusals = [
            Refusal::Unheld(error()),
            Refusal::Untold {
                holder: holder(),
                source: connection::Error::Closed,
            },
            Refusal::Unloaded { uid: 0 },
            Refusal::Stopped { uid: 0 },
            Refusal::Unasked {
                uid: 0,
                source: error(),
            },
            Refusal::Impostor {
                holder: holder(),
                uid: 0,
                main: 1,
            },
            Refusal::Changed { uid: 0 },
            Refusal::Unidentified {
                holder: holder(),
                source: atomos_syscall_process::Errno::OPNOTSUPP,
            },
            Refusal::Unmade(error()),
        ];
        let words: Vec<&str> = refusals.iter().map(Refusal::word).collect();
        assert_eq!(
            words,
            [
                "manager-unheld",
                "manager-untold",
                "manager-unloaded",
                "manager-stopped",
                "manager-unasked",
                "impostor",
                "manager-changed",
                "manager-unidentified",
                "manager-unmade"
            ]
        );
        assert_eq!(
            refusals[5].to_string(),
            ":1.7, holding systemd's name, is not process 1, which the system's manager runs as \
             user@0.service"
        );
    }

    /// A message the session's bus delivers while a question on it waits:
    /// another connection's of the question's serial, or the bus's own
    /// answer.
    #[derive(Debug, Clone)]
    enum Delivered {
        /// The forger `:1.<n>`'s, saying what an impostor would want said.
        Forged(u32),
        /// The bus's own answer.
        Answer,
    }

    /// The messages delivered for one question: the bus's answer among
    /// forgers' messages, at any place.
    fn interleaved() -> impl Strategy<Value = Vec<Delivered>> {
        (
            proptest::collection::vec(2_u32..1000, 0..6),
            any::<proptest::sample::Index>(),
        )
            .prop_map(|(forgers, at)| {
                let mut delivered: Vec<Delivered> =
                    forgers.into_iter().map(Delivered::Forged).collect();
                let at = at.index(delivered.len() + 1);
                delivered.insert(at, Delivered::Answer);
                delivered
            })
    }

    /// The anchoring driven to its end, the messages `delivered` offers for
    /// each question, in order, read by the first the anchoring takes as
    /// its question's answer ([`Anchoring::answers`]).
    fn offered(
        mut delivered: impl FnMut(usize, &Question) -> Vec<Message>,
    ) -> Result<UserInstance, Refusal> {
        let (mut anchoring, mut question) = Anchoring::begin()?;
        let mut step = 0;
        loop {
            let answer = delivered(step, &question)
                .into_iter()
                .find(|message| anchoring.answers(message))
                .expect("an answer taken");
            match anchoring.answered(Ok(answer))? {
                Next::Ask(going, asking) => (anchoring, question) = (going, asking),
                Next::Anchored(manager) => return Ok(manager),
            }
            step += 1;
        }
    }

    /// The bus's answer of who a connection is, as `sender` sends it.
    fn credentials_from(question: &Question, sender: &str, process: OwnedFd) -> Message {
        credentials(question, getuid().as_raw(), Some(process))
            .with_sender(sender)
            .expect("a sender")
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: no answer of a connection other than the one asked
        /// changes a verdict (the brief's property; decision 0219 point 3).
        /// Technique: property over generated interleavings of forged
        /// answers and the bus's own, for the session's two questions, the
        /// true holder another program: each forged answer names the
        /// forger as the holder, or this process -- the manager PID 1
        /// names -- as the holder's process. Oracle: the verdict without
        /// forgeries, `impostor`; and with the manager the holder, the
        /// manager anchored.
        #[test]
        fn no_forged_answer_changes_the_verdict(
            holder in interleaved(),
            told in interleaved(),
            manager_holds in any::<bool>(),
        ) {
            let other = Other::started();
            let mut lists = [holder, told].into_iter();
            let verdict = offered(|step, question| {
                if question.bus() == Bus::System {
                    return vec![system(question, own())];
                }
                let process = || if manager_holds { pidfd_of(own()) } else { other.pidfd() };
                lists
                    .next()
                    .expect("a list per question of the session's bus")
                    .into_iter()
                    .map(|delivered| match (delivered, step) {
                        (Delivered::Answer, 0) => {
                            returned(question, BUS, vec![HOLDER.into()], Vec::new())
                        }
                        (Delivered::Answer, _) => credentials_from(question, BUS, process()),
                        (Delivered::Forged(forger), 0) => {
                            let forger = format!(":1.{forger}");
                            returned(question, &forger, vec![forger.as_str().into()], Vec::new())
                        }
                        (Delivered::Forged(forger), _) => {
                            credentials_from(question, &format!(":1.{forger}"), pidfd_of(own()))
                        }
                    })
                    .collect()
            });
            let verdict = verdict.map(|manager| manager.name().to_owned()).map_err(|refusal| refusal.word());
            if manager_holds {
                prop_assert_eq!(verdict, Ok(HOLDER.to_owned()));
            } else {
                prop_assert_eq!(verdict, Err("impostor"));
            }
        }
    }
}
