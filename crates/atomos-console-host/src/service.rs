// SPDX-License-Identifier: GPL-3.0-or-later

//! The service's loop: its name taken on the bus, every call answered in
//! the order it came, the end of every shell it started said
//! ([`interface::EXITED_SIGNAL`]), and an end after [`IDLE`] without a
//! call once no shell it started runs.
//!
//! The loop is one thread and blocks on the bus's socket alone (the
//! rulebook, R22.5): it hears calls, the end of the jobs it asked for, and
//! the changes of its own shells' units -- each shell a match rule of its
//! own, never every unit's -- and wakes besides once an [`IDLE`] while a
//! shell runs, to read what the manager may not have said of it. Idle
//! time counts from the last call. A signal is believed from the
//! manager's unique name alone: one sent to the service by name reaches it
//! whatever its rules say.
//!
//! The manager followed is the person's as PID 1 names it, anchored as the
//! service starts and anew for every call ([`caller::identify`],
//! attack-r19-1, 2026-12-30): the service holds a connection to the system
//! bus beside the session's, for the anchoring's two questions to the
//! system's manager. Where a call -- or the bus's word that somebody holds
//! systemd's name now -- anchors another connection than the one followed,
//! the manager re-executed and come back under a new unique name, the
//! service follows that one from then on: its subscription and its shells'
//! rules move to it. A holder the anchoring refuses is not followed: the
//! manager followed stays, and the next call is refused with the word.
//!
//! A call to a method the interface does not have, or to another object,
//! is answered with an error; `Ping` of
//! `org.freedesktop.DBus.Peer`, every peer's, is answered on any object,
//! whoever calls.
//!
//! The shells a service before this one started, and which run on, are
//! taken up as it starts (`ListUnitsByPatterns`): a service that ended
//! unexpectedly, or was restarted, leaves no shell's end unsaid.
//!
//! A shell's end is its main process's: with `ExitType=cgroup` its unit
//! runs on while a job the shell left behind does, holding the terminal
//! open, and the Console would see no end of the terminal's. systemd says
//! the main process's end as it happens; the service says it on to the
//! Console, with how it ended.

use std::collections::{BTreeMap, VecDeque};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_console_model::interface;
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::specified;
use atomos_dbus::value::Value;
use atomos_journal::Priority;
use atomos_journal::entry::Entry;
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::console_host::{
    CONSOLE_HOST_CALL_REFUSED, CONSOLE_HOST_SHELL_ENDED, CONSOLE_HOST_SHELL_STARTED,
    CONSOLE_HOST_SHELL_STATE_UNKNOWN, REFUSAL,
};
use atomos_namespace::ReverseDomainName;
use atomos_systemd_client::anchor::UserInstance;
use atomos_systemd_client::service::{self, MainEnded};
use atomos_systemd_client::unit::UnitPath;

use crate::caller;
use crate::inspect::{self, Kernel};
use crate::manager;
use crate::shell::{self, Request};

/// How long the service waits for a call before it ends, once no shell it
/// started runs: the bus starts it again on the next.
pub const IDLE: Duration = Duration::from_secs(60);

/// `RequestName`'s flag that refuses to queue behind an owner.
const DO_NOT_QUEUE: u32 = 4;

/// `RequestName`'s answer of the primary owner.
const PRIMARY_OWNER: u32 = 1;

atomos_error::error! {
    /// Why the service ended otherwise than idle.
    #[derive(Debug)]
    pub enum Error {
        /// The bus failed.
        #[error("the session bus failed")]
        Bus(#[from] connection::Error),
        /// The system bus, where PID 1 names the person's manager, could not
        /// be reached.
        #[error("the system bus could not be reached")]
        System(#[source] connection::Error),
        /// Another process owns the service's name.
        #[error("{} is owned by another process", interface::NAME)]
        Taken,
        /// The service manager could not be followed: subscribed to, its
        /// shells listed or watched.
        #[error("the service manager could not be followed")]
        Manager(#[from] manager::Error),
        /// An answer could not be made.
        #[error("an answer could not be made")]
        Message(#[from] atomos_dbus::message::Error),
    }
}

/// What the service needs besides its connection.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The person's shell (`$SHELL`).
    pub shell: PathBuf,
    /// Where the kernel's files are read.
    pub kernel: Kernel,
    /// How long it waits for a call before it ends.
    pub idle: Duration,
}

/// The shells the service started whose main process runs: each unit's
/// name by its object, which the manager's signals name.
type Shells = BTreeMap<UnitPath, String>;

/// Serves on the session bus at `session`, the person's manager anchored
/// on the system bus at `system`: both opened, then [`run`]. The program
/// hands it the system bus at its fixed place,
/// [`atomos_dbus::address::SYSTEM_BUS`], and reads no variable for it -- a
/// process of the person's may set her manager's environment, and with it
/// a stand-in of PID 1 that names an impostor (decision 0216, amended
/// 2026-12-31); a test hands it a bus of its own.
///
/// # Errors
///
/// [`Error::Bus`] where the session bus cannot be reached,
/// [`Error::System`] where the system bus cannot, and [`run`]'s.
pub fn served(
    (session, system): (&str, &str),
    settings: &Settings,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<(), Error> {
    let mut connection = Connection::open(session, manager::PATIENCE)?;
    let mut system = Connection::open(system, manager::PATIENCE).map_err(Error::System)?;
    run((&mut connection, &mut system), settings, journal)
}

/// Serves on `connection`, the session bus, until no call came for
/// `settings.idle` and no shell it started runs, or the bus closed the
/// connection, as it does when the session ends; the person's manager
/// anchored by `system`, the system bus. What it does is said to
/// `journal`.
///
/// # Errors
///
/// [`Error`] where the bus failed, the name is taken, or the service
/// manager could not be anchored or followed.
pub fn run(
    (connection, system): (&mut Connection, &mut Connection),
    settings: &Settings,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<(), Error> {
    match serve((connection, system), settings, journal) {
        // The session ended: the bus closed the connection, at whichever
        // step the service was.
        Err(Error::Bus(connection::Error::Closed)) => Ok(()),
        Err(Error::Manager(error)) if error.closed() => Ok(()),
        served => served,
    }
}

/// [`run`]'s service, a closed bus one of its errors.
fn serve(
    (connection, system): (&mut Connection, &mut Connection),
    settings: &Settings,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<(), Error> {
    if connection.request_name(interface::NAME, DO_NOT_QUEUE, manager::PATIENCE)? != PRIMARY_OWNER {
        return Err(Error::Taken);
    }
    manager::listen_for_the_name(connection)?;
    let mut systemd = manager::anchored(connection, system).map_err(manager::Error::from)?;
    manager::subscribe(connection, &systemd)?;
    let mut deferred = VecDeque::new();
    // The shells a service before this one started, which run on: their
    // ends are said by this one.
    let mut shells = Shells::new();
    for unit in manager::shells(connection, &systemd)? {
        let object = UnitPath::of(&unit);
        manager::watch(connection, &systemd, &object)?;
        shells.insert(object, unit);
    }
    // Idle counts from the last call: no signal keeps the service on.
    let mut idle_from = Instant::now();
    loop {
        let left = (idle_from + settings.idle).saturating_duration_since(Instant::now());
        let next = match deferred.pop_front() {
            Some(message) => Some(message),
            None if left.is_zero() => None,
            None => connection.receive(left)?,
        };
        // None came within what was left of the idle time: it is up.
        let Some(message) = next else {
            reconciled(connection, &systemd, &mut shells, journal)?;
            if shells.is_empty() {
                return Ok(());
            }
            idle_from = Instant::now();
            continue;
        };
        match message.kind() {
            Kind::MethodCall => {
                idle_from = Instant::now();
                let answer = answer(
                    (connection, system),
                    settings,
                    &mut systemd,
                    &message,
                    &mut deferred,
                    &mut shells,
                    journal,
                )?;
                if !message.flags().contains(Flags::NO_REPLY_EXPECTED) {
                    connection.send(&answer, manager::PATIENCE)?;
                }
            }
            // Somebody holds systemd's name now: followed where the
            // anchoring names it the person's manager.
            Kind::Signal if manager::name_taken(&message) => {
                if let Ok(anchored) = manager::anchored(connection, system)
                    && anchored != systemd
                {
                    followed(connection, &mut systemd, &anchored, &shells)?;
                }
            }
            Kind::Signal => {
                if let Some(ended) = MainEnded::read(&message, systemd.name())
                    && let Some(unit) = shells.remove(&ended.unit)
                {
                    manager::unwatch(connection, &systemd, &ended.unit)?;
                    exited(connection, &unit, ended.code, ended.status, journal)?;
                }
            }
            _ => {}
        }
    }
}

/// The shells of `shells` whose end the manager did not say, read from
/// their units: one whose main process ended is said to have, as its
/// signal would have said it; one whose unit is gone is let go -- its
/// terminal closed with it, which the Console sees. A shell the manager
/// could not say anything of is kept, and asked about again next time:
/// the service runs on for the others.
///
/// # Errors
///
/// [`Error`] where the bus failed.
fn reconciled(
    connection: &mut Connection,
    systemd: &UserInstance,
    shells: &mut Shells,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<(), Error> {
    for (object, unit) in shells.clone() {
        let end = match state_of(connection, systemd, &unit) {
            Ok(Shell::Runs) => continue,
            Ok(end) => end,
            Err(error) => {
                journal.say(
                    Priority::Warning,
                    &CONSOLE_HOST_SHELL_STATE_UNKNOWN,
                    format_args!(
                        "the manager could not say whether {unit} ended: {}",
                        atomos_error::said(&error)
                    ),
                );
                continue;
            }
        };
        shells.remove(&object);
        manager::unwatch(connection, systemd, &object)?;
        if let Shell::Ended(code, status) = end {
            exited(connection, &unit, code, status, journal)?;
        }
    }
    Ok(())
}

/// What a shell's unit says of it.
enum Shell {
    /// Its main process runs.
    Runs,
    /// Its main process ended, as `waitid(2)`'s code and status say.
    Ended(i32, i32),
    /// Its unit is gone.
    Gone,
}

/// What the unit of `unit`'s shell says of it, as `systemd`, the manager
/// followed, says it.
fn state_of(
    connection: &mut Connection,
    systemd: &UserInstance,
    unit: &str,
) -> Result<Shell, Error> {
    let Some(path) = manager::unit(connection, systemd, unit)? else {
        return Ok(Shell::Gone);
    };
    let main = manager::property(connection, systemd, &path, &service::MAIN_PID)?;
    let code = manager::property(connection, systemd, &path, &service::EXEC_MAIN_CODE)?;
    let status = manager::property(connection, systemd, &path, &service::EXEC_MAIN_STATUS)?;
    Ok(match (main, code) {
        (0, code @ 1..) => Shell::Ended(code, status),
        _ => Shell::Runs,
    })
}

/// Says that the main process of the shell's `unit` ended, as `code` and
/// `status` say: to every Console listening, and to `journal`.
fn exited(
    connection: &mut Connection,
    unit: &str,
    code: i32,
    status: i32,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<(), Error> {
    let signal = Message::signal(
        interface::PATH,
        interface::INTERFACE,
        interface::EXITED_SIGNAL,
    )?
    .with_body(vec![unit.into(), code.into(), status.into()])?;
    connection.send(&signal, manager::PATIENCE)?;
    journal.say(
        Priority::Info,
        &CONSOLE_HOST_SHELL_ENDED,
        format_args!("the shell of {unit} ended: code {code}, status {status}"),
    );
    Ok(())
}

/// The answer to the call `call`.
fn answer(
    (connection, system): (&mut Connection, &mut Connection),
    settings: &Settings,
    systemd: &mut UserInstance,
    call: &Message,
    deferred: &mut VecDeque<Message>,
    shells: &mut Shells,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<Message, Error> {
    let ours = call.path().is_some_and(|path| *path == interface::PATH)
        && call
            .interface()
            .is_none_or(|name| *name == interface::INTERFACE);
    let member = call.member().map_or_default(ToString::to_string);
    // Peer's Ping never comes here: the connection answers it.
    let answered = match member.as_str() {
        interface::OPEN if ours => open(
            (connection, system),
            settings,
            systemd,
            call,
            deferred,
            shells,
            journal,
        ),
        interface::INSPECT if ours => inspect((connection, system), settings, call),
        _ => Err(refused(
            specified::UNKNOWN_METHOD,
            format!("there is no method {member:?} here"),
        )),
    };
    Ok(match answered {
        Ok((body, fds)) => Message::method_return(call)?.with_body(body)?.with_fds(fds),
        Err(Refused { name, text, word }) => {
            let word: Vec<_> = word
                .map(|word| Field::new(REFUSAL, &Technical(word)))
                .into_iter()
                .collect();
            journal.record(
                &Entry::new(
                    Priority::Notice,
                    &CONSOLE_HOST_CALL_REFUSED,
                    &format!("refused {member}: {text}"),
                )
                .with(&word),
            );
            Message::error(call, name, &text)?
        }
    })
}

/// A call's answer: its body, and the descriptors its `h` values index.
type Answer = (Vec<Value>, Vec<OwnedFd>);

/// A call's error: its name and its text, and the word of a manager that
/// was not anchored, which the journal's entry says in its field
/// [`REFUSAL`].
struct Refused {
    /// The error's name.
    name: ReverseDomainName,
    /// Its text.
    text: String,
    /// The anchoring's word, where it refused.
    word: Option<&'static str>,
}

/// An error of `name` and `text` that is no anchoring's.
const fn refused(name: ReverseDomainName, text: String) -> Refused {
    Refused {
        name,
        text,
        word: None,
    }
}

/// The answer to `Open`.
fn open(
    (connection, system): (&mut Connection, &mut Connection),
    settings: &Settings,
    systemd: &mut UserInstance,
    call: &Message,
    deferred: &mut VecDeque<Message>,
    shells: &mut Shells,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<Answer, Refused> {
    let caller = caller::identify((connection, system), call, &settings.kernel.processes)
        .map_err(|refusal| denied(&refusal))?;
    if caller.manager != *systemd {
        followed(connection, systemd, &caller.manager, shells).map_err(|error| failed(&error))?;
    }
    let body = call.body().map_err(|error| invalid(&error))?;
    let request = Request::read(body.first()).map_err(|error| invalid(&error))?;
    let terminal = atomos_syscall::pseudo_terminal::open().map_err(|error| failed(&error))?;
    if !request.flow_control {
        without_flow_control(&terminal.controller).map_err(|error| failed(&error))?;
    }
    let mut random = [0; 16];
    atomos_syscall_process::random::fill(&mut random).map_err(|error| failed(&error))?;
    let unit = shell::unit_name(random);
    let object = UnitPath::of(&unit);
    // Watched before it starts, so that no end comes unseen; the signals
    // that came while the start was waited for are on `deferred`, read
    // once it is among the shells.
    manager::watch(connection, systemd, &object).map_err(|error| failed(&error))?;
    let started = shell::start_unit(systemd, &request, &unit, &terminal.path(), &settings.shell)
        .map_err(manager::Error::from)
        .and_then(|start| manager::start(connection, start, deferred, systemd));
    if let Err(error) = started {
        let _ = manager::unwatch(connection, systemd, &object);
        return Err(failed(&error));
    }
    shells.insert(object, unit.clone());
    journal.say(
        Priority::Info,
        &CONSOLE_HOST_SHELL_STARTED,
        format_args!("started {unit} for {}", caller.console.unit().id()),
    );
    Ok((
        vec![Value::UnixFd(0), unit.into()],
        vec![terminal.controller],
    ))
}

/// Moves what the service follows from `systemd` to `anchored`, the
/// manager anchored anew: the end of its jobs subscribed to, and each of
/// `shells` watched, now told by `anchored`'s unique name -- asked for
/// first, so that a failure leaves the manager followed before as it was
/// --, and then the rules of the manager before let go.
///
/// # Errors
///
/// [`manager::Error`] where a bus or the manager could not be asked.
fn followed(
    connection: &mut Connection,
    systemd: &mut UserInstance,
    anchored: &UserInstance,
    shells: &Shells,
) -> Result<(), manager::Error> {
    manager::subscribe(connection, anchored)?;
    for object in shells.keys() {
        manager::watch(connection, anchored, object)?;
    }
    let before = std::mem::replace(systemd, anchored.clone());
    manager::unsubscribe(connection, &before)?;
    for object in shells.keys() {
        manager::unwatch(connection, &before, object)?;
    }
    Ok(())
}

/// The answer to `Inspect`.
fn inspect(
    (connection, system): (&mut Connection, &mut Connection),
    settings: &Settings,
    call: &Message,
) -> Result<Answer, Refused> {
    let caller = caller::identify((connection, system), call, &settings.kernel.processes)
        .map_err(|refusal| denied(&refusal))?;
    let body = call.body().map_err(|error| invalid(&error))?;
    let unit = body
        .first()
        .and_then(Value::string)
        .filter(|unit| atomos_peer::unit::is_terminal(unit))
        .ok_or_else(|| refused(specified::INVALID_ARGS, "the unit is no shell's".to_owned()))?;
    let inspection = inspect::inspect(connection, &caller.manager, &settings.kernel, unit)
        .map_err(|error| failed(&error))?;
    Ok((
        inspection.reply().map_err(|error| failed(&error))?,
        Vec::new(),
    ))
}

/// The terminal on `controller` with software flow control off: Ctrl+S and
/// Ctrl+Q reach its programs.
fn without_flow_control(controller: &OwnedFd) -> Result<(), atomos_syscall_process::Errno> {
    use atomos_syscall_process::termios::{self, InputModes, OptionalActions};
    let settings = termios::tcgetattr(controller)?;
    let without =
        settings.with_input_modes(settings.input_modes() - InputModes::IXON - InputModes::IXOFF);
    termios::tcsetattr(controller, OptionalActions::Flush, &without)
}

/// A refused caller's error, with the anchoring's word where the manager
/// was not anchored.
fn denied(refusal: &caller::Refusal) -> Refused {
    Refused {
        word: refusal.word(),
        ..refused(specified::ACCESS_DENIED, atomos_error::said(refusal))
    }
}

/// An invalid call's error.
fn invalid(error: &dyn std::error::Error) -> Refused {
    refused(specified::INVALID_ARGS, atomos_error::said(error))
}

/// A failed call's error.
fn failed(error: &dyn std::error::Error) -> Refused {
    refused(specified::FAILED, atomos_error::said(error))
}
