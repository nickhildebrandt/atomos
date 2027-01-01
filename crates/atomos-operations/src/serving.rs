// SPDX-License-Identifier: Apache-2.0

//! The service on the bus: its name taken, its calls judged by who sends
//! them and answered, its runs' ends and progress told, until the session
//! ends it (`SIGTERM`, systemd's stop) and every run has stopped in order.
//!
//! It runs as long as the session does, once started: an app finds it by
//! its name, which D-Bus activation starts it by, and it gives the name
//! up only as it ends, so that two never keep the person's journals.

use std::io;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::Path;
use std::time::Duration;

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::{Kind, Message};
use atomos_event_loop::{EventLoop, Generic, PingSource, PostAction, Readiness, Signals};
use atomos_journal::message::operations::OPERATIONS_STOPPING;
use atomos_journal::{Journal, Priority};
use atomos_peer::unit::{self, Claim, Placement};
use atomos_peer::{PersonService, Refusal, Roots, Rule};
use atomos_syscall_process::process::Signal;
use atomos_systemd_client::anchor;
use atomos_systemd_client::manager::Instance;
use atomos_systemd_client::unit::{InstalledApp, NotGranted, described};
use atomos_systemd_client::{manager, service as unit_service};

use crate::interface::{NAME, PATH};
use crate::running::{Runner, TICK};
use crate::service::{self, Caller, Service};

/// How long a call to the bus may take.
pub const CALL: Duration = Duration::from_secs(5);

/// Who may call the service, before it judges where the caller runs: any
/// user's process, held to the person the service serves by the
/// person's-user bound ([`PersonService`]), so that only the person's own
/// are judged further.
const CALLERS: [Rule<'static>; 1] = [Rule::AnyUser];

/// How long the loop waits where no work runs; it waits again after.
const IDLE: Duration = Duration::from_secs(3600);

/// How many messages a turn answers at the most, before it looks at the
/// stop signals and the runs again.
const TURN: usize = 64;

/// `RequestName`'s `DO_NOT_QUEUE`, and its answer for the primary owner.
const DO_NOT_QUEUE: u32 = 4;
const PRIMARY: u32 = 1;

atomos_error::error! {
    /// Why the service ended otherwise than asked.
    #[derive(Debug)]
    pub enum Error {
        /// The bus failed.
        #[error(transparent)]
        Bus(#[from] connection::Error),
        /// Its name has another owner: another service keeps the person's
        /// work.
        #[error("{NAME} has another owner on the session bus")]
        Taken,
        /// The loop that waits on the bus, the stop signals and the runs could
        /// not be made or turned.
        #[error("the loop that waits on the bus and the stop signals failed")]
        Loop(#[from] atomos_event_loop::Error),
        /// The bus's descriptor could not be handed to the loop.
        #[error("the session bus's descriptor could not be handed to the loop")]
        Descriptor(#[from] io::Error),
    }
}

atomos_error::error! {
    /// Why a caller is not judged the person or one of the person's apps.
    #[derive(Debug)]
    enum Unjudged {
        /// The bus did not say who the caller is.
        #[error("the bus did not say who {sender} is")]
        Unsaid {
            /// The caller's name on the bus.
            sender: String,
            /// What the bus said.
            #[source]
            source: connection::Error,
        },
        /// The person's-user bound refuses the caller: it runs as another user
        /// than the person the service serves ([`PersonService`]).
        #[error("{sender} is refused")]
        Unadmitted {
            /// The caller's name on the bus.
            sender: String,
            /// What the bound said.
            #[source]
            source: Refusal,
        },
        /// Where the caller runs could not be read.
        #[error("where {sender} runs could not be read")]
        Unplaced {
            /// The caller's name on the bus.
            sender: String,
            /// What the peer said.
            #[source]
            source: Refusal,
        },
        /// The caller runs in the apps' slice, and as no app.
        #[error("{sender} runs as no app")]
        NoApp {
            /// The caller's name on the bus.
            sender: String,
            /// What the peer said.
            #[source]
            source: unit::Error,
        },
        /// The caller is an app the service does not serve.
        #[error(
            "{sender} is the app {app}, which the service does not serve: it serves an app whose \
             program needs it, and none confined by a view of the files until that view is laid on \
             the work's helper (roadmap M22.3, its part 3)"
        )]
        Unserved {
            /// The caller's name on the bus.
            sender: String,
            /// The app's identifier.
            app: String,
        },
        /// The caller claims an app's own unit by its name, and the person's
        /// service manager does not prove the claim: the unit is not as the
        /// image installed it, the manager runs it elsewhere than the caller's
        /// group, or could not be asked.
        #[error("{sender} claims an app's unit the service manager does not prove")]
        Unproven {
            /// The caller's name on the bus.
            sender: String,
            /// Why the claim is not proven.
            #[source]
            source: Unproven,
        },
        /// The caller's process ended while it was judged: what holds its
        /// connection now was never placed.
        #[error("{sender} ended while it was judged")]
        Ended {
            /// The caller's name on the bus.
            sender: String,
        },
        /// The caller runs neither in a session's scope, nor as a terminal's
        /// shell, nor as an app.
        #[error("{sender} runs in {group}, which is neither a session, a terminal's shell nor an app")]
        Elsewhere {
            /// The caller's name on the bus.
            sender: String,
            /// Its control group.
            group: String,
        },
    }
}

atomos_error::error! {
    /// Why the person's service manager does not prove an app's claim to its
    /// own unit ([`proven`]).
    #[derive(Debug)]
    enum Unproven {
        /// The system bus, where PID 1 names the person's manager, could not
        /// be reached.
        #[error("the system bus could not be reached")]
        System(#[source] connection::Error),
        /// The person's service manager was not anchored: nobody holds
        /// systemd's name on the session bus, or a program PID 1 does not name
        /// as hers (attack-r19-1).
        #[error("the person's service manager was not anchored")]
        Unanchored(#[from] anchor::Refusal),
        /// The manager refused a question, or could not be asked.
        #[error("the service manager could not be asked")]
        Manager(#[from] atomos_systemd_client::Error),
        /// The manager has no unit loaded of the name the caller's group has.
        #[error("the service manager has no unit {0:?} loaded")]
        Unloaded(String),
        /// The manager runs the unit the caller's group is named as in another
        /// group: the caller made a group of that name elsewhere in the
        /// person's tree.
        #[error("the service manager runs {0} elsewhere than the caller's group")]
        Elsewhere(String),
        /// The manager's description of the unit refuses the claim.
        #[error(transparent)]
        NotGranted(#[from] NotGranted),
    }
}

/// Where a caller runs, as its control group says.
enum Placed {
    /// In a logind session's scope: a login's own processes.
    Session,
    /// In the person's service manager, in this unit; or outside it: the
    /// group.
    Manager(Result<Placement, String>),
}

/// `service` served on `bus`, its stop by `signals` and its runs' ends by
/// `ended`, its entries said to `journal`, the folders the service manager
/// `kept` handed back to the work they are of: until a stop signal came
/// and every run has stopped -- which signal. An app's claim is proven by
/// the person's manager as PID 1 names it, asked on the system bus at
/// `system` ([`proven`]).
///
/// # Errors
///
/// [`Error`] where its name is another's, the bus fails or the loop does.
pub fn serve<R: Runner>(
    service: &mut Service<R>,
    (bus, system): (&mut Connection, &str),
    (signals, ended): (Signals, PingSource),
    kept: Vec<(String, OwnedFd)>,
    journal: &mut dyn Journal,
) -> Result<Signal, Error> {
    if bus.request_name(NAME, DO_NOT_QUEUE, CALL)? != PRIMARY {
        return Err(Error::Taken);
    }
    let mut event_loop: EventLoop<Option<Signal>> = EventLoop::new()?;
    let handle = event_loop.handle();
    handle.insert_source(
        Generic::new(bus.as_fd().try_clone_to_owned()?),
        |_: Readiness, _: &mut Option<Signal>| Ok::<_, io::Error>(PostAction::Continue),
    )?;
    handle.insert_source(signals, |signal, stop: &mut Option<Signal>| {
        *stop = Some(signal);
    })?;
    handle.insert_source(ended, |(), _| {})?;
    let notices = service.recover(kept);
    send(bus, &notices)?;
    let mut stop = None;
    loop {
        let turned = turn(service, bus, system).and_then(|()| send(bus, &service.runs_ended()));
        // What the turn said is said even where the bus failed within it:
        // a caller refused just before the bus closed is in the journal.
        for said in service.said() {
            journal.say(said.priority, said.message, said.text);
        }
        turned?;
        if let Some(signal) = stop {
            if !service.stopping() {
                journal.say(
                    Priority::Notice,
                    &OPERATIONS_STOPPING,
                    format!("stopping, as {signal} asked"),
                );
                service.stop();
            }
            if !service.busy() {
                return Ok(signal);
            }
        }
        let wait = if service.busy() { TICK } else { IDLE };
        event_loop.dispatch(Some(wait), &mut stop)?;
    }
}

/// One turn of the bus: [`TURN`] messages at the most taken in, each
/// answered.
fn turn<R: Runner>(
    service: &mut Service<R>,
    bus: &mut Connection,
    system: &str,
) -> Result<(), Error> {
    for _ in 0..TURN {
        let Some(message) = bus.receive(Duration::ZERO)? else {
            break;
        };
        handled(service, (bus, system), message)?;
    }
    Ok(())
}

/// `message` taken in: a call judged and answered, with the descriptors
/// it carries, and a watcher's going followed.
fn handled<R: Runner>(
    service: &mut Service<R>,
    (bus, system): (&mut Connection, &str),
    mut message: Message,
) -> Result<(), Error> {
    if let Some(name) = service::left(&message) {
        // A watcher gone from the bus: the bus no longer tells of it.
        return Ok(service
            .gone(&name)
            .map_or(Ok(()), |rule| bus.remove_match(&rule, CALL))?);
    }
    if message.kind() != Kind::MethodCall || message.path().map(AsRef::as_ref) != Some(PATH) {
        return Ok(());
    }
    let judged = judged((bus, system), &message, service.uid(), service.processes())
        .and_then(|caller| served(caller, &message, |app| service.serves(app)))
        .map_err(|error| atomos_error::said(&error));
    let descriptors = message.take_fds();
    let answer = service.answer(&message, descriptors, judged);
    if let Some(rule) = answer.watching.as_deref().and_then(service::watched) {
        bus.add_match(&rule, CALL)?;
    }
    send(bus, &answer.messages)
}

/// Who the sender of `call` is, as the kernel says: a process of user
/// `uid` -- its files under `processes` -- that is an app, in its own
/// unit as the image installed it, as the person's service manager
/// describes that unit ([`proven`]), or the
/// person's own: in a session's scope, as a login's processes
/// are, or a shell a terminal started ([`unit::is_terminal`]). Every
/// other place is refused, as is another user's process, which the
/// person's-user bound refuses first ([`PersonService`]; fail closed): a
/// unit of the person's that runs as no app and in no session -- one
/// another launcher made, say -- is no person's own program.
fn judged(
    (bus, system): (&mut Connection, &str),
    call: &Message,
    uid: u32,
    processes: &Path,
) -> Result<Caller, Unjudged> {
    let sender = call.sender().map(|sender| sender.as_ref().to_owned());
    let sender = sender.unwrap_or_default();
    let credentials = match bus.credentials(&sender, CALL) {
        Ok(credentials) => credentials,
        Err(source) => return Err(Unjudged::Unsaid { sender, source }),
    };
    // The person's-user bound (coretech-r46 B1), admission the one judge of
    // another user: a rule of the user alone, which opens none of the
    // machine's places.
    PersonService::new(uid, &CALLERS)
        .admitted_pidfd(&credentials.process, credentials.uid, &Roots::machine())
        .map_err(|source| Unjudged::Unadmitted {
            sender: sender.clone(),
            source,
        })?;
    let placed = unit::grouped(&credentials.process, processes, |group| {
        if group.session(uid).is_some() {
            return Ok(Placed::Session);
        }
        let placement = group.manager(uid).map_err(Refusal::Unplaced)?;
        Ok(Placed::Manager(
            placement.ok_or_else(|| group.path().to_owned()),
        ))
    });
    let placement = match placed {
        Ok(Placed::Session) => return Ok(Caller::Person),
        Ok(Placed::Manager(placement)) => placement,
        Err(source) => return Err(Unjudged::Unplaced { sender, source }),
    };
    let placement = match placement {
        Ok(placement) if unit::is_terminal(&placement.unit) => return Ok(Caller::Person),
        Ok(placement) => placement,
        Err(group) => return Err(Unjudged::Elsewhere { sender, group }),
    };
    let claim = match placement.claim() {
        Ok(Some(claim)) => claim,
        Ok(None) => {
            let mut group = placement.slices.clone();
            group.push(placement.unit.clone());
            return Err(Unjudged::Elsewhere {
                sender,
                group: group.join("/"),
            });
        }
        Err(source) => return Err(Unjudged::NoApp { sender, source }),
    };
    let installed = match proven((bus, system), uid, &placement, &claim) {
        Ok(installed) => installed,
        Err(source) => return Err(Unjudged::Unproven { sender, source }),
    };
    // R22.35: the process placed is still there after the judgement.
    if atomos_syscall::process::pidfd_ended(&credentials.process) != Ok(false) {
        return Err(Unjudged::Ended { sender });
    }
    Ok(Caller::App(installed.app().to_string()))
}

/// The app `claim` names, proven by the person's service manager on `bus`
/// (decision 0216 as amended 2026-12-27; decision 0274), as PID 1 names
/// her manager over the system bus at `system`, anchored anew for each
/// judgement (decision 0216 as amended 2026-12-30, attack-r19-1) and
/// asked by its unique name alone, never by systemd's name, which any
/// program of hers may take on her session bus: the manager has
/// the unit `placement` names loaded, runs it in the very group the
/// caller's process is in -- never a group of the unit's name the caller
/// made elsewhere in user `uid`'s tree -- and describes it as the image
/// installed it for a person's own manager (`Unit::granted`), so that no
/// app is served by its unit's name alone.
fn proven(
    (bus, system): (&mut Connection, &str),
    uid: u32,
    placement: &Placement,
    claim: &Claim,
) -> Result<InstalledApp, Unproven> {
    let mut system = Connection::open(system, CALL).map_err(Unproven::System)?;
    let manager = anchor::anchored(bus, &mut system, CALL)?;
    let to = Instance::User(&manager);
    let object = match manager::unit(to, &placement.unit).and_then(|call| call.on(bus, CALL)) {
        Ok(object) => object,
        Err(atomos_systemd_client::Error::NoSuchUnit { .. }) => {
            return Err(Unproven::Unloaded(placement.unit.clone()));
        }
        Err(error) => return Err(error.into()),
    };
    let group = unit_service::CONTROL_GROUP.of(to, &object)?.on(bus, CALL)?;
    if group != in_the_manager(uid, placement) {
        return Err(Unproven::Elsewhere(placement.unit.clone()));
    }
    let unit = described(to, &object)?.on(bus, CALL)?;
    Ok(unit.granted(claim)?)
}

/// The group of user `uid`'s manager that `placement` names: the manager's
/// own, then the slices, then the unit -- as systemd names a unit's group
/// from the hierarchy's root (`ControlGroup`).
fn in_the_manager(uid: u32, placement: &Placement) -> String {
    let mut path = format!("/user.slice/user-{uid}.slice/user@{uid}.service");
    for component in placement.slices.iter().chain([&placement.unit]) {
        path.push('/');
        path.push_str(component);
    }
    path
}

/// `caller` where the service serves it, as `serves` says of an app: the
/// person's own programs always, an app only where it asks the service.
fn served(
    caller: Caller,
    call: &Message,
    serves: impl FnOnce(&str) -> bool,
) -> Result<Caller, Unjudged> {
    match caller {
        Caller::App(app) if !serves(&app) => {
            let sender = call.sender().map(|sender| sender.as_ref().to_owned());
            Err(Unjudged::Unserved {
                sender: sender.unwrap_or_default(),
                app,
            })
        }
        caller => Ok(caller),
    }
}

/// `messages` sent.
fn send(bus: &mut Connection, messages: &[Message]) -> Result<(), Error> {
    for message in messages {
        bus.send(message, CALL)?;
    }
    Ok(())
}
