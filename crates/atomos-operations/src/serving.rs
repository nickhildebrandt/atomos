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
use atomos_event_loop::{EventLoop, Generic, PingSource, PostAction, Signals};
use atomos_journal::entry::Entry;
use atomos_journal::{Journal, Priority};
use atomos_peer::unit::{self, Principal, Whereabouts};
use atomos_syscall_process::process::Signal;

use crate::interface::{NAME, PATH};
use crate::running::{Runner, TICK};
use crate::service::{self, Caller, Judged, Service};

/// How long a call to the bus may take.
pub const CALL: Duration = Duration::from_secs(5);

/// How long the loop waits where no work runs; it waits again after.
const IDLE: Duration = Duration::from_secs(3600);

/// How many messages a turn answers at the most, before it looks at the
/// stop signals and the runs again.
const TURN: usize = 64;

/// `RequestName`'s `DO_NOT_QUEUE`, and its answer for the primary owner.
const DO_NOT_QUEUE: u32 = 4;
const PRIMARY: u32 = 1;

/// Why the service ended otherwise than asked.
#[derive(Debug, thiserror::Error)]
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

/// Why a caller is not judged the person or one of the person's apps.
#[derive(Debug, thiserror::Error)]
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
    /// The caller is not identified as the person's: another user, a
    /// process whose place cannot be read, or one where apps run that is
    /// no app's own unit.
    #[error("{sender} could not be told")]
    Unidentified {
        /// The caller's name on the bus.
        sender: String,
        /// What the peer said.
        #[source]
        source: unit::Unidentified,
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

/// `service` served on `bus`, its stop by `signals` and its runs' ends by
/// `ended`, its lines said to `out`, the folders the service manager
/// `kept` handed back to the work they are of: until a stop signal came
/// and every run has stopped -- which signal.
///
/// # Errors
///
/// [`Error`] where its name is another's, the bus fails or the loop does.
pub fn serve<R: Runner>(
    service: &mut Service<R>,
    bus: &mut Connection,
    (signals, ended): (Signals, PingSource),
    kept: Vec<(String, OwnedFd)>,
    out: &mut dyn Journal,
) -> Result<Signal, Error> {
    if bus.request_name(NAME, DO_NOT_QUEUE, CALL)? != PRIMARY {
        return Err(Error::Taken);
    }
    let mut event_loop: EventLoop<Option<Signal>> = EventLoop::new()?;
    let handle = event_loop.handle();
    handle.insert_source(Generic::new(bus.as_fd().try_clone_to_owned()?), |(), _| {
        Ok(PostAction::Continue)
    })?;
    handle.insert_source(signals, |signal, stop: &mut Option<Signal>| {
        *stop = Some(signal);
    })?;
    handle.insert_source(ended, |(), _| {})?;
    let notices = service.recover(kept);
    send(bus, &notices)?;
    let mut stop = None;
    loop {
        for _ in 0..TURN {
            let Some(message) = bus.receive(Duration::ZERO)? else {
                break;
            };
            handled(service, bus, message)?;
        }
        let messages = service.runs_ended();
        send(bus, &messages)?;
        for (priority, text) in service.said() {
            say(out, priority, &text);
        }
        if let Some(signal) = stop {
            if !service.stopping() {
                say(
                    out,
                    Priority::Notice,
                    &format!("stopping, as {signal} asked"),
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

/// `message` taken in: a call judged and answered, with the descriptors
/// it carries, and a watcher's going followed.
fn handled<R: Runner>(
    service: &mut Service<R>,
    bus: &mut Connection,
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
    let judged = judged(bus, &message, service.uid(), service.processes())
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
/// unit, or the person's own: in a session's scope, as a login's processes
/// are, or a shell a terminal started ([`unit::is_terminal`]). Every
/// other place is refused, as is another user's process (fail closed): a
/// unit of the person's that runs as no app and in no session -- one
/// another launcher made, say -- is no person's own program.
fn judged(
    bus: &mut Connection,
    call: &Message,
    uid: u32,
    processes: &Path,
) -> Result<Judged, Unjudged> {
    let sender = call.sender().map(|sender| sender.as_ref().to_owned());
    let sender = sender.unwrap_or_default();
    let credentials = match bus.credentials(&sender, CALL) {
        Ok(credentials) => credentials,
        Err(source) => return Err(Unjudged::Unsaid { sender, source }),
    };
    let whereabouts =
        match unit::whereabouts(credentials.user, &credentials.process, uid, processes) {
            Ok(whereabouts) => whereabouts,
            Err(source) => return Err(Unjudged::Unidentified { sender, source }),
        };
    let placement = match &whereabouts {
        Whereabouts::Session(session) => {
            return Ok(Judged {
                caller: Caller::Person,
                unit: format!("session-{session}.scope"),
            });
        }
        Whereabouts::Unit(placement) if unit::is_terminal(&placement.unit) => {
            return Ok(Judged {
                caller: Caller::Person,
                unit: placement.unit.clone(),
            });
        }
        Whereabouts::Unit(placement) => placement,
        Whereabouts::Elsewhere(group) => {
            return Err(Unjudged::Elsewhere {
                sender,
                group: group.clone(),
            });
        }
    };
    // What the service keeps for an app is the app's grant: its own unit
    // as the image installs it, never an instance or a scope another
    // program made under its name (decision 0274).
    match whereabouts.granted() {
        Ok(Principal::App(app)) => Ok(Judged {
            caller: Caller::App(app),
            unit: placement.unit.clone(),
        }),
        Ok(Principal::Host) => {
            let mut group = placement.slices.clone();
            group.push(placement.unit.clone());
            Err(Unjudged::Elsewhere {
                sender,
                group: group.join("/"),
            })
        }
        Err(source) => Err(Unjudged::Unidentified { sender, source }),
    }
}

/// `messages` sent.
fn send(bus: &mut Connection, messages: &[Message]) -> Result<(), Error> {
    for message in messages {
        bus.send(message, CALL)?;
    }
    Ok(())
}

/// `text` said at `priority` to `out`, the journal's one entry: each line
/// prefixed as `sd-daemon(3)` reads them where `out` is a stream.
pub fn say(out: &mut dyn Journal, priority: Priority, text: &str) {
    out.record(&Entry::new(priority, text));
}
