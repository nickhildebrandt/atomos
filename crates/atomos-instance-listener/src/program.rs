// SPDX-License-Identifier: Apache-2.0

//! The listener's program, on the one serving core (atomos-serving,
//! D-20261226-2153) and its one thread: the vsock socket systemd hands it,
//! accepted from by atomos-serving's `Accepting` -- a failure to accept
//! pauses the socket and is said at each doubling, never ends the program
//! --; each connection attributed by the kernel and admitted to the
//! census of the instances' connections, one an instance and
//! [`CONNECTIONS`] in all; its exchange a source of the same loop
//! ([`Exchange`]), driven by its sockets' readiness within its deadline, so
//! that no instance's pace holds another's; and what happened said to the
//! journal.
//!
//! It runs on atomos-serving's [`Service`] rather than atomos-reactor
//! (decision 0381): the reactor's handlers see their own connection alone,
//! and each exchange here holds a second, the issuer's; at most
//! [`CONNECTIONS`] exchanges of two requests each are one thread's work,
//! where the reactor runs a thread a processor; and the reactor links the
//! TLS the channel does not use.

use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_event_loop::{LoopHandle, RegistrationToken, Stop};
use atomos_journal::message::instance_listener::{
    INSTANCE_CONNECTION_LIMITED, INSTANCE_CONNECTION_REFUSED, INSTANCE_EXCHANGE_ENDED,
    INSTANCE_EXCHANGE_ENDED_EARLY, INSTANCE_ISSUER_NOT_REACHED, INSTANCE_LISTENER_FAILED,
    INSTANCE_LISTENER_NOT_HANDED, INSTANCE_SOCKET_FAILED, INSTANCE_SOCKET_NOT_WATCHED,
};
use atomos_journal::notify::Supervisor;
use atomos_journal::{Journal, Priority};
use atomos_serving::accepting::{
    Accepted, Accepting, Closing, Descriptor, Failures, Listener, Taken, WANTING,
};
use atomos_serving::{Caps, Census, ContextId, Ended as Run, Service};
use atomos_syscall::fs::{self, OFlags};
use atomos_syscall::net::{
    self, AddressFamily, SocketAddrAny, SocketAddrUnix, SocketAddrVsock, SocketType, Waiting,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_varlink::connection::{Connection, Descriptors};

use crate::exchange::Exchange;
use crate::relay::{Ended, Fault};

/// The socket unit, as an image installs it: systemd binds the channel's
/// port and hands the socket over.
pub const SOCKET_UNIT: &str = include_str!("../data/atomos-instance-listener.socket");

/// The service unit, as an image installs it.
pub const SERVICE_UNIT: &str = include_str!("../data/atomos-instance-listener.service");

/// The most connections answered at once.
pub const CONNECTIONS: NonZeroU32 = match NonZeroU32::new(16) {
    Some(connections) => connections,
    None => panic!("sixteen is above nought"),
};

/// How long one connection's whole exchange may take: an instance that
/// sends or takes slower than this is ended, whatever its pace, so that no
/// guest holds a place of [`CONNECTIONS`] for long.
pub const EXCHANGE: Duration = Duration::from_secs(30);

/// The signals that stop the program: systemd's stop, and an interrupt at
/// a terminal.
pub const STOP_ON: [Signal; 2] = [Signal::TERM, Signal::INT];

/// What the journal calls the listening socket.
const SOCKET: &str = "the instance channel's socket";

/// The one socket systemd handed the process, as the one reader of
/// `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES` takes it
/// (`atomos_syscall::io::take_inherited`, which holds the variables to this
/// process and to what it was handed at its start): none where systemd
/// handed it none or more than one, or where they could not be taken.
#[must_use]
pub fn handed() -> Option<OwnedFd> {
    atomos_syscall::io::take_inherited(&[])
        .ok()?
        .one_listening()
}

atomos_error::error! {
    /// Why a connection is no instance's.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unattributed {
        /// The kernel reported no vsock address for the peer.
        #[error("the peer has no vsock address")]
        Family,
        /// The peer's context ID is the hypervisor's, this machine's own or
        /// the host's.
        #[error("the peer's context ID {cid} is no instance's")]
        Context {
            /// The context ID the kernel reported.
            cid: u32,
        },
    }
}

/// The instance at the other end of a connection, from the address the
/// kernel wrote when it was accepted ([`net::accept_from`]) -- the one
/// source of it: no request names one.
///
/// # Errors
///
/// [`Unattributed`] for an address of another family, or a context ID no
/// instance has ([`atomos_instance_channel::is_instance`]).
pub fn attributed(peer: SocketAddrAny) -> Result<ContextId, Unattributed> {
    let peer = SocketAddrVsock::try_from(peer).map_err(|_| Unattributed::Family)?;
    if atomos_instance_channel::is_instance(peer.cid()) {
        Ok(ContextId::from(peer))
    } else {
        Err(Unattributed::Context { cid: peer.cid() })
    }
}

/// The caps of the instances' connections: one an instance, [`CONNECTIONS`]
/// in all.
#[must_use]
pub const fn caps() -> Caps {
    Caps::new(CONNECTIONS, NonZeroU32::MIN)
}

/// What the program's loop holds: the census of the instances'
/// connections, the issuer's socket, the journal, the loop's handle and
/// stop, the listening socket's place in the loop, and the status the
/// program ends with.
pub struct Listening {
    census: Census<ContextId>,
    issuer: PathBuf,
    journal: Box<dyn Journal>,
    handle: LoopHandle<Self>,
    stop: Stop,
    /// The listening socket's place in the loop, and what tells it of the
    /// program's connections: a close that ends its pause, a want that
    /// begins one.
    accepting: Option<(RegistrationToken, Closing)>,
    /// The socket is to be watched anew once the loop's turn has ended: a
    /// connection closed while it paused, its descriptor closed by then,
    /// or one could not be served for want of a descriptor.
    again: bool,
    /// The program's status once its loop has ended: 1 where its socket
    /// accepts no more.
    status: u8,
}

impl std::fmt::Debug for Listening {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Listening")
            .field("issuer", &self.issuer)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl Listening {
    /// The program's state on the loop of `handle`, which `stop` ends,
    /// holding the instances' connections to `census`, asking the issuer at
    /// `issuer` and saying to `journal`.
    #[must_use]
    pub fn new(
        handle: LoopHandle<Self>,
        stop: Stop,
        census: Census<ContextId>,
        issuer: PathBuf,
        journal: Box<dyn Journal>,
    ) -> Self {
        Self {
            census,
            issuer,
            journal,
            handle,
            stop,
            accepting: None,
            again: false,
            status: 0,
        }
    }

    /// `listener` accepted from on the loop, through atomos-serving's
    /// `Accepting`: each connection taken ([`Listening::taken`]), a failure
    /// to accept waited out and said, and the program's end once the
    /// socket accepts no more.
    ///
    /// # Errors
    ///
    /// What the loop answered where it could not wait on the socket.
    pub fn listen<L>(&mut self, listener: L) -> Result<(), atomos_event_loop::Error>
    where
        L: Listener<Stream = Taken> + 'static,
    {
        let accepting = Accepting::new(listener, SOCKET);
        let closing = accepting.closing();
        let token = self
            .handle
            .insert_source(accepting, |accepted, listening: &mut Self| {
                listening.accepted(accepted);
            })?;
        self.accepting = Some((token, closing));
        Ok(())
    }

    /// What the listening socket's accepting handed, acted on.
    fn accepted(&mut self, accepted: Accepted<Taken>) {
        match accepted {
            Accepted::Connection(Taken { socket, peer }) => self.taken(socket, peer),
            Accepted::Resumed((priority, message, line))
            | Accepted::Refused {
                said: Some((priority, message, line)),
                ..
            } => self.journal.say(priority, message, line),
            // A failure of a run's that is not said.
            Accepted::Refused { said: None, .. } => {}
            // Gone for good, by the core's own judgment -- shut, or no
            // listening socket any more, as its line says --: the program
            // ends, and its socket unit starts it again with the next
            // connection.
            Accepted::Shut((_, _, line)) => {
                self.journal.say(
                    Priority::Error,
                    &INSTANCE_SOCKET_FAILED,
                    format!("the listener ends: {line}"),
                );
                self.status = 1;
                self.stop.stop();
            }
        }
    }

    /// One connection the listener took, from the peer the kernel wrote,
    /// `peer`: attributed ([`attributed`]) and admitted to the census, its
    /// exchange with the issuer then inserted into the loop, which hands
    /// its end to the listener's own `ended`; refused, it is closed unread, and
    /// said.
    pub fn taken(&mut self, connection: OwnedFd, peer: SocketAddrAny) {
        let context = match attributed(peer) {
            Ok(context) => context,
            Err(refused) => {
                self.journal.say(
                    Priority::Warning,
                    &INSTANCE_CONNECTION_REFUSED,
                    format!("a connection is refused: {}", atomos_error::said(&refused)),
                );
                return;
            }
        };
        let cid = context.cid();
        let place = match self.census.admit(&context, || false) {
            Ok(place) => place,
            Err(full) => {
                self.journal.say(
                    Priority::Warning,
                    &INSTANCE_CONNECTION_LIMITED,
                    format!(
                        "the instance {cid} is refused a connection: {}",
                        atomos_error::said(&full)
                    ),
                );
                return;
            }
        };
        let asking = match reached(&self.issuer) {
            Ok(asking) => asking,
            // The accept took the last descriptor: the program's want, not
            // the issuer's.
            Err(errno) if WANTING.contains(&errno) => {
                self.wanted(cid, &std::io::Error::from(errno));
                return;
            }
            Err(errno) => {
                self.journal.say(
                    Priority::Error,
                    &INSTANCE_ISSUER_NOT_REACHED,
                    format!(
                        "the instance {cid} is not answered: the issuer at {} is not reached: {}",
                        self.issuer.display(),
                        atomos_error::said(&errno)
                    ),
                );
                return;
            }
        };
        let exchange = Exchange::new(connection, cid, asking, place, EXCHANGE);
        let inserted = self
            .handle
            .insert_source(exchange, move |ended, listening: &mut Self| {
                listening.ended(cid, ended);
            });
        if let Err(error) = inserted {
            exchange_ended_early(
                &mut *self.journal,
                Priority::Error,
                format!(
                    "the instance {cid}'s exchange ended early: the loop could not wait on it: {}",
                    atomos_error::said(&error)
                ),
            );
        }
    }

    /// The instance `cid`'s connection closed unanswered for the program's
    /// want of what `error` says: a failure to accept like any, which
    /// pauses the listening socket once the loop's turn has ended and is
    /// said as its run says it -- or, before the program listens, said as
    /// a run's first.
    fn wanted(&mut self, cid: u32, error: &std::io::Error) {
        let said = match &self.accepting {
            Some((_, closing)) => {
                self.again = true;
                closing.wanted(error).1
            }
            None => Failures::default().failed(SOCKET, error).1,
        };
        if let Some((priority, message, line)) = said {
            self.journal.say(
                priority,
                message,
                format!("the instance {cid} is not answered: {line}"),
            );
        }
    }

    /// The exchange of the instance `cid` ended as `ended` says: said, and
    /// a pause of the listening socket ended once its connections are
    /// closed.
    fn ended(&mut self, cid: u32, ended: Result<Ended, Fault>) {
        match ended {
            Ok(ended) => self.journal.say(
                Priority::Info,
                &INSTANCE_EXCHANGE_ENDED,
                format!("the instance {cid}'s exchange ended: {ended:?}"),
            ),
            Err(fault) => exchange_ended_early(
                &mut *self.journal,
                Priority::Warning,
                format!(
                    "the instance {cid}'s exchange ended early: {}",
                    atomos_error::said(&fault)
                ),
            ),
        }
        if let Some((_, closing)) = &self.accepting {
            self.again |= closing.closed();
        }
    }

    /// The loop's turn ended: the socket watched anew where it is to be --
    /// a pause a closed connection freed ends, a want's begins. Where the
    /// kernel refuses that, it is said, and the socket keeps the state it
    /// had: a pause that runs ends at its own time.
    pub fn turned(&mut self) {
        if std::mem::take(&mut self.again)
            && let Some((token, _)) = &self.accepting
            && let Err(error) = self.handle.update(*token)
        {
            self.journal.say(
                Priority::Warning,
                &INSTANCE_SOCKET_NOT_WATCHED,
                format!(
                    "{SOCKET} could not be watched anew: {}",
                    atomos_error::said(&error)
                ),
            );
        }
    }

    /// The status the program ends with: 1 once its socket accepts no
    /// more, 0 otherwise.
    #[must_use]
    pub fn status(&self) -> u8 {
        self.status
    }

    /// The journal it says to.
    pub fn journal(&mut self) -> &mut dyn Journal {
        &mut *self.journal
    }
}

/// A connection to the issuer at `issuer`, made without waiting -- a Unix
/// socket connects at once or not at all, and an issuer whose queue of
/// connections is full answers [`Errno::AGAIN`] (unix(7)) rather than
/// holding the exchange --, as a Varlink connection that does not wait
/// and takes no descriptor, and a second descriptor of its socket for the
/// loop to wait on.
fn reached(issuer: &Path) -> Result<(Connection, OwnedFd), Errno> {
    let socket = net::socket_waiting(
        AddressFamily::UNIX,
        SocketType::STREAM,
        None,
        Waiting::Returns,
    )?;
    net::connect(&socket, &SocketAddrUnix::new(issuer)?)?;
    let watched = atomos_syscall::io::dup(&socket)?;
    Ok((
        Connection::new(
            UnixStream::from(socket),
            atomos_instance_channel::issuer::LONGEST,
            Descriptors::Refused,
        ),
        watched,
    ))
}

/// The program, on `listener`, handing requests to the issuer at `issuer`
/// and saying to `journal`; ended by `stop_on`'s signals, and told to
/// `supervisor`: the exit status, 0 at a stop signal, 1 where it was handed
/// no socket, could not make its loop or wait on its socket, or its socket
/// accepts no more.
#[must_use]
pub fn run(
    listener: Option<OwnedFd>,
    issuer: &Path,
    stop_on: &[Signal],
    mut journal: Box<dyn Journal>,
    supervisor: &mut dyn Supervisor,
) -> u8 {
    let Some(listener) = listener else {
        journal.say(
            Priority::Error,
            &INSTANCE_LISTENER_NOT_HANDED,
            "it is started by its one socket alone, and systemd handed it none or more than one",
        );
        return 1;
    };
    served(|| unwaiting(listener), issuer, stop_on, journal, supervisor)
}

/// The program on `listener`, a socket that does not wait, as [`run`]
/// has it.
#[must_use]
pub fn serve<L>(
    listener: L,
    issuer: &Path,
    stop_on: &[Signal],
    journal: Box<dyn Journal>,
    supervisor: &mut dyn Supervisor,
) -> u8
where
    L: Listener<Stream = Taken> + 'static,
{
    served(|| Ok(listener), issuer, stop_on, journal, supervisor)
}

/// `listener`, the socket systemd handed, which waits, as one the loop
/// accepts from without waiting, held by its descriptor: its unit binds a
/// vsock socket, and a connection from a peer of any other family is no
/// instance's and refused as it comes ([`attributed`]).
fn unwaiting(listener: OwnedFd) -> Result<Descriptor, Unmade> {
    let unwaited = fs::fcntl_getfl(&listener)
        .and_then(|flags| fs::fcntl_setfl(&listener, flags | OFlags::NONBLOCK));
    unwaited.map_err(|errno| unmade("its socket could not be made not to wait", errno))?;
    Ok(Descriptor(listener))
}

/// What could not be made for the program's loop, and why.
type Unmade = (&'static str, Box<dyn std::error::Error>);

/// What the program's loop needs, each part made in turn: its socket,
/// which `socket` makes, the census, and the loop that `stop_on`'s
/// signals end.
fn made<L>(
    socket: impl FnOnce() -> Result<L, Unmade>,
    stop_on: &[Signal],
) -> Result<(L, Census<ContextId>, Service<Listening>), Unmade> {
    let listener = socket()?;
    let census = Census::new(caps());
    let service =
        Service::new(stop_on).map_err(|error| unmade("its loop could not be made", error))?;
    Ok((listener, census, service))
}

/// `why`, for `error`.
fn unmade(why: &'static str, error: impl std::error::Error + 'static) -> Unmade {
    (why, Box::new(error))
}

/// The program on the listener `socket` makes, as [`run`] has it.
fn served<L>(
    socket: impl FnOnce() -> Result<L, Unmade>,
    issuer: &Path,
    stop_on: &[Signal],
    mut journal: Box<dyn Journal>,
    supervisor: &mut dyn Supervisor,
) -> u8
where
    L: Listener<Stream = Taken> + 'static,
{
    let (listener, census, mut service) = match made(socket, stop_on) {
        Ok(made) => made,
        Err((why, error)) => return failed(&mut *journal, why, &*error),
    };
    let mut listening = Listening::new(
        service.handle(),
        service.stop(),
        census,
        issuer.to_path_buf(),
        journal,
    );
    let ran = listening
        .listen(listener)
        .map_err(|error| unmade("its loop could not wait on its socket", error))
        .and_then(|()| {
            service
                .serve(&mut listening, supervisor, |listening| {
                    listening.turned();
                    None
                })
                .map_err(|error| unmade("its loop failed", error))
        });
    match ran {
        Ok(Run::Signalled(_) | Run::Stopped) => listening.status(),
        Err((why, error)) => failed(listening.journal(), why, &*error),
    }
}

/// The program's end for `why`, `error` its cause, said: status 1.
fn failed(journal: &mut dyn Journal, why: &str, error: &dyn std::error::Error) -> u8 {
    journal.say(
        Priority::Error,
        &INSTANCE_LISTENER_FAILED,
        format!("{why}: {}", atomos_error::said(error)),
    );
    1
}

/// Says that an instance's exchange ended early, at `priority`: an error
/// where the loop could not wait on it, a warning at its fault; `text`
/// which and why. The one use of its constant (C-WARNINGS-2), from the line
/// that calls it.
#[track_caller]
fn exchange_ended_early(
    journal: &mut dyn Journal,
    priority: Priority,
    text: impl std::fmt::Display,
) {
    journal.say(priority, &INSTANCE_EXCHANGE_ENDED_EARLY, text);
}
