// SPDX-License-Identifier: Apache-2.0

//! The atomos Network Manager's request for a network's secret, which the
//! keyring answers in place of NetworkManager's secret agent (roadmap
//! M21.25, REQ-VAULT-138; [decision
//! 0032](../../../docs/decisions/0032-networkmanager-asks-the-keyring.md) as
//! amended 2026-12-31): over Varlink, as the Network Manager's processes
//! speak (decision 0136), on [`SOCKET`], the interface
//! `de.ts13.atomos.Keyring` ([`DEFINITION`]).
//!
//! **Who is answered.** The Network Manager's unit alone, [`ASKER`]: told
//! by the pidfd of the process on the other end and the unit of the
//! system's manager whose control group holds it, the process still there
//! after (`atomos-peer`, decision 0216) -- never by what a caller says it
//! is, and before a byte of its call is read. Anyone else is answered
//! `org.varlink.service.PermissionDenied`.
//!
//! **What is answered.** A call names a network. The machine's network
//! plan -- the file the Network Manager acts on, read here by its one
//! reader -- says which secret that network comes up with and which vault
//! entry it is in ([`atomos_network_plan::Plan::secret`]): the call is
//! answered that network's own secret, and nothing else -- never another
//! network's, never an entry a caller names. The entry is taken by the one
//! rule the keyring takes every entry it gives by ([`crate::give`]): from
//! the vault the image carries, or, where it is the device vault's, from the
//! device vault only where that is open at this start -- the pool's, never
//! one made anew in memory before the pool's is decided (D-20261230-0623-3,
//! D-20261230-0055) --, and refused as [`UNHELD`] otherwise.
//!
//! **How it is answered.** The secret is in no message, where a reader's
//! buffer would hold it and never wipe it: the reply carries one
//! descriptor beside it, a memory file sealed against every change that
//! holds the secret's bytes from its start ([`atomos_syscall::fs::memfd_sealed`]),
//! which the reconciler hands on to the engine that dials, unread. Each
//! answer is an audit record ([`KEYRING_NETWORK_SECRET_ANSWERED`]) that
//! names the network and what its secret is, never the secret; each
//! refusal is said as a warning ([`KEYRING_NETWORK_SECRET_REFUSED`](atomos_journal::message::keyring::KEYRING_NETWORK_SECRET_REFUSED)).
//!
//! **When.** The socket is made as the keyring starts, before the vault
//! is opened, and its connections are answered once the vault is open --
//! or with [`VAULT_SHUT`], where it stays shut at this start (Q-499): a
//! call that comes while the vault is being opened waits in the socket's
//! queue for its answer, and the Network Manager's dial with it, by no
//! clock. A connection carries one call, read within [`PATIENCE`] and
//! answered at once; the connections are answered one after the other.

use std::ffi::CStr;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atomos_event_loop::EventLoop;
use atomos_journal::entry::Entry;
use atomos_journal::message::keyring::KEYRING_NETWORK_SECRET_ANSWERED;
use atomos_journal::{Journal, Priority, Said};
use atomos_json::{Map, Value};
use atomos_network_plan::{InterfaceName, Plan, Secret};
use atomos_serving::accepting::{Accepted, Accepting};
use atomos_syscall::event::PollFlags;
use atomos_syscall_process::Errno;
use atomos_varlink::client::ready;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{self, Call, Message, Reply};
use atomos_varlink::service::{self, Failure, Info, Interface};
use atomos_vault::Vault;

use crate::credentials::Table;
use crate::device_vault::Kept;
use crate::give::{Beside, held_beside};
use crate::state::Cause;

/// Where the atomos Network Manager asks:
/// `atomos_config::schema::vault::NETWORKS`.
pub const SOCKET: &str = "/run/atomos-keyring-networks/networks";

/// The one unit answered: the atomos Network Manager's.
pub const ASKER: &str = "atomos-network-manager.service";

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("Keyring"),
    include_str!(concat!(
        "../data/",
        atomos_namespace::reverse_domain!("Keyring"),
        ".varlink"
    )),
);

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// The method that asks for a network's secret.
pub const METHOD: &str = atomos_namespace::reverse_domain!("Keyring", "NetworkSecret");

/// The error a network the plan names no secret for is answered with.
pub const NO_SECRET: &str = atomos_namespace::reverse_domain!("Keyring", "NoSecret");

/// The error every call is answered with where the vault stays shut at
/// this start.
pub const VAULT_SHUT: &str = atomos_namespace::reverse_domain!("Keyring", "VaultShut");

/// The error a secret that cannot be had at this start is answered with.
pub const UNHELD: &str = atomos_namespace::reverse_domain!("Keyring", "Unheld");

/// The longest call read, NUL not counted: a method's name and a network's,
/// far below.
pub const LONGEST_CALL: usize = 1024;

/// How long a caller may take to send its call, and to take the answer.
pub const PATIENCE: Duration = Duration::from_secs(10);

/// The name a secret's memory file is made with, which `/proc` shows.
const MEMFD_NAME: &CStr = c"atomos-keyring-network-secret";

/// The socket the Network Manager asks at, bound and made not to wait (as
/// [`serve`] takes it), and the plan it is answered by.
#[derive(Debug)]
pub struct Bound {
    /// The socket.
    pub listener: UnixListener,
    /// The machine's network plan: none where the image carries none, or
    /// it cannot be read.
    pub plan: Option<Plan>,
}

/// The machine's network plan at `plan` read, which says which network's
/// secret is which, and the socket at `socket` bound to answer by it --
/// where the image carries a plan at all: the image that carries none
/// (NetworkManager owns its links, decision 0338) makes no socket and says
/// nothing. The socket's file is `0660`, made in its directory, whose
/// group it takes (`2750`, `atomos_config::schema::vault::NETWORKS_DIRECTORY`):
/// the Network Manager's account reaches it by that group and no other
/// account does, and who is answered is the pidfd's word besides
/// ([`answering`]). One a stopped keyring left is taken away first. Neither
/// stops the keyring, which holds the vault for everything else: a socket
/// that cannot be bound is said at error in `journal`, and no network is
/// answered at this start; a plan that cannot be read -- which the build
/// checked, so a fault -- is said there too, and every network is answered
/// that it has no secret.
pub fn bound(socket: &Path, plan: &Path, journal: &mut dyn Journal) -> Option<Bound> {
    let read = match std::fs::read(plan) {
        Ok(bytes) => atomos_network_plan::read(&bytes)
            .map(Some)
            .map_err(|error| atomos_error::said(&error)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => Err(atomos_error::said(&error)),
    };
    let plan = read.unwrap_or_else(|why| {
        crate::journal::network_secret_refused(
            journal,
            Priority::Error,
            format_args!(
                "the network plan at {} cannot be read, so no network's secret is given at this \
                 start: {why}",
                plan.display()
            ),
        );
        None
    });
    let left = match std::fs::remove_file(socket) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        left => left,
    };
    let listener = match left
        .and_then(|()| UnixListener::bind(socket))
        .and_then(|listener| {
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the socket bound just above, its group's to connect to"
            )]
            std::fs::set_permissions(socket, std::fs::Permissions::from_mode(MODE))
                .and_then(|()| listener.set_nonblocking(true))
                .map(|()| listener)
        }) {
        Ok(listener) => listener,
        Err(error) => {
            crate::journal::network_secret_refused(
                journal,
                Priority::Error,
                format_args!(
                    "the socket at {} cannot be made, so no network's secret is given at this \
                     start: {}",
                    socket.display(),
                    atomos_error::said(&error)
                ),
            );
            return None;
        }
    };
    Some(Bound { listener, plan })
}

/// The mode of [`SOCKET`]'s file: its owner's and its group's to connect
/// to (`connect(2)` asks to write), nobody else's.
pub const MODE: u32 = 0o660;

/// [`bound`] at the machine's places: [`SOCKET`], and the plan at
/// [`atomos_network_plan::PLACE`]. Bound before the vault is opened, so that
/// a request that comes meanwhile waits in the socket's queue for its
/// answer, and the dial with it.
pub fn bound_on_the_machine(journal: &mut dyn Journal) -> Option<Bound> {
    bound(
        Path::new(SOCKET),
        Path::new(atomos_network_plan::PLACE),
        journal,
    )
}

/// The atomos Network Manager answered on `asking`, where it was bound, on
/// a thread of its own for as long as the keyring runs, from what `holding`
/// holds ([`serve`]): its unit alone, as the machine's processes
/// ([`crate::PROCESSES`]) place who asks, each call read within
/// [`PATIENCE`]; what it says, in the process's journal.
pub fn answering(asking: Option<Bound>, holding: Holding) {
    if let Some(Bound { listener, plan }) = asking {
        let answerer = Answerer {
            plan,
            holding,
            asker: ASKER.to_owned(),
            processes: PathBuf::from(crate::PROCESSES),
            patience: PATIENCE,
        };
        std::thread::spawn(move || serve(listener, answerer, &mut atomos_journal::Process));
    }
}

/// What the keyring answers from.
#[derive(Debug)]
pub enum Holding {
    /// The vault is open: its entries, the device vault's where it is
    /// open, by the one rule ([`crate::give`]).
    Open {
        /// The vault the image carries.
        vault: Arc<Vault>,
        /// The device vault.
        kept: Arc<Mutex<Kept>>,
        /// Which entry a unit keeps in the device vault.
        table: Table,
    },
    /// The vault did not open at this start, for its cause.
    Shut(Cause),
}

impl Holding {
    /// The vault open: `vault`, the device vault `kept` and the table of
    /// which entries a unit keeps there, shared with the keyring's other
    /// sockets.
    #[must_use]
    pub fn open(vault: &Arc<Vault>, kept: &Arc<Mutex<Kept>>, table: &Table) -> Self {
        Self::Open {
            vault: Arc::clone(vault),
            kept: Arc::clone(kept),
            table: table.clone(),
        }
    }
}

/// Who is answered what.
#[derive(Debug)]
pub struct Answerer {
    /// The machine's network plan, read at [`atomos_network_plan::PLACE`]:
    /// none where the image carries none, and no network has a secret.
    pub plan: Option<Plan>,
    /// The vault, or why it is shut.
    pub holding: Holding,
    /// The unit answered: [`ASKER`] -- or, where a test is the one asking,
    /// the unit its processes directory says it stands for.
    pub asker: String,
    /// Where the kernel's processes are read, the unit a process is in
    /// among them: [`crate::PROCESSES`] -- or a test's own directory.
    pub processes: PathBuf,
    /// How long a caller may take to send its call, and to take the
    /// answer: [`PATIENCE`] -- or a test's shorter wait.
    pub patience: Duration,
}

/// What a call asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// The service interface's: `GetInfo`, `GetInterfaceDescription`.
    Service(Call),
    /// `NetworkSecret`: the secret of the network named.
    Secret(InterfaceName),
}

atomos_error::error! {
    /// Why a message is no call the interface answers.
    #[derive(Debug)]
    pub enum Unread {
        /// It is no Varlink message.
        #[error("the message could not be read")]
        Message(#[source] message::Error),
        /// It is a reply, where calls are answered.
        #[error("a reply came where calls are answered")]
        Reply,
        /// It is a call the interface refuses, with the protocol's error.
        #[error("the call is refused: {}", .0.word())]
        Refused(Failure),
    }
}

/// One message, without its NUL, read into the request it is: the one
/// reader of what comes on [`SOCKET`] (`fuzz/targets/read_network_secret_request.rs`).
///
/// # Errors
///
/// [`Unread`], naming what is refused.
pub fn read(input: &[u8]) -> Result<Request, Unread> {
    match message::read(input).map_err(Unread::Message)? {
        Message::Call(call) => called(&call).map_err(Unread::Refused),
        Message::Reply(_) => Err(Unread::Reply),
    }
}

/// What `call` asks: one answer, never more, never none, nothing that
/// carries another protocol; its interface's methods with exactly their
/// parameters, a network's name held to the plan's form of one.
///
/// # Errors
///
/// The protocol's error the call is answered with.
pub fn called(call: &Call) -> Result<Request, Failure> {
    for (asked, word) in [
        (call.more, "more"),
        (call.oneway, "oneway"),
        (call.upgrade, "upgrade"),
    ] {
        if asked {
            return Err(Failure::InvalidParameter(word.to_owned()));
        }
    }
    let (interface, _) =
        message::split(&call.method).ok_or_else(|| Failure::MethodNotFound(call.method.clone()))?;
    if interface == service::INTERFACE {
        return Ok(Request::Service(call.clone()));
    }
    if interface != INTERFACE {
        return Err(Failure::InterfaceNotFound(interface.to_owned()));
    }
    if call.method != METHOD {
        return Err(Failure::MethodNotFound(call.method.clone()));
    }
    if let Some(unknown) = call.parameters.keys().find(|name| *name != "network") {
        return Err(Failure::InvalidParameter(unknown.clone()));
    }
    call.parameters
        .get("network")
        .and_then(Value::as_str)
        .and_then(|name| InterfaceName::try_from(name.to_owned()).ok())
        .map(Request::Secret)
        .ok_or_else(|| Failure::InvalidParameter("network".to_owned()))
}

atomos_error::error! {
    /// Why a request was given no secret.
    #[derive(Debug)]
    pub enum Refusal {
        /// Who asked was refused before anything else was asked of it: not
        /// named, or gone, or its group not read.
        #[error(transparent)]
        Untold(#[from] atomos_peer::Refusal),
        /// Asked from another unit than the Network Manager's.
        #[error(
            "process {pid} asked for a network's secret, and is in {}, not {asker}",
            within.as_deref().unwrap_or("no unit of the system's manager")
        )]
        Stranger {
            /// The process, as numbered while it was judged.
            pid: u32,
            /// The unit it is in.
            within: Option<String>,
            /// The unit answered.
            asker: String,
        },
        /// The call did not come, or the answer was not taken, within
        /// [`PATIENCE`], or the connection failed.
        #[error("the Network Manager's call could not be read or answered")]
        Unexchanged(#[source] atomos_varlink::connection::Error),
        /// The connection ended before its call came whole.
        #[error("the Network Manager ended its connection before it asked")]
        Unasked,
        /// The call is none the interface answers.
        #[error("the Network Manager's call is refused: {}", .0.word())]
        Unanswerable(Failure),
        /// The plan names no secret for the network.
        #[error("the network plan names no secret for {network}")]
        NoSecret {
            /// The network asked for.
            network: InterfaceName,
        },
        /// The vault is shut at this start.
        #[error("the secret of {network} was asked for, and {cause}")]
        Shut {
            /// The network asked for.
            network: InterfaceName,
            /// Why the vault is shut.
            cause: Cause,
        },
        /// Its entry cannot be had.
        #[error("the {kind} of {network} cannot be had: {}", atomos_error::said(why))]
        Unheld {
            /// The network asked for.
            network: InterfaceName,
            /// What its secret is: [`Secret::word`].
            kind: &'static str,
            /// Why.
            why: Beside,
        },
        /// Its memory file could not be made: not answered -- the connection
        /// closed, which the Network Manager takes as an ask that failed, and
        /// asks again after its wait.
        #[error("a network's secret could not be put in a memory file")]
        Unsealed(#[from] atomos_syscall::fs::Unsealed),
    }
}

impl Refusal {
    /// The reply it is answered with, where it is answered at all: the
    /// interface's error, or the protocol's.
    fn reply(&self) -> Option<Reply> {
        let one = |name: &str, value: String| {
            let mut parameters = Map::new();
            parameters.insert(name.to_owned(), Value::String(value));
            parameters
        };
        match self {
            Self::Untold(_) | Self::Unexchanged(_) | Self::Unasked | Self::Unsealed(_) => None,
            Self::Stranger { .. } => Some(Failure::PermissionDenied.into_reply()),
            Self::Unanswerable(failure) => Some(failure.reply()),
            Self::NoSecret { network } => Some(Reply::failed(
                NO_SECRET,
                one("network", network.to_string()),
            )),
            Self::Shut { cause, .. } => Some(Reply::failed(
                VAULT_SHUT,
                one("cause", format!("{cause}: {}", cause.way_back())),
            )),
            Self::Unheld { network, why, .. } => {
                let mut parameters = one("network", network.to_string());
                parameters.insert("reason".to_owned(), Value::String(atomos_error::said(why)));
                Some(Reply::failed(UNHELD, parameters))
            }
        }
    }
}

/// What a call was answered.
#[derive(Debug)]
enum Answered {
    /// The service interface's answer.
    Service,
    /// A network's secret.
    Secret {
        /// The network.
        network: InterfaceName,
        /// What its secret is.
        secret: Secret,
    },
}

/// Answers whoever connects to `listener` -- made not to wait, as
/// [`bound`] makes it -- for as long as it is there, each in turn, on the
/// calling thread: a network's secret to the Network
/// Manager, or a refusal. It accepts as a source of an event loop of the
/// thread's own ([`atomos_serving::accepting::Accepting`]): a connection
/// that could not be accepted pauses the socket for a timer of the loop,
/// said as [`atomos_serving::accepting`] has it; nothing sleeps. What it
/// gives is said in `journal` as an audit record, and what it refuses as a
/// warning; a socket shut, or a loop the kernel refuses, ends it, said.
pub fn serve(listener: UnixListener, answerer: Answerer, journal: &mut dyn Journal) {
    if let Err(error) = serving(listener, answerer, journal) {
        crate::journal::network_secret_refused(
            journal,
            Priority::Error,
            format_args!(
                "{SOCKET}: no network's secret is answered any more: {}",
                atomos_error::said(&error)
            ),
        );
    }
}

/// What [`serve`]'s loop holds between its callbacks: whether the socket
/// was shut, what each connection was answered and the lines to say, said
/// in the journal after each turn.
#[derive(Debug, Default)]
struct Serving {
    shut: bool,
    answered: Vec<Result<Answered, Refusal>>,
    said: Vec<Said>,
}

/// [`serve`]'s loop: until the socket is shut, or the loop fails.
fn serving(
    listener: UnixListener,
    answerer: Answerer,
    journal: &mut dyn Journal,
) -> Result<(), atomos_event_loop::Error> {
    let mut event_loop = EventLoop::<Serving>::new()?;
    let mut serving = Serving::default();
    let mut turned = event_loop
        .handle()
        .insert_source(
            Accepting::new(listener, SOCKET),
            move |accepted, serving: &mut Serving| took(serving, accepted, &answerer),
        )
        .map(drop);
    while turned.is_ok() && !serving.shut {
        turned = event_loop.dispatch(None, &mut serving);
        for answered in serving.answered.drain(..) {
            said(&answered, journal);
        }
        for (priority, message, line) in serving.said.drain(..) {
            journal.say(priority, message, line);
        }
    }
    turned
}

/// What `accepted`, one turn of the accepting, leaves `serving`: a
/// connection answered, by `answerer`; the line a run of failures, or its
/// end, says; and the socket shut, said.
fn took(serving: &mut Serving, accepted: Accepted<UnixStream>, answerer: &Answerer) {
    match accepted {
        Accepted::Connection(stream) => serving.answered.push(answer(stream, answerer)),
        Accepted::Resumed(said) => serving.said.push(said),
        Accepted::Refused { said, .. } => serving.said.extend(said),
        Accepted::Shut(said) => {
            serving.said.push(said);
            serving.shut = true;
        }
    }
}

/// `answered` said in `journal`: a secret given as an audit record, a
/// refusal as a warning, the service interface's answer not at all.
fn said(answered: &Result<Answered, Refusal>, journal: &mut dyn Journal) {
    match answered {
        Ok(Answered::Service) => {}
        Ok(Answered::Secret { network, secret }) => journal.record(
            &Entry::new(
                Priority::Info,
                &KEYRING_NETWORK_SECRET_ANSWERED,
                &format!(
                    "the atomos Network Manager was given the {} of {network}",
                    secret.word()
                ),
            )
            .audited(),
        ),
        Err(refusal) => crate::journal::network_secret_refused(
            journal,
            Priority::Warning,
            format_args!(
                "a network's secret was not given: {}",
                atomos_error::said(refusal)
            ),
        ),
    }
}

/// The caller on the other end of `stream` judged, its one call read and
/// answered: the Network Manager's unit alone, before a byte is read.
fn answer(stream: UnixStream, answerer: &Answerer) -> Result<Answered, Refusal> {
    let judged = atomos_peer::Caller::of(&stream)?.system_unit(&answerer.processes)?;
    let within = judged
        .verdict()
        .as_ref()
        .map(|placement| placement.unit.clone());
    let mut connection = Connection::new(stream, LONGEST_CALL, Descriptors::Refused);
    let deadline = (Instant::now() + answerer.patience, answerer.patience);
    if within.as_deref() != Some(answerer.asker.as_str()) {
        let stranger = Refusal::Stranger {
            pid: judged.pid(),
            within,
            asker: answerer.asker.clone(),
        };
        // Told why, as far as it takes it: nothing of it was read.
        let _ = sent(&mut connection, stranger.reply(), Vec::new());
        return Err(stranger);
    }
    let (given, reply, descriptors) = match asked(&mut connection, deadline)
        .and_then(|call| called(&call).map_err(Refusal::Unanswerable))
        .and_then(|request| answered(&request, answerer))
    {
        Ok((given, reply, descriptors)) => (Ok(given), Some(reply), descriptors),
        Err(refusal) => {
            let reply = refusal.reply();
            (Err(refusal), reply, Vec::new())
        }
    };
    sent(&mut connection, reply, descriptors).map_err(Refusal::Unexchanged)?;
    given
}

/// The one call on `connection`, read by `deadline`: the instant, and the
/// wait it ends. A connection that ends before its call is whole -- at a
/// message's border or within one -- asked nothing.
fn asked(connection: &mut Connection, deadline: (Instant, Duration)) -> Result<Call, Refusal> {
    loop {
        if let Some(received) = connection.received().map_err(Refusal::Unexchanged)? {
            return match received.message {
                Message::Call(call) => Ok(call),
                Message::Reply(_) => Err(Refusal::Unanswerable(Failure::InvalidParameter(
                    "reply".to_owned(),
                ))),
            };
        }
        ready(&*connection, PollFlags::IN, deadline.0, deadline.1).map_err(Refusal::Unexchanged)?;
        match connection.fill() {
            Ok(Filled::Ended) | Err(atomos_varlink::connection::Error::EndedInMessage) => {
                return Err(Refusal::Unasked);
            }
            Ok(Filled::Read | Filled::Waiting) => {}
            Err(error) => return Err(Refusal::Unexchanged(error)),
        }
    }
}

/// `reply`, where there is one, sent on `connection` with `descriptors`,
/// whole at once: the one reply of a connection, a few hundred bytes at
/// most, which its socket's room always takes.
///
/// # Errors
///
/// [`atomos_varlink::connection::Error::Socket`]: the caller gone, or the
/// reply not taken whole (`EAGAIN`).
fn sent(
    connection: &mut Connection,
    reply: Option<Reply>,
    descriptors: Vec<OwnedFd>,
) -> Result<(), atomos_varlink::connection::Error> {
    let Some(reply) = reply else {
        return Ok(());
    };
    connection.send(&reply.json(), descriptors);
    let whole = connection.flush()?;
    whole
        .then_some(())
        .ok_or(atomos_varlink::connection::Error::Socket(Errno::AGAIN))
}

/// What `request` is answered: the service interface's answer, or the
/// secret of the network it names in a sealed memory file beside the reply.
fn answered(
    request: &Request,
    answerer: &Answerer,
) -> Result<(Answered, Reply, Vec<OwnedFd>), Refusal> {
    let network = match request {
        Request::Service(call) => {
            // `called` took it as the service interface's, which `answer`
            // answers whatever its method: the method not found stands
            // where it would not.
            let not_found = Failure::MethodNotFound(call.method.clone()).into_reply();
            let info = Info::of(env!("CARGO_PKG_NAME"), &[DEFINITION]);
            let reply = info.answer(call).unwrap_or(not_found);
            return Ok((Answered::Service, reply, Vec::new()));
        }
        Request::Secret(network) => network,
    };
    let (secret, entry) = answerer
        .plan
        .as_ref()
        .and_then(|plan| plan.secret(network))
        .ok_or_else(|| Refusal::NoSecret {
            network: network.clone(),
        })?;
    let (vault, kept, table) = match &answerer.holding {
        Holding::Open { vault, kept, table } => (vault, kept, table),
        Holding::Shut(cause) => {
            return Err(Refusal::Shut {
                network: network.clone(),
                cause: cause.clone(),
            });
        }
    };
    let bytes = held_beside(table, vault, kept, entry.word()).map_err(|why| Refusal::Unheld {
        network: network.clone(),
        kind: secret.word(),
        why,
    })?;
    let memory = atomos_syscall::fs::memfd_sealed(MEMFD_NAME, bytes.expose_secret())?;
    let mut parameters = Map::new();
    parameters.insert("secret".to_owned(), Value::String(secret.word().to_owned()));
    Ok((
        Answered::Secret {
            network: network.clone(),
            secret,
        },
        Reply::new(parameters),
        vec![OwnedFd::from(memory)],
    ))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use atomos_journal::Priority;
    use atomos_journal::message::keyring::KEYRING_NETWORK_SECRET_REFUSED;
    use atomos_serving::accepting::Accepted;

    use super::{ASKER, Answerer, Holding, Serving, took};
    use crate::state::Cause;

    /// Each turn of the accepting that is no connection: a run of failures
    /// said where it is said and passed over where it is not, its end said,
    /// and the socket shut said and the loop's end.
    #[test]
    fn each_turn_of_the_accepting_leaves_its_line_and_the_shut_socket_ends() {
        let answerer = Answerer {
            plan: None,
            holding: Holding::Shut(Cause::PassphraseRefused),
            asker: ASKER.to_owned(),
            processes: PathBuf::from("/nonexistent"),
            patience: Duration::ZERO,
        };
        let line = |text: &str| {
            (
                Priority::Warning,
                &KEYRING_NETWORK_SECRET_REFUSED,
                text.to_owned(),
            )
        };
        let mut serving = Serving::default();
        for accepted in [
            Accepted::Refused {
                pause: Duration::ZERO,
                said: Some(line("refused")),
            },
            Accepted::Refused {
                pause: Duration::ZERO,
                said: None,
            },
            Accepted::Resumed(line("resumed")),
        ] {
            took(&mut serving, accepted, &answerer);
        }
        assert!(!serving.shut);
        took(&mut serving, Accepted::Shut(line("shut")), &answerer);
        assert!(serving.shut);
        let said: Vec<&str> = serving
            .said
            .iter()
            .map(|(_, _, text)| text.as_str())
            .collect();
        assert_eq!(said, ["refused", "resumed", "shut"]);
        assert!(serving.answered.is_empty());
    }
}
