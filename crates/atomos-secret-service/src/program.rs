// SPDX-License-Identifier: Apache-2.0

//! The program: the person's store opened under the session's key, the
//! provider's own socket listened on, the name `org.freedesktop.secrets`
//! taken on the person's session bus last -- whoever finds the name finds
//! the socket --, and every call on either answered by [`crate::service`]
//! on one thread, in order -- no executor, no thread of its own (decision
//! 0242) --, all of it waited for on the serving loop ([`atomos_serving`]).
//!
//! **Two ways in.** The session bus, for every client of the API -- each
//! secret on it encrypted to its caller's session ([`crate::transfer`]) --
//! and the provider's socket, `atomos-secret-service/socket` in the
//! person's runtime directory, a D-Bus connection to a peer with no bus
//! between ([`atomos_dbus::peer_to_peer`]): the same objects and methods,
//! `plain` spoken, nothing a monitor of a bus could see. Whoever connects
//! to the socket is the person, as the kernel says (`SO_PEERCRED`), or is
//! refused; the directory it is in is the person's alone.
//!
//! **Who asks.** Every caller is told by its process, never by what it
//! says of itself: the pidfd the bus hands over for a sender
//! (`GetConnectionCredentials`' `ProcessFD`, [`Connection::credentials`]),
//! or the socket for a peer (`SO_PEERPIDFD`), placed by
//! `atomos_peer::unit::placed` in the unit of
//! the person's service manager it runs in, and still alive once read
//! (decision 0216). A sender is told once, at its first call, and
//! forgotten when its name leaves the bus; a peer once, when it connects.
//! A bus that hands over no pidfd tells nothing, and is never trusted by a
//! process number. The Secret portal's back end answers only a process in
//! the front end's unit ([`crate::portal`]).
//!
//! **What it says.** Every secret handed out or kept, by its item's number
//! in its collection and to which program by its unit -- never the secret,
//! and never its label, which an app writes for the person and is their
//! content (CONTRIBUTING §12d) -- so that the journal tells the person
//! which program read what.
//!
//! **Nothing read is left unanswered.** The loop waits on the bus, the
//! socket and its peers only once no connection holds a message read
//! already -- one that came while a call waited, in the bytes last read,
//! or a peer's first call in the bytes that end its authentication --
//! which its descriptor would never say again.
//!
//! **What it leaves.** The provider makes itself undumpable at its start:
//! no core of its memory is written, and no other process of the person's
//! may trace it or read its memory -- because the service manager executes
//! it in the machine's user namespace: in one of the person's own she would
//! hold the capability the kernel asks of a tracer.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::ffi::OsString;
use std::num::NonZeroU32;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use atomos_cryptography::random;
use atomos_dbus::address::{self, Bus};
use atomos_dbus::authentication::Guid;
use atomos_dbus::connection::{self, Connection, Credentials, REPLY_TIMEOUT};
use atomos_dbus::matching::{self, MatchRule};
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_dbus::specified::{BUS, BUS_PATH};
use atomos_dbus::value::Value;
use atomos_directories::{Base, Directories};
use atomos_error::said;
use atomos_event_loop::{Generic, LoopHandle, PostAction, RegistrationToken};
use atomos_journal::entry::Entry;
use atomos_journal::message::secret_service::{
    SECRET_SERVICE_CHANGE_UNDONE, SECRET_SERVICE_CONNECTION_NOT_AUTHENTICATED,
    SECRET_SERVICE_ENDED, SECRET_SERVICE_SERVING, SECRET_STORE_LOST,
};
use atomos_journal::notify::Supervisor;
use atomos_journal::{Journal, Priority, Said};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_peer::unit::Placement;
use atomos_serving::{Caps, Place, Served, Serving};
use atomos_syscall_process::kept::Directory;

use crate::service::{Caller, Outcome, Program, Service};
use crate::store;
use crate::transfer::Peer;
use crate::unlock;

/// The name the provider takes on the session bus: the specification's.
pub const NAME: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.secrets");

/// The provider's directory, under the person's data directory and under
/// the person's runtime directory alike.
pub const DIRECTORY: &str = "atomos-secret-service";

/// The provider's socket, in its runtime directory.
pub const SOCKET: &str = "socket";

/// How long a call to the bus, or an answer to a peer, is waited on: every
/// D-Bus library's patience by default, [`REPLY_TIMEOUT`] -- a peer that
/// takes no answer for as long has given up on its call, as the bus's
/// broker holds of a reader (`atomos_bus`'s `STALL`).
const PATIENCE: Duration = REPLY_TIMEOUT;

/// How long a peer of the socket may take to authenticate: the loop waits
/// for it.
const AUTHENTICATION: Duration = Duration::from_secs(2);

/// The most connections to the provider's socket at once: the person's
/// alone, so that their cap is the total.
pub const MOST_CONNECTIONS: NonZeroU32 = match NonZeroU32::new(64) {
    Some(count) => count,
    None => panic!("a cap is more than none"),
};

/// The most senders on the bus told and remembered at once; one past it is
/// told again at each call.
pub const MOST_KNOWN: usize = 4096;

/// `RequestName`'s flag: no queue -- another provider holds the name, or
/// this one does.
const DO_NOT_QUEUE: u32 = 4;

/// Where the program keeps and finds things.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The person's directory of the provider: the store and its key.
    pub data: PathBuf,
    /// The provider's runtime directory: its socket.
    pub runtime: PathBuf,
    /// The session bus's address.
    pub bus: String,
}

/// Why the provider did not start, or stopped serving.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The process could not be made undumpable.
    #[error("the provider could not be made undumpable")]
    Undumpable(#[source] std::io::Error),
    /// A directory of the provider's is not the person's alone, or could
    /// not be made so ([`atomos_syscall::fs::alone`]). Named by its role,
    /// never by its path: the data directory is below the person's home,
    /// which the journal does not hold (CONTRIBUTING §12d).
    #[error("the provider's {role} directory could not be taken as the person's alone")]
    Directory {
        /// Which: `data` or `runtime`.
        role: &'static str,
        /// Why.
        #[source]
        source: atomos_syscall::fs::NotAlone,
    },
    /// A directory of the provider's, the person's alone, could not be
    /// opened as its kept place ([`atomos_syscall_process::kept`]); named
    /// by its role, as [`Error::Directory`] is.
    #[error("the provider's {role} directory could not be opened as its kept place")]
    Kept {
        /// Which: `data` or `runtime`.
        role: &'static str,
        /// What the kernel said.
        #[source]
        source: std::io::Error,
    },
    /// The store's key could not be had.
    #[error("the store's key could not be had")]
    Key(#[from] unlock::Error),
    /// The store could not be opened.
    #[error("the secrets' store could not be opened")]
    Store(#[from] store::Error),
    /// The session bus could not be reached.
    #[error("the session bus {address} could not be reached")]
    Unreached {
        /// Its address.
        address: String,
        /// Why.
        #[source]
        source: connection::Error,
    },
    /// The name could not be asked for.
    #[error("{NAME} could not be asked for")]
    Unasked(#[source] connection::Error),
    /// Another program holds the name.
    #[error(
        "another program holds {NAME} on the session bus: one provider of a person's secrets at a \
         time"
    )]
    Taken,
    /// Another start of the provider holds the runtime directory, and the
    /// socket there, which this start leaves to it. Named by its role, as
    /// [`Error::Directory`] is.
    #[error(
        "another start of the provider holds its runtime directory and the socket there: one \
         provider of a person's secrets at a time"
    )]
    Held,
    /// The runtime directory could not be held for the provider alone: the
    /// kernel refused its lock, or the status that tells it from the data
    /// directory.
    #[error("the provider's runtime directory could not be held for it alone")]
    Unheld(#[source] std::io::Error),
    /// The data directory is the runtime directory: the store and the
    /// socket would be held under one lock.
    #[error(
        "the provider's data directory is its runtime directory: the session's data directory \
         (XDG_DATA_HOME) and its runtime directory (XDG_RUNTIME_DIR) lead to one place"
    )]
    OneDirectory,
    /// The rule the bus's signals are asked for by is none.
    #[error("the rule of the bus's signals is none")]
    Rule(#[source] matching::Error),
    /// The bus's signals could not be asked for.
    #[error("the bus's signals could not be asked for")]
    Unmatched(#[source] connection::Error),
    /// A socket left by an earlier start could not be taken away.
    #[error("the old socket {} could not be taken away", path.display())]
    OldSocket {
        /// The socket.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The socket could not be bound.
    #[error("the socket {} could not be bound", path.display())]
    Unbound {
        /// The socket.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The socket could not be made not to block.
    #[error("the socket could not be made not to block")]
    Blocking(#[source] std::io::Error),
    /// No identity of the socket's server could be made.
    #[error("no identity of the socket could be made")]
    Unrandom(#[from] random::Unavailable),
    /// A descriptor could not be duplicated for the loop.
    #[error("a connection could not be waited for")]
    Unwaited(#[source] std::io::Error),
    /// The serving loop failed.
    #[error(transparent)]
    Loop(#[from] atomos_serving::Error),
    /// The loop ended with nothing failed, which no stop asks of it.
    #[error("the provider's loop ended")]
    Ended,
    /// The session bus went away: the session's end.
    #[error("the session bus went away")]
    Gone(#[source] connection::Error),
}

impl Error {
    /// What [`unlock::kept`] could not have: the store, as
    /// [`Error::Store`] -- a store lost among them ([`store::Error::Lost`])
    /// -- and the key otherwise, as [`Error::Key`].
    fn had(error: unlock::Error) -> Self {
        match error {
            unlock::Error::Store(store) => Self::Store(*store),
            key => Self::Key(key),
        }
    }
}

/// Why a caller's program could not be told.
#[derive(Debug, thiserror::Error)]
pub enum Unidentified {
    /// The bus did not say who it is: it was not asked, did not answer,
    /// refused, or handed over no pidfd of it.
    #[error("the bus did not say who it is")]
    Unasked(#[source] connection::Error),
    /// It is not admitted: of another user than the person
    /// ([`CALLERS`]).
    #[error("it may not call")]
    Unadmitted(#[source] atomos_peer::Refusal),
    /// The kernel named nobody at the socket's other end.
    #[error("the kernel named no process at the socket's other end")]
    Untold(#[source] atomos_peer::Refusal),
    /// Where its process runs could not be read.
    #[error("where its process runs could not be read")]
    Unplaced(#[source] atomos_peer::Refusal),
}

/// Why the program could not find its places.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unplaced {
    /// The session names no directory of these.
    #[error("the session names no {0}: the provider runs in a person's session")]
    Directory(&'static str),
    /// The session bus's variable holds what is no text.
    #[error(transparent)]
    Bus(#[from] address::Unnamed),
}

impl Places {
    /// The places of the session whose environment `variable` reads: the
    /// XDG base directories', as the person's service manager sets them,
    /// and the session bus where atomos-dbus finds it
    /// ([`atomos_dbus::address::of`]).
    ///
    /// # Errors
    ///
    /// [`Unplaced`] where the session names no runtime directory, or no
    /// home where it names no data directory, or its bus's variable holds
    /// what is no text.
    pub fn of_the_session(variable: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, Unplaced> {
        let directories = Directories::of(|name| variable(name.word()));
        let runtime = directories
            .runtime()
            .map_err(|_| Unplaced::Directory("runtime directory (XDG_RUNTIME_DIR)"))?;
        let data = directories
            .base(Base::Data)
            .map_err(|_| Unplaced::Directory("home (HOME)"))?;
        let bus = address::of(Bus::Session, variable)?;
        Ok(Self {
            data: data.join(DIRECTORY),
            runtime: runtime.join(DIRECTORY),
            bus,
        })
    }
}

/// What an answer says, said to the journal before the answer is sent: a
/// change that could not be kept as an error, and every secret handed out
/// or kept as an audit record (decision 0256 §3), at info, said whole
/// however often a client asks, never left out for its number.
fn said_of(outcome: &Outcome, journal: &mut dyn Journal) {
    if let Some(failed) = &outcome.failed {
        journal.say(Priority::Error, &SECRET_SERVICE_CHANGE_UNDONE, failed);
    }
    for audit in &outcome.said {
        journal.record(
            &Entry::new(Priority::Info, audit.message, &audit.text)
                .with(&audit.fields)
                .audited(),
        );
    }
}

/// The seconds since the epoch.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Serves the person's secrets until the session bus goes away: the exit
/// code then, 1, as where the store, the bus or the socket could not be
/// had at the start -- either said. `supervisor` is told it is ready once
/// it serves, and that it stops.
///
/// Every caller's process is read under `processes`: `/proc` on a machine.
pub fn serve(
    places: &Places,
    processes: &Path,
    supervisor: &mut dyn Supervisor,
    journal: &mut dyn Journal,
) -> u8 {
    let Err(why) = serving(places, processes, supervisor, journal);
    // The session bus gone is how the provider ends at the session's end,
    // and a loop that cannot go on ends it too; anything else kept it from
    // starting.
    if matches!(
        why,
        Error::Gone(_) | Error::Unwaited(_) | Error::Loop(_) | Error::Ended
    ) {
        journal.say(Priority::Error, &SECRET_SERVICE_ENDED, said(&why));
    } else if matches!(why, Error::Store(store::Error::Lost)) {
        // What the person kept is lost: said as such, never an empty store.
        journal.say(Priority::Error, &SECRET_STORE_LOST, said(&why));
    } else {
        crate::journal::not_started(journal, said(&why));
    }
    1
}

/// A peer of the provider's own socket.
struct Direct {
    number: u64,
    connection: PeerConnection,
    program: Program,
    /// Its source's registration in the loop.
    token: RegistrationToken,
    /// Its place among the socket's connections, given back with it.
    _place: Place,
}

/// The provider's state while it serves.
struct Provider {
    processes: PathBuf,
    service: Service,
    bus: Connection,
    changes: MatchRule,
    /// The senders on the bus told, by their unique names.
    known: BTreeMap<String, Program>,
    /// The socket's peers.
    peers: Vec<Direct>,
    next_peer: u64,
    guid: Guid,
    uid: u32,
    /// What the loop's sources brought since the last round: the bus
    /// readable, the connections the socket held, the peers readable, and
    /// the socket's lines.
    bus_ready: bool,
    accepted: Vec<atomos_serving::Connection>,
    ready: BTreeSet<u64>,
    said: Vec<Said>,
    /// The sources of the peers let go, which the loop is to remove.
    left: Vec<RegistrationToken>,
    /// Why the provider cannot go on, once something said so.
    failed: Option<Error>,
}

/// The start, and the loop: why it ended, or never began.
fn serving(
    places: &Places,
    processes: &Path,
    supervisor: &mut dyn Supervisor,
    journal: &mut dyn Journal,
) -> Result<Infallible, Error> {
    // No core of the person's secrets is ever written, and no other process
    // of the person's may trace the provider or read its memory.
    atomos_syscall::process::set_dumpable(false)
        .map_err(std::io::Error::from)
        .map_err(Error::Undumpable)?;
    // The runtime directory held first, for as long as the provider lives
    // ([`Directory::try_exclusive`]): a second start finds it held and
    // touches nothing -- neither the person's store nor the socket of the
    // provider that holds it.
    let runtime = made(&places.runtime, "runtime")?;
    let _held = runtime.try_exclusive().map_err(unheld)?;
    let kept = made(&places.data, "data")?;
    // One directory for both: the store's own lock on it ([`unlock::kept`])
    // would wait for good on the provider's hold of it.
    if kept.is(&runtime).map_err(Error::Unheld)? {
        return Err(Error::OneDirectory);
    }
    let (key, store) = unlock::kept(&kept, &places.data, now()).map_err(Error::had)?;
    let mut bus = Connection::open(&places.bus, PATIENCE).map_err(|source| Error::Unreached {
        address: places.bus.clone(),
        source,
    })?;
    // Every unique name's departure, which closes its sessions: a peer's
    // lifetime, not one well-known name's owner, so no follower of a name
    // (`atomos_dbus::owner`) but the bus's word of every name, its sender
    // the bus alone.
    let changes = MatchRule::new()
        .kind(Kind::Signal)
        .sender(BUS.word())
        .and_then(|rule| rule.interface(BUS.word()))
        .and_then(|rule| rule.member(atomos_dbus::owner::NAME_OWNER_CHANGED))
        .and_then(|rule| rule.path(BUS_PATH))
        .map_err(Error::Rule)?;
    bus.add_match(&changes, PATIENCE)
        .map_err(Error::Unmatched)?;
    // The socket listens before the name is asked for, which the start
    // asks for last: a call on the name is answered only once the socket
    // listens (decision 0242 point 2, REQ-SECRETS-69) -- the connection
    // answers a call of `Peer` by itself while a call of its own waits, and
    // the bus hands the calls that started the provider over before it
    // answers `RequestName` (decision 0228).
    let listener = listening(&places.runtime)?;
    let taken = bus
        .request_name(NAME, DO_NOT_QUEUE, PATIENCE)
        .map_err(Error::Unasked)?;
    if taken != 1 {
        return Err(Error::Taken);
    }
    // The key twice: the service seals each secret under it, and keeping
    // seals the whole, once the key is proven on the disk.
    let sealing = atomos_secret::SecretBox::copied(key.key().expose_secret());
    let keep = keeping(places.data.clone(), kept, key);
    let provider = Provider {
        processes: processes.to_owned(),
        service: Service::new(store, sealing, keep),
        bus,
        changes,
        known: BTreeMap::new(),
        peers: Vec::new(),
        next_peer: 1,
        guid: Guid::new(random::public_array::<16>()?),
        uid: atomos_syscall::process::getuid().as_raw(),
        bus_ready: false,
        accepted: Vec::new(),
        ready: BTreeSet::new(),
        said: Vec::new(),
        left: Vec::new(),
        failed: None,
    };
    let store = provider.service.store();
    journal.say(
        Priority::Info,
        &SECRET_SERVICE_SERVING,
        format!(
            "serves the person's {} secrets in {} collections, as {NAME} on the session bus and \
             on its socket, {DIRECTORY}/{SOCKET} in the person's runtime directory",
            store.items(),
            store.collections.len(),
        ),
    );
    provider.run(listener, &places.runtime.join(SOCKET), supervisor, journal)
}

/// The provider's socket, listened on in `runtime`, the directory the
/// provider holds: a socket left by an earlier start, which holds the
/// directory no longer, taken away first.
fn listening(runtime: &Path) -> Result<UnixListener, Error> {
    let socket = runtime.join(SOCKET);
    match std::fs::remove_file(&socket) {
        Err(source) if source.kind() != std::io::ErrorKind::NotFound => {
            return Err(Error::OldSocket {
                path: socket,
                source,
            });
        }
        _ => {}
    }
    UnixListener::bind(&socket).map_err(|source| Error::Unbound {
        path: socket.clone(),
        source,
    })
}

/// Why the runtime directory could not be held for the provider alone:
/// another start of the provider holds it -- the kernel's `EWOULDBLOCK`
/// --, or the kernel refused the lock.
fn unheld(source: std::io::Error) -> Error {
    if source.kind() == std::io::ErrorKind::WouldBlock {
        Error::Held
    } else {
        Error::Unheld(source)
    }
}

/// How the store in `data`, the kept place `kept`, is kept under `key`:
/// each change sealed whole under it and written, the key proven on the
/// disk before the first change ([`unlock::Kept::proven`]) -- a key whose
/// proof fails, as on a full home, seals nothing, and the change is
/// refused and undone as any change that cannot be kept.
fn keeping(
    data: PathBuf,
    kept: Directory,
    mut key: unlock::Kept,
) -> impl FnMut(&[u8]) -> Result<(), store::Error> + 'static {
    move |bytes: &[u8]| store::keep(bytes, &data, key.proven(&kept)?)
}

/// `directory`, the provider's `role` directory, the person's alone: made
/// so where it is not there, and where it is, read and never written
/// ([`atomos_syscall::fs::alone`]) -- the provider starts on a home that
/// takes no write, a full one, as it needs nothing written to start; and a
/// directory somebody opened to others, or gave to somebody else, is
/// refused with what differs, never set back by the provider. Then opened
/// as the provider's kept place ([`atomos_syscall_process::kept`]).
fn made(directory: &Path, role: &'static str) -> Result<Directory, Error> {
    atomos_syscall::fs::alone(directory, atomos_syscall::process::geteuid())
        .map_err(|source| Error::Directory { role, source })?;
    Directory::handed(directory).map_err(|source| Error::Kept { role, source })
}

impl Provider {
    /// The loop: every message on the bus and on the socket `listener`,
    /// at `socket`, answered, until the bus goes.
    fn run(
        mut self,
        listener: UnixListener,
        socket: &Path,
        supervisor: &mut dyn Supervisor,
        journal: &mut dyn Journal,
    ) -> Result<Infallible, Error> {
        // No stop signal ends it: the session's bus does.
        let mut serving = atomos_serving::Service::new(&[])?;
        let handle = serving.handle();
        let bus = self.bus.as_fd().try_clone_to_owned();
        handle
            .insert_source(
                Generic::new(bus.map_err(Error::Unwaited)?),
                |_, provider: &mut Self| {
                    provider.bus_ready = true;
                    Ok::<_, Infallible>(PostAction::Continue)
                },
            )
            .map_err(atomos_serving::Error::from)?;
        // The person's connections alone are held, named once as they are
        // accepted (decision 0216): their cap is the total.
        let caps = Caps::new(MOST_CONNECTIONS, MOST_CONNECTIONS);
        let own = self.uid;
        let held = Serving::new(listener, &socket.display().to_string(), caps)
            .map_err(Error::Blocking)?
            .admitting(move |stream| refusal(atomos_peer::Caller::of(stream).as_ref(), own));
        handle
            .insert_source(held, |served, provider: &mut Self| match served {
                Served::Connection(connection) => provider.accepted.push(connection),
                Served::Said(said) => provider.said.push(said),
            })
            .map_err(atomos_serving::Error::from)?;
        let stop = serving.stop();
        serving.serve(&mut self, supervisor, |provider| {
            let turned = provider.round(journal, &handle);
            provider.failed = provider.failed.take().or(turned.err());
            if provider.failed.is_some() {
                stop.stop();
            }
            None
        })?;
        Err(self.failed.take().unwrap_or(Error::Ended))
    }

    /// One round before each wait: what came on the bus answered, the
    /// socket's lines said, the connections it held taken, what came from
    /// each peer answered; then what is read already -- what came on the
    /// bus while a call waited, or in the bytes last read, and a peer's
    /// first call read with the end of its authentication, as a client may
    /// send it in the same write as `BEGIN` or before the provider reads
    /// --, which their sockets show nothing of, so that no wait begins
    /// while a message is held; and last the sources of the peers let go
    /// removed.
    fn round(&mut self, journal: &mut dyn Journal, handle: &LoopHandle<Self>) -> Result<(), Error> {
        if std::mem::take(&mut self.bus_ready) {
            self.heard_on_the_bus(journal)?;
        }
        for (priority, message, line) in std::mem::take(&mut self.said) {
            journal.say(priority, message, line);
        }
        for connection in std::mem::take(&mut self.accepted) {
            self.accept(connection, journal, handle)?;
        }
        for peer in std::mem::take(&mut self.ready) {
            self.heard_from_a_peer(peer, journal)?;
        }
        loop {
            if self.bus.pending() {
                self.heard_on_the_bus(journal)?;
            } else if let Some(peer) = self.pending_peer() {
                self.heard_from_a_peer(peer, journal)?;
            } else {
                break;
            }
        }
        for token in std::mem::take(&mut self.left) {
            handle.remove(token).map_err(atomos_serving::Error::from)?;
        }
        Ok(())
    }

    /// The first peer that holds a whole message read already, which its
    /// socket will not say: none where no peer does.
    fn pending_peer(&self) -> Option<u64> {
        self.peers
            .iter()
            .find(|peer| peer.connection.pending())
            .map(|peer| peer.number)
    }

    /// The next message on the bus, handled: the end where the bus went.
    fn heard_on_the_bus(&mut self, journal: &mut dyn Journal) -> Result<(), Error> {
        // Nothing whole yet, where the bus has written part of a message.
        let received = self.bus.receive(Duration::ZERO).map_err(Error::Gone)?;
        received.map_or(Ok(()), |message| {
            self.on_the_bus(message, journal).map_err(Error::Gone)
        })
    }

    /// `message` from the bus handled: a call answered, a name that left
    /// followed.
    fn on_the_bus(
        &mut self,
        mut message: Message,
        journal: &mut dyn Journal,
    ) -> Result<(), connection::Error> {
        match message.kind() {
            Kind::Signal if self.changes.matches(&message) => {
                // A unique name that lost its owner: its sessions close.
                let body = message.body().unwrap_or_default();
                let left = (
                    body.first().and_then(Value::string),
                    body.get(2).and_then(Value::string),
                );
                if let (Some(name), Some("")) = left
                    && name.starts_with(':')
                {
                    self.service.left(&Peer::Bus(name.to_owned()));
                    self.known.remove(name);
                }
                Ok(())
            }
            Kind::MethodCall => {
                let sender = message
                    .sender()
                    .map_or_else(String::new, ToString::to_string);
                let program = self.program_on_the_bus(&sender);
                let caller = Caller {
                    peer: Peer::Bus(sender),
                    program,
                };
                let outcome = self.service.answer(&mut message, &caller, now());
                said_of(&outcome, journal);
                let reply = outcome.reply.as_ref();
                reply.map_or(Ok(()), |reply| self.bus.send(reply, PATIENCE).map(drop))?;
                self.signalled(&outcome)
            }
            _ => Ok(()),
        }
    }

    /// The signals an answer causes, on the bus once it is sent.
    fn signalled(&mut self, outcome: &Outcome) -> Result<(), connection::Error> {
        for signal in &outcome.signals {
            self.bus.send(signal, PATIENCE)?;
        }
        Ok(())
    }

    /// The program the bus's `sender` is: told at its first call, and
    /// remembered until its name leaves the bus.
    fn program_on_the_bus(&mut self, sender: &str) -> Program {
        if let Some(program) = self.known.get(sender) {
            return program.clone();
        }
        let program = told(
            self.bus
                .credentials(sender, PATIENCE)
                .map_err(Unidentified::Unasked)
                .and_then(|credentials| identified(&credentials, self.uid, &self.processes)),
        );
        // Remembered while there is room, and only what was told: what
        // could not be -- a bus slow to answer, a file not read -- is asked
        // again at the next call.
        let remembered =
            self.known.len() < MOST_KNOWN && matches!(program, Program::Unit(_) | Program::Outside);
        self.known
            .extend(remembered.then(|| (sender.to_owned(), program.clone())));
        program
    }

    /// A connection of the person's the socket `held` taken: its peer a
    /// source of the loop `handle` holds once it authenticated.
    fn accept(
        &mut self,
        held: atomos_serving::Connection,
        journal: &mut dyn Journal,
        handle: &LoopHandle<Self>,
    ) -> Result<(), Error> {
        let atomos_serving::Connection { stream, place, .. } = held;
        // Its user admitted as it was accepted, its process placed.
        let caller = atomos_peer::Caller::of(&stream);
        let program = told(identified_peer(caller, &self.processes));
        let connection =
            match PeerConnection::accept(OwnedFd::from(stream), self.guid, AUTHENTICATION) {
                Ok(connection) => connection,
                Err(error) => {
                    journal.say(
                        Priority::Warning,
                        &SECRET_SERVICE_CONNECTION_NOT_AUTHENTICATED,
                        format!(
                            "a connection to the socket did not authenticate: {}",
                            said(&error)
                        ),
                    );
                    return Ok(());
                }
            };
        let number = self.next_peer;
        self.next_peer += 1;
        let watched = connection.as_fd().try_clone_to_owned();
        let token = handle
            .insert_source(
                Generic::new(watched.map_err(Error::Unwaited)?),
                move |_, provider: &mut Self| {
                    provider.ready.insert(number);
                    Ok::<_, Infallible>(PostAction::Continue)
                },
            )
            .map_err(atomos_serving::Error::from)?;
        self.peers.push(Direct {
            number,
            connection,
            program,
            token,
            _place: place,
        });
        Ok(())
    }

    /// What peer `number` sent, handled: it is let go where it hung up or
    /// broke the protocol.
    fn heard_from_a_peer(&mut self, number: u64, journal: &mut dyn Journal) -> Result<(), Error> {
        // Each message whole already read is answered in turn: a peer may
        // send several in one write.
        let mut more = true;
        while more && let Some(at) = self.peers.iter().position(|peer| peer.number == number) {
            let mut message = match self.peers[at].connection.receive(Duration::ZERO) {
                Ok(Some(message)) => message,
                // Part of a message: the rest is waited for.
                Ok(None) => return Ok(()),
                Err(_) => {
                    self.let_go(number);
                    return Ok(());
                }
            };
            let caller = Caller {
                peer: Peer::Direct(number),
                program: self.peers[at].program.clone(),
            };
            let outcome = self.service.answer(&mut message, &caller, now());
            said_of(&outcome, journal);
            let reply = outcome.reply.as_ref();
            let sent = reply.map_or(Ok(()), |reply| {
                self.peers[at].connection.send(reply, PATIENCE).map(drop)
            });
            if sent.is_err() {
                self.let_go(number);
            }
            // The bus gone while a peer was answered ends the provider as
            // it would have on the bus itself.
            self.signalled(&outcome).map_err(Error::Gone)?;
            more = self
                .peers
                .iter()
                .any(|peer| peer.number == number && peer.connection.pending());
        }
        Ok(())
    }

    /// Peer `number` let go, and its sessions closed.
    fn let_go(&mut self, number: u64) {
        let (gone, kept) = std::mem::take(&mut self.peers)
            .into_iter()
            .partition(|peer| peer.number == number);
        self.peers = kept;
        self.left
            .extend(gone.into_iter().map(|peer: Direct| peer.token));
        self.service.left(&Peer::Direct(number));
    }
}

/// Who may call the provider, on the bus and on its own socket (decision
/// 0242): any process of the person it serves -- a rule of atomos-peer's
/// ([`atomos_peer::Rule::AnyUser`], decision 0216 as amended on
/// 2026-12-23) bound to the person ([`atomos_peer::PersonService`], the
/// person's-user bound), which reads nothing of the process: the user the
/// kernel or the bus names the caller's.
pub const CALLERS: [atomos_peer::Rule<'static>; 1] = [atomos_peer::Rule::AnyUser];

/// Why a connection to the socket is refused, if it is: the kernel could
/// not say who `caller` is, or it is not the person `own` ([`CALLERS`]). As
/// many connections as there may be ([`MOST_CONNECTIONS`]) the socket's
/// caps hold it to as it is accepted.
#[must_use]
pub fn refusal(
    caller: Result<&atomos_peer::Caller, &atomos_peer::Refusal>,
    own: u32,
) -> Option<String> {
    // A rule of the user alone reads no file: the machine's places are
    // never opened.
    let judged = caller.map_err(|error| said(error)).and_then(|caller| {
        atomos_peer::PersonService::new(own, &CALLERS)
            .admitted(caller, &atomos_peer::Roots::machine())
            .map(drop)
            .map_err(|refusal| said(&refusal))
    });
    judged.err()
}

/// Where the process the bus's `credentials` of a caller name runs
/// ([`Connection::credentials`]): a process admitted as the person `uid`'s
/// ([`CALLERS`]), placed by its pidfd with its files under `processes`, and
/// still there -- `None` outside the person's service manager.
///
/// # Errors
///
/// [`Unidentified::Unadmitted`] for a process of another user, and
/// [`Unidentified::Unplaced`] where it runs could not be read.
pub fn identified(
    credentials: &Credentials,
    uid: u32,
    processes: &Path,
) -> Result<Option<Placement>, Unidentified> {
    // A rule of the user alone reads no file: the machine's places are
    // never opened.
    atomos_peer::PersonService::new(uid, &CALLERS)
        .admitted_pidfd(
            &credentials.process,
            credentials.uid,
            &atomos_peer::Roots::machine(),
        )
        .map_err(Unidentified::Unadmitted)?;
    atomos_peer::unit::placed(&credentials.process, uid, processes).map_err(Unidentified::Unplaced)
}

/// Where the process of a `caller` of the provider's own socket runs in
/// its user's service manager -- the user [`refusal`] held to the person
/// --, its files under `processes`, and still there once read
/// (`atomos_peer::Caller::placed`): [`identified`] for a peer of the
/// provider's own socket.
///
/// # Errors
///
/// [`Unidentified::Untold`] where the kernel named nobody at the socket's
/// other end, [`Unidentified::Unplaced`] where where its process runs could
/// not be read, or it ended.
pub fn identified_peer(
    caller: Result<atomos_peer::Caller, atomos_peer::Refusal>,
    processes: &Path,
) -> Result<Option<Placement>, Unidentified> {
    let judged = caller
        .map_err(Unidentified::Untold)?
        .placed(processes)
        .map_err(Unidentified::Unplaced)?;
    Ok(judged.verdict().clone())
}

/// The program a caller is, from what telling it came to.
#[must_use]
pub fn told(identified: Result<Option<Placement>, Unidentified>) -> Program {
    match identified {
        Ok(Some(placement)) => Program::Unit(placement),
        Ok(None) => Program::Outside,
        // Whose process the bus could not say is never served as the
        // person's: refused as one of another user is.
        Err(why @ (Unidentified::Unadmitted(_) | Unidentified::Unasked(_))) => {
            Program::Unadmitted(said(&why))
        }
        Err(why) => Program::Untold(said(&why)),
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::kept::Directory;
    use atomos_syscall_process::replacement::injected;

    use super::{Error, keeping, unheld};
    use crate::store::{self, Store};
    use crate::unlock;

    /// Verifies: REQ-SECRETS-96. Technique: partition -- the kernel's two
    /// kinds of answer to a lock refused at once. Oracle: specification
    /// (`flock(2)`): `EWOULDBLOCK`, the directory another start holds,
    /// said as such; any other refusal said as the lock's, with the
    /// kernel's cause under it.
    #[test]
    fn a_runtime_directory_not_held_says_whether_another_provider_holds_it() {
        assert!(matches!(
            unheld(std::io::ErrorKind::WouldBlock.into()),
            Error::Held
        ));
        let refused = unheld(std::io::Error::other("no lock left"));
        assert!(matches!(&refused, Error::Unheld(_)), "{refused:?}");
        assert_eq!(
            atomos_error::said(&refused),
            "the provider's runtime directory could not be held for it alone: no lock left"
        );
    }

    /// Verifies: REQ-FILE-2. Technique: fault injection -- the syncs of a
    /// key found and of the store's next write failed in turn, through the
    /// replacement's seam. Oracle: specification (assurance-r6-1,
    /// secretsroom) -- the key is proven on the disk before the first change
    /// is sealed under it: where its proof fails, as on a full home, the
    /// store is not written and the change is refused; where the store's own
    /// write fails after the proof held, it is not either; the proof is made
    /// once per process, and the store then kept opens under the key.
    #[test]
    fn no_change_is_kept_under_a_key_not_proven_on_the_disk() {
        let dir = tempfile::tempdir().expect("a directory");
        let directory = || Directory::handed(dir.path()).expect("handed");
        // The person's first start: the key and the first store, made once.
        let (made, _) = unlock::kept(&directory(), dir.path(), 0).expect("made");
        let made = made.key().expose_secret().to_vec();
        let sealed = dir.path().join(store::FILE);
        let first = std::fs::read(&sealed).expect("the first store");
        let (found, _) = unlock::kept(&directory(), dir.path(), 1).expect("found");
        let mut keep = keeping(dir.path().to_owned(), directory(), found);
        let bytes = Store::first(1).bytes();
        // The key's first sync fails: unproven, nothing sealed under it.
        let failing = injected::syncs_failing(0, 1);
        let refused = keep(&bytes).expect_err("unproven");
        drop(failing);
        assert!(
            matches!(
                &refused,
                store::Error::Unproven(unlock::Error::File {
                    doing: "proven",
                    ..
                })
            ),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(std::fs::read(&sealed).expect("read"), first);
        // The key's two syncs pass, the store's first fails: proven first,
        // and the store not written.
        let failing = injected::syncs_failing(2, 1);
        let unkept = keep(&bytes).expect_err("the store's write failed");
        drop(failing);
        assert!(
            matches!(unkept, store::Error::File { .. }),
            "{}",
            atomos_error::said(&unkept)
        );
        assert_eq!(std::fs::read(&sealed).expect("read"), first);
        // Proven once: the next change syncs the store alone.
        let counted = injected::syncs_counted();
        keep(&bytes).expect("kept");
        assert_eq!(counted.taken(), 2, "the store's sync and its directory's");
        drop(counted);
        assert_eq!(
            std::fs::read(dir.path().join(unlock::FILE)).expect("read"),
            made
        );
        let (_, opened) = unlock::kept(&directory(), dir.path(), 2).expect("found again");
        assert_eq!(opened.bytes(), bytes);
    }
}
