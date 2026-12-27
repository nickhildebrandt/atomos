// SPDX-License-Identifier: Apache-2.0

//! The program: the person's store opened under the session's key, the
//! name `org.freedesktop.secrets` taken on the person's session bus, the
//! provider's own socket listened on, and every call on either answered
//! by [`crate::service`] on one thread, in order -- no executor, no thread
//! of its own (decision 0242).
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
//! **What it says.** Every secret handed out or kept, by its label and to
//! which program by its unit -- never the secret -- so that the journal
//! tells the person which program read what.
//!
//! **Nothing read is left unanswered.** The loop waits on the bus, the
//! socket and its peers only once no connection holds a message read
//! already -- one that came while a call waited, in the bytes last read,
//! or a peer's first call in the bytes that end its authentication --
//! which its descriptor would never say again.
//!
//! **What it leaves.** The provider makes itself undumpable at its start:
//! no core of its memory is written, and no other process of the person's
//! may trace it or read its memory.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::ffi::OsString;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use atomos_cryptography::random;
use atomos_dbus::address::Address;
use atomos_dbus::authentication::Guid;
use atomos_dbus::connection::{self, Connection, Credentials, REPLY_TIMEOUT};
use atomos_dbus::matching::{self, MatchRule};
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_dbus::specified::{BUS, BUS_PATH};
use atomos_dbus::value::Value;
use atomos_directories::{Base, Directories};
use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::accepting::Listening;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_peer::unit::Placement;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;

use crate::service::{Caller, Outcome, Program, Service};
use crate::store::{self, Store};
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

/// How long the loop waits for anything before it looks again.
const IDLE: Duration = Duration::from_secs(60);

/// The most connections to the provider's socket at once.
pub const MOST_CONNECTIONS: usize = 64;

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
    /// A directory of the provider's could not be made the person's.
    #[error("{} could not be made", path.display())]
    Directory {
        /// The directory.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The store's key could not be had.
    #[error("the store's key could not be had")]
    Key(#[from] unlock::Error),
    /// The store could not be opened.
    #[error("the store could not be opened")]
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
    /// The loop could not wait.
    #[error("the loop could not wait")]
    Unwaited(#[source] std::io::Error),
    /// The session bus went away: the session's end.
    #[error("the session bus went away")]
    Gone(#[source] connection::Error),
}

/// Why a caller's program could not be told.
#[derive(Debug, thiserror::Error)]
pub enum Unidentified {
    /// The bus did not say who it is: it was not asked, did not answer,
    /// refused, or handed over no pidfd of it.
    #[error("the bus did not say who it is")]
    Unasked(#[source] connection::Error),
    /// It runs as another user than the person.
    #[error("it runs as user {user}, not as the person")]
    Stranger {
        /// The user the bus says.
        user: u32,
    },
    /// The kernel named nobody at the socket's other end.
    #[error("the kernel named no process at the socket's other end")]
    Untold(#[source] atomos_peer::Refusal),
    /// Where its process runs could not be read.
    #[error("where its process runs could not be read")]
    Unplaced(#[source] atomos_peer::Refusal),
}

/// Why the program could not find its places.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the session names no {0}: the provider runs in a person's session")]
pub struct Unplaced(&'static str);

impl Places {
    /// The places of the session whose environment `variable` reads: the
    /// XDG base directories', as the person's service manager sets them.
    ///
    /// # Errors
    ///
    /// [`Unplaced`] where the session names no runtime directory, or no
    /// home where it names no data directory.
    pub fn of_the_session(variable: &dyn Fn(&str) -> Option<String>) -> Result<Self, Unplaced> {
        let directories = Directories::of(|name| variable(name.word()).map(OsString::from));
        let runtime = directories
            .runtime()
            .map_err(|_| Unplaced("runtime directory (XDG_RUNTIME_DIR)"))?;
        let data = directories
            .base(Base::Data)
            .map_err(|_| Unplaced("home (HOME)"))?;
        let bus = variable("DBUS_SESSION_BUS_ADDRESS")
            .unwrap_or_else(|| Address::of_socket(&runtime.join("bus")).to_string());
        Ok(Self {
            data: data.join(DIRECTORY),
            runtime: runtime.join(DIRECTORY),
            bus,
        })
    }
}

/// Says `text` to the journal at `priority`, from the line that calls it:
/// the one place the provider says an entry (§5d rule 27, decision 0256).
#[track_caller]
pub fn say(
    journal: &mut dyn atomos_journal::Journal,
    priority: Priority,
    text: impl std::fmt::Display,
) {
    journal.record(&atomos_journal::entry::Entry::new(
        priority,
        &format!("atomos-secret-service: {text}"),
    ));
}

/// What an answer says, said to the journal before the answer is sent: a
/// change that could not be kept as an error, and every secret handed out
/// or kept.
fn said_of(outcome: &Outcome, journal: &mut dyn atomos_journal::Journal) {
    if let Some(failed) = &outcome.failed {
        say(journal, Priority::Error, failed);
    }
    for line in &outcome.said {
        audit(journal, line);
    }
}

/// Says `line` at info in `journal` as an audit record (decision 0256 §3),
/// from the line that calls it: a secret handed out or kept, said whole
/// however often a client asks, never left out for its number.
#[track_caller]
fn audit(journal: &mut dyn atomos_journal::Journal, line: &str) {
    journal.record(
        &atomos_journal::entry::Entry::new(
            Priority::Info,
            &format!("atomos-secret-service: {line}"),
        )
        .audited(),
    );
}

/// The seconds since the epoch.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Serves the person's secrets until the session bus goes away: the exit
/// code then, 1, as where the store, the bus or the socket could not be
/// had at the start -- either said.
///
/// Every caller's process is read under `processes`: `/proc` on a machine.
pub fn serve(places: &Places, processes: &Path, journal: &mut dyn atomos_journal::Journal) -> u8 {
    let Err(why) = serving(places, processes, journal);
    say(journal, Priority::Error, said(&why));
    1
}

/// The provider's state while it serves.
struct Serving<'a> {
    processes: &'a Path,
    service: Service,
    bus: Connection,
    changes: MatchRule,
    /// The senders on the bus told, by their unique names.
    known: BTreeMap<String, Program>,
    /// The socket's peers, each with its number and its program.
    peers: Vec<(u64, PeerConnection, Program)>,
    next_peer: u64,
    guid: Guid,
    uid: u32,
}

/// The start, and the loop: why it ended, or never began.
fn serving(
    places: &Places,
    processes: &Path,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<Infallible, Error> {
    // No core of the person's secrets is ever written, and no other process
    // of the person's may trace the provider or read its memory.
    atomos_syscall::process::set_dumpable(false)
        .map_err(std::io::Error::from)
        .map_err(Error::Undumpable)?;
    made(&places.data)?;
    let key = unlock::kept(&places.data)?;
    let store = Store::open(&places.data, &key, now())?;
    let mut bus = Connection::open(&places.bus, PATIENCE).map_err(|source| Error::Unreached {
        address: places.bus.clone(),
        source,
    })?;
    let taken = bus
        .request_name(NAME, DO_NOT_QUEUE, PATIENCE)
        .map_err(Error::Unasked)?;
    if taken != 1 {
        return Err(Error::Taken);
    }
    let changes = MatchRule::new()
        .kind(Kind::Signal)
        .sender(BUS.word())
        .and_then(|rule| rule.interface(BUS.word()))
        .and_then(|rule| rule.member("NameOwnerChanged"))
        .and_then(|rule| rule.path(BUS_PATH))
        .map_err(Error::Rule)?;
    bus.add_match(&changes, PATIENCE)
        .map_err(Error::Unmatched)?;
    let mut listening = listening(&places.runtime)?;
    let data = places.data.clone();
    let keep = move |bytes: &[u8]| store::keep(bytes, &data, &key);
    let mut serving = Serving {
        processes,
        service: Service::new(store, keep),
        bus,
        changes,
        known: BTreeMap::new(),
        peers: Vec::new(),
        next_peer: 1,
        guid: Guid::new(random::public_array::<16>()?),
        uid: atomos_syscall::process::getuid().as_raw(),
    };
    let store = serving.service.store();
    say(
        journal,
        Priority::Info,
        format!(
            "serves the person's {} secrets in {} collections, as {NAME} on the session bus and \
             on {}",
            store.items(),
            store.collections.len(),
            places.runtime.join(SOCKET).display()
        ),
    );
    serving.run(&mut listening, journal)
}

/// The provider's socket, listened on in `runtime`, made the person's
/// alone: a socket left by an earlier start taken away first.
fn listening(runtime: &Path) -> Result<Listening, Error> {
    made(runtime)?;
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
    let listener = UnixListener::bind(&socket).map_err(|source| Error::Unbound {
        path: socket.clone(),
        source,
    })?;
    Listening::new(listener, &socket.display().to_string()).map_err(Error::Blocking)
}

/// `directory` made the person's alone.
fn made(directory: &Path) -> Result<(), Error> {
    store::directory(directory).map_err(|source| Error::Directory {
        path: directory.to_owned(),
        source,
    })
}

impl Serving<'_> {
    /// The loop: every message on the bus and the socket answered, until
    /// the bus goes.
    fn run(
        &mut self,
        listening: &mut Listening,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Infallible, Error> {
        loop {
            // What came while a call waited, or in the bytes last read,
            // first: the socket shows nothing of it. A peer's first call
            // among them, read with the end of its authentication -- a
            // client may send it in the same write as `BEGIN`, or before
            // the provider reads -- which its socket never says again.
            loop {
                if self.bus.pending() {
                    self.heard_on_the_bus(journal)?;
                } else if let Some(peer) = self.pending_peer() {
                    self.heard_from_a_peer(peer, journal)?;
                } else {
                    break;
                }
            }
            let (bus_ready, listener_ready, ready_peers) = self.wait(listening, Instant::now())?;
            if bus_ready {
                self.heard_on_the_bus(journal)?;
            }
            if listener_ready {
                accepted(listening, Instant::now(), journal, |stream, journal| {
                    self.admit(stream, journal);
                });
            }
            for peer in ready_peers {
                self.heard_from_a_peer(peer, journal)?;
            }
        }
    }

    /// The first peer that holds a whole message read already, which its
    /// socket will not say: none where no peer does.
    fn pending_peer(&self) -> Option<u64> {
        self.peers
            .iter()
            .find(|(_, peer, _)| peer.pending())
            .map(|(number, ..)| *number)
    }

    /// Waits at `now` for the bus, the socket -- not while its pause after
    /// a failure to accept runs, which bounds the wait -- or a peer: which
    /// are ready.
    fn wait(&self, listening: &Listening, now: Instant) -> Result<(bool, bool, Vec<u64>), Error> {
        let wanted = PollFlags::IN | PollFlags::HUP | PollFlags::ERROR;
        let (listener, longest) = waited(listening, now);
        let mut watched = vec![PollFd::new(&self.bus, wanted)];
        watched.extend(
            listener
                .iter()
                .map(|listener| PollFd::new(listener, wanted)),
        );
        let first_peer = watched.len();
        watched.extend(
            self.peers
                .iter()
                .map(|(_, peer, _)| PollFd::new(peer, wanted)),
        );
        let longest = Timespec::from(longest);
        atomos_syscall::io::retry_on_intr(|| {
            atomos_syscall::event::poll(&mut watched, Some(&longest))
        })
        .map_err(std::io::Error::from)
        .map_err(Error::Unwaited)?;
        let ready: Vec<bool> = watched.iter().map(|fd| !fd.revents().is_empty()).collect();
        let peers = self
            .peers
            .iter()
            .zip(ready.iter().skip(first_peer))
            .filter(|(_, ready)| **ready)
            .map(|((number, _, _), _)| *number)
            .collect();
        Ok((ready[0], first_peer == 2 && ready[1], peers))
    }

    /// The next message on the bus, handled: the end where the bus went.
    fn heard_on_the_bus(&mut self, journal: &mut dyn atomos_journal::Journal) -> Result<(), Error> {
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
        journal: &mut dyn atomos_journal::Journal,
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
                .and_then(|credentials| identified(&credentials, self.uid, self.processes)),
        );
        // Remembered while there is room, and only what was told: what
        // could not be -- a bus slow to answer, a file not read -- is asked
        // again at the next call.
        let remembered = self.known.len() < MOST_KNOWN && !matches!(program, Program::Untold(_));
        self.known
            .extend(remembered.then(|| (sender.to_owned(), program.clone())));
        program
    }

    /// A connection to the socket taken, where it is the person's.
    fn admit(&mut self, stream: UnixStream, journal: &mut dyn atomos_journal::Journal) {
        // Named once, as it is accepted (decision 0216): its user is
        // refused or admitted, its process then placed.
        let caller = atomos_peer::Caller::of(&stream);
        let user = caller.as_ref().map(|caller| caller.user().uid());
        if let Some(why) = refusal(user, self.uid, self.peers.len()) {
            say(
                journal,
                Priority::Warning,
                format!("a connection to the socket was refused: {why}"),
            );
            return;
        }
        let program = told(identified_peer(caller, self.processes));
        match PeerConnection::accept(OwnedFd::from(stream), self.guid, AUTHENTICATION) {
            Ok(peer) => {
                self.peers.push((self.next_peer, peer, program));
                self.next_peer += 1;
            }
            Err(error) => say(
                journal,
                Priority::Warning,
                format!(
                    "a connection to the socket did not authenticate: {}",
                    said(&error)
                ),
            ),
        }
    }

    /// What peer `number` sent, handled: it is let go where it hung up or
    /// broke the protocol.
    fn heard_from_a_peer(
        &mut self,
        number: u64,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        // Each message whole already read is answered in turn: a peer may
        // send several in one write.
        let mut more = true;
        while more && let Some(at) = self.peers.iter().position(|(peer, ..)| *peer == number) {
            let mut message = match self.peers[at].1.receive(Duration::ZERO) {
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
                program: self.peers[at].2.clone(),
            };
            let outcome = self.service.answer(&mut message, &caller, now());
            said_of(&outcome, journal);
            let reply = outcome.reply.as_ref();
            let sent = reply.map_or(Ok(()), |reply| {
                self.peers[at].1.send(reply, PATIENCE).map(drop)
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
                .any(|(peer, connection, _)| *peer == number && connection.pending());
        }
        Ok(())
    }

    /// Peer `number` let go, and its sessions closed.
    fn let_go(&mut self, number: u64) {
        self.peers.retain(|(peer, ..)| *peer != number);
        self.service.left(&Peer::Direct(number));
    }
}

/// What the loop's wait at `now` is given of the provider's socket: the
/// listener, but while its pause after a failure to accept runs; and how
/// long the wait may last -- [`IDLE`], or what is left of the pause.
fn waited(listening: &Listening, now: Instant) -> (Option<BorrowedFd<'_>>, Duration) {
    (
        listening.watched(now),
        listening.left(now).map_or(IDLE, |left| left.min(IDLE)),
    )
}

/// Every connection waiting on the provider's socket at `now`, accepted
/// and handed to `admit` in turn -- none while its pause after a failure
/// to accept runs; a failure pauses it, and is said in `journal` as
/// `atomos_journal::accepting` decides.
fn accepted(
    listening: &mut Listening,
    now: Instant,
    journal: &mut dyn atomos_journal::Journal,
    mut admit: impl FnMut(UnixStream, &mut dyn atomos_journal::Journal),
) {
    loop {
        let (stream, line) = listening.accept(now);
        if let Some((priority, line)) = line {
            say(journal, priority, line);
        }
        let Some(stream) = stream else {
            return;
        };
        admit(stream, journal);
    }
}

/// Why a connection to the socket is refused, if it is: its peer is not
/// the person `own` as the kernel says (`user`), or `open` connections are
/// as many as there may be.
#[must_use]
pub fn refusal(user: Result<u32, &atomos_peer::Refusal>, own: u32, open: usize) -> Option<String> {
    match user {
        Ok(uid) if uid != own => Some(format!("user {uid} is not the person")),
        Err(error) => Some(said(&error)),
        Ok(_) if open >= MOST_CONNECTIONS => Some(format!(
            "{MOST_CONNECTIONS} are open, the most there may be"
        )),
        Ok(_) => None,
    }
}

/// Where the process the bus's `credentials` of a caller name runs
/// ([`Connection::credentials`]): a process of user `uid`, placed by its
/// pidfd with its files under `processes`, and still there -- `None`
/// outside the person's service manager.
///
/// # Errors
///
/// [`Unidentified::Stranger`] for a process of another user, and
/// [`Unidentified::Unplaced`] where it runs could not be read.
pub fn identified(
    credentials: &Credentials,
    uid: u32,
    processes: &Path,
) -> Result<Option<Placement>, Unidentified> {
    if credentials.uid != uid {
        return Err(Unidentified::Stranger {
            user: credentials.uid,
        });
    }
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
        Err(why) => Program::Untold(said(&why)),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::{Duration, Instant};

    use atomos_journal::accepting::Listening;
    use atomos_testkit::descriptors::Full;
    use atomos_testkit::run::Run;
    use atomos_testkit::timeout::Timeout;

    use super::{IDLE, accepted, waited};

    /// The test that runs alone in a child, its table of descriptors held
    /// full.
    const CHILD: &str = "ATOMOS_SECRET_SERVICE_PROGRAM_CHILD";

    /// Requirement: a connection the provider cannot accept for want of a
    /// descriptor pauses its socket -- out of the loop's wait, the pause
    /// the wait's bound -- and is said at each doubling of the run alone,
    /// at the error level; once a descriptor is free the next connection
    /// is taken and the run's end said (coretech-r23 B-4). Technique: a
    /// breaker -- the process's table of descriptors held full in a child
    /// of its own -- judged by what the loop's waits are given, on the
    /// test's clock. Oracle: `accept(2)`'s `EMFILE`,
    /// `atomos_journal::accepting`'s pauses.
    #[test]
    fn a_provider_out_of_descriptors_waits_out_each_pause_and_takes_one_once_it_is_free() {
        let name = "program::tests::a_provider_out_of_descriptors_waits_out_each_pause_and_takes_one_once_it_is_free";
        if std::env::var_os(CHILD).is_none() {
            let output = Run::new(std::env::current_exe().expect("the test binary"))
                .args(["--exact", name, "--test-threads=1"])
                .env(CHILD, "1")
                .timeout(Timeout::Answer)
                .stderr_to_stdout()
                .output()
                .expect("the test again");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        let directory = tempfile::tempdir().expect("a directory");
        let socket = directory.path().join("socket");
        let listener = UnixListener::bind(&socket).expect("bound");
        let socket = socket.display().to_string();
        let mut listening = Listening::new(listener, &socket).expect("made not to wait");
        let _clients: Vec<UnixStream> = (0..3)
            .map(|_| UnixStream::connect(&socket).expect("connected"))
            .collect();
        let mut full = Full::held();
        let (mut clock, mut waits, mut admitted, mut journal) =
            (Instant::now(), Vec::new(), Vec::new(), Vec::new());
        // The loop's turns as `Serving::run` makes them: its wait given what
        // `waited` says -- the socket ready where it is watched, as its
        // clients wait, and every connection waiting then accepted and
        // kept, as a peer is; the clock moved on by the wait's bound where
        // it is not.
        for turn in 1..=6 {
            let (listener, longest) = waited(&listening, clock);
            let watched = listener.is_some();
            waits.push((watched, longest));
            if turn == 5 {
                full.free();
            }
            if watched {
                accepted(&mut listening, clock, &mut journal, |stream, _| {
                    admitted.push(stream);
                });
            } else {
                clock += longest;
            }
        }
        drop(full);
        let journal = String::from_utf8(journal).expect("words");
        let millis = Duration::from_millis;
        assert_eq!(
            waits,
            [
                (true, IDLE),
                (false, millis(10)),
                (true, IDLE),
                (false, millis(20)),
                (true, IDLE),
                // One taken, the table full again with it: a new run.
                (false, millis(10)),
            ],
            "{journal}"
        );
        assert_eq!(admitted.len(), 1);
        let failed = |count: u32, pause: u32| {
            format!(
                "<3>atomos-secret-service: {socket}: a connection could not be accepted, \
                 {count} time(s) in a row: Too many open files (os error 24); asked again in \
                 {pause} ms"
            )
        };
        assert_eq!(
            journal.lines().collect::<Vec<_>>(),
            [
                failed(1, 10),
                failed(2, 20),
                format!(
                    "<6>atomos-secret-service: {socket}: accepting again, after 2 failure(s) in a \
                     row"
                ),
                failed(1, 10),
            ],
        );
    }
}
