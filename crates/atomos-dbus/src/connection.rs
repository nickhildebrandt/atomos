// SPDX-License-Identifier: Apache-2.0

//! A synchronous connection to a bus, for every atomos program that links
//! no GLib (decision 0041, amended by decision 0150): connected,
//! authenticated with `EXTERNAL` and greeted with `Hello`, it sends
//! messages and receives them, descriptors beside them, on the caller's
//! thread, with no executor and no thread of its own.
//!
//! **Every wait is bounded.** Opening, sending, a call's answer and a
//! receive each take how long they may wait, and the socket is never
//! waited on beyond it. Connecting waits in `connect(2)` itself while the
//! listener's queue is full, by atomos-syscall's one bounded connect
//! (`atomos_syscall::net::sockopt::connect_unix_stream_within`): bounded by
//! `SO_SNDTIMEO`, which is taken off once connected (decision 0136 point
//! 2 as amended 2026-12-30). From then on the socket does not block, and
//! the connection waits on it with `poll(2)` for what remains -- made
//! again with what is left where a signal interrupts it -- so no socket
//! timeout is left set and none is restarted wrongly. One wait has no
//! bound, by design: a program
//! that starts before its bus waits for the bus's socket to listen
//! ([`Connection::open_when_listening`]) until an event says it may, and
//! for nothing else (decision 0032 as amended 2026-12-28); a clock there
//! would either give up on a bus that comes or ask again for nothing.
//!
//! **Nothing that arrives is lost unsaid.** While a call waits for its
//! answer, every other message that comes -- a signal, a call to this
//! connection -- is kept, in order, and [`Connection::receive`] hands it on
//! before it reads more. What is kept is bounded ([`QUEUED_BYTES`],
//! [`QUEUED_FDS`], the first message whatever its length): past it a
//! message is let go and counted ([`Connection::let_go`]), and the call and
//! the connection go on, much as a bus refuses a message its receiver has
//! no room for. A stranger's flood costs a waiting program the bound, not
//! its memory and not its connection; a program that follows state by
//! signals asks again where some were let go -- or, where it listens to
//! only a few senders, keeps only what they send
//! ([`Connection::keep_only_from`]), and a stranger's flood costs it
//! nothing that it heeds.
//!
//! **Nothing read is slept over.** The bytes a connection reads may hold
//! more than it was waiting for -- the bus's answer to the name's request
//! with an app's first call behind it -- and its descriptor never says
//! again what is read already. A program on atomos's event loop waits on
//! a connection as the loop's source (`atomos_dbus::waiting::Source`, the
//! `event-loop` feature), which the loop asks before each wait and
//! dispatches at once while [`Connection::pending`] holds. A program that
//! still waits on the descriptor ([`AsFd`]) by a loop of its own asks
//! [`Connection::pending`] before each wait, its first among them; each
//! such program moves onto the source, and the descriptor is handed out
//! no more once the last has.
//!
//! **Descriptors.** The connection asks to pass them (`NEGOTIATE_UNIX_FD`)
//! and says whether the bus agreed ([`Connection::unix_fds`]). Those that
//! come are taken in order, each message the number its header declares;
//! one sent goes with its message's first byte, as unix(7) requires.
//!
//! A message the bus sends that breaks the protocol ends the connection:
//! a bus that does is not one to trust with the next.

use std::collections::VecDeque;
use std::num::NonZeroU32;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_namespace::ReverseDomainName;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::OFlags;
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::net::sockopt::connect_unix_stream_within;
use atomos_syscall::net::{RecvFlags, SendFlags, SocketAddrUnix};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::address::{self, Place};
use crate::authentication::{self, Client, GREETING};
use crate::listening;
use crate::matching::{self, MatchRule};
use crate::message::{self, Kind, Message};
use crate::names::BusName;
use crate::specified::{BUS, BUS_PATH, NAME_HAS_NO_OWNER, PROPERTIES};
use crate::value::Value;

/// How long a caller waits for a method's reply where it names no wait of
/// its own: 25 s, libdbus's (`DBUS_TIMEOUT_USE_DEFAULT`), GDBus's and
/// sd-bus's (`BUS_DEFAULT_TIMEOUT`, `busctl`'s too). What a service may
/// count on such a caller waiting, and no longer.
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(25);

/// How much is read from the socket at once.
const CHUNK: usize = 64 * 1024;

/// The furthest a wait is waited, where it is given longer than a clock
/// counts.
const CENTURY: Duration = Duration::from_hours(100 * 365 * 24);

/// The most bytes of messages a call's wait keeps for
/// [`Connection::receive`], beyond the first, which is kept whatever its
/// length: what a stranger's flood costs a waiting program, at most. What
/// comes past it is let go ([`Connection::let_go`]).
pub const QUEUED_BYTES: usize = 16 << 20;

/// The most descriptors those messages may carry, beyond the first's.
pub const QUEUED_FDS: usize = 256;

/// Why the connection could not be opened, or failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The address could not be read, or names nothing to connect to.
    #[error("the bus's address names nothing to connect to")]
    Address(#[source] address::Error),
    /// No address could be connected to.
    #[error("the bus at {address} could not be connected to")]
    Connect {
        /// The address, as written.
        address: String,
        /// What the kernel said of the last place tried.
        #[source]
        source: std::io::Error,
    },
    /// The path of the bus's socket could not be watched for it to listen
    /// ([`Connection::open_when_listening`]).
    #[error("the way to the bus's socket at {path} could not be watched")]
    Unwatched {
        /// The socket's path, as the address names it.
        path: PathBuf,
        /// What the kernel said.
        #[source]
        source: std::io::Error,
    },
    /// The socket failed.
    #[error("the bus's socket failed")]
    Socket(#[from] Errno),
    /// The bus did not authenticate the connection.
    #[error("the bus did not authenticate the connection")]
    Authentication(#[source] authentication::Error),
    /// A message that breaks the protocol, sent or received, or one made
    /// of names that break their grammar.
    #[error("a message broke the protocol")]
    Message(#[from] message::Error),
    /// A match rule made of names that break their grammar.
    #[error("a match rule broke its grammar")]
    Rule(#[from] matching::Error),
    /// The bus closed the connection between two whole messages: its end
    /// of file read, or the reset or the broken pipe a peer that went away
    /// leaves (`peer_closed`). An end, in order.
    #[error("the bus closed the connection")]
    Closed,
    /// The bus closed the connection within a message: part of one read,
    /// and the rest never to come. A fault, where [`Self::Closed`] is an end.
    #[error("the bus closed the connection within a message")]
    Cut,
    /// What was waited for did not come in time.
    #[error("the bus did not answer within {0:?}")]
    TimedOut(Duration),
    /// The method's answer is an error.
    #[error("the call was refused as {name}: {text}")]
    Refused {
        /// The error's name.
        name: String,
        /// What it says.
        text: String,
    },
    /// An answer of another shape than its method's.
    #[error("the answer to {method} is not of its method's shape")]
    Unexpected {
        /// The method.
        method: &'static str,
    },
    /// Descriptors on a connection that does not pass them.
    #[error("the connection does not pass descriptors, and the message carries some")]
    NoUnixFds,
    /// The bus said who a connection is and handed no pidfd of its process
    /// (`ProcessFD`): a bus older than `dbus-daemon` 1.15.6.
    #[error("the bus handed no pidfd of the connection's process")]
    NoProcessFd,
    /// The stream lost its framing before -- a header that broke the
    /// protocol, descriptors that did not come, half a message written --
    /// and the connection is used no more.
    #[error("the connection lost the framing of its stream before, and is used no more")]
    Broken,
}

/// Who a connection is, as the bus says (`GetConnectionCredentials`, the
/// D-Bus Specification's "Message Bus Messages"): the user its process
/// runs as (`UnixUserID`) and a pidfd of that process (`ProcessFD`), which
/// the bus took as the connection was made -- `dbus-daemon` since 1.15.6,
/// dbus-broker and atomos's own broker hand it. The pidfd names that
/// process whatever since took its number, and says when it ended: what a
/// service judges a caller by (decision 0216, `atomos-peer`), never a
/// process number, which another process may hold by the time it is read.
/// The one reader of the bus's answer, in every program that links no
/// GLib; `atomos_desktop_kit::credentials` asks the same through GDBus.
#[derive(Debug)]
pub struct Credentials {
    /// The user the connection's process runs as.
    pub uid: u32,
    /// The process, by its pidfd.
    pub process: OwnedFd,
}

impl Credentials {
    /// The question to the bus of who the connection `sender` is, for a
    /// program that sends it and reads the answer on a loop of its own
    /// ([`Credentials::told`]); [`Connection::credentials`] does both.
    ///
    /// # Errors
    ///
    /// [`Error::Message`] for a sender that is no bus name.
    pub fn asked(sender: &str) -> Result<Message, Error> {
        driver("GetConnectionCredentials", vec![sender.into()])
    }

    /// Who the bus's `answer` to [`Credentials::asked`] says the
    /// connection is.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] for an answer that is an error -- the bus's
    /// `NameHasNoOwner` for a connection gone --, [`Error::NoProcessFd`]
    /// for one that names no pidfd, and [`Error::Unexpected`] for one of
    /// another shape than the method's: no user, or a pidfd's index that
    /// names no descriptor the answer carries.
    pub fn told(mut answer: Message) -> Result<Self, Error> {
        if answer.kind() == Kind::Error {
            return Err(Error::Refused {
                name: answer
                    .error_name()
                    .map_or_else(String::new, ToString::to_string),
                text: answer.error_text().unwrap_or_default().to_owned(),
            });
        }
        let unexpected = || Error::Unexpected {
            method: "GetConnectionCredentials",
        };
        let fds = answer.take_fds();
        let body = answer.body()?;
        let credentials = match body {
            [credentials] => credentials.array().ok_or_else(unexpected)?,
            _ => return Err(unexpected()),
        };
        let entry = |key| credentials.entry(key).and_then(Value::variant);
        let uid = entry("UnixUserID")
            .and_then(Value::uint32)
            .ok_or_else(unexpected)?;
        let index = entry("ProcessFD")
            .and_then(Value::unix_fd)
            .ok_or(Error::NoProcessFd)?;
        let process = usize::try_from(index)
            .ok()
            .and_then(|index| fds.into_iter().nth(index))
            .ok_or_else(unexpected)?;
        Ok(Self { uid, process })
    }
}

/// A connection to a bus.
#[derive(Debug)]
pub struct Connection {
    wire: Wire,
    unique_name: BusName,
    unix_fds: bool,
}

/// The socket and what came on it: what a connection is before the bus
/// named it, and the whole of a connection to a peer without a bus
/// ([`crate::peer_to_peer`]).
#[derive(Debug)]
pub(crate) struct Wire {
    socket: OwnedFd,
    unix_fds: bool,
    serial: u32,
    incoming: Vec<u8>,
    descriptors: VecDeque<OwnedFd>,
    /// What came while a call waited, each message with its length.
    queued: VecDeque<(usize, Message)>,
    /// The bytes and the descriptors of what is queued.
    queued_bytes: usize,
    queued_fds: usize,
    /// How many messages were let go, the queue full, since last asked.
    let_go: u64,
    /// How many of the queued messages, from the front, came before the
    /// last message let go.
    before_loss: usize,
    /// The senders whose messages alone are kept while a call waits, where
    /// the program named them ([`Connection::keep_only_from`]).
    kept_from: Option<Vec<String>>,
    /// What a read is made into, made once.
    chunk: Vec<u8>,
    /// Whether the stream lost its framing.
    broken: bool,
}

impl Connection {
    /// A connection to the bus at `address` -- the first of its addresses
    /// that can be connected to -- authenticated and greeted, within
    /// `within`.
    ///
    /// # Errors
    ///
    /// [`Error`] for what failed first.
    pub fn open(address: &str, within: Duration) -> Result<Self, Error> {
        let deadline = Deadline::after(within);
        Self::greeted(connected(address, deadline)?, deadline)
    }

    /// A connection to the bus at `address`, as [`Connection::open`] makes
    /// it, for a program that may start before its bus: where the socket
    /// at a path the address names is not there yet, or is there and
    /// nothing listens on it yet, it is waited for -- by an inotify(7)
    /// event on its path, never by a clock -- and tried again on each
    /// event until it takes the connection, as sd-bus's "watch bind"
    /// waits (`sd_bus_set_watch_bind(3)`; the module `listening` says
    /// how). `waiting` is called once, with why, before the first wait.
    /// `within` bounds each try, and the authentication and greeting once
    /// connected; the wait for the socket has no bound. An abstract
    /// socket, which no file stands for, is tried once, as by
    /// [`Connection::open`]. Of several addresses, the first whose socket
    /// at a path does not listen yet is the one waited for, and those after
    /// it are not tried, as sd-bus stays with the address it watches
    /// (`bus_start_address`, src/libsystemd/sd-bus/sd-bus.c:1130-1176 of
    /// systemd v257.13).
    ///
    /// # Errors
    ///
    /// [`Error::Unwatched`] where the socket's path could not be watched,
    /// and what [`Connection::open`] fails with but a socket that does not
    /// listen yet.
    pub fn open_when_listening(
        address: &str,
        within: Duration,
        waiting: impl FnOnce(&Error),
    ) -> Result<Self, Error> {
        let mut waiting = Some(waiting);
        let socket = reached(address, |place| match place {
            Place::Path(path) => connected_when_listening(path, within, &mut |why| {
                if let Some(waiting) = waiting.take() {
                    waiting(&unreached(address, why));
                }
            })
            .map_err(|failed| failed.of(address)),
            Place::Abstract(_) => unix(place)
                .and_then(|unix| connect(&unix, Deadline::after(within)))
                .map_err(|why| unreached(address, why)),
        })?;
        Self::greeted(socket, Deadline::after(within))
    }

    /// A connection on `socket` -- a stream socket connected to the bus, or
    /// to what stands in for it, and set not to block -- authenticated and
    /// greeted as [`Connection::open`] greets the one it connects, within
    /// `within`: the fuzz targets' way in (`harness`, CONTRIBUTING §7),
    /// which hands the bus's side a socket pair's other end instead of an
    /// address.
    ///
    /// # Errors
    ///
    /// [`Error`] for what failed first.
    #[cfg(feature = "harness")]
    pub fn greeted_on(socket: OwnedFd, within: Duration) -> Result<Self, Error> {
        Self::greeted(socket, Deadline::after(within))
    }

    /// The connection on `socket`, connected, authenticated and greeted
    /// before `deadline`.
    fn greeted(socket: OwnedFd, deadline: Deadline) -> Result<Self, Error> {
        let mut wire = Wire::of(socket);
        // The whole of the authentication and the greeting in one write,
        // as sd-bus sends them: one round trip.
        let serial = wire.next_serial();
        let mut bytes = GREETING.to_vec();
        bytes.extend(
            driver("Hello", Vec::new())?
                .encode(serial)
                .map_err(Error::Message)?,
        );
        wire.write(&bytes, &[], deadline)?;
        wire.authenticate(deadline)?;
        let welcome = wire.answer(serial, None, deadline)?;
        let unique_name = welcome
            .body()?
            .first()
            .and_then(Value::string)
            .and_then(|name| BusName::read(name).ok())
            .ok_or(Error::Unexpected { method: "Hello" })?;
        let unix_fds = wire.unix_fds();
        Ok(Self {
            wire,
            unique_name,
            unix_fds,
        })
    }

    /// The name the bus gave the connection: `:1.42`.
    #[must_use]
    pub const fn unique_name(&self) -> &BusName {
        &self.unique_name
    }

    /// Whether descriptors may be passed: the bus agreed.
    #[must_use]
    pub const fn unix_fds(&self) -> bool {
        self.unix_fds
    }

    /// Whether a message is here already, read while a call waited or in
    /// the bytes last read -- or what ends the stream, a header read that
    /// breaks the protocol among it: [`Connection::receive`] answers
    /// without waiting for the socket.
    #[must_use]
    pub fn pending(&self) -> bool {
        self.wire.pending()
    }

    /// How many messages that came while a call waited were let go since
    /// last asked, more having come than the connection keeps
    /// ([`QUEUED_BYTES`], [`QUEUED_FDS`]). What they said is lost: a program
    /// that follows state by signals asks for it again.
    pub const fn let_go(&mut self) -> u64 {
        self.wire.let_go()
    }

    /// What came while calls waited and [`Connection::receive`] has not
    /// handed on yet, in the order it came: all of it came before the last
    /// call's answer, but for what the connection discarded
    /// ([`Connection::keep_only_from`]) or let go ([`Connection::let_go`]).
    /// With it, how many of it, from the front, came before the last
    /// message let go: a message after them may have said what they came
    /// under. A follower of a name's owner reads both to judge what came
    /// before the answer by the owner it came under ([`crate::owner`]).
    pub(crate) fn queued(&self) -> (impl Iterator<Item = &Message>, usize) {
        (
            self.wire.queued.iter().map(|(_, message)| message),
            self.wire.before_loss,
        )
    }

    /// While a call waits, keeps only what `senders` send -- unique names,
    /// or `org.freedesktop.DBus` for the bus itself -- and discards
    /// everything else as it comes, neither kept nor counted as let go. For
    /// a program that heeds no other sender: a stranger who sends it more
    /// than the connection keeps ([`QUEUED_BYTES`], [`QUEUED_FDS`]) can then
    /// no longer make it lose what those senders said. What
    /// [`Connection::receive`] reads with no call waiting is handed on
    /// whoever sent it, for the program to judge.
    pub fn keep_only_from(&mut self, senders: Vec<String>) {
        self.wire.kept_from = Some(senders);
    }

    /// `message` sent, within `within`: its serial.
    ///
    /// # Errors
    ///
    /// [`Error::Message`] for a message that breaks the protocol,
    /// [`Error::NoUnixFds`] for one carrying descriptors the connection
    /// does not pass, and what failed on the way.
    pub fn send(&mut self, message: &Message, within: Duration) -> Result<NonZeroU32, Error> {
        self.wire.send(message, Deadline::after(within))
    }

    /// `call` sent, and its answer, within `within`. What else arrives
    /// meanwhile is kept for [`Connection::receive`]. A call to a
    /// connection by its unique name is answered by that connection, or by
    /// the bus where it cannot be delivered, alone: an answer of the same
    /// serial from anybody else -- where a bus lets one through -- is no
    /// answer, and is passed over.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where the answer is an error, [`Error::TimedOut`]
    /// where none came in time, and what [`Connection::send`] fails with.
    pub fn call(&mut self, call: &Message, within: Duration) -> Result<Message, Error> {
        let deadline = Deadline::after(within);
        let serial = self.wire.send(call, deadline)?;
        let callee = call
            .destination()
            .filter(|destination| destination.is_unique())
            .map(ToString::to_string);
        self.wire.answer(serial, callee.as_deref(), deadline)
    }

    /// The next message that came and no call took, within `within`:
    /// `None` where none came in time.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] where the bus closed the connection, and what
    /// failed on the way.
    pub fn receive(&mut self, within: Duration) -> Result<Option<Message>, Error> {
        self.wire.receive(within)
    }

    /// The next message kept while a call waited ([`Connection::call`]),
    /// in the order it came, and nothing read after the call's answer: what
    /// a sender said before it answered, to be followed before the answer
    /// itself -- a program that asks for a state it also follows by signals
    /// takes the older word first. `None` once they are all taken.
    pub fn kept(&mut self) -> Option<Message> {
        self.wire.kept()
    }

    /// Asks the bus to send the connection what `rule` matches.
    ///
    /// # Errors
    ///
    /// As [`Connection::call`].
    pub fn add_match(&mut self, rule: &MatchRule, within: Duration) -> Result<(), Error> {
        self.call(&driver("AddMatch", vec![rule.to_string().into()])?, within)
            .map(drop)
    }

    /// Asks the bus to stop sending what `rule` matches, a rule added
    /// before.
    ///
    /// # Errors
    ///
    /// As [`Connection::call`]: the bus refuses a rule it was not asked
    /// for (`MatchRuleNotFound`).
    pub fn remove_match(&mut self, rule: &MatchRule, within: Duration) -> Result<(), Error> {
        self.call(
            &driver("RemoveMatch", vec![rule.to_string().into()])?,
            within,
        )
        .map(drop)
    }

    /// Who holds `name` now: `None` where nobody does.
    ///
    /// # Errors
    ///
    /// As [`Connection::call`], a refusal but the bus's that nobody holds
    /// it.
    pub fn name_owner(&mut self, name: &str, within: Duration) -> Result<Option<BusName>, Error> {
        match self.call(&driver("GetNameOwner", vec![name.into()])?, within) {
            Ok(answer) => answer
                .body()?
                .first()
                .and_then(Value::string)
                .and_then(|owner| BusName::read(owner).ok())
                .map(Some)
                .ok_or(Error::Unexpected {
                    method: "GetNameOwner",
                }),
            Err(Error::Refused { name, .. }) if name == NAME_HAS_NO_OWNER.word() => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Asks the bus for `name`, with the flags of `RequestName`: what it
    /// answered (1 the primary owner, 2 queued, 3 exists, 4 already the
    /// owner). The name is atomos's own, built from its namespace, or one a
    /// standard defines, which names the standard (decision 0319).
    ///
    /// # Errors
    ///
    /// As [`Connection::call`].
    pub fn request_name(
        &mut self,
        name: ReverseDomainName,
        flags: u32,
        within: Duration,
    ) -> Result<u32, Error> {
        let answer = self.call(
            &driver("RequestName", vec![name.word().into(), flags.into()])?,
            within,
        )?;
        answer
            .body()?
            .first()
            .and_then(Value::uint32)
            .ok_or(Error::Unexpected {
                method: "RequestName",
            })
    }

    /// Who the connection `sender` is, as the bus says ([`Credentials`]),
    /// asked within `within`.
    ///
    /// # Errors
    ///
    /// As [`Connection::call`] -- the bus refuses a name nobody holds
    /// (`NameHasNoOwner`) -- and as [`Credentials::told`].
    pub fn credentials(&mut self, sender: &str, within: Duration) -> Result<Credentials, Error> {
        let answer = self.call(&Credentials::asked(sender)?, within)?;
        Credentials::told(answer)
    }

    /// The property `property` of `interface` on the object at `path` of
    /// `destination` (`org.freedesktop.DBus.Properties.Get`), out of its
    /// variant. `interface` is made within atomos's namespace or a named
    /// standard's (decision 0319), never a free text.
    ///
    /// ```compile_fail,E0308
    /// fn asked(connection: &mut atomos_dbus::connection::Connection) {
    ///     let within = std::time::Duration::from_secs(1);
    ///     let _ = connection.property("de.ts13.atomos.Power", "/", "de.ts13.atomos.Power", "P", within);
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// As [`Connection::call`].
    pub fn property(
        &mut self,
        destination: &str,
        path: &str,
        interface: ReverseDomainName,
        property: &str,
        within: Duration,
    ) -> Result<Value, Error> {
        let get = Message::method_call(path, "Get")
            .and_then(|get| get.with_interface(PROPERTIES))
            .and_then(|get| get.with_destination(destination))
            .and_then(|get| get.with_body(vec![interface.word().into(), property.into()]))
            .map_err(Error::Message)?;
        let answer = self.call(&get, within)?;
        answer
            .body()?
            .first()
            .and_then(Value::variant)
            .cloned()
            .ok_or(Error::Unexpected { method: "Get" })
    }
}

impl Wire {
    /// `socket`, connected and not blocking, before anything came on it.
    pub(crate) fn of(socket: OwnedFd) -> Self {
        Self {
            socket,
            unix_fds: false,
            serial: 0,
            incoming: Vec::new(),
            descriptors: VecDeque::new(),
            queued: VecDeque::new(),
            queued_bytes: 0,
            queued_fds: 0,
            let_go: 0,
            before_loss: 0,
            kept_from: None,
            chunk: vec![0_u8; CHUNK],
            broken: false,
        }
    }

    /// The socket.
    pub(crate) const fn socket(&self) -> &OwnedFd {
        &self.socket
    }

    /// The socket as a wait sees it: held while a message is here already,
    /// or what ends the stream ([`Wire::pending`]).
    #[cfg(feature = "event-loop")]
    pub(crate) fn watch(&self) -> crate::waiting::Watch<'_> {
        crate::waiting::Watch::of(self.socket.as_fd(), self.pending())
    }

    /// The server's replies to [`GREETING`], sent already, read before
    /// `deadline`: the wire made ready for messages.
    pub(crate) fn authenticate(&mut self, deadline: Deadline) -> Result<(), Error> {
        let mut client = Client::new();
        loop {
            let read = client
                .receive(&self.incoming)
                .map_err(Error::Authentication)?;
            self.incoming.clear();
            if let Some(authenticated) = read {
                self.begin(authenticated.rest, authenticated.unix_fds);
                return Ok(());
            }
            if !self.fill(deadline)? {
                return Err(Error::TimedOut(deadline.within));
            }
        }
    }

    /// What came after the authentication, the start of the messages, and
    /// whether descriptors pass: the wire made ready for messages.
    pub(crate) fn begin(&mut self, rest: Vec<u8>, unix_fds: bool) {
        self.incoming = rest;
        self.unix_fds = unix_fds;
    }

    /// Whether descriptors pass.
    pub(crate) const fn unix_fds(&self) -> bool {
        self.unix_fds
    }

    /// What came and is not read yet, to be authenticated.
    pub(crate) fn take_incoming(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.incoming)
    }

    /// Whether a message is here already, or what ends the stream -- its
    /// framing lost, or a header read whose start breaks the protocol,
    /// which the next receive reports: [`Connection::pending`].
    pub(crate) fn pending(&self) -> bool {
        let whole = match Message::length(&self.incoming) {
            Ok(length) => length.is_some_and(|length| self.incoming.len() >= length),
            // An order no byte names, fields or a message past their
            // bounds: the next receive says so at once.
            Err(_) => true,
        };
        !self.queued.is_empty() || self.broken || whole
    }

    /// [`Connection::let_go`].
    pub(crate) const fn let_go(&mut self) -> u64 {
        std::mem::replace(&mut self.let_go, 0)
    }

    /// The next message that came and no call took, within `within`:
    /// [`Connection::receive`].
    pub(crate) fn receive(&mut self, within: Duration) -> Result<Option<Message>, Error> {
        self.whole()?;
        if let Some(message) = self.kept() {
            return Ok(Some(message));
        }
        Ok(self
            .next(Deadline::after(within))?
            .map(|(_, message)| message))
    }

    /// The next message kept while a call waited: [`Connection::kept`].
    pub(crate) fn kept(&mut self) -> Option<Message> {
        let (length, message) = self.queued.pop_front()?;
        self.queued_bytes -= length;
        self.queued_fds -= message.fds().len();
        self.before_loss = self.before_loss.saturating_sub(1);
        Some(message)
    }

    /// The serial of the next message sent: never 0.
    pub(crate) fn next_serial(&mut self) -> NonZeroU32 {
        self.serial = self.serial.checked_add(1).unwrap_or(1);
        NonZeroU32::new(self.serial).unwrap_or(NonZeroU32::MIN)
    }

    /// `message` sent before `deadline`: its serial.
    pub(crate) fn send(
        &mut self,
        message: &Message,
        deadline: Deadline,
    ) -> Result<NonZeroU32, Error> {
        let fds: Vec<BorrowedFd<'_>> = message.fds().iter().map(AsFd::as_fd).collect();
        self.send_with(message, &fds, deadline)
    }

    /// `message` sent before `deadline` with `fds`, the descriptors its
    /// `h` values index, borrowed: those it carries, or those its sender
    /// lends ([`Message::lending`]). Its serial.
    pub(crate) fn send_with(
        &mut self,
        message: &Message,
        fds: &[BorrowedFd<'_>],
        deadline: Deadline,
    ) -> Result<NonZeroU32, Error> {
        self.whole()?;
        if !fds.is_empty() && !self.unix_fds {
            return Err(Error::NoUnixFds);
        }
        if usize::try_from(message.unix_fds()) != Ok(fds.len()) {
            return Err(Error::Message(message::Error::Descriptors {
                declared: message.unix_fds(),
                attached: fds.len(),
            }));
        }
        let serial = self.next_serial();
        let bytes = message.encode(serial).map_err(Error::Message)?;
        self.write(&bytes, fds, deadline)?;
        Ok(serial)
    }

    /// The answer to the call of `serial`, before `deadline`, the rest kept:
    /// where the call went to the unique name `callee`, only its answer or
    /// the bus's, another sender's of that serial passed over.
    pub(crate) fn answer(
        &mut self,
        serial: NonZeroU32,
        callee: Option<&str>,
        deadline: Deadline,
    ) -> Result<Message, Error> {
        loop {
            let Some((length, message)) = self.next(deadline)? else {
                return Err(Error::TimedOut(deadline.within));
            };
            let answers = matches!(message.kind(), Kind::MethodReturn | Kind::Error)
                && message.reply_serial() == Some(serial);
            if !answers {
                self.queue(length, message);
                continue;
            }
            let from = message.sender().map(ToString::to_string);
            let stranger = callee.is_some_and(|callee| {
                from.as_deref() != Some(callee) && from.as_deref() != Some(BUS.word())
            });
            if stranger {
                continue;
            }
            if message.kind() == Kind::Error {
                return Err(Error::Refused {
                    name: message
                        .error_name()
                        .map_or_else(String::new, ToString::to_string),
                    text: message.error_text().unwrap_or_default().to_owned(),
                });
            }
            return Ok(message);
        }
    }

    /// `message`, of `length` bytes, kept for [`Connection::receive`]: where
    /// it is of a sender the program does not keep, discarded; where it
    /// would take the queue past its bounds, and is not the first in it,
    /// let go -- its descriptors closed -- and counted.
    fn queue(&mut self, length: usize, message: Message) {
        if let Some(senders) = &self.kept_from
            && !message
                .sender()
                .is_some_and(|sender| senders.iter().any(|kept| *sender == kept.as_str()))
        {
            return;
        }
        let bytes = self.queued_bytes + length;
        let fds = self.queued_fds + message.fds().len();
        if !self.queued.is_empty() && (bytes > QUEUED_BYTES || fds > QUEUED_FDS) {
            self.let_go += 1;
            self.before_loss = self.queued.len();
            return;
        }
        self.queued_bytes = bytes;
        self.queued_fds = fds;
        self.queued.push_back((length, message));
    }

    /// The next whole message and its length, its descriptors attached,
    /// before `deadline`: `None` where none came in time.
    fn next(&mut self, deadline: Deadline) -> Result<Option<(usize, Message)>, Error> {
        self.whole()?;
        loop {
            // A message the stream cannot be read past breaks it.
            if let Some(message) = self.framed().inspect_err(|_| self.broken = true)? {
                return Ok(Some(message));
            }
            if !self.fill(deadline)? {
                return Ok(None);
            }
        }
    }

    /// The first message of what came and its length, where all of it
    /// came: its header read and its descriptors attached.
    fn framed(&mut self) -> Result<Option<(usize, Message)>, Error> {
        let Some(length) = Message::length(&self.incoming)? else {
            return Ok(None);
        };
        if self.incoming.len() < length {
            return Ok(None);
        }
        let bytes: Vec<u8> = self.incoming.drain(..length).collect();
        let mut message = Message::read(&bytes)?;
        let declared = usize::try_from(message.unix_fds()).unwrap_or(usize::MAX);
        let count = declared.min(self.descriptors.len());
        message.attach(self.descriptors.drain(..count).collect())?;
        Ok(Some((length, message)))
    }

    /// Whether the stream still has its framing.
    const fn whole(&self) -> Result<(), Error> {
        if self.broken {
            return Err(Error::Broken);
        }
        Ok(())
    }

    /// One read of what the socket has, before `deadline`: whether
    /// anything came.
    pub(crate) fn fill(&mut self, deadline: Deadline) -> Result<bool, Error> {
        loop {
            let (socket, chunk) = (&self.socket, &mut self.chunk);
            let received = match retry_on_intr(|| {
                atomos_syscall::net::recvmsg(socket, chunk, RecvFlags::DONTWAIT)
            }) {
                Ok(received) => received,
                Err(Errno::AGAIN) => {
                    if ready(&self.socket, PollFlags::IN, deadline)? {
                        continue;
                    }
                    return Ok(false);
                }
                Err(error) if peer_closed(error) => return Err(self.closed()),
                Err(error) => return Err(Error::Socket(error)),
            };
            if received.length == 0 {
                return Err(self.closed());
            }
            self.incoming
                .extend_from_slice(&self.chunk[..received.length]);
            self.descriptors.extend(received.descriptors);
            return Ok(true);
        }
    }

    /// The peer's end as a read meets it: [`Error::Closed`] between two
    /// whole messages, [`Error::Cut`] where part of one came.
    fn closed(&self) -> Error {
        if self.incoming.is_empty() {
            Error::Closed
        } else {
            Error::Cut
        }
    }

    /// `bytes` written whole before `deadline`, `fds` beside the first.
    /// Part of them written and the rest not in time breaks the stream.
    pub(crate) fn write(
        &mut self,
        bytes: &[u8],
        fds: &[BorrowedFd<'_>],
        deadline: Deadline,
    ) -> Result<(), Error> {
        let mut sent = 0;
        let mut fds = fds;
        while sent < bytes.len() {
            match retry_on_intr(|| {
                atomos_syscall::net::sendmsg(
                    &self.socket,
                    &bytes[sent..],
                    fds,
                    SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
                )
            }) {
                Ok(count) => {
                    sent += count;
                    fds = &[];
                }
                Err(Errno::AGAIN) => {
                    if !ready(&self.socket, PollFlags::OUT, deadline)? {
                        self.broken = sent > 0;
                        return Err(Error::TimedOut(deadline.within));
                    }
                }
                Err(error) if peer_closed(error) => return Err(Error::Closed),
                Err(error) => return Err(Error::Socket(error)),
            }
        }
        Ok(())
    }
}

/// Whether `error` says the peer closed the connection. A peer that
/// closes its end with bytes it had not read -- in flight to it, or come
/// and unread -- resets the stream: the next read here fails with
/// `ECONNRESET` rather than reading the end of file. A write after the
/// peer closed fails with `EPIPE`. Either way the peer went away and the
/// socket is as gone as at the end of file; which of the three is said
/// depends only on how far the peer had read when it went, which is the
/// peer's timing, not a different end. A session's bus that ends while a
/// program writes to it, or with the program's last message unread, has
/// ended all the same.
fn peer_closed(error: Errno) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
    )
}

impl AsFd for Connection {
    /// The socket: readable when the bus sent something.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.wire.socket.as_fd()
    }
}

#[cfg(feature = "event-loop")]
impl crate::waiting::Watched for Connection {
    /// The socket: readable when the bus sent more; held while a message
    /// is here already ([`Connection::pending`]).
    fn watch(&self) -> crate::waiting::Watch<'_> {
        self.wire.watch()
    }
}

impl From<Connection> for OwnedFd {
    /// The connection's socket, what came on it and was not yet taken let
    /// go: for a program that ends the connection at once, its socket shut
    /// both ways whoever else holds a copy of it.
    fn from(connection: Connection) -> Self {
        connection.wire.socket
    }
}

/// A call of the bus's own method `member` with `body`.
fn driver(member: &str, body: Vec<Value>) -> Result<Message, Error> {
    Message::method_call(BUS_PATH, member)
        .and_then(|call| call.with_interface(BUS))
        .and_then(|call| call.with_destination(BUS.word()))
        .and_then(|call| call.with_body(body))
        .map_err(Error::Message)
}

/// The moment a wait ends, and how long it was given.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Deadline {
    at: Instant,
    within: Duration,
}

impl Deadline {
    /// The moment `within` from now, or a century from now where that
    /// is further than a clock counts.
    pub(crate) fn after(within: Duration) -> Self {
        let now = Instant::now();
        Self {
            at: now.checked_add(within).unwrap_or_else(|| now + CENTURY),
            within,
        }
    }

    /// What is left of it.
    fn left(self) -> Duration {
        self.at.saturating_duration_since(Instant::now())
    }
}

/// Whether `socket` became ready for `flags` before `deadline`.
fn ready(socket: &OwnedFd, flags: PollFlags, deadline: Deadline) -> Result<bool, Error> {
    let timeout = Timespec::from(deadline.left());
    // poll(2) fails only for arguments this makes right -- one descriptor
    // that is open, a timeout of its own -- or the kernel's memory.
    Ok(atomos_syscall::event::poll(&mut [PollFd::new(socket, flags)], Some(&timeout))? > 0)
}

/// A socket connected to the first of `address`'s addresses that takes
/// it, not blocking, before `deadline`: each tried in order, one of a
/// transport this does not speak passed over. What the last one failed
/// with, where none did.
pub(crate) fn connected(address: &str, deadline: Deadline) -> Result<OwnedFd, Error> {
    reached(address, |place| {
        unix(place)
            .and_then(|unix| connect(&unix, deadline))
            .map_err(|why| unreached(address, why))
    })
}

/// A socket `tried` connected to the place of the first of `address`'s
/// addresses it connects, each tried in order, one of a transport this
/// does not speak passed over. What the last one failed with, where none
/// did.
fn reached(
    address: &str,
    mut tried: impl FnMut(&Place) -> Result<OwnedFd, Error>,
) -> Result<OwnedFd, Error> {
    let mut last = Error::Address(address::Error::Empty);
    for one in address::read(address).map_err(Error::Address)? {
        let connected = one
            .place()
            .map_err(Error::Address)
            .and_then(|place| tried(&place));
        match connected {
            Ok(socket) => return Ok(socket),
            Err(error) => last = error,
        }
    }
    Err(last)
}

/// The socket address of `place`.
fn unix(place: &Place) -> Result<SocketAddrUnix, Errno> {
    match place {
        Place::Path(path) => SocketAddrUnix::new(path),
        Place::Abstract(name) => SocketAddrUnix::new_abstract_name(name),
    }
}

/// That `address` could not be connected to, as the kernel said `why`.
fn unreached(address: &str, why: Errno) -> Error {
    Error::Connect {
        address: address.to_owned(),
        source: why.into(),
    }
}

/// Why a socket that was waited for was not connected: by the try, or by
/// the watch.
enum Unconnected {
    /// The try failed otherwise than as a socket that does not listen yet.
    Tried(Errno),
    /// The path could not be watched.
    Unwatched(PathBuf, Errno),
}

impl Unconnected {
    /// The error it is, for `address`.
    fn of(self, address: &str) -> Error {
        match self {
            Self::Tried(why) => unreached(address, why),
            Self::Unwatched(path, why) => Error::Unwatched {
                path,
                source: why.into(),
            },
        }
    }
}

/// A socket connected to the socket at `path` once it listens: watched,
/// then tried, each round, `within` bounding each try; where it does not
/// listen yet, `waiting` is told why and the watch waited on, with no
/// bound.
fn connected_when_listening(
    path: &Path,
    within: Duration,
    waiting: &mut dyn FnMut(Errno),
) -> Result<OwnedFd, Unconnected> {
    let unix = SocketAddrUnix::new(path).map_err(Unconnected::Tried)?;
    loop {
        // The watch before the try: whatever makes the socket listen after
        // the try's answer is told.
        let watch = listening::watched(path);
        match connect(&unix, Deadline::after(within)) {
            Err(why) if listening::not_listening(why) => {
                let watch = watch.map_err(|why| Unconnected::Unwatched(path.to_owned(), why))?;
                waiting(why);
                listening::told(&watch)
                    .map_err(|why| Unconnected::Unwatched(path.to_owned(), why))?;
            }
            tried => return tried.map_err(Unconnected::Tried),
        }
    }
}

/// A socket connected to `unix` before `deadline`, then made not to
/// block: while the listener's queue of connections is full, the connect
/// waits in `connect(2)` until an `accept(2)` makes room, or the deadline
/// passes ([`Errno::TIMEDOUT`]) -- atomos-syscall's one bounded connect,
/// whose socket carries no timeout once connected (decision 0136 point 2
/// as amended 2026-12-30). A socket nothing listens on is refused at once
/// (`ENOENT`, `ECONNREFUSED`), which [`connected_when_listening`] waits
/// out by its watch.
fn connect(unix: &SocketAddrUnix, deadline: Deadline) -> Result<OwnedFd, Errno> {
    let socket = OwnedFd::from(connect_unix_stream_within(unix, deadline.left())?);
    atomos_syscall::fs::fcntl_setfl(&socket, OFlags::NONBLOCK)?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::{Duration, Instant};

    use atomos_syscall::fs::OFlags;
    use atomos_syscall::net::SocketAddrUnix;
    use atomos_syscall::net::sockopt::{Timeout, socket_timeout};
    use atomos_syscall_process::Errno;

    use super::{Credentials, Deadline, Error, NAME_HAS_NO_OWNER, Wire, connect, peer_closed};
    use crate::listening;
    use crate::message::Message;
    use crate::signature::Type;
    use crate::value::{Array, Value};

    /// A wire on one end of a stream, and the peer's end.
    fn wire_and_peer() -> (Wire, UnixStream) {
        let (here, peer) = UnixStream::pair().expect("a pair of sockets");
        here.set_nonblocking(true).expect("not blocking");
        (Wire::of(OwnedFd::from(here)), peer)
    }

    /// A wait an answer is given.
    fn soon() -> Deadline {
        Deadline::after(atomos_testkit::timeout::Timeout::Answer.duration())
    }

    /// State transition, oracle unix(7): the socket a connect hands the
    /// wire is connected, does not block and carries no send timeout; a
    /// socket nothing listens on is refused at once, by its name not there
    /// (`ENOENT`) or by its file with no listener behind it
    /// (`ECONNREFUSED`) -- each what [`super::connected_when_listening`]
    /// waits out by its watch, as a bus that is not up yet -- and a full
    /// queue is neither.
    #[test]
    fn a_connect_hands_the_wire_a_socket_that_does_not_block_and_says_what_does_not_listen() {
        // In a shallow directory, for the length of the socket's path
        // (§5d rule 31).
        let directory =
            atomos_testkit::shallow::directory("dbus-connect").expect("a directory of its own");
        let path = directory.path().join("bus");
        let unix = SocketAddrUnix::new(&path).expect("a socket's path");
        assert_eq!(connect(&unix, soon()).map(drop), Err(Errno::NOENT));
        let listener = UnixListener::bind(&path).expect("listening");
        let socket = connect(&unix, soon()).expect("connected");
        assert!(
            atomos_syscall::fs::fcntl_getfl(&socket)
                .expect("its flags")
                .contains(OFlags::NONBLOCK),
            "the wire's socket does not block"
        );
        assert_eq!(socket_timeout(&socket, Timeout::Send), Ok(None));
        drop(listener);
        assert_eq!(connect(&unix, soon()).map(drop), Err(Errno::CONNREFUSED));
        assert!(listening::not_listening(Errno::NOENT));
        assert!(listening::not_listening(Errno::CONNREFUSED));
        assert!(!listening::not_listening(Errno::TIMEDOUT));
    }

    /// Boundary value, oracle unix(7) and the module's promise that the
    /// one unbounded wait is for a socket to listen: a listener whose
    /// queue stays full listens, so a program that waits for its bus is not
    /// told to wait for it, and its try ends at its bound, timed out.
    #[test]
    fn a_bus_whose_queue_stays_full_is_no_bus_waited_for_and_times_out() {
        // In a shallow directory, for the length of the socket's path
        // (§5d rule 31).
        let directory =
            atomos_testkit::shallow::directory("dbus-full").expect("a directory of its own");
        let path = directory.path().join("bus");
        let (_listener, _queued) = atomos_testkit_network::listening::full(&path);
        let within = Duration::from_millis(30);
        let mut told = Vec::new();
        let began = Instant::now();
        let tried = super::connected_when_listening(&path, within, &mut |why| told.push(why));
        assert!(
            matches!(tried, Err(super::Unconnected::Tried(Errno::TIMEDOUT))),
            "timed out"
        );
        assert!(began.elapsed() >= within, "{:?}", began.elapsed());
        assert!(told.is_empty(), "{told:?}");
    }

    #[cfg(feature = "harness")]
    #[test]
    fn the_harness_s_greeting_of_a_bus_that_closed_is_an_end() {
        let (here, peer) = UnixStream::pair().expect("a pair of sockets");
        here.set_nonblocking(true).expect("not blocking");
        drop(peer);
        let greeted = super::Connection::greeted_on(
            OwnedFd::from(here),
            atomos_testkit::timeout::Timeout::Answer.duration(),
        );
        assert!(matches!(greeted, Err(Error::Closed)), "{greeted:?}");
    }

    #[test]
    fn a_peer_that_closed_with_nothing_unread_is_an_end() {
        let (mut wire, peer) = wire_and_peer();
        drop(peer);
        assert!(matches!(wire.fill(soon()), Err(Error::Closed)));
    }

    #[test]
    fn a_peer_that_closed_with_bytes_unread_is_an_end_and_not_a_failure() {
        let (mut wire, peer) = wire_and_peer();
        // Sent and never read: the peer's close resets the stream.
        wire.write(b"unread", &[], soon()).expect("written");
        drop(peer);
        let ended = wire.fill(soon());
        assert!(matches!(ended, Err(Error::Closed)), "{ended:?}");
    }

    #[test]
    fn a_write_to_a_peer_that_closed_is_an_end_and_not_a_failure() {
        let (mut wire, peer) = wire_and_peer();
        drop(peer);
        // The end read first: a fork of another thread may hold a copy of
        // the peer's descriptor for a moment (§5d rule 42).
        assert!(matches!(wire.fill(soon()), Err(Error::Closed)));
        let ended = wire.write(b"late", &[], soon());
        assert!(matches!(ended, Err(Error::Closed)), "{ended:?}");
    }

    #[test]
    fn what_the_peer_wrote_before_it_reset_the_stream_is_read_before_the_end() {
        let (mut wire, mut peer) = wire_and_peer();
        wire.write(b"unread", &[], soon()).expect("written");
        peer.write_all(b"last").expect("written");
        drop(peer);
        assert!(wire.fill(soon()).expect("read"));
        assert_eq!(wire.incoming, b"last");
        // Part of a message, the rest never to come: cut, not ended.
        let ended = wire.fill(soon());
        assert!(matches!(ended, Err(Error::Cut)), "{ended:?}");
    }

    #[test]
    fn a_peer_that_closed_within_a_message_cut_it() {
        let (mut wire, mut peer) = wire_and_peer();
        peer.write_all(b"part").expect("written");
        drop(peer);
        assert!(wire.fill(soon()).expect("read"));
        let ended = wire.fill(soon());
        assert!(matches!(ended, Err(Error::Cut)), "{ended:?}");
    }

    #[test]
    fn a_descriptor_that_is_no_socket_fails_as_the_socket_s_error() {
        // Neither the peer's close nor a wait: what the kernel answered,
        // reading and writing alike.
        let file = std::fs::File::open("/dev/null").expect("/dev/null");
        let mut wire = Wire::of(OwnedFd::from(file));
        let read = wire.fill(soon());
        assert!(
            matches!(read, Err(Error::Socket(Errno::NOTSOCK))),
            "{read:?}"
        );
        let written = wire.write(b"x", &[], soon());
        assert!(
            matches!(written, Err(Error::Socket(Errno::NOTSOCK))),
            "{written:?}"
        );
    }

    /// The question of who `:1.7` is, as a bus reads it: with its serial.
    fn question() -> Message {
        Credentials::asked(":1.7")
            .and_then(|call| Ok(call.encode(std::num::NonZeroU32::MIN)?))
            .and_then(|bytes| Ok(Message::read(&bytes)?))
            .expect("a question")
    }

    /// The bus's answer to [`question`], of `entries`, carrying `fds`.
    fn answer(entries: Vec<(&str, Value)>, fds: Vec<OwnedFd>) -> Message {
        let dictionary = Array::dictionary(
            Type::String,
            Type::Variant,
            entries
                .into_iter()
                .map(|(key, value)| (key.into(), Value::Variant(Box::new(value))))
                .collect(),
        )
        .expect("a{sv}");
        Message::method_return(&question())
            .and_then(|answer| answer.with_body(vec![Value::Array(dictionary)]))
            .expect("an answer")
            .with_fds(fds)
    }

    /// A pidfd of this process.
    fn own() -> OwnedFd {
        let pid = atomos_syscall::process::getpid().expect("ours");
        atomos_syscall::process::pidfd_open(pid, atomos_syscall::process::PidfdFlags::empty())
            .expect("a pidfd")
    }

    /// The process a descriptor's information names: `Pid:`.
    fn pid_of(descriptor: &OwnedFd) -> Option<String> {
        let information = std::fs::read_to_string(format!(
            "/proc/self/fdinfo/{}",
            std::os::fd::AsRawFd::as_raw_fd(descriptor)
        ))
        .ok()?;
        information
            .lines()
            .find_map(|line| line.strip_prefix("Pid:\t"))
            .map(ToOwned::to_owned)
    }

    /// Verifies: R22.35. Technique: example. Oracle: specification -- the
    /// D-Bus Specification's `GetConnectionCredentials`: `UnixUserID` a
    /// `u`, `ProcessFD` the index of a descriptor the answer carries.
    #[test]
    fn the_answer_names_the_user_and_the_process_by_the_descriptor_at_its_index() {
        let null = || OwnedFd::from(std::fs::File::open("/dev/null").expect("/dev/null"));
        let told = Credentials::told(answer(
            vec![
                ("UnixUserID", Value::Uint32(1000)),
                ("ProcessFD", Value::UnixFd(1)),
                ("ProcessID", Value::Uint32(7)),
            ],
            vec![null(), own()],
        ))
        .expect("told");
        assert_eq!(told.uid, 1000);
        assert_eq!(pid_of(&told.process), Some(std::process::id().to_string()));
    }

    /// Verifies: R22.35. Technique: partition. Oracle: specification --
    /// decision 0216: a connection is judged by its pidfd, and a bus that
    /// hands none is refused, never trusted by a number.
    #[test]
    fn an_answer_without_a_pidfd_or_a_user_or_of_another_shape_names_nobody() {
        let no_pidfd = Credentials::told(answer(
            vec![
                ("UnixUserID", Value::Uint32(1000)),
                ("ProcessID", Value::Uint32(7)),
            ],
            Vec::new(),
        ));
        assert!(matches!(no_pidfd, Err(Error::NoProcessFd)), "{no_pidfd:?}");
        for unexpected in [
            answer(vec![("ProcessFD", Value::UnixFd(0))], vec![own()]),
            answer(
                vec![
                    ("UnixUserID", Value::from("1000")),
                    ("ProcessFD", Value::UnixFd(0)),
                ],
                vec![own()],
            ),
            answer(
                vec![
                    ("UnixUserID", Value::Uint32(1000)),
                    ("ProcessFD", Value::UnixFd(1)),
                ],
                vec![own()],
            ),
            Message::method_return(&question())
                .and_then(|answer| answer.with_body(vec![Value::Uint32(1000)]))
                .expect("an answer"),
            Message::method_return(&question()).expect("an answer"),
        ] {
            let told = Credentials::told(unexpected);
            assert!(
                matches!(
                    told,
                    Err(Error::Unexpected {
                        method: "GetConnectionCredentials"
                    })
                ),
                "{told:?}"
            );
        }
    }

    /// Verifies: R22.35. Technique: example. Oracle: specification -- the
    /// D-Bus Specification: the bus answers a name nobody holds with
    /// `org.freedesktop.DBus.Error.NameHasNoOwner`.
    #[test]
    fn an_error_answered_is_said_with_its_name() {
        let refused = Message::error(&question(), NAME_HAS_NO_OWNER, "no :1.7").expect("an error");
        let told = Credentials::told(refused);
        assert!(
            matches!(&told, Err(Error::Refused { name, text }) if name == NAME_HAS_NO_OWNER.word() && text == "no :1.7"),
            "{told:?}"
        );
    }

    #[test]
    fn only_a_reset_and_a_broken_pipe_are_the_peer_s_close() {
        for other in [Errno::IO, Errno::AGAIN, Errno::BADF, Errno::NOBUFS] {
            assert!(!peer_closed(other), "{other:?}");
        }
    }
}
