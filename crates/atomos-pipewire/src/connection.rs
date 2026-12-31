// SPDX-License-Identifier: Apache-2.0

//! A synchronous connection to PipeWire's daemon, on the caller's thread,
//! with no executor and no thread of its own: connected to a socket of the
//! daemon's, greeted (`Core::Hello`), its client's properties set, its
//! registry bound and read whole before [`Connection::open`] returns, and
//! from then on the events the daemon sends, read as they come.
//!
//! **Every wait is bounded.** Each call takes how long it may wait.
//! Connecting waits in `connect(2)` itself while the daemon's queue of
//! connections is full, by atomos-syscall's one bounded connect
//! (`atomos_syscall::net::sockopt::connect_unix_stream_within`): bounded by
//! `SO_SNDTIMEO`, which is taken off once connected (decision 0136 point
//! 2 as amended 2026-12-30). From then on the socket does not block, and
//! is waited on with `poll(2)` for what remains -- made again with what is
//! left where a signal interrupts it -- so no socket timeout is left set
//! and none is restarted wrongly. A call that needs the daemon's answer -- the registry read, a
//! permission set, permissions read back, an object made or destroyed, a
//! parameter enumerated or set, a command, a metadata key -- ends it with
//! a `Core::Sync`
//! and waits for its `Done`: everything before it is done then, and
//! whatever the daemon refused of it has been said.
//!
//! **Or none waited for at all.** A program whose own loop must never be
//! held -- a session's settings service on its `poll(2)`, a window on its
//! main loop -- starts the connection without waiting
//! ([`Connection::start`]) and posts its calls ([`Connection::post_bind`],
//! [`Connection::post_enum_params`], [`Connection::post_set_param`],
//! [`Connection::post_set_metadata`], [`Connection::post_sync`]): each is
//! written as far as the socket takes it, the rest queued
//! ([`Connection::wants_write`], [`Connection::flush`]), and what the daemon
//! answers comes as events through [`Connection::receive`] with no time to
//! wait -- a posted sync's `Done` among them, which says that everything
//! posted before it is done. The queue is bounded ([`MOST_QUEUED`]): a
//! daemon that reads nothing while that much waits is said
//! ([`Error::Backlog`]), not followed without end.
//!
//! **Nothing that arrives is lost unsaid.** What the daemon sends while a
//! call waits -- a global added or removed, an object's information -- is
//! taken into the registry's view and kept, in order, for
//! [`Connection::receive`], which hands it on before it reads more. The
//! daemon's `Ping` is answered at once, wherever it is read.
//!
//! **A reused id is refused.** The daemon may give a global's id to
//! another once it is gone. The connection tells the daemon the registry's
//! generation it has read up to (the message footer's) -- the registry's
//! as [`Connection::registry`] holds it, which may be ahead of what
//! [`Connection::receive`] has handed on -- so that a permission set on an
//! id the daemon gave another global since is refused by the daemon
//! rather than set on the wrong object. A proxy's id is reused likewise,
//! once the daemon gave it back: each proxy the connection binds is told
//! from every other it bound by a serial its handle carries, and a call
//! through a handle whose proxy is gone ends as [`Error::Gone`], sending
//! nothing.
//!
//! **The daemon is trusted to keep its protocol.** A message that breaks
//! its framing ends the connection, and so does an event of the core, the
//! registry, a client or a factory not of its shape: the daemon writes
//! those itself, and one that does not keep the protocol is not one to
//! trust with the next. A node's, a link's, a port's, a device's or a
//! metadata object's events, and the calls of a device this client
//! exports, carry what other clients chose -- a link's format, a
//! parameter, any POD SPA's own reader takes, a key's value --
//! so one of those this does not read is handed on as
//! [`Event::Unreadable`], and the connection goes on: another client
//! cannot end it. What clients chose as text -- a property's bytes, which
//! need be no UTF-8 -- is carried as it came.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::OFlags;
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::net::sockopt::connect_unix_stream_within;
use atomos_syscall::net::{
    AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketType, Waiting,
};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::client_device::{self, SpaDeviceEvent, SpaDeviceInfo, SpaDeviceMethod};
use crate::message::{self, Footer, Header, Message};
use crate::permissions::{Held, Permission};
use crate::pod::{Text, Value};
use crate::properties::Properties;
use crate::protocol::{
    self, ClientInfo, ClientMethod, CoreInfo, CoreMethod, Event, Interface, MetadataMethod,
    ObjectMethod, Param, Refusal,
};
use crate::registry::Registry;

/// The name of the daemon's socket for its clients, in its runtime
/// directory (`PIPEWIRE_RUNTIME_DIR`).
pub const SOCKET: &str = "pipewire-0";

/// How much is read from the socket at once: the daemon's own buffer's
/// size (`MAX_BUFFER_SIZE`, `connection.c`).
const CHUNK: usize = 32 * 1024;

/// The most descriptors that may wait for the message that takes them.
/// The daemon sends a descriptor only with memory it maps for a client's
/// own nodes (`Core::AddMem`), which this client makes none of, and at
/// most 28 beside one write (`MAX_FDS_MSG`, `connection.c`); more than
/// this waiting is a daemon that lost count, and is not let fill the
/// process's table of descriptors.
pub const MOST_DESCRIPTORS: usize = 64;

/// The most messages [`Connection::receive`] reads past its deadline in
/// one call, of those the connection answers or passes over itself.
pub const MOST_PAST: usize = 64;

/// The most bytes of posted calls that may wait for the socket to take
/// them: a mebibyte, some thousands of the calls a program posts, so that
/// only a daemon that stopped reading fills it.
pub const MOST_QUEUED: usize = 1024 * 1024;

/// How many entries of a client's permissions one `GetPermissions` asks
/// for: the daemon's client library reads at most 4,096 from one event
/// (`MAX_PERMISSIONS`), and the reply is asked for again from the next
/// index until one comes back short.
const PERMISSIONS_AT_ONCE: u32 = 1024;

/// The furthest a wait is waited, where it is given longer than a clock
/// counts.
const CENTURY: Duration = Duration::from_hours(100 * 365 * 24);

/// The id of the registry's proxy: the first after the core's and the
/// client's own.
const REGISTRY: u32 = 2;

/// The global of a proxy the daemon has not said yet (`SPA_ID_INVALID`):
/// an object made, until its `Core::BoundId`.
const UNBOUND: u32 = u32::MAX;

/// The bit SPA sets in a sequence that an asynchronous answer names
/// (`SPA_RESULT_RETURN_ASYNC`), as PipeWire's own client marks the
/// sequence of an `EnumParams`.
const ASYNC: u32 = 0x4000_0000;

/// Why the connection could not be opened, or failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A socket's name that is no one name in its directory, or longer
    /// than an address holds.
    #[error("{0:?} is no name of a socket in a directory")]
    Name(String),
    /// The socket could not be connected to.
    #[error("the daemon's socket could not be connected to")]
    Connect(#[source] Errno),
    /// The socket failed.
    #[error("the daemon's socket failed")]
    Socket(#[from] Errno),
    /// A message that breaks the protocol's layout, received or to be
    /// sent.
    #[error("a message broke the protocol's layout")]
    Message(#[from] message::Error),
    /// An event not of its interface's shape.
    #[error("the daemon sent an event that breaks the protocol")]
    Event(#[from] protocol::Error),
    /// Descriptors the daemon's messages said and did not send, or more
    /// sent than any message took.
    #[error("the daemon's messages and the descriptors sent with them do not agree")]
    Descriptors,
    /// The daemon closed the connection: its end of file read, or the
    /// reset or the broken pipe a peer that went away leaves.
    #[error("the daemon closed the connection")]
    Closed,
    /// What was waited for did not come in time.
    #[error("the daemon did not answer within {0:?}")]
    TimedOut(Duration),
    /// The daemon refused a message.
    #[error("the daemon refused it: {refusal}")]
    Refused {
        /// What it said.
        refusal: Refusal,
    },
    /// No global of this id is seen by the client.
    #[error("the client sees no global {0}")]
    Unseen(u32),
    /// A global of another interface than the one asked for.
    #[error("global {global} is no {interface}")]
    Interface {
        /// The global.
        global: u32,
        /// The interface asked for, its word.
        interface: &'static str,
    },
    /// The stream lost its framing before -- half a message written, a
    /// frame that could not be read -- and the connection is used no more.
    #[error("the connection lost the framing of its stream before, and is used no more")]
    Broken,
    /// The daemon made the object asked for and said no global of it: a
    /// factory that binds what it makes to no global.
    #[error("the factory {factory} made an object of no global")]
    Unbound {
        /// The factory's name.
        factory: Text,
    },
    /// An object of an interface no factory makes -- the core, the
    /// registry, a client -- asked for: refused before anything is sent.
    #[error("no factory makes an object of the interface {interface}")]
    Unmade {
        /// The interface's name.
        interface: &'static str,
    },
    /// The object the daemon made went, and its id was given back, before
    /// the call that made it was done.
    #[error("the object the factory {factory} made went before it was bound")]
    Withdrawn {
        /// The factory's name.
        factory: Text,
    },
    /// More posted calls wait for the socket than [`MOST_QUEUED`]: a daemon
    /// that reads nothing. Nothing of the call was queued.
    #[error("the daemon has read nothing of the {0} bytes waiting for it")]
    Backlog(usize),
    /// The proxy the call was made through is gone: let go of, or its
    /// object gone and its id given back by the daemon -- and perhaps
    /// given out again since, to another proxy, which the call is not
    /// made on.
    #[error("the proxy of global {global} is gone")]
    Gone {
        /// The global the proxy was bound to.
        global: u32,
    },
}

/// A proxy of a client object this connection bound: what its permissions
/// are set and read through.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct ClientProxy {
    /// The proxy's id.
    id: u32,
    /// The client's global.
    global: u32,
    /// Which of the proxies the connection bound it is.
    serial: u64,
}

impl ClientProxy {
    /// The client's global.
    #[must_use]
    pub const fn global(&self) -> u32 {
        self.global
    }
}

/// A proxy this connection bound or made of a node, a link, a port, a
/// device, a factory or a metadata object, whose information events then
/// come and through which its methods are called.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct Proxy {
    /// The proxy's id.
    id: u32,
    /// The object's global.
    global: u32,
    /// Which of the proxies the connection bound it is.
    serial: u64,
    /// The object's interface.
    interface: Interface,
}

impl Proxy {
    /// The object's global.
    #[must_use]
    pub const fn global(&self) -> u32 {
        self.global
    }

    /// The object's interface.
    #[must_use]
    pub const fn interface(&self) -> Interface {
        self.interface
    }
}

/// A device this connection exports ([`Connection::export_device`]): what
/// its events are written through ([`Connection::emit`]).
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct Exported {
    /// The proxy's id.
    id: u32,
    /// The global the daemon shows the device as.
    global: u32,
    /// Which of the proxies the connection bound it is.
    serial: u64,
}

impl Exported {
    /// The global the daemon shows the device as, which its calls
    /// ([`Event::DeviceCall`]) name.
    #[must_use]
    pub const fn global(&self) -> u32 {
        self.global
    }
}

/// The interfaces whose globals [`Connection::bind_object`] binds.
const OBJECTS: [Interface; 6] = [
    Interface::Node,
    Interface::Link,
    Interface::Port,
    Interface::Device,
    Interface::Factory,
    Interface::Metadata,
];

/// A connection to the daemon.
#[derive(Debug)]
pub struct Connection {
    /// The socket, not blocking.
    socket: OwnedFd,
    /// What came on it and is no whole message yet.
    incoming: Vec<u8>,
    /// The descriptors that came and no message has taken yet.
    descriptors: VecDeque<OwnedFd>,
    /// What a read is made into, made once.
    chunk: Vec<u8>,
    /// Whether the stream lost its framing.
    broken: bool,
    /// The sequence number of the next message sent.
    sequence: u32,
    /// The sequence of the next `Sync`.
    syncs: i32,
    /// Each bound proxy's interface, global and serial.
    proxies: BTreeMap<u32, (Interface, u32, u64)>,
    /// How many proxies were bound: the serial of the last.
    bound: u64,
    /// The proxies let go of, whose ids the daemon has not given back.
    released: BTreeSet<u32>,
    /// The registry's view.
    registry: Registry,
    /// What the daemon said of itself.
    core: Option<CoreInfo>,
    /// The global of this connection's own client.
    client: Option<u32>,
    /// The registry's generation read up to.
    generation: u64,
    /// The generation the daemon was last told.
    told: u64,
    /// What came and was not yet handed on.
    pending: VecDeque<Event>,
    /// What posted calls wrote that the socket has not taken yet.
    queued: Vec<u8>,
    /// The sequences of the posted syncs whose `Done` has not come.
    posted: BTreeSet<i32>,
}

impl Connection {
    /// A connection to the daemon's socket `name` in the directory
    /// `directory` holds open -- reached through it (`/proc/self/fd/N`),
    /// so that the directory's path is never too long for an address --
    /// greeted, its client given `properties`, and its registry read whole,
    /// within `within`.
    ///
    /// A daemon that leaves its client on this socket without permissions
    /// until another grants it answers none of that until it is granted,
    /// and the wait is as long as `within`.
    ///
    /// # Errors
    ///
    /// [`Error`] for what failed first.
    pub fn open(
        directory: BorrowedFd<'_>,
        name: &str,
        properties: &Properties,
        within: Duration,
    ) -> Result<Self, Error> {
        let deadline = Deadline::after(within);
        let address = address(directory, name)?;
        let socket = connected(&address, deadline).map_err(Error::Connect)?;
        Self::greeted(socket, properties, deadline)
    }

    /// A connection on `socket` -- a stream socket connected to the daemon,
    /// or to what stands in for it, and set not to block -- greeted as
    /// [`Connection::open`] greets the one it connects, within `within`:
    /// the fuzz targets' way in (`harness`, CONTRIBUTING §7), which
    /// hands the daemon's side a socket pair's other end instead of a
    /// socket in a directory.
    ///
    /// # Errors
    ///
    /// [`Error`] for what failed first.
    #[cfg(any(test, feature = "harness"))]
    pub fn greeted_on(
        socket: OwnedFd,
        properties: &Properties,
        within: Duration,
    ) -> Result<Self, Error> {
        Self::greeted(socket, properties, Deadline::after(within))
    }

    /// A connection on `socket`, connected and not blocking, greeted, its
    /// client given `properties` and its registry read whole, by
    /// `deadline`.
    fn greeted(
        socket: OwnedFd,
        properties: &Properties,
        deadline: Deadline,
    ) -> Result<Self, Error> {
        let mut connection = Self::of(socket);
        connection.send_core(&CoreMethod::Hello, deadline)?;
        connection.send_client(
            protocol::CLIENT,
            &ClientMethod::UpdateProperties(properties.clone()),
            deadline,
        )?;
        connection.send_core(&CoreMethod::GetRegistry { new_id: REGISTRY }, deadline)?;
        connection.synchronised(deadline, None)?;
        Ok(connection)
    }

    /// A connection to the daemon's socket `name` in the directory
    /// `directory` holds open, as [`Connection::open`] makes one, but
    /// waited for in nothing: the greeting, `properties` and the request
    /// for the registry posted, and a sync after them, whose sequence is
    /// given back -- its `Done`, received as [`Event::Done`], says that
    /// the registry is read whole.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] for a name that is none, [`Error::Connect`] where
    /// the socket is not there, refuses, or has its queue of connections
    /// full (`EAGAIN`, not waited out), and what failed otherwise.
    pub fn start(
        directory: BorrowedFd<'_>,
        name: &str,
        properties: &Properties,
    ) -> Result<(Self, i32), Error> {
        let address = address(directory, name)?;
        let socket = connected_now(&address).map_err(Error::Connect)?;
        let mut connection = Self::of(socket);
        connection.post_core(&CoreMethod::Hello)?;
        let sequence = connection.next_sequence();
        connection.post(
            ClientMethod::UpdateProperties(properties.clone()).message(protocol::CLIENT, sequence),
        )?;
        connection.post_core(&CoreMethod::GetRegistry { new_id: REGISTRY })?;
        let synced = connection.post_sync()?;
        Ok((connection, synced))
    }

    /// A connection on `socket`, connected and not blocking, before
    /// anything was sent or came on it.
    fn of(socket: OwnedFd) -> Self {
        Self {
            socket,
            incoming: Vec::new(),
            descriptors: VecDeque::new(),
            chunk: vec![0; CHUNK],
            broken: false,
            sequence: 0,
            syncs: 0,
            proxies: BTreeMap::from([
                (protocol::CORE, (Interface::Core, protocol::CORE, 0)),
                (protocol::CLIENT, (Interface::Client, 0, 0)),
                (REGISTRY, (Interface::Registry, 0, 0)),
            ]),
            bound: 0,
            released: BTreeSet::new(),
            registry: Registry::default(),
            core: None,
            client: None,
            generation: 0,
            told: 0,
            pending: VecDeque::new(),
            queued: Vec::new(),
            posted: BTreeSet::new(),
        }
    }

    /// What the daemon said of itself, once it did.
    #[must_use]
    pub const fn core(&self) -> Option<&CoreInfo> {
        self.core.as_ref()
    }

    /// The global of this connection's own client, once the daemon said it.
    #[must_use]
    pub const fn client(&self) -> Option<u32> {
        self.client
    }

    /// The globals this connection's client sees, as the daemon has told
    /// it so far.
    #[must_use]
    pub const fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Whether what came is waiting to be handed on, so that a program
    /// waiting on the connection's descriptor asks [`Connection::receive`]
    /// before it waits again. What a call took in is kept until it is
    /// received: a program that never receives keeps all of it.
    #[must_use]
    pub fn pending(&self) -> bool {
        !self.pending.is_empty() || self.framed_waiting()
    }

    /// Whether a whole message came and waits to be read: the socket no
    /// longer says so once its bytes were taken in.
    fn framed_waiting(&self) -> bool {
        !self.broken
            && Header::of(&self.incoming)
                .is_some_and(|header| self.incoming.len() >= header.length())
    }

    /// Everything sent before done by the daemon, within `within`: what it
    /// sent before taken in and kept.
    ///
    /// # Errors
    ///
    /// [`Error`] for what failed first.
    pub fn roundtrip(&mut self, within: Duration) -> Result<(), Error> {
        self.synchronised(Deadline::after(within), None)
    }

    /// The next event the daemon sent that the connection does not answer
    /// itself -- a global added or removed, an object's information, a
    /// refusal no call waited for -- within `within`, or none where none
    /// came in that time.
    ///
    /// # Errors
    ///
    /// [`Error`] for what failed.
    pub fn receive(&mut self, within: Duration) -> Result<Option<Event>, Error> {
        let deadline = Deadline::after(within);
        // Past the deadline, what the connection answers or passes over
        // itself is read [`MOST_PAST`] messages at most: a daemon that
        // never stops sending them holds the caller no longer than that,
        // and the rest waits, as `pending` or the socket says.
        let mut past = 0;
        loop {
            if let Some(event) = self.pending.pop_front() {
                return Ok(Some(event));
            }
            if deadline.passed() {
                if past >= MOST_PAST {
                    return Ok(None);
                }
                past += 1;
            }
            match self.next_once(deadline)? {
                Some((_, event)) => self.keep(event),
                None if deadline.passed() && !self.framed_waiting() => return Ok(None),
                None => {}
            }
        }
    }

    /// The client of the global `global` bound, so that its permissions can
    /// be set and read, within `within`.
    ///
    /// # Errors
    ///
    /// [`Error::Unseen`] for a global the client does not see,
    /// [`Error::Interface`] for one that is no client, [`Error::Refused`]
    /// where the daemon refused it -- the global gone meanwhile --, and
    /// [`Error::Gone`] where the proxy went before the bind was done.
    pub fn bind_client(&mut self, global: u32, within: Duration) -> Result<ClientProxy, Error> {
        let (id, serial) = self.bind(global, Interface::Client, Deadline::after(within))?;
        Ok(ClientProxy { id, global, serial })
    }

    /// The node, link, port, device, factory or metadata object of the
    /// global `global` bound, so that its information comes and its
    /// methods can be called, within `within`.
    ///
    /// # Errors
    ///
    /// [`Error::Unseen`] for a global the client does not see,
    /// [`Error::Interface`] for one of no such interface, [`Error::Refused`]
    /// where the daemon refused it, and [`Error::Gone`] where the proxy
    /// went before the bind was done.
    pub fn bind_object(&mut self, global: u32, within: Duration) -> Result<Proxy, Error> {
        let interface = self.bindable(global)?;
        let (id, serial) = self.bind(global, interface, Deadline::after(within))?;
        Ok(Proxy {
            id,
            global,
            serial,
            interface,
        })
    }

    /// An object of `interface` made in the daemon by its factory named
    /// `factory`, told `properties` -- a device a plugin of the daemon's
    /// hosts (`spa-device-factory`), a node in SPA's converter (`adapter`),
    /// a link between two ports (`link-factory`) -- and bound to a proxy of
    /// this connection, within `within`. The object is this connection's
    /// client's: it goes with the proxy ([`Connection::release`]) or with
    /// the connection, unless the factory honours `object.linger` among its
    /// properties (`adapter` and `link-factory` do, `spa-device-factory`
    /// does not). The `metadata` factory makes an object the asking client
    /// implements itself, which no call here serves: a metadata object the
    /// daemon holds is bound ([`Connection::bind_object`]).
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] for an interface no factory makes an object of,
    /// [`Error::Refused`] where the daemon refused it -- no such factory,
    /// one of another interface, or the factory failed --, [`Error::Unbound`]
    /// where it made an object of no global, [`Error::Withdrawn`] where
    /// the object went before the call was done, and what failed otherwise
    /// -- the object let go of where the call timed out.
    pub fn create_object(
        &mut self,
        factory: &Text,
        interface: Interface,
        properties: &Properties,
        within: Duration,
    ) -> Result<Proxy, Error> {
        if !OBJECTS.contains(&interface) {
            return Err(Error::Unmade {
                interface: interface.word(),
            });
        }
        let deadline = Deadline::after(within);
        let (id, serial) = self.made(factory, interface, properties, deadline)?;
        match self.proxies.get(&id) {
            Some(&(_, global, bound)) if bound == serial && global != UNBOUND => Ok(Proxy {
                id,
                global,
                serial,
                interface,
            }),
            Some(&(_, _, bound)) if bound == serial => {
                // Made and bound to nothing the registry shows: let go of,
                // and the object with it.
                self.release(Released { id, serial }, deadline.left())?;
                Err(Error::Unbound {
                    factory: factory.clone(),
                })
            }
            _ => Err(Error::Withdrawn {
                factory: factory.clone(),
            }),
        }
    }

    /// The global `global` destroyed by the daemon, where this
    /// connection's client may (`X` on it), within `within`.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where the daemon refused it -- no such global, a
    /// stale one, or no `X` --, and what failed otherwise.
    pub fn destroy_global(&mut self, global: u32, within: Duration) -> Result<(), Error> {
        let deadline = Deadline::after(within);
        let sequence = self.next_sequence();
        self.send(protocol::destroy(REGISTRY, sequence, global), deadline)?;
        self.synchronised(deadline, Some((REGISTRY, sequence)))
    }

    /// The values of the parameter `id` of the node, port or device of
    /// `proxy` -- all of them, unfiltered --, within `within`: every
    /// `Param` event of the answer that came before the sync after it.
    ///
    /// # Errors
    ///
    /// [`Error::Interface`] for a proxy of another interface,
    /// [`Error::Gone`] where it is gone, [`Error::Refused`] where the
    /// daemon refused it, and what failed otherwise.
    pub fn enum_params(
        &mut self,
        proxy: &Proxy,
        id: u32,
        within: Duration,
    ) -> Result<Vec<Param>, Error> {
        let deadline = Deadline::after(within);
        self.proxied(
            proxy,
            &[Interface::Node, Interface::Port, Interface::Device],
            "node, port or device",
        )?;
        let sent = self.next_sequence();
        let asked = (ASYNC | (sent & (ASYNC - 1))).cast_signed();
        let method = ObjectMethod::EnumParams {
            sequence: asked,
            id,
            index: 0,
            count: 0,
            filter: None,
        };
        self.send(method.message(proxy.id, sent), deadline)?;
        let mut values = Vec::new();
        self.synchronised_taking(
            deadline,
            Some((proxy.id, sent)),
            |from, event| match event {
                Event::Param(param) if from == proxy.id && param.sequence == asked => {
                    values.push(param);
                    None
                }
                event => Some(event),
            },
        )?;
        Ok(values)
    }

    /// The parameter `id` of the node or device of `proxy` set to `param`,
    /// within `within`.
    ///
    /// # Errors
    ///
    /// As [`Connection::enum_params`]'s.
    pub fn set_param(
        &mut self,
        proxy: &Proxy,
        id: u32,
        param: &Value,
        within: Duration,
    ) -> Result<(), Error> {
        self.call(
            proxy,
            &[Interface::Node, Interface::Device],
            "node or device",
            &ObjectMethod::SetParam {
                id,
                flags: 0,
                param: param.clone(),
            },
            within,
        )
    }

    /// Each change of the parameters `ids` of the node or device of `proxy`
    /// sent as `Param` events from now on, within `within`.
    ///
    /// # Errors
    ///
    /// As [`Connection::enum_params`]'s.
    pub fn subscribe_params(
        &mut self,
        proxy: &Proxy,
        ids: &[u32],
        within: Duration,
    ) -> Result<(), Error> {
        self.call(
            proxy,
            &[Interface::Node, Interface::Device],
            "node or device",
            &ObjectMethod::SubscribeParams(ids.to_vec()),
            within,
        )
    }

    /// The node of `proxy` sent `command` ([`crate::param::NodeCommand`]),
    /// within `within`.
    ///
    /// # Errors
    ///
    /// As [`Connection::enum_params`]'s.
    pub fn send_command(
        &mut self,
        proxy: &Proxy,
        command: &Value,
        within: Duration,
    ) -> Result<(), Error> {
        self.call(
            proxy,
            &[Interface::Node],
            "node",
            &ObjectMethod::SendCommand(command.clone()),
            within,
        )
    }

    /// The key `key` of the global `subject` set in the metadata object of
    /// `proxy` to `value`, of the type `kind` (`Spa:String:JSON`), or --
    /// `value` none -- taken away, within `within`. Every client bound to
    /// the metadata object is told it as a `Metadata::Property` event.
    ///
    /// # Errors
    ///
    /// As [`Connection::enum_params`]'s.
    pub fn set_metadata(
        &mut self,
        proxy: &Proxy,
        subject: u32,
        key: &Text,
        value: Option<(&Text, &Text)>,
        within: Duration,
    ) -> Result<(), Error> {
        self.call(
            proxy,
            &[Interface::Metadata],
            "metadata",
            &MetadataMethod::SetProperty {
                subject,
                key: key.clone(),
                kind: value.map(|(kind, _)| kind.clone()),
                value: value.map(|(_, value)| value.clone()),
            },
            within,
        )
    }

    /// Every key of the metadata object of `proxy` taken away, within
    /// `within`.
    ///
    /// # Errors
    ///
    /// As [`Connection::enum_params`]'s.
    pub fn clear_metadata(&mut self, proxy: &Proxy, within: Duration) -> Result<(), Error> {
        self.call(
            proxy,
            &[Interface::Metadata],
            "metadata",
            &MetadataMethod::Clear,
            within,
        )
    }

    /// A device the client implements -- a card SPA hosts in the caller's
    /// process -- exported to the daemon through its `client-device`
    /// factory ([`client_device::FACTORY`]), as libpipewire's
    /// `pw_core_export` exports one, within `within`: made with
    /// `properties`, and registered by its first information `info`,
    /// written after them, so that every client sees it as a device's
    /// global ([`Interface::Device`]) of both, beside the `factory.id` and
    /// `client.id` the daemon adds. From then on the daemon calls it for
    /// every client that enumerates or sets its parameters
    /// ([`Event::DeviceCall`]), and it answers through
    /// [`Connection::emit`]. A call the daemon made before it said the
    /// device's global -- one its `device.param.*` properties ask for -- is
    /// handed on after what came beside it, naming that global. The device
    /// goes with its proxy ([`Connection::release`]), with the connection,
    /// or with its global where a client that may destroys it. The daemon
    /// reads nothing more of a client that enumerates or sets the device's
    /// parameters until the device answers the `Sync` after the call
    /// (`impl-device.c` holds that client busy), so the connection that
    /// exports a device never binds and calls it itself: it would wait for
    /// its own answer unread.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where the daemon refused it -- it has no
    /// `client-device` factory, or did not take the information, as it
    /// refuses one of more than 1024 properties or 128 parameters
    /// (`MAX_DICT`, `MAX_PARAM_INFO`, `protocol-native.c`) --,
    /// [`Error::Unbound`] where it said no global of it,
    /// [`Error::Withdrawn`] where it went before the call was done, and
    /// what failed otherwise -- the device let go of where the daemon
    /// refused its information or the call timed out.
    pub fn export_device(
        &mut self,
        properties: &Properties,
        info: &SpaDeviceInfo,
        within: Duration,
    ) -> Result<Exported, Error> {
        let factory = Text::new(client_device::FACTORY).unwrap_or_default();
        let deadline = Deadline::after(within);
        let (id, serial) = self.made(&factory, Interface::SpaDevice, properties, deadline)?;
        let told = self.next_sequence();
        let information = SpaDeviceEvent::Info(info.clone()).message(id, told);
        // The device's calls before its global was said, which name none
        // yet (`resource-device.c` registers it at its first information
        // and says its global after): each read, or the opcode of one not.
        let mut early: Vec<Result<SpaDeviceMethod, u8>> = Vec::new();
        let done = self.send(information, deadline).and_then(|()| {
            self.synchronised_taking(deadline, Some((id, told)), |from, event| match event {
                Event::DeviceCall { method, .. } if from == id => {
                    early.push(Ok(method));
                    None
                }
                Event::Unreadable { opcode, .. } if from == id => {
                    early.push(Err(opcode));
                    None
                }
                event => Some(event),
            })
        });
        if let Err(error) = done {
            // Made and perhaps never registered: let go of, at the daemon
            // too where it still holds it, as [`Connection::create_object`]
            // lets go of an object whose call timed out.
            if self.forget(id, serial)
                && matches!(error, Error::TimedOut(_) | Error::Refused { .. })
            {
                let _ = self.send_core(&CoreMethod::Destroy { id }, deadline);
            }
            return Err(error);
        }
        match self.proxies.get(&id) {
            Some(&(_, global, bound)) if bound == serial && global != UNBOUND => {
                for call in early {
                    self.keep(match call {
                        Ok(method) => Event::DeviceCall {
                            device: global,
                            method,
                        },
                        Err(opcode) => Event::Unreadable {
                            object: global,
                            interface: Interface::SpaDevice,
                            opcode,
                        },
                    });
                }
                Ok(Exported { id, global, serial })
            }
            Some(&(_, _, bound)) if bound == serial => {
                self.release(Released { id, serial }, deadline.left())?;
                Err(Error::Unbound { factory })
            }
            _ => Err(Error::Withdrawn { factory }),
        }
    }

    /// `events` of the exported device `device` written to the daemon in
    /// their order -- its information where it changed, its answers to the
    /// daemon's calls ([`Event::DeviceCall`]) -- and a sync after them,
    /// within `within`. An answer the daemon waits for no more -- of a call
    /// whose client went -- is passed over by it.
    ///
    /// # Errors
    ///
    /// [`Error::Gone`] where the device's proxy is gone, before anything is
    /// sent; [`Error::Refused`] with the daemon's first refusal of them --
    /// information of more than 1024 properties or 128 parameters among
    /// them --; and what failed otherwise.
    pub fn emit(
        &mut self,
        device: &Exported,
        events: &[SpaDeviceEvent],
        within: Duration,
    ) -> Result<(), Error> {
        let deadline = Deadline::after(within);
        match self.proxies.get(&device.id) {
            Some(&(Interface::SpaDevice, global, serial))
                if global == device.global && serial == device.serial => {}
            _ => {
                return Err(Error::Gone {
                    global: device.global,
                });
            }
        }
        let mut sent = Vec::with_capacity(events.len());
        for event in events {
            let sequence = self.next_sequence();
            self.send(event.message(device.id, sequence), deadline)?;
            sent.push(sequence);
        }
        let mut refused = None;
        self.synchronised_taking(deadline, None, |_, event| match event {
            Event::Error(refusal)
                if sent.iter().any(|&sent| refuses(&refusal, device.id, sent)) =>
            {
                refused.get_or_insert(refusal);
                None
            }
            event => Some(event),
        })?;
        refused.map_or(Ok(()), |refusal| Err(Error::Refused { refusal }))
    }

    /// `method` sent through `proxy`, which must be one of `interfaces`
    /// (`word` says them), and a sync after it, within `within`.
    fn call(
        &mut self,
        proxy: &Proxy,
        interfaces: &[Interface],
        word: &'static str,
        method: &impl Method,
        within: Duration,
    ) -> Result<(), Error> {
        let deadline = Deadline::after(within);
        self.proxied(proxy, interfaces, word)?;
        let sent = self.next_sequence();
        self.send(method.message(proxy.id, sent), deadline)?;
        self.synchronised(deadline, Some((proxy.id, sent)))
    }

    /// Whether `proxy` is still the one bound, and of one of `interfaces`.
    ///
    /// # Errors
    ///
    /// [`Error::Interface`] where it is of another, and [`Error::Gone`]
    /// where it is gone.
    fn proxied(
        &self,
        proxy: &Proxy,
        interfaces: &[Interface],
        word: &'static str,
    ) -> Result<(), Error> {
        if !interfaces.contains(&proxy.interface) {
            return Err(Error::Interface {
                global: proxy.global,
                interface: word,
            });
        }
        match self.proxies.get(&proxy.id) {
            Some(&(_, global, serial)) if global == proxy.global && serial == proxy.serial => {
                Ok(())
            }
            _ => Err(Error::Gone {
                global: proxy.global,
            }),
        }
    }

    /// The client of `client` given `permissions`, each replacing what it
    /// held for its target, within `within`.
    ///
    /// The daemon passes over a permission for a global it no longer has,
    /// or that was made after the generation this connection has read up
    /// to, without a word; read the permissions back
    /// ([`Connection::permissions`]) to know what it holds.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where the daemon refused it -- this connection's
    /// client has no `W` on that client, or the proxy went before the
    /// daemon read the call --, [`Error::Gone`] where the proxy is gone,
    /// and what failed otherwise.
    pub fn update_permissions(
        &mut self,
        client: &ClientProxy,
        permissions: &[Permission],
        within: Duration,
    ) -> Result<(), Error> {
        let deadline = Deadline::after(within);
        self.current(client)?;
        let sent = self.send_client(
            client.id,
            &ClientMethod::UpdatePermissions(permissions.to_vec()),
            deadline,
        )?;
        self.synchronised(deadline, Some((client.id, sent)))
    }

    /// The permissions the daemon holds for the client of `client`, read
    /// whole, within `within`.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where the daemon refused to tell them,
    /// [`Error::Gone`] where the proxy is gone, and what failed otherwise.
    pub fn permissions(&mut self, client: &ClientProxy, within: Duration) -> Result<Held, Error> {
        let deadline = Deadline::after(within);
        self.current(client)?;
        let mut held = Held::default();
        let mut index = 0;
        loop {
            let sent = self.send_client(
                client.id,
                &ClientMethod::GetPermissions {
                    index,
                    count: PERMISSIONS_AT_ONCE,
                },
                deadline,
            )?;
            let entries = loop {
                match self.next(deadline)? {
                    Some((
                        proxy,
                        Event::Permissions {
                            index: from,
                            entries,
                        },
                    )) if proxy == client.id && from == index => break entries,
                    Some((_, Event::Error(refusal))) if refuses(&refusal, client.id, sent) => {
                        return Err(Error::Refused { refusal });
                    }
                    Some((_, event)) => self.kept(event, deadline)?,
                    None => return Err(Error::TimedOut(deadline.within)),
                }
            };
            held.take(&entries);
            let count = u32::try_from(entries.len()).unwrap_or(u32::MAX);
            match index.checked_add(count) {
                Some(next) if count >= PERMISSIONS_AT_ONCE => index = next,
                _ => return Ok(held),
            }
        }
    }

    /// The proxy let go of: the daemon told to destroy it, its id given
    /// out again once the daemon has given it back. A proxy already gone
    /// is let go of as it is, and nothing is sent.
    ///
    /// # Errors
    ///
    /// [`Error`] where the message could not be sent within `within`.
    pub fn release(&mut self, proxy: impl Into<Released>, within: Duration) -> Result<(), Error> {
        let Released { id, serial } = proxy.into();
        if !self.forget(id, serial) {
            return Ok(());
        }
        self.send_core(&CoreMethod::Destroy { id }, Deadline::after(within))?;
        Ok(())
    }

    /// Whether posted calls wait for the socket to take them: a program
    /// waits for the connection's descriptor to be writable, too, while
    /// this holds, and then [`Connection::flush`]es it.
    #[must_use]
    pub fn wants_write(&self) -> bool {
        !self.queued.is_empty()
    }

    /// What posted calls wrote, written as far as the socket takes it now.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] where the daemon went, and the socket's error.
    pub fn flush(&mut self) -> Result<(), Error> {
        self.whole()?;
        while !self.queued.is_empty() {
            match retry_on_intr(|| {
                atomos_syscall::net::sendmsg(
                    &self.socket,
                    &self.queued,
                    &[],
                    SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
                )
            }) {
                Ok(count) => {
                    self.queued.drain(..count);
                }
                Err(Errno::AGAIN) => return Ok(()),
                Err(error) => {
                    // A part of a message may have gone: the framing is lost.
                    self.broken = true;
                    if peer_closed(error) {
                        return Err(Error::Closed);
                    }
                    return Err(Error::Socket(error));
                }
            }
        }
        Ok(())
    }

    /// A sync posted: its sequence, whose `Done` ([`Event::Done`] of the
    /// core) [`Connection::receive`] hands on once everything posted before
    /// it is done.
    ///
    /// # Errors
    ///
    /// [`Error::Backlog`] where the daemon reads nothing, and what failed.
    pub fn post_sync(&mut self) -> Result<i32, Error> {
        let sequence = self.syncs;
        self.syncs = self.syncs.wrapping_add(1);
        self.post_core(&CoreMethod::Sync { sequence })?;
        self.posted.insert(sequence);
        Ok(sequence)
    }

    /// The node, port, device or metadata object of the global `global`
    /// bound as [`Connection::bind_object`] binds it, posted: its
    /// information comes as events, and the daemon's refusal -- the
    /// global gone meanwhile -- as an [`Event::Error`] of the proxy, after
    /// which a call through it ends as [`Error::Gone`].
    ///
    /// # Errors
    ///
    /// As [`Connection::bind_object`]'s before anything is sent, and
    /// [`Error::Backlog`].
    pub fn post_bind(&mut self, global: u32) -> Result<Proxy, Error> {
        let interface = self.bindable(global)?;
        let (id, serial) = self.allocated(interface, global);
        let sequence = self.next_sequence();
        if let Err(error) = self.post(protocol::bind(REGISTRY, sequence, global, interface, id)) {
            self.proxies.remove(&id);
            return Err(error);
        }
        Ok(Proxy {
            id,
            global,
            serial,
            interface,
        })
    }

    /// The values of the parameter `id` of the node, port or device of
    /// `proxy` asked for, posted: the sequence their [`Event::Param`]s
    /// carry. A sync posted after it ends them.
    ///
    /// # Errors
    ///
    /// As [`Connection::enum_params`]'s before anything is sent, and
    /// [`Error::Backlog`].
    pub fn post_enum_params(&mut self, proxy: &Proxy, id: u32) -> Result<i32, Error> {
        self.proxied(
            proxy,
            &[Interface::Node, Interface::Port, Interface::Device],
            "node, port or device",
        )?;
        let sent = self.next_sequence();
        let asked = (ASYNC | (sent & (ASYNC - 1))).cast_signed();
        self.post(
            ObjectMethod::EnumParams {
                sequence: asked,
                id,
                index: 0,
                count: 0,
                filter: None,
            }
            .message(proxy.id, sent),
        )?;
        Ok(asked)
    }

    /// The parameter `id` of the node or device of `proxy` set to `param`,
    /// posted: the message's sequence, which the daemon's refusal names.
    ///
    /// # Errors
    ///
    /// As [`Connection::set_param`]'s before anything is sent, and
    /// [`Error::Backlog`].
    pub fn post_set_param(&mut self, proxy: &Proxy, id: u32, param: &Value) -> Result<i32, Error> {
        self.proxied(
            proxy,
            &[Interface::Node, Interface::Device],
            "node or device",
        )?;
        let sent = self.next_sequence();
        self.post(
            ObjectMethod::SetParam {
                id,
                flags: 0,
                param: param.clone(),
            }
            .message(proxy.id, sent),
        )?;
        Ok(sent.cast_signed())
    }

    /// The key `key` of the global `subject` set in the metadata object of
    /// `proxy` as [`Connection::set_metadata`] sets it, posted: the
    /// message's sequence, which the daemon's refusal names.
    ///
    /// # Errors
    ///
    /// As [`Connection::set_metadata`]'s before anything is sent, and
    /// [`Error::Backlog`].
    pub fn post_set_metadata(
        &mut self,
        proxy: &Proxy,
        subject: u32,
        key: &Text,
        value: Option<(&Text, &Text)>,
    ) -> Result<i32, Error> {
        self.proxied(proxy, &[Interface::Metadata], "metadata")?;
        let sent = self.next_sequence();
        let message = MetadataMethod::SetProperty {
            subject,
            key: key.clone(),
            kind: value.map(|(kind, _)| kind.clone()),
            value: value.map(|(_, value)| value.clone()),
        }
        .message(proxy.id, sent);
        self.post(message)?;
        Ok(sent.cast_signed())
    }

    /// The proxy let go of as [`Connection::release`] lets go of it,
    /// posted.
    ///
    /// # Errors
    ///
    /// [`Error::Backlog`] where the daemon reads nothing, and what failed.
    pub fn post_release(&mut self, proxy: impl Into<Released>) -> Result<(), Error> {
        let Released { id, serial } = proxy.into();
        if !self.forget(id, serial) {
            return Ok(());
        }
        self.post_core(&CoreMethod::Destroy { id })
    }

    /// `method` posted to the core.
    fn post_core(&mut self, method: &CoreMethod) -> Result<(), Error> {
        let sequence = self.next_sequence();
        self.post(method.message(sequence))
    }

    /// `message` queued behind what waits, with the registry's generation
    /// in its footer where the daemon was not told it yet, and written as
    /// far as the socket takes it.
    fn post(&mut self, mut message: Message) -> Result<(), Error> {
        self.whole()?;
        if self.generation != self.told {
            message.footer = Footer {
                generation: Some(self.generation),
            };
        }
        let bytes = message.encode()?;
        if self.queued.len() + bytes.len() > MOST_QUEUED {
            return Err(Error::Backlog(self.queued.len()));
        }
        self.queued.extend_from_slice(&bytes);
        self.told = self.generation;
        self.flush()
    }

    /// Whether the proxy `client` is a handle of is still the one bound.
    ///
    /// # Errors
    ///
    /// [`Error::Gone`] where it is not.
    fn current(&self, client: &ClientProxy) -> Result<(), Error> {
        match self.proxies.get(&client.id) {
            Some(&(Interface::Client, global, serial))
                if global == client.global && serial == client.serial =>
            {
                Ok(())
            }
            _ => Err(Error::Gone {
                global: client.global,
            }),
        }
    }

    /// The proxy `id` of the serial `serial` let go of, its events passed
    /// over until the daemon gives its id back: whether it was still bound.
    fn forget(&mut self, id: u32, serial: u64) -> bool {
        if self
            .proxies
            .get(&id)
            .is_none_or(|&(_, _, bound)| bound != serial)
        {
            return false;
        }
        self.proxies.remove(&id);
        self.released.insert(id);
        true
    }

    /// `global` bound as a proxy of `interface`, and the bind done, before
    /// `deadline`: the proxy's id and serial.
    fn bind(
        &mut self,
        global: u32,
        interface: Interface,
        deadline: Deadline,
    ) -> Result<(u32, u64), Error> {
        let seen = self.registry.get(global).ok_or(Error::Unseen(global))?;
        if seen.interface() != Some(interface) {
            return Err(Error::Interface {
                global,
                interface: interface.word(),
            });
        }
        let (id, serial) = self.allocated(interface, global);
        let sequence = self.next_sequence();
        let bind = protocol::bind(REGISTRY, sequence, global, interface, id);
        if let Err(error) = self.send(bind, deadline) {
            // Not written whole: the daemon has no proxy of the id and will
            // give none back, so it is free at once. (Half of it written
            // leaves the stream broken, and no id is given out again.)
            self.proxies.remove(&id);
            return Err(error);
        }
        if let Err(error) = self.synchronised(deadline, Some((id, sequence))) {
            // No handle of it is given out: its events passed over until
            // the daemon gives its id back, where it has not already.
            self.forget(id, serial);
            return Err(error);
        }
        if self
            .proxies
            .get(&id)
            .is_some_and(|&(_, _, bound)| bound == serial)
        {
            return Ok((id, serial));
        }
        Err(Error::Gone { global })
    }

    /// The interface of the global `global`, where it is one
    /// [`Connection::bind_object`] binds.
    ///
    /// # Errors
    ///
    /// [`Error::Unseen`] for a global the client does not see, and
    /// [`Error::Interface`] for one of no such interface.
    fn bindable(&self, global: u32) -> Result<Interface, Error> {
        self.registry
            .get(global)
            .ok_or(Error::Unseen(global))?
            .interface()
            .filter(|interface| OBJECTS.contains(interface))
            .ok_or(Error::Interface {
                global,
                interface: "node, link, port, device, factory or metadata",
            })
    }

    /// An object of `interface` made by the factory `factory`, told
    /// `properties`, before `deadline` -- the one `CreateObject` of the
    /// connection, which [`Connection::create_object`] and
    /// [`Connection::export_device`] send -- its proxy's id and serial,
    /// the global it is learnt as it comes ([`Event::Bound`]).
    fn made(
        &mut self,
        factory: &Text,
        interface: Interface,
        properties: &Properties,
        deadline: Deadline,
    ) -> Result<(u32, u64), Error> {
        let (id, serial) = self.allocated(interface, UNBOUND);
        let sequence = self.next_sequence();
        let method = CoreMethod::CreateObject {
            factory: factory.clone(),
            interface,
            properties: properties.clone(),
            new_id: id,
        };
        if let Err(error) = self.send(method.message(sequence), deadline) {
            // As a bind not written whole: no proxy of the id is there.
            self.proxies.remove(&id);
            return Err(error);
        }
        if let Err(error) = self.synchronised(deadline, Some((id, sequence))) {
            // Not answered in time, the object is made all the same: let
            // go of, so that it does not outlive the call.
            if self.forget(id, serial) && matches!(error, Error::TimedOut(_)) {
                // Let go of at the daemon too. Where even that cannot be
                // written, the connection is past use, which its next call
                // says, and the id stays given out, as the daemon holds the
                // object under it: the caller hears why this call failed.
                let _ = self.send_core(&CoreMethod::Destroy { id }, deadline);
            }
            return Err(error);
        }
        Ok((id, serial))
    }

    /// A proxy's id, the lowest neither bound nor waiting for the daemon to
    /// give it back, given out for `interface` and `global`, and its
    /// serial.
    fn allocated(&mut self, interface: Interface, global: u32) -> (u32, u64) {
        let id = (REGISTRY + 1..=u32::MAX)
            .find(|id| !self.proxies.contains_key(id) && !self.released.contains(id))
            .unwrap_or(u32::MAX);
        self.bound += 1;
        let serial = self.bound;
        self.proxies.insert(id, (interface, global, serial));
        (id, serial)
    }

    /// A `Sync` sent and its `Done` waited for, before `deadline`: what
    /// came before it kept, and a refusal of `call` -- a proxy and the
    /// sequence of the message sent to it -- the call's error
    /// ([`refuses`]).
    fn synchronised(&mut self, deadline: Deadline, call: Option<(u32, u32)>) -> Result<(), Error> {
        self.synchronised_taking(deadline, call, |_, event| Some(event))
    }

    /// [`Connection::synchronised`], each event that came before the
    /// `Done` offered to `take` with the proxy it was for first: what it
    /// gives back is kept, what it keeps is the caller's.
    fn synchronised_taking(
        &mut self,
        deadline: Deadline,
        call: Option<(u32, u32)>,
        mut take: impl FnMut(u32, Event) -> Option<Event>,
    ) -> Result<(), Error> {
        let sequence = self.syncs;
        self.syncs = self.syncs.wrapping_add(1);
        self.send_core(&CoreMethod::Sync { sequence }, deadline)?;
        let mut refused = None;
        loop {
            match self.next(deadline)? {
                Some((
                    _,
                    Event::Done {
                        id: protocol::CORE,
                        sequence: done,
                    },
                )) if done == sequence => break,
                Some((_, Event::Error(refusal)))
                    if call.is_some_and(|(id, sent)| refuses(&refusal, id, sent)) =>
                {
                    refused = Some(refusal);
                }
                Some((proxy, event)) => match take(proxy, event) {
                    Some(event) => self.kept(event, deadline)?,
                    // Taken, as a daemon may send without end: the wait
                    // still ends at its bound.
                    None if deadline.passed() => return Err(Error::TimedOut(deadline.within)),
                    None => {}
                },
                None => return Err(Error::TimedOut(deadline.within)),
            }
        }
        match refused {
            Some(refusal) => Err(Error::Refused { refusal }),
            None => Ok(()),
        }
    }

    /// `event` kept, within a call that waits for another until
    /// `deadline`: a daemon that never stops sending ends the wait at it.
    ///
    /// # Errors
    ///
    /// [`Error::TimedOut`] where the deadline has come.
    fn kept(&mut self, event: Event, deadline: Deadline) -> Result<(), Error> {
        self.keep(event);
        if deadline.passed() {
            return Err(Error::TimedOut(deadline.within));
        }
        Ok(())
    }

    /// `event` kept for [`Connection::receive`], where it is for the
    /// caller: what only the connection's own calls wait for -- a sync's
    /// end, an answer no call asked for -- let go.
    fn keep(&mut self, event: Event) {
        match event {
            Event::Done {
                id: protocol::CORE,
                sequence,
            } if self.posted.remove(&sequence) => self.pending.push_back(event),
            Event::Done { .. } | Event::Permissions { .. } => {}
            event => self.pending.push_back(event),
        }
    }

    /// The next event of the daemon's, before `deadline`, with the proxy it
    /// was for -- taken into the connection's state first -- or none where
    /// none came in time. What the connection answers itself -- a ping,
    /// an id given back, memory -- is answered and not handed on.
    fn next(&mut self, deadline: Deadline) -> Result<Option<(u32, Event)>, Error> {
        loop {
            if let Some(event) = self.next_once(deadline)? {
                return Ok(Some(event));
            }
            // What came whole is read even at the deadline: the socket
            // no longer wakes a wait for it.
            if deadline.passed() && !self.framed_waiting() {
                return Ok(None);
            }
        }
    }

    /// One message of the daemon's read, before `deadline`: the event it
    /// is with its proxy, where it is one to hand on; none where it was
    /// answered or passed over -- or where nothing came in time.
    fn next_once(&mut self, deadline: Deadline) -> Result<Option<(u32, Event)>, Error> {
        let Some((frame, _descriptors)) = self.framed(deadline)? else {
            return Ok(None);
        };
        let message = match frame {
            Frame::Read(message) => message,
            Frame::Unreadable {
                id,
                opcode,
                error,
                footer,
            } => {
                // Its footer is read all the same: the daemon tells each
                // generation once.
                self.read_footer(footer);
                return match self.proxies.get(&id) {
                    // An event for a proxy let go of, sent before the
                    // daemon read that it was: passed over, its
                    // descriptors closed.
                    None => Ok(None),
                    Some(&(interface, global, _)) if carries_chosen(interface) => Ok(Some((
                        id,
                        Event::Unreadable {
                            object: global,
                            interface,
                            opcode,
                        },
                    ))),
                    Some(_) => {
                        self.broken = true;
                        Err(Error::Message(error))
                    }
                };
            }
        };
        self.read_footer(message.footer);
        let Some(&(interface, global, _)) = self.proxies.get(&message.id) else {
            // As above: an event for a proxy let go of.
            return Ok(None);
        };
        let event = match Event::of(interface, global, &message) {
            Ok(event) => event,
            Err(_) if carries_chosen(interface) => {
                return Ok(Some((
                    message.id,
                    Event::Unreadable {
                        object: global,
                        interface,
                        opcode: message.opcode,
                    },
                )));
            }
            Err(error) => {
                self.broken = true;
                return Err(Error::Event(error));
            }
        };
        match event {
            Event::Ping { id, sequence } => {
                // Queued, not waited for: a receive given no time to wait
                // answers it all the same.
                self.post_core(&CoreMethod::Pong { id, sequence })?;
            }
            Event::RemoveId(id) => {
                self.released.remove(&id);
                self.proxies.remove(&id);
            }
            Event::Bound { id, global } => {
                // The global a proxy's object is: an object made learns
                // it so.
                if let Some(entry) = self.proxies.get_mut(&id) {
                    entry.1 = global;
                }
            }
            Event::AddMemory { .. } | Event::RemoveMemory(_) => {}
            Event::CoreInfo(info) => {
                self.core = Some(info.clone());
                return Ok(Some((message.id, Event::CoreInfo(info))));
            }
            Event::ClientInfo(ClientInfo { id, .. }) if message.id == protocol::CLIENT => {
                self.client = Some(id);
            }
            Event::Global(global) => {
                self.registry.add(global.clone());
                return Ok(Some((message.id, Event::Global(global))));
            }
            Event::GlobalRemove(id) => {
                self.registry.remove(id);
                return Ok(Some((message.id, Event::GlobalRemove(id))));
            }
            event => return Ok(Some((message.id, event))),
        }
        Ok(None)
    }

    /// The next whole message and the descriptors it carries, before
    /// `deadline`, or none where none came whole in time.
    fn framed(&mut self, deadline: Deadline) -> Result<Option<(Frame, Vec<OwnedFd>)>, Error> {
        self.whole()?;
        loop {
            if let Some(header) = Header::of(&self.incoming)
                && self.incoming.len() >= header.length()
            {
                return self.take(header).map(Some);
            }
            if !self.fill(deadline)? {
                return Ok(None);
            }
        }
    }

    /// The message `header` begins, whose bytes have all come, taken with
    /// its descriptors: read, or -- its frame whole -- its payload not.
    fn take(&mut self, header: Header) -> Result<(Frame, Vec<OwnedFd>), Error> {
        let wanted = usize::try_from(header.descriptors).unwrap_or(usize::MAX);
        if wanted > self.descriptors.len() {
            self.broken = true;
            return Err(Error::Descriptors);
        }
        let bytes: Vec<u8> = self.incoming.drain(..header.length()).collect();
        let descriptors = self.descriptors.drain(..wanted).collect();
        // The frame is whole -- its header read and its bytes all there --
        // so what can break is its payload.
        let frame = match message::read(&bytes) {
            Ok(message) => Frame::Read(message),
            Err(error) => Frame::Unreadable {
                id: header.id,
                opcode: header.opcode,
                error,
                footer: message::footer_beside_payload(&bytes),
            },
        };
        Ok((frame, descriptors))
    }

    /// The registry's generation `footer` says, taken where it is the
    /// highest read.
    fn read_footer(&mut self, footer: Footer) {
        if let Some(generation) = footer.generation {
            self.generation = self.generation.max(generation);
        }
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
    fn fill(&mut self, deadline: Deadline) -> Result<bool, Error> {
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
                Err(error) if peer_closed(error) => return Err(Error::Closed),
                Err(error) => return Err(Error::Socket(error)),
            };
            if received.length == 0 {
                return Err(Error::Closed);
            }
            self.descriptors.extend(received.descriptors);
            if received.descriptors_cut || self.descriptors.len() > MOST_DESCRIPTORS {
                self.broken = true;
                return Err(Error::Descriptors);
            }
            self.incoming
                .extend_from_slice(&self.chunk[..received.length]);
            return Ok(true);
        }
    }

    /// The next message's sequence number.
    const fn next_sequence(&mut self) -> u32 {
        let sequence = self.sequence;
        self.sequence = self.sequence.wrapping_add(1);
        sequence
    }

    /// `method` sent to the core before `deadline`.
    fn send_core(&mut self, method: &CoreMethod, deadline: Deadline) -> Result<u32, Error> {
        let sequence = self.next_sequence();
        self.send(method.message(sequence), deadline)?;
        Ok(sequence)
    }

    /// `method` sent to the client object `id` before `deadline`: its
    /// sequence number.
    fn send_client(
        &mut self,
        id: u32,
        method: &ClientMethod,
        deadline: Deadline,
    ) -> Result<u32, Error> {
        let sequence = self.next_sequence();
        self.send(method.message(id, sequence), deadline)?;
        Ok(sequence)
    }

    /// `message` written whole before `deadline`, with the registry's
    /// generation in its footer where the daemon was not told it yet.
    fn send(&mut self, mut message: Message, deadline: Deadline) -> Result<(), Error> {
        self.whole()?;
        // What posted calls queued goes first, in order.
        while self.wants_write() {
            self.flush()?;
            if self.wants_write() && !ready(&self.socket, PollFlags::OUT, deadline)? {
                return Err(Error::TimedOut(deadline.within));
            }
        }
        if self.generation != self.told {
            message.footer = Footer {
                generation: Some(self.generation),
            };
        }
        let bytes = message.encode()?;
        let mut sent = 0;
        while sent < bytes.len() {
            match retry_on_intr(|| {
                atomos_syscall::net::sendmsg(
                    &self.socket,
                    &bytes[sent..],
                    &[],
                    SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
                )
            }) {
                Ok(count) => sent += count,
                Err(Errno::AGAIN) => {
                    if !ready(&self.socket, PollFlags::OUT, deadline)? {
                        self.broken = sent > 0;
                        return Err(Error::TimedOut(deadline.within));
                    }
                }
                Err(error) => {
                    self.broken = sent > 0;
                    if peer_closed(error) {
                        return Err(Error::Closed);
                    }
                    return Err(Error::Socket(error));
                }
            }
        }
        self.told = self.generation;
        Ok(())
    }
}

/// A proxy, to let go of ([`Connection::release`]).
#[derive(Debug)]
pub struct Released {
    /// Its id.
    id: u32,
    /// Which of the proxies the connection bound it is.
    serial: u64,
}

impl From<ClientProxy> for Released {
    fn from(proxy: ClientProxy) -> Self {
        Self {
            id: proxy.id,
            serial: proxy.serial,
        }
    }
}

impl From<Proxy> for Released {
    fn from(proxy: Proxy) -> Self {
        Self {
            id: proxy.id,
            serial: proxy.serial,
        }
    }
}

impl From<Exported> for Released {
    fn from(device: Exported) -> Self {
        Self {
            id: device.id,
            serial: device.serial,
        }
    }
}

/// A method of an object's, written to its proxy.
trait Method {
    /// The method as the message to the proxy `id` with `sequence`.
    fn message(&self, id: u32, sequence: u32) -> Message;
}

impl Method for ObjectMethod {
    fn message(&self, id: u32, sequence: u32) -> Message {
        Self::message(self, id, sequence)
    }
}

impl Method for MetadataMethod {
    fn message(&self, id: u32, sequence: u32) -> Message {
        Self::message(self, id, sequence)
    }
}

/// A message whose frame came whole.
#[derive(Debug)]
enum Frame {
    /// Read.
    Read(Message),
    /// Its payload not read: for the proxy `id`, the event `opcode`.
    Unreadable {
        /// The proxy's id.
        id: u32,
        /// The event's opcode.
        opcode: u8,
        /// Why it was not read.
        error: message::Error,
        /// Its footer, read past the length its payload's header says.
        footer: Footer,
    },
}

/// Whether `interface`'s events carry what other clients of the daemon
/// chose: a node's, a link's, a port's and a device's information and
/// parameters, whose PODs the daemon hands on as a client gave them (a
/// link's format is what the two sides' formats negotiated, every property
/// either side added copied through, `spa/pod/filter.h`; a device another
/// client exports says what that client wrote), and a metadata object's
/// keys, which any client with `W` on it sets; and the calls of a device
/// this client exports, whose filter and value are the asking client's
/// (`impl-device.c` hands them on as they came).
const fn carries_chosen(interface: Interface) -> bool {
    matches!(
        interface,
        Interface::Node
            | Interface::Link
            | Interface::Port
            | Interface::Device
            | Interface::Metadata
            | Interface::SpaDevice
    )
}

/// Whether `refusal` is the daemon's of the message of the sequence `sent`
/// to the proxy `id`: said of that proxy, or -- the proxy gone before the
/// daemon read the message -- of the core, as the daemon says "unknown
/// resource" (`module-protocol-native.c`); either with the sequence of
/// the message it was reading.
fn refuses(refusal: &Refusal, id: u32, sent: u32) -> bool {
    refusal.sequence == sent.cast_signed() && (refusal.id == id || refusal.id == protocol::CORE)
}

impl AsFd for Connection {
    /// The socket: readable when the daemon sent something.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

/// Whether `error` says the peer closed the connection: a reset, where
/// it closed with bytes unread, or a broken pipe, where it is written to
/// after.
fn peer_closed(error: Errno) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
    )
}

/// The moment a wait ends, and how long it was given.
#[derive(Debug, Clone, Copy)]
struct Deadline {
    /// The moment.
    at: Instant,
    /// How long it was given.
    within: Duration,
}

impl Deadline {
    /// The moment `within` from now, or a century from now where that
    /// is further than a clock counts.
    fn after(within: Duration) -> Self {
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

    /// Whether it has come.
    fn passed(self) -> bool {
        self.left().is_zero()
    }
}

/// The address of the socket `name` in the directory `directory` holds
/// open, reached through it (`/proc/self/fd/N/<name>`).
///
/// # Errors
///
/// [`Error::Name`] for a name that is no one name in a directory, or one
/// longer than an address holds.
fn address(directory: BorrowedFd<'_>, name: &str) -> Result<SocketAddrUnix, Error> {
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(Error::Name(name.to_owned()));
    }
    SocketAddrUnix::new(format!("/proc/self/fd/{}/{name}", directory.as_raw_fd()))
        .map_err(|_| Error::Name(name.to_owned()))
}

/// Whether `socket` became ready for `flags` before `deadline`.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until 08-onebackoff takes it onto `poll_until`, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
fn ready(socket: &OwnedFd, flags: PollFlags, deadline: Deadline) -> Result<bool, Error> {
    let timeout = Timespec::from(deadline.left());
    Ok(atomos_syscall::event::poll(&mut [PollFd::new(socket, flags)], Some(&timeout))? > 0)
}

/// A socket connected to `address` before `deadline`, then made not to
/// block: while the daemon's queue of connections is full, the connect
/// waits in `connect(2)` until the daemon accepts one before it, or the
/// deadline passes ([`Errno::TIMEDOUT`]) -- atomos-syscall's one bounded
/// connect, whose socket carries no timeout once connected (decision 0136
/// point 2 as amended 2026-12-30).
fn connected(address: &SocketAddrUnix, deadline: Deadline) -> Result<OwnedFd, Errno> {
    let socket = OwnedFd::from(connect_unix_stream_within(address, deadline.left())?);
    atomos_syscall::fs::fcntl_setfl(&socket, OFlags::NONBLOCK)?;
    Ok(socket)
}

/// A socket connected to `address` without a wait, not blocking: where
/// the daemon's queue of connections is full, [`Errno::AGAIN`] at once,
/// never waited out -- the connect of [`Connection::start`], which waits
/// for nothing, where [`connected`] waits within its deadline.
fn connected_now(address: &SocketAddrUnix) -> Result<OwnedFd, Errno> {
    let socket = atomos_syscall::net::socket_waiting(
        AddressFamily::UNIX,
        SocketType::STREAM,
        None,
        Waiting::Returns,
    )?;
    atomos_syscall::net::connect(&socket, address)?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::time::Duration;

    use atomos_syscall_process::Errno;

    use super::{CENTURY, Connection, Deadline, Error, peer_closed};
    use crate::protocol::CoreMethod;

    /// A connection on a descriptor that is no socket: a file, on which
    /// every receive and send fails as the kernel says.
    fn on_a_file() -> Connection {
        let file = std::fs::File::open("/dev/null").expect("a file every Linux has");
        Connection::of(OwnedFd::from(file))
    }

    /// Verifies: REQ-PIPEWIRE-8. Technique: fault-injection. Oracle: observation.
    #[test]
    fn a_receive_the_kernel_refuses_fails_as_the_socket_s_error() {
        let mut connection = on_a_file();
        let failed = connection.fill(Deadline::after(Duration::ZERO));
        assert!(
            matches!(failed, Err(Error::Socket(Errno::NOTSOCK))),
            "{failed:?}"
        );
    }

    /// Verifies: REQ-PIPEWIRE-8. Technique: fault-injection. Oracle: observation.
    #[test]
    fn a_send_the_kernel_refuses_fails_as_the_socket_s_error() {
        let mut connection = on_a_file();
        let failed = connection.send_core(&CoreMethod::Hello, Deadline::after(Duration::ZERO));
        assert!(
            matches!(failed, Err(Error::Socket(Errno::NOTSOCK))),
            "{failed:?}"
        );
    }

    /// Verifies: REQ-PIPEWIRE-8. Technique: fault-injection. Oracle: observation.
    #[test]
    fn the_harness_s_greeting_on_no_socket_fails_as_the_socket_s_error() {
        let file = std::fs::File::open("/dev/null").expect("a file every Linux has");
        let failed = Connection::greeted_on(
            OwnedFd::from(file),
            &crate::properties::Properties::new(),
            Duration::ZERO,
        );
        assert!(
            matches!(failed, Err(Error::Socket(Errno::NOTSOCK))),
            "{failed:?}"
        );
    }

    /// Verifies: REQ-PIPEWIRE-16. Technique: fault-injection. Oracle:
    /// observation.
    #[test]
    fn a_posted_call_the_kernel_refuses_fails_as_the_socket_s_error_and_breaks_it() {
        let mut connection = on_a_file();
        let failed = connection.post_sync();
        assert!(
            matches!(failed, Err(Error::Socket(Errno::NOTSOCK))),
            "{failed:?}"
        );
        assert!(matches!(connection.flush(), Err(Error::Broken)));
    }

    /// Verifies: REQ-PIPEWIRE-8. Technique: partition. Oracle: specification.
    #[test]
    fn only_a_reset_and_a_broken_pipe_are_the_peer_s_close() {
        // ECONNRESET, Linux's 104 (`asm-generic/errno.h`).
        assert!(peer_closed(Errno::new(104).expect("an error number")));
        assert!(peer_closed(Errno::PIPE));
        assert!(!peer_closed(Errno::NOTSOCK));
        assert!(!peer_closed(Errno::AGAIN));
    }

    /// Verifies: REQ-PIPEWIRE-8. Technique: boundary. Oracle: specification.
    #[test]
    fn a_wait_longer_than_a_clock_counts_ends_a_century_from_now() {
        let deadline = Deadline::after(Duration::MAX);
        assert_eq!(deadline.within, Duration::MAX);
        assert!(deadline.left() > CENTURY / 2);
        assert!(deadline.left() <= CENTURY);
    }
}
