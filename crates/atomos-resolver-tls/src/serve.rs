// SPDX-License-Identifier: Apache-2.0

//! The service: the sockets systemd binds for it on port 853 of each
//! address the machine serves (`LISTEN_FDS`) -- never bound here, so that
//! it holds no capability -- each accepted on a thread of its own, every
//! connection on a thread of its own, as many at once as Unbound takes at
//! most ([`Front::new`]) and [`PER_PEER`] of one [`Peer`]; one more is
//! closed at once. A connection's handshake is done under the certificate
//! and key systemd's credentials hold ([`crate::CERTIFICATE`],
//! [`crate::KEY`]), read by [`atomos_secret::credential`]; then Unbound is
//! asked over the loopback, the connection begun with the client's address
//! ([`crate::proxy`]), and the client's queries carried ([`crate::relay`])
//! until it closes. Each step of a client -- of its handshake, and each
//! read of a query -- waits for it no longer than [`IDLE`], its whole
//! handshake no longer than [`HANDSHAKEN_WITHIN`], and each frame from its
//! first byte to its last no longer than [`FRAMED_WITHIN`].
//!
//! The firewall's limit of new connections per source is the one rate
//! limit (Q-634's opening): the service bounds those at once.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_accounts::Database;
use atomos_cryptography::tls::{self, ResolverServer, Stream, Uninterrupted};
use atomos_error::said;
use atomos_ip_address::Prefix;
use atomos_journal::Priority;
use atomos_journal::message::Message;
use atomos_journal::message::resolver_tls::{
    DNS_OVER_TLS_CLIENT_ENDED, DNS_OVER_TLS_CROWDED, DNS_OVER_TLS_GIVEN_WAY,
    DNS_OVER_TLS_THREADLESS, DNS_OVER_TLS_UNANSWERED,
};
use atomos_secret::credential;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::net::{AddressFamily, SocketType, sockopt};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::relay::{self, Unrelayed};
use crate::{peer, proxy};

/// How many of one [`Peer`]'s connections are carried at once: a
/// machine's Unbound's ten -- it keeps at most ten to a server it forwards
/// to over TLS (`outgoing-num-tcp`) -- and room for a second resolver
/// beside it.
pub const PER_PEER: usize = 16;

/// How long a client may stay silent -- within a step of its handshake, or
/// between two queries -- before its connection is closed: Unbound's own
/// `tcp-idle-timeout`, 30 s.
pub const IDLE: Duration = Duration::from_secs(30);

/// How long a client's whole handshake may take, however its bytes trickle
/// in -- each step within [`IDLE`] besides: [`IDLE`] again, so that a
/// client that sends a byte just inside each step holds its slot no longer
/// than a silent one does.
pub const HANDSHAKEN_WITHIN: Duration = IDLE;

/// How long one frame may take from its first byte to its last, however its
/// bytes trickle in -- a query or an answer, read or written, on either
/// side ([`crate::relay`]), each read and write within its own bound
/// besides: [`IDLE`] again, as for the handshake, so that a side that
/// sends a byte just inside each bound holds a frame no longer than a
/// silent one holds the connection.
pub const FRAMED_WITHIN: Duration = IDLE;

/// How long Unbound may take to answer one query: past its own longest
/// wait for a server (`infra-cache-max-rtt`, 120 s) a client gave up long
/// before.
pub const ANSWERED_WITHIN: Duration = Duration::from_secs(120);

/// How long a connection to Unbound over the loopback may take to be made.
pub const CONNECTED_WITHIN: Duration = Duration::from_secs(5);

/// Why the service does not start, or ends.
#[derive(Debug, thiserror::Error)]
pub enum Unserved {
    /// systemd handed it no socket.
    #[error("it is started by its sockets alone, and systemd handed it none")]
    Unhanded,
    /// The sockets systemd handed could not be taken.
    #[error("the sockets systemd handed could not be taken")]
    Untaken(#[source] Errno),
    /// A socket that is no stream socket of IP.
    #[error("a socket systemd handed is no stream socket of IPv4 or IPv6")]
    Kind,
    /// What the kernel said of a socket handed.
    #[error("a socket systemd handed")]
    Socket(#[source] Errno),
    /// Its certificate or key, systemd's credentials, could not be read.
    #[error("its certificate and key are systemd's credentials")]
    Credential(#[from] credential::Error),
    /// No TLS server could be made of them.
    #[error("no server of DNS over TLS could be made of its certificate and key")]
    Tls(#[source] tls::Error),
    /// A socket's thread could not be made.
    #[error("a thread for the socket {socket} could not be made")]
    Threadless {
        /// The socket's address.
        socket: String,
        /// What the system said.
        #[source]
        why: std::io::Error,
    },
    /// A socket stopped accepting: it is none, or none that listens.
    #[error("the socket {0} accepts no more")]
    Ended(String),
    /// Unbound's account could not be read from the account database.
    #[error("Unbound's account {0} could not be read from the account database")]
    Accountless(String, #[source] std::io::Error),
    /// Unbound's account is none of the database's, or root's, which the
    /// kernel says of every connection nobody accepted yet.
    #[error("Unbound's account {0} is none of the account database's, or root's")]
    Unowned(String),
}

/// The uid of `account`, Unbound's, in `passwd`, the account database's
/// text: none where it names no such account, or names root's, uid 0, which
/// is never taken for Unbound's ([`crate::peer`]).
#[must_use]
pub fn owner(passwd: &str, account: &str) -> Option<u32> {
    Database::Passwd
        .identities(passwd)
        .find(|identity| identity.name == account)
        .map(|identity| identity.id)
        .filter(|uid| *uid != 0)
}

/// The uid of `account`, Unbound's, read from the account database.
///
/// # Errors
///
/// [`Unserved::Accountless`] where the database cannot be read, and
/// [`Unserved::Unowned`] where it names no such account but root's.
pub fn owned_by(account: &str) -> Result<u32, Unserved> {
    let passwd = std::fs::read_to_string(Database::Passwd.path())
        .map_err(|why| Unserved::Accountless(account.to_owned(), why))?;
    owner(&passwd, account).ok_or_else(|| Unserved::Unowned(account.to_owned()))
}

/// Why a connection ended before its client closed it.
#[derive(Debug, thiserror::Error)]
pub enum Unconnected {
    /// The socket said nothing of the connection's own address.
    #[error("the connection's addresses could not be read")]
    Unaddressed(#[source] std::io::Error),
    /// The handshake did not come to a connection.
    #[error(transparent)]
    Handshake(tls::Error),
    /// Unbound could not be reached over the loopback.
    #[error("Unbound could not be reached at {at}")]
    Unreached {
        /// Where it was asked.
        at: SocketAddr,
        /// What the system said.
        #[source]
        why: std::io::Error,
    },
    /// The connection's queries could not be carried.
    #[error(transparent)]
    Relayed(#[from] Unrelayed),
}

impl Unconnected {
    /// Whether the client caused the end: its handshake, or what it sent.
    #[must_use]
    pub const fn the_client_s(&self) -> bool {
        match self {
            Self::Handshake(_) => true,
            Self::Relayed(relayed) => relayed.the_client_s(),
            Self::Unaddressed(_) | Self::Unreached { .. } => false,
        }
    }
}

/// The sockets systemd handed the process, where `pid` (`LISTEN_PID`) is
/// the process's own, `ours`, and `count` (`LISTEN_FDS`) names some --
/// taken before the process opens any of its own -- each a stream socket
/// of IP.
///
/// # Errors
///
/// [`Unserved::Unhanded`] where nothing was handed to this process,
/// [`Unserved::Untaken`] where what was could not be taken, and
/// [`Unserved::Kind`] or [`Unserved::Socket`] for one that is no stream
/// socket of IP.
pub fn handed(
    pid: Option<&str>,
    count: Option<&str>,
    ours: u32,
) -> Result<Vec<TcpListener>, Unserved> {
    let count: usize = pid
        .filter(|pid| *pid == ours.to_string())
        .and(count)
        .and_then(|count| count.parse().ok())
        .filter(|count| *count > 0)
        .ok_or(Unserved::Unhanded)?;
    let handed = atomos_syscall::io::take_inherited(count).map_err(Unserved::Untaken)?;
    handed.into_iter().map(listener).collect()
}

/// `socket` as a listener, where it is a stream socket of IP.
fn listener(socket: OwnedFd) -> Result<TcpListener, Unserved> {
    let kind = sockopt::socket_type(&socket).map_err(Unserved::Socket)?;
    let family = sockopt::socket_domain(&socket).map_err(Unserved::Socket)?;
    let internet = family == AddressFamily::INET || family == AddressFamily::INET6;
    if internet && kind == SocketType::STREAM {
        Ok(TcpListener::from(socket))
    } else {
        Err(Unserved::Kind)
    }
}

/// The server of the certificate and key among the credentials in
/// `directory` (`CREDENTIALS_DIRECTORY`), each read by the one reader of a
/// credential, the key into a box that wipes it.
///
/// # Errors
///
/// [`Unserved::Credential`] or [`Unserved::Tls`].
pub fn credentialed(directory: Option<&Path>) -> Result<ResolverServer, Unserved> {
    let certificate = credential::bytes(directory, crate::CERTIFICATE)?;
    let key = credential::bytes(directory, crate::KEY)?;
    ResolverServer::presenting(certificate.expose_secret(), key.expose_secret())
        .map_err(Unserved::Tls)
}

/// What every connection is served with: the TLS server, where Unbound
/// takes the connections, each served network's share of them, and the
/// connections at once -- each given back said to whoever waits for one
/// ([`Front::waited_for_a_slot`]).
#[derive(Debug)]
pub struct Front {
    server: ResolverServer,
    unbound: SocketAddr,
    /// Unbound's account, by its uid: the one whose end of a connection
    /// to [`Self::unbound`] is sent a byte ([`crate::peer`]).
    owner: u32,
    shares: Vec<Share>,
    active: Mutex<Active>,
    freed: Condvar,
}

/// A served network's share of the connections at once: as many of its
/// clients' as it may hold, whatever the other networks' clients hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Share {
    /// The network, by its prefix: a client is its by its address.
    pub network: Prefix,
    /// How many of its clients' connections run at once at most.
    pub of: usize,
}

/// The shares of `connections` -- every client's together -- of each of
/// `networks`: one apiece, as equal as whole connections make them, the
/// first networks in order one more where they do not divide evenly. They
/// add up to `connections`, so that each network is guaranteed its share
/// whatever the others' clients do.
#[must_use]
pub fn shares(connections: usize, networks: &[Prefix]) -> Vec<Share> {
    let each = connections.checked_div(networks.len()).unwrap_or(0);
    let more = connections.checked_rem(networks.len()).unwrap_or(0);
    networks
        .iter()
        .enumerate()
        .map(|(place, network)| Share {
            network: *network,
            of: each + usize::from(place < more),
        })
        .collect()
}

impl Front {
    /// Connections served under `server`, carried to Unbound at `unbound`,
    /// at most `connections` at once, every client's together: as many as
    /// Unbound takes there (`incoming-num-tcp`), which its unit says from
    /// the number Unbound's configuration is written with
    /// (`atomos_config::schema::dns::SERVED_CONNECTIONS`), so that none
    /// waits on Unbound for a place -- shared among the served `networks`
    /// ([`shares`]).
    #[must_use]
    pub fn new(
        server: ResolverServer,
        (unbound, owner): (SocketAddr, u32),
        connections: usize,
        networks: &[Prefix],
    ) -> Self {
        Self {
            server,
            unbound,
            owner,
            shares: shares(connections, networks),
            active: Mutex::new(Active::default()),
            freed: Condvar::new(),
        }
    }

    /// How many connections were given back so far: what
    /// [`Self::waited_for_a_slot`] waits for one more than.
    #[must_use]
    pub fn given_back(&self) -> u64 {
        self.active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .given_back
    }

    /// Whether a connection was given back since [`Self::given_back`] said
    /// `seen` -- a descriptor and its memory free again -- waited for no
    /// longer than `longest`: at once where one was already.
    pub fn waited_for_a_slot(&self, seen: u64, longest: Duration) -> bool {
        let running = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        let (running, _) = self
            .freed
            .wait_timeout_while(running, longest, |running| running.given_back == seen)
            .unwrap_or_else(PoisonError::into_inner);
        running.given_back != seen
    }
}

/// The connection `stream`, served in `slot`: its handshake, Unbound asked
/// with its client's address, and its queries carried until it closes --
/// how many were.
///
/// # Errors
///
/// [`Unconnected`] for what ended it first.
pub fn connection(slot: &Slot, stream: TcpStream) -> Result<u64, Unconnected> {
    let front = &slot.front;
    let client = stream.peer_addr().map_err(Unconnected::Unaddressed)?;
    let local = stream.local_addr().map_err(Unconnected::Unaddressed)?;
    let mut tls = handshaken(&front.server, stream, Instant::now() + HANDSHAKEN_WITHIN)
        .map_err(Unconnected::Handshake)?;
    // A connection to Unbound, begun with the client's address: the first,
    // and the one more a query is asked again on (`crate::relay`).
    // Its other end proven Unbound's account's before a byte is sent
    // (`crate::peer`), within the time the connection is given.
    let mut connected = || {
        let began = Instant::now();
        let unbound = TcpStream::connect_timeout(&front.unbound, CONNECTED_WITHIN)?;
        let ours = unbound.local_addr()?;
        peer::unbound_s(
            &mut peer::Kernel::new()?,
            (ours, front.unbound),
            front.owner,
            &mut |wait| waited_on(&unbound, began + CONNECTED_WITHIN, wait),
        )
        .map_err(std::io::Error::other)?;
        let mut unbound = Uninterrupted::new(unbound, ANSWERED_WITHIN);
        std::io::Write::write_all(&mut unbound, &proxy::header(client, local))?;
        Ok(unbound)
    };
    let mut unbound = connected().map_err(|why| Unconnected::Unreached {
        at: front.unbound,
        why,
    })?;
    let answered = relay::relayed(
        &mut tls,
        &mut unbound,
        &mut relay::Ways {
            framed: FRAMED_WITHIN,
            reconnected: &mut connected,
            waiting: &|waiting| slot.waiting(waiting),
        },
    )?;
    tls.close();
    Ok(answered)
}

/// A wait between two questions of whose `stream`'s other end is: on
/// `stream` itself (`poll(2)`, its read timeout left as it is) for at most
/// `wait`, and no later than `deadline` -- whether time is left to ask
/// again. A byte from the other end, or its end, ends the wait with none
/// left: Unbound sends nothing before it is asked, and an end gone needs no
/// question.
fn waited_on(stream: &TcpStream, deadline: Instant, wait: Duration) -> bool {
    let wait = wait.min(deadline.saturating_duration_since(Instant::now()));
    if wait.is_zero() {
        return false;
    }
    let timeout = Timespec::from(wait);
    match retry_on_intr(|| poll(&mut [PollFd::new(stream, PollFlags::IN)], Some(&timeout))) {
        Ok(0) => Instant::now() < deadline,
        _ => false,
    }
}

/// The handshake of `stream`'s client, done by `deadline` in all -- each
/// step within [`IDLE`] besides -- and its connection, whose steps after
/// it are given [`IDLE`] alone.
fn handshaken(
    server: &ResolverServer,
    stream: TcpStream,
    deadline: Instant,
) -> Result<Stream<Uninterrupted<TcpStream>>, tls::Error> {
    let mut bounded = Uninterrupted::new(stream, IDLE);
    bounded.set_deadline(Some(deadline));
    let mut tls = server.accept(bounded)?;
    tls.get_mut().set_deadline(None);
    Ok(tls)
}

/// The connections running, each by the number its slot was given.
#[derive(Debug, Default)]
struct Active {
    /// Each connection that runs.
    running: HashMap<u64, Running>,
    /// The number the next slot is given.
    next: u64,
    /// The turn the next connection that waits for a query is given: the
    /// lowest waiting has waited longest.
    turn: u64,
    /// How many were given back, ever.
    given_back: u64,
}

/// A connection that runs: whose it is, and whether it waits.
#[derive(Debug)]
struct Running {
    /// The share it counts against, by its place in [`Front::shares`].
    share: usize,
    /// Its peer, counted against [`PER_PEER`].
    peer: Peer,
    /// Since which turn it has waited for its client's next query, where it
    /// does: none while it carries one, or shakes hands.
    waiting: Option<u64>,
    /// Its socket, which a new connection of its network's closes where
    /// this one has waited longest of a full share.
    socket: Option<TcpStream>,
    /// Whether a new connection took its place: counted no more, though its
    /// thread has yet to end.
    given_way: bool,
}

/// Whose connections are counted together against [`PER_PEER`]: an IPv4
/// address whole, an IPv6 address's /64 -- the prefix one host is given,
/// inside which it chooses addresses at will (RFC 4291 section 2.5.1, RFC
/// 8981), so that more addresses take it no more slots -- as atomos-reactor
/// counts a source. An IPv4 address mapped into IPv6, as a socket of IPv6
/// sees an IPv4 client, is the IPv4 address it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Peer(IpAddr);

impl Peer {
    /// The peer `address` is.
    #[must_use]
    pub fn of(address: IpAddr) -> Self {
        match address.to_canonical() {
            IpAddr::V6(address) => Self(IpAddr::V6(Ipv6Addr::from_bits(
                address.to_bits() & !u128::from(u64::MAX),
            ))),
            address @ IpAddr::V4(_) => Self(address),
        }
    }
}

impl fmt::Display for Peer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            IpAddr::V4(address) => write!(formatter, "{address}"),
            IpAddr::V6(network) => write!(formatter, "{network}/64"),
        }
    }
}

/// Why a connection found no slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Crowded {
    /// Its client is on none of the networks served.
    #[error("{0} is on none of the networks served")]
    Unserved(IpAddr),
    /// [`PER_PEER`] of its peer run already.
    #[error("{PER_PEER} from {0} run already")]
    Peer(Peer),
    /// Its network's share runs already, and none of it waits for a query.
    #[error("the {} of {} run already, each carrying a query", .0.of, .0.network)]
    Share(Share),
}

/// One of the connections at once, given back as it ends.
#[derive(Debug)]
pub struct Slot {
    front: Arc<Front>,
    number: u64,
}

impl Slot {
    /// A slot of `front`'s for a connection from `address` over `socket`,
    /// where one is free: fewer than [`PER_PEER`] of its [`Peer`] run, and
    /// fewer than its network's share ([`Share`]) -- or, its share full, one
    /// of them waits for its client's next query, and the one that has
    /// waited longest is closed to give it its place.
    ///
    /// # Errors
    ///
    /// [`Crowded`] where none is.
    pub fn taken(
        front: &Arc<Front>,
        address: IpAddr,
        socket: Option<TcpStream>,
    ) -> Result<Self, Crowded> {
        let peer = Peer::of(address);
        let canonical = address.to_canonical();
        let (place, share) = front
            .shares
            .iter()
            .enumerate()
            .find(|(_, share)| share.network.contains(canonical))
            .ok_or(Crowded::Unserved(canonical))?;
        let mut active = front.active.lock().unwrap_or_else(PoisonError::into_inner);
        let counted = || active.running.values().filter(|running| !running.given_way);
        if counted().filter(|running| running.peer == peer).count() >= PER_PEER {
            return Err(Crowded::Peer(peer));
        }
        if counted().filter(|running| running.share == place).count() >= share.of {
            let longest = active
                .running
                .iter()
                .filter(|(_, running)| !running.given_way && running.share == place)
                .filter_map(|(number, running)| running.waiting.map(|turn| (turn, *number)))
                .min();
            let Some(giving_way) = longest.and_then(|(_, number)| active.running.get_mut(&number))
            else {
                return Err(Crowded::Share(*share));
            };
            giving_way.given_way = true;
            if let Some(socket) = giving_way.socket.take() {
                // Its thread reads the end and gives its slot back; a socket
                // already shut has nothing more to lose.
                let _ = socket.shutdown(std::net::Shutdown::Both);
            }
        }
        let number = active.next;
        active.next += 1;
        active.running.insert(
            number,
            Running {
                share: place,
                peer,
                waiting: None,
                socket,
                given_way: false,
            },
        );
        Ok(Self {
            front: Arc::clone(front),
            number,
        })
    }

    /// Its connection waits for its client's next query, or carries one.
    pub fn waiting(&self, waiting: bool) {
        let mut active = self
            .front
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let turn = active.turn;
        if let Some(running) = active.running.get_mut(&self.number) {
            running.waiting = waiting.then_some(turn);
        }
        if waiting {
            active.turn += 1;
        }
    }

    /// Whether a new connection of its network's took its place.
    #[must_use]
    pub fn given_way(&self) -> bool {
        self.front
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .running
            .get(&self.number)
            .is_some_and(|running| running.given_way)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut running = self
            .front
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        running.running.remove(&self.number);
        running.given_back = running.given_back.wrapping_add(1);
        drop(running);
        self.front.freed.notify_all();
    }
}

/// A line of the service, `text`, an instance of the catalogue's `message`
/// ([`atomos_journal::message::resolver_tls`]), said in its journal.
pub fn say(priority: Priority, message: &'static Message, text: &str) {
    atomos_journal::say(priority, message, text);
}

/// `stream` served on a thread of its own, where a slot is free and a
/// thread can be made: closed at once otherwise, and said.
fn answered(front: &Arc<Front>, stream: TcpStream) {
    let Ok(peer) = stream.peer_addr() else {
        return;
    };
    // A handle of its socket, by which a new connection of its network's
    // closes it where it has waited longest of a full share; without one
    // it holds its place until it ends.
    let slot = match Slot::taken(front, peer.ip(), stream.try_clone().ok()) {
        Ok(slot) => slot,
        Err(crowded) => {
            say(
                Priority::Warning,
                &DNS_OVER_TLS_CROWDED,
                &format!(
                    "a connection from {peer} closed at once: {}",
                    said(&crowded)
                ),
            );
            return;
        }
    };
    let work = move || {
        let outcome = connection(&slot, stream);
        let given_way = slot.given_way();
        // Its place free before its end is said.
        drop(slot);
        match outcome {
            // However its thread read the end of its socket.
            _ if given_way => say(
                Priority::Notice,
                &DNS_OVER_TLS_GIVEN_WAY,
                &format!(
                    "a connection from {peer} waiting for a query was closed: a new one of its \
                     network's took its place"
                ),
            ),
            Ok(_) => {}
            Err(ended) if ended.the_client_s() => say(
                Priority::Notice,
                &DNS_OVER_TLS_CLIENT_ENDED,
                &format!("a connection from {peer} ended: {}", said(&ended)),
            ),
            Err(ended) => say(
                Priority::Warning,
                &DNS_OVER_TLS_UNANSWERED,
                &format!("a connection from {peer} ended: {}", said(&ended)),
            ),
        }
    };
    if let Err(error) = std::thread::Builder::new()
        .name("connection".to_owned())
        .spawn(work)
    {
        say(
            Priority::Error,
            &DNS_OVER_TLS_THREADLESS,
            &format!(
                "a connection from {peer} closed at once: no thread could be made: {}",
                said(&error)
            ),
        );
    }
}

/// Every socket of `listeners` accepted on a thread of its own, each
/// connection served under `front`: until a socket accepts no more, which
/// ends the service with a failure for systemd to start it again.
///
/// # Errors
///
/// [`Unserved::Threadless`] where a socket's thread could not be made, and
/// [`Unserved::Ended`] once a socket accepts no more.
pub fn serve(listeners: Vec<TcpListener>, front: &Arc<Front>) -> Result<(), Unserved> {
    let (ended, heard) = std::sync::mpsc::channel();
    for listener in listeners {
        let socket = listener
            .local_addr()
            .map_or_else(|_| "of port 853".to_owned(), |address| address.to_string());
        let (front, ended) = (Arc::clone(front), ended.clone());
        let named = socket.clone();
        std::thread::Builder::new()
            .name("accepting".to_owned())
            .spawn(move || {
                atomos_journal::accepting::serve(
                    listener.incoming(),
                    &named,
                    |stream| answered(&front, stream),
                    |longest| pause(&front, longest),
                    say,
                );
                let _ = ended.send(named);
            })
            .map_err(|why| Unserved::Threadless { socket, why })?;
    }
    drop(ended);
    match heard.recv() {
        Ok(socket) => Err(Unserved::Ended(socket)),
        Err(_) => Err(Unserved::Unhanded),
    }
}

/// A pause after accepting failed, as [`atomos_journal::accepting`] bids
/// it: until a connection of `front`'s ends -- which gives a descriptor and
/// its memory back, what `EMFILE` wants -- and no longer than the bid's
/// `longest`, where what is wanted is the machine's (`ENFILE`, `ENOMEM`),
/// which no event of the service's says.
fn pause(front: &Front, longest: Duration) {
    let seen = front.given_back();
    front.waited_for_a_slot(seen, longest);
}

#[cfg(test)]
mod tests {
    //! Admission held to its bounds (technique: boundary values --
    //! [`PER_PEER`] of one peer and one more, an IPv6 /64 and an IPv4
    //! address mapped into IPv6 each one peer, each network's share and one
    //! more, the shares adding up to what Unbound takes, a slot given back),
    //! a full share's place given by the connection that waited longest
    //! (technique: state transitions, in the order they waited), a
    //! handshake held to its deadline and its connection free of it after,
    //! a query whose Unbound refuses answered nothing and asked of nothing
    //! else, and a socket handed that is none of IP's streams refused.

    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use atomos_config::schema::dns::SERVED_CONNECTIONS;
    use atomos_cryptography::tls::{Client, ResolverServer, Uninterrupted};
    use atomos_dns::tcp;
    use atomos_ip_address::Prefix;
    use atomos_testkit::timeout::Timeout;

    use super::{
        Crowded, FRAMED_WITHIN, Front, HANDSHAKEN_WITHIN, IDLE, PER_PEER, Peer, Share, Slot,
        Unconnected, Unserved, handed, handshaken, owner, shares,
    };
    use crate::peer::{self, Asker as _};
    use crate::relay::{Unrelayed, Ways};

    /// Unbound's account's uid, as a test's front is told it.
    const UNBOUND: u32 = 101;

    /// A server of its own certificate for `gw.test`, and the certificate.
    fn server() -> (ResolverServer, String) {
        let (certificate, key) =
            atomos_cryptography::tls::NtsServer::self_certified("gw.test").expect("credentials");
        let server =
            ResolverServer::presenting(certificate.as_bytes(), key.expose_secret().as_bytes())
                .expect("a server");
        (server, certificate)
    }

    fn prefix(written: &str) -> Prefix {
        written.parse().expect("a prefix")
    }

    /// A front serving `networks`, every client's connections Unbound takes
    /// shared among them.
    fn front_of(networks: &[Prefix]) -> Arc<Front> {
        Arc::new(Front::new(
            server().0,
            (SocketAddr::from((Ipv4Addr::LOCALHOST, 8853)), UNBOUND),
            SERVED_CONNECTIONS,
            networks,
        ))
    }

    /// A front serving a network of IPv4 and one of IPv6.
    fn front() -> Arc<Front> {
        front_of(&[prefix("192.168.10.0/24"), prefix("2001:db8::/32")])
    }

    fn address(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 168, 10, last))
    }

    /// Host `host` of the network 192.168.`third`.0/24.
    fn on(third: u8, host: usize) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(
            192,
            168,
            third,
            u8::try_from(host).expect("a host of a /24"),
        ))
    }

    #[test]
    fn one_address_is_carried_per_peer_times_at_once_and_its_slot_is_given_back() {
        let front = front();
        let slots: Vec<Slot> = (0..PER_PEER)
            .map(|_| Slot::taken(&front, address(7), None).expect("a slot"))
            .collect();
        assert_eq!(
            Slot::taken(&front, address(7), None).map(drop),
            Err(Crowded::Peer(Peer::of(address(7))))
        );
        assert!(Slot::taken(&front, address(8), None).is_ok());
        drop(slots);
        assert!(Slot::taken(&front, address(7), None).is_ok());
    }

    #[test]
    fn an_ipv6_peer_is_its_slash_64_and_a_mapped_ipv4_address_the_address() {
        let front = front();
        let network: Ipv6Addr = "2001:db8:1:2::".parse().expect("an address");
        let slots: Vec<Slot> = (1..=PER_PEER)
            .map(|host| {
                let host = u128::try_from(host).expect("few");
                let address = Ipv6Addr::from_bits(network.to_bits() + host);
                Slot::taken(&front, IpAddr::V6(address), None).expect("a slot")
            })
            .collect();
        let last: IpAddr = "2001:db8:1:2:ffff:ffff:ffff:ffff"
            .parse()
            .expect("an address");
        let crowded = Slot::taken(&front, last, None).map(drop);
        assert_eq!(crowded, Err(Crowded::Peer(Peer::of(last))));
        assert_eq!(
            crowded.map_err(|crowded| crowded.to_string()),
            Err(format!("{PER_PEER} from 2001:db8:1:2::/64 run already"))
        );
        let next: IpAddr = "2001:db8:1:3::1".parse().expect("an address");
        assert!(Slot::taken(&front, next, None).is_ok(), "the next /64");
        drop(slots);

        let mapped = IpAddr::V6(Ipv4Addr::new(192, 168, 10, 7).to_ipv6_mapped());
        assert_eq!(Peer::of(mapped), Peer::of(address(7)));
        assert_eq!(Peer::of(mapped).to_string(), "192.168.10.7");
        let slots: Vec<Slot> = (0..PER_PEER)
            .map(|_| Slot::taken(&front, address(7), None).expect("a slot"))
            .collect();
        assert_eq!(
            Slot::taken(&front, mapped, None).map(drop),
            Err(Crowded::Peer(Peer::of(address(7))))
        );
        assert!(
            Slot::taken(&front, address(8), None).is_ok(),
            "another address"
        );
        drop(slots);
    }

    #[test]
    fn each_network_is_carried_its_share_and_the_shares_add_up_to_what_unbound_takes() {
        // Derived: as equal as whole connections make them, the first
        // network one more where they do not divide evenly; one network
        // alone has them all.
        let networks = [10, 20, 30].map(|third| prefix(&format!("192.168.{third}.0/24")));
        let [ten, twenty, thirty] = networks;
        let derived: Vec<usize> = shares(SERVED_CONNECTIONS, &networks)
            .iter()
            .map(|share| share.of)
            .collect();
        assert_eq!(derived, [86, 85, 85]);
        assert_eq!(derived.iter().sum::<usize>(), SERVED_CONNECTIONS);
        assert_eq!(
            shares(SERVED_CONNECTIONS, &[ten]),
            [Share {
                network: ten,
                of: SERVED_CONNECTIONS
            }]
        );
        // At each share's bound: full, the next of its network refused, the
        // others still carried; all full, as many run as Unbound takes.
        let front = front_of(&networks);
        let mut slots = Vec::new();
        for (third, network, of) in [(10, ten, 86), (20, twenty, 85), (30, thirty, 85)] {
            for host in 1..=of {
                slots.push(Slot::taken(&front, on(third, host), None).expect("a slot"));
            }
            assert_eq!(
                Slot::taken(&front, on(third, 200), None).map(drop),
                Err(Crowded::Share(Share { network, of }))
            );
        }
        assert_eq!(slots.len(), SERVED_CONNECTIONS);
        // One given back: its network carries one more.
        drop(slots.pop());
        assert!(Slot::taken(&front, on(30, 200), None).is_ok());
    }

    #[test]
    fn a_full_share_s_place_is_given_by_the_connection_that_waited_longest() {
        let lan = prefix("192.168.10.0/24");
        let front = front_of(&[lan, prefix("192.168.20.0/24")]);
        let of = SERVED_CONNECTIONS / 2;
        let slots: Vec<Slot> = (1..=of)
            .map(|host| Slot::taken(&front, on(10, host), None).expect("a slot"))
            .collect();
        let at = |place: usize| slots.get(place).expect("a slot");
        // The second waited, then carried a query again; then the third,
        // the first and the fifth began to wait, in that order.
        at(1).waiting(true);
        at(2).waiting(true);
        at(0).waiting(true);
        at(4).waiting(true);
        at(1).waiting(false);
        let mut newer = Vec::new();
        for (host, gives_way) in [(201, 2), (202, 0), (203, 4)] {
            newer.push(Slot::taken(&front, on(10, host), None).expect("a place given"));
            assert!(at(gives_way).given_way(), "{gives_way}");
        }
        assert!(!at(1).given_way(), "carrying a query: kept");
        assert!(!at(3).given_way(), "never waited: kept");
        // None of it waits any more: the next is refused, and the other
        // network's share stands whole.
        assert_eq!(
            Slot::taken(&front, on(10, 204), None).map(drop),
            Err(Crowded::Share(Share { network: lan, of }))
        );
        let other: Vec<Slot> = (1..=of)
            .map(|host| Slot::taken(&front, on(20, host), None).expect("its share"))
            .collect();
        // A slot that gave way, given back, frees no place a second time.
        drop(slots);
        assert_eq!(newer.len() + other.len(), of + 3);
        let back: Vec<Slot> = (1..=of - 3)
            .map(|host| Slot::taken(&front, on(10, host), None).expect("a place"))
            .collect();
        assert_eq!(
            Slot::taken(&front, on(10, 250), None).map(drop),
            Err(Crowded::Share(Share { network: lan, of }))
        );
        drop((back, newer, other));
    }

    #[test]
    fn a_client_of_no_served_network_is_refused_and_a_mapped_address_is_its_ipv4_one() {
        let front = front();
        let stranger = IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9));
        assert_eq!(
            Slot::taken(&front, stranger, None).map(drop),
            Err(Crowded::Unserved(stranger))
        );
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 168, 10, 7).to_ipv6_mapped());
        assert!(Slot::taken(&front, mapped, None).is_ok());
    }

    #[test]
    fn a_failed_accept_waits_for_a_connection_given_back_and_no_longer_than_its_bid() {
        // State transitions: a slot given back before the wait ends it at
        // once, however long its bound; one given back while another thread
        // waits ends that wait; none given back, the bound alone ends it.
        let front = front();
        let slot = Slot::taken(&front, address(7), None).expect("a slot");
        let seen = front.given_back();
        drop(slot);
        assert!(front.waited_for_a_slot(seen, Timeout::Answer.duration()));
        let slot = Slot::taken(&front, address(7), None).expect("a slot");
        let seen = front.given_back();
        let waiting = Arc::clone(&front);
        let waiter =
            std::thread::spawn(move || waiting.waited_for_a_slot(seen, Timeout::Answer.duration()));
        drop(slot);
        assert!(waiter.join().expect("the waiter returns"));
        let seen = front.given_back();
        assert!(!front.waited_for_a_slot(seen, Duration::ZERO));
    }

    #[test]
    fn a_handshake_ends_at_its_deadline_long_before_a_step_s_own_bound() {
        // Boundary value: a client that sends the first bytes of its hello
        // and then nothing, its handshake's deadline reached, is ended at
        // once -- not at the end of IDLE, which bounds each step alone and
        // which the handshake would wait out for the rest of its hello. That
        // a peer that sends a byte just inside each step is ended by the
        // deadline all the same is the deadline's own test,
        // atomos-cryptography's
        // `a_deadline_ends_an_exchange_whose_every_read_is_within_its_bound`.
        let front = front();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let mut client =
            TcpStream::connect(listener.local_addr().expect("its address")).expect("connected");
        let (accepted, _) = listener.accept().expect("accepted");
        // A handshake record's header, TLS 1.0 as a hello's says, and no more.
        std::io::Write::write_all(&mut client, &[0x16, 0x03, 0x01]).expect("sent");
        let started = Instant::now();
        let ended = handshaken(&front.server, accepted, started);
        let took = started.elapsed();
        assert!(ended.is_err(), "no handshake of three bytes");
        assert!(
            took < IDLE,
            "ended by a step's bound, not the deadline: {took:?}"
        );
    }

    #[test]
    fn a_connection_is_held_to_no_deadline_of_its_handshake_once_it_is_done() {
        // The handshake's deadline taken away once it is done, so that a
        // query that comes after HANDSHAKEN_WITHIN is carried as one that
        // comes at once: read back from the socket, none, and a query
        // carried over it to an Unbound of the test's own.
        let (server, certificate) = server();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let at = listener.local_addr().expect("its address");
        let client = std::thread::spawn(move || {
            let client = Client::trusting_only(certificate.as_bytes()).expect("a client");
            let socket = TcpStream::connect(at).expect("connected");
            let mut tls = client
                .connect(
                    "gw.test",
                    Uninterrupted::new(socket, Timeout::Answer.duration()),
                )
                .expect("a handshake");
            tcp::write(&mut tls, b"query").expect("asked");
            let answer = tcp::read(&mut tls).expect("answered");
            tls.close();
            answer
        });
        let (accepted, _) = listener.accept().expect("accepted");
        let mut tls =
            handshaken(&server, accepted, Instant::now() + HANDSHAKEN_WITHIN).expect("a handshake");
        assert_eq!(tls.get_mut().deadline(), None);
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let unbound = std::thread::spawn(move || {
            let mut theirs = theirs;
            let asked = tcp::read(&mut theirs).expect("asked");
            tcp::write(&mut theirs, b"answer").expect("answered");
            asked
        });
        let mut ours = Uninterrupted::new(ours, Timeout::Answer.duration());
        let answered = crate::relay::relayed(
            &mut tls,
            &mut ours,
            &mut Ways {
                framed: FRAMED_WITHIN,
                reconnected: &mut || Err(std::io::Error::other("asked once")),
                waiting: &|_| {},
            },
        )
        .expect("relayed");
        assert_eq!(answered, 1);
        assert_eq!(
            unbound.join().expect("Unbound's end"),
            Some(b"query".to_vec())
        );
        assert_eq!(client.join().expect("the client"), Some(b"answer".to_vec()));
    }

    #[test]
    fn a_query_whose_unbound_refuses_its_connection_is_answered_nothing_and_asked_of_no_other() {
        // Beyond the wall before Unbound's answers (the coordinator's
        // ruling of 2026-12-29): where Unbound's port takes no connection
        // -- Unbound stopped and nobody bound there -- the client's
        // connection ends with no answer, and nothing else is asked: the
        // front's one way on is Unbound's address, which its end names.
        let (server, certificate) = server();
        // A port of the loopback bound and let go again: refused.
        let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("a port")
            .local_addr()
            .expect("its address");
        let front = Arc::new(Front::new(
            server,
            (closed, UNBOUND),
            SERVED_CONNECTIONS,
            &[prefix("127.0.0.0/8")],
        ));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let at = listener.local_addr().expect("its address");
        let client = std::thread::spawn(move || {
            let client = Client::trusting_only(certificate.as_bytes()).expect("a client");
            let socket = TcpStream::connect(at).expect("connected");
            let mut tls = client
                .connect(
                    "gw.test",
                    Uninterrupted::new(socket, Timeout::Answer.duration()),
                )
                .expect("a handshake");
            // The front may have closed before the query is written: what
            // is read is all that counts.
            tcp::write(&mut tls, b"query").ok();
            tcp::read(&mut tls).ok().flatten()
        });
        let (accepted, _) = listener.accept().expect("accepted");
        let slot = Slot::taken(&front, IpAddr::V4(Ipv4Addr::LOCALHOST), None).expect("its slot");
        let ended = super::connection(&slot, accepted).expect_err("Unbound refused");
        assert!(
            matches!(&ended, Unconnected::Unreached { at, .. } if *at == closed),
            "{}",
            atomos_error::said(&ended)
        );
        drop(slot);
        assert_eq!(client.join().expect("the client"), None, "an answer came");
    }

    #[test]
    fn unbound_s_account_is_read_from_the_database_and_root_s_never_taken() {
        // Technique: equivalence partitioning -- the account named, root's,
        // one the database lacks, and a line that is no entry passed over.
        let passwd = "root:x:0:0:root:/root:/bin/sh\nbroken line\nunbound:x:101:101::/var/lib/\
                      unbound:/usr/sbin/nologin\n";
        assert_eq!(owner(passwd, "unbound"), Some(UNBOUND));
        assert_eq!(owner(passwd, "root"), None);
        assert_eq!(owner(passwd, "nobody"), None);
    }

    #[test]
    fn the_kernel_says_root_s_of_an_end_nobody_accepted_and_the_acceptor_s_once_accepted() {
        // The measurement of 2026-12-29 (`crate::peer`), held on the
        // machine that runs the test, by the kernel's own answer: a
        // connection waiting in its listener's queue is root's, uid 0, and
        // once this process accepts it, this process's account's. An Unbound
        // slow to accept is asked again and taken at its first answer after
        // the accept; an account that is not Unbound's is never taken.
        // Technique: state transitions of the other end. Oracle: the
        // kernel's sockets' diagnostics.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let theirs = listener.local_addr().expect("its address");
        let ours_of = |stream: &TcpStream| stream.local_addr().expect("its address");
        let ours = TcpStream::connect(theirs).expect("connected");
        let mut kernel = peer::Kernel::new().expect("the kernel's sockets asked");
        // Root's, or not there yet where the kernel has not made the end
        // of the handshake's last segment by the time it is asked.
        let unaccepted = kernel.holder(theirs, ours_of(&ours)).expect("asked");
        assert!(matches!(unaccepted, None | Some(0)), "{unaccepted:?}");
        let account = atomos_syscall::process::getuid().as_raw();
        let (_accepted, _) = listener.accept().expect("accepted");
        assert_eq!(
            kernel.holder(theirs, ours_of(&ours)).expect("asked"),
            Some(account)
        );
        // Accepted between the first question and the second: two
        // questions, one wait.
        for owner in [account, account.wrapping_add(1)] {
            let ours = TcpStream::connect(theirs).expect("connected");
            // Accepted at the first wait, and held: an end its acceptor
            // closed is nobody's again. No time left after it.
            let mut accepted = None;
            let proven = peer::unbound_s(&mut kernel, (ours_of(&ours), theirs), owner, &mut |_| {
                if accepted.is_some() {
                    return false;
                }
                accepted = listener.accept().ok();
                accepted.is_some()
            });
            if owner == account && account != 0 {
                assert!(matches!(proven, Ok(1 | 2)), "{proven:?}");
            } else {
                assert!(
                    matches!(proven, Err(peer::Unproven::Untaken(Some(uid))) if uid == account),
                    "{proven:?}"
                );
            }
        }
    }

    #[test]
    fn nothing_handed_to_this_process_is_said_so() {
        for (pid, count) in [
            (None, Some("1")),
            (Some("1"), Some("1")),
            (Some("7"), None),
            (Some("7"), Some("0")),
            (Some("7"), Some("x")),
        ] {
            assert!(
                matches!(handed(pid, count, 7), Err(Unserved::Unhanded)),
                "{pid:?} {count:?}"
            );
        }
    }

    #[test]
    fn whose_an_end_is_its_cause_says() {
        let handshake = Unconnected::Handshake(atomos_cryptography::tls::Error::Unasked);
        assert!(handshake.the_client_s());
        let unreached = Unconnected::Unreached {
            at: SocketAddr::from((Ipv4Addr::LOCALHOST, 8853)),
            why: std::io::Error::other("refused"),
        };
        assert!(!unreached.the_client_s());
        assert_eq!(
            atomos_error::said(&unreached),
            "Unbound could not be reached at 127.0.0.1:8853: refused"
        );
        assert!(!Unconnected::Relayed(Unrelayed::Unanswered).the_client_s());
    }
}
