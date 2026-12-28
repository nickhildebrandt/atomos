// SPDX-License-Identifier: Apache-2.0

//! The service: the sockets systemd binds for it on port 853 of each
//! address the machine serves (`LISTEN_FDS`) -- never bound here, so that
//! it holds no capability -- each accepted on a thread of its own, every
//! connection on a thread of its own, [`CONNECTIONS`] at once at most and
//! [`PER_PEER`] of one address; one more is closed at once. A connection's
//! handshake is done under the certificate and key systemd's credentials
//! hold ([`crate::CERTIFICATE`], [`crate::KEY`]),
//! read by [`atomos_secret::credential`]; then Unbound is asked over the
//! loopback, the connection begun with the client's address
//! ([`crate::proxy`]), and the client's queries carried ([`crate::relay`])
//! until it closes. Each step of a client -- of its handshake, and each
//! read of a query -- waits for it no longer than [`IDLE`].
//!
//! The firewall's limit of new connections per source is the one rate
//! limit (Q-634's opening): the service bounds those at once.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use atomos_cryptography::tls::{self, ResolverServer, Uninterrupted};
use atomos_error::said;
use atomos_journal::Priority;
use atomos_secret::credential;
use atomos_syscall::net::{AddressFamily, SocketType, sockopt};
use atomos_syscall_process::Errno;

use crate::proxy;
use crate::relay::{self, Unrelayed};

/// How many connections are carried at once, from every client: what a
/// router's machines keep open -- Unbound keeps at most ten to a server it
/// forwards to over TLS (`outgoing-num-tcp`) -- many times over, a thread
/// apiece, whose stack's pages are taken only as it touches them.
pub const CONNECTIONS: usize = 256;

/// How many of one address are carried at once: a machine's Unbound's ten,
/// and room for a second resolver beside it.
pub const PER_PEER: usize = 16;

/// How long a client may stay silent -- within its handshake, or between
/// two queries -- before its connection is closed: Unbound's own
/// `tcp-idle-timeout`, 30 s.
pub const IDLE: Duration = Duration::from_secs(30);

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
/// takes the connections, and the connections at once -- each given back
/// said to whoever waits for one ([`Front::waited_for_a_slot`]).
#[derive(Debug)]
pub struct Front {
    server: ResolverServer,
    unbound: SocketAddr,
    active: Mutex<Active>,
    freed: Condvar,
}

impl Front {
    /// Connections served under `server`, carried to Unbound at `unbound`.
    #[must_use]
    pub fn new(server: ResolverServer, unbound: SocketAddr) -> Self {
        Self {
            server,
            unbound,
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

/// The connection `stream`, served: its handshake, Unbound asked with its
/// client's address, and its queries carried until it closes -- how many
/// were.
///
/// # Errors
///
/// [`Unconnected`] for what ended it first.
pub fn connection(front: &Front, stream: TcpStream) -> Result<u64, Unconnected> {
    let client = stream.peer_addr().map_err(Unconnected::Unaddressed)?;
    let local = stream.local_addr().map_err(Unconnected::Unaddressed)?;
    let mut tls = front
        .server
        .accept(Uninterrupted::new(stream, IDLE))
        .map_err(Unconnected::Handshake)?;
    let unreached = |why| Unconnected::Unreached {
        at: front.unbound,
        why,
    };
    let unbound =
        TcpStream::connect_timeout(&front.unbound, CONNECTED_WITHIN).map_err(unreached)?;
    let mut unbound = Uninterrupted::new(unbound, ANSWERED_WITHIN);
    std::io::Write::write_all(&mut unbound, &proxy::header(client, local)).map_err(unreached)?;
    let answered = relay::relayed(&mut tls, &mut unbound)?;
    tls.close();
    Ok(answered)
}

/// The connections running: in all, and of each address.
#[derive(Debug, Default)]
struct Active {
    /// In all.
    all: usize,
    /// Of each address that runs any.
    of: HashMap<IpAddr, usize>,
    /// How many were given back, ever.
    given_back: u64,
}

/// Why a connection found no slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Crowded {
    /// [`CONNECTIONS`] run already.
    #[error("{CONNECTIONS} run already")]
    All,
    /// [`PER_PEER`] of its address run already.
    #[error("{PER_PEER} from {0} run already")]
    Peer(IpAddr),
}

/// One of the connections at once, given back as it ends.
#[derive(Debug)]
pub struct Slot {
    front: Arc<Front>,
    peer: IpAddr,
}

impl Slot {
    /// A slot of `front`'s for a connection of `peer`, where one is free:
    /// fewer than [`CONNECTIONS`] run, and fewer than [`PER_PEER`] of
    /// `peer`.
    ///
    /// # Errors
    ///
    /// [`Crowded`] where none is.
    pub fn taken(front: &Arc<Front>, peer: IpAddr) -> Result<Self, Crowded> {
        let mut running = front.active.lock().unwrap_or_else(PoisonError::into_inner);
        if running.all >= CONNECTIONS {
            return Err(Crowded::All);
        }
        let of_peer = running.of.entry(peer).or_insert(0);
        if *of_peer >= PER_PEER {
            return Err(Crowded::Peer(peer));
        }
        *of_peer += 1;
        running.all += 1;
        Ok(Self {
            front: Arc::clone(front),
            peer,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut running = self
            .front
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        running.all -= 1;
        // A slot taken counted its address once: at least one is there.
        let left = running.of.get(&self.peer).map_or(0, |of_peer| of_peer - 1);
        if left == 0 {
            running.of.remove(&self.peer);
        } else {
            running.of.insert(self.peer, left);
        }
        running.given_back = running.given_back.wrapping_add(1);
        drop(running);
        self.front.freed.notify_all();
    }
}

/// What a line of the service says, as its journal reads it.
pub fn say(priority: Priority, text: &str) {
    atomos_journal::say(priority, &format!("atomos-resolver-tls: {text}"));
}

/// `stream` served on a thread of its own, where a slot is free and a
/// thread can be made: closed at once otherwise, and said.
fn answered(front: &Arc<Front>, stream: TcpStream) {
    let Ok(peer) = stream.peer_addr() else {
        return;
    };
    let slot = match Slot::taken(front, peer.ip()) {
        Ok(slot) => slot,
        Err(crowded) => {
            say(
                Priority::Warning,
                &format!(
                    "a connection from {peer} closed at once: {}",
                    said(&crowded)
                ),
            );
            return;
        }
    };
    let work = move || {
        let outcome = connection(&slot.front, stream);
        let front = Arc::clone(&slot.front);
        // Its place free before its end is said.
        drop(slot);
        drop(front);
        match outcome {
            Ok(_) => {}
            Err(ended) if ended.the_client_s() => say(
                Priority::Notice,
                &format!("a connection from {peer} ended: {}", said(&ended)),
            ),
            Err(ended) => say(
                Priority::Warning,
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
    //! Admission held to its two bounds (technique: boundary values --
    //! [`PER_PEER`] of one address and one more, [`CONNECTIONS`] in all
    //! and one more, a slot given back), and a socket handed that is none
    //! of IP's streams refused.

    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use atomos_cryptography::tls::ResolverServer;
    use atomos_testkit::timeout::Timeout;

    use super::{CONNECTIONS, Crowded, Front, PER_PEER, Slot, Unconnected, Unserved, handed};
    use crate::relay::Unrelayed;

    fn front() -> Arc<Front> {
        let (certificate, key) =
            atomos_cryptography::tls::NtsServer::self_certified("gw.test").expect("credentials");
        let server =
            ResolverServer::presenting(certificate.as_bytes(), key.expose_secret().as_bytes())
                .expect("a server");
        Arc::new(Front::new(
            server,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 8853)),
        ))
    }

    fn address(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 168, 10, last))
    }

    #[test]
    fn one_address_is_carried_per_peer_times_at_once_and_its_slot_is_given_back() {
        let front = front();
        let slots: Vec<Slot> = (0..PER_PEER)
            .map(|_| Slot::taken(&front, address(7)).expect("a slot"))
            .collect();
        assert_eq!(
            Slot::taken(&front, address(7)).map(drop),
            Err(Crowded::Peer(address(7)))
        );
        assert!(Slot::taken(&front, address(8)).is_ok());
        drop(slots);
        assert!(Slot::taken(&front, address(7)).is_ok());
    }

    #[test]
    fn every_address_together_is_carried_connections_times_at_once() {
        let front = front();
        let slots: Vec<Slot> = (0..CONNECTIONS)
            .map(|at| {
                let peer = IpAddr::V4(Ipv4Addr::from(
                    0x0a00_0000 + u32::try_from(at).expect("few"),
                ));
                Slot::taken(&front, peer).expect("a slot")
            })
            .collect();
        assert_eq!(Slot::taken(&front, address(9)).map(drop), Err(Crowded::All));
        drop(slots);
        assert!(Slot::taken(&front, address(9)).is_ok());
    }

    #[test]
    fn a_failed_accept_waits_for_a_connection_given_back_and_no_longer_than_its_bid() {
        // State transitions: a slot given back before the wait ends it at
        // once, however long its bound; one given back while another thread
        // waits ends that wait; none given back, the bound alone ends it.
        let front = front();
        let slot = Slot::taken(&front, address(7)).expect("a slot");
        let seen = front.given_back();
        drop(slot);
        assert!(front.waited_for_a_slot(seen, Timeout::Answer.duration()));
        let slot = Slot::taken(&front, address(7)).expect("a slot");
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
