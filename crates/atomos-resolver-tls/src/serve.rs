// SPDX-License-Identifier: Apache-2.0

//! The service: the sockets systemd binds for it on port 853 of each
//! address the machine serves (`LISTEN_FDS`) -- never bound here, so that
//! it holds no capability -- every one accepted on one loop ([`serve`]),
//! every connection on a thread of its own, as many at once as Unbound
//! takes at most ([`Front::new`]) and [`PER_PEER`] of one [`Peer`]; one
//! more is closed at once. A connection's handshake is done under the
//! certificate and key systemd's credentials hold ([`crate::CERTIFICATE`],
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
//!
//! No certificate is presented outside its validity (decision 0392, the
//! coordinator's ruling D-20261231-2226): each connection is judged as it
//! is taken, before a byte of TLS, by the machine's wall clock against the
//! times every certificate the server shows is valid at
//! ([`ResolverServer::window`]), and one taken outside them -- or while the
//! front was given no certificate a server could be made of -- is closed at
//! once, its handshake never begun. The front does not end for it: a clock
//! wrong at its start -- a dead battery, or not synchronised yet -- makes a
//! good certificate look ended or not begun, and the clock set right serves
//! it again at the next connection. It says so once at critical as it stops
//! serving, and once more as it serves again, never between
//! ([`Front::given`]). Judged at each connection, a step of the wall clock
//! the loop's monotonic timers never see is judged as soon as it matters.
//!
//! A certificate reaches the front at its start alone: systemd's
//! credentials are read once, from a directory systemd fixes as it starts
//! the unit, and the keyring, which issues another as the one given nears
//! its end, restarts every unit it gave one to, this one among them. So in
//! production a new certificate given while it runs is a start anew;
//! within the process it is [`Front::given`], which the start calls and
//! which judges the certificate given at once.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atomos_accounts::Database;
use atomos_cryptography::tls::{self, ResolverServer, Stream, Uninterrupted, Window};
use atomos_error::said;
use atomos_event_loop::{EventLoop, Ping, Stop, make_ping};
use atomos_ip_address::Prefix;
use atomos_journal::entry::Entry;
use atomos_journal::field::{Field, Personal};
use atomos_journal::message::PEER_ADDRESS;
use atomos_journal::message::resolver_tls::{
    DNS_OVER_TLS_CLIENT_ENDED, DNS_OVER_TLS_CROWDED, DNS_OVER_TLS_GIVEN_WAY,
    DNS_OVER_TLS_NO_VALID_CERTIFICATE, DNS_OVER_TLS_SERVING_AGAIN, DNS_OVER_TLS_THREADLESS,
    DNS_OVER_TLS_UNANSWERED,
};
use atomos_journal::notify::{Supervisor, Watch};
use atomos_journal::{Journal, Priority};
use atomos_secret::credential;
use atomos_serving::accepting::{Accepted, Accepting, Listener};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::io::{Inheritance, retry_on_intr};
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

/// Why the service does not start, or ends -- or, of its certificate and
/// key ([`Unserved::Credential`], [`Unserved::Tls`]), why it serves no
/// connection while it runs ([`Front::ungiven`]).
#[derive(Debug, thiserror::Error)]
pub enum Unserved {
    /// systemd handed it no socket.
    #[error("it is started by its sockets alone, and systemd handed it none")]
    Unhanded,
    /// The sockets systemd handed could not be taken.
    #[error("the sockets systemd handed could not be taken")]
    Untaken(#[source] Inheritance),
    /// A socket that is no stream socket of IP.
    #[error("a socket systemd handed is no stream socket of IPv4 or IPv6")]
    Kind,
    /// What the kernel said of a socket handed.
    #[error("a socket systemd handed")]
    Socket(#[source] Errno),
    /// Its certificate or key, systemd's credentials, could not be read.
    #[error("its certificate and key are systemd's credentials")]
    Credential(#[from] credential::Error),
    /// The keyring gave it no certificate or no key at this start: systemd
    /// handed the words it hands for a credential whose source gave nothing
    /// ([`credential::NOT_GIVEN`]).
    #[error("the keyring gave it no certificate and key at this start")]
    Ungiven,
    /// No TLS server could be made of them.
    #[error("no server of DNS over TLS could be made of its certificate and key")]
    Tls(#[source] tls::Error),
    /// A socket could not be made not to wait, as its loop accepts.
    #[error("the socket {socket} could not be made not to wait")]
    Blocking {
        /// The socket's address.
        socket: String,
        /// What the system said.
        #[source]
        why: std::io::Error,
    },
    /// The loop that accepts on the sockets failed: it could not be made,
    /// a socket could not be watched, or a wait failed.
    #[error("the loop that accepts on its sockets failed")]
    Loop(#[source] atomos_event_loop::Error),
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

/// The sockets systemd handed the process -- taken before the process
/// opens any of its own, once a process, as
/// [`atomos_syscall::io::take_inherited`] takes them -- each a stream
/// socket of IP.
///
/// # Errors
///
/// [`Unserved::Untaken`] where what was handed could not be taken,
/// [`Unserved::Unhanded`] where nothing was, and [`Unserved::Kind`] or
/// [`Unserved::Socket`] for one that is no stream socket of IP.
pub fn handed() -> Result<Vec<TcpListener>, Unserved> {
    let handed = atomos_syscall::io::take_inherited(&[])
        .map_err(Unserved::Untaken)?
        .listening();
    if handed.is_empty() {
        return Err(Unserved::Unhanded);
    }
    handed
        .into_iter()
        .map(|(_name, socket)| listener(socket))
        .collect()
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
/// [`Unserved::Credential`], [`Unserved::Ungiven`] where either is the
/// words systemd hands for a credential not given, or [`Unserved::Tls`].
pub fn credentialed(directory: Option<&Path>) -> Result<ResolverServer, Unserved> {
    let read = |name: &str| -> Result<_, Unserved> {
        credential::given_bytes(directory, name)?.ok_or(Unserved::Ungiven)
    };
    let certificate = read(crate::CERTIFICATE)?;
    let key = read(crate::KEY)?;
    ResolverServer::presenting(certificate.expose_secret(), key.expose_secret())
        .map_err(Unserved::Tls)
}

/// What every connection is served with: the TLS server it was given and
/// whether it serves under it now, where Unbound takes the connections,
/// each served network's share of them, and the connections at once --
/// each given back said to whoever waits for one
/// ([`Front::waited_for_a_slot`]), and to the loop that accepts
/// ([`serve`]).
#[derive(Debug)]
pub struct Front {
    /// The server of the certificate given last, and whether the front
    /// said it serves nothing: judged at each connection and at each
    /// certificate given.
    presenting: Mutex<Presenting>,
    /// The clock that judges it, and the journal it says its judgement in.
    judge: Judge,
    unbound: SocketAddr,
    /// Unbound's account, by its uid: the one whose end of a connection
    /// to [`Self::unbound`] is sent a byte ([`crate::peer`]).
    owner: u32,
    shares: Vec<Share>,
    /// How long a connection's handshake is given in all:
    /// [`HANDSHAKEN_WITHIN`].
    handshaken_within: Duration,
    active: Mutex<Active>,
    freed: Condvar,
    /// What wakes the loop that accepts ([`serve`]) as a connection is
    /// given back, where one runs: a socket a failure paused accepts again
    /// at once.
    woken: Mutex<Option<Ping>>,
}

/// The certificate a front presents, as it was last judged.
#[derive(Debug, Default)]
struct Presenting {
    /// The server of the certificate given last, where one was.
    server: Option<Arc<ResolverServer>>,
    /// Whether the front said it serves no connection
    /// ([`DNS_OVER_TLS_NO_VALID_CERTIFICATE`]) and has not said since that
    /// it serves again ([`DNS_OVER_TLS_SERVING_AGAIN`]).
    refusing: bool,
}

/// The wall clock a front judges its certificate by, and the journal it
/// says its judgement in: the machine's and the process's -- or a test's,
/// whose clock it sets and whose journal it reads.
struct Judge {
    /// What the time is.
    clock: Box<dyn Fn() -> SystemTime + Send + Sync>,
    /// Where the front says it stops serving and serves again.
    journal: Mutex<Box<dyn Journal + Send>>,
}

impl Default for Judge {
    /// The machine's clock, and the process's journal.
    fn default() -> Self {
        Self {
            clock: Box::new(SystemTime::now),
            journal: Mutex::new(Box::new(atomos_journal::Process)),
        }
    }
}

impl fmt::Debug for Judge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Judge").finish_non_exhaustive()
    }
}

impl Judge {
    /// `text`, an instance of `message`, said at `priority` in its journal.
    fn say(&self, priority: Priority, message: &'static atomos_catalogue::Entry, text: &str) {
        self.journal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .say(priority, message, text);
    }

    /// `text`, an instance of `message`, said at `priority` in its journal
    /// of a connection from `peer`: its client's address and port in the
    /// entry's [`PEER_ADDRESS`] field alone, classed `Personal` -- a device
    /// on a network the machine serves, which alone is pseudonymised where
    /// an entry leaves the machine (decision 0160) -- and never in the
    /// text, which says the finding alone (D-20261231-0708).
    fn said_of(
        &self,
        priority: Priority,
        message: &'static atomos_catalogue::Entry,
        text: &str,
        peer: SocketAddr,
    ) {
        let peer = peer.to_string();
        let fields = [Field::new(PEER_ADDRESS, &Personal(peer.as_str()))];
        self.journal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record(&Entry::new(priority, message, text).with(&fields));
    }

    /// `dns-over-tls-no-valid-certificate`, said `text`: the front serves no
    /// connection until a certificate valid now is given -- critical. The
    /// one place the message is said (C-WARNINGS-2), for the certificate
    /// not given and the one given not valid now.
    #[track_caller]
    fn no_valid_certificate(&self, text: &str) {
        self.say(Priority::Critical, &DNS_OVER_TLS_NO_VALID_CERTIFICATE, text);
    }

    /// `dns-over-tls-crowded`, said `text` of a connection from `peer`: it
    /// was closed at once -- a warning. The one place the message is said
    /// (C-WARNINGS-2), for its socket not held and no slot free.
    #[track_caller]
    fn crowded(&self, text: &str, peer: SocketAddr) {
        self.said_of(Priority::Warning, &DNS_OVER_TLS_CROWDED, text, peer);
    }

    /// What the clock says, in whole seconds since 1970 -- before it,
    /// below none.
    fn now(&self) -> i64 {
        let whole = |seconds: u64| i64::try_from(seconds).unwrap_or(i64::MAX);
        match (self.clock)().duration_since(UNIX_EPOCH) {
            Ok(since) => whole(since.as_secs()),
            Err(before) => -whole(before.duration().as_secs()),
        }
    }
}

/// `at`, seconds since 1970, as a certificate's times are written for a
/// person to read: `Dec 19 10:00:00 2036 GMT`.
fn written(at: i64) -> String {
    atomos_cryptography::certificate::written(at)
        .unwrap_or_else(|_| format!("{at} seconds after 1970"))
}

/// Why `window` holds no `now`, or that it does, as a front says it: the
/// certificate's dates against what the clock says.
fn dates(window: Window, now: i64) -> String {
    format!(
        "its certificate is valid from {} until {}, and the clock says {}",
        written(window.begins),
        written(window.ends),
        written(now)
    )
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
    /// Connections carried to Unbound at `unbound`, at most `connections`
    /// at once, every client's together: as many as Unbound takes there
    /// (`incoming-num-tcp`), which its unit says from the number Unbound's
    /// configuration is written with
    /// (`atomos_config::schema::dns::SERVED_CONNECTIONS`), so that none
    /// waits on Unbound for a place -- shared among the served `networks`
    /// ([`shares`]). None is served until it is given a certificate
    /// ([`Front::given`]); every connection is closed at once until then.
    #[must_use]
    pub fn new(
        (unbound, owner): (SocketAddr, u32),
        connections: usize,
        networks: &[Prefix],
    ) -> Self {
        Self {
            presenting: Mutex::new(Presenting::default()),
            judge: Judge::default(),
            unbound,
            owner,
            shares: shares(connections, networks),
            handshaken_within: HANDSHAKEN_WITHIN,
            active: Mutex::new(Active::default()),
            freed: Condvar::new(),
            woken: Mutex::new(None),
        }
    }

    /// The same front, each handshake given `within` in all rather than
    /// [`HANDSHAKEN_WITHIN`]: a test's, whose silent client is given up in
    /// a moment.
    #[cfg(test)]
    const fn handshaking_within(mut self, within: Duration) -> Self {
        self.handshaken_within = within;
        self
    }

    /// The same front, its certificate judged by `clock` and its judgement
    /// said in `journal`: a test's, which sets the clock and reads what was
    /// said.
    #[cfg(test)]
    fn judged_by(
        mut self,
        clock: impl Fn() -> SystemTime + Send + Sync + 'static,
        journal: impl Journal + Send + 'static,
    ) -> Self {
        self.judge = Judge {
            clock: Box::new(clock),
            journal: Mutex::new(Box::new(journal)),
        };
        self
    }

    /// `server` given: every connection from now on is served under its
    /// certificate while the clock says a time inside its window
    /// ([`ResolverServer::window`]), and closed before its handshake
    /// outside it. Judged at once, as at each connection: where the
    /// certificate given is not valid now and the front has not said so
    /// yet, it says at critical that it serves nothing
    /// ([`DNS_OVER_TLS_NO_VALID_CERTIFICATE`]); where it said so and this
    /// one is valid, that it serves again ([`DNS_OVER_TLS_SERVING_AGAIN`]).
    /// A connection already served keeps the server its handshake was done
    /// under.
    ///
    /// The certificate a front starts with is given so; one the keyring
    /// issues anew reaches the front by its start anew, which the keyring
    /// asks systemd for.
    pub fn given(&self, server: ResolverServer) {
        let mut presenting = self
            .presenting
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        presenting.server = Some(Arc::new(server));
        // Said as it is judged; the server is the connections' to take.
        self.judged(&mut presenting);
    }

    /// No certificate given, for `why`: none of systemd's credentials, or
    /// none a server could be made of. The front serves no connection --
    /// each closed before its handshake, as one outside a certificate's
    /// window is -- and says so once at critical
    /// ([`DNS_OVER_TLS_NO_VALID_CERTIFICATE`]), until a certificate valid
    /// now is given ([`Front::given`]): at its start anew, once the keyring
    /// gives one.
    pub fn ungiven(&self, why: &Unserved) {
        let mut presenting = self
            .presenting
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        presenting.server = None;
        if !presenting.refusing {
            presenting.refusing = true;
            self.judge.no_valid_certificate(&format!(
                "no certificate was given: {}: no connection is served until a certificate valid \
                 now is given (decision 0392)",
                said(why)
            ));
        }
    }

    /// The server a connection taken now is served under: the one given
    /// last, where the clock says a time inside its window -- none
    /// otherwise, and none where none was given.
    fn presented(&self) -> Option<Arc<ResolverServer>> {
        let mut presenting = self
            .presenting
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.judged(&mut presenting)
    }

    /// The server of `presenting`, judged by the clock now: where it is
    /// valid, the server, and said once as the front serves again after it
    /// served nothing; where it is not, none, and said once at critical as
    /// the front stops serving. A time inside the window is at its start or
    /// after, and before its end ([`Window::holds`]'s rule).
    fn judged(&self, presenting: &mut Presenting) -> Option<Arc<ResolverServer>> {
        let server = Arc::clone(presenting.server.as_ref()?);
        let (window, now) = (server.window(), self.judge.now());
        if window.begins <= now && now < window.ends {
            if presenting.refusing {
                presenting.refusing = false;
                self.judge.say(
                    Priority::Notice,
                    &DNS_OVER_TLS_SERVING_AGAIN,
                    &format!("{}: connections are served again", dates(window, now)),
                );
            }
            return Some(server);
        }
        if !presenting.refusing {
            presenting.refusing = true;
            self.judge.no_valid_certificate(&format!(
                "{}: no connection is served until a certificate valid now is given or the clock \
                 is set right (decision 0392)",
                dates(window, now)
            ));
        }
        None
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

/// The connection `stream`, served in `slot` under `server`, the one its
/// front presented as it was taken: its handshake, Unbound asked with its
/// client's address, and its queries carried until it closes -- how many
/// were.
///
/// # Errors
///
/// [`Unconnected`] for what ended it first.
pub fn connection(
    slot: &Slot,
    server: &ResolverServer,
    stream: TcpStream,
) -> Result<u64, Unconnected> {
    let front = &slot.front;
    let client = stream.peer_addr().map_err(Unconnected::Unaddressed)?;
    let local = stream.local_addr().map_err(Unconnected::Unaddressed)?;
    let mut tls = handshaken(server, stream, Instant::now() + front.handshaken_within)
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
            &mut atomos_peer::tcp::Kernel::new()?,
            (ours, front.unbound),
            front.owner,
            &mut |wait| waited_on(&unbound, began + CONNECTED_WITHIN, wait),
        )
        .map_err(std::io::Error::other)?;
        let mut unbound = Uninterrupted::new(unbound, ANSWERED_WITHIN);
        std::io::Write::write_all(&mut unbound, &proxy::header(client, local))?;
        Ok(unbound)
    };
    // Every end the front makes once the handshake is done is TLS's own,
    // its `close_notify` sent -- Unbound out of reach, or what it carried
    // ended -- as RFC 8446 section 6.1 asks of the end that closes: a
    // client tells it from a connection cut short, which it would read as
    // the front's fault (decision 0261).
    let mut unbound = match connected() {
        Ok(unbound) => unbound,
        Err(why) => {
            tls.close();
            return Err(Unconnected::Unreached {
                at: front.unbound,
                why,
            });
        }
    };
    let answered = relay::relayed(
        &mut tls,
        &mut unbound,
        &mut relay::Ways {
            framed: FRAMED_WITHIN,
            reconnected: &mut connected,
            waiting: &|waiting| slot.waiting(waiting),
        },
    );
    tls.close();
    Ok(answered?)
}

/// A wait between two questions of whose `stream`'s other end is: on
/// `stream` itself (`poll(2)`, its read timeout left as it is) for at most
/// `wait`, and no later than `deadline` -- whether time is left to ask
/// again. A byte from the other end, or its end, ends the wait with none
/// left: Unbound sends nothing before it is asked, and an end gone needs no
/// question.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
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
    running: BTreeMap<u64, Running>,
    /// The number the next slot is given.
    next: u64,
    /// The turn the next connection that begins to wait is given: the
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
    /// does -- from its start, its handshake counted -- none while it
    /// carries one.
    waiting: Option<u64>,
    /// Its socket, which a new connection of its network's closes where
    /// this one has waited longest of a full share.
    socket: Option<TcpStream>,
    /// Whether a new connection took its place: counted no more, though its
    /// thread has yet to end.
    given_way: bool,
}

/// Whose connections are counted together against [`PER_PEER`]: a client's
/// address whole, of IPv4 or of IPv6. Every client the front carries is on
/// a network the machine serves -- one of no served network is closed
/// before it is counted ([`Crowded::Unserved`]) -- and a served network of
/// IPv6 is one /64, its clients' addresses all in it, so a /64 would count
/// every client of the network as one: a client is its address there
/// (unlike atomos-reactor's sources, strangers from outside, which it
/// counts by their /64). One device of many addresses -- privacy addresses
/// (RFC 8981), or thousands made up -- is then held by its network's share
/// ([`Share`]), never more, and leaves its neighbours a place: a full
/// share gives way by the connection that has waited longest, a handshake
/// counted as waiting from its start ([`Slot::taken`]). An IPv4 address
/// mapped into IPv6, as a socket of IPv6 sees an IPv4 client, is the IPv4
/// address it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Peer(IpAddr);

impl Peer {
    /// The peer `address` is.
    #[must_use]
    pub const fn of(address: IpAddr) -> Self {
        Self(address.to_canonical())
    }
}

impl fmt::Display for Peer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// Why a connection found no slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Crowded {
    /// Its client is on none of the networks served.
    #[error("its client is on none of the networks served")]
    Unserved(IpAddr),
    /// [`PER_PEER`] of its peer run already.
    #[error("{PER_PEER} of its client run already")]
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
    /// of them waits, and the one that has waited longest is closed to give
    /// it its place. A connection waits from its start -- through its
    /// handshake -- and between two of its client's queries, never while it
    /// carries one: so a network's clients always find a place, however
    /// many connections one of them holds open without a query, and lose
    /// none that carries one. Its share is the bound that holds one device
    /// of many addresses, which [`PER_PEER`] cannot ([`Peer`]).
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
        // Waiting from its start: a handshake that stalls gives way as an
        // idle connection does.
        let turn = active.turn;
        active.turn += 1;
        active.running.insert(
            number,
            Running {
                share: place,
                peer,
                waiting: Some(turn),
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
    /// One that waits already -- since its start, for its first query --
    /// keeps its turn: a handshake gains no new one by its end.
    pub fn waiting(&self, waiting: bool) {
        let mut active = self
            .front
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let turn = active.turn;
        let Some(running) = active.running.get_mut(&self.number) else {
            return;
        };
        let since = if waiting {
            running.waiting.or(Some(turn))
        } else {
            None
        };
        let turned = since == Some(turn);
        running.waiting = since;
        if turned {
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
        if let Some(woken) = self
            .front
            .woken
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            woken.ping();
        }
    }
}

/// A line of the service, `text`, an instance of the catalogue's `message`
/// ([`atomos_journal::message::resolver_tls`]), said in its journal.
pub fn say(priority: Priority, message: &'static atomos_catalogue::Entry, text: &str) {
    atomos_journal::say(priority, message, text);
}

/// `stream` served on a thread of its own, where its front presents a
/// certificate valid now ([`Front::given`]), a slot is free and a thread can
/// be made: closed at once otherwise -- before a byte of TLS where no
/// certificate valid now is there -- and said.
fn answered(front: &Arc<Front>, stream: TcpStream) {
    // Judged as it is taken, before its handshake: where the front holds no
    // certificate valid by the clock now, the connection is closed with
    // nothing sent, and the front's turn to serving nothing said once.
    let Some(server) = front.presented() else {
        return;
    };
    let Ok(peer) = stream.peer_addr() else {
        return;
    };
    // A handle of its socket, by which a new connection of its network's
    // closes it where it has waited longest of a full share. Without one it
    // could not be closed so, and would run on uncounted once it gave way:
    // it is closed at once instead.
    let handle = match stream.try_clone() {
        Ok(handle) => handle,
        Err(why) => {
            front.judge.crowded(
                &format!("a connection closed at once: its socket not held: {why}"),
                peer,
            );
            return;
        }
    };
    let slot = match Slot::taken(front, peer.ip(), Some(handle)) {
        Ok(slot) => slot,
        Err(crowded) => {
            front.judge.crowded(
                &format!("a connection closed at once: {}", said(&crowded)),
                peer,
            );
            return;
        }
    };
    let judged = Arc::clone(front);
    let work = move || {
        let outcome = connection(&slot, &server, stream);
        let given_way = slot.given_way();
        // Its place free before its end is said.
        drop(slot);
        match outcome {
            // However its thread read the end of its socket.
            _ if given_way => judged.judge.said_of(
                Priority::Notice,
                &DNS_OVER_TLS_GIVEN_WAY,
                "a connection waiting for a query was closed: a new one of its network's took \
                 its place",
                peer,
            ),
            Ok(_) => {}
            Err(ended) if ended.the_client_s() => judged.judge.said_of(
                Priority::Notice,
                &DNS_OVER_TLS_CLIENT_ENDED,
                &format!("a connection ended: {}", said(&ended)),
                peer,
            ),
            Err(ended) => judged.judge.said_of(
                Priority::Warning,
                &DNS_OVER_TLS_UNANSWERED,
                &format!("a connection ended: {}", said(&ended)),
                peer,
            ),
        }
    };
    if let Err(error) = std::thread::Builder::new()
        .name("connection".to_owned())
        .spawn(work)
    {
        front.judge.said_of(
            Priority::Error,
            &DNS_OVER_TLS_THREADLESS,
            &format!(
                "a connection closed at once: no thread could be made: {}",
                said(&error)
            ),
            peer,
        );
    }
}

/// Every socket of `listeners` accepted on one loop of the calling thread
/// -- no thread a socket -- by atomos-serving's paused accept
/// ([`Accepting`]), each connection served under `front` on a thread of its
/// own: until a socket accepts no more, which ends the service with a
/// failure for systemd to start it again. A socket a failure paused accepts
/// again at once when a connection is given back. `supervisor`, systemd,
/// is told the service is ready once every socket is on the loop, and that
/// it is alive at each half of its watchdog's time, by the loop that
/// accepts: each wait ends by the next beat (D-20261224-1434-20).
///
/// # Errors
///
/// [`Unserved::Unhanded`] where `listeners` holds none,
/// [`Unserved::Blocking`] where a socket cannot be made not to wait,
/// [`Unserved::Loop`] where the loop fails, and [`Unserved::Ended`] once a
/// socket accepts no more.
pub fn serve(
    listeners: Vec<TcpListener>,
    front: &Arc<Front>,
    supervisor: &mut (impl Supervisor + ?Sized),
) -> Result<(), Unserved> {
    if listeners.is_empty() {
        return Err(Unserved::Unhanded);
    }
    let sockets = listeners
        .into_iter()
        .map(|listener| {
            let socket = listener
                .local_addr()
                .map_or_else(|_| "of port 853".to_owned(), |address| address.to_string());
            listener
                .set_nonblocking(true)
                .map_err(|why| Unserved::Blocking {
                    socket: socket.clone(),
                    why,
                })?;
            Ok(Accepting::new(listener, &socket))
        })
        .collect::<Result<Vec<_>, Unserved>>()?;
    let mut event_loop = on_one_loop(sockets, front)?;
    supervisor.tell("READY=1");
    let mut watch = Watch::of(&*supervisor, Instant::now());
    let mut ended = None;
    event_loop
        .run(&mut ended, |_| {
            let now = Instant::now();
            watch.alive(supervisor, now);
            watch
                .until(supervisor, now, None)
                .map(|until| until.saturating_duration_since(now))
        })
        .map_err(Unserved::Loop)?;
    // The run stops only once a socket accepts no more, kept as it stops.
    Err(ended.map_or(Unserved::Unhanded, Unserved::Ended))
}

/// A loop that accepts on each of `sockets`, every connection answered
/// under `front` ([`answered`]), each line of a socket's said ([`say`]),
/// and the name of a socket that accepts no more kept in its data, which
/// ends its run. A failure pauses its socket -- for the pause
/// [`Accepting`] bids, which bounds it where what is wanted is the
/// machine's (`ENFILE`, `ENOMEM`), which no event of the service's says --
/// and a connection of `front`'s given back ends the pause at once: it
/// gives a descriptor and its memory back, what `EMFILE` wants. `front`
/// wakes the loop for it ([`Front`]'s ping), and every socket that pauses
/// is watched again ([`atomos_serving::accepting::Closing`]).
fn on_one_loop<L>(
    sockets: Vec<Accepting<L>>,
    front: &Arc<Front>,
) -> Result<EventLoop<Option<String>>, Unserved>
where
    L: Listener<Stream = TcpStream> + 'static,
{
    let event_loop = EventLoop::new().map_err(Unserved::Loop)?;
    let handle = event_loop.handle();
    let mut paused = Vec::with_capacity(sockets.len());
    for accepting in sockets {
        let closing = accepting.closing();
        let front = Arc::clone(front);
        let stop = event_loop.stop();
        let socket = accepting.name().to_owned();
        let token = handle
            .insert_source(accepting, move |accepted, ended: &mut Option<String>| {
                heard(accepted, (&front, &stop, &socket), ended);
            })
            .map_err(Unserved::Loop)?;
        paused.push((closing, token));
    }
    let (ping, given_back) = make_ping().map_err(Unserved::Loop)?;
    *front.woken.lock().unwrap_or_else(PoisonError::into_inner) = Some(ping);
    let watching = handle.clone();
    handle
        .insert_source(given_back, move |(), _: &mut Option<String>| {
            for (closing, token) in &paused {
                if closing.closed() {
                    // A socket the loop no longer holds has no pause to
                    // end; one the kernel would not watch again pauses on
                    // until its timer.
                    let _ = watching.update(*token);
                }
            }
        })
        .map_err(Unserved::Loop)?;
    Ok(event_loop)
}

/// What a socket's accepting handed on, done: a connection answered under
/// `front` ([`answered`]), a line said ([`say`]), and a socket that accepts
/// no more -- `socket`, by its name -- kept in `ended`, its run stopped by
/// `stop`.
fn heard(
    accepted: Accepted<TcpStream>,
    (front, stop, socket): (&Arc<Front>, &Stop, &str),
    ended: &mut Option<String>,
) {
    match accepted {
        Accepted::Connection(stream) => answered(front, stream),
        Accepted::Resumed(said)
        | Accepted::Refused {
            said: Some(said), ..
        } => {
            let (priority, message, text) = said;
            say(priority, message, &text);
        }
        Accepted::Refused { said: None, .. } => {}
        Accepted::Shut((priority, message, text)) => {
            say(priority, message, &text);
            *ended = Some(socket.to_owned());
            stop.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    //! Admission held to its bounds (technique: boundary values --
    //! [`PER_PEER`] of one peer and one more, an IPv6 address of a served
    //! /64 and an IPv4 address mapped into IPv6 each one peer, each
    //! network's share and one more, the shares adding up to what Unbound
    //! takes, a slot given back), a full share's place given by the
    //! connection that waited longest, a handshake waiting from its start
    //! (technique: state transitions, in the order they waited), one device
    //! of many addresses held by its share with room for its neighbours, a
    //! handshake held to its deadline and its connection free of it after,
    //! a query whose Unbound refuses answered nothing and asked of nothing
    //! else, a socket handed that is none of IP's streams refused, and the
    //! sockets on one loop: one a failure paused accepting again once a
    //! connection is given back, and one failing beside one that accepts.
    //! And no certificate presented outside its window (technique: state
    //! transitions of the clock and of the certificate given -- the clock
    //! past its end and set right, before its start and set right, a new
    //! certificate given), the front's turn said once each way.

    use std::cell::Cell;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
    use std::os::fd::{AsFd, BorrowedFd};
    use std::os::unix::net::UnixStream;
    use std::rc::Rc;
    use std::sync::{Arc, Mutex, PoisonError, mpsc};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use atomos_config::schema::dns::SERVED_CONNECTIONS;
    use atomos_cryptography::tls::revocation::{Authority, Checked, Unchecked};
    use atomos_cryptography::tls::{Client, ResolverServer, Stream, Uninterrupted};
    use atomos_dns::tcp;
    use atomos_event_loop::EventLoop;
    use atomos_ip_address::Prefix;
    use atomos_journal::message::resolver_tls::{
        DNS_OVER_TLS_CROWDED, DNS_OVER_TLS_NO_VALID_CERTIFICATE, DNS_OVER_TLS_SERVING_AGAIN,
    };
    use atomos_journal::notify::Systemd;
    use atomos_journal::{Priority, Recorded, Sending};
    use atomos_serving::accepting::{Accepted, Accepting, Listener};
    use atomos_syscall_process::Errno;
    use atomos_testkit::listening;
    use atomos_testkit::timeout::Timeout;

    use super::{
        Crowded, FRAMED_WITHIN, Front, HANDSHAKEN_WITHIN, IDLE, PER_PEER, Peer, Share, Slot,
        Unconnected, Unserved, handshaken, on_one_loop, owner, serve, shares,
    };
    use crate::peer;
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

    /// The next connection `listener` accepts, by the service's own accept
    /// -- atomos-serving's [`Accepting`], on a loop of the test's own --
    /// within the bound of an answer. The listener is made not to wait; the
    /// connection waits, as every one accepted does.
    fn accepted_by(listener: &TcpListener) -> TcpStream {
        let listener = listener.try_clone().expect("a copy");
        listener.set_nonblocking(true).expect("made not to wait");
        let mut event_loop = EventLoop::<Option<TcpStream>>::new().expect("a loop");
        let accepting = Accepting::new(listener, "test");
        event_loop
            .handle()
            .insert_source(accepting, |accepted, taken: &mut Option<TcpStream>| {
                if let Accepted::Connection(stream) = accepted {
                    *taken = Some(stream);
                }
            })
            .expect("inserted");
        let deadline = Instant::now() + Timeout::Answer.duration();
        let mut taken = None;
        while taken.is_none() {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "no connection within an answer's bound");
            event_loop
                .dispatch(Some(left), &mut taken)
                .expect("dispatched");
        }
        taken.expect("a connection")
    }

    /// A TCP listener as the service holds one, made not to wait, what its
    /// accepts answered counted: the first `failing` of them failed as a
    /// process out of descriptors fails, however many connections wait.
    struct Counted {
        listener: TcpListener,
        failing: Cell<usize>,
        failed: Rc<Cell<usize>>,
        taken: Rc<Cell<usize>>,
    }

    impl AsFd for Counted {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.listener.as_fd()
        }
    }

    impl Listener for Counted {
        type Stream = TcpStream;

        fn accept_stream(&self) -> Result<Option<TcpStream>, io::Error> {
            let answer = match self.failing.get() {
                0 => self.listener.accept_stream(),
                left => {
                    self.failing.set(left - 1);
                    Err(io::Error::from(Errno::MFILE))
                }
            };
            match &answer {
                Ok(Some(_)) => self.taken.set(self.taken.get() + 1),
                Err(_) => self.failed.set(self.failed.get() + 1),
                Ok(None) => {}
            }
            answer
        }
    }

    /// A [`Counted`] listener of the loopback, its first `failing` accepts
    /// failed, and its address.
    fn counted(failing: usize) -> (Counted, SocketAddr) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        listener.set_nonblocking(true).expect("made not to wait");
        let at = listener.local_addr().expect("its address");
        let counted = Counted {
            listener,
            failing: Cell::new(failing),
            failed: Rc::default(),
            taken: Rc::default(),
        };
        (counted, at)
    }

    /// `event_loop`, the service's, dispatched until `done` holds, within the
    /// bound of an answer, and no socket of it ended: how long it took.
    fn dispatched_until(
        event_loop: &mut EventLoop<Option<String>>,
        done: impl Fn() -> bool,
    ) -> Duration {
        let started = Instant::now();
        let deadline = started + Timeout::Answer.duration();
        let mut ended = None;
        while !done() {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "not within an answer's bound");
            event_loop
                .dispatch(Some(left), &mut ended)
                .expect("dispatched");
            assert_eq!(ended, None, "a socket ended");
        }
        started.elapsed()
    }

    fn prefix(written: &str) -> Prefix {
        written.parse().expect("a prefix")
    }

    /// `front`, given `server` -- valid by the machine's clock, as
    /// [`server`]'s is -- and shared.
    fn given(front: Front, server: ResolverServer) -> Arc<Front> {
        front.given(server);
        Arc::new(front)
    }

    /// A front serving `networks`, every client's connections Unbound takes
    /// shared among them.
    fn front_of(networks: &[Prefix]) -> Arc<Front> {
        given(
            Front::new(
                (SocketAddr::from((Ipv4Addr::LOCALHOST, 8853)), UNBOUND),
                SERVED_CONNECTIONS,
                networks,
            ),
            server().0,
        )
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

    /// Requirement: no client of a served network holds the service by
    /// opening connections (the coordinator's condition of 2026-12-30 for
    /// serving by `atomos_serving::accepting::serve`): a listener, as
    /// [`serve`] runs it, carries [`PER_PEER`] connections of one address
    /// at once and closes the next at once, and a connection that sends
    /// nothing is closed at its handshake's deadline, its place given back.
    /// Technique: boundary value -- [`PER_PEER`] and one more -- and a
    /// deadline, shortened for the test. Oracle: what each client's socket
    /// reads.
    #[test]
    fn a_peer_s_connection_past_its_bound_is_closed_at_once_and_a_silent_one_at_its_deadline() {
        const SILENT_FOR: Duration = Duration::from_secs(3);
        let front = given(
            Front::new(
                (SocketAddr::from((Ipv4Addr::LOCALHOST, 8853)), UNBOUND),
                SERVED_CONNECTIONS,
                &[prefix("127.0.0.0/8")],
            )
            .handshaking_within(SILENT_FOR),
            server().0,
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let at = listener.local_addr().expect("its address");
        let serving = Arc::clone(&front);
        // The listener's own loop, for as long as the test runs.
        std::thread::spawn(move || serve(vec![listener], &serving, &mut Systemd::default()));
        let started = Instant::now();
        let silent: Vec<TcpStream> = (0..PER_PEER)
            .map(|_| TcpStream::connect(at).expect("connected"))
            .collect();
        // Accepted after them, in turn: their places are taken by then.
        let mut past = Uninterrupted::new(
            TcpStream::connect(at).expect("connected"),
            Timeout::Answer.duration(),
        );
        let closed = std::io::Read::read(&mut past, &mut [0_u8; 1]);
        assert!(
            matches!(&closed, Ok(0))
                || closed
                    .as_ref()
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::ConnectionReset),
            "{closed:?}"
        );
        // At once: the silent ones still held.
        for stream in &silent {
            stream.set_nonblocking(true).expect("not waiting");
            let held = std::io::Read::read(&mut &*stream, &mut [0_u8; 1]);
            assert!(
                held.as_ref()
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::WouldBlock),
                "a silent connection ended {:?} after it began: {held:?}",
                started.elapsed()
            );
            stream.set_nonblocking(false).expect("waiting");
        }
        // Each silent one closed at its deadline, and no sooner.
        for stream in silent {
            let mut stream = Uninterrupted::new(stream, Timeout::Answer.duration());
            let ended = std::io::Read::read(&mut stream, &mut [0_u8; 1]);
            assert!(
                matches!(&ended, Ok(0))
                    || ended
                        .as_ref()
                        .is_err_and(|error| error.kind() == std::io::ErrorKind::ConnectionReset),
                "{ended:?}"
            );
        }
        assert!(started.elapsed() >= SILENT_FOR, "{:?}", started.elapsed());
        // Every place given back.
        let mut seen = front.given_back();
        while seen < u64::try_from(PER_PEER).expect("a few") {
            assert!(
                front.waited_for_a_slot(seen, Timeout::Answer.duration()),
                "{seen} given back"
            );
            seen = front.given_back();
        }
    }

    /// Requirement: no record's text says what a `Personal` field of it
    /// carries (D-20261231-0708; coretech-r148 P148-2): a client is a
    /// device on a network the machine serves. Technique: one case of the
    /// partition of the front's words of a connection -- a client of no
    /// served network, closed at once. Oracle: the entry read back.
    ///
    /// The front's word of a connection names its client in the entry's
    /// `ATOMOS_PEER_ADDRESS` field alone, classed personal -- its address
    /// and port -- and its text holds no address.
    #[test]
    fn a_connection_s_client_is_said_in_its_personal_field_alone() {
        let (said, heard) = mpsc::channel();
        let front = given(
            Front::new(
                (SocketAddr::from((Ipv4Addr::LOCALHOST, 8853)), UNBOUND),
                SERVED_CONNECTIONS,
                &[prefix("192.168.10.0/24")],
            )
            .judged_by(SystemTime::now, Sending(said)),
            server().0,
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let at = listener.local_addr().expect("its address");
        let serving = Arc::clone(&front);
        // The listener's own loop, for as long as the test runs.
        std::thread::spawn(move || serve(vec![listener], &serving, &mut Systemd::default()));
        let client = TcpStream::connect(at).expect("connected");
        let peer = client.local_addr().expect("its address").to_string();
        let crowded = loop {
            let entry: Recorded = heard
                .recv_timeout(Timeout::Answer.duration())
                .expect("the front's word of the connection");
            if entry.message.map(|message| message.id) == Some(DNS_OVER_TLS_CROWDED.id) {
                break entry;
            }
        };
        assert_eq!(
            crowded.text,
            "a connection closed at once: its client is on none of the networks served"
        );
        assert!(!crowded.text.contains("127.0.0.1"), "{}", crowded.text);
        assert_eq!(
            crowded.fields,
            [("ATOMOS_PEER_ADDRESS".to_owned(), peer)],
            "{crowded:?}"
        );
        assert_eq!(crowded.personal, ["ATOMOS_PEER_ADDRESS"], "{crowded:?}");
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
    fn an_ipv6_peer_of_a_served_network_is_its_address_and_a_mapped_ipv4_address_the_address() {
        // A served /64 holds every client of its network: each address is
        // a peer of its own, as each IPv4 address is.
        let front = front_of(&[prefix("192.168.10.0/24"), prefix("2001:db8:1:2::/64")]);
        let one: IpAddr = "2001:db8:1:2::1".parse().expect("an address");
        let slots: Vec<Slot> = (0..PER_PEER)
            .map(|_| Slot::taken(&front, one, None).expect("a slot"))
            .collect();
        let crowded = Slot::taken(&front, one, None).map(drop);
        assert_eq!(crowded, Err(Crowded::Peer(Peer::of(one))));
        assert_eq!(
            crowded.map_err(|crowded| crowded.to_string()),
            Err(format!("{PER_PEER} of its client run already"))
        );
        let neighbour: IpAddr = "2001:db8:1:2::2".parse().expect("an address");
        let neighbours: Vec<Slot> = (0..PER_PEER)
            .map(|_| Slot::taken(&front, neighbour, None).expect("its own"))
            .collect();
        drop((slots, neighbours));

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

    /// Requirement: one device of many addresses on a served network of
    /// IPv6 (the coordinator's condition of 2026-12-30) neither fills the
    /// table nor locks out its neighbours: it is held by its network's
    /// share, never by [`PER_PEER`], and a neighbour of its network finds a
    /// place while one of the device's connections waits -- shakes hands or
    /// waits for a query -- and is refused while every one of the share
    /// carries a query; the other networks' shares stand whole. Technique:
    /// boundary value -- the share, and one address past it -- with state
    /// transitions of waiting. Oracle: the slots given and refused.
    #[test]
    fn one_device_of_many_addresses_is_held_by_its_network_s_share_and_leaves_its_neighbours_a_place()
     {
        let served = prefix("2001:db8:1:2::/64");
        let front = front_of(&[prefix("192.168.10.0/24"), served]);
        let of = SERVED_CONNECTIONS / 2;
        let host = |number: usize| {
            let number = u128::try_from(number).expect("few");
            IpAddr::V6(Ipv6Addr::from_bits(
                "2001:db8:1:2::"
                    .parse::<Ipv6Addr>()
                    .expect("an address")
                    .to_bits()
                    + 0x1000
                    + number,
            ))
        };
        // Its share full, each address once: no peer is crowded, so PER_PEER
        // holds nothing, and its share all.
        let device: Vec<Slot> = (0..of)
            .map(|number| Slot::taken(&front, host(number), None).expect("a slot"))
            .collect();
        // Twice its share more, each a new address: every one takes the
        // place of the device's own that waited longest, shaking hands.
        let mut newest = Vec::new();
        for number in of..of * 3 {
            newest.push(Slot::taken(&front, host(number), None).expect("a place given"));
            if newest.len() > of {
                newest.remove(0);
            }
        }
        assert!(device.iter().all(Slot::given_way), "the first given way");
        // A neighbour finds a place: the longest-waiting of the device's.
        let neighbour: IpAddr = "2001:db8:1:2::7".parse().expect("an address");
        let first = Slot::taken(&front, neighbour, None).expect("a neighbour's place");
        assert!(newest.first().is_some_and(Slot::given_way));
        // Every one left of the device's carrying a query: the share holds,
        // and the next neighbour is refused, until one of them waits again.
        for slot in &newest {
            slot.waiting(false);
        }
        first.waiting(false);
        assert_eq!(
            Slot::taken(&front, neighbour, None).map(drop),
            Err(Crowded::Share(Share {
                network: served,
                of
            }))
        );
        newest.last().expect("a slot").waiting(true);
        assert!(Slot::taken(&front, neighbour, None).is_ok());
        // The other network's share stands whole.
        let other: Vec<Slot> = (1..=of)
            .map(|host| Slot::taken(&front, on(10, host), None).expect("its share"))
            .collect();
        assert_eq!(other.len(), of);
        drop((device, newest, first, other));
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
        // At each share's bound, every one of it carrying a query: full,
        // the next of its network refused, the others still carried; all
        // full, as many run as Unbound takes.
        let front = front_of(&networks);
        let mut slots = Vec::new();
        for (third, network, of) in [(10, ten, 86), (20, twenty, 85), (30, thirty, 85)] {
            for host in 1..=of {
                let slot = Slot::taken(&front, on(third, host), None).expect("a slot");
                slot.waiting(false);
                slots.push(slot);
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
        // Each but the seventh carries a query: the seventh has waited since
        // its start, its first query still to come. Then the second waited
        // and carried a query again; then the third, the first and the
        // fifth began to wait, in that order.
        for (place, slot) in slots.iter().enumerate() {
            if place != 6 {
                slot.waiting(false);
            }
        }
        at(6).waiting(true);
        at(1).waiting(true);
        at(2).waiting(true);
        at(0).waiting(true);
        at(4).waiting(true);
        at(1).waiting(false);
        let mut newer = Vec::new();
        for (host, gives_way) in [(201, 6), (202, 2), (203, 0), (204, 4)] {
            newer.push(Slot::taken(&front, on(10, host), None).expect("a place given"));
            assert!(at(gives_way).given_way(), "{gives_way}");
        }
        assert!(!at(1).given_way(), "carrying a query: kept");
        assert!(!at(3).given_way(), "carrying a query throughout: kept");
        // Each of the newer waits for its first query: the next takes the
        // place of the first of them.
        let next = Slot::taken(&front, on(10, 205), None).expect("a place given");
        assert!(newer.first().is_some_and(Slot::given_way));
        // None of it waits any more: the next is refused, and the other
        // network's share stands whole.
        for slot in &newer {
            slot.waiting(false);
        }
        next.waiting(false);
        assert_eq!(
            Slot::taken(&front, on(10, 206), None).map(drop),
            Err(Crowded::Share(Share { network: lan, of }))
        );
        let other: Vec<Slot> = (1..=of)
            .map(|host| Slot::taken(&front, on(20, host), None).expect("its share"))
            .collect();
        // A slot that gave way, given back, frees no place a second time.
        drop(slots);
        newer.remove(0);
        assert_eq!(newer.len() + 1 + other.len(), of + 4);
        let back: Vec<Slot> = (1..=of - 4)
            .map(|host| Slot::taken(&front, on(10, host), None).expect("a place"))
            .collect();
        for slot in &back {
            slot.waiting(false);
        }
        assert_eq!(
            Slot::taken(&front, on(10, 250), None).map(drop),
            Err(Crowded::Share(Share { network: lan, of }))
        );
        drop((back, newer, next, other));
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

    /// Verifies: REQ-SERVING-2. Technique: state-transition -- a socket
    /// paused by a failure to accept, a connection given back before its
    /// pause ends. Oracle: what the socket's accepts answered, and the
    /// pause it was bid.
    ///
    /// A socket of the service's loop, paused by a failure for four times
    /// an answer's bound, takes nothing while it pauses; once a connection
    /// of the front's is given back -- the loop woken by the front's ping
    /// -- it accepts its waiting connection at once, long before its pause
    /// ends.
    #[test]
    fn a_socket_paused_by_a_failure_accepts_again_once_a_connection_is_given_back() {
        let front = front_of(&[prefix("127.0.0.0/8")]);
        let (listener, at) = counted(1);
        let (failed, taken) = (Rc::clone(&listener.failed), Rc::clone(&listener.taken));
        let long = Timeout::Answer.duration() * 4;
        let accepting = Accepting::new(listener, "test").pausing(long, long);
        let mut event_loop = on_one_loop(vec![accepting], &front).expect("a loop");
        let held = Slot::taken(&front, IpAddr::V4(Ipv4Addr::LOCALHOST), None).expect("a slot");
        let _client = TcpStream::connect(at).expect("connected");
        dispatched_until(&mut event_loop, || failed.get() == 1);
        // Paused: the connection waits, and is not taken.
        let mut ended = None;
        event_loop
            .dispatch(Some(Duration::ZERO), &mut ended)
            .expect("dispatched");
        assert_eq!(taken.get(), 0);
        drop(held);
        let took = dispatched_until(&mut event_loop, || taken.get() == 1);
        assert!(took < long, "{took:?}");
        assert_eq!(failed.get(), 1);
    }

    /// Verifies: REQ-SERVING-2. Technique: scenario -- two sockets on one
    /// loop, one of them out of descriptors for the client that waits on
    /// it, whose `accept(2)` fails (`EMFILE`) each time it is asked; a
    /// socket that listens no more (`EINVAL`) would leave the loop
    /// (`atomos_serving::accepting::BROKEN`), no failure waited out. Oracle: what each socket's accepts
    /// answered, the client's handshake under the front's certificate, and
    /// the place given back.
    ///
    /// The service's sockets on one loop: one failing to accept, paused and
    /// asked again at its pause's end, while the other still accepts and
    /// its connection is served -- its handshake done, Unbound asked, which
    /// refuses -- and its place given back.
    #[test]
    fn of_two_sockets_on_one_loop_one_failing_to_accept_the_other_still_accepts_and_serves() {
        let (server, certificate) = server();
        // Unbound's port held bound and never listening: refused.
        let (_held, closed) = listening::refusing();
        let front = given(
            Front::new(
                (SocketAddr::V4(closed), UNBOUND),
                SERVED_CONNECTIONS,
                &[prefix("127.0.0.0/8")],
            ),
            server,
        );
        let (failing, failing_at) = counted(usize::MAX);
        let (accepting, at) = counted(0);
        let _waiting = TcpStream::connect(failing_at).expect("connected");
        let refused = Rc::clone(&failing.failed);
        let (failed, taken) = (Rc::clone(&accepting.failed), Rc::clone(&accepting.taken));
        let sockets = vec![
            Accepting::new(failing, "failing"),
            Accepting::new(accepting, "accepting"),
        ];
        let mut event_loop = on_one_loop(sockets, &front).expect("a loop");
        // Failed, and failed again once its first pause ended.
        dispatched_until(&mut event_loop, || refused.get() >= 2);
        let client = std::thread::spawn(move || {
            let client = Client::trusting_only(
                certificate.as_bytes(),
                Authority::Project,
                Checked::Not(Unchecked::TestAuthority),
            )
            .expect("a client");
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
        dispatched_until(&mut event_loop, || taken.get() == 1);
        assert_eq!(failed.get(), 0);
        assert_eq!(client.join().expect("the client"), None, "an answer came");
        assert!(
            front.waited_for_a_slot(0, Timeout::Answer.duration()),
            "its place given back"
        );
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
        let (server, _) = server();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let mut client =
            TcpStream::connect(listener.local_addr().expect("its address")).expect("connected");
        let accepted = accepted_by(&listener);
        // A handshake record's header, TLS 1.0 as a hello's says, and no more.
        std::io::Write::write_all(&mut client, &[0x16, 0x03, 0x01]).expect("sent");
        let started = Instant::now();
        let ended = handshaken(&server, accepted, started);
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
            let client = Client::trusting_only(
                certificate.as_bytes(),
                Authority::Project,
                Checked::Not(Unchecked::TestAuthority),
            )
            .expect("a client");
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
        let accepted = accepted_by(&listener);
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
        // The end is TLS's, its `close_notify` read by the client (the
        // coordinator, 2027-01-01: the breaking round of the flagship read
        // the front's end cut short).
        let (server, certificate) = server();
        // A port of the loopback held bound and never listening: refused,
        // and taken by nobody else while the test runs.
        let (_held, closed) = listening::refusing();
        let closed = SocketAddr::V4(closed);
        let front = given(
            Front::new(
                (closed, UNBOUND),
                SERVED_CONNECTIONS,
                &[prefix("127.0.0.0/8")],
            ),
            server,
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let at = listener.local_addr().expect("its address");
        let client = std::thread::spawn(move || {
            let client = Client::trusting_only(
                certificate.as_bytes(),
                Authority::Project,
                Checked::Not(Unchecked::TestAuthority),
            )
            .expect("a client");
            let socket = TcpStream::connect(at).expect("connected");
            let mut tls = client
                .connect(
                    "gw.test",
                    Uninterrupted::new(socket, Timeout::Answer.duration()),
                )
                .expect("a handshake");
            // Read before anything is written: the front's end, closed by
            // TLS's `close_notify`, reads as the stream's end, never as one
            // cut short (RFC 8446 section 6.1).
            tcp::read(&mut tls).map_err(|error| error.kind())
        });
        let accepted = accepted_by(&listener);
        let slot = Slot::taken(&front, IpAddr::V4(Ipv4Addr::LOCALHOST), None).expect("its slot");
        let presented = front.presented().expect("a certificate valid now");
        let ended = super::connection(&slot, &presented, accepted).expect_err("Unbound refused");
        assert!(
            matches!(&ended, Unconnected::Unreached { at, .. } if *at == closed),
            "{}",
            atomos_error::said(&ended)
        );
        drop(slot);
        assert_eq!(
            client.join().expect("the client"),
            Ok(None),
            "an answer came, or the front's end was no close_notify"
        );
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
    fn the_kernel_says_nobody_s_of_an_end_nobody_accepted_and_the_acceptor_s_once_accepted() {
        // The measurement of 2026-12-29 (`crate::peer`), held on the
        // machine that runs the test, by the kernel's own answer: a
        // connection waiting in its listener's queue is nobody's, and once
        // this process accepts it, this process's account's. An Unbound
        // slow to accept is asked again and taken at its first answer after
        // the accept; an account that is not Unbound's is never taken.
        // Technique: state transitions of the other end. Oracle: the
        // kernel's sockets' diagnostics.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let theirs = listener.local_addr().expect("its address");
        let ours_of = |stream: &TcpStream| stream.local_addr().expect("its address");
        let ours = TcpStream::connect(theirs).expect("connected");
        let mut kernel = atomos_peer::tcp::Kernel::new().expect("the kernel's sockets asked");
        // Queued, or not there yet where the kernel has not made the end
        // of the handshake's last segment by the time it is asked.
        let unaccepted = atomos_peer::tcp::holder(&mut kernel, theirs, ours_of(&ours));
        assert!(
            matches!(
                unaccepted,
                Err(atomos_peer::tcp::Unheld::Unaccepted | atomos_peer::tcp::Unheld::Absent)
            ),
            "{unaccepted:?}"
        );
        let account = atomos_syscall::process::getuid().as_raw();
        let _accepted = accepted_by(&listener);
        assert_eq!(
            atomos_peer::tcp::holder(&mut kernel, theirs, ours_of(&ours))
                .map(atomos_peer::tcp::EndHolder::account)
                .ok(),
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
                accepted = Some(accepted_by(&listener));
                true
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

    /// A day, in the seconds a certificate's dates are counted in.
    const DAY: i64 = 86_400;

    /// The moment `seconds` after 1970, as a clock says it.
    fn moment(seconds: i64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(u64::try_from(seconds).expect("after 1970"))
    }

    /// What the machine's clock says, in seconds since 1970.
    fn today() -> i64 {
        let since = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970");
        i64::try_from(since.as_secs()).expect("seconds since 1970")
    }

    /// A front of the loopback's, serving on a loop of its own for as long
    /// as the test runs, its certificate judged by a clock the test sets
    /// and its judgement said to the test.
    struct Judged {
        /// The front.
        front: Arc<Front>,
        /// Where it listens.
        at: SocketAddr,
        /// What its clock says.
        clock: Arc<Mutex<SystemTime>>,
        /// What it said of its certificate, as it said it.
        heard: mpsc::Receiver<Recorded>,
        /// Unbound's port, held bound and never listening: refused.
        _unbound: std::os::fd::OwnedFd,
    }

    impl Judged {
        /// A front whose clock says `now`, given nothing yet.
        fn at(now: SystemTime) -> Self {
            let clock = Arc::new(Mutex::new(now));
            let read = Arc::clone(&clock);
            let (said, heard) = mpsc::channel();
            let (unbound, closed) = listening::refusing();
            let front = Arc::new(
                Front::new(
                    (SocketAddr::V4(closed), UNBOUND),
                    SERVED_CONNECTIONS,
                    &[prefix("127.0.0.0/8")],
                )
                .judged_by(
                    move || *read.lock().unwrap_or_else(PoisonError::into_inner),
                    Sending(said),
                ),
            );
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
            let at = listener.local_addr().expect("its address");
            let serving = Arc::clone(&front);
            std::thread::spawn(move || serve(vec![listener], &serving, &mut Systemd::default()));
            Self {
                front,
                at,
                clock,
                heard,
                _unbound: unbound,
            }
        }

        /// Its clock set to say `now`.
        fn set(&self, now: SystemTime) {
            *self.clock.lock().unwrap_or_else(PoisonError::into_inner) = now;
        }

        /// What it said of its certificate since it was last asked: each
        /// message by its name, with its priority -- not its words of a
        /// connection, said in the same journal.
        fn said(&self) -> Vec<(&'static str, Priority)> {
            let judgement = [
                DNS_OVER_TLS_NO_VALID_CERTIFICATE.id,
                DNS_OVER_TLS_SERVING_AGAIN.id,
            ];
            let named = |entry: Recorded| {
                let name = entry.message.map_or("-", |message| message.id);
                (name, entry.priority)
            };
            self.heard
                .try_iter()
                .map(named)
                .filter(|(name, _)| judgement.contains(name))
                .collect()
        }

        /// Whether a client that trusts `authority` alone, and judges the
        /// certificate by the machine's clock -- which says it is valid --
        /// has its handshake for `gw.test` done. A connection the front
        /// closes before its handshake is none: the client's hello is
        /// answered by the connection's end, never by a certificate.
        fn shaken(&self, authority: &str) -> bool {
            let client = Client::trusting_only(
                authority.as_bytes(),
                Authority::Project,
                Checked::Not(Unchecked::TestAuthority),
            )
            .expect("a client");
            let socket = TcpStream::connect(self.at).expect("connected");
            client
                .connect(
                    "gw.test",
                    Uninterrupted::new(socket, Timeout::Answer.duration()),
                )
                .map(Stream::close)
                .is_ok()
        }
    }

    /// No word of the front's.
    fn nothing() -> [(&'static str, Priority); 0] {
        []
    }

    /// The front's word that it serves nothing, said once.
    fn stopped() -> [(&'static str, Priority); 1] {
        [(DNS_OVER_TLS_NO_VALID_CERTIFICATE.id, Priority::Critical)]
    }

    /// The front's word that it serves again, said once.
    fn again() -> [(&'static str, Priority); 1] {
        [(DNS_OVER_TLS_SERVING_AGAIN.id, Priority::Notice)]
    }

    /// Verifies: REQ-NET-881, REQ-NET-882. Technique: state-transition.
    /// Oracle: a client's handshake, and the front's journal.
    ///
    /// A front serving under a certificate valid by its clock, its clock
    /// then past the certificate's end -- the intermediate's last cycle, or
    /// a clock run ahead: two connections closed before their handshakes
    /// and the front up, said once at critical; the clock set right, served
    /// again, said once. Breaker: the judgement at each connection taken
    /// out, the front presents a certificate its clock says has ended, and
    /// the client -- whose clock says it is valid -- has its handshake.
    #[test]
    fn a_clock_past_the_certificate_s_end_serves_no_connection_until_it_is_set_right() {
        let (server, certificate) = server();
        let window = server.window();
        let judged = Judged::at(SystemTime::now());
        judged.front.given(server);
        assert!(judged.shaken(&certificate), "served while valid");
        assert_eq!(judged.said(), nothing(), "nothing said while it serves");
        judged.set(moment(window.ends));
        assert!(!judged.shaken(&certificate), "served at its end");
        assert!(!judged.shaken(&certificate), "served at its end");
        assert_eq!(judged.said(), stopped(), "said once, for two connections");
        judged.set(SystemTime::now());
        assert!(judged.shaken(&certificate), "not served once set right");
        assert!(judged.shaken(&certificate), "not served once set right");
        assert_eq!(judged.said(), again(), "said once, for two connections");
    }

    /// Verifies: REQ-NET-881, REQ-NET-882. Technique: state-transition.
    /// Oracle: a client's handshake, and the front's journal.
    ///
    /// A front started by a clock before its certificate's start -- a dead
    /// battery, or a clock not synchronised yet: given its certificate, it
    /// says at once, at critical, that it serves nothing, and stays up;
    /// two connections closed before their handshakes, nothing said again;
    /// the clock set right, served again, said once.
    #[test]
    fn a_clock_before_the_certificate_s_start_serves_no_connection_until_it_is_set_right() {
        let (server, certificate) = server();
        let window = server.window();
        let judged = Judged::at(moment(window.begins - DAY));
        judged.front.given(server);
        assert_eq!(judged.said(), stopped(), "said as it was given");
        assert!(!judged.shaken(&certificate), "served before its start");
        assert!(!judged.shaken(&certificate), "served before its start");
        assert_eq!(judged.said(), nothing(), "said again");
        judged.set(SystemTime::now());
        assert!(judged.shaken(&certificate), "not served once set right");
        assert_eq!(judged.said(), again());
        assert!(judged.shaken(&certificate), "not served once set right");
        assert_eq!(judged.said(), nothing(), "said again");
    }

    /// A server of a certificate for `gw.test` the test world's authority
    /// issued, valid from a little before `from` to well after it.
    fn issued_from(from: i64) -> ResolverServer {
        let signed =
            atomos_engine::world::signed_naming(moment(from), &[], &[], &["gw.test".to_owned()])
                .expect("a certificate, signed");
        let key_at = signed
            .clock
            .find("-----BEGIN PRIVATE KEY-----")
            .expect("the key after the certificate");
        ResolverServer::presenting(
            &signed.clock.as_bytes()[..key_at],
            &signed.clock.as_bytes()[key_at..],
        )
        .expect("a server")
    }

    /// Verifies: REQ-NET-881, REQ-NET-882. Technique: state-transition.
    /// Oracle: a client's handshake, and the front's journal.
    ///
    /// A front running with a certificate its clock says has ended, given
    /// a new one valid then -- as the keyring gives one the next start --
    /// serves under it, said once as it serves again. Both certificates are
    /// valid by the client's clock, so only the front's judgement keeps the
    /// first from being presented.
    #[test]
    fn a_new_certificate_valid_now_given_while_it_runs_is_served() {
        let today = today();
        let (ended, new) = (issued_from(today - 20 * DAY), issued_from(today));
        let now = ended.window().ends;
        assert!(
            new.window().begins <= now && now < new.window().ends,
            "the new one valid where the first ended"
        );
        let authority = atomos_engine::world::authority().expect("the world's authority");
        let judged = Judged::at(moment(now));
        judged.front.given(ended);
        assert_eq!(judged.said(), stopped(), "said as it was given");
        assert!(!judged.shaken(&authority), "an ended certificate served");
        judged.front.given(new);
        assert_eq!(judged.said(), again(), "said as the new one was given");
        assert!(judged.shaken(&authority), "the new certificate not served");
        assert_eq!(judged.said(), nothing(), "said again");
    }

    /// Verifies: REQ-NET-881, REQ-NET-882. Technique: state-transition.
    /// Oracle: a client's handshake, and the front's journal.
    ///
    /// Started with no certificate -- systemd's words for a credential the
    /// keyring did not give -- the front stays up, says so once at
    /// critical, and closes each connection before its handshake; given a
    /// certificate valid now, it serves, said once.
    #[test]
    fn a_front_given_no_certificate_stays_up_and_serves_once_given_one() {
        let directory = tempfile::tempdir().expect("a directory");
        for name in [crate::CERTIFICATE, crate::KEY] {
            std::fs::write(
                directory.path().join(name),
                atomos_secret::credential::NOT_GIVEN,
            )
            .expect("written");
        }
        let why = super::credentialed(Some(directory.path())).map(drop);
        assert!(matches!(why, Err(Unserved::Ungiven)), "{why:?}");
        let judged = Judged::at(SystemTime::now());
        let why = why.expect_err("none given");
        judged.front.ungiven(&why);
        judged.front.ungiven(&why);
        assert_eq!(judged.said(), stopped(), "said once");
        let (server, certificate) = server();
        assert!(!judged.shaken(&certificate), "served with no certificate");
        assert_eq!(judged.said(), nothing(), "said again");
        judged.front.given(server);
        assert_eq!(judged.said(), again());
        assert!(judged.shaken(&certificate), "not served once given");
    }
}
