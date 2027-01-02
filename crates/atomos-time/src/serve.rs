// SPDX-License-Identifier: Apache-2.0

//! `atomos-time serve [INTERFACE]`: the time service's fourth process, the
//! network's NTS and NTP server (decision 0207, roadmap M5.155). It keeps
//! no clock: it answers with the clock `synchronise` keeps, as the time
//! service's interface says it ([`atomos_time_interface`], at
//! `/run/atomos-time/de.ts13.atomos.Time`, or `INTERFACE`) -- never a file.
//!
//! - Its sockets are systemd's (`LISTEN_FDS`), never bound here: a datagram
//!   socket of port 123 and a stream socket of port 4460 for each address
//!   the machine serves on, each told apart by its own type (`SO_TYPE`).
//!   Each is bound to one address, so an answer leaves from the address
//!   asked.
//! - One thread per datagram socket answers NTP ([`atomos_ntp::server::request`]):
//!   over NTS, with new cookies, or plain for a device that speaks no NTS
//!   (Q-263); NTS's negative acknowledgement for a cookie or a seal that
//!   does not open; nothing for what is no request.
//! - One thread per stream socket accepts the key exchange (RFC 8915
//!   section 4) into a thread of its own, [`CONNECTIONS`] at once at most and
//!   [`PER_PEER`] of one address -- one more is closed at once -- each within
//!   [`EXCHANGED_WITHIN`], its TLS [`NtsServer`]'s under the certificate and
//!   key systemd's credentials hold ([`CERTIFICATE`], [`KEY`]), read by
//!   [`atomos_secret::credential`]. A connection that could not be accepted
//!   is waited for again, as accept(2) bids; only a socket that is none
//!   ends the thread. A machine without a certificate is handed no stream
//!   socket and no credentials, and reads none ([`run`]).
//! - The cookies' master keys are one set ([`KeySet`]), in memory alone,
//!   shared by every thread and turned over by the main thread every
//!   [`ROTATED_EVERY`] ([`turn`]).
//! - What the time service says is followed by a thread of its own
//!   ([`following`]), which watches the interface (`Watch`) and is told
//!   each change as the synchroniser publishes it; every socket's thread
//!   reads the newest. A service started again, or quiet for
//!   [`STALE_AFTER`](trust::STALE_AFTER), is watched again at once, its
//!   first answer within [`ANSWERED_WITHIN`]; one that cannot be reached
//!   or does not answer is asked again when a request finds nothing to
//!   answer with, at most every [`READ_EVERY`] -- never on a timer.
//!   Nothing said, a clock not synchronised, a synchronisation older than
//!   [`STALE_AFTER`](trust::STALE_AFTER), dated more than
//!   [`AHEAD_AT_MOST`](trust::AHEAD_AT_MOST) ahead of the clock, or of a
//!   root distance beyond [`MAXDIST`](trust::MAXDIST) -- the one rule
//!   ([`trust::keeping`]) -- is answered with the leap indicator's alarm and
//!   stratum nought, so that no client takes the time.
//!
//! The firewall's limits per source are the one rate limit (decision 0207):
//! the server bounds the key exchanges at once, and drops what is no
//! request. Every refusal is said to the journal, each kind at most once
//! every [`SAID_EVERY`], with the count of those passed over.

use std::collections::BTreeMap;
use std::fmt::Display;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, channel, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::{self, NtsServer, Stream, Uninterrupted};
use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::time::{
    NTP_ANSWER_UNSENT, NTP_DATAGRAM_DROPPED, NTS_CONNECTION_NOT_ACCEPTED,
    NTS_COOKIE_KEYS_NOT_ROTATED, NTS_COOKIE_KEYS_ROTATED, NTS_KEY_EXCHANGE_REFUSED,
    NTS_KEY_EXCHANGE_TURNED_AWAY, NTS_REQUEST_REFUSED, TIME_SERVER_CERTIFICATE_REVOKED,
    TIME_SERVER_CERTIFICATE_STANDING, TIME_STATUS_UNREADABLE,
};
use atomos_ntp::identifiers::ReferenceId;
use atomos_ntp::key_exchange;
use atomos_ntp::packet::{Answer, LeapIndicator};
use atomos_ntp::server::cookie::{self, KeySet, ROTATED_EVERY, SessionKeys};
use atomos_ntp::server::key_exchange::{self as served, COOKIES, Request};
use atomos_ntp::server::request::{self, Reply};
use atomos_ntp::time::{SignedDuration, Timestamp};
use atomos_revocation::machine::{Ended as Unfollowed, Machine, Own, OwnChain, Unopened};
use atomos_secret::credential;
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::net::{self, AddressFamily, RecvFlags, SocketType, recvmsg, sockopt};
use atomos_syscall::time::{ClockId, Timespec, clock_gettime};
use atomos_syscall_process::Errno;
use atomos_time_interface::client::{self, ANSWERED_WITHIN, Client};
use atomos_time_interface::{LeapSecond, Synchronisation};

use crate::synchronise::timestamp;
use crate::trust::{self, Keeping};

/// The certificate's file among systemd's credentials: the server's own,
/// then the chain above it, PEM.
pub const CERTIFICATE: &str = "nts.pem";

/// Its key's file among them, PEM.
pub const KEY: &str = "nts.key";

/// How many key exchanges run at once at most: one more is closed at once.
/// A key exchange is one handshake and some hundred bytes; 32 at once each
/// within [`EXCHANGED_WITHIN`] is 3 a second from slow clients, where the
/// firewall lets one address make 600 a minute, 32 at once (decision 0465)
/// -- and a thread's stack apiece,
/// which no flood multiplies.
pub const CONNECTIONS: usize = 32;

/// How many key exchanges one address runs at once at most: a host of a
/// few addresses, or a network behind one, holds no more than its share of
/// the [`CONNECTIONS`].
pub const PER_PEER: usize = 4;

/// How long a key exchange may take, its handshake and request together:
/// RFC 8915 sets no bound, and a client's TLS over a slow link takes some
/// round trips.
pub const EXCHANGED_WITHIN: Duration = Duration::from_secs(10);

/// How often a socket's thread asks the time service again at most, where
/// it has nothing to answer with.
pub const READ_EVERY: Duration = Duration::from_secs(1);

/// How long the cookies' keys are left before a turn that made no key is
/// tried again: not at once, which would be a loop.
pub const ROTATION_RETRY: Duration = Duration::from_secs(60);

/// How long accepting waits where the process or the system ran out of
/// descriptors or memory: some to be freed (accept(2)).
pub const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// How often one kind of refusal is said at most.
pub const SAID_EVERY: Duration = Duration::from_secs(60);

/// The field an entry of a flood counts those of its kind in that were
/// passed over since the last said.
pub const PASSED_OVER: FieldName = FieldName::new("ATOMOS_PASSED_OVER");

/// The field a turn of the cookies' keys names the key made in, by its
/// number.
pub const COOKIE_KEY: FieldName = FieldName::new("ATOMOS_COOKIE_KEY");

/// And the key forgotten, where one was.
pub const COOKIE_KEY_FORGOTTEN: FieldName = FieldName::new("ATOMOS_COOKIE_KEY_FORGOTTEN");

/// The largest datagram read: an NTS request of seven placeholders beside
/// its cookie is some 1500 bytes. One longer is read cut short, and so
/// refused.
const LONGEST_DATAGRAM: usize = 4096;

/// Nanoseconds in a second.
const NANOSECONDS: i64 = 1_000_000_000;

atomos_error::error! {
    /// Why the server does not start.
    #[derive(Debug)]
    pub enum Error {
        /// systemd handed it no socket.
        #[error("it is started by its sockets alone, and systemd handed it none")]
        Unhanded,
        /// The sockets systemd handed could not be taken.
        #[error("the sockets systemd handed could not be taken")]
        Untaken(#[source] atomos_syscall::io::Inheritance),
        /// A socket that is neither a datagram nor a stream socket of IP.
        #[error("a socket systemd handed is no datagram or stream socket of IPv4 or IPv6")]
        Kind,
        /// What the kernel said of a socket handed.
        #[error("a socket systemd handed")]
        Socket(#[source] Errno),
        /// Its certificate or key, systemd's credentials, could not be read.
        #[error("its certificate and key are systemd's credentials")]
        Credential(#[from] credential::Error),
        /// No TLS server could be made of them.
        #[error("no NTS key exchange's server could be made of its certificate and key")]
        Tls(#[source] tls::Error),
        /// No master key of the cookies could be made.
        #[error(transparent)]
        Keys(#[from] cookie::Error),
    }
}

atomos_error::error! {
    /// Why a socket's thread ended, and with it the server, for systemd to
    /// start again (`Restart=on-failure`).
    #[derive(Debug)]
    pub enum Ended {
        /// A datagram could not be received.
        #[error("a datagram could not be received")]
        Received(#[source] Errno),
        /// The datagram socket was shut down: it says no sender any more.
        #[error("the socket was shut down")]
        Shut,
        /// A connection could not be accepted.
        #[error("a connection could not be accepted")]
        Accepted(#[source] std::io::Error),
    }
}

atomos_error::error! {
    /// Why a key exchange came to no keys.
    #[derive(Debug)]
    pub enum Refused {
        /// TLS came to nothing: the handshake, or no `ntske/1` asked.
        #[error(transparent)]
        Tls(#[from] tls::Error),
        /// The request could not be read, or the answer sent.
        #[error("the connection failed")]
        Carried(#[from] std::io::Error),
        /// The client closed before its request ended.
        #[error("the client closed before its request ended")]
        Closed,
        /// The request is none this server answers with keys: told the Error
        /// record of `code`.
        #[error("refused with error {code}")]
        Request {
            /// The Error record's code the client was told.
            code: u16,
            /// Why.
            #[source]
            source: served::Error,
        },
        /// The session's keys or cookies could not be made.
        #[error("no keys or cookies could be made")]
        Keys(#[source] cookie::Error),
        /// The answer could not be written: a record longer than its length
        /// says.
        #[error("the answer could not be written")]
        Unwritten(#[source] key_exchange::Error),
        /// The request asked for nothing this server has -- no protocol it
        /// speaks, or no algorithm -- and was told so in `answer`, an answer of
        /// no keys (RFC 8915 sections 4.1.2 and 4.1.5).
        #[error("{why}: answered without keys")]
        Unagreed {
            /// The answer the client was told.
            answer: Vec<u8>,
            /// What it asked for that this server has not.
            why: &'static str,
        },
    }
}

impl Refused {
    /// The refusal of a request that is none, as `source` says, told the
    /// Error record of its code.
    fn request(source: served::Error) -> Self {
        Self::Request {
            code: source.code(),
            source,
        }
    }
}

/// The sockets systemd handed, told apart.
#[derive(Debug, Default)]
pub struct Sockets {
    /// The datagram sockets NTP is asked on.
    pub datagrams: Vec<UdpSocket>,
    /// The stream sockets the key exchange is made on.
    pub streams: Vec<TcpListener>,
}

/// The kinds of line said at most once every [`SAID_EVERY`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A datagram that is no request, dropped.
    Dropped,
    /// A request over NTS answered with the negative acknowledgement.
    Refused,
    /// A key exchange refused, or failed.
    Unexchanged,
    /// A connection closed because [`CONNECTIONS`], or [`PER_PEER`] of its
    /// address, ran already.
    Busy,
    /// A connection closed because no thread could be made for it.
    Threadless,
    /// A connection that could not be accepted.
    Unaccepted,
    /// An answer that could not be sent.
    Unsent,
    /// The time service said nothing, or nothing more: it could not be
    /// reached, did not answer, or ended its watch.
    Unsaid,
    /// The cookies' keys could not be turned over.
    Unrotated,
}

impl Kind {
    /// The priority its lines are said at: what the network sends,
    /// informational; what fails of the server's own, a warning.
    #[must_use]
    pub const fn priority(self) -> Priority {
        match self {
            Self::Dropped | Self::Refused | Self::Unexchanged => Priority::Info,
            Self::Busy
            | Self::Threadless
            | Self::Unaccepted
            | Self::Unsent
            | Self::Unsaid
            | Self::Unrotated => Priority::Warning,
        }
    }

    /// The catalogue's message its lines are instances of: one each, but
    /// for the two ways a key exchange is closed as it comes.
    #[must_use]
    pub fn message(self) -> &'static atomos_catalogue::Entry {
        match self {
            Self::Dropped => &NTP_DATAGRAM_DROPPED,
            Self::Refused => &NTS_REQUEST_REFUSED,
            Self::Unexchanged => &NTS_KEY_EXCHANGE_REFUSED,
            Self::Busy | Self::Threadless => &NTS_KEY_EXCHANGE_TURNED_AWAY,
            Self::Unaccepted => &NTS_CONNECTION_NOT_ACCEPTED,
            Self::Unsent => &NTP_ANSWER_UNSENT,
            Self::Unsaid => &TIME_STATUS_UNREADABLE,
            Self::Unrotated => &NTS_COOKIE_KEYS_NOT_ROTATED,
        }
    }
}

/// How often a kind was said, and passed over since.
#[derive(Debug, Default)]
struct Flood {
    /// When it was last said.
    said: Option<Instant>,
    /// How many were passed over since.
    passed_over: u64,
}

/// The server's journal, which every thread says its entries in, those of
/// a flood at most once every [`SAID_EVERY`] a kind.
pub struct Journal {
    /// Where the entries go: the process's journal, on the machine.
    out: Mutex<Box<dyn atomos_journal::Journal + Send>>,
    /// Each kind's flood.
    floods: Mutex<BTreeMap<Kind, Flood>>,
}

impl std::fmt::Debug for Journal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Journal").finish_non_exhaustive()
    }
}

impl Journal {
    /// A journal saying its entries in `out`.
    #[must_use]
    pub fn new(out: Box<dyn atomos_journal::Journal + Send>) -> Self {
        Self {
            out: Mutex::new(out),
            floods: Mutex::new(BTreeMap::new()),
        }
    }

    /// The process's journal, under the lock the server's threads share:
    /// said to by the journal's one `say`, or given an entry with fields
    /// of its own by `record`.
    pub fn locked(&self) -> MutexGuard<'_, Box<dyn atomos_journal::Journal + Send>> {
        self.out.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `text` said as its `kind`'s message, at its priority, where no line
    /// of the kind was said in the last [`SAID_EVERY`], with the count of
    /// those passed over since; else counted.
    #[track_caller]
    pub fn flood(&self, kind: Kind, text: impl Display) {
        let now = Instant::now();
        let passed_over = {
            let mut floods = self.floods.lock().unwrap_or_else(PoisonError::into_inner);
            let flood = floods.entry(kind).or_default();
            if flood
                .said
                .is_some_and(|said| now.duration_since(said) < SAID_EVERY)
            {
                flood.passed_over += 1;
                return;
            }
            flood.said = Some(now);
            std::mem::take(&mut flood.passed_over)
        };
        if passed_over == 0 {
            self.locked().say(kind.priority(), kind.message(), text);
            return;
        }
        let text = format!("{text} (and {passed_over} more like it not said since the last)");
        self.locked().record(
            &Entry::new(kind.priority(), kind.message(), &text)
                .with(&[Field::new(PASSED_OVER, &passed_over)]),
        );
    }

    /// `outcome`'s value, or its error said as a flood of `kind` about
    /// `about`.
    #[track_caller]
    pub fn told<T, E: std::error::Error>(
        &self,
        kind: Kind,
        about: impl Display,
        outcome: Result<T, E>,
    ) -> Option<T> {
        match outcome {
            Ok(value) => Some(value),
            Err(error) => {
                self.flood(kind, format_args!("{about}: {}", said(&error)));
                None
            }
        }
    }
}

/// The descriptors systemd handed the process (`sd_listen_fds(3)`), taken
/// by `atomos_syscall::io::take_inherited` on the process's one thread,
/// before it opens any of its own.
///
/// # Errors
///
/// [`Error::Unhanded`] where nothing was handed to this process, and
/// [`Error::Untaken`] where what was could not be taken.
pub fn handed() -> Result<Vec<OwnedFd>, Error> {
    let mut taken = atomos_syscall::io::take_inherited(&[]).map_err(Error::Untaken)?;
    let sockets: Vec<OwnedFd> = taken
        .listening()
        .into_iter()
        .map(|(_, socket)| socket)
        .collect();
    if sockets.is_empty() {
        return Err(Error::Unhanded);
    }
    Ok(sockets)
}

/// The sockets `handed` holds, each told by its own type and family --
/// every datagram socket's arrivals timed by the kernel.
///
/// # Errors
///
/// [`Error::Kind`] for a descriptor that is no datagram or stream socket of
/// IP, [`Error::Socket`] for what the kernel said of one.
pub fn sorted(handed: Vec<OwnedFd>) -> Result<Sockets, Error> {
    let mut sockets = Sockets::default();
    for socket in handed {
        let kind = sockopt::socket_type(&socket).map_err(Error::Socket)?;
        let family = sockopt::socket_domain(&socket).map_err(Error::Socket)?;
        let internet = family == AddressFamily::INET || family == AddressFamily::INET6;
        if internet && kind == SocketType::DGRAM {
            sockopt::set_socket_timestampns(&socket, true).map_err(Error::Socket)?;
            sockets.datagrams.push(UdpSocket::from(socket));
        } else if internet && kind == SocketType::STREAM {
            sockets.streams.push(TcpListener::from(socket));
        } else {
            return Err(Error::Kind);
        }
    }
    Ok(sockets)
}

/// The key exchange's server of the certificate and key among the
/// credentials in `directory` (`CREDENTIALS_DIRECTORY`), each read by the
/// one reader of a credential, the key into a box that wipes it -- none
/// where the certificate was not given at this start: the keyring that
/// issues it had no vault open, and systemd handed its unit's default
/// ([`credential::NOT_GIVEN`], Q-499) -- serving as the machine's declared
/// exception for its site allows, where one names it
/// ([`tls::Exceptions::machine`]) -- with the chain it presents, as read,
/// which its own standing is followed by ([`run`]).
///
/// # Errors
///
/// [`Error::Credential`] or [`Error::Tls`].
pub fn credentialed(directory: Option<&Path>) -> Result<Option<(NtsServer, Vec<u8>)>, Error> {
    let Some(certificate) = credential::given_bytes(directory, CERTIFICATE)? else {
        return Ok(None);
    };
    let key = credential::bytes(directory, KEY)?;
    let exceptions = tls::Exceptions::machine().map_err(Error::Tls)?;
    NtsServer::presenting_excepting(
        certificate.expose_secret(),
        key.expose_secret(),
        &exceptions,
    )
    .map(|server| Some((server, certificate.expose_secret().to_vec())))
    .map_err(Error::Tls)
}

/// `atomos-time serve`: the sockets `handed` sorted and served with the
/// time the time service at `interface` says, the key exchange's TLS under the
/// credentials in `credentials` where a stream socket was handed -- until a
/// socket fails, which ends it with a failure for systemd to start it again.
///
/// A machine that holds no certificate -- its instance has no domain --
/// is handed NTP's datagram sockets alone and no credentials, and reads
/// none; one whose certificate was not given at this start, its vault shut,
/// closes the key exchange's sockets it was handed: either answers NTP
/// plain (Q-263's fallback, Q-499), and a request over NTS with the negative acknowledgement, as RFC 8915
/// section 5.7 bids for a cookie the server cannot open. No cookie opens
/// under a key set no key exchange ever handed out, so the answer is true;
/// it is never longer than the request, so it amplifies nothing; and it
/// tells a client holding cookies of a server that had a certificate before
/// to agree keys anew at once, rather than to wait for answers that never
/// come.
///
/// A server of the key exchange follows its own chain's standing
/// (`following_own`) by the machine's revocation source, which `source`
/// makes -- the program's one ([`Machine::open`]), made here, where there
/// is a chain to follow, and nowhere else: the server asks no client for a
/// certificate, so that it has nothing else to judge.
pub fn run(
    handed: Result<Vec<OwnedFd>, Error>,
    credentials: Option<&Path>,
    interface: &Path,
    journal: &Arc<Journal>,
    source: fn() -> Result<Arc<Machine>, Unopened>,
) -> ExitCode {
    let ready = handed.and_then(sorted).and_then(|sockets| {
        let server = if sockets.streams.is_empty() {
            None
        } else {
            credentialed(credentials)?
        };
        let keys = KeySet::new(Instant::now(), ROTATED_EVERY)?;
        Ok((sockets, server, Arc::new(RwLock::new(keys))))
    });
    match ready {
        Ok((sockets, server, keys)) => {
            let server = server.map(|(server, chain)| {
                let own = source().map_err(|error| said(&error)).and_then(|machine| {
                    OwnChain::of(machine, &chain).map_err(|error| said(&error))
                });
                let _ = following_own(own, OwnChain::judged, OwnChain::wait, journal);
                server
            });
            serve(sockets, server, &keys, interface, journal)
        }
        Err(error) => {
            crate::journal::not_started(&mut **journal.locked(), said(&error));
            ExitCode::FAILURE
        }
    }
}

/// The time service at `interface` followed on a thread of its own
/// ([`following`]), its word kept in `newest` and asked for by `asked`.
fn followed_apart(
    interface: &Path,
    newest: &Arc<RwLock<Option<Synchronisation>>>,
    asked: Receiver<()>,
    journal: &Arc<Journal>,
) {
    let (interface, newest, journal) = (
        interface.to_owned(),
        Arc::clone(newest),
        Arc::clone(journal),
    );
    std::thread::spawn(move || following(&interface, &newest, &asked, &journal));
}

/// `sockets` served with the time the time service at `interface` says
/// ([`following`]), the key exchange's under `server` -- the stream
/// sockets are its, and shut where there is none --, the cookies sealed
/// under `keys`, which the main thread turns over as they fall due
/// ([`turn`]; [`ROTATED_EVERY`] on a machine) and which its caller may hold
/// and turn at a moment of its own: until a socket's thread ends, which
/// ends it, said, with a failure for systemd to start it again.
#[expect(
    clippy::disallowed_methods,
    reason = "a debt of ci/listeners.tsv, 05-servingusers5's to move (decision 0381)"
)]
pub fn serve(
    sockets: Sockets,
    server: Option<NtsServer>,
    keys: &Arc<RwLock<KeySet>>,
    interface: &Path,
    journal: &Arc<Journal>,
) -> ExitCode {
    let newest: Arc<RwLock<Option<Synchronisation>>> = Arc::default();
    // One ask at a time waits for the follower: a request finds it asked.
    // Only NTP's answers carry the time: with no socket of NTP's, nothing
    // is followed.
    let (ask, asked) = sync_channel(1);
    if !sockets.datagrams.is_empty() {
        followed_apart(interface, &newest, asked, journal);
    }
    let precision = precision();
    let exchanges = server.map(|server| Exchanges {
        server: Arc::new(server),
        keys: Arc::clone(keys),
        journal: Arc::clone(journal),
        active: Arc::default(),
    });
    let mut streams = sockets.streams;
    if exchanges.is_none() {
        // Shut, then closed, at once where there is no key exchange, so
        // that a client asking for one is refused rather than left waiting
        // for an answer that never comes. A close alone ends no listener
        // while another descriptor of it is open -- one a child forked
        // before the close holds until its exec -- and the kernel goes on
        // taking connections nobody accepts; a shutdown is the socket's,
        // every descriptor's, and refuses them from then on (CONTRIBUTING
        // §5d rule 37). It fails only for a socket that does not listen
        // (`ENOTCONN`), which refuses a connection all the same.
        for listener in streams.drain(..) {
            let _ = net::shutdown(&listener, net::Shutdown::Read);
        }
    }
    let (ended, ends) = channel();
    let how = if exchanges.is_some() {
        "over NTS and plain"
    } else {
        "plain, and over NTS with the negative acknowledgement alone: no certificate"
    };
    for socket in sockets.datagrams {
        let address = local(socket.local_addr());
        crate::journal::serving_started(
            &mut **journal.locked(),
            format_args!("answering NTP at {address}, {how}"),
        );
        let (keys, journal, ended) = (Arc::clone(keys), Arc::clone(journal), ended.clone());
        let mut followed = Followed::new(Arc::clone(&newest), ask.clone());
        std::thread::spawn(move || {
            let why = loop {
                if let Err(why) = answered(&socket, &keys, &mut followed, precision, &journal) {
                    break why;
                }
            };
            let _ = ended.send(format!("NTP at {address}: {}", said(&why)));
        });
    }
    if let Some(exchanges) = &exchanges {
        for listener in streams {
            let address = local(listener.local_addr());
            crate::journal::serving_started(
                &mut **journal.locked(),
                format_args!("agreeing NTS keys at {address}"),
            );
            let exchanges = exchanges.clone();
            let ended: Sender<String> = ended.clone();
            std::thread::spawn(move || {
                let why = listening(&mut || listener.accept(), &on_a_thread, &exchanges);
                let _ = ended.send(format!("NTS key exchange at {address}: {}", said(&why)));
            });
        }
    }
    drop(ended);
    let newest = keys.read().unwrap_or_else(PoisonError::into_inner).newest();
    crate::journal::serving_started(
        &mut **journal.locked(),
        format_args!(
            "serving the time the time service at {} says, its precision 2^{precision} s; \
             cookies sealed under key {newest}",
            interface.display()
        ),
    );
    let mut due = keys.read().unwrap_or_else(PoisonError::into_inner).due();
    loop {
        match ends.recv_timeout(due.saturating_duration_since(Instant::now())) {
            Ok(why) => {
                crate::journal::ended(&mut **journal.locked(), format_args!("{why}; serving ends"));
                return ExitCode::FAILURE;
            }
            Err(RecvTimeoutError::Disconnected) => {
                crate::journal::not_started(
                    &mut **journal.locked(),
                    "systemd handed it no socket to serve",
                );
                return ExitCode::FAILURE;
            }
            Err(RecvTimeoutError::Timeout) => due = turn(keys, Instant::now(), journal),
        }
    }
}

/// How a server's own chain is judged: how it stands now and what is to
/// be said, where that changed ([`OwnChain::judged`], or a test's).
type Judging<F> = fn(&mut F) -> Option<(Own, String)>;

/// How the next change of a server's own chain's parts is waited for
/// ([`OwnChain::wait`], or a test's).
type Waiting<F> = fn(&mut F) -> Result<(), Unfollowed>;

/// The NTS server's own chain, `own`, followed on a thread of its own: each
/// change of how it stands said, as its clients judge it, and the server
/// serving on whatever it says (decision 0415 item 5); or, where it cannot
/// be followed, said so once, as `own` says why. The thread, where there
/// is one.
fn following_own<F: Send + 'static>(
    own: Result<F, String>,
    judged: Judging<F>,
    wait: Waiting<F>,
    journal: &Arc<Journal>,
) -> Option<std::thread::JoinHandle<()>> {
    match own {
        Ok(mut own) => {
            let journal = Arc::clone(journal);
            Some(std::thread::spawn(move || {
                followed(&mut own, judged, wait, &journal);
            }))
        }
        Err(why) => {
            crate::journal::server_certificate_unfollowed(&mut **journal.locked(), why);
            None
        }
    }
}

/// `own` judged and each change said by its own message -- revoked and
/// not to be asked raise an alert in the machine's status, standing again
/// ends it --, until a wait for the next fails, which is said, and ends
/// the following -- not the serving.
fn followed<F>(own: &mut F, judged: Judging<F>, wait: Waiting<F>, journal: &Journal) {
    loop {
        if let Some((now, change)) = judged(own) {
            match now {
                Own::Revoked => journal.locked().say(
                    Priority::Warning,
                    &TIME_SERVER_CERTIFICATE_REVOKED,
                    change,
                ),
                Own::Unjudged => {
                    crate::journal::server_certificate_unfollowed(&mut **journal.locked(), change);
                }
                Own::Standing => journal.locked().say(
                    Priority::Notice,
                    &TIME_SERVER_CERTIFICATE_STANDING,
                    change,
                ),
            }
        }
        if let Err(ended) = wait(own) {
            crate::journal::server_certificate_unfollowed(&mut **journal.locked(), said(&ended));
            return;
        }
    }
}

/// The cookies' keys `keys` turned over where a turn is due at `now`
/// ([`KeySet::rotated`]), what the turn came to said to `journal` while the
/// set is still held -- so that a turn said has come, and nothing a thread
/// does under the turned set is said before it; and when the next is due.
#[must_use]
pub fn turn(keys: &RwLock<KeySet>, now: Instant, journal: &Journal) -> Instant {
    let mut keys = keys.write().unwrap_or_else(PoisonError::into_inner);
    let rotated = keys.rotated(now);
    turned(journal, rotated, keys.due(), now)
}

/// What a turn of the cookies' keys at `now` came to, said; and when the
/// next is due -- `due`, the set's, or where no key could be made, which
/// leaves the set's in the past, [`ROTATION_RETRY`] from `now`.
fn turned(
    journal: &Journal,
    rotated: Result<Option<cookie::Rotated>, cookie::Error>,
    due: Instant,
    now: Instant,
) -> Instant {
    let Some(rotated) = journal.told(Kind::Unrotated, "the cookies' keys", rotated) else {
        return now + ROTATION_RETRY;
    };
    if let Some(cookie::Rotated { made, forgotten }) = rotated {
        let (made_word, forgotten_word) = (made.to_string(), forgotten.map(|key| key.to_string()));
        let mut fields = vec![Field::new(COOKIE_KEY, &Technical(&made_word))];
        if let Some(forgotten) = &forgotten_word {
            fields.push(Field::new(COOKIE_KEY_FORGOTTEN, &Technical(forgotten)));
        }
        let text = format!(
            "cookies sealed under key {made} from now on{}",
            forgotten.map_or_else(String::new, |forgotten| format!(
                "; key {forgotten} forgotten, its cookies refused"
            ))
        );
        journal
            .locked()
            .record(&Entry::new(Priority::Info, &NTS_COOKIE_KEYS_ROTATED, &text).with(&fields));
    }
    due
}

/// A socket's address, or what is said where it has none.
fn local(address: Result<SocketAddr, std::io::Error>) -> String {
    address.map_or_else(|error| said(&error), |address| address.to_string())
}

/// The clock's precision, 2^precision seconds (RFC 5905 section 7.3): the
/// shortest step between readings of it in a row of 64, as ntpd measures
/// its own -- the least power of two at least as long, between 2^-30 and
/// 2^-10 s.
fn precision() -> i8 {
    precision_of(unix_now)
}

/// [`precision`] of the clock `read` reads, in nanoseconds.
fn precision_of(mut read: impl FnMut() -> i64) -> i8 {
    let mut shortest = i64::MAX;
    let mut last = read();
    for _ in 0..64 {
        let now = read();
        if now > last {
            shortest = shortest.min(now - last);
        }
        last = now;
    }
    (-30_i8..=-10)
        .find(|exponent| NANOSECONDS >> exponent.unsigned_abs() >= shortest)
        .unwrap_or(-10)
}

/// The wall clock now, in nanoseconds since 1970: nought where it cannot
/// be read, which a clock of a running machine always can.
fn unix_now() -> i64 {
    clock_gettime(ClockId::Realtime).map_or(0, unix)
}

/// `time` in nanoseconds since 1970.
const fn unix(time: Timespec) -> i64 {
    time.tv_sec
        .saturating_mul(NANOSECONDS)
        .saturating_add(time.tv_nsec)
}

/// `nanoseconds` since 1970, as NTP counts them.
fn ntp(nanoseconds: i64) -> Timestamp {
    timestamp(Timespec {
        tv_sec: nanoseconds.div_euclid(NANOSECONDS),
        tv_nsec: nanoseconds.rem_euclid(NANOSECONDS),
    })
}

/// `nanoseconds` as NTP's duration: nought for less.
fn duration(nanoseconds: i64) -> SignedDuration {
    SignedDuration::from_system_duration(Duration::from_nanos(
        u64::try_from(nanoseconds).unwrap_or(0),
    ))
}

/// What a server of the clock `status` says at `now`, nanoseconds since
/// 1970, its clock's `precision` (RFC 5905 section 7.3), the receive and
/// transmit timestamps left for the caller. A clock that keeps time --
/// synchronised, below stratum 16, its root delay and dispersion known,
/// taken no longer than [`STALE_AFTER`](trust::STALE_AFTER) ago and no
/// further than [`AHEAD_AT_MOST`](trust::AHEAD_AT_MOST) ahead, and its root
/// distance at `now` within [`MAXDIST`](trust::MAXDIST) -- is said as the
/// time service says it, its root dispersion grown by [`PHI`](trust::PHI)
/// for each second since (one a little ahead of `now`, as a clock set back
/// by a correction finds it, by none).
/// Any other is the alarm: leap indicator 3, stratum nought -- sixteen,
/// unsynchronised, as the wire writes it -- and the reference `INIT`.
#[must_use]
pub fn answer_of(status: Option<&Synchronisation>, now: i64, precision: i8) -> Answer {
    let keeping = status.and_then(|status| Some((status, trust::keeping(status, now)?)));
    let Some((
        status,
        Keeping {
            root_delay,
            root_dispersion,
            updated,
        },
    )) = keeping
    else {
        return Answer {
            leap: LeapIndicator::Unsynchronised,
            stratum: 0,
            precision,
            root_delay: SignedDuration::ZERO,
            root_dispersion: SignedDuration::ZERO,
            reference_id: ReferenceId::KISS_INIT,
            reference_timestamp: Timestamp::default(),
            receive: Timestamp::default(),
            transmit: Timestamp::default(),
        };
    };
    Answer {
        leap: match status.leap {
            LeapSecond::None => LeapIndicator::NoWarning,
            LeapSecond::Insert => LeapIndicator::Leap61,
            LeapSecond::Delete => LeapIndicator::Leap59,
        },
        stratum: status.stratum,
        precision,
        root_delay: duration(root_delay),
        root_dispersion: duration(root_dispersion),
        reference_id: ReferenceId::from_bytes(status.reference.to_be_bytes()),
        reference_timestamp: ntp(updated),
        receive: Timestamp::default(),
        transmit: Timestamp::default(),
    }
}

/// What the time service says of the clock, followed at `interface` into
/// `said` for every socket's thread: watched (`Watch`), its first answer
/// within [`ANSWERED_WITHIN`], each change taken as it comes. A watch the
/// service ended after it answered -- the service started again -- or one
/// quiet for [`STALE_AFTER`](trust::STALE_AFTER) is made again at once,
/// systemd holding the new connection until the service answers (socket
/// activation); a service that cannot be reached, does not answer, or ends
/// a watch before it answers, is asked again when a request sends an
/// `asked`, which ends the thread once no socket's thread is left to send
/// one. Until anything is said, and from a failure until the next answer,
/// nothing is: the alarm.
pub fn following(
    interface: &Path,
    said: &RwLock<Option<Synchronisation>>,
    asked: &Receiver<()>,
    journal: &Journal,
) {
    loop {
        let mut answered = false;
        let ended: Result<(), client::Error> = Client::connect(interface)
            .and_then(|client| client.watch(ANSWERED_WITHIN))
            .and_then(|mut watching| {
                loop {
                    let within = if answered {
                        trust::STALE_AFTER
                    } else {
                        ANSWERED_WITHIN
                    };
                    match watching.next(within) {
                        Ok(now) => {
                            // Taken first: once it is said that it follows,
                            // every request is answered from what it took.
                            *said.write().unwrap_or_else(PoisonError::into_inner) = Some(now);
                            if !std::mem::replace(&mut answered, true) {
                                crate::journal::serving_started(
                                    &mut **journal.locked(),
                                    format_args!(
                                        "following the time service at {}",
                                        interface.display()
                                    ),
                                );
                            }
                        }
                        // Quiet for its while: watched again, on a new
                        // connection that must answer in time.
                        Err(error) if answered && error.timed_out() => return Ok(()),
                        Err(error) if error.timed_out() => {
                            return Err(client::Error::Unanswered {
                                within: ANSWERED_WITHIN,
                            });
                        }
                        Err(error) => return Err(error),
                    }
                }
            });
        if ended.is_ok() {
            continue;
        }
        *said.write().unwrap_or_else(PoisonError::into_inner) = None;
        journal.told(
            Kind::Unsaid,
            format_args!(
                "the time service at {} said nothing more; answering with the alarm",
                interface.display()
            ),
            ended,
        );
        if !answered && asked.recv().is_err() {
            return;
        }
    }
}

/// What the time service says, as a socket's thread reads it: the newest
/// [`following`] holds, and the way to ask it again.
#[derive(Debug)]
struct Followed {
    /// The newest, where anything is said.
    said: Arc<RwLock<Option<Synchronisation>>>,
    /// Where an ask goes.
    ask: SyncSender<()>,
    /// When this thread last asked.
    asked: Option<Instant>,
}

impl Followed {
    /// What `said` holds, asked again through `ask`.
    fn new(said: Arc<RwLock<Option<Synchronisation>>>, ask: SyncSender<()>) -> Self {
        Self {
            said,
            ask,
            asked: None,
        }
    }

    /// What the service says at `now` -- nothing where it said nothing,
    /// which asks it again where this thread did not in the last
    /// [`READ_EVERY`].
    fn at(&mut self, now: Instant) -> Option<Synchronisation> {
        let said = self
            .said
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if said.is_none()
            && self
                .asked
                .is_none_or(|asked| now.duration_since(asked) >= READ_EVERY)
        {
            self.asked = Some(now);
            // One ask waiting is enough: a full channel is one asked.
            let _ = self.ask.try_send(());
        }
        said
    }
}

/// One datagram received on `socket` and answered: with the time the time
/// service says, `precision` the clock's, over NTS under `keys` -- or nothing, where
/// it is no request. Refusals and failures are said.
///
/// # Errors
///
/// [`Ended`], where the socket can serve no more.
fn answered(
    socket: &UdpSocket,
    keys: &RwLock<KeySet>,
    followed: &mut Followed,
    precision: i8,
    journal: &Journal,
) -> Result<(), Ended> {
    let mut buffer = [0_u8; LONGEST_DATAGRAM];
    let received = retry_on_intr(|| recvmsg(socket, &mut buffer, RecvFlags::empty()))
        .map_err(Ended::Received)?;
    let from = received
        .from
        .and_then(|from| SocketAddr::try_from(from).ok())
        .ok_or(Ended::Shut)?;
    // The kernel's moment of arrival, which the socket is asked for.
    let receive = ntp(received.time.map_or_else(unix_now, unix));
    let status = followed.at(Instant::now());
    let keys = keys.read().unwrap_or_else(PoisonError::into_inner);
    let reply = request::read(&buffer[..received.length]).and_then(|asked| {
        // The transmit timestamp as late as it can be: before the seal.
        let mut told = answer_of(status.as_ref(), unix_now(), precision);
        told.receive = receive;
        told.transmit = ntp(unix_now());
        asked.answer(&keys, &told)
    });
    drop(keys);
    let bytes = match journal.told(
        Kind::Dropped,
        format_args!("a datagram from {from} dropped"),
        reply,
    ) {
        Some(Reply::Time(bytes)) => bytes,
        Some(Reply::Refused { bytes, why }) => {
            journal.flood(
                Kind::Refused,
                format_args!(
                    "a request over NTS from {from} refused (NTSN): {}",
                    said(&why)
                ),
            );
            bytes
        }
        None => return Ok(()),
    };
    journal.told(
        Kind::Unsent,
        format_args!("an answer to {from}"),
        socket.send_to(&bytes, from),
    );
    Ok(())
}

/// What the key exchanges share: the TLS server, the cookies' keys, the
/// journal, and those running.
#[derive(Clone)]
struct Exchanges {
    /// The TLS server.
    server: Arc<NtsServer>,
    /// The cookies' master keys.
    keys: Arc<RwLock<KeySet>>,
    /// Where refusals are said.
    journal: Arc<Journal>,
    /// The key exchanges running.
    active: Arc<Mutex<Active>>,
}

/// A connection taken by accept(2), or why none was.
type Accepted = std::io::Result<(TcpStream, SocketAddr)>;

/// A key exchange's work, handed to a thread.
type Work = Box<dyn FnOnce() + Send>;

/// `work` on a thread of its own, where one can be made.
fn on_a_thread(work: Work) -> Result<(), std::io::Error> {
    std::thread::Builder::new()
        .name("key exchange".to_owned())
        .spawn(work)
        .map(drop)
}

/// What an accept(2) that failed with `error` bids (accept(2), "Error
/// handling"): to accept again at once, after a pause, or to end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Accepting {
    /// A connection's own failure, or the network's: the next is accepted.
    Again,
    /// The process or the system ran out of descriptors or memory: the next
    /// after [`ACCEPT_PAUSE`].
    Paused,
    /// The socket is none, or none that listens: nothing more comes.
    Ended,
}

impl Accepting {
    /// What `error` bids.
    fn after(error: &std::io::Error) -> Self {
        match Errno::from_io_error(error) {
            Some(Errno::BADF | Errno::INVAL | Errno::NOTSOCK) => Self::Ended,
            Some(Errno::MFILE | Errno::NFILE | Errno::NOBUFS | Errno::NOMEM) => Self::Paused,
            _ => Self::Again,
        }
    }

    /// How long to wait before the next accept: [`ACCEPT_PAUSE`] where the
    /// process or the system ran out, else none.
    const fn pause(self) -> Duration {
        match self {
            Self::Paused => ACCEPT_PAUSE,
            Self::Again | Self::Ended => Duration::ZERO,
        }
    }
}

/// The key exchanges `accept` takes, each on a thread `spawn` makes, at
/// most [`CONNECTIONS`] at once and [`PER_PEER`] of one address, under
/// `exchanges`' TLS and keys: until the socket is none that accepts. A
/// connection that finds no slot, or no thread, is closed at once.
fn listening(
    accept: &mut dyn FnMut() -> Accepted,
    spawn: &dyn Fn(Work) -> Result<(), std::io::Error>,
    exchanges: &Exchanges,
) -> Ended {
    let journal = &exchanges.journal;
    loop {
        let (stream, peer) = match accept() {
            Ok(accepted) => accepted,
            Err(error) => {
                let bid = Accepting::after(&error);
                if bid == Accepting::Ended {
                    return Ended::Accepted(error);
                }
                journal.flood(
                    Kind::Unaccepted,
                    format_args!("a connection could not be accepted: {}", said(&error)),
                );
                #[expect(
                    clippy::disallowed_methods,
                    reason = "a product's pacing (accept(2), \"Error handling\"): no event says descriptors or memory are free again, so the next accept waits the bid's pause"
                )]
                std::thread::sleep(bid.pause());
                continue;
            }
        };
        let slot = match Slot::taken(&exchanges.active, peer.ip()) {
            Ok(slot) => slot,
            Err(crowded) => {
                journal.flood(
                    Kind::Busy,
                    format_args!("a key exchange from {peer} closed at once: {crowded}"),
                );
                continue;
            }
        };
        let (server, keys, told) = (
            Arc::clone(&exchanges.server),
            Arc::clone(&exchanges.keys),
            Arc::clone(journal),
        );
        let work: Work = Box::new(move || {
            let outcome = exchanged(stream, &server, &keys);
            // Its place free before its end is said: what the journal says is over holds no slot.
            drop(slot);
            told.told(
                Kind::Unexchanged,
                format_args!("a key exchange from {peer} refused"),
                outcome,
            );
        });
        if let Err(error) = spawn(work) {
            journal.flood(
                Kind::Threadless,
                format_args!(
                    "a key exchange from {peer} closed at once: no thread could be made: {}",
                    said(&error)
                ),
            );
        }
    }
}

/// The key exchanges running: in all, and of each address.
#[derive(Debug, Default)]
struct Active {
    /// In all.
    all: usize,
    /// Of each address that runs any.
    of: BTreeMap<IpAddr, usize>,
}

atomos_error::error! {
    /// Why a key exchange found no slot.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Crowded {
        /// [`CONNECTIONS`] run already.
        #[error("{CONNECTIONS} run already")]
        All,
        /// [`PER_PEER`] of its address run already.
        #[error("{PER_PEER} from {0} run already")]
        Peer(IpAddr),
    }
}

/// One of the key exchanges at once, given back as it ends.
struct Slot {
    /// Those running.
    active: Arc<Mutex<Active>>,
    /// The address it is of.
    peer: IpAddr,
}

impl Slot {
    /// A slot of `active`'s for a key exchange of `peer`, where one is
    /// free: fewer than [`CONNECTIONS`] run, and fewer than [`PER_PEER`] of
    /// `peer`.
    fn taken(active: &Arc<Mutex<Active>>, peer: IpAddr) -> Result<Self, Crowded> {
        let mut running = active.lock().unwrap_or_else(PoisonError::into_inner);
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
            active: Arc::clone(active),
            peer,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut running = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        running.all -= 1;
        // A slot taken counted its address once: at least one is there.
        let left = running.of.get(&self.peer).map_or(0, |of_peer| of_peer - 1);
        if left == 0 {
            running.of.remove(&self.peer);
        } else {
            running.of.insert(self.peer, left);
        }
    }
}

/// The key exchange over `stream` (RFC 8915 section 4), within
/// [`EXCHANGED_WITHIN`]: TLS with `ntske/1`, the request read whole, and
/// the answer -- the algorithm agreed and [`COOKIES`] cookies of the
/// session's keys, sealed under `keys` -- or the error, written. TLS's
/// closure follows a message written whole, answer or Error record, and
/// nothing else: a connection that failed, or a client that left before
/// its request ended, is dropped without it, so that the client reads the
/// end as cut short (decision 0261, amended 2026-12-23).
///
/// # Errors
///
/// [`Refused`]: why no keys were agreed.
pub fn exchanged(
    stream: TcpStream,
    server: &NtsServer,
    keys: &RwLock<KeySet>,
) -> Result<(), Refused> {
    let mut bounded = Uninterrupted::new(stream, EXCHANGED_WITHIN);
    bounded.set_deadline(Some(Instant::now() + EXCHANGED_WITHIN));
    let mut tls = server.accept(bounded)?;
    let answer = asked(&mut tls).and_then(|asked| keyed(&tls, asked, keys));
    if let Some(written) = told(&answer) {
        tls.write_all(&written)?;
        tls.flush()?;
        tls.close();
    }
    answer.map(drop)
}

/// What a client is told of `answer`: the keys; the answer of none to a
/// request of nothing this server has; the Error record of a request
/// refused; Internal Server Error (RFC 8915 section 4.1.3) for a
/// good request whose keys could not be drawn or whose cookies could not be
/// sealed; and nothing where the connection failed or the client left.
fn told(answer: &Result<Vec<u8>, Refused>) -> Option<Vec<u8>> {
    match answer {
        Ok(bytes) | Err(Refused::Unagreed { answer: bytes, .. }) => Some(bytes.clone()),
        Err(Refused::Request { source, .. }) => Some(source.written()),
        Err(Refused::Tls(_) | Refused::Keys(_) | Refused::Unwritten(_)) => {
            Some(served::refusal(served::INTERNAL_SERVER_ERROR))
        }
        Err(Refused::Carried(_) | Refused::Closed) => None,
    }
}

/// The request read from `tls`, whole.
fn asked(tls: &mut impl Read) -> Result<Request, Refused> {
    let mut request = Vec::new();
    let mut chunk = [0_u8; 512];
    loop {
        // Whole: read with whatever came after its end, which makes it
        // none (RFC 8915 section 4: End of Message is the last record).
        if served::complete(&request)
            .map_err(Refused::request)?
            .is_some()
        {
            return served::read(&request).map_err(Refused::request);
        }
        let read = tls.read(&mut chunk)?;
        if read == 0 {
            return Err(Refused::Closed);
        }
        request.extend_from_slice(&chunk[..read]);
    }
}

/// The answer to `asked` over `tls`: the session's keys drawn from its
/// exporter (RFC 8915 section 5.1) and sealed into the cookies.
fn keyed<S>(tls: &Stream<S>, asked: Request, keys: &RwLock<KeySet>) -> Result<Vec<u8>, Refused> {
    let why = match asked {
        Request::Ntpv4(algorithm) => Ok(algorithm),
        Request::Unspoken => Err("it asked for no protocol this server speaks"),
        Request::NoCommonAlgorithm => Err("it offered no algorithm this server has"),
    };
    let algorithm = match why {
        Ok(algorithm) => algorithm,
        Err(why) => {
            let answer = asked.answer(&[]).map_err(Refused::Unwritten)?;
            return Err(Refused::Unagreed { answer, why });
        }
    };
    let session = SessionKeys::drawn(algorithm, |direction, key| {
        tls.exported_into(
            key_exchange::EXPORTER_LABEL,
            &key_exchange::context(algorithm, direction),
            key,
        )
    })?;
    let keys = keys.read().unwrap_or_else(PoisonError::into_inner);
    let cookies = (0..COOKIES)
        .map(|_| keys.seal(&session))
        .collect::<Result<Vec<_>, _>>()
        .map_err(Refused::Keys)?;
    asked.answer(&cookies).map_err(Refused::Unwritten)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream, UdpSocket};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc::sync_channel;
    use std::sync::{Arc, Mutex, PoisonError, RwLock, mpsc};
    use std::time::{Duration, Instant};

    use atomos_cryptography::tls::NtsServer;
    use atomos_journal::message::time::{
        NTP_ANSWER_UNSENT, NTP_DATAGRAM_DROPPED, NTS_CONNECTION_NOT_ACCEPTED,
        NTS_COOKIE_KEYS_NOT_ROTATED, NTS_COOKIE_KEYS_ROTATED, NTS_KEY_EXCHANGE_REFUSED,
        NTS_KEY_EXCHANGE_TURNED_AWAY, NTS_REQUEST_REFUSED, TIME_SERVER_CERTIFICATE_REVOKED,
        TIME_SERVER_CERTIFICATE_STANDING, TIME_SERVER_CERTIFICATE_UNFOLLOWED, TIME_SERVING_STARTED,
        TIME_STATUS_UNREADABLE,
    };
    use atomos_journal::{Priority, Recording, Sending};
    use atomos_ntp::identifiers::ReferenceId;
    use atomos_ntp::packet::LeapIndicator;
    use atomos_ntp::server::cookie::{self, KeySet, ROTATED_EVERY, Rotated};
    use atomos_ntp::server::key_exchange as served;
    use atomos_ntp::time::SignedDuration;
    use atomos_syscall::event::PollFlags;
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;
    use atomos_time_interface::server::{Product, Server};
    use atomos_time_interface::{INTERFACE, LeapSecond, Standing, Synchronisation};

    use super::{
        Accepted, Accepting, CERTIFICATE, CONNECTIONS, Crowded, Ended, Error, Exchanges, Followed,
        Journal, KEY, Kind, NANOSECONDS, Own, PER_PEER, ROTATION_RETRY, Refused, SAID_EVERY, Slot,
        Unfollowed, Unopened, answer_of, asked, credentialed, duration, followed, following,
        following_own, handed, listening, local, ntp, precision, precision_of, sorted, told,
        turned,
    };
    use crate::trust::{AHEAD_AT_MOST, MAXDIST, STALE_AFTER};

    /// What a journal said, heard as it was said on whichever thread, and
    /// kept: each read is everything said so far.
    struct Heard {
        receiver: mpsc::Receiver<atomos_journal::Recorded>,
        kept: RefCell<Recording>,
    }

    impl Heard {
        /// Everything said so far, in order.
        fn recording(&self) -> Recording {
            let mut kept = self.kept.borrow_mut();
            kept.entries.extend(self.receiver.try_iter());
            kept.clone()
        }
    }

    /// A journal, and what it said.
    fn journal() -> (Journal, Heard) {
        let (sender, receiver) = mpsc::channel();
        let heard = Heard {
            receiver,
            kept: RefCell::default(),
        };
        (Journal::new(Box::new(Sending(sender))), heard)
    }

    /// The moment of the tests' synchronisations: 2025-12-22, in
    /// nanoseconds since 1970.
    const UPDATED: i64 = 1_766_400_000 * NANOSECONDS;

    /// A synchronised clock of stratum 2, updated at [`UPDATED`].
    fn keeping() -> Synchronisation {
        Synchronisation {
            standing: Standing::Synchronised,
            quorum: 2,
            stratum: 2,
            reference: 0xc000_0201,
            root_delay: Some(12_000_000),
            root_dispersion: Some(3_000_000),
            updated: Some(UPDATED),
            ..Synchronisation::default()
        }
    }

    /// Verifies: REQ-TIME-57, REQ-TIME-65. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_clock_that_keeps_time_is_said_as_its_record_says_with_its_dispersion_grown() {
        let answer = answer_of(Some(&keeping()), UPDATED, -24);
        assert_eq!(answer.leap, LeapIndicator::NoWarning);
        assert_eq!(answer.stratum, 2);
        assert_eq!(answer.precision, -24);
        assert_eq!(answer.reference_id, ReferenceId::from_bytes([192, 0, 2, 1]));
        assert_eq!(answer.root_delay, duration(12_000_000));
        assert_eq!(answer.root_dispersion, duration(3_000_000));
        assert_eq!(answer.reference_timestamp, ntp(UPDATED));
        // RFC 5905: 15 ppm for every second since: 1000 s later, 15 ms more.
        let later = answer_of(Some(&keeping()), UPDATED + 1000 * NANOSECONDS, -24);
        assert_eq!(later.root_dispersion, duration(18_000_000));
        // A record from a little ahead of the clock, as one set back by a
        // correction finds it: none elapsed.
        let ahead = answer_of(Some(&keeping()), UPDATED - NANOSECONDS / 2, -24);
        assert_eq!(ahead.root_dispersion, duration(3_000_000));
        for (leap, indicator) in [
            (LeapSecond::Insert, LeapIndicator::Leap61),
            (LeapSecond::Delete, LeapIndicator::Leap59),
        ] {
            let record = Synchronisation { leap, ..keeping() };
            assert_eq!(answer_of(Some(&record), UPDATED, -24).leap, indicator);
        }
    }

    /// Verifies: REQ-TIME-56, REQ-TIME-206. Technique: decision-table, boundary. Oracle: specification.
    #[test]
    fn a_clock_that_keeps_no_time_or_a_stale_record_is_the_alarm() {
        let stale = i64::try_from(STALE_AFTER.as_nanos()).expect("a while");
        assert_eq!(stale, 2048 * NANOSECONDS);
        // Exactly as old as a record may be is served still.
        assert_eq!(answer_of(Some(&keeping()), UPDATED + stale, -24).stratum, 2);
        for record in [
            None,
            Some(Synchronisation {
                standing: Standing::Holdover,
                ..keeping()
            }),
            Some(Synchronisation {
                stratum: 16,
                ..keeping()
            }),
            Some(Synchronisation {
                root_delay: None,
                ..keeping()
            }),
            Some(Synchronisation {
                root_dispersion: None,
                ..keeping()
            }),
            Some(Synchronisation {
                updated: None,
                ..keeping()
            }),
        ] {
            let answer = answer_of(record.as_ref(), UPDATED, -24);
            assert_eq!(answer.leap, LeapIndicator::Unsynchronised, "{record:?}");
            assert_eq!(answer.stratum, 0);
            assert_eq!(answer.reference_id, ReferenceId::KISS_INIT);
            assert_eq!(answer.root_dispersion, SignedDuration::ZERO);
        }
        let old = answer_of(Some(&keeping()), UPDATED + stale + 1, -24);
        assert_eq!(old.leap, LeapIndicator::Unsynchronised);
        // A clock whose root distance -- half its root delay and its root
        // dispersion grown to now -- is past 1 s: one slewing back an
        // hour after a pause, its offset in its dispersion.
        assert_eq!(MAXDIST, Duration::from_secs(1));
        let slewing = Synchronisation {
            root_dispersion: Some(3600 * NANOSECONDS),
            ..keeping()
        };
        let alarm = answer_of(Some(&slewing), UPDATED, -24);
        assert_eq!(alarm.leap, LeapIndicator::Unsynchronised);
        assert_eq!(alarm.stratum, 0);
        let within = Synchronisation {
            root_delay: Some(NANOSECONDS),
            root_dispersion: Some(NANOSECONDS / 2 - 1000),
            ..keeping()
        };
        assert_eq!(answer_of(Some(&within), UPDATED, -24).stratum, 2);
        // The same a second of PHI later: grown past it.
        let later = answer_of(Some(&within), UPDATED + 100 * NANOSECONDS, -24);
        assert_eq!(later.leap, LeapIndicator::Unsynchronised);
        assert_eq!(duration(-1), SignedDuration::ZERO);
    }

    /// Verifies: REQ-TIME-56, REQ-TIME-206. Technique: boundary. Oracle: specification.
    #[test]
    fn a_clock_is_served_up_to_each_bound_of_the_alarm_and_not_past_it() {
        // Each ordered bound at three values: a record a nanosecond younger
        // than 2048 s, exactly that old, and a nanosecond older; a root
        // distance a nanosecond short of RFC 5905's MAXDIST of 1 s, exactly
        // it -- half a root delay of 1 s and a root dispersion of 0.5 s at
        // the record's own moment -- and a nanosecond past it; and the
        // strata 14, 15, the last a server keeps time at, and 16.
        let served =
            |record: &Synchronisation, now: i64| answer_of(Some(record), now, -24).stratum != 0;
        let stale = 2048 * NANOSECONDS;
        for (since, kept) in [(stale - 1, true), (stale, true), (stale + 1, false)] {
            assert_eq!(served(&keeping(), UPDATED + since), kept, "{since} ns old");
        }
        for (dispersion, kept) in [
            (NANOSECONDS / 2 - 1, true),
            (NANOSECONDS / 2, true),
            (NANOSECONDS / 2 + 1, false),
        ] {
            let record = Synchronisation {
                root_delay: Some(NANOSECONDS),
                root_dispersion: Some(dispersion),
                ..keeping()
            };
            assert_eq!(
                served(&record, UPDATED),
                kept,
                "a dispersion of {dispersion} ns"
            );
        }
        for (stratum, kept) in [(14, true), (15, true), (16, false)] {
            let record = Synchronisation {
                stratum,
                ..keeping()
            };
            assert_eq!(served(&record, UPDATED), kept, "stratum {stratum}");
        }
    }

    /// Verifies: REQ-TIME-56. Technique: boundary. Oracle: specification.
    #[test]
    fn a_record_dated_more_than_a_second_ahead_of_the_clock_is_the_alarm() {
        // Boundary values about the margin: exactly a second ahead is
        // served still; a nanosecond more, or a clock set back an hour
        // after the record was written, is the alarm -- such a record would
        // otherwise never grow stale.
        let ahead = i64::try_from(AHEAD_AT_MOST.as_nanos()).expect("a while");
        assert_eq!(ahead, NANOSECONDS);
        assert_eq!(answer_of(Some(&keeping()), UPDATED - ahead, -24).stratum, 2);
        for now in [UPDATED - ahead - 1, UPDATED - 3600 * NANOSECONDS] {
            let answer = answer_of(Some(&keeping()), now, -24);
            assert_eq!(answer.leap, LeapIndicator::Unsynchronised, "{now}");
            assert_eq!(answer.stratum, 0);
            assert_eq!(answer.reference_id, ReferenceId::KISS_INIT);
        }
    }

    /// Verifies: REQ-TIME-173. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_flood_is_said_once_a_minute_with_how_many_were_passed_over() {
        let (journal, said) = journal();
        journal.flood(Kind::Dropped, "a datagram dropped");
        journal.flood(Kind::Dropped, "a datagram dropped");
        journal.flood(Kind::Busy, "busy");
        let first = said.recording();
        assert_eq!(
            first.said(),
            ["ntp-datagram-dropped", "nts-key-exchange-turned-away"]
        );
        assert_eq!(
            first
                .entries
                .iter()
                .map(|entry| (entry.priority, entry.fields.len()))
                .collect::<Vec<_>>(),
            [(Priority::Info, 0), (Priority::Warning, 0)]
        );
        // A minute on, the next is said with the one passed over.
        journal
            .floods
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&Kind::Dropped)
            .expect("said")
            .said = Instant::now().checked_sub(SAID_EVERY);
        journal.flood(Kind::Dropped, "a datagram dropped");
        let after = said.recording();
        let dropped = after.of(&NTP_DATAGRAM_DROPPED);
        assert_eq!(dropped.len(), 2, "{after:?}");
        assert_eq!(
            dropped[1].fields,
            [("ATOMOS_PASSED_OVER".to_owned(), "1".to_owned())]
        );
        for (kind, priority, message) in [
            (Kind::Dropped, Priority::Info, &NTP_DATAGRAM_DROPPED),
            (Kind::Refused, Priority::Info, &NTS_REQUEST_REFUSED),
            (Kind::Unexchanged, Priority::Info, &NTS_KEY_EXCHANGE_REFUSED),
            (Kind::Busy, Priority::Warning, &NTS_KEY_EXCHANGE_TURNED_AWAY),
            (
                Kind::Threadless,
                Priority::Warning,
                &NTS_KEY_EXCHANGE_TURNED_AWAY,
            ),
            (
                Kind::Unaccepted,
                Priority::Warning,
                &NTS_CONNECTION_NOT_ACCEPTED,
            ),
            (Kind::Unsent, Priority::Warning, &NTP_ANSWER_UNSENT),
            (Kind::Unsaid, Priority::Warning, &TIME_STATUS_UNREADABLE),
            (
                Kind::Unrotated,
                Priority::Warning,
                &NTS_COOKIE_KEYS_NOT_ROTATED,
            ),
        ] {
            assert_eq!(kind.priority(), priority, "{kind:?}");
            assert_eq!(kind.message().id, message.id, "{kind:?}");
        }
        assert_eq!(journal.told(Kind::Unsent, "x", Ok::<u8, Errno>(3)), Some(3));
        assert_eq!(format!("{journal:?}"), "Journal { .. }");
    }

    /// Verifies: REQ-TIME-209. Technique: fault-injection, partition. Oracle: specification.
    #[test]
    fn a_turn_of_the_keys_is_said_with_the_key_forgotten_and_one_failed_is_tried_later() {
        let (journal, said) = journal();
        let now = Instant::now();
        let due = now + Duration::from_secs(5);
        assert_eq!(turned(&journal, Ok(None), due, now), due);
        let made = |made, forgotten| Ok(Some(Rotated { made, forgotten }));
        assert_eq!(turned(&journal, made(8, None), due, now), due);
        assert_eq!(turned(&journal, made(9, Some(1)), due, now), due);
        // No key made: the set's due time is past, and the next turn is a
        // minute on, not at once.
        let failed = Err(cookie::Error::Sealed(
            atomos_cryptography::nts::Error::Unopened,
        ));
        assert_eq!(turned(&journal, failed, now, now), now + ROTATION_RETRY);
        let said = said.recording();
        assert_eq!(
            said.said(),
            [
                "nts-cookie-keys-rotated",
                "nts-cookie-keys-rotated",
                "nts-cookie-keys-not-rotated"
            ]
        );
        assert_eq!(
            said.of(&NTS_COOKIE_KEYS_ROTATED)[0].priority,
            Priority::Info
        );
        // The key made, and the one forgotten where one is, by field.
        let field = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        assert_eq!(
            said.of(&NTS_COOKIE_KEYS_ROTATED)
                .iter()
                .map(|entry| entry.fields.clone())
                .collect::<Vec<_>>(),
            [
                vec![field("ATOMOS_COOKIE_KEY", "8")],
                vec![
                    field("ATOMOS_COOKIE_KEY", "9"),
                    field("ATOMOS_COOKIE_KEY_FORGOTTEN", "1")
                ],
            ]
        );
        assert_eq!(
            said.of(&NTS_COOKIE_KEYS_NOT_ROTATED)[0].priority,
            Priority::Warning
        );
    }

    /// A server's own chain as a test tells it: what each judgement finds,
    /// and how each wait after it ends.
    struct Told {
        judged: VecDeque<Option<(Own, &'static str)>>,
        waits: Mutex<VecDeque<Result<(), Unfollowed>>>,
    }

    impl Told {
        fn judged(&mut self) -> Option<(Own, String)> {
            self.judged
                .pop_front()
                .flatten()
                .map(|(now, said)| (now, said.to_owned()))
        }

        fn wait(&mut self) -> Result<(), Unfollowed> {
            self.waits
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front()
                .unwrap_or_else(|| Err(ended("no wait told")))
        }
    }

    /// The source's reader ended, as `why` says.
    fn ended(why: &str) -> Unfollowed {
        Unfollowed {
            why: why.to_owned(),
        }
    }

    /// Verifies: REQ-REVOCATION-27. Technique: state-transition. Oracle: specification.
    #[test]
    fn each_change_of_the_server_s_own_chain_is_said_by_its_message_until_a_wait_fails() {
        let (journal, said) = journal();
        let mut own = Told {
            judged: VecDeque::from([
                None,
                Some((Own::Revoked, "revoked")),
                None,
                Some((Own::Standing, "standing again")),
                Some((Own::Unjudged, "not to be asked")),
            ]),
            waits: Mutex::new(VecDeque::from([
                Ok(()),
                Ok(()),
                Ok(()),
                Ok(()),
                Err(ended("its wait failed")),
            ])),
        };
        followed(&mut own, Told::judged, Told::wait, &journal);
        // Each change said by its own message -- an alert raised, ended,
        // raised -- and nothing where none came; the failed wait said last,
        // and the following ended there: every judgement was taken.
        let said = said.recording();
        assert_eq!(
            said.said(),
            [
                TIME_SERVER_CERTIFICATE_REVOKED.id,
                TIME_SERVER_CERTIFICATE_STANDING.id,
                TIME_SERVER_CERTIFICATE_UNFOLLOWED.id,
                TIME_SERVER_CERTIFICATE_UNFOLLOWED.id
            ]
        );
        let told: Vec<(Priority, &str)> = said
            .entries
            .iter()
            .map(|entry| (entry.priority, entry.text.as_str()))
            .collect();
        assert_eq!(
            told[..3],
            [
                (Priority::Warning, "revoked"),
                (Priority::Notice, "standing again"),
                (Priority::Warning, "not to be asked")
            ]
        );
        assert_eq!(told[3].0, Priority::Warning);
        assert_eq!(
            told[3].1,
            "the revocation list's reader ended: its wait failed"
        );
        assert!(own.judged.is_empty());
    }

    /// Verifies: REQ-REVOCATION-27. Technique: partition. Oracle: specification.
    #[test]
    fn a_followed_chain_runs_on_a_thread_and_one_that_cannot_be_is_said_once() {
        let (journal, said) = journal();
        let journal = Arc::new(journal);
        let own = Told {
            judged: VecDeque::from([Some((Own::Revoked, "revoked"))]),
            waits: Mutex::default(),
        };
        following_own(Ok(own), Told::judged, Told::wait, &journal)
            .expect("a thread")
            .join()
            .expect("it ended");
        let unopened = atomos_error::said(&Unopened::Twice);
        assert!(following_own(Err(unopened), Told::judged, Told::wait, &journal).is_none());
        let said = said.recording();
        assert_eq!(
            said.said(),
            [
                TIME_SERVER_CERTIFICATE_REVOKED.id,
                TIME_SERVER_CERTIFICATE_UNFOLLOWED.id,
                TIME_SERVER_CERTIFICATE_UNFOLLOWED.id
            ]
        );
        assert_eq!(
            said.entries[2].text,
            "the machine's revocation source is made once a program, and was made before"
        );
    }

    /// Verifies: REQ-TIME-210, REQ-TIME-175. Technique: decision-table. Oracle: specification.
    #[test]
    fn nothing_is_taken_beside_a_second_thread() {
        // The test harness runs this test on a thread of its own: the
        // taking refuses to run beside another, and takes nothing.
        assert!(matches!(
            handed(),
            Err(Error::Untaken(
                atomos_syscall::io::Inheritance::Threads { .. }
            ))
        ));
    }

    /// Verifies: REQ-TIME-175. Technique: partition. Oracle: specification.
    #[test]
    fn sockets_are_told_apart_by_their_type_and_others_refused() {
        let datagram = UdpSocket::bind(("127.0.0.1", 0)).expect("a socket");
        let stream = TcpListener::bind(("127.0.0.1", 0)).expect("a socket");
        let sockets = sorted(vec![OwnedFd::from(datagram), OwnedFd::from(stream)]).expect("sorted");
        assert_eq!((sockets.datagrams.len(), sockets.streams.len()), (1, 1));
        let (unix, _) = UnixDatagram::pair().expect("a pair");
        assert!(matches!(
            sorted(vec![OwnedFd::from(unix)]),
            Err(Error::Kind)
        ));
        let pipe = std::io::pipe().expect("a pipe").0;
        let refused = sorted(vec![OwnedFd::from(pipe)])
            .map(drop)
            .expect_err("no socket");
        assert!(matches!(refused, Error::Socket(_)));
        let said = atomos_error::said(&refused);
        assert!(said.starts_with("a socket systemd handed"), "{said}");
    }

    /// Verifies: REQ-TIME-247. Technique: partition, fault-injection. Oracle: specification.
    #[test]
    fn the_certificate_and_key_are_read_from_the_credentials() {
        assert!(matches!(
            credentialed(None),
            Err(Error::Credential(atomos_secret::credential::Error::Ungiven))
        ));
        let directory = tempfile::tempdir().expect("a directory");
        let refused = credentialed(Some(directory.path()))
            .map(drop)
            .expect_err("none");
        assert!(
            atomos_error::said(&refused).contains("the credential `nts.pem` was not handed over"),
            "{}",
            atomos_error::said(&refused)
        );
        std::fs::write(directory.path().join(CERTIFICATE), "none").expect("written");
        std::fs::write(directory.path().join(KEY), "none").expect("written");
        let refused = credentialed(Some(directory.path()))
            .map(drop)
            .expect_err("none");
        assert!(matches!(refused, Error::Tls(_)));
        let (certificate, key) = NtsServer::self_certified("time.test").expect("credentials");
        std::fs::write(directory.path().join(CERTIFICATE), certificate).expect("written");
        std::fs::write(directory.path().join(KEY), key.expose_secret()).expect("written");
        assert!(matches!(credentialed(Some(directory.path())), Ok(Some(_))));
        // Not given at this start: none, whatever the key is.
        std::fs::write(
            directory.path().join(CERTIFICATE),
            atomos_secret::credential::NOT_GIVEN,
        )
        .expect("written");
        assert!(matches!(credentialed(Some(directory.path())), Ok(None)));
    }

    /// Verifies: REQ-TIME-57, REQ-TIME-208, REQ-TIME-56. Technique: boundary, state-transition. Oracle: specification.
    #[test]
    fn the_newest_said_is_read_and_nothing_said_asks_again_at_most_every_second() {
        let said = Arc::new(RwLock::new(None));
        let (ask, asked) = sync_channel(1);
        let mut followed = Followed::new(Arc::clone(&said), ask);
        let start = Instant::now();
        // Nothing said: none, and asked again.
        assert_eq!(followed.at(start), None);
        assert_eq!(asked.try_recv(), Ok(()));
        // Not asked again within the second.
        assert_eq!(followed.at(start + Duration::from_millis(500)), None);
        assert!(asked.try_recv().is_err());
        assert_eq!(followed.at(start + super::READ_EVERY), None);
        assert_eq!(asked.try_recv(), Ok(()));
        // Said: the newest, and nothing asked.
        *said.write().expect("held") = Some(keeping());
        assert_eq!(followed.at(start + 3 * super::READ_EVERY), Some(keeping()));
        assert!(asked.try_recv().is_err());
    }

    /// `server`'s connections served until `done` holds, within an
    /// answer's bound.
    fn served_until(server: &mut Server, done: impl Fn() -> bool) {
        let deadline = Instant::now() + Timeout::Answer.duration();
        while !done() {
            assert!(Instant::now() < deadline, "not done in time");
            // The test kit's look at once on each descriptor the server
            // watches; where none is ready, the thread's turn given up, as
            // the follower's end is waited for below.
            let ready = server.watched().iter().any(|(descriptor, events)| {
                atomos_testkit::peers::readable_now(descriptor)
                    || (events.contains(PollFlags::OUT)
                        && atomos_testkit::peers::writable_within(descriptor, Duration::ZERO))
            });
            if !ready {
                std::thread::yield_now();
            }
            server.served();
        }
    }

    /// The interface served at `path`, saying the clock unset.
    fn interface(path: &std::path::Path) -> Server {
        let _ = std::fs::remove_file(path);
        Server::listening(
            UnixListener::bind(path).expect("bound"),
            Product {
                name: "atomos-time",
                version: "0",
            },
            Synchronisation::default(),
        )
        .expect("served")
    }

    /// Verifies: REQ-TIME-57, REQ-TIME-208. Technique: state-transition. Oracle: specification.
    #[test]
    fn the_follower_takes_each_change_says_the_alarm_at_the_end_and_is_asked_back() {
        let directory = atomos_testkit::shallow::directory("time-serve").expect("a directory");
        let path = directory.path().join(INTERFACE);
        let mut server = interface(&path);
        let said: Arc<RwLock<Option<Synchronisation>>> = Arc::default();
        let (ask, asked) = sync_channel(1);
        let (journal, heard) = journal();
        let follower = {
            let (path, said) = (path.clone(), Arc::clone(&said));
            std::thread::spawn(move || following(&path, &said, &asked, &journal))
        };
        let now = || said.read().expect("held").clone();
        // Watched: what the service says now, then each change.
        served_until(&mut server, || now() == Some(Synchronisation::default()));
        server.publish(keeping());
        served_until(&mut server, || now() == Some(keeping()));
        // The service gone, its socket too: nothing said, the alarm, and
        // said once.
        drop(server);
        let deadline = Instant::now() + Timeout::Answer.duration();
        while now().is_some() || heard.recording().of(&TIME_STATUS_UNREADABLE).is_empty() {
            assert!(Instant::now() < deadline, "{:?}", heard.recording());
            std::thread::yield_now();
        }
        let recording = heard.recording();
        let unsaid = recording.of(&TIME_STATUS_UNREADABLE);
        assert_eq!(unsaid.len(), 1, "{recording:?}");
        assert!(
            unsaid[0]
                .text
                .contains("said nothing more; answering with the alarm: "),
            "{recording:?}"
        );
        // Following was said once, as it first answered.
        assert_eq!(
            recording.of(&TIME_SERVING_STARTED).len(),
            1,
            "{recording:?}"
        );
        // Back, and asked by a request: watched again.
        let mut server = interface(&path);
        ask.send(()).expect("asked");
        served_until(&mut server, || now() == Some(Synchronisation::default()));
        // No socket's thread left to ask: the follower ends with the next
        // watch's end.
        drop(ask);
        drop(server);
        follower.join().expect("followed");
    }

    /// The `last`th address of 10.0.0.0/24.
    fn address(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
    }

    /// Verifies: REQ-TIME-67. Technique: boundary. Oracle: specification.
    #[test]
    fn at_most_the_connections_allowed_run_at_once_and_the_share_of_one_address() {
        let active = Arc::default();
        // One address holds its share and no more; others still find slots.
        let one: Vec<Slot> = (0..PER_PEER)
            .map(|_| Slot::taken(&active, address(1)).expect("free"))
            .collect();
        assert!(matches!(
            Slot::taken(&active, address(1)),
            Err(Crowded::Peer(peer)) if peer == address(1)
        ));
        let others: Vec<Slot> = (2..)
            .take(CONNECTIONS - PER_PEER)
            .map(|last| Slot::taken(&active, address(last)).expect("free"))
            .collect();
        assert_eq!(
            Slot::taken(&active, address(200)).map(drop),
            Err(Crowded::All)
        );
        assert_eq!(Crowded::All.to_string(), "32 run already");
        assert_eq!(
            Crowded::Peer(address(1)).to_string(),
            "4 from 10.0.0.1 run already"
        );
        drop(one);
        assert!(Slot::taken(&active, address(1)).is_ok());
        drop(others);
        let running = active.lock().expect("the count");
        assert_eq!((running.all, running.of.len()), (0, 0));
    }

    /// What the key exchanges share, with a self-certified server.
    fn exchanges(journal: Journal) -> Exchanges {
        let (certificate, key) = NtsServer::self_certified("time.test").expect("credentials");
        Exchanges {
            server: Arc::new(
                NtsServer::presenting(certificate.as_bytes(), key.expose_secret().as_bytes())
                    .expect("a server"),
            ),
            keys: Arc::new(RwLock::new(
                KeySet::new(Instant::now(), ROTATED_EVERY).expect("keys"),
            )),
            journal: Arc::new(journal),
            active: Arc::default(),
        }
    }

    /// `errors` as accept(2) fails with them, one by one.
    fn failing(errors: &[Errno]) -> VecDeque<Accepted> {
        errors
            .iter()
            .map(|errno| Err(std::io::Error::from_raw_os_error(errno.raw_os_error())))
            .collect()
    }

    /// Verifies: REQ-TIME-174. Technique: decision-table, fault-injection. Oracle: specification.
    #[test]
    fn a_failed_accept_is_tried_again_after_a_pause_where_it_ran_out_and_ends_only_for_no_socket() {
        assert_eq!(
            Accepting::after(&std::io::Error::other("no number")),
            Accepting::Again
        );
        for (errno, bid) in [
            (Errno::CONNABORTED, Accepting::Again),
            (Errno::PROTO, Accepting::Again),
            (Errno::NETDOWN, Accepting::Again),
            (Errno::OPNOTSUPP, Accepting::Again),
            (Errno::INTR, Accepting::Again),
            (Errno::MFILE, Accepting::Paused),
            (Errno::NFILE, Accepting::Paused),
            (Errno::NOBUFS, Accepting::Paused),
            (Errno::NOMEM, Accepting::Paused),
            (Errno::BADF, Accepting::Ended),
            (Errno::INVAL, Accepting::Ended),
            (Errno::NOTSOCK, Accepting::Ended),
        ] {
            let error = std::io::Error::from_raw_os_error(errno.raw_os_error());
            assert_eq!(Accepting::after(&error), bid, "{errno:?}");
            // A pause where it ran out, and none where it did not.
            assert_eq!(
                bid.pause() == super::ACCEPT_PAUSE,
                bid == Accepting::Paused,
                "{errno:?}"
            );
        }
        // A stand-in for accept(2): an aborted connection, a process out of
        // descriptors, then a socket that is none.
        let (journal, said) = journal();
        let exchanges = exchanges(journal);
        let mut failures = failing(&[Errno::CONNABORTED, Errno::MFILE, Errno::BADF]);
        let started = Instant::now();
        let ended = listening(
            &mut || failures.pop_front().expect("an outcome"),
            &|_| panic!("no connection was accepted"),
            &exchanges,
        );
        assert!(failures.is_empty());
        assert!(started.elapsed() >= super::ACCEPT_PAUSE);
        assert!(
            matches!(&ended, Ended::Accepted(error) if error.raw_os_error() == Some(Errno::BADF.raw_os_error()))
        );
        // The aborted connection said, the pause's within the minute passed
        // over.
        let told = said.recording();
        assert_eq!(told.said(), ["nts-connection-not-accepted"], "{told:?}");
        assert_eq!(
            told.of(&NTS_CONNECTION_NOT_ACCEPTED)[0].priority,
            Priority::Warning
        );
    }

    /// Verifies: REQ-TIME-67. Technique: fault-injection, boundary. Oracle: specification.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_connection_that_finds_no_thread_or_no_slot_is_closed_and_said() {
        let (journal, said) = journal();
        let exchanges = exchanges(journal);
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
        let address = listener.local_addr().expect("its address");
        // One that finds no thread, the address's share, and one more.
        let clients: Vec<TcpStream> = (0..PER_PEER + 2)
            .map(|_| TcpStream::connect(address).expect("connected"))
            .collect();
        let mut accepted: VecDeque<Accepted> = clients
            .iter()
            .map(|_| listener.accept())
            .chain(failing(&[Errno::NOTSOCK]))
            .collect();
        // The first finds no thread; the rest are held, unspawned, until the
        // address has its share.
        let held = Mutex::new(Vec::new());
        let calls = Mutex::new(0);
        listening(
            &mut || accepted.pop_front().expect("an outcome"),
            &|work| {
                let mut calls = calls.lock().expect("the count");
                *calls += 1;
                if *calls == 1 {
                    return Err(std::io::Error::from_raw_os_error(
                        Errno::AGAIN.raw_os_error(),
                    ));
                }
                held.lock().expect("the work").push(work);
                Ok(())
            },
            &exchanges,
        );
        // The one with no thread gave its slot back: four held, one closed
        // for its address's share.
        assert_eq!(held.lock().expect("the work").len(), PER_PEER);
        // Each way of being closed at once said: no thread, and the
        // address's share.
        let told = said.recording();
        assert_eq!(told.of(&NTS_KEY_EXCHANGE_TURNED_AWAY).len(), 2, "{told:?}");
    }

    /// Verifies: REQ-TIME-156, REQ-TIME-76, REQ-TIME-217. Technique: fault-injection, decision-table. Oracle: specification.
    #[test]
    fn a_good_request_whose_keys_cannot_be_made_is_told_internal_server_error() {
        let internal = served::refusal(served::INTERNAL_SERVER_ERROR);
        let unsealed = Err(Refused::Keys(cookie::Error::Sealed(
            atomos_cryptography::nts::Error::Unopened,
        )));
        assert_eq!(told(&unsealed), Some(internal.clone()));
        let unexported = Err(Refused::Tls(atomos_cryptography::tls::Error::Unasked));
        assert_eq!(told(&unexported), Some(internal));
        assert_eq!(
            told(&Err(Refused::request(served::Error::Trailing))),
            Some(served::Error::Trailing.written())
        );
        assert_eq!(told(&Ok(vec![1, 2])), Some(vec![1, 2]));
        assert_eq!(told(&Err(Refused::Closed)), None);
        // A request of nothing this server has: told its answer of no
        // keys, and said as a refusal.
        let unagreed = Refused::Unagreed {
            answer: vec![3, 4],
            why: "it offered no algorithm this server has",
        };
        assert_eq!(
            unagreed.to_string(),
            "it offered no algorithm this server has: answered without keys"
        );
        assert_eq!(told(&Err(unagreed)), Some(vec![3, 4]));
    }

    /// Verifies: REQ-TIME-59. Technique: syntax. Oracle: specification.
    #[test]
    fn a_request_is_read_to_its_end_and_refused_where_it_is_none() {
        let request = atomos_ntp::key_exchange::request().expect("written");
        assert!(asked(&mut request.as_slice()).is_ok());
        let mut cut = &request[..request.len() - 1];
        assert!(matches!(asked(&mut cut), Err(Refused::Closed)));
        let trailing = [request.as_slice(), &[0]].concat();
        let refused = asked(&mut trailing.as_slice()).expect_err("refused");
        assert!(matches!(
            refused,
            Refused::Request {
                code: 1,
                source: served::Error::Trailing
            }
        ));
        assert_eq!(refused.to_string(), "refused with error 1");
        let long = vec![0_u8; 2048];
        assert!(matches!(
            asked(&mut long.as_slice()),
            Err(Refused::Request { .. })
        ));
    }

    /// Verifies: REQ-TIME-207. Technique: boundary. Oracle: specification.
    #[test]
    fn the_clock_s_precision_and_each_reason_are_said() {
        assert!((-30..=-10).contains(&precision()));
        // A clock that reads the same twice at times, then steps 1 us: 2^-19
        // s, 1.9 us, the least power of two at least as long.
        let mut readings = (0_i64..).map(|reading| reading / 2 * 1_000);
        assert_eq!(precision_of(|| readings.next().unwrap_or(0)), -19);
        // One that never steps, or steps by more than 2^-10 s: 2^-10 s.
        assert_eq!(precision_of(|| 7), -10);
        let mut coarse = (0_i64..).map(|reading| reading * 10_000_000);
        assert_eq!(precision_of(|| coarse.next().unwrap_or(0)), -10);
        assert_eq!(
            local(Err(std::io::Error::from(std::io::ErrorKind::NotFound))),
            "entity not found"
        );
        for (why, text) in [
            (Error::Unhanded.to_string(), "systemd handed it none"),
            (Error::Kind.to_string(), "no datagram or stream socket"),
            (Ended::Shut.to_string(), "shut down"),
            (
                Ended::Received(Errno::BADF).to_string(),
                "could not be received",
            ),
            (Refused::Closed.to_string(), "closed before"),
            (
                Refused::Keys(cookie::Error::Sealed(
                    atomos_cryptography::nts::Error::Unopened,
                ))
                .to_string(),
                "no keys",
            ),
            (
                Error::Untaken(atomos_syscall::io::Inheritance::Taken).to_string(),
                "could not be taken",
            ),
        ] {
            assert!(why.contains(text), "{why}");
        }
    }
}
