// SPDX-License-Identifier: Apache-2.0

//! The listener's program: the vsock socket systemd hands it, each
//! connection attributed by the kernel and admitted within the bounds, a
//! thread for each, its exchange bounded in time, and what happened said to
//! the journal.

use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_journal::Priority;
use atomos_journal::entry::Entry;
use atomos_journal::message::Message;
use atomos_journal::message::instance_listener::{
    INSTANCE_CONNECTION_LIMITED, INSTANCE_CONNECTION_REFUSED, INSTANCE_EXCHANGE_ENDED,
    INSTANCE_EXCHANGE_ENDED_EARLY, INSTANCE_ISSUER_NOT_REACHED, INSTANCE_LISTENER_NOT_HANDED,
    INSTANCE_SOCKET_FAILED, INSTANCE_THREAD_NOT_MADE,
};
use atomos_syscall::event::{self, PollFd, PollFlags};
use atomos_syscall::fs::{self, OFlags};
use atomos_syscall::net::{
    self, AddressFamily, RecvFlags, SendFlags, SocketAddrAny, SocketAddrUnix, SocketAddrVsock,
    SocketType,
};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_varlink::client::Client;

use crate::relay;

/// The socket unit, as an image installs it: systemd binds the channel's
/// port and hands the socket over.
pub const SOCKET_UNIT: &str = include_str!("../data/atomos-instance-listener.socket");

/// The service unit, as an image installs it.
pub const SERVICE_UNIT: &str = include_str!("../data/atomos-instance-listener.service");

/// The most connections answered at once.
pub const CONNECTIONS: usize = 16;

/// How long one connection's whole exchange may take: an instance that
/// sends slower than this is ended, whatever its pace, so that no guest
/// holds a place of [`CONNECTIONS`] for long.
pub const EXCHANGE: Duration = Duration::from_secs(30);

/// Where the listener's entries go: the process's journal, or a test's
/// stream.
#[derive(Clone)]
pub struct Journal(Arc<Mutex<Box<dyn atomos_journal::Journal + Send>>>);

impl std::fmt::Debug for Journal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Journal")
    }
}

impl Journal {
    /// A journal that says its entries to `journal`.
    #[must_use]
    pub fn new(journal: impl atomos_journal::Journal + Send + 'static) -> Self {
        Self(Arc::new(Mutex::new(Box::new(journal))))
    }

    /// An entry of `priority`, of the catalogue's `message`, its text
    /// `text`, said from the line that calls it.
    #[track_caller]
    pub fn say(&self, priority: Priority, message: &'static Message, text: impl std::fmt::Display) {
        let text = text.to_string();
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record(&Entry::new(priority, message, &text));
    }
}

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

/// The context ID of the instance at the other end of a connection, from
/// the address the kernel wrote when it was accepted
/// ([`net::accept_from`]) -- the one source of it: no request names one.
///
/// # Errors
///
/// [`Unattributed`] for an address of another family, or a context ID no
/// instance has ([`atomos_instance_channel::is_instance`]).
pub fn attributed(peer: SocketAddrAny) -> Result<u32, Unattributed> {
    let peer = SocketAddrVsock::try_from(peer).map_err(|_| Unattributed::Family)?;
    if atomos_instance_channel::is_instance(peer.cid()) {
        Ok(peer.cid())
    } else {
        Err(Unattributed::Context { cid: peer.cid() })
    }
}

/// The connections being answered, by their instances' context IDs: one
/// at a time for each instance, [`CONNECTIONS`] at most.
#[derive(Debug, Default)]
pub struct Admission(Mutex<BTreeSet<u32>>);

impl Admission {
    /// `cid` admitted, where it has no connection being answered and fewer
    /// than [`CONNECTIONS`] are; `false` otherwise.
    pub fn admit(&self, cid: u32) -> bool {
        let mut answering = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        answering.len() < CONNECTIONS && answering.insert(cid)
    }

    /// `cid`'s connection answered.
    pub fn release(&self, cid: u32) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&cid);
    }
}

/// A connection read and written within the one deadline of its exchange:
/// each read and write waits in `ppoll(2)` for no longer than the time
/// left, and then takes what is there without waiting, so that a peer that
/// trickles its bytes, or takes none of what is sent to it -- a vsock peer
/// can hold back its credit -- ends with the deadline as one that sends
/// nothing. The socket keeps no timeout of its own (CONTRIBUTING.md §5d rule
/// 38): nothing here is restarted or cut short by a signal, which the
/// program installs no handler for.
#[derive(Debug)]
pub struct Bounded {
    socket: OwnedFd,
    deadline: Instant,
}

impl Bounded {
    /// `socket`, its exchange to end by `deadline`.
    #[must_use]
    pub fn new(socket: OwnedFd, deadline: Instant) -> Self {
        Self { socket, deadline }
    }

    /// Waited for until the socket is ready for `events`, or failed as
    /// `TimedOut` once the deadline has passed.
    fn ready(&self, events: PollFlags) -> Result<(), io::Error> {
        loop {
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let mut waited = [PollFd::new(&self.socket, events)];
            if event::poll(&mut waited, Some(&Timespec::from(left)))? > 0 {
                return Ok(());
            }
        }
    }
}

impl Read for Bounded {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.ready(PollFlags::IN)?;
        let (read, _) = net::recv(self.socket.as_fd(), buffer, RecvFlags::DONTWAIT)?;
        Ok(read)
    }
}

impl Write for Bounded {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.ready(PollFlags::OUT)?;
        Ok(net::sendmsg(
            self.socket.as_fd(),
            bytes,
            &[],
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        )?)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A connection to the issuer at `issuer`, made without waiting: a Unix
/// socket connects at once or not at all, and an issuer whose queue of
/// connections is full answers [`Errno::AGAIN`] (unix(7)) rather than
/// holding the exchange past its deadline. The socket stays one whose
/// calls do not wait; the Varlink client waits for it, within the
/// exchange's deadline.
fn reached(issuer: &Path) -> Result<OwnedFd, Errno> {
    let socket = net::socket(AddressFamily::UNIX, SocketType::STREAM, None)?;
    fs::fcntl_setfl(&socket, OFlags::NONBLOCK)?;
    net::connect(&socket, &SocketAddrUnix::new(issuer)?)?;
    Ok(socket)
}

/// One accepted connection answered: the issuer at `issuer` asked for the
/// instance `cid`, within [`EXCHANGE`], and the end said to `journal`.
pub fn answer(connection: OwnedFd, cid: u32, issuer: &Path, journal: &Journal) {
    let deadline = Instant::now() + EXCHANGE;
    let issuing = match reached(issuer) {
        Ok(issuing) => issuing,
        Err(errno) => {
            journal.say(
                Priority::Error,
                &INSTANCE_ISSUER_NOT_REACHED,
                format!(
                    "the instance {cid} is not answered: the issuer at {} is not reached: {}",
                    issuer.display(),
                    atomos_error::said(&errno)
                ),
            );
            return;
        }
    };
    let mut instance = Bounded::new(connection, deadline);
    let mut asking = Client::over(
        UnixStream::from(issuing),
        atomos_instance_channel::issuer::LONGEST,
    );
    match relay::relayed(&mut instance, cid, &mut asking, deadline) {
        Ok(ended) => journal.say(
            Priority::Info,
            &INSTANCE_EXCHANGE_ENDED,
            format!("the instance {cid}'s exchange ended: {ended:?}"),
        ),
        Err(fault) => journal.say(
            Priority::Warning,
            &INSTANCE_EXCHANGE_ENDED_EARLY,
            format!(
                "the instance {cid}'s exchange ended early: {}",
                atomos_error::said(&fault)
            ),
        ),
    }
}

/// The program, on `listener`, handing requests to the issuer at `issuer`:
/// the exit status, once the socket fails for good. Each connection is
/// attributed by the kernel and admitted ([`Admission`]) before a thread
/// answers it; one refused is closed unread.
#[must_use]
pub fn run(listener: Option<OwnedFd>, issuer: &Path, journal: &Journal) -> u8 {
    let Some(listener) = listener else {
        journal.say(
            Priority::Error,
            &INSTANCE_LISTENER_NOT_HANDED,
            "it is started by its one socket alone, and systemd handed it none or more than one",
        );
        return 1;
    };
    let admission = Arc::new(Admission::default());
    loop {
        #[expect(
            clippy::disallowed_methods,
            reason = "a debt of ci/listeners.tsv, 01-servingusers1's to move (decision 0381)"
        )]
        let answered = net::accept_from(&listener, net::Waiting::Blocks);
        if let Some(status) = taken(answered, &admission, issuer, journal) {
            return status;
        }
    }
}

/// What the listening socket's `accept` answered, acted on: a connection
/// dispatched ([`dispatched`]), a signal or a connection its peer ended
/// before it was taken passed over -- the socket itself is sound, and the
/// program goes on (`None`) --, and any other failure said, with the exit
/// status the program ends with.
pub fn taken(
    answered: Result<(OwnedFd, SocketAddrAny), Errno>,
    admission: &Arc<Admission>,
    issuer: &Path,
    journal: &Journal,
) -> Option<u8> {
    match answered {
        Ok((connection, peer)) => {
            // Each answering thread runs on its own; its end gives its
            // place back.
            drop(dispatched(
                connection,
                peer,
                admission,
                issuer,
                journal,
                std::thread::Builder::new(),
            ));
            None
        }
        Err(errno) if errno == Errno::INTR || errno == Errno::CONNABORTED => None,
        Err(errno) => {
            journal.say(
                Priority::Error,
                &INSTANCE_SOCKET_FAILED,
                format!(
                    "its socket takes no connection: {}",
                    atomos_error::said(&errno)
                ),
            );
            Some(1)
        }
    }
}

/// One connection the listener took, from the peer the kernel wrote,
/// `peer`: attributed ([`attributed`]) and admitted ([`Admission`]), then
/// answered by a thread of its own, which gives its place back once the
/// exchange ends; refused, it is closed unread, and said. `thread` is the
/// thread it is answered on, named here; where none can be made, the
/// place is given back, the connection closed and that said. The answering
/// thread, where one was made: the program lets it run on its own.
pub fn dispatched(
    connection: OwnedFd,
    peer: SocketAddrAny,
    admission: &Arc<Admission>,
    issuer: &Path,
    journal: &Journal,
    thread: std::thread::Builder,
) -> Option<JoinHandle<()>> {
    let cid = match attributed(peer) {
        Ok(cid) => cid,
        Err(refused) => {
            journal.say(
                Priority::Warning,
                &INSTANCE_CONNECTION_REFUSED,
                format!("a connection is refused: {}", atomos_error::said(&refused)),
            );
            return None;
        }
    };
    if !admission.admit(cid) {
        journal.say(
            Priority::Warning,
            &INSTANCE_CONNECTION_LIMITED,
            format!("the instance {cid} is refused a connection: it has one, or {CONNECTIONS} are answered"),
        );
        return None;
    }
    let (admitted, at, said) = (Arc::clone(admission), issuer.to_path_buf(), journal.clone());
    let spawned = thread.name(format!("instance-{cid}")).spawn(move || {
        answer(connection, cid, &at, &said);
        admitted.release(cid);
    });
    match spawned {
        Ok(answering) => Some(answering),
        Err(error) => {
            // The connection went with the thread's closure, and is closed.
            admission.release(cid);
            journal.say(
                Priority::Error,
                &INSTANCE_THREAD_NOT_MADE,
                format!(
                    "the instance {cid} is not answered: no thread was made for it: {}",
                    atomos_error::said(&error)
                ),
            );
            None
        }
    }
}
