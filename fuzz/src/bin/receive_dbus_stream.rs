// SPDX-License-Identifier: Apache-2.0

//! A D-Bus connection of atomos-dbus reading a peer whose every byte is the
//! input (§7: every outermost reader is fuzzed raw, C-FUZZ-2; the study
//! qualityconcept's R6; decision 0150): the wire every client of atomos's
//! -- of the system and session buses, and of a peer without a bus, the
//! Secret Service's own socket among them -- reads its socket through, from
//! the authentication's lines to the messages and the descriptors beside
//! them. The input's first byte says how the connection is made; the rest
//! is what the peer sends over a socket pair -- all of it, the rest of what
//! its first send could not hold sent while the connection reads -- and
//! then the peer's end closed for writing:
//!
//! - bit 0: the side -- the client's, which greets and asks to
//!   authenticate and reads the server's answers; or the server's,
//!   `PeerConnection::accept`, which reads the client's greeting, its
//!   authentication and its `BEGIN` -- each then reading messages;
//! - bit 1: whether a call is made first, its answer waited for among
//!   what comes, so that the wire's matching of an answer to its call and
//!   its keeping of what came before it are read too;
//! - bits 2 to 5: how many descriptors, of `/dev/null`, are sent with the
//!   first byte;
//! - bit 6, on the client's side: whose client -- a peer's,
//!   `PeerConnection::client`; or a bus's, `Connection::greeted_on` of the
//!   crate's `harness`, greeted as `Connection::open` greets the socket it
//!   connects: its `Hello` sent with the authentication and the bus's
//!   answer, the unique name it gives, read among what comes.
//!
//! What is checked, and nothing more: nothing panics; and every message
//! the connection hands on carries no more descriptors than it says it
//! does, and is written again as a message that reads.
//!
//! Its seeds are recorded off the socket of dbus-daemon 1.16.6
//! (2026-12-28): the bus's answers to atomos's greeting followed by
//! dbus-send's `Hello` and `ListNames`, as a client reads them, once as
//! they came, once as a bus's client reads them and once after a call of
//! its own with two descriptors beside;
//! and, as a server reads them, atomos's greeting with dbus-send's
//! messages after it.
//!
//! Checksums: none.

use std::fs::File;
use std::io::Read as _;
use std::num::NonZeroU32;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_dbus::authentication::Guid;
use atomos_dbus::connection::{Connection, Error};
use atomos_dbus::message::Message;
use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_syscall::net::{SendFlags, sendmsg};

/// How long a step may wait: never long, since the peer's end is closed
/// once it has said what it says.
const WITHIN: Duration = Duration::from_secs(1);

/// The server's GUID.
const GUID: &str = "0123456789abcdef0123456789abcdef";

/// What the run holds throughout: a file to send descriptors of.
fn prepare() -> File {
    File::open("/dev/null").expect("/dev/null")
}

/// The peer's end, `theirs`, saying `said`: its first send carries
/// `descriptors` and goes now, as much as the socket holds; the rest is
/// sent while the connection reads, on a thread of its own that waits for
/// room as a peer does -- so that every byte of the input reaches the
/// reader -- and then the end is closed for writing and what the
/// connection sends is read until it hangs up. The thread ends once the
/// connection's end is closed, whatever was left to send.
fn say(theirs: UnixStream, said: &[u8], descriptors: &[BorrowedFd<'_>]) -> JoinHandle<()> {
    let first = if said.is_empty() {
        0
    } else {
        let flags = SendFlags::NOSIGNAL | SendFlags::DONTWAIT;
        sendmsg(&theirs, said, descriptors, flags).unwrap_or(0)
    };
    let rest = said[first..].to_vec();
    std::thread::spawn(move || {
        let mut theirs = theirs;
        let mut left = rest.as_slice();
        while !left.is_empty() {
            match sendmsg(&theirs, left, &[], SendFlags::NOSIGNAL) {
                Ok(sent) => left = &left[sent..],
                Err(_) => break,
            }
        }
        let _ = theirs.shutdown(std::net::Shutdown::Write);
        let mut heard = [0_u8; 4096];
        while let Ok(1..) = theirs.read(&mut heard) {}
    })
}

/// Every message `message` says: no more descriptors than it declares, and
/// written again, a message that reads.
fn held(message: &Message) {
    let declared = usize::try_from(message.unix_fds()).unwrap_or(usize::MAX);
    assert!(
        message.fds().len() <= declared,
        "a message carries {} descriptors and declares {declared}",
        message.fds().len()
    );
    if message.check_body().is_ok() {
        let serial = message.serial().unwrap_or(NonZeroU32::MIN);
        let written = message.encode(serial).expect("a message read is written");
        Message::read(&written).expect("a message written reads");
    }
}

/// A connection of either kind: a bus's client or a peer's end.
enum Either {
    /// A bus's client.
    Bus(Connection),
    /// A peer's end, the client's or the server's.
    Peer(PeerConnection),
}

impl Either {
    /// A call's answer, as the connection's own `call` waits for it.
    fn call(&mut self, call: &Message) -> Result<Message, Error> {
        match self {
            Self::Bus(bus) => bus.call(call, WITHIN),
            Self::Peer(peer) => peer.call(call, WITHIN),
        }
    }

    /// The next message, as the connection's own `receive` reads it.
    fn receive(&mut self) -> Result<Option<Message>, Error> {
        match self {
            Self::Bus(bus) => bus.receive(WITHIN),
            Self::Peer(peer) => peer.receive(WITHIN),
        }
    }
}

/// One run: the first byte as the module says, the rest as the peer's.
fn exercise(null: &File, data: &[u8]) {
    let Some((&first, said)) = data.split_first() else {
        return;
    };
    let (ours, theirs) = UnixStream::pair().expect("a socket pair");
    let count = usize::from((first >> 2) & 0x0f);
    let descriptors = vec![null.as_fd(); count];
    let peer = say(theirs, said, &descriptors);
    // The connection is closed when `taken_in` returns, which ends the peer.
    taken_in(first, ours, said.len());
    peer.join().expect("the peer's side ended");
}

/// The connection made on `ours` as `first` says, and every message it
/// hands on held, at most one more than `length` of them.
fn taken_in(first: u8, ours: UnixStream, length: usize) {
    let connection = if first & 1 == 1 {
        let guid = Guid::read(GUID).expect("a GUID");
        PeerConnection::accept(OwnedFd::from(ours), guid, WITHIN).map(Either::Peer)
    } else {
        ours.set_nonblocking(true).expect("not blocking");
        if first & 0x40 == 0 {
            PeerConnection::client(OwnedFd::from(ours), WITHIN).map(Either::Peer)
        } else {
            Connection::greeted_on(OwnedFd::from(ours), WITHIN).map(Either::Bus)
        }
    };
    let Ok(mut connection) = connection else {
        return;
    };
    if first & 2 != 0 {
        let call = Message::method_call("/org/example/Fuzzed", "Ask").expect("a call");
        match connection.call(&call) {
            Ok(answer) => held(&answer),
            Err(_) => return,
        }
    }
    // Each message takes a byte of the input at least: no more turns than
    // there are bytes.
    for _ in 0..=length {
        match connection.receive() {
            Ok(Some(message)) => held(&message),
            Ok(None) | Err(_) => return,
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run_with(prepare, exercise);
}
