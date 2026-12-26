// SPDX-License-Identifier: Apache-2.0

//! The connections of one stream socket, each shared on a thread of its
//! own (CONTRIBUTING §14: synchronous threads, every one bounded).
//!
//! - **At most [`CONNECTIONS`] at once, and [`PER_PEER`] of one address**
//!   (draft-ietf-radext-radiusdtls-bis-18 section 3.10): one more is closed
//!   at once, said. A connection that could not be accepted is waited for
//!   again, as accept(2) bids and [`atomos_serving::accepting`] paces; only
//!   a socket that is none ends the thread.
//! - **The handshake within [`HANDSHAKE_WITHIN`]**: TLS 1.3 with
//!   `radius/1.1` agreed and an authenticator of the project admitted
//!   ([`RadiusServer`]), or the connection is closed, said with what it
//!   showed (RFC 9765 section 3.3).
//! - **Each packet whole within [`IDLE`] of the last** -- the idle time
//!   bis-18 section 3.10 sets between ten and fifteen minutes, so that a
//!   client's watchdog keeps its connection -- read by its Length
//!   ([`framing::next`]) and answered in its order, before the next is
//!   read ([`conversed`]). A Length no packet has, a packet the
//!   attributes do not fill, an attribute of a Length below two, a stream
//!   cut short inside a packet end the connection (bis-18 section 3.12);
//!   a packet of a code no packet has, or one that answers nothing, is
//!   discarded and the connection kept.

use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::{self, RadiusServer, Uninterrupted};
use atomos_error::said;
use atomos_journal::Priority;
use atomos_radius::framing::{self, Unframed};
use atomos_radius::packet::Packet;
use atomos_serving::{Caps, Census};
use atomos_syscall_process::Errno;

use crate::answering::{Authentication, Authenticator, Handled, handled};
use crate::journal::Journal;

/// The connections shared at once: an authenticator keeps one, or a few
/// (RFC 9765 section 4.2.1), so a site's switches and access points fit
/// many times over, each a thread and its stack.
pub const CONNECTIONS: NonZeroU32 = match NonZeroU32::new(64) {
    Some(count) => count,
    None => panic!("a cap is more than none"),
};

/// The connections of one address shared at once: half of
/// [`CONNECTIONS`], 32. An address is no authenticator: a house's or an
/// office's switches and access points behind one router reach the
/// server from its one address, each keeping one connection or a few --
/// its subsystems may each keep one (RFC 9765 section 4.2.1), accounting
/// apart from authentication (bis-18 section 3.7) -- so a bound of a few
/// would shut out all but the first of them. Half of the whole lets
/// sixteen of them in at two connections each, and still keeps one
/// address from taking every connection from the rest of the site.
pub const PER_PEER: NonZeroU32 = match NonZeroU32::new(CONNECTIONS.get() / 2) {
    Some(count) => count,
    None => panic!("a cap is more than none"),
};

/// [`CONNECTIONS`] and [`PER_PEER`], the caps of the socket services'
/// census by address that a connection is held to.
pub const CAPS: Caps = Caps::by_address(CONNECTIONS, PER_PEER);

/// How long a handshake may take: TLS 1.3's two round trips and a
/// certificate's verification, over a site's network.
pub const HANDSHAKE_WITHIN: Duration = Duration::from_secs(10);

/// How long a connection waits for its next packet, whole: the upper end
/// of bis-18 section 3.10's ten to fifteen minutes, longer than every
/// client's watchdog.
pub const IDLE: Duration = Duration::from_mins(15);

/// The socket's name in what the journal says of its accepts.
pub const SOCKET: &str = "RADIUS/TLS's socket";

/// What the connections share: the TLS server, the authentication, the
/// journal, and the census of those running.
#[derive(Clone)]
pub struct Shared {
    /// The TLS server.
    pub server: Arc<RadiusServer>,
    /// How an Access-Request is judged.
    pub authentication: Arc<dyn Authentication>,
    /// Where refusals are said.
    pub journal: Journal,
    /// The connections running, held to [`CAPS`].
    pub census: Census,
}

impl fmt::Debug for Shared {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Shared")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

/// Why a socket's thread ended, and with it the server, for systemd to
/// start again.
#[derive(Debug, thiserror::Error)]
pub enum Ended {
    /// The socket is none that accepts.
    #[error("a connection could not be accepted")]
    Accepted(#[source] std::io::Error),
}

/// Why a connection was closed.
#[derive(Debug, thiserror::Error)]
pub enum Closed {
    /// No authenticator was admitted.
    #[error(transparent)]
    Tls(#[from] tls::Error),
    /// The stream carried no packet RADIUS/1.1 has.
    #[error(transparent)]
    Unframed(#[from] Unframed),
    /// A packet broke a rule that ends the connection.
    #[error("a malformed packet")]
    Malformed(#[source] atomos_radius::Error),
    /// An answer could not be written.
    #[error("an answer could not be written")]
    Unwritten(#[source] std::io::Error),
}

/// A connection taken by accept(2), or why none was.
pub type Accepted = Result<(TcpStream, SocketAddr), std::io::Error>;

/// A connection's work, handed to a thread.
pub type Work = Box<dyn FnOnce() + Send>;

/// `work` on a thread of its own, where one can be made.
///
/// # Errors
///
/// Why no thread could be made.
pub fn on_a_thread(work: Work) -> Result<(), std::io::Error> {
    std::thread::Builder::new()
        .name("connection".to_owned())
        .spawn(work)
        .map(drop)
}

/// Whether an accept(2) that failed with `error` says the socket is none,
/// or none that listens: nothing more comes (accept(2), "Errors").
#[must_use]
pub fn ended_by(error: &std::io::Error) -> bool {
    matches!(
        Errno::from_io_error(error),
        Some(Errno::BADF | Errno::INVAL | Errno::NOTSOCK)
    )
}

/// The connections `accept` takes, each on a thread `spawn` makes, at most
/// [`CONNECTIONS`] at once and [`PER_PEER`] of one address, shared as
/// `shared` says: until the socket is none that accepts. A connection that
/// could not be accepted is waited out as [`atomos_serving::accepting`]
/// paces every server's; one that finds no place, or no thread, is closed at
/// once.
pub fn listening(
    accept: &mut dyn FnMut() -> Accepted,
    spawn: &dyn Fn(Work) -> Result<(), std::io::Error>,
    shared: &Shared,
) -> Ended {
    // The connections end where a failure says the socket is none, and
    // that failure is put here: what the thread ended by.
    let mut ended = std::io::Error::from(Errno::BADF);
    let connections = std::iter::from_fn(|| match accept() {
        Err(error) if ended_by(&error) => {
            ended = error;
            None
        }
        accepted => Some(accepted),
    });
    #[expect(
        clippy::disallowed_methods,
        reason = "a failed accept's backoff (atomos_serving::accepting): the descriptor or the \
                  memory it wanted comes back when something is closed, which no event says"
    )]
    atomos_serving::accepting::serve(
        connections,
        SOCKET,
        |(stream, peer)| admitted(stream, peer, spawn, shared),
        std::thread::sleep,
        |priority, line| shared.journal.say(priority, line),
    );
    Ended::Accepted(ended)
}

/// The connection `stream` from `peer`, shared on a thread `spawn` makes
/// where its census has a place for it, or closed at once, said.
fn admitted(
    stream: TcpStream,
    peer: SocketAddr,
    spawn: &dyn Fn(Work) -> Result<(), std::io::Error>,
    shared: &Shared,
) {
    let journal = &shared.journal;
    let place = match shared.census.admit_address(peer.ip()) {
        Ok(place) => place,
        Err(full) => {
            journal.say(
                Priority::Notice,
                format_args!("a connection from {peer} closed at once: {full}"),
            );
            return;
        }
    };
    let (radius, authentication, told) = (
        Arc::clone(&shared.server),
        Arc::clone(&shared.authentication),
        journal.clone(),
    );
    let work: Work = Box::new(move || {
        let outcome = connection(stream, peer, &radius, authentication.as_ref(), &told);
        // Its place free before its end is said.
        drop(place);
        if let Err(closed) = outcome {
            told.say(
                Priority::Notice,
                format_args!("a connection from {peer} closed: {}", said(&closed)),
            );
        }
    });
    if let Err(error) = spawn(work) {
        journal.say(
            Priority::Notice,
            format_args!(
                "a connection from {peer} closed at once: no thread could be made: {}",
                said(&error)
            ),
        );
    }
}

/// The connection over `stream`, from `peer`: TLS within
/// [`HANDSHAKE_WITHIN`] under `server`, then its packets [`conversed`],
/// until the authenticator closes it between packets.
///
/// # Errors
///
/// [`Closed`]: why it was closed otherwise.
pub fn connection(
    stream: TcpStream,
    peer: SocketAddr,
    server: &RadiusServer,
    authentication: &dyn Authentication,
    journal: &Journal,
) -> Result<(), Closed> {
    let mut bounded = Uninterrupted::new(stream, IDLE);
    bounded.set_deadline(Some(Instant::now() + HANDSHAKE_WITHIN));
    let (mut tls, leaf) = server.accept(bounded)?;
    let from = Authenticator {
        names: leaf.dns_names(),
        address: peer,
    };
    let ended = conversed(
        &mut tls,
        &mut |tls| tls.get_mut().set_deadline(Some(Instant::now() + IDLE)),
        &from,
        authentication,
        journal,
    );
    // Closed in turn where the authenticator closed it between packets.
    ended.map(|()| tls.close())
}

/// The packets `stream` carries from `from`, each read whole after
/// `waiting` set how long it may take, and answered as [`handled`] says
/// under `authentication` before the next is read: until the stream ends
/// between two packets.
///
/// # Errors
///
/// [`Closed`]: a stream that carried what no packet is, or broke inside
/// one, a packet that broke a rule that ends the connection, or an answer
/// that could not be written.
pub fn conversed<S: Read + Write>(
    stream: &mut S,
    waiting: &mut dyn FnMut(&mut S),
    from: &Authenticator,
    authentication: &dyn Authentication,
    journal: &Journal,
) -> Result<(), Closed> {
    loop {
        waiting(stream);
        let Some(bytes) = framing::next(stream)? else {
            return Ok(());
        };
        let packet = match Packet::read(&bytes) {
            Ok(packet) => packet,
            Err(error) if error.ends_the_connection() => return Err(Closed::Malformed(error)),
            Err(error) => {
                journal.say(
                    Priority::Notice,
                    format_args!("a packet from {} discarded: {}", from.address, said(&error)),
                );
                continue;
            }
        };
        // Each invalid attribute said, the packet answered without it
        // (RFC 6929 section 2.8; RFC 9765 sections 5.2 and 5.5).
        for invalid in packet.invalid() {
            journal.say(
                Priority::Notice,
                format_args!(
                    "a packet from {} carried an invalid attribute of type {} ({} bytes), set apart",
                    from.address,
                    invalid.kind(),
                    invalid.value().len()
                ),
            );
        }
        match handled(&packet, from, authentication) {
            Handled::Answered(answer) => {
                stream
                    .write_all(&answer.bytes())
                    .and_then(|()| stream.flush())
                    .map_err(Closed::Unwritten)?;
            }
            Handled::Discarded(discarded) => journal.say(
                Priority::Notice,
                format_args!("a packet from {} discarded: {discarded}", from.address),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, ErrorKind, Read, Write};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::{Arc, Mutex, PoisonError};

    use atomos_radius::packet::{Code, Packet, Token};
    use atomos_syscall_process::Errno;

    use super::{Closed, conversed, ended_by};
    use crate::answering::{Authenticator, Refusing};
    use crate::journal::{Journal, PROGRAM};

    /// A connection in memory: what the client sent, and what the server
    /// wrote back; failing every write where it is told to.
    struct Duplex {
        sent: Cursor<Vec<u8>>,
        answered: Vec<u8>,
        unwritable: bool,
    }

    impl Read for Duplex {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            self.sent.read(into)
        }
    }

    impl Write for Duplex {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.unwritable {
                return Err(std::io::Error::from(ErrorKind::BrokenPipe));
            }
            self.answered.write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A journal's lines, kept.
    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// What a conversation over `sent` ended in, what was answered, and
    /// what the journal said, every packet waited for as `waiting` counts.
    fn conversation(
        sent: Vec<u8>,
        unwritable: bool,
    ) -> (Result<(), Closed>, Vec<u8>, String, usize) {
        let mut duplex = Duplex {
            sent: Cursor::new(sent),
            answered: Vec::new(),
            unwritable,
        };
        let lines = Lines::default();
        let mut waits = 0;
        let ended = conversed(
            &mut duplex,
            &mut |_| waits += 1,
            &Authenticator {
                names: vec!["switch-1.example.test".to_owned()],
                address: SocketAddr::from((Ipv4Addr::LOCALHOST, 50_000)),
            },
            &Refusing,
            &Journal::new(PROGRAM, lines.clone()),
        );
        let said = String::from_utf8(lines.0.lock().expect("lines").clone()).expect("text");
        (ended, duplex.answered, said, waits)
    }

    /// The bytes of a packet of `code` with the token `token`.
    fn packet(code: Code, token: u8) -> Vec<u8> {
        Packet::new(code, Token([0, 0, 0, token]), Vec::new())
            .expect("a packet")
            .bytes()
    }

    /// Verifies: decision 0390 (each packet is answered in its order before
    /// the next is read, and the stream's end between two ends the
    /// conversation). Technique: state transitions; oracle: RFC 5997
    /// section 3 and RFC 9765 section 4.2.
    #[test]
    fn each_packet_is_answered_in_its_order_until_the_stream_ends_between_two() {
        let sent = [
            packet(Code::StatusServer, 1),
            packet(Code::AccessRequest, 2),
        ]
        .concat();
        let (ended, answered, said, waits) = conversation(sent, false);
        assert!(ended.is_ok(), "{ended:?}");
        assert_eq!(
            answered,
            [packet(Code::AccessAccept, 1), packet(Code::AccessReject, 2)].concat()
        );
        assert_eq!(said, "");
        assert_eq!(waits, 3);
    }

    /// Verifies: draft-ietf-radext-radiusdtls-bis-18 section 3.12 (a
    /// packet of a code no packet has, and one that answers nothing, are
    /// discarded, said, and the connection kept).
    #[test]
    fn a_packet_of_an_unknown_code_or_an_answer_is_discarded_and_the_connection_kept() {
        let mut unknown = packet(Code::StatusServer, 1);
        unknown[0] = 99;
        let sent = [
            unknown,
            packet(Code::AccessAccept, 2),
            packet(Code::StatusServer, 3),
        ]
        .concat();
        let (ended, answered, said, _) = conversation(sent, false);
        assert!(ended.is_ok(), "{ended:?}");
        assert_eq!(answered, packet(Code::AccessAccept, 3));
        assert_eq!(
            said,
            "<5>atomos-radiusd: a packet from 127.0.0.1:50000 discarded: the code 99, no packet's \
             of RADIUS at byte 0\n<5>atomos-radiusd: a packet from 127.0.0.1:50000 discarded: a \
             packet of Access-Accept, which answers no request of the server's\n"
        );
    }

    /// Verifies: RFC 6929 section 2.8 and RFC 9765 section 5.2 (an
    /// invalid attribute -- a NAS-Port of three bytes, a
    /// Message-Authenticator -- is set apart and said with its type and
    /// the authenticator's address, and the request answered). Technique:
    /// partition of invalid attributes.
    #[test]
    fn an_invalid_attribute_is_said_and_the_request_answered_without_it() {
        let mut status = packet(Code::StatusServer, 5);
        status.extend_from_slice(&[5, 5, 0, 0, 1, 80, 18]);
        status.extend_from_slice(&[0; 16]);
        status[3] = u8::try_from(status.len()).expect("a length");
        let (ended, answered, said, _) = conversation(status, false);
        assert!(ended.is_ok(), "{ended:?}");
        assert_eq!(answered, packet(Code::AccessAccept, 5));
        assert_eq!(
            said,
            "<5>atomos-radiusd: a packet from 127.0.0.1:50000 carried an invalid attribute of \
             type 5 (3 bytes), set apart\n<5>atomos-radiusd: a packet from 127.0.0.1:50000 \
             carried an invalid attribute of type 80 (16 bytes), set apart\n"
        );
    }

    /// Verifies: bis-18 section 3.12 (a malformed packet, a stream cut
    /// short and an answer that cannot be written end the connection).
    /// Technique: a partition per cause.
    #[test]
    fn a_malformed_packet_a_cut_stream_or_an_unwritable_answer_ends_the_connection() {
        let mut malformed = packet(Code::AccessRequest, 1);
        malformed.extend_from_slice(&[1, 1]);
        malformed[3] = 22;
        assert!(matches!(
            conversation(malformed, false).0,
            Err(Closed::Malformed(error)) if error.ends_the_connection()
        ));
        assert!(matches!(
            conversation(packet(Code::StatusServer, 1)[..10].to_vec(), false).0,
            Err(Closed::Unframed(_))
        ));
        assert!(matches!(
            conversation(packet(Code::StatusServer, 1), true).0,
            Err(Closed::Unwritten(error)) if error.kind() == ErrorKind::BrokenPipe
        ));
    }

    /// Verifies: accept(2)'s "Errors" (a socket that is none ends the
    /// thread; anything else is accepted again). Technique: partition of
    /// the errors.
    #[test]
    fn only_a_socket_that_is_none_ends_the_accepts() {
        for errno in [Errno::BADF, Errno::INVAL, Errno::NOTSOCK] {
            assert!(ended_by(&std::io::Error::from(errno)), "{errno:?}");
        }
        for errno in [Errno::MFILE, Errno::NOMEM, Errno::CONNABORTED] {
            assert!(!ended_by(&std::io::Error::from(errno)), "{errno:?}");
        }
        assert!(!ended_by(&std::io::Error::other("not the kernel's")));
    }
}
