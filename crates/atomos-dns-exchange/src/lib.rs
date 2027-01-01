// SPDX-License-Identifier: Apache-2.0

//! One exchange of a DNS message with one server, bounded by its caller's
//! deadline: the query sent, and the one answer to it read (decision 0271,
//! amended 2026-12-27).
//!
//! - [`ask`]: over UDP from a port of its own, the socket connected to the
//!   server so that the kernel hands it nobody else's datagrams; an answer
//!   the server cut short (TC, RFC 1035 section 4.1.1) is asked again over
//!   TCP, as RFC 7766 section 5 asks of every client -- the time service's
//!   addresses of its servers, the threat feeds' questions.
//! - [`ask_over_tcp`]: over TCP alone -- the configuration's probe of a
//!   resolver, which asks whether it answers over TCP at all.
//! - [`ask_on`]: over a stream its caller opened and bounded -- DNS over
//!   TLS, the dynamic DNS client's update and its zone's question.
//!
//! **An answer is the one to its query** where it says so: its id the
//! query's, its response bit set, and its questions the query's -- each
//! name compared without regard to ASCII case (RFC 4343), so that a server
//! that keeps a query's 0x20 case answers it -- or, where the server
//! could not read the query and echoes no question (a FORMERR, a NOTIMP,
//! a BADVERS), none, and then no record in its answer and authority
//! sections either.
//! The zone section of an update stands where a question does (RFC 2136
//! section 2.3) and is matched alike. Over UDP, a datagram that is no answer
//! to the query -- another id, another question, a query, no message at
//! all -- is passed over, and the wait goes on to the deadline, however
//! many come (RFC 5452 section 9.1): a server's late answer to an earlier
//! query, or a forger's guess, never ends the exchange. A datagram with the
//! query's id and the response bit that does not read is refused, but one
//! that says it was cut short, which may end within a record (RFC 2181
//! section 9), is asked again over TCP. Over a stream nobody else writes
//! into, an answer to another query is refused. What a server sends may come
//! from anybody at the other end, so the exchange's fuzz target holds every
//! answer it takes to this (`ask_dns_exchange`, CONTRIBUTING §7).
//!
//! **The deadline is the caller's, and the whole exchange's**: the
//! connection, every write and every read, over UDP and then over TCP, end
//! by it, each socket's wait bounded by what is left of it and never ended
//! sooner by a signal (`atomos_cryptography::tls::Uninterrupted`, §5d rule
//! 38). The exchange asks once: which servers are asked, in which order,
//! how often and with which flags -- checking disabled, recursion desired --
//! is its caller's policy, as is what an answer's code means to it.
//!
//! Every message is read and written by `atomos-dns`, which opens nothing
//! and keeps no clock (decision 0271): this crate is where a DNS message
//! meets a socket, above it, so that the codec stays a leaf.
//!
//! ```
//! use std::time::Instant;
//!
//! use atomos_dns::message::{CLASS_IN, Message, Question, TYPE_A};
//! use atomos_dns_exchange::Unanswered;
//!
//! let query = Message {
//!     id: 0x5a5a,
//!     questions: vec![Question {
//!         name: "time.example".parse()?,
//!         kind: TYPE_A,
//!         class: CLASS_IN,
//!     }],
//!     ..Message::default()
//! }
//! .bytes()?;
//! // The caller's deadline is the whole exchange's: one already passed
//! // sends nothing and waits for nothing.
//! let server = std::net::SocketAddr::from(([192, 0, 2, 53], atomos_dns::PORT));
//! let refused = atomos_dns_exchange::ask(server, &query, Instant::now());
//! assert!(matches!(refused, Err(Unanswered::Unreached(_))));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_dns::edns::{self, RCODE_BADVERS};
use atomos_dns::message::{
    self, Flag, LONGEST, Message, OPCODE_UPDATE, RCODE_FORMERR, RCODE_NOTIMP,
};

/// The answer to a query: read, and as it came, for a caller that checks
/// what its bytes say besides -- a transaction signature over them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The answer read.
    pub message: Message,
    /// Its bytes, as the server sent them.
    pub bytes: Vec<u8>,
}

atomos_error::error! {
    /// Why a query has no answer.
    #[derive(Debug)]
    pub enum Unanswered {
        /// The query handed in is no DNS message, so no answer could be held to
        /// it; nothing was sent.
        #[error("the query is no DNS message")]
        Query(#[source] atomos_dns::Error),
        /// The server could not be asked, or said nothing that answered by the
        /// deadline -- a `TimedOut` then -- or ended its stream first: as the
        /// socket said it.
        #[error("the server could not be asked, or gave no answer in time")]
        Unreached(#[source] std::io::Error),
        /// The server's answer, with the query's id, is no DNS message.
        #[error("the server's answer is no DNS message")]
        Unreadable(#[source] atomos_dns::Error),
        /// Over a stream, the server answered another query.
        #[error("the server answered another query")]
        Unasked,
    }
}

/// The answer of the server at `server` to `query`, a message as it is
/// sent (a transaction signature at its end too), by `deadline`: over UDP,
/// and over TCP where the answer comes cut short.
///
/// # Errors
///
/// [`Unanswered`]: a query that is no message, a socket that could not be
/// opened or a server not reached, no answer by the deadline, an answer
/// that does not read.
pub fn ask(server: SocketAddr, query: &[u8], deadline: Instant) -> Result<Answer, Unanswered> {
    let asked = asked(query)?;
    let local: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(local).map_err(Unanswered::Unreached)?;
    socket.connect(server).map_err(Unanswered::Unreached)?;
    let mut bounded = Uninterrupted::new(&socket, left(deadline)?);
    bounded.set_deadline(Some(deadline));
    bounded
        .sent(|socket| socket.send(query))
        .map_err(Unanswered::Unreached)?;
    let mut received = vec![0_u8; LONGEST];
    loop {
        let length = bounded
            .received(|socket| socket.recv(&mut received))
            .map_err(Unanswered::Unreached)?;
        let datagram = &received[..length];
        let Ok(header) = message::header(datagram) else {
            continue;
        };
        if header.id != asked.id || !header.flags.has(Flag::Response) {
            continue;
        }
        match message::read(datagram) {
            Err(_) if header.flags.has(Flag::Truncated) => {
                return ask_over_tcp(server, query, deadline);
            }
            Err(error) => return Err(Unanswered::Unreadable(error)),
            Ok(answer) if !answers(&answer, &asked) => {}
            Ok(answer) if answer.flags.has(Flag::Truncated) => {
                return ask_over_tcp(server, query, deadline);
            }
            Ok(answer) => {
                return Ok(Answer {
                    message: answer,
                    bytes: datagram.to_vec(),
                });
            }
        }
    }
}

/// The answer of the server at `server` to `query` over TCP alone (RFC
/// 7766), by `deadline`.
///
/// # Errors
///
/// [`Unanswered`]: a query that is no message, a server not reached or
/// that ended the connection without an answer, no answer by the
/// deadline, an answer that does not read or answers another query.
pub fn ask_over_tcp(
    server: SocketAddr,
    query: &[u8],
    deadline: Instant,
) -> Result<Answer, Unanswered> {
    let asked = asked(query)?;
    // A server that does not take the connection by its caller's deadline
    // is given up on there: the exchange's bound is its caller's.
    let stream =
        TcpStream::connect_timeout(&server, left(deadline)?).map_err(Unanswered::Unreached)?;
    let mut bounded = Uninterrupted::new(stream, left(deadline)?);
    bounded.set_deadline(Some(deadline));
    exchanged(&mut bounded, query, &asked)
}

/// The answer to `query` over `stream`, which its caller opened, bounded
/// and secured -- DNS over TLS (RFC 7858) -- each message after its two
/// octets of length (RFC 1035 section 4.2.2).
///
/// # Errors
///
/// [`Unanswered`]: a query that is no message, a stream that failed or
/// ended without an answer, an answer that does not read or answers
/// another query.
pub fn ask_on<S: Read + Write>(stream: &mut S, query: &[u8]) -> Result<Answer, Unanswered> {
    let asked = asked(query)?;
    exchanged(stream, query, &asked)
}

/// `query`, which `asked` is read from, written on `stream`, and the
/// answer read after it.
fn exchanged<S: Read + Write>(
    stream: &mut S,
    query: &[u8],
    asked: &Message,
) -> Result<Answer, Unanswered> {
    atomos_dns::tcp::write(stream, query).map_err(Unanswered::Unreached)?;
    let bytes = atomos_dns::tcp::read(stream)
        .map_err(Unanswered::Unreached)?
        .ok_or_else(|| {
            Unanswered::Unreached(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                "the server ended the connection without an answer",
            ))
        })?;
    let message = message::read(&bytes).map_err(Unanswered::Unreadable)?;
    if !answers(&message, asked) {
        return Err(Unanswered::Unasked);
    }
    Ok(Answer { message, bytes })
}

/// The query `query` is, read, so that an answer can be held to it.
fn asked(query: &[u8]) -> Result<Message, Unanswered> {
    message::read(query).map_err(Unanswered::Query)
}

/// Whether `answer` is the answer to `asked`: its id, the response bit, and
/// its questions -- or none, where the server could not read the query
/// ([`unread`]), or where it answers an update, whose zone section a
/// response may leave out (RFC 2136 section 3.8), and then with no record in
/// its answer and authority sections either. A reply that echoes no
/// question is held to nothing but its id: so that a forged one hands a
/// caller neither an address nor a name's absence, it carries no record and
/// says no code but one of a server that could not read what it was asked.
/// Its code is the whole response code ([`edns::response_code`]), so that
/// BADVERS, whose header says NOERROR, is read as itself.
fn answers(answer: &Message, asked: &Message) -> bool {
    let code = edns::response_code(answer);
    answer.id == asked.id
        && answer.flags.has(Flag::Response)
        && (answer.questions == asked.questions
            || (answer.questions.is_empty()
                && answer.answers.is_empty()
                && answer.authorities.is_empty()
                && (unread(code) || asked.flags.opcode() == OPCODE_UPDATE)))
}

/// Whether the whole response `code` is one of a server that could not read
/// the query, and so has no question to echo: FORMERR and NOTIMP (RFC 1035
/// section 4.1.1), and BADVERS (RFC 6891 section 6.1.3).
fn unread(code: u16) -> bool {
    code == u16::from(RCODE_FORMERR) || code == u16::from(RCODE_NOTIMP) || code == RCODE_BADVERS
}

/// What is left of the time until `deadline`.
///
/// # Errors
///
/// [`Unanswered::Unreached`], `TimedOut`, where none is.
fn left(deadline: Instant) -> Result<Duration, Unanswered> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| {
            Unanswered::Unreached(std::io::Error::new(
                ErrorKind::TimedOut,
                "the deadline passed with no answer from the server",
            ))
        })
}
