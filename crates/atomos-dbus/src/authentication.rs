// SPDX-License-Identifier: Apache-2.0

//! SASL's `EXTERNAL` mechanism over a Unix socket, the way into a D-Bus
//! connection ("Authentication Protocol" of the D-Bus Specification 0.43),
//! from both ends: the [`Client`] a program connects with, and the
//! [`Server`] a broker answers with.
//!
//! The client sends one NUL byte, then lines of ASCII, each ending in
//! `\r\n`: commands (`AUTH`, `CANCEL`, `BEGIN`, `DATA`, `ERROR`,
//! `NEGOTIATE_UNIX_FD`); the server answers each with a reply (`REJECTED`,
//! `OK`, `DATA`, `ERROR`, `AGREE_UNIX_FD`), `BEGIN` aside, after which the
//! bytes are messages. `EXTERNAL` takes who the peer is from the socket
//! itself (`SO_PEERCRED`): the client either names its user, the decimal
//! number in hexadecimal, or names none and lets the socket say it.
//!
//! **The client** sends its whole side at once, as systemd's sd-bus does
//! (`bus_socket_start_auth_client`): `AUTH EXTERNAL` with no user named,
//! the empty `DATA` the server's challenge asks for, `NEGOTIATE_UNIX_FD`
//! and `BEGIN` -- one write and one round trip, and no user number that a
//! user namespace would make wrong. It needs `DATA`, `OK` with the
//! server's GUID and the answer to its descriptors, in that order.
//!
//! **The server** follows the spec's state machine, strictly: a client's
//! side sent in one write, a message after its `BEGIN` among it, is read
//! line by line and what follows `BEGIN` handed on whole. Anything but
//! `EXTERNAL` is rejected; a user named who is not the socket's peer is
//! rejected; an unknown command is answered `ERROR`; `BEGIN` before `OK`
//! ends the connection. A line is at most 16 KiB, and a client rejected or
//! answered `ERROR` sixteen times is refused: no client needs more, and a
//! broker keeps no connection that only fails.

use std::fmt;

/// The longest line either side reads, its `\r\n` included.
pub const LONGEST_LINE: usize = 16 * 1024;

/// How many times a client may be rejected or answered `ERROR` before the
/// server refuses it.
pub const MOST_FAILURES: u32 = 16;

/// What a client sends, all at once: the NUL, `AUTH EXTERNAL` naming no
/// user, the empty `DATA` the server's challenge asks for,
/// `NEGOTIATE_UNIX_FD` and `BEGIN`.
pub const GREETING: &[u8] = b"\0AUTH EXTERNAL\r\nDATA\r\nNEGOTIATE_UNIX_FD\r\nBEGIN\r\n";

/// The one mechanism there is.
const EXTERNAL: &str = "EXTERNAL";

atomos_error::error! {
    /// Why authentication failed or could not go on.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A line longer than [`LONGEST_LINE`].
        #[error("a line of the authentication is longer than its 16 KiB")]
        LineTooLong,
        /// A line with a byte that is not printable ASCII.
        #[error("a line of the authentication holds a byte that is not printable ASCII")]
        NotAscii,
        /// The client's first byte is not the NUL.
        #[error("the client's first byte is {byte:#04x}, not the NUL")]
        NoNul {
            /// The byte.
            byte: u8,
        },
        /// A line no command or reply reads as.
        #[error("{line:?} is no line of the authentication: {why}")]
        Malformed {
            /// The line.
            line: String,
            /// What of the grammar it breaks.
            why: &'static str,
        },
        /// A GUID that is not 32 hexadecimal digits.
        #[error("{text:?} is no GUID of 32 hexadecimal digits")]
        Guid {
            /// The text.
            text: String,
        },
        /// The client began before it was authenticated.
        #[error("the client began before it was authenticated")]
        Early,
        /// The client failed too often.
        #[error("the client was rejected or answered ERROR sixteen times")]
        TooManyFailures,
        /// The server rejected the client.
        #[error("the server rejected EXTERNAL, offering {mechanisms:?}")]
        Rejected {
            /// The mechanisms it offers.
            mechanisms: Vec<String>,
        },
        /// The server answered `ERROR` where it was to authenticate.
        #[error("the server refused the authentication: {text:?}")]
        Refused {
            /// What it said.
            text: String,
        },
        /// The server answered what nothing asked.
        #[error("the server answered {reply:?}, which nothing asked for")]
        Unexpected {
            /// Its line.
            reply: String,
        },
    }
}

/// A server's GUID: 16 bytes, written as 32 hexadecimal digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Guid([u8; 16]);

impl Guid {
    /// The GUID of `bytes`, which a broker draws at random.
    #[must_use]
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The GUID `text` writes.
    ///
    /// # Errors
    ///
    /// [`Error::Guid`] for anything but 32 hexadecimal digits.
    pub fn read(text: &str) -> Result<Self, Error> {
        atomos_hexadecimal::decode_either_case(text)
            .map(Self)
            .map_err(|_| Error::Guid {
                text: text.to_owned(),
            })
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.0))
    }
}

/// A command a client sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `AUTH`, a mechanism and its first response, each where there is one.
    Auth {
        /// The mechanism.
        mechanism: Option<String>,
        /// Its first response, decoded from hexadecimal.
        response: Option<Vec<u8>>,
    },
    /// `CANCEL`.
    Cancel,
    /// `BEGIN`: the messages follow.
    Begin,
    /// `DATA` and a response, decoded from hexadecimal; empty for none.
    Data(Vec<u8>),
    /// `ERROR`, and what the client says.
    Error(String),
    /// `NEGOTIATE_UNIX_FD`.
    NegotiateUnixFd,
}

/// A reply a server sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// `REJECTED` and the mechanisms the server offers.
    Rejected(Vec<String>),
    /// `OK` and the server's GUID.
    Ok(Guid),
    /// `DATA` and a challenge, decoded from hexadecimal; empty for none.
    Data(Vec<u8>),
    /// `ERROR`, and what the server says.
    Error(String),
    /// `AGREE_UNIX_FD`.
    AgreeUnixFd,
}

/// The malformed `line`, for `why`.
fn malformed(line: &str, why: &'static str) -> Error {
    Error::Malformed {
        line: line.to_owned(),
        why,
    }
}

/// A line's command and what follows its space: `None` for nothing.
fn split(line: &str) -> Result<(&str, Option<&str>), Error> {
    let (word, rest) = match line.split_once(' ') {
        Some((word, rest)) => (word, Some(rest)),
        None => (line, None),
    };
    if word.is_empty()
        || !word
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte == b'_')
    {
        return Err(malformed(
            line,
            "it does not begin with a command of [A-Z_]",
        ));
    }
    Ok((word, rest))
}

/// `text` decoded from hexadecimal, empty for none.
fn decoded(line: &str, text: Option<&str>) -> Result<Vec<u8>, Error> {
    atomos_hexadecimal::decode_either_case::<Vec<u8>>(text.unwrap_or_default())
        .map_err(|_| malformed(line, "its data is not hexadecimal"))
}

/// `line` refused where anything follows its command.
fn bare<T>(line: &str, rest: Option<&str>, value: T) -> Result<T, Error> {
    match rest {
        None => Ok(value),
        Some(_) => Err(malformed(line, "its command takes nothing")),
    }
}

impl Command {
    /// The command `line` is, without its `\r\n`.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for a line no command reads as.
    pub fn read(line: &str) -> Result<Self, Error> {
        let (word, rest) = split(line)?;
        match word {
            "AUTH" => {
                let mut parts = rest.unwrap_or_default().splitn(2, ' ');
                let mechanism = parts.next().filter(|part| !part.is_empty());
                let response = parts.next();
                if mechanism.is_none() && rest.is_some() {
                    return Err(malformed(line, "its mechanism is empty"));
                }
                Ok(Self::Auth {
                    mechanism: mechanism.map(str::to_owned),
                    response: response.map(|text| decoded(line, Some(text))).transpose()?,
                })
            }
            "CANCEL" => bare(line, rest, Self::Cancel),
            "BEGIN" => bare(line, rest, Self::Begin),
            "DATA" => Ok(Self::Data(decoded(line, rest)?)),
            "ERROR" => Ok(Self::Error(rest.unwrap_or_default().to_owned())),
            "NEGOTIATE_UNIX_FD" => bare(line, rest, Self::NegotiateUnixFd),
            _ => Err(malformed(line, "no command is so named")),
        }
    }
}

impl fmt::Display for Command {
    /// The command's line, without its `\r\n`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auth {
                mechanism,
                response,
            } => {
                formatter.write_str("AUTH")?;
                if let Some(mechanism) = mechanism {
                    write!(formatter, " {mechanism}")?;
                    if let Some(response) = response {
                        write!(formatter, " {}", atomos_hexadecimal::encode(response))?;
                    }
                }
                Ok(())
            }
            Self::Cancel => formatter.write_str("CANCEL"),
            Self::Begin => formatter.write_str("BEGIN"),
            Self::Data(data) => data_line(formatter, data),
            Self::Error(text) => text_line(formatter, text),
            Self::NegotiateUnixFd => formatter.write_str("NEGOTIATE_UNIX_FD"),
        }
    }
}

/// `DATA`, and its data in hexadecimal where there is any.
fn data_line(formatter: &mut fmt::Formatter<'_>, data: &[u8]) -> Result<(), fmt::Error> {
    formatter.write_str("DATA")?;
    if !data.is_empty() {
        write!(formatter, " {}", atomos_hexadecimal::encode(data))?;
    }
    Ok(())
}

/// `ERROR`, and its text where there is any.
fn text_line(formatter: &mut fmt::Formatter<'_>, text: &str) -> Result<(), fmt::Error> {
    formatter.write_str("ERROR")?;
    if !text.is_empty() {
        write!(formatter, " {text}")?;
    }
    Ok(())
}

impl Reply {
    /// The reply `line` is, without its `\r\n`.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for a line no reply reads as, [`Error::Guid`]
    /// for an `OK` whose GUID is none.
    pub fn read(line: &str) -> Result<Self, Error> {
        let (word, rest) = split(line)?;
        match word {
            "REJECTED" => Ok(Self::Rejected(
                rest.unwrap_or_default()
                    .split(' ')
                    .filter(|mechanism| !mechanism.is_empty())
                    .map(str::to_owned)
                    .collect(),
            )),
            "OK" => Ok(Self::Ok(Guid::read(rest.unwrap_or_default())?)),
            "DATA" => Ok(Self::Data(decoded(line, rest)?)),
            "ERROR" => Ok(Self::Error(rest.unwrap_or_default().to_owned())),
            "AGREE_UNIX_FD" => bare(line, rest, Self::AgreeUnixFd),
            _ => Err(malformed(line, "no reply is so named")),
        }
    }
}

impl fmt::Display for Reply {
    /// The reply's line, without its `\r\n`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(mechanisms) => write!(formatter, "REJECTED {}", mechanisms.join(" ")),
            Self::Ok(guid) => write!(formatter, "OK {guid}"),
            Self::Data(data) => data_line(formatter, data),
            Self::Error(text) => text_line(formatter, text),
            Self::AgreeUnixFd => formatter.write_str("AGREE_UNIX_FD"),
        }
    }
}

/// The lines that came, and the bytes of a line not whole yet.
#[derive(Debug, Default)]
struct Lines {
    bytes: Vec<u8>,
}

impl Lines {
    /// The next whole line, without its `\r\n`, taken; `None` until one is
    /// whole.
    fn next(&mut self) -> Result<Option<String>, Error> {
        let Some(end) = self.bytes.windows(2).position(|pair| pair == b"\r\n") else {
            if self.bytes.len() >= LONGEST_LINE {
                return Err(Error::LineTooLong);
            }
            return Ok(None);
        };
        if end + 2 > LONGEST_LINE {
            return Err(Error::LineTooLong);
        }
        let line: Vec<u8> = self.bytes.drain(..end + 2).take(end).collect();
        if !line.iter().all(|byte| (0x20..0x7f).contains(byte)) {
            return Err(Error::NotAscii);
        }
        // Printable ASCII, so UTF-8.
        Ok(Some(String::from_utf8_lossy(&line).into_owned()))
    }
}

/// What a server's state machine awaits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Awaiting {
    /// The NUL that comes first.
    Nul,
    /// `AUTH`.
    Auth,
    /// The `DATA` its empty challenge asked for.
    Data,
    /// `BEGIN`, having said `OK`.
    Begin,
}

/// What a client's bytes brought a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    /// The replies to send, in order.
    pub replies: Vec<Reply>,
    /// Whether the client began, and with what.
    pub begun: Option<Begun>,
}

/// A client authenticated and begun.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Begun {
    /// Whether descriptors may be passed: the client asked and the server
    /// agreed.
    pub unix_fds: bool,
    /// What came after `BEGIN`: the start of its messages.
    pub rest: Vec<u8>,
}

/// A server's side of the authentication of one client.
#[derive(Debug)]
pub struct Server {
    guid: Guid,
    peer: u32,
    unix_fds_possible: bool,
    unix_fds: bool,
    waiting: Awaiting,
    lines: Lines,
    failures: u32,
}

impl Server {
    /// The server, `guid`, authenticating a client the socket says is the
    /// user `peer` (`SO_PEERCRED`), agreeing to pass descriptors where
    /// `unix_fds_possible`.
    #[must_use]
    pub fn new(guid: Guid, peer: u32, unix_fds_possible: bool) -> Self {
        Self {
            guid,
            peer,
            unix_fds_possible,
            unix_fds: false,
            waiting: Awaiting::Nul,
            lines: Lines::default(),
            failures: 0,
        }
    }

    /// The client's `bytes` taken: the replies they ask for, and once the
    /// client began, whether descriptors may be passed and what came after.
    ///
    /// # Errors
    ///
    /// [`Error::NoNul`], [`Error::LineTooLong`], [`Error::NotAscii`],
    /// [`Error::Early`] and [`Error::TooManyFailures`]: the connection is
    /// to be closed.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<Received, Error> {
        let mut bytes = bytes;
        if self.waiting == Awaiting::Nul
            && let Some((&first, rest)) = bytes.split_first()
        {
            if first != 0 {
                return Err(Error::NoNul { byte: first });
            }
            self.waiting = Awaiting::Auth;
            bytes = rest;
        }
        self.lines.bytes.extend_from_slice(bytes);
        let mut replies = Vec::new();
        while let Some(line) = self.lines.next()? {
            let command = Command::read(&line);
            if command == Ok(Command::Begin) {
                if self.waiting != Awaiting::Begin {
                    return Err(Error::Early);
                }
                return Ok(Received {
                    replies,
                    begun: Some(Begun {
                        unix_fds: self.unix_fds,
                        rest: std::mem::take(&mut self.lines.bytes),
                    }),
                });
            }
            let reply = self.answer(command);
            if matches!(reply, Reply::Rejected(_) | Reply::Error(_)) {
                self.failures += 1;
                if self.failures >= MOST_FAILURES {
                    return Err(Error::TooManyFailures);
                }
            }
            replies.push(reply);
        }
        Ok(Received {
            replies,
            begun: None,
        })
    }

    /// The reply to `command`, and the state it leads to.
    fn answer(&mut self, command: Result<Command, Error>) -> Reply {
        let rejected = Reply::Rejected(vec![EXTERNAL.to_owned()]);
        match (self.waiting, command) {
            (_, Err(_)) => Reply::Error("unknown command".to_owned()),
            (_, Ok(Command::Cancel | Command::Error(_))) => {
                self.waiting = Awaiting::Auth;
                rejected
            }
            (
                Awaiting::Auth,
                Ok(Command::Auth {
                    mechanism,
                    response,
                }),
            ) => match (mechanism.as_deref(), response) {
                (Some(EXTERNAL), None) => {
                    self.waiting = Awaiting::Data;
                    Reply::Data(Vec::new())
                }
                (Some(EXTERNAL), Some(response)) => self.external(&response),
                _ => rejected,
            },
            (Awaiting::Data, Ok(Command::Data(response))) => self.external(&response),
            (Awaiting::Begin, Ok(Command::NegotiateUnixFd)) => {
                if self.unix_fds_possible {
                    self.unix_fds = true;
                    Reply::AgreeUnixFd
                } else {
                    Reply::Error("descriptors are not passed on this connection".to_owned())
                }
            }
            _ => Reply::Error("not expected now".to_owned()),
        }
    }

    /// `EXTERNAL`'s answer to `response`: `OK` where it names the socket's
    /// peer, or no user at all, which the socket names.
    fn external(&mut self, response: &[u8]) -> Reply {
        let named =
            response.is_empty() || std::str::from_utf8(response) == Ok(&self.peer.to_string());
        if named {
            self.waiting = Awaiting::Begin;
            Reply::Ok(self.guid)
        } else {
            self.waiting = Awaiting::Auth;
            Reply::Rejected(vec![EXTERNAL.to_owned()])
        }
    }
}

/// A client authenticated: what the server said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authenticated {
    /// The server's GUID.
    pub guid: Guid,
    /// Whether descriptors may be passed.
    pub unix_fds: bool,
    /// What came after the last reply: the start of the server's messages.
    pub rest: Vec<u8>,
}

/// A client's side, having sent [`GREETING`]: the replies read in order.
#[derive(Debug, Default)]
pub struct Client {
    lines: Lines,
    challenged: bool,
    guid: Option<Guid>,
}

impl Client {
    /// A client that sent [`GREETING`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The server's `bytes` taken: once every reply came, what it said.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] and [`Error::Refused`] where the server would
    /// not, [`Error::Unexpected`] for a reply out of its order, and what a
    /// line that is no reply is.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<Option<Authenticated>, Error> {
        self.lines.bytes.extend_from_slice(bytes);
        while let Some(line) = self.lines.next()? {
            let reply = Reply::read(&line)?;
            match (self.guid, reply) {
                (_, Reply::Rejected(mechanisms)) => return Err(Error::Rejected { mechanisms }),
                (None, Reply::Error(text)) => return Err(Error::Refused { text }),
                (None, Reply::Data(challenge)) if challenge.is_empty() && !self.challenged => {
                    self.challenged = true;
                }
                // After the challenge its DATA answered alone: an OK
                // before it would take that DATA's answer for the one to
                // NEGOTIATE_UNIX_FD.
                (None, Reply::Ok(guid)) if self.challenged => self.guid = Some(guid),
                (Some(guid), answer @ (Reply::AgreeUnixFd | Reply::Error(_))) => {
                    return Ok(Some(Authenticated {
                        guid,
                        unix_fds: answer == Reply::AgreeUnixFd,
                        rest: std::mem::take(&mut self.lines.bytes),
                    }));
                }
                (_, reply) => {
                    return Err(Error::Unexpected {
                        reply: reply.to_string(),
                    });
                }
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert, proptest};

    use super::{
        Authenticated, Begun, Client, Command, Error, GREETING, Guid, LONGEST_LINE, MOST_FAILURES,
        Received, Reply, Server,
    };

    /// The GUID the tests' server says.
    const GUID: Guid = Guid::new([0xab; 16]);

    #[test]
    fn every_command_reads_back_as_written() {
        for line in [
            "AUTH",
            "AUTH EXTERNAL",
            "AUTH EXTERNAL 31303030",
            "AUTH DBUS_COOKIE_SHA1 6e69636b",
            "CANCEL",
            "BEGIN",
            "DATA",
            "DATA 31",
            "ERROR",
            "ERROR something went wrong",
            "NEGOTIATE_UNIX_FD",
        ] {
            let command = Command::read(line).expect(line);
            assert_eq!(command.to_string(), line);
        }
        assert_eq!(
            Command::read("AUTH EXTERNAL 31303030"),
            Ok(Command::Auth {
                mechanism: Some("EXTERNAL".to_owned()),
                response: Some(b"1000".to_vec())
            })
        );
        // A mechanism without a response is written without one.
        assert_eq!(
            Command::Auth {
                mechanism: None,
                response: Some(b"1".to_vec())
            }
            .to_string(),
            "AUTH"
        );
    }

    #[test]
    fn every_reply_reads_back_as_written() {
        let ok = format!("OK {}", "ab".repeat(16));
        for line in [
            "REJECTED EXTERNAL DBUS_COOKIE_SHA1",
            "REJECTED ",
            ok.as_str(),
            "DATA",
            "DATA 6162",
            "ERROR",
            "ERROR no",
            "AGREE_UNIX_FD",
        ] {
            let reply = Reply::read(line).expect(line);
            assert_eq!(reply.to_string(), line);
        }
        assert_eq!(Reply::read(&ok), Ok(Reply::Ok(GUID)));
        assert_eq!(Reply::read("REJECTED"), Ok(Reply::Rejected(Vec::new())));
    }

    #[test]
    fn what_no_line_reads_as_is_said_with_its_reason() {
        for (line, why) in [
            ("", "it does not begin with a command of [A-Z_]"),
            (
                "auth EXTERNAL",
                "it does not begin with a command of [A-Z_]",
            ),
            ("AUTH  31", "its mechanism is empty"),
            ("AUTH EXTERNAL zz", "its data is not hexadecimal"),
            ("DATA 3", "its data is not hexadecimal"),
            ("BEGIN now", "its command takes nothing"),
            ("CANCEL x", "its command takes nothing"),
            ("NEGOTIATE_UNIX_FD x", "its command takes nothing"),
            ("STARTTLS", "no command is so named"),
        ] {
            assert_eq!(
                Command::read(line),
                Err(Error::Malformed {
                    line: line.to_owned(),
                    why
                }),
                "{line}"
            );
        }
        for (line, why) in [
            ("AGREE_UNIX_FD x", "its command takes nothing"),
            ("DATA x", "its data is not hexadecimal"),
            ("BEGIN", "no reply is so named"),
        ] {
            assert_eq!(
                Reply::read(line),
                Err(Error::Malformed {
                    line: line.to_owned(),
                    why
                }),
                "{line}"
            );
        }
        assert_eq!(
            Reply::read("OK 12"),
            Err(Error::Guid {
                text: "12".to_owned()
            })
        );
    }

    #[test]
    fn a_guid_is_thirty_two_hexadecimal_digits() {
        let text = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            Guid::read(text).map(|guid| guid.to_string()),
            Ok(text.to_owned())
        );
        assert_eq!(
            Guid::read("0123456789ABCDEF0123456789ABCDEF").map(|guid| guid.to_string()),
            Ok(text.to_owned())
        );
        assert!(Guid::read(&text[1..]).is_err());
        assert!(Guid::read(&format!("{text}00")).is_err());
        // Made of its bytes, as a broker draws them.
        let drawn: [u8; 16] = std::array::from_fn(|index| u8::try_from(index).unwrap_or(0));
        assert_eq!(
            Guid::new(drawn).to_string(),
            "000102030405060708090a0b0c0d0e0f"
        );
    }

    /// The server's replies to `bytes`, in one call.
    fn replies(server: &mut Server, bytes: &[u8]) -> Vec<String> {
        server
            .receive(bytes)
            .expect("taken")
            .replies
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn the_server_takes_sd_bus_s_side_in_one_write_and_hands_on_what_follows() {
        let mut server = Server::new(GUID, 1000, true);
        let mut bytes = GREETING.to_vec();
        bytes.extend_from_slice(b"l\x01\x00\x01");
        assert_eq!(
            server.receive(&bytes),
            Ok(Received {
                replies: vec![Reply::Data(Vec::new()), Reply::Ok(GUID), Reply::AgreeUnixFd],
                begun: Some(Begun {
                    unix_fds: true,
                    rest: b"l\x01\x00\x01".to_vec()
                })
            })
        );
    }

    #[test]
    fn the_server_takes_a_side_byte_by_byte_and_a_user_named() {
        let mut server = Server::new(GUID, 1000, false);
        let side = b"\0AUTH EXTERNAL 31303030\r\nNEGOTIATE_UNIX_FD\r\nBEGIN\r\n";
        let mut replies = Vec::new();
        let mut begun = None;
        for byte in side {
            let received = server.receive(std::slice::from_ref(byte)).expect("taken");
            replies.extend(received.replies);
            begun = begun.or(received.begun);
        }
        assert_eq!(
            replies,
            [
                Reply::Ok(GUID),
                Reply::Error("descriptors are not passed on this connection".to_owned())
            ]
        );
        assert_eq!(
            begun,
            Some(Begun {
                unix_fds: false,
                rest: Vec::new()
            })
        );
    }

    #[test]
    fn the_server_rejects_another_user_another_mechanism_and_a_cancel() {
        let mut server = Server::new(GUID, 1000, true);
        assert_eq!(
            replies(&mut server, b"\0AUTH EXTERNAL 30\r\n"),
            ["REJECTED EXTERNAL"]
        );
        assert_eq!(
            replies(&mut server, b"AUTH DBUS_COOKIE_SHA1\r\n"),
            ["REJECTED EXTERNAL"]
        );
        assert_eq!(replies(&mut server, b"AUTH\r\n"), ["REJECTED EXTERNAL"]);
        // A user named in the DATA it was challenged for, wrongly.
        assert_eq!(
            replies(&mut server, b"AUTH EXTERNAL\r\nDATA 31\r\n"),
            ["DATA", "REJECTED EXTERNAL"]
        );
        // Rightly, then cancelled after OK: back to the start.
        assert_eq!(
            replies(&mut server, b"AUTH EXTERNAL\r\nDATA 31303030\r\nCANCEL\r\n"),
            ["DATA", &format!("OK {GUID}"), "REJECTED EXTERNAL"]
        );
        assert_eq!(
            replies(&mut server, b"ERROR giving up\r\n"),
            ["REJECTED EXTERNAL"]
        );
        assert_eq!(
            replies(&mut server, b"DATA\r\nNEGOTIATE_UNIX_FD\r\nHELLO\r\n"),
            [
                "ERROR not expected now",
                "ERROR not expected now",
                "ERROR unknown command"
            ]
        );
        assert_eq!(server.receive(b"BEGIN\r\n"), Err(Error::Early));
    }

    #[test]
    fn the_server_refuses_a_client_that_only_fails() {
        let mut server = Server::new(GUID, 0, true);
        let mut bytes = b"\0".to_vec();
        for _ in 0..MOST_FAILURES {
            bytes.extend_from_slice(b"AUTH ANONYMOUS\r\n");
        }
        assert_eq!(server.receive(&bytes), Err(Error::TooManyFailures));
    }

    #[test]
    fn the_server_refuses_a_side_that_breaks_the_framing() {
        assert_eq!(
            Server::new(GUID, 0, true).receive(b"AUTH EXTERNAL\r\n"),
            Err(Error::NoNul { byte: b'A' })
        );
        assert_eq!(
            Server::new(GUID, 0, true).receive(b"\0AUTH \xff\r\n"),
            Err(Error::NotAscii)
        );
        assert_eq!(
            Server::new(GUID, 0, true).receive(b"\0AUTH\tEXTERNAL\r\n"),
            Err(Error::NotAscii)
        );
        let mut long = b"\0".to_vec();
        long.resize(LONGEST_LINE + 1, b'A');
        assert_eq!(
            Server::new(GUID, 0, true).receive(&long),
            Err(Error::LineTooLong)
        );
        long.extend_from_slice(b"\r\n");
        assert_eq!(
            Server::new(GUID, 0, true).receive(&long),
            Err(Error::LineTooLong)
        );
        // Nothing yet is nothing to answer.
        assert_eq!(
            Server::new(GUID, 0, true).receive(b""),
            Ok(Received {
                replies: Vec::new(),
                begun: None
            })
        );
    }

    #[test]
    fn the_client_reads_dbus_daemon_s_replies_in_order_and_keeps_what_follows() {
        let mut client = Client::new();
        let mut replies = format!("DATA\r\nOK {GUID}\r\n").into_bytes();
        assert_eq!(client.receive(&replies), Ok(None));
        replies = b"AGREE_UNIX_FD\r\nl\x02".to_vec();
        assert_eq!(
            client.receive(&replies),
            Ok(Some(Authenticated {
                guid: GUID,
                unix_fds: true,
                rest: b"l\x02".to_vec()
            }))
        );
        let mut refused_descriptors = Client::new();
        assert_eq!(
            refused_descriptors.receive(format!("DATA\r\nOK {GUID}\r\nERROR no\r\n").as_bytes()),
            Ok(Some(Authenticated {
                guid: GUID,
                unix_fds: false,
                rest: Vec::new()
            }))
        );
    }

    #[test]
    fn the_client_says_what_the_server_would_not() {
        assert_eq!(
            Client::new().receive(b"REJECTED DBUS_COOKIE_SHA1\r\n"),
            Err(Error::Rejected {
                mechanisms: vec!["DBUS_COOKIE_SHA1".to_owned()]
            })
        );
        assert_eq!(
            Client::new().receive(b"ERROR who\r\n"),
            Err(Error::Refused {
                text: "who".to_owned()
            })
        );
        for unexpected in ["DATA\r\nDATA\r\n", "DATA 31\r\n", "AGREE_UNIX_FD\r\n"] {
            assert!(
                matches!(
                    Client::new().receive(unexpected.as_bytes()),
                    Err(Error::Unexpected { .. })
                ),
                "{unexpected}"
            );
        }
        // OK before the challenge it answers, and OK twice.
        for unexpected in [
            format!("OK {GUID}\r\n"),
            format!("DATA\r\nOK {GUID}\r\nOK {GUID}\r\n"),
        ] {
            assert_eq!(
                Client::new().receive(unexpected.as_bytes()),
                Err(Error::Unexpected {
                    reply: format!("OK {GUID}")
                }),
                "{unexpected}"
            );
        }
        assert!(matches!(
            Client::new().receive(b"HELLO\r\n"),
            Err(Error::Malformed { .. })
        ));
    }

    #[test]
    fn a_client_and_a_server_of_this_crate_agree() {
        let mut server = Server::new(GUID, 1000, true);
        let received = server.receive(GREETING).expect("taken");
        let mut answer = Vec::new();
        for reply in &received.replies {
            answer.extend_from_slice(format!("{reply}\r\n").as_bytes());
        }
        let authenticated = Client::new()
            .receive(&answer)
            .expect("read")
            .expect("whole");
        assert_eq!(authenticated.guid, GUID);
        assert!(authenticated.unix_fds);
        assert_eq!(received.begun.map(|begun| begun.unix_fds), Some(true));
    }

    #[test]
    fn each_error_says_what_happened() {
        let said: Vec<String> = [
            Error::LineTooLong,
            Error::NotAscii,
            Error::NoNul { byte: 1 },
            Error::Guid {
                text: "1".to_owned(),
            },
            Error::Early,
            Error::TooManyFailures,
            Error::Rejected {
                mechanisms: vec!["A".to_owned()],
            },
            Error::Refused {
                text: "no".to_owned(),
            },
            Error::Unexpected {
                reply: "DATA".to_owned(),
            },
            Error::Malformed {
                line: "x".to_owned(),
                why: "why",
            },
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "a line of the authentication is longer than its 16 KiB",
                "a line of the authentication holds a byte that is not printable ASCII",
                "the client's first byte is 0x01, not the NUL",
                "\"1\" is no GUID of 32 hexadecimal digits",
                "the client began before it was authenticated",
                "the client was rejected or answered ERROR sixteen times",
                "the server rejected EXTERNAL, offering [\"A\"]",
                "the server refused the authentication: \"no\"",
                "the server answered \"DATA\", which nothing asked for",
                "\"x\" is no line of the authentication: why",
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_are_answered_or_refused_never_a_panic(
            bytes in proptest::collection::vec(any::<u8>(), 0..200)
        ) {
            let mut server = Server::new(GUID, 1000, true);
            let _ = server.receive(&bytes);
            let mut client = Client::new();
            if let Ok(Some(authenticated)) = client.receive(&bytes) {
                prop_assert!(bytes.ends_with(&authenticated.rest));
            }
        }
    }
}
