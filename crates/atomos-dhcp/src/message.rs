// SPDX-License-Identifier: Apache-2.0

//! A DHCP message (RFC 2131, section 2): BOOTP's fixed part, the magic
//! cookie, and the options after it (RFC 2132), read and written by one
//! definition for the client, a server and the installer's probe.
//!
//! What a message carries is what it says on the wire, decoded no further
//! than its framing: the fixed fields, the message type (option 53, which
//! makes BOOTP's message a DHCP message) and every other option's bytes, in
//! the order they came. What an option's bytes mean is [`crate::option`]'s,
//! asked only for the options a reader uses, so that a malformed option
//! nobody reads refuses nothing.
//!
//! The reader is strict about the framing and lenient where practice is:
//!
//! - an option that says it runs past the end of its field refuses the
//!   message, wherever it is;
//! - an option that appears more than once is one option, its parts joined
//!   in the order they came (RFC 3396, section 7);
//! - the server-name and boot-file fields carry options where the overload
//!   option says so (RFC 2131, section 4.1; option 52, RFC 2132 section
//!   9.3), read after the options field, the boot file first (RFC 3396,
//!   section 6);
//! - a field without the end option ends where its bytes do, as dhcpcd,
//!   systemd-networkd and Kea read it.
//!
//! The writer writes a message no reader has to be lenient with: the message
//! type first, every option no longer than 255 bytes a part (RFC 3396's
//! split where one is longer), the end option, and padding to BOOTP's 300
//! bytes (RFC 1542, section 2.1), which some relays still require.

use std::fmt;
use std::net::Ipv4Addr;

use crate::option;

/// The port a server is asked on.
pub const SERVER_PORT: u16 = 67;

/// The port a client is answered on.
pub const CLIENT_PORT: u16 = 68;

/// BOOTP's fixed part, before the cookie: 236 bytes.
const FIXED: usize = 236;

/// The four bytes after the fixed part that say the rest are options (RFC
/// 2131, section 3).
const COOKIE: [u8; 4] = [99, 130, 83, 99];

/// Where the options begin: the fixed part and the cookie.
const OPTIONS: usize = FIXED + COOKIE.len();

/// The server-name field, 64 bytes, which the overload option may give to
/// options.
const SERVER_NAME: std::ops::Range<usize> = 44..108;

/// The boot-file field, 128 bytes, the same.
const BOOT_FILE: std::ops::Range<usize> = 108..236;

/// The least a BOOTP message is long (RFC 1542, section 2.1): what the
/// writer pads to.
pub const MINIMUM_LENGTH: usize = 300;

/// The flag that asks a server to answer by broadcast (RFC 2131, section
/// 2, figure 2).
const BROADCAST: u16 = 0x8000;

/// Which way a message goes (`op`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Op {
    /// From a client to a server (`BOOTREQUEST`).
    Request,
    /// From a server to a client (`BOOTREPLY`).
    Reply,
}

/// What a message is (option 53; RFC 2132 section 9.6, RFC 3203).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A client looking for servers.
    Discover,
    /// A server's offer of an address.
    Offer,
    /// A client asking for an offered address, or to keep the one it has.
    Request,
    /// A client saying the address it was given is in use.
    Decline,
    /// A server's acknowledgement, with the lease.
    Ack,
    /// A server's refusal.
    Nak,
    /// A client giving its address back.
    Release,
    /// A client with an address asking for the rest of its configuration.
    Inform,
    /// A server telling a client to renew (RFC 3203), which a client refuses
    /// unless authenticated, and atomos authenticates nothing.
    ForceRenew,
}

impl Kind {
    /// Its value in option 53.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Discover => 1,
            Self::Offer => 2,
            Self::Request => 3,
            Self::Decline => 4,
            Self::Ack => 5,
            Self::Nak => 6,
            Self::Release => 7,
            Self::Inform => 8,
            Self::ForceRenew => 9,
        }
    }

    /// The kind whose value in option 53 is `code`, if one is.
    #[must_use]
    pub fn of(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Discover,
            2 => Self::Offer,
            3 => Self::Request,
            4 => Self::Decline,
            5 => Self::Ack,
            6 => Self::Nak,
            7 => Self::Release,
            8 => Self::Inform,
            9 => Self::ForceRenew,
            _ => return None,
        })
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Discover => "DHCPDISCOVER",
            Self::Offer => "DHCPOFFER",
            Self::Request => "DHCPREQUEST",
            Self::Decline => "DHCPDECLINE",
            Self::Ack => "DHCPACK",
            Self::Nak => "DHCPNAK",
            Self::Release => "DHCPRELEASE",
            Self::Inform => "DHCPINFORM",
            Self::ForceRenew => "DHCPFORCERENEW",
        })
    }
}

/// An Ethernet card's address, the only hardware a message of atomos's
/// speaks of (`htype` 1, `hlen` 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct HardwareAddress(pub [u8; 6]);

impl HardwareAddress {
    /// Every card's: the broadcast address.
    pub const BROADCAST: Self = Self([0xff; 6]);
}

impl fmt::Display for HardwareAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [first, second, third, fourth, fifth, sixth] = self.0;
        write!(
            formatter,
            "{first:02x}:{second:02x}:{third:02x}:{fourth:02x}:{fifth:02x}:{sixth:02x}"
        )
    }
}

/// A message's options but its type, in the order they came or are to go,
/// each once (RFC 3396's parts joined): a code and its bytes. Never the pad
/// or end option, which are framing, the overload option, which the reader
/// takes away and the writer never writes, or the message type, which is
/// [`Message::kind`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Options {
    entries: Vec<(u8, Vec<u8>)>,
}

impl Options {
    /// No options.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The bytes of option `code`, if the message carries it.
    #[must_use]
    pub fn get(&self, code: u8) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|(present, _)| *present == code)
            .map(|(_, value)| value.as_slice())
    }

    /// Whether the message carries option `code`.
    #[must_use]
    pub fn contains(&self, code: u8) -> bool {
        self.get(code).is_some()
    }

    /// The codes it carries, in order.
    pub fn codes(&self) -> impl Iterator<Item = u8> + '_ {
        self.entries.iter().map(|(code, _)| *code)
    }

    /// Option `code` set to `value`, in its place where it was there and
    /// last where it was not.
    ///
    /// # Panics
    ///
    /// Where `code` is one of the framing's -- pad, end, overload -- or the
    /// message type, which no caller may set as an option: a programming
    /// error.
    pub fn insert(&mut self, code: u8, value: Vec<u8>) {
        assert!(
            !matches!(
                code,
                option::PAD | option::END | option::OVERLOAD | option::MESSAGE_TYPE
            ),
            "option {code} is the framing's or the message type, never set as an option"
        );
        match self
            .entries
            .iter_mut()
            .find(|(present, _)| *present == code)
        {
            Some((_, present)) => *present = value,
            None => self.entries.push((code, value)),
        }
    }

    /// Option `code` taken away, its bytes answered where it was there.
    pub fn remove(&mut self, code: u8) -> Option<Vec<u8>> {
        let at = self
            .entries
            .iter()
            .position(|(present, _)| *present == code)?;
        Some(self.entries.remove(at).1)
    }

    /// The options in the order `order` gives their positions: what a client
    /// on a foreign network shuffles them by (RFC 7844, section 3.1), and
    /// the server puts them in the order a client asks for them by (RFC
    /// 2132, section 9.8).
    ///
    /// # Panics
    ///
    /// Where `order` is not a permutation of the positions: a programming
    /// error.
    pub fn reorder(&mut self, order: &[usize]) {
        let mut sorted = order.to_vec();
        sorted.sort_unstable();
        assert!(
            sorted.iter().copied().eq(0..self.entries.len()),
            "{order:?} is no permutation of {} options",
            self.entries.len()
        );
        let entries = std::mem::take(&mut self.entries);
        let mut taken: Vec<Option<(u8, Vec<u8>)>> = entries.into_iter().map(Some).collect();
        self.entries = order
            .iter()
            .filter_map(|position| taken[*position].take())
            .collect();
    }

    /// How many options there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The bytes of option `code`, read as [`option`] reads its kind: none
    /// where the message does not carry it.
    fn read_as<T>(
        &self,
        code: u8,
        reader: fn(&[u8]) -> Result<T, option::Error>,
    ) -> Option<Result<T, option::Error>> {
        self.get(code).map(|value| {
            reader(value).map_err(|error| option::Error {
                code,
                reason: error.reason,
            })
        })
    }

    /// The server's identifier (option 54).
    #[must_use]
    pub fn server_identifier(&self) -> Option<Result<Ipv4Addr, option::Error>> {
        self.read_as(option::SERVER_IDENTIFIER, option::address)
    }

    /// The address a client asks for (option 50).
    #[must_use]
    pub fn requested_address(&self) -> Option<Result<Ipv4Addr, option::Error>> {
        self.read_as(option::REQUESTED_ADDRESS, option::address)
    }

    /// The client's identifier (option 61).
    #[must_use]
    pub fn client_identifier(&self) -> Option<&[u8]> {
        self.get(option::CLIENT_IDENTIFIER)
    }

    /// Whether it carries Rapid Commit (option 80, RFC 4039), which is
    /// empty.
    #[must_use]
    pub fn rapid_commit(&self) -> bool {
        self.contains(option::RAPID_COMMIT)
    }

    /// Options read from `field` and joined onto these (RFC 3396), up to its
    /// end option or its end; the overload option where `overload` allows
    /// it, answered.
    fn joined(&mut self, field: &[u8], name: Field, overload: bool) -> Result<Option<u8>, Error> {
        let mut found = None;
        let mut at = 0;
        while let Some(&code) = field.get(at) {
            match code {
                option::END => break,
                option::PAD => {
                    at += 1;
                    continue;
                }
                _ => {}
            }
            let length = usize::from(
                *field
                    .get(at + 1)
                    .ok_or(Error::Overrun { code, field: name })?,
            );
            let value = field
                .get(at + 2..at + 2 + length)
                .ok_or(Error::Overrun { code, field: name })?;
            at += 2 + length;
            if code == option::OVERLOAD {
                if !overload {
                    return Err(Error::Overload);
                }
                let [overloaded] = <[u8; 1]>::try_from(value).map_err(|_| Error::Overload)?;
                found = Some(overloaded);
                continue;
            }
            match self
                .entries
                .iter_mut()
                .find(|(present, _)| *present == code)
            {
                Some((_, present)) => present.extend_from_slice(value),
                None => self.entries.push((code, value.to_vec())),
            }
        }
        Ok(found)
    }
}

/// A DHCP message, as its fields and options say it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Which way it goes.
    pub op: Op,
    /// What it is.
    pub kind: Kind,
    /// The relays it passed (`hops`).
    pub hops: u8,
    /// The client's transaction it belongs to (`xid`).
    pub transaction: u32,
    /// The seconds since the client began to acquire or renew (`secs`).
    pub seconds: u16,
    /// Whether the client asks to be answered by broadcast (`flags`).
    pub broadcast: bool,
    /// The address the client holds and answers at (`ciaddr`).
    pub client_address: Ipv4Addr,
    /// The address a server gives the client (`yiaddr`).
    pub your_address: Ipv4Addr,
    /// The next server a client boots from (`siaddr`).
    pub server_address: Ipv4Addr,
    /// The relay agent's address (`giaddr`).
    pub relay_address: Ipv4Addr,
    /// The client's card (`chaddr`).
    pub hardware: HardwareAddress,
    /// The options but its type.
    pub options: Options,
}

impl Message {
    /// A message of `kind` from or to the card `hardware` in the transaction
    /// `transaction`, its addresses unspecified and its options none:
    /// [`Op::Request`] for what a client sends, [`Op::Reply`] for a server's.
    #[must_use]
    pub fn new(kind: Kind, transaction: u32, hardware: HardwareAddress) -> Self {
        let op = match kind {
            Kind::Offer | Kind::Ack | Kind::Nak | Kind::ForceRenew => Op::Reply,
            Kind::Discover | Kind::Request | Kind::Decline | Kind::Release | Kind::Inform => {
                Op::Request
            }
        };
        Self {
            op,
            kind,
            hops: 0,
            transaction,
            seconds: 0,
            broadcast: false,
            client_address: Ipv4Addr::UNSPECIFIED,
            your_address: Ipv4Addr::UNSPECIFIED,
            server_address: Ipv4Addr::UNSPECIFIED,
            relay_address: Ipv4Addr::UNSPECIFIED,
            hardware,
            options: Options::new(),
        }
    }

    /// The message on the wire.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = vec![0u8; OPTIONS];
        bytes[0] = match self.op {
            Op::Request => 1,
            Op::Reply => 2,
        };
        bytes[1] = 1;
        bytes[2] = 6;
        bytes[3] = self.hops;
        bytes[4..8].copy_from_slice(&self.transaction.to_be_bytes());
        bytes[8..10].copy_from_slice(&self.seconds.to_be_bytes());
        let flags = if self.broadcast { BROADCAST } else { 0 };
        bytes[10..12].copy_from_slice(&flags.to_be_bytes());
        for (at, address) in [
            (12, self.client_address),
            (16, self.your_address),
            (20, self.server_address),
            (24, self.relay_address),
        ] {
            bytes[at..at + 4].copy_from_slice(&address.octets());
        }
        bytes[28..34].copy_from_slice(&self.hardware.0);
        bytes[FIXED..OPTIONS].copy_from_slice(&COOKIE);
        bytes.extend_from_slice(&[option::MESSAGE_TYPE, 1, self.kind.code()]);
        for (code, value) in &self.options.entries {
            written(&mut bytes, *code, value);
        }
        bytes.push(option::END);
        if bytes.len() < MINIMUM_LENGTH {
            bytes.resize(MINIMUM_LENGTH, option::PAD);
        }
        bytes
    }
}

/// Option `code` of `value` written onto `bytes`, in parts of 255 bytes at
/// most (RFC 3396, section 5): an empty option is one part.
fn written(bytes: &mut Vec<u8>, code: u8, value: &[u8]) {
    let mut parts = value.chunks(usize::from(u8::MAX)).peekable();
    if parts.peek().is_none() {
        bytes.extend_from_slice(&[code, 0]);
    }
    for part in parts {
        bytes.push(code);
        // A part is 255 bytes at most, which `chunks` holds.
        bytes.push(u8::try_from(part.len()).unwrap_or(u8::MAX));
        bytes.extend_from_slice(part);
    }
}

/// A field of the message that options are read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// The options field after the cookie.
    Options,
    /// The boot-file field, overloaded.
    BootFile,
    /// The server-name field, overloaded.
    ServerName,
}

impl fmt::Display for Field {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Options => "options field",
            Self::BootFile => "boot-file field",
            Self::ServerName => "server-name field",
        })
    }
}

atomos_error::error! {
    /// Why bytes are no DHCP message.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// Shorter than the fixed part and the cookie.
        #[error("{0} bytes are shorter than a DHCP message's fixed part and cookie, 240")]
        Short(usize),
        /// An `op` that is neither a request nor a reply.
        #[error("the operation {0} is neither a request (1) nor a reply (2)")]
        Operation(u8),
        /// Hardware other than Ethernet's.
        #[error("hardware of type {kind} and {length} bytes is not Ethernet's (1, 6)")]
        Hardware {
            /// Its `htype`.
            kind: u8,
            /// Its `hlen`.
            length: u8,
        },
        /// No magic cookie after the fixed part.
        #[error("the magic cookie (99, 130, 83, 99) is not after the fixed part")]
        Cookie,
        /// An option that says it runs past the end of its field.
        #[error("option {code} runs past the end of the {field}")]
        Overrun {
            /// The option's code.
            code: u8,
            /// Where it was.
            field: Field,
        },
        /// The overload option malformed, or outside the options field.
        #[error(
            "the overload option (52) is not one byte of 1, 2 or 3 in the options field (RFC 2132, \
             section 9.3)"
        )]
        Overload,
        /// No message type: BOOTP's message, not DHCP's.
        #[error("no message type (option 53): a BOOTP message, not a DHCP message")]
        Untyped,
        /// A message type that is not one byte of a type RFC 2132 or RFC 3203
        /// defines.
        #[error("the message type (option 53) is not one byte of 1 to 9")]
        Kind,
    }
}

/// The DHCP message `input` holds.
///
/// # Errors
///
/// Where it is none: too short, of hardware other than Ethernet's, without
/// the cookie or a message type, or with an option that runs past the end of
/// its field.
pub fn read(input: &[u8]) -> Result<Message, Error> {
    if input.len() < OPTIONS {
        return Err(Error::Short(input.len()));
    }
    let op = match input[0] {
        1 => Op::Request,
        2 => Op::Reply,
        other => return Err(Error::Operation(other)),
    };
    if (input[1], input[2]) != (1, 6) {
        return Err(Error::Hardware {
            kind: input[1],
            length: input[2],
        });
    }
    if input[FIXED..OPTIONS] != COOKIE {
        return Err(Error::Cookie);
    }
    let four = |at: usize| [input[at], input[at + 1], input[at + 2], input[at + 3]];
    let mut options = Options::new();
    let overload = options.joined(&input[OPTIONS..], Field::Options, true)?;
    match overload {
        None => {}
        Some(1) => {
            options.joined(&input[BOOT_FILE], Field::BootFile, false)?;
        }
        Some(2) => {
            options.joined(&input[SERVER_NAME], Field::ServerName, false)?;
        }
        Some(3) => {
            options.joined(&input[BOOT_FILE], Field::BootFile, false)?;
            options.joined(&input[SERVER_NAME], Field::ServerName, false)?;
        }
        Some(_) => return Err(Error::Overload),
    }
    let kind = match options.remove(option::MESSAGE_TYPE) {
        None => return Err(Error::Untyped),
        Some(value) => match value.as_slice() {
            [code] => Kind::of(*code).ok_or(Error::Kind)?,
            _ => return Err(Error::Kind),
        },
    };
    Ok(Message {
        op,
        kind,
        hops: input[3],
        transaction: u32::from_be_bytes(four(4)),
        seconds: u16::from_be_bytes([input[8], input[9]]),
        broadcast: u16::from_be_bytes([input[10], input[11]]) & BROADCAST != 0,
        client_address: Ipv4Addr::from(four(12)),
        your_address: Ipv4Addr::from(four(16)),
        server_address: Ipv4Addr::from(four(20)),
        relay_address: Ipv4Addr::from(four(24)),
        hardware: HardwareAddress([
            input[28], input[29], input[30], input[31], input[32], input[33],
        ]),
        options,
    })
}
