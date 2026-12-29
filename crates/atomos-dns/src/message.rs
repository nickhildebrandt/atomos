// SPDX-License-Identifier: Apache-2.0

//! A DNS message (RFC 1035 section 4.1): its header, its questions, and the
//! records of its answer, authority and additional sections -- read from
//! any bytes, and written whole and uncompressed.
//!
//! The reader is total ([`read`]). Every name in a message is read by
//! [`name::read`], each pointer held to point before where the name, or
//! the part the last pointer reached, began, and never into the header. A record's data is read by its type and must be filled
//! exactly by what that type holds; a type the reader does not decode is
//! kept as its bytes ([`Data::Other`]) -- but where RFC 1035 lets its names
//! be compressed (section 3.3), or multicast DNS an NSEC's next name (RFC
//! 6762 section 18.14), they are written out whole, so that no
//! pointer of one message is kept to be read against another (RFC 3597
//! section 4). A record whose data is empty and whose class is ANY or NONE
//! is an update's or a prerequisite's, which names a type alone (RFC 2136
//! sections 2.4 and 2.5), and is kept as such. Bytes after the last record
//! a header counts are refused, as BIND refuses them; so is a transaction
//! signature anywhere but last (RFC 8945 section 5.1).
//!
//! A message of which only the first bytes were kept -- a capture's
//! snapshot length cuts it -- is read as far as they go ([`read_prefix`]):
//! the same rules, but that a question or a record the bytes end within,
//! and all after it, is not read; whether it was cut, its header's counts
//! say.
//!
//! Every message read, written again, reads back as itself -- or is
//! refused as longer than 65,535 bytes, where names it held compressed,
//! written whole, make it so: neither side carries a longer message.
//!
//! What a class's top bit means to multicast DNS -- a question's "unicast
//! response wanted", a record's "cache flush" (RFC 6762 sections 5.4 and
//! 10.2) -- is read by [`Question::unicast_response`],
//! [`Record::cache_flush`] and their `multicast_class`; a class is kept
//! whole, as every other reader of DNS needs it.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::name::{self, Name};
use crate::tsig::Signature;
use crate::{Error, Fault};

/// The header, before the first question.
pub const HEADER: usize = 12;

/// The most bytes a message may have: what a two-byte length says, over
/// UDP and over a stream alike (RFC 1035 section 4.2).
pub const LONGEST: usize = 65_535;

/// A record's type: an IPv4 address.
pub const TYPE_A: u16 = 1;
/// A record's type: a zone's name server.
pub const TYPE_NS: u16 = 2;
/// A record's type: the canonical name an alias stands for.
pub const TYPE_CNAME: u16 = 5;
/// A record's type: the start of a zone's authority.
pub const TYPE_SOA: u16 = 6;
/// A record's type: a pointer to another name.
pub const TYPE_PTR: u16 = 12;
/// A record's type: a mail exchange.
pub const TYPE_MX: u16 = 15;
/// A record's type: text, strings of up to 255 bytes.
pub const TYPE_TXT: u16 = 16;
/// A record's type: an IPv6 address.
pub const TYPE_AAAA: u16 = 28;
/// A record's type: where a service is, a host and a port (RFC 2782).
pub const TYPE_SRV: u16 = 33;
/// A record's type: EDNS's pseudo-record (RFC 6891).
pub const TYPE_OPT: u16 = 41;
/// A record's type: a DNSSEC signature over a set of records (RFC 4034).
pub const TYPE_RRSIG: u16 = 46;
/// A record's type: DNSSEC's proof of what is not there (RFC 4034).
pub const TYPE_NSEC: u16 = 47;
/// A record's type: a zone's DNSSEC key (RFC 4034).
pub const TYPE_DNSKEY: u16 = 48;
/// A record's type: a transaction signature (RFC 8945).
pub const TYPE_TSIG: u16 = 250;
/// A question's type, and an update's: every type.
pub const TYPE_ANY: u16 = 255;

/// The class of the internet.
pub const CLASS_IN: u16 = 1;
/// The class an update deletes one record by (RFC 2136 section 2.5.4).
pub const CLASS_NONE: u16 = 254;
/// Any class: in an update, a whole set of records (RFC 2136 section
/// 2.5.2); a transaction signature's own.
pub const CLASS_ANY: u16 = 255;
/// A class's top bit, as multicast DNS reads it: a question's "unicast
/// response wanted", a record's "cache flush" (RFC 6762 sections 5.4 and
/// 10.2).
pub const MULTICAST_BIT: u16 = 0x8000;

/// The operation of a query.
pub const OPCODE_QUERY: u8 = 0;
/// The operation of an update (RFC 2136 section 1.3).
pub const OPCODE_UPDATE: u8 = 5;

/// A response code: no error.
pub const RCODE_NOERROR: u8 = 0;
/// A response code: the server could not read the message.
pub const RCODE_FORMERR: u8 = 1;
/// A response code: the server failed in itself.
pub const RCODE_SERVFAIL: u8 = 2;
/// A response code: the name does not exist.
pub const RCODE_NXDOMAIN: u8 = 3;
/// A response code: the server does not do what was asked.
pub const RCODE_NOTIMP: u8 = 4;
/// A response code: the server will not do it for this client.
pub const RCODE_REFUSED: u8 = 5;
/// A response code: the server is not authoritative for the zone, or the
/// request was not signed as it believes (RFC 2136, RFC 8945).
pub const RCODE_NOTAUTH: u8 = 9;
/// A response code: a name not in the zone the update names (RFC 2136).
pub const RCODE_NOTZONE: u8 = 10;

/// The obsolete and experimental types of RFC 1035 whose data is one name
/// that may be compressed: MD, MF, MB, MG and MR.
pub(crate) const ONE_NAME_TYPES: [u16; 5] = [3, 4, 7, 8, 9];
/// RFC 1035's MINFO, whose data is two names that may be compressed.
pub(crate) const TYPE_MINFO: u16 = 14;

/// A one-bit flag of the header (RFC 1035 section 4.1.1, RFC 4035 section
/// 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flag {
    /// QR: a response, not a query.
    Response,
    /// AA: an answer said with authority.
    Authoritative,
    /// TC: a message cut short.
    Truncated,
    /// RD: recursion desired.
    RecursionDesired,
    /// RA: recursion available.
    RecursionAvailable,
    /// AD: data a validating resolver found authentic.
    AuthenticData,
    /// CD: checking disabled.
    CheckingDisabled,
}

impl Flag {
    /// Its bit in the header's flags.
    const fn bit(self) -> u16 {
        match self {
            Self::Response => 0x8000,
            Self::Authoritative => 0x0400,
            Self::Truncated => 0x0200,
            Self::RecursionDesired => 0x0100,
            Self::RecursionAvailable => 0x0080,
            Self::AuthenticData => 0x0020,
            Self::CheckingDisabled => 0x0010,
        }
    }
}

/// The sixteen bits of a header after its id: the flags, the operation and
/// the response code, each as it was, the reserved bit among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flags {
    bits: u16,
}

/// Where the operation lies among the flags' bits.
const OPCODE_SHIFT: u16 = 11;

impl Flags {
    /// The flags `bits` are.
    #[must_use]
    pub const fn from_bits(bits: u16) -> Self {
        Self { bits }
    }

    /// Their bits.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.bits
    }

    /// Whether `flag` is set.
    #[must_use]
    pub const fn has(self, flag: Flag) -> bool {
        self.bits & flag.bit() != 0
    }

    /// These flags, `flag` set or cleared.
    #[must_use]
    pub const fn with(self, flag: Flag, set: bool) -> Self {
        let bits = if set {
            self.bits | flag.bit()
        } else {
            self.bits & !flag.bit()
        };
        Self { bits }
    }

    /// The operation, four bits: [`OPCODE_QUERY`], [`OPCODE_UPDATE`].
    #[must_use]
    pub const fn opcode(self) -> u8 {
        // Four bits, which a byte holds.
        ((self.bits >> OPCODE_SHIFT) & 0x0F) as u8
    }

    /// These flags with the operation `opcode`, its low four bits.
    #[must_use]
    pub const fn with_opcode(self, opcode: u8) -> Self {
        Self {
            bits: self.bits & !(0x0F << OPCODE_SHIFT) | ((opcode as u16 & 0x0F) << OPCODE_SHIFT),
        }
    }

    /// The response code, four bits: [`RCODE_NOERROR`] and the others.
    #[must_use]
    pub const fn rcode(self) -> u8 {
        // Four bits, which a byte holds.
        (self.bits & 0x0F) as u8
    }

    /// These flags with the response code `rcode`, its low four bits.
    #[must_use]
    pub const fn with_rcode(self, rcode: u8) -> Self {
        Self {
            bits: self.bits & !0x0F | (rcode as u16 & 0x0F),
        }
    }
}

/// One question.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Question {
    /// What is asked about.
    pub name: Name,
    /// The type of record asked for.
    pub kind: u16,
    /// The class asked in, whole.
    pub class: u16,
}

impl Question {
    /// Whether multicast DNS's "unicast response wanted" is set: the class's
    /// top bit (RFC 6762 section 5.4).
    #[must_use]
    pub fn unicast_response(&self) -> bool {
        self.class & MULTICAST_BIT != 0
    }

    /// The class as multicast DNS reads it: without its top bit.
    #[must_use]
    pub fn multicast_class(&self) -> u16 {
        self.class & !MULTICAST_BIT
    }
}

/// One resource record.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Record {
    /// Its owner.
    pub name: Name,
    /// Its class, whole -- for EDNS's pseudo-record, the size of datagram
    /// its sender takes (RFC 6891 section 6.1.2).
    pub class: u16,
    /// How many seconds it may be kept -- for EDNS's pseudo-record, its
    /// extended code, version and flags.
    pub ttl: u32,
    /// What it says.
    pub data: Data,
}

impl Record {
    /// Its type.
    #[must_use]
    pub fn kind(&self) -> u16 {
        self.data.kind()
    }

    /// Whether multicast DNS's "cache flush" is set: the class's top bit
    /// (RFC 6762 section 10.2).
    #[must_use]
    pub fn cache_flush(&self) -> bool {
        self.class & MULTICAST_BIT != 0
    }

    /// The class as multicast DNS reads it: without its top bit.
    #[must_use]
    pub fn multicast_class(&self) -> u16 {
        self.class & !MULTICAST_BIT
    }
}

/// What a record says, by its type.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Data {
    /// An IPv4 address, [`TYPE_A`].
    Address4(Ipv4Addr),
    /// An IPv6 address, [`TYPE_AAAA`].
    Address6(Ipv6Addr),
    /// A zone's name server, [`TYPE_NS`].
    NameServer(Name),
    /// The canonical name an alias stands for, [`TYPE_CNAME`].
    CanonicalName(Name),
    /// A pointer to another name, [`TYPE_PTR`]: a service's instance, an
    /// address's name.
    Pointer(Name),
    /// The start of a zone's authority, [`TYPE_SOA`].
    StartOfAuthority {
        /// The zone's primary server.
        primary: Name,
        /// The mailbox of who runs it.
        mailbox: Name,
        /// The zone's version.
        serial: u32,
        /// How often a secondary asks for a newer version.
        refresh: u32,
        /// How soon it asks again where that failed.
        retry: u32,
        /// How long it keeps serving a version it cannot renew.
        expire: u32,
        /// How long a name's absence may be kept (RFC 2308).
        minimum: u32,
    },
    /// Text, [`TYPE_TXT`]: its strings, each the bytes it is.
    Text(Vec<Vec<u8>>),
    /// Where a service is, [`TYPE_SRV`] (RFC 2782).
    Service {
        /// The lower, the sooner tried.
        priority: u16,
        /// Among those of one priority, the share of who tries it.
        weight: u16,
        /// The port it listens on.
        port: u16,
        /// The host it is on.
        target: Name,
    },
    /// A transaction signature, [`TYPE_TSIG`] (RFC 8945).
    TransactionSignature(Signature),
    /// A record of any other type, as its bytes -- the names of RFC 1035's
    /// MD, MF, MB, MG, MR, MINFO and MX written out whole -- or of any type
    /// with no data at all where its class is ANY or NONE: an update's or a
    /// prerequisite's, which names a type alone. Written as its bytes,
    /// whatever its type: how a writer hands data it holds as bytes, a
    /// zone's records as they were signed.
    Other {
        /// Its type.
        kind: u16,
        /// Its data.
        data: Vec<u8>,
    },
}

impl Data {
    /// The type of record it is.
    #[must_use]
    pub fn kind(&self) -> u16 {
        match self {
            Self::Address4(_) => TYPE_A,
            Self::Address6(_) => TYPE_AAAA,
            Self::NameServer(_) => TYPE_NS,
            Self::CanonicalName(_) => TYPE_CNAME,
            Self::Pointer(_) => TYPE_PTR,
            Self::StartOfAuthority { .. } => TYPE_SOA,
            Self::Text(_) => TYPE_TXT,
            Self::Service { .. } => TYPE_SRV,
            Self::TransactionSignature(_) => TYPE_TSIG,
            Self::Other { kind, .. } => *kind,
        }
    }
}

/// One message: its header's id and flags, and its four sections -- in an
/// update, the zone, the prerequisites, the updates and the additional
/// records (RFC 2136 section 2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Message {
    /// Its identifier, which an answer echoes.
    pub id: u16,
    /// Its flags, operation and response code.
    pub flags: Flags,
    /// What is asked; in an update, the zone.
    pub questions: Vec<Question>,
    /// The answers; in an update, the prerequisites.
    pub answers: Vec<Record>,
    /// The authority section; in an update, the updates.
    pub authorities: Vec<Record>,
    /// The additional records.
    pub additionals: Vec<Record>,
}

impl Message {
    /// It on the wire, its names uncompressed.
    ///
    /// # Errors
    ///
    /// [`Error`] where it holds what no message carries: a section of more
    /// than 65,535 entries, a text string longer than 255 bytes, a record's
    /// data longer than 65,535, a signing time beyond 48 bits, or more than
    /// 65,535 bytes in all (RFC 1035 section 4.2), which [`read`] refuses.
    pub fn bytes(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.flags.bits().to_be_bytes());
        for count in [
            self.questions.len(),
            self.answers.len(),
            self.authorities.len(),
            self.additionals.len(),
        ] {
            let count =
                u16::try_from(count).map_err(|_| Error::new(out.len(), Fault::SectionTooLong))?;
            out.extend_from_slice(&count.to_be_bytes());
        }
        for question in &self.questions {
            out.extend_from_slice(question.name.wire());
            out.extend_from_slice(&question.kind.to_be_bytes());
            out.extend_from_slice(&question.class.to_be_bytes());
        }
        for record in self
            .answers
            .iter()
            .chain(&self.authorities)
            .chain(&self.additionals)
        {
            record.write(&mut out)?;
        }
        bounded(out)
    }

    /// The reply to `query`, nothing in it yet: the query's id and its
    /// questions, the response bit set, and the query's operation, its wish
    /// for recursion (RFC 1035 section 4.1.1: RD "is copied into the
    /// response") and its checking disabled (RFC 4035 section 3.2.2: the CD
    /// bit copied) -- every other flag, the response code and every record
    /// the caller's to set.
    #[must_use]
    pub fn reply_to(query: &Self) -> Self {
        let flags = Flags::default()
            .with(Flag::Response, true)
            .with_opcode(query.flags.opcode())
            .with(
                Flag::RecursionDesired,
                query.flags.has(Flag::RecursionDesired),
            )
            .with(
                Flag::CheckingDisabled,
                query.flags.has(Flag::CheckingDisabled),
            );
        Self {
            id: query.id,
            flags,
            questions: query.questions.clone(),
            ..Self::default()
        }
    }
}

/// A message's header (RFC 1035 section 4.1.1): its id, its flags and how
/// many questions and records each section holds -- what is read of a
/// message whose rest does not read, a response cut short within a record
/// where its server ran out of room, or bytes that are no message at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Its identifier.
    pub id: u16,
    /// Its flags, operation and response code.
    pub flags: Flags,
    /// How many questions, answers, authority and additional records it
    /// says follow.
    pub counts: [u16; 4],
}

/// The header of the message `input` begins with, whatever follows it.
///
/// # Errors
///
/// [`Fault::HeaderCutShort`] where `input` is shorter than a header.
pub fn header(input: &[u8]) -> Result<Header, Error> {
    let bytes = input
        .get(..HEADER)
        .ok_or(Error::new(0, Fault::HeaderCutShort))?;
    let word = |at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
    Ok(Header {
        id: word(0),
        flags: Flags::from_bits(word(2)),
        counts: [word(4), word(6), word(8), word(10)],
    })
}

/// `out`, where it is no longer than a message may be.
pub(crate) fn bounded(out: Vec<u8>) -> Result<Vec<u8>, Error> {
    if out.len() > LONGEST {
        return Err(Error::new(LONGEST, Fault::MessageTooLong));
    }
    Ok(out)
}

impl Record {
    /// It on the wire after `out`.
    pub(crate) fn write(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        out.extend_from_slice(self.name.wire());
        out.extend_from_slice(&self.kind().to_be_bytes());
        out.extend_from_slice(&self.class.to_be_bytes());
        out.extend_from_slice(&self.ttl.to_be_bytes());
        let start = out.len() + 2;
        let mut data = Vec::new();
        match &self.data {
            Data::Address4(address) => data.extend_from_slice(&address.octets()),
            Data::Address6(address) => data.extend_from_slice(&address.octets()),
            Data::NameServer(name) | Data::CanonicalName(name) | Data::Pointer(name) => {
                data.extend_from_slice(name.wire());
            }
            Data::StartOfAuthority {
                primary,
                mailbox,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                data.extend_from_slice(primary.wire());
                data.extend_from_slice(mailbox.wire());
                for field in [serial, refresh, retry, expire, minimum] {
                    data.extend_from_slice(&field.to_be_bytes());
                }
            }
            Data::Text(strings) => {
                for string in strings {
                    let length = u8::try_from(string.len())
                        .map_err(|_| Error::new(start + data.len(), Fault::TextStringTooLong))?;
                    data.push(length);
                    data.extend_from_slice(string);
                }
            }
            Data::Service {
                priority,
                weight,
                port,
                target,
            } => {
                for field in [priority, weight, port] {
                    data.extend_from_slice(&field.to_be_bytes());
                }
                data.extend_from_slice(target.wire());
            }
            Data::TransactionSignature(signature) => {
                signature
                    .write(&mut data)
                    .map_err(|fault| Error::new(start, fault))?;
            }
            Data::Other { data: bytes, .. } => data.extend_from_slice(bytes),
        }
        let length =
            u16::try_from(data.len()).map_err(|_| Error::new(start, Fault::DataTooLong))?;
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&data);
        Ok(())
    }
}

/// The message `input` is.
///
/// # Errors
///
/// [`Error`] for anything that is no message, at the byte where it broke a
/// rule: cut short, a name that breaks a bound, a record whose data does not
/// fit its type, a transaction signature anywhere but last, bytes after the
/// last record.
pub fn read(input: &[u8]) -> Result<Message, Error> {
    read_framed(input).map(|(message, _)| message)
}

/// The first bytes of a message, where no more of it was kept -- a
/// capture's snapshot length cuts what crossed a wire: its header, the
/// counts the header says, and each question and record that lies whole
/// within the bytes, read as [`read`] reads them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prefix {
    /// Its id, its flags, and every question and record read whole, in
    /// their sections.
    pub message: Message,
    /// How many questions, answers, authority and additional records its
    /// header counts.
    pub counts: [u16; 4],
}

impl Prefix {
    /// Whether it is the whole message: every question and record its
    /// header counts read, as [`read`] reads them.
    #[must_use]
    pub fn is_whole(&self) -> bool {
        [
            self.message.questions.len(),
            self.message.answers.len(),
            self.message.authorities.len(),
            self.message.additionals.len(),
        ] == self.counts.map(usize::from)
    }
}

/// What the first bytes of a message, `prefix`, hold, where the rest was
/// not kept: everything read as [`read`] reads it, up to the first question
/// or record the bytes end within -- which, and all after it, is not read.
/// Bytes that end nowhere within one are the whole message, and read as
/// [`read`] reads it.
///
/// # Errors
///
/// [`Error`] for every rule the bytes break before they end -- all that
/// [`read`] refuses, but a name, a field or a record's data that runs past
/// the last byte: fewer bytes than a header, a name that breaks a bound, a
/// record whose data, held whole, does not fit its type, a transaction
/// signature anywhere but last (one read before the bytes end is not
/// last), and bytes after the last record the header counts.
pub fn read_prefix(prefix: &[u8]) -> Result<Prefix, Error> {
    walked(prefix, Ending::Prefix).map(|(prefix, _)| prefix)
}

/// The message `input` is, and where its last record begins -- where it
/// has none, its end.
pub(crate) fn read_framed(input: &[u8]) -> Result<(Message, usize), Error> {
    walked(input, Ending::Whole).map(|(prefix, last)| (prefix.message, last))
}

/// Where the bytes a message is read from end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    /// With the message: every byte of it is there.
    Whole,
    /// Anywhere: they are its first, and what runs past them was not kept.
    Prefix,
}

/// The message, or its prefix, `input` is -- ending as `ending` says --
/// and where its last record read begins: where it has none, its end.
fn walked(input: &[u8], ending: Ending) -> Result<(Prefix, usize), Error> {
    let Header { id, flags, counts } = header(input)?;
    if input.len() > LONGEST {
        return Err(Error::new(LONGEST, Fault::MessageTooLong));
    }
    let mut cursor = Cursor { input, at: HEADER };
    let mut message = Message {
        id,
        flags,
        ..Message::default()
    };
    let mut last = input.len();
    let cut = match sections(&mut cursor, counts, &mut message, &mut last) {
        Ok(()) => false,
        Err(error) if ending == Ending::Prefix && error.fault.runs_past_the_end() => true,
        Err(error) => return Err(error),
    };
    if !cut && cursor.at != input.len() {
        return Err(Error::new(cursor.at, Fault::TrailingBytes));
    }
    let signatures = message
        .answers
        .iter()
        .chain(&message.authorities)
        .chain(&message.additionals)
        .filter(|record| record.kind() == TYPE_TSIG)
        .count();
    // Where the bytes end within a record, another follows the last read.
    let last_is_signature = !cut
        && message
            .additionals
            .last()
            .is_some_and(|record| record.kind() == TYPE_TSIG);
    if signatures > usize::from(last_is_signature) {
        return Err(Error::new(last, Fault::SignatureNotLast));
    }
    Ok((Prefix { message, counts }, last))
}

/// The questions and records `counts` says, read from `cursor` into
/// `message`, `last` kept where the last record read begins.
fn sections(
    cursor: &mut Cursor<'_>,
    counts: [u16; 4],
    message: &mut Message,
    last: &mut usize,
) -> Result<(), Error> {
    for _ in 0..counts[0] {
        let name = cursor.name()?;
        let kind = cursor.word()?;
        let class = cursor.word()?;
        message.questions.push(Question { name, kind, class });
    }
    for (section, count) in [
        (&mut message.answers, counts[1]),
        (&mut message.authorities, counts[2]),
        (&mut message.additionals, counts[3]),
    ] {
        for _ in 0..count {
            let begins = cursor.at;
            section.push(cursor.record()?);
            *last = begins;
        }
    }
    Ok(())
}

/// A place in a message being read.
struct Cursor<'a> {
    input: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    /// The next `count` bytes.
    fn take(&mut self, count: usize) -> Result<&[u8], Error> {
        let taken = self
            .input
            .get(self.at..self.at + count)
            .ok_or(Error::new(self.at, Fault::FieldPastEnd))?;
        self.at += count;
        Ok(taken)
    }

    /// The next two bytes, as a number.
    fn word(&mut self) -> Result<u16, Error> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// The next four bytes, as a number.
    fn double(&mut self) -> Result<u32, Error> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// The next name.
    fn name(&mut self) -> Result<Name, Error> {
        let (name, after) = name::read(self.input, self.at, HEADER)?;
        self.at = after;
        Ok(name)
    }

    /// The next record.
    fn record(&mut self) -> Result<Record, Error> {
        let name = self.name()?;
        let kind = self.word()?;
        let class = self.word()?;
        let ttl = self.double()?;
        let length = usize::from(self.word()?);
        let start = self.at;
        if self.input.len() < start + length {
            return Err(Error::new(start, Fault::DataPastEnd));
        }
        self.at = start + length;
        let data = Fields {
            input: self.input,
            at: start,
            end: start + length,
        }
        .data(kind, class)?;
        if let Data::TransactionSignature(_) = data
            && (class != CLASS_ANY || ttl != 0)
        {
            return Err(Error::new(start, Fault::SignatureClass));
        }
        Ok(Record {
            name,
            class,
            ttl,
            data,
        })
    }
}

/// The fields of one record's data, from `at` up to `end`.
struct Fields<'a> {
    input: &'a [u8],
    at: usize,
    end: usize,
}

impl Fields<'_> {
    /// What the data says, for a record of `kind` and `class`.
    fn data(mut self, kind: u16, class: u16) -> Result<Data, Error> {
        let start = self.at;
        if self.at == self.end && matches!(class, CLASS_ANY | CLASS_NONE) && kind != TYPE_TSIG {
            return Ok(Data::Other {
                kind,
                data: Vec::new(),
            });
        }
        let data = match kind {
            TYPE_A => Data::Address4(Ipv4Addr::from(
                <[u8; 4]>::try_from(self.rest())
                    .map_err(|_| Error::new(start, Fault::DataLength))?,
            )),
            TYPE_AAAA => Data::Address6(Ipv6Addr::from(
                <[u8; 16]>::try_from(self.rest())
                    .map_err(|_| Error::new(start, Fault::DataLength))?,
            )),
            TYPE_NS => Data::NameServer(self.name()?),
            TYPE_CNAME => Data::CanonicalName(self.name()?),
            TYPE_PTR => Data::Pointer(self.name()?),
            TYPE_SOA => Data::StartOfAuthority {
                primary: self.name()?,
                mailbox: self.name()?,
                serial: self.double()?,
                refresh: self.double()?,
                retry: self.double()?,
                expire: self.double()?,
                minimum: self.double()?,
            },
            TYPE_TXT => Data::Text(self.strings()?),
            TYPE_SRV => Data::Service {
                priority: self.word()?,
                weight: self.word()?,
                port: self.word()?,
                target: self.name()?,
            },
            TYPE_TSIG => Data::TransactionSignature(Signature {
                algorithm: self.whole_name()?,
                signed: {
                    let bytes = self.take(6)?;
                    bytes
                        .iter()
                        .fold(0, |value, byte| value << 8 | u64::from(*byte))
                },
                fudge: self.word()?,
                mac: {
                    let size = usize::from(self.word()?);
                    self.take(size)?.to_vec()
                },
                original_id: self.word()?,
                error: self.word()?,
                other: {
                    let size = usize::from(self.word()?);
                    self.take(size)?.to_vec()
                },
            }),
            _ if ONE_NAME_TYPES.contains(&kind) => Data::Other {
                kind,
                data: self.name()?.wire().to_vec(),
            },
            TYPE_MINFO => Data::Other {
                kind,
                data: [self.name()?.wire(), self.name()?.wire()].concat(),
            },
            TYPE_MX => Data::Other {
                kind,
                data: [&self.word()?.to_be_bytes()[..], self.name()?.wire()].concat(),
            },
            // Its next name compressed as multicast DNS lets it be (RFC 6762
            // section 18.14), though RFC 4034 section 6.2 never does: read
            // out whole, so that what is written again holds no pointer.
            TYPE_NSEC => Data::Other {
                kind,
                data: [self.name()?.wire(), self.rest()].concat(),
            },
            _ => Data::Other {
                kind,
                data: self.rest().to_vec(),
            },
        };
        if self.at != self.end {
            return Err(Error::new(self.at, Fault::DataNotFilled));
        }
        Ok(data)
    }

    /// The rest of the data, all of it taken.
    fn rest(&mut self) -> &[u8] {
        let rest = &self.input[self.at..self.end];
        self.at = self.end;
        rest
    }

    /// The next `count` bytes of the data.
    fn take(&mut self, count: usize) -> Result<&[u8], Error> {
        if self.at + count > self.end {
            return Err(Error::new(self.at, Fault::DataNotFilled));
        }
        let taken = &self.input[self.at..self.at + count];
        self.at += count;
        Ok(taken)
    }

    /// The next two bytes of the data, as a number.
    fn word(&mut self) -> Result<u16, Error> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// The next four bytes of the data, as a number.
    fn double(&mut self) -> Result<u32, Error> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// The next name of the data, which must end within it: its own bytes
    /// -- its labels up to its end or its first pointer -- lie within the
    /// data, or it does not fill it, whatever follows. Past a pointer, it
    /// is read on as any name is, wherever in the message that leads.
    fn name(&mut self) -> Result<Name, Error> {
        if !self.holds_its_own_bytes() {
            return Err(Error::new(self.at, Fault::DataNotFilled));
        }
        // Its own bytes end within the data, and so does the name.
        let (name, after) = name::read(self.input, self.at, HEADER)?;
        self.at = after;
        Ok(name)
    }

    /// Whether the name at the data's next byte has its own bytes within
    /// the data: each label and its length, then the root's zero or a
    /// pointer's two bytes (RFC 1035 section 4.1.4) -- or a length of a
    /// reserved type, which reading the name refuses for what it is.
    fn holds_its_own_bytes(&self) -> bool {
        let mut at = self.at;
        while at < self.end {
            let length = self.input[at];
            match length >> 6 {
                0b00 if length == 0 => return true,
                0b00 => at += 1 + usize::from(length),
                0b11 => return at + 2 <= self.end,
                _ => return true,
            }
        }
        false
    }

    /// The next name of the data, written out whole: no pointer in it.
    fn whole_name(&mut self) -> Result<Name, Error> {
        let start = self.at;
        let name = self.name()?;
        if self.at - start != name.wire_length() {
            return Err(Error::new(start, Fault::NameCompressed));
        }
        Ok(name)
    }

    /// The strings of a text record's data, each after its length.
    fn strings(&mut self) -> Result<Vec<Vec<u8>>, Error> {
        let mut strings = Vec::new();
        while self.at < self.end {
            let length = usize::from(self.input[self.at]);
            if self.at + 1 + length > self.end {
                return Err(Error::new(self.at, Fault::TextPastData));
            }
            strings.push(self.input[self.at + 1..self.at + 1 + length].to_vec());
            self.at += 1 + length;
        }
        Ok(strings)
    }
}

#[cfg(test)]
mod tests {
    use super::{Flag, Flags};

    #[test]
    fn a_flag_set_and_cleared_leaves_the_others_as_they_were() {
        let flags = Flags::from_bits(0x0040).with(Flag::Response, true);
        assert_eq!(flags.bits(), 0x8040);
        assert_eq!(flags.with(Flag::Response, false).bits(), 0x0040);
        assert_eq!(flags.with_opcode(0xF5).opcode(), 5);
        assert_eq!(flags.with_rcode(0x13).rcode(), 3);
        assert_eq!(flags.with_opcode(5).with_rcode(9).bits(), 0xA849);
    }
}
