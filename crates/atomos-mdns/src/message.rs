// SPDX-License-Identifier: Apache-2.0

//! A multicast DNS message (RFC 6762 section 18, over RFC 1035 section 4):
//! read from any bytes, its compressed names followed strictly back towards
//! the start; written whole and uncompressed, as a query or as any message
//! the reader reads.
//!
//! The reader is total. Every byte comes from anyone on the link, so it
//! never panics and never loops: a compression pointer points into the
//! message before the name that reached it, never into the header, and a
//! name follows at most [`MOST_JUMPS`] of them; a name is at most 255 bytes
//! on the wire and a label at most 63 (RFC 1035 section 2.3.4). A message
//! whose operation is not a query, or whose response code is not success,
//! is refused, as RFC 6762 section 18.3 and 18.11 have it ignored.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::{Ipv4Addr, Ipv6Addr};

/// A record's type: an IPv4 address.
pub const TYPE_A: u16 = 1;
/// A record's type: a pointer to another name, a service's instance.
pub const TYPE_PTR: u16 = 12;
/// A record's type: text, an instance's key/value pairs.
pub const TYPE_TXT: u16 = 16;
/// A record's type: an IPv6 address.
pub const TYPE_AAAA: u16 = 28;
/// A record's type: where a service is, a host and a port (RFC 2782).
pub const TYPE_SRV: u16 = 33;
/// The class of the internet.
pub const CLASS_IN: u16 = 1;

/// The most compression pointers one name follows: one before each of the
/// most labels a name of 255 bytes has, and one more.
pub const MOST_JUMPS: usize = 128;

/// The header, before the first question.
const HEADER: usize = 12;
/// The most bytes of a name on the wire, the zero at its end counted.
const LONGEST_NAME: usize = 255;
/// The most bytes of one label.
const LONGEST_LABEL: usize = 63;
/// The header's bit of a response.
const RESPONSE: u16 = 0x8000;
/// The header's operation, four bits.
const OPERATION: u16 = 0x7800;
/// The header's bit of an authoritative answer, which every mDNS response
/// sets (RFC 6762 section 18.4).
const AUTHORITATIVE: u16 = 0x0400;
/// The header's bit of a message cut short.
const TRUNCATED: u16 = 0x0200;
/// The header's response code, four bits.
const RESPONSE_CODE: u16 = 0x000F;
/// A class's top bit: a question's "unicast response wanted" (RFC 6762
/// section 5.4), a record's "cache flush" (section 10.2).
const TOP_BIT: u16 = 0x8000;

/// What could not be read as a message, or written as a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an mDNS message that is not one: {0}")]
pub struct Malformed(pub &'static str);

/// A domain name as its labels, each the bytes the wire carries: their case
/// kept, and compared without regard to ASCII case (RFC 6762 section 16).
/// No label is empty or longer than 63 bytes, and the name on the wire is
/// at most 255; the root has no label.
///
/// It is kept as it goes on the wire, uncompressed -- each label after its
/// length, a zero at the end -- so that the length of a label is made a
/// byte once, where the name is made and may be refused, and writing it
/// cannot fail.
#[derive(Debug, Clone)]
pub struct Name {
    wire: Vec<u8>,
}

impl Name {
    /// The name `text` writes: labels split at each dot, a final dot
    /// allowed, `""` and `"."` the root. Inside a label `\.` is a dot,
    /// `\\` a backslash and `\DDD` the byte of that decimal value, as
    /// [`Name`]'s `Display` writes them (RFC 6763 section 4.3).
    ///
    /// # Errors
    ///
    /// [`Malformed`] for an empty label or one longer than 63 bytes, a name
    /// longer than 255 bytes on the wire, and a backslash that escapes
    /// nothing a name may hold.
    pub fn new(text: &str) -> Result<Self, Malformed> {
        if text == "." {
            return Ok(Self { wire: vec![0] });
        }
        let mut labels = Vec::new();
        let mut label = Vec::new();
        let mut ended_with_dot = false;
        let mut bytes = text.bytes();
        while let Some(byte) = bytes.next() {
            ended_with_dot = byte == b'.';
            match byte {
                b'.' => labels.push(std::mem::take(&mut label)),
                b'\\' => label.push(unescaped(&mut bytes)?),
                _ => label.push(byte),
            }
        }
        if !(ended_with_dot || text.is_empty()) {
            labels.push(label);
        }
        Self::from_labels(labels)
    }

    /// The name of the instance `instance` of `service`: `instance` one
    /// label whole, whatever dots it holds (RFC 6763 section 4.1).
    ///
    /// # Errors
    ///
    /// [`Malformed`] for an instance that is empty or longer than 63 bytes,
    /// or a name that would be longer than 255 bytes on the wire.
    pub fn with_instance(instance: &str, service: &Self) -> Result<Self, Malformed> {
        Self::from_labels(std::iter::once(instance.as_bytes()).chain(service.labels()))
    }

    /// The name of `labels`, each the bytes it is.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for an empty label or one longer than 63 bytes, or a
    /// name longer than 255 bytes on the wire.
    pub fn from_labels<L: AsRef<[u8]>>(
        labels: impl IntoIterator<Item = L>,
    ) -> Result<Self, Malformed> {
        let mut wire = Vec::new();
        for label in labels {
            let label = label.as_ref();
            if label.is_empty() {
                return Err(Malformed("an empty label"));
            }
            let length = u8::try_from(label.len())
                .ok()
                .filter(|length| usize::from(*length) <= LONGEST_LABEL)
                .ok_or(Malformed("a label longer than 63 bytes"))?;
            wire.push(length);
            wire.extend_from_slice(label);
        }
        wire.push(0);
        if wire.len() > LONGEST_NAME {
            return Err(Malformed("a name longer than 255 bytes"));
        }
        Ok(Self { wire })
    }

    /// Its labels, the leftmost first.
    pub fn labels(&self) -> impl Iterator<Item = &[u8]> {
        let mut rest = self.wire.as_slice();
        std::iter::from_fn(move || {
            let (&length, after) = rest.split_first()?;
            let (label, next) = after.split_at_checked(usize::from(length))?;
            rest = next;
            Some(label).filter(|label| !label.is_empty())
        })
    }

    /// Whether `other` is this name or a name it is below, without regard
    /// to ASCII case.
    #[must_use]
    pub fn ends_with(&self, other: &Self) -> bool {
        let mine: Vec<&[u8]> = self.labels().collect();
        let theirs: Vec<&[u8]> = other.labels().collect();
        theirs.len() <= mine.len()
            && mine
                .iter()
                .rev()
                .zip(theirs.iter().rev())
                .all(|(mine, theirs)| mine.eq_ignore_ascii_case(theirs))
    }

    /// Its first label as text, for a person: a byte sequence that is no
    /// UTF-8 shown as U+FFFD, nothing escaped; empty for the root.
    #[must_use]
    pub fn first_label_text(&self) -> String {
        self.labels()
            .next()
            .map_or_default(|label| String::from_utf8_lossy(label).into_owned())
    }

    /// Whether this is the name of an instance of `service`: one label
    /// directly below it.
    pub(crate) fn is_instance_of(&self, service: &Self) -> bool {
        self.labels().count() == service.labels().count() + 1 && self.ends_with(service)
    }

    /// An order of names that tells apart those equal without regard to
    /// case: theirs first, then the bytes as they are. Of a name spelled
    /// several ways the first in it is taken, whatever order they came in.
    pub(crate) fn spelling_order(&self, other: &Self) -> Ordering {
        self.cmp(other)
            .then_with(|| self.labels().cmp(other.labels()))
    }

    /// How many bytes it takes on the wire, uncompressed.
    pub(crate) fn wire_length(&self) -> usize {
        self.wire.len()
    }
}

/// The byte a backslash in a name's text escapes, read from what follows
/// it: a dot, a backslash, or three decimal digits.
fn unescaped(rest: &mut std::str::Bytes<'_>) -> Result<u8, Malformed> {
    match rest.next() {
        Some(byte @ (b'.' | b'\\')) => Ok(byte),
        Some(first @ b'0'..=b'9') => {
            let mut value = u16::from(first - b'0');
            for _ in 0..2 {
                let digit = rest
                    .next()
                    .filter(u8::is_ascii_digit)
                    .ok_or(Malformed("an escape of fewer than three digits"))?;
                value = value * 10 + u16::from(digit - b'0');
            }
            u8::try_from(value).map_err(|_| Malformed("an escape above 255"))
        }
        _ => Err(Malformed("a backslash that escapes nothing")),
    }
}

/// Dotted; inside a label a dot and a backslash escaped as `\.` and `\\`
/// (RFC 6763 section 4.3), a control character as `\DDD`, and a byte
/// sequence that is no UTF-8 shown as U+FFFD; the root as `.`.
impl fmt::Display for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.labels().next().is_none() {
            return formatter.write_str(".");
        }
        for (index, label) in self.labels().enumerate() {
            if index > 0 {
                formatter.write_str(".")?;
            }
            for chunk in label.utf8_chunks() {
                for character in chunk.valid().chars() {
                    match character {
                        '.' | '\\' => write!(formatter, "\\{character}")?,
                        control if control.is_ascii_control() => {
                            write!(formatter, "\\{:03}", u32::from(control))?;
                        }
                        _ => write!(formatter, "{character}")?,
                    }
                }
                if !chunk.invalid().is_empty() {
                    formatter.write_str("\u{FFFD}")?;
                }
            }
        }
        Ok(())
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Name {}

impl PartialOrd for Name {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Label by label from the left, each by its bytes in lower case; a name
/// before every name it is a beginning of.
impl Ord for Name {
    fn cmp(&self, other: &Self) -> Ordering {
        let mut theirs = other.labels();
        for mine in self.labels() {
            let Some(their) = theirs.next() else {
                return Ordering::Greater;
            };
            let order = mine
                .iter()
                .map(u8::to_ascii_lowercase)
                .cmp(their.iter().map(u8::to_ascii_lowercase));
            if order != Ordering::Equal {
                return order;
            }
        }
        if theirs.next().is_some() {
            Ordering::Less
        } else {
            Ordering::Equal
        }
    }
}

/// As the labels in lower case, so that names equal without regard to case
/// hash alike.
impl Hash for Name {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_usize(self.labels().count());
        for label in self.labels() {
            state.write_usize(label.len());
            for byte in label {
                state.write_u8(byte.to_ascii_lowercase());
            }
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
    /// The class asked in, its top bit taken off (15 bits).
    pub class: u16,
    /// Whether a unicast response is asked for: the class's top bit, the
    /// "QU" bit (RFC 6762 section 5.4).
    pub unicast: bool,
}

/// One resource record.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Record {
    /// Its owner.
    pub name: Name,
    /// Its class, the cache-flush bit taken off (15 bits).
    pub class: u16,
    /// Whether the class's top bit, "cache flush", was set (RFC 6762
    /// section 10.2).
    pub flush: bool,
    /// How many seconds it may be kept; none, a record said to be gone
    /// (RFC 6762 section 10.1).
    pub ttl: u32,
    /// What it says.
    pub data: Data,
}

/// What a record says, by its type.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Data {
    /// A pointer, [`TYPE_PTR`]: a service's instance.
    Pointer(Name),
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
    /// Text, [`TYPE_TXT`]: its strings, each the bytes it is.
    Text(Vec<Vec<u8>>),
    /// An IPv4 address, [`TYPE_A`].
    Address4(Ipv4Addr),
    /// An IPv6 address, [`TYPE_AAAA`].
    Address6(Ipv6Addr),
    /// A record of any other type, of which its length alone is kept; it is
    /// written as that many zeros.
    Other {
        /// Its type.
        kind: u16,
        /// How many bytes it had.
        length: u16,
    },
}

impl Data {
    /// The type of record it is.
    #[must_use]
    pub fn kind(&self) -> u16 {
        match self {
            Self::Pointer(_) => TYPE_PTR,
            Self::Service { .. } => TYPE_SRV,
            Self::Text(_) => TYPE_TXT,
            Self::Address4(_) => TYPE_A,
            Self::Address6(_) => TYPE_AAAA,
            Self::Other { kind, .. } => *kind,
        }
    }
}

/// One message: its header's parts mDNS reads, and its four sections.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Message {
    /// Its identifier: zero in multicast, a legacy unicast query's own and
    /// echoed in the answer to it (RFC 6762 section 6.7).
    pub id: u16,
    /// Whether it is a response.
    pub response: bool,
    /// Whether it was cut short, more to come (RFC 6762 section 18.5).
    pub truncated: bool,
    /// What is asked.
    pub questions: Vec<Question>,
    /// The answers.
    pub answers: Vec<Record>,
    /// The authority section: in a query, what it would claim (RFC 6762
    /// section 8.2).
    pub authorities: Vec<Record>,
    /// The additional records.
    pub additionals: Vec<Record>,
}

impl Message {
    /// A query of `questions`, its identifier `id`.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for more than 65,535 questions, which no message
    /// counts.
    pub fn query(id: u16, questions: &[Question]) -> Result<Vec<u8>, Malformed> {
        Self {
            id,
            questions: questions.to_vec(),
            ..Self::default()
        }
        .bytes()
    }

    /// It on the wire, its names uncompressed: a response authoritative,
    /// as every mDNS response is. What [`read`] reads, written so, reads
    /// back as itself.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where it holds what no message carries: a section of
    /// more than 65,535 entries, a text string longer than 255 bytes, or a
    /// record's data longer than 65,535.
    pub fn bytes(&self) -> Result<Vec<u8>, Malformed> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&self.id.to_be_bytes());
        let mut flags = 0;
        if self.response {
            flags |= RESPONSE | AUTHORITATIVE;
        }
        if self.truncated {
            flags |= TRUNCATED;
        }
        out.extend_from_slice(&flags.to_be_bytes());
        for count in [
            self.questions.len(),
            self.answers.len(),
            self.authorities.len(),
            self.additionals.len(),
        ] {
            let count = u16::try_from(count)
                .map_err(|_| Malformed("a section of more than 65,535 entries"))?;
            out.extend_from_slice(&count.to_be_bytes());
        }
        for question in &self.questions {
            out.extend_from_slice(&question.name.wire);
            out.extend_from_slice(&question.kind.to_be_bytes());
            let unicast = if question.unicast { TOP_BIT } else { 0 };
            out.extend_from_slice(&(question.class & !TOP_BIT | unicast).to_be_bytes());
        }
        for record in self
            .answers
            .iter()
            .chain(&self.authorities)
            .chain(&self.additionals)
        {
            record.write(&mut out)?;
        }
        Ok(out)
    }
}

impl Record {
    /// It on the wire after `out`.
    fn write(&self, out: &mut Vec<u8>) -> Result<(), Malformed> {
        out.extend_from_slice(&self.name.wire);
        out.extend_from_slice(&self.data.kind().to_be_bytes());
        let flush = if self.flush { TOP_BIT } else { 0 };
        out.extend_from_slice(&(self.class & !TOP_BIT | flush).to_be_bytes());
        out.extend_from_slice(&self.ttl.to_be_bytes());
        let mut data = Vec::new();
        match &self.data {
            Data::Pointer(name) => data.extend_from_slice(&name.wire),
            Data::Service {
                priority,
                weight,
                port,
                target,
            } => {
                for field in [priority, weight, port] {
                    data.extend_from_slice(&field.to_be_bytes());
                }
                data.extend_from_slice(&target.wire);
            }
            Data::Text(strings) => {
                for string in strings {
                    let length = u8::try_from(string.len())
                        .map_err(|_| Malformed("a text string longer than 255 bytes"))?;
                    data.push(length);
                    data.extend_from_slice(string);
                }
            }
            Data::Address4(address) => data.extend_from_slice(&address.octets()),
            Data::Address6(address) => data.extend_from_slice(&address.octets()),
            Data::Other { length, .. } => data.resize(usize::from(*length), 0),
        }
        let length = u16::try_from(data.len())
            .map_err(|_| Malformed("a record's data longer than 65,535 bytes"))?;
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&data);
        Ok(())
    }
}

/// The message `input` is (CONTRIBUTING §5d rule 17).
///
/// # Errors
///
/// [`Malformed`] for anything that is no message: cut short, a name that
/// breaks a bound, a record whose data does not fit its type, bytes after
/// the last record, and an operation or response code mDNS ignores.
pub fn read(input: &[u8]) -> Result<Message, Malformed> {
    let mut cursor = Cursor { input, at: 0 };
    if input.len() < HEADER {
        return Err(Malformed("shorter than a header"));
    }
    let id = cursor.word()?;
    let flags = cursor.word()?;
    if flags & OPERATION != 0 {
        return Err(Malformed("an operation other than a query"));
    }
    if flags & RESPONSE_CODE != 0 {
        return Err(Malformed("a response code other than success"));
    }
    let counts = [
        cursor.word()?,
        cursor.word()?,
        cursor.word()?,
        cursor.word()?,
    ];
    let mut message = Message {
        id,
        response: flags & RESPONSE != 0,
        truncated: flags & TRUNCATED != 0,
        ..Message::default()
    };
    for _ in 0..counts[0] {
        let name = cursor.name()?;
        let kind = cursor.word()?;
        let class = cursor.word()?;
        message.questions.push(Question {
            name,
            kind,
            class: class & !TOP_BIT,
            unicast: class & TOP_BIT != 0,
        });
    }
    for (section, count) in [
        (&mut message.answers, counts[1]),
        (&mut message.authorities, counts[2]),
        (&mut message.additionals, counts[3]),
    ] {
        for _ in 0..count {
            section.push(cursor.record()?);
        }
    }
    if cursor.at != input.len() {
        return Err(Malformed("bytes after the last record"));
    }
    Ok(message)
}

/// A place in a message being read.
struct Cursor<'a> {
    input: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    /// The next `count` bytes.
    fn take(&mut self, count: usize) -> Result<&[u8], Malformed> {
        let taken = self
            .input
            .get(self.at..self.at + count)
            .ok_or(Malformed("a field past the end"))?;
        self.at += count;
        Ok(taken)
    }

    /// The next two bytes, as a number.
    fn word(&mut self) -> Result<u16, Malformed> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// The next name.
    fn name(&mut self) -> Result<Name, Malformed> {
        let (name, after) = read_name(self.input, self.at)?;
        self.at = after;
        Ok(name)
    }

    /// The next record.
    fn record(&mut self) -> Result<Record, Malformed> {
        let name = self.name()?;
        let kind = self.word()?;
        let class = self.word()?;
        let ttl = u32::from(self.word()?) << 16 | u32::from(self.word()?);
        let length = self.word()?;
        let start = self.at;
        let data = self
            .take(usize::from(length))
            .map_err(|_| Malformed("a record's data past the end"))?;
        let data = match kind {
            TYPE_A => {
                Data::Address4(Ipv4Addr::from(<[u8; 4]>::try_from(data).map_err(|_| {
                    Malformed("an address record whose data is not four bytes")
                })?))
            }
            TYPE_AAAA => Data::Address6(Ipv6Addr::from(
                <[u8; 16]>::try_from(data)
                    .map_err(|_| Malformed("an address record whose data is not sixteen bytes"))?,
            )),
            TYPE_PTR => Data::Pointer(filling(self.input, start, self.at)?),
            TYPE_SRV => {
                let fixed = data
                    .get(..6)
                    .ok_or(Malformed("a service record shorter than its fixed part"))?;
                Data::Service {
                    priority: u16::from_be_bytes([fixed[0], fixed[1]]),
                    weight: u16::from_be_bytes([fixed[2], fixed[3]]),
                    port: u16::from_be_bytes([fixed[4], fixed[5]]),
                    target: filling(self.input, start + 6, self.at)?,
                }
            }
            TYPE_TXT => Data::Text(strings(data)?),
            _ => Data::Other { kind, length },
        };
        Ok(Record {
            name,
            class: class & !TOP_BIT,
            flush: class & TOP_BIT != 0,
            ttl,
            data,
        })
    }
}

/// The name at `start` in `message` that ends exactly at `end`, the end of
/// the record's data it is.
fn filling(message: &[u8], start: usize, end: usize) -> Result<Name, Malformed> {
    let (name, after) = read_name(message, start)?;
    if after != end {
        return Err(Malformed("a name that does not fill its record's data"));
    }
    Ok(name)
}

/// The strings of a text record's `data`, each after its length.
fn strings(mut data: &[u8]) -> Result<Vec<Vec<u8>>, Malformed> {
    let mut strings = Vec::new();
    while let Some((&length, rest)) = data.split_first() {
        let string = rest
            .get(..usize::from(length))
            .ok_or(Malformed("a text string past its record's data"))?;
        strings.push(string.to_vec());
        data = &rest[usize::from(length)..];
    }
    Ok(strings)
}

/// The name at `start` in `message`, and where what follows it begins.
///
/// Each pointer points before where the name, or the part of it the last
/// pointer reached, began: so the places jumped to fall at every jump, and
/// the reading ends.
fn read_name(message: &[u8], start: usize) -> Result<(Name, usize), Malformed> {
    let mut wire = Vec::new();
    let mut at = start;
    let mut floor = start;
    let mut after = None;
    let mut jumps = 0;
    loop {
        let length = *message.get(at).ok_or(Malformed("a name past the end"))?;
        match length {
            0 => {
                wire.push(0);
                return Ok((Name { wire }, after.unwrap_or(at + 1)));
            }
            1..=0x3F => {
                let label = message
                    .get(at + 1..at + 1 + usize::from(length))
                    .ok_or(Malformed("a label past the end"))?;
                // The label, its length and the zero still to come.
                if wire.len() + 1 + label.len() + 1 > LONGEST_NAME {
                    return Err(Malformed("a name longer than 255 bytes"));
                }
                wire.push(length);
                wire.extend_from_slice(label);
                at += 1 + label.len();
            }
            0xC0..=0xFF => {
                let low = *message
                    .get(at + 1)
                    .ok_or(Malformed("a pointer cut short"))?;
                let target = usize::from(u16::from_be_bytes([length & 0x3F, low]));
                if target < HEADER {
                    return Err(Malformed("a pointer into the header"));
                }
                if target >= floor {
                    return Err(Malformed("a pointer that does not point back"));
                }
                jumps += 1;
                if jumps > MOST_JUMPS {
                    return Err(Malformed("more jumps than a name has labels"));
                }
                after.get_or_insert(at + 2);
                floor = target;
                at = target;
            }
            _ => return Err(Malformed("a label type that is not one")),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    use std::net::{Ipv4Addr, Ipv6Addr};

    use proptest::prelude::*;

    use super::{
        CLASS_IN, Data, MOST_JUMPS, Malformed, Message, Name, Question, Record, TYPE_A, TYPE_AAAA,
        TYPE_PTR, TYPE_SRV, TYPE_TXT, read, read_name,
    };

    /// `text` as a name, which it is.
    fn name(text: &str) -> Name {
        Name::new(text).expect("a name")
    }

    /// A header of `id`, `flags` and the four counts.
    fn header(id: u16, flags: u16, counts: [u16; 4]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&id.to_be_bytes());
        bytes.extend_from_slice(&flags.to_be_bytes());
        for count in counts {
            bytes.extend_from_slice(&count.to_be_bytes());
        }
        bytes
    }

    /// A response of one answer, owned by `local` and of `kind`, whose data
    /// is `data` as it is.
    fn answering(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut bytes = header(0, 0x8400, [0, 1, 0, 0]);
        bytes.extend_from_slice(b"\x05local\x00");
        bytes.extend_from_slice(&kind.to_be_bytes());
        bytes.extend_from_slice(&CLASS_IN.to_be_bytes());
        bytes.extend_from_slice(&120u32.to_be_bytes());
        bytes.extend_from_slice(&u16::try_from(data.len()).expect("short").to_be_bytes());
        bytes.extend_from_slice(data);
        bytes
    }

    /// How `name` hashes.
    fn hashed(name: &Name) -> u64 {
        let mut hasher = DefaultHasher::new();
        name.hash(&mut hasher);
        hasher.finish()
    }

    mod names {
        use super::{Malformed, Name, hashed, name};

        #[test]
        fn a_name_is_split_at_its_dots_and_a_final_dot_is_allowed() {
            let written = name("HP Laser._uscan._tcp.local.");
            let labels: Vec<&[u8]> = written.labels().collect();
            assert_eq!(
                labels,
                [&b"HP Laser"[..], b"_uscan", b"_tcp", b"local"],
                "four labels, the trailing dot ending the last"
            );
            assert_eq!(written, name("HP Laser._uscan._tcp.local"));
            assert_eq!(name("").labels().count(), 0, "the empty text is the root");
            assert_eq!(name(".").labels().count(), 0, "a dot alone is the root");
        }

        #[test]
        fn escapes_in_a_name_s_text_are_the_bytes_they_stand_for() {
            let written = name(r"a\.b\\c\032d.local");
            assert_eq!(
                written.labels().next(),
                Some(&b"a.b\\c d"[..]),
                "a dot, a backslash and a space inside the first label"
            );
            for (text, why) in [
                (r"a\x.local", "a backslash that escapes nothing"),
                (r"a\", "a backslash that escapes nothing"),
                (r"a\25", "an escape of fewer than three digits"),
                (r"a\2x5", "an escape of fewer than three digits"),
                (r"a\256", "an escape above 255"),
            ] {
                assert_eq!(Name::new(text), Err(Malformed(why)), "{text}");
            }
        }

        #[test]
        fn labels_and_names_beyond_their_bounds_are_refused() {
            assert_eq!(Name::new("a..b"), Err(Malformed("an empty label")));
            assert_eq!(Name::new(".a"), Err(Malformed("an empty label")));
            assert_eq!(
                Name::new(&"x".repeat(64)),
                Err(Malformed("a label longer than 63 bytes"))
            );
            let label = "x".repeat(63);
            // Four labels of 63 and one of 61: 4 * 64 + 62 + 1 > 255;
            // three of 63 and one of 61: 3 * 64 + 62 + 1 = 255.
            let longest = format!("{label}.{label}.{label}.{}", "y".repeat(61));
            assert!(Name::new(&longest).is_ok(), "255 bytes on the wire");
            assert_eq!(
                Name::new(&format!("{longest}.z")),
                Err(Malformed("a name longer than 255 bytes"))
            );
        }

        #[test]
        fn an_instance_label_keeps_its_dots_whole() {
            let service = name("_uscan._tcp.local");
            let instance = Name::with_instance("Canon v1.2 (Office)", &service).expect("a name");
            assert_eq!(instance.labels().count(), 4);
            assert_eq!(instance.first_label_text(), "Canon v1.2 (Office)");
            assert_eq!(
                instance.to_string(),
                r"Canon v1\.2 (Office)._uscan._tcp.local"
            );
            assert_eq!(
                Name::with_instance("", &service),
                Err(Malformed("an empty label"))
            );
            assert_eq!(
                Name::with_instance(&"i".repeat(64), &service),
                Err(Malformed("a label longer than 63 bytes"))
            );
        }

        #[test]
        fn a_name_from_labels_is_held_to_the_same_bounds() {
            assert_eq!(
                Name::from_labels(vec![b"a".to_vec(), Vec::new()]),
                Err(Malformed("an empty label"))
            );
            assert_eq!(
                Name::from_labels(vec![vec![0xFF; 3], b"local".to_vec()])
                    .expect("any bytes")
                    .first_label_text(),
                "\u{FFFD}\u{FFFD}\u{FFFD}"
            );
        }

        #[test]
        fn names_are_equal_ordered_and_hashed_without_regard_to_case() {
            let upper = name("Printer.LOCAL");
            let lower = name("printer.local");
            assert_eq!(upper, lower);
            assert_eq!(hashed(&upper), hashed(&lower));
            assert_eq!(upper.cmp(&lower), std::cmp::Ordering::Equal);
            assert_eq!(upper.partial_cmp(&lower), Some(std::cmp::Ordering::Equal));
            assert_ne!(
                upper.spelling_order(&lower),
                std::cmp::Ordering::Equal,
                "spelled apart"
            );
            assert!(name("a.local") < name("B.local"));
            assert!(name("a") < name("a.b"), "a beginning before the name");
            assert!(name("a.b") > name("a"), "a name after its beginning");
            assert!(name("b") > name("a.b"));
            assert_ne!(name("a.local"), name("a.locals"));
            assert_ne!(hashed(&name("a.b")), hashed(&name("ab")));
        }

        #[test]
        fn a_name_ends_with_itself_and_the_names_it_is_below() {
            let instance = name("Scanner._uscan._tcp.LOCAL");
            let service = name("_USCAN._tcp.local");
            assert!(instance.ends_with(&service));
            assert!(instance.ends_with(&instance));
            assert!(
                instance.ends_with(&name(".")),
                "every name ends with the root"
            );
            assert!(!service.ends_with(&instance));
            assert!(!instance.ends_with(&name("_uscans._tcp.local")));
            assert!(instance.is_instance_of(&service));
            assert!(!service.is_instance_of(&service));
            assert!(!name("a.Scanner._uscan._tcp.local").is_instance_of(&service));
        }

        #[test]
        fn a_name_is_shown_dotted_with_what_would_mislead_escaped() {
            let shown = Name::from_labels(vec![
                b"a.b\\c\x1b[2J".to_vec(),
                vec![b'x', 0xC3],
                b"local".to_vec(),
            ])
            .expect("a name")
            .to_string();
            assert_eq!(shown, "a\\.b\\\\c\\027[2J.x\u{FFFD}.local");
            assert_eq!(name(".").to_string(), ".");
            assert_eq!(name(".").first_label_text(), "", "the root has no label");
        }
    }

    mod reading {
        use std::net::{Ipv4Addr, Ipv6Addr};

        use super::{
            CLASS_IN, Data, MOST_JUMPS, Malformed, Message, Name, Question, Record, TYPE_A,
            TYPE_AAAA, TYPE_PTR, TYPE_SRV, TYPE_TXT, answering, header, name, read, read_name,
        };

        #[test]
        fn a_query_written_is_read_back_with_its_bits() {
            let questions = [
                Question {
                    name: name("_uscan._tcp.local"),
                    kind: TYPE_PTR,
                    class: CLASS_IN,
                    unicast: true,
                },
                Question {
                    name: name("printer.local"),
                    kind: TYPE_A,
                    class: CLASS_IN,
                    unicast: false,
                },
            ];
            let bytes = Message::query(0x1234, &questions).expect("written");
            assert_eq!(&bytes[..12], &header(0x1234, 0, [2, 0, 0, 0])[..]);
            assert_eq!(
                &bytes[12..12 + 19 + 4],
                b"\x06_uscan\x04_tcp\x05local\x00\x00\x0c\x80\x01",
                "the name uncompressed, then PTR and IN with the QU bit"
            );
            let read = read(&bytes).expect("a message");
            assert_eq!(read.id, 0x1234);
            assert!(!read.response && !read.truncated);
            assert_eq!(read.questions, questions);
        }

        #[test]
        fn a_response_s_records_are_read_by_their_types() {
            let host = name("Canon-LiDE.local");
            let record = |data: Data| Record {
                name: name("Canon._uscan._tcp.local"),
                class: CLASS_IN,
                flush: true,
                ttl: 4500,
                data,
            };
            let written = Message {
                id: 7,
                response: true,
                truncated: true,
                questions: Vec::new(),
                answers: vec![
                    record(Data::Pointer(name("x._uscan._tcp.local"))),
                    record(Data::Service {
                        priority: 1,
                        weight: 2,
                        port: 8080,
                        target: host.clone(),
                    }),
                ],
                authorities: vec![record(Data::Text(vec![b"rs=eSCL".to_vec(), Vec::new()]))],
                additionals: vec![
                    record(Data::Address4(Ipv4Addr::new(192, 0, 2, 7))),
                    record(Data::Address6(Ipv6Addr::LOCALHOST)),
                    record(Data::Other {
                        kind: 47,
                        length: 5,
                    }),
                    record(Data::Text(Vec::new())),
                ],
            };
            let bytes = written.bytes().expect("written");
            assert_eq!(
                &bytes[2..4],
                &[0x86, 0x00],
                "response, authoritative, truncated"
            );
            assert_eq!(read(&bytes), Ok(written));
        }

        #[test]
        fn a_compressed_name_is_followed_back_to_its_end() {
            // The service asked about at 12; the answer's owner a pointer to
            // it, and the instance in its data a label and a pointer to it.
            let mut bytes = header(0, 0x8400, [1, 1, 0, 0]);
            bytes.extend_from_slice(b"\x06_uscan\x04_tcp\x05local\x00");
            bytes.extend_from_slice(&TYPE_PTR.to_be_bytes());
            bytes.extend_from_slice(&CLASS_IN.to_be_bytes());
            bytes.extend_from_slice(b"\xC0\x0C");
            bytes.extend_from_slice(&TYPE_PTR.to_be_bytes());
            bytes.extend_from_slice(&0x8001u16.to_be_bytes());
            bytes.extend_from_slice(&120u32.to_be_bytes());
            bytes.extend_from_slice(&5u16.to_be_bytes());
            bytes.extend_from_slice(b"\x02HP\xC0\x0C");
            let read = read(&bytes).expect("a message");
            assert_eq!(read.questions[0].name, name("_uscan._tcp.local"));
            assert_eq!(read.answers[0].name, name("_uscan._tcp.local"));
            assert!(read.answers[0].flush);
            assert_eq!(
                read.answers[0].data,
                Data::Pointer(name("HP._uscan._tcp.local"))
            );
        }

        #[test]
        fn a_name_that_breaks_a_bound_is_refused_for_its_reason() {
            let past = |bytes: &[u8], start| read_name(bytes, start).map(|(name, _)| name);
            let mut bytes = vec![0u8; 12];
            bytes.extend_from_slice(b"\x05local\x00");
            for (name, why) in [
                (&b""[..], "a name past the end"),
                (b"\x05loc", "a label past the end"),
                (b"\x05local", "a name past the end"),
                (b"\xC0", "a pointer cut short"),
                (b"\xC0\x0B", "a pointer into the header"),
                (b"\xC0\x13", "a pointer that does not point back"),
                (b"\x40", "a label type that is not one"),
                (b"\x80", "a label type that is not one"),
            ] {
                let mut message = bytes.clone();
                message.extend_from_slice(name);
                assert_eq!(past(&message, 19), Err(Malformed(why)), "{name:?}");
            }
            // A pointer forwards.
            let mut round = bytes.clone();
            round.extend_from_slice(b"\xC0\x15\x00");
            assert_eq!(
                past(&round, 19),
                Err(Malformed("a pointer that does not point back"))
            );
            // A label that runs onto the pointer before it is not read twice.
            let mut back = bytes.clone();
            back.extend_from_slice(b"\x01a\xC0\x13");
            assert_eq!(
                past(&back, 19),
                Err(Malformed("a pointer that does not point back"))
            );
        }

        #[test]
        fn a_name_follows_no_more_jumps_than_it_may_have_labels() {
            // The root at 12; then pointers, each to the one before it.
            let chain = |pointers: usize| {
                let mut bytes = vec![0u8; 12];
                bytes.push(0);
                for index in 0..pointers {
                    let target =
                        u16::try_from(12 + if index == 0 { 0 } else { 1 + 2 * (index - 1) })
                            .expect("short");
                    bytes.extend_from_slice(&(0xC000 | target).to_be_bytes());
                }
                bytes
            };
            let within = chain(MOST_JUMPS);
            let start = within.len() - 2;
            assert_eq!(
                read_name(&within, start).map(|(name, after)| (name.labels().count(), after)),
                Ok((0, within.len())),
                "the root, after {MOST_JUMPS} jumps"
            );
            let beyond = chain(MOST_JUMPS + 1);
            assert_eq!(
                read_name(&beyond, beyond.len() - 2).map(|(name, _)| name),
                Err(Malformed("more jumps than a name has labels"))
            );
        }

        #[test]
        fn a_name_longer_than_255_bytes_on_the_wire_is_refused() {
            let label = [&[63u8][..], &[b'x'; 63]].concat();
            let mut bytes = vec![0u8; 12];
            for _ in 0..3 {
                bytes.extend_from_slice(&label);
            }
            bytes.push(61);
            bytes.extend_from_slice(&[b'y'; 61]);
            let mut longest = bytes.clone();
            longest.push(0);
            assert_eq!(
                read_name(&longest, 12).map(|(name, after)| (name.labels().count(), after)),
                Ok((4, 12 + 255))
            );
            bytes.extend_from_slice(b"\x01z\x00");
            assert_eq!(
                read_name(&bytes, 12).map(|(name, _)| name),
                Err(Malformed("a name longer than 255 bytes"))
            );
        }

        #[test]
        fn a_header_that_is_no_query_s_or_response_s_is_refused() {
            assert_eq!(read(&[0; 11]), Err(Malformed("shorter than a header")));
            assert_eq!(
                read(&header(0, 0x2800, [0; 4])),
                Err(Malformed("an operation other than a query"))
            );
            assert_eq!(
                read(&header(0, 0x8403, [0; 4])),
                Err(Malformed("a response code other than success"))
            );
            assert_eq!(
                read(&header(0, 0x8400, [0; 4])).map(|message| message.response),
                Ok(true),
                "an empty response"
            );
        }

        #[test]
        fn a_message_cut_short_or_with_bytes_left_over_is_refused() {
            let mut question = header(0, 0, [1, 0, 0, 0]);
            question.extend_from_slice(b"\x05local\x00\x00\x0c");
            assert_eq!(read(&question), Err(Malformed("a field past the end")));
            question.extend_from_slice(b"\x00\x01");
            assert!(read(&question).is_ok());
            question.push(0);
            assert_eq!(
                read(&question),
                Err(Malformed("bytes after the last record"))
            );
            let mut cut = answering(TYPE_A, &[192, 0, 2, 1]);
            cut.pop();
            assert_eq!(read(&cut), Err(Malformed("a record's data past the end")));
            let mut fixed = header(0, 0x8400, [0, 1, 0, 0]);
            fixed.extend_from_slice(b"\x05local\x00\x00\x01\x00\x01\x00\x00");
            assert_eq!(read(&fixed), Err(Malformed("a field past the end")));
        }

        #[test]
        fn a_record_whose_data_does_not_fit_its_type_is_refused() {
            for (kind, data, why) in [
                (
                    TYPE_A,
                    &b"\x01\x02\x03"[..],
                    "an address record whose data is not four bytes",
                ),
                (
                    TYPE_AAAA,
                    &[0; 4][..],
                    "an address record whose data is not sixteen bytes",
                ),
                (
                    TYPE_SRV,
                    b"\x00\x00\x00",
                    "a service record shorter than its fixed part",
                ),
                (
                    TYPE_PTR,
                    b"\x01a\x00\x00",
                    "a name that does not fill its record's data",
                ),
                (
                    TYPE_SRV,
                    b"\x00\x00\x00\x00\x00\x50\x01a\x00\x07",
                    "a name that does not fill its record's data",
                ),
                (TYPE_TXT, b"\x03ab", "a text string past its record's data"),
            ] {
                assert_eq!(read(&answering(kind, data)), Err(Malformed(why)), "{why}");
            }
            // A name that runs on past its record's data, into what follows.
            let mut running_on = answering(TYPE_PTR, b"\x01a");
            running_on.push(0);
            assert_eq!(
                read(&running_on),
                Err(Malformed("a name that does not fill its record's data"))
            );
            assert_eq!(
                read(&answering(TYPE_TXT, b"\x00\x02k="))
                    .map(|message| message.answers[0].data.clone()),
                Ok(Data::Text(vec![Vec::new(), b"k=".to_vec()]))
            );
            assert_eq!(
                read(&answering(99, b"\x01\x02")).map(|message| message.answers[0].data.kind()),
                Ok(99)
            );
            assert_eq!(
                Name::new("a").map(|name| Data::Pointer(name).kind()),
                Ok(TYPE_PTR)
            );
        }
    }

    mod writing {
        use super::{CLASS_IN, Data, Malformed, Message, Question, Record, TYPE_PTR, name};

        /// A response of one answer saying `data`.
        fn answer(data: Data) -> Message {
            Message {
                response: true,
                answers: vec![Record {
                    name: name("local"),
                    class: CLASS_IN,
                    flush: false,
                    ttl: 0,
                    data,
                }],
                ..Message::default()
            }
        }

        #[test]
        fn what_no_message_carries_is_refused_by_the_writer() {
            assert_eq!(
                answer(Data::Text(vec![vec![b'x'; 256]])).bytes(),
                Err(Malformed("a text string longer than 255 bytes"))
            );
            assert_eq!(
                answer(Data::Text(vec![vec![b'x'; 255]; 300])).bytes(),
                Err(Malformed("a record's data longer than 65,535 bytes"))
            );
            let mut message = answer(Data::Text(Vec::new()));
            message.answers = vec![message.answers[0].clone(); 65_536];
            assert_eq!(
                message.bytes(),
                Err(Malformed("a section of more than 65,535 entries"))
            );
            let question = Question {
                name: name("local"),
                kind: TYPE_PTR,
                class: CLASS_IN,
                unicast: false,
            };
            assert_eq!(
                Message::query(1, &vec![question; 65_536]),
                Err(Malformed("a section of more than 65,535 entries"))
            );
        }

        #[test]
        fn a_class_s_top_bit_is_the_flag_s_alone() {
            let mut message = answer(Data::Text(Vec::new()));
            message.answers[0].class = 0x8001;
            let bytes = message.bytes().expect("written");
            assert_eq!(&bytes[12 + 7 + 2..12 + 7 + 4], &[0x00, 0x01]);
        }
    }

    /// A name of up to five labels of any bytes.
    fn any_name() -> impl Strategy<Value = Name> {
        proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..12), 0..5)
            .prop_map(|labels| Name::from_labels(labels).expect("within the bounds"))
    }

    /// A record of any type the reader knows, or another.
    fn any_record() -> impl Strategy<Value = Record> {
        let data = prop_oneof![
            any_name().prop_map(Data::Pointer),
            (any::<[u16; 3]>(), any_name()).prop_map(|([priority, weight, port], target)| {
                Data::Service {
                    priority,
                    weight,
                    port,
                    target,
                }
            }),
            proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..40), 0..4)
                .prop_map(Data::Text),
            any::<[u8; 4]>().prop_map(|octets| Data::Address4(Ipv4Addr::from(octets))),
            any::<[u8; 16]>().prop_map(|octets| Data::Address6(Ipv6Addr::from(octets))),
            (any::<u16>(), 0u16..40)
                .prop_filter("a type the reader reads as itself", |(kind, _)| {
                    ![TYPE_A, TYPE_PTR, TYPE_TXT, TYPE_AAAA, TYPE_SRV].contains(kind)
                })
                .prop_map(|(kind, length)| Data::Other { kind, length }),
        ];
        (any_name(), 0u16..0x8000, any::<bool>(), any::<u32>(), data).prop_map(
            |(name, class, flush, ttl, data)| Record {
                name,
                class,
                flush,
                ttl,
                data,
            },
        )
    }

    /// A message of any parts.
    fn any_message() -> impl Strategy<Value = Message> {
        let question = (any_name(), any::<u16>(), 0u16..0x8000, any::<bool>()).prop_map(
            |(name, kind, class, unicast)| Question {
                name,
                kind,
                class,
                unicast,
            },
        );
        let records = || proptest::collection::vec(any_record(), 0..4);
        (
            any::<(u16, bool, bool)>(),
            proptest::collection::vec(question, 0..4),
            records(),
            records(),
            records(),
        )
            .prop_map(
                |((id, response, truncated), questions, answers, authorities, additionals)| {
                    Message {
                        id,
                        response,
                        truncated,
                        questions,
                        answers,
                        authorities,
                        additionals,
                    }
                },
            )
    }

    /// A name whose labels are any text.
    fn any_text_name() -> impl Strategy<Value = Name> {
        proptest::collection::vec(
            // Eight characters are at most 32 bytes, within a label's 63.
            proptest::collection::vec(any::<char>(), 1..8).prop_map(String::from_iter),
            0..4,
        )
        .prop_map(|labels| {
            Name::from_labels(labels.into_iter().map(String::into_bytes))
                .expect("within the bounds")
        })
    }

    proptest! {
        #[test]
        fn a_message_written_reads_back_as_itself(written in any_message()) {
            let read = read(&written.bytes().expect("written"));
            prop_assert_eq!(&read, &Ok(written.clone()));
            // Equal without regard to case, and spelled the same too.
            let spelled = |message: &Message| -> Vec<Vec<Vec<u8>>> {
                message
                    .questions
                    .iter()
                    .map(|question| &question.name)
                    .chain(message.answers.iter().map(|record| &record.name))
                    .map(|name| name.labels().map(<[u8]>::to_vec).collect())
                    .collect()
            };
            prop_assert_eq!(spelled(&read.expect("read")), spelled(&written));
        }

        #[test]
        fn any_bytes_are_a_message_or_refused_and_a_message_is_written_back(
            bytes in proptest::collection::vec(any::<u8>(), 0..600),
        ) {
            if let Ok(message) = read(&bytes) {
                prop_assert_eq!(read(&message.bytes().expect("written")), Ok(message));
            }
        }

        #[test]
        fn any_sections_after_a_valid_header_are_read_or_refused(
            counts in any::<[u8; 4]>(),
            tail in proptest::collection::vec(any::<u8>(), 0..400),
        ) {
            let mut bytes = header(1, 0x8400, counts.map(u16::from));
            bytes.extend_from_slice(&tail);
            if let Ok(message) = read(&bytes) {
                prop_assert_eq!(read(&message.bytes().expect("written")), Ok(message));
            }
        }

        #[test]
        fn a_name_shown_is_read_back_as_itself(written in any_text_name()) {
            let shown = written.to_string();
            let again = Name::new(&shown);
            prop_assert_eq!(&again, &Ok(written.clone()), "{}", shown);
            let labels: Vec<&[u8]> = written.labels().collect();
            let read_labels: Vec<Vec<u8>> =
                again.expect("a name").labels().map(<[u8]>::to_vec).collect();
            prop_assert_eq!(read_labels, labels);
        }
    }
}
