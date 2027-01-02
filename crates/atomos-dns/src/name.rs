// SPDX-License-Identifier: Apache-2.0

//! A domain name (RFC 1035 section 3.1): its labels, each the bytes the
//! wire carries, their case kept and compared without regard to ASCII case
//! (RFC 4343); no label empty or longer than 63 bytes, the name at most 255
//! on the wire (section 2.3.4); the root has no label.
//!
//! A [`Name`] is kept as it goes on the wire, uncompressed -- each label
//! after its length, a zero at the end -- so that a label's length is made
//! a byte once, where the name is made and may be refused, and writing it
//! cannot fail.
//!
//! [`read`] is the one reader of a name compressed by pointers (section
//! 4.1.4), for a message and for DHCP's option 119 (RFC 3397), whose
//! pointers count from the option's first byte.
//!
//! Names are ordered as DNSSEC orders them (RFC 4034 section 6.1): label by
//! label from the root, each compared as its bytes in lower case, a name
//! before the names below it.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::Ipv4Addr;
use std::str::FromStr;

use crate::{Error, Fault};

/// The most bytes of a name on the wire, the zero at its end counted (RFC
/// 1035 section 2.3.4).
pub const LONGEST: usize = 255;

/// The most bytes of one label.
pub const LONGEST_LABEL: usize = 63;

/// The most compression pointers one name follows: one before each of the
/// 127 labels a name of 255 bytes has at most, and one more. A chain of
/// pointers to pointers adds no label, so without this bound a name of
/// strictly backward pointers could take as many steps as the message has
/// bytes.
pub const MOST_POINTERS: usize = 128;

/// The host name `text` writes, relative or absolute -- an absolute name
/// ends in one dot, the root's empty label after it (RFC 1034 section
/// 3.1) -- as its relative form: `text` without that one dot, where the
/// rest is a host name ([`is_host_name`]); none otherwise, two dots at the end
/// among it. The rule for a name a peer or a person may write either way
/// and that is asked of DNS as it is, never completed by a search list:
/// the time servers a configuration names, as an NTS server names itself
/// too (RFC 8915 section 4.1.7, "MUST treat it as a FQDN, e.g., by making
/// sure it ends with a dot").
#[must_use]
pub fn relative_host_name(text: &str) -> Option<&str> {
    let relative = text.strip_suffix('.').unwrap_or(text);
    is_host_name(relative).then_some(relative)
}

/// Whether `text` is a host name: the one rule every crate of atomos that
/// takes a host's whole name holds it to, [`host`]'s. An LDH name
/// ([`is_ldh_name`]) whose last label -- the top-level domain's -- is no
/// number. RFC 1123 section 2.1 has "the highest-level component label will
/// be alphabetic" and RFC 3696 section 2 that a top-level domain is never
/// all-numeric, so that no host name is read as an IPv4 address; here a
/// number is each form `inet_aton(3)` reads as one -- decimal digits, and
/// `0x` before hexadecimal digits or none -- so that neither `127.1` nor
/// `0x7f.1` nor `0x7f` names a host.
#[must_use]
pub fn is_host_name(text: &str) -> bool {
    host_labels(text).is_ok()
}

/// Whether `text` is an LDH name: dot-separated LDH labels (RFC 5890
/// section 2.3.1) of one to [`LONGEST_LABEL`] ASCII letters, digits and
/// hyphens, none beginning or ending with a hyphen (RFC 952 as RFC 1123
/// section 2.1 relaxes it, a label's first character a digit too),
/// [`LONGEST_HOST`] characters at most, no final dot. The one lenient
/// reading, for a name that is not a host's whole name, whose last label
/// may be a number: a name completed by a domain after it -- a DHCP
/// client's own name (RFC 2132 section 3.14), which the domain of the
/// network it asked on follows, or a kernel's host name of one label -- or
/// a domain name that names no host, as a TSIG key's (RFC 8945 section
/// 4.2).
#[must_use]
pub fn is_ldh_name(text: &str) -> bool {
    text.len() <= LONGEST_HOST
        && text
            .split('.')
            .all(|label| host_label_fault(label.as_bytes()).is_none())
}

/// Whether `label` is a number as `inet_aton(3)` reads one: decimal (and
/// octal) digits, or `0x` or `0X` before hexadecimal digits.
fn is_number(label: &str) -> bool {
    let hexadecimal = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"));
    match hexadecimal {
        Some(digits) => digits.bytes().all(|byte| byte.is_ascii_hexdigit()),
        None => label.bytes().all(|byte| byte.is_ascii_digit()),
    }
}

/// A domain name, checked.
#[derive(Clone)]
pub struct Name {
    wire: Vec<u8>,
}

impl Name {
    /// The root, the name of no label.
    #[must_use]
    pub fn root() -> Self {
        Self { wire: vec![0] }
    }

    /// The name whose uncompressed wire `wire` is, which the crate wrote
    /// itself within the bounds: a constant's.
    pub(crate) fn from_wire(wire: &[u8]) -> Self {
        Self {
            wire: wire.to_vec(),
        }
    }

    /// The name of `labels`, the leftmost first, each the bytes it is.
    ///
    /// # Errors
    ///
    /// [`Fault::EmptyLabel`], [`Fault::LabelTooLong`] or
    /// [`Fault::NameTooLong`], at the byte of the name on the wire where the
    /// label that breaks the bound begins.
    pub fn from_labels<L: AsRef<[u8]>>(labels: impl IntoIterator<Item = L>) -> Result<Self, Error> {
        let mut wire = Vec::new();
        for label in labels {
            let at = wire.len();
            push_label(&mut wire, label.as_ref(), at)?;
        }
        wire.push(0);
        Ok(Self { wire })
    }

    /// `label` before `parent`: an instance of a DNS-SD service (RFC 6763
    /// section 4.1), whatever dots its label holds, or a wildcard (`*`).
    ///
    /// # Errors
    ///
    /// As [`Name::from_labels`].
    pub fn below(label: &[u8], parent: &Self) -> Result<Self, Error> {
        Self::from_labels(std::iter::once(label).chain(parent.labels()))
    }

    /// The name `address` is asked by in the reverse tree (RFC 1035 section
    /// 3.5): its four bytes in decimal, the last first, under
    /// `in-addr.arpa` -- within every bound of a name by construction.
    #[must_use]
    pub fn reverse(address: Ipv4Addr) -> Self {
        let mut wire = Vec::with_capacity(30);
        for octet in address.octets().into_iter().rev() {
            let digits = octet.to_string();
            wire.push(match octet {
                0..=9 => 1,
                10..=99 => 2,
                100..=u8::MAX => 3,
            });
            wire.extend_from_slice(digits.as_bytes());
        }
        wire.extend_from_slice(b"\x07in-addr\x04arpa\x00");
        Self { wire }
    }

    /// Its labels, the leftmost first.
    #[must_use]
    pub fn labels(&self) -> Labels<'_> {
        Labels {
            rest: &self.wire[..self.wire.len() - 1],
        }
    }

    /// How many labels it has: none for the root.
    #[must_use]
    pub fn label_count(&self) -> usize {
        self.labels().count()
    }

    /// Whether it is the root.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.wire.len() == 1
    }

    /// The name it is directly below: none for the root.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        let (&first, _) = self.wire.split_first().filter(|_| !self.is_root())?;
        Some(Self {
            wire: self.wire[1 + usize::from(first)..].to_vec(),
        })
    }

    /// Whether it is `other` or a name below it, without regard to ASCII
    /// case. Every name is within the root.
    #[must_use]
    pub fn is_within(&self, other: &Self) -> bool {
        let mine = self.label_count();
        let theirs = other.label_count();
        theirs <= mine
            && self
                .labels()
                .skip(mine - theirs)
                .zip(other.labels())
                .all(|(mine, theirs)| mine.eq_ignore_ascii_case(theirs))
    }

    /// It on the wire, uncompressed, its case as it was made.
    #[must_use]
    pub fn wire(&self) -> &[u8] {
        &self.wire
    }

    /// It on the wire in canonical form (RFC 4034 section 6.2): uncompressed
    /// and in lower case, as DNSSEC signs it and TSIG digests a key's and an
    /// algorithm's name (RFC 8945 section 4.3.3).
    #[must_use]
    pub fn canonical_wire(&self) -> Vec<u8> {
        // A length byte is 63 at the most, below every upper-case letter,
        // so lowering the whole lowers the labels alone.
        self.wire.to_ascii_lowercase()
    }

    /// The same name in lower case.
    #[must_use]
    pub fn lowercased(&self) -> Self {
        Self {
            wire: self.canonical_wire(),
        }
    }

    /// Its text in lower case and without a final dot, as `Display` writes
    /// a name: the one spelling of a name that compares without regard to
    /// case -- a machine's key, a suffix list's entry, a name in use --
    /// so that `Printer.LAN.` and `printer.lan` are written alike.
    #[must_use]
    pub fn normalised(&self) -> String {
        self.lowercased().to_string()
    }

    /// How many bytes it takes on the wire, uncompressed.
    #[must_use]
    pub fn wire_length(&self) -> usize {
        self.wire.len()
    }
}

/// `label` after `wire`, which `at` is where on the wire it begins: held to
/// a label's bounds and the name's, counting the zero still to come.
fn push_label(wire: &mut Vec<u8>, label: &[u8], at: usize) -> Result<(), Error> {
    if label.is_empty() {
        return Err(Error::new(at, Fault::EmptyLabel));
    }
    let length = u8::try_from(label.len())
        .ok()
        .filter(|length| usize::from(*length) <= LONGEST_LABEL)
        .ok_or(Error::new(at, Fault::LabelTooLong))?;
    if wire.len() + 1 + label.len() + 1 > LONGEST {
        return Err(Error::new(at, Fault::NameTooLong));
    }
    wire.push(length);
    wire.extend_from_slice(label);
    Ok(())
}

/// A name's labels, the leftmost first.
#[derive(Debug, Clone)]
pub struct Labels<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Labels<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let (&length, after) = self.rest.split_first()?;
        // Every length was checked where the name was made, so the label is
        // there: a name's wire is never handed in from outside.
        let (label, next) = after.split_at(usize::from(length));
        self.rest = next;
        Some(label)
    }
}

/// The name a text writes, as RFC 1035 section 5.1 writes one: labels
/// split at each dot, a final dot allowed, `""` and `"."` the root. Inside
/// a label `\DDD` is the byte of that decimal value and a backslash before
/// any other character is that character, a dot or a backslash among them;
/// any other character is its UTF-8 bytes, as DNS-SD names are (RFC 6763
/// section 4.3).
impl FromStr for Name {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        if text == "." {
            return Ok(Self::root());
        }
        let bytes = text.as_bytes();
        let mut wire = Vec::new();
        let mut label = Vec::new();
        let mut label_at = 0;
        let mut at = 0;
        // Whether the last character read was a dot that ends a label: a
        // final dot ends the name, where an escaped one is the label's own.
        let mut ended = text.is_empty();
        while let Some(&byte) = bytes.get(at) {
            ended = byte == b'.';
            match byte {
                b'.' => {
                    push_label(&mut wire, &label, label_at)?;
                    label.clear();
                    at += 1;
                    label_at = at;
                }
                b'\\' => {
                    let (escaped, after) = unescaped(bytes, at)?;
                    label.push(escaped);
                    at = after;
                }
                _ => {
                    label.push(byte);
                    at += 1;
                }
            }
        }
        if !ended {
            push_label(&mut wire, &label, label_at)?;
        }
        wire.push(0);
        Ok(Self { wire })
    }
}

/// The most characters of a host name's text: the 255 bytes of its wire
/// less the first label's length byte and the root's zero, every other
/// length byte standing where a dot stands in the text.
pub const LONGEST_HOST: usize = LONGEST - 2;

/// The name `text` writes as a host name (RFC 952 as RFC 1123 section 2.1
/// amends it, RFC 1034 section 3.5's preferred syntax): labels of ASCII
/// letters, digits and hyphens, none empty, none beginning or ending with a
/// hyphen, none longer than [`LONGEST_LABEL`], apart by single dots, no
/// final dot, [`LONGEST_HOST`] characters at most, and a last label that is
/// no number ([`is_host_name`]). Its case is kept as written, and compared
/// without regard to it as every name is.
///
/// What a person writes for a host -- in a configuration, a certificate's
/// name, the kernel's host name -- is read so, and nothing else is a host
/// name: [`Name`]'s `FromStr` reads a master file's text, which escapes any
/// byte and takes a final dot, and a host name has neither.
///
/// # Errors
///
/// [`Error`] for the first rule broken, the rules taken in this order: the
/// whole text's length ([`Fault::NameTooLong`] at [`LONGEST_HOST`]); then
/// label by label, from the left, a character no host name has
/// ([`Fault::HostCharacter`] at it), an empty label ([`Fault::EmptyLabel`]
/// where it would begin), a label too long ([`Fault::LabelTooLong`] at its
/// 64th character) and a hyphen at a label's edge
/// ([`Fault::HyphenAtLabelEdge`] at it); last, a last label that is a
/// number ([`Fault::NumberAsTopLabel`] where it begins), which
/// [`is_host_name`] names the rule of.
pub fn host(text: &str) -> Result<Name, Error> {
    host_labels(text)?;
    // Each label held to its bounds and the whole to LONGEST_HOST: the wire
    // this makes is within its own.
    Name::from_labels(text.split('.'))
}

/// A host name with the text it was read from, as [`host`] reads one: what
/// a certificate's `dNSName` and a certification request's hold, which RFC
/// 5280 section 4.2.1.6 asks in the preferred name syntax (RFC 1034 section
/// 3.5, as RFC 1123 section 2.1 amends it) and never empty. A writer that
/// takes a name of this type cannot write an empty name, nor one that
/// breaks that syntax.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostName {
    text: String,
    name: Name,
}

impl HostName {
    /// `text` read as a host name by [`host`]'s rules, its case kept as
    /// written.
    ///
    /// # Errors
    ///
    /// As [`host`]: the first rule `text` breaks, and where.
    pub fn read(text: &str) -> Result<Self, Error> {
        Ok(Self {
            name: host(text)?,
            text: text.to_owned(),
        })
    }

    /// The name as it was written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The domain name it is.
    #[must_use]
    pub const fn name(&self) -> &Name {
        &self.name
    }
}

impl fmt::Display for HostName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
    }
}

/// By its text alone, `HostName("example.org")`: the name it holds is
/// that text read.
impl fmt::Debug for HostName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("HostName").field(&self.text).finish()
    }
}

/// How many labels `text` has where it is a host name, by [`host`]'s rules
/// in its order; the first rule it breaks where it is none. [`host`] without
/// the name it makes: a check allocates nothing, as a configuration's
/// validation asks it of every name it holds.
fn host_labels(text: &str) -> Result<usize, Error> {
    if text.len() > LONGEST_HOST {
        return Err(Error::new(LONGEST_HOST, Fault::NameTooLong));
    }
    let (mut at, mut count, mut last) = (0, 0, "");
    for label in text.split('.') {
        if let Some((place, fault)) = host_label_fault(label.as_bytes()) {
            return Err(Error::new(at + place, fault));
        }
        at += label.len() + 1;
        count += 1;
        last = label;
    }
    if is_number(last) {
        return Err(Error::new(text.len() - last.len(), Fault::NumberAsTopLabel));
    }
    Ok(count)
}

/// How many labels `text` has where it is a host name written in lower
/// case, as a configuration writes the names it gives -- an instance's
/// domain, a network's label, an object's name in a cluster -- so that one
/// name is never two spellings: a host name by the one rule
/// ([`is_host_name`]), and no upper-case letter. None where it is not one:
/// neither lowered nor read leniently.
#[must_use]
pub fn lower_case_host_labels(text: &str) -> Option<usize> {
    if text.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return None;
    }
    host_labels(text).ok()
}

/// Whether `label` is a host name's label (RFC 1123 section 2.1): one to
/// [`LONGEST_LABEL`] ASCII letters, digits and hyphens, neither beginning
/// nor ending with a hyphen -- the rule [`host`] holds each label of a text
/// to, for a name read off the wire (DHCP's option 119).
#[must_use]
pub fn is_host_label(label: &[u8]) -> bool {
    host_label_fault(label).is_none()
}

/// Whether `text` is a name of the project's: the one grammar of every
/// name an operator gives -- a machine's, a network's, a pool's, a vault
/// entry's, an administrator's -- no host-name rule of its own but one DNS
/// label, since a machine's name becomes its host name and
/// `<name>.<domain>`: a host name in lower case of one label
/// ([`lower_case_host_labels`]) whose first character is a letter, `longest`
/// characters at most (and never more than [`LONGEST_LABEL`]).
#[must_use]
pub fn is_name(text: &str, longest: usize) -> bool {
    text.len() <= longest
        && text.starts_with(|first: char| first.is_ascii_lowercase())
        && lower_case_host_labels(text) == Some(1)
}

/// Where in `label` and how it breaks a host name's label, the rules taken
/// in [`host`]'s order; none where it is one.
fn host_label_fault(label: &[u8]) -> Option<(usize, Fault)> {
    if let Some(place) = label
        .iter()
        .position(|byte| !byte.is_ascii_alphanumeric() && *byte != b'-')
    {
        return Some((place, Fault::HostCharacter));
    }
    match label {
        [] => Some((0, Fault::EmptyLabel)),
        _ if label.len() > LONGEST_LABEL => Some((LONGEST_LABEL, Fault::LabelTooLong)),
        [b'-', ..] => Some((0, Fault::HyphenAtLabelEdge)),
        [.., b'-'] => Some((label.len() - 1, Fault::HyphenAtLabelEdge)),
        _ => None,
    }
}

/// The byte the backslash at `at` in `text` escapes, and where what follows
/// the escape begins: three decimal digits, or any one byte that is no digit.
fn unescaped(text: &[u8], at: usize) -> Result<(u8, usize), Error> {
    match text.get(at + 1) {
        Some(first @ b'0'..=b'9') => {
            let mut value = u16::from(first - b'0');
            for offset in 2..4 {
                let digit = text
                    .get(at + offset)
                    .filter(|digit| digit.is_ascii_digit())
                    .ok_or(Error::new(at, Fault::EscapeCutShort))?;
                value = value * 10 + u16::from(digit - b'0');
            }
            u8::try_from(value)
                .map(|byte| (byte, at + 4))
                .map_err(|_| Error::new(at, Fault::EscapeAboveByte))
        }
        Some(&byte) => Ok((byte, at + 2)),
        None => Err(Error::new(at, Fault::EscapeOfNothing)),
    }
}

/// Dotted, as [`Name`]'s `FromStr` reads it back: inside a label a dot and
/// a backslash escaped as `\.` and `\\`, each byte of a control character
/// -- C0, DEL and C1 alike, none of which a terminal shows as itself -- and
/// each byte that is no UTF-8 as `\DDD`; other characters as themselves.
/// The root is `.`, and no other name has a final dot.
impl fmt::Display for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_root() {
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
                        control if control.is_control() => {
                            let mut bytes = [0; 4];
                            for byte in control.encode_utf8(&mut bytes).bytes() {
                                write!(formatter, "\\{byte:03}")?;
                            }
                        }
                        _ => write!(formatter, "{character}")?,
                    }
                }
                for byte in chunk.invalid() {
                    write!(formatter, "\\{byte:03}")?;
                }
            }
        }
        Ok(())
    }
}

/// As its text: `Name("printer.local")`.
impl fmt::Debug for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Name({:?})", self.to_string())
    }
}

/// Without regard to ASCII case (RFC 4343).
impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        // Length bytes are below every upper-case letter, so they compare
        // as themselves.
        self.wire.eq_ignore_ascii_case(&other.wire)
    }
}

impl Eq for Name {}

/// As its canonical form, so that names equal without regard to case hash
/// alike.
impl Hash for Name {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for byte in &self.wire {
            state.write_u8(byte.to_ascii_lowercase());
        }
    }
}

impl PartialOrd for Name {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// DNSSEC's canonical order (RFC 4034 section 6.1): label by label from the
/// root, each as its bytes in lower case, a name before every name below
/// it.
impl Ord for Name {
    fn cmp(&self, other: &Self) -> Ordering {
        let mine: Vec<&[u8]> = self.labels().collect();
        let theirs: Vec<&[u8]> = other.labels().collect();
        for (mine, theirs) in mine.iter().rev().zip(theirs.iter().rev()) {
            let order = mine
                .iter()
                .map(u8::to_ascii_lowercase)
                .cmp(theirs.iter().map(u8::to_ascii_lowercase));
            if order != Ordering::Equal {
                return order;
            }
        }
        mine.len().cmp(&theirs.len())
    }
}

/// How many bytes the name at `at` in `input` takes, where it is written
/// whole there -- labels of at most [`LONGEST_LABEL`] bytes, no pointer, its
/// root's zero within `input`, and [`LONGEST`] bytes at most; none where it
/// is not: how the writer finds the names in the data of a type kept as
/// its bytes.
pub(crate) fn whole_length(input: &[u8], at: usize) -> Option<usize> {
    let mut end = at;
    loop {
        let length = usize::from(*input.get(end)?);
        if length > LONGEST_LABEL || end + 1 + length - at > LONGEST {
            return None;
        }
        end += 1 + length;
        if length == 0 {
            return Some(end - at);
        }
    }
}

/// The name at `at` in `input`, its compression pointers followed (RFC
/// 1035 section 4.1.4), and where what follows it begins: past its root, or
/// past the first pointer it ended in.
///
/// `origin` is where names may begin: a pointer to before it is refused --
/// a message's header, twelve bytes, holds none; DHCP's option 119 counts
/// its pointers from its first byte, `0`. Each pointer points before where
/// the name began, or before where the last pointer pointed, so that the
/// places jumped to fall at every jump and the reading ends (RFC 9267
/// section 2); a name follows at most [`MOST_POINTERS`] and is refused at
/// the label that makes it longer than 255 bytes, before it is kept.
///
/// # Errors
///
/// [`Error`] at the byte that breaks a rule: a name, label or pointer past
/// the end, a pointer before `origin` or not back, too many pointers, a
/// reserved label type, a name too long.
pub fn read(input: &[u8], at: usize, origin: usize) -> Result<(Name, usize), Error> {
    let mut wire = Vec::new();
    let mut cursor = at;
    let mut floor = at;
    let mut after = None;
    let mut pointers = 0;
    loop {
        let length = *input
            .get(cursor)
            .ok_or(Error::new(cursor, Fault::NamePastEnd))?;
        match length >> 6 {
            0b00 if length == 0 => {
                wire.push(0);
                return Ok((Name { wire }, after.unwrap_or(cursor + 1)));
            }
            0b00 => {
                let label = input
                    .get(cursor + 1..cursor + 1 + usize::from(length))
                    .ok_or(Error::new(cursor, Fault::LabelPastEnd))?;
                // The label, its length and the zero still to come.
                if wire.len() + 1 + label.len() + 1 > LONGEST {
                    return Err(Error::new(cursor, Fault::NameTooLong));
                }
                wire.push(length);
                wire.extend_from_slice(label);
                cursor += 1 + label.len();
            }
            0b11 => {
                let low = *input
                    .get(cursor + 1)
                    .ok_or(Error::new(cursor, Fault::PointerCutShort))?;
                let target = usize::from(u16::from_be_bytes([length & 0x3F, low]));
                if target < origin {
                    return Err(Error::new(cursor, Fault::PointerBeforeNames));
                }
                if target >= floor {
                    return Err(Error::new(cursor, Fault::PointerNotBackward));
                }
                pointers += 1;
                if pointers > MOST_POINTERS {
                    return Err(Error::new(cursor, Fault::TooManyPointers));
                }
                after.get_or_insert(cursor + 2);
                floor = target;
                cursor = target;
            }
            _ => return Err(Error::new(cursor, Fault::ReservedLabelType)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{HostName, LONGEST_HOST, Labels, Name, host, is_host_name, is_ldh_name};
    use crate::{Error, Fault};

    /// Verifies: REQ-TIME-51. Technique: boundary. Oracle: specification.
    ///
    /// A host name written relative or absolute (RFC 1034 section 3.1) is
    /// taken as its relative form, by the boundary of the dots at its end:
    /// none and one taken, two refused; the longest host name taken with
    /// its dot too, one character more refused either way; and what is no
    /// host name stays none with a dot after it.
    #[test]
    fn a_host_name_is_taken_relative_or_absolute_and_said_relative() {
        let label = "a".repeat(63);
        let longest = [label.as_str(), &label, &label, &"a".repeat(61)].join(".");
        assert_eq!(longest.len(), LONGEST_HOST);
        let too_long = format!("{longest}a");
        for (written, taken) in [
            ("ptbtime1.ptb.de", Some("ptbtime1.ptb.de")),
            ("ptbtime1.ptb.de.", Some("ptbtime1.ptb.de")),
            ("ptbtime1.ptb.de..", None),
            ("localhost.", Some("localhost")),
            (longest.as_str(), Some(longest.as_str())),
            (&format!("{longest}."), Some(longest.as_str())),
            (too_long.as_str(), None),
            (&format!("{too_long}."), None),
            ("", None),
            (".", None),
            ("..", None),
            (".ptb.de.", None),
            ("a_b.", None),
            ("-a.", None),
            ("a b.", None),
        ] {
            assert_eq!(super::relative_host_name(written), taken, "{written:?}");
        }
    }

    #[test]
    fn an_address_is_named_in_the_reverse_tree_its_last_byte_first() {
        for (address, name) in [
            (Ipv4Addr::new(192, 168, 10, 7), "7.10.168.192.in-addr.arpa"),
            (Ipv4Addr::UNSPECIFIED, "0.0.0.0.in-addr.arpa"),
            (Ipv4Addr::new(255, 99, 100, 9), "9.100.99.255.in-addr.arpa"),
        ] {
            let reversed = Name::reverse(address);
            assert_eq!(reversed.to_string(), name);
            assert_eq!(Some(reversed), name.parse::<Name>().ok());
        }
    }

    #[test]
    fn a_host_name_is_rfc_1123_s_and_never_a_number() {
        // Verifies: RFC 1123 section 2.1 and RFC 3696 section 2 (letters,
        // digits and hyphens; a top-level label never all-numeric).
        // Technique: partition and boundary -- each rule's edge on either
        // side. Oracle: the two RFCs' text, and inet_aton(3)'s forms of a
        // number.
        let label = "a".repeat(63);
        let longest = [label.as_str(), &label, &label, &"a".repeat(61)].join(".");
        assert_eq!(longest.len(), LONGEST_HOST);
        for taken in [
            "printer",
            "printer-2.lan",
            "9printer",
            "ptbtime1.ptb.de",
            "time-1.example",
            "1.2.3.example",
            "a.0x7g",
            label.as_str(),
            longest.as_str(),
        ] {
            assert!(is_host_name(taken), "{taken:?}");
            assert!(host(taken).is_ok(), "one answer: {taken:?}");
        }
        for refused in [
            "",
            ".",
            "printer.",
            ".printer",
            "a..b",
            "-a",
            "a-",
            "a_b",
            "a b",
            "\u{e4}",
            "\u{e4}.de",
            "a\nb",
            "127.1",
            "999.1.1.1",
            "192.0.2.1",
            "0x7f.1",
            "0x7f",
            "a.0X7F",
            "0x",
            "localhost.123",
            "123",
            &"a".repeat(64),
            &format!("{longest}a"),
        ] {
            assert!(!is_host_name(refused), "{refused:?}");
            assert!(host(refused).is_err(), "one answer: {refused:?}");
        }
        // An LDH name is a host name but for its last label, which may be a
        // number: a DHCP client calling itself 12345, a TSIG key's name.
        for numbered in ["123", "localhost.123", "127.1", "0x7f", "printer-2.lan"] {
            assert!(is_ldh_name(numbered), "{numbered:?}");
        }
        for refused in [
            "",
            "printer.",
            "a..b",
            "-a",
            "a_b",
            "\u{e4}",
            &"a".repeat(64),
        ] {
            assert!(!is_ldh_name(refused), "{refused:?}");
        }
        assert!(is_ldh_name(&longest) && !is_ldh_name(&format!("{longest}a")));
    }

    /// Verifies: REQ-CRYPTO-294. Technique: partition. Oracle: relation.
    ///
    /// A host name keeps the text `host` reads -- a name, an IDNA name --
    /// and refuses what `host` refuses, by the same fault at the same byte:
    /// an empty name, one out of the preferred name syntax, an address and
    /// a final dot (RFC 5280 section 4.2.1.6: a dNSName in that syntax,
    /// never empty).
    #[test]
    fn a_host_name_keeps_the_text_host_reads_and_refuses_what_host_refuses() {
        for taken in ["Time-1.Example", "xn--bcher-kva.example", "printer"] {
            let read = HostName::read(taken).expect("a host name");
            assert_eq!(read.as_str(), taken);
            assert_eq!(read.to_string(), taken);
            assert_eq!(format!("{read:?}"), format!("HostName({taken:?})"));
            assert_eq!(Some(read.name()), host(taken).ok().as_ref());
        }
        for (refused, fault) in [
            ("", Error::new(0, Fault::EmptyLabel)),
            ("bad name_", Error::new(3, Fault::HostCharacter)),
            ("192.0.2.1", Error::new(8, Fault::NumberAsTopLabel)),
            ("a.", Error::new(2, Fault::EmptyLabel)),
        ] {
            assert_eq!(HostName::read(refused), Err(fault), "{refused:?}");
            assert_eq!(host(refused).err(), Some(fault), "{refused:?}");
        }
    }

    #[test]
    fn a_name_s_labels_end_where_its_wire_does() {
        let labels = Labels {
            rest: b"\x01a\x02bc",
        };
        assert_eq!(labels.collect::<Vec<_>>(), [&b"a"[..], b"bc"]);
        assert_eq!(Name::root().labels().next(), None);
    }
}
