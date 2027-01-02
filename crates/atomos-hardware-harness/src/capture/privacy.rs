// SPDX-License-Identifier: Apache-2.0

//! The privacy check of a capture (decision 0263, its capture of
//! 2026-12-22): the archive is refused where any identifier of the machine
//! occurs in it, in any form a program writes it in.
//!
//! An [`Identifier`] is a value the machine was found to hold at capture
//! time ([`super::identifiers`]) and the [`Kind`] it is of. Its value says
//! how programs write it, and each way is a [`Pattern`] searched for:
//!
//! | Value | Searched as |
//! | --- | --- |
//! | [`Value::Text`]: a name, a serial | its text, and its text in UTF-16LE, both without regard to ASCII case |
//! | [`Value::Bytes`]: a MAC, a WWN, an EUI | its bytes, their reverse (Bluetooth's order), and its hexadecimal -- bare, apart by colons, apart by dashes -- the last two in UTF-16LE too |
//! | [`Value::Uuid`]: a UUID, a GUID, a machine id | its sixteen bytes in network order and in a GUID's mixed order, its hyphenated and bare hexadecimal, the hyphenated in UTF-16LE |
//! | [`Value::Number`]: a ZFS pool's GUID, an EDID's serial | its bytes in both orders, its decimal and its hexadecimal where they are long enough to tell apart |
//! | [`Value::Address`]: a global IPv6 address | its sixteen bytes and its text, and its 64-bit network prefix -- a household's -- as bytes and as text |
//! | [`Value::Key`]: a public key's modulus or point | every piece of [`PIECE`] bytes at every [`PIECE_STEP`], as bytes and as hexadecimal |
//!
//! Every text form with a dash in it is searched too as systemd writes it in
//! a unit's name, each dash escaped as `\x2d`
//! (`dev-disk-by\x2dpartuuid-9c1e2d3f\x2d01.device`, systemd.unit(5)).
//!
//! Hexadecimal and text are searched without regard to case, in a copy of
//! the archive with ASCII's capitals made small; bytes in the archive as it
//! is. A value with no pattern of [`SHORTEST`] bytes or more -- a host
//! named `pc` -- cannot be told apart from other bytes and refuses the
//! capture ([`Unsearchable`]); a value that is no identifier at all -- all
//! of one byte, as a loopback's MAC or an unset UUID, text all of one
//! character, or a firmware's placeholder, `To be filled by O.E.M.` -- is
//! left out
//! ([`Identifier::new`]).

use std::fmt::Write as _;
use std::net::Ipv6Addr;

use memchr::memmem;

/// The fewest bytes a pattern has: fewer would be found by chance in any
/// archive of a few mebibytes.
pub const SHORTEST: usize = 4;

/// The fewest hexadecimal digits a number is searched by; its decimal
/// digits are never fewer, from [`LEAST_NUMBER`] on.
pub const SHORTEST_DIGITS: usize = 8;

/// The least number that identifies: a serial counted below 2^24 is one
/// of the few a vendor numbers from one, two of its four bytes nought, and
/// would be found by chance in any binary file.
pub const LEAST_NUMBER: u64 = 1 << 24;

/// The length of a piece of a key: 256 bits, which no other key shares.
pub const PIECE: usize = 32;

/// How far apart two pieces of a key begin: a key cut anywhere still has a
/// whole piece in every [`PIECE`] and [`PIECE_STEP`] bytes of it.
pub const PIECE_STEP: usize = 8;

/// What firmware writes where it has no value: SMBIOS's unset strings, as
/// vendors fill them in, compared without regard to case or the spaces
/// around them. None is an identifier.
pub const PLACEHOLDERS: [&str; 26] = [
    "default string",
    "to be filled by o.e.m.",
    "not specified",
    "not applicable",
    "not available",
    "none",
    "n/a",
    "unknown",
    "invalid",
    "system serial number",
    "chassis serial number",
    "base board serial number",
    "no asset information",
    "no asset tag",
    "0123456789",
    "9876543210",
    "sernum0",
    "sernum1",
    "sernum2",
    "sernum3",
    "assettagnum0",
    "assettagnum1",
    "assettagnum2",
    "assettagnum3",
    "03000200-0400-0500-0006-000700080009",
    "localhost",
];

/// What kind of identifier of the machine a value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A serial number or asset tag of the firmware's DMI tables.
    DmiSerial,
    /// The firmware's UUID of the machine, DMI's `product_uuid`.
    ProductUuid,
    /// A network interface's or a Bluetooth adapter's hardware address,
    /// and the IPv6 interface identifier made of it.
    Mac,
    /// A disk's serial number.
    DiskSerial,
    /// A disk's world wide name, or a namespace's EUI-64 or NGUID.
    Wwn,
    /// A partition's or a partition table's UUID.
    PartitionUuid,
    /// A file system's UUID or serial.
    FilesystemUuid,
    /// The machine's id, `/etc/machine-id`.
    MachineId,
    /// The boot's id.
    BootId,
    /// The TPM's endorsement key, and its storage root key.
    EndorsementKey,
    /// The machine's host name.
    HostName,
    /// A person's user name or real name.
    UserName,
    /// A Wi-Fi network's name.
    Ssid,
    /// A Wi-Fi access point's hardware address.
    Bssid,
    /// A battery's serial number.
    BatterySerial,
    /// A USB device's serial number.
    UsbSerial,
    /// A display's serial number, as its EDID says it.
    DisplaySerial,
    /// An input device's unique id.
    InputUniq,
    /// A global IPv6 address, and the network prefix it is in.
    GlobalAddress,
    /// The processor's protected inventory number (Intel's PPIN), the one
    /// number its package is known by in a vendor's records.
    Ppin,
    /// A network connection saved on the machine: its name, which a person
    /// gives or the network's own is, and its UUID.
    Connection,
}

impl Kind {
    /// Every kind, in the order the record says them.
    pub const ALL: [Self; 21] = [
        Self::DmiSerial,
        Self::ProductUuid,
        Self::Mac,
        Self::DiskSerial,
        Self::Wwn,
        Self::PartitionUuid,
        Self::FilesystemUuid,
        Self::MachineId,
        Self::BootId,
        Self::EndorsementKey,
        Self::HostName,
        Self::UserName,
        Self::Ssid,
        Self::Bssid,
        Self::BatterySerial,
        Self::UsbSerial,
        Self::DisplaySerial,
        Self::InputUniq,
        Self::GlobalAddress,
        Self::Ppin,
        Self::Connection,
    ];

    /// The words the record says it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::DmiSerial => "DMI serial",
            Self::ProductUuid => "product UUID",
            Self::Mac => "MAC address",
            Self::DiskSerial => "disk serial",
            Self::Wwn => "world wide name",
            Self::PartitionUuid => "partition UUID",
            Self::FilesystemUuid => "file system UUID",
            Self::MachineId => "machine id",
            Self::BootId => "boot id",
            Self::EndorsementKey => "TPM key",
            Self::HostName => "host name",
            Self::UserName => "user name",
            Self::Ssid => "Wi-Fi network name",
            Self::Bssid => "access point address",
            Self::BatterySerial => "battery serial",
            Self::UsbSerial => "USB serial",
            Self::DisplaySerial => "display serial",
            Self::InputUniq => "unique id of an input device",
            Self::GlobalAddress => "global IPv6 address",
            Self::Ppin => "processor inventory number",
            Self::Connection => "saved connection",
        }
    }
}

/// An identifier's value, by how programs write it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// A name or a serial, as text.
    Text(String),
    /// Bytes written in hexadecimal too: a MAC, a WWN, an EUI.
    Bytes(Vec<u8>),
    /// A UUID, in network order.
    Uuid([u8; 16]),
    /// A number written in decimal too.
    Number(u64),
    /// A global IPv6 address.
    Address(Ipv6Addr),
    /// A public key's unique part.
    Key(Vec<u8>),
}

/// An identifier of the machine: a value, and its kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identifier {
    kind: Kind,
    value: Value,
}

impl Identifier {
    /// `value` as an identifier of `kind`; none where it identifies
    /// nothing: text that is blank or a firmware's placeholder, bytes all
    /// of one value, the number nought.
    #[must_use]
    pub fn new(kind: Kind, value: Value) -> Option<Self> {
        let meaningful = match &value {
            Value::Text(text) => {
                let trimmed = text.trim();
                // All of one character, as a soldered memory module's
                // `00000000`, is a filler; one too short to search for is
                // left to refuse the check.
                !trimmed.is_empty()
                    && (trimmed.len() < SHORTEST || varied(trimmed.as_bytes()))
                    && !PLACEHOLDERS
                        .iter()
                        .any(|placeholder| trimmed.eq_ignore_ascii_case(placeholder))
            }
            Value::Bytes(bytes) | Value::Key(bytes) => varied(bytes),
            Value::Uuid(bytes) => {
                varied(bytes) && !PLACEHOLDERS.contains(&uuid_text(bytes).as_str())
            }
            Value::Number(number) => {
                *number >= LEAST_NUMBER && varied(&number.to_le_bytes()[..width(*number)])
            }
            Value::Address(address) => varied(&address.octets()),
        };
        meaningful.then_some(Self { kind, value })
    }

    /// Its kind.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// Its value.
    #[must_use]
    pub const fn value(&self) -> &Value {
        &self.value
    }

    /// Every pattern it is searched by, of [`SHORTEST`] bytes or more.
    #[must_use]
    pub fn patterns(&self) -> Vec<Pattern> {
        let mut patterns = Vec::new();
        // A text too short to tell apart is too short in UTF-16LE as well,
        // whose noughts only make it longer.
        let mut text = |form: Form, written: String| {
            if written.len() < SHORTEST {
                return;
            }
            patterns.push(Pattern::folded(self.kind, form, written.as_bytes()));
            if form.wide() {
                patterns.push(Pattern::folded(self.kind, Form::Utf16, &utf16(&written)));
            }
            if written.contains('-') {
                let escaped = written.replace('-', ESCAPED_DASH);
                patterns.push(Pattern::folded(
                    self.kind,
                    Form::Escaped,
                    escaped.as_bytes(),
                ));
            }
        };
        let mut raw = Vec::new();
        match &self.value {
            Value::Text(written) => text(Form::Text, written.trim().to_owned()),
            Value::Bytes(bytes) => {
                text(Form::Hex, atomos_hexadecimal::encode(bytes));
                text(Form::HexColons, separated(bytes, ":"));
                text(Form::HexDashes, separated(bytes, "-"));
                for at in 1..bytes.len() {
                    text(
                        Form::HexParted,
                        format!(
                            "{}-{}",
                            atomos_hexadecimal::encode(&bytes[..at]),
                            atomos_hexadecimal::encode(&bytes[at..])
                        ),
                    );
                }
                raw.push((Form::Raw, bytes.clone()));
                raw.push((Form::Reversed, bytes.iter().rev().copied().collect()));
            }
            Value::Uuid(bytes) => {
                text(Form::Uuid, uuid_text(bytes));
                text(Form::Hex, atomos_hexadecimal::encode(bytes));
                raw.push((Form::Raw, bytes.to_vec()));
                raw.push((Form::Guid, guid(bytes).to_vec()));
            }
            Value::Number(number) => {
                // Every number from LEAST_NUMBER on has SHORTEST_DIGITS
                // decimal digits at least: 2^24 is 16777216.
                text(Form::Decimal, number.to_string());
                let hexadecimal = format!("{number:x}");
                if hexadecimal.len() >= SHORTEST_DIGITS {
                    text(Form::Hex, hexadecimal);
                }
                let little = number.to_le_bytes()[..width(*number)].to_vec();
                let mut big = little.clone();
                big.reverse();
                raw.push((Form::Raw, little));
                raw.push((Form::Reversed, big));
            }
            Value::Address(address) => {
                text(Form::Address, address.to_string());
                text(Form::Prefix, prefix_text(address));
                raw.push((Form::Raw, address.octets().to_vec()));
                raw.push((Form::Prefix, address.octets()[..8].to_vec()));
            }
            Value::Key(bytes) => {
                for piece in pieces(bytes) {
                    text(Form::Hex, atomos_hexadecimal::encode(piece));
                    raw.push((Form::Piece, piece.to_vec()));
                }
            }
        }
        patterns.extend(
            raw.into_iter()
                .map(|(form, bytes)| Pattern::exact(self.kind, form, bytes)),
        );
        patterns.retain(|pattern| pattern.bytes.len() >= SHORTEST);
        patterns.sort_by(|one, other| (one.form, &one.bytes).cmp(&(other.form, &other.bytes)));
        patterns.dedup_by(|one, other| one.form == other.form && one.bytes == other.bytes);
        patterns
    }
}

/// A dash as systemd escapes it in a unit's name (systemd.unit(5),
/// "String Escaping for Inclusion in Unit Names").
pub const ESCAPED_DASH: &str = "\\x2d";

/// How many bytes a program stores `number` in: four where it fits, as an
/// EDID's serial, else eight.
fn width(number: u64) -> usize {
    if u32::try_from(number).is_ok() { 4 } else { 8 }
}

/// Whether `bytes` holds more than one value.
fn varied(bytes: &[u8]) -> bool {
    bytes
        .first()
        .is_some_and(|first| bytes.iter().any(|byte| byte != first))
}

/// `bytes` in hexadecimal, a byte's two digits apart by `separator`.
fn separated(bytes: &[u8], separator: &str) -> String {
    bytes
        .iter()
        .map(|byte| atomos_hexadecimal::encode([*byte]))
        .collect::<Vec<_>>()
        .join(separator)
}

/// A UUID's hyphenated text, in small letters.
fn uuid_text(bytes: &[u8; 16]) -> String {
    let digits = atomos_hexadecimal::encode(bytes);
    [
        &digits[..8],
        &digits[8..12],
        &digits[12..16],
        &digits[16..20],
        &digits[20..],
    ]
    .join("-")
}

/// A UUID's bytes in a GUID's mixed order, as GPT, SMBIOS 2.6 and UEFI
/// store it: its first three fields little-endian. Its own inverse: a
/// GUID's stored bytes made so are the UUID's in network order.
#[must_use]
pub fn guid(bytes: &[u8; 16]) -> [u8; 16] {
    let mut mixed = *bytes;
    mixed[..4].reverse();
    mixed[4..6].reverse();
    mixed[6..8].reverse();
    mixed
}

/// The text a 64-bit network prefix begins every address of it with: its
/// four groups, each followed by a colon.
fn prefix_text(address: &Ipv6Addr) -> String {
    let mut text = String::new();
    for group in &address.segments()[..4] {
        let _ = write!(text, "{group:x}:");
    }
    text
}

/// Every piece of [`PIECE`] bytes of `key`, one each [`PIECE_STEP`], the
/// last ending where the key ends; the key whole where it is shorter.
fn pieces(key: &[u8]) -> Vec<&[u8]> {
    if key.len() <= PIECE {
        return vec![key];
    }
    let mut pieces: Vec<&[u8]> = key.windows(PIECE).step_by(PIECE_STEP).collect();
    pieces.push(&key[key.len() - PIECE..]);
    pieces
}

/// `text` in UTF-16LE.
fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// How an identifier is written where a pattern finds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Form {
    /// As text.
    Text,
    /// As UTF-16LE text.
    Utf16,
    /// In hexadecimal, its digits together.
    Hex,
    /// In hexadecimal, a byte's digits apart from the next by a colon.
    HexColons,
    /// In hexadecimal, a byte's digits apart from the next by a dash.
    HexDashes,
    /// In hexadecimal, parted once by a dash: a FAT volume's serial
    /// (`7A3F-12CD`), an MBR partition's id (`9c1e2d3f-01`).
    HexParted,
    /// As a hyphenated UUID.
    Uuid,
    /// In decimal.
    Decimal,
    /// As an IPv6 address's text.
    Address,
    /// As its 64-bit network prefix, its bytes or its text.
    Prefix,
    /// As its bytes.
    Raw,
    /// As its bytes, the last first.
    Reversed,
    /// As a GUID's bytes, its first three fields little-endian.
    Guid,
    /// As a piece of its bytes.
    Piece,
    /// As text in a unit's name, each dash escaped ([`ESCAPED_DASH`]).
    Escaped,
}

impl Form {
    /// The words the record says it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Utf16 => "UTF-16LE text",
            Self::Hex => "hexadecimal",
            Self::HexColons => "hexadecimal apart by colons",
            Self::HexDashes => "hexadecimal apart by dashes",
            Self::HexParted => "hexadecimal parted by a dash",
            Self::Uuid => "a UUID's text",
            Self::Decimal => "decimal",
            Self::Address => "an address's text",
            Self::Prefix => "its network prefix",
            Self::Raw => "raw bytes",
            Self::Reversed => "raw bytes, reversed",
            Self::Guid => "a GUID's raw bytes",
            Self::Piece => "a piece of its raw bytes",
            Self::Escaped => "text escaped in a unit's name",
        }
    }

    /// Whether the form is text a Windows or a UEFI program also writes in
    /// UTF-16LE: the registry holds an adapter's address as bare
    /// hexadecimal (`3C52820ABCDE`).
    const fn wide(self) -> bool {
        matches!(
            self,
            Self::Text
                | Self::Hex
                | Self::HexColons
                | Self::HexDashes
                | Self::HexParted
                | Self::Uuid
        )
    }
}

/// One way an identifier is written, searched for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    kind: Kind,
    form: Form,
    bytes: Vec<u8>,
    folded: bool,
}

impl Pattern {
    /// `bytes` searched without regard to ASCII case.
    fn folded(kind: Kind, form: Form, bytes: &[u8]) -> Self {
        Self {
            kind,
            form,
            bytes: bytes.to_ascii_lowercase(),
            folded: true,
        }
    }

    /// `bytes` searched as they are.
    const fn exact(kind: Kind, form: Form, bytes: Vec<u8>) -> Self {
        Self {
            kind,
            form,
            bytes,
            folded: false,
        }
    }

    /// The kind of identifier it finds.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// How it is written.
    #[must_use]
    pub const fn form(&self) -> Form {
        self.form
    }

    /// The bytes it finds, in small letters where it is folded.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Whether it is found without regard to ASCII case.
    #[must_use]
    pub const fn is_folded(&self) -> bool {
        self.folded
    }
}

/// Where an identifier was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finding {
    /// Its kind.
    pub kind: Kind,
    /// How it was written there.
    pub form: Form,
    /// Its first byte's place, from the start of what was searched.
    pub offset: usize,
}

/// An identifier no pattern can tell apart from other bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "a {} of the machine is written in fewer than {SHORTEST} bytes, too few to be told apart from any other bytes",
    kind.word()
)]
pub struct Unsearchable {
    /// Its kind.
    pub kind: Kind,
}

/// The check: every pattern of every identifier of the machine.
#[derive(Debug, Clone)]
pub struct Check {
    patterns: Vec<Pattern>,
}

impl Check {
    /// The check of `identifiers`.
    ///
    /// # Errors
    ///
    /// [`Unsearchable`] for the first identifier with no pattern.
    pub fn of(identifiers: &[Identifier]) -> Result<Self, Unsearchable> {
        let mut patterns = Vec::new();
        for identifier in identifiers {
            let found = identifier.patterns();
            if found.is_empty() {
                return Err(Unsearchable {
                    kind: identifier.kind,
                });
            }
            patterns.extend(found);
        }
        Ok(Self { patterns })
    }

    /// The check of every identifier of `identifiers` a pattern can tell
    /// apart, the others passed over: what holds a record whose capture
    /// may have failed for one that cannot.
    #[must_use]
    pub fn searchable(identifiers: &[Identifier]) -> Self {
        Self {
            patterns: identifiers.iter().flat_map(Identifier::patterns).collect(),
        }
    }

    /// How many patterns it searches.
    #[must_use]
    pub const fn patterns(&self) -> usize {
        self.patterns.len()
    }

    /// The first place in `bytes` where a pattern occurs, by its kind and
    /// form; none where no identifier does.
    #[must_use]
    pub fn found(&self, bytes: &[u8]) -> Option<Finding> {
        let folded = bytes.to_ascii_lowercase();
        self.patterns
            .iter()
            .filter_map(|pattern| {
                let haystack = if pattern.folded { &folded } else { bytes };
                memmem::find(haystack, &pattern.bytes).map(|offset| Finding {
                    kind: pattern.kind,
                    form: pattern.form,
                    offset,
                })
            })
            .min_by_key(|finding| (finding.offset, finding.kind, finding.form))
    }

    /// `bytes` with every identifier of the machine taken out, and where
    /// each was: what a topic keeps of a source that holds the machine's
    /// identifiers by its nature -- a boot entry's partition and network
    /// address, the GPT the TPM's event log measured, systemd's record of
    /// the machine id -- where the check would otherwise refuse the whole
    /// of it.
    ///
    /// Each place a pattern finds is written over, its length kept so that
    /// what holds it still reads: a pattern of text -- ASCII, or UTF-16LE --
    /// by `0` for each letter and digit, its punctuation and UTF-16's
    /// noughts left as they are (`3c:52:82:0a:bc:de` becomes
    /// `00:00:00:00:00:00`); a pattern of bytes by noughts. Overwriting one
    /// pattern can leave another that overlapped it whole; the passes go on
    /// until none is found, and the check finds nothing in what they leave.
    #[must_use]
    pub fn scrubbed(&self, bytes: &[u8]) -> (Vec<u8>, Vec<Finding>) {
        let mut scrubbed = bytes.to_vec();
        let mut taken = Vec::new();
        while self.found(&scrubbed).is_some() {
            let mut folded = scrubbed.to_ascii_lowercase();
            for pattern in &self.patterns {
                let haystack = if pattern.folded { &folded } else { &scrubbed };
                let places: Vec<usize> = memmem::find_iter(haystack, &pattern.bytes).collect();
                for offset in places {
                    let place = offset..offset + pattern.bytes.len();
                    pattern.written_over(&mut scrubbed[place.clone()]);
                    folded[place.clone()].copy_from_slice(&scrubbed[place].to_ascii_lowercase());
                    taken.push(Finding {
                        kind: pattern.kind,
                        form: pattern.form,
                        offset,
                    });
                }
            }
        }
        (scrubbed, taken)
    }
}

/// What a scrub wrote over, said by kind: how many places each kind was
/// found at -- a place, not an identifier: one identifier is found again
/// wherever a source repeats it, and in each form it is written in --,
/// never a value. None where it wrote over nothing.
#[must_use]
pub fn places_said(taken: &[Finding]) -> Option<String> {
    let counted: Vec<String> = Kind::ALL
        .iter()
        .filter_map(|kind| {
            let count = taken.iter().filter(|finding| finding.kind == *kind).count();
            (count > 0).then(|| format!("{} in {}", kind.word(), places(count)))
        })
        .collect();
    (!counted.is_empty()).then(|| {
        format!(
            "written over where the check found an identifier of the machine, in {}: {}",
            places(taken.len()),
            counted.join(", ")
        )
    })
}

/// `count` places, said as English counts them.
fn places(count: usize) -> String {
    if count == 1 {
        "1 place".to_owned()
    } else {
        format!("{count} places")
    }
}

impl Pattern {
    /// `place`, where the pattern was found, written over: a pattern of
    /// text -- ASCII a byte a character, UTF-16LE two -- each character by
    /// `0` but for ASCII punctuation and spaces, which keep its shape (a
    /// MAC's colons, a UUID's dashes); a pattern of bytes -- whatever its
    /// bytes happen to read as -- or text already all noughts and
    /// punctuation, by noughts.
    fn written_over(&self, place: &mut [u8]) {
        let wide = self.form == Form::Utf16;
        // Text is what is searched without regard to case; a pattern of
        // bytes is searched as it is, whatever its bytes happen to read as.
        let text = self.folded;
        let mut changed = false;
        if self.form == Form::Escaped {
            // The escapes stay, so that the name still reads as a unit's:
            // `\x2d` is the dash between two of the identifier's parts.
            let mut at = 0;
            while at < place.len() {
                if place[at..].starts_with(ESCAPED_DASH.as_bytes()) {
                    at += ESCAPED_DASH.len();
                    continue;
                }
                if place[at].is_ascii_alphanumeric() && place[at] != b'0' {
                    place[at] = b'0';
                    changed = true;
                }
                at += 1;
            }
        } else if text {
            for character in place.chunks_mut(if wide { 2 } else { 1 }) {
                let ascii = character[1..].iter().all(|byte| *byte == 0);
                let left = ascii
                    && (character[0].is_ascii_punctuation()
                        || character[0] == b' '
                        || character[0] == b'0');
                if !left {
                    character[0] = b'0';
                    character[1..].fill(0);
                    changed = true;
                }
            }
        }
        if !changed {
            place.fill(0);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use proptest::prelude::*;

    use super::{
        Check, Finding, Form, Identifier, Kind, PIECE, PIECE_STEP, Pattern, SHORTEST,
        SHORTEST_DIGITS, Unsearchable, Value,
    };

    fn identifier(kind: Kind, value: Value) -> Identifier {
        Identifier::new(kind, value).expect("an identifier")
    }

    fn written(patterns: &[Pattern], form: Form) -> Vec<String> {
        patterns
            .iter()
            .filter(|pattern| pattern.form() == form)
            .map(|pattern| String::from_utf8_lossy(pattern.bytes()).into_owned())
            .collect()
    }

    fn found(identifier: &Identifier, haystack: &[u8]) -> Option<Finding> {
        Check::of(std::slice::from_ref(identifier))
            .expect("searchable")
            .found(haystack)
    }

    #[test]
    fn a_placeholder_blank_text_or_uniform_bytes_identify_nothing() {
        for text in [
            "",
            "   ",
            "Default string",
            " To Be Filled By O.E.M. ",
            "LOCALHOST",
        ] {
            assert_eq!(
                Identifier::new(Kind::DmiSerial, Value::Text(text.to_owned())),
                None,
                "{text:?}"
            );
        }
        assert_eq!(Identifier::new(Kind::Mac, Value::Bytes(vec![0; 6])), None);
        assert_eq!(
            Identifier::new(Kind::Mac, Value::Bytes(vec![0xff; 6])),
            None
        );
        assert_eq!(Identifier::new(Kind::Mac, Value::Bytes(Vec::new())), None);
        assert_eq!(Identifier::new(Kind::BootId, Value::Uuid([0; 16])), None);
        let placeholder = [
            0x03, 0x00, 0x02, 0x00, 0x04, 0x00, 0x05, 0x00, 0x00, 0x06, 0x00, 0x07, 0x00, 0x08,
            0x00, 0x09,
        ];
        assert_eq!(
            Identifier::new(Kind::ProductUuid, Value::Uuid(placeholder)),
            None
        );
        for number in [0, 7, (1 << 24) - 1, 0x0101_0101] {
            assert_eq!(
                Identifier::new(Kind::DisplaySerial, Value::Number(number)),
                None,
                "{number}"
            );
        }
        assert_eq!(
            Identifier::new(Kind::GlobalAddress, Value::Address(Ipv6Addr::UNSPECIFIED)),
            None
        );
        assert_eq!(
            Identifier::new(Kind::EndorsementKey, Value::Key(vec![7; 64])),
            None
        );
        let kept = identifier(Kind::HostName, Value::Text("laptop-7".to_owned()));
        assert_eq!(kept.kind(), Kind::HostName);
        assert_eq!(kept.value(), &Value::Text("laptop-7".to_owned()));
    }

    #[test]
    fn a_text_is_found_in_any_case_and_in_utf_16le() {
        let name = identifier(Kind::UserName, Value::Text(" Adal ".to_owned()));
        assert_eq!(written(&name.patterns(), Form::Text), ["adal"]);
        assert_eq!(
            found(&name, b"Hello, ADAL."),
            Some(Finding {
                kind: Kind::UserName,
                form: Form::Text,
                offset: 7
            })
        );
        assert_eq!(
            found(&name, b"..A\0d\0a\0l\0"),
            Some(Finding {
                kind: Kind::UserName,
                form: Form::Utf16,
                offset: 2
            })
        );
        // Within a word, too: a name is not known to stand alone.
        assert_eq!(found(&name, b"Adalbert").expect("found").offset, 0);
        assert_eq!(found(&name, b"A d a l"), None);
    }

    #[test]
    fn a_mac_is_found_in_every_form_a_program_writes_it() {
        let mac = identifier(
            Kind::Mac,
            Value::Bytes(vec![0x3c, 0x52, 0x82, 0x0a, 0xbc, 0xde]),
        );
        let patterns = mac.patterns();
        assert_eq!(written(&patterns, Form::HexColons), ["3c:52:82:0a:bc:de"]);
        assert_eq!(written(&patterns, Form::HexDashes), ["3c-52-82-0a-bc-de"]);
        assert_eq!(written(&patterns, Form::Hex), ["3c52820abcde"]);
        for (haystack, form) in [
            (&b"link/ether 3C:52:82:0A:BC:DE brd"[..], Form::HexColons),
            (b"MAC=3c-52-82-0a-bc-de", Form::HexDashes),
            (b"serial 3C52820ABCDE.", Form::Hex),
            (b"\x01\x3c\x52\x82\x0a\xbc\xde\x02", Form::Raw),
            (b"\x01\xde\xbc\x0a\x82\x52\x3c\x02", Form::Reversed),
        ] {
            let finding = found(&mac, haystack).expect("found");
            assert_eq!(
                (finding.kind, finding.form),
                (Kind::Mac, form),
                "{haystack:?}"
            );
        }
        let wide: Vec<u8> = "3c:52:82:0a:bc:de"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(found(&mac, &wide).expect("found").form, Form::Utf16);
        // The registry's form: bare hexadecimal in UTF-16LE.
        let registry: Vec<u8> = "3C52820ABCDE"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(found(&mac, &registry).expect("found").form, Form::Utf16);
        assert_eq!(found(&mac, b"3c:52:82:0a:bc:df"), None);
    }

    #[test]
    fn bytes_parted_once_by_a_dash_are_found_as_fat_and_mbr_write_them() {
        // A FAT volume's serial as blkid and fstab write it, and an MBR
        // partition's id: the disk's signature and the partition's number.
        let serial = identifier(
            Kind::FilesystemUuid,
            Value::Bytes(vec![0x7a, 0x3f, 0x12, 0xcd]),
        );
        assert_eq!(
            written(&serial.patterns(), Form::HexParted),
            ["7a-3f12cd", "7a3f-12cd", "7a3f12-cd"]
        );
        let finding = found(&serial, b"UUID=7A3F-12CD /boot/efi vfat").expect("found");
        assert_eq!((finding.form, finding.offset), (Form::HexParted, 5));
        let mbr = identifier(
            Kind::PartitionUuid,
            Value::Bytes(vec![0x9c, 0x1e, 0x2d, 0x3f, 0x01]),
        );
        let finding = found(&mbr, b"root=PARTUUID=9c1e2d3f-01").expect("found");
        assert_eq!((finding.form, finding.offset), (Form::HexParted, 14));
    }

    #[test]
    fn a_uuid_is_found_as_text_and_in_both_byte_orders() {
        let bytes = [
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88,
        ];
        let uuid = identifier(Kind::PartitionUuid, Value::Uuid(bytes));
        let patterns = uuid.patterns();
        assert_eq!(
            written(&patterns, Form::Uuid),
            ["12345678-9abc-def0-1122-334455667788"]
        );
        assert_eq!(
            written(&patterns, Form::Hex),
            ["123456789abcdef01122334455667788"]
        );
        assert_eq!(
            found(&uuid, b"PARTUUID=12345678-9ABC-DEF0-1122-334455667788")
                .expect("found")
                .form,
            Form::Uuid
        );
        let mixed = [
            0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88,
        ];
        assert_eq!(found(&uuid, &mixed).expect("found").form, Form::Guid);
        assert_eq!(found(&uuid, &bytes).expect("found").form, Form::Raw);
    }

    #[test]
    fn a_dashed_form_is_found_as_a_unit_s_name_escapes_it_and_scrubbed_with_its_escapes_kept() {
        let partition = identifier(
            Kind::PartitionUuid,
            Value::Bytes(vec![0x9c, 0x1e, 0x2d, 0x3f, 0x01]),
        );
        assert_eq!(
            written(&partition.patterns(), Form::Escaped),
            [
                "9c1e2d3f\\x2d01",
                "9c1e2d\\x2d3f01",
                "9c1e\\x2d2d3f01",
                "9c\\x2d1e2d3f01",
                "9c\\x2d1e\\x2d2d\\x2d3f\\x2d01",
            ]
        );
        let unit = b"dev-disk-by\\x2dpartuuid-9C1E2D3F\\x2d01.device";
        let check = Check::of(&[partition]).expect("searchable");
        assert_eq!(
            check.found(unit),
            Some(Finding {
                kind: Kind::PartitionUuid,
                form: Form::Escaped,
                offset: 24
            })
        );
        let (scrubbed, taken) = check.scrubbed(unit);
        assert_eq!(
            scrubbed,
            b"dev-disk-by\\x2dpartuuid-00000000\\x2d00.device".to_vec()
        );
        assert_eq!(taken.len(), 1);
        // A UUID's every dash escaped, as a file system's device unit has
        // it; and one already all noughts and escapes is written over by
        // nought bytes, as other text is.
        let uuid = identifier(
            Kind::FilesystemUuid,
            Value::Uuid([
                0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                0x77, 0x88,
            ]),
        );
        assert_eq!(
            written(&uuid.patterns(), Form::Escaped),
            ["12345678\\x2d9abc\\x2ddef0\\x2d1122\\x2d334455667788"]
        );
        let noughts = identifier(Kind::DiskSerial, Value::Text("00-00-00".to_owned()));
        let check = Check::of(&[noughts]).expect("searchable");
        assert_eq!(
            check.scrubbed(b"<00\\x2d00\\x2d00>").0,
            b"<\0\0\0\0\0\0\0\0\0\0\0\0\0\0>".to_vec()
        );
    }

    #[test]
    fn a_number_is_found_by_its_bytes_and_by_digits_long_enough_to_tell_apart() {
        let serial = identifier(Kind::DisplaySerial, Value::Number(0x0102_0304));
        let patterns = serial.patterns();
        assert_eq!(written(&patterns, Form::Decimal), ["16909060"]);
        assert_eq!(written(&patterns, Form::Hex), Vec::<String>::new());
        assert_eq!(
            found(&serial, b"\x04\x03\x02\x01").expect("found").form,
            Form::Raw
        );
        assert_eq!(
            found(&serial, b"\x01\x02\x03\x04").expect("found").form,
            Form::Reversed
        );
        let guid = identifier(
            Kind::FilesystemUuid,
            Value::Number(13_249_744_939_465_382_412),
        );
        let patterns = guid.patterns();
        assert_eq!(written(&patterns, Form::Hex), ["b7e08cd2815d1a0c"]);
        assert_eq!(
            found(&guid, &13_249_744_939_465_382_412_u64.to_le_bytes())
                .expect("found")
                .form,
            Form::Raw
        );
        let least = identifier(Kind::DisplaySerial, Value::Number(1 << 24));
        assert_eq!(
            least
                .patterns()
                .iter()
                .map(|pattern| (pattern.form(), pattern.bytes().len()))
                .collect::<Vec<_>>(),
            [(Form::Decimal, 8), (Form::Raw, 4), (Form::Reversed, 4)]
        );
    }

    #[test]
    fn a_global_address_is_found_and_so_is_its_household_s_prefix() {
        let address: Ipv6Addr = "2a02:8070:a28e:4f00:1c2d:3e4f:5061:7283"
            .parse()
            .expect("an address");
        let global = identifier(Kind::GlobalAddress, Value::Address(address));
        let patterns = global.patterns();
        assert_eq!(
            written(&patterns, Form::Address),
            ["2a02:8070:a28e:4f00:1c2d:3e4f:5061:7283"]
        );
        assert!(
            found(&global, b"inet6 2a02:8070:a28e:4f00::1/64")
                .is_some_and(|finding| finding.form == Form::Prefix)
        );
        assert_eq!(
            found(&global, &address.octets()[..8]).expect("found").form,
            Form::Prefix
        );
    }

    #[test]
    fn any_piece_of_a_key_is_found_and_a_short_key_whole() {
        let modulus: Vec<u8> = (0..=255_u8).collect();
        let key = identifier(Kind::EndorsementKey, Value::Key(modulus.clone()));
        // A piece cut at any place, a piece and a step long.
        for start in [0, 3, 100, 256 - PIECE - PIECE_STEP] {
            let piece = &modulus[start..start + PIECE + PIECE_STEP];
            assert_eq!(
                found(&key, piece).expect("found").form,
                Form::Piece,
                "{start}"
            );
            assert_eq!(
                found(&key, atomos_hexadecimal::encode_upper(piece).as_bytes())
                    .expect("found")
                    .form,
                Form::Hex,
                "{start}"
            );
        }
        let short = identifier(Kind::EndorsementKey, Value::Key(vec![1, 2, 3, 4, 5]));
        assert_eq!(
            found(&short, b"..\x01\x02\x03\x04\x05..")
                .expect("found")
                .form,
            Form::Piece
        );
    }

    #[test]
    fn the_first_place_found_is_said_and_nothing_found_is_none() {
        let identifiers = [
            identifier(Kind::HostName, Value::Text("elitebook".to_owned())),
            identifier(Kind::UserName, Value::Text("adal".to_owned())),
        ];
        let check = Check::of(&identifiers).expect("searchable");
        assert_eq!(check.patterns(), 4);
        assert_eq!(
            check.found(b"adal on elitebook"),
            Some(Finding {
                kind: Kind::UserName,
                form: Form::Text,
                offset: 0
            })
        );
        assert_eq!(check.found(b"nothing of the machine"), None);
    }

    #[test]
    fn a_value_too_short_to_tell_apart_refuses_the_check() {
        let refused = Check::of(&[identifier(Kind::HostName, Value::Text("pc".to_owned()))])
            .expect_err("unsearchable");
        assert_eq!(
            refused,
            Unsearchable {
                kind: Kind::HostName
            }
        );
        assert_eq!(
            refused.to_string(),
            format!(
                "a host name of the machine is written in fewer than {SHORTEST} bytes, too few to be told apart from any other bytes"
            )
        );
    }

    #[test]
    fn every_number_that_identifies_has_enough_decimal_digits_to_be_searched_by() {
        assert_eq!(super::LEAST_NUMBER.to_string().len(), SHORTEST_DIGITS);
    }

    #[test]
    fn every_kind_and_form_has_its_own_words() {
        let mut words: Vec<&str> = super::Kind::ALL.iter().map(|kind| kind.word()).collect();
        words.sort_unstable();
        words.dedup();
        assert_eq!(words.len(), super::Kind::ALL.len());
        let forms = [
            Form::Text,
            Form::Utf16,
            Form::Hex,
            Form::HexColons,
            Form::HexDashes,
            Form::HexParted,
            Form::Uuid,
            Form::Decimal,
            Form::Address,
            Form::Prefix,
            Form::Raw,
            Form::Reversed,
            Form::Guid,
            Form::Piece,
            Form::Escaped,
        ];
        let mut words: Vec<&str> = forms.iter().map(|form| form.word()).collect();
        words.sort_unstable();
        words.dedup();
        assert_eq!(words.len(), forms.len());
        let pattern = identifier(Kind::Ssid, Value::Text("Home".to_owned())).patterns();
        assert_eq!(pattern[0].kind(), Kind::Ssid);
        assert!(pattern[0].is_folded());
    }

    #[test]
    fn what_a_scrub_wrote_over_is_said_by_kind_and_place_never_by_value() {
        let finding = |kind, offset| Finding {
            kind,
            form: Form::Guid,
            offset,
        };
        assert_eq!(super::places_said(&[]), None);
        assert_eq!(
            super::places_said(&[
                finding(Kind::PartitionUuid, 3),
                finding(Kind::Mac, 9),
                finding(Kind::PartitionUuid, 40),
            ])
            .as_deref(),
            Some(
                "written over where the check found an identifier of the machine, in 3 places: MAC address in 1 place, partition UUID in 2 places"
            )
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Wherever a pattern of an identifier is put into other bytes, the
        /// check finds an identifier at or before that place.
        #[test]
        fn an_identifier_put_anywhere_is_found(
            mac in proptest::collection::vec(any::<u8>(), 6),
            before in proptest::collection::vec(any::<u8>(), 0..64),
            after in proptest::collection::vec(any::<u8>(), 0..64),
            choice in any::<prop::sample::Index>(),
        ) {
            let Some(identifier) = Identifier::new(Kind::Mac, Value::Bytes(mac)) else {
                return Ok(());
            };
            let patterns = identifier.patterns();
            let pattern = choice.get(&patterns);
            let mut haystack = before.clone();
            haystack.extend_from_slice(pattern.bytes());
            haystack.extend_from_slice(&after);
            let finding = Check::of(&[identifier]).expect("searchable").found(&haystack);
            prop_assert!(finding.is_some_and(|finding| finding.offset <= before.len()));
        }

        /// Whatever pattern is put among other bytes, what the scrub leaves
        /// is as long, the check finds nothing in it, and the bytes before
        /// the pattern that no pattern reaches are as they were.
        #[test]
        fn a_scrub_leaves_nothing_the_check_finds_and_keeps_the_length(
            mac in proptest::collection::vec(any::<u8>(), 6),
            before in proptest::collection::vec(any::<u8>(), 0..64),
            after in proptest::collection::vec(any::<u8>(), 0..64),
            choice in any::<prop::sample::Index>(),
        ) {
            let Some(identifier) = Identifier::new(Kind::Mac, Value::Bytes(mac)) else {
                return Ok(());
            };
            let patterns = identifier.patterns();
            let pattern = choice.get(&patterns);
            let mut haystack = before.clone();
            haystack.extend_from_slice(pattern.bytes());
            haystack.extend_from_slice(&after);
            let check = Check::of(&[identifier]).expect("searchable");
            let (scrubbed, taken) = check.scrubbed(&haystack);
            prop_assert_eq!(scrubbed.len(), haystack.len());
            prop_assert_eq!(check.found(&scrubbed), None);
            prop_assert!(!taken.is_empty());
            let first = taken.iter().map(|finding| finding.offset).min().unwrap_or(0);
            prop_assert_eq!(&scrubbed[..first], &haystack[..first]);
        }
    }

    #[test]
    fn a_scrub_writes_text_over_by_noughts_and_bytes_by_nought_bytes() {
        let mac = identifier(
            Kind::Mac,
            Value::Bytes(vec![0x3c, 0x52, 0x82, 0x0a, 0xbc, 0xde]),
        );
        let partition = identifier(
            Kind::PartitionUuid,
            Value::Uuid([
                0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x47, 0x89, 0x8a, 0xbc, 0xde, 0xf0, 0x12, 0x34,
                0x56, 0x78,
            ]),
        );
        let check = Check::of(&[mac, partition]).expect("searchable");
        let mut source = b"address 3C:52:82:0A:BC:DE, ".to_vec();
        source.extend(
            "wide 3c52820abcde"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        source.extend(b" hd ");
        source.extend([
            0xd4, 0xc3, 0xb2, 0xa1, 0xf6, 0xe5, 0x89, 0x47, 0x8a, 0xbc, 0xde, 0xf0, 0x12, 0x34,
            0x56, 0x78,
        ]);
        source.extend(b" end");
        let (scrubbed, taken) = check.scrubbed(&source);
        let mut wanted = b"address 00:00:00:00:00:00, ".to_vec();
        wanted.extend(
            "wide 000000000000"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        wanted.extend(b" hd ");
        wanted.extend([0; 16]);
        wanted.extend(b" end");
        assert_eq!(scrubbed, wanted);
        let mut kinds: Vec<(Kind, Form)> = taken
            .iter()
            .map(|finding| (finding.kind, finding.form))
            .collect();
        kinds.sort();
        assert_eq!(
            kinds,
            [
                (Kind::Mac, Form::Utf16),
                (Kind::Mac, Form::HexColons),
                (Kind::PartitionUuid, Form::Guid),
            ]
        );
        assert_eq!(
            check.scrubbed(b"nothing of it"),
            (b"nothing of it".to_vec(), Vec::new())
        );
        // A name of letters beyond ASCII, as UEFI writes it: every
        // character becomes a nought, none of them is left.
        let person = identifier(Kind::UserName, Value::Text("J\u{fc}rgen".to_owned()));
        let check = Check::of(&[person]).expect("searchable");
        let wide: Vec<u8> = "<J\u{fc}rgen>"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let (scrubbed, taken) = check.scrubbed(&wide);
        assert_eq!(
            scrubbed,
            "<000000>"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<u8>>()
        );
        assert_eq!(taken.len(), 1);
        // A MAC whose raw bytes happen to read as printable text, as a
        // boot entry's MAC node holds it: every byte a nought, none of its
        // punctuation-looking bytes kept.
        let printable = identifier(Kind::Mac, Value::Bytes(b"A-B.C:".to_vec()));
        let check = Check::of(&[printable]).expect("searchable");
        assert_eq!(check.scrubbed(b"<A-B.C:>").0, b"<\0\0\0\0\0\0>".to_vec());
        // Text a letter-for-nought scrub would leave as it was -- noughts
        // and punctuation alone -- is written over by nought bytes.
        let noughts = identifier(Kind::DiskSerial, Value::Text("00-00-00".to_owned()));
        let check = Check::of(&[noughts]).expect("searchable");
        assert_eq!(
            check.scrubbed(b"<00-00-00>").0,
            b"<\0\0\0\0\0\0\0\0>".to_vec()
        );
    }
}
