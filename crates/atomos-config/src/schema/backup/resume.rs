// SPDX-License-Identifier: Apache-2.0

//! OpenZFS's resume token, read (decision 0127; replication-review
//! §3.11 catch 7): a copy at another site whose receive was cut short hands
//! the home the token its receive keeps, `resume <token>`, and the home
//! reads it here before it sends anything by it -- what it resumes is then
//! judged by [`atomos_replication::resumption`] against the scope the key
//! forces and what the home lists.

use std::fmt;

use atomos_archive_decoder::{Bounds, PRESET_MEMORY};
use atomos_archive_methods::Zlib;
use atomos_replication::resumption::Resumption;

use super::printable;

/// The longest packed record a resume token is read with, in bytes: a
/// token OpenZFS writes holds ten fields at most, a dataset's name of 255
/// bytes among them, in well under a kilobyte packed.
pub const LONGEST_RESUME_RECORD: usize = 4096;

/// OpenZFS's resume token, as a receive cut short keeps it in the property
/// `receive_resume_token` and `zfs send -t` takes it -- read, so that the
/// sender knows what it is asked to send before it sends anything
/// ([`atomos_replication::resumption`]).
///
/// OpenZFS writes it (`get_receive_resume_token_impl`, read back by
/// libzfs's `zfs_send_resume_token_to_nvlist`) as `1-<checksum>-<length>-
/// <record>`: the version, the first word of the Fletcher-4 checksum of
/// the compressed record and the record's packed length, in hexadecimal,
/// and the record itself, a name-value list packed in the native encoding
/// of the machine that made it and compressed with zlib, two hexadecimal
/// digits a byte. The reader takes exactly that, little-endian -- the
/// order of every machine atomos runs on -- with the fields OpenZFS 2.x
/// writes of an ordinary send: `toname` and `toguid`, which it must hold,
/// `fromguid`, `object`, `offset` and `bytes`, and the flags
/// `largeblockok`, `embedok`, `compressok` and `rawok`. Anything else --
/// a redacted send's snapshots, a saved stream's, a field of a later
/// OpenZFS -- is refused: the send is then begun again from its base,
/// never resumed on a field atomos does not judge. It is written as the
/// very text it was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeToken {
    /// The token, as it was read.
    text: String,
    /// `toname`: the snapshot's full name, `<dataset>@<snapshot>`.
    name: String,
    /// Where in `name` the `@` stands.
    at: usize,
    /// `toguid`.
    to: u64,
    /// `fromguid`, where the stream goes on from a base.
    from: Option<u64>,
    /// `rawok`: the stream was raw.
    raw: bool,
}

atomos_error::error! {
    /// Why a text is no resume token atomos resumes a send by.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unresumable {
        /// Not `<version>-<checksum>-<length>-<record>`, each canonical
        /// lowercase hexadecimal, the record of whole bytes.
        #[error("not `1-<checksum>-<length>-<record>` in lowercase hexadecimal")]
        Shape,
        /// A version OpenZFS does not write.
        #[error("its version is {}, where OpenZFS writes 1", printable(.0))]
        Version(String),
        /// A record longer than [`LONGEST_RESUME_RECORD`], 4096 bytes, or
        /// compressed into more bytes than its length.
        #[error("its record is longer than 4096 bytes, or compressed beyond its length")]
        Length,
        /// The checksum does not hold of the record.
        #[error("its checksum does not hold of its record")]
        Checksum,
        /// The record does not inflate to its length, whole.
        #[error("its record does not inflate to its length")]
        Inflation,
        /// The inflated record is no packed list as OpenZFS packs one.
        #[error("its record is no name-value list as OpenZFS packs one: {0}")]
        Packed(&'static str),
        /// A field the reader does not know.
        #[error("it names the field {}, which atomos does not resume by", printable(.0))]
        Field(String),
        /// A field named twice.
        #[error("it names the field {0} twice")]
        Twice(&'static str),
        /// A field of another kind than OpenZFS writes it.
        #[error("its field {0} is of another kind than OpenZFS writes")]
        Kind(&'static str),
        /// A field it must hold and does not.
        #[error("it names no {0}")]
        Missing(&'static str),
        /// `toname` is no snapshot's name.
        #[error("its toname is no snapshot's name, <dataset>@<snapshot>")]
        Name,
    }
}

/// The fields a resume token may hold, by their names, and the kind of
/// value OpenZFS writes each with.
const RESUME_FIELDS: [(&str, Kind); 10] = [
    ("toname", Kind::Text),
    ("toguid", Kind::Number),
    ("fromguid", Kind::Number),
    ("object", Kind::Number),
    ("offset", Kind::Number),
    ("bytes", Kind::Number),
    ("largeblockok", Kind::Flag),
    ("embedok", Kind::Flag),
    ("compressok", Kind::Flag),
    ("rawok", Kind::Flag),
];

/// A value's kind in a packed list, by the type OpenZFS's `nvpair.h`
/// numbers it with: `DATA_TYPE_BOOLEAN`, a flag that has no value,
/// `DATA_TYPE_UINT64` and `DATA_TYPE_STRING`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `DATA_TYPE_BOOLEAN` (1): no value; it is there or not.
    Flag,
    /// `DATA_TYPE_UINT64` (8): eight bytes.
    Number,
    /// `DATA_TYPE_STRING` (9): bytes ended by a nought.
    Text,
}

impl Kind {
    /// The type number `nvpair.h` gives it.
    const fn number(self) -> u32 {
        match self {
            Kind::Flag => 1,
            Kind::Number => 8,
            Kind::Text => 9,
        }
    }
}

/// A field's value, read.
enum Value<'a> {
    /// A flag.
    Flag,
    /// A number.
    Number(u64),
    /// A text.
    Text(&'a str),
}

impl ResumeToken {
    /// The token `text` is, or why atomos resumes nothing by it.
    ///
    /// # Errors
    ///
    /// [`Unresumable`], the first fault: its shape, its version, its
    /// length, its checksum, its inflation, its packing, its fields.
    pub fn read(text: &str) -> Result<Self, Unresumable> {
        let mut parts = text.splitn(4, '-');
        let (Some(version), Some(checksum), Some(length), Some(record)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Unresumable::Shape);
        };
        let checksum = hexadecimal(checksum).ok_or(Unresumable::Shape)?;
        let length = hexadecimal(length).ok_or(Unresumable::Shape)?;
        let compressed = bytes_of(record).ok_or(Unresumable::Shape)?;
        if version != "1" {
            return Err(Unresumable::Version(version.to_owned()));
        }
        let length = usize::try_from(length)
            .ok()
            .filter(|length| *length <= LONGEST_RESUME_RECORD && compressed.len() <= *length)
            .ok_or(Unresumable::Length)?;
        if fletcher_4_first(&compressed) != checksum {
            return Err(Unresumable::Checksum);
        }
        let packed = inflated(&compressed, length).ok_or(Unresumable::Inflation)?;
        let fields = unpacked(&packed)?;
        let mut name = None;
        let (mut to, mut from, mut raw) = (None, None, false);
        for (field, value) in fields {
            match (field, value) {
                ("toname", Value::Text(text)) => name = Some(text),
                ("toguid", Value::Number(number)) => to = Some(number),
                ("fromguid", Value::Number(number)) => from = Some(number),
                ("rawok", Value::Flag) => raw = true,
                _ => {}
            }
        }
        let name = name.ok_or(Unresumable::Missing("toname"))?;
        let to = to.ok_or(Unresumable::Missing("toguid"))?;
        let at = name
            .find('@')
            .filter(|&at| {
                at > 0
                    && at + 1 < name.len()
                    && name.matches('@').count() == 1
                    && name.len() < 256
                    && name.bytes().all(|byte| byte.is_ascii_graphic())
            })
            .ok_or(Unresumable::Name)?;
        Ok(Self {
            text: text.to_owned(),
            name: name.to_owned(),
            at,
            to,
            from,
            raw,
        })
    }

    /// What the token asks of the sender, as its scope is judged by
    /// ([`atomos_replication::resumption::resumable`]).
    #[must_use]
    pub fn resumption(&self) -> Resumption<'_> {
        let (dataset, snapshot) = self.name.split_at(self.at);
        Resumption {
            dataset,
            snapshot: snapshot.trim_start_matches('@'),
            to: self.to,
            from: self.from,
            raw: self.raw,
        }
    }
}

impl fmt::Display for ResumeToken {
    /// The token, as it was read.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
    }
}

/// A number as OpenZFS's `%llx` writes it: lowercase hexadecimal digits,
/// no leading nought but in `0` itself, sixteen at most.
fn hexadecimal(text: &str) -> Option<u64> {
    let canonical = !text.is_empty()
        && text.len() <= 16
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        && (text == "0" || !text.starts_with('0'));
    if canonical {
        u64::from_str_radix(text, 16).ok()
    } else {
        None
    }
}

/// Bytes as OpenZFS's `%02x` writes them, two lowercase digits each, one
/// byte at least.
fn bytes_of(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || text.len() % 2 != 0 {
        return None;
    }
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    pairs
        .iter()
        .map(|&[high, low]| Some((digit(high)? << 4) | digit(low)?))
        .collect()
}

/// The first word of ZFS's Fletcher-4 checksum of `bytes`, as
/// `fletcher_4_native_varsize` makes it: the sum of its little-endian
/// 32-bit words, modulo 2^64, the bytes after the last whole word not
/// counted.
fn fletcher_4_first(bytes: &[u8]) -> u64 {
    let (words, _) = bytes.as_chunks::<4>();
    words.iter().fold(0, |sum, word| {
        sum.wrapping_add(u64::from(u32::from_le_bytes(*word)))
    })
}

/// `compressed` inflated as zlib (RFC 1950), whole: exactly `length` bytes,
/// every compressed byte read and the stream ended -- by the one bounded
/// decoder, which refuses a stream past `length`, one cut short and bytes
/// after its end.
fn inflated(compressed: &[u8], length: usize) -> Option<Vec<u8>> {
    let bounds = Bounds {
        expanded_bytes: u64::try_from(length).ok()?,
        memory_bytes: PRESET_MEMORY,
    };
    let packed = atomos_archive_decoder::decode(Zlib::default(), compressed, bounds).ok()?;
    (packed.len() == length).then_some(packed)
}

/// A little-endian 32-bit number of `packed` at `at`.
fn word(packed: &[u8], at: usize) -> Option<u32> {
    let bytes = packed.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// `length` rounded up to eight, as `NV_ALIGN` aligns: a length within a
/// record of at most [`LONGEST_RESUME_RECORD`] bytes, which no rounding
/// carries past what a `usize` holds.
const fn aligned(length: usize) -> usize {
    length.next_multiple_of(8)
}

/// The fields of a name-value list packed as OpenZFS's `nvlist_pack` packs
/// one in the native encoding (`nvpair.c`): a header of four bytes --
/// native (0), little-endian (1), two reserved -- then the list's own
/// `nvlist_t` as it lies in memory, 24 bytes (`nvs_native_nvlist`): its
/// version (0), its flags (`NV_UNIQUE_NAME`, 1), its pointer to what it
/// holds in memory, which the packing noughts, and two words `nvlist_init`
/// writes nought; then each pair as its `nvpair_t` lies
/// in memory -- its size, its name's length with the nought, a reserved
/// half-word, its count of values and its type, the name, and from the
/// next eighth byte its value -- and four nought bytes after the last, the
/// end. Each field is one [`RESUME_FIELDS`] names, at most once, of the
/// kind it is written with; nothing follows the end.
fn unpacked(packed: &[u8]) -> Result<Vec<(&'static str, Value<'_>)>, Unresumable> {
    const HEADER: [u8; 4] = [0, 1, 0, 0];
    const PAIR: usize = 16;
    // The header's 4 bytes and the `nvlist_t`'s 24: where the first pair is.
    const PAIRS: usize = 28;
    if packed.get(..4) != Some(&HEADER[..]) {
        return Err(Unresumable::Packed(
            "it is not packed natively, little-endian",
        ));
    }
    let list = word(packed, 4) == Some(0)
        && word(packed, 8) == Some(1)
        && packed
            .get(12..PAIRS)
            .is_some_and(|rest| rest.iter().all(|byte| *byte == 0));
    if !list {
        return Err(Unresumable::Packed(
            "its list is not of version 0 with unique names, nought besides",
        ));
    }
    let mut at = PAIRS;
    let mut fields: Vec<(&'static str, Value<'_>)> = Vec::new();
    loop {
        let size = word(packed, at).ok_or(Unresumable::Packed("it has no end"))?;
        if size == 0 {
            break;
        }
        let pair = usize::try_from(size)
            .ok()
            .and_then(|size| packed.get(at..at.checked_add(size)?))
            .filter(|pair| pair.len() >= PAIR)
            .ok_or(Unresumable::Packed(
                "a pair's size is shorter than its header or past the record",
            ))?;
        let size = pair.len();
        let header = |offset| word(pair, offset).unwrap_or_default();
        // The name's length and the reserved half-word beside it, nought.
        let (named, reserved) = (header(4) & 0xffff, header(4) >> 16);
        let named = usize::try_from(named).unwrap_or_default();
        let (count, kind) = (header(8), header(12));
        if reserved != 0 {
            return Err(Unresumable::Packed(
                "a pair's reserved half-word is not nought",
            ));
        }
        let name = pair
            .get(PAIR..PAIR + named)
            .and_then(|name| name.strip_suffix(&[0]))
            .and_then(|name| std::str::from_utf8(name).ok())
            .filter(|name| !name.is_empty() && !name.contains('\0'))
            .ok_or(Unresumable::Packed(
                "a pair's name is not one text ended by a nought",
            ))?;
        let Some(&(field, expected)) = RESUME_FIELDS.iter().find(|(known, _)| *known == name)
        else {
            return Err(Unresumable::Field(name.to_owned()));
        };
        if fields.iter().any(|(seen, _)| *seen == field) {
            return Err(Unresumable::Twice(field));
        }
        if kind != expected.number() {
            return Err(Unresumable::Kind(field));
        }
        let start = aligned(PAIR + named);
        let value = pair.get(start..).unwrap_or_default();
        let (value, length) = match expected {
            Kind::Flag => (Value::Flag, 0),
            Kind::Number => {
                let bytes = value
                    .get(..8)
                    .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
                    .ok_or(Unresumable::Packed("a number is cut short"))?;
                (Value::Number(u64::from_le_bytes(bytes)), 8)
            }
            Kind::Text => {
                let end = value
                    .iter()
                    .position(|byte| *byte == 0)
                    .ok_or(Unresumable::Packed("a text has no nought to end it"))?;
                let text = value
                    .get(..end)
                    .and_then(|text| std::str::from_utf8(text).ok())
                    .ok_or(Unresumable::Packed("a text is no UTF-8"))?;
                (Value::Text(text), end + 1)
            }
        };
        let counted = u32::from(expected != Kind::Flag);
        if count != counted || start + aligned(length) != size {
            return Err(Unresumable::Packed(
                "a pair's size or count is not what its value takes",
            ));
        }
        fields.push((field, value));
        at += size;
    }
    if at + 4 != packed.len() {
        return Err(Unresumable::Packed("bytes follow its end"));
    }
    Ok(fields)
}

#[cfg(test)]
pub(super) mod tests {
    use atomos_replication::interval;
    use atomos_replication::resumption::{self, Served, Unresumed};
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{LONGEST_RESUME_RECORD, ResumeToken, Unresumable};

    /// What a refusal says, whole.
    fn said(refusal: &impl std::error::Error) -> String {
        atomos_error::said(refusal)
    }

    /// A field of a resume token as a test packs it.
    #[derive(Clone, Copy)]
    pub(crate) enum Field<'a> {
        /// `DATA_TYPE_BOOLEAN`.
        Flag,
        /// `DATA_TYPE_UINT64`.
        Number(u64),
        /// `DATA_TYPE_STRING`.
        Text(&'a str),
        /// A pair of any type, count and value, as no writer of OpenZFS's
        /// makes it.
        Raw(u32, u32, &'a [u8]),
    }

    /// `fields` packed as OpenZFS's `nvlist_pack` packs a list natively on
    /// a little-endian machine (`nvpair.c`, `nvs_native_*`), a pair's
    /// reserved half-word `reserved`.
    fn packed_with(fields: &[(&str, Field<'_>)], reserved: u16) -> Vec<u8> {
        let align = |length: usize| (length + 7) & !7;
        let mut packed = vec![0, 1, 0, 0];
        packed.extend(0_i32.to_le_bytes());
        packed.extend(1_u32.to_le_bytes());
        // `nvl_priv`, noughted by the packing; `nvl_flag` and `nvl_pad`.
        packed.extend([0; 16]);
        for (name, field) in fields {
            let (kind, count, value): (u32, u32, Vec<u8>) = match field {
                Field::Flag => (1, 0, Vec::new()),
                Field::Number(number) => (8, 1, number.to_le_bytes().to_vec()),
                Field::Text(text) => (9, 1, [text.as_bytes(), &[0]].concat()),
                Field::Raw(kind, count, value) => (*kind, *count, value.to_vec()),
            };
            let named = name.len() + 1;
            let size = align(16 + named) + align(value.len());
            let mut pair = Vec::with_capacity(size);
            pair.extend(u32::try_from(size).expect("small").to_le_bytes());
            pair.extend(u16::try_from(named).expect("small").to_le_bytes());
            pair.extend(reserved.to_le_bytes());
            pair.extend(count.to_le_bytes());
            pair.extend(kind.to_le_bytes());
            pair.extend(name.as_bytes());
            pair.push(0);
            pair.resize(align(16 + named), 0);
            pair.extend(&value);
            pair.resize(size, 0);
            packed.extend(pair);
        }
        packed.extend([0; 4]);
        packed
    }

    /// `packed` written as a resume token: compressed with zlib at level 6,
    /// as OpenZFS's `gzip_compress` does, its checksum's first word, its
    /// length and the record in lowercase hexadecimal.
    fn token_of_packed(packed: &[u8]) -> String {
        let compressed =
            atomos_testkit::zfs_answers::resume_record(packed).expect("compressed in memory");
        let checksum = super::fletcher_4_first(&compressed);
        let record = atomos_hexadecimal::encode(&compressed);
        format!("1-{checksum:x}-{:x}-{record}", packed.len())
    }

    /// A token OpenZFS writes of `fields`.
    pub(crate) fn token_of(fields: &[(&str, Field<'_>)]) -> String {
        token_of_packed(&packed_with(fields, 0))
    }

    /// The fields of a raw incremental send of the volume `forgejo` on the
    /// home, cut short, as OpenZFS 2.x writes them: every field the
    /// reader takes.
    pub(crate) fn cut_send() -> Vec<(&'static str, Field<'static>)> {
        vec![
            ("fromguid", Field::Number(41)),
            ("object", Field::Number(129)),
            ("offset", Field::Number(1_048_576)),
            ("bytes", Field::Number(5_242_880)),
            ("toguid", Field::Number(42)),
            (
                "toname",
                Field::Text("data/atomos-volumes/forgejo@atomos-20261222T183500Z"),
            ),
            ("largeblockok", Field::Flag),
            ("embedok", Field::Flag),
            ("compressok", Field::Flag),
            ("rawok", Field::Flag),
        ]
    }

    /// Verifies: REQ-BACKUP-184. Technique: partition. Oracle: OpenZFS's
    /// writing of a token (`get_receive_resume_token_impl`: `%u-%llx-%llx-`,
    /// the Fletcher-4 checksum's first word, zlib, `fnvlist_pack`'s native
    /// encoding), packed here by the tests from `nvpair.c`'s layout -- every
    /// field of an ordinary send, and the two it must hold alone.
    #[test]
    fn a_token_as_openzfs_writes_it_is_read_with_what_it_resumes() {
        let text = token_of(&cut_send());
        let token = ResumeToken::read(&text).expect("a token");
        assert_eq!(token.to_string(), text);
        let asked = token.resumption();
        assert_eq!(asked.dataset, "data/atomos-volumes/forgejo");
        assert_eq!(asked.snapshot, "atomos-20261222T183500Z");
        assert_eq!((asked.to, asked.from, asked.raw), (42, Some(41), true));
        let least = token_of(&[
            (
                "toname",
                Field::Text("data/forgejo@atomos-20261222T183500Z"),
            ),
            ("toguid", Field::Number(42)),
        ]);
        let asked = ResumeToken::read(&least).expect("a token");
        let asked = asked.resumption();
        assert_eq!(
            (asked.dataset, asked.to, asked.from, asked.raw),
            ("data/forgejo", 42, None, false)
        );
    }

    /// Verifies: REQ-BACKUP-184. Technique: partition, boundary, syntax.
    /// Oracle: the token's grammar as OpenZFS writes it and the fields the
    /// reader takes (`ResumeToken`'s documentation): each fault alone,
    /// refused for itself.
    #[test]
    fn a_token_is_refused_for_its_first_fault() {
        let packed = packed_with(&cut_send(), 0);
        let good = token_of_packed(&packed);
        let (head, record) = good.rsplit_once('-').expect("four parts");
        let (head, length) = head.rsplit_once('-').expect("four parts");
        let checksum = head.strip_prefix("1-").expect("version 1");
        let mut flipped = record.to_owned();
        flipped.replace_range(..2, if record.starts_with("00") { "01" } else { "00" });
        let compressed: Vec<u8> = (0..record.len() / 2)
            .map(|at| u8::from_str_radix(&record[at * 2..at * 2 + 2], 16).expect("hexadecimal"))
            .collect();
        // A record whose checksum holds but which inflates to nothing.
        let broken = [0x78_u8, 0x9c, 0xff, 0xff, 0xff, 0xff];
        let broken_record = atomos_hexadecimal::encode(broken);
        let broken_sum = super::fletcher_4_first(&broken);
        let too_long = format!("{:x}", LONGEST_RESUME_RECORD + 1);
        for (text, refusal) in [
            (String::new(), Unresumable::Shape),
            ("1-0-0".to_owned(), Unresumable::Shape),
            (format!("1-{checksum}-{length}-"), Unresumable::Shape),
            (
                format!("1-{checksum}-{length}-{}", &record[1..]),
                Unresumable::Shape,
            ),
            (
                format!("1-{}-{length}-{record}", checksum.to_uppercase() + "A"),
                Unresumable::Shape,
            ),
            (
                format!("1-0{checksum}-{length}-{record}"),
                Unresumable::Shape,
            ),
            (
                format!("1-{checksum}-{length}-{}", record.to_uppercase()),
                Unresumable::Shape,
            ),
            (
                format!("1-{checksum}-{length}-{record}x"),
                Unresumable::Shape,
            ),
            (
                format!("1-10000000000000000-{length}-{record}"),
                Unresumable::Shape,
            ),
            (
                format!("2-{checksum}-{length}-{record}"),
                Unresumable::Version("2".to_owned()),
            ),
            (
                format!("1-{checksum}-{too_long}-{record}"),
                Unresumable::Length,
            ),
            (format!("1-{checksum}-1-{record}"), Unresumable::Length),
            (
                format!("1-{checksum}-{length}-{flipped}"),
                Unresumable::Checksum,
            ),
            (
                format!("1-{broken_sum:x}-{length}-{broken_record}"),
                Unresumable::Inflation,
            ),
            (
                format!("1-{checksum}-{:x}-{record}", packed.len() + 1),
                Unresumable::Inflation,
            ),
        ] {
            assert_eq!(ResumeToken::read(&text), Err(refusal), "{text}");
        }
        // The record read whole: one byte more after the stream is refused.
        let mut longer = compressed.clone();
        longer.push(0);
        let longer_record = atomos_hexadecimal::encode(&longer);
        let longer_sum = super::fletcher_4_first(&longer);
        assert_eq!(
            ResumeToken::read(&format!("1-{longer_sum:x}-{length}-{longer_record}")),
            Err(Unresumable::Inflation)
        );
    }

    /// Verifies: REQ-BACKUP-184. Technique: partition, syntax. Oracle:
    /// `nvpair.c`'s native packing, as OpenZFS's `fnvlist_pack` writes a
    /// token's record, and the fields the reader takes: each fault of the
    /// packed list alone, refused for itself.
    #[test]
    fn a_token_whose_record_is_no_list_openzfs_packs_is_refused() {
        let name = "data/forgejo@atomos-20261222T183500Z";
        let to = ("toguid", Field::Number(42));
        let named = ("toname", Field::Text(name));
        let mut short = packed_with(&[named, to], 0);
        short[28..32].copy_from_slice(&8_u32.to_le_bytes());
        let mut big_endian = packed_with(&[named, to], 0);
        big_endian[1] = 0;
        let mut version = packed_with(&[named, to], 0);
        version[4] = 1;
        let mut trailing = packed_with(&[named, to], 0);
        trailing.extend([0; 8]);
        let mut unended = packed_with(&[named, to], 0);
        unended.truncate(unended.len() - 4);
        let mut overlong = packed_with(&[named, to], 0);
        overlong[28] = 0xff;
        let mut unnamed = packed_with(&[named, to], 0);
        // The nought after the first pair's name, `toname`: the list's 28
        // bytes, the pair's 16, the name's 6.
        unnamed[28 + 16 + 6] = b'x';
        let mut held = packed_with(&[named, to], 0);
        // `nvl_priv`, a pointer the packing noughts.
        held[12] = 1;
        for (packed, refusal) in [
            (
                big_endian,
                Unresumable::Packed("it is not packed natively, little-endian"),
            ),
            (
                version,
                Unresumable::Packed(
                    "its list is not of version 0 with unique names, nought besides",
                ),
            ),
            (
                held,
                Unresumable::Packed(
                    "its list is not of version 0 with unique names, nought besides",
                ),
            ),
            (trailing, Unresumable::Packed("bytes follow its end")),
            (unended, Unresumable::Packed("it has no end")),
            (
                overlong,
                Unresumable::Packed("a pair's size is shorter than its header or past the record"),
            ),
            (
                unnamed,
                Unresumable::Packed("a pair's name is not one text ended by a nought"),
            ),
            (
                short,
                Unresumable::Packed("a pair's size is shorter than its header or past the record"),
            ),
            (
                packed_with(&[named, to], 1),
                Unresumable::Packed("a pair's reserved half-word is not nought"),
            ),
            (
                packed_with(&[named, ("toguid", Field::Raw(8, 1, &[]))], 0),
                Unresumable::Packed("a number is cut short"),
            ),
            (
                packed_with(&[("toname", Field::Raw(9, 1, b"forgejo!")), to], 0),
                Unresumable::Packed("a text has no nought to end it"),
            ),
            (
                packed_with(&[("toname", Field::Raw(9, 1, &[0xff, 0])), to], 0),
                Unresumable::Packed("a text is no UTF-8"),
            ),
            (
                packed_with(
                    &[named, ("toguid", Field::Raw(8, 2, &42_u64.to_le_bytes()))],
                    0,
                ),
                Unresumable::Packed("a pair's size or count is not what its value takes"),
            ),
            (
                packed_with(
                    &[
                        named,
                        (
                            "toguid",
                            Field::Raw(8, 1, &[42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
                        ),
                    ],
                    0,
                ),
                Unresumable::Packed("a pair's size or count is not what its value takes"),
            ),
            (
                packed_with(&[named, to, ("rawok", Field::Raw(1, 1, &[]))], 0),
                Unresumable::Packed("a pair's size or count is not what its value takes"),
            ),
        ] {
            assert_eq!(ResumeToken::read(&token_of_packed(&packed)), Err(refusal));
        }
    }

    /// Verifies: REQ-BACKUP-184. Technique: partition. Oracle: the fields
    /// the reader takes (`ResumeToken`'s documentation): a field it does not
    /// know, one twice, one of another kind, one missing, and a `toname`
    /// that is no snapshot's name, each refused for itself.
    #[test]
    fn a_token_naming_what_atomos_does_not_resume_by_is_refused() {
        let to = ("toguid", Field::Number(42));
        let named = (
            "toname",
            Field::Text("data/forgejo@atomos-20261222T183500Z"),
        );
        for (packed, refusal) in [
            (
                packed_with(
                    &[named, to, ("redact_snaps", Field::Raw(16, 1, &[0; 8]))],
                    0,
                ),
                Unresumable::Field("redact_snaps".to_owned()),
            ),
            (
                packed_with(&[named, to, ("savedok", Field::Flag)], 0),
                Unresumable::Field("savedok".to_owned()),
            ),
            (
                packed_with(&[named, to, to], 0),
                Unresumable::Twice("toguid"),
            ),
            (
                packed_with(&[named, ("toguid", Field::Text("42"))], 0),
                Unresumable::Kind("toguid"),
            ),
            (
                packed_with(&[named, ("rawok", Field::Number(1))], 0),
                Unresumable::Kind("rawok"),
            ),
            (packed_with(&[to], 0), Unresumable::Missing("toname")),
            (packed_with(&[named], 0), Unresumable::Missing("toguid")),
            (
                packed_with(&[("toname", Field::Text("data/forgejo")), to], 0),
                Unresumable::Name,
            ),
            (
                packed_with(&[("toname", Field::Text("@atomos-x")), to], 0),
                Unresumable::Name,
            ),
            (
                packed_with(&[("toname", Field::Text("data/forgejo@")), to], 0),
                Unresumable::Name,
            ),
            (
                packed_with(&[("toname", Field::Text("data@x@y")), to], 0),
                Unresumable::Name,
            ),
            (
                packed_with(&[("toname", Field::Text("data/forgejo@a b")), to], 0),
                Unresumable::Name,
            ),
        ] {
            assert_eq!(ResumeToken::read(&token_of_packed(&packed)), Err(refusal));
        }
    }

    /// Verifies: REQ-BACKUP-184. Technique: boundary. Oracle: the token's
    /// bound, [`LONGEST_RESUME_RECORD`]: a record packed to exactly 4096
    /// bytes passes the bound and is judged on (here refused for its name,
    /// longer than a dataset's), one more is refused for its length.
    #[test]
    fn a_record_of_the_longest_length_is_read_and_one_byte_more_is_not() {
        let long = format!("data/forgejo@{}", "a".repeat(4007 - 13));
        let fields = [
            ("toname", Field::Text(&long)),
            ("toguid", Field::Number(42)),
        ];
        let packed = packed_with(&fields, 0);
        assert_eq!(packed.len(), LONGEST_RESUME_RECORD);
        assert_eq!(
            ResumeToken::read(&token_of_packed(&packed)),
            Err(Unresumable::Name)
        );
        let longer = format!("{long}a");
        let packed = packed_with(
            &[
                ("toname", Field::Text(&longer)),
                ("toguid", Field::Number(42)),
            ],
            0,
        );
        assert_eq!(packed.len(), LONGEST_RESUME_RECORD + 8);
        assert_eq!(
            ResumeToken::read(&token_of_packed(&packed)),
            Err(Unresumable::Length)
        );
    }

    /// Verifies: REQ-BACKUP-184. Technique: partition. Oracle: the
    /// refusals' own words, naming what is wrong.
    #[test]
    fn every_refusal_of_a_token_says_what_is_wrong() {
        for (refusal, words) in [
            (
                Unresumable::Shape,
                "not `1-<checksum>-<length>-<record>` in lowercase hexadecimal",
            ),
            (
                Unresumable::Version("2\n".to_owned()),
                "its version is 2\\n, where OpenZFS writes 1",
            ),
            (
                Unresumable::Length,
                "its record is longer than 4096 bytes, or compressed beyond its length",
            ),
            (
                Unresumable::Checksum,
                "its checksum does not hold of its record",
            ),
            (
                Unresumable::Inflation,
                "its record does not inflate to its length",
            ),
            (
                Unresumable::Packed("it has no end"),
                "its record is no name-value list as OpenZFS packs one: it has no end",
            ),
            (
                Unresumable::Field("redact_snaps".to_owned()),
                "it names the field redact_snaps, which atomos does not resume by",
            ),
            (
                Unresumable::Twice("toguid"),
                "it names the field toguid twice",
            ),
            (
                Unresumable::Kind("rawok"),
                "its field rawok is of another kind than OpenZFS writes",
            ),
            (Unresumable::Missing("toname"), "it names no toname"),
            (
                Unresumable::Name,
                "its toname is no snapshot's name, <dataset>@<snapshot>",
            ),
        ] {
            assert_eq!(said(&refusal), words);
        }
    }

    /// Verifies: REQ-BACKUP-185. Technique: fault-injection, a plaintext
    /// stream's token. Oracle: the roadmap's
    /// claim (M10.40, "a plaintext token") and replication-review §3.11
    /// catch 7 -- a token read whole, of the scope's volume and what the
    /// home lists, is honoured for a copy at another site alone, and the
    /// same token of a stream that was not raw is refused.
    #[test]
    fn a_plaintext_token_is_refused_and_a_raw_one_resumed_only_at_another_site() {
        let served = Served {
            dataset: "data/atomos-volumes/forgejo",
            snapshots: &[
                ("atomos-20261222T183000Z", 41),
                ("atomos-20261222T183500Z", 42),
            ],
            bookmarks: &[],
        };
        let raw = ResumeToken::read(&token_of(&cut_send())).expect("a token");
        assert_eq!(
            resumption::resumable(interval::Scope::OtherSite, &raw.resumption(), &served),
            Ok(())
        );
        assert_eq!(
            resumption::resumable(interval::Scope::Site, &raw.resumption(), &served),
            Err(Unresumed::InSite)
        );
        let plain: Vec<_> = cut_send()
            .into_iter()
            .filter(|(name, _)| *name != "rawok")
            .collect();
        let plain = ResumeToken::read(&token_of(&plain)).expect("a token");
        assert_eq!(
            resumption::resumable(interval::Scope::OtherSite, &plain.resumption(), &served),
            Err(Unresumed::Plain)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BACKUP-184. Technique: property. Oracle: relation
        /// -- whatever OpenZFS writes of a send's fields is read back as
        /// those fields, and the token written as its very text.
        #[test]
        fn every_token_openzfs_writes_reads_back_as_its_fields(
            to in 1..=u64::MAX,
            from in proptest::option::of(1..=u64::MAX),
            position in proptest::option::of((0..=u64::MAX, 0..=u64::MAX, 0..=u64::MAX)),
            dataset in "[a-z][a-z0-9-]{0,30}(/[a-z][a-z0-9_.:-]{0,40}){0,3}",
            snapshot in "[a-z][a-z0-9_.:-]{0,60}",
            flags in proptest::collection::vec(proptest::bool::ANY, 4),
        ) {
            let name = format!("{dataset}@{snapshot}");
            let mut fields = vec![("toguid", Field::Number(to)), ("toname", Field::Text(&name))];
            if let Some(from) = from {
                fields.push(("fromguid", Field::Number(from)));
            }
            if let Some((object, offset, bytes)) = position {
                fields.extend([("object", Field::Number(object)), ("offset", Field::Number(offset)), ("bytes", Field::Number(bytes))]);
            }
            for (flag, set) in ["largeblockok", "embedok", "compressok", "rawok"].into_iter().zip(&flags) {
                if *set {
                    fields.push((flag, Field::Flag));
                }
            }
            let text = token_of(&fields);
            let token = ResumeToken::read(&text);
            prop_assert!(token.is_ok(), "{:?}", token);
            let token = token.map_err(|refused| proptest::test_runner::TestCaseError::fail(said(&refused)))?;
            prop_assert_eq!(token.to_string(), text);
            let asked = token.resumption();
            prop_assert_eq!((asked.dataset, asked.snapshot), (dataset.as_str(), snapshot.as_str()));
            prop_assert_eq!((asked.to, asked.from, asked.raw), (to, from, flags[3]));
        }
    }

    /// A seed of `read_resume_token`: its file, the fields it is written
    /// of, and what its reading gives -- its base and whether it was raw --
    /// or why it is refused.
    type Seed<'a> = (
        &'a str,
        Vec<(&'a str, Field<'a>)>,
        Result<(Option<u64>, bool), Unresumable>,
    );

    /// The fuzz target `read_resume_token`'s seeds: tokens as OpenZFS
    /// writes them, and the same lists for its packed mode, each read as
    /// what it says or refused for what it holds -- each the tests' packing,
    /// held as a golden (`atomos_testkit::golden::held`).
    #[test]
    fn the_resume_token_s_fuzz_seeds_read_as_what_they_say() {
        let corpus = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fuzz/corpus/read_resume_token");
        let name = (
            "toname",
            Field::Text("data/forgejo@atomos-20261222T183500Z"),
        );
        let to = ("toguid", Field::Number(42));
        let seeds: [Seed<'_>; 4] = [
            ("raw-incremental.txt", cut_send(), Ok((Some(41), true))),
            (
                "whole.txt",
                vec![name, to, ("rawok", Field::Flag)],
                Ok((None, true)),
            ),
            (
                "plain.txt",
                vec![name, to, ("fromguid", Field::Number(41))],
                Ok((Some(41), false)),
            ),
            (
                "redacted.txt",
                vec![name, to, ("redact_snaps", Field::Raw(16, 1, &[0; 8]))],
                Err(Unresumable::Field("redact_snaps".to_owned())),
            ),
        ];
        let said = |token: Result<ResumeToken, Unresumable>| {
            token.map(|token| (token.resumption().from, token.resumption().raw))
        };
        for (file, fields, read) in seeds {
            let path = corpus.join(file);
            // The same list as the target's packed mode takes it: `P`, then
            // the record itself.
            let packed_path = corpus.join(format!("packed-{}", file.replace(".txt", ".bin")));
            // Each seed is what the tests' packing writes, held to it as
            // every golden is: compared, or written with `ATOMOS_BLESS=1`.
            atomos_testkit::golden::held(&path, token_of(&fields));
            atomos_testkit::golden::held(
                &packed_path,
                [&b"P"[..], &packed_with(&fields, 0)].concat(),
            );
            let seed = std::fs::read_to_string(&path).expect("a seed");
            assert_eq!(said(ResumeToken::read(&seed)), read, "{file}");
            let packed = std::fs::read(&packed_path).expect("a seed");
            let record = packed.strip_prefix(b"P").expect("the packed mode's mark");
            assert_eq!(
                said(ResumeToken::read(&token_of_packed(record))),
                read,
                "{file}, packed"
            );
        }
    }
}
