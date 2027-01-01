// SPDX-License-Identifier: Apache-2.0

//! SSH's wire encoding (RFC 4251, section 5), written and read in one place:
//! a `byte`, a `boolean` as a byte, a `uint32` and a `uint64` in network
//! order, a `string` as its length in a `uint32` and then its bytes, an
//! `mpint` as a string of the number's two's complement, a `name-list` as a
//! string of names between commas -- and the public key every key file,
//! signature and certificate of OpenSSH's carries, its blob (RFC 4253,
//! section 6.6): the name of its kind, then the fields that kind defines, an
//! Ed25519 key's its 32 bytes (RFC 8709, section 4).
//!
//! The format's one owner (decision 0074: the key formats have one): every
//! structure atomos writes or reads in it -- an administrator's key and
//! signature (`SSHSIG`), a host certificate, a key revocation list,
//! OpenSSH's private key file, a key an `authorized_keys` line names, the
//! Ed25519 key a stanza is wrapped to ([`crate::age`]), and the offer an SSH
//! server opens its key exchange with (RFC 4253, section 7.1), which the
//! test daemon's SSH auditor reads -- is written by a [`Writer`] and read by
//! a [`Reader`]. A `string`'s length is a `uint32`,
//! so the writer takes its bytes as [`Bounded`]: an array, whose length is
//! known when the code is compiled, or bytes [`Bounded::new`] held to what
//! a `uint32` counts, refusing more by the field's name. A length that does
//! not match what follows it cannot be written.

/// The name of an Ed25519 key, and of its signature (RFC 8709, sections 4
/// and 6), as a `string` carries it.
pub const ED25519: &[u8; 11] = b"ssh-ed25519";

/// [`ED25519`] as text: the first word of an Ed25519 key's line, as a
/// `.pub` file, an `authorized_keys` line and a host key's record write it.
pub const ED25519_TEXT: &str = match std::str::from_utf8(ED25519) {
    Ok(text) => text,
    Err(_) => panic!("the name of a kind of key is ASCII"),
};

/// The name of an RSA key (RFC 4253, section 6.6).
pub const RSA: &[u8; 7] = b"ssh-rsa";

/// How long an Ed25519 key's point is, in bytes (RFC 8032, section 5.1.5).
pub const POINT: usize = 32;

/// The longest name a `name-list` may hold (RFC 4251, section 6).
pub const NAME_LENGTH: usize = 64;

/// The bytes a `string` carries: no more than its `uint32` counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounded<'a> {
    /// The bytes.
    bytes: &'a [u8],
    /// How many they are, as the `string` says it.
    length: u32,
}

impl<'a> Bounded<'a> {
    /// `bytes`, as the field `field` of a structure.
    ///
    /// # Errors
    ///
    /// [`TooLong`], naming `field`, where a `uint32` cannot count them.
    pub fn new(field: &'static str, bytes: &'a [u8]) -> Result<Self, TooLong> {
        Ok(Self {
            bytes,
            length: length(field, bytes.len())?,
        })
    }
}

/// `length`, the length of the field `field`, as the `uint32` a `string`
/// says it in.
fn length(field: &'static str, length: usize) -> Result<u32, TooLong> {
    u32::try_from(length).map_err(|_| TooLong { field, length })
}

impl<'a, const N: usize> From<&'a [u8; N]> for Bounded<'a> {
    /// An array's bytes: how many they are is known when the code is
    /// compiled, and an array a `uint32` cannot count does not compile.
    fn from(bytes: &'a [u8; N]) -> Self {
        const {
            assert!(
                matches!(N.checked_shr(u32::BITS), None | Some(0)),
                "an SSH string holds no more bytes than a uint32 counts"
            );
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "N is held to what a uint32 counts above, when the code is compiled"
        )]
        let length = N as u32;
        Self { bytes, length }
    }
}

atomos_error::error! {
    /// A field longer than a `string` holds, whose length is a `uint32`.
    #[error(
        "the {field} is {length} bytes, more than an SSH string holds ({} bytes)",
        u32::MAX
    )]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TooLong {
        /// The field, as its structure names it.
        pub field: &'static str,
        /// How many bytes it is.
        pub length: usize,
    }
}

/// What a [`Writer`] adds to: bytes of the process's own memory, or a
/// secret's -- `atomos_secret::Buffer`, secret memory the kernel itself does
/// not map (decision 0156, its amendment of 2026-12-27).
pub trait Out {
    /// `bytes` added after what it holds.
    fn add(&mut self, bytes: &[u8]);
}

impl Out for Vec<u8> {
    fn add(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

impl Out for atomos_secret::Buffer {
    fn add(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

/// What writes a structure in the wire encoding, after the bytes it is
/// given.
pub struct Writer<'a> {
    /// The bytes written before, and what is written after them.
    out: &'a mut dyn Out,
}

impl std::fmt::Debug for Writer<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // What it writes may be a key: never shown.
        formatter.write_str("Writer")
    }
}

impl<'a> Writer<'a> {
    /// A writer that adds to `out`: a buffer that holds a key, made as long
    /// as it will be, is written into where it is and never copied.
    pub fn new(out: &'a mut dyn Out) -> Self {
        Self { out }
    }

    /// `value` as a `byte`.
    pub fn byte(&mut self, value: u8) -> &mut Self {
        self.out.add(&[value]);
        self
    }

    /// `bytes` as they are: a `byte[n]` whose `n` the structure fixes, a
    /// magic or a field of a length of its own.
    pub fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.out.add(bytes);
        self
    }

    /// `number` as a `uint32`, in network order.
    pub fn uint32(&mut self, number: u32) -> &mut Self {
        self.out.add(&number.to_be_bytes());
        self
    }

    /// `number` as a `uint64`, in network order.
    pub fn uint64(&mut self, number: u64) -> &mut Self {
        self.out.add(&number.to_be_bytes());
        self
    }

    /// `value` as a `string`: its length, then its bytes.
    pub fn string<'b>(&mut self, value: impl Into<Bounded<'b>>) -> &mut Self {
        let value = value.into();
        self.out.add(&value.length.to_be_bytes());
        self.out.add(value.bytes);
        self
    }
}

atomos_error::error! {
    /// Why a structure in the wire encoding does not read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// A field runs past the end of the bytes that hold it.
        #[error("a field runs past its end")]
        Short,
        /// An `mpint` of a number below zero, which no key's field holds, or
        /// one written with a byte its value does not need (RFC 4251, section
        /// 5).
        #[error("a number is below zero, or written with a byte it does not need")]
        Number,
        /// Bytes after the last field of a key whose fields are read.
        #[error("bytes follow its last field")]
        Trailing,
        /// An Ed25519 key whose point is not 32 bytes.
        #[error("an Ed25519 key is {} bytes, and this is {length}", POINT)]
        Point {
            /// How long its point is.
            length: usize,
        },
        /// A `name-list` with a name RFC 4251 section 6 does not let a name be:
        /// empty, longer than [`NAME_LENGTH`] characters, or with a character
        /// that is no printable US-ASCII or is a space or a comma.
        #[error("a name-list holds a name RFC 4251 does not allow")]
        Name,
    }
}

/// What is still to be read of a structure in the wire encoding. A field
/// that does not read leaves it where it was.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a> {
    /// The bytes not read yet.
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader of `bytes`, from their start.
    #[must_use]
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    /// The next `count` bytes, as they are: a `byte[n]`.
    ///
    /// # Errors
    ///
    /// [`Error::Short`] where fewer are left.
    pub fn bytes(&mut self, count: usize) -> Result<&'a [u8], Error> {
        let (taken, rest) = self.rest.split_at_checked(count).ok_or(Error::Short)?;
        self.rest = rest;
        Ok(taken)
    }

    /// The next `byte`.
    ///
    /// # Errors
    ///
    /// [`Error::Short`] where none is left.
    pub fn byte(&mut self) -> Result<u8, Error> {
        let [byte] = self.array()?;
        Ok(byte)
    }

    /// The next `boolean`: false where its byte is 0, true where it is any
    /// other, as RFC 4251 has a reader take it.
    ///
    /// # Errors
    ///
    /// [`Error::Short`] where no byte is left.
    pub fn boolean(&mut self) -> Result<bool, Error> {
        Ok(self.byte()? != 0)
    }

    /// The next `uint32`.
    ///
    /// # Errors
    ///
    /// [`Error::Short`] where fewer than four bytes are left.
    pub fn uint32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// The next `uint64`.
    ///
    /// # Errors
    ///
    /// [`Error::Short`] where fewer than eight bytes are left.
    pub fn uint64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// The next `string`'s bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Short`] where its length, or as many bytes as it says,
    /// are not left.
    pub fn string(&mut self) -> Result<&'a [u8], Error> {
        let mut ahead = *self;
        let length = usize::try_from(ahead.uint32()?).map_err(|_| Error::Short)?;
        let bytes = ahead.bytes(length)?;
        *self = ahead;
        Ok(bytes)
    }

    /// The next `mpint`, of a number not below zero: its magnitude, the
    /// most significant byte first, without the zero byte a number whose
    /// top bit is set is written after -- nothing for zero.
    ///
    /// # Errors
    ///
    /// [`Error::Short`] as [`Reader::string`]; [`Error::Number`]
    /// for a number below zero, and for one written with a byte its value
    /// does not need -- "unnecessary leading bytes with the value 0 or 255
    /// MUST NOT be included" (RFC 4251, section 5).
    pub fn mpint(&mut self) -> Result<&'a [u8], Error> {
        let mut ahead = *self;
        let written = ahead.string()?;
        let magnitude = match written {
            [first, ..] if first & 0x80 != 0 => return Err(Error::Number),
            [0, rest @ ..] => match rest.first() {
                Some(next) if next & 0x80 != 0 => rest,
                _ => return Err(Error::Number),
            },
            _ => written,
        };
        *self = ahead;
        Ok(magnitude)
    }

    /// The next `name-list`'s names, in their order: none where its string
    /// is empty.
    ///
    /// # Errors
    ///
    /// [`Error::Short`] as [`Reader::string`]; [`Error::Name`] where a
    /// name is empty, or is not what RFC 4251 section 6 lets a name be --
    /// printable US-ASCII without a space or a comma, at most
    /// [`NAME_LENGTH`] characters.
    pub fn name_list(&mut self) -> Result<Vec<&'a str>, Error> {
        let mut ahead = *self;
        let list = ahead.string()?;
        let names = if list.is_empty() {
            Vec::new()
        } else {
            list.split(|byte| *byte == b',')
                .map(|name| {
                    let lawful = (1..=NAME_LENGTH).contains(&name.len())
                        && name.iter().all(u8::is_ascii_graphic);
                    lawful
                        .then_some(name)
                        .and_then(|name| std::str::from_utf8(name).ok())
                        .ok_or(Error::Name)
                })
                .collect::<Result<Vec<_>, Error>>()?
        };
        *self = ahead;
        Ok(names)
    }

    /// How many bytes are still to be read.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Whether everything was read: a structure with bytes after its last
    /// field is not the structure it claims to be.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.rest.is_empty()
    }

    /// The next `N` bytes, as an array.
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (taken, rest) = self.rest.split_first_chunk().ok_or(Error::Short)?;
        self.rest = rest;
        Ok(*taken)
    }
}

/// A public key in the wire encoding, its blob (RFC 4253, section 6.6): the
/// name of its kind, then the fields that kind defines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyBlob<'a> {
    /// `ssh-ed25519` and its point, 32 bytes (RFC 8709, section 4).
    Ed25519([u8; POINT]),
    /// `ssh-rsa`, its public exponent and its modulus (RFC 4253, section
    /// 6.6), each the magnitude [`Reader::mpint`] reads.
    Rsa {
        /// The public exponent.
        exponent: &'a [u8],
        /// The modulus.
        modulus: &'a [u8],
    },
    /// A key of another kind, by its name; its fields are its kind's, and
    /// not read here.
    Other {
        /// The name of its kind.
        kind: &'a [u8],
    },
}

impl<'a> KeyBlob<'a> {
    /// The key `blob` holds.
    ///
    /// # Errors
    ///
    /// [`Error`] where its name or a field of a kind read here is cut
    /// short, an RSA key's number is no `mpint` of one above zero's, an
    /// Ed25519 key's point is not 32 bytes, or bytes follow the last field
    /// of either.
    pub fn read(blob: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(blob);
        let kind = reader.string()?;
        let key = if kind == ED25519 {
            let point = reader.string()?;
            Self::Ed25519(point.try_into().map_err(|_| Error::Point {
                length: point.len(),
            })?)
        } else if kind == RSA {
            let exponent = reader.mpint()?;
            let modulus = reader.mpint()?;
            Self::Rsa { exponent, modulus }
        } else {
            return Ok(Self::Other { kind });
        };
        if reader.is_done() {
            Ok(key)
        } else {
            Err(Error::Trailing)
        }
    }
}

/// The blob of the Ed25519 key whose point is `point` (RFC 8709, section
/// 4): `ssh-ed25519` and the point, each a `string`.
#[must_use]
pub fn ed25519_blob(point: &[u8; POINT]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(4 + ED25519.len() + 4 + POINT);
    Writer::new(&mut blob).string(ED25519).string(point);
    blob
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop, prop_assert, prop_assert_eq, prop_oneof, proptest};
    use proptest::strategy::Strategy;

    use super::{
        Bounded, ED25519, ED25519_TEXT, Error, KeyBlob, NAME_LENGTH, POINT, RSA, Reader, TooLong,
        Writer, ed25519_blob, length,
    };

    /// A value of each of the encoding's types, as a property writes it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Value {
        Byte(u8),
        Bytes(Vec<u8>),
        Uint32(u32),
        Uint64(u64),
        String(Vec<u8>),
    }

    fn value() -> impl Strategy<Value = Value> {
        prop_oneof![
            any::<u8>().prop_map(Value::Byte),
            prop::collection::vec(any::<u8>(), 0..40).prop_map(Value::Bytes),
            any::<u32>().prop_map(Value::Uint32),
            any::<u64>().prop_map(Value::Uint64),
            prop::collection::vec(any::<u8>(), 0..300).prop_map(Value::String),
        ]
    }

    fn hex(digits: &str) -> Vec<u8> {
        atomos_hexadecimal::decode(digits).expect("hexadecimal")
    }

    /// The blob a `.pub` line holds after its kind.
    fn blob_of(line: &str) -> Vec<u8> {
        let encoded = line.split_ascii_whitespace().nth(1).expect("a blob");
        crate::base64::decode(encoded).expect("base64")
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: every value of every type the writer writes reads back
        /// as itself, in its order, and nothing after it. Technique:
        /// property. Oracle: relation (the round trip).
        #[test]
        fn every_value_written_reads_back_as_itself(
            values in prop::collection::vec(value(), 0..12),
        ) {
            let mut out = Vec::new();
            let mut writer = Writer::new(&mut out);
            for value in &values {
                match value {
                    Value::Byte(byte) => writer.byte(*byte),
                    Value::Bytes(bytes) => writer.bytes(bytes),
                    Value::Uint32(number) => writer.uint32(*number),
                    Value::Uint64(number) => writer.uint64(*number),
                    Value::String(bytes) => {
                        writer.string(Bounded::new("value", bytes).expect("short"))
                    }
                };
            }
            let mut reader = Reader::new(&out);
            for value in &values {
                let read = match value {
                    Value::Byte(_) => {
                        Value::Byte(reader.bytes(1).expect("a byte")[0])
                    }
                    Value::Bytes(bytes) => {
                        Value::Bytes(reader.bytes(bytes.len()).expect("bytes").to_vec())
                    }
                    Value::Uint32(_) => Value::Uint32(reader.uint32().expect("a uint32")),
                    Value::Uint64(_) => Value::Uint64(reader.uint64().expect("a uint64")),
                    Value::String(_) => {
                        Value::String(reader.string().expect("a string").to_vec())
                    }
                };
                prop_assert_eq!(&read, value);
            }
            prop_assert_eq!(reader.remaining(), 0);
            prop_assert!(reader.is_done());
        }

        /// Verifies: a number not below zero, written as RFC 4251 writes an
        /// `mpint` -- a zero byte before a top bit that is set, nothing for
        /// zero -- reads as its magnitude. Technique: property. Oracle:
        /// specification (RFC 4251, section 5).
        #[test]
        fn every_mpint_of_a_number_not_below_zero_reads_as_its_magnitude(
            digits in prop::collection::vec(any::<u8>(), 0..70),
        ) {
            let start = digits.iter().position(|digit| *digit != 0).unwrap_or(digits.len());
            let magnitude = &digits[start..];
            let mut written = Vec::new();
            if magnitude.first().is_some_and(|first| first & 0x80 != 0) {
                written.push(0);
            }
            written.extend_from_slice(magnitude);
            let mut out = Vec::new();
            Writer::new(&mut out).string(Bounded::new("number", &written).expect("short"));
            let mut reader = Reader::new(&out);
            prop_assert_eq!(reader.mpint(), Ok(magnitude));
            prop_assert!(reader.is_done());
        }

        /// Verifies: the blob of every Ed25519 point reads as that point.
        /// Technique: property. Oracle: relation (the round trip).
        #[test]
        fn every_ed25519_key_s_blob_reads_as_its_point(point in any::<[u8; POINT]>()) {
            let blob = ed25519_blob(&point);
            prop_assert_eq!(KeyBlob::read(&blob), Ok(KeyBlob::Ed25519(point)));
        }

        /// Verifies: no bytes at all make the readers panic. Technique:
        /// property. Oracle: invariant (an answer, never a panic).
        #[test]
        fn any_bytes_are_read_or_refused(bytes in prop::collection::vec(any::<u8>(), 0..80)) {
            let _ = KeyBlob::read(&bytes);
            let mut reader = Reader::new(&bytes);
            while reader.mpint().is_ok() && !reader.is_done() {}
        }
    }

    /// Verifies: each layout of RFC 4251's types is written as the RFC
    /// writes it. Technique: partition (one value of each type).
    /// Oracle: specification (RFC 4251, section 5).
    #[test]
    fn each_type_is_written_as_rfc_4251_writes_it() {
        let mut out = Vec::new();
        Writer::new(&mut out)
            .byte(2)
            .bytes(b"SSH")
            .uint32(0x29b7_f4aa)
            .uint64(0x0102_0304_0506_0708)
            .string(b"testing")
            .string(b"");
        assert_eq!(
            out,
            hex(concat!(
                "02",
                "535348",
                "29b7f4aa",
                "0102030405060708",
                "00000007",
                "74657374696e67",
                "00000000"
            ))
        );
    }

    /// Verifies: the examples of RFC 4251's `mpint` read as the RFC says,
    /// and the writings it forbids are refused. Technique: partition (zero,
    /// a top bit clear, a top bit set, below zero, an unneeded zero byte).
    /// Oracle: specification (RFC 4251, section 5, its table of examples).
    #[test]
    fn rfc_4251_s_mpint_examples_read_as_it_says() {
        for (written, magnitude) in [
            ("00000000", Ok("")),
            ("00000008 09a378f9b2e332a7", Ok("09a378f9b2e332a7")),
            ("000000020080", Ok("80")),
            ("00000002edcc", Err(Error::Number)),
            ("00000005ff21524111", Err(Error::Number)),
            ("0000000100", Err(Error::Number)),
            ("000000020001", Err(Error::Number)),
            ("0000000200", Err(Error::Short)),
        ] {
            let written = hex(&written.replace(' ', ""));
            let mut reader = Reader::new(&written);
            let read = reader.mpint();
            assert_eq!(
                read,
                magnitude.map(hex).as_deref().map_err(|error| *error),
                "{written:02x?}"
            );
            assert_eq!(read.is_ok(), reader.is_done(), "read whole, or not at all");
        }
    }

    /// Verifies: an Ed25519 key's blob is its name and its point, each a
    /// string, and reads back as the point. Technique: partition. Oracle:
    /// specification (RFC 8709, section 4, over RFC 8032's first test
    /// vector's public key, section 7.1).
    #[test]
    fn an_ed25519_key_s_blob_is_its_name_and_its_point() {
        let point: [u8; POINT] =
            hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .try_into()
                .expect("32 bytes");
        let blob = ed25519_blob(&point);
        assert_eq!(
            blob,
            hex(concat!(
                "0000000b",
                "7373682d65643235353139",
                "00000020",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
            ))
        );
        assert_eq!(KeyBlob::read(&blob), Ok(KeyBlob::Ed25519(point)));
    }

    /// Verifies: keys as OpenSSH writes them -- an Ed25519 key and an RSA
    /// key of 3072 bits, as `ssh-keygen` made them -- read as their kind and
    /// fields, an Ed25519 key written back as the very blob. Technique:
    /// partition (each kind read). Oracle: reference (`ssh-keygen`'s own
    /// files).
    #[test]
    fn keys_openssh_wrote_read_as_their_kind_and_fields() {
        let line =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID6DYPdutFFRzyN7Dd21NItmXusqxONngsVrKPwy3VOk";
        assert_eq!(line.split_ascii_whitespace().next(), Some(ED25519_TEXT));
        let ed25519 = blob_of(line);
        let Ok(KeyBlob::Ed25519(point)) = KeyBlob::read(&ed25519) else {
            panic!("an Ed25519 key");
        };
        assert_eq!(ed25519_blob(&point), ed25519);

        let rsa = blob_of(RSA_3072);
        let Ok(KeyBlob::Rsa { exponent, modulus }) = KeyBlob::read(&rsa) else {
            panic!("an RSA key");
        };
        assert_eq!(exponent, [1, 0, 1], "65537, ssh-keygen's exponent");
        assert_eq!(modulus.len(), 384, "3072 bits");
        assert!(modulus[0] & 0x80 != 0, "its top bit set");

        let mut other = Vec::new();
        Writer::new(&mut other)
            .string(b"sk-ssh-ed25519@openssh.com")
            .string(b"anything");
        assert_eq!(
            KeyBlob::read(&other),
            Ok(KeyBlob::Other {
                kind: b"sk-ssh-ed25519@openssh.com"
            })
        );
    }

    /// Verifies: a blob that is not the key its name says is refused,
    /// saying why. Technique: partition (one blob of each kind of
    /// refusal). Oracle: specification (RFC 4253, section 6.6; RFC 8709,
    /// section 4).
    #[test]
    fn a_blob_that_is_not_the_key_its_name_says_is_refused() {
        let blob = |fields: &[&[u8]], trailing: &[u8]| {
            let mut out = Vec::new();
            let mut writer = Writer::new(&mut out);
            for field in fields {
                writer.string(Bounded::new("field", field).expect("short"));
            }
            writer.bytes(trailing);
            out
        };
        for (blob, refused) in [
            (blob(&[], &[0, 0]), Error::Short),
            (blob(&[ED25519], &[]), Error::Short),
            (blob(&[ED25519, &[7; 31]], &[]), Error::Point { length: 31 }),
            (blob(&[ED25519, &[7; 32]], &[0]), Error::Trailing),
            (blob(&[RSA, &[1, 0, 1]], &[]), Error::Short),
            (blob(&[RSA, &[1, 0, 1], &[0x80]], &[]), Error::Number),
            (blob(&[RSA, &[1, 0, 1], &[0x7f]], &[0]), Error::Trailing),
        ] {
            assert_eq!(KeyBlob::read(&blob), Err(refused), "{blob:02x?}");
        }
        assert_eq!(Error::Short.to_string(), "a field runs past its end");
        assert_eq!(
            Error::Number.to_string(),
            "a number is below zero, or written with a byte it does not need"
        );
        assert_eq!(Error::Trailing.to_string(), "bytes follow its last field");
        assert_eq!(
            Error::Point { length: 31 }.to_string(),
            "an Ed25519 key is 32 bytes, and this is 31"
        );
        assert_eq!(
            Error::Name.to_string(),
            "a name-list holds a name RFC 4251 does not allow"
        );
    }

    /// Verifies: a field cut short is refused, and leaves the reader where
    /// it was. Technique: boundary (one byte too few for each type).
    /// Oracle: specification (RFC 4251, section 5: each type's length).
    #[test]
    fn a_field_cut_short_is_refused_and_leaves_the_reader_where_it_was() {
        let mut reader = Reader::new(&[0, 0, 0, 9, 1, 2]);
        assert_eq!(reader.string(), Err(Error::Short));
        assert_eq!(reader.remaining(), 6, "nothing taken");
        assert_eq!(reader.uint32(), Ok(9));
        assert_eq!(reader.bytes(3), Err(Error::Short));
        assert_eq!(reader.bytes(2), Ok(&[1, 2][..]));
        assert!(reader.is_done());
        assert_eq!(Reader::new(&[0; 3]).uint32(), Err(Error::Short));
        assert_eq!(Reader::new(&[0; 7]).uint64(), Err(Error::Short));
        assert_eq!(Reader::new(&[0, 0, 0, 1]).string(), Err(Error::Short));
    }

    /// Verifies: a field longer than a `uint32` counts is refused, naming
    /// the field, and one as long as it counts is taken as that count.
    /// Technique: boundary (`u32::MAX` bytes, one fewer and one more, over
    /// the length alone: no field of 4 GiB is made). Oracle: specification
    /// (RFC 4251, section 5: a string's length is a `uint32`).
    #[test]
    fn a_field_longer_than_a_uint32_counts_is_refused_by_its_name() {
        let most = usize::try_from(u32::MAX).expect("a 64-bit machine");
        assert_eq!(length("comment", most - 1), Ok(u32::MAX - 1));
        assert_eq!(length("comment", most), Ok(u32::MAX));
        let refused = length("comment", most + 1).expect_err("one byte too many");
        assert_eq!(
            refused,
            TooLong {
                field: "comment",
                length: most + 1
            }
        );
        assert_eq!(
            refused.to_string(),
            "the comment is 4294967296 bytes, more than an SSH string holds (4294967295 bytes)"
        );
        // What a uint32 counts is held as its count, written as an array's.
        let bounded = Bounded::new("comment", b"three").expect("five bytes");
        assert_eq!(bounded, Bounded::from(b"three"));
        let mut out = Vec::new();
        Writer::new(&mut out).string(bounded);
        assert_eq!(out, hex("000000057468726565"));
    }

    /// `text` as a `string`, the form a `name-list` is written in.
    fn listed(text: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        Writer::new(&mut out).string(Bounded::new("name-list", text).expect("short"));
        out
    }

    /// Verifies: REQ-TEST-847. Technique: partition. Oracle: specification
    /// (RFC 4251, section 5: a `byte`, and a `boolean` any byte but 0 makes
    /// true).
    #[test]
    fn a_byte_and_a_boolean_are_one_byte_each() {
        let mut reader = Reader::new(&[20, 0, 1, 7]);
        assert_eq!(reader.byte(), Ok(20));
        assert_eq!(reader.boolean(), Ok(false));
        assert_eq!(reader.boolean(), Ok(true));
        assert_eq!(reader.boolean(), Ok(true), "any byte but 0 is true");
        assert_eq!(reader.byte(), Err(Error::Short));
        assert_eq!(reader.boolean(), Err(Error::Short));
    }

    /// Verifies: REQ-TEST-847. Technique: partition, boundary. Oracle:
    /// specification (RFC 4251, sections 5 and 6).
    #[test]
    fn a_name_list_is_its_names_between_commas_and_none_where_it_is_empty() {
        let out = listed(b"mlkem768x25519-sha256,ext-info-s");
        let mut reader = Reader::new(&out);
        assert_eq!(
            reader.name_list(),
            Ok(vec!["mlkem768x25519-sha256", "ext-info-s"])
        );
        assert!(reader.is_done());
        assert_eq!(Reader::new(&listed(b"")).name_list(), Ok(Vec::new()));
        assert_eq!(Reader::new(&listed(b"none")).name_list(), Ok(vec!["none"]));
        let longest = "a".repeat(NAME_LENGTH);
        assert_eq!(
            Reader::new(&listed(longest.as_bytes())).name_list(),
            Ok(vec![longest.as_str()])
        );
    }

    /// Verifies: REQ-TEST-847. Technique: boundary. Oracle: specification
    /// (RFC 4251, section 6: what a name may be).
    #[test]
    fn a_name_list_with_a_name_the_rfc_does_not_allow_is_refused_and_takes_nothing() {
        let too_long = "a".repeat(NAME_LENGTH + 1);
        for unlawful in [
            &b","[..],
            b"a,,b",
            b"a,",
            b",a",
            b"a b",
            b"a\tb",
            b"caf\xc3\xa9",
            b"a\x7f",
            too_long.as_bytes(),
        ] {
            let out = listed(unlawful);
            let mut reader = Reader::new(&out);
            assert_eq!(
                reader.name_list(),
                Err(Error::Name),
                "{}",
                String::from_utf8_lossy(unlawful)
            );
            assert_eq!(reader.remaining(), out.len(), "nothing taken");
        }
        assert_eq!(
            Reader::new(&[0, 0, 0, 4, b'n']).name_list(),
            Err(Error::Short),
            "a list longer than what is there"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TEST-847. Technique: property. Oracle: relation.
        #[test]
        fn names_written_between_commas_are_read_back_in_their_order(
            names in prop::collection::vec("[!-+\\--~]{1,64}", 0..12),
        ) {
            let out = listed(names.join(",").as_bytes());
            let mut reader = Reader::new(&out);
            prop_assert_eq!(
                reader.name_list(),
                Ok(names.iter().map(String::as_str).collect::<Vec<_>>())
            );
            prop_assert!(reader.is_done());
        }

        /// Verifies: REQ-TEST-847. Technique: property. Oracle: relation.
        #[test]
        fn a_name_list_read_is_the_bytes_it_was_read_from(
            length in 0u8..40,
            tail in prop::collection::vec(any::<u8>(), 0..48),
        ) {
            let bytes: Vec<u8> = [0, 0, 0, length].into_iter().chain(tail).collect();
            let mut reader = Reader::new(&bytes);
            if let Ok(names) = reader.name_list() {
                let written = listed(names.join(",").as_bytes());
                prop_assert_eq!(&written[..], &bytes[..bytes.len() - reader.remaining()]);
            }
        }
    }

    /// An RSA key of 3072 bits, as `ssh-keygen` made it.
    const RSA_3072: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDFHunt468J1JRLcWk/Ue1ZBhMNkOUCyPwYNaWTrAhIKDAtAyXMPLajrdRWiPoFMqNKyo9LIwufCEQU8DKdpButRZCqtrityj9/amW7rzzqfUHN/xl1z05WnVYkWZDZtPiQaHU9swhw76gDhjKuRnbsSpjcm0daOqsSKPcw852gALzDGeCgY2qhuuRO9J6CrwWg69r/hxWgWUwpRjBdrKvxlJTsIYUw3Chkzi9tSi6HxEyUm4r77q4NHYbjt8D6i6QX2wm3RATOs6LQ1yE5iElSZ1GAqiCfb85hpYmZrxOJ0PkYG+Tdnmy3CfBPn6p9+vEThWDy0hnr6yezqmz4Uy3sKFmuUAOZfR4ACJi0pnfQCqoLOBgJ678OM1XPk51lXtQjo10kk6enpS8phhGhydUrZENse3Hd2f10jKjGLNHlPgGOzkE6fohjTQuo6fmA5OMWB32SQElGTe7roV2TcWUCJnJWolIT4wXj2h23iBG4Xv2P4tVLJIWVULW7Kuwgbd8= long@example";
}
