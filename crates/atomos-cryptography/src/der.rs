// SPDX-License-Identifier: Apache-2.0

//! DER (X.690), written and read: the few shapes the structures around a
//! signature or a key are made of -- CMS's `SignedData` ([`crate::cms`]),
//! PKCS #1's RSA public key and an encrypted PKCS #8 key's
//! `EncryptedPrivateKeyInfo` ([`crate::key`]), a certification request
//! around the signature a caller's signer made ([`crate::certificate`]), an
//! ECDSA signature given as its two integers and an RSA public key as
//! PKCS #1 writes it, the fingerprint a signed PCR policy names it by
//! ([`crate::public_key`]). The workspace's one writer of DER: [`tagged`]
//! is public, and `atomos-pki` writes by it the name constraints of every
//! certificate its profiles issue, which [`crate::certificate::issue`]
//! carries as given.
//!
//! A structure, not cryptography: what is signed and how is OpenSSL's
//! (decision 0040), and its binding has no general writer or reader for
//! these -- `atomos-openssl` left OpenSSL's CMS and PKCS #7 out (decision
//! 0261), and decision 0368 says why they stay out. Each value is written
//! bottom-up as bytes -- its tag, its length, its contents -- and what
//! reads them back, in the tests, is OpenSSL and the firmware's own
//! verifier.
//!
//! The reader is DER's alone, never BER's, in every value it reads: a
//! definite length in its fewest bytes, a tag of the low-number form,
//! nothing past a value's end, and a `SET OF` it is asked to read as one in
//! DER's order. A value it hands on whole, unread -- a certificate a
//! `SignedData` carries, say -- it holds to no more than its tag and its
//! length. What it refuses it names with the byte it stands at.

/// A value: its tag, its length in DER's definite form, and its contents.
/// The workspace's one writer of a value: `atomos-pki` writes the name
/// constraints an organisation's authority is held to by it.
#[must_use]
pub fn tagged(tag: u8, contents: &[u8]) -> Vec<u8> {
    const {
        assert!(
            size_of::<usize>() < 0x80,
            "the long form counts a length's bytes in seven bits"
        );
    }
    let length = contents.len();
    let bytes = length.to_be_bytes();
    // The length's bytes from the first that is not zero: X.690's long
    // form, in its fewest bytes (section 10.1).
    let significant = &bytes[bytes.iter().take_while(|byte| **byte == 0).count()..];
    let mut out = Vec::with_capacity(2 + significant.len() + length);
    out.push(tag);
    match u8::try_from(length) {
        Ok(short) if short < 0x80 => out.push(short),
        _ => {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "a usize's bytes number fewer than 0x80, held above when the code is compiled"
            )]
            let count = significant.len() as u8;
            out.push(0x80 | count);
            out.extend_from_slice(significant);
        }
    }
    out.extend_from_slice(contents);
    out
}

/// An unsigned `INTEGER` from its bytes, big-endian, in its fewest bytes
/// (X.690 section 8.3.2): the leading zero bytes it is handed with left
/// out -- a coordinate of a fixed width has them -- then a zero byte in
/// front where the first left has its highest bit set, so that it is not
/// read as negative, and zero itself as one byte.
pub(crate) fn unsigned(bytes: &[u8]) -> Vec<u8> {
    let significant = &bytes[bytes.iter().take_while(|byte| **byte == 0).count()..];
    let mut contents = Vec::with_capacity(significant.len() + 1);
    if significant.first().is_none_or(|first| *first & 0x80 != 0) {
        contents.push(0);
    }
    contents.extend_from_slice(significant);
    tagged(INTEGER, &contents)
}

/// A `SEQUENCE` of values, each already written.
pub(crate) fn sequence(values: &[&[u8]]) -> Vec<u8> {
    tagged(SEQUENCE, &values.concat())
}

/// A `SET OF` values, each already written, in the order DER requires: by
/// their encodings, compared as bytes.
pub(crate) fn set_of(values: &[&[u8]]) -> Vec<u8> {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    tagged(SET, &sorted.concat())
}

/// An object identifier's arcs: the first two apart, as X.690 has every
/// identifier begin with two, and the rest.
#[derive(Debug)]
pub(crate) struct Arcs(pub(crate) u64, pub(crate) u64, pub(crate) &'static [u64]);

/// An `OBJECT IDENTIFIER` from its arcs: the first two as one, every arc in
/// base 128, high bit set on all but each arc's last byte.
pub(crate) fn oid(Arcs(first, second, rest): &Arcs) -> Vec<u8> {
    let mut contents = Vec::new();
    let first = first * 40 + second;
    for arc in std::iter::once(first).chain(rest.iter().copied()) {
        // Seven bits at a time, the lowest first: each the lowest byte of
        // what is left, its top bit cleared.
        let [lowest, ..] = arc.to_le_bytes();
        let mut groups = vec![lowest & 0x7f];
        let mut left = arc >> 7;
        while left > 0 {
            let [lowest, ..] = left.to_le_bytes();
            groups.push(0x80 | (lowest & 0x7f));
            left >>= 7;
        }
        contents.extend(groups.iter().rev());
    }
    tagged(OBJECT_IDENTIFIER, &contents)
}

/// An `INTEGER` of a number not below zero, in its fewest bytes: a
/// structure's version, a cost a key derivation names.
pub(crate) fn integer(value: u64) -> Vec<u8> {
    unsigned(&value.to_be_bytes())
}

/// An `OCTET STRING`.
pub(crate) fn octets(bytes: &[u8]) -> Vec<u8> {
    tagged(OCTET_STRING, bytes)
}

/// `NULL`.
pub(crate) fn null() -> Vec<u8> {
    tagged(NULL, &[])
}

/// A `BIT STRING` of no bits.
pub(crate) fn no_bits() -> Vec<u8> {
    tagged(BIT_STRING, &[0])
}

/// A `BIT STRING` of whole bytes: none of its last byte's bits unused, as a
/// signature's value is written (RFC 2986, 4.2; RFC 5280, 4.1.1.3).
pub(crate) fn bits(bytes: &[u8]) -> Vec<u8> {
    tagged(BIT_STRING, &[&[0], bytes].concat())
}

/// A value wrapped explicitly in the context tag `number`: constructed, with
/// the value whole inside it.
pub(crate) fn explicit(number: u8, value: &[u8]) -> Vec<u8> {
    tagged(CONTEXT | CONSTRUCTED | number, value)
}

/// A value whose own tag is replaced by the context tag `number`, constructed
/// or not as the value was.
pub(crate) fn implicit(number: u8, value: &[u8]) -> Vec<u8> {
    let mut out = value.to_vec();
    if let Some(tag) = out.first_mut() {
        *tag = (*tag & CONSTRUCTED) | CONTEXT | number;
    }
    out
}

/// A `BMPString`'s contents: the text as UTF-16, big-endian.
pub(crate) fn bmp(text: &str) -> Vec<u8> {
    tagged(
        BMP_STRING,
        &text
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect::<Vec<u8>>(),
    )
}

/// `INTEGER`'s tag.
pub(crate) const INTEGER: u8 = 0x02;
/// `BIT STRING`'s tag.
pub(crate) const BIT_STRING: u8 = 0x03;
/// `OCTET STRING`'s tag.
pub(crate) const OCTET_STRING: u8 = 0x04;
/// `NULL`'s tag.
pub(crate) const NULL: u8 = 0x05;
/// `OBJECT IDENTIFIER`'s tag.
pub(crate) const OBJECT_IDENTIFIER: u8 = 0x06;
/// `BMPString`'s tag.
const BMP_STRING: u8 = 0x1e;
/// `SEQUENCE`'s tag, constructed.
pub(crate) const SEQUENCE: u8 = 0x30;
/// `SET` and `SET OF`'s tag, constructed.
pub(crate) const SET: u8 = 0x31;
/// The bit of a tag that says its value is constructed.
pub(crate) const CONSTRUCTED: u8 = 0x20;
/// The bit of a tag that says its class is the context's.
pub(crate) const CONTEXT: u8 = 0x80;

/// The longest length the reader takes, in bytes of its long form: four
/// bytes say up to 4 GiB, more than any structure read here holds.
const LONGEST_LENGTH: usize = 4;

atomos_error::error! {
    /// Why bytes are not the DER expected, and at which byte of what was
    /// read.
    #[error("byte {at}: {why}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Malformed {
        /// The byte, counted from the start of what was read.
        pub at: usize,
        /// What is wrong there.
        pub why: &'static str,
    }
}

/// A value read: its tag, where it stands, its contents and its whole
/// encoding.
#[derive(Debug, Clone, Copy)]
pub struct Value<'a> {
    /// Its tag.
    pub tag: u8,
    /// Where its tag stands, from the start of what was read.
    pub at: usize,
    /// Its contents.
    pub contents: &'a [u8],
    /// Its tag, its length and its contents, as they were written.
    pub whole: &'a [u8],
}

impl<'a> Value<'a> {
    /// Its contents, read as the values they are one after another.
    pub(crate) fn reader(&self) -> Reader<'a> {
        Reader {
            rest: self.contents,
            at: self.at + self.whole.len() - self.contents.len(),
        }
    }

    /// Whether it is the object identifier of `arcs`.
    pub(crate) fn is(&self, arcs: &Arcs) -> bool {
        self.whole == oid(arcs)
    }

    /// A refusal of it, in `why`'s words.
    pub(crate) fn refused(&self, why: &'static str) -> Malformed {
        Malformed { at: self.at, why }
    }

    /// Its value as an `INTEGER` of one byte, not negative and written in
    /// its fewest bytes: a structure's version.
    pub(crate) fn small(&self) -> Result<u8, Malformed> {
        match (self.tag, self.contents) {
            (INTEGER, [value]) if *value < 0x80 => Ok(*value),
            (INTEGER, [0, value]) if *value >= 0x80 => Ok(*value),
            (INTEGER, _) => Err(self.refused(
                "an integer that is negative, longer than a byte or not in its fewest bytes",
            )),
            _ => Err(self.refused("no integer where an integer belongs")),
        }
    }
}

/// What reads values, one after another: the workspace's one reader of
/// DER, which `atomos-pki` reads an organisation's authority's name
/// constraints by too.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    rest: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    /// A reader of `input`, from its first byte.
    #[must_use]
    pub fn new(input: &'a [u8]) -> Self {
        Self { rest: input, at: 0 }
    }

    /// Whether nothing is left to read.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The next value, whatever its tag.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where what follows is no value DER writes.
    pub fn any(&mut self) -> Result<Value<'a>, Malformed> {
        let at = self.at;
        let refused = |offset: usize, why| Malformed {
            at: at + offset,
            why,
        };
        let (&tag, after) = self
            .rest
            .split_first()
            .ok_or(refused(0, "nothing where a value belongs"))?;
        if tag & 0x1f == 0x1f {
            return Err(refused(
                0,
                "a tag number above 30, which nothing read here has",
            ));
        }
        let (&first, after) = after
            .split_first()
            .ok_or(refused(1, "a value cut off before its length"))?;
        let (length, header) = match first {
            0..0x80 => (usize::from(first), 2),
            0x80 => {
                return Err(refused(1, "an indefinite length, which DER does not write"));
            }
            _ => {
                let count = usize::from(first & 0x7f);
                if count > LONGEST_LENGTH {
                    return Err(refused(1, "a length of more than four bytes"));
                }
                let bytes = after
                    .get(..count)
                    .ok_or(refused(2, "a value cut off in its length"))?;
                if bytes.first() == Some(&0) {
                    return Err(refused(
                        2,
                        "a length led by a zero byte, which DER writes shorter",
                    ));
                }
                let length = bytes
                    .iter()
                    .fold(0_usize, |sum, byte| (sum << 8) | usize::from(*byte));
                if length < 0x80 {
                    return Err(refused(
                        1,
                        "a length under 128 written long, which DER writes short",
                    ));
                }
                (length, 2 + count)
            }
        };
        let end = header
            .checked_add(length)
            .filter(|end| *end <= self.rest.len())
            .ok_or(refused(1, "a value longer than what follows it"))?;
        let (whole, rest) = self.rest.split_at(end);
        self.rest = rest;
        self.at += end;
        Ok(Value {
            tag,
            at,
            contents: &whole[header..],
            whole,
        })
    }

    /// The next value, which must have `tag`: `what` is said where it has
    /// another.
    pub(crate) fn take(&mut self, tag: u8, what: &'static str) -> Result<Value<'a>, Malformed> {
        let at = self.at;
        let value = self.any()?;
        if value.tag == tag {
            Ok(value)
        } else {
            Err(Malformed { at, why: what })
        }
    }

    /// The next value where it has `tag`; nothing read where it has
    /// another or nothing is left.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where the value of `tag` is no value DER writes.
    pub fn optional(&mut self, tag: u8) -> Result<Option<Value<'a>>, Malformed> {
        if self.rest.first() == Some(&tag) {
            self.any().map(Some)
        } else {
            Ok(None)
        }
    }

    /// Nothing left: what follows the last value is refused, as `what`.
    pub(crate) fn end(&self, what: &'static str) -> Result<(), Malformed> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Malformed {
                at: self.at,
                why: what,
            })
        }
    }

    /// Every value left, each one checked to come after the one before it
    /// in DER's order of a `SET OF` -- by their encodings, as bytes -- and
    /// none twice.
    pub(crate) fn set_of(&mut self) -> Result<Vec<Value<'a>>, Malformed> {
        let mut values: Vec<Value<'a>> = Vec::new();
        while !self.is_empty() {
            let value = self.any()?;
            if values.last().is_some_and(|last| last.whole >= value.whole) {
                return Err(value.refused(
                    "a set whose values are not in DER's order, or hold one value twice",
                ));
            }
            values.push(value);
        }
        Ok(values)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Arcs, Malformed, Reader, bits, bmp, explicit, implicit, integer, no_bits, null, octets,
        oid, sequence, set_of, tagged, unsigned,
    };

    /// Verifies: REQ-SIGN-198. Technique: partition. Oracle: reference.
    /// OpenSSL's `asn1parse` of the same values.
    #[test]
    fn values_are_written_as_x690_says() {
        // Recorded from OpenSSL's `asn1parse` of the same values.
        assert_eq!(
            oid(&Arcs(1, 2, &[840, 113_549, 1, 7, 2])),
            [
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02
            ]
        );
        assert_eq!(
            oid(&Arcs(2, 16, &[840, 1, 101, 3, 4, 2, 1])),
            [
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01
            ]
        );
        assert_eq!(oid(&Arcs(2, 5, &[29, 30])), [0x06, 0x03, 0x55, 0x1d, 0x1e]);
        // scrypt's (RFC 7914 section 7), an arc of two groups among them.
        assert_eq!(
            oid(&Arcs(1, 3, &[6, 1, 4, 1, 11_591, 4, 11])),
            [
                0x06, 0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x04, 0x0b
            ]
        );
        assert_eq!(integer(1), [0x02, 0x01, 0x01]);
        assert_eq!(integer(200), [0x02, 0x02, 0x00, 0xc8]);
        assert_eq!(null(), [0x05, 0x00]);
        assert_eq!(no_bits(), [0x03, 0x01, 0x00]);
        assert_eq!(bits(&[0xff, 0x01]), [0x03, 0x03, 0x00, 0xff, 0x01]);
        assert_eq!(octets(b"ab"), [0x04, 0x02, b'a', b'b']);
        assert_eq!(bmp("<"), [0x1e, 0x02, 0x00, b'<']);
        assert_eq!(
            sequence(&[&null(), &null()]),
            [0x30, 0x04, 0x05, 0x00, 0x05, 0x00]
        );
        assert_eq!(explicit(0, &null()), [0xa0, 0x02, 0x05, 0x00]);
        assert_eq!(implicit(0, &bmp("<")), [0x80, 0x02, 0x00, b'<']);
        assert_eq!(implicit(0, &set_of(&[&null()])), [0xa0, 0x02, 0x05, 0x00]);
        assert!(implicit(0, &[]).is_empty(), "nothing has no tag to replace");
    }

    /// Verifies: REQ-SIGN-198. Technique: boundary. Oracle: specification.
    /// X.690 section 8.3 (an integer is signed, two's complement).
    #[test]
    fn an_unsigned_integer_whose_first_bit_is_set_or_that_is_zero_is_led_by_a_zero_byte() {
        // DER's INTEGER is signed: a first bit set would read as a negative
        // number.
        for (bytes, written) in [
            (&[][..], &[0x02, 0x01, 0x00][..]),
            (&[0x80], &[0x02, 0x02, 0x00, 0x80]),
            (&[0x7f], &[0x02, 0x01, 0x7f]),
            (&[0x01, 0x00, 0x01], &[0x02, 0x03, 0x01, 0x00, 0x01]),
        ] {
            assert_eq!(unsigned(bytes), written, "{bytes:?}");
        }
    }

    /// Requirement: an integer and a length are written as X.690 says, the
    /// TPM block's vectors kept byte for byte now the crate has one writer
    /// of DER (an ECDSA signature's integers, a PKCS #1 key's). Technique:
    /// boundary values of the length's forms and of an integer's first bit
    /// and leading zeros. Oracle: specification (X.690 sections 8.3 and
    /// 10.1).
    #[test]
    fn integers_handed_with_leading_zeros_and_lengths_are_written_as_x690_says() {
        assert_eq!(unsigned(&[]), [0x02, 0x01, 0x00]);
        assert_eq!(unsigned(&[0, 0, 0]), [0x02, 0x01, 0x00]);
        assert_eq!(unsigned(&[0x7f]), [0x02, 0x01, 0x7f]);
        assert_eq!(unsigned(&[0x80]), [0x02, 0x02, 0x00, 0x80]);
        assert_eq!(unsigned(&[0, 0, 0x01, 0x00]), [0x02, 0x02, 0x01, 0x00]);
        assert_eq!(unsigned(&[0, 0xff, 0x01]), [0x02, 0x03, 0x00, 0xff, 0x01]);
        assert_eq!(
            sequence(&[&unsigned(&[1]), &unsigned(&[0xff])]),
            [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0xff]
        );
        assert_eq!(tagged(0x04, &[0; 127])[..2], [0x04, 0x7f]);
        assert_eq!(tagged(0x04, &[0; 128])[..3], [0x04, 0x81, 0x80]);
        assert_eq!(tagged(0x04, &[0; 255])[..3], [0x04, 0x81, 0xff]);
        assert_eq!(tagged(0x04, &[0; 256])[..4], [0x04, 0x82, 0x01, 0x00]);
        assert_eq!(
            tagged(0x04, &vec![0; 70_000])[..5],
            [0x04, 0x83, 0x01, 0x11, 0x70]
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement: an integer is written in its one shortest form,
        /// whatever leading zeros it is handed with. Technique: property
        /// over its bytes and a run of zeros before them. Oracle: the
        /// value read back from the contents as an unsigned number, and
        /// the rule of X.690 section 8.3.2 that its first nine bits are
        /// never all equal.
        #[test]
        fn an_integer_is_written_shortest_and_read_back_as_its_value(
            zeros in 0..4_usize,
            value in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..70),
        ) {
            let handed: Vec<u8> = std::iter::repeat_n(0, zeros).chain(value.iter().copied()).collect();
            let written = unsigned(&handed);
            proptest::prop_assert_eq!(written[0], 0x02);
            let (length, start) = if written[1] < 0x80 {
                (usize::from(written[1]), 2)
            } else {
                (usize::from(written[2]), 3)
            };
            let content = &written[start..];
            proptest::prop_assert_eq!(content.len(), length);
            proptest::prop_assert!(content[0] & 0x80 == 0, "never negative");
            if content.len() > 1 {
                proptest::prop_assert!(
                    !(content[0] == 0 && content[1] & 0x80 == 0),
                    "no zero byte that is not needed"
                );
            }
            let significant: Vec<u8> = value.iter().copied().skip_while(|byte| *byte == 0).collect();
            let read: Vec<u8> = content.iter().copied().skip_while(|byte| *byte == 0).collect();
            proptest::prop_assert_eq!(read, significant);
        }
    }

    /// Verifies: REQ-SIGN-198. Technique: boundary. Oracle: specification.
    /// X.690 section 8.3 (an integer in its fewest bytes, two's
    /// complement): zero, the edges of a byte and of a sign bit, and the
    /// largest number a u64 holds.
    #[test]
    fn a_number_is_written_as_an_integer_in_its_fewest_bytes() {
        for (value, written) in [
            (0, &[0x02, 0x01, 0x00][..]),
            (8, &[0x02, 0x01, 0x08]),
            (0x7f, &[0x02, 0x01, 0x7f]),
            (0x80, &[0x02, 0x02, 0x00, 0x80]),
            (0x100, &[0x02, 0x02, 0x01, 0x00]),
            (16_384, &[0x02, 0x02, 0x40, 0x00]),
            (
                u64::MAX,
                &[
                    0x02, 0x09, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                ],
            ),
        ] {
            assert_eq!(integer(value), written, "{value}");
        }
    }

    /// Verifies: REQ-SIGN-198. Technique: boundary. Oracle: specification.
    /// X.690 section 10.1 (the definite form, in its fewest bytes): no
    /// contents, the last short length, the first long one, and the first
    /// of two and of three bytes.
    #[test]
    fn a_long_value_says_its_length_in_as_many_bytes_as_it_takes() {
        assert_eq!(tagged(0x04, &[]), [0x04, 0x00]);
        assert_eq!(tagged(0x04, &[0; 127])[..2], [0x04, 0x7f]);
        assert_eq!(tagged(0x04, &[0; 128])[..3], [0x04, 0x81, 0x80]);
        assert_eq!(tagged(0x04, &[0; 255])[..3], [0x04, 0x81, 0xff]);
        assert_eq!(tagged(0x04, &[0; 300])[..4], [0x04, 0x82, 0x01, 0x2c]);
        let long = tagged(0x04, &vec![7; 65_536]);
        assert_eq!(long[..5], [0x04, 0x83, 0x01, 0x00, 0x00]);
        assert_eq!(long.len(), 5 + 65_536);
    }

    /// Verifies: REQ-SIGN-198. Technique: partition. Oracle: specification.
    /// X.690 section 11.6 (a set of in the order of its encodings).
    #[test]
    fn a_set_is_in_the_order_of_its_encodings() {
        let (short, long) = (octets(b"z"), octets(b"aa"));
        assert_eq!(set_of(&[&long, &short]), set_of(&[&short, &long]));
        assert_eq!(set_of(&[&long, &short])[2..5], short[..]);
    }

    /// Verifies: REQ-SIGN-195. Technique: boundary. Oracle: relation.
    /// X.690's definite form, written by the writer above, whose bytes
    /// OpenSSL's `asn1parse` recorded.
    #[test]
    fn what_is_written_reads_back_as_its_tag_its_contents_and_its_place() {
        for length in [0, 1, 127, 128, 255, 256, 65_535, 65_536] {
            let contents = vec![7; length];
            let written = [tagged(0x04, &contents), null()].concat();
            let mut reader = Reader::new(&written);
            let value = reader.take(0x04, "an octet string").expect("a value");
            assert_eq!(
                (value.tag, value.at, value.contents.len()),
                (0x04, 0, length)
            );
            assert_eq!(value.whole, &written[..written.len() - 2]);
            let after = reader.any().expect("null");
            assert_eq!((after.tag, after.at), (0x05, written.len() - 2));
            assert!(reader.is_empty());
            assert_eq!(reader.end("trailing"), Ok(()));
        }
        // A value's own reader counts from where its contents stand.
        let nested = sequence(&[&null(), &integer(3)]);
        let outer = Reader::new(&nested).any().expect("a sequence");
        let mut inner = outer.reader();
        assert_eq!(inner.any().expect("null").at, 2);
        let version = inner.any().expect("an integer");
        assert_eq!((version.at, version.small()), (4, Ok(3)));
        // An identifier is its arcs' and no other's.
        let sha256 = Arcs(2, 16, &[840, 1, 101, 3, 4, 2, 1]);
        let written = oid(&sha256);
        let read = Reader::new(&written).any().expect("an identifier");
        assert!(read.is(&sha256));
        assert!(!read.is(&Arcs(2, 16, &[840, 1, 101, 3, 4, 2, 2])));
    }

    /// Verifies: REQ-SIGN-195. Technique: syntax, partition. Oracle: specification.
    /// X.690 section 10.1 (the definite form, in its fewest bytes) and 8.1.2.4
    /// (the high-number tag form, which no structure read here has).
    #[test]
    fn what_is_not_der_is_refused_with_the_byte_it_stands_at() {
        let long_short = [[0x04, 0x81, 0x05].as_slice(), &[0; 5]].concat();
        let five_bytes = [0x04, 0x85, 1, 0, 0, 0, 0];
        for (input, at, why) in [
            (&[][..], 0, "nothing where a value belongs"),
            (
                &[0x1f, 0x01, 0x00],
                0,
                "a tag number above 30, which nothing read here has",
            ),
            (&[0x04], 1, "a value cut off before its length"),
            (
                &[0x30, 0x80, 0x00, 0x00],
                1,
                "an indefinite length, which DER does not write",
            ),
            (&five_bytes, 1, "a length of more than four bytes"),
            (&[0x04, 0x82, 0x01], 2, "a value cut off in its length"),
            (
                &[0x04, 0x82, 0x00, 0x80],
                2,
                "a length led by a zero byte, which DER writes shorter",
            ),
            (
                &long_short,
                1,
                "a length under 128 written long, which DER writes short",
            ),
            (
                &[0x04, 0x02, 0x00],
                1,
                "a value longer than what follows it",
            ),
        ] {
            assert_eq!(
                Reader::new(input).any().map(|value| value.tag),
                Err(Malformed { at, why }),
                "{input:02x?}"
            );
        }
        let mut reader = Reader::new(&[0x05, 0x00, 0x05, 0x00]);
        assert_eq!(
            reader.take(0x04, "no octet string").map(|value| value.tag),
            Err(Malformed {
                at: 0,
                why: "no octet string"
            })
        );
        assert_eq!(
            reader.end("something after"),
            Err(Malformed {
                at: 2,
                why: "something after"
            })
        );
        assert_eq!(
            Malformed { at: 3, why: "so" }.to_string(),
            "byte 3: so",
            "a refusal says its byte"
        );
    }

    /// Verifies: REQ-SIGN-195. Technique: syntax, boundary. Oracle: specification.
    /// X.690 section 8.3.2 (an integer in its fewest bytes) and 11.6 (a set of
    /// in the order of its encodings).
    #[test]
    fn an_integer_not_in_its_fewest_bytes_and_a_set_out_of_order_are_refused() {
        let unfit = "an integer that is negative, longer than a byte or not in its fewest bytes";
        for (written, read) in [
            (&[0x02, 0x01, 0x00][..], Ok(0)),
            (&[0x02, 0x01, 0x7f], Ok(0x7f)),
            (&[0x02, 0x02, 0x00, 0x80], Ok(0x80)),
            (&[0x02, 0x02, 0x00, 0x7f], Err(unfit)),
            (&[0x02, 0x01, 0x80], Err(unfit)),
            (&[0x02, 0x00], Err(unfit)),
            (
                &[0x04, 0x01, 0x01],
                Err("no integer where an integer belongs"),
            ),
        ] {
            let value = Reader::new(written).any().expect("a value");
            assert_eq!(
                value.small(),
                read.map_err(|why| Malformed { at: 0, why }),
                "{written:02x?}"
            );
        }
        let (first, second) = (octets(b"a"), octets(b"b"));
        let sorted = [first.as_slice(), &second].concat();
        assert_eq!(Reader::new(&sorted).set_of().expect("in order").len(), 2);
        for unordered in [
            [second.as_slice(), &first].concat(),
            [first.as_slice(), &first].concat(),
        ] {
            assert_eq!(
                Reader::new(&unordered).set_of().map(|values| values.len()),
                Err(Malformed {
                    at: 3,
                    why: "a set whose values are not in DER's order, or hold one value twice"
                })
            );
        }
        let mut reader = Reader::new(&[0x05, 0x00]);
        assert!(reader.optional(0x04).expect("read").is_none());
        assert_eq!(
            reader.optional(0x05).expect("read").map(|value| value.at),
            Some(0)
        );
        assert!(reader.optional(0x05).expect("nothing left").is_none());
    }
}
