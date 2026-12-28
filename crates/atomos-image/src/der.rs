// SPDX-License-Identifier: Apache-2.0

//! DER, written: the few shapes a PKCS #7 `SignedData` of a signed boot
//! file is made of (X.690), for [`crate::signed_data`] -- Authenticode's in
//! a UKI's certificate table, and the detached one the kernel reads after a
//! module.
//!
//! A structure, not cryptography: what is signed and how is OpenSSL's
//! (decision 0040), and OpenSSL's Rust bindings have no general writer for
//! these. Each value is built bottom-up as bytes -- its tag, its length, its
//! contents -- and what reads them back, in the tests, is OpenSSL and the
//! firmware's own verifier. It writes only: a signature is believed by
//! being written again here and compared byte for byte, never by a reader
//! of DER ([`crate::signed_data::Vouching`]).

/// A value: its tag, its length in DER's definite form, and its contents.
pub(crate) fn tagged(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = contents.len();
    if length < 0x80 {
        out.push(u8::try_from(length).unwrap_or(0));
    } else {
        let bytes: Vec<u8> = length
            .to_be_bytes()
            .into_iter()
            .skip_while(|byte| *byte == 0)
            .collect();
        out.push(0x80 | u8::try_from(bytes.len()).unwrap_or(0));
        out.extend(bytes);
    }
    out.extend_from_slice(contents);
    out
}

/// A `SEQUENCE` of values, each already written.
pub(crate) fn sequence(values: &[&[u8]]) -> Vec<u8> {
    tagged(0x30, &values.concat())
}

/// A `SET OF` values, each already written, in the order DER requires: by
/// their encodings, compared as bytes.
pub(crate) fn set_of(values: &[&[u8]]) -> Vec<u8> {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    tagged(0x31, &sorted.concat())
}

/// An object identifier's arcs: the first two apart, as X.690 has every
/// identifier begin with two, and the rest -- a record.
pub(crate) struct Arcs(pub(crate) u64, pub(crate) u64, pub(crate) &'static [u64]);

/// An `OBJECT IDENTIFIER` from its arcs: the first two as one, every arc in
/// base 128, high bit set on all but each arc's last byte.
pub(crate) fn oid(Arcs(first, second, rest): &Arcs) -> Vec<u8> {
    let mut contents = Vec::new();
    let first = first * 40 + second;
    for arc in std::iter::once(first).chain(rest.iter().copied()) {
        let mut groups = vec![u8::try_from(arc & 0x7f).unwrap_or(0)];
        let mut left = arc >> 7;
        while left > 0 {
            groups.push(0x80 | u8::try_from(left & 0x7f).unwrap_or(0));
            left >>= 7;
        }
        contents.extend(groups.iter().rev());
    }
    tagged(0x06, &contents)
}

/// An `INTEGER` too small to need more than its one byte, and not negative.
pub(crate) fn small(value: u8) -> Vec<u8> {
    if value >= 0x80 {
        tagged(0x02, &[0, value])
    } else {
        tagged(0x02, &[value])
    }
}

/// An `OCTET STRING`.
pub(crate) fn octets(bytes: &[u8]) -> Vec<u8> {
    tagged(0x04, bytes)
}

/// `NULL`.
pub(crate) fn null() -> Vec<u8> {
    tagged(0x05, &[])
}

/// A `BIT STRING` of no bits.
pub(crate) fn no_bits() -> Vec<u8> {
    tagged(0x03, &[0])
}

/// A value wrapped explicitly in the context tag `number`: constructed, with
/// the value whole inside it.
pub(crate) fn explicit(number: u8, value: &[u8]) -> Vec<u8> {
    tagged(0xa0 | number, value)
}

/// A value whose own tag is replaced by the context tag `number`, constructed
/// or not as the value was.
pub(crate) fn implicit(number: u8, value: &[u8]) -> Vec<u8> {
    let mut out = value.to_vec();
    if let Some(tag) = out.first_mut() {
        *tag = (*tag & 0x20) | 0x80 | number;
    }
    out
}

/// A `BMPString`'s contents: the text as UTF-16, big-endian.
pub(crate) fn bmp(text: &str) -> Vec<u8> {
    tagged(
        0x1e,
        &text
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect::<Vec<u8>>(),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        Arcs, bmp, explicit, implicit, no_bits, null, octets, oid, sequence, set_of, small, tagged,
    };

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
        assert_eq!(small(1), [0x02, 0x01, 0x01]);
        assert_eq!(small(200), [0x02, 0x02, 0x00, 0xc8]);
        assert_eq!(null(), [0x05, 0x00]);
        assert_eq!(no_bits(), [0x03, 0x01, 0x00]);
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

    #[test]
    fn a_long_value_says_its_length_in_as_many_bytes_as_it_takes() {
        assert_eq!(tagged(0x04, &[0; 127])[..2], [0x04, 0x7f]);
        assert_eq!(tagged(0x04, &[0; 128])[..3], [0x04, 0x81, 0x80]);
        assert_eq!(tagged(0x04, &[0; 300])[..4], [0x04, 0x82, 0x01, 0x2c]);
    }

    #[test]
    fn a_set_is_in_the_order_of_its_encodings() {
        let (short, long) = (octets(b"z"), octets(b"aa"));
        assert_eq!(set_of(&[&long, &short]), set_of(&[&short, &long]));
        assert_eq!(set_of(&[&long, &short])[2..5], short[..]);
    }
}
