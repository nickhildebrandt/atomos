// SPDX-License-Identifier: Apache-2.0

//! DER, written (X.690 §8 and §10): the few structures this crate hands a
//! reader that takes DER alone, where OpenSSL's binding builds no such
//! value itself -- a certificate's name constraints, an ECDSA signature
//! given as its two integers, an RSA public key as PKCS #1 writes it (the
//! fingerprint a signed PCR policy names it by), the structure around a
//! key OpenSSL encrypted. Each value is built bottom-up as its tag, its
//! length in as few bytes as it takes, and its contents: the crate's one
//! writer of it. It writes only: what reads DER is OpenSSL (decision
//! 0040), and the tests hold what is written here to what OpenSSL reads
//! and writes. [`element`] is the workspace's one writer of an element:
//! `atomos-pki` writes the name constraints an organisation's authority is
//! held to by it.

/// `INTEGER`'s tag.
const INTEGER: u8 = 0x02;
/// `SEQUENCE`'s tag, constructed.
const SEQUENCE: u8 = 0x30;

/// One element: `tag`, the length of `content` in its definite form --
/// short below 128, else long, in as few bytes as it takes (X.690 §10.1)
/// -- and `content`.
#[must_use]
pub fn element(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = content.len();
    let mut out = Vec::with_capacity(content.len() + 10);
    out.push(tag);
    match u8::try_from(length) {
        Ok(short) if short < 0x80 => out.push(short),
        _ => {
            let bytes = length.to_be_bytes();
            let significant = &bytes[bytes.iter().take_while(|byte| **byte == 0).count()..];
            // At most eight bytes, so that the count fits below the long
            // form's high bit.
            out.push(0x80 | u8::try_from(significant.len()).unwrap_or(0x7f));
            out.extend_from_slice(significant);
        }
    }
    out.extend_from_slice(content);
    out
}

/// A `SEQUENCE` of `parts`, each already written.
pub(crate) fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    element(SEQUENCE, &parts.concat())
}

/// The non-negative `INTEGER` whose value `big_endian` writes: its
/// leading zero bytes left out, then a zero byte in front where the first
/// left has its highest bit set, so that it is not read as negative; zero
/// is one zero byte (X.690 §8.3.2: the shortest form).
pub(crate) fn unsigned(big_endian: &[u8]) -> Vec<u8> {
    let leading = big_endian.iter().take_while(|byte| **byte == 0).count();
    let significant = &big_endian[leading..];
    let mut content = Vec::with_capacity(significant.len() + 1);
    if significant.first().is_none_or(|first| first & 0x80 != 0) {
        content.push(0);
    }
    content.extend_from_slice(significant);
    element(INTEGER, &content)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{element, sequence, unsigned};

    /// Requirement: each value is written as X.690 says. Technique:
    /// boundary values of the length's forms and of an integer's first
    /// bit. Oracle: specification (X.690 §8.3, §10.1).
    #[test]
    fn values_are_written_as_x690_says() {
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
        assert_eq!(element(0x04, &[0; 127])[..2], [0x04, 0x7f]);
        assert_eq!(element(0x04, &[0; 128])[..3], [0x04, 0x81, 0x80]);
        assert_eq!(element(0x04, &[0; 255])[..3], [0x04, 0x81, 0xff]);
        assert_eq!(element(0x04, &[0; 256])[..4], [0x04, 0x82, 0x01, 0x00]);
        assert_eq!(
            element(0x04, &vec![0; 70_000])[..5],
            [0x04, 0x83, 0x01, 0x11, 0x70]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement: an integer is written in its one shortest form,
        /// whatever leading zeros it is handed with. Technique: property
        /// over its bytes and a run of zeros before them. Oracle: the
        /// value read back from the contents as an unsigned number, and
        /// the rule of X.690 §8.3.2 that its first nine bits are never all
        /// equal.
        #[test]
        fn an_integer_is_written_shortest_and_read_back_as_its_value(
            zeros in 0..4_usize,
            value in proptest::collection::vec(any::<u8>(), 0..70),
        ) {
            let handed: Vec<u8> = std::iter::repeat_n(0, zeros).chain(value.iter().copied()).collect();
            let written = unsigned(&handed);
            prop_assert_eq!(written[0], 0x02);
            let (length, start) = if written[1] < 0x80 {
                (usize::from(written[1]), 2)
            } else {
                (usize::from(written[2]), 3)
            };
            let content = &written[start..];
            prop_assert_eq!(content.len(), length);
            prop_assert!(content[0] & 0x80 == 0, "never negative");
            if content.len() > 1 {
                prop_assert!(
                    !(content[0] == 0 && content[1] & 0x80 == 0),
                    "no zero byte that is not needed"
                );
            }
            let significant: Vec<u8> = value.iter().copied().skip_while(|byte| *byte == 0).collect();
            let read: Vec<u8> = content.iter().copied().skip_while(|byte| *byte == 0).collect();
            prop_assert_eq!(read, significant);
        }
    }
}
