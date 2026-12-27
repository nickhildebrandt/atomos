// SPDX-License-Identifier: Apache-2.0

//! SSH's wire encoding (RFC 4251, section 5): a `byte`, a `boolean` as a
//! byte, a `uint32` and a `uint64` in network order, a `string` as its length
//! in a `uint32` and then its bytes, and a `name-list` as a string of names
//! between commas. Every structure an administrator's key, a signature and
//! the bytes a signature is made over is written in it, and so are a host
//! certificate and a key revocation list -- the vault's -- and the offer an
//! SSH server opens its key exchange with (RFC 4253, section 7.1), which the
//! test daemon's SSH auditor reads.
//!
//! The one reader and writer of it in atomos: everything is read through a
//! [`Reader`], which says nothing where a field runs past the bytes there
//! are, and never reads past them.

/// `bytes` as a `string`: its length, then itself.
pub fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    // A length past four gibibytes is no key and no signature: every caller
    // hands a few hundred bytes, which a `u32` holds.
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// `number` as a `uint32`, in network order.
pub fn put_u32(out: &mut Vec<u8>, number: u32) {
    out.extend_from_slice(&number.to_be_bytes());
}

/// `number` as a `uint64`, in network order.
pub fn put_u64(out: &mut Vec<u8>, number: u64) {
    out.extend_from_slice(&number.to_be_bytes());
}

/// The longest name a `name-list` may hold (RFC 4251, section 6).
pub const NAME_LENGTH: usize = 64;

/// What is still to be read of a structure in the wire encoding.
#[derive(Debug)]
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

    /// The next `count` bytes, as they are; nothing where fewer are left.
    pub fn bytes(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.rest.split_at_checked(count)?;
        self.rest = rest;
        Some(taken)
    }

    /// The next `byte`.
    pub fn byte(&mut self) -> Option<u8> {
        self.bytes(1)?.first().copied()
    }

    /// The next `boolean`: false where its byte is 0, true where it is any
    /// other, as the RFC has a reader take it.
    pub fn boolean(&mut self) -> Option<bool> {
        Some(self.byte()? != 0)
    }

    /// The next `uint32`.
    pub fn number(&mut self) -> Option<u32> {
        let taken = self.bytes(4)?;
        Some(u32::from_be_bytes(taken.try_into().ok()?))
    }

    /// The next `uint64`.
    pub fn number64(&mut self) -> Option<u64> {
        let taken = self.bytes(8)?;
        Some(u64::from_be_bytes(taken.try_into().ok()?))
    }

    /// The next `string`'s bytes.
    pub fn string(&mut self) -> Option<&'a [u8]> {
        let length = usize::try_from(self.number()?).ok()?;
        self.bytes(length)
    }

    /// The next `name-list`'s names, in their order: none where the string
    /// is empty. Nothing where a name is empty, or is not what RFC 4251
    /// section 6 lets a name be -- printable US-ASCII without a space or a
    /// comma, at most [`NAME_LENGTH`] characters.
    pub fn name_list(&mut self) -> Option<Vec<&'a str>> {
        let list = self.string()?;
        if list.is_empty() {
            return Some(Vec::new());
        }
        list.split(|byte| *byte == b',')
            .map(|name| {
                let lawful = (1..=NAME_LENGTH).contains(&name.len())
                    && name.iter().all(u8::is_ascii_graphic);
                lawful
                    .then_some(name)
                    .and_then(|name| std::str::from_utf8(name).ok())
            })
            .collect()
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
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{NAME_LENGTH, Reader, put_string, put_u32, put_u64};

    /// Verifies: REQ-VAULT-220, REQ-VAULT-229. Technique: partition. Oracle: specification.
    #[test]
    fn a_string_is_its_length_in_network_order_then_its_bytes() {
        let mut out = Vec::new();
        put_string(&mut out, b"ssh-ed25519");
        assert_eq!(&out[..4], &[0, 0, 0, 11]);
        assert_eq!(&out[4..], b"ssh-ed25519");
        let mut reader = Reader::new(&out);
        assert_eq!(reader.string(), Some(&b"ssh-ed25519"[..]));
        assert!(reader.is_done());
    }

    /// Verifies: REQ-VAULT-220, REQ-VAULT-229. Technique: partition, boundary.
    /// Oracle: specification.
    #[test]
    fn numbers_are_written_in_network_order_and_read_back() {
        let mut out = Vec::new();
        put_u32(&mut out, 2);
        put_u64(&mut out, 0x0102_0304_0506_0708);
        assert_eq!(out, [0, 0, 0, 2, 1, 2, 3, 4, 5, 6, 7, 8]);
        let mut reader = Reader::new(&out);
        assert_eq!(reader.number(), Some(2));
        assert_eq!(reader.remaining(), 8);
        assert_eq!(reader.number64(), Some(0x0102_0304_0506_0708));
        assert!(reader.is_done());
        assert_eq!(
            Reader::new(&[0; 7]).number64(),
            None,
            "seven bytes are no uint64"
        );
    }

    /// Verifies: REQ-VAULT-229. Technique: partition. Oracle: specification.
    #[test]
    fn a_structure_cut_short_reads_as_nothing() {
        // A length that says more than is there, and a number of three bytes.
        assert_eq!(Reader::new(&[0, 0, 0, 9, 1, 2]).string(), None);
        assert_eq!(Reader::new(&[0, 0, 1]).number(), None);
        let mut reader = Reader::new(&[0, 0, 0, 1, 7, 8]);
        assert_eq!(reader.string(), Some(&[7][..]));
        assert!(!reader.is_done(), "a byte is left over");
    }

    /// Verifies: REQ-TEST-847. Technique: partition. Oracle: specification.
    #[test]
    fn a_byte_and_a_boolean_are_one_byte_each() {
        let mut reader = Reader::new(&[20, 0, 1, 7]);
        assert_eq!(reader.byte(), Some(20));
        assert_eq!(reader.boolean(), Some(false));
        assert_eq!(reader.boolean(), Some(true));
        assert_eq!(reader.boolean(), Some(true), "any byte but 0 is true");
        assert_eq!(reader.byte(), None);
        assert_eq!(reader.boolean(), None);
    }

    /// Verifies: REQ-TEST-847. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_name_list_is_its_names_between_commas_and_none_where_it_is_empty() {
        let listed = |text: &[u8]| {
            let mut out = Vec::new();
            put_string(&mut out, text);
            out
        };
        let out = listed(b"mlkem768x25519-sha256,ext-info-s");
        let mut reader = Reader::new(&out);
        assert_eq!(
            reader.name_list(),
            Some(vec!["mlkem768x25519-sha256", "ext-info-s"])
        );
        assert!(reader.is_done());
        assert_eq!(Reader::new(&listed(b"")).name_list(), Some(Vec::new()));
        assert_eq!(
            Reader::new(&listed(b"none")).name_list(),
            Some(vec!["none"])
        );
        let longest = "a".repeat(NAME_LENGTH);
        assert_eq!(
            Reader::new(&listed(longest.as_bytes())).name_list(),
            Some(vec![longest.as_str()])
        );
    }

    /// Verifies: REQ-TEST-847. Technique: boundary. Oracle: specification.
    #[test]
    fn a_name_list_with_a_name_the_rfc_does_not_allow_reads_as_nothing() {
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
            let mut out = Vec::new();
            put_string(&mut out, unlawful);
            assert_eq!(
                Reader::new(&out).name_list(),
                None,
                "{}",
                String::from_utf8_lossy(unlawful)
            );
        }
        assert_eq!(
            Reader::new(&[0, 0, 0, 4, b'n']).name_list(),
            None,
            "a list longer than what is there"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TEST-847. Technique: property. Oracle: relation.
        #[test]
        fn names_written_between_commas_are_read_back_in_their_order(
            names in proptest::collection::vec("[!-+\\--~]{1,64}", 0..12),
        ) {
            let mut out = Vec::new();
            put_string(&mut out, names.join(",").as_bytes());
            let mut reader = Reader::new(&out);
            let read = reader.name_list();
            prop_assert_eq!(
                read,
                Some(names.iter().map(String::as_str).collect::<Vec<_>>())
            );
            prop_assert!(reader.is_done());
        }

        /// Verifies: REQ-TEST-847. Technique: property. Oracle: relation.
        #[test]
        fn a_name_list_read_is_the_bytes_it_was_read_from(
            length in 0u8..40,
            tail in proptest::collection::vec(any::<u8>(), 0..48),
        ) {
            let bytes: Vec<u8> = [0, 0, 0, length].into_iter().chain(tail).collect();
            let mut reader = Reader::new(&bytes);
            if let Some(names) = reader.name_list() {
                let mut written = Vec::new();
                put_string(&mut written, names.join(",").as_bytes());
                prop_assert_eq!(&written[..], &bytes[..bytes.len() - reader.remaining()]);
            }
        }
    }
}
