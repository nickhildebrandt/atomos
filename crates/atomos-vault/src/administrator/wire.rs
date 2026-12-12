// SPDX-License-Identifier: Apache-2.0

//! SSH's wire encoding (RFC 4251, section 5): a `uint32` in network order,
//! and a `string` as its length in one and then its bytes. Every structure
//! an administrator's key, a signature and the bytes a signature is made
//! over is written in it.

/// `bytes` as a `string`: its length, then itself.
pub(super) fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    // A length past four gibibytes is no key and no signature: every caller
    // hands a few hundred bytes, which a `u32` holds.
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// What is still to be read of a structure in the wire encoding.
pub(super) struct Reader<'a> {
    /// The bytes not read yet.
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader of `bytes`, from their start.
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    /// The next `count` bytes, as they are; nothing where fewer are left.
    pub(super) fn bytes(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.rest.split_at_checked(count)?;
        self.rest = rest;
        Some(taken)
    }

    /// The next `uint32`.
    pub(super) fn number(&mut self) -> Option<u32> {
        let taken = self.bytes(4)?;
        Some(u32::from_be_bytes(taken.try_into().ok()?))
    }

    /// The next `string`'s bytes.
    pub(super) fn string(&mut self) -> Option<&'a [u8]> {
        let length = usize::try_from(self.number()?).ok()?;
        self.bytes(length)
    }

    /// Whether everything was read: a structure with bytes after its last
    /// field is not the structure it claims to be.
    pub(super) fn is_done(&self) -> bool {
        self.rest.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::{Reader, put_string};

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

    #[test]
    fn a_structure_cut_short_reads_as_nothing() {
        // A length that says more than is there, and a number of three bytes.
        assert_eq!(Reader::new(&[0, 0, 0, 9, 1, 2]).string(), None);
        assert_eq!(Reader::new(&[0, 0, 1]).number(), None);
        let mut reader = Reader::new(&[0, 0, 0, 1, 7, 8]);
        assert_eq!(reader.string(), Some(&[7][..]));
        assert!(!reader.is_done(), "a byte is left over");
    }
}
