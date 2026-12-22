// SPDX-License-Identifier: Apache-2.0

//! FNV-1a, 64 bits, and a field of it framed by its length: the hash a
//! cache epoch is made of, and the resolved features' inputs.
//!
//! Written here rather than taken from a crate, because what an epoch needs
//! is a number that changes when the bytes do, not a cryptographic one: it
//! goes into a SHA-256 cache key, which is where the strength is.

/// Where the hash starts: FNV-1a's offset basis.
pub const START: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a over some bytes, continuing from `carried`.
#[must_use]
pub fn hash(bytes: &[u8], mut carried: u64) -> u64 {
    for byte in bytes {
        carried ^= u64::from(*byte);
        carried = carried.wrapping_mul(0x0000_0100_0000_01b3);
    }
    carried
}

/// [`hash`] of one field: its length as eight bytes, then its bytes -- so
/// that no field can be written to look like the end of one and the start
/// of the next, and bytes moved across the boundary between two are
/// another number.
#[must_use]
pub fn field(bytes: &[u8], carried: u64) -> u64 {
    hash(bytes, hash(&(bytes.len() as u64).to_le_bytes(), carried))
}

#[cfg(test)]
mod tests {
    use super::{START, field, hash};

    #[test]
    fn the_hash_is_fnv_1a_and_a_field_its_length_first() {
        // Technique: known answer; oracle: FNV-1a's published values for ""
        // and "a", and the framing as specified -- eight bytes of length,
        // least significant first, then the bytes.
        assert_eq!(hash(b"", START), 0xcbf2_9ce4_8422_2325);
        assert_eq!(hash(b"a", START), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(hash(b"b", hash(b"a", START)), hash(b"ab", START));
        assert_eq!(
            field(b"ab", START),
            hash(b"ab", hash(&[2, 0, 0, 0, 0, 0, 0, 0], START))
        );
        assert_ne!(
            field(b"c", field(b"ab", START)),
            field(b"bc", field(b"a", START))
        );
    }
}
