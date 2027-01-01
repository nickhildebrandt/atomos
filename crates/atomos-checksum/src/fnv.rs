// SPDX-License-Identifier: MIT OR Apache-2.0

//! FNV-1a, 64 bits, and a field of it framed by its length: the hash the
//! resolved features name the lock and the manifests they were written
//! from by; and FNV-1a of 128 bits, which the build cache names a root's
//! file by. The workspace's one FNV-1a (roadmap M0.296): a test's
//! directory, a device's mark, a measurement's answer, the seed of the
//! search for unsteady tests and the synthetic project's fingerprint are
//! named by it too, and the DHCP server draws a client's first place in
//! its range by it.
//!
//! Written here rather than taken from a crate, because what that needs is
//! a number that changes when the bytes do, not a cryptographic one: a
//! stale file is said, never trusted. A cache epoch, which keys what is
//! kept and shared, is a SHA-256 (decision 0007; `atomos-epoch`). The
//! offset bases and primes are the specification's (the IETF draft
//! draft-eastlake-fnv, "The FNV Non-Cryptographic Hash Algorithm").

/// Where the hash starts: FNV-1a's offset basis.
pub const START: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV's 64-bit prime, 2^40 + 2^8 + 0xb3.
const PRIME: u64 = 0x0000_0100_0000_01b3;

/// Where the 128-bit hash starts: FNV-1a's offset basis of 128 bits.
pub const START128: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;

/// FNV's 128-bit prime, 2^88 + 2^8 + 0x3b.
const PRIME128: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;

/// FNV-1a over some bytes, continuing from `carried`.
#[must_use]
pub fn hash(bytes: &[u8], mut carried: u64) -> u64 {
    for byte in bytes {
        carried ^= u64::from(*byte);
        carried = carried.wrapping_mul(PRIME);
    }
    carried
}

/// FNV-1a of 128 bits over some bytes, continuing from `carried`.
#[must_use]
pub fn hash128(bytes: &[u8], mut carried: u128) -> u128 {
    for byte in bytes {
        carried ^= u128::from(*byte);
        carried = carried.wrapping_mul(PRIME128);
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
    use super::{START, START128, field, hash, hash128};

    /// FNV-1a of 64 and of 128 bits is the specification's: its offset
    /// bases, and its known answers for the empty string, one character
    /// and a word; and a hash continued is the hash of the bytes joined.
    ///
    /// Verifies: REQ-CI-6091
    /// Technique: known answer, at the boundaries of the input's length
    /// (none, one byte, six).
    /// Oracle: the IETF draft draft-eastlake-fnv's test vectors of FNV-1a
    /// 64 and 128 ("", "a", "foobar").
    #[test]
    fn both_widths_answer_the_specification_s_test_vectors() {
        for (text, sixty_four, one_twenty_eight) in [
            (
                "",
                0xcbf2_9ce4_8422_2325_u64,
                0x6c62_272e_07bb_0142_62b8_2175_6295_c58d_u128,
            ),
            (
                "a",
                0xaf63_dc4c_8601_ec8c,
                0xd228_cb69_6f1a_8caf_7891_2b70_4e4a_8964,
            ),
            (
                "foobar",
                0x8594_4171_f739_67e8,
                0x343e_1662_793c_64bf_6f0d_3597_ba44_6f18,
            ),
        ] {
            assert_eq!(hash(text.as_bytes(), START), sixty_four, "{text:?}");
            assert_eq!(
                hash128(text.as_bytes(), START128),
                one_twenty_eight,
                "{text:?}"
            );
        }
        assert_eq!(
            hash128(b"bar", hash128(b"foo", START128)),
            hash128(b"foobar", START128)
        );
    }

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
