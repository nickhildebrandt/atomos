// SPDX-License-Identifier: Apache-2.0

//! The Merkle tree's hashes, as RFC 9162 section 2.1.1 defines them and
//! C2SP's tlog-tiles fixes them to SHA-256: a leaf hashed behind the byte
//! `0x00`, an interior node behind `0x01`, so that no leaf can pass for a
//! node (the second-preimage defence of RFC 9162 section 2.1.1).

use atomos_cryptography::digest::SHA256;

/// A hash of the tree: a leaf's, a node's or a root's.
pub type Hash = [u8; SHA256];

/// How long a hash is, in bytes.
pub const SIZE: usize = SHA256;

/// The root of the empty tree: the SHA-256 of nothing (RFC 9162 section
/// 2.1.1, `MTH({}) = HASH()`).
pub const EMPTY: Hash = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// The hash of the leaf `entry`: `SHA-256(0x00 || entry)`.
#[must_use]
pub fn leaf(entry: &[u8]) -> Hash {
    let mut digest = atomos_cryptography::digest::Hashing::standard(
        atomos_cryptography::digest::Standard::MerkleTreeHash,
    );
    digest.update(&[0x00]);
    digest.update(entry);
    digest.finish()
}

/// The hash of the node over `left` and `right`:
/// `SHA-256(0x01 || left || right)`.
#[must_use]
pub fn node(left: &Hash, right: &Hash) -> Hash {
    let mut digest = atomos_cryptography::digest::Hashing::standard(
        atomos_cryptography::digest::Standard::MerkleTreeHash,
    );
    digest.update(&[0x01]);
    digest.update(left);
    digest.update(right);
    digest.finish()
}

#[cfg(test)]
mod tests {
    use super::{EMPTY, leaf, node};

    #[test]
    fn the_empty_tree_s_root_is_the_digest_of_nothing() {
        assert_eq!(
            EMPTY,
            atomos_cryptography::digest::standard(
                atomos_cryptography::digest::Standard::MerkleTreeHash,
                b""
            )
        );
    }

    #[test]
    fn a_leaf_and_a_node_are_hashed_behind_their_own_byte() {
        // RFC 6962's reference leaves, as transparency-dev/merkle's
        // testonly/constants.go holds them; RFC 9162 hashes them alike.
        assert_eq!(
            hex::encode(leaf(b"")),
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
        );
        assert_eq!(
            hex::encode(leaf(&[0x00])),
            "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"
        );
        assert_eq!(
            hex::encode(node(&leaf(b""), &leaf(&[0x00]))),
            "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125"
        );
        // A node is no leaf over the same bytes.
        let mut joined = leaf(b"").to_vec();
        joined.extend_from_slice(&leaf(&[0x00]));
        assert_ne!(leaf(&joined), node(&leaf(b""), &leaf(&[0x00])));
    }
}
