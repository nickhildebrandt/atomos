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

/// A tree grown leaf by leaf in memory: the roots of its perfect subtrees,
/// the largest first, which its root is folded from (RFC 9162 section
/// 2.1.1). What a reader that takes a log's entries in order keeps, to know
/// the root of every size it has read -- the size a checkpoint names, a
/// prefix of the log -- without a store: the one way of atomos to grow a
/// tree outside one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Frontier {
    /// Each perfect subtree, by its number of leaves and its root, the
    /// largest first.
    peaks: Vec<(u64, Hash)>,
}

impl Frontier {
    /// The empty tree's.
    #[must_use]
    pub const fn new() -> Self {
        Self { peaks: Vec::new() }
    }

    /// How many leaves it holds.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.peaks.iter().map(|(size, _)| size).sum()
    }

    /// The tree grown by the leaf whose hash is `leaf` ([`leaf`]): the
    /// subtrees of one size merged until each size is held once.
    pub fn push(&mut self, leaf: Hash) {
        let mut peak = (1, leaf);
        while let Some(&(size, left)) = self.peaks.last().filter(|(size, _)| *size == peak.0) {
            self.peaks.pop();
            peak = (size * 2, node(&left, &peak.1));
        }
        self.peaks.push(peak);
    }

    /// Its root: [`EMPTY`] where it holds no leaf, else the subtrees'
    /// roots folded from the smallest, each the right of the one before
    /// it.
    #[must_use]
    pub fn root(&self) -> Hash {
        let mut peaks = self.peaks.iter().rev().map(|(_, hash)| *hash);
        let first = peaks.next().unwrap_or(EMPTY);
        peaks.fold(first, |right, left| node(&left, &right))
    }
}

#[cfg(test)]
mod tests {
    use super::{EMPTY, Frontier, Hash, leaf, node};

    /// RFC 9162 section 2.1.1's MTH over `leaves`, as it is written there:
    /// the empty tree's hash, a leaf's, or the node over the largest power
    /// of two below the count and the rest.
    fn mth(leaves: &[Hash]) -> Hash {
        match leaves {
            [] => EMPTY,
            [one] => *one,
            _ => {
                let mut split = 1;
                while split * 2 < leaves.len() {
                    split *= 2;
                }
                node(&mth(&leaves[..split]), &mth(&leaves[split..]))
            }
        }
    }

    #[test]
    fn a_frontier_s_root_at_every_size_is_the_rfc_s_tree_hash() {
        // Technique: differential, against the definition as written;
        // oracle: RFC 9162 section 2.1.1's MTH, over every size from the
        // empty tree to 33 leaves -- every shape of perfect subtrees up to
        // five, and the sizes either side of each power of two.
        let leaves: Vec<Hash> = (0u8..33).map(|byte| leaf(&[byte])).collect();
        let mut frontier = Frontier::new();
        assert_eq!((frontier.size(), frontier.root()), (0, EMPTY));
        for (size, hash) in leaves.iter().enumerate() {
            frontier.push(*hash);
            assert_eq!(frontier.size(), size as u64 + 1);
            assert_eq!(frontier.root(), mth(&leaves[..=size]), "{}", size + 1);
        }
        assert_eq!(Frontier::default(), Frontier::new());
    }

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
            atomos_hexadecimal::encode(leaf(b"")),
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
        );
        assert_eq!(
            atomos_hexadecimal::encode(leaf(&[0x00])),
            "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"
        );
        assert_eq!(
            atomos_hexadecimal::encode(node(&leaf(b""), &leaf(&[0x00]))),
            "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125"
        );
        // A node is no leaf over the same bytes.
        let mut joined = leaf(b"").to_vec();
        joined.extend_from_slice(&leaf(&[0x00]));
        assert_ne!(leaf(&joined), node(&leaf(b""), &leaf(&[0x00])));
    }
}
