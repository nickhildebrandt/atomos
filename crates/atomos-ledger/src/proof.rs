// SPDX-License-Identifier: Apache-2.0

//! Inclusion and consistency proofs, as RFC 9162 section 2.1 defines them:
//! made from the tree's subtree hashes ([`Subtrees`]) by the section's own
//! recursive definitions (`PATH` of 2.1.3.1, `SUBPROOF` of 2.1.4.1), and
//! verified by its algorithms of 2.1.3.2 and 2.1.4.2, step for step.
//!
//! A verifier trusts nothing but a root it already holds: a proof that
//! verifies proves the leaf is in the tree of that root, or the tree of the
//! first root a prefix of the tree of the second. The cases RFC 9162 leaves
//! out are taken as transparency-dev/merkle takes them, whose probes are
//! this module's test vectors: between equal sizes, an empty proof and
//! equal roots; from the empty tree, no proof at all -- every tree extends
//! it, so a proof from it proves nothing.

use crate::hash::{self, Hash};

atomos_error::error! {
    /// Why a proof does not hold.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// The leaf is not in a tree of that size.
        #[error("leaf {index} lies outside a tree of {size}")]
        Outside {
            /// The leaf's index.
            index: u64,
            /// The tree's size.
            size: u64,
        },
        /// The earlier tree is the empty tree, which every tree extends.
        #[error("a consistency proof from the empty tree proves nothing")]
        Empty,
        /// The earlier tree is larger than the later.
        #[error("a tree of {first} cannot be a prefix of a tree of {second}")]
        Shrunk {
            /// The earlier tree's size.
            first: u64,
            /// The later tree's size.
            second: u64,
        },
        /// The proof has more or fewer hashes than the sizes take.
        #[error("the proof has {length} hashes, which the sizes do not take")]
        Length {
            /// How many hashes it has.
            length: usize,
        },
        /// The proof's hashes lead to another root.
        #[error("the proof leads to another root")]
        Root,
    }
}

/// The hashes of a tree's perfect subtrees: the subtree of `2^level`
/// leaves that begins at leaf `index << level`, whole within the tree. A
/// tiled log reads them from its tiles; a test, from leaves in memory.
pub trait Subtrees {
    /// Why a hash could not be had.
    type Error: std::error::Error + 'static;

    /// The hash of the perfect subtree at `level` and `index`.
    ///
    /// # Errors
    ///
    /// The source's, where it cannot read the hash.
    fn subtree(&self, level: u32, index: u64) -> Result<Hash, Self::Error>;
}

/// The largest power of two below `size`, which is at least 2: where
/// RFC 9162 splits a tree, `k < n <= 2k`.
fn split(size: u64) -> u64 {
    1 << (size - 1).ilog2()
}

/// `MTH(D[start:end])` (RFC 9162 section 2.1.1): the hash of the leaves
/// from `start` up to `end`, split where the section splits them, every
/// perfect aligned part read whole; `start` at most `end`, as every
/// caller in the crate holds it.
///
/// # Errors
///
/// The source's, where it cannot read a hash.
pub(crate) fn range<S: Subtrees>(source: &S, start: u64, end: u64) -> Result<Hash, S::Error> {
    let size = end - start;
    if size == 0 {
        return Ok(hash::EMPTY);
    }
    if size.is_power_of_two() && start.is_multiple_of(size) {
        let level = size.trailing_zeros();
        return source.subtree(level, start >> level);
    }
    let middle = start + split(size);
    Ok(hash::node(
        &range(source, start, middle)?,
        &range(source, middle, end)?,
    ))
}

/// The inclusion proof of leaf `index` in the tree of `size` leaves:
/// `PATH(index, D[0:size])` (RFC 9162 section 2.1.3.1).
///
/// # Errors
///
/// [`Made::Proof`] where the leaf is not in the tree, and [`Made::Source`]
/// where a hash could not be read.
pub fn inclusion<S: Subtrees>(
    source: &S,
    index: u64,
    size: u64,
) -> Result<Vec<Hash>, Made<S::Error>> {
    if index >= size {
        return Err(Made::Proof(Error::Outside { index, size }));
    }
    let mut path = Vec::new();
    path_of(source, index, 0, size, &mut path).map_err(Made::Source)?;
    Ok(path)
}

/// `PATH(index, D[start:end])`, its hashes appended to `path` leaf first.
fn path_of<S: Subtrees>(
    source: &S,
    index: u64,
    start: u64,
    end: u64,
    path: &mut Vec<Hash>,
) -> Result<(), S::Error> {
    if end - start == 1 {
        return Ok(());
    }
    let middle = start + split(end - start);
    if index < middle {
        path_of(source, index, start, middle, path)?;
        path.push(range(source, middle, end)?);
    } else {
        path_of(source, index, middle, end, path)?;
        path.push(range(source, start, middle)?);
    }
    Ok(())
}

/// The consistency proof between the trees of `first` and `second` leaves:
/// `PROOF(first, D[0:second])` (RFC 9162 section 2.1.4.1); empty between
/// equal sizes.
///
/// # Errors
///
/// [`Made::Proof`] where `first` is nought or exceeds `second`, and
/// [`Made::Source`] where a hash could not be read.
pub fn consistency<S: Subtrees>(
    source: &S,
    first: u64,
    second: u64,
) -> Result<Vec<Hash>, Made<S::Error>> {
    if first > second {
        return Err(Made::Proof(Error::Shrunk { first, second }));
    }
    if first == 0 {
        return Err(Made::Proof(Error::Empty));
    }
    let mut path = Vec::new();
    if first < second {
        subproof(source, first, 0, second, true, &mut path).map_err(Made::Source)?;
    }
    Ok(path)
}

/// `SUBPROOF(first, D[start:end], whole)`, its hashes appended to `path`.
fn subproof<S: Subtrees>(
    source: &S,
    first: u64,
    start: u64,
    end: u64,
    whole: bool,
    path: &mut Vec<Hash>,
) -> Result<(), S::Error> {
    let size = end - start;
    if first == size {
        if !whole {
            path.push(range(source, start, end)?);
        }
        return Ok(());
    }
    let half = split(size);
    if first <= half {
        subproof(source, first, start, start + half, whole, path)?;
        path.push(range(source, start + half, end)?);
    } else {
        subproof(source, first - half, start + half, end, false, path)?;
        path.push(range(source, start, start + half)?);
    }
    Ok(())
}

atomos_error::error! {
    /// Why a proof could not be made.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Made<E: std::error::Error + 'static> {
        /// The sizes take no proof.
        Proof(#[source] Error),
        /// A hash could not be read.
        Source(#[source] E),
    }
}

impl<E: std::error::Error + 'static> std::fmt::Display for Made<E> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Proof(..) => formatter.write_str("no proof of those sizes"),
            Self::Source(..) => formatter.write_str("a hash of the tree could not be read"),
        }
    }
}

/// Holds that `leaf` -- a leaf's hash -- is leaf `index` of the tree of
/// `size` whose root is `root`, by `proof` (RFC 9162 section 2.1.3.2).
///
/// # Errors
///
/// [`Error::Outside`] where `index` is not below `size`, [`Error::Length`]
/// where the proof is too long or too short, and [`Error::Root`] where it
/// leads to another root.
pub fn verify_inclusion(
    index: u64,
    size: u64,
    leaf: &Hash,
    proof: &[Hash],
    root: &Hash,
) -> Result<(), Error> {
    if index >= size {
        return Err(Error::Outside { index, size });
    }
    let length = proof.len();
    let (mut node, mut last) = (index, size - 1);
    let mut hash = *leaf;
    for sibling in proof {
        if last == 0 {
            return Err(Error::Length { length });
        }
        if node & 1 == 1 || node == last {
            hash = hash::node(sibling, &hash);
            while node & 1 == 0 && node != 0 {
                node >>= 1;
                last >>= 1;
            }
        } else {
            hash = hash::node(&hash, sibling);
        }
        node >>= 1;
        last >>= 1;
    }
    if last != 0 {
        return Err(Error::Length { length });
    }
    if hash == *root {
        Ok(())
    } else {
        Err(Error::Root)
    }
}

/// Holds that the tree of `first` leaves with the root `first_root` is a
/// prefix of the tree of `second` with `second_root`, by `proof` (RFC 9162
/// section 2.1.4.2).
///
/// # Errors
///
/// [`Error::Shrunk`] where `first` exceeds `second`, [`Error::Empty`]
/// where it is nought, [`Error::Length`] where the proof is too long or
/// too short, and [`Error::Root`] where it leads to other roots.
pub fn verify_consistency(
    first: u64,
    second: u64,
    first_root: &Hash,
    second_root: &Hash,
    proof: &[Hash],
) -> Result<(), Error> {
    let length = proof.len();
    if first > second {
        return Err(Error::Shrunk { first, second });
    }
    if first == 0 {
        return Err(Error::Empty);
    }
    if first == second {
        // Nothing to prove: an empty proof, and equal roots.
        return match (proof.is_empty(), first_root == second_root) {
            (true, true) => Ok(()),
            (false, _) => Err(Error::Length { length }),
            (true, false) => Err(Error::Root),
        };
    }
    // RFC 9162 section 2.1.4.2, step for step; its step 1, an empty path.
    let mut path: Vec<&Hash> = proof.iter().collect();
    if first.is_power_of_two() {
        path.insert(0, first_root);
    }
    let Some((head, rest)) = path.split_first() else {
        return Err(Error::Length { length });
    };
    let (mut node, mut last) = (first - 1, second - 1);
    while node & 1 == 1 {
        node >>= 1;
        last >>= 1;
    }
    let (mut first_hash, mut second_hash) = (**head, **head);
    for sibling in rest {
        if last == 0 {
            return Err(Error::Length { length });
        }
        if node & 1 == 1 || node == last {
            first_hash = hash::node(sibling, &first_hash);
            second_hash = hash::node(sibling, &second_hash);
            while node & 1 == 0 && node != 0 {
                node >>= 1;
                last >>= 1;
            }
        } else {
            second_hash = hash::node(&second_hash, sibling);
        }
        node >>= 1;
        last >>= 1;
    }
    if last != 0 {
        return Err(Error::Length { length });
    }
    if first_hash == *first_root && second_hash == *second_root {
        Ok(())
    } else {
        Err(Error::Root)
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::{
        Error, Made, Subtrees, consistency, inclusion, range, split, verify_consistency,
        verify_inclusion,
    };
    use crate::hash::{self, Hash};

    /// A tree's leaves in memory, each perfect subtree hashed from them.
    struct Leaves(Vec<Hash>);

    impl Subtrees for Leaves {
        type Error = Infallible;

        fn subtree(&self, level: u32, index: u64) -> Result<Hash, Infallible> {
            let width = 1usize << level;
            let start = usize::try_from(index).expect("small") * width;
            let mut level_hashes = self.0[start..start + width].to_vec();
            while level_hashes.len() > 1 {
                level_hashes = level_hashes
                    .chunks(2)
                    .map(|pair| hash::node(&pair[0], &pair[1]))
                    .collect();
            }
            Ok(level_hashes[0])
        }
    }

    /// RFC 9162's `MTH`, written as the section writes it, over leaves.
    fn reference(leaves: &[Hash]) -> Hash {
        match leaves.len() {
            0 => hash::EMPTY,
            1 => leaves[0],
            size => {
                let half = usize::try_from(split(size as u64)).expect("small");
                hash::node(&reference(&leaves[..half]), &reference(&leaves[half..]))
            }
        }
    }

    /// A size or an index of a test's small tree, as a slice's.
    fn at(place: u64) -> usize {
        usize::try_from(place).expect("a small tree")
    }

    fn leaves(count: u64) -> Leaves {
        Leaves(
            (0..count)
                .map(|leaf| hash::leaf(&leaf.to_be_bytes()))
                .collect(),
        )
    }

    #[test]
    fn a_tree_splits_below_the_largest_power_of_two_that_is_smaller() {
        assert_eq!(
            [2, 3, 4, 5, 8, 9].map(split),
            [1, 2, 2, 4, 4, 8],
            "RFC 9162: k < n <= 2k"
        );
    }

    #[test]
    fn every_tree_s_root_hashes_as_the_rfc_s_recursion_does() {
        let tree = leaves(300);
        for end in 0..=300u64 {
            assert_eq!(
                range(&tree, 0, end),
                Ok(reference(&tree.0[..at(end)])),
                "{end}"
            );
        }
    }

    /// Every proof the sizes allow, made and verified, up to a bound: an
    /// exhaustive check of the generator against the verifier, and of the
    /// verifier against a reference root.
    #[test]
    fn every_inclusion_proof_up_to_a_bound_verifies_and_no_other_leaf_does() {
        let tree = leaves(40);
        for size in 1..=40u64 {
            let root = reference(&tree.0[..at(size)]);
            assert_eq!(range(&tree, 0, size), Ok(root));
            for index in 0..size {
                let proof = inclusion(&tree, index, size).expect("in the tree");
                let leaf = tree.0[at(index)];
                assert_eq!(verify_inclusion(index, size, &leaf, &proof, &root), Ok(()));
                // The same proof for the next leaf, or a shorter one, holds
                // nothing.
                let other = (index + 1) % size;
                if other != index {
                    assert!(
                        verify_inclusion(other, size, &leaf, &proof, &root).is_err(),
                        "{index} of {size} as {other}"
                    );
                }
                if let Some((_, shorter)) = proof.split_last() {
                    assert_eq!(
                        verify_inclusion(index, size, &leaf, shorter, &root),
                        Err(Error::Length {
                            length: shorter.len()
                        })
                    );
                }
                let mut longer = proof.clone();
                longer.push(leaf);
                assert_eq!(
                    verify_inclusion(index, size, &leaf, &longer, &root),
                    Err(Error::Length {
                        length: longer.len()
                    })
                );
            }
        }
    }

    #[test]
    fn every_consistency_proof_up_to_a_bound_verifies_and_no_other_root_does() {
        let tree = leaves(40);
        for second in 1..=40u64 {
            let second_root = reference(&tree.0[..at(second)]);
            for first in 1..=second {
                let first_root = reference(&tree.0[..at(first)]);
                let proof = consistency(&tree, first, second).expect("a prefix");
                assert_eq!(
                    verify_consistency(first, second, &first_root, &second_root, &proof),
                    Ok(()),
                    "{first} to {second}"
                );
                let other = hash::leaf(b"another");
                assert!(
                    verify_consistency(first, second, &other, &second_root, &proof).is_err(),
                    "{first} to {second}, another first root"
                );
                assert!(
                    verify_consistency(first, second, &first_root, &other, &proof).is_err(),
                    "{first} to {second}, another second root"
                );
            }
        }
    }

    #[test]
    fn a_proof_the_sizes_do_not_allow_is_made_nowhere() {
        let tree = leaves(4);
        assert_eq!(
            inclusion(&tree, 4, 4),
            Err(Made::Proof(Error::Outside { index: 4, size: 4 }))
        );
        assert_eq!(
            consistency(&tree, 3, 2),
            Err(Made::Proof(Error::Shrunk {
                first: 3,
                second: 2
            }))
        );
        assert_eq!(
            verify_inclusion(0, 0, &hash::EMPTY, &[], &hash::EMPTY),
            Err(Error::Outside { index: 0, size: 0 })
        );
        assert_eq!(
            verify_consistency(3, 2, &hash::EMPTY, &hash::EMPTY, &[]),
            Err(Error::Shrunk {
                first: 3,
                second: 2
            })
        );
    }

    #[test]
    fn equal_sizes_take_an_empty_proof_and_the_empty_tree_none() {
        let root = hash::leaf(b"one");
        assert_eq!(verify_consistency(1, 1, &root, &root, &[]), Ok(()));
        assert_eq!(
            verify_consistency(1, 1, &root, &hash::EMPTY, &[]),
            Err(Error::Root)
        );
        assert_eq!(
            verify_consistency(1, 1, &root, &root, &[root]),
            Err(Error::Length { length: 1 })
        );
        assert_eq!(
            verify_consistency(0, 5, &hash::EMPTY, &root, &[]),
            Err(Error::Empty)
        );
        assert_eq!(
            verify_consistency(0, 0, &hash::EMPTY, &hash::EMPTY, &[]),
            Err(Error::Empty)
        );
        assert_eq!(
            consistency(&leaves(5), 0, 5),
            Err(Made::Proof(Error::Empty))
        );
        // Between distinct sizes, an empty proof proves nothing.
        assert_eq!(
            verify_consistency(3, 5, &root, &root, &[]),
            Err(Error::Length { length: 0 })
        );
    }
}
