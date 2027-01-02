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

/// How many hashes a proof takes, counted as transparency-dev/merkle counts
/// them (`decompInclProof`, `VerifyConsistency`): a second reading of RFC
/// 9162 section 2.1, by the bits of the sizes, beside the section's walk
/// the verifiers take -- the oracle of the proofs and tests below.
#[cfg(any(test, kani))]
mod counted {
    /// The hashes of an inclusion proof below the split of leaf `index`
    /// from the tree's last leaf, and those beside the border above it:
    /// `decompInclProof(index, size)`, `index` below `size`.
    fn decomposed(index: u64, size: u64) -> (u32, u32) {
        let inner = (index ^ (size - 1)).bit_width();
        let border = index.checked_shr(inner).unwrap_or(0).count_ones();
        (inner, border)
    }

    /// How many hashes the inclusion proof of leaf `index` in a tree of
    /// `size` leaves holds, `index` below `size`.
    pub(super) fn inclusion(index: u64, size: u64) -> usize {
        let (inner, border) = decomposed(index, size);
        usize::try_from(inner + border).unwrap_or(usize::MAX)
    }

    /// How many hashes the consistency proof from a tree of `first` leaves
    /// to one of `second` holds, `first` above nought and below `second`:
    /// the first tree's last leaf's inclusion in the second, less the
    /// levels of the first tree's largest perfect subtree that ends it,
    /// whose root the proof begins with unless it is the first tree whole.
    pub(super) fn consistency(first: u64, second: u64) -> usize {
        let (inner, border) = decomposed(first - 1, second);
        let seed = u32::from(!first.is_power_of_two());
        usize::try_from(seed + inner - first.trailing_zeros() + border).unwrap_or(usize::MAX)
    }
}

/// Proofs of the verifiers for Kani (decision 0259: on the router's VM, in
/// no stage; `cargo kani -p atomos-ledger -Z stubbing`), beside the tests'
/// property over every size of 64 bits and their decision tables: which
/// side each hash of a proof takes, and so how many a proof must hold, is
/// the sizes' alone and never the hashes', so the node's hash is stubbed
/// and every index, size and length is drawn.
#[cfg(kani)]
mod proofs {
    use super::{Error, counted, verify_consistency, verify_inclusion};
    use crate::hash::Hash;

    /// The node's hash as the proofs take it: any function of the two
    /// hashes, the verifiers' walk being the same whatever it is.
    fn node(left: &Hash, _right: &Hash) -> Hash {
        *left
    }

    /// The most hashes a proof is drawn with: one past the longest a
    /// consistency proof of 64-bit sizes holds, its seed and 64 levels.
    const LONGEST: usize = 66;

    /// Proof: for every index, size and length of a proof, the inclusion
    /// verifier refuses a leaf outside the tree, and a proof whose length
    /// is not the one RFC 9162's `PATH` has -- as transparency-dev counts
    /// it -- for its length; it takes every other proof to its root, and
    /// never panics.
    #[kani::proof]
    #[kani::stub(crate::hash::node, node)]
    #[kani::unwind(67)]
    fn an_inclusion_proof_holds_only_as_many_hashes_as_its_sizes_give() {
        let index: u64 = kani::any();
        let size: u64 = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= LONGEST);
        let leaf: Hash = kani::any();
        let root: Hash = kani::any();
        let proof = [[0; 32]; LONGEST];
        let verdict = verify_inclusion(index, size, &leaf, &proof[..length], &root);
        if index >= size {
            assert!(verdict == Err(Error::Outside { index, size }));
        } else if length != counted::inclusion(index, size) {
            assert!(verdict == Err(Error::Length { length }));
        } else {
            assert!(matches!(verdict, Ok(()) | Err(Error::Root)));
        }
    }

    /// Proof: for every two sizes and length of a proof, the consistency
    /// verifier refuses a shrunk tree, the empty one, and a proof whose
    /// length is not the one RFC 9162's `PROOF` has -- none between equal
    /// sizes -- for its length; it takes every other proof to its roots,
    /// and never panics.
    #[kani::proof]
    #[kani::stub(crate::hash::node, node)]
    #[kani::unwind(67)]
    fn a_consistency_proof_holds_only_as_many_hashes_as_its_sizes_give() {
        let first: u64 = kani::any();
        let second: u64 = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= LONGEST);
        let first_root: Hash = kani::any();
        let second_root: Hash = kani::any();
        let proof = [[0; 32]; LONGEST];
        let verdict =
            verify_consistency(first, second, &first_root, &second_root, &proof[..length]);
        if first > second {
            assert!(verdict == Err(Error::Shrunk { first, second }));
        } else if first == 0 {
            assert!(verdict == Err(Error::Empty));
        } else if (first == second && length > 0)
            || (first < second && length != counted::consistency(first, second))
        {
            assert!(verdict == Err(Error::Length { length }));
        } else {
            assert!(matches!(verdict, Ok(()) | Err(Error::Root)));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use proptest::prelude::{prop_assert, proptest};
    use proptest::strategy::Strategy as _;

    use super::{
        Error, Made, Subtrees, consistency, counted, inclusion, range, split, verify_consistency,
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

    /// Verifies: REQ-OBSERVE-115, REQ-OBSERVE-395, REQ-FLEET-298.
    /// Technique: differential -- every proof the generator makes, by RFC
    /// 9162's `PATH` and `SUBPROOF`, against the count by the sizes' bits
    /// the properties below and the Kani proofs take as their oracle.
    /// Oracle: reference -- transparency-dev/merkle's `decompInclProof` and
    /// `VerifyConsistency`, a second reading of the same sections.
    #[test]
    fn the_count_by_the_sizes_bits_is_the_length_of_every_proof_made() {
        let tree = leaves(70);
        for size in 1..=70u64 {
            for index in 0..size {
                let proof = inclusion(&tree, index, size).expect("in the tree");
                assert_eq!(
                    proof.len(),
                    counted::inclusion(index, size),
                    "{index} of {size}"
                );
            }
            for first in 1..size {
                let proof = consistency(&tree, first, size).expect("a prefix");
                assert_eq!(
                    proof.len(),
                    counted::consistency(first, size),
                    "{first} to {size}"
                );
            }
        }
    }

    /// What a verifier says of a proof of `length` hashes of one value,
    /// where the length is the sizes' own or not: a wrong length is
    /// refused as a length, whatever the hashes; the right one is held to
    /// the root, which these hashes never reach.
    fn judged_by_length(verdict: Result<(), Error>, length: usize, right: usize) -> bool {
        if length == right {
            verdict == Err(Error::Root)
        } else {
            verdict == Err(Error::Length { length })
        }
    }

    /// The lengths a test asks of a proof whose sizes give `right`: one
    /// short, the right one, one long, and `drawn`.
    fn lengths(right: usize, drawn: usize) -> [usize; 4] {
        [right.saturating_sub(1), right, right + 1, drawn]
    }

    /// Verifies: REQ-OBSERVE-395. Technique: boundary -- the smallest and
    /// largest trees of 64 bits and those at a power of two, the first,
    /// middle and last leaf of each, each with a proof one short, of the
    /// right length and one long. Oracle: reference -- the count by the
    /// sizes' bits (`counted`).
    #[test]
    fn a_proof_of_a_tree_at_the_bounds_of_64_bits_holds_as_many_hashes_as_its_sizes_give() {
        let (leaf, root) = (hash::leaf(b"leaf"), hash::leaf(b"root"));
        let proof = vec![hash::EMPTY; 66];
        for size in [
            1,
            2,
            3,
            1 << 32,
            (1 << 32) + 1,
            1 << 63,
            u64::MAX - 1,
            u64::MAX,
        ] {
            for index in [0, size / 2, size - 1] {
                let right = counted::inclusion(index, size);
                for length in lengths(right, 0) {
                    let verdict = verify_inclusion(index, size, &leaf, &proof[..length], &root);
                    assert!(
                        judged_by_length(verdict, length, right),
                        "{index} of {size}, {length} hashes: {verdict:?}"
                    );
                }
            }
            for first in [1, 2, size / 2, size - 1]
                .into_iter()
                .filter(|first| (1..size).contains(first))
            {
                let right = counted::consistency(first, size);
                for length in lengths(right, 0) {
                    let verdict = verify_consistency(first, size, &leaf, &root, &proof[..length]);
                    assert!(
                        judged_by_length(verdict, length, right),
                        "{first} to {size}, {length} hashes: {verdict:?}"
                    );
                }
            }
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-OBSERVE-395. Technique: property -- any index and
        /// size of 64 bits, any two sizes, and a proof one short, of the
        /// right length, one long or of any length up to 66 hashes: the
        /// stable twin of the Kani proofs above. Oracle: reference -- the
        /// count by the sizes' bits (`counted`).
        #[test]
        fn every_proof_of_64_bit_sizes_holds_as_many_hashes_as_its_sizes_give(
            (index, size) in (1..=u64::MAX).prop_flat_map(|size| (0..size, proptest::strategy::Just(size))),
            first in 1..=u64::MAX,
            drawn in 0..=66usize,
        ) {
            let (leaf, root) = (hash::leaf(b"leaf"), hash::leaf(b"root"));
            let proof = vec![hash::EMPTY; 67];
            let right = counted::inclusion(index, size);
            for length in lengths(right, drawn) {
                let verdict = verify_inclusion(index, size, &leaf, &proof[..length], &root);
                prop_assert!(judged_by_length(verdict, length, right), "{length} hashes: {verdict:?}");
            }
            let (first, second) = (first.min(size), first.max(size));
            if first == second {
                for length in [0, drawn] {
                    let verdict = verify_consistency(first, second, &leaf, &root, &proof[..length]);
                    prop_assert!(judged_by_length(verdict, length, 0), "{length} hashes: {verdict:?}");
                }
            } else {
                let right = counted::consistency(first, second);
                for length in lengths(right, drawn) {
                    let verdict = verify_consistency(first, second, &leaf, &root, &proof[..length]);
                    prop_assert!(judged_by_length(verdict, length, right), "{length} hashes: {verdict:?}");
                }
            }
        }
    }
}
