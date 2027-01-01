// SPDX-License-Identifier: Apache-2.0

//! The proofs' verifiers judged whole against a forger who holds every
//! hash of the tree: a leaf, a node, a root, the empty tree's. Whatever
//! proof such a forger makes of them, and whatever leaf or earlier root it
//! names, the verifiers hold the one RFC 9162 section 2.1 makes for the
//! leaf and the sizes against the root the reader trusts, and refuse every
//! other -- one table for each verifier, every combination up to a bound
//! (CONTRIBUTING §7a rule 12), and a property past it. The oracle is the
//! section's `MTH`, `PATH` and `SUBPROOF`, written here as it writes them,
//! never the crate's proofs.

use atomos_ledger::hash::{self, Hash};
use atomos_ledger::proof::{Error, verify_consistency, verify_inclusion};
use atomos_testkit::decision_table::{Condition, judge};
use proptest::prelude::{prop_assert, proptest};
use proptest::strategy::{Just, Strategy as _};

/// What a verifier says, without what it says it of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// The proof holds.
    Holds,
    /// The leaf lies outside the tree.
    Outside,
    /// The earlier tree is the empty tree.
    Empty,
    /// The earlier tree is the larger.
    Shrunk,
    /// The proof holds another number of hashes than the sizes take.
    Length,
    /// The proof leads to another root.
    Root,
}

impl From<Result<(), Error>> for Verdict {
    fn from(result: Result<(), Error>) -> Self {
        match result {
            Ok(()) => Self::Holds,
            Err(Error::Outside { .. }) => Self::Outside,
            Err(Error::Empty) => Self::Empty,
            Err(Error::Shrunk { .. }) => Self::Shrunk,
            Err(Error::Length { .. }) => Self::Length,
            Err(Error::Root) => Self::Root,
        }
    }
}

/// The largest power of two below `size`, at least 2: where RFC 9162
/// splits a tree, `k < n <= 2k`.
fn split(size: usize) -> usize {
    1 << (size - 1).ilog2()
}

/// `MTH(D[n])` of RFC 9162 section 2.1.1, over leaves' hashes.
fn mth(leaves: &[Hash]) -> Hash {
    match leaves {
        [] => hash::EMPTY,
        [leaf] => *leaf,
        _ => {
            let k = split(leaves.len());
            hash::node(&mth(&leaves[..k]), &mth(&leaves[k..]))
        }
    }
}

/// `PATH(m, D[n])` of RFC 9162 section 2.1.3.1.
fn path(m: usize, leaves: &[Hash]) -> Vec<Hash> {
    if leaves.len() == 1 {
        return Vec::new();
    }
    let k = split(leaves.len());
    let (mut proof, sibling) = if m < k {
        (path(m, &leaves[..k]), mth(&leaves[k..]))
    } else {
        (path(m - k, &leaves[k..]), mth(&leaves[..k]))
    };
    proof.push(sibling);
    proof
}

/// `SUBPROOF(m, D[n], b)` of RFC 9162 section 2.1.4.1.
fn subproof(m: usize, leaves: &[Hash], whole: bool) -> Vec<Hash> {
    if m == leaves.len() {
        return if whole { Vec::new() } else { vec![mth(leaves)] };
    }
    let k = split(leaves.len());
    let (mut proof, sibling) = if m <= k {
        (subproof(m, &leaves[..k], whole), mth(&leaves[k..]))
    } else {
        (subproof(m - k, &leaves[k..], false), mth(&leaves[..k]))
    };
    proof.push(sibling);
    proof
}

/// The leaves' hashes of a tree of `size` entries, each its number.
fn leaves(size: usize) -> Vec<Hash> {
    (0..size)
        .map(|entry| hash::leaf(&entry.to_be_bytes()))
        .collect()
}

/// Every hash a forger of the tree of `leaves` holds -- each leaf's and
/// each node's over a run of them, every root among them, and the empty
/// tree's -- each by the name a finding says it with.
fn holdings(leaves: &[Hash]) -> Vec<(String, Hash)> {
    let mut held = vec![("the empty tree's".to_owned(), hash::EMPTY)];
    for start in 0..leaves.len() {
        held.push((format!("leaf {start}"), leaves[start]));
        for end in start + 2..=leaves.len() {
            held.push((format!("MTH(D[{start}:{end}])"), mth(&leaves[start..end])));
        }
    }
    held
}

/// `names` as a condition's levels.
fn levels(names: &[String]) -> Vec<&str> {
    names.iter().map(String::as_str).collect()
}

/// The proof a rule names: the held hash at each place it names, in
/// order, none where it names none.
fn drawn(rule: &[usize], held: &[(String, Hash)]) -> Vec<Hash> {
    rule.iter()
        .filter_map(|&place| held.get(place).map(|(_, hash)| *hash))
        .collect()
}

/// The numbers up to `last`, as levels.
fn counted(from: usize, last: usize) -> Vec<String> {
    (from..=last).map(|number| number.to_string()).collect()
}

/// Verifies: REQ-OBSERVE-396, REQ-OBSERVE-115. Technique: decision-table,
/// exhaustive -- every tree of one to five leaves, every index up to one
/// past the last, every held hash as the leaf, and every proof of up to
/// three held hashes (the longest five leaves take): 2,358,240 rules.
/// Oracle: specification -- RFC 9162 section 2.1.3: a leaf outside the
/// tree refused; a proof of another length than `PATH(m, D[n])` refused
/// for its length; the leaf and its path alone held to the trusted root.
#[test]
fn an_inclusion_proof_of_the_tree_s_own_hashes_holds_only_as_rfc_9162_makes_it() {
    const LEAVES: usize = 5;
    let tree = leaves(LEAVES);
    let held = holdings(&tree);
    let sizes = counted(1, LEAVES);
    let indices = counted(0, LEAVES);
    let hashes: Vec<String> = held.iter().map(|(name, _)| name.clone()).collect();
    let mut places = hashes.clone();
    places.push("none".to_owned());
    let (sizes, indices, hashes, places) = (
        levels(&sizes),
        levels(&indices),
        levels(&hashes),
        levels(&places),
    );
    let conditions = [
        Condition {
            name: "size",
            levels: &sizes,
        },
        Condition {
            name: "index",
            levels: &indices,
        },
        Condition {
            name: "leaf",
            levels: &hashes,
        },
        Condition {
            name: "proof[0]",
            levels: &places,
        },
        Condition {
            name: "proof[1]",
            levels: &places,
        },
        Condition {
            name: "proof[2]",
            levels: &places,
        },
    ];
    let roots: Vec<Hash> = (0..=LEAVES).map(|size| mth(&tree[..size])).collect();
    // `PATH(m, D[n])` of every leaf of every size, made once.
    let paths: Vec<Vec<Vec<Hash>>> = (0..=LEAVES)
        .map(|size| (0..size).map(|index| path(index, &tree[..size])).collect())
        .collect();
    let judged = judge(
        &conditions,
        |rule| {
            let (size, index) = (rule[0] + 1, rule[1]);
            let proof = drawn(&rule[3..], &held);
            Verdict::from(verify_inclusion(
                index as u64,
                size as u64,
                &held[rule[2]].1,
                &proof,
                &roots[size],
            ))
        },
        |rule| {
            let (size, index) = (rule[0] + 1, rule[1]);
            let proof = drawn(&rule[3..], &held);
            if index >= size {
                return Verdict::Outside;
            }
            let made = &paths[size][index];
            if proof.len() != made.len() {
                Verdict::Length
            } else if held[rule[2]].1 == tree[index] && proof == *made {
                Verdict::Holds
            } else {
                Verdict::Root
            }
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(judged.rules(), 2_358_240);
    if let Err(undecided) = judged.pairs() {
        panic!("{}", atomos_error::said(&undecided));
    }
}

/// Verifies: REQ-OBSERVE-396, REQ-OBSERVE-115. Technique: decision-table,
/// exhaustive -- every earlier size from the empty tree to one past the
/// later, every later tree of one to four leaves, every held hash as the
/// earlier root, and every proof of up to three held hashes (the longest
/// four leaves take): 456,192 rules. Oracle: specification -- RFC 9162
/// section 2.1.4 and transparency-dev/merkle's cases it leaves out: a
/// shrunk tree and the empty tree refused; between equal sizes an empty
/// proof and equal roots; else a proof of another length than
/// `SUBPROOF(m, D[n], true)` refused for its length, and the earlier root
/// and that proof alone held to the trusted later root.
#[test]
fn a_consistency_proof_of_the_tree_s_own_hashes_holds_only_as_rfc_9162_makes_it() {
    const LEAVES: usize = 4;
    let tree = leaves(LEAVES);
    let held = holdings(&tree);
    let firsts = counted(0, LEAVES + 1);
    let seconds = counted(1, LEAVES);
    let hashes: Vec<String> = held.iter().map(|(name, _)| name.clone()).collect();
    let mut places = hashes.clone();
    places.push("none".to_owned());
    let (firsts, seconds, hashes, places) = (
        levels(&firsts),
        levels(&seconds),
        levels(&hashes),
        levels(&places),
    );
    let conditions = [
        Condition {
            name: "first",
            levels: &firsts,
        },
        Condition {
            name: "second",
            levels: &seconds,
        },
        Condition {
            name: "first root",
            levels: &hashes,
        },
        Condition {
            name: "proof[0]",
            levels: &places,
        },
        Condition {
            name: "proof[1]",
            levels: &places,
        },
        Condition {
            name: "proof[2]",
            levels: &places,
        },
    ];
    let roots: Vec<Hash> = (0..=LEAVES).map(|size| mth(&tree[..size])).collect();
    // `SUBPROOF(m, D[n], true)` of every two sizes from one leaf on, made
    // once: the sizes' `m - 1` and `n - 1`.
    let proofs: Vec<Vec<Vec<Hash>>> = (1..=LEAVES)
        .map(|second| {
            (1..=second)
                .map(|first| subproof(first, &tree[..second], true))
                .collect()
        })
        .collect();
    let judged = judge(
        &conditions,
        |rule| {
            let (first, second) = (rule[0], rule[1] + 1);
            let proof = drawn(&rule[3..], &held);
            Verdict::from(verify_consistency(
                first as u64,
                second as u64,
                &held[rule[2]].1,
                &roots[second],
                &proof,
            ))
        },
        |rule| {
            let (first, second) = (rule[0], rule[1] + 1);
            let proof = drawn(&rule[3..], &held);
            let first_root = held[rule[2]].1;
            if first > second {
                return Verdict::Shrunk;
            }
            if first == 0 {
                return Verdict::Empty;
            }
            let made = &proofs[second - 1][first - 1];
            if proof.len() != made.len() {
                Verdict::Length
            } else if first_root == roots[first] && proof == *made {
                Verdict::Holds
            } else {
                Verdict::Root
            }
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(judged.rules(), 456_192);
    if let Err(undecided) = judged.pairs() {
        panic!("{}", atomos_error::said(&undecided));
    }
}

/// A forger's change of an honest proof: one of its hashes put in place
/// of another, two of them swapped, one taken away or one added.
#[derive(Debug, Clone, Copy)]
enum Forgery {
    /// The hash at the place, as a fraction of the proof, replaced by the
    /// held hash at the index, as a fraction of those held.
    Replaced(usize, usize),
    /// Two places swapped.
    Swapped(usize, usize),
    /// The hash at the place taken away.
    Dropped(usize),
    /// The held hash added at the place.
    Added(usize, usize),
}

/// `proof` changed as `forgery` says, picked from `held`; none where the
/// change leaves it as it was.
fn forged_proof(proof: &[Hash], forgery: Forgery, held: &[(String, Hash)]) -> Option<Vec<Hash>> {
    let mut changed = proof.to_vec();
    let place = |at: usize, of: usize| (of > 0).then(|| at % of);
    match forgery {
        Forgery::Replaced(at, with) => {
            changed[place(at, proof.len())?] = held[with % held.len()].1;
        }
        Forgery::Swapped(one, other) => {
            changed.swap(place(one, proof.len())?, place(other, proof.len())?);
        }
        Forgery::Dropped(at) => {
            changed.remove(place(at, proof.len())?);
        }
        Forgery::Added(at, with) => {
            changed.insert(at % (proof.len() + 1), held[with % held.len()].1);
        }
    }
    (changed != proof).then_some(changed)
}

/// Any forger's change of a proof.
fn forgeries() -> impl proptest::strategy::Strategy<Value = Forgery> {
    proptest::prop_oneof![
        (0..64usize, 0..4096usize).prop_map(|(at, with)| Forgery::Replaced(at, with)),
        (0..64usize, 0..64usize).prop_map(|(one, other)| Forgery::Swapped(one, other)),
        (0..64usize).prop_map(Forgery::Dropped),
        (0..64usize, 0..4096usize).prop_map(|(at, with)| Forgery::Added(at, with)),
    ]
}

proptest! {
    // Each case hashes what a forger holds of a tree of up to 70 leaves,
    // some 2,500 hashes made of some 57,000 nodes: a tenth of the tier's
    // cases.
    #![proptest_config(atomos_testkit::properties::with_cases(
        (atomos_testkit::properties::configuration().cases / 10).max(8)
    ))]

    /// Verifies: REQ-OBSERVE-396. Technique: property -- past the
    /// tables' bound, trees of up to 70 leaves, any leaf or two sizes,
    /// and the honest proof changed once by a forger who holds every hash
    /// of the tree: one replaced, two swapped, one dropped or one added.
    /// Oracle: specification -- RFC 9162's `PATH` and `SUBPROOF` hold,
    /// and no proof but theirs does.
    #[test]
    fn a_proof_a_forger_changed_out_of_the_tree_s_own_hashes_never_holds(
        (size, index, first) in (1..=70usize)
            .prop_flat_map(|size| (Just(size), 0..size, 1..=size)),
        change in forgeries(),
    ) {
        let tree = leaves(size);
        let held = holdings(&tree);
        let root = mth(&tree);
        let made = path(index, &tree);
        prop_assert!(verify_inclusion(index as u64, size as u64, &tree[index], &made, &root).is_ok());
        if let Some(proof) = forged_proof(&made, change, &held) {
            prop_assert!(
                verify_inclusion(index as u64, size as u64, &tree[index], &proof, &root).is_err(),
                "{change:?} held"
            );
        }
        let earlier = mth(&tree[..first]);
        let made = subproof(first, &tree, true);
        prop_assert!(verify_consistency(first as u64, size as u64, &earlier, &root, &made).is_ok());
        if let Some(proof) = forged_proof(&made, change, &held) {
            prop_assert!(
                verify_consistency(first as u64, size as u64, &earlier, &root, &proof).is_err(),
                "{change:?} held"
            );
        }
    }
}
