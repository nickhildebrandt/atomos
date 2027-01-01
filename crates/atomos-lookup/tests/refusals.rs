// SPDX-License-Identifier: Apache-2.0

//! The breakers of the owner table's rows of `std::collections::HashMap`
//! and `HashSet` (`ci/owners.tsv`, CONTRIBUTING.md §7a rule 17, roadmap
//! M0.784): each statement below names a refused type in a way a hand
//! might, and carries an `expect` of Clippy's refusal. An `expect` is
//! fulfilled only while the refusal fires, so a Clippy that stopped
//! refusing either path -- the type by its full path, or by a name a
//! renamed import gave it -- fails the gate's clippy stage here, which
//! denies every warning. What each statement makes is the standard
//! library's table, walked by nothing.

#[expect(
    clippy::disallowed_types,
    reason = "breaker (M0.784): an import that renames HashSet is refused at the import"
)]
use std::collections::HashSet as Unordered;

/// Verifies: M0.784. Technique: partition. Oracle: observation, Clippy's refusal, which alone fulfils the `expect`.
#[test]
fn a_hash_map_named_by_its_full_path_is_refused() {
    #[expect(
        clippy::disallowed_types,
        reason = "breaker (M0.784): std::collections::HashMap::new() is refused by the path it names"
    )]
    let mut table = std::collections::HashMap::<u8, u8>::new();
    table.insert(1, 2);
    assert_eq!(table.get(&1), Some(&2));
}

/// Verifies: M0.784. Technique: partition. Oracle: observation, Clippy's refusal, which alone fulfils the `expect`.
#[test]
fn a_hash_set_named_by_a_renamed_import_is_refused() {
    #[expect(
        clippy::disallowed_types,
        reason = "breaker (M0.784): a HashSet renamed by its import is refused where the new name is used"
    )]
    let members = Unordered::<u8>::from([3]);
    assert!(members.contains(&3));
}
