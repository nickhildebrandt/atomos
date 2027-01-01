// SPDX-License-Identifier: Apache-2.0

//! The expansion and the neverallow check over policies drawn at random:
//! types, attributes of types and of attributes, `allow` and `auditallow`
//! rules with named and `self` targets, and neverallows. What the compiler expands and
//! refuses is held to the sets' own algebra, computed here the plain way:
//! an attribute's types as the closure of its members, a grant as every
//! triple of a source type, a target type and a permission it reaches, a
//! break as a granted triple a neverallow names.

#[path = "common/policies.rs"]
mod policies;

use std::collections::BTreeSet;

use atomos_selinux_compiler::{Expanded, Refusal};
use atomos_selinux_policy::{Access, Statement};
use proptest::prelude::*;

use policies::{name, rule, set, with};

/// The types drawn from, beside the smallest policy's `kernel_t`.
const TYPES: [&str; 4] = ["t0", "t1", "t2", "t3"];
/// The attributes drawn from; each may hold only those before it.
const ATTRIBUTES: [&str; 3] = ["a0", "a1", "a2"];
/// The permissions of the smallest policy's one class.
const PERMISSIONS: [&str; 3] = ["read", "write", "execute"];

/// A rule as drawn: its source, its target (`self` among them), its
/// permissions.
type Drawn = (String, String, Vec<&'static str>);

/// Every type and attribute, by name.
fn named() -> Vec<&'static str> {
    TYPES.iter().chain(ATTRIBUTES.iter()).copied().collect()
}

/// One rule over the names drawn.
fn any_rule() -> impl Strategy<Value = Drawn> {
    let source = proptest::sample::select(named());
    let mut targets = named();
    targets.push("self");
    let target = proptest::sample::select(targets);
    let permissions = proptest::sample::subsequence(PERMISSIONS.to_vec(), 1..=3);
    (source, target, permissions).prop_map(|(source, target, permissions)| {
        (source.to_owned(), target.to_owned(), permissions)
    })
}

/// Each attribute's members: types, and attributes before it.
fn any_members() -> impl Strategy<Value = Vec<Vec<&'static str>>> {
    let each = (0..ATTRIBUTES.len()).map(|at| {
        let mut may: Vec<&'static str> = TYPES.to_vec();
        may.extend(&ATTRIBUTES[..at]);
        proptest::sample::subsequence(may.clone(), 0..=may.len())
    });
    each.collect::<Vec<_>>()
}

/// The types `name` stands for, the plain way: itself for a type, the
/// closure of its members for an attribute.
fn plain_types(name: &str, members: &[Vec<&'static str>]) -> BTreeSet<String> {
    match ATTRIBUTES.iter().position(|attribute| *attribute == name) {
        None => BTreeSet::from([name.to_owned()]),
        Some(at) => members[at]
            .iter()
            .flat_map(|member| plain_types(member, members))
            .collect(),
    }
}

/// Every triple of a source type, a target type and a permission `rules`
/// reach.
fn plain_triples(
    rules: &[Drawn],
    members: &[Vec<&'static str>],
) -> BTreeSet<(String, String, String)> {
    let mut triples = BTreeSet::new();
    for (source, target, permissions) in rules {
        for source in plain_types(source, members) {
            let targets = if target == "self" {
                BTreeSet::from([source.clone()])
            } else {
                plain_types(target, members)
            };
            for target in targets {
                for permission in permissions {
                    triples.insert((source.clone(), target.clone(), (*permission).to_owned()));
                }
            }
        }
    }
    triples
}

proptest! {
    // The default count of cases: a policy is small, its check fast.
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: M4.329. Technique: property. Oracle: relation -- the
    /// sets' algebra, computed plainly.
    #[test]
    fn the_expansion_and_the_check_agree_with_the_sets_algebra(
        members in any_members(),
        allows in proptest::collection::vec(any_rule(), 0..5),
        audited in proptest::collection::vec(any_rule(), 0..3),
        neverallows in proptest::collection::vec(any_rule(), 0..3),
    ) {
        let mut statements: Vec<Statement> = TYPES
            .iter()
            .map(|kind| Statement::Type(name(kind)))
            .chain(ATTRIBUTES.iter().map(|attribute| Statement::TypeAttribute(name(attribute))))
            .collect();
        for (attribute, held) in ATTRIBUTES.iter().zip(&members) {
            if !held.is_empty() {
                statements.push(Statement::TypeAttributeSet {
                    attribute: name(attribute),
                    members: set(held),
                });
            }
        }
        for (access, rules) in [
            (Access::Allow, &allows),
            (Access::AuditAllow, &audited),
            (Access::NeverAllow, &neverallows),
        ] {
            for (source, target, permissions) in rules {
                statements.push(rule(access, source, target, "file", permissions));
            }
        }
        let policy = with("drawn", statements);
        let mut granted = plain_triples(&allows, &members);
        granted.insert(("kernel_t".to_owned(), "kernel_t".to_owned(), "read".to_owned()));
        let forbidden = plain_triples(&neverallows, &members);
        let broken: BTreeSet<(String, String)> = granted
            .intersection(&forbidden)
            .map(|(source, target, _)| (source.clone(), target.clone()))
            .collect();
        match Expanded::new(&policy) {
            Ok(expanded) => {
                prop_assert!(broken.is_empty(), "accepted, though {broken:?} break");
                let triples = |wanted: Access| -> BTreeSet<(String, String, String)> {
                    expanded
                        .vectors()
                        .filter(|(vector, _)| vector.access == wanted)
                        .flat_map(|(vector, permissions)| {
                            permissions.keys().map(move |permission| {
                                (
                                    vector.source.text().to_owned(),
                                    vector.target.text().to_owned(),
                                    permission.text().to_owned(),
                                )
                            })
                        })
                        .collect()
                };
                prop_assert_eq!(triples(Access::Allow), granted);
                prop_assert_eq!(triples(Access::AuditAllow), plain_triples(&audited, &members));
                for attribute in ATTRIBUTES {
                    let types: BTreeSet<String> = expanded
                        .types(&name(attribute))
                        .into_iter()
                        .flatten()
                        .map(|kind| kind.text().to_owned())
                        .collect();
                    prop_assert_eq!(types, plain_types(attribute, &members));
                }
            }
            Err(refusals) => {
                let mut found: BTreeSet<(String, String)> = BTreeSet::new();
                for refusal in refusals.refusals() {
                    let Refusal::NeverAllowed(violation) = refusal else {
                        return Err(TestCaseError::fail(format!("refused otherwise: {refusal}")));
                    };
                    found.extend(violation.pairs.iter().map(|(source, target)| {
                        (source.text().to_owned(), target.text().to_owned())
                    }));
                }
                prop_assert_eq!(found, broken);
            }
        }
    }
}
