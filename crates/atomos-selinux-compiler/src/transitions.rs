// SPDX-License-Identifier: Apache-2.0

//! Transitions held to one result a key, as CIL holds them (libsepol
//! 3.12.2, `cil_binary.c`: "Conflicting type rules" of
//! `__cil_insert_type_rule`, "Conflicting name type transition rules" of
//! `__cil_typetransition_to_avtab_helper`, "Conflicting Range transition
//! rules" of `__cil_rangetransition_to_policydb`). The kernel's tables hold
//! one result for each source type, target type and class -- and object
//! name, for a transition by name -- so two `typetransition`s that reach one
//! such key through their attributes or `self` give one type, and two
//! `rangetransition`s one range, compared as levels (`mls_range_eq`), not as
//! text. The same result stated twice is one rule, as CIL keeps it.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use atomos_selinux_policy::{Name, ObjectName, Statement};

use crate::expansion::{Expanded, named};
use crate::levels::Span;
use crate::refusal::Refusal;
use crate::resolution::Symbols;

/// What a transition gives.
#[derive(Clone, Copy, PartialEq)]
enum Given<'a> {
    /// A type, by `typetransition`.
    Type(&'a Name),
    /// A range, by `rangetransition`.
    Range(&'a Span),
}

/// A table a transition is in, and its key there but for the pair of
/// types: whether it is a range transition, its class, its object name.
type Table<'a> = (bool, &'a Name, Option<&'a ObjectName>);

/// A transition's whole key: its table, its source type, its target type.
type Key<'a> = (Table<'a>, &'a Name, &'a Name);

/// One transition statement: where it is, what it reaches, what it gives.
struct Transition<'a> {
    statement: &'a Statement,
    table: Table<'a>,
    source: &'a Name,
    target: Option<&'a Name>,
    given: Given<'a>,
}

/// A refusal for every two transitions of the policy that reach one key
/// and give it different results, naming the first pair of types where
/// they meet; `ranges` holds each range transition's range.
pub(crate) fn conflicts<'a, 'p: 'a>(
    expanded: &Expanded<'p>,
    symbols: &Symbols<'p>,
    ranges: &'a BTreeMap<&'p Statement, Span>,
) -> Vec<Refusal> {
    let mut given: BTreeMap<Key<'a>, (Given<'a>, &'a Statement)> = BTreeMap::new();
    let mut met: BTreeMap<(&'a Statement, &'a Statement), Key<'a>> = BTreeMap::new();
    for rule in symbols
        .origins
        .keys()
        .copied()
        .filter_map(|statement| transition(statement, ranges))
    {
        for (source, target) in expanded.reached(rule.source, rule.target) {
            match given.entry((rule.table, source, target)) {
                Entry::Vacant(vacant) => {
                    vacant.insert((rule.given, rule.statement));
                }
                Entry::Occupied(occupied) => {
                    let (before, first) = *occupied.get();
                    if before != rule.given {
                        met.entry((first, rule.statement))
                            .or_insert((rule.table, source, target));
                    }
                }
            }
        }
    }
    met.into_iter()
        .map(
            |((first, second), ((range, class, object), source, target))| Refusal::Conflicting {
                first: symbols.origin(first),
                second: symbols.origin(second),
                domain: source.clone(),
                target: target.clone(),
                class: class.clone(),
                object: object.cloned(),
                range,
            },
        )
        .collect()
}

/// `statement` as a transition, where it is one.
fn transition<'a>(
    statement: &'a Statement,
    ranges: &'a BTreeMap<&'a Statement, Span>,
) -> Option<Transition<'a>> {
    match statement {
        Statement::TypeTransition {
            source,
            target,
            class,
            object,
            result,
        } => Some(Transition {
            statement,
            table: (false, class, object.as_ref()),
            source,
            target: named(target),
            given: Given::Type(result),
        }),
        Statement::RangeTransition {
            source,
            target,
            class,
            ..
        } => ranges.get(statement).map(|range| Transition {
            statement,
            table: (true, class, None),
            source,
            target: Some(target),
            given: Given::Range(range),
        }),
        _ => None,
    }
}
