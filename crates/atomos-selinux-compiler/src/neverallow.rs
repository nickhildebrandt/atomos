// SPDX-License-Identifier: Apache-2.0

//! Every neverallow proven over what the policy grants, at build
//! (selinuxhardening §3; libsepol 3.12.2's `check_assertions`, which
//! `secilc` runs unless told `--disable-neverallow`): a neverallow is broken
//! where an `allow`, expanded to types, grants a source type it names, on a
//! target type it names -- under `self`, on the source type itself -- of
//! its class, a permission it names. `auditallow` grants nothing and breaks
//! none. Each break is named by both rules and their reasons, and by the
//! permissions and the pairs of types it is about.

use std::collections::{BTreeMap, BTreeSet};

use atomos_selinux_policy::{Access, Name, NameSet, Statement, Target};

use crate::expansion::{Expanded, Permissions};
use crate::refusal::Violation;
use crate::resolution::Symbols;

/// What one `allow` grants that one neverallow forbids.
#[derive(Default)]
struct Broken<'p> {
    permissions: BTreeSet<&'p Name>,
    pairs: BTreeSet<(&'p Name, &'p Name)>,
}

/// Every break of a neverallow of `expanded`'s policy, in their order.
pub(crate) fn violations<'p>(expanded: &Expanded<'p>, symbols: &Symbols<'p>) -> Vec<Violation> {
    let mut found = Vec::new();
    for statement in symbols.origins.keys().copied() {
        let Statement::Access {
            access: Access::NeverAllow,
            source,
            target,
            class,
            permissions,
        } = statement
        else {
            continue;
        };
        let Some(granted) = expanded.pairs(Access::Allow, class) else {
            continue;
        };
        // None for `self`; else the types of the target named.
        let targets = match target {
            Target::Itself => None,
            Target::Named(target) => Some(expanded.types(target)),
        };
        let mut broken: BTreeMap<&Statement, Broken<'p>> = BTreeMap::new();
        for source in expanded.types(source).into_iter().flatten() {
            let Some(reached) = granted.get(*source) else {
                continue;
            };
            match targets {
                None => {
                    if let Some(given) = reached.get(*source) {
                        forbidden(&mut broken, permissions, (source, source), given);
                    }
                }
                Some(targets) => {
                    for (target, given) in reached {
                        if targets.is_some_and(|targets| targets.contains(*target)) {
                            forbidden(&mut broken, permissions, (source, target), given);
                        }
                    }
                }
            }
        }
        found.extend(broken.into_iter().map(|(allow, broken)| {
            Violation {
                neverallow: symbols.origin(statement),
                allow: symbols.origin(allow),
                permissions: broken.permissions.into_iter().cloned().collect(),
                pairs: broken
                    .pairs
                    .into_iter()
                    .map(|(source, target)| (source.clone(), target.clone()))
                    .collect(),
            }
        }));
    }
    found
}

/// What `given`, the permissions granted on one pair, gives of
/// `permissions`, entered under each `allow` that gives it.
fn forbidden<'p>(
    broken: &mut BTreeMap<&'p Statement, Broken<'p>>,
    permissions: &'p NameSet,
    (source, target): (&&'p Name, &&'p Name),
    given: &Permissions<'p>,
) {
    for permission in permissions.iter() {
        for allow in given.get(permission).into_iter().flatten() {
            let broken = broken.entry(*allow).or_default();
            broken.permissions.insert(permission);
            broken.pairs.insert((*source, *target));
        }
    }
}
