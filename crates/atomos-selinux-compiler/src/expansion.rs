// SPDX-License-Identifier: Apache-2.0

//! A policy expanded as CIL expands it (libsepol 3.12.2, `cil_post.c` and
//! `cil_binary.c`): each type attribute to the types it holds, through the
//! attributes it holds; each access rule to the pairs of a source type and
//! a target type it reaches -- `self` to each source type as its own
//! target -- so that what a policy grants is stated type by type; the
//! transitions that reach one pair of types held to one result
//! ([`crate::transitions`]); and every neverallow proven over those grants
//! ([`crate::neverallow`]). An [`Expanded`] is only made of a policy CIL
//! would compile and whose every neverallow holds: the binary policy (05-cilbinary) is written from one.
//! Every name it holds is the policy's own, borrowed, so that an
//! attribute over many types costs a reference a pair.

use std::collections::{BTreeMap, BTreeSet};

use atomos_selinux_policy::{Access, Context, Name, Policy, Statement, Target};

use crate::refusal::{Refusal, Refusals};
use crate::resolution::{Symbols, Typed, context_of};
use crate::{levels, neverallow, transitions};

/// One access vector: what the access rules state for one source type,
/// one target type and one class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Vector<'p> {
    /// What the rules that state it do: `allow` or `auditallow`; a
    /// neverallow states none.
    pub access: Access,
    /// The class.
    pub class: &'p Name,
    /// The source type.
    pub source: &'p Name,
    /// The target type.
    pub target: &'p Name,
}

/// Each permission of a vector, and the statements that state it.
pub type Permissions<'p> = BTreeMap<&'p Name, BTreeSet<&'p Statement>>;

/// The vectors of one access and one class: by source type, then by
/// target type.
pub(crate) type Pairs<'p> = BTreeMap<&'p Name, BTreeMap<&'p Name, Permissions<'p>>>;

/// A policy whose names resolve, whose attributes and rules are expanded to
/// types, and whose every neverallow holds over what it grants.
#[derive(Debug)]
pub struct Expanded<'p> {
    policy: &'p Policy,
    types: BTreeMap<&'p Name, BTreeSet<&'p Name>>,
    vectors: BTreeMap<(Access, &'p Name), Pairs<'p>>,
}

impl<'p> Expanded<'p> {
    /// `policy` resolved, expanded and its neverallows proven.
    ///
    /// # Errors
    ///
    /// [`Refusals`], each naming its statements by their reasons: first
    /// every name CIL would not resolve; where all resolve, every cycle of
    /// attributes, every level or range CIL would not hold and every
    /// context whose role or type its user or role may not hold; where
    /// none, every two transitions that give one pair of types different
    /// results, a policy that grants nothing, and every grant a neverallow
    /// forbids.
    pub fn new(policy: &'p Policy) -> Result<Self, Refusals> {
        let (symbols, refusals) = Symbols::new(policy);
        if let Some(refusals) = Refusals::of(refusals) {
            return Err(refusals);
        }
        let (types, mut refusals) = expanded_types(&symbols);
        let (faults, ranges) = levels::refusals(&symbols);
        refusals.extend(faults);
        for statement in symbols.origins.keys() {
            if let Some(context) = context_of(statement) {
                refusals.extend(held(&symbols, &types, context, statement));
            }
        }
        if let Some(refusals) = Refusals::of(refusals) {
            return Err(refusals);
        }
        let mut expanded = Self {
            policy,
            types,
            vectors: BTreeMap::new(),
        };
        for statement in symbols.origins.keys() {
            expanded.add(statement);
        }
        let mut refusals = transitions::conflicts(&expanded, &symbols, &ranges);
        if expanded.vectors.is_empty() && !expanded.transitions(&symbols) {
            refusals.push(Refusal::NoRule);
        }
        let violations = neverallow::violations(&expanded, &symbols);
        refusals.extend(violations.into_iter().map(Refusal::NeverAllowed));
        match Refusals::of(refusals) {
            Some(refusals) => Err(refusals),
            None => Ok(expanded),
        }
    }

    /// The policy it is the expansion of.
    #[must_use]
    pub fn policy(&self) -> &'p Policy {
        self.policy
    }

    /// The types `name` stands for: a type itself, an attribute every type
    /// it holds, through the attributes it holds; none for a name the
    /// policy does not declare as either.
    #[must_use]
    pub fn types(&self, name: &Name) -> Option<&BTreeSet<&'p Name>> {
        self.types.get(name)
    }

    /// Every access vector the policy's `allow` and `auditallow` rules
    /// state, in their order, with the statements that state each
    /// permission.
    pub fn vectors(&self) -> impl Iterator<Item = (Vector<'p>, &Permissions<'p>)> {
        self.vectors.iter().flat_map(|(&(access, class), pairs)| {
            pairs.iter().flat_map(move |(&source, targets)| {
                targets.iter().map(move |(&target, permissions)| {
                    (
                        Vector {
                            access,
                            class,
                            source,
                            target,
                        },
                        permissions,
                    )
                })
            })
        })
    }

    /// The vectors of `access` and `class`, by source and target type.
    pub(crate) fn pairs(&self, access: Access, class: &'p Name) -> Option<&Pairs<'p>> {
        self.vectors.get(&(access, class))
    }

    /// The pairs of a source type and a target type `source` and `target`
    /// reach: each source type with itself for `self` (no target named).
    pub(crate) fn reached(
        &self,
        source: &Name,
        target: Option<&'p Name>,
    ) -> Vec<(&'p Name, &'p Name)> {
        let sources = self.types.get(source).into_iter().flatten();
        sources
            .flat_map(|source| {
                let targets: Vec<&'p Name> = match target {
                    None => vec![*source],
                    Some(target) => self
                        .types
                        .get(target)
                        .into_iter()
                        .flatten()
                        .copied()
                        .collect(),
                };
                targets.into_iter().map(move |target| (*source, target))
            })
            .collect()
    }

    /// The vectors an `allow` or `auditallow` statement states, added.
    fn add(&mut self, statement: &'p Statement) {
        let Statement::Access {
            access: access @ (Access::Allow | Access::AuditAllow),
            source,
            target,
            class,
            permissions,
        } = statement
        else {
            return;
        };
        for (source, target) in self.reached(source, named(target)) {
            let granted = self
                .vectors
                .entry((*access, class))
                .or_default()
                .entry(source)
                .or_default()
                .entry(target)
                .or_default();
            for permission in permissions.iter() {
                granted.entry(permission).or_default().insert(statement);
            }
        }
    }

    /// Whether a type transition by no object name reaches a pair of
    /// types: the kernel's table of rules holds it beside the vectors.
    fn transitions(&self, symbols: &Symbols<'p>) -> bool {
        symbols.origins.keys().copied().any(|statement| {
            matches!(
                statement,
                Statement::TypeTransition { source, target, object: None, .. }
                    if !self.reached(source, named(target)).is_empty()
            )
        })
    }
}

/// The target a rule names; none for `self`.
pub(crate) fn named(target: &Target) -> Option<&Name> {
    match target {
        Target::Itself => None,
        Target::Named(name) => Some(name),
    }
}

/// Every type and attribute, each with the types it stands for, and a
/// refusal for every cycle of attributes.
fn expanded_types<'p>(
    symbols: &Symbols<'p>,
) -> (BTreeMap<&'p Name, BTreeSet<&'p Name>>, Vec<Refusal>) {
    let mut types: BTreeMap<&'p Name, BTreeSet<&'p Name>> = BTreeMap::new();
    let mut refusals = Vec::new();
    for (name, typed) in &symbols.types {
        if *typed == Typed::Type {
            types.insert(name, BTreeSet::from([*name]));
        }
    }
    for (name, typed) in &symbols.types {
        if *typed == Typed::Attribute {
            let mut path = Vec::new();
            expand(symbols, name, &mut types, &mut path, &mut refusals);
        }
    }
    (types, refusals)
}

/// `attribute` expanded into `types`, its members first; `path` holds the
/// attributes being expanded around it, a cycle where it returns to one.
fn expand<'p>(
    symbols: &Symbols<'p>,
    attribute: &'p Name,
    types: &mut BTreeMap<&'p Name, BTreeSet<&'p Name>>,
    path: &mut Vec<&'p Name>,
    refusals: &mut Vec<Refusal>,
) {
    if types.contains_key(attribute) {
        return;
    }
    if let Some(at) = path.iter().position(|name| *name == attribute) {
        let mut cycle: Vec<Name> = path[at..].iter().map(|name| (*name).clone()).collect();
        let first = cycle
            .iter()
            .enumerate()
            .min_by_key(|(_, name)| *name)
            .map_or(0, |(at, _)| at);
        cycle.rotate_left(first);
        refusals.push(Refusal::Cycle(cycle));
        return;
    }
    path.push(attribute);
    let mut held = BTreeSet::new();
    for member in symbols.members.get(attribute).into_iter().flatten() {
        expand(symbols, member, types, path, refusals);
        held.extend(types.get(*member).into_iter().flatten().copied());
    }
    path.pop();
    types.insert(attribute, held);
}

/// A refusal where `context`'s user may not hold its role or its role its
/// type (`__cil_verify_context`): the objects' role is held to both alike.
fn held(
    symbols: &Symbols<'_>,
    types: &BTreeMap<&Name, BTreeSet<&Name>>,
    context: &Context,
    statement: &Statement,
) -> Option<Refusal> {
    let roles = symbols.user_roles.get(&context.user);
    if !roles.is_some_and(|roles| roles.contains(&context.role)) {
        return Some(Refusal::RoleOfUser {
            user: context.user.clone(),
            role: context.role.clone(),
            by: symbols.origin(statement),
        });
    }
    let held = symbols
        .role_types
        .get(&context.role)
        .into_iter()
        .flatten()
        .any(|named| {
            types
                .get(*named)
                .is_some_and(|types| types.contains(&context.kind))
        });
    (!held).then(|| Refusal::TypeOfRole {
        role: context.role.clone(),
        kind: context.kind.clone(),
        by: symbols.origin(statement),
    })
}
