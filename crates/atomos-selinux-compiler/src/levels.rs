// SPDX-License-Identifier: Apache-2.0

//! The levels and ranges of a policy, held as CIL holds them (libsepol
//! 3.12.2, `cil_verify.c`: `__cil_verify_levelrange`,
//! `__cil_verify_user_post_eval`, `__cil_verify_context`): every category of
//! a level one its sensitivity may hold (`sensitivitycategory`); a run of
//! categories forwards in the category order; a range's high level
//! dominating its low; a user's default level inside its range; and a
//! context's range inside its user's -- its categories too, but for the
//! objects' role. A policy is always MLS (05-cilbinary), so every context
//! has its range.

use std::collections::{BTreeMap, BTreeSet};

use atomos_selinux_policy::{Categories, Context, Level, Name, NameList, Range, Statement};

use crate::refusal::{Order, Refusal};
use crate::resolution::{OBJECT_ROLE, Symbols, context_of};

/// A level as positions: its sensitivity's in the sensitivity order, its
/// categories' in the category order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Point {
    sensitivity: usize,
    categories: BTreeSet<usize>,
}

impl Point {
    /// Whether it dominates `other`: a sensitivity as high or higher, and
    /// every category of `other`.
    fn dominates(&self, other: &Self) -> bool {
        self.sensitivity >= other.sensitivity && other.categories.is_subset(&self.categories)
    }
}

/// A range as positions: its low level, and its high.
pub(crate) type Span = (Point, Point);

/// What is wrong with a level or a range, before the statement holding it
/// is named.
enum Fault {
    /// A category its sensitivity may not hold.
    Category { category: Name, sensitivity: Name },
    /// A run of categories backwards.
    Backwards { first: Name, last: Name },
    /// A high level that does not dominate the low.
    Undominated,
    /// Outside the user's range.
    Outside(Name),
}

/// The orders, the categories each sensitivity may hold, and each user's
/// range.
struct Lattice<'p> {
    sensitivities: BTreeMap<&'p Name, usize>,
    /// The categories, in their order.
    categories: Vec<&'p Name>,
    /// Each category's place in that order.
    places: BTreeMap<&'p Name, usize>,
    held: BTreeMap<&'p Name, BTreeSet<usize>>,
    /// Each user's range that CIL holds; one it refuses is refused where
    /// it is stated.
    users: BTreeMap<&'p Name, Span>,
}

/// Every refusal of the levels and ranges of the policy `symbols` resolves,
/// its names all resolving and its orders whole; and the range each
/// `rangetransition` CIL holds gives, as positions, for the transitions'
/// check ([`crate::transitions`]): two of one key give one range where
/// their positions are one, however each states it.
pub(crate) fn refusals<'p>(symbols: &Symbols<'p>) -> (Vec<Refusal>, BTreeMap<&'p Statement, Span>) {
    let ordered = |order: Order| {
        symbols
            .orders
            .get(&order)
            .copied()
            .into_iter()
            .flat_map(NameList::names)
    };
    let mut lattice = Lattice {
        sensitivities: ordered(Order::Sensitivities)
            .enumerate()
            .map(|(at, name)| (name, at))
            .collect(),
        categories: ordered(Order::Categories).collect(),
        places: ordered(Order::Categories)
            .enumerate()
            .map(|(at, name)| (name, at))
            .collect(),
        held: BTreeMap::new(),
        users: BTreeMap::new(),
    };
    let mut refusals = Vec::new();
    let mut ranges = BTreeMap::new();
    for statement in symbols.origins.keys() {
        if let Statement::SensitivityCategory {
            sensitivity,
            categories,
        } = statement
        {
            match lattice.run(categories) {
                Ok(categories) => {
                    let positions: Vec<usize> = categories.iter().map(|(at, _)| *at).collect();
                    lattice
                        .held
                        .entry(sensitivity)
                        .or_default()
                        .extend(positions);
                }
                Err(fault) => refusals.push(fault.refusal(symbols, statement)),
            }
        }
    }
    let users: BTreeMap<_, _> = symbols
        .user_ranges
        .iter()
        .filter_map(|(user, range)| Some((*user, lattice.range(range).ok()?)))
        .collect();
    lattice.users = users;
    for statement in symbols.origins.keys().copied() {
        match lattice.statement(statement) {
            Ok(span) => ranges.extend(span.map(|span| (statement, span))),
            Err(fault) => refusals.push(fault.refusal(symbols, statement)),
        }
    }
    (refusals, ranges)
}

impl Fault {
    /// The refusal of `statement`, which holds it.
    fn refusal(self, symbols: &Symbols<'_>, statement: &Statement) -> Refusal {
        let by = symbols.origin(statement);
        match self {
            Self::Category {
                category,
                sensitivity,
            } => Refusal::CategoryOfSensitivity {
                category,
                sensitivity,
                by,
            },
            Self::Backwards { first, last } => Refusal::Backwards { first, last, by },
            Self::Undominated => Refusal::Undominated { by },
            Self::Outside(user) => Refusal::OutsideUser { user, by },
        }
    }
}

impl Lattice<'_> {
    /// What is wrong with the levels and ranges `statement` holds, where
    /// anything is; else a range transition's range.
    fn statement(&self, statement: &Statement) -> Result<Option<Span>, Fault> {
        match statement {
            Statement::RangeTransition { range, .. } => self.range(range).map(Some),
            Statement::UserRange { range, .. } => self.range(range).map(|_| None),
            Statement::UserLevel { user, level } => {
                let point = self.level(level)?;
                let inside = self
                    .users
                    .get(user)
                    .is_none_or(|(low, high)| high.dominates(&point) && point.dominates(low));
                inside
                    .then_some(None)
                    .ok_or_else(|| Fault::Outside(user.clone()))
            }
            _ => context_of(statement)
                .map_or(Ok(None), |context| self.context(context).map(|()| None)),
        }
    }

    /// A context's range, and that it lies inside its user's.
    fn context(&self, context: &Context) -> Result<(), Fault> {
        let (low, high) = self.range(&context.range)?;
        let objects = context.role.text() == OBJECT_ROLE;
        let inside = self
            .users
            .get(&context.user)
            .is_none_or(|(user_low, user_high)| {
                low.sensitivity >= user_low.sensitivity
                    && high.sensitivity <= user_high.sensitivity
                    && (objects
                        || (user_low.categories.is_subset(&low.categories)
                            && high.categories.is_subset(&user_high.categories)))
            });
        inside
            .then_some(())
            .ok_or_else(|| Fault::Outside(context.user.clone()))
    }

    /// A range's levels, the high dominating the low.
    fn range(&self, range: &Range) -> Result<Span, Fault> {
        let low = self.level(&range.low)?;
        let high = self.level(&range.high)?;
        if !high.dominates(&low) {
            return Err(Fault::Undominated);
        }
        Ok((low, high))
    }

    /// A level's positions, each of its categories one its sensitivity
    /// may hold.
    fn level(&self, level: &Level) -> Result<Point, Fault> {
        let categories = match &level.categories {
            Some(categories) => self.run(categories)?,
            None => Vec::new(),
        };
        let held = self.held.get(&level.sensitivity);
        if let Some((_, category)) = categories
            .iter()
            .find(|(at, _)| !held.is_some_and(|held| held.contains(at)))
        {
            return Err(Fault::Category {
                category: (*category).clone(),
                sensitivity: level.sensitivity.clone(),
            });
        }
        Ok(Point {
            sensitivity: self
                .sensitivities
                .get(&level.sensitivity)
                .copied()
                .unwrap_or_default(),
            categories: categories.into_iter().map(|(at, _)| at).collect(),
        })
    }

    /// Where `category` stands in the category order.
    fn position(&self, category: &Name) -> usize {
        self.places.get(category).copied().unwrap_or_default()
    }

    /// Categories, named or a run forwards, each with its position.
    fn run<'a>(&'a self, categories: &'a Categories) -> Result<Vec<(usize, &'a Name)>, Fault> {
        match categories {
            Categories::Each(names) => Ok(names
                .iter()
                .map(|name| (self.position(name), name))
                .collect()),
            Categories::Run { first, last } => {
                let (from, to) = (self.position(first), self.position(last));
                if from > to {
                    return Err(Fault::Backwards {
                        first: first.clone(),
                        last: last.clone(),
                    });
                }
                Ok(self
                    .categories
                    .iter()
                    .enumerate()
                    .skip(from)
                    .take(to + 1 - from)
                    .map(|(at, name)| (at, *name))
                    .collect())
            }
        }
    }
}
