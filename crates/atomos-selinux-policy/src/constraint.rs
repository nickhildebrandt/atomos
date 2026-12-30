// SPDX-License-Identifier: Apache-2.0

//! The expressions of `mlsconstrain` and `mlsvalidatetrans`: comparisons of
//! the two contexts' levels and of a context's type with named types,
//! joined by `and`, `or` and `not` (the CIL reference, "Constraint
//! Statements").
//!
//! Only the comparisons CIL allows can be made: a level is compared in one
//! of its six pairs, and the third context a validation has (the process
//! that asks) is an operand of a validation's expression alone, by the
//! operand's type. An expression is nested at most [`MOST_NESTING`] deep.

use std::fmt;

use crate::name::{Invalid, NameSet};

/// The deepest an expression nests: a comparison is one deep, and each
/// `and`, `or` and `not` around it adds one. Deep enough for any
/// constraint a policy states -- Fedora's MLS policy nests five -- and
/// shallow enough that reading one back stays far inside a thread's stack.
pub const MOST_NESTING: usize = 12;

/// How two values are compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Relation {
    /// Equal (`eq`).
    Equal,
    /// Not equal (`neq`).
    Unequal,
    /// The first dominates the second (`dom`): levels only.
    Dominates,
    /// The first is dominated by the second (`domby`): levels only.
    DominatedBy,
    /// Neither dominates the other (`incomp`): levels only.
    Incomparable,
}

impl Relation {
    /// The word CIL writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Equal => "eq",
            Self::Unequal => "neq",
            Self::Dominates => "dom",
            Self::DominatedBy => "domby",
            Self::Incomparable => "incomp",
        }
    }

    /// Every relation, in the order of [`Relation`].
    pub const ALL: [Self; 5] = [
        Self::Equal,
        Self::Unequal,
        Self::Dominates,
        Self::DominatedBy,
        Self::Incomparable,
    ];
}

/// The two levels a comparison of levels compares: the source's (`1`) and
/// the target's (`2`) low (`l`) and high (`h`) levels, in the six pairs CIL
/// allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LevelPair {
    /// `l1 l2`.
    LowLow,
    /// `l1 h2`.
    LowHigh,
    /// `h1 l2`.
    HighLow,
    /// `h1 h2`.
    HighHigh,
    /// `l1 h1`: the source's own range.
    SourceRange,
    /// `l2 h2`: the target's own range.
    TargetRange,
}

impl LevelPair {
    /// The two operands, as CIL writes them.
    #[must_use]
    pub fn words(self) -> (&'static str, &'static str) {
        match self {
            Self::LowLow => ("l1", "l2"),
            Self::LowHigh => ("l1", "h2"),
            Self::HighLow => ("h1", "l2"),
            Self::HighHigh => ("h1", "h2"),
            Self::SourceRange => ("l1", "h1"),
            Self::TargetRange => ("l2", "h2"),
        }
    }

    /// Every pair, in the order of [`LevelPair`].
    pub const ALL: [Self; 6] = [
        Self::LowLow,
        Self::LowHigh,
        Self::HighLow,
        Self::HighHigh,
        Self::SourceRange,
        Self::TargetRange,
    ];
}

/// The type operand of an `mlsconstrain`: the source's or the target's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subject {
    /// `t1`, the source's type.
    Source,
    /// `t2`, the target's type.
    Target,
}

/// The type operand of an `mlsvalidatetrans`: the old context's, the new
/// one's, or the asking process's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Transition {
    /// `t1`, the old context's type.
    Old,
    /// `t2`, the new context's type.
    New,
    /// `t3`, the type of the process that asks.
    Process,
}

/// A type operand: what a constraint's comparison of a type names.
pub trait Operand: Copy + Ord + fmt::Debug + 'static {
    /// The word CIL writes it with.
    fn word(self) -> &'static str;
    /// Every operand of the kind, in its order.
    fn all() -> &'static [Self];
}

impl Operand for Subject {
    fn word(self) -> &'static str {
        match self {
            Self::Source => "t1",
            Self::Target => "t2",
        }
    }

    fn all() -> &'static [Self] {
        &[Self::Source, Self::Target]
    }
}

impl Operand for Transition {
    fn word(self) -> &'static str {
        match self {
            Self::Old => "t1",
            Self::New => "t2",
            Self::Process => "t3",
        }
    }

    fn all() -> &'static [Self] {
        &[Self::Old, Self::New, Self::Process]
    }
}

/// Whether a type is or is not among the types named.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Membership {
    /// `eq`: among them.
    Among,
    /// `neq`: not among them.
    NotAmong,
}

impl Membership {
    /// The word CIL writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Among => "eq",
            Self::NotAmong => "neq",
        }
    }
}

/// One part of a [`Constraint`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Expression<O: Operand> {
    /// Two levels compared.
    Levels {
        /// How.
        relation: Relation,
        /// Which two.
        pair: LevelPair,
    },
    /// A context's type compared with named types or attributes.
    Types {
        /// Whose type.
        operand: O,
        /// Among them or not.
        membership: Membership,
        /// The types and attributes.
        types: NameSet,
    },
    /// Both hold.
    And(Box<Constraint<O>>, Box<Constraint<O>>),
    /// Either holds.
    Or(Box<Constraint<O>>, Box<Constraint<O>>),
    /// It does not hold.
    Not(Box<Constraint<O>>),
}

/// A constraint's expression, nested at most [`MOST_NESTING`] deep.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Constraint<O: Operand> {
    expression: Expression<O>,
    depth: usize,
}

impl<O: Operand> Constraint<O> {
    /// Two levels compared.
    #[must_use]
    pub fn levels(relation: Relation, pair: LevelPair) -> Self {
        Self {
            expression: Expression::Levels { relation, pair },
            depth: 1,
        }
    }

    /// `operand`'s type among `types`, or not.
    #[must_use]
    pub fn types(operand: O, membership: Membership, types: NameSet) -> Self {
        Self {
            expression: Expression::Types {
                operand,
                membership,
                types,
            },
            depth: 1,
        }
    }

    /// Both `left` and `right`.
    ///
    /// # Errors
    ///
    /// [`Invalid::Nesting`] when the whole would nest deeper than
    /// [`MOST_NESTING`].
    pub fn and(left: Self, right: Self) -> Result<Self, Invalid> {
        let depth = 1 + left.depth.max(right.depth);
        Self::nested(Expression::And(Box::new(left), Box::new(right)), depth)
    }

    /// `left` or `right`.
    ///
    /// # Errors
    ///
    /// [`Invalid::Nesting`] when the whole would nest deeper than
    /// [`MOST_NESTING`].
    pub fn or(left: Self, right: Self) -> Result<Self, Invalid> {
        let depth = 1 + left.depth.max(right.depth);
        Self::nested(Expression::Or(Box::new(left), Box::new(right)), depth)
    }

    /// `inner` negated: what holds where it does not.
    ///
    /// # Errors
    ///
    /// [`Invalid::Nesting`] when the whole would nest deeper than
    /// [`MOST_NESTING`].
    pub fn negation(inner: Self) -> Result<Self, Invalid> {
        let depth = 1 + inner.depth;
        Self::nested(Expression::Not(Box::new(inner)), depth)
    }

    fn nested(expression: Expression<O>, depth: usize) -> Result<Self, Invalid> {
        if depth > MOST_NESTING {
            return Err(Invalid::Nesting(depth));
        }
        Ok(Self { expression, depth })
    }

    /// What it says.
    #[must_use]
    pub fn expression(&self) -> &Expression<O> {
        &self.expression
    }

    /// How deep it nests: one for a comparison.
    #[must_use]
    pub fn depth(&self) -> usize {
        self.depth
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Constraint, Expression, LevelPair, MOST_NESTING, Membership, Operand, Relation, Subject,
        Transition,
    };
    use crate::name::{Invalid, Name, NameSet};

    /// Verifies: M4.311. Technique: boundary. Oracle: specification.
    #[test]
    fn a_constraint_nests_up_to_its_bound_and_no_deeper() {
        let mut constraint =
            Constraint::<Subject>::levels(Relation::Dominates, LevelPair::HighHigh);
        assert_eq!(constraint.depth(), 1);
        for _ in 2..MOST_NESTING {
            constraint = Constraint::negation(constraint).expect("within the bound");
        }
        assert_eq!(constraint.depth(), MOST_NESTING - 1);
        constraint = Constraint::negation(constraint).expect("at the bound");
        assert_eq!(constraint.depth(), MOST_NESTING);
        let leaf = Constraint::levels(Relation::Equal, LevelPair::LowLow);
        assert_eq!(
            Constraint::and(constraint.clone(), leaf.clone()),
            Err(Invalid::Nesting(MOST_NESTING + 1))
        );
        assert_eq!(
            Constraint::or(leaf, constraint.clone()),
            Err(Invalid::Nesting(MOST_NESTING + 1))
        );
        assert_eq!(
            Constraint::negation(constraint)
                .expect_err("too deep")
                .to_string(),
            "a constraint nested 13 deep is deeper than the 12 a policy holds"
        );
    }

    /// Verifies: M4.311. Technique: partition. Oracle: relation.
    #[test]
    fn a_joined_constraint_holds_its_parts() {
        let trusted = NameSet::new([Name::new("mls_trusted").expect("a name")]).expect("a set");
        let leaf = Constraint::types(Subject::Source, Membership::Among, trusted.clone());
        let levels = Constraint::levels(Relation::Dominates, LevelPair::HighLow);
        let both = Constraint::and(leaf.clone(), levels.clone()).expect("shallow");
        assert_eq!(both.depth(), 2);
        assert_eq!(
            both.expression(),
            &Expression::And(Box::new(leaf.clone()), Box::new(levels))
        );
        assert_eq!(
            leaf.expression(),
            &Expression::Types {
                operand: Subject::Source,
                membership: Membership::Among,
                types: trusted
            }
        );
    }

    /// Verifies: M4.311. Technique: partition. Oracle: specification (the
    /// CIL reference's operand and operator words).
    #[test]
    fn every_word_is_the_one_cil_writes() {
        let relations: Vec<_> = Relation::ALL
            .iter()
            .map(|relation| relation.word())
            .collect();
        assert_eq!(relations, ["eq", "neq", "dom", "domby", "incomp"]);
        let pairs: Vec<_> = LevelPair::ALL.iter().map(|pair| pair.words()).collect();
        assert_eq!(
            pairs,
            [
                ("l1", "l2"),
                ("l1", "h2"),
                ("h1", "l2"),
                ("h1", "h2"),
                ("l1", "h1"),
                ("l2", "h2")
            ]
        );
        let subjects: Vec<_> = Subject::all()
            .iter()
            .map(|operand| operand.word())
            .collect();
        assert_eq!(subjects, ["t1", "t2"]);
        let transitions: Vec<_> = Transition::all()
            .iter()
            .map(|operand| operand.word())
            .collect();
        assert_eq!(transitions, ["t1", "t2", "t3"]);
        assert_eq!(
            (Membership::Among.word(), Membership::NotAmong.word()),
            ("eq", "neq")
        );
    }
}
