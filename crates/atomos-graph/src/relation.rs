// SPDX-License-Identifier: Apache-2.0

//! The relations of the one model, each with its own algebra (decision
//! 0159).
//!
//! systemd, Bazel and Terraform hold one set of nodes and several kinds of
//! edge, because "needs" is not "starts after" and "runs on" is not "is one
//! of k of n": a graph that pours them into one relation answers every
//! question wrongly somewhere. So an edge here always says which relation
//! it is, and every analysis names the relations it reads.

use std::fmt;

/// How strongly one node requires another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Strength {
    /// Without it the node does not work: systemd's `Requires=`.
    Hard,
    /// The node works without it, degraded: systemd's `Wants=`.
    Soft,
}

/// A named relation: an edge `from -> to` reads as "`from` *relation*
/// `to`", and every relation points from what depends to what it depends
/// on -- a group to its members among them -- so that a walk over any of
/// them runs one way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Relation {
    /// `from` needs `to` to exist and work, and starts after it.
    Requires(Strength),
    /// `from` starts after `to`, and needs nothing of it.
    OrderedAfter,
    /// A workload that uses another, whose objectives it inherits (the
    /// maximum principle of decision 0084).
    Uses,
    /// An instance, a unit or a module on the machine that runs it.
    RunsOn,
    /// A machine, a switch or a feed at its site or room.
    LocatedAt,
    /// A machine or a switch on the power feed it draws from.
    PoweredBy,
    /// A machine or a switch on the link or switch it reaches the rest by.
    UplinkedVia,
    /// A group and one of its members: the group works while at least the
    /// number it needs of them do ([`crate::Builder::group`]).
    HasMember,
    /// What is made of parts: an image of its packages, a crate of its
    /// build units.
    Contains,
    /// What was made from a source: a binary from its crate, a package
    /// from its source package.
    BuiltFrom,
    /// A build unit or a step and a file it reads.
    Reads,
    /// An opportunistic use with a proven fallback: the one relation that may
    /// point upwards in the layers, and one no order or availability
    /// follows.
    Observes,
}

impl Relation {
    /// Whether an order follows it: `from` comes after `to`. A requirement
    /// of either strength and an ordering do; nothing else does.
    #[must_use]
    pub fn orders(self) -> bool {
        matches!(self, Self::Requires(_) | Self::OrderedAfter)
    }

    /// Whether `from` fails when `to` does: the series relations of the
    /// structure function. A hard requirement, a use and every placement
    /// do; a soft requirement degrades and fails nothing, an order is no
    /// need, and a member fails its group only by the group's count
    /// ([`Relation::HasMember`], [`crate::Structure`]).
    #[must_use]
    pub fn carries_failure(self) -> bool {
        matches!(
            self,
            Self::Requires(Strength::Hard)
                | Self::Uses
                | Self::RunsOn
                | Self::LocatedAt
                | Self::PoweredBy
                | Self::UplinkedVia
        )
    }
}

impl fmt::Display for Relation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Requires(Strength::Hard) => "requires",
            Self::Requires(Strength::Soft) => "wants",
            Self::OrderedAfter => "comes after",
            Self::Uses => "uses",
            Self::RunsOn => "runs on",
            Self::LocatedAt => "is located at",
            Self::PoweredBy => "is powered by",
            Self::UplinkedVia => "is uplinked via",
            Self::HasMember => "has the member",
            Self::Contains => "contains",
            Self::BuiltFrom => "is built from",
            Self::Reads => "reads",
            Self::Observes => "observes",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Relation, Strength};

    /// Every relation, once.
    const EVERY: [Relation; 13] = [
        Relation::Requires(Strength::Hard),
        Relation::Requires(Strength::Soft),
        Relation::OrderedAfter,
        Relation::Uses,
        Relation::RunsOn,
        Relation::LocatedAt,
        Relation::PoweredBy,
        Relation::UplinkedVia,
        Relation::HasMember,
        Relation::Contains,
        Relation::BuiltFrom,
        Relation::Reads,
        Relation::Observes,
    ];

    #[test]
    fn requirements_and_orderings_alone_order() {
        let ordering: Vec<Relation> = EVERY
            .into_iter()
            .filter(|relation| relation.orders())
            .collect();
        assert_eq!(
            ordering,
            [
                Relation::Requires(Strength::Hard),
                Relation::Requires(Strength::Soft),
                Relation::OrderedAfter
            ]
        );
    }

    #[test]
    fn hard_needs_and_placements_alone_carry_a_failure() {
        // A soft requirement degrades and an observation has its fallback:
        // neither fails what it points from, and a membership fails its
        // group only by the group's count.
        let carrying: Vec<Relation> = EVERY
            .into_iter()
            .filter(|relation| relation.carries_failure())
            .collect();
        assert_eq!(
            carrying,
            [
                Relation::Requires(Strength::Hard),
                Relation::Uses,
                Relation::RunsOn,
                Relation::LocatedAt,
                Relation::PoweredBy,
                Relation::UplinkedVia
            ]
        );
    }

    #[test]
    fn every_relation_reads_as_words_between_two_nodes() {
        let words: Vec<String> = EVERY.iter().map(ToString::to_string).collect();
        assert_eq!(
            words,
            [
                "requires",
                "wants",
                "comes after",
                "uses",
                "runs on",
                "is located at",
                "is powered by",
                "is uplinked via",
                "has the member",
                "contains",
                "is built from",
                "reads",
                "observes"
            ]
        );
    }
}
