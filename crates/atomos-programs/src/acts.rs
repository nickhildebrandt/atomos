// SPDX-License-Identifier: Apache-2.0

//! What a program changes of the machine's persistent state where no person
//! asked: the owner's closed list of acts (CONTRIBUTING §11e, "What runs by
//! itself"), and the other kinds of change a program's code holds beside
//! creation.
//!
//! **A state is set once, where it arises** (CONTRIBUTING §3; the owner,
//! D-20261226-1701, D-20261226-1659): what makes a thing gives it its
//! owner, mode and properties, and nothing puts it right again at a start,
//! a login or on a timer -- a departure from the plan is said, never mended
//! (D-20261223-0423-2) -- unless it is one of the acts the owner decided may
//! run by themselves ([`Act`]). Every call of the workspace that changes
//! persistent state -- a file's mode or owner, an extended attribute, a ZFS
//! dataset's property -- is granted in the one owner table (§7a rule 17)
//! with a reason that begins with its class; a program's crate declares in
//! `[package.metadata.atomos]` the acts and the changes ([`Change`]) its
//! code holds, and `atomos-conformance`'s rule C-STATE-1 holds the
//! declaration and the grants to each other, both ways. The unit writer
//! reads them from the table ([`crate::Program::acts`],
//! [`crate::Program::changes`]): a unit a boot, a login, a timer, a path or
//! a socket starts cannot be laid for a program that applies a changed
//! configuration and declares no act.

/// An act a program may do by itself, without a person's command: one row
/// each of CONTRIBUTING's table "What runs by itself" (§11e), the owner's
/// closed list. A variant is added only with his decision, and the table
/// and this list are held to each other, both ways (C-STATE-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Act {
    /// ZFS heals a block from its second copy: a scrub, and every read that
    /// meets a block whose checksum fails.
    SelfHealing,
    /// A hot spare the project names is taken into use, and reported.
    HotSpare,
    /// A staged update is applied, and rolled back after a start that
    /// failed -- the configuration the update carries applied with it.
    StagedUpdate,
    /// The boot partition heals itself, by one proper and thoroughly tested
    /// method, and every healing is reported.
    BootPartitionHealing,
    /// A virtual machine's disk repairs small damage by itself at start,
    /// and logs it.
    VirtualDiskRepair,
    /// A restart restores the network's plan after a change by hand.
    NetworkPlanRestoration,
}

impl Act {
    /// Every act, in the order of the table's rows.
    pub const ALL: [Self; 6] = [
        Self::SelfHealing,
        Self::HotSpare,
        Self::StagedUpdate,
        Self::BootPartitionHealing,
        Self::VirtualDiskRepair,
        Self::NetworkPlanRestoration,
    ];

    /// The act as a crate's manifest declares it, in its `acts`, and as the
    /// reason of a grant names it after `act `.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::SelfHealing => "self-healing",
            Self::HotSpare => "hot-spare",
            Self::StagedUpdate => "staged-update",
            Self::BootPartitionHealing => "boot-partition-healing",
            Self::VirtualDiskRepair => "virtual-disk-repair",
            Self::NetworkPlanRestoration => "network-plan-restoration",
        }
    }

    /// The act as the table's first column says it, word for word.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::SelfHealing => "ZFS heals a block from its second copy",
            Self::HotSpare => "A hot spare the project names is taken into use, and reported",
            Self::StagedUpdate => {
                "A staged update is applied, and rolled back after a start that failed"
            }
            Self::BootPartitionHealing => {
                "The boot partition heals itself, by one proper and thoroughly tested method, \
                 and every healing is reported"
            }
            Self::VirtualDiskRepair => {
                "\"A virtual machine's disk repairs small damage by itself at start and logs it\""
            }
            Self::NetworkPlanRestoration => {
                "A restart restores the network's plan after a change by hand, which needs an \
                 administrator's rights and is allowed; nothing watches in between to restore \
                 it, and whether watching is worth it is being evaluated"
            }
        }
    }

    /// The owner's decisions that allow it, by their register's ids: each
    /// stands in the table's second column.
    #[must_use]
    pub const fn decisions(self) -> &'static [&'static str] {
        match self {
            Self::SelfHealing | Self::StagedUpdate => &["D-20261223-0423-2"],
            Self::HotSpare => &["D-20261223-0423-2", "D-20261223-0521"],
            Self::BootPartitionHealing => &["D-20261223-0428"],
            Self::VirtualDiskRepair => &["D-20261223-0700"],
            Self::NetworkPlanRestoration => &["D-20261223-0659-5"],
        }
    }

    /// The act a crate's manifest names by `word`, where it names one.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|act| act.word() == word)
    }
}

/// A kind of change of persistent state a program's code holds beside
/// creation and the owner's acts: each a class a grant's reason begins
/// with, declared in the crate's `changes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Change {
    /// The act that applies a changed configuration, recorded where the
    /// facility records what it applied -- a ZFS user property, the ESP's
    /// record: done once for each change, never at every start. Where a
    /// boot, a login, a timer, a path or a socket starts it, it is part of
    /// an act of the owner's ([`Act::StagedUpdate`]), which its crate
    /// declares too. A backed-up pool's bound is not: a start applies it
    /// where it is not applied yet, no update starting it, and records it on
    /// the pool's root, and a quota not the one recorded is a person's,
    /// said and never set (decision 0058 as amended 2027-01-01, the
    /// coordinator's ruling of 23:27).
    AppliedConfiguration,
    /// A repair at every start, login or timer that ships today against
    /// the rule: a debt, listed with its last day and its carrier in
    /// `ci/repairs.tsv`, a list that only shrinks.
    Debt,
}

impl Change {
    /// Every kind, in the order a manifest's `changes` lists them.
    pub const ALL: [Self; 2] = [Self::AppliedConfiguration, Self::Debt];

    /// The kind as a crate's manifest declares it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::AppliedConfiguration => "applied-configuration",
            Self::Debt => "debt",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Act, Change};

    /// Requirement: an act is named by one word, which names it back, and
    /// each kind of change by a word of its own. Technique: exhaustive over
    /// the closed lists. Oracle: the word read back is the variant written.
    #[test]
    fn every_act_and_every_change_is_named_back_by_its_word() {
        for act in Act::ALL {
            assert_eq!(Act::named(act.word()), Some(act));
            assert!(!act.decisions().is_empty(), "{act:?} names its decision");
        }
        assert_ne!(Change::ALL[0].word(), Change::ALL[1].word());
        assert_eq!(Act::named("repair"), None);
    }
}
