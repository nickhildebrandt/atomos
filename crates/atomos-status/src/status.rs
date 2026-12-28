// SPDX-License-Identifier: Apache-2.0

//! A machine's whole status as one caller reads it, and its summary: the
//! counts, "All well." and the exit code.

use atomos_catalogue::status::Verdict;
use jiff::Timestamp;

use crate::item::{Item, Tier};
use crate::reading::{Assessment, Cause, Unreadable};

/// Whether the agent, `atomos-node`, answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Agent {
    /// It answered: the items are its evaluation, and what the command
    /// read itself.
    Answered,
    /// It is not running, or did not answer: the items are what the command
    /// read itself, and the agent's are unknown for it.
    Silent {
        /// Since when, where systemd says it.
        since: Option<Timestamp>,
    },
}

/// From where a machine answered (decision 0302: the first page always
/// names it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Via {
    /// For itself: the command runs on it.
    Here,
    /// By its attested report (roadmap M17.17), as the computer named
    /// received it: a machine of the project, asked from the
    /// administrator's computer.
    Report {
        /// The computer that received the report, by its name.
        on: String,
    },
}

/// A machine's status, as one tier reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// The machine that answered, by its name.
    pub machine: String,
    /// The atomos version it runs.
    pub version: String,
    /// From where it answered.
    pub via: Via,
    /// The caller's tier.
    pub tier: Tier,
    /// When it was read.
    pub at: Timestamp,
    /// Whether the agent answered.
    pub agent: Agent,
    /// Its items, in the table's order.
    pub items: Vec<Item>,
}

/// What a status comes to, the same for every tier: every verdict is
/// anyone's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    /// Items whose subject does not hold.
    pub faults: usize,
    /// Items that need a person soon.
    pub warnings: usize,
    /// Items not assessable for a cause of their own.
    pub unknown: usize,
    /// Items not assessable only because the agent did not answer: where
    /// it answered, an item that still waits for it is unknown for a cause
    /// of its own, and counted as such.
    pub unknown_for_the_agent: usize,
    /// Items worth knowing about.
    pub notices: usize,
    /// Items this machine cannot know.
    pub absent: usize,
    /// Items the caller is kept from a value of.
    pub withheld: usize,
    /// Whether the agent answered.
    pub agent_answered: bool,
}

impl Summary {
    /// Counts a status.
    #[must_use]
    pub fn of(status: &Status) -> Self {
        let mut summary = Self {
            faults: 0,
            warnings: 0,
            unknown: 0,
            unknown_for_the_agent: 0,
            notices: 0,
            absent: 0,
            withheld: 0,
            agent_answered: status.agent == Agent::Answered,
        };
        for item in &status.items {
            if item.withholds_from(status.tier) {
                summary.withheld += 1;
            }
            match item.judged().assessment() {
                Assessment::Absent(_) | Assessment::Withheld(None) => summary.absent += 1,
                Assessment::Unknown(Cause::Unreadable(Unreadable::Agent))
                    if !summary.agent_answered =>
                {
                    summary.unknown_for_the_agent += 1;
                }
                Assessment::Unknown(_) => summary.unknown += 1,
                Assessment::Judged { verdict, .. } | Assessment::Withheld(Some(verdict)) => {
                    match verdict {
                        Verdict::Fault => summary.faults += 1,
                        Verdict::Warning => summary.warnings += 1,
                        Verdict::Unknown => summary.unknown += 1,
                        Verdict::Notice => summary.notices += 1,
                        Verdict::Fine => {}
                    }
                }
            }
        }
        summary
    }

    /// "All well.": the agent answered, and every item this machine can
    /// know was read and judged fine or notice.
    #[must_use]
    pub fn all_well(self) -> bool {
        self.agent_answered && self.faults == 0 && self.warnings == 0 && self.unknown == 0
    }

    /// The exit code, the first that applies (decision 0302): 4 a fault,
    /// read by the agent or the command alike; 1 the agent did not answer;
    /// 3 no verdict, something unreadable for a cause of its own; 0
    /// otherwise -- a warning is said, and fails no script.
    #[must_use]
    pub fn exit_code(self) -> u8 {
        if self.faults > 0 {
            4
        } else if !self.agent_answered {
            1
        } else if self.unknown > 0 {
            3
        } else {
            0
        }
    }
}
