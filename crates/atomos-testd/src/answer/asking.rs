// SPDX-License-Identifier: Apache-2.0

//! One asking of the claims, and what it learned of the units it ran
//! (roadmap M19.47).

use std::cell::RefCell;
use std::collections::BTreeMap;

use super::Answer;

/// One asking of the claims -- a round, with the asks again while the
/// machine settles; a breaker's wait for its claim to fail, or to hold again
/// -- and what it learned of the units it ran: a claim that runs a unit is
/// answered by that one run for the rest of the asking, until the machine
/// says something new since -- for a pool's service, an event ZFS posted --
/// as asking again changes nothing the run read, and a start at each ask
/// met systemd's start limit (roadmap M19.47, [`crate::pool_services`]). A
/// new asking runs it again.
#[derive(Debug, Default)]
pub(crate) struct Asking {
    /// Each unit run, by its name: the answer its run gave, and how much
    /// the machine had said when it ended -- the evidence it was run on.
    ran: RefCell<BTreeMap<String, (Answer, usize)>>,
}

impl Asking {
    /// The answer the run of `unit` gave in this asking, where it ran, and
    /// the evidence it was run on.
    pub(crate) fn ran(&self, unit: &str) -> Option<(Answer, usize)> {
        self.ran.borrow().get(unit).cloned()
    }

    /// `answer`, the one the run of `unit` gave on `evidence`, kept for the
    /// rest of the asking, or until the machine says more.
    pub(crate) fn keep(&self, unit: &str, answer: Answer, evidence: usize) {
        self.ran
            .borrow_mut()
            .insert(unit.to_owned(), (answer, evidence));
    }
}
