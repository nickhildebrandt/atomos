// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The replies a bus waits for: each method call forwarded that expects one,
//! bound to the three that make it -- the caller, the call's serial and the
//! callee.
//!
//! Only a reply that answers such a call is forwarded, and only from the
//! callee: a reply forged by another connection, or one sent twice, has no
//! call to answer. Every call is answered once -- by its reply, or, where
//! the callee goes first, by the bus's `NoReply` -- and a caller that goes
//! takes its calls with it. That closes the class of forged replies that
//! `xdg-dbus-proxy` (CVE-2026-94422) and `dbus-daemon` 1.16.6 met, which
//! the bus closes once more by refusing a call or a signal that carries a
//! `REPLY_SERIAL` (see the broker).

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use crate::broker::PeerId;

/// The calls that wait for a reply.
#[derive(Debug, Default)]
pub struct Pending {
    /// The callee of each caller's call, by the call's serial.
    calls: BTreeMap<(PeerId, NonZeroU32), PeerId>,
    /// The same, by the callee, so that its going answers them.
    by_callee: BTreeSet<(PeerId, PeerId, NonZeroU32)>,
    /// How many calls each caller waits for, which its budget holds.
    by_caller: BTreeMap<PeerId, usize>,
}

impl Pending {
    /// No call waiting.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The call `serial` of `asker` to `callee` waits for its reply:
    /// `false` where a call of that serial waits already, which the asker
    /// is refused.
    pub fn wait(&mut self, asker: PeerId, serial: NonZeroU32, callee: PeerId) -> bool {
        if self.calls.contains_key(&(asker, serial)) {
            return false;
        }
        self.calls.insert((asker, serial), callee);
        self.by_callee.insert((callee, asker, serial));
        *self.by_caller.entry(asker).or_default() += 1;
        true
    }

    /// A reply from `callee` to the call `serial` of `asker`: whether that
    /// call waited for it, which it then no longer does.
    pub fn answer(&mut self, asker: PeerId, serial: NonZeroU32, callee: PeerId) -> bool {
        if self.calls.get(&(asker, serial)) != Some(&callee) {
            return false;
        }
        self.calls.remove(&(asker, serial));
        self.by_callee.remove(&(callee, asker, serial));
        self.uncount(asker);
        true
    }

    /// How many calls `caller` waits for replies to.
    #[must_use]
    pub fn waiting(&self, caller: PeerId) -> usize {
        self.by_caller.get(&caller).copied().unwrap_or_default()
    }

    /// One call fewer that `caller` waits for: one of those it counts.
    fn uncount(&mut self, caller: PeerId) {
        let count = self.by_caller.entry(caller).or_default();
        *count = count.saturating_sub(1);
        if *count == 0 {
            self.by_caller.remove(&caller);
        }
    }

    /// `peer` went: the calls it made forgotten, and the calls made to it
    /// handed back -- each caller and serial, in order -- for the bus to
    /// answer with `NoReply`.
    pub fn gone(&mut self, peer: PeerId) -> Vec<(PeerId, NonZeroU32)> {
        let made: Vec<((PeerId, NonZeroU32), PeerId)> = self
            .calls
            .range((peer, NonZeroU32::MIN)..=(peer, NonZeroU32::MAX))
            .map(|(&call, &callee)| (call, callee))
            .collect();
        for (call, callee) in made {
            self.calls.remove(&call);
            self.by_callee.remove(&(callee, call.0, call.1));
        }
        self.by_caller.remove(&peer);
        let owed: Vec<(PeerId, NonZeroU32)> = self
            .by_callee
            .range((peer, PeerId::MIN, NonZeroU32::MIN)..=(peer, PeerId::MAX, NonZeroU32::MAX))
            .map(|&(_, caller, serial)| (caller, serial))
            .collect();
        for &(caller, serial) in &owed {
            self.calls.remove(&(caller, serial));
            self.by_callee.remove(&(peer, caller, serial));
            self.uncount(caller);
        }
        owed
    }

    /// How many calls wait: what the tests hold the bookkeeping to.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.calls.len()
    }

    /// Whether no call waits.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.calls.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use proptest::prelude::{prop_assert_eq, proptest};

    use super::Pending;
    use crate::broker::PeerId;

    /// The peer `number`.
    const fn peer(number: u64) -> PeerId {
        PeerId::new(number)
    }

    /// The serial `number`.
    fn serial(number: u32) -> NonZeroU32 {
        NonZeroU32::new(number).expect("not nought")
    }

    #[test]
    fn a_reply_is_forwarded_once_and_only_from_the_callee() {
        let mut pending = Pending::new();
        assert!(pending.is_empty());
        assert!(pending.wait(peer(1), serial(7), peer(2)));
        // The same serial again is refused while the first waits.
        assert!(!pending.wait(peer(1), serial(7), peer(3)));
        assert_eq!(pending.len(), 1);
        // A stranger's forgery, a wrong serial, and the right reply.
        assert!(!pending.answer(peer(1), serial(7), peer(3)));
        assert!(!pending.answer(peer(1), serial(8), peer(2)));
        assert!(pending.answer(peer(1), serial(7), peer(2)));
        // Never twice.
        assert!(!pending.answer(peer(1), serial(7), peer(2)));
        assert!(pending.is_empty());
    }

    #[test]
    fn a_callee_that_goes_owes_no_reply_and_a_caller_takes_its_calls() {
        let mut pending = Pending::new();
        pending.wait(peer(1), serial(1), peer(2));
        pending.wait(peer(3), serial(4), peer(2));
        pending.wait(peer(2), serial(9), peer(1));
        pending.wait(peer(1), serial(2), peer(3));
        // The callee 2 goes: its callers are answered, and its own call is
        // forgotten.
        assert_eq!(
            pending.gone(peer(2)),
            [(peer(1), serial(1)), (peer(3), serial(4))]
        );
        assert_eq!(pending.len(), 1);
        // The caller 1 goes: its call is forgotten, and no reply owed.
        assert_eq!(pending.gone(peer(1)), []);
        assert!(pending.is_empty());
        assert!(!pending.answer(peer(1), serial(2), peer(3)));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_call_is_answered_once_or_owed_once(
            steps in proptest::collection::vec((1_u64..4, 1_u32..4, 1_u64..4, 0_u8..3), 0..80),
        ) {
            let mut pending = Pending::new();
            let mut model = std::collections::BTreeMap::new();
            for (caller, number, callee, what) in steps {
                let call = (peer(caller), serial(number));
                match what {
                    0 => {
                        let fresh = !model.contains_key(&call);
                        prop_assert_eq!(pending.wait(call.0, call.1, peer(callee)), fresh);
                        model.entry(call).or_insert(peer(callee));
                    }
                    1 => {
                        let waits = model.get(&call) == Some(&peer(callee));
                        prop_assert_eq!(pending.answer(call.0, call.1, peer(callee)), waits);
                        if waits {
                            model.remove(&call);
                        }
                    }
                    _ => {
                        let owed: Vec<_> = model
                            .iter()
                            .filter(|&(&(from, _), &to)| to == peer(callee) && from != peer(callee))
                            .map(|(&call, _)| call)
                            .collect();
                        model.retain(|&(from, _), &mut to| from != peer(callee) && to != peer(callee));
                        prop_assert_eq!(pending.gone(peer(callee)), owed);
                    }
                }
                prop_assert_eq!(pending.len(), model.len());
                // Each caller's count, which its budget holds, is the calls
                // it waits for.
                for each in 1_u64..4 {
                    let waits = model.keys().filter(|&&(from, _)| from == peer(each)).count();
                    prop_assert_eq!(pending.waiting(peer(each)), waits);
                }
            }
        }
    }
}
