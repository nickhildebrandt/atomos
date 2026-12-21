// SPDX-License-Identifier: Apache-2.0

//! The match rules of a bus's connections (`AddMatch`, `RemoveMatch`), and
//! who a broadcast goes to.
//!
//! A connection's rules are a list, each with how often it was added: the
//! spec has a rule added twice need removing twice. A broadcast goes to
//! every connection with a rule that matches it, once however many do.
//!
//! **The index.** A rule that names a sender can match only a message
//! from that sender, so the rules are kept by the sender they name: a
//! broadcast looks only at the connections with a rule of no sender, or of
//! one of the names its sender holds -- its unique name and the well-known
//! names it owns -- as `dbus-broker` keeps its rules by sender
//! (`match.c`). On a desktop's session bus, where most rules are a
//! client's watch on one service's signals or on `NameOwnerChanged` from
//! the bus, a signal is held to the rules of the few that asked for its
//! sender and not to the thousand rules of the bus (`research/dbus-broker.md`
//! counted 1 127 rules among 107 connections).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::Message;
use atomos_dbus::names::BusName;

use crate::broker::PeerId;

/// The match rules of every connection.
#[derive(Debug, Default)]
pub struct Rules {
    /// Each connection's rules, each with how often it was added.
    by_peer: BTreeMap<PeerId, Vec<(MatchRule, usize)>>,
    /// The connections with a rule of no sender, each with how many.
    any_sender: BTreeMap<PeerId, usize>,
    /// The connections with a rule of a sender, by that sender, each with
    /// how many.
    by_sender: HashMap<String, BTreeMap<PeerId, usize>>,
}

impl Rules {
    /// No rule.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `rule` added for `peer`.
    pub fn add(&mut self, peer: PeerId, rule: MatchRule) {
        let index = match rule.of_sender() {
            Some(sender) => self.by_sender.entry(sender.to_string()).or_default(),
            None => &mut self.any_sender,
        };
        *index.entry(peer).or_default() += 1;
        let rules = self.by_peer.entry(peer).or_default();
        match rules.iter_mut().find(|(known, _)| *known == rule) {
            Some((_, count)) => *count += 1,
            None => rules.push((rule, 1)),
        }
    }

    /// `rule` removed once for `peer`: whether it had it.
    pub fn remove(&mut self, peer: PeerId, rule: &MatchRule) -> bool {
        let Some(rules) = self.by_peer.get_mut(&peer) else {
            return false;
        };
        let Some(place) = rules.iter().position(|(known, _)| known == rule) else {
            return false;
        };
        rules[place].1 -= 1;
        if rules[place].1 == 0 {
            rules.remove(place);
        }
        if rules.is_empty() {
            self.by_peer.remove(&peer);
        }
        match rule.of_sender().map(ToString::to_string) {
            Some(sender) => {
                let emptied = self
                    .by_sender
                    .get_mut(&sender)
                    .is_some_and(|index| unindex(index, peer, false));
                if emptied {
                    self.by_sender.remove(&sender);
                }
            }
            None => {
                unindex(&mut self.any_sender, peer, false);
            }
        }
        true
    }

    /// Every rule of `peer` removed, as its disconnect removes them.
    pub fn remove_all(&mut self, peer: PeerId) {
        let rules = self.by_peer.remove(&peer).unwrap_or_default();
        for (rule, _) in rules {
            match rule.of_sender().map(ToString::to_string) {
                Some(sender) => {
                    let emptied = self
                        .by_sender
                        .get_mut(&sender)
                        .is_some_and(|index| unindex(index, peer, true));
                    if emptied {
                        self.by_sender.remove(&sender);
                    }
                }
                None => {
                    unindex(&mut self.any_sender, peer, true);
                }
            }
        }
    }

    /// How many rules `peer` has, each counted as often as it was added:
    /// what the tests hold the index's bookkeeping to.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn count(&self, peer: PeerId) -> usize {
        self.by_peer
            .get(&peer)
            .map_or(0, |rules| rules.iter().map(|(_, count)| count).sum())
    }

    /// The connections a broadcast `message` goes to, in order, each once:
    /// those with a rule that matches it, where `senders` are the names its
    /// sender holds -- its unique name, the well-known names it owns, or
    /// the bus's own name for the bus's signals.
    #[must_use]
    pub fn recipients(&self, message: &Message, senders: &[&str]) -> Vec<PeerId> {
        let mut candidates: BTreeSet<PeerId> = self.any_sender.keys().copied().collect();
        for sender in senders {
            if let Some(index) = self.by_sender.get(*sender) {
                candidates.extend(index.keys().copied());
            }
        }
        let is_sender = |name: &BusName| senders.iter().any(|sender| **name == **sender);
        candidates
            .into_iter()
            .filter(|peer| {
                self.by_peer.get(peer).is_some_and(|rules| {
                    rules
                        .iter()
                        .any(|(rule, _)| rule.matches_from(message, is_sender))
                })
            })
            .collect()
    }
}

/// `peer` counted once less in `index`, or not at all where `all`:
/// whether the index is empty after.
fn unindex(index: &mut BTreeMap<PeerId, usize>, peer: PeerId, all: bool) -> bool {
    let gone = index.get_mut(&peer).is_some_and(|count| {
        *count -= 1;
        all || *count == 0
    });
    if gone {
        index.remove(&peer);
    }
    index.is_empty()
}

#[cfg(test)]
mod tests {
    use atomos_dbus::matching::MatchRule;
    use atomos_dbus::message::Message;
    use proptest::prelude::{prop_assert_eq, proptest};
    use proptest::sample::select;

    use super::Rules;
    use crate::broker::PeerId;

    /// The peer `number`.
    const fn peer(number: u64) -> PeerId {
        PeerId::new(number)
    }

    /// The rule `text`.
    fn rule(text: &str) -> MatchRule {
        MatchRule::read(text).expect("a rule")
    }

    /// The signal `member` of `org.a` from `/a`, with the argument `first`.
    fn signal(member: &str, first: &str) -> Message {
        Message::signal("/a", "org.a", member)
            .and_then(|signal| signal.with_body(vec![first.into()]))
            .expect("a signal")
    }

    #[test]
    fn a_broadcast_goes_to_each_connection_with_a_matching_rule_once() {
        let mut rules = Rules::new();
        rules.add(peer(3), rule("member='Changed'"));
        rules.add(peer(3), rule("interface='org.a'"));
        rules.add(peer(1), rule("sender=':1.9',arg0='x'"));
        rules.add(peer(2), rule("sender='org.service'"));
        rules.add(peer(4), rule("sender=':1.8'"));
        let changed = signal("Changed", "x");
        assert_eq!(
            rules.recipients(&changed, &[":1.9", "org.service"]),
            [peer(1), peer(2), peer(3)]
        );
        assert_eq!(rules.recipients(&changed, &[":1.7"]), [peer(3)]);
        assert_eq!(
            rules.recipients(&signal("Changed", "y"), &[":1.9"]),
            [peer(3)]
        );
        assert_eq!(rules.count(peer(3)), 2);
    }

    #[test]
    fn a_rule_added_twice_is_removed_twice() {
        let mut rules = Rules::new();
        rules.add(peer(1), rule("sender=':1.2'"));
        rules.add(peer(1), rule("sender=':1.2'"));
        rules.add(peer(1), rule("member='M'"));
        assert_eq!(rules.count(peer(1)), 3);
        let message = signal("Other", "x");
        assert!(rules.remove(peer(1), &rule("sender=':1.2'")));
        assert_eq!(rules.recipients(&message, &[":1.2"]), [peer(1)]);
        assert!(rules.remove(peer(1), &rule("sender=':1.2'")));
        assert_eq!(rules.recipients(&message, &[":1.2"]), []);
        assert!(!rules.remove(peer(1), &rule("sender=':1.2'")));
        assert!(!rules.remove(peer(9), &rule("member='M'")));
        assert!(rules.remove(peer(1), &rule("member='M'")));
        assert_eq!(rules.count(peer(1)), 0);
        assert_eq!(rules.recipients(&signal("M", "x"), &[]), []);
    }

    #[test]
    fn a_disconnect_takes_every_rule_of_the_connection() {
        let mut rules = Rules::new();
        rules.add(peer(1), rule("sender=':1.2'"));
        rules.add(peer(1), rule("sender=':1.2',member='Other'"));
        rules.add(peer(1), rule(""));
        rules.add(peer(2), rule("sender=':1.2'"));
        rules.remove_all(peer(1));
        rules.remove_all(peer(5));
        assert_eq!(rules.count(peer(1)), 0);
        assert_eq!(
            rules.recipients(&signal("Other", "x"), &[":1.2"]),
            [peer(2)]
        );
        rules.remove_all(peer(2));
        assert_eq!(rules.recipients(&signal("Other", "x"), &[":1.2"]), []);
    }

    proptest! {
        #[test]
        fn the_index_finds_exactly_whom_every_rule_held_to_the_message_finds(
            steps in proptest::collection::vec(
                (
                    1_u64..5,
                    select(vec![
                        "",
                        "sender=':1.1'",
                        "sender='org.service'",
                        "sender=':1.2',member='Changed'",
                        "member='Changed'",
                        "arg0='x'",
                        "sender='org.service',arg0namespace='x'",
                        "interface='org.b'",
                        "type='signal',sender=':1.3'",
                        "sender='other.service'",
                        "arg0='y',member='Other'",
                    ]),
                    proptest::bool::ANY,
                ),
                0..40,
            ),
            sender in select(vec![":1.1", ":1.2", ":1.3"]),
            owns in proptest::bool::ANY,
            member in select(vec!["Changed", "Other"]),
            argument in select(vec!["x", "x.y", "y"]),
        ) {
            let mut rules = Rules::new();
            let mut model: Vec<(PeerId, MatchRule)> = Vec::new();
            for (number, text, add) in steps {
                let read = rule(text);
                if add {
                    rules.add(peer(number), read.clone());
                    model.push((peer(number), read));
                } else if let Some(place) = model
                    .iter()
                    .position(|(each, known)| *each == peer(number) && *known == read)
                {
                    model.remove(place);
                    prop_assert_eq!(rules.remove(peer(number), &read), true);
                } else {
                    prop_assert_eq!(rules.remove(peer(number), &read), false);
                }
            }
            let mut senders = vec![sender];
            if owns {
                senders.push("org.service");
            }
            let message = signal(member, argument);
            let is_sender = |name: &atomos_dbus::names::BusName| senders.iter().any(|each| **name == **each);
            let mut expected: Vec<PeerId> = model
                .iter()
                .filter(|(_, known)| known.matches_from(&message, is_sender))
                .map(|(each, _)| *each)
                .collect();
            expected.sort_unstable();
            expected.dedup();
            prop_assert_eq!(rules.recipients(&message, &senders), expected);
        }
    }
}
