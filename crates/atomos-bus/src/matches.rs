// SPDX-License-Identifier: Apache-2.0

//! Follows `dbus-broker`: `src/bus/match.c`; match rules kept by the sender they name, read and
//! rewritten, no line translated.
//!
//! The match rules of a bus's connections (`AddMatch`, `RemoveMatch`), and
//! who a broadcast goes to.
//!
//! A connection's rules are kept by rule, each with how often it was
//! added: the spec has a rule added twice need removing twice. A broadcast
//! goes to every connection with a rule that matches it, once however many
//! do.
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
//!
//! **Adding and removing cost the same with one rule as with the most a
//! connection may hold.** A connection's rules are a list, which a
//! broadcast runs through, and a hash map from each rule -- read into its
//! one canonical form -- to its place in the list, by which `AddMatch` and
//! `RemoveMatch` find it at once; a rule removed for the last time leaves
//! its place to the list's last, so the list keeps the order of adding
//! only until a rule is removed, and no order is promised. A list
//! scanned for the rule made both grow with the rules, and a hash map
//! alone made a broadcast half as slow again, its order losing the first
//! rule that matches (measurement 0171). The connections are kept in order
//! by their numbers, so that a broadcast's recipients come in order.
//!
//! How many rules a connection may hold is the broker's to say
//! ([`crate::broker::Limits`]); [`Rules::count`] tells it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::Message;
use atomos_dbus::names::BusName;
use atomos_lookup::Lookup;

use crate::broker::PeerId;

/// One connection's rules: each with how often it was added, in a list a
/// broadcast runs through, and found in it by the rule.
#[derive(Default)]
struct Held {
    /// The rules, each with how often it was added, in no order.
    rules: Vec<(MatchRule, usize)>,
    /// Where each rule is in `rules`, keyed by the rules a client chose.
    places: Lookup<MatchRule, usize>,
    /// How many additions the rules make.
    count: usize,
}

/// The rules and their count; the places, which only say again where
/// each rule is and have no order of their own (a rule has none), left out.
impl fmt::Debug for Held {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Held")
            .field("rules", &self.rules)
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}

impl Held {
    /// `rule` added once more.
    fn add(&mut self, rule: MatchRule) {
        if let Some(&place) = self.places.get(&rule) {
            self.rules[place].1 += 1;
        } else {
            self.places.insert(rule.clone(), self.rules.len());
            self.rules.push((rule, 1));
        }
        self.count += 1;
    }

    /// `rule` removed once: whether it was there. A rule removed for the
    /// last time leaves its place to the last rule of the list.
    fn remove(&mut self, rule: &MatchRule) -> bool {
        let Some(&place) = self.places.get(rule) else {
            return false;
        };
        self.count -= 1;
        self.rules[place].1 -= 1;
        if self.rules[place].1 == 0 {
            self.places.remove(rule);
            self.rules.swap_remove(place);
            if let Some((moved, _)) = self.rules.get(place)
                && let Some(slot) = self.places.get_mut(moved)
            {
                *slot = place;
            }
        }
        true
    }
}

/// The match rules of every connection.
#[derive(Debug, Default)]
pub struct Rules {
    /// Each connection's rules.
    by_peer: BTreeMap<PeerId, Held>,
    /// The connections with a rule of no sender, each with how many.
    any_sender: BTreeMap<PeerId, usize>,
    /// The connections with a rule of a sender, by that sender, each with
    /// how many.
    by_sender: Lookup<String, BTreeMap<PeerId, usize>>,
}

impl Rules {
    /// No rule.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `rule` added for `peer`.
    pub fn add(&mut self, peer: PeerId, rule: MatchRule) {
        match rule.of_sender() {
            // Looked up by the name it holds, and written out only for a
            // sender no rule named yet.
            Some(sender) => {
                if let Some(index) = self.by_sender.get_mut(&**sender) {
                    *index.entry(peer).or_default() += 1;
                } else {
                    self.by_sender
                        .insert(sender.to_string(), BTreeMap::from([(peer, 1)]));
                }
            }
            None => *self.any_sender.entry(peer).or_default() += 1,
        }
        self.by_peer.entry(peer).or_default().add(rule);
    }

    /// `rule` removed once for `peer`: whether it had it.
    pub fn remove(&mut self, peer: PeerId, rule: &MatchRule) -> bool {
        let Some(held) = self.by_peer.get_mut(&peer) else {
            return false;
        };
        if !held.remove(rule) {
            return false;
        }
        if held.count == 0 {
            self.by_peer.remove(&peer);
        }
        self.unindex(peer, rule, 1);
        true
    }

    /// Every rule of `peer` removed, as its disconnect removes them.
    pub fn remove_all(&mut self, peer: PeerId) {
        let held = self.by_peer.remove(&peer).unwrap_or_default();
        for (rule, count) in held.rules {
            self.unindex(peer, &rule, count);
        }
    }

    /// `peer` counted `times` less in the index `rule` is kept in, and let
    /// go of where it is counted no more, the index too where it is empty.
    fn unindex(&mut self, peer: PeerId, rule: &MatchRule, times: usize) {
        match rule.of_sender() {
            Some(sender) => {
                let emptied = self
                    .by_sender
                    .get_mut(&**sender)
                    .is_some_and(|index| uncount(index, peer, times));
                if emptied {
                    self.by_sender.remove(&**sender);
                }
            }
            None => {
                uncount(&mut self.any_sender, peer, times);
            }
        }
    }

    /// How many rules `peer` holds, each counted as often as it was added:
    /// what a connection's budget of rules is held to.
    #[must_use]
    pub fn count(&self, peer: PeerId) -> usize {
        self.by_peer.get(&peer).map_or(0, |held| held.count)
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
                self.by_peer.get(peer).is_some_and(|held| {
                    held.rules
                        .iter()
                        .any(|(rule, _)| rule.matches_from(message, is_sender))
                })
            })
            .collect()
    }
}

/// `peer` counted `times` less in `index`, and let go of where it is
/// counted no more: whether the index is empty after.
fn uncount(index: &mut BTreeMap<PeerId, usize>, peer: PeerId, times: usize) -> bool {
    let gone = index.get_mut(&peer).is_some_and(|count| {
        *count -= times;
        *count == 0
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

    /// The signal `member` of `de.ts13.atomos.Test` from `/a`, with the argument
    /// `first`.
    fn signal(member: &str, first: &str) -> Message {
        Message::signal("/a", atomos_namespace::name!("Test"), member)
            .and_then(|signal| signal.with_body(vec![first.into()]))
            .expect("a signal")
    }

    #[test]
    fn a_broadcast_goes_to_each_connection_with_a_matching_rule_once() {
        let mut rules = Rules::new();
        rules.add(peer(3), rule("member='Changed'"));
        rules.add(peer(3), rule("interface='de.ts13.atomos.Test'"));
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

    /// Verifies: M0.784. Technique: partition. Oracle: specification.
    /// A connection's rules are written with their count, and never the
    /// table that finds them, which has no order: a rule has none.
    #[test]
    fn the_rules_are_written_without_the_table_that_finds_them() {
        let mut rules = Rules::new();
        rules.add(peer(1), rule("member='Changed'"));
        rules.add(peer(1), rule("member='Changed'"));
        let written = format!("{rules:?}");
        assert!(written.contains(", count: 2, .. }"), "{written}");
        assert!(!written.contains("places"), "{written}");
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
        #![proptest_config(atomos_testkit::properties::configuration())]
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
            // Each connection's count, which its budget holds, is the
            // additions it has not removed.
            for number in 1_u64..5 {
                let held = model.iter().filter(|(each, _)| *each == peer(number)).count();
                prop_assert_eq!(rules.count(peer(number)), held);
            }
        }
    }
}
