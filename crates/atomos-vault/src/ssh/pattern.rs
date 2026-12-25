// SPDX-License-Identifier: Apache-2.0

//! Whether two OpenSSH host pattern lists take a name in common, as
//! `ssh_config(5)`'s PATTERNS and `sshd(8)`'s `SSH_KNOWN_HOSTS` FILE FORMAT
//! define them -- what decides that two projects' SSH host authorities
//! would both be trusted for one host ([decision 0268](../../../../docs/decisions/0268-ssh-host-certificates-from-the-project-s-vault.md)).
//!
//! A list is patterns separated by commas. A pattern matches a name where
//! `*` stands for any run of characters, none included, `?` for exactly
//! one, and every other character for itself, host names compared without
//! regard to case. A pattern after `!` is negated: a name it matches is
//! refused by the whole list, whatever else in it matches. A list takes a
//! name that some pattern of it matches and no negated one does.
//!
//! Each pattern is the automaton of its positions -- a `*` a state that
//! stays on any character, every other one a step -- and two lists share a
//! name where a run over the characters the patterns name, and one other,
//! ends with a positive pattern of each accepting and no negated pattern of
//! either: a search of the product of the automata, which is finite, so
//! that the answer is exact, never a sample.

use std::collections::{BTreeSet, HashSet, VecDeque};

/// The states of one pattern's automaton a run can be in: the positions
/// in the pattern still to be matched, the pattern's length where it has
/// all been.
type States = BTreeSet<usize>;

/// A list read: its patterns, and its negated ones without their `!`, each
/// as lowercase bytes.
struct List {
    /// The patterns a name must match one of.
    taken: Vec<Vec<u8>>,
    /// The patterns a name must match none of.
    refused: Vec<Vec<u8>>,
}

impl List {
    /// The list `text`, comma-separated.
    fn read(text: &str) -> Self {
        let mut list = Self {
            taken: Vec::new(),
            refused: Vec::new(),
        };
        for pattern in text.split(',') {
            let lower = pattern.to_ascii_lowercase().into_bytes();
            match lower.strip_prefix(b"!") {
                Some(negated) => list.refused.push(negated.to_vec()),
                None => list.taken.push(lower),
            }
        }
        list
    }
}

/// `states` of `pattern` with every position a `*` may stand for nothing
/// at added.
fn closed(pattern: &[u8], mut states: States) -> States {
    let mut open: Vec<usize> = states.iter().copied().collect();
    while let Some(at) = open.pop() {
        if pattern.get(at) == Some(&b'*') && states.insert(at + 1) {
            open.push(at + 1);
        }
    }
    states
}

/// `states` of `pattern` after the character `character`.
fn stepped(pattern: &[u8], states: &States, character: u8) -> States {
    let next = states
        .iter()
        .filter_map(|&at| match pattern.get(at) {
            Some(b'*') => Some(at),
            Some(&wanted) if wanted == b'?' || wanted == character => Some(at + 1),
            _ => None,
        })
        .collect();
    closed(pattern, next)
}

/// The shortest name, of the characters of `alphabet`, that every one of
/// `taken` matches and none of `refused` does; none where there is none.
fn witness(taken: &[&[u8]], refused: &[&[u8]], alphabet: &[u8]) -> Option<Vec<u8>> {
    let patterns: Vec<&[u8]> = taken.iter().chain(refused).copied().collect();
    let start: Vec<States> = patterns
        .iter()
        .map(|pattern| closed(pattern, States::from([0])))
        .collect();
    // The empty name is no host's: a state reached again by a name is not
    // the one the empty name stood in.
    let mut seen = HashSet::from([(start.clone(), false)]);
    let mut queue = VecDeque::from([(start, Vec::new())]);
    while let Some((states, name)) = queue.pop_front() {
        let (wanted, unwanted) = states.split_at(taken.len());
        let accepting = |(pattern, states): (&&[u8], &States)| states.contains(&pattern.len());
        if !name.is_empty()
            && taken.iter().zip(wanted).all(accepting)
            && !refused.iter().zip(unwanted).any(accepting)
        {
            return Some(name);
        }
        // A pattern that can match nothing more ends the run.
        if wanted.iter().any(BTreeSet::is_empty) {
            continue;
        }
        for &character in alphabet {
            let next: Vec<States> = patterns
                .iter()
                .zip(&states)
                .map(|(pattern, states)| stepped(pattern, states, character))
                .collect();
            if seen.insert((next.clone(), true)) {
                let mut longer = name.clone();
                longer.push(character);
                queue.push_back((next, longer));
            }
        }
    }
    None
}

/// A name both OpenSSH host pattern lists `first` and `second` take --
/// the shortest there is -- or none where they take none in common.
#[must_use]
pub fn overlap(first: &str, second: &str) -> Option<String> {
    let (first, second) = (List::read(first), List::read(second));
    let refused: Vec<&[u8]> = first
        .refused
        .iter()
        .chain(&second.refused)
        .map(Vec::as_slice)
        .collect();
    // Every character a pattern names, and one it names nothing of: every
    // other character is taken by the same patterns as that one.
    let mut alphabet: Vec<u8> = first
        .taken
        .iter()
        .chain(&second.taken)
        .chain(&first.refused)
        .chain(&second.refused)
        .flatten()
        .copied()
        .filter(|character| !matches!(character, b'*' | b'?'))
        .collect::<BTreeSet<u8>>()
        .into_iter()
        .collect();
    let other = (b'a'..=b'z')
        .chain(b'0'..=b'9')
        .find(|character| !alphabet.contains(character))
        .unwrap_or(1);
    alphabet.push(other);
    first.taken.iter().find_map(|one| {
        second.taken.iter().find_map(|two| {
            witness(&[one, two], &refused, &alphabet)
                .map(|name| String::from_utf8_lossy(&name).into_owned())
        })
    })
}

#[cfg(test)]
mod tests {
    use super::overlap;

    /// Verifies: REQ-VAULT-225, REQ-LOGIN-112. Technique: partition. Oracle: specification.
    #[test]
    fn nested_domains_overlap_in_either_order() {
        // The shortest: `*` stands for nothing as well.
        assert_eq!(
            overlap("*.a.example", "*.example").as_deref(),
            Some(".a.example")
        );
        assert_eq!(
            overlap("*.example", "*.a.example").as_deref(),
            Some(".a.example")
        );
    }

    /// Verifies: REQ-VAULT-225, REQ-LOGIN-112. Technique: partition. Oracle: specification.
    #[test]
    fn a_wildcard_overlaps_a_literal_it_covers_and_not_one_it_does_not() {
        assert_eq!(
            overlap("gw.office.example", "*.office.example").as_deref(),
            Some("gw.office.example")
        );
        assert_eq!(overlap("g?", "GW").as_deref(), Some("gw"), "without case");
        assert_eq!(overlap("gw.office.example", "*.studio.example"), None);
        assert_eq!(overlap("gw", "files,nas"), None);
        assert_eq!(overlap("gw", "nas,gw").as_deref(), Some("gw"));
    }

    /// Verifies: REQ-VAULT-225, REQ-LOGIN-112. Technique: partition. Oracle: specification.
    #[test]
    fn a_negated_pattern_refuses_what_it_matches_in_either_list() {
        assert_eq!(
            overlap("*.example", "*.example,!.*").as_deref(),
            Some("a.example")
        );
        assert_eq!(overlap("gw.example", "*.example,!gw*"), None);
        assert_eq!(overlap("!gw,gw", "gw"), None, "a negated pattern wins");
        assert_eq!(
            overlap("!gw", "*"),
            None,
            "a list of negations takes nothing"
        );
    }

    /// Verifies: REQ-VAULT-225, REQ-LOGIN-112. Technique: partition. Oracle: specification.
    #[test]
    fn a_name_is_never_empty_and_any_character_counts() {
        // `*` against `*`: a name of the one character neither names.
        assert_eq!(overlap("*", "*").as_deref(), Some("a"));
        assert_eq!(overlap("*", "?").as_deref(), Some("a"));
        // Every letter and digit named and refused: a character none names
        // stands for the rest.
        let named: String = ('a'..='z')
            .chain('0'..='9')
            .flat_map(|character| [',', '!', character])
            .collect();
        assert_eq!(overlap(&format!("?{named}"), "?").as_deref(), Some("\u{1}"));
    }
}
