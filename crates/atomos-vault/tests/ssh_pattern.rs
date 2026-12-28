// SPDX-License-Identifier: Apache-2.0

//! Whether two OpenSSH host pattern lists overlap, held to the manual's own
//! rules (`ssh_config(5)`, PATTERNS; `sshd(8)`, `SSH_KNOWN_HOSTS` FILE
//! FORMAT) by the one matcher of shell patterns -- independent of the
//! automaton the decision searches -- over every name of a small alphabet:
//! a name the decision gives is taken by both lists, and where it gives
//! none, no name is (decision 0268).

use proptest::prelude::*;

/// Whether the pattern `pattern` matches all of `name`, as the manual says
/// it: `*` any run of characters, none included; `?` exactly one; every
/// other character itself, without regard to case. That is `fnmatch(3)`
/// over the names lowercased, without escapes, for patterns without a set,
/// as [`list`] draws them: the one matcher of shell patterns,
/// `atomos_fnmatch`, held to the C library's by its own oracle test.
fn matches(pattern: &[u8], name: &[u8]) -> bool {
    atomos_fnmatch::matches_bytes(
        &pattern.to_ascii_lowercase(),
        &name.to_ascii_lowercase(),
        atomos_fnmatch::Flags::NOESCAPE,
    )
}

/// Whether the comma-separated list `list` takes `name`: a pattern of it
/// matches, and no pattern negated by `!` does.
fn takes(list: &str, name: &[u8]) -> bool {
    let patterns: Vec<&str> = list.split(',').collect();
    let refused = patterns.iter().any(|pattern| {
        pattern
            .strip_prefix('!')
            .is_some_and(|negated| matches(negated.as_bytes(), name))
    });
    let taken = patterns
        .iter()
        .any(|pattern| !pattern.starts_with('!') && matches(pattern.as_bytes(), name));
    taken && !refused
}

/// Every name of the characters `a`, `b` and `.` -- those the patterns
/// name -- and `c`, which none names, of one to `longest`.
fn names(longest: usize) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    let mut last: Vec<Vec<u8>> = vec![Vec::new()];
    for _ in 0..longest {
        last = last
            .iter()
            .flat_map(|name| {
                b"ab.c".map(|character| {
                    let mut longer = name.clone();
                    longer.push(character);
                    longer
                })
            })
            .collect();
        all.extend(last.iter().cloned());
    }
    all
}

/// A list of one to three patterns, each of up to four of `a`, `B`, `.`,
/// `*` and `?`, some negated.
fn list() -> impl Strategy<Value = String> {
    let pattern = ("!?", "[aB.*?]{0,4}").prop_map(|(negation, body)| format!("{negation}{body}"));
    prop::collection::vec(pattern, 1..=3).prop_map(|patterns| patterns.join(","))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-VAULT-225, REQ-LOGIN-112. Technique: property, differential.
    /// Oracle: reference (a matcher written from the manual's rules).
    #[test]
    fn the_overlap_decided_is_the_overlap_the_manual_s_rules_give(
        first in list(),
        second in list(),
    ) {
        match atomos_vault::ssh::pattern::overlap(&first, &second) {
            Some(name) => {
                prop_assert!(!name.is_empty());
                prop_assert!(takes(&first, name.as_bytes()), "{first} does not take {name:?}");
                prop_assert!(takes(&second, name.as_bytes()), "{second} does not take {name:?}");
            }
            // None of the names of up to seven characters, where a common
            // name of lists this short is found.
            None => {
                for name in names(7) {
                    prop_assert!(
                        !(takes(&first, &name) && takes(&second, &name)),
                        "{first} and {second} both take {:?}",
                        String::from_utf8_lossy(&name)
                    );
                }
            }
        }
    }
}
