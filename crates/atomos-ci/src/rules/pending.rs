// SPDX-License-Identifier: Apache-2.0

//! The rules of a stage's set that wait for their roadmap row and run in
//! no stage yet (`atomos_conformance::PENDING`), each said after the rules
//! the stage runs, so that no rule waits unseen.

use atomos_conformance::{PENDING, Set};

/// A line for each rule of `set` that waits: the rule, the row that
/// switches it on, its last day and why.
pub(super) fn waiting(set: Set) -> impl Iterator<Item = String> {
    PENDING
        .iter()
        .filter(move |pending| pending.rule.set == set)
        .map(|pending| {
            format!(
                "        {} -- {}, until {}: {}",
                pending.rule.cited(),
                pending.skipped(),
                pending.until,
                pending.why
            )
        })
}

#[cfg(test)]
mod tests {
    use atomos_conformance::Set;

    use super::super::summary;
    use super::waiting;

    /// Verifies: REQ-CI-595. Technique: partition. Oracle: specification
    /// (CONTRIBUTING §5d: a rule that waits for its row is listed by its
    /// stage).
    /// The stage whose set a waiting rule is of lists it after the rules it
    /// runs, with the row that switches it on, its last day and why; a
    /// stage of another set lists none.
    #[test]
    fn a_stage_lists_the_rules_of_its_set_that_wait_for_their_row() {
        let rules = atomos_conformance::of(Set::Deps);
        let lines = summary(Set::Deps, &rules, 3, 0);
        let said: Vec<&String> = lines.iter().skip(1 + rules.len()).collect();
        let expected: Vec<String> = waiting(Set::Deps).collect();
        assert!(!expected.is_empty(), "the deps set has rules that wait");
        assert_eq!(said, expected.iter().collect::<Vec<_>>());
        assert!(
            lines.iter().any(|line| line.starts_with(
                "        C-TREE-2, \u{a7}5d, the tree -- C-TREE-2: not run until M3.82 switches \
                 it on, until 2027-01-31: "
            )),
            "{lines:?}"
        );
        let unsafe_rules = atomos_conformance::of(Set::Unsafe);
        assert_eq!(
            summary(Set::Unsafe, &unsafe_rules, 3, 0).len(),
            1 + unsafe_rules.len()
        );
    }
}
