// SPDX-License-Identifier: Apache-2.0

//! The registry of the rules' ids (decision 0279, section 1): each in the
//! grammar of a rule's id, and no two rules with one id.
//!
//! A rule's id is bare -- never with its book's name before it -- and has
//! one of three forms:
//!
//! - `<BOOK>-<n>`, a book's own numbered rule: the API Standard's
//!   `API-012`, the database standards' `DDS-200`, §3's preconditions'
//!   `SC-13`; the number as the book writes it, its padding included;
//! - `R<s>.<n>`, a rule of the desktop's rulebook: `R6.5`;
//! - `<BOOK>-<TOPIC>-<n>`, a rule of a book by its topic: CONTRIBUTING's
//!   `C-UNSAFE-1`, the configuration rulebook's `S-<TOPIC>-<n>`.
//!
//! The two books 0279 gives the topic form, CONTRIBUTING (`C`) and the
//! configuration rulebook (`S`), number no rule of their own: `C-15` would
//! echo a paragraph's number, which moves, and is refused.
//!
//! Each name is upper-case ASCII letters. An ordinal -- a topic's, and the
//! rulebook's section and rule -- has no leading nought, so that one id has
//! one spelling: `C-UNSAFE-1` is never written with a nought before its
//! ordinal, as a second rule.
//!
//! A new rule takes the topic form, `<BOOK>-<TOPIC>-<n>`: the next free
//! ordinal of its topic, chosen by the lane that writes the rule, and never
//! claimed beforehand. Two lanes that choose one id meet here, where their
//! lists are joined, or in the rule over the citations
//! ([`crate::rule_ids`]), where their books are.
//!
//! The registry is one list: the ids of [`crate::RULES`] and
//! [`crate::CHANGE_RULES`], whose checks this crate holds, and those of
//! [`STATED`], the rules a book states with an id that no check of this
//! crate holds yet ([`IDS`]). The functions are `const`, so that the crate
//! holds that list to them when it compiles: a rule whose id is out of
//! form, or one an earlier entry has, is no rule the build makes.

use std::collections::BTreeSet;

use crate::{CHANGE_RULES, RULES, Tree};

/// The rules a book states with an id that no check of this crate holds:
/// decision 0264's conditions of the composition model, each by its id in
/// its table, which `atomos-composition` holds by construction -- the
/// eleventh, the finished image's accounts and groups what the composition
/// meets, `atomos_engine::derived` before packing; two of
/// CONTRIBUTING §8's, which `atomos-cli`'s tests hold -- every command its
/// examples, run as the pages show them (C-DOCS-2), and every build ending
/// with what its image needs (C-DOCS-4); the watch over the CI's
/// long-running jobs, which the upstream watch's liveness items hold
/// (`crates/atomos-watch/src/liveness/`, C-CONTINUOUS-1); and two of §7's
/// over the fuzz targets: every input on
/// one fixed stack, which the owner table's refusals, its rule over each
/// target's `main` and the replay of `hold_the_fixed_stack` hold
/// (C-FUZZ-1), and every reader's recursion counted against a named bound,
/// which each reader's tests at its bound and one past it hold (C-DEPTH-1);
/// the recipe list's four, which the tests of the crates they cross hold:
/// every library a shipped program needs provided by the base on the image
/// that carries it, in the effect stage (C-RECIPES-1), the hosts'
/// development packages the list's (C-RECIPES-2), every plan and every
/// source left out by a row an open roadmap row's (C-RECIPES-3), and every
/// source an example image's build record names an entry's, in the effect
/// stage (C-RECIPES-4);
/// §5d rule 27's, a journal entry an instance of a message of the
/// journal's catalogue (C-HELPERS-2), which atomos-journal's types and
/// Clippy's `disallowed-methods` hold by construction (decision 0256 as
/// amended 2026-12-25); §12's, a value a reader keeps from signed or
/// peer input bounded where it is taken or kept per authority (C-KEPT-1),
/// which each site's state-based property and review hold -- what a value
/// is kept from is no form a rule of the tree reads; §12d's, every store
/// of data about a person naming its `DataKind` (C-PRIVACY-1, decision 0445
/// §2), held by review until roadmap M7.117's conformance rule and image
/// check hold it and its id moves to [`crate::RULES`]; and three that jobs
/// of the CI's driver hold, each declaring it in its own definition -- the
/// doc tests run as tests (C-DOCTEST-1), and each fuzz target paired with
/// its corpus (C-FUZZ-11) and replayed over it (C-FUZZ-12).
pub(crate) const STATED: &[&str] = &[
    "C-COMPOSITION-1",
    "C-COMPOSITION-2",
    "C-COMPOSITION-3",
    "C-COMPOSITION-4",
    "C-COMPOSITION-5",
    "C-COMPOSITION-6",
    "C-COMPOSITION-7",
    "C-COMPOSITION-8",
    "C-COMPOSITION-9",
    "C-COMPOSITION-10",
    "C-COMPOSITION-11",
    "C-CONTINUOUS-1",
    "C-DOCS-2",
    "C-DOCS-4",
    "C-FUZZ-1",
    "C-DEPTH-1",
    "C-RECIPES-1",
    "C-RECIPES-2",
    "C-RECIPES-3",
    "C-RECIPES-4",
    "C-HELPERS-2",
    "C-KEPT-1",
    "C-PRIVACY-1",
    "C-DOCTEST-1",
    "C-FUZZ-11",
    "C-FUZZ-12",
];

/// The ids of the registry: the rules over one tree, the rules over a
/// change, then the rules a book states -- the one list the ids are unique
/// across (decision 0279, section 1).
pub(crate) const IDS: [&str; RULES.len() + CHANGE_RULES.len() + STATED.len()] = {
    let mut ids = [""; RULES.len() + CHANGE_RULES.len() + STATED.len()];
    let mut index = 0;
    while index < RULES.len() {
        ids[index] = RULES[index].id;
        index += 1;
    }
    while index < RULES.len() + CHANGE_RULES.len() {
        ids[index] = CHANGE_RULES[index - RULES.len()].id;
        index += 1;
    }
    while index < ids.len() {
        ids[index] = STATED[index - RULES.len() - CHANGE_RULES.len()];
        index += 1;
    }
    ids
};

/// Whether `id` is an id of the registry: a rule of this crate's, or one a
/// book states that a check elsewhere holds.
#[must_use]
pub fn registered(id: &str) -> bool {
    IDS.contains(&id)
}

/// What every rule of this crate says it verifies beside its own id
/// ([`crate::Rule::verifies`], [`crate::ChangeRule::verifies`]) that names
/// nothing: neither a requirement in force on a page of
/// `docs/specification/` in `tree` nor an id of the registry. Each is said
/// as the rule's id and the id it names, in the registry's order.
#[must_use]
pub fn unknown_verified(tree: &Tree) -> Vec<(&'static str, &'static str)> {
    unknown(
        RULES
            .iter()
            .map(|rule| (rule.id, rule.verifies))
            .chain(CHANGE_RULES.iter().map(|rule| (rule.id, rule.verifies))),
        tree,
    )
}

/// What each of `rules`, an id with the ids it verifies, names that is
/// neither a requirement in force in `tree` nor an id of the registry.
fn unknown(
    rules: impl Iterator<Item = (&'static str, &'static [&'static str])>,
    tree: &Tree,
) -> Vec<(&'static str, &'static str)> {
    let in_force: BTreeSet<String> = crate::specification::requirements(tree)
        .into_iter()
        .filter(|requirement| requirement.in_force)
        .map(|requirement| requirement.id)
        .collect();
    rules
        .flat_map(|(id, verifies)| verifies.iter().map(move |named| (id, *named)))
        .filter(|(_, named)| !in_force.contains(*named) && !registered(named))
        .collect()
}

/// Whether `id` is a rule's id in decision 0279's grammar.
pub(crate) const fn well_formed(id: &str) -> bool {
    let bytes = id.as_bytes();
    let book = letters(bytes);
    if book == 0 {
        return false;
    }
    let (name, rest) = bytes.split_at(book);
    match (name, rest) {
        // `R<s>.<n>`: the desktop's rulebook.
        ([b'R'], [b'0'..=b'9', ..]) => dotted(rest),
        ([..], [b'-', after @ ..]) => {
            let topic = letters(after);
            if topic == 0 {
                // `<BOOK>-<n>`: the book's own number, where the book
                // numbers its rules.
                number(after) && !topical(name)
            } else {
                // `<BOOK>-<TOPIC>-<n>`.
                match after.split_at(topic).1 {
                    [b'-', ordinal @ ..] => canonical(ordinal),
                    _ => false,
                }
            }
        }
        _ => false,
    }
}

/// The first of `ids` an earlier one is, if one is.
pub(crate) const fn doubled(ids: &[&'static str]) -> Option<&'static str> {
    let mut later = 1;
    while later < ids.len() {
        let mut earlier = 0;
        while earlier < later {
            if same(ids[earlier], ids[later]) {
                return Some(ids[later]);
            }
            earlier += 1;
        }
        later += 1;
    }
    None
}

/// The first of `ids` out of form, if one is.
pub(crate) const fn malformed(ids: &[&'static str]) -> Option<&'static str> {
    let mut index = 0;
    while index < ids.len() {
        if !well_formed(ids[index]) {
            return Some(ids[index]);
        }
        index += 1;
    }
    None
}

/// Whether `book` is one whose rules take the topic form alone:
/// CONTRIBUTING's `C` and the configuration rulebook's `S` (decision 0279,
/// section 1).
const fn topical(book: &[u8]) -> bool {
    matches!(book, [b'C' | b'S'])
}

/// How many upper-case ASCII letters `bytes` begins with.
const fn letters(bytes: &[u8]) -> usize {
    let mut count = 0;
    while count < bytes.len() && bytes[count].is_ascii_uppercase() {
        count += 1;
    }
    count
}

/// How many ASCII digits `bytes` begins with.
const fn digits(bytes: &[u8]) -> usize {
    let mut count = 0;
    while count < bytes.len() && bytes[count].is_ascii_digit() {
        count += 1;
    }
    count
}

/// Whether `bytes` is a number as a book writes it: one or more digits.
const fn number(bytes: &[u8]) -> bool {
    !bytes.is_empty() && digits(bytes) == bytes.len()
}

/// Whether `bytes` is a number in its one spelling: digits, the first no
/// nought unless it is the only one.
const fn canonical(bytes: &[u8]) -> bool {
    number(bytes) && (bytes.len() == 1 || bytes[0] != b'0')
}

/// Whether `bytes` is `<s>.<n>`, both in their one spelling.
const fn dotted(bytes: &[u8]) -> bool {
    let (section, rest) = bytes.split_at(digits(bytes));
    match rest {
        [b'.', rule @ ..] => canonical(section) && canonical(rule),
        _ => false,
    }
}

/// Whether `left` and `right` are one text.
const fn same(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{IDS, STATED, doubled, malformed, registered, unknown, well_formed};
    use crate::{CHANGE_RULES, RULES, Tree};

    /// Verifies: REQ-CI-592. Technique: partition -- a requirement in
    /// force, one superseded, one on no page, a registered rule, an id of
    /// nothing. Oracle: specification (decision 0279, section 1: a rule
    /// verifies a requirement or a rule).
    #[test]
    fn what_a_rule_verifies_is_a_requirement_in_force_or_a_registered_rule() {
        let mut tree = Tree::new();
        tree.insert(
            "docs/specification/ci.md",
            "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n| --- | --- | --- | --- | --- | --- | --- |\n| REQ-CI-21 | x | y | in force | functional.correctness | critical | test: exhaustive |\n| REQ-CI-22 | x | y | in force; not met until M8.30 | functional.correctness | critical | test: exhaustive |\n| REQ-CI-23 | x | y | superseded by Q-1 | functional.correctness | minor | test: exhaustive |\n",
        );
        let rules: [(&'static str, &'static [&'static str]); 2] = [
            ("C-OURS-1", &["REQ-CI-21", "REQ-CI-22", "C-FUZZ-1"]),
            (
                "C-OURS-2",
                &["REQ-CI-23", "REQ-CI-6080", "C-FUZZ-3", "REQ-CI-21"],
            ),
        ];
        assert_eq!(
            unknown(rules.into_iter(), &tree),
            [
                ("C-OURS-2", "REQ-CI-23"),
                ("C-OURS-2", "REQ-CI-6080"),
                ("C-OURS-2", "C-FUZZ-3"),
            ]
        );
        let none = unknown(rules[..1].iter().copied(), &tree);
        assert!(none.is_empty(), "{none:?}");
    }

    /// Verifies: REQ-CI-592. Technique: equivalence partitioning, a case of
    /// each form and of each way out of it. Oracle: specification
    /// (decision 0279, section 1, and the books' own forms).
    #[test]
    fn the_grammar_takes_each_book_s_form_and_refuses_every_other() {
        for id in [
            "C-UNSAFE-1",
            "C-COMPOSITION-10",
            "S-CLASS-3",
            "API-012",
            "DDS-200",
            "SC-13",
            "R6.5",
            "R22.35",
        ] {
            assert!(well_formed(id), "{id} refused");
        }
        for id in [
            // A book's name before the id: two spellings of one.
            "CONTRIBUTING:C-LISTS-1",
            // A paragraph, the key the ids replace.
            "\u{a7}3",
            // A number in a book of the topic form: a paragraph's echo.
            "C-15",
            "S-3",
            "",
            "C",
            "C-",
            "C-UNSAFE",
            "C-UNSAFE-",
            "C-UNSAFE-01",
            "C-UNSAFE-1a",
            "C-UNSAFE-1 ",
            "c-unsafe-1",
            "C-Unsafe-1",
            "C--1",
            "C-UNSAFE--1",
            "C-UNSAFE-1-2",
            "API-",
            "R6",
            "R6.",
            "R.5",
            "R06.5",
            "R6.05",
            "R6.5.1",
            "RX6.5",
        ] {
            assert!(!well_formed(id), "{id:?} taken");
        }
    }

    /// Verifies: REQ-CI-592. Technique: error guessing, the two ways a list
    /// breaks the registry's form. Oracle: specification (decision 0279,
    /// section 1: an id names one rule, and has the grammar's form).
    #[test]
    fn a_doubled_and_a_malformed_id_are_each_found() {
        let doubled_list = ["C-A-1", "C-B-1", "C-A-1"];
        assert_eq!(doubled(&doubled_list), Some("C-A-1"));
        assert_eq!(malformed(&doubled_list), None);
        let malformed_list = ["C-A-1", "\u{a7}3"];
        assert_eq!(malformed(&malformed_list), Some("\u{a7}3"));
        assert_eq!(doubled(&malformed_list), None);
        // Two ids of one length that differ: no double.
        assert_eq!(doubled(&["C-A-1", "C-A-2"]), None);
        assert_eq!(doubled(&[]), None);
    }

    /// Verifies: REQ-CI-592. Technique: exhaustive over the three lists.
    /// Oracle: specification (decision 0279, section 1: one registry of
    /// ids): the ids the crate holds to the grammar are those of every rule
    /// over one tree, over a change and stated by a book, each once and in
    /// the lists' order, and an id is registered exactly when it is one.
    #[test]
    fn the_registry_s_ids_are_the_three_lists_rules() {
        let expected: Vec<&str> = RULES
            .iter()
            .map(|rule| rule.id)
            .chain(CHANGE_RULES.iter().map(|rule| rule.id))
            .chain(STATED.iter().copied())
            .collect();
        assert_eq!(IDS.to_vec(), expected);
        let stated = IDS.len() - STATED.len();
        assert_eq!(
            IDS[stated - 10..stated],
            [
                "C-LISTS-1",
                "C-LISTS-2",
                "C-LISTS-4",
                "C-QUARANTINE-1",
                "C-QUARANTINE-2",
                "C-TECHNOLOGY-2",
                "C-BUDGETS-2",
                "C-LEGACY-1",
                "C-LEGACY-2",
                "C-SPEC-6"
            ]
        );
        assert_eq!(IDS[stated], "C-COMPOSITION-1");
        assert!(IDS.iter().all(|id| registered(id)));
        for id in ["C-COMPOSITION-12", "C-LISTS-5", "R6.6", "C-UNSAFE-1 ", ""] {
            assert!(!registered(id), "{id:?} registered");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-592. Technique: property-based. Oracle:
        /// specification: every id built from the topic form's parts is
        /// taken, and the same with its ordinal padded is not.
        #[test]
        fn a_topic_id_is_taken_in_its_one_spelling_alone(
            book in "[A-Z]{1,4}",
            topic in "[A-Z]{1,12}",
            ordinal in 1_u32..100_000,
        ) {
            let id = format!("{book}-{topic}-{ordinal}");
            prop_assert!(well_formed(&id), "{id} refused");
            let padded = format!("{book}-{topic}-0{ordinal}");
            prop_assert!(!well_formed(&padded), "{padded} taken");
        }

        /// Verifies: REQ-CI-592. Technique: property-based. Oracle:
        /// invariant: the grammar reads any text without a panic, and takes
        /// none with a character outside its alphabet.
        #[test]
        fn any_text_is_judged_and_none_outside_the_alphabet_taken(text in "\\PC{0,24}") {
            let taken = well_formed(&text);
            let alphabet = text
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'.');
            prop_assert!(!taken || alphabet, "{text:?} taken");
        }
    }
}
