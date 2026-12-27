// SPDX-License-Identifier: Apache-2.0

//! The registry of standards, rules and checks (decision 0279, section 1):
//! every standard of the owner's by its rules, every rule of a book by the
//! checks that hold it or by why review holds it, and every id in one
//! grammar, defined once.
//!
//! Three levels, each with its own home:
//!
//! - a **standard**, the owner's intent in one sentence with the sources it
//!   rests on, is a row of `ci/rules/standards.tsv` ([`tables`]);
//! - a **rule**, a written norm a person can follow, stands with its id in
//!   its book ([`books`]): CONTRIBUTING, the configuration's and the
//!   desktop's rulebooks, the API, command-line and database standards;
//! - a **check** says which rules it holds in its own definition
//!   ([`holders`]): a rule of this crate, a job of the CI's driver, a test,
//!   a setting of `clippy.toml` or `deny.toml`, a check of the shell's
//!   script listed in its debt table ([`legacy`]).
//!
//! The registry's contract ([`contract`]) holds the three together, and the
//! page a person reads, `docs/standards.md`, is generated from them
//! ([`page`]).
//!
//! A rule's id is bare -- never with its book's name before it -- and has
//! one of three forms:
//!
//! - `<BOOK>-<n>`, a book's own numbered rule: the API Standard's
//!   `API-012`, the database standards' `DDS-200`, §3's preconditions'
//!   `SC-13`; the number as the book writes it, its padding included;
//! - `R<s>.<n>`, a rule of the desktop's rulebook: `R6.5`;
//! - `<BOOK>-<TOPIC>-<n>`, a rule of a book by its topic: CONTRIBUTING's
//!   `C-UNSAFE-1`, the configuration rulebook's `S-<TOPIC>-<n>`; and the
//!   standards' `STD-<AREA>-<nn>`, whose number has two digits at least.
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
//! claimed beforehand. Two lanes that choose one id meet in the books'
//! reader, where an id is defined once ([`books`]).
//!
//! The ids of this crate's own rules are held to the grammar, and none
//! twice, when the crate compiles (`IDS`): a rule whose id is out of form,
//! or one an earlier entry has, is no rule the build makes.

pub mod books;
pub mod contract;
pub mod holders;
pub mod legacy;
pub mod page;
pub mod tables;

use std::collections::{BTreeMap, BTreeSet};

use crate::{CHANGE_RULES, RULES, Tree};

/// The ids of this crate's rules: the rules over one tree, then the rules
/// over a change -- one list, whose ids are unique across both.
pub(crate) const IDS: [&str; RULES.len() + CHANGE_RULES.len()] = {
    let mut ids = [""; RULES.len() + CHANGE_RULES.len()];
    let mut index = 0;
    while index < RULES.len() {
        ids[index] = RULES[index].id;
        index += 1;
    }
    while index < ids.len() {
        ids[index] = CHANGE_RULES[index - RULES.len()].id;
        index += 1;
    }
    ids
};

/// The names a book of the registry gives its ids: CONTRIBUTING's `C-`,
/// the configuration rulebook's `S-`, the desktop rulebook's `R`, the API,
/// command-line and database standards' and the standards' table's.
const NAMES: &[&str] = &["C-", "S-", "API-", "CLI-", "DDS-", "DAS-", "STD-"];

/// Whether `id` is of a book of the registry ([`books::BOOKS`]) by its
/// name: what a check may name as a rule it holds.
#[must_use]
pub fn of_a_book(id: &str) -> bool {
    NAMES.iter().any(|name| id.starts_with(name))
        || (id.starts_with('R') && id[1..].starts_with(|next: char| next.is_ascii_digit()))
}

/// Every id of a book of the registry `text` names, in its order: each
/// whole word of the grammar (`well_formed`) with a book's name.
#[must_use]
pub fn named(text: &str) -> Vec<String> {
    text.split(|character: char| {
        !(character.is_ascii_alphanumeric() || character == '-' || character == '.')
    })
    .map(|word| word.trim_end_matches('.'))
    .filter(|word| of_a_book(word) && well_formed(word))
    .map(str::to_owned)
    .collect()
}

/// What a book of the registry defines an id as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Defined {
    /// A requirement of the specification in force, met or not yet.
    InForce,
    /// A requirement of the specification that is superseded.
    Superseded,
    /// A rule a book defines ([`books::defined`]).
    Rule,
}

/// The ids the registry's books define in a tree, as the registry reads
/// them: the specification's requirements, through its one reader
/// ([`crate::specification::requirements`]), and every other book's rules
/// through the books' one reader ([`books::defined`]).
pub(crate) struct Books {
    /// Each requirement's id, and whether it is in force: the first row of
    /// its id.
    requirements: BTreeMap<String, bool>,
    /// The rules the other books define.
    rules: BTreeSet<String>,
}

impl Books {
    /// The books of `tree`.
    pub(crate) fn of(tree: &Tree) -> Self {
        let mut requirements = BTreeMap::new();
        for requirement in crate::specification::requirements(tree) {
            requirements
                .entry(requirement.id)
                .or_insert(requirement.in_force);
        }
        Books {
            requirements,
            rules: books::defined(tree).ids.into_keys().collect(),
        }
    }

    /// What the books define `id` as; none where no book defines it.
    pub(crate) fn defines(&self, id: &str) -> Option<Defined> {
        match self.requirements.get(id) {
            Some(true) => Some(Defined::InForce),
            Some(false) => Some(Defined::Superseded),
            None => self.rules.contains(id).then_some(Defined::Rule),
        }
    }
}

/// What every rule of this crate names that names nothing: its own id,
/// and what it says it verifies beside it ([`crate::Rule::verifies`],
/// [`crate::ChangeRule::verifies`]), each neither a requirement in force on
/// a page of `docs/specification/` in `tree` nor a rule a book of `tree`
/// defines. Each is said as the rule's id and the id it names, in the
/// registry's order.
#[must_use]
pub fn unknown_verified(tree: &Tree) -> Vec<(&'static str, &'static str)> {
    unknown(
        RULES
            .iter()
            .map(|rule| (rule.id, std::slice::from_ref(&rule.id)))
            .chain(RULES.iter().map(|rule| (rule.id, rule.verifies)))
            .chain(
                CHANGE_RULES
                    .iter()
                    .map(|rule| (rule.id, std::slice::from_ref(&rule.id))),
            )
            .chain(CHANGE_RULES.iter().map(|rule| (rule.id, rule.verifies))),
        tree,
    )
}

/// What each of `rules`, an id with the ids it verifies, names that is
/// neither a requirement in force in `tree` nor a rule its books define.
fn unknown(
    rules: impl Iterator<Item = (&'static str, &'static [&'static str])>,
    tree: &Tree,
) -> Vec<(&'static str, &'static str)> {
    let in_force: BTreeSet<String> = crate::specification::requirements(tree)
        .into_iter()
        .filter(|requirement| requirement.in_force)
        .map(|requirement| requirement.id)
        .collect();
    let defined = books::defined(tree);
    rules
        .flat_map(|(id, verifies)| verifies.iter().map(move |named| (id, *named)))
        .filter(|(_, named)| !in_force.contains(*named) && !defined.ids.contains_key(*named))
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
                // `<BOOK>-<TOPIC>-<n>`; the standards' `STD-<AREA>-<nn>`,
                // whose number has two digits at least.
                match (name, after.split_at(topic).1) {
                    ([b'S', b'T', b'D'], [b'-', ordinal @ ..]) => padded(ordinal),
                    (_, [b'-', ordinal @ ..]) => canonical(ordinal),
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
/// CONTRIBUTING's `C`, the configuration rulebook's `S` and the standards'
/// `STD`, whose area is its topic (decision 0279, section 1).
const fn topical(book: &[u8]) -> bool {
    matches!(book, [b'C' | b'S'] | [b'S', b'T', b'D'])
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

/// Whether `bytes` is a standard's number in its one spelling (decision
/// 0279, section 1, `<nn>`): two digits, a nought first below ten, and no
/// nought first above 99.
const fn padded(bytes: &[u8]) -> bool {
    number(bytes) && (bytes.len() == 2 || (bytes.len() > 2 && bytes[0] != b'0'))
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

    use super::{IDS, doubled, malformed, named, of_a_book, unknown, well_formed};
    use crate::{CHANGE_RULES, RULES, Tree};

    /// Verifies: REQ-CI-592. Technique: partition -- a requirement in
    /// force, one superseded, one on no page, a rule a book defines, an id
    /// of nothing. Oracle: specification (decision 0279, section 1: a rule
    /// verifies a requirement or a rule).
    #[test]
    fn what_a_rule_verifies_is_a_requirement_in_force_or_a_book_s_rule() {
        let mut tree = Tree::new();
        tree.insert("CONTRIBUTING.md", "A rule (C-FUZZ-1).\n");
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
            "STD-SEC-01",
            "STD-SEC-84",
            "STD-SEC-100",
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
            "STD-01",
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
            // A standard's number has two digits, in one spelling.
            "STD-SEC-1",
            "STD-SEC-001",
            "STD-SEC-010",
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

    /// Verifies: REQ-CI-592. Technique: exhaustive over the two lists.
    /// Oracle: specification (decision 0279, section 1: one registry of
    /// ids): the ids the crate holds to the grammar are those of every rule
    /// over one tree, then over a change, each once and in the lists'
    /// order.
    #[test]
    fn the_crate_s_ids_are_its_two_lists_rules() {
        let expected: Vec<&str> = RULES
            .iter()
            .map(|rule| rule.id)
            .chain(CHANGE_RULES.iter().map(|rule| rule.id))
            .collect();
        assert_eq!(IDS.to_vec(), expected);
        assert_eq!(doubled(&IDS), None);
        assert_eq!(malformed(&IDS), None);
    }

    /// Verifies: REQ-CI-592. Technique: partition -- an id of each book's
    /// name, one of no book, one out of the grammar, words around them.
    /// Oracle: specification (decision 0279, section 1: what a check names
    /// is a book's id in the grammar).
    #[test]
    fn the_ids_a_text_names_are_its_books_words_in_the_grammar() {
        assert_eq!(
            named(
                "refused (C-PROCESS-1); see R6.5. And S-WORD-1, API-012, CLI-001, DDS-200, \
                   DAS-014, STD-SEC-01; not REQ-CI-1, Q-30, C-15, R6, STD-SEC-1 or C-X-01."
            ),
            [
                "C-PROCESS-1",
                "R6.5",
                "S-WORD-1",
                "API-012",
                "CLI-001",
                "DDS-200",
                "DAS-014",
                "STD-SEC-01"
            ]
        );
        assert!(of_a_book("R22.35"));
        assert!(!of_a_book("RX"));
        assert!(!of_a_book("R"));
        assert!(!of_a_book("REQ-CI-1"));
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
            prop_assume!(book != "STD");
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
