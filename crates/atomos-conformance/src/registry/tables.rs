// SPDX-License-Identifier: Apache-2.0

//! The registry's own tables (decision 0279, section 1): what no check can
//! say in its own definition, and so is written in the registry.
//!
//! - `ci/rules/standards.tsv`: each standard -- the owner's intent in one
//!   sentence -- by its id, its area, its state (`recorded`, `unconfirmed`,
//!   or `withdrawn: <its successor or why>`), the rules that hold it (their
//!   ids, separated by `, `) or `review: <why no rule holds it yet>`, its
//!   statement, and as its reason the sources it rests on: decisions,
//!   settled questions, rules of a book, roadmap rows, and the owner's words
//!   by their day.
//! - `ci/rules/reviews.tsv`: each rule no check holds, by its id -- or a run
//!   of one book's rules, `API-100..API-199`, every rule the book defines
//!   from the first to the last -- with why review holds it: what no
//!   machine can judge, or `until M<m>.<n>`, the roadmap row that builds its
//!   check. Their count only falls (the registry's rule over a change).
//! - `ci/rules/withdrawn.tsv`: each rule's id that its book no longer
//!   defines, with its successor or why: an id is never reused.
//!
//! Each is a list of `ci/` in the lists' grammar (CONTRIBUTING §10,
//! C-LISTS-1), read by the lists' own reader: this module reads their
//! columns' meaning, never their form.

use atomos_tsv::declaration::declared;
use atomos_tsv::list::rows;

use crate::Tree;

/// The rules no check holds, with why.
pub const REVIEWS: &str = "ci/rules/reviews.tsv";

/// The rules' ids withdrawn from their books.
pub const WITHDRAWN: &str = "ci/rules/withdrawn.tsv";

/// A standard's state (decision 0279, section 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// It rests on a recorded source, and is inside the contract.
    Recorded,
    /// It rests on a recorded source and is inside the contract, and a
    /// recorded decision replaces what it binds: by what.
    Replaced(String),
    /// It rests on spoken words or memory alone, and is outside the
    /// contract until it is confirmed.
    Unconfirmed,
    /// It no longer stands: its successor, or why.
    Withdrawn(String),
}

/// What holds a standard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Holding {
    /// The rules that hold it, by their ids.
    Rules(Vec<String>),
    /// Why no rule holds it yet.
    Review(String),
}

/// A standard, a row of the standards' table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standard {
    /// Its line in the table, from one.
    pub line: usize,
    /// Its id, `STD-<AREA>-<nn>`.
    pub id: String,
    /// Its area.
    pub area: String,
    /// Its state.
    pub state: State,
    /// What holds it.
    pub holding: Holding,
    /// The owner's intent, in one sentence.
    pub statement: String,
    /// The sources it rests on.
    pub sources: String,
}

/// A row of the reviews: a rule, or a run of one book's rules, and why
/// review holds it -- whole, or in part beside a check that holds the rest
/// (a reason that opens with [`IN_PART`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Review {
    /// Its line in the list, from one.
    pub line: usize,
    /// The first rule it names.
    pub first: String,
    /// The last rule of its run, where it names a run.
    pub last: Option<String>,
    /// Whether review holds the rule in part, a check holding the rest.
    pub partly: bool,
    /// Why review holds it, [`IN_PART`] taken off.
    pub why: String,
}

/// How a review's reason opens where review holds the rule in part: a
/// check holds the rest, and the reason says what it leaves to review.
pub const IN_PART: &str = "in part: ";

/// A withdrawn id, a row of the withdrawn rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withdrawn {
    /// Its line in the list, from one.
    pub line: usize,
    /// The id.
    pub id: String,
    /// Its successor, or why it went.
    pub why: String,
}

/// The rows of the list at `path` in `tree`, each as its line, its named
/// columns but the reason and its reason; nothing where it is not there or
/// is no list the lists' reader reads, which the lists' rule finds.
fn read(tree: &Tree, path: &str) -> Vec<(usize, Vec<String>, String)> {
    let Some(bytes) = tree.file(path) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(bytes);
    let Ok(declaration) = declared(&text, false) else {
        return Vec::new();
    };
    rows(&text, &declaration)
        .0
        .into_iter()
        .map(|row| {
            let columns = row.subject.split('\t').map(str::to_owned).collect();
            (row.line, columns, row.why)
        })
        .collect()
}

/// What a standard's state column says; none where it is no state.
fn state(said: &str) -> Option<State> {
    let said_why = |prefix: &str| {
        said.strip_prefix(prefix)
            .filter(|why| !why.trim().is_empty())
            .map(str::to_owned)
    };
    match said {
        "recorded" => Some(State::Recorded),
        "unconfirmed" => Some(State::Unconfirmed),
        _ => said_why("withdrawn: ")
            .map(State::Withdrawn)
            .or_else(|| said_why("to be replaced: ").map(State::Replaced)),
    }
}

/// What a standard's rules column says.
fn holding(said: &str) -> Holding {
    said.strip_prefix("review: ").map_or_else(
        || Holding::Rules(said.split(", ").map(str::to_owned).collect()),
        |why| Holding::Review(why.to_owned()),
    )
}

/// The standards of `tree`; and, apart, each row whose state is none, by
/// its line, with what it says.
#[must_use]
pub fn standards(tree: &Tree) -> (Vec<Standard>, Vec<(usize, String)>) {
    let mut read_rows = Vec::new();
    let mut wrong = Vec::new();
    for (line, columns, sources) in read(tree, super::books::STANDARDS) {
        let [id, area, said, rules, statement] = columns.as_slice() else {
            wrong.push((line, columns.join("\t")));
            continue;
        };
        match state(said) {
            Some(state) => read_rows.push(Standard {
                line,
                id: id.clone(),
                area: area.clone(),
                state,
                holding: holding(rules),
                statement: statement.clone(),
                sources,
            }),
            None => wrong.push((line, said.clone())),
        }
    }
    (read_rows, wrong)
}

/// The reviews of `tree`.
#[must_use]
pub fn reviews(tree: &Tree) -> Vec<Review> {
    read(tree, REVIEWS)
        .into_iter()
        .filter_map(|(line, columns, why)| {
            let rule = columns.first()?;
            let (first, last) = rule
                .split_once("..")
                .map_or((rule.clone(), None), |(first, last)| {
                    (first.to_owned(), Some(last.to_owned()))
                });
            let (partly, why) = why
                .strip_prefix(IN_PART)
                .map_or((false, why.clone()), |rest| (true, rest.to_owned()));
            Some(Review {
                line,
                first,
                last,
                partly,
                why,
            })
        })
        .collect()
}

/// The withdrawn ids of `tree`.
#[must_use]
pub fn withdrawn(tree: &Tree) -> Vec<Withdrawn> {
    read(tree, WITHDRAWN)
        .into_iter()
        .filter_map(|(line, columns, why)| {
            Some(Withdrawn {
                line,
                id: columns.first()?.clone(),
                why,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Holding, Review, State, Withdrawn, reviews, standards, withdrawn};
    use crate::Tree;

    /// A tree of the one list `text` at `path`.
    fn of(path: &str, text: &str) -> Tree {
        let mut tree = Tree::new();
        tree.insert(path, text.as_bytes());
        tree
    }

    /// The standards' header.
    const HEADER: &str =
        "# Standards.\n# kind: data\n# columns:\tid\tarea\tstate\trules\tstatement\twhy\n";

    /// Verifies: REQ-CI-592. Technique: partition -- each state, each kind
    /// of holding, and states that are none. Oracle: specification
    /// (decision 0279, section 1: a standard is recorded or unconfirmed, a
    /// superseded one stays withdrawn naming its successor; the
    /// coordinator's ruling of 2026-12-27 on the registry's review, finding
    /// 4: a recorded standard a decision replaces is to be replaced, by
    /// what).
    #[test]
    fn a_standard_is_read_with_its_state_and_what_holds_it() {
        let text = format!(
            "{HEADER}STD-SEC-01\tSEC\trecorded\tC-UNSAFE-1, C-UNSAFE-2\tNo C.\tQ-030, owner \
             2026-09-24\nSTD-SEC-02\tSEC\tunconfirmed\treview: judgement\tOne list.\towner \
             2026-12-13\nSTD-PROC-17\tPROC\twithdrawn: STD-PROC-16\treview: none\tOld.\tQ-1\n\
             STD-PROC-18\tPROC\tmaybe\treview: x\tWhat.\tQ-2\n\
             STD-DESK-04\tDESK\tto be replaced: the own library\tR4.2\tMVVM.\tD-20261226-1736\n\
             STD-DESK-05\tDESK\tto be replaced: \treview: x\tWhat.\tQ-2\n\
             STD-DESK-06\tDESK\twithdrawn: \treview: x\tWhat.\tQ-2\n"
        );
        let (read, wrong) = standards(&of("ci/rules/standards.tsv", &text));
        assert_eq!(
            wrong,
            [
                (7, "maybe".to_owned()),
                (9, "to be replaced: ".to_owned()),
                (10, "withdrawn: ".to_owned())
            ]
        );
        assert_eq!(read.len(), 4);
        assert_eq!(read[0].id, "STD-SEC-01");
        assert_eq!(read[0].line, 4);
        assert_eq!(read[0].area, "SEC");
        assert_eq!(read[0].state, State::Recorded);
        assert_eq!(
            read[0].holding,
            Holding::Rules(vec!["C-UNSAFE-1".to_owned(), "C-UNSAFE-2".to_owned()])
        );
        assert_eq!(read[0].statement, "No C.");
        assert_eq!(read[0].sources, "Q-030, owner 2026-09-24");
        assert_eq!(read[1].state, State::Unconfirmed);
        assert_eq!(read[1].holding, Holding::Review("judgement".to_owned()));
        assert_eq!(read[2].state, State::Withdrawn("STD-PROC-16".to_owned()));
        assert_eq!(read[3].state, State::Replaced("the own library".to_owned()));
    }

    /// Verifies: REQ-CI-592. Technique: boundary -- no table, a table that
    /// is no list, a row with a column too few. Oracle: specification: what
    /// the lists' reader does not read holds no standard, and the lists'
    /// rule (C-LISTS-1) says why.
    #[test]
    fn what_is_no_table_of_standards_holds_none() {
        assert_eq!(standards(&Tree::new()), (Vec::new(), Vec::new()));
        let unlisted = of("ci/rules/standards.tsv", "STD-SEC-01\tSEC\n");
        assert_eq!(standards(&unlisted), (Vec::new(), Vec::new()));
        let short = of(
            "ci/rules/standards.tsv",
            "# kind: data\n# columns:\tid\tarea\twhy\nSTD-SEC-01\tSEC\tQ-1\n",
        );
        assert_eq!(standards(&short).1, [(3, "STD-SEC-01\tSEC".to_owned())]);
        assert_eq!(reviews(&Tree::new()), Vec::new());
        assert_eq!(withdrawn(&Tree::new()), Vec::new());
    }

    /// Verifies: REQ-CI-592. Technique: partition -- a rule, a run of one
    /// book's rules, a rule review holds in part. Oracle: specification
    /// (decision 0279, section 1: a rule held by review carries its reason;
    /// the desktop's, the database's and the API's may take one per run;
    /// the coordinator's ruling of 2026-12-27 on finding 5: a review of a
    /// rule a check holds in part stands beside the check).
    #[test]
    fn a_review_names_a_rule_or_a_run_with_why_whole_or_in_part() {
        let text = "# kind: data\n# columns:\trule\twhy\nC-DOCS-1\tthe prose of a review\n\
                    API-100..API-199\tuntil M3.38\nC-DOCS-2\tin part: the rest is prose\n";
        assert_eq!(
            reviews(&of("ci/rules/reviews.tsv", text)),
            [
                Review {
                    line: 3,
                    first: "C-DOCS-1".to_owned(),
                    last: None,
                    partly: false,
                    why: "the prose of a review".to_owned(),
                },
                Review {
                    line: 4,
                    first: "API-100".to_owned(),
                    last: Some("API-199".to_owned()),
                    partly: false,
                    why: "until M3.38".to_owned(),
                },
                Review {
                    line: 5,
                    first: "C-DOCS-2".to_owned(),
                    last: None,
                    partly: true,
                    why: "the rest is prose".to_owned(),
                },
            ]
        );
        let gone = "# kind: data\n# columns:\tid\twhy\nC-DOCS-9\treplaced by C-DOCS-10\n";
        assert_eq!(
            withdrawn(&of("ci/rules/withdrawn.tsv", gone)),
            [Withdrawn {
                line: 3,
                id: "C-DOCS-9".to_owned(),
                why: "replaced by C-DOCS-10".to_owned(),
            }]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-592. Technique: property-based. Oracle:
        /// invariant: a row written from its parts is read back as those
        /// parts, whatever the words.
        #[test]
        fn a_standard_written_is_read_back(
            area in "[A-Z]{2,6}",
            ordinal in 1_u32..100,
            rules in proptest::collection::vec("C-[A-Z]{1,8}-[1-9]", 1..4),
            statement in "[A-Za-z][A-Za-z ,.]{0,60}[a-z.]",
        ) {
            let id = format!("STD-{area}-{ordinal:02}");
            let text = format!("{HEADER}{id}\t{area}\trecorded\t{}\t{statement}\tQ-1\n", rules.join(", "));
            let (read, wrong) = standards(&of("ci/rules/standards.tsv", &text));
            prop_assert!(wrong.is_empty());
            prop_assert_eq!(read.len(), 1);
            prop_assert_eq!(&read[0].id, &id);
            prop_assert_eq!(&read[0].holding, &Holding::Rules(rules));
            prop_assert_eq!(&read[0].statement, &statement);
        }
    }
}
