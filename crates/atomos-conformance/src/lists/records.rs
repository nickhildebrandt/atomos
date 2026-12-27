// SPDX-License-Identifier: Apache-2.0

//! The two records a list's debts and grants point into: the roadmap's
//! rows, each with the share of it built, and the owner's settled
//! questions.

use std::collections::BTreeMap;

/// The roadmap's rows (`docs/planning/roadmap.md`), each by its id with its
/// Done column as written.
///
/// A row is a line of a table that begins with its id, `| M0.8 |`; its Done
/// column is the third from its end. It is counted from the end, after an
/// escaped bar (`\|`) inside a cell is taken out: an unescaped bar in the
/// item's code span would shift every column counted from its start.
pub(crate) fn roadmap(text: &str) -> BTreeMap<String, String> {
    let mut rows = BTreeMap::new();
    for line in text.lines() {
        let line = line.replace("\\|", "");
        let cells: Vec<&str> = line.trim_end().split('|').collect();
        let [first, id, ..] = cells.as_slice() else {
            continue;
        };
        let id = id.trim();
        if !first.trim().is_empty() || !is_row(id) {
            continue;
        }
        let done = match cells.as_slice() {
            [.., done, _, last] if cells.len() >= 6 && last.is_empty() => done.trim(),
            _ => "?",
        };
        rows.entry(id.to_owned()).or_insert_with(|| done.to_owned());
    }
    rows
}

/// Whether `text` is a roadmap row's id: `M`, the milestone, a point and
/// the item, in digits.
pub(crate) fn is_row(text: &str) -> bool {
    text.strip_prefix('M')
        .and_then(|rest| rest.split_once('.'))
        .is_some_and(|(milestone, item)| digits(milestone) && digits(item))
}

/// Whether `text` is a question's id: `Q-` and its number.
pub(crate) fn is_question(text: &str) -> bool {
    text.strip_prefix("Q-").is_some_and(digits)
}

/// Whether `text` is one digit or more and nothing else.
fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// A question of `docs/QUESTIONS.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Question {
    /// Whether it waits for the owner's answer: its answer begins with the
    /// word `**Open`, bold -- `**OpenSSL` is a settled answer's first word.
    pub(crate) open: bool,
    /// Its row as written: what the owner granted, and for which list.
    pub(crate) text: String,
}

/// The questions of `docs/QUESTIONS.md`, each by its id: a line of its
/// table, `| Q-322 | ...`.
pub(crate) fn questions(text: &str) -> BTreeMap<String, Question> {
    let mut questions = BTreeMap::new();
    for line in text.lines() {
        let Some((id, rest)) = line.strip_prefix('|').and_then(|line| line.split_once('|')) else {
            continue;
        };
        let id = id.trim();
        if !is_question(id) {
            continue;
        }
        let open = rest
            .trim_start()
            .strip_prefix("**Open")
            .is_some_and(|after| !after.starts_with(|next: char| next.is_ascii_alphanumeric()));
        questions.entry(id.to_owned()).or_insert(Question {
            open,
            text: rest.to_owned(),
        });
    }
    questions
}

#[cfg(test)]
mod tests {
    use super::{is_question, is_row, questions, roadmap};

    /// Partition and boundary over the roadmap's lines: a row read from its
    /// end past escaped and unescaped bars, a row without its columns, and
    /// lines that are no row; the oracle is the roadmap's own table form.
    ///
    /// Verifies: C-LISTS-1
    #[test]
    fn a_roadmap_row_says_its_share_counted_from_its_end() {
        let rows = roadmap(
            "# Roadmap\n| ID | Item | Days | Done | Source |\n|----|------|------|------|--------|\n\
             | M0.7 | a machine measured, `a \\| b` | 1 | 90 | breaker |\n\
             | M0.9 | a machine measured, `a | b` unescaped | 1 | 40 | breaker |   \n\
             | M0.10 | short |\n\
             | M0.11 | no share | 1 | soon | breaker |\n\
             | M0.7 | a second row of the same id | 1 | 0 | x |\n\
             text | M0.12 | 1 | 0 | x |\n\
             | Mx.1 | 1 | 2 | 3 | x |\n",
        );
        let said: Vec<(&str, &str)> = rows
            .iter()
            .map(|(id, done)| (id.as_str(), done.as_str()))
            .collect();
        assert_eq!(
            said,
            [
                ("M0.10", "?"),
                ("M0.11", "soon"),
                ("M0.7", "90"),
                ("M0.9", "40")
            ]
        );
    }

    /// Partition of ids into the two forms and everything else, each with
    /// its boundaries; the oracle is the form written in CONTRIBUTING §10.
    ///
    /// Verifies: C-LISTS-1
    #[test]
    fn ids_are_their_forms_alone() {
        for row in ["M0.8", "M22.112"] {
            assert!(is_row(row), "{row}");
        }
        for not in ["M0", "M.8", "M0.", "0.8", "M0.8a", "m0.8", "M0.8.1", ""] {
            assert!(!is_row(not), "{not}");
        }
        assert!(is_question("Q-322"));
        for not in ["Q-", "Q322", "Q-3a", "q-322", "Q-322 "] {
            assert!(!is_question(not), "{not}");
        }
    }

    /// Partition: a settled row, an open one -- bold `**Open` followed by
    /// a dash or the bold's end -- a settled one whose first word begins
    /// `Open`, a row of another table, and the first of an id written
    /// twice; the oracle is the questions' own table form.
    ///
    /// Verifies: C-LISTS-1
    #[test]
    fn a_question_is_settled_unless_its_row_says_open() {
        let read = questions(
            "## Settled\n| ID | Answer |\n|---|---|\n| Q-322 | b: main moves |\n\
             | Q-547 | **Open -- the PPPoE methods** |\n| Q-1 | first |\n| Q-1 | **Open** again |\n\
             | Q-363 | **OpenSSL is gone** |\n| Q-5 | **Open** |\n\
             | F-3 | not a question |\nQ-9 | no table\n",
        );
        let said: Vec<(&str, bool, &str)> = read
            .iter()
            .map(|(id, question)| (id.as_str(), question.open, question.text.trim()))
            .collect();
        assert_eq!(
            said,
            [
                ("Q-1", false, "first |"),
                ("Q-322", false, "b: main moves |"),
                ("Q-363", false, "**OpenSSL is gone** |"),
                ("Q-5", true, "**Open** |"),
                ("Q-547", true, "**Open -- the PPPoE methods** |")
            ]
        );
    }
}
