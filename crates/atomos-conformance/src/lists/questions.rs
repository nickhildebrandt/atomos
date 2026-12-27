// SPDX-License-Identifier: Apache-2.0

//! The owner's questions, whose settled answers are a list's grants. The
//! other record a list points into, the roadmap's rows that end its debts,
//! is read by [`crate::roadmap`], as every rule reads it.

use std::collections::BTreeMap;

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
    pub(super) text: String,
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
    use super::{is_question, questions};

    /// Partition of a question's id and everything else, each with its
    /// boundaries; the oracle is the form written in CONTRIBUTING §10.
    ///
    /// Verifies: C-LISTS-1
    #[test]
    fn a_question_id_is_its_form_alone() {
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
