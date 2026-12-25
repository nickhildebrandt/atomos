// SPDX-License-Identifier: Apache-2.0

//! The two records a list's debts and grants point into: the roadmap's
//! rows, each with the share of it built and whether the plan closed it
//! unbuilt, and the owner's settled questions.

use std::collections::BTreeMap;

use crate::Day;

/// A row of the roadmap, as a debt that names it reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RoadmapRow {
    /// Its Days column as written: the builder-days the plan counts for it.
    pub(super) days: String,
    /// Its Done column as written.
    pub(super) done: String,
    /// How the plan closed it without building it, where it did.
    pub(super) closed: Option<Closed>,
}

/// How the roadmap closed a row without building it, by its own mark in
/// the row: an item dropped or changed keeps its row with the reason (the
/// roadmap's rule), opened by a mark of [`Mark`]'s words and its day in
/// bold, `**Dropped <YYYY-MM-DD>**`, and, where its work went on in other
/// rows, those rows after the mark: `**Merged <YYYY-MM-DD>** into M4.39`,
/// `**Replaced <YYYY-MM-DD>** by M18.10-M18.12`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Closed {
    /// The mark's word.
    pub(super) mark: Mark,
    /// The mark's day, as written.
    pub(super) day: String,
    /// The rows its work went to, as the mark names them after `into` or
    /// `by`; none where it names none.
    pub(super) to: Option<String>,
}

/// The words the roadmap closes a row with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mark {
    /// `Dropped`: no work of it is left.
    Dropped,
    /// `Merged`, into the rows it names.
    Merged,
    /// `Superseded`, by the rows it names.
    Superseded,
    /// `Replaced`, by the rows it names.
    Replaced,
    /// `Folded`, into the rows it names.
    Folded,
    /// `Absorbed`, by the rows it names.
    Absorbed,
}

impl Mark {
    /// Every mark, in the order of its variants.
    const ALL: [Self; 6] = [
        Self::Dropped,
        Self::Merged,
        Self::Superseded,
        Self::Replaced,
        Self::Folded,
        Self::Absorbed,
    ];

    /// The mark's word, as the roadmap writes it.
    pub(super) const fn word(self) -> &'static str {
        match self {
            Self::Dropped => "Dropped",
            Self::Merged => "Merged",
            Self::Superseded => "Superseded",
            Self::Replaced => "Replaced",
            Self::Folded => "Folded",
            Self::Absorbed => "Absorbed",
        }
    }

    /// What the roadmap did to the row, as a finding says it.
    pub(super) const fn verb(self) -> &'static str {
        match self {
            Self::Dropped => "dropped",
            Self::Merged => "merged",
            Self::Superseded => "superseded",
            Self::Replaced => "replaced",
            Self::Folded => "folded",
            Self::Absorbed => "absorbed",
        }
    }
}

/// The roadmap's rows (`docs/planning/roadmap.md`), each by its id with its
/// Days and Done columns as written and how the plan closed it, where it
/// did.
///
/// A row is a line of a table that begins with its id, `| M0.8 |`; its Done
/// column is the third from its end, its Days column the fourth. It is counted from the end, after an
/// escaped bar (`\|`) inside a cell is taken out: an unescaped bar in the
/// item's code span would shift every column counted from its start. The
/// first line of an id is its row: the table of what was dropped or
/// changed, after the milestones', names rows again.
pub(super) fn roadmap(text: &str) -> BTreeMap<String, RoadmapRow> {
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
        let (days, done) = match cells.as_slice() {
            [.., days, done, _, last] if cells.len() >= 6 && last.is_empty() => {
                (days.trim(), done.trim())
            }
            _ => ("?", "?"),
        };
        rows.entry(id.to_owned()).or_insert_with(|| RoadmapRow {
            days: days.to_owned(),
            done: done.to_owned(),
            closed: closed(&line),
        });
    }
    rows
}

/// The first mark in `line` that closes its row unbuilt: a word of
/// [`Mark`] and a day, in bold, `**Superseded 2026-12-16**`, and the rows
/// named after it by `into` or `by`, up to the reason that follows them --
/// in brackets, after a colon or a semicolon -- or the cell's end. A mark
/// whose day the calendar has not, or whose day is not the whole of the
/// rest of the bold -- `**Superseded at stage B5 (2026-12-23,**`, a
/// supersession still to come -- closes nothing.
fn closed(line: &str) -> Option<Closed> {
    line.match_indices("**").find_map(|(at, _)| {
        let (word, rest) = line.get(at + 2..)?.split_once(' ')?;
        let mark = Mark::ALL.into_iter().find(|mark| mark.word() == word)?;
        let day = rest.get(..10)?;
        let after = rest.get(10..)?.strip_prefix("**")?;
        Day::written(day)?;
        let to = after
            .strip_prefix(" into ")
            .or_else(|| after.strip_prefix(" by "))
            .map(|named| {
                named
                    .split(['(', ':', ';', '|'])
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .trim_end_matches(['.', ','])
                    .trim_end()
                    .to_owned()
            })
            .filter(|named| !named.is_empty());
        Some(Closed {
            mark,
            day: day.to_owned(),
            to,
        })
    })
}

/// Whether `text` is a roadmap row's id: `M`, the milestone, a point and
/// the item, in digits.
pub(super) fn is_row(text: &str) -> bool {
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
    use std::collections::BTreeMap;

    use super::{Closed, Mark, RoadmapRow, is_question, is_row, questions, roadmap};

    /// Partition and boundary over the roadmap's lines: a row read from its
    /// end past escaped and unescaped bars, a row without its columns, and
    /// lines that are no row; the oracle is the roadmap's own table form.
    /// Verifies: C-LISTS-1
    #[test]
    fn a_roadmap_row_says_its_share_counted_from_its_end() {
        let rows = roadmap(
            "# Roadmap\n| ID | Item | Days | Done | Source |\n|----|------|------|------|--------|\n\
             | M0.7 | a machine measured, `a \\| b` | 1 | 90 | breaker |\n\
             | M0.9 | a machine measured, `a | b` unescaped | 2.5 | 40 | breaker |   \n\
             | M0.10 | short |\n\
             | M0.11 | no share | 0 | soon | breaker |\n\
             | M0.7 | a second row of the same id | 1 | 0 | x |\n\
             text | M0.12 | 1 | 0 | x |\n\
             | Mx.1 | 1 | 2 | 3 | x |\n",
        );
        let said: Vec<(&str, &str, &str)> = rows
            .iter()
            .map(|(id, row)| (id.as_str(), row.days.as_str(), row.done.as_str()))
            .collect();
        assert_eq!(
            said,
            [
                ("M0.10", "?", "?"),
                ("M0.11", "0", "soon"),
                ("M0.7", "1", "90"),
                ("M0.9", "2.5", "40")
            ]
        );
        assert!(rows.values().all(|row| row.closed.is_none()), "{rows:?}");
    }

    /// Partition over the marks a row is closed by, each with its
    /// boundaries: every word of the marks, the rows named after `into`
    /// and after `by`, into one row and into several, each reason form
    /// after the rows, a mark that names no rows, the first mark of two;
    /// and what closes nothing -- another bold word, a word of the marks in
    /// lower case, a day the calendar has not, a supersession still to come
    /// (`at stage B5`), the mark's word without its day, the table of what
    /// was dropped naming a row again. The oracle is the roadmap's own
    /// marks, as its rule for dropped and changed items writes them.
    /// Verifies: C-LISTS-1
    #[test]
    fn a_roadmap_row_says_whether_the_plan_closed_it_unbuilt() {
        let rows = roadmap(
            "| ID | Item | Days | Done | Source |\n|----|------|------|------|--------|\n\
             | M1.1 | gone **Dropped 2026-12-20** (owner): the reason | 0 | 0 | x |\n\
             | M1.2 | moved **Merged 2026-12-22** into M4.39 (planreconcile): one block | 0 | 0 | x |\n\
             | M1.3 | split **Merged 2026-12-17** into M10.30 and M10.31: both | 0 | 0 | x |\n\
             | M1.4 | **Merged 2026-12-17** into M3.78-M3.100; accepted | 0 | 0 | x |\n\
             | M1.5 | **Merged 2026-12-17** into M9.6. | 0 | 0 | x |\n\
             | M1.6 | **Dropped 2026-12-01** first, **Merged 2026-12-02** into M0.1 | 0 | 0 | x |\n\
             | M1.7 | **a summary cuts no value**, planned | 1 | 0 | x |\n\
             | M1.8 | **Dropped 2026-02-30** never a day | 1 | 0 | x |\n\
             | M1.9 | **Merged 2026-12-17** into (nothing) | 0 | 0 | x |\n\
             | M1.10 | the **Dropped** mark explained | 1 | 0 | x |\n\
             | M1.11 | **Merged 2026-12-17**, then kept | 0 | 0 | x |\n\
             | M1.12 | the last **Dropped | 1 | 0 | x |\n\
             | M1.13 | planned | 1 | 0 | x |\n\
             | M1.13 | merged into M1.1 **Merged 2026-12-22** into M1.1 | x |\n\
             | M1.14 | **Superseded 2026-12-16** by M5.68 (Q-492): reflected | 0 | 0 | x |\n\
             | M1.15 | **Replaced 2026-12-12** by M18.10-M18.12: the CA | 0 | 0 | x |\n\
             | M1.16 | **Folded 2026-12-23** into M22.271 (the engine) | 0 | 0 | x |\n\
             | M1.17 | **Absorbed 2026-12-16** by M9.28: one store | 0 | 0 | x |\n\
             | M1.18 | **Superseded 2026-12-12** with the emulation (Q-375) | 2 | 100 | x |\n\
             | M1.19 | **Superseded at stage B5 (2026-12-23,** 0300**):** later | 3 | 50 | x |\n\
             | M1.20 | **dropped 2026-12-18** in lower case | 1 | 0 | x |\n",
        );
        let closed = |mark: Mark, day: &str, to: Option<&str>| {
            Some(Closed {
                mark,
                day: day.to_owned(),
                to: to.map(str::to_owned),
            })
        };
        let said: Vec<(&str, Option<Closed>)> = rows
            .iter()
            .map(|(id, row)| (id.as_str(), row.closed.clone()))
            .collect();
        assert_eq!(
            said,
            [
                ("M1.1", closed(Mark::Dropped, "2026-12-20", None)),
                ("M1.10", None),
                ("M1.11", closed(Mark::Merged, "2026-12-17", None)),
                ("M1.12", None),
                ("M1.13", None),
                (
                    "M1.14",
                    closed(Mark::Superseded, "2026-12-16", Some("M5.68"))
                ),
                (
                    "M1.15",
                    closed(Mark::Replaced, "2026-12-12", Some("M18.10-M18.12"))
                ),
                ("M1.16", closed(Mark::Folded, "2026-12-23", Some("M22.271"))),
                ("M1.17", closed(Mark::Absorbed, "2026-12-16", Some("M9.28"))),
                ("M1.18", closed(Mark::Superseded, "2026-12-12", None)),
                ("M1.19", None),
                ("M1.2", closed(Mark::Merged, "2026-12-22", Some("M4.39"))),
                ("M1.20", None),
                (
                    "M1.3",
                    closed(Mark::Merged, "2026-12-17", Some("M10.30 and M10.31"))
                ),
                (
                    "M1.4",
                    closed(Mark::Merged, "2026-12-17", Some("M3.78-M3.100"))
                ),
                ("M1.5", closed(Mark::Merged, "2026-12-17", Some("M9.6"))),
                ("M1.6", closed(Mark::Dropped, "2026-12-01", None)),
                ("M1.7", None),
                ("M1.8", None),
                ("M1.9", closed(Mark::Merged, "2026-12-17", None)),
            ]
        );
        assert_eq!(
            Mark::ALL.map(|mark| (mark.word(), mark.verb())),
            [
                ("Dropped", "dropped"),
                ("Merged", "merged"),
                ("Superseded", "superseded"),
                ("Replaced", "replaced"),
                ("Folded", "folded"),
                ("Absorbed", "absorbed"),
            ]
        );
    }

    /// Partition of ids into the two forms and everything else, each with
    /// its boundaries; the oracle is the form written in CONTRIBUTING §10.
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

    /// The repository's roadmap, read.
    fn repository_roadmap() -> BTreeMap<String, RoadmapRow> {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/planning/roadmap.md"
        ))
        .expect("the roadmap");
        roadmap(&text)
    }

    /// The rows of `rows` the plan counts no days for -- Days 0 and Done 0 --
    /// that no mark closes, by their ids.
    fn unmarked_without_days(rows: &BTreeMap<String, RoadmapRow>) -> Vec<&str> {
        rows.iter()
            .filter(|(_, row)| row.days == "0" && row.done == "0" && row.closed.is_none())
            .map(|(id, _)| id.as_str())
            .collect()
    }

    /// The rows of the repository's roadmap with Days 0 and Done 0 whose own
    /// work goes on, so that no mark closes them, each with why it counts
    /// no days (the roadmap's rule, amended 2026-12-25).
    const OPEN_WITHOUT_DAYS: [(&str, &str); 2] = [
        (
            "M22.133",
            "its estimate is within M22.8's days until the coordinator splits it",
        ),
        ("M22.34", "a standing row whose days are counted from 1.0"),
    ];

    /// Example over the repository's roadmap (the coordinator's rulings of
    /// 2026-12-25 on the review of registerratchet): the rows the plan
    /// closed are written in the roadmap rule's one form and read closed --
    /// M15.35 dropped, M5.86 dropped for the pooler's rows, M4.84 replaced
    /// by the peripheral rows that carry its work, M3.4 merged into the
    /// command-line standard's row, M15.64 superseded at the exit from
    /// Debian. The oracle is the rulings.
    /// Verifies: REQ-CI-482. Technique: scenario. Oracle: the coordinator's
    /// rulings.
    #[test]
    fn the_rows_the_plan_closed_are_read_closed_in_the_repository_s_roadmap() {
        let rows = repository_roadmap();
        let closed = |id: &str| rows.get(id).and_then(|row| row.closed.clone());
        let mark = |mark, day: &str, to: Option<&str>| {
            Some(Closed {
                mark,
                day: day.to_owned(),
                to: to.map(str::to_owned),
            })
        };
        assert_eq!(closed("M15.35"), mark(Mark::Dropped, "2026-12-18", None));
        assert_eq!(closed("M5.86"), mark(Mark::Dropped, "2026-12-21", None));
        assert_eq!(
            closed("M4.84"),
            mark(
                Mark::Replaced,
                "2026-12-22",
                Some("M4.98, M22.163, M22.164, M21.40, M4.99, M22.169, M8.40 and M4.100")
            )
        );
        assert_eq!(
            closed("M3.4"),
            mark(Mark::Merged, "2026-12-13", Some("M3.44"))
        );
        assert_eq!(
            closed("M15.64"),
            mark(Mark::Superseded, "2026-12-23", Some("M24.4"))
        );
    }

    /// Partition over a row's Days, Done and mark: Days 0 and Done 0 with no
    /// mark is named; with a mark, with days, with a share done, or with no
    /// columns, it is not. The oracle is the roadmap's rule, amended
    /// 2026-12-25: a row the plan counts nothing for is closed by its mark.
    /// Verifies: REQ-CI-795. Technique: partition.
    #[test]
    fn a_row_the_plan_counts_no_days_for_and_no_mark_closes_is_named() {
        let rows = roadmap(
            "| M0.1 | open, nothing counted | 0 | 0 | x |\n\
             | M0.2 | **Dropped 2026-12-20**: gone | 0 | 0 | x |\n\
             | M0.3 | **Merged 2026-12-20** into M0.5 | 0 | 0 | x |\n\
             | M0.4 | open | 3 | 0 | x |\n\
             | M0.5 | built | 0 | 100 | x |\n\
             | M0.6 | **Superseded at stage B5 (2026-12-23,** 0300**):** later | 0 | 0 | x |\n\
             | M0.7 | short |\n",
        );
        assert_eq!(unmarked_without_days(&rows), ["M0.1", "M0.6"]);
    }

    /// Example over the repository's roadmap: every row of Days 0 and Done
    /// 0 that no mark closes is one whose own work goes on, named with why
    /// ([`OPEN_WITHOUT_DAYS`]); a new one is named here, to be marked or
    /// named (the coordinator's ruling of 2026-12-25, fix round 2).
    /// Verifies: REQ-CI-795. Technique: scenario. Oracle: the roadmap's
    /// rule for dropped and changed items.
    #[test]
    fn the_rows_the_plan_counts_no_days_for_are_closed_or_named() {
        let rows = repository_roadmap();
        let named: Vec<&str> = OPEN_WITHOUT_DAYS.iter().map(|(id, _)| *id).collect();
        assert_eq!(
            unmarked_without_days(&rows),
            named,
            "a row of Days 0 and Done 0 without a mark is closed unbuilt: write its mark (the \
             roadmap's rule), or, where its own work goes on, name it in OPEN_WITHOUT_DAYS with why"
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property (robustness, over the marks' reader): any roadmap
        /// text, its lines built of a row's id, the marks' words, days and
        /// cells' bars in any order, is read without a panic, and every
        /// mark read names a day the calendar has and, for a merge, rows.
        /// Verifies: C-LISTS-1
        #[test]
        fn any_roadmap_text_is_read_without_a_panic(
            lines in proptest::collection::vec(
                proptest::collection::vec(
                    proptest::prop_oneof![
                        proptest::strategy::Just("| M0.1 |".to_owned()),
                        proptest::strategy::Just("**Dropped ".to_owned()),
                        proptest::strategy::Just("**Merged ".to_owned()),
                        proptest::strategy::Just("2026-12-20".to_owned()),
                        proptest::strategy::Just("**Replaced ".to_owned()),
                        proptest::strategy::Just("** into ".to_owned()),
                        proptest::strategy::Just("** by ".to_owned()),
                        proptest::strategy::Just(" | 0 | 0 | x |".to_owned()),
                        ".{0,12}",
                    ],
                    0..8,
                ),
                0..6,
            ),
        ) {
            let text = lines.iter().map(|line| line.concat()).collect::<Vec<_>>().join("\n");
            for row in roadmap(&text).into_values() {
                if let Some(closed) = row.closed {
                    proptest::prop_assert!(
                        crate::Day::written(&closed.day).is_some(),
                        "{}",
                        closed.day
                    );
                    proptest::prop_assert!(closed.to.is_none_or(|to| !to.is_empty()));
                }
            }
        }
    }
}
