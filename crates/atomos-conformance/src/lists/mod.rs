// SPDX-License-Identifier: Apache-2.0

//! The lists of `ci/` (CONTRIBUTING §10, rules C-LISTS-1 and C-LISTS-2;
//! decision 0279 §5; the owner, 2026-12-22: "exceptions expire and cannot
//! be forgotten").
//!
//! Every `ci/*.tsv` says in its header whether it is **data** -- each row
//! states a fact a rule needs, with why -- or **exceptions** -- each row
//! admits a breach of a rule -- and which columns its rows have
//! (`declaration`). A row that admits a breach is a **debt**, its last day
//! (`until:`, at most 92 days ahead -- seven in the quarantine of flaky
//! tests, [`crate::quarantine`]) and the roadmap row whose work ends it
//! (`row:`) in columns of their own, or stands by the owner's **grant**, a
//! settled question (`granted: Q-<n>`), which carries its date (`row`).
//!
//! - `ROWS` holds each list to what it says it is: a list without its
//!   declaration, a row not of its columns, a data row without its reason,
//!   an exception that is neither a debt nor a grant, a debt past its day,
//!   longer than its list's horizon or whose row is built (90 % or more: a
//!   row built and landed waits there until stage 3) or closed unbuilt by
//!   the roadmap's own mark -- dropped, or merged, superseded, replaced,
//!   folded or absorbed into others -- and a grant that names no settled
//!   question.
//! - `BASE` holds the change against its base: a breach added to a list
//!   the base has, a debt's last day moved later or dropped, a debt tied
//!   to another roadmap row, a breach made data, a list of exceptions made
//!   data, a keyed column changed in a list whose rows except a whole, a
//!   figure, keyed column or `# whole:` the base declares and the change
//!   declares no longer (its rows read by the base's declaration all the
//!   same), a grant in a new list, and the sum of
//!   a figure over a crate's rows in every list that counts that unit
//!   risen beyond what its granted rows rose by -- each only by the
//!   owner's grant: a question settled on the base, never by the change
//!   itself, that names the list and that the list's base cites on no row,
//!   a grant given for what it comes with -- but the quarantine's standing
//!   grant, given for every row of its list.
//!
//! One list is outside these rules while the owner decides it (`OPEN`),
//! and the lists a program writes are judged as the data it wrote
//! (`WRITTEN`): their rows need no reason and admit no breach by hand, and
//! their figures are held all the same.

mod cases;
mod declaration;
pub(crate) mod records;
mod row;

use std::collections::{BTreeMap, BTreeSet};

use self::records::{Closed, Mark, Question, RoadmapRow, is_question, is_row, questions, roadmap};
use crate::{Change, ChangeRule, Class, Day, Finding, Tree, quarantine};

pub(crate) use self::declaration::{Column, Declaration, Kind, declared};
pub(crate) use self::row::{Row, rows};

/// The id of the rule over the lists' rows.
const ROWS_ID: &str = "C-LISTS-1";

/// The id of the rule over the change against its base.
const BASE_ID: &str = "C-LISTS-2";

/// The roadmap, whose rows end debts.
const ROADMAP: &str = "docs/planning/roadmap.md";

/// The owner's questions, whose settled answers are the owner's grants.
pub(crate) const QUESTIONS: &str = "docs/QUESTIONS.md";

/// How many days ahead a debt's last day may be: about a quarter of a year
/// (the owner's condition of 2026-12-22, a temporary exception goes soon).
const HORIZON_DAYS: i64 = 92;

/// How many days ahead a debt of the list at `path` may end: each class of
/// list its own bound (archreview-r34 R34-8) -- the quarantine of flaky
/// tests seven (decision 0259 §9), every other list [`HORIZON_DAYS`].
fn horizon(path: &str) -> i64 {
    if path == quarantine::LIST {
        quarantine::HORIZON_DAYS
    } else {
        HORIZON_DAYS
    }
}

/// The share of a roadmap row from which it counts as built: a row built
/// and landed waits at 90 % until stage 3 has passed (the roadmap's own
/// rule), so the work that ends the debt is there.
const BUILT_SHARE: u32 = 90;

/// How many days before its last day a debt is said to end soon.
pub const NOTICE_DAYS: i64 = 14;

/// The data lists whose reason marks a row as a debt by its first word: a
/// row so marked carries a debt's columns, so that no debt stands as data.
const DEBT_REASONS: &[(&str, &str)] = &[("ci/macros.tsv", "debt:")];

/// The lists whose rows the rules leave to a question the owner has not
/// answered, each with the question: their rows need neither a reason nor
/// a debt's columns, and their figures are held all the same.
const OPEN: &[&str] = &[
    // The coverage gaps' content, and whether each row becomes a debt: the
    // owner's question F-C3 (the coverage catch-up, cirust6's harness
    // coverage). Its figures only fall per crate all the same (archreview
    // r6, item 1).
    "ci/coverage-gaps.tsv",
];

/// The lists a program of the workspace writes, each beside its writer:
/// judged as the data the program wrote, not as a list kept by hand -- a
/// row needs no reason, the program is its reason, and admits no breach of
/// its own; its figures only fall per crate all the same (the coordinator,
/// 2026-12-22, archreview-r12 §4). 02-serverfinds' import of the router's
/// runs writes these three.
const WRITTEN: &[(&str, &str)] = &[
    ("ci/continuous-jobs.tsv", "cargo xtask continuous import"),
    ("ci/fuzz-crashes.tsv", "cargo xtask continuous import"),
    ("ci/mutants-survived.tsv", "cargo xtask continuous import"),
];

/// The rule over the lists' rows.
pub(crate) const ROWS: ChangeRule = ChangeRule {
    id: ROWS_ID,
    paragraph: "\u{a7}10",
    holds: "every list of ci/ declares whether it is data or exceptions and its columns; every row \
            is of those columns; a data row says why; an exception is a debt -- its last day, at \
            most 92 days ahead (the quarantine's seven) and not passed, and the roadmap row that \
            ends it, open: neither built nor closed by the roadmap's mark -- or the owner's \
            grant, a settled question",
    class: Class::Positive,
    places: &["ci/", ROADMAP, QUESTIONS],
    check: held_rows,
    breakers: cases::ROWS_BREAKERS,
    passers: cases::ROWS_PASSERS,
};

/// The rule over the change against its base.
pub(crate) const BASE: ChangeRule = ChangeRule {
    id: BASE_ID,
    paragraph: "\u{a7}10",
    holds: "against the base, a list gains a breach, a debt's last day moves later or goes, a \
            breach or a list of exceptions becomes data, an exception widens, a new list stands \
            by a grant and a crate's figure rises only by the owner's grant: a question settled \
            on the base that names the list and that the base's list cites nowhere",
    class: Class::Budget,
    places: &["ci/", QUESTIONS],
    check: held_against_base,
    breakers: cases::BASE_BREAKERS,
    passers: cases::BASE_PASSERS,
};

/// Whether the rules leave the rows of `list` open: to the owner's
/// question, or written by a program.
fn open(list: &str) -> bool {
    OPEN.contains(&list) || WRITTEN.iter().any(|(written, _)| *written == list)
}

/// Every list of `tree`: a `.tsv` file directly in `ci/`, with its text.
fn lists(tree: &Tree) -> Vec<(&str, String)> {
    tree.under(&["ci/"])
        .filter(|(path, _)| {
            path.strip_prefix("ci/").is_some_and(|name| {
                !name.contains('/')
                    && std::path::Path::new(name)
                        .extension()
                        .is_some_and(|extension| extension == "tsv")
            })
        })
        .map(|(path, bytes)| (path, String::from_utf8_lossy(bytes).into_owned()))
        .collect()
}

/// A list read: its declaration, its rows and its text.
struct Read {
    declaration: Declaration,
    rows: Vec<Row>,
    /// The list as written, read again by its base's declaration where the
    /// change declares it otherwise ([`by_the_base`]).
    text: String,
    /// What of its base's declaration it declares no longer ([`dropped`]):
    /// its rows are then read by the base's.
    redeclared: Vec<String>,
    /// The lines that are no row by the base's declaration, where it is
    /// read by it ([`read_by`]).
    misread: Vec<usize>,
}

/// Every list of `tree` the rules hold and whose declaration reads, by its
/// path: what the base is compared by.
fn read_lists(tree: &Tree) -> BTreeMap<String, Read> {
    let mut read = BTreeMap::new();
    for (path, text) in lists(tree) {
        if let Ok(declaration) = declared(&text, open(path)) {
            let (rows, _) = rows(&text, &declaration);
            read.insert(
                path.to_owned(),
                Read {
                    declaration,
                    rows,
                    text,
                    redeclared: Vec::new(),
                    misread: Vec::new(),
                },
            );
        }
    }
    read
}

/// A row of a list as a rule beside the lists' own reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listed {
    /// Its line in the list, from one.
    pub(crate) line: usize,
    /// Its named columns but the reason, in their order.
    pub(crate) named: Vec<String>,
    /// The list's optional `[key:]` columns it has, as written, `key:
    /// value`, in order.
    pub(crate) keyed: Vec<String>,
    /// Whether it is a debt: its last day and the roadmap row that ends
    /// it, each of which C-LISTS-1 holds.
    pub(crate) debt: bool,
}

/// The rows of the list `text`, in their order, read as C-LISTS-1 reads
/// them: a row out of its list's declaration, or every row of a list
/// whose declaration does not read, is C-LISTS-1's finding and no row
/// here.
pub(crate) fn listed(text: &str) -> Vec<Listed> {
    declared(text, false).map_or_default(|declaration| {
        rows(text, &declaration)
            .0
            .into_iter()
            .map(|row| Listed {
                line: row.line,
                named: row.subject.split('\t').map(str::to_owned).collect(),
                debt: row.until.is_some() && row.ended_by.is_some(),
                keyed: row.keyed,
            })
            .collect()
    })
}

/// The value of the named column `name` in every row of the list `text`,
/// each with its line, read as C-LISTS-1 reads the list: `None` where its
/// declaration does not read or names no such column. What a rule that
/// takes a list's column for its grant reads (§7a rule 17's ledgers).
pub(crate) fn column(text: &str, name: &str) -> Option<Vec<(usize, String)>> {
    let declared_as = declared(text, false).ok()?;
    let index = declared_as
        .columns
        .iter()
        .filter_map(|column| match column {
            Column::Named(named) if named != declaration::WHY => Some(named),
            _ => None,
        })
        .position(|named| named == name)?;
    Some(
        rows(text, &declared_as)
            .0
            .into_iter()
            .filter_map(|row| {
                row.subject
                    .split('\t')
                    .nth(index)
                    .map(|value| (row.line, value.to_owned()))
            })
            .collect(),
    )
}

/// A finding of the rule `rule` at `line` of `path`.
fn finding(rule: &'static str, path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule,
        message,
    }
}

/// What a row is about, said on one line.
fn said(row: &Row) -> String {
    row.subject.replace('\t', " ")
}

/// Every place of the change's tree that breaks [`ROWS`].
fn held_rows(change: &Change) -> Vec<Finding> {
    let tree = &change.tree;
    let listed = lists(tree);
    if listed.is_empty() {
        return vec![finding(
            ROWS_ID,
            "ci/",
            0,
            "ci/ holds no list: the lists moved, or the tree is not the repository's".to_owned(),
        )];
    }
    let text = |path: &str| {
        tree.under(&[path])
            .find(|(found, _)| *found == path)
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
    };
    let records = Records {
        roadmap: text(ROADMAP).map(|text| roadmap(&text)),
        questions: text(QUESTIONS).map(|text| questions(&text)),
        today: change.today,
    };
    let mut findings = Vec::new();
    for (path, text) in listed {
        let open = open(path);
        let declaration = match declared(&text, open) {
            Ok(declaration) => declaration,
            Err(wrong) => {
                findings.extend(
                    wrong
                        .into_iter()
                        .map(|(line, why)| finding(ROWS_ID, path, line, why.to_string())),
                );
                continue;
            }
        };
        let (rows, wrong) = rows(&text, &declaration);
        findings.extend(
            wrong
                .into_iter()
                .map(|(line, why)| finding(ROWS_ID, path, line, why.to_string())),
        );
        let excepted = declaration.kind == Kind::Exceptions && !open;
        let marked = DEBT_REASONS
            .iter()
            .find(|(list, _)| *list == path)
            .map(|(_, word)| *word);
        for row in &rows {
            if let Some(word) = marked
                && row.why.starts_with(word)
                && !row.is_debt()
            {
                findings.push(finding(
                    ROWS_ID,
                    path,
                    row.line,
                    format!(
                        "says {} is a debt ({word}) and has no debt's columns: add until: \
                         <YYYY-MM-DD> and row: M<milestone>.<item> before its why",
                        said(row)
                    ),
                ));
            }
            findings.extend(
                records
                    .wrong(row, excepted, horizon(path))
                    .into_iter()
                    .map(|why| finding(ROWS_ID, path, row.line, why)),
            );
        }
    }
    findings
}

/// What a row's debt and grant are read against.
struct Records {
    /// The roadmap's rows, where the tree has the roadmap.
    roadmap: Option<BTreeMap<String, RoadmapRow>>,
    /// The owner's questions, where the tree has them.
    questions: Option<BTreeMap<String, Question>>,
    /// The day of the run.
    today: Day,
}

impl Records {
    /// What is wrong with `row`'s debt and grant, a row of an exception list
    /// where `excepted`, of a list whose debts end at most `horizon` days
    /// ahead.
    fn wrong(&self, row: &Row, excepted: bool, horizon: i64) -> Vec<String> {
        let mut wrong = Vec::new();
        let subject = said(row);
        match (&row.until, &row.ended_by, &row.granted) {
            (Some(_), None, _) => wrong.push(format!(
                "says until when {subject} stands, and not the roadmap row whose work ends it: add \
                 row: M<milestone>.<item> after until:"
            )),
            (None, Some(_), _) => wrong.push(format!(
                "names the row that ends {subject}, and not its last day: add until: \
                 <YYYY-MM-DD> before row:"
            )),
            (None, None, None) if excepted => wrong.push(format!(
                "admits a breach, {subject}, and is neither a debt -- until: <YYYY-MM-DD> and row: \
                 M<milestone>.<item> -- nor the owner's grant, granted: Q-<n>"
            )),
            _ => {}
        }
        if let Some(until) = &row.until {
            wrong.extend(self.day_wrong(&subject, until, horizon));
        }
        if let Some(ended_by) = &row.ended_by {
            wrong.extend(self.row_wrong(&subject, ended_by));
        }
        if let Some(grant) = &row.granted {
            wrong.extend(self.grant_wrong(grant));
        }
        wrong
    }

    /// What is wrong with the last day `until` of `subject`, which ends at
    /// most `days` ahead.
    fn day_wrong(&self, subject: &str, until: &str, days: i64) -> Option<String> {
        let horizon = self.today.plus(days);
        match Day::written(until) {
            None => Some(format!(
                "until: {until} is no day of the calendar, written YYYY-MM-DD"
            )),
            Some(day) if day < self.today => Some(format!(
                "{subject} expired on {until}: end the breach and take the row off -- a later day \
                 is the owner's to grant (granted: Q-<n>)"
            )),
            Some(day) if day > horizon => Some(format!(
                "{subject} stands until {until}, more than {days} days after {}: a debt of \
                 this list ends soon, set until: no later than {horizon}",
                self.today
            )),
            Some(_) => None,
        }
    }

    /// What is wrong with the row `ended_by` that ends `subject`.
    fn row_wrong(&self, subject: &str, ended_by: &str) -> Option<String> {
        if !is_row(ended_by) {
            return Some(format!(
                "row: {ended_by} is no roadmap row, written M<milestone>.<item>"
            ));
        }
        let Some(roadmap) = &self.roadmap else {
            return Some(format!(
                "{ROADMAP} is not there: the row {ended_by} that ends {subject} cannot be read"
            ));
        };
        match roadmap.get(ended_by) {
            None => Some(format!(
                "{subject} is ended by {ended_by}, which the roadmap does not hold: name the row \
                 whose work ends it"
            )),
            Some(RoadmapRow {
                closed:
                    Some(Closed {
                        mark: Mark::Dropped,
                        day,
                        ..
                    }),
                ..
            }) => Some(format!(
                "{subject} is ended by {ended_by}, which the roadmap dropped on {day}: no work of \
                 it is left to end the breach -- end it and take the row off, or tie it to the \
                 row that can, with the owner's grant"
            )),
            Some(RoadmapRow {
                closed: Some(Closed { mark, day, to }),
                ..
            }) => Some(format!(
                "{subject} is ended by {ended_by}, which the roadmap {}{} on {day}: tie it to the \
                 row its work went to, with the owner's grant",
                mark.verb(),
                to.as_deref().map_or_else(String::new, |to| {
                    let joined = if matches!(mark, Mark::Merged | Mark::Folded) {
                        "into"
                    } else {
                        "by"
                    };
                    format!(" {joined} {to}")
                })
            )),
            Some(RoadmapRow { done, .. }) => match done.parse::<u32>() {
                Err(_) => Some(format!(
                    "the roadmap's row {ended_by}, which ends {subject}, says no share done: \
                     {done}: give the row its Done column, a whole number of per cent"
                )),
                Ok(share) if share >= BUILT_SHARE => Some(format!(
                    "{subject} outlived {ended_by}, which ends it and is built ({share} %): end the \
                     breach and take the row off -- or, where {ended_by} cannot, tie it to the row \
                     that can, with the owner's grant"
                )),
                Ok(_) => None,
            },
        }
    }

    /// What is wrong with the grant `grant`.
    fn grant_wrong(&self, grant: &str) -> Option<String> {
        if !is_question(grant) {
            return Some(format!(
                "granted: {grant} is no question, written Q-<n>: the owner's grant is a settled \
                 question, which carries its date"
            ));
        }
        let Some(questions) = &self.questions else {
            return Some(format!(
                "{QUESTIONS} is not there: the grant {grant} cannot be read"
            ));
        };
        match questions.get(grant) {
            None => Some(format!(
                "cites the grant {grant}, which {QUESTIONS} does not hold"
            )),
            Some(question) if question.open => Some(format!(
                "cites {grant}, which is open: only a settled question is the owner's grant"
            )),
            Some(_) => None,
        }
    }
}

/// Whether `row` of a list of `kind` admits a breach: a debt, or any row
/// of an exception list the rules hold.
fn is_breach(kind: Kind, held: bool, row: &Row) -> bool {
    row.is_debt() || (kind == Kind::Exceptions && held)
}

/// The crate a path counts to: `crates/<name>`, or its first part.
fn crate_of(path: &str) -> String {
    match path.strip_prefix("crates/") {
        Some(rest) => format!("crates/{}", rest.split('/').next().unwrap_or_default()),
        None => path.split('/').next().unwrap_or_default().to_owned(),
    }
}

/// Every place of the change that breaks [`BASE`]. A base that declares no
/// list at all -- `develop` before the rule came in -- has nothing to
/// compare with.
fn held_against_base(change: &Change) -> Vec<Finding> {
    let base = read_lists(&change.base);
    if base.is_empty() {
        return Vec::new();
    }
    // The owner's questions as the base has them: a question the change
    // itself writes and settles grants nothing (§15, only the owner grants).
    let questions = change
        .base
        .under(&[QUESTIONS])
        .find(|(path, _)| *path == QUESTIONS)
        .map_or_else(BTreeMap::new, |(_, bytes)| {
            questions(&String::from_utf8_lossy(bytes))
        });
    let now = by_the_base(read_lists(&change.tree), &base);
    let mut findings = Vec::new();
    let mut granted: BTreeMap<&str, BTreeMap<usize, u64>> = BTreeMap::new();
    for (path, read) in &now {
        let before = base.get(path);
        let grants = Grants::of(path, before, &questions);
        let mut found = against_base(path, read, before, &grants);
        found.sort();
        findings.extend(found);
        granted.insert(path, granted_rises(read, before, &grants));
    }
    findings.extend(figures_risen(&base, &now, &granted));
    findings
}

/// The change's lists `now`, each read by its base's declaration, from
/// `base`, where the change declares no longer what the base declares
/// ([`dropped`]):
/// what a list may do is judged by the base's declaration, never by the
/// change's alone, so that a figure redeclared as a name still counts to
/// its crate's sum. A list the base has not, or whose figures the change
/// keeps, stands as the change reads it.
fn by_the_base(
    now: BTreeMap<String, Read>,
    base: &BTreeMap<String, Read>,
) -> BTreeMap<String, Read> {
    now.into_iter()
        .map(|(path, read)| {
            let redeclared = base.get(&path).map_or_else(Vec::new, |before| {
                dropped(&before.declaration, &read.declaration)
            });
            let read = match base.get(&path) {
                Some(before) if !redeclared.is_empty() => {
                    let (rows, misread) = read_by(&read, &before.declaration);
                    Read {
                        rows,
                        redeclared,
                        misread,
                        ..read
                    }
                }
                _ => read,
            };
            (path, read)
        })
        .collect()
}

/// The rows of `read` by `declaration`, each line that is no row by it
/// read by the list's own, so that no row of the change leaves the
/// comparison with its base; and those lines.
fn read_by(read: &Read, declaration: &Declaration) -> (Vec<Row>, Vec<usize>) {
    let (by_the_base, misread) = rows(&read.text, declaration);
    let lines: BTreeSet<usize> = by_the_base.iter().map(|row| row.line).collect();
    let mut every: Vec<Row> = read
        .rows
        .iter()
        .filter(|row| !lines.contains(&row.line))
        .cloned()
        .chain(by_the_base)
        .collect();
    every.sort_by_key(|row| row.line);
    (every, misread.into_iter().map(|(line, _)| line).collect())
}

/// What of the base's declaration `before` the change's, `now`, declares
/// no longer, each said as written: a figure `#<unit>`, a keyed column
/// `[<key>:]` or the `# whole:` line -- each a way the base's rules hold the
/// list's rows, which the change cannot switch off by declaring otherwise.
fn dropped(before: &Declaration, now: &Declaration) -> Vec<String> {
    let mut dropped: Vec<String> = before
        .columns
        .iter()
        .filter_map(|column| {
            let said = match column {
                Column::Figure(unit) => format!("the figure `#{unit}`"),
                Column::Keyed(key) => format!("the column `[{key}:]`"),
                // A named column renamed changes no rule's hold on the rows.
                Column::Named(_) => return None,
            };
            (!now.columns.contains(column)).then_some(said)
        })
        .collect();
    if let Some(unit) = &before.whole
        && now.whole.as_ref() != Some(unit)
    {
        dropped.push(format!("`# whole: #{unit}`"));
    }
    dropped
}

/// What each row of `read` the owner granted in the change may raise its
/// figure by, by its line: its rise over the base's row of its subject in
/// the same list, `before`, or its whole figure where the row is new.
fn granted_rises(read: &Read, before: Option<&Read>, grants: &Grants) -> BTreeMap<usize, u64> {
    read.rows
        .iter()
        .filter(|row| grants.given(row))
        .filter_map(|row| {
            let (_, figure) = row.figure.as_ref()?;
            let was = before
                .and_then(|before| before.rows.iter().find(|was| was.subject == row.subject))
                .and_then(|was| was.figure.as_ref())
                .map_or(0, |(_, figure)| *figure);
            Some((row.line, figure.saturating_sub(was)))
        })
        .collect()
}

/// What counts as the owner's grant for a row added or widened in a list:
/// a settled question that names the list by its path, `ci/<name>.tsv`,
/// and that the base's list cites on no row -- a grant given for what it
/// comes with.
struct Grants<'a> {
    /// The list's path, which the question names.
    name: &'a str,
    /// The grants the base's list cites.
    cited: BTreeSet<&'a str>,
    /// The owner's questions as the base has them.
    questions: &'a BTreeMap<String, Question>,
}

impl<'a> Grants<'a> {
    /// The grants of the list at `path`, whose base is `before`.
    fn of(
        path: &'a str,
        before: Option<&'a Read>,
        questions: &'a BTreeMap<String, Question>,
    ) -> Self {
        Grants {
            name: path,
            cited: before.map_or_else(BTreeSet::new, |before| {
                before
                    .rows
                    .iter()
                    .filter_map(|row| row.granted.as_deref())
                    .collect()
            }),
            questions,
        }
    }

    /// Whether `row` cites a grant given for this change.
    ///
    /// A grant is given once, for what it comes with -- but one: the
    /// owner's standing grant of the quarantine, [`quarantine::GRANT`],
    /// cited on a row of [`quarantine::LIST`] alone, is given for every row
    /// of it, cited on the base's rows or not (the follow-ups of 2026-12-22
    /// 23:24; archreview-r20, item 1), provided it is settled on the base
    /// and names the list, as any grant. What it grants is held by
    /// C-QUARANTINE-1 over the same rows in the same run: each row's proof,
    /// owner, debt of at most seven days, and its entry in the ledger, never
    /// a second for the same cause.
    fn given(&self, row: &Row) -> bool {
        self.given_as(row, true)
    }

    /// Whether `row` cites a grant given for this change, the quarantine's
    /// standing grant counted where `standing`: it admits a row added to
    /// its list, never one widened -- a last day moved later is the owner's
    /// own grant, as in every list.
    fn given_as(&self, row: &Row, standing: bool) -> bool {
        row.granted.as_deref().is_some_and(|grant| {
            (!self.cited.contains(grant)
                || (standing && self.name == quarantine::LIST && grant == quarantine::GRANT))
                && self
                    .questions
                    .get(grant)
                    .is_some_and(|question| !question.open && question.text.contains(self.name))
        })
    }
}

/// The findings of the list `read` at `path` against its base, `before`.
///
/// Rows are matched by subject, each base row to one row of the change. A
/// row of the change that matches none is new: in a list the base has, it
/// is a breach more, unless it takes the place of a base row gone with
/// every other column the same -- a subject renamed, its debt, grant,
/// reason and keyed columns kept -- or the owner granted it. A list the
/// base held as exceptions that declares itself data stands only by a grant
/// on one of its rows. A list the base has not is new as a whole (decision 0279
/// §6: a new check lists its breaches as debts), and only a grant in it is
/// asked for.
fn against_base(path: &str, read: &Read, before: Option<&Read>, grants: &Grants) -> Vec<Finding> {
    let held = !open(path);
    let breach = |row: &Row| is_breach(read.declaration.kind, held, row);
    let mut findings = Vec::new();
    let Some(before) = before else {
        return read
            .rows
            .iter()
            .filter(|row| row.granted.is_some() && !row.is_debt() && !grants.given(row))
            .map(|row| {
                finding(
                    BASE_ID,
                    path,
                    row.line,
                    ungranted(row, grants.name, "stands in a list the base has not"),
                )
            })
            .collect();
    };
    let was_breach = |row: &Row| is_breach(before.declaration.kind, held, row);
    if held
        && before.declaration.kind == Kind::Exceptions
        && read.declaration.kind == Kind::Data
        && !read.rows.iter().any(|row| grants.given(row))
    {
        findings.push(finding(
            BASE_ID,
            path,
            0,
            format!(
                "declares itself data, which the base held as exceptions: a list of breaches no \
                 longer held is the owner's to grant -- cite granted: Q-<n> on a row, a settled \
                 question that names {path} and that the list cites nowhere else"
            ),
        ));
    }
    findings.extend(redeclared(path, read, grants));
    // Whole by the base's declaration as well as the change's: a `# whole:`
    // dropped together with its keyed column switches no check off.
    let whole = before.declaration.whole.is_some() || read.declaration.whole.is_some();
    let mut found =
        |row: &Row, message: String| findings.push(finding(BASE_ID, path, row.line, message));
    let mut unmatched: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
    for row in &before.rows {
        unmatched.entry(row.subject.as_str()).or_default().push(row);
    }
    let mut added = Vec::new();
    for row in &read.rows {
        let was = unmatched
            .get_mut(row.subject.as_str())
            .and_then(|rows| (!rows.is_empty()).then(|| rows.remove(0)));
        match was {
            Some(was) => {
                if let Some(message) = widened(row, was, (breach(row), was_breach(was)), whole)
                    && !grants.given_as(row, false)
                {
                    found(row, message);
                }
            }
            None if breach(row) => added.push(row),
            None => {}
        }
    }
    let mut gone: Vec<&Row> = unmatched
        .into_values()
        .flatten()
        .filter(|row| was_breach(row))
        .collect();
    for row in added {
        // A subject renamed: the gone row's every column but its subject
        // kept -- its debt, its grant, its reason and its keyed columns.
        let debt = |gone: &&Row| {
            (
                &gone.until,
                &gone.ended_by,
                &gone.granted,
                &gone.why,
                &gone.keyed,
            ) == (
                &row.until,
                &row.ended_by,
                &row.granted,
                &row.why,
                &row.keyed,
            )
        };
        if let Some(at) = gone.iter().position(debt) {
            gone.remove(at);
        } else if !grants.given(row) {
            found(
                row,
                ungranted(row, grants.name, "is a breach the base's list had not"),
            );
        }
    }
    findings
}

/// The findings of the list `read` at `path` where it declares no longer
/// what its base declares ([`dropped`]): unless a row cites the owner's
/// grant for it in `grants` -- a column is renamed or dropped openly, by a
/// grant -- and, grant or none, each row the base's declaration cannot
/// read, so that a grant for a declaration carries no row past the base.
fn redeclared(path: &str, read: &Read, grants: &Grants) -> Vec<Finding> {
    let redeclared = &read.redeclared;
    let mut findings: Vec<Finding> = read
        .misread
        .iter()
        .map(|line| {
            finding(
                BASE_ID,
                path,
                *line,
                format!(
                    "is no row by the base's declaration, which the change declares no longer ({}): \
                     change the declaration alone, its rows as they read, and the rows after it",
                    redeclared.join(", ")
                ),
            )
        })
        .collect();
    if !redeclared.is_empty() && !read.rows.iter().any(|row| grants.given(row)) {
        findings.push(finding(
            BASE_ID,
            path,
            0,
            format!(
                "declares no longer {}, which the base declares: the base's declaration holds the \
                 list's rows, and a column renamed or dropped is the owner's to grant -- write the \
                 new declaration with granted: Q-<n> on a row, a settled question that names \
                 {path} and that the list cites nowhere else",
                redeclared.join(", ")
            ),
        ));
    }
    findings
}

/// What a row added without the owner's grant is told.
fn ungranted(row: &Row, name: &str, what: &str) -> String {
    format!(
        "{} {what}: end a breach instead, or cite the owner's grant beside it, granted: Q-<n>, a \
         settled question that names {name} and that the list cites nowhere else",
        said(row)
    )
}

/// How `row` widens `was`, the base's row of its subject, where it does: a
/// later last day, a last day dropped, the debt tied to another roadmap
/// row -- which may end later, and whose order the rule cannot know -- a
/// keyed column changed in a list
/// whose rows except a `whole` -- `lines: 3-9` dropped excepts the file --
/// or a breach made data; `breaches` says whether each is a breach.
fn widened(row: &Row, was: &Row, breaches: (bool, bool), whole: bool) -> Option<String> {
    let (breach, was_breach) = breaches;
    let subject = said(row);
    let grant = "the owner's to grant, granted: Q-<n>, a settled question that names the list and \
                 that it cites nowhere else";
    match (
        was.until.as_deref().and_then(Day::written),
        row.until.as_deref().and_then(Day::written),
    ) {
        (Some(earlier), Some(later)) if later > earlier => {
            return Some(format!(
                "moves the last day of {subject} from {earlier} to {later} against the base: a \
                 later day is {grant}"
            ));
        }
        (Some(earlier), None) if row.until.is_none() => {
            return Some(format!(
                "drops the last day of {subject}, {earlier} on the base: a breach without end is \
                 {grant}"
            ));
        }
        _ => {}
    }
    if let Some(earlier) = &was.ended_by
        && row.ended_by.as_ref() != Some(earlier)
    {
        return Some(format!(
            "ties {subject} to {} where the base ends it by {earlier}: another row to end it, \
             perhaps a later one, is {grant}",
            row.ended_by.as_deref().unwrap_or("no row")
        ));
    }
    if whole && row.keyed != was.keyed {
        return Some(format!(
            "changes what {subject} excepts from `{}` on the base to `{}`: a row without its keyed \
             column excepts the whole, and a wider exception is {grant}",
            was.keyed.join(" "),
            row.keyed.join(" ")
        ));
    }
    (was_breach && !breach).then(|| {
        format!(
            "makes {subject} data, which the base's list held as a breach: end the breach and take \
             the row off, or it is {grant}"
        )
    })
}

/// What a crate's figure of one unit sums to, over every list that counts
/// that unit.
#[derive(Default)]
struct Sum<'a> {
    /// On the change's tree.
    head: u64,
    /// On the base's.
    base: u64,
    /// What the rows of the crate the owner granted in this change raised
    /// it by.
    granted: u64,
    /// The first row of the crate on the change's tree: its list and line.
    first: Option<(&'a str, usize)>,
}

/// The findings of every crate whose figure rose against the base by more
/// than its rows granted in the change raised it (`granted`, each row's
/// rise by its line, by list). A subject a base's list excepted whole in a unit (`# whole:`)
/// and now counted in it is narrowed, not risen: it counts to neither sum.
fn figures_risen(
    base: &BTreeMap<String, Read>,
    now: &BTreeMap<String, Read>,
    granted: &BTreeMap<&str, BTreeMap<usize, u64>>,
) -> Vec<Finding> {
    let mut whole: BTreeSet<(&str, &str)> = BTreeSet::new();
    for (path, read) in base {
        if let Some(unit) = &read.declaration.whole {
            let held = !open(path);
            for row in &read.rows {
                if row.keyed.is_empty() && is_breach(read.declaration.kind, held, row) {
                    whole.insert((unit.as_str(), row.first.as_str()));
                }
            }
        }
    }
    let mut sums: BTreeMap<(String, String), Sum> = BTreeMap::new();
    for (path, read) in now {
        for row in &read.rows {
            let Some((unit, figure)) = &row.figure else {
                continue;
            };
            if whole.contains(&(unit.as_str(), row.first.as_str())) {
                continue;
            }
            let sum = sums
                .entry((unit.clone(), crate_of(&row.first)))
                .or_default();
            sum.head = sum.head.saturating_add(*figure);
            sum.first.get_or_insert((path.as_str(), row.line));
            if let Some(rise) = granted
                .get(path.as_str())
                .and_then(|rises| rises.get(&row.line))
            {
                sum.granted = sum.granted.saturating_add(*rise);
            }
        }
    }
    for read in base.values() {
        for row in &read.rows {
            if let Some((unit, figure)) = &row.figure {
                let sum = sums
                    .entry((unit.clone(), crate_of(&row.first)))
                    .or_default();
                sum.base = sum.base.saturating_add(*figure);
            }
        }
    }
    sums.iter()
        .filter(|(_, sum)| sum.head > sum.base.saturating_add(sum.granted))
        .filter_map(|((unit, krate), sum)| {
            let (path, line) = sum.first?;
            Some(finding(
                BASE_ID,
                path,
                line,
                format!(
                    "raises the {unit} of {krate} from {} to {} against the base, summed over \
                     every list that counts them, {} of them granted: lower them, or cite the \
                     owner's grant on the rows that raise them, granted: Q-<n>, a settled question \
                     that names their list and that it cites nowhere else",
                    sum.base, sum.head, sum.granted
                ),
            ))
        })
        .collect()
}

/// The columns of `row`, a line of a list, but the rule's own -- a debt's
/// `until:` and `row:`, a grant's `granted:` -- which C-LISTS-1 holds: what
/// a rule that reads the list's declared columns reads of it.
pub(crate) fn declared_columns(row: &str) -> Vec<&str> {
    row.split('\t')
        .filter(|column| {
            !declaration::DEBT_KEYS.iter().any(|key| {
                column
                    .strip_prefix(key)
                    .is_some_and(|rest| rest.starts_with(": "))
            })
        })
        .collect()
}

/// Every debt of `tree` whose last day is within [`NOTICE_DAYS`] of
/// `today`, said a line each: what the driver says before the day comes.
#[must_use]
pub fn ending(tree: &Tree, today: Day) -> Vec<String> {
    let notice = today.plus(NOTICE_DAYS);
    let mut said_rows = Vec::new();
    for (path, read) in read_lists(tree) {
        for row in &read.rows {
            let Some(until) = row.until.as_deref().and_then(Day::written) else {
                continue;
            };
            if until >= today && until <= notice {
                said_rows.push(format!(
                    "{path}:{}: {} ends on {until}: its row {} is to end it before",
                    row.line,
                    said(row),
                    row.ended_by.as_deref().unwrap_or("?")
                ));
            }
        }
    }
    said_rows
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{BASE, ROWS, crate_of, ending};
    use crate::{Change, Day, Pair, Tree};

    /// An exception list of figures, one row a debt for each of `rows`: its
    /// name's number, its crate's, its figure, and whether the owner granted
    /// it.
    fn figures(rows: impl IntoIterator<Item = (usize, u8, u64, bool)>) -> String {
        let header = "# kind: exceptions\n# columns:\tpath\t#lines\twhy\n".to_owned();
        rows.into_iter()
            .fold(header, |text, (name, krate, figure, granted)| {
                let grant = if granted { "\tgranted: Q-1" } else { "" };
                text + &format!(
                    "crates/c{krate}/src/x{name}.rs\t{figure}\tuntil: 2027-01-31\trow: M0.8{grant}\twhy\n"
                )
            })
    }

    /// The findings of [`BASE`] over the list `base` and the list `now`.
    fn against(base: &str, now: &str) -> Vec<String> {
        let tree = |text: &str| {
            let mut tree = Tree::new();
            tree.insert("ci/a.tsv", text);
            tree
        };
        let change = Change {
            base: tree(base),
            tree: tree(now),
            today: Day::written("2026-12-22").expect("a day"),
        };
        (BASE.check)(&change)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property (metamorphic, over the comparison of C-LISTS-2): a list
        /// equal to its base breaks nothing; one shrunk from it -- rows
        /// taken off, figures lowered -- breaks nothing; one whose rows are
        /// renamed, each debt kept, breaks nothing; one breach more,
        /// ungranted, always does.
        /// Verifies: C-LISTS-2
        #[test]
        fn a_list_only_falls_against_its_base(
            rows in proptest::collection::vec((0_u8..4, 0_u64..6, any::<bool>()), 0..8),
            kept in proptest::collection::vec(any::<bool>(), 8),
            lowered in proptest::collection::vec(0_u64..3, 8),
        ) {
            let numbered = || {
                rows.iter()
                    .enumerate()
                    .map(|(name, (krate, figure, granted))| (name, *krate, *figure, *granted))
            };
            let base = figures(numbered());
            prop_assert_eq!(against(&base, &base), Vec::<String>::new());
            let shrunk = figures(
                numbered()
                    .filter(|(name, ..)| kept[*name])
                    .map(|(name, krate, figure, granted)| {
                        (name, krate, figure.saturating_sub(lowered[name]), granted)
                    }),
            );
            prop_assert_eq!(against(&base, &shrunk), Vec::<String>::new());
            let renamed = figures(numbered()).replace("/src/x", "/src/renamed");
            prop_assert_eq!(against(&base, &renamed), Vec::<String>::new());
            let grown = format!(
                "{base}crates/new/src/x.rs\t0\tuntil: 2027-01-31\trow: M0.8\twhy\n"
            );
            let found = against(&base, &grown);
            prop_assert!(
                found.iter().any(|finding| {
                    finding.contains("crates/new/src/x.rs is a breach the base's list had not")
                }),
                "{:?}",
                found
            );
        }

        /// Property: any text as a list is read, every finding of either
        /// rule in that list or `ci/`, never a panic.
        /// Verifies: C-LISTS-1, C-LISTS-2
        #[test]
        fn any_list_is_read_without_a_panic(base in ".{0,300}", now in ".{0,300}") {
            let tree = |text: &str| {
                let mut tree = Tree::new();
                tree.insert("ci/a.tsv", text);
                tree
            };
            let change = Change {
                base: tree(&base),
                tree: tree(&now),
                today: Day::from_unix_days(20_809),
            };
            for finding in crate::check_change(crate::CHANGE_RULES, &change) {
                prop_assert_eq!(finding.path, "ci/a.tsv");
            }
        }
    }

    fn change(pair: &Pair) -> Change {
        pair.change().expect("a day")
    }

    /// Partition: a path of a crate counts to the crate, any other to its
    /// first part.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_figure_counts_to_its_crate() {
        assert_eq!(crate_of("crates/atomos-a/src/x.rs"), "crates/atomos-a");
        assert_eq!(crate_of("crates/atomos-a"), "crates/atomos-a");
        assert_eq!(crate_of("fuzz/targets/x.rs"), "fuzz");
        assert_eq!(crate_of("x"), "x");
    }

    /// The rules' messages say what to do, whole: the oracle is CONTRIBUTING
    /// §10's account of each failure and its remedy, read on one breaker of
    /// each rule.
    /// Verifies: C-LISTS-1, C-LISTS-2
    #[test]
    fn a_finding_says_what_is_wrong_and_what_to_do() {
        let found = |rule: &crate::ChangeRule, name: &str| {
            let pair = rule
                .breakers
                .iter()
                .find(|pair| pair.name == name)
                .unwrap_or_else(|| panic!("no breaker '{name}'"));
            (rule.check)(&change(pair))
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            found(&ROWS, "a debt whose day has passed"),
            [
                "ci/a.tsv:3:0: a.rs expired on 2026-12-21: end the breach and take the row off -- a \
              later day is the owner's to grant (granted: Q-<n>) (C-LISTS-1, \u{a7}10)"
            ]
        );
        assert_eq!(
            found(&BASE, "a crate's lines risen in a list of their own"),
            [
                "ci/a.tsv:3:0: raises the lines of crates/a from 1 to 2 against the base, summed \
              over every list that counts them, 0 of them granted: lower them, or cite the owner's \
              grant on the rows that raise them, granted: Q-<n>, a settled question that names \
              their list and that it cites nowhere else (C-LISTS-2, \u{a7}10)"
            ]
        );
    }

    /// Boundary: a debt is said from fourteen days before its last day to
    /// that day, and no other row is.
    /// Verifies: C-LISTS-1
    #[test]
    fn a_debt_is_said_in_its_last_fourteen_days() {
        let mut tree = Tree::new();
        tree.insert(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\n\
             a.rs\tuntil: 2027-01-05\trow: M0.8\twhy\n\
             b.rs\tuntil: 2027-01-06\trow: M0.8\twhy\n\
             c.rs\tuntil: 2026-12-21\trow: M0.8\twhy\n\
             d.rs\tgranted: Q-1\twhy\n",
        );
        tree.insert("ci/coverage-gaps.tsv", "a\tb\tc\td\n");
        let today = Day::written("2026-12-22").expect("a day");
        assert_eq!(
            ending(&tree, today),
            ["ci/a.tsv:3: a.rs ends on 2027-01-05: its row M0.8 is to end it before"]
        );
        assert_eq!(ending(&Tree::new(), today), Vec::<String>::new());
    }

    /// A register's row as its crate writes it into its list: its subject's
    /// number, its last day in days from the run's, the roadmap row that
    /// ends it ([`REGISTER_ROWS`]) and the question it cites, if any
    /// ([`REGISTER_GRANTS`]).
    type Entry = (u8, i64, usize, usize);

    /// The roadmap rows a register's row may name: open, open at the last
    /// share short of built, built, dropped, merged into the first,
    /// superseded by it.
    const REGISTER_ROWS: [&str; 6] = ["M0.1", "M0.2", "M0.3", "M0.4", "M0.5", "M0.6"];

    /// What a register's row may cite: nothing, the settled question that
    /// names its list, a settled one that names another list, an open one
    /// that names it.
    const REGISTER_GRANTS: [Option<&str>; 4] = [None, Some("Q-1"), Some("Q-2"), Some("Q-3")];

    /// The list a register writes, `ci/cryptography-planned.tsv`'s form:
    /// the generator's mark and declaration, then a row for each entry, its
    /// reason its subject's own so that no row takes another's place.
    fn register(entries: &[Entry], today: Day) -> String {
        entries.iter().fold(
            "# @generated\n# kind: exceptions\n# columns:\tpurpose\twhy\n".to_owned(),
            |text, (subject, days, row, grant)| {
                let grant = REGISTER_GRANTS[*grant]
                    .map_or_else(String::new, |grant| format!("\tgranted: {grant}"));
                text + &format!(
                    "P{subject}\tuntil: {}\trow: {}{grant}\twhy of P{subject}\n",
                    today.plus(*days),
                    REGISTER_ROWS[*row]
                )
            },
        )
    }

    /// The specification of C-LISTS-1 and C-LISTS-2 over a register's
    /// list, written from CONTRIBUTING §10 and not from the rules: the
    /// indices of `now`'s entries that fail against `base`'s. One fails
    /// that ends before the run's day or more than 92 days after it, whose
    /// row is built or closed, or that cites an open question; and,
    /// unless it cites the question that names its list, settled on the
    /// base (`settled`) and that the base's list cites nowhere, one whose
    /// subject the base has not, or whose last day is later or row another
    /// than the base's.
    fn failing(base: &[Entry], now: &[Entry], settled: bool) -> BTreeSet<usize> {
        let cited: BTreeSet<usize> = base.iter().map(|entry| entry.3).collect();
        now.iter()
            .enumerate()
            .filter(|(_, (subject, days, row, grant))| {
                let granted = *grant == 1 && settled && !cited.contains(&1);
                let own = !(0..=92).contains(days) || *row >= 2 || *grant == 3;
                let widened = match base.iter().find(|entry| entry.0 == *subject) {
                    None => true,
                    Some((_, was_days, was_row, _)) => days > was_days || row != was_row,
                };
                own || (widened && !granted)
            })
            .map(|(index, _)| index)
            .collect()
    }

    /// Entries with distinct subjects, as a register's are.
    fn entries() -> impl Strategy<Value = Vec<Entry>> {
        proptest::collection::vec((0_u8..8, -3_i64..96, 0_usize..6, 0_usize..4), 0..6).prop_map(
            |mut entries| {
                let mut seen = BTreeSet::new();
                entries.retain(|entry| seen.insert(entry.0));
                entries
            },
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property (model-based, over the registers' lists): for a
        /// register's list on the base and in the change -- rows kept,
        /// taken off, added, dated earlier or later, tied to another row,
        /// granted or not, by a question settled on the base or only by the
        /// change -- the rows the lists' rules find are exactly the rows the
        /// specification says fail ([`failing`]).
        /// Verifies: C-LISTS-1, C-LISTS-2
        #[test]
        fn a_register_s_list_fails_where_the_specification_says(
            base in entries(),
            now in entries(),
            settled in any::<bool>(),
        ) {
            let today = Day::written("2026-12-22").expect("a day");
            let tree = |entries: &[Entry], settled: bool| {
                let mut tree = Tree::new();
                tree.insert("ci/cryptography-planned.tsv", register(entries, today).as_bytes());
                tree.insert(
                    "docs/planning/roadmap.md",
                    "| ID | Item | Days | Done | Source |\n|---|---|---|---|---|\n\
                     | M0.1 | open | 1 | 0 | x |\n| M0.2 | open | 1 | 89 | x |\n\
                     | M0.3 | built | 1 | 90 | x |\n\
                     | M0.4 | **Dropped 2026-12-20** (owner): gone | 0 | 0 | x |\n\
                     | M0.5 | **Merged 2026-12-21** into M0.1: one block | 0 | 0 | x |\n\
                     | M0.6 | **Superseded 2026-12-21** by M0.1 (owner) | 0 | 0 | x |\n"
                        .as_bytes(),
                );
                let first = if settled { "granted" } else { "**Open -- asked**" };
                tree.insert(
                    "docs/QUESTIONS.md",
                    format!(
                        "| ID | Answer |\n|---|---|\n\
                         | Q-1 | {first} for `ci/cryptography-planned.tsv` |\n\
                         | Q-2 | granted for `ci/a.tsv` |\n\
                         | Q-3 | **Open -- for `ci/cryptography-planned.tsv`** |\n"
                    )
                    .as_bytes(),
                );
                tree
            };
            let change = Change { base: tree(&base, settled), tree: tree(&now, true), today };
            let found: BTreeSet<usize> = (ROWS.check)(&change)
                .into_iter()
                .chain((BASE.check)(&change))
                .map(|finding| {
                    prop_assert_eq!(&finding.path, "ci/cryptography-planned.tsv");
                    prop_assert!(finding.line >= 4, "{}", finding);
                    Ok(finding.line - 4)
                })
                .collect::<Result<_, _>>()?;
            prop_assert_eq!(found, failing(&base, &now, settled));
        }
    }
}
