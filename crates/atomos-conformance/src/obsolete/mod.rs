// SPDX-License-Identifier: Apache-2.0

//! The tests of what is on its way out (CONTRIBUTING §9, "Nothing is
//! worked on that is on its way out"; the owner, D-20261224-0210):
//! `ci/obsolete.tsv`, the one place where a test of
//! something the owner's decision takes away is left out of the stages,
//! by that decision and for days, until the roadmap row that removes it
//! lands.
//!
//! A row is a debt of the lists' grammar (C-LISTS-1, decision 0279 §5):
//! its kind -- `test`, `program` or `claim` -- its exact name, the owner's
//! decision that takes the thing away, then its last day (`until:`), the
//! roadmap row whose work removes it (`row:`) and why. No row cites a grant
//! of its own: the owner's rule grants each row that meets it (Q-657,
//! D-20261224-1413-4), so the decision a row names stands for the grant,
//! and C-LISTS-2 takes a row it gains as granted by that decision. One
//! reader, [`read`], types it: a name is one test, one program or one
//! claim, never a pattern.
//!
//! [`judged`] says what the rule refuses of each row, by facts the driver
//! gathers ([`Facts`]): a day passed, or more than [`HORIZON_DAYS`] after
//! the row's first commit; a name that is no test of the tree, one the
//! base has not -- the new path's own tests are never left out -- or one
//! whose name, as libtest's `--skip` reads it, would leave out another
//! test as well; a decision no record of the base holds; a roadmap row the
//! base has not or shows built; and a test whose class forbids it
//! ([`class`]): security and safety, every critical requirement, and a
//! class not known; and a test the quarantine's ledger holds, since a flaky
//! test is a defect, never obsolete (Q-643). A claim carries no class of its own yet, so no claim
//! is left out. [`left`] is what a run leaves out: the tests of every row
//! the rule admits whose day has not passed, each by its full name.

pub mod class;
pub mod inventory;

use std::collections::{BTreeMap, BTreeSet};

use atomos_tsv::declaration::{Column, Kind as ListKind, declared};
use atomos_tsv::list::rows;

use self::class::{Requirement, Unclassed, Withheld, admitted};
use self::inventory::{Inventory, Test};
use crate::lists::debt::Debt;
use crate::lists::identity::{Target, TestIdentity, program};
use crate::lists::questions::{is_question, questions};
use crate::{Day, Tree};

/// The list.
pub const LIST: &str = "ci/obsolete.tsv";

/// How many days after its first commit a row's last day may be, at most.
pub const HORIZON_DAYS: i64 = 14;

/// The share of a roadmap row from which it counts as built (C-LISTS-1's).
const BUILT_SHARE: u32 = 90;

/// The columns the list declares, in order.
const COLUMNS: [&str; 4] = ["kind", "name", "decision", "why"];

/// The records the owner's decisions are registered in, as the base holds
/// them: the decisions, the questions and the decisions' list. A
/// registered decision counts by its own entry there -- a table's row whose
/// first cell is its id -- never by a mention.
const RECORDS: &[&str] = &[
    "docs/decisions/",
    crate::lists::QUESTIONS,
    "docs/planning/decided.md",
];

/// The places the rule reads, in the base and in the tree.
pub const PLACES: &[&str] = &[
    LIST,
    crate::quarantine::LEDGER,
    "crates/",
    "docs/decisions/",
    crate::lists::QUESTIONS,
    "docs/planning/",
    class::SPECIFICATION,
];

/// What a row leaves out.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Subject {
    /// One test of a program: `<crate>/<kind>/<target>/<full name>`.
    Test(TestIdentity),
    /// Every test of a program: `<crate>/<kind>/<target>`.
    Program {
        /// Its crate.
        crate_name: String,
        /// Its target.
        target: Target,
    },
    /// A claim on a running machine: `<area>:<facet>`.
    Claim(String),
}

impl Subject {
    /// The word of the row's kind.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Test(_) => "test",
            Self::Program { .. } => "program",
            Self::Claim(_) => "claim",
        }
    }

    /// The subject a row of the kind `kind` names `name`: one test, one
    /// program or one claim, each in its exact form.
    #[must_use]
    pub fn of(kind: &str, name: &str) -> Option<Self> {
        match kind {
            "test" => TestIdentity::of(name).map(Self::Test),
            "program" => {
                let mut parts = name.splitn(4, '/');
                let (crate_name, target) = program(&mut parts)?;
                parts
                    .next()
                    .is_none()
                    .then_some(Self::Program { crate_name, target })
            }
            "claim" => {
                let (area, facet) = name.split_once(':')?;
                let area_read = area.starts_with(|first: char| first.is_ascii_lowercase())
                    && area.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    });
                let facet_read = !facet.is_empty()
                    && facet
                        .chars()
                        .all(|character| character.is_ascii_graphic() && character != '*');
                (area_read && facet_read).then(|| Self::Claim(name.to_owned()))
            }
            _ => None,
        }
    }
}

impl std::fmt::Display for Subject {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Test(identity) => identity.fmt(formatter),
            Self::Program { crate_name, target } => write!(formatter, "{crate_name}/{target}"),
            Self::Claim(id) => formatter.write_str(id),
        }
    }
}

/// The owner's decision that takes a thing away.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Decision {
    /// A question of `docs/QUESTIONS.md`, settled: `Q-<n>`.
    Question(String),
    /// A decision the coordinator registered from the owner's words,
    /// `D-<YYYYMMDD>-<HHMM>` and its count that minute where it has one.
    Registered(String),
}

impl Decision {
    /// The decision `text` names.
    #[must_use]
    pub fn of(text: &str) -> Option<Self> {
        if is_question(text) {
            return Some(Self::Question(text.to_owned()));
        }
        registered(text).then(|| Self::Registered(text.to_owned()))
    }

    /// Its id.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Question(id) | Self::Registered(id) => id,
        }
    }
}

/// Whether `text` is a registered decision's id, whole.
fn registered(text: &str) -> bool {
    let digits = |part: &str, count: usize| {
        part.len() == count && part.bytes().all(|byte| byte.is_ascii_digit())
    };
    let Some(rest) = text.strip_prefix("D-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    match parts.as_slice() {
        [day, minute] => digits(day, 8) && digits(minute, 4),
        [day, minute, count] => {
            digits(day, 8)
                && digits(minute, 4)
                && !count.is_empty()
                && !count.starts_with('0')
                && count.bytes().all(|byte| byte.is_ascii_digit())
        }
        _ => false,
    }
}

/// A row of the list, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its line, from one.
    pub line: usize,
    /// What it leaves out.
    pub subject: Subject,
    /// The owner's decision that takes it away.
    pub decision: Decision,
    /// Its debt: its last day, the roadmap row whose work removes it, and
    /// the owner's grant of it.
    pub debt: Debt,
    /// Why.
    pub why: String,
}

atomos_error::error! {
    /// Why a list or a row of it does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unread {
        /// The header is not the list's.
        #[error(
            "declares otherwise than the list: its header is `# kind: exceptions` and `# columns:` \
             kind, name, decision and why, a tab before each ({0})"
        )]
        Declaration(String),
        /// A row the lists' grammar refuses.
        #[error("{0}")]
        Row(String),
        /// A kind that is none of the three.
        #[error("says the kind `{0}`: a row leaves out a test, a program or a claim")]
        Kind(String),
        /// A name not of its kind's form.
        #[error(
            "names `{name}`, which is no {kind}'s exact name: a test is \
             <crate>/<lib|bin|test>/<target>/<its full name>, a program <crate>/<lib|bin|test>/<target>, \
             a claim <area>:<facet> -- one each, never a pattern"
        )]
        Name {
            /// The kind.
            kind: String,
            /// The name.
            name: String,
        },
        /// A decision that is no id of one.
        #[error(
            "cites the decision `{0}`: the owner's decision is a settled question, Q-<n>, or one the \
             coordinator registered, D-<YYYYMMDD>-<HHMM>"
        )]
        Decision(String),
        /// No debt.
        #[error(
            "is no debt: a row ends -- until: <YYYY-MM-DD> and row: M<milestone>.<item> before its why"
        )]
        Debtless,
        /// A grant of its own, which the owner's rule makes needless.
        #[error(
            "cites a grant of its own: the owner's rule grants every row that meets it, and the \
             decision the row names stands for the grant (Q-657, D-20261224-1413-4) -- take granted: off"
        )]
        Granted,
    }
}

/// The rows of the list `text` holds.
///
/// # Errors
///
/// Each line that does not read, with why; nought for the list as a whole.
pub fn read(text: &str) -> Result<Vec<Entry>, Vec<(usize, Unread)>> {
    let declaration = declared(text, false).map_err(|wrong| {
        wrong
            .into_iter()
            .map(|(line, why)| (line, Unread::Declaration(why.to_string())))
            .collect::<Vec<_>>()
    })?;
    let expected: Vec<Column> = COLUMNS
        .iter()
        .map(|name| Column::Named((*name).to_owned()))
        .collect();
    if declaration.kind != ListKind::Exceptions || declaration.columns != expected {
        return Err(vec![(
            0,
            Unread::Declaration("another kind or other columns".to_owned()),
        )]);
    }
    let (read, misread) = rows(text, &declaration);
    let mut wrong: Vec<(usize, Unread)> = misread
        .into_iter()
        .map(|(line, why)| (line, Unread::Row(why.to_string())))
        .collect();
    let mut entries = Vec::new();
    for row in read {
        let mut columns = row.named();
        let mut column = || columns.next().unwrap_or_default().to_owned();
        let (kind, name, decision) = (column(), column(), column());
        let Some(subject) = Subject::of(&kind, &name) else {
            wrong.push((
                row.line,
                if matches!(kind.as_str(), "test" | "program" | "claim") {
                    Unread::Name { kind, name }
                } else {
                    Unread::Kind(kind)
                },
            ));
            continue;
        };
        let Some(decision) = Decision::of(&decision) else {
            wrong.push((row.line, Unread::Decision(decision)));
            continue;
        };
        let Ok(debt) = Debt::of(&row) else {
            wrong.push((row.line, Unread::Debtless));
            continue;
        };
        if debt.granted.is_some() {
            wrong.push((row.line, Unread::Granted));
            continue;
        }
        entries.push(Entry {
            line: row.line,
            subject,
            decision,
            debt,
            why: row.why,
        });
    }
    if wrong.is_empty() {
        Ok(entries)
    } else {
        Err(wrong)
    }
}

/// The owner's decisions and the roadmap, as the base holds them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Records {
    /// The questions of `docs/QUESTIONS.md`, each with whether it is open.
    pub questions: BTreeMap<String, bool>,
    /// Every registered decision the base's register holds an entry of.
    pub registered: BTreeSet<String>,
    /// What each decision says, by its id: a question's row of
    /// `docs/QUESTIONS.md`, its question and its answer, and a registered
    /// decision's entries, each its table row -- what a row's decision must
    /// name its roadmap row or its thing in ([`Refusal::Unrelated`]).
    pub said: BTreeMap<String, String>,
    /// The roadmap's rows, each with its Done column as written, none
    /// where it has none, as the roadmap's one reader reads them.
    pub roadmap: BTreeMap<String, Option<String>>,
    /// Every test the quarantine's ledger holds, by its identity as
    /// written, each a test once proven flaky -- none where the base has no
    /// ledger; and no set at all where its ledger does not read, which
    /// leaves whether a test is flaky unknown.
    pub flaky: Option<BTreeSet<String>>,
}

impl Records {
    /// The records of `base`.
    #[must_use]
    pub fn read(base: &Tree) -> Self {
        let text = |path: &str| {
            base.file(path)
                .map_or_default(|bytes| String::from_utf8_lossy(bytes).into_owned())
        };
        let mut said: BTreeMap<String, String> = BTreeMap::new();
        for (path, bytes) in base.under(RECORDS) {
            if crate::syntax::has_extension(path, "md") {
                for (id, entry) in entries(&String::from_utf8_lossy(bytes)) {
                    let text = said.entry(id).or_default();
                    text.push_str(&entry);
                    text.push('\n');
                }
            }
        }
        let registered = said.keys().cloned().collect();
        let asked = questions(&text(crate::lists::QUESTIONS));
        for (id, question) in &asked {
            said.insert(id.clone(), question.text.clone());
        }
        Self {
            questions: asked
                .into_iter()
                .map(|(id, question)| (id, question.open))
                .collect(),
            registered,
            said,
            roadmap: atomos_roadmap::done(&text(atomos_roadmap::PATH)),
            flaky: base.file(crate::quarantine::LEDGER).map_or_else(
                || Some(BTreeSet::new()),
                |bytes| {
                    crate::lists::column(&String::from_utf8_lossy(bytes), "test")
                        .map(|rows| rows.into_iter().map(|(_, test)| test).collect())
                },
            ),
        }
    }
}

/// Every registered decision `text` holds an entry of, with the entry: a
/// table's row whose first cell is the decision's id, whole. A mention
/// elsewhere -- in a row of another id, in prose -- registers nothing.
fn entries(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let (first, rest) = line.strip_prefix('|')?.split_once('|')?;
            let id = first.trim();
            registered(id).then(|| (id.to_owned(), rest.to_owned()))
        })
        .collect()
}

/// What the rule judges a list's rows by.
#[derive(Debug, Clone, Copy)]
pub struct Facts<'a> {
    /// The day of the run.
    pub today: Day,
    /// Each row's first day, by its name: the day of the first commit
    /// that wrote it, read from Git; a row no commit wrote yet is today's,
    /// and so is one whose commit's day is ahead of today.
    pub entered: &'a BTreeMap<String, Day>,
    /// The tests of the tree the run gates.
    pub tree: &'a Inventory,
    /// The tests of its base.
    pub base: &'a Inventory,
    /// The specification's requirements, as the base holds them.
    pub requirements: &'a BTreeMap<String, Requirement>,
    /// The owner's decisions and the roadmap, as the base holds them.
    pub records: &'a Records,
}

atomos_error::error! {
    /// Why the rule refuses a row, each condition a variant.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// The same name stands on an earlier line.
        #[error("names {name} as line {first} does: one row a name")]
        Twice {
            /// The name.
            name: String,
            /// The earlier line.
            first: usize,
        },
        /// Its last day has passed.
        #[error(
            "ended on {until}: the test runs again and fails as it fails -- remove it, as {row} does, \
             or take the row off; no lane moves the day"
        )]
        Past {
            /// Its last day.
            until: Day,
            /// The row that removes it.
            row: String,
        },
        /// Its last day is too far from its first commit.
        #[error(
            "stands until {until}, more than {HORIZON_DAYS} days after {entered}, when its first commit \
             wrote it: set until: no later than {latest}"
        )]
        TooLong {
            /// Its first commit's day.
            entered: Day,
            /// Its last day.
            until: Day,
            /// The latest it may be.
            latest: Day,
        },
        /// A decision no record of the base holds.
        #[error(
            "cites {0}, which no record of the base holds -- docs/decisions/, docs/QUESTIONS.md, \
             docs/planning/decided.md: obsolete is a fact on paper, the owner's decision recorded first"
        )]
        Unrecorded(String),
        /// A question still open.
        #[error("cites {0}, which is open: only a settled question is the owner's decision")]
        Open(String),
        /// A decision whose record names neither the row that removes the
        /// thing nor the thing.
        #[error(
            "cites {decision}, whose record names neither {row} nor {thing}: obsolete is a fact on \
             paper -- the owner's recorded decision and the roadmap row that removes the thing, both \
             named (Q-657) --, so the question's answer or the register's entry names the row or what \
             it removes"
        )]
        Unrelated {
            /// The decision.
            decision: String,
            /// The row that removes the thing.
            row: String,
            /// The thing, by its name.
            thing: String,
        },
        /// A roadmap row the base has not.
        #[error("names {0} as the row that removes it, which the base's roadmap does not hold")]
        Rowless(String),
        /// A roadmap row the base shows built, or with no share.
        #[error(
            "names {row} as the row that removes it, which the base's roadmap shows built or with no \
             share (Done: {done}): a row built removes nothing more, and what it removed leaves the \
             list with it"
        )]
        Built {
            /// The row.
            row: String,
            /// Its Done column.
            done: String,
        },
        /// No such test or program in the tree.
        #[error(
            "names {0}, which is no test or program of the tree: name it exactly, as libtest lists it"
        )]
        Unfound(String),
        /// A test or program the base has not.
        #[error(
            "names {0}, which the base does not have: a test of the change's own is the new path's, \
             never left out"
        )]
        New(String),
        /// A name libtest would match other tests by.
        #[error(
            "names {name}, whose full name libtest's --skip would match in {others} too: it leaves out \
             one test or none -- rename a test, or wait for the runner that leaves out by program"
        )]
        Inexact {
            /// The test's full name.
            name: String,
            /// The others it holds, said.
            others: String,
        },
        /// A test `#[ignore]`d.
        #[error(
            "names {0}, which is #[ignore]d: an oracle's or a network's test, run by a step that must \
             run one -- left out, it could empty that step and fail it"
        )]
        Ignored(String),
        /// A name a program whose tests the source does not name might hold.
        #[error(
            "names {name}, whose last segment the source of {programs} holds, whose tests no #[test] \
             names: libtest's --skip might leave one of them out too -- rename the test, or wait for \
             the runner that leaves out by program"
        )]
        Unseen {
            /// The test's full name.
            name: String,
            /// The programs, said.
            programs: String,
        },
        /// A test its class protects.
        #[error(
            "names {test}, which verifies {id}, a requirement {protection}: a test of security, data, \
             updates, rollback, backup or the installer is never left out (D-20261224-0210, point 4)"
        )]
        Protected {
            /// The test.
            test: String,
            /// The requirement.
            id: String,
            /// Its protection, said.
            protection: String,
        },
        /// A test whose class is not known.
        #[error(
            "names {test}, whose class is not known: {why} -- a test of no known class is never left out"
        )]
        Unclassed {
            /// The test.
            test: String,
            /// Why, said.
            why: String,
        },
        /// A test once proven flaky.
        #[error(
            "names {0}, which the quarantine's ledger holds: a flaky test is a defect, never obsolete \
             (Q-643) -- mend it at its cause, or remove it with what it tests"
        )]
        Flaky(String),
        /// A test of a base whose quarantine's ledger does not read.
        #[error(
            "names {0}, of which the base's quarantine's ledger, ci/quarantine-entries.tsv, does not \
             say whether it was proven flaky, as the ledger does not read: a flaky test is never \
             obsolete (Q-643), so no test is left out until it reads"
        )]
        Unledgered(String),
        /// A claim, which carries no class of its own.
        #[error(
            "names the claim {0}: a claim carries no class of its own yet, so whether it is one of \
             security or traffic is not known, and no claim is left out"
        )]
        Claim(String),
    }
}

/// What the rule refuses of `entries`, each by its row's line, in the
/// rows' order.
#[must_use]
pub fn judged(entries: &[Entry], facts: &Facts<'_>) -> Vec<(usize, Refusal)> {
    let mut refused = Vec::new();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for entry in entries {
        let name = entry.subject.to_string();
        let mut refuse = |refusal| refused.push((entry.line, refusal));
        if let Some(first) = seen.get(&name) {
            refuse(Refusal::Twice {
                name: name.clone(),
                first: *first,
            });
        }
        seen.entry(name.clone()).or_insert(entry.line);
        if entry.debt.until < facts.today {
            refuse(Refusal::Past {
                until: entry.debt.until,
                row: entry.debt.row.clone(),
            });
        }
        // A commit's day is its author's to write: one ahead of the run
        // stretches no row's days.
        let entered = facts
            .entered
            .get(&name)
            .map_or(facts.today, |day| (*day).min(facts.today));
        let latest = entered.plus(HORIZON_DAYS);
        if entry.debt.until > latest {
            refuse(Refusal::TooLong {
                entered,
                until: entry.debt.until,
                latest,
            });
        }
        if let Some(refusal) =
            undecided(&entry.decision, facts.records).or_else(|| unrelated(entry, facts.records))
        {
            refuse(refusal);
        }
        if let Some(refusal) = unremoved(&entry.debt.row, facts.records) {
            refuse(refusal);
        }
        for refusal in subject_refused(&entry.subject, facts) {
            refuse(refusal);
        }
    }
    refused
}

/// Why `decision` is no owner's decision of the base's records, where it
/// is none.
fn undecided(decision: &Decision, records: &Records) -> Option<Refusal> {
    match decision {
        Decision::Question(id) => match records.questions.get(id) {
            None => Some(Refusal::Unrecorded(id.clone())),
            Some(true) => Some(Refusal::Open(id.clone())),
            Some(false) => None,
        },
        Decision::Registered(id) => {
            (!records.registered.contains(id)).then(|| Refusal::Unrecorded(id.clone()))
        }
    }
}

/// Why `entry`'s decision is not about what the row takes away, where it
/// is not: its record -- the question's row, the register's entries --
/// names as a word neither the roadmap row that removes the thing nor the
/// thing, by its whole name or the last segment of it, a test's function
/// or a program's target.
fn unrelated(entry: &Entry, records: &Records) -> Option<Refusal> {
    let id = entry.decision.id();
    let said = records.said.get(id).map_or("", String::as_str);
    let whole = entry.subject.to_string();
    let last = match &entry.subject {
        Subject::Test(identity) => identity
            .test
            .rsplit("::")
            .next()
            .unwrap_or(&identity.test)
            .to_owned(),
        Subject::Program { target, .. } => target.name.clone(),
        Subject::Claim(claim) => claim.clone(),
    };
    let named = |word: &str| crate::lists::subjects::names(said, word);
    (!named(&entry.debt.row) && !named(&whole) && !named(&last)).then(|| Refusal::Unrelated {
        decision: id.to_owned(),
        row: entry.debt.row.clone(),
        thing: whole,
    })
}

/// Why `row` removes nothing, where it does not: the base's roadmap has
/// no such row, or shows it built -- 90 % or more -- or says no share.
fn unremoved(row: &str, records: &Records) -> Option<Refusal> {
    let Some(done) = records.roadmap.get(row) else {
        return Some(Refusal::Rowless(row.to_owned()));
    };
    match done.as_deref().map(str::parse::<u32>) {
        Some(Ok(share)) if share < BUILT_SHARE => None,
        _ => Some(Refusal::Built {
            row: row.to_owned(),
            done: done.clone().unwrap_or_else(|| "none".to_owned()),
        }),
    }
}

/// What the rule refuses of a row's `subject`.
fn subject_refused(subject: &Subject, facts: &Facts<'_>) -> Vec<Refusal> {
    let (crate_name, target, named) = match subject {
        Subject::Claim(id) => return vec![Refusal::Claim(id.clone())],
        Subject::Test(TestIdentity {
            crate_name,
            target,
            test,
        }) => (crate_name, target, Some(test)),
        Subject::Program { crate_name, target } => (crate_name, target, None),
    };
    let name = subject.to_string();
    let (Some(tree), Some(base)) = (
        facts.tree.program(crate_name, target),
        facts.base.program(crate_name, target),
    ) else {
        return vec![if facts.tree.program(crate_name, target).is_none() {
            Refusal::Unfound(name)
        } else {
            Refusal::New(name)
        }];
    };
    let tests: Vec<&String> = match named {
        Some(test) if !tree.contains_key(test) => return vec![Refusal::Unfound(name)],
        Some(test) if !base.contains_key(test) => return vec![Refusal::New(name)],
        Some(test) => vec![test],
        None if tree.is_empty() => return vec![Refusal::Unfound(name)],
        None => tree.keys().collect(),
    };
    let mut refused = Vec::new();
    for test in tests {
        let said = format!("{crate_name}/{target}/{test}");
        let Some(Test { ids, .. }) = base.get(test) else {
            refused.push(Refusal::New(said));
            continue;
        };
        if tree.get(test).is_some_and(|test| test.ignored) {
            refused.push(Refusal::Ignored(said.clone()));
        }
        match &facts.records.flaky {
            Some(flaky) if flaky.contains(&said) => refused.push(Refusal::Flaky(said.clone())),
            Some(_) => {}
            None => refused.push(Refusal::Unledgered(said.clone())),
        }
        let others: Vec<String> = facts
            .tree
            .matching(test)
            .into_iter()
            // Another test of a program left out whole is left out anyway.
            .filter(|(other_crate, other_target, other)| {
                let same_program = (other_crate, other_target) == (crate_name, target);
                !(same_program && (other == test || named.is_none()))
            })
            .map(|(other_crate, other_target, other)| {
                format!("{other_crate}/{other_target}/{other}")
            })
            .collect();
        if !others.is_empty() {
            refused.push(Refusal::Inexact {
                name: said.clone(),
                others: others.join(", "),
            });
        }
        let unseen = facts.tree.unseen(test);
        if !unseen.is_empty() {
            refused.push(Refusal::Unseen {
                name: said.clone(),
                programs: unseen.join(", "),
            });
        }
        match admitted(ids, facts.requirements) {
            Ok(()) => {}
            Err(Withheld::Protected(id, protection)) => refused.push(Refusal::Protected {
                test: said,
                id,
                protection: protection.to_string(),
            }),
            Err(Withheld::Unclassed(why)) => refused.push(Refusal::Unclassed {
                test: said,
                why: match why {
                    Unclassed::Untraced => "it names no requirement, no Verifies: line".to_owned(),
                    Unclassed::Unregistered(id) => format!(
                        "it verifies {id}, which is no requirement of the specification with a \
                         characteristic and a level"
                    ),
                },
            }),
        }
    }
    refused
}

/// A test a run leaves out, and the row that leaves it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Left {
    /// The test's full name, as libtest knows it.
    pub test: String,
    /// Its program: its crate and its target.
    pub program: String,
    /// The row's name.
    pub name: String,
    /// The owner's decision.
    pub decision: String,
    /// The roadmap row that removes it.
    pub row: String,
    /// The row's last day.
    pub until: Day,
}

/// The tests a run of `facts`' day leaves out: those of every row of
/// `entries` the rule refuses nothing of and whose day has not passed, a
/// program's every test of the tree, in the rows' order.
#[must_use]
pub fn left(entries: &[Entry], facts: &Facts<'_>) -> Vec<Left> {
    let refused: BTreeSet<usize> = judged(entries, facts)
        .into_iter()
        .map(|(line, _)| line)
        .collect();
    let mut left = Vec::new();
    for entry in entries
        .iter()
        .filter(|entry| !refused.contains(&entry.line))
    {
        for (program, test) in leaves_out(&entry.subject, facts.tree) {
            left.push(Left {
                test,
                program,
                name: entry.subject.to_string(),
                decision: entry.decision.id().to_owned(),
                row: entry.debt.row.clone(),
                until: entry.debt.until,
            });
        }
    }
    left
}

/// The tests of `tree` a row of `subject` leaves out, each with its
/// program said: a test's own, a program's every test, and none of a
/// claim, which no test program runs.
fn leaves_out(subject: &Subject, tree: &Inventory) -> Vec<(String, String)> {
    let (crate_name, target, tests): (&String, &Target, Vec<String>) = match subject {
        Subject::Test(TestIdentity {
            crate_name,
            target,
            test,
        }) => (crate_name, target, vec![test.clone()]),
        Subject::Program { crate_name, target } => (
            crate_name,
            target,
            tree.program(crate_name, target)
                .map_or_default(|tests| tests.keys().cloned().collect()),
        ),
        Subject::Claim(_) => return Vec::new(),
    };
    tests
        .into_iter()
        .map(|test| (format!("{crate_name}/{target}"), test))
        .collect()
}

/// The arguments every test program of a run is handed so that libtest
/// leaves out `left`: `--skip` and each test's full name, which the rule
/// made sure no other test's full name holds.
#[must_use]
pub fn skips(left: &[Left]) -> Vec<String> {
    left.iter()
        .flat_map(|left| ["--skip".to_owned(), left.test.clone()])
        .collect()
}

#[cfg(test)]
mod tests;
