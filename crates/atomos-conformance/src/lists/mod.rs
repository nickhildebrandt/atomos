// SPDX-License-Identifier: Apache-2.0

//! The lists of `ci/` (CONTRIBUTING §10, rules C-LISTS-1 to C-LISTS-4;
//! decision 0279 §5; the owner, 2026-12-22: "exceptions expire and cannot
//! be forgotten").
//!
//! Every `ci/*.tsv` says in its header whether it is **data** -- each row
//! states a fact a rule needs, with why -- or **exceptions** -- each row
//! admits a breach of a rule -- and which columns its rows have
//! ([`atomos_tsv::declaration`]). A row that admits a breach is a
//! **debt**, its last day (`until:`, at most three calendar months after
//! the day of the commit that writes it, seven days in the quarantine of
//! flaky tests,
//! [`crate::quarantine`]) and the roadmap row whose work ends it (`row:`)
//! in columns of their own, or stands by the owner's **grant**, a
//! settled question (`granted: Q-<n>`), which carries its date (`row`).
//!
//! - `ROWS` holds each list to what it says it is: a list without its
//!   declaration, a row not of its columns, a data row without its reason,
//!   an exception that is neither a debt nor a grant, a debt whose row is
//!   built (90 % or more: a row built and landed waits there until stage 3)
//!   or closed unbuilt by the roadmap's own mark -- dropped, or merged,
//!   superseded, replaced, folded or absorbed into others -- and a grant
//!   that names no settled question; and, commit by commit, a last day a
//!   commit writes longer than its list's horizon after the day the commit
//!   was written.
//! - `BASE` holds each commit of the change against the tree before it,
//!   from the change's base: a breach added to a list the tree before has,
//!   a debt's last day moved later or dropped, a debt tied to another
//!   roadmap row, a breach made data (but a debt its list's own rule
//!   proves paid from the tree, `PAID`), a list of exceptions made data, a
//!   keyed column changed in a list whose rows except a whole (but a
//!   row the list before excepted whole narrowed to a part), a figure,
//!   keyed column or `# whole:` the list before declares and the step
//!   declares no longer (its rows read by the declaration before all the
//!   same), a grant in a new list, and the sum of
//!   a figure over a crate's rows in every list that counts that unit
//!   risen beyond what its granted rows rose by -- each only by the
//!   owner's grant: a question settled on the base, never by the change
//!   itself, that names the list and that the list's base cites on no row,
//!   a grant given for what it comes with -- but the owner's standing
//!   grants (`STANDING`), each given for every row of its kind in its list,
//!   or for the rows of a list a ruling named, many changes long: the
//!   quarantine's, and the owner's grants of what stood when a rule came,
//!   which the coordinator ruled citable while they are settled
//!   (2026-12-27). A list's kind or declaration changes only by a grant its
//!   base's list cites on no row. And a row of
//!   `ci/mutation-module-scores.tsv` of a module the table of levels
//!   levels major neither falls nor goes (`majors_held`): its ratchet is
//!   the import's, never a hand's.
//! - Of the surviving mutants (`carried`), C-LISTS-1 holds every crate
//!   and level carried by an open roadmap row, and C-LISTS-2 a crate's rows
//!   the tree before held to leaving only.
//! - C-LISTS-3, the rule of [`subjects`], holds every row to the tree: each cell
//!   of a column whose kind the list's header declares (`# subjects:`)
//!   names a thing the tree has.
//! - `doubles::HELD` (C-LISTS-4) holds the rows the owner's standing grant
//!   of the doubles, Q-715, lets stand to the set of the doubles that stood
//!   when the one-technology rule came, `ci/doubles.tsv`, both ways.
//!
//! Rows are matched by their subject, every named column but the reason --
//! but in a list whose row judges one thing named in its first column
//! (`BY_FIRST`), by that column alone. A keyed column that holds a ceiling
//! (`NARROWING`) only narrows: a name more in it widens its row. A row
//! of a list that is never renamed (`UNRENAMED`: the set of the doubles that
//! stood, and the units without a profile of their own) is a row added
//! wherever its subject is new.
//!
//! One list is outside these rules while the owner decides it (`OPEN`),
//! and the lists a program writes are judged as the data it wrote
//! (`WRITTEN`): their rows need no reason and admit no breach by hand; the
//! figures of those that have them are held all the same, and the
//! survivors' table, which has none, is held row by row (`carried`).
//!
//! Whether a debt's day has passed is no question of the tree: the
//! calendar answers it, and it is judged where work lands -- `cargo xtask
//! validate fold` -- and where a release is made, never in a block's stages,
//! whose verdict must not change because a day came ([`expired`]; decision
//! 0412 point 6, the toolchain's rule made general: the coordinator's
//! rulings of 2026-12-23 22:09 and 2026-12-24 11:50). The driver says each
//! debt in its last fourteen days ([`ending`]) and each past them
//! ([`expired`]).

mod carried;
mod cases;
pub(crate) mod doubles;
pub mod identity;
pub(crate) mod questions;
mod row_cases;
pub mod subjects;

use std::collections::{BTreeMap, BTreeSet};

use atomos_roadmap::{Closed, Mark, Milestone};
use atomos_tsv::Refused;
use atomos_tsv::declaration::{Column, Declaration, Kind, WHY, Wrong, declared};
use atomos_tsv::list::{Row, Subject, WHOLE, rows};

use self::questions::{Question, is_question, questions};
use crate::{
    Change, ChangeRule, Class, Compared, Day, Finding, LastTree, Tree, dependencies, generated,
    quarantine,
};

/// The id of the rule over the lists' rows.
const ROWS_ID: &str = "C-LISTS-1";

/// The id of the rule over each commit of the change against the tree before it.
const BASE_ID: &str = "C-LISTS-2";

/// The roadmap, whose rows end debts.
const ROADMAP: &str = atomos_roadmap::PATH;

/// The owner's questions, whose settled answers are the owner's grants.
pub(crate) const QUESTIONS: &str = "docs/QUESTIONS.md";
/// The members' manifests, at any depth, and nothing else of `crates/`:
/// the place the lists' rule over the change reads them from, as a pathspec
/// (every file of every crate would be read twice otherwise, from the base
/// and from the index).
pub(crate) const MANIFESTS: &str = ":(glob)crates/**/Cargo.toml";

/// How many calendar months after the day it is written a debt's last day
/// may be: a quarter of a year (the owner's condition of 2026-12-22, a
/// temporary exception goes soon), counted by the calendar from the day of
/// the commit that writes it -- a row written on 27 December may end on 27
/// March (the coordinator's ruling of 2026-12-29 on coretech-r53, D S-2).
const HORIZON_MONTHS: i64 = 3;

/// How long after the day it is written a debt of a list may end.
#[derive(Debug, Clone, Copy)]
enum Horizon {
    /// So many days.
    Days(i64),
    /// So many months of the calendar.
    Months(i64),
}

impl Horizon {
    /// The last day a debt written on `written` may end on.
    fn after(self, written: Day) -> Day {
        match self {
            Self::Days(days) => written.plus(days),
            Self::Months(months) => written.plus_months(months),
        }
    }
}

impl std::fmt::Display for Horizon {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Days(days) => write!(formatter, "{days} days"),
            Self::Months(months) => write!(formatter, "{months} calendar months"),
        }
    }
}

/// How long after it is written a debt of the list at `path` may end: each
/// class of list its own bound (archreview-r34 R34-8) -- the quarantine of
/// flaky tests seven days (decision 0259 §9), every other list
/// [`HORIZON_MONTHS`] calendar months.
fn horizon(path: &str) -> Horizon {
    if path == quarantine::LIST {
        Horizon::Days(quarantine::HORIZON_DAYS)
    } else {
        Horizon::Months(HORIZON_MONTHS)
    }
}

/// The share of a roadmap row from which it counts as built: a row built
/// and landed waits at 90 % until stage 3 has passed (the roadmap's own
/// rule), so the work that ends the debt is there.
pub(crate) const BUILT_SHARE: u32 = 90;

/// How many days before its last day a debt is said to end soon.
pub const NOTICE_DAYS: i64 = 14;

/// The data lists whose reason marks a row as a debt by its first word: a
/// row so marked carries a debt's columns, so that no debt stands as data.
const DEBT_REASONS: &[(&str, &str)] = &[("ci/macros.tsv", "debt:")];

/// What a list's rule reads to prove a debt of it paid: the change's base,
/// where the owner's grants and the records in force are read; the step's
/// tree; and the list before the step and in it, each its text and the
/// line of the row (the row before by the same identity, [`identity`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Paying<'a> {
    /// The change's base.
    pub(crate) base: &'a Tree,
    /// The step's tree.
    pub(crate) tree: &'a Tree,
    /// The list before the step, and the line of the row there.
    pub(crate) before: (&'a str, usize),
    /// The list in the step, and the line of the row there.
    pub(crate) now: (&'a str, usize),
}

/// A list whose own rule proves that a debt of it is paid: the row at the
/// step's line admits no breach there, and the row before was the debt.
type Paid = fn(Paying<'_>) -> bool;

/// The lists whose rule proves a debt paid, each with its proof: a row
/// that loses its debt's columns where the proof holds is a debt paid, not
/// a breach made data (the coordinator, 2026-12-27, the translations the
/// desktop kit marks now). The proof is the list's rule's own function,
/// never a word a row writes; a list without one holds a debt made data as
/// a widening.
///
/// `ci/dependencies.tsv`'s debt is a judgement no record in force decides
/// yet: C-DEPS-1 proves it paid where the row cites records that each name
/// its crate, one of them in force on the change's base, where the row
/// before was decided by none, and neither judges a double to be replaced
/// -- whose debt only its crate's leaving pays (the coordinator, 2026-12-27,
/// dependencyrecords' review).
const PAID: &[(&str, Paid)] = &[
    (generated::REGISTRY, |paying| {
        generated::paid(paying.tree, paying.now.0, paying.now.1)
    }),
    (dependencies::LIST, dependencies::paid),
];

/// The lists whose row judges one thing, named in its first column, and
/// is matched by that column alone: its other columns are what a person
/// judged of the thing, which a judgement changes and the thing stays (the
/// coordinator, 2026-12-27, dependencyrecords' review) -- a crate's row of
/// `ci/dependencies.tsv`, its recommendation turned to `replace` or its
/// record named anew, is the same crate's.
const BY_FIRST: &[&str] = &[dependencies::LIST];

/// The lists whose keyed column holds a ceiling, each with the column's
/// key: names, comma-separated, that only narrow -- in the set of the
/// doubles that stood, the most owners a double of the owner table may
/// grant ([`doubles::CEILING`]; the coordinator's ruling of 2026-12-30 on
/// coretech-r73 batch 1, item 6). A row of the subject before whose ceiling
/// names one more widens, as a later day does; one that names fewer
/// narrows.
const NARROWING: &[(&str, &str)] = &[(doubles::LIST, doubles::CEILING)];

/// The lists whose row is never renamed: a row of a subject the list
/// before has not is a row added, though a row gone had every other column
/// the same -- the set of the doubles that stood, which only shrinks, so
/// that no double stands in for another under a gone one's debt (the
/// coordinator's ruling of 2026-12-30 on doublesset's question) -- and the
/// units without a profile of their own ([`UNPROFILED`]), whose rows are the
/// owner's, so that no unit stands in for another under a gone one's debt
/// (D-20270101-0213; the coordinator, 2026-12-31 08:05). A true rename is
/// a row added, the owner's to grant.
const UNRENAMED: &[&str] = &[doubles::LIST, UNPROFILED];

/// The units a server image runs whose processes no `AppArmor` profile
/// confines yet, as atomos-config's register of them
/// (`atomos_config::expectations::UNPROFILED`) writes them: a list that only
/// shrinks; a new unit without a profile of its own enters it only by a
/// settled question that cites D-20261231-1857-3, with its `SELinux`
/// carrier (D-20270101-0213).
const UNPROFILED: &str = "ci/hardening-unprofiled.tsv";

/// The owner's answer a question granting a unit to [`UNPROFILED`] cites.
const UNPROFILED_ANSWER: &str = "D-20261231-1857-3";

/// The `SELinux` carriers one of which such a question cites: the two parts
/// that confine the unit once `SELinux` enforces, or the ruling that names
/// them (D-20270101-0213, decision 0451 (d)).
const UNPROFILED_CARRIERS: &[&str] = &[
    "07-selinuxmanifest1",
    "09-selinuxenforce",
    "D-20270101-0213",
];

/// The names the keyed column `key` of a row holds, `keyed` its keyed
/// columns as written: comma-separated, each trimmed; none where the row
/// has no such column.
pub(crate) fn named_in(keyed: &[String], key: &str) -> BTreeSet<String> {
    keyed
        .iter()
        .filter_map(|column| {
            let (written, value) = column.split_once(':')?;
            (written.trim_end() == key).then_some(value)
        })
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

/// How `row` of the list at `path` widens the ceiling of `was`, its
/// subject's row before, where the list holds one ([`NARROWING`]): by
/// the names it holds that `was` did not.
fn ceiling_widened(path: &str, row: &Row, was: &Row) -> Option<String> {
    let (_, key) = NARROWING.iter().find(|(list, _)| *list == path)?;
    let before = named_in(&was.keyed, key);
    let wider: Vec<String> = named_in(&row.keyed, key)
        .into_iter()
        .filter(|name| !before.contains(name))
        .collect();
    (!wider.is_empty()).then(|| {
        format!(
            "widens the ceiling of {}, `{key}:`, by {} against the list before: a ceiling only \
             narrows, and a wider one is the owner's to grant, granted: Q-<n>, a settled question \
             that names the list and that it cites nowhere else",
            said(row),
            wider.join(", ")
        )
    })
}

/// One of the owner's standing grants: a settled question that gives a
/// whole kind of rows of one list, citable by every row of that kind many
/// changes long, where every other grant is given once, for what it comes
/// with.
#[derive(Debug, Clone, Copy)]
struct Standing {
    /// The list.
    list: &'static str,
    /// The question.
    grant: &'static str,
    /// Whether it grants a debt widened -- a later day, another roadmap
    /// row, the row a debt still -- as well as a row added.
    widens: bool,
    /// Whether each row it grants is a debt: its last day and the roadmap
    /// row that ends it.
    dated: bool,
    /// The last day a row it grants may end on, where the owner bounded
    /// the grant (`YYYY-MM-DD`): a later day is his to grant anew.
    last: Option<&'static str>,
    /// The rows it grants alone, each by its subject ([`identity`]), where
    /// a ruling read the grant onto named rows of a list its question does
    /// not name: the rows are named here, so the question need not name
    /// the list, and a row of any other subject stands by nothing it gives.
    /// Such a grant only moves a named row's day, on the roadmap row it
    /// had: a row added -- one of them put back once paid included -- or
    /// tied to another roadmap row stands by nothing it gives.
    rows: Option<&'static [&'static str]>,
}

/// The owner's grant of the doubles that stood on develop when the
/// one-technology rule came (D-20261226-2249): each listed in
/// `ci/dependencies.tsv` or `ci/owners.tsv` as a dated debt.
pub(crate) const DOUBLES: &str = "Q-715";

/// The last day the owner's grant of the doubles that stood on develop,
/// [`DOUBLES`], dates a debt to: none past 2027-03-26, at most three months
/// off (D-20261226-2249).
pub(crate) const LAST_DOUBLE: &str = "2027-03-26";

/// The five cells of `glib-unix` in the list of the technologies'
/// dependents, each a crate that stood on develop with it when the
/// one-technology rule came, by their subject: the coordinator read the
/// owner's grant of the doubles, [`DOUBLES`], onto them alone
/// (D-20261231-2301) -- each day moved to its last day at the latest,
/// [`LAST_DOUBLE`], on its own roadmap row, and none added.
const GLIB_UNIX_DEPENDENTS: &[&str] = &[
    "glib-unix\tatomos-greeter",
    "glib-unix\tatomos-login-client",
    "glib-unix\tatomos-polkit-agent",
    "glib-unix\tatomos-shell",
    "glib-unix\tatomos-system-clock",
];

/// The owner's standing grants. Every other grant is given once, so that a
/// grant of one row -- "each by a question of its own" (Q-662), and the
/// owner's own grant each time for an exception of `unsafe`, coverage and
/// external commands (decision 0279) -- is never cited again for another.
const STANDING: &[Standing] = &[
    // The quarantine of flaky tests (decision 0259 section 9): a row added,
    // whose conditions C-QUARANTINE-1 proves on the same row.
    Standing {
        list: quarantine::LIST,
        grant: quarantine::GRANT,
        widens: false,
        dated: true,
        last: None,
        rows: None,
    },
    // The reds landed until 1.0 (decision 0438): a row added, whose
    // conditions C-QUARANTINE-1 proves on the same row, its kind's grant
    // alone.
    Standing {
        list: quarantine::LIST,
        grant: quarantine::LANDED_GRANT,
        widens: false,
        dated: true,
        last: None,
        rows: None,
    },
    // The doubles that stood on develop when the one-technology rule came,
    // each dated with the row that ends it (D-20261226-2249): rows added,
    // their days moved or the roadmap row that ends them named anew, as
    // the coordinator applies the grant.
    Standing {
        list: dependencies::LIST,
        grant: DOUBLES,
        widens: true,
        dated: true,
        last: Some(LAST_DOUBLE),
        rows: None,
    },
    Standing {
        list: crate::owners::TABLE,
        grant: DOUBLES,
        widens: true,
        dated: true,
        last: Some(LAST_DOUBLE),
        rows: None,
    },
    // The stopgaps that stand, and the kept waits no check saw before
    // (D-20261227-1526-3): each listed with its day.
    Standing {
        list: "ci/temporary-code.tsv",
        grant: "Q-712",
        widens: false,
        dated: true,
        last: None,
        rows: None,
    },
    Standing {
        list: "ci/pauses.tsv",
        grant: "Q-713",
        widens: false,
        dated: true,
        last: None,
        rows: None,
    },
    Standing {
        list: "ci/polls.tsv",
        grant: "Q-713",
        widens: false,
        dated: true,
        last: None,
        rows: None,
    },
    // The lines only a running machine reaches, listed over weeks (the
    // coordinator's ruling of 2026-12-27 on coveredonmachines' review): a
    // row added, its figure whole; a row's figure risen is the owner's own
    // grant.
    Standing {
        list: "ci/coverage-machines.tsv",
        grant: "Q-708",
        widens: false,
        dated: false,
        last: None,
        rows: None,
    },
    // The five cells of glib-unix in the list of the technologies'
    // dependents, which the coordinator read the grant of the doubles onto
    // (D-20261231-2301): each day moved to its last day at the latest, on
    // its own roadmap row, none added, and a row of any other subject
    // granted nothing.
    Standing {
        list: crate::technologies::DEPENDENTS,
        grant: DOUBLES,
        widens: true,
        dated: true,
        last: Some(LAST_DOUBLE),
        rows: Some(GLIB_UNIX_DEPENDENTS),
    },
];

/// What `row` of the list at `path` is matched by against the list before
/// ([`BY_FIRST`]): its first column, or every named column ([`Row::named`]).
fn identity<'a>(path: &str, row: &'a Row) -> Vec<&'a str> {
    if BY_FIRST.contains(&path) {
        vec![row.first.as_str()]
    } else {
        row.named().collect()
    }
}

/// Whether the row at `line` of `text`, the list at `path` in `tree`, is a
/// debt its list's rule proves paid ([`PAID`]).
fn paid(path: &str, paying: Paying<'_>) -> bool {
    PAID.iter()
        .any(|(list, proof)| *list == path && proof(paying))
}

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
/// its own; the figures of those that have them only fall per crate all the
/// same (the coordinator, 2026-12-22, archreview-r12 §4), and the
/// survivors' table, whose counts are no figure, is held row by row
/// (`carried`, C-LISTS-2). 02-serverfinds' import of the router's
/// runs writes three, the sanitizers' reports among them since M0.135,
/// `cargo xtask build part-times` the effect stage's times (roadmap M0.306);
/// the crates' mutation scores are written by the same import (M0.220),
/// and the scores of the modules levelled apart from their crates
/// (M0.133); `cargo xtask build generated oracles-asked` the tests that
/// ask the oracles' pinned environment, which C-ORACLES-2 holds to the
/// code (roadmap M0.691), `cargo xtask build generated pins` the tree's
/// pins, which C-PINS-1 holds to their sources (roadmap M0.792); the
/// regions critical code keeps unrun where the lines cannot see them by
/// the coverage's writer of the gaps (M0.132).
const WRITTEN: &[(&str, &str)] = &[
    ("ci/coverage-regions.tsv", "cargo xtask build coverage-gaps"),
    ("ci/effect-times.tsv", "cargo xtask build part-times"),
    ("ci/fuzz-crashes.tsv", "cargo xtask __continuous import"),
    ("ci/mutants-survived.tsv", "cargo xtask __continuous import"),
    (MODULE_SCORES, "cargo xtask __continuous import"),
    ("ci/mutation-scores.tsv", "cargo xtask __continuous import"),
    (
        "ci/oracles-asked.tsv",
        "cargo xtask build generated oracles-asked",
    ),
    ("ci/pins.tsv", "cargo xtask build generated pins"),
    ("ci/sanitizer-finds.tsv", "cargo xtask __continuous import"),
];

/// The rule over the lists' rows.
pub(crate) const ROWS: ChangeRule = ChangeRule {
    id: ROWS_ID,
    paragraph: "\u{a7}10",
    holds: "every list of ci/ declares whether it is data or exceptions and its columns; every row \
            is of those columns; a data row says why; an exception is a debt -- its last day, \
            written by a commit at most 3 calendar months after the commit's own day (the \
            quarantine's seven days), and the roadmap row that ends it, open: neither built nor closed by the \
            roadmap's mark -- or the owner's grant, a settled question; and every crate and \
            integrity level of the surviving mutants carried by such an open row, named once in \
            ci/mutants-carriers.tsv, and none entered on a day still to come",
    class: Class::Positive,
    places: &["ci/", ROADMAP, QUESTIONS, crate::specification::README],
    compared: Some(Compared {
        subject: "ci/",
        places: &["ci/"],
        present: declares,
        reads,
        introduced: INTRODUCED,
        grown: outside_horizon,
    }),
    held: Some(held_rows),
    breakers: row_cases::ROWS_BREAKERS,
    passers: row_cases::ROWS_PASSERS,
};

/// The rule over each commit of the change against the tree before it.
pub(crate) const BASE: ChangeRule = ChangeRule {
    id: BASE_ID,
    paragraph: "\u{a7}10",
    holds: "commit by commit, a list gains a breach, a debt's last day moves later or goes, a \
            breach or a list of exceptions becomes data, an exception widens, a new list stands \
            by a grant and a crate's figure rises only by the owner's grant: a question settled \
            on the change's base that names the list and that the list there cites on no row, \
            or one of the owner's standing grants of rows; a debt whose columns go is paid \
            only where its list's own rule proves from the tree that its breach is over; a \
            crate's surviving mutants the tree before held only leave, a row it lacked entering \
            only as a find, seen no earlier than its newest day; and a module the table of levels \
            levels major keeps its mutation score's row, never lower",
    class: Class::Budget,
    // The manifests too: a crate's figure is one crate's by its name, which
    // its manifest may declare it changes with the move -- read in each step
    // as in the tree before it. And the files a list's proof of a debt paid
    // reads (`PAID`): the registry's in each step, the decision records on
    // the change's base alone, as its grants are. And the table of levels,
    // which says which modules' scores are held major ([`majors_held`]).
    places: &[
        "ci/",
        QUESTIONS,
        "Cargo.toml",
        MANIFESTS,
        generated::PAID_PLACES[0],
        generated::PAID_PLACES[1],
        dependencies::PAID_PLACE,
        crate::specification::Levels::PATH,
    ],
    compared: Some(Compared {
        subject: "ci/",
        places: &[
            "ci/",
            "Cargo.toml",
            MANIFESTS,
            generated::PAID_PLACES[0],
            generated::PAID_PLACES[1],
            crate::specification::Levels::PATH,
        ],
        present: declares,
        reads,
        introduced: INTRODUCED,
        grown: held_against_before,
    }),
    held: None,
    breakers: cases::BASE_BREAKERS,
    passers: cases::BASE_PASSERS,
};

/// The commit that brought in the first list of `ci/` whose declaration
/// the rules read, `ci/fuzz-regressions.tsv`'s: before it, a tree declares
/// no list, and nothing is compared.
const INTRODUCED: &str = "7bae8307e9c795a2b971eca30c05953aa4c8fb50";

/// Whether `tree` declares a list the rules read: what a step is compared
/// with.
fn declares(tree: &Tree) -> bool {
    !read_lists(tree).is_empty()
}

/// Whether the rules leave the rows of `list` open: to the owner's
/// question, or written by a program.
fn open(list: &str) -> bool {
    OPEN.contains(&list) || WRITTEN.iter().any(|(written, _)| *written == list)
}

/// Whether `path` is a list's: a `.tsv` file directly in `ci/`.
fn is_list(path: &str) -> bool {
    path.strip_prefix("ci/").is_some_and(|name| {
        !name.contains('/')
            && std::path::Path::new(name)
                .extension()
                .is_some_and(|extension| extension == "tsv")
    })
}

/// Every list of `tree`, with its text.
fn lists(tree: &Tree) -> Vec<(&str, String)> {
    tree.under(&["ci/"])
        .filter(|(path, _)| is_list(path))
        .map(|(path, bytes)| (path, String::from_utf8_lossy(bytes).into_owned()))
        .collect()
}

/// Whether the file at `path` of `tree` reads as [`BASE`] reads it: a list
/// its declaration, any other file of `ci/` as it is. A tree before a step
/// that holds a list unread is compared as the change's base holds it
/// ([`crate::check_history`]), so that a commit that breaks a list's
/// declaration does not make the next one's rows new as a whole.
fn reads(tree: &Tree, path: &str) -> bool {
    tree.file(path).is_some_and(|bytes| {
        !is_list(path) || declared(&String::from_utf8_lossy(bytes), open(path)).is_ok()
    })
}

/// A list read: its declaration, its rows and its text.
struct Read {
    declaration: Declaration,
    rows: Vec<Row>,
    /// The list as written, read again by the declaration before where the
    /// step declares it otherwise ([`by_the_list_before`]).
    text: String,
    /// What of the declaration before it declares no longer ([`dropped`]):
    /// its rows are then read by that one.
    redeclared: Vec<String>,
    /// The lines that are no row by the declaration before, where it is
    /// read by it ([`read_by`]).
    misread: Vec<usize>,
}

/// Every list of `tree` the rules hold and whose declaration reads, by its
/// path: what a step is compared with.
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
    /// Its reason, where its list has one.
    pub(crate) why: String,
    /// The list's optional `[key:]` columns it has, as written, `key:
    /// value`, in order.
    pub(crate) keyed: Vec<String>,
    /// Whether it is a debt: its last day and the roadmap row that ends
    /// it, each of which C-LISTS-1 holds.
    pub(crate) debt: bool,
    /// The owner's grant it cites, as written: `Q-<n>`.
    pub(crate) granted: Option<String>,
}

/// The columns the list `text` declares, each as its declaration writes
/// it -- a name, `#<unit>` for a figure, `[<key>:]` for a keyed column --
/// in order; none where its declaration does not read, which is C-LISTS-1's
/// finding. What a rule that reads a list by its columns' order holds the
/// list's declaration to.
pub(crate) fn columns_declared(text: &str) -> Option<Vec<String>> {
    declared(text, false).ok().map(|declaration| {
        declaration
            .columns
            .iter()
            .map(|column| match column {
                Column::Named(name) => name.clone(),
                Column::Figure(unit) => format!("#{unit}"),
                Column::Keyed(key) => format!("[{key}:]"),
            })
            .collect()
    })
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
                named: row.named().map(str::to_owned).collect(),
                why: row.why,
                debt: row.until.is_some() && row.ended_by.is_some(),
                keyed: row.keyed,
                granted: row.granted,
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
            Column::Named(named) if named != WHY => Some(named),
            _ => None,
        })
        .position(|named| named == name)?;
    Some(
        rows(text, &declared_as)
            .0
            .into_iter()
            .filter_map(|row| {
                row.named()
                    .nth(index)
                    .map(|value| (row.line, value.to_owned()))
            })
            .collect(),
    )
}

/// A finding of the rule `rule` at `line` of `path`.
pub(crate) fn finding(rule: &'static str, path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule,
        message,
    }
}

/// A finding of the rule of the lists' rows at a row's `line` and
/// `column`, as a reader of a table places what it refuses.
fn placed(path: &str, line: u64, column: u64, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line: usize::try_from(line).unwrap_or(usize::MAX),
        column: usize::try_from(column).unwrap_or(usize::MAX),
        rule: ROWS_ID,
        message,
    }
}

/// What a row is about, said on one line.
fn said(row: &Row) -> String {
    row.named().collect::<Vec<_>>().join(" ")
}

/// The scope a row of a list that declares `# whole:` excepts, said as it
/// is written: its keyed columns, or [`WHOLE`] where it has none.
fn scope(row: &Row) -> String {
    if row.keyed.is_empty() {
        WHOLE.to_owned()
    } else {
        row.keyed.join(" ")
    }
}

/// The rows of the list at `path` that name no scope, though the list
/// declares that a row excepts the whole of its subject in `unit`
/// (`# whole:`): each row says [`WHOLE`] or one of its keyed columns,
/// so that a row whose keyed column was left out is refused and never read
/// as the whole (CONTRIBUTING §7; archreview-r29 R29-9, where a row meant
/// for one line excepted 349).
fn unscoped(path: &str, unit: &str, declaration: &Declaration, rows: &[Row]) -> Vec<Finding> {
    let keys: Vec<String> = declaration
        .keys()
        .map(|key| format!("`{key}: ...`"))
        .collect();
    rows.iter()
        .filter(|row| row.keyed.is_empty() && !row.whole)
        .map(|row| {
            finding(
                ROWS_ID,
                path,
                row.line,
                format!(
                    "{} names no scope: write `{}` after its subject where it excepts all its \
                     {unit}, or {} for the part it excepts",
                    said(row),
                    WHOLE,
                    keys.join(" or ")
                ),
            )
        })
        .collect()
}

/// Every place of the change's last tree that breaks [`ROWS`]: what the
/// tree alone says, on any day.
fn held_rows(last: &LastTree<'_>) -> Vec<Finding> {
    let (tree, today) = (last.tree, last.today);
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
        roadmap: text(ROADMAP).map(|text| atomos_roadmap::milestones(&text)),
        questions: text(QUESTIONS).map(|text| questions(&text)),
    };
    let mut findings = Vec::new();
    for (path, text) in listed {
        let open = open(path);
        let declaration = match declared(&text, open) {
            Ok(declaration) => declaration,
            Err(wrong) => {
                findings.extend(wrong.iter().map(|wrong| match wrong {
                    Wrong::At { at, why } => placed(path, at.line(), at.column(), why.to_string()),
                    Wrong::Lacks(_) => finding(ROWS_ID, path, 0, wrong.to_string()),
                }));
                continue;
            }
        };
        let (rows, wrong) = rows(&text, &declaration);
        findings.extend(wrong.into_iter().map(|refused| {
            placed(
                path,
                refused.at.line(),
                refused.at.column(),
                refused.misfit.to_string(),
            )
        }));
        if let Some(unit) = &declaration.whole {
            findings.extend(unscoped(path, unit, &declaration, &rows));
        }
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
                    .wrong(row, excepted)
                    .into_iter()
                    .map(|why| finding(ROWS_ID, path, row.line, why)),
            );
        }
    }
    findings.extend(carried::held(tree, today, &|subject, carrier| {
        records.row_wrong(subject, carrier)
    }));
    findings
}

/// What a row's debt and grant are read against.
struct Records {
    /// Each of the roadmap's rows that can end a debt, where the tree has
    /// the roadmap: [`atomos_roadmap::milestones`].
    roadmap: Option<BTreeMap<String, Milestone>>,
    /// The owner's questions, where the tree has them.
    questions: Option<BTreeMap<String, Question>>,
}

impl Records {
    /// What is wrong with `row`'s debt and grant, a row of an exception list
    /// where `excepted`.
    fn wrong(&self, row: &Row, excepted: bool) -> Vec<String> {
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
        if let Some(until) = row.until.as_deref()
            && Day::written(until).is_none()
        {
            wrong.push(format!(
                "until: {until} is no day of the calendar, written YYYY-MM-DD"
            ));
        }
        if let Some(ended_by) = &row.ended_by {
            wrong.extend(self.row_wrong(&subject, ended_by));
        }
        if let Some(grant) = &row.granted {
            wrong.extend(self.grant_wrong(grant));
        }
        wrong
    }

    /// What is wrong with the row `ended_by` that ends `subject`.
    fn row_wrong(&self, subject: &str, ended_by: &str) -> Option<String> {
        if !atomos_roadmap::is_id(ended_by) {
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
                "{subject} is ended by {ended_by}, which no milestone of the roadmap holds: name \
                 the row whose work ends it"
            )),
            Some(Milestone {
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
            Some(Milestone {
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
            Some(Milestone { done: None, .. }) => Some(format!(
                "the roadmap's row {ended_by}, which ends {subject}, has no Done column: give the \
                 row its Days, Done and Source columns"
            )),
            Some(Milestone {
                done: Some(done), ..
            }) => match done.parse::<u32>() {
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

/// The crate a path counts to: its crate's directory, `crates/<name>` or
/// `crates/<place>/<name>` ([`crate::domains::in_crate`]), or its first
/// part where it is in no crate.
fn crate_of(path: &str) -> String {
    crate::domains::in_crate(path).map_or_else(
        || path.split('/').next().unwrap_or_default().to_owned(),
        |krate| krate.directory.to_owned(),
    )
}

/// The new name of every member that a `renamed` declaration of `trees`
/// gives one, by its name now ([`crate::domains::Declared`]).
fn renames(trees: [&Tree; 2]) -> BTreeMap<String, String> {
    trees
        .into_iter()
        .flat_map(|tree| crate::domains::declared(tree).0)
        .filter_map(|declared| {
            let renamed = declared.declaration.renamed?;
            Some((declared.package, renamed))
        })
        .collect()
}

/// The crate `path` counts to, one on both sides of the repository's move
/// (roadmap M3.82): a crate's by its name -- its folder's, or the name a
/// `renamed` declaration of either tree gives it ([`renames`]) -- wherever
/// it lies; anything else as [`crate_of`] says it.
fn crate_named(path: &str, renames: &BTreeMap<String, String>) -> String {
    crate::domains::in_crate(path).map_or_else(
        || crate_of(path),
        |krate| {
            renames
                .get(krate.folder)
                .cloned()
                .unwrap_or_else(|| krate.folder.to_owned())
        },
    )
}

/// Every place of the step `change` that breaks [`BASE`] against the tree
/// before it. A tree before it that declares no list at all is no step
/// this is asked about ([`declares`]).
fn held_against_before(change: &Change<'_>) -> Vec<Finding> {
    let lists_before = read_lists(change.before);
    // The owner's questions as the change's base has them: a question the
    // change itself writes and settles, in this step or an earlier one,
    // grants nothing (§15, only the owner grants).
    let questions = change
        .grants
        .under(&[QUESTIONS])
        .find(|(path, _)| *path == QUESTIONS)
        .map_or_else(BTreeMap::new, |(_, bytes)| {
            questions(&String::from_utf8_lossy(bytes))
        });
    // The grants the lists of the change's base cite: a grant is given for
    // what it comes with, never once more by a later commit that took its
    // row out and puts it back -- but the owner's standing grants.
    let cited = read_lists(change.grants);
    let now = by_the_list_before(read_lists(change.tree), &lists_before);
    let mut findings = Vec::new();
    let mut granted: BTreeMap<&str, BTreeMap<usize, u64>> = BTreeMap::new();
    for (path, read) in &now {
        let before = lists_before.get(path);
        let grants = Grants::of(path, cited.get(path), &questions);
        let mut found =
            against_the_list_before((path, change.tree, change.grants), read, before, &grants);
        found.sort();
        findings.extend(found);
        granted.insert(path, granted_rises(path, read, before, &grants));
    }
    let lists_parent = read_lists(change.parent);
    let renames = renames([change.before, change.tree]);
    findings.extend(figures_risen(
        (&lists_before, &lists_parent),
        &now,
        &granted,
        &renames,
    ));
    findings.extend(majors_held(
        &lists_before,
        &now,
        &crate::specification::Levels::read(change.tree),
    ));
    findings.extend(carried::put_back(change));
    findings
}

/// The step's lists `now`, each read by its declaration in the tree
/// before, from `lists_before`, where the step declares no longer what that
/// one declares ([`dropped`]): what a list may do is judged by the
/// declaration before, never by the step's alone, so that a figure
/// redeclared as a name still counts to its crate's sum. A list the tree
/// before has not, or whose figures the step keeps, stands as the step
/// reads it.
fn by_the_list_before(
    now: BTreeMap<String, Read>,
    lists_before: &BTreeMap<String, Read>,
) -> BTreeMap<String, Read> {
    now.into_iter()
        .map(|(path, read)| {
            let redeclared = lists_before.get(&path).map_or_else(Vec::new, |before| {
                dropped(&before.declaration, &read.declaration)
            });
            let read = match lists_before.get(&path) {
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
/// read by the list's own, so that no row of the step leaves the
/// comparison with the list before; and those lines.
fn read_by(read: &Read, declaration: &Declaration) -> (Vec<Row>, Vec<usize>) {
    let (by_the_declaration, misread) = rows(&read.text, declaration);
    let lines: BTreeSet<usize> = by_the_declaration.iter().map(|row| row.line).collect();
    let mut every: Vec<Row> = read
        .rows
        .iter()
        .filter(|row| !lines.contains(&row.line))
        .cloned()
        .chain(by_the_declaration)
        .collect();
    every.sort_by_key(|row| row.line);
    (every, misread.iter().map(Refused::line).collect())
}

/// What of the declaration before, `before`, the step's, `now`, declares
/// no longer, each said as written: a figure `#<unit>`, a keyed column
/// `[<key>:]`, the `# whole:` line or a subject of `# subjects:` -- each a
/// way the rules hold the list's rows, which the step cannot switch off by
/// declaring otherwise.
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
    // What a column names holds its rows to the tree (C-LISTS-3): a
    // subject dropped or changed would let a row outlive its subject.
    dropped.extend(
        before
            .subjects
            .iter()
            .filter(|subject| !now.subjects.contains(subject))
            .map(|subject| format!("the subject `{}: {}`", subject.column, subject.kind)),
    );
    dropped
}

/// What each row of `read`, the list at `path`, the owner granted in the
/// change may raise its figure by, by its line: its rise over the row of
/// its identity in the list before, `before` ([`identity`]), or its whole
/// figure where the row is new -- a standing grant gives the figure of a
/// row added alone, never a rise of a row before ([`Grants::given`]).
fn granted_rises(
    path: &str,
    read: &Read,
    before: Option<&Read>,
    grants: &Grants,
) -> BTreeMap<usize, u64> {
    read.rows
        .iter()
        .filter_map(|row| {
            let (_, figure) = row.figure.as_ref()?;
            let was = before.and_then(|before| {
                before
                    .rows
                    .iter()
                    .find(|was| identity(path, was) == identity(path, row))
            });
            let granted = if was.is_some() {
                grants.fresh(row)
            } else {
                grants.given(row)
            };
            let was = was
                .and_then(|was| was.figure.as_ref())
                .map_or(0, |(_, figure)| *figure);
            granted.then(|| (row.line, figure.saturating_sub(was)))
        })
        .collect()
}

/// What counts as the owner's grant for a row added or widened in a list:
/// a settled question that names the list by its path, `ci/<name>.tsv`,
/// and that the base's list cites on no row -- a grant given for what it
/// comes with -- or one of the owner's standing grants of the list
/// ([`STANDING`]), cited on the base's rows or not.
struct Grants<'a> {
    /// The list's path, which the question names.
    name: &'a str,
    /// The grants the list cites in the change's base.
    cited: BTreeSet<&'a str>,
    /// The owner's questions as the base has them.
    questions: &'a BTreeMap<String, Question>,
}

impl<'a> Grants<'a> {
    /// The grants of the list at `path`, as the change's base has it:
    /// `cited`.
    fn of(
        path: &'a str,
        cited: Option<&'a Read>,
        questions: &'a BTreeMap<String, Question>,
    ) -> Self {
        Grants {
            name: path,
            cited: cited.map_or_else(BTreeSet::new, |cited| {
                cited
                    .rows
                    .iter()
                    .filter_map(|row| row.granted.as_deref())
                    .collect()
            }),
            questions,
        }
    }

    /// Whether `grant` is settled on the base and names the list -- for
    /// the units without a profile of their own ([`UNPROFILED`]), also
    /// cites the owner's answer and one of its `SELinux` carriers, as the
    /// list's refusal says.
    fn settled(&self, grant: &str) -> bool {
        self.questions.get(grant).is_some_and(|question| {
            !question.open
                && question.text.contains(self.name)
                && (self.name != UNPROFILED
                    || (question.text.contains(UNPROFILED_ANSWER)
                        && UNPROFILED_CARRIERS
                            .iter()
                            .any(|carrier| question.text.contains(carrier))))
        })
    }

    /// Whether `row` cites a grant the base's list cites on no row and no
    /// standing grant: the grant a list's kind or declaration changes by,
    /// a row's figure rises by, and a row is widened by.
    fn fresh(&self, row: &Row) -> bool {
        row.granted.as_deref().is_some_and(|grant| {
            !self.cited.contains(grant) && self.standing(grant).is_none() && self.settled(grant)
        })
    }

    /// The standing grant of the list that `grant` is ([`STANDING`]),
    /// where it is one.
    fn standing(&self, grant: &str) -> Option<&'static Standing> {
        STANDING
            .iter()
            .find(|standing| standing.list == self.name && standing.grant == grant)
    }

    /// Whether `row` cites one of the list's standing grants settled on the
    /// base, `widens` a debt where asked for, is a debt where the grant
    /// gives debts alone, ends no later than the grant's last day, and is
    /// one of the rows it grants where it names them, a debt widened --
    /// whose question then need not name the list ([`Standing::rows`]).
    fn stands(&self, row: &Row, widens: bool) -> bool {
        row.granted.as_deref().is_some_and(|grant| {
            self.standing(grant).is_some_and(|standing| {
                (standing.widens || !widens)
                    && (!standing.dated || (row.until.is_some() && row.ended_by.is_some()))
                    && standing.last.is_none_or(|last| {
                        row.until
                            .as_deref()
                            .and_then(Day::written)
                            .zip(Day::written(last))
                            .is_some_and(|(until, last)| until <= last)
                    })
                    && match standing.rows {
                        Some(rows) => {
                            widens
                                && rows
                                    .iter()
                                    .any(|named| named.split('\t').eq(identity(self.name, row)))
                                && self
                                    .questions
                                    .get(grant)
                                    .is_some_and(|question| !question.open)
                        }
                        None => self.settled(grant),
                    }
            })
        })
    }

    /// Whether `row`, a row added, cites a grant given for it. The list of
    /// known reds' standing grants -- [`quarantine::GRANT`] the flaky
    /// tests', [`quarantine::LANDED_GRANT`] the reds landed until 1.0
    /// (decision 0438) -- are held by C-QUARANTINE-1 over the same rows in
    /// the same run: each row's proof, owner, debt of at most seven days,
    /// its kind's grant alone, and its entry in the ledger, never a second
    /// for the same cause.
    fn given(&self, row: &Row) -> bool {
        self.fresh(row) || self.stands(row, false)
    }

    /// Whether `row` cites a grant given for widening `was`, its row in
    /// the list before: a fresh grant, or a standing grant of debts widened
    /// ([`Standing::widens`]) where the row stays a debt, its keyed columns
    /// kept -- never a debt dropped or made data, which only its paying
    /// ends -- and, under a grant that names its rows, its roadmap row kept
    /// too ([`Standing::rows`]).
    fn given_widening(&self, row: &Row, was: &Row) -> bool {
        self.fresh(row)
            || (row.until.is_some()
                && row.ended_by.is_some()
                && row.keyed == was.keyed
                && (row.ended_by == was.ended_by || !self.names_rows(row))
                && self.stands(row, true))
    }

    /// Whether `row` cites a standing grant of the list that names the rows
    /// it grants ([`Standing::rows`]).
    fn names_rows(&self, row: &Row) -> bool {
        row.granted
            .as_deref()
            .and_then(|grant| self.standing(grant))
            .is_some_and(|standing| standing.rows.is_some())
    }

    /// Why `row`, a breach the list before had not, stands by nothing the
    /// owner gave for it -- in the list of what is on its way out, no
    /// decision of his it names ([`Self::decided`]); in any other, no grant
    /// ([`Self::given`]), said in the list of the units without a profile
    /// of their own ([`UNPROFILED`]) with the way it is ended -- or none
    /// where it stands.
    fn refused(&self, row: &Row) -> Option<String> {
        if self.name == crate::obsolete::LIST {
            (!self.decided(row)).then(|| {
                format!(
                    "{} is a breach the list before had not, under no decision of the owner's: \
                     name a question the base holds settled, or a decision registered, which \
                     stands for his grant (Q-657)",
                    said(row)
                )
            })
        } else if self.name == UNPROFILED {
            (!self.given(row)).then(|| {
                format!(
                    "{} is a unit without a profile of its own the list before had not: a new \
                     unit without one enters the list only by a settled question that cites \
                     D-20261231-1857-3, with its SELinux carrier (D-20270101-0213); a \
                     unit added stands only by the owner's grant, granted: Q-<n>, a settled \
                     question that names {UNPROFILED} and that the list cites nowhere else",
                    said(row)
                )
            })
        } else {
            (!self.given(row))
                .then(|| ungranted(row, self.name, "is a breach the list before had not"))
        }
    }

    /// Whether `row`, a row of the list of what is on its way out,
    /// [`crate::obsolete::LIST`], stands under the owner's decision it names
    /// in its own column: his rule grants each row that meets it (Q-657,
    /// D-20261224-1413-4), so the decision stands for the grant -- a
    /// question settled on the base, or a registered decision, whose entry
    /// in the base's register the contract stage's job `contract/obsolete`
    /// proves over the same rows, with every other condition of the rule.
    /// A row added alone: a day moved later is the owner's own grant, and a
    /// list redeclared his to grant, as on every list.
    fn decided(&self, row: &Row) -> bool {
        match row.named().nth(2).and_then(crate::obsolete::Decision::of) {
            Some(crate::obsolete::Decision::Question(id)) => self
                .questions
                .get(&id)
                .is_some_and(|question| !question.open),
            Some(crate::obsolete::Decision::Registered(_)) => true,
            None => false,
        }
    }
}

/// The findings of the list `read` at `path` against the list before it,
/// `before`.
///
/// Rows are matched by their identity ([`identity`]), each row before to
/// one row of the step. A
/// row of the step that matches none is new: in a list the tree before
/// has, it is a breach more, unless it takes the place of a row gone with
/// every other column the same -- a subject renamed, its debt, grant,
/// reason and keyed columns kept -- or the owner granted it. A list held
/// before as exceptions that declares itself data stands only by a grant on
/// one of its rows. A list the tree before has not is new as a whole
/// (decision 0279 §6: a new check lists its breaches as debts), and only a
/// grant in it is asked for. A debt whose columns go where its list's
/// rule proves from the step's tree `tree` and the change's base `base`
/// that its breach is over ([`PAID`]) is paid, and no breach made data.
fn against_the_list_before(
    (path, tree, base): (&str, &Tree, &Tree),
    read: &Read,
    before: Option<&Read>,
    grants: &Grants,
) -> Vec<Finding> {
    let held = !open(path);
    let breach = |row: &Row| is_breach(read.declaration.kind, held, row);
    let mut findings = Vec::new();
    let Some(before) = before else {
        return granted_in_a_new_list(path, read, grants);
    };
    let was_breach = |row: &Row| is_breach(before.declaration.kind, held, row);
    if held
        && before.declaration.kind == Kind::Exceptions
        && read.declaration.kind == Kind::Data
        && !read.rows.iter().any(|row| grants.fresh(row))
    {
        findings.push(finding(
            BASE_ID,
            path,
            0,
            format!(
                "declares itself data, which the list before held as exceptions: a list of breaches \
                 no longer held is the owner's to grant -- cite granted: Q-<n> on a row, a settled \
                 question that names {path} and that the list cites nowhere else"
            ),
        ));
    }
    findings.extend(redeclared(path, read, grants));
    // Whole by the declaration before as well as the step's: a `# whole:`
    // dropped together with its keyed column switches no check off.
    let whole = before.declaration.whole.is_some() || read.declaration.whole.is_some();
    let mut found =
        |row: &Row, message: String| findings.push(finding(BASE_ID, path, row.line, message));
    let mut unmatched: BTreeMap<Vec<&str>, Vec<&Row>> = BTreeMap::new();
    for row in &before.rows {
        unmatched.entry(identity(path, row)).or_default().push(row);
    }
    let mut added = Vec::new();
    for row in &read.rows {
        let was = unmatched
            .get_mut(&identity(path, row))
            .and_then(|rows| (!rows.is_empty()).then(|| rows.remove(0)));
        match was {
            Some(was) => {
                let settled = was_breach(was)
                    && !breach(row)
                    && paid(
                        path,
                        Paying {
                            base,
                            tree,
                            before: (&before.text, was.line),
                            now: (&read.text, row.line),
                        },
                    );
                if !settled
                    && let Some(message) = widened(row, was, (breach(row), was_breach(was)), whole)
                        .or_else(|| ceiling_widened(path, row, was))
                    && !grants.given_widening(row, was)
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
        if let Some(at) = gone
            .iter()
            .position(debt)
            .filter(|_| !UNRENAMED.contains(&path))
        {
            gone.remove(at);
        } else if let Some(message) = grants.refused(row) {
            found(row, message);
        }
    }
    findings
}

/// The findings of the list `read` at `path` where it declares no longer
/// what the list before declares ([`dropped`]): unless a row cites the
/// owner's grant for it in `grants` -- a column is renamed or dropped
/// openly, by a grant -- and, grant or none, each row the declaration
/// before cannot read, so that a grant for a declaration carries no row
/// past it.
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
                    "is no row by the declaration before, which the step declares no longer ({}): \
                     change the declaration alone, its rows as they read, and the rows after it",
                    redeclared.join(", ")
                ),
            )
        })
        .collect();
    if !redeclared.is_empty() && !read.rows.iter().any(|row| grants.fresh(row)) {
        findings.push(finding(
            BASE_ID,
            path,
            0,
            format!(
                "declares no longer {}, which the list before declares: its declaration holds the \
                 list's rows, and a column renamed or dropped is the owner's to grant -- write the \
                 new declaration with granted: Q-<n> on a row, a settled question that names \
                 {path} and that the list cites nowhere else",
                redeclared.join(", ")
            ),
        ));
    }
    findings
}

/// Every row of `read`, the list at `path` that the tree before has not,
/// that stands by a grant the owner did not give: in a new list a grant is
/// all that is asked for (decision 0279 §6).
fn granted_in_a_new_list(path: &str, read: &Read, grants: &Grants) -> Vec<Finding> {
    read.rows
        .iter()
        .filter(|row| row.granted.is_some() && !row.is_debt() && !grants.given(row))
        .map(|row| {
            finding(
                BASE_ID,
                path,
                row.line,
                ungranted(row, grants.name, "stands in a list the tree before had not"),
            )
        })
        .collect()
}

/// What a row added without the owner's grant is told.
fn ungranted(row: &Row, name: &str, what: &str) -> String {
    format!(
        "{} {what}: end a breach instead, or cite the owner's grant beside it, granted: Q-<n>, a \
         settled question that names {name} and that the list cites nowhere else",
        said(row)
    )
}

/// How `row` widens `was`, its subject's row before, where it does: a
/// later last day, a last day dropped, the debt tied to another roadmap
/// row -- which may end later, and whose order the rule cannot know -- a
/// keyed column changed in a list
/// whose rows except a `whole` -- `lines: 3-9` dropped excepts the file;
/// a row the base excepted whole that names a part of it narrows -- or a
/// breach made data; `breaches` says whether each is a breach.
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
                "moves the last day of {subject} from {earlier} to {later} against the list \
                 before: a later day is {grant}"
            ));
        }
        (Some(earlier), None) => {
            return Some(match row.until.as_deref() {
                None => format!(
                    "drops the last day of {subject}, {earlier} in the list before: a breach \
                     without end is {grant}"
                ),
                Some(written) => format!(
                    "writes the last day of {subject} as `{written}`, which is no day, where the \
                     list before ends it on {earlier}: a last day no later than {earlier} is \
                     written `YYYY-MM-DD`, and a later one is {grant}"
                ),
            });
        }
        _ => {}
    }
    if let Some(earlier) = &was.ended_by
        && row.ended_by.as_ref() != Some(earlier)
    {
        return Some(format!(
            "ties {subject} to {} where the list before ends it by {earlier}: another row to end \
             it, perhaps a later one, is {grant}",
            row.ended_by.as_deref().unwrap_or("no row")
        ));
    }
    // A row the base excepted whole may name any part of it: that narrows.
    if whole && row.keyed != was.keyed && !was.keyed.is_empty() {
        return Some(format!(
            "changes what {subject} excepts from `{}` in the list before to `{}`: a row without \
             its keyed column excepts the whole, and a wider exception is {grant}",
            scope(was),
            scope(row)
        ));
    }
    (was_breach && !breach).then(|| {
        format!(
            "makes {subject} data, which the list before held as a breach: end the breach and take \
             the row off, or it is {grant}"
        )
    })
}

/// What a crate's figure of one unit sums to, over every list that counts
/// that unit.
#[derive(Default)]
struct Sum<'a> {
    /// On the step's tree.
    head: u64,
    /// On the tree before.
    before: u64,
    /// What the rows of the crate the owner granted in this change raised
    /// it by.
    granted: u64,
    /// The first row of the crate on the step's tree: its list and line.
    first: Option<(&'a str, usize)>,
    /// The crate as the change's tree has it ([`crate_of`]).
    shown: String,
}

/// Each crate's figure of each unit, summed over the lists `lists`, a
/// crate by its name, `renames` the new names the trees declare
/// ([`crate_named`]).
fn figures(
    lists: &BTreeMap<String, Read>,
    renames: &BTreeMap<String, String>,
) -> BTreeMap<(String, String), u64> {
    let mut sums: BTreeMap<(String, String), u64> = BTreeMap::new();
    for read in lists.values() {
        for row in &read.rows {
            if let Some((unit, figure)) = &row.figure {
                let sum = sums
                    .entry((unit.clone(), crate_named(&row.first, renames)))
                    .or_default();
                *sum = sum.saturating_add(*figure);
            }
        }
    }
    sums
}

/// The findings of every crate whose figure rose against the tree before
/// by more than its rows granted in the change raised it (`granted`, each
/// row's rise by its line, by list). The tree before is read twice: as the
/// step is compared with it, `lists_before`, and as Git holds it,
/// `lists_parent`; a figure before is the smaller of the two, so that a
/// list taken out or broken by an earlier commit and put back from the
/// base raises no sum beyond what the tree before reached. A subject a
/// list before excepted whole in a unit (`# whole:`) and now counted in it
/// is narrowed, not risen: it counts to neither sum. A crate is the same
/// before and after the step by its name, `renames` the new names the
/// trees declare ([`crate_named`]): across the move's own commit too.
fn figures_risen(
    (lists_before, lists_parent): (&BTreeMap<String, Read>, &BTreeMap<String, Read>),
    now: &BTreeMap<String, Read>,
    granted: &BTreeMap<&str, BTreeMap<usize, u64>>,
    renames: &BTreeMap<String, String>,
) -> Vec<Finding> {
    let mut whole: BTreeSet<(&str, &str)> = BTreeSet::new();
    for (path, read) in lists_before {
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
                .entry((unit.clone(), crate_named(&row.first, renames)))
                .or_default();
            sum.shown = crate_of(&row.first);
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
    let parent = figures(lists_parent, renames);
    for (key, figure) in figures(lists_before, renames) {
        let reached = parent.get(&key).copied().unwrap_or_default();
        sums.entry(key).or_default().before = figure.min(reached);
    }
    sums.iter()
        .filter(|(_, sum)| sum.head > sum.before.saturating_add(sum.granted))
        .filter_map(|((unit, _), sum)| {
            let (path, line) = sum.first?;
            let krate = &sum.shown;
            Some(finding(
                BASE_ID,
                path,
                line,
                format!(
                    "raises the {unit} of {krate} from {} to {} against the tree before, summed over \
                     every list that counts them, {} of them granted: lower them, or cite the \
                     owner's grant on the rows that raise them, granted: Q-<n>, a settled question \
                     that names their list and that it cites nowhere else",
                    sum.before, sum.head, sum.granted
                ),
            ))
        })
        .collect()
}

/// The list of the mutation scores of the modules the table of levels
/// names apart from their crates (roadmap M0.133), which `cargo xtask
/// continuous import` alone writes ([`WRITTEN`]).
const MODULE_SCORES: &str = "ci/mutation-module-scores.tsv";

/// A module's level and score in a row of [`MODULE_SCORES`] read as
/// `read`: its `level` and `score` columns, by the declaration its rows
/// were read by -- the list before's, where the step declares no longer
/// what that one declares ([`by_the_list_before`]).
fn level_and_score<'r>(
    read: &Read,
    before: &Declaration,
    row: &'r Row,
) -> Option<(&'r str, &'r str)> {
    let declaration = if read.redeclared.is_empty() {
        &read.declaration
    } else {
        before
    };
    let named: Vec<&str> = declaration
        .columns
        .iter()
        .filter_map(|column| match column {
            Column::Named(name) if name != WHY => Some(name.as_str()),
            Column::Named(_) | Column::Figure(_) | Column::Keyed(_) => None,
        })
        .collect();
    let at = |name: &str| named.iter().position(|column| *column == name);
    let (level, score) = (at("level")?, at("score")?);
    let cells: Vec<&str> = row.named().collect();
    Some((*cells.get(level)?, *cells.get(score)?))
}

/// A score as [`MODULE_SCORES`] writes it, a per cent to two places, in
/// hundredths of a per cent; none where it is no such figure.
fn hundredths(score: &str) -> Option<u64> {
    let (whole, part) = score.split_once('.').unwrap_or((score, "00"));
    if whole.is_empty()
        || part.len() != 2
        || !whole
            .bytes()
            .chain(part.bytes())
            .all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    whole
        .parse::<u64>()
        .ok()?
        .checked_mul(100)?
        .checked_add(part.parse().ok()?)
}

/// The findings of every row of [`MODULE_SCORES`] before, of a module
/// levelled major, that the step `now` lowers or takes away (section 7a
/// rule 11; roadmap M0.133; the coordinator's ruling on integritydepth's
/// review 2, decision 2 (a)): a major module's score only rises, and the
/// import keeps the row of a fall and says it as a find -- so a commit that
/// writes it lower, or as another level, or drops it, resets the ratchet by
/// hand. A row is held while the step's table of levels, `levels`, still
/// levels its module major apart from its crate, or holds no table at all
/// (a checkout without the book, whose rows the import keeps): a module
/// levelled otherwise is the import's to write anew or drop. Class B: a
/// budget, like the figures held.
fn majors_held(
    lists_before: &BTreeMap<String, Read>,
    now: &BTreeMap<String, Read>,
    levels: &crate::specification::Levels,
) -> Vec<Finding> {
    let Some(before) = lists_before.get(MODULE_SCORES) else {
        return Vec::new();
    };
    let now = now.get(MODULE_SCORES);
    let held = |module: &str| {
        levels.is_empty()
            || matches!(levels.row(module),
                Some((row, crate::specification::Level::Major)) if row == module)
    };
    let ratchet = "a major module's score only rises, and only the import writes it: it keeps the \
                   row of a fall and says the fall as a find (\u{a7}7a rule 11; roadmap M0.133)";
    let mut findings = Vec::new();
    for was in &before.rows {
        let Some((level, score)) = level_and_score(before, &before.declaration, was) else {
            continue;
        };
        let Some(floor) = hundredths(score) else {
            continue;
        };
        if level != "major" || !held(&was.first) {
            continue;
        }
        let kept = now.and_then(|read| {
            read.rows
                .iter()
                .find(|row| row.first == was.first)
                .map(|row| (row, level_and_score(read, &before.declaration, row)))
        });
        match kept {
            None => findings.push(finding(
                BASE_ID,
                MODULE_SCORES,
                0,
                format!(
                    "drops the row of {}, a module the table of levels levels major, whose score \
                     was {score} % against the tree before: {ratchet}",
                    was.first
                ),
            )),
            Some((row, cells)) => {
                let (level_now, score_now) = cells.unwrap_or(("", ""));
                if level_now != "major" || hundredths(score_now).is_none_or(|now| now < floor) {
                    findings.push(finding(
                        BASE_ID,
                        MODULE_SCORES,
                        row.line,
                        format!(
                            "lowers the row of {}, a module the table of levels levels major, \
                             from {level} {score} % to {level_now} {score_now} % against the tree \
                             before: {ratchet}",
                            was.first
                        ),
                    ));
                }
            }
        }
    }
    findings
}

/// Every last day the step `change` writes -- a row whose subject and day
/// the list before has not -- before the day the step was written
/// ([`Change::written`]), or later than its list's horizon after it: the
/// tree's verdict, the same whatever day it is judged on. A day the step
/// keeps -- in a list it leaves as it was, or a row it leaves -- was
/// judged where it was written; the change as a whole, which no one day
/// wrote, is judged by its steps alone.
fn outside_horizon(change: &Change<'_>) -> Vec<Finding> {
    let Some(written) = change.written else {
        return Vec::new();
    };
    let before = read_lists(change.before);
    let mut findings = Vec::new();
    for (path, read) in read_lists(change.tree) {
        if before.get(&path).is_some_and(|list| list.text == read.text) {
            continue;
        }
        let kept: BTreeSet<(&Subject, &str)> =
            before.get(&path).map_or_else(BTreeSet::new, |list| {
                list.rows
                    .iter()
                    .filter_map(|row| Some((&row.subject, row.until.as_deref()?)))
                    .collect()
            });
        let bound = horizon(&path);
        let latest = bound.after(written);
        for row in &read.rows {
            let Some(until) = row.until.as_deref() else {
                continue;
            };
            if kept.contains(&(&row.subject, until)) {
                continue;
            }
            let why = match Day::written(until) {
                Some(day) if day > latest => format!(
                    "more than {bound} after {written}, the day it was written: a debt of this \
                     list ends soon after it is written"
                ),
                Some(day) if day < written => format!(
                    "before {written}, the day it was written: a debt ends on the day it is \
                     written or after it, never before"
                ),
                _ => continue,
            };
            findings.push(finding(
                ROWS_ID,
                &path,
                row.line,
                format!(
                    "{} stands until {until}, {why} -- set until: from {written} to {latest}",
                    said(row)
                ),
            ));
        }
    }
    findings
}

/// A debt past its last day: what a landing and a release refuse, never a
/// block's stages (decision 0412 point 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expired {
    /// Its list.
    pub path: String,
    /// Its line there, from one.
    pub line: usize,
    /// What it excepts, said on one line.
    pub subject: String,
    /// Its keyed columns, which tell two rows of one subject apart.
    pub keyed: Vec<String>,
    /// Its last day.
    pub until: Day,
}

impl std::fmt::Display for Expired {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}:{}: {} expired on {}: end the breach and take the row off -- a later day is the \
             owner's to grant (granted: Q-<n>)",
            self.path, self.line, self.subject, self.until
        )
    }
}

/// Every debt of a list of `tree` whose last day was before `today`, in
/// the order of the lists and their lines: the one judgement of the
/// calendar over the lists, which `cargo xtask validate fold` makes where a
/// block lands and the release tier where a release is made (decision 0412
/// point 6). A last day that is no day is C-LISTS-1's, in every stage.
#[must_use]
pub fn expired(tree: &Tree, today: Day) -> Vec<Expired> {
    let mut found = Vec::new();
    for (path, read) in read_lists(tree) {
        for row in &read.rows {
            if let Some(until) = row.until.as_deref().and_then(Day::written)
                && until < today
            {
                found.push(Expired {
                    path: path.clone(),
                    line: row.line,
                    subject: said(row),
                    keyed: row.keyed.clone(),
                    until,
                });
            }
        }
    }
    found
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

    use super::{BASE, ROWS, crate_named, crate_of, ending, reads};
    use crate::{Change, Day, Tree};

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
        let (base, now) = (tree(base), tree(now));
        let change = Change {
            before: &base,
            parent: &base,
            tree: &now,
            grants: &base,
            earlier: &[&base],
            // The comparison counts no day: any day stands.
            today: crate::Day::from_unix_days(0),
            written: None,
        };
        let grown = BASE.compared.expect("C-LISTS-2 compares").grown;
        grown(&change).iter().map(ToString::to_string).collect()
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
                    finding.contains("crates/new/src/x.rs is a breach the list before had not")
                }),
                "{:?}",
                found
            );
        }

        /// Property: any text as a list is read, every finding of either
        /// rule in that list or, where the base declares none, `ci/`, never
        /// a panic.
        /// Verifies: C-LISTS-1, C-LISTS-2
        #[test]
        fn any_list_is_read_without_a_panic(base in ".{0,300}", now in ".{0,300}") {
            let step = |name: &str, text: &str| {
                let mut tree = Tree::new();
                tree.insert("ci/a.tsv", text);
                crate::Step { name: name.to_owned(), tree, day: Some(Day::from_unix_days(20_809)) }
            };
            let base = step("the base", &base);
            let history = crate::History {
                start: Some(base.clone()),
                base,
                steps: vec![step("the change", &now)],
                today: Day::from_unix_days(20_809),
                based: BTreeSet::new(),
            };
            for finding in crate::check_history(crate::CHANGE_RULES, &history).findings {
                prop_assert!(
                    finding.path == "ci/a.tsv" || finding.path == "ci/",
                    "{}",
                    finding
                );
            }
        }
    }

    /// State transition over a line of commits (archreview-r47 R47-3): a
    /// row granted on the base, taken out by one commit and put back by a
    /// later one wider under the same grant, is a rise the grant was not
    /// given for; a list taken out and put back with a breach more is
    /// judged against the base's list. The oracle is C-LISTS-2's statement,
    /// that a grant is given for what it comes with and a list only falls.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_grant_is_not_given_again_by_a_row_taken_out_and_put_back() {
        let step = |name: &str, list: Option<&str>| {
            let mut tree = Tree::new();
            tree.insert(
                "docs/QUESTIONS.md",
                "| ID | Answer |\n|---|---|\n| Q-1 | granted for `ci/a.tsv` |\n",
            );
            tree.insert("ci/b.tsv", "# kind: data\n# columns:\tpath\twhy\nx\twhy\n");
            if let Some(list) = list {
                tree.insert("ci/a.tsv", list);
            }
            crate::Step {
                name: name.to_owned(),
                tree,
                day: Some(Day::written("2026-12-22").expect("a day")),
            }
        };
        let said = |steps: Vec<crate::Step>| -> Vec<String> {
            let base = step(
                "the base",
                Some(&figures([(0, 1, 2, true), (1, 1, 1, false)])),
            );
            let history = crate::History {
                start: Some(base.clone()),
                base,
                steps,
                today: Day::written("2026-12-22").expect("a day"),
                based: BTreeSet::new(),
            };
            crate::check_history(&[BASE], &history)
                .findings
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        let found = said(vec![
            step("first", Some(&figures([(1, 1, 1, false)]))),
            step(
                "second",
                Some(&figures([(0, 1, 5, true), (1, 1, 1, false)])),
            ),
        ]);
        for says in [
            "crates/c1/src/x0.rs is a breach the list before had not",
            "raises the lines of crates/c1 from 1 to 6",
        ] {
            assert!(
                found.iter().any(|finding| finding.contains(says)
                    && finding.ends_with("-- by second, against first (C-LISTS-2, \u{a7}10)")),
                "{says}: {found:?}"
            );
        }
        let found = said(vec![
            step("first", None),
            step(
                "second",
                Some(&figures([
                    (0, 1, 2, true),
                    (1, 1, 1, false),
                    (2, 2, 0, false),
                ])),
            ),
        ]);
        assert!(
            found.iter().any(|finding| finding.starts_with(
                "ci/a.tsv:5:0: crates/c2/src/x2.rs is a breach the list before had not"
            )),
            "{found:?}"
        );
    }

    /// State transition over a line of commits (toolsgrammar2's review,
    /// finding 4, the coordinator's ruling (c)): a debt row of a list of
    /// data renamed in its subject, its keyed columns kept, is the same
    /// debt, and so is one renamed in a keyed column alone, its subject
    /// kept, in a change of its own; renamed in its subject by one commit
    /// and in a keyed column by the next, each step passes against the tree
    /// before it, and the change as a whole, judged against its base, finds
    /// a breach the list before had not. The oracle is C-LISTS-2's
    /// statement: a subject renamed keeps its debt and its keyed columns, a
    /// keyed column changed widens only a row that excepts a whole, and no
    /// way through the trees in between leaves more than the base held.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_debt_renamed_a_part_at_a_time_is_judged_whole_against_its_base() {
        let list = |generator: &str, held: &str| {
            format!(
                "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[unmarked:]\t[held:]\twhy\n\
                 ci/a.lock\t{generator}\tci/a\tunmarked: the format's header\theld: {held}\t\
                 until: 2027-01-31\trow: M0.173\tthe pins\n"
            )
        };
        let step = |name: &str, generator: &str, held: &str| {
            let mut tree = Tree::new();
            tree.insert("ci/g.tsv", list(generator, held));
            crate::Step {
                name: name.to_owned(),
                tree,
                day: Some(Day::written("2026-12-29").expect("a day")),
            }
        };
        let said_from = |base: crate::Step, steps: Vec<crate::Step>| -> Vec<String> {
            let history = crate::History {
                start: Some(base.clone()),
                base,
                steps,
                today: Day::written("2026-12-29").expect("a day"),
                based: BTreeSet::new(),
            };
            crate::check_history(&[BASE], &history)
                .findings
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        let said = |steps: Vec<crate::Step>| {
            said_from(
                step(
                    "the base",
                    "cargo xtask oracles pin",
                    "cargo xtask oracles lay",
                ),
                steps,
            )
        };
        assert_eq!(
            said(vec![step(
                "the subject",
                "cargo xtask oracle update",
                "cargo xtask oracles lay",
            )]),
            Vec::<String>::new()
        );
        assert_eq!(
            said(vec![
                step(
                    "first",
                    "cargo xtask oracle update",
                    "cargo xtask oracles lay"
                ),
                step(
                    "second",
                    "cargo xtask oracle update",
                    "cargo xtask build oracles"
                ),
            ]),
            [
                "ci/g.tsv:3:0: ci/a.lock cargo xtask oracle update ci/a is a breach the list \
                 before had not: end a breach instead, or cite the owner's grant beside it, \
                 granted: Q-<n>, a settled question that names ci/g.tsv and that the list cites \
                 nowhere else -- by the change as a whole, against the base (C-LISTS-2, \u{a7}10)"
            ]
        );
        // The change of its own after the subject's: `held:` alone.
        assert_eq!(
            said_from(
                step(
                    "the base",
                    "cargo xtask oracle update",
                    "cargo xtask oracles lay",
                ),
                vec![step(
                    "the keyed column",
                    "cargo xtask oracle update",
                    "cargo xtask build oracles",
                )],
            ),
            Vec::<String>::new()
        );
    }

    /// State transition over three commits (archreview-r47 R47-3): a
    /// commit that leaves a list's declaration unread, and a later one
    /// that mends it with a breach more, is judged against the list as the
    /// base declares it -- not as a list new as a whole, whose rows are
    /// debts the rule does not ask about. The oracle is C-LISTS-2's
    /// statement, that a list only shrinks commit by commit.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_commit_that_breaks_a_list_is_no_way_past_it_for_the_next_that_mends_it_wider() {
        // Beside another list, which the tree keeps declaring throughout.
        let step = |name: &str, list: &str| {
            let mut tree = Tree::new();
            tree.insert("ci/a.tsv", list);
            tree.insert("ci/b.tsv", "# kind: data\n# columns:\tpath\twhy\nx\twhy\n");
            crate::Step {
                name: name.to_owned(),
                tree,
                day: Some(Day::written("2026-12-22").expect("a day")),
            }
        };
        let kept = figures([(0, 1, 2, false), (1, 1, 1, false)]);
        let base = step("the base", &kept);
        let history = crate::History {
            start: Some(base.clone()),
            base,
            steps: vec![
                step(
                    "broken",
                    &kept.replace("# kind: exceptions", "# kind: unknown"),
                ),
                step(
                    "mended",
                    &figures([(0, 1, 2, false), (1, 1, 1, false), (2, 2, 3, false)]),
                ),
            ],
            today: Day::written("2026-12-22").expect("a day"),
            based: BTreeSet::new(),
        };
        let found: Vec<String> = crate::check_history(&[BASE], &history)
            .findings
            .iter()
            .map(ToString::to_string)
            .collect();
        for says in [
            "ci/a.tsv:5:0: crates/c2/src/x2.rs is a breach the list before had not",
            "ci/a.tsv:5:0: raises the lines of crates/c2 from 0 to 3 against the tree before",
        ] {
            assert!(
                found.iter().any(|finding| finding.starts_with(says)
                    && finding.ends_with("-- by mended, against broken (C-LISTS-2, \u{a7}10)")),
                "{says}: {found:?}"
            );
        }
    }

    /// What [`BASE`] finds over a history from the base `base` through
    /// `steps`, each a name and its tree's lists, on 2026-12-22.
    fn judged(base: &[(&str, &str)], steps: &[(&str, &[(&str, &str)])]) -> Vec<String> {
        let step = |name: &str, lists: &[(&str, &str)]| {
            let mut tree = Tree::new();
            for (path, text) in lists {
                tree.insert(*path, *text);
            }
            crate::Step {
                name: name.to_owned(),
                tree,
                day: Some(Day::written("2026-12-22").expect("a day")),
            }
        };
        let base = step("the base", base);
        let history = crate::History {
            start: Some(base.clone()),
            base,
            steps: steps
                .iter()
                .map(|(name, lists)| step(name, lists))
                .collect(),
            today: Day::written("2026-12-22").expect("a day"),
            based: BTreeSet::new(),
        };
        crate::check_history(&[BASE], &history)
            .findings
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Whether `found` holds a finding that starts with `says` and ends
    /// with `by`.
    fn holds(found: &[String], says: &str, by: &str) -> bool {
        found
            .iter()
            .any(|finding| finding.starts_with(says) && finding.ends_with(by))
    }

    /// State transition over two commits, an attack on the last day: a
    /// commit that writes a debt's day as no day, and the next that writes
    /// a day later than the base's. Each step alone compares no two days;
    /// the change as a whole, judged against its base, moves the day. The
    /// oracle is C-LISTS-2's statement, that a later day is the owner's to
    /// grant, held of the change as of each commit.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_change_is_judged_as_a_whole_against_its_base_besides_each_commit() {
        let kept = figures([(0, 1, 2, false)]);
        let soon = kept.replace("until: 2027-01-31", "until: soon");
        let later = kept.replace("until: 2027-01-31", "until: 2027-03-01");
        let found = judged(
            &[("ci/a.tsv", &kept)],
            &[
                ("first", &[("ci/a.tsv", &soon)]),
                ("second", &[("ci/a.tsv", &later)]),
            ],
        );
        assert!(
            holds(
                &found,
                "ci/a.tsv:3:0: moves the last day of crates/c1/src/x0.rs from 2027-01-31 to \
                 2027-03-01 against the list before",
                "-- by the change as a whole, against the base (C-LISTS-2, \u{a7}10)"
            ),
            "{found:?}"
        );
        // A change that keeps to the base as a whole, and to each commit,
        // says nothing of it.
        let earlier = kept.replace("until: 2027-01-31", "until: 2027-01-20");
        assert_eq!(
            judged(
                &[("ci/a.tsv", &kept)],
                &[
                    ("first", &[("ci/a.tsv", &earlier)]),
                    ("second", &[("ci/a.tsv", &earlier)])
                ],
            ),
            Vec::<String>::new()
        );
    }

    /// State transition over two commits, an attack through a day that is
    /// no day: the commit that writes a debt's last day as text no day
    /// reads is found itself, so that no later commit moves the day from
    /// nothing. The oracle is C-LISTS-2's statement, that a debt's day only
    /// moves earlier but by the owner's grant.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_last_day_written_as_no_day_is_found_where_it_is_written() {
        let kept = figures([(0, 1, 2, false)]);
        let soon = kept.replace("until: 2027-01-31", "until: soon");
        let later = kept.replace("until: 2027-01-31", "until: 2027-03-01");
        let found = judged(
            &[("ci/a.tsv", &kept)],
            &[
                ("first", &[("ci/a.tsv", &soon)]),
                ("second", &[("ci/a.tsv", &later)]),
            ],
        );
        assert!(
            holds(
                &found,
                "ci/a.tsv:3:0: writes the last day of crates/c1/src/x0.rs as `soon`, which is no \
                 day, where the list before ends it on 2027-01-31",
                "-- by first, against the base (C-LISTS-2, \u{a7}10)"
            ),
            "{found:?}"
        );
    }

    /// State transition over two commits, an attack on a crate's sum: one
    /// commit moves a list's figure to a new list and takes the first out;
    /// the next puts the first back from the base -- or one commit takes
    /// the list out and the next writes its figure into another. The list put back is
    /// compared as the base held it, but the sum before is what the tree
    /// before reached: the crate's figure doubled is found where it
    /// doubled. The oracle is C-LISTS-2's statement, that a figure summed
    /// over its lists only falls but by the owner's grant.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_list_put_back_from_the_base_raises_no_sum_the_tree_before_did_not_reach() {
        let a = figures([(0, 1, 10, false)]);
        let b = "# kind: exceptions\n# columns:\tpath\t#lines\twhy\n\
                 crates/c1/src/y0.rs\t10\tuntil: 2027-01-31\trow: M0.8\twhy\n";
        let found = judged(
            &[("ci/a.tsv", &a)],
            &[
                ("first", &[("ci/b.tsv", b)]),
                ("second", &[("ci/a.tsv", &a), ("ci/b.tsv", b)]),
            ],
        );
        assert!(
            holds(
                &found,
                "ci/a.tsv:3:0: raises the lines of crates/c1 from 10 to 20 against the tree before",
                "-- by second, against first (C-LISTS-2, \u{a7}10)"
            ),
            "{found:?}"
        ); // The list taken out, and its figure written into another while
        // the step still lacks it: the base's list counts to no sum.
        let found = judged(
            &[("ci/a.tsv", &a)],
            &[
                ("first", &[("ci/c.tsv", &figures([]))]),
                ("second", &[("ci/b.tsv", b), ("ci/c.tsv", &figures([]))]),
            ],
        );
        assert!(
            holds(
                &found,
                "ci/b.tsv:3:0: raises the lines of crates/c1 from 0 to 10 against the tree before",
                "-- by second, against first (C-LISTS-2, \u{a7}10)"
            ),
            "{found:?}"
        );
    }

    /// Equivalence partitioning over the files of `ci/`: a list whose
    /// declaration reads, one whose declaration does not, none, and a file
    /// that is no list, which reads as it is. The oracle is what C-LISTS-2
    /// reads of a list, its declaration.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_file_of_ci_reads_as_the_rule_reads_it() {
        let read: Vec<bool> = [
            (
                "ci/a.tsv",
                Some("# kind: data\n# columns:\tpath\twhy\nx\twhy\n"),
            ),
            ("ci/a.tsv", Some("# kind: unknown\n")),
            ("ci/a.tsv", None),
            ("ci/run-all.sh", Some("# kind: unknown\n")),
            ("ci/nested/a.tsv", Some("# kind: unknown\n")),
        ]
        .iter()
        .map(|(path, text)| {
            let mut tree = Tree::new();
            if let Some(text) = text {
                tree.insert(*path, *text);
            }
            reads(&tree, path)
        })
        .collect();
        assert_eq!(read, [true, false, false, true, true]);
    }

    /// Partition: a path of a crate counts to the crate, any other to its
    /// first part.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_figure_counts_to_its_crate() {
        assert_eq!(crate_of("crates/atomos-a/src/x.rs"), "crates/atomos-a");
        assert_eq!(crate_of("crates/atomos-a"), "crates/atomos-a");
        // After the move, the crate under its place.
        assert_eq!(
            crate_of("crates/foundation/atomos-a/src/x.rs"),
            "crates/foundation/atomos-a"
        );
        assert_eq!(
            crate_of("crates/desktop/apps/clocks/atomos-a/tests/x.rs"),
            "crates/desktop/apps/clocks/atomos-a"
        );
        assert_eq!(crate_of("fuzz/targets/x.rs"), "fuzz");
        assert_eq!(crate_of("x"), "x");
    }

    /// Partition: a crate is one by its name on both sides of the move --
    /// flat, placed, and renamed by a declaration -- and anything else by
    /// its first part.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_figure_counts_to_its_crate_by_its_name_across_the_move() {
        let renames: std::collections::BTreeMap<String, String> =
            [("atomos-a".to_owned(), "atomos-alpha".to_owned())].into();
        for (path, named) in [
            ("crates/atomos-b/src/x.rs", "atomos-b"),
            ("crates/foundation/atomos-b/src/x.rs", "atomos-b"),
            ("crates/atomos-a/src/x.rs", "atomos-alpha"),
            ("crates/foundation/atomos-alpha/src/x.rs", "atomos-alpha"),
            ("fuzz/targets/x.rs", "fuzz"),
        ] {
            assert_eq!(crate_named(path, &renames), named, "{path}");
        }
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
            crate::check_history(&[*rule], &pair.history().expect("a day"))
                .findings
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            found(&ROWS, "a debt one day past the horizon"),
            [
                "ci/a.tsv:3:0: a.rs stands until 2027-03-23, more than 3 calendar months after \
              2026-12-22, the day it was written: a debt of this list ends soon after it is \
              written -- set until: from 2026-12-22 to 2027-03-22 -- by the change, against the \
              base (C-LISTS-1, \u{a7}10)"
            ]
        );
        assert_eq!(
            found(&BASE, "a crate's lines risen in a list of their own"),
            [
                "ci/a.tsv:3:0: raises the lines of crates/a from 1 to 2 against the tree before, summed \
              over every list that counts them, 0 of them granted: lower them, or cite the owner's \
              grant on the rows that raise them, granted: Q-<n>, a settled question that names \
              their list and that it cites nowhere else -- by the change, against the base \
              (C-LISTS-2, \u{a7}10)"
            ]
        );
    }

    /// Decision table over a row the obsolete list gains or changes: under
    /// a decision still open on the base, under none, or its last day moved
    /// later, it is found; under the owner's settled or registered
    /// decision, no grant cited, it passes -- his rule grants each row
    /// (Q-657, D-20261224-1413-4).
    /// Verifies: REQ-CI-618
    #[test]
    fn the_obsolete_list_grows_by_the_owner_s_decision_its_row_names() {
        let found = |pairs: &[crate::Pair], name: &str| {
            let pair = pairs
                .iter()
                .find(|pair| pair.name == name)
                .unwrap_or_else(|| panic!("no case '{name}'"));
            crate::check_history(&[BASE], &pair.history().expect("a day"))
                .findings
                .iter()
                .map(|finding| (finding.path.clone(), finding.line))
                .collect::<Vec<_>>()
        };
        for breaker in [
            "a row of the obsolete list whose last day moves later under its decision",
            "a row of the obsolete list under no decision of the owner's",
            "a row of the obsolete list under a decision still open on the base",
        ] {
            assert_eq!(
                found(BASE.breakers, breaker),
                [("ci/obsolete.tsv".to_owned(), 3)],
                "{breaker}"
            );
        }
        assert_eq!(
            found(
                BASE.passers,
                "the obsolete list grown by rows under the owner's decisions, no grant cited"
            ),
            Vec::<(String, usize)>::new()
        );
    }

    /// What [`ROWS`] finds of a change of one commit, written on `written`,
    /// that writes `list` as `ci/a.tsv` on a base that holds `base` there,
    /// judged on `today`.
    fn rows_of(base: &str, list: &str, written: &str, today: &str) -> Vec<String> {
        let day = |text: &str| Day::written(text).expect("a day");
        let step = |name: &str, list: &str, on: &str| {
            let mut tree = Tree::new();
            tree.insert("ci/a.tsv", list);
            tree.insert(
                "docs/planning/roadmap.md",
                "| ID | Item | Days | Done | Source |\n|---|---|---|---|---|\n| M0.8 | x | 1 | 0 | x |\n",
            );
            crate::Step {
                name: name.to_owned(),
                tree,
                day: Some(day(on)),
            }
        };
        let base = step("the base", base, "2026-11-01");
        let history = crate::History {
            start: Some(base.clone()),
            base,
            steps: vec![step("the commit", list, written)],
            today: day(today),
            based: std::collections::BTreeSet::new(),
        };
        crate::check_history(&[ROWS], &history)
            .findings
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// A list of `ci/` of one debt of `a.rs`, its last day `until`.
    fn one(until: &str) -> String {
        format!("# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: {until}\trow: M0.8\twhy\n")
    }

    /// Boundary values over the horizon, from the day of the commit that
    /// writes a last day, judged on many days of the run (decision 0412
    /// point 6): a commit of 2026-12-01 may write 2026-12-01 to 2027-03-01,
    /// three calendar months later, and never 2026-11-30 nor 2027-03-02,
    /// whether the run is on the commit's day,
    /// weeks later or after the day itself has passed; a commit whose
    /// author's day is ahead of the run is judged on the run's day; a day
    /// the commit keeps from the base is not judged again. The oracle is
    /// C-LISTS-1's statement in CONTRIBUTING §10.
    /// Verifies: C-LISTS-1
    #[test]
    fn a_last_day_is_held_to_the_horizon_of_the_day_its_commit_was_written_whatever_the_run_s() {
        let empty = "# kind: exceptions\n# columns:\tpath\twhy\n";
        let refused = "ci/a.tsv:3:0: a.rs stands until 2027-03-02, more than 3 calendar months \
                       after 2026-12-01, the day it was written: a debt of this list ends soon \
                       after it is written -- set until: from 2026-12-01 to 2027-03-01 -- by the \
                       commit, against the base (C-LISTS-1, \u{a7}10)";
        let before = "ci/a.tsv:3:0: a.rs stands until 2026-11-30, before 2026-12-01, the day it \
                      was written: a debt ends on the day it is written or after it, never before \
                      -- set until: from 2026-12-01 to 2027-03-01 -- by the commit, against the \
                      base (C-LISTS-1, \u{a7}10)";
        for today in ["2026-12-01", "2027-01-15", "2027-03-01", "2027-06-01"] {
            assert_eq!(
                rows_of(empty, &one("2027-03-01"), "2026-12-01", today),
                Vec::<String>::new(),
                "{today}"
            );
            assert_eq!(
                rows_of(empty, &one("2027-03-02"), "2026-12-01", today),
                [refused],
                "{today}"
            );
            assert_eq!(
                rows_of(empty, &one("2026-12-01"), "2026-12-01", today),
                Vec::<String>::new(),
                "{today}"
            );
            assert_eq!(
                rows_of(empty, &one("2026-11-30"), "2026-12-01", today),
                [before],
                "{today}"
            );
        }
        // Kept from the base, its day long past the commit's.
        assert_eq!(
            rows_of(
                &one("2026-11-15"),
                &one("2026-11-15"),
                "2026-12-01",
                "2027-06-01"
            ),
            Vec::<String>::new()
        );
        // An author's day ahead of the run's: the run's day counts.
        assert!(
            rows_of(empty, &one("2027-03-10"), "2026-12-30", "2026-12-01")[0]
                .contains("more than 3 calendar months after 2026-12-01, the day it was written"),
        );
        // Kept from the base, however far ahead of the commit's day.
        assert_eq!(
            rows_of(
                &one("2027-06-01"),
                &one("2027-06-01"),
                "2026-12-01",
                "2026-12-01"
            ),
            Vec::<String>::new()
        );
        // The same subject dated anew is written by the commit.
        assert_eq!(
            rows_of(
                &one("2027-03-01"),
                &one("2027-03-02"),
                "2026-12-01",
                "2027-06-01"
            ),
            [refused]
        );
    }

    /// Boundary values over the run's day against each debt's last day, and
    /// equivalence partitions over the lists: a debt is expired from the day
    /// after its last, in every list the rules read -- the one the owner's
    /// question leaves open and the obsolete tests' among them -- and a list
    /// whose declaration does
    /// not read, a grant, and a last day that is no day are no expiry (each
    /// C-LISTS-1's in every stage). The oracle is decision 0412 point 6 and
    /// CONTRIBUTING §10: the landing and the release refuse a debt past its
    /// day.
    /// Verifies: REQ-CI-6170
    #[test]
    fn a_debt_is_expired_from_the_day_after_its_last() {
        let mut tree = Tree::new();
        tree.insert(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\n\
             a.rs\tuntil: 2026-12-21\trow: M0.8\twhy\n\
             b.rs\tuntil: 2026-12-22\trow: M0.8\twhy\n\
             c.rs\tgranted: Q-1\twhy\n\
             d.rs\tuntil: 2026-02-30\trow: M0.8\twhy\n",
        );
        tree.insert(
            "ci/coverage-gaps.tsv",
            "# kind: exceptions\n# columns:\tpath\t#lines\ne.rs\t3\tuntil: 2026-12-01\trow: M0.8\n",
        );
        tree.insert(
            "ci/obsolete.tsv",
            "# kind: exceptions\n# columns:\tkind\tname\tdecision\twhy\n\
             test\ta/lib/a/t\tQ-1\tuntil: 2026-12-20\trow: M0.8\tgranted: Q-2\twhy\n",
        );
        tree.insert("ci/unread.tsv", "x.rs\tuntil: 2026-12-01\trow: M0.8\twhy\n");
        let today = Day::written("2026-12-22").expect("a day");
        let found = super::expired(&tree, today);
        assert_eq!(
            found
                .iter()
                .map(|expired| (
                    expired.path.as_str(),
                    expired.line,
                    expired.until.to_string()
                ))
                .collect::<Vec<_>>(),
            [
                ("ci/a.tsv", 3, "2026-12-21".to_owned()),
                ("ci/coverage-gaps.tsv", 3, "2026-12-01".to_owned()),
                ("ci/obsolete.tsv", 3, "2026-12-20".to_owned())
            ]
        );
        assert_eq!(
            found[0].to_string(),
            "ci/a.tsv:3: a.rs expired on 2026-12-21: end the breach and take the row off -- a \
             later day is the owner's to grant (granted: Q-<n>)"
        );
        assert_eq!(
            super::expired(&tree, Day::written("2026-12-01").expect("a day")),
            Vec::new()
        );
        assert_eq!(super::expired(&Tree::new(), today), Vec::new());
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
    /// indices of `now`'s entries that fail against `base`'s, the change
    /// written on the run's day. One fails whose row is built or closed,
    /// that cites an open question, or whose last day the change writes --
    /// its subject and day not the base's -- more than three calendar
    /// months after the day it was written (2026-12-22's three months,
    /// 2027-03-22, 90 days); one past its day does not, which the landing
    /// judges; and, unless it cites the question that names its list,
    /// settled on the base (`settled`) and that the base's list cites
    /// nowhere, one whose subject the base has not, or whose last day is
    /// later or row another than the base's.
    fn failing(base: &[Entry], now: &[Entry], settled: bool) -> BTreeSet<usize> {
        let cited: BTreeSet<usize> = base.iter().map(|entry| entry.3).collect();
        now.iter()
            .enumerate()
            .filter(|(_, (subject, days, row, grant))| {
                let granted = *grant == 1 && settled && !cited.contains(&1);
                let written = !base
                    .iter()
                    .any(|entry| entry.0 == *subject && entry.1 == *days);
                let own = (written && !(0..=90).contains(days)) || *row >= 2 || *grant == 3;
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
            // The owner's grants are read in the change's base; the rules'
            // comparisons hold the one step, and what they hold of the last
            // tree is held on the run's day.
            let (before, last) = (tree(&base, settled), tree(&now, true));
            let change = Change {
                before: &before,
                parent: &before,
                tree: &last,
                grants: &before,
                earlier: &[&before],
                today,
                written: Some(today),
            };
            let rules = [ROWS, BASE];
            let grown = rules
                .iter()
                .filter_map(|rule| rule.compared)
                .flat_map(|compared| (compared.grown)(&change));
            let held = rules
                .iter()
                .filter_map(|rule| rule.held)
                .flat_map(|held| {
                    held(&crate::LastTree {
                        tree: &last,
                        base: &before,
                        based: &BTreeSet::new(),
                        today,
                    })
                });
            let found: BTreeSet<usize> = grown
                .chain(held)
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
