// SPDX-License-Identifier: Apache-2.0

//! §10, stage 3's outstanding checks only by the owner's consent (rule
//! C-OUTSTANDING-1; Q-322 as the owner answered it, b; D-20261222-2042;
//! the review of block cirust7, finding 1, and the coordinator's ruling,
//! (b)).
//!
//! The driver's `outstanding` job names each requirement of stage 3 that
//! no stage of the release tier checks yet as a skip, from one table of
//! Rust, `atomos_ci::outstanding::REQUIREMENTS` ([`TABLE`]): each
//! requirement carried by its stages, `Carrier::Stages`, or not built yet,
//! `Carrier::Unbuilt { row, block, consent }`, its roadmap row, the block
//! that builds it and the owner's consent that lets a release name it as a
//! gap until then. The table only shrinks, and a skip added to it needs the
//! owner's consent (CONTRIBUTING §10): no list of `ci/` holds it, so no
//! rule of the lists does, and this one holds it in their stead, three
//! ways:
//!
//! - **a consent the records hold** (the change's last tree, on the day):
//!   the first word of each consent names a settled question of
//!   `docs/QUESTIONS.md`, `Q-<n>`, or an entry of
//!   `docs/planning/decided.md`, `D-<id>`;
//! - **a row still to build** (the same tree): the roadmap row of each
//!   requirement not built is a row of the milestones, its Done under 90 %
//!   -- a row built and landed waits there until stage 3 has passed, so the
//!   check is there to carry the requirement -- and not closed by the
//!   roadmap's own mark, dropped, or merged, superseded, replaced, folded
//!   or absorbed into others;
//! - **a skip added only by a grant** (each commit of a change, and the
//!   change as a whole, against the tree before it): a requirement not
//!   built that the tree before held not so -- a new one, or one whose
//!   stages were taken off -- stands only where its consent is the owner's
//!   grant, a question settled on the change's base that names the stage
//!   as the repository writes it, `` `outstanding` `` in its backticks --
//!   the bare word is English, praise among it (Q-581's "outstanding") --
//!   and that no table of the change before it cites, so that a grant is
//!   given for the one skip it comes with.
//!
//! A requirement is matched by what it asks, its `what`: one reworded is a
//! requirement added. The rule reads the table as the compiler does --
//! `REQUIREMENTS`, a reference to an array of `Requirement { what, source,
//! carrier }`, each text a string literal or a constant of the same file
//! that is one -- and a table it cannot read so is a finding (fail closed).
//!
//! The third way holds the commits made since the rule was laid, as the
//! CI's shell's rules do ([`crate::legacy`]): a step whose tree before
//! holds no file of this module ([`ITSELF`]) is older than the rule and
//! judged by it on its last tree alone, so the change that brought the
//! table in stands by the consents the table came with.

use std::collections::{BTreeMap, BTreeSet};

use atomos_roadmap::{Closed, Milestone};
use syn::spanned::Spanned as _;

use crate::change::{Change, ChangeRule, Compared, LastTree, Pair, holds_the_file};
use crate::lists::questions::{Question, is_question, questions};
use crate::lists::{BUILT_SHARE, QUESTIONS};
use crate::{Class, Finding, Tree};

/// The id of the rule (decision 0279), of §10.
const ID: &str = "C-OUTSTANDING-1";

/// The table of stage 3's requirements, from the repository's root.
const TABLE: &str = "crates/atomos-ci/src/outstanding.rs";

/// The manifest of the CI's driver, whose table it is: a tree that holds
/// it is one of decision 0200's CI.
const DRIVER: &str = "crates/atomos-ci/Cargo.toml";

/// This module's own file: a step whose tree before holds it was written
/// under the rule's third way.
const ITSELF: &str = "crates/atomos-conformance/src/outstanding.rs";

/// The roadmap's directory, whose rows build what the table names as not
/// built: its milestones' pages and the ledger of the shares done.
const ROADMAP: &str = atomos_roadmap::DIRECTORY;

/// The owner's decisions not yet in a record, each an entry `| D-<id> |`.
const DECIDED: &str = "docs/planning/decided.md";

/// The commit that brought the CI's driver in, slices CI-1 and CI-2 of
/// decision 0200 ([`crate::legacy`]'s): before it, no tree holds the
/// driver, and nothing is compared.
const INTRODUCED: &str = "84cff5f49dbcb871fb77393a54375d340f9137d2";

/// What a question that grants a skip names: the stage as the repository
/// writes it, in its backticks, as Q-322 does -- never the bare English
/// word, which a question may hold in another sense.
const GRANTED_FOR: &str = "`outstanding`";

/// The rule over the table.
pub(crate) const RULE: ChangeRule = ChangeRule {
    id: ID,
    paragraph: "\u{a7}10",
    holds: "stage 3's outstanding checks stand only by the owner's consent: each requirement of \
            atomos_ci::outstanding::REQUIREMENTS not built names a settled question or an entry of \
            decided.md as its consent and an open roadmap row under 90 %, and each commit of a \
            change made since the rule was laid that makes a requirement a skip -- a new one, or \
            one whose stages it takes off -- stands only by a question settled on the change's \
            base that names the stage, `` `outstanding` `` in its backticks, and that no table \
            before it cites",
    class: Class::Budget,
    places: &[TABLE, DRIVER, ITSELF, ROADMAP, QUESTIONS, DECIDED],
    compared: Some(Compared {
        subject: TABLE,
        places: &[TABLE, DRIVER, ITSELF],
        present: of_the_ci,
        reads,
        introduced: INTRODUCED,
        grown: added,
    }),
    held: Some(held),
    breakers: BREAKERS,
    passers: PASSERS,
};

/// A requirement of the table as the rule reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Requirement {
    /// What it asks: what it is matched by.
    what: String,
    /// Its line in the table, from one.
    line: usize,
    /// Its roadmap row and consent, where no stage carries it.
    unbuilt: Option<Unbuilt>,
}

/// What a requirement not built names.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Unbuilt {
    /// The roadmap row that builds it.
    row: String,
    /// The owner's consent, its id the first word.
    consent: String,
}

impl Unbuilt {
    /// The id the consent names: its first word.
    fn cited(&self) -> &str {
        self.consent.split_whitespace().next().unwrap_or_default()
    }
}

/// What a finding of a table the rule cannot read says.
const UNREAD: &str = "the table of stage 3's requirements does not read as the rule reads it: \
                      `REQUIREMENTS`, a reference to an array of `Requirement { what, source, \
                      carrier }`, each carrier `Carrier::Stages(..)` or `Carrier::Unbuilt { row, \
                      block, consent }` and each text a string literal or a constant of the file \
                      that is one";

/// The requirements of the table `text`, in its order; none where it does
/// not read as the rule reads it.
fn table(text: &str) -> Option<Vec<Requirement>> {
    let file = syn::parse_file(text).ok()?;
    let mut constants = BTreeMap::new();
    let mut requirements = None;
    for item in &file.items {
        if let syn::Item::Const(constant) = item {
            if constant.ident == "REQUIREMENTS" {
                requirements = Some(&*constant.expr);
            } else if let Some(said) = literal(&constant.expr) {
                constants.insert(constant.ident.to_string(), said);
            }
        }
    }
    let syn::Expr::Reference(reference) = requirements? else {
        return None;
    };
    let syn::Expr::Array(array) = &*reference.expr else {
        return None;
    };
    array
        .elems
        .iter()
        .map(|element| requirement(element, &constants))
        .collect()
}

/// The string literal `expression` is, where it is one.
fn literal(expression: &syn::Expr) -> Option<String> {
    match expression {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(said),
            ..
        }) => Some(said.value()),
        _ => None,
    }
}

/// The text `expression` says: a string literal, or a constant of the
/// file, by its name alone, that is one.
fn text(expression: &syn::Expr, constants: &BTreeMap<String, String>) -> Option<String> {
    if let syn::Expr::Path(path) = expression {
        return constants.get(&path.path.get_ident()?.to_string()).cloned();
    }
    literal(expression)
}

/// The field `name` of `fields`, where it is there.
fn field<'a>(
    fields: &'a syn::punctuated::Punctuated<syn::FieldValue, syn::Token![,]>,
    name: &str,
) -> Option<&'a syn::Expr> {
    fields
        .iter()
        .find(|field| matches!(&field.member, syn::Member::Named(ident) if ident == name))
        .map(|field| &field.expr)
}

/// Whether the path `path` ends in `name`: `Carrier::Unbuilt`.
fn ends_in(path: &syn::Path, name: &str) -> bool {
    path.segments
        .last()
        .is_some_and(|segment| segment.ident == name)
}

/// The requirement `element` of the table is, with the file's
/// `constants`; none where it is not one as the rule reads it.
fn requirement(element: &syn::Expr, constants: &BTreeMap<String, String>) -> Option<Requirement> {
    let syn::Expr::Struct(written) = element else {
        return None;
    };
    let what = text(field(&written.fields, "what")?, constants)?;
    let unbuilt = match field(&written.fields, "carrier")? {
        syn::Expr::Call(call) if matches!(&*call.func, syn::Expr::Path(path) if ends_in(&path.path, "Stages")) => {
            None
        }
        syn::Expr::Struct(carrier) if ends_in(&carrier.path, "Unbuilt") => Some(Unbuilt {
            row: text(field(&carrier.fields, "row")?, constants)?,
            consent: text(field(&carrier.fields, "consent")?, constants)?,
        }),
        _ => return None,
    };
    Some(Requirement {
        what,
        line: written.span().start().line,
        unbuilt,
    })
}

/// The table as a tree holds it.
enum Held {
    /// The tree holds none.
    Absent,
    /// It holds one that does not read ([`UNREAD`]).
    Unread,
    /// It holds one, read.
    Read(Vec<Requirement>),
}

impl Held {
    /// Its requirements: none where it is absent or unread.
    fn requirements(self) -> Vec<Requirement> {
        match self {
            Self::Read(requirements) => requirements,
            Self::Absent | Self::Unread => Vec::new(),
        }
    }
}

/// The table `tree` holds.
fn read(tree: &Tree) -> Held {
    match tree.file(TABLE) {
        None => Held::Absent,
        Some(bytes) => std::str::from_utf8(bytes)
            .ok()
            .and_then(table)
            .map_or(Held::Unread, Held::Read),
    }
}

/// Whether `tree` is one of decision 0200's CI: it holds the driver.
fn of_the_ci(tree: &Tree) -> bool {
    tree.file(DRIVER).is_some()
}

/// Whether the file at `path` of `tree` reads as the rule reads it: the
/// table its requirements, any other file as it is. A table the tree
/// before a step holds unread is compared as the change's base holds it.
fn reads(tree: &Tree, path: &str) -> bool {
    if path == TABLE {
        matches!(read(tree), Held::Read(_))
    } else {
        holds_the_file(tree, path)
    }
}

/// A finding at `line` of the table.
fn finding(line: usize, message: String) -> Finding {
    Finding {
        path: TABLE.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// The records a consent and a row are read against, as `tree` holds them.
struct Records {
    /// The owner's questions, each by its id.
    questions: Option<BTreeMap<String, Question>>,
    /// The entries of `decided.md`, each by its id.
    decided: Option<BTreeSet<String>>,
    /// The roadmap's rows, each by its id.
    roadmap: Option<BTreeMap<String, Milestone>>,
}

impl Records {
    /// The records of `tree`.
    fn of(tree: &Tree) -> Self {
        let text = |path| {
            tree.file(path)
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        };
        Self {
            questions: text(QUESTIONS).map(|text| questions(&text)),
            decided: text(DECIDED).map(|text| decided(&text)),
            roadmap: crate::roadmap::held(tree).map(|roadmap| roadmap.milestones()),
        }
    }

    /// What is wrong with `consent`, the id a requirement's consent names.
    fn consent_wrong(&self, consent: &str) -> Option<String> {
        if is_question(consent) {
            return match self
                .questions
                .as_ref()
                .map(|questions| questions.get(consent))
            {
                None => Some(format!(
                    "{QUESTIONS} is not there: the consent {consent} cannot be read"
                )),
                Some(None) => Some(format!(
                    "the consent {consent} is no question {QUESTIONS} holds"
                )),
                Some(Some(question)) if question.open => Some(format!(
                    "the consent {consent} is open: only a settled question is the owner's consent"
                )),
                Some(Some(_)) => None,
            };
        }
        if consent.starts_with("D-") {
            return match &self.decided {
                None => Some(format!(
                    "{DECIDED} is not there: the consent {consent} cannot be read"
                )),
                Some(decided) if decided.contains(consent) => None,
                Some(_) => Some(format!("the consent {consent} is no entry {DECIDED} holds")),
            };
        }
        Some(format!(
            "the consent `{consent}` names neither a settled question, Q-<n>, nor an entry of \
             {DECIDED}, D-<id>, by its first word"
        ))
    }

    /// What is wrong with `row`, the roadmap row that builds a requirement
    /// not built.
    fn row_wrong(&self, row: &str) -> Option<String> {
        let Some(roadmap) = &self.roadmap else {
            return Some(format!(
                "{ROADMAP} holds no milestone's page: the row {row} cannot be read"
            ));
        };
        match roadmap.get(row) {
            None => Some(format!("{row} is no row of the roadmap's milestones")),
            Some(Milestone {
                closed: Some(Closed { mark, day, .. }),
                ..
            }) => Some(format!(
                "{row} was {} on {day}: no work of it is left to build the check -- name the row \
                 its work went to, with the owner's grant",
                mark.verb()
            )),
            Some(Milestone { share, .. }) if u32::from(*share) >= BUILT_SHARE => Some(format!(
                "{row} is built ({share} %): the check is there -- name the stages that carry the \
                 requirement, `Carrier::Stages`, and take the skip off"
            )),
            Some(_) => None,
        }
    }
}

/// The ids of the entries of `decided.md`, `text`: the first cell of a
/// table's line that is `D-` and more.
fn decided(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| line.strip_prefix('|')?.split('|').next())
        .map(str::trim)
        .filter(|id| id.len() > 2 && id.starts_with("D-"))
        .map(str::to_owned)
        .collect()
}

/// What the change's last tree, `last`'s tree, breaks of the rule: a
/// table that does not read, and each requirement not built whose consent
/// or roadmap row the records do not hold as they must.
fn held(last: &LastTree<'_>) -> Vec<Finding> {
    let tree = last.tree;
    let requirements = match read(tree) {
        Held::Absent => return Vec::new(),
        Held::Unread => return vec![finding(0, UNREAD.to_owned())],
        Held::Read(requirements) => requirements,
    };
    let records = Records::of(tree);
    let mut found = Vec::new();
    for requirement in &requirements {
        let Some(unbuilt) = &requirement.unbuilt else {
            continue;
        };
        for wrong in [
            records.consent_wrong(unbuilt.cited()),
            records.row_wrong(&unbuilt.row),
        ]
        .into_iter()
        .flatten()
        {
            found.push(finding(
                requirement.line,
                format!("{}: {wrong}", requirement.what),
            ));
        }
    }
    found
}

/// The consents the tables of `trees` cite, each by its id.
fn cited(trees: &[&Tree]) -> BTreeSet<String> {
    trees
        .iter()
        .flat_map(|tree| read(tree).requirements())
        .filter_map(|requirement| requirement.unbuilt)
        .map(|unbuilt| unbuilt.cited().to_owned())
        .collect()
}

/// What the step of `change` breaks against the tree before it: each
/// requirement it makes a skip that its consent does not grant -- a grant
/// given for one skip, the first that cites it.
fn added(change: &Change<'_>) -> Vec<Finding> {
    if change.before.file(ITSELF).is_none() {
        return Vec::new();
    }
    let Held::Read(now) = read(change.tree) else {
        return Vec::new();
    };
    let unbuilt_before: BTreeSet<String> = read(change.before)
        .requirements()
        .into_iter()
        .filter(|requirement| requirement.unbuilt.is_some())
        .map(|requirement| requirement.what)
        .collect();
    let grants = Records::of(change.grants);
    let mut spent = cited(change.earlier);
    let mut found = Vec::new();
    for requirement in &now {
        let Some(unbuilt) = &requirement.unbuilt else {
            continue;
        };
        if unbuilt_before.contains(&requirement.what) {
            continue;
        }
        let consent = unbuilt.cited();
        let question = grants
            .questions
            .as_ref()
            .and_then(|questions| questions.get(consent));
        let why = match question {
            _ if !is_question(consent) => format!("{consent} is no question"),
            None => format!("{consent} is no question the change's base holds"),
            Some(question) if question.open => format!("{consent} is open"),
            Some(question) if !question.text.contains(GRANTED_FOR) => {
                format!("{consent} does not name the stage, {GRANTED_FOR}")
            }
            Some(_) if !spent.insert(consent.to_owned()) => {
                format!("{consent} is cited by the table already, for another skip")
            }
            Some(_) => continue,
        };
        found.push(finding(
            requirement.line,
            format!(
                "{} is made a skip -- new, or its stages taken off -- without the owner's grant: \
                 {why}; a skip added stands only by a question settled on the change's base \
                 that names the stage, {GRANTED_FOR}, and that no table before cites (Q-322, \
                 D-20261222-2042)",
                requirement.what
            ),
        ));
    }
    found
}

/// The day every case is judged on.
const DAY: &str = "2026-12-31";

/// The roadmap of the cases, its milestone's page and the ledger of the
/// shares done: a row open, one built, one at the last share short of
/// built, and one dropped.
const CASE_ROADMAP: [(&str, &str); 2] = [
    (
        "docs/planning/roadmap/M0.md",
        "# M0 -- The cases\n\n| ID | Item | Days | Source |\n|----|------|------|--------|\n\
         | M0.1 | open | 1 | case |\n\
         | M0.2 | built | 1 | case |\n\
         | M0.3 | nearly built | 1 | case |\n\
         | M0.4 | gone **Dropped 2026-12-20** (owner): its reason | 0 | case |\n",
    ),
    (atomos_roadmap::DONE, "M0.2\t90\nM0.3\t89\n"),
];

/// The owner's questions of the cases: one settled that grants the table
/// its first skips, one settled that names `outstanding` and that no table
/// cites, one settled for something else, one open, and one settled that
/// holds the bare word in another sense, praise, as Q-581 does.
const CASE_QUESTIONS: (&str, &str) = (
    QUESTIONS,
    "| ID | Answer |\n|---|---|\n| Q-1 | b: the named skips of `outstanding` |\n\
     | Q-2 | granted: one more skip of `outstanding` |\n| Q-3 | granted for `ci/a.tsv` |\n\
     | Q-4 | **Open -- a skip of `outstanding`** |\n\
     | Q-5 | the database standards (\"extremely important\", \"outstanding\") |\n",
);

/// The owner's decisions of the cases.
const CASE_DECIDED: (&str, &str) = (
    DECIDED,
    "| ID | When | What | Lanes |\n|---|---|---|---|\n\
     | D-20261222-2042 | 2026-12-22 20:42 | only checks that cannot exist yet | case |\n",
);

/// This module's file in a case's tree: the rule laid.
const CASE_ITSELF: (&str, &str) = (ITSELF, "");

/// The driver's manifest in a case's tree.
const CASE_DRIVER: (&str, &str) = (DRIVER, "[package]\nname = \"atomos-ci\"\n");

/// A table of two requirements: one its stages carry, one not built by
/// M0.1 with Q-1's consent.
const TWO: &str = "const Q1: &str = \"Q-1 (the owner)\";\n\
    pub const REQUIREMENTS: &[Requirement] = &[\n\
    Requirement { what: \"booted\", source: \"case\", carrier: Carrier::Stages(&[Stage::Effect]) },\n\
    Requirement { what: \"repeated\", source: \"case\", carrier: Carrier::Unbuilt { row: \"M0.1\", \
    block: \"b\", consent: Q1 } },\n];\n";

/// A case's tree: the driver, the records and the table `TWO`, the rule
/// not laid.
const BASE_TWO: &[(&str, &str)] = &[
    CASE_DRIVER,
    CASE_ROADMAP[0],
    CASE_ROADMAP[1],
    CASE_QUESTIONS,
    CASE_DECIDED,
    (TABLE, TWO),
];

/// [`BASE_TWO`], the rule laid.
const LAID_TWO: &[(&str, &str)] = &[
    CASE_DRIVER,
    CASE_ITSELF,
    CASE_ROADMAP[0],
    CASE_ROADMAP[1],
    CASE_QUESTIONS,
    CASE_DECIDED,
    (TABLE, TWO),
];

/// Changes the rule must find, each of its three refusals among them.
const BREAKERS: &[Pair] = &[
    Pair {
        name: "a consent that names no settled question nor an entry of decided.md",
        says: "repeated: the consent D-20990101-0000 is no entry docs/planning/decided.md holds",
        base: BASE_TWO,
        tree: &[
            CASE_DRIVER,
            CASE_ROADMAP[0],
            CASE_ROADMAP[1],
            CASE_QUESTIONS,
            CASE_DECIDED,
            (
                TABLE,
                "pub const REQUIREMENTS: &[Requirement] = &[\n\
             Requirement { what: \"repeated\", source: \"case\", carrier: Carrier::Unbuilt { \
             row: \"M0.1\", block: \"b\", consent: \"D-20990101-0000 (nobody)\" } },\n];\n",
            ),
        ],
        today: DAY,
    },
    Pair {
        name: "a consent an open question",
        says: "repeated: the consent Q-4 is open",
        base: BASE_TWO,
        tree: &[
            CASE_DRIVER,
            CASE_ROADMAP[0],
            CASE_ROADMAP[1],
            CASE_QUESTIONS,
            CASE_DECIDED,
            (
                TABLE,
                "pub const REQUIREMENTS: &[Requirement] = &[\n\
             Requirement { what: \"repeated\", source: \"case\", carrier: Carrier::Unbuilt { \
             row: \"M0.1\", block: \"b\", consent: \"Q-4\" } },\n];\n",
            ),
        ],
        today: DAY,
    },
    Pair {
        name: "a requirement not built whose row is built",
        says: "repeated: M0.2 is built (90 %)",
        base: BASE_TWO,
        tree: &[
            CASE_DRIVER,
            CASE_ROADMAP[0],
            CASE_ROADMAP[1],
            CASE_QUESTIONS,
            CASE_DECIDED,
            (
                TABLE,
                "pub const REQUIREMENTS: &[Requirement] = &[\n\
             Requirement { what: \"repeated\", source: \"case\", carrier: Carrier::Unbuilt { \
             row: \"M0.2\", block: \"b\", consent: \"Q-1\" } },\n];\n",
            ),
        ],
        today: DAY,
    },
    Pair {
        name: "a requirement not built whose row the roadmap dropped",
        says: "repeated: M0.4 was dropped on 2026-12-20",
        base: BASE_TWO,
        tree: &[
            CASE_DRIVER,
            CASE_ROADMAP[0],
            CASE_ROADMAP[1],
            CASE_QUESTIONS,
            CASE_DECIDED,
            (
                TABLE,
                "pub const REQUIREMENTS: &[Requirement] = &[\n\
             Requirement { what: \"repeated\", source: \"case\", carrier: Carrier::Unbuilt { \
             row: \"M0.4\", block: \"b\", consent: \"Q-1\" } },\n];\n",
            ),
        ],
        today: DAY,
    },
    Pair {
        name: "a requirement whose stages are taken off, by the consent the table cites already",
        says: "booted is made a skip -- new, or its stages taken off -- without the owner's \
               grant: Q-1 is cited by the table already",
        base: LAID_TWO,
        tree: &[
            CASE_DRIVER,
            CASE_ITSELF,
            CASE_ROADMAP[0],
            CASE_ROADMAP[1],
            CASE_QUESTIONS,
            CASE_DECIDED,
            (
                TABLE,
                "const Q1: &str = \"Q-1 (the owner)\";\n\
             pub const REQUIREMENTS: &[Requirement] = &[\n\
             Requirement { what: \"booted\", source: \"case\", carrier: Carrier::Unbuilt { \
             row: \"M0.1\", block: \"b\", consent: Q1 } },\n\
             Requirement { what: \"repeated\", source: \"case\", carrier: Carrier::Unbuilt { \
             row: \"M0.1\", block: \"b\", consent: Q1 } },\n];\n",
            ),
        ],
        today: DAY,
    },
    Pair {
        name: "a requirement added as a skip by a decision, no question",
        says: "audited is made a skip -- new, or its stages taken off -- without the owner's \
               grant: D-20261222-2042 is no question",
        base: LAID_TWO,
        tree: &[
            CASE_DRIVER,
            CASE_ITSELF,
            CASE_ROADMAP[0],
            CASE_ROADMAP[1],
            CASE_QUESTIONS,
            CASE_DECIDED,
            (
                TABLE,
                "const Q1: &str = \"Q-1 (the owner)\";\n\
             pub const REQUIREMENTS: &[Requirement] = &[\n\
             Requirement { what: \"booted\", source: \"case\", carrier: Carrier::Stages(&[Stage::Effect]) },\n\
             Requirement { what: \"repeated\", source: \"case\", carrier: Carrier::Unbuilt { \
             row: \"M0.1\", block: \"b\", consent: Q1 } },\n\
             Requirement { what: \"audited\", source: \"case\", carrier: Carrier::Unbuilt { \
             row: \"M0.1\", block: \"b\", consent: \"D-20261222-2042 (the owner)\" } },\n];\n",
            ),
        ],
        today: DAY,
    },
    Pair {
        name: "a requirement added as a skip by a settled question that grants something else",
        says: "audited is made a skip -- new, or its stages taken off -- without the owner's \
               grant: Q-3 does not name the stage, `outstanding`",
        base: LAID_TWO,
        tree: &[
            CASE_DRIVER,
            CASE_ITSELF,
            CASE_ROADMAP[0],
            CASE_ROADMAP[1],
            CASE_QUESTIONS,
            CASE_DECIDED,
            (
                TABLE,
                "const Q1: &str = \"Q-1 (the owner)\";\n\
             pub const REQUIREMENTS: &[Requirement] = &[\n\
             Requirement { what: \"booted\", source: \"case\", carrier: Carrier::Stages(&[Stage::Effect]) },\n\
             Requirement { what: \"repeated\", source: \"case\", carrier: Carrier::Unbuilt { \
             row: \"M0.1\", block: \"b\", consent: Q1 } },\n\
             Requirement { what: \"audited\", source: \"case\", carrier: Carrier::Unbuilt { \
             row: \"M0.1\", block: \"b\", consent: \"Q-3\" } },\n];\n",
            ),
        ],
        today: DAY,
    },
    Pair {
        name: "a requirement added as a skip by a settled question that holds the bare word as praise",
        says: "audited is made a skip -- new, or its stages taken off -- without the owner's \
               grant: Q-5 does not name the stage, `outstanding`",
        base: LAID_TWO,
        tree: &[
            CASE_DRIVER,
            CASE_ITSELF,
            CASE_ROADMAP[0],
            CASE_ROADMAP[1],
            CASE_QUESTIONS,
            CASE_DECIDED,
            (
                TABLE,
                "const Q1: &str = \"Q-1 (the owner)\";\n\
             pub const REQUIREMENTS: &[Requirement] = &[\n\
             Requirement { what: \"booted\", source: \"case\", carrier: Carrier::Stages(&[Stage::Effect]) },\n\
             Requirement { what: \"repeated\", source: \"case\", carrier: Carrier::Unbuilt { \
             row: \"M0.1\", block: \"b\", consent: Q1 } },\n\
             Requirement { what: \"audited\", source: \"case\", carrier: Carrier::Unbuilt { \
             row: \"M0.1\", block: \"b\", consent: \"Q-5\" } },\n];\n",
            ),
        ],
        today: DAY,
    },
    Pair {
        name: "a requirement added as a skip by a question the base does not hold",
        says: "audited is made a skip -- new, or its stages taken off -- without the owner's \
               grant: Q-9 is no question the change's base holds",
        base: LAID_TWO,
        tree: &[
            CASE_DRIVER,
            CASE_ITSELF,
            CASE_ROADMAP[0],
            CASE_ROADMAP[1],
            CASE_QUESTIONS,
            CASE_DECIDED,
            (
                TABLE,
                "const Q1: &str = \"Q-1 (the owner)\";\n\
             pub const REQUIREMENTS: &[Requirement] = &[\n\
             Requirement { what: \"booted\", source: \"case\", carrier: Carrier::Stages(&[Stage::Effect]) },\n\
             Requirement { what: \"repeated\", source: \"case\", carrier: Carrier::Unbuilt { \
             row: \"M0.1\", block: \"b\", consent: Q1 } },\n\
             Requirement { what: \"audited\", source: \"case\", carrier: Carrier::Unbuilt { \
             row: \"M0.1\", block: \"b\", consent: \"Q-9\" } },\n];\n",
            ),
        ],
        today: DAY,
    },
    Pair {
        name: "a table that does not read",
        says: "the table of stage 3's requirements does not read as the rule reads it",
        base: LAID_TWO,
        tree: &[
            CASE_DRIVER,
            CASE_ITSELF,
            CASE_ROADMAP[0],
            CASE_ROADMAP[1],
            CASE_QUESTIONS,
            CASE_DECIDED,
            (TABLE, "pub const REQUIREMENTS: &[Requirement] = &[42];\n"),
        ],
        today: DAY,
    },
];

/// Changes the rule must pass.
const PASSERS: &[Pair] = &[
    Pair {
        name: "the table brought in before the rule was laid, by the consents it came with",
        says: "",
        base: &[
            CASE_DRIVER,
            CASE_ROADMAP[0],
            CASE_ROADMAP[1],
            CASE_QUESTIONS,
            CASE_DECIDED,
        ],
        tree: &[
            CASE_DRIVER,
            CASE_ROADMAP[0],
            CASE_ROADMAP[1],
            CASE_QUESTIONS,
            CASE_DECIDED,
            (
                TABLE,
                "const D2042: &str = \"D-20261222-2042 (the owner)\";\n\
             pub const REQUIREMENTS: &[Requirement] = &[\n\
             Requirement { what: \"repeated\", source: \"case\", carrier: Carrier::Unbuilt { \
             row: \"M0.3\", block: \"b\", consent: D2042 } },\n\
             Requirement { what: \"audited\", source: \"case\", carrier: Carrier::Unbuilt { \
             row: \"M0.1\", block: \"b\", consent: \"Q-1\" } },\n];\n",
            ),
        ],
        today: DAY,
    },
    Pair {
        name: "a skip added by the owner's grant, a settled question no table cites",
        says: "",
        base: LAID_TWO,
        tree: &[
            CASE_DRIVER,
            CASE_ITSELF,
            CASE_ROADMAP[0],
            CASE_ROADMAP[1],
            CASE_QUESTIONS,
            CASE_DECIDED,
            (
                TABLE,
                "const Q1: &str = \"Q-1 (the owner)\";\n\
             pub const REQUIREMENTS: &[Requirement] = &[\n\
             Requirement { what: \"booted\", source: \"case\", carrier: Carrier::Unbuilt { \
             row: \"M0.1\", block: \"b\", consent: \"Q-2 (the owner)\" } },\n\
             Requirement { what: \"repeated\", source: \"case\", carrier: Carrier::Unbuilt { \
             row: \"M0.1\", block: \"b\", consent: Q1 } },\n];\n",
            ),
        ],
        today: DAY,
    },
    Pair {
        name: "the table brought in after the rule was laid, its one skip by a fresh grant",
        says: "",
        base: &[
            CASE_DRIVER,
            CASE_ITSELF,
            CASE_ROADMAP[0],
            CASE_ROADMAP[1],
            CASE_QUESTIONS,
            CASE_DECIDED,
        ],
        tree: &[
            CASE_DRIVER,
            CASE_ITSELF,
            CASE_ROADMAP[0],
            CASE_ROADMAP[1],
            CASE_QUESTIONS,
            CASE_DECIDED,
            (
                TABLE,
                "pub const REQUIREMENTS: &[Requirement] = &[\n\
             Requirement { what: \"repeated\", source: \"case\", carrier: Carrier::Unbuilt { \
             row: \"M0.1\", block: \"b\", consent: \"Q-2 (the owner)\" } },\n];\n",
            ),
        ],
        today: DAY,
    },
    Pair {
        name: "a skip struck off, its check built",
        says: "",
        base: LAID_TWO,
        tree: &[
            CASE_DRIVER,
            CASE_ITSELF,
            CASE_ROADMAP[0],
            CASE_ROADMAP[1],
            CASE_QUESTIONS,
            CASE_DECIDED,
            (
                TABLE,
                "pub const REQUIREMENTS: &[Requirement] = &[\n\
             Requirement { what: \"booted\", source: \"case\", carrier: Carrier::Stages(&[Stage::Effect]) },\n\
             Requirement { what: \"repeated\", source: \"case\", carrier: Carrier::Stages(&[Stage::Bench]) },\n];\n",
            ),
        ],
        today: DAY,
    },
];

#[cfg(test)]
mod tests {
    //! The table's reading as a partition of what it holds, and each of
    //! the three refusals on the edges the breakers do not reach.

    use super::{Records, Requirement, Unbuilt, decided, table};
    use crate::Tree;

    /// Verifies: REQ-CI-337. Technique: partition (a requirement of
    /// each carrier, a constant and a literal; each form the rule does not
    /// read). Oracle: the table's form in `atomos_ci::outstanding`.
    #[test]
    fn the_table_is_read_as_its_requirements_or_not_at_all() {
        let read = table(
            "const C: &str = \"Q-1 (c)\";\nconst N: usize = 3;\n\
             pub const REQUIREMENTS: &[Requirement] = &[\n\
             Requirement { what: \"a\", source: \"s\", carrier: Carrier::Stages(&[Stage::Effect]) },\n\
             Requirement {\n    what: \"b\",\n    source: \"s\",\n    carrier: Carrier::Unbuilt { \
             row: \"M0.1\", block: \"k\", consent: C },\n},\n];\nfn other() {}\n",
        )
        .expect("read");
        assert_eq!(
            read,
            [
                Requirement {
                    what: "a".to_owned(),
                    line: 4,
                    unbuilt: None,
                },
                Requirement {
                    what: "b".to_owned(),
                    line: 5,
                    unbuilt: Some(Unbuilt {
                        row: "M0.1".to_owned(),
                        consent: "Q-1 (c)".to_owned(),
                    }),
                },
            ]
        );
        for unread in [
            "fn",
            "const OTHER: u8 = 1;",
            "pub const REQUIREMENTS: [u8; 0] = [];",
            "pub const REQUIREMENTS: &u8 = &1;",
            "pub const REQUIREMENTS: &[R] = &[R { what: \"a\", carrier: Carrier::Other }];",
            "pub const REQUIREMENTS: &[R] = &[R { carrier: Carrier::Stages(&[]) }];",
            "pub const REQUIREMENTS: &[R] = &[R { what: N, carrier: Carrier::Stages(&[]) }];",
            "pub const REQUIREMENTS: &[R] = &[R { what: a::B, carrier: Carrier::Stages(&[]) }];",
            "pub const REQUIREMENTS: &[R] = &[R { what: \"a\", carrier: f(1)(2) }];",
            "pub const REQUIREMENTS: &[R] = &[R { what: \"a\" }];",
            "pub const REQUIREMENTS: &[R] = &[R { what: \"a\", carrier: Carrier::Unbuilt { \
             consent: \"Q-1\" } }];",
            "pub const REQUIREMENTS: &[R] = &[R { what: \"a\", carrier: Carrier::Unbuilt { \
             row: \"M0.1\" } }];",
            "pub const REQUIREMENTS: &[R] = &[R { 0: \"a\" }];",
        ] {
            assert_eq!(table(unread), None, "{unread}");
        }
    }

    /// Verifies: REQ-CI-337. Technique: partition (each record not
    /// there; a question it does not hold; a row without its Done
    /// column). Oracle: CONTRIBUTING §10: a record that cannot be read is
    /// never taken as a grant.
    #[test]
    fn a_consent_or_row_the_records_do_not_hold_is_said() {
        let none = Records::of(&Tree::new());
        assert_eq!(
            none.consent_wrong("Q-1").as_deref(),
            Some("docs/QUESTIONS.md is not there: the consent Q-1 cannot be read")
        );
        assert_eq!(
            none.consent_wrong("D-1").as_deref(),
            Some("docs/planning/decided.md is not there: the consent D-1 cannot be read")
        );
        assert_eq!(
            none.row_wrong("M0.1").as_deref(),
            Some("docs/planning/roadmap/ holds no milestone's page: the row M0.1 cannot be read")
        );
        let mut tree = Tree::new();
        tree.insert("docs/QUESTIONS.md", "| Q-1 | settled |\n");
        tree.insert(
            "docs/planning/roadmap/M0.md",
            "# M0 -- The cases\n\n| ID | Item | Days | Source |\n|----|------|------|--------|\n\
             | M0.1 | open | 1 | case |\n",
        );
        let records = Records::of(&tree);
        assert_eq!(records.consent_wrong("Q-1"), None);
        assert_eq!(
            records.consent_wrong("Q-9").as_deref(),
            Some("the consent Q-9 is no question docs/QUESTIONS.md holds")
        );
        assert!(
            records
                .consent_wrong("the owner")
                .is_some_and(|wrong| wrong.starts_with("the consent `the owner` names neither"))
        );
        assert_eq!(
            records.row_wrong("M9.9").as_deref(),
            Some("M9.9 is no row of the roadmap's milestones")
        );
        assert_eq!(records.row_wrong("M0.1"), None);
    }

    /// Verifies: REQ-CI-337. Technique: partition (an entry, a line
    /// of another table, a bare `D-`, prose). Oracle: `decided.md`'s table
    /// form, `| D-<id> | ... |`.
    #[test]
    fn the_entries_of_decided_md_are_its_table_s_d_ids() {
        let ids = decided(
            "# Decided\n| ID | When |\n|---|---|\n| D-20261222-2042 | 2026-12-22 |\n\
             | Q-322 | no entry |\n| D- | bare |\nD-20261223-0803 in prose\n",
        );
        assert_eq!(ids.into_iter().collect::<Vec<_>>(), ["D-20261222-2042"]);
    }
}
