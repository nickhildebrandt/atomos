// SPDX-License-Identifier: Apache-2.0

//! The field table, `docs/schema/fields.md`, held to the schema and to the
//! rules (docs/schema/rules.md, "Defaults and absence").
//!
//! Every field a file can write is of one kind, and its kind decides what
//! its absence means. The table has a section for each file a person
//! writes -- `## A machine's file`, `## The project file` -- and in each
//! one row per field, as the schema's walk names it for that file
//! (`common/schema.rs`), with its kind and what its absence means:
//!
//! - **One row per field, in its file's section.** Every path the walk
//!   finds for a file is a row of that file's section, once; every row is a
//!   path the walk finds there; the rows are in the walk's order, the
//!   paths sorted, so that a new field has one place. A path both files
//!   write -- `tests.on` -- is a row of each.
//! - **A kind of the rules'.** `identity`, `fact`, `choice`, `standard`,
//!   `opening`, `narrowing`, `derived` or `tuning` for a field that holds a
//!   value; `list`, `feature`, `part` or `settings` for one that holds
//!   others (D1); `record` for what atomos's own commands write and sign;
//!   `removed` for a key the language once had and whose function left it
//!   (Q-331), which a file never writes: its absence is nothing, and its
//!   row says it is refused wherever it is written.
//! - **One kind for one leaf name** (S-CLASS-13), across both files:
//!   `reachable_from` is an opening wherever it is written, `address` a
//!   fact. A leaf that holds others in one place and a value in another is
//!   two words in one;
//!   among the fields that hold a value the kinds are compared, an opening
//!   and its narrowing one kind, the two sides of who reaches what. Apart
//!   are a record, a removed key, a reference named, by P3, for the list it
//!   refers to in a block that encloses it (`dns.allowances.networks`), and
//!   a test's kind key -- a row of `tests` whose absence reads `none: a
//!   kind of test, ...` (`tests.dhcp` beside `networks.dhcp`).
//! - **Required is said, and why.** A field the schema reads with no
//!   default says `Refused:` and why it must be written; one with a default
//!   says what its absence means, and never begins with a refusal.
//! - **A choice is written where it applies (D7).** Its row's absence
//!   begins `choice-not-written` and says where it applies. Only a choice,
//!   an opening and a block are refused so.
//! - **Only what cannot be guessed is required (D4).** An identity always
//!   is. A `choice`, `derived`, `narrowing`, `tuning` or `opening` field
//!   never is, but where it is the one field of its block -- a removed key
//!   beside it is no field of the block's. No field of a `settings` block
//!   is required.
//! - **Nor required in some places alone.** A `standard`, `derived`,
//!   `narrowing` or `tuning` field whose absence says `refused` anywhere is
//!   a field atomos cannot always guess, and so a fact.
//!
//! The judgement is held to its breakers: the real table broken one way at
//! a time, each of which it must refuse with what it finds.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::fields::{Listed, listed, table};
use common::schema::{Kind, fields};

/// The kinds of a field that holds a value.
const VALUES: &[&str] = &[
    "identity",
    "fact",
    "choice",
    "standard",
    "opening",
    "narrowing",
    "derived",
    "tuning",
];
/// The kinds of a field that holds others.
const CONTAINERS: &[&str] = &["list", "feature", "part", "settings"];
/// What atomos's own commands write and sign.
const RECORD: &str = "record";
/// A key the language once had and whose function left it (Q-331): never
/// written, so never required, and its absence nothing.
const REMOVED: &str = "removed";
/// What a removed key's row says of its absence: nothing, and that the key
/// is refused wherever it is written.
const REMOVED_SAID: &str = "none: refused wherever it is written";
/// Kinds whose absence always has an answer (D2, D3, D8; an opening's is
/// that nothing is reached): never required, but as the one field of a
/// block written for it.
const GUESSED: &[&str] = &[
    "choice",
    "standard",
    "derived",
    "narrowing",
    "tuning",
    "opening",
];
/// Kinds whose absence is an answer atomos gives: never refused, anywhere.
const ANSWERED: &[&str] = &["standard", "derived", "narrowing", "tuning"];
/// What a choice's row says of its absence (D7): refused where it applies,
/// and where that is.
const CHOICE_SAID: &str = "choice-not-written";
/// The kinds a row may say [`CHOICE_SAID`] of: a choice, and an opening or
/// a block where what it holds is a choice.
const REFUSED_AS_A_CHOICE: &[&str] = &["choice", "opening", "list", "feature", "part", "settings"];
/// What a test's kind key says of its absence: one of several sources of a
/// test, exactly one written (docs/schema/rules.md).
const TEST_KIND: &str = "none: a kind of test";

/// A field the walk found in a file's section, and whether it is required.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Walked {
    file: String,
    path: String,
    required: bool,
}

impl Walked {
    fn new(file: &str, path: &str, required: bool) -> Self {
        Self {
            file: file.to_owned(),
            path: path.to_owned(),
            required,
        }
    }
}

/// The walk of both files, the machine's first, each in its paths' order.
fn walk() -> Vec<Walked> {
    Kind::BOTH
        .into_iter()
        .flat_map(|kind| {
            fields(kind)
                .into_iter()
                .map(move |field| Walked::new(kind.section(), &field.path, field.required))
        })
        .collect()
}

/// The kind of a field that holds a value, with an opening's narrowing as
/// an opening: the two sides of who reaches what.
fn family(kind: &str) -> &str {
    if kind == "narrowing" { "opening" } else { kind }
}

/// `kind` with its indefinite article: `a fact`, `an opening`.
fn article(kind: &str) -> String {
    let an = kind.starts_with(['a', 'e', 'i', 'o', 'u']);
    format!("{} {kind}", if an { "an" } else { "a" })
}

/// Whether a row says its field must be written: always, or where it
/// applies, as a choice is (D7).
fn says_refused(absent: &str) -> bool {
    absent.to_lowercase().starts_with("refused") || absent.starts_with(CHOICE_SAID)
}

/// Whether a row says its field is a choice refused where it applies.
fn as_a_choice(absent: &str) -> bool {
    absent.starts_with(CHOICE_SAID)
}

/// Whether a row is a test's kind key.
fn test_kind(path: &str, absent: &str) -> bool {
    path.starts_with("tests.") && absent.starts_with(TEST_KIND)
}

/// The path of the block `path` is a field of; empty at a file's top.
fn parent(path: &str) -> &str {
    path.rsplit_once('.').map_or("", |(above, _)| above)
}

/// The last step of `path`.
fn leaf_of(path: &str) -> &str {
    path.rsplit_once('.').map_or(path, |(_, leaf)| leaf)
}

/// The rows the one-kind rule compares, by leaf name, the leaves in the
/// order they are first seen: every row but a record, a removed key, a
/// test's kind key, and a reference named, by P3, for the list it refers to
/// -- a value whose leaf is that of a list declared in a block that
/// encloses it, or at the file's top (`dns.allowances.networks`, the names
/// of `networks`): one word for one thing, said where it is declared.
fn compared<'a>(rows: &[&'a Listed]) -> Vec<(&'a str, Vec<&'a Listed>)> {
    let lists: BTreeSet<(&str, &str)> = rows
        .iter()
        .filter(|row| CONTAINERS.contains(&row.kind.as_str()))
        .map(|row| (row.file.as_str(), row.path.as_str()))
        .collect();
    let mut out: Vec<(&str, Vec<&Listed>)> = Vec::new();
    for row in rows {
        if row.kind == RECORD || row.kind == REMOVED || test_kind(&row.path, &row.absent) {
            continue;
        }
        let leaf = leaf_of(&row.path);
        let mut scopes = Vec::new();
        let mut above = parent(&row.path);
        while !above.is_empty() {
            above = parent(above);
            scopes.push(above);
        }
        let referred = scopes.iter().any(|scope| {
            let declared = if scope.is_empty() {
                leaf.to_owned()
            } else {
                format!("{scope}.{leaf}")
            };
            lists.contains(&(row.file.as_str(), declared.as_str()))
        });
        if VALUES.contains(&row.kind.as_str()) && referred {
            continue;
        }
        match out.iter_mut().find(|(seen, _)| *seen == leaf) {
            Some((_, same)) => same.push(row),
            None => out.push((leaf, vec![row])),
        }
    }
    out
}

/// What is wrong with `rows`, the table, against `walk`.
#[expect(
    clippy::too_many_lines,
    reason = "one rule after another, each a finding of its own, in the rules' order"
)]
fn findings(walk: &[Walked], rows: &[Listed]) -> Vec<String> {
    let mut out = Vec::new();
    // Where a path is walked twice, the last says whether it is required.
    let required: BTreeMap<(&str, &str), bool> = walk
        .iter()
        .map(|walked| {
            (
                (walked.file.as_str(), walked.path.as_str()),
                walked.required,
            )
        })
        .collect();
    let files: BTreeSet<&str> = walk
        .iter()
        .map(|walked| walked.file.as_str())
        .chain(rows.iter().map(|row| row.file.as_str()))
        .collect();
    let order_of = |file: &str| -> Vec<&str> {
        walk.iter()
            .filter(|walked| walked.file == file)
            .map(|walked| walked.path.as_str())
            .collect()
    };
    for file in files {
        let order = order_of(file);
        let written: Vec<&str> = rows
            .iter()
            .filter(|row| row.file == file)
            .map(|row| row.path.as_str())
            .collect();
        for path in &order {
            let count = written.iter().filter(|row| *row == path).count();
            if count != 1 {
                out.push(format!(
                    "{file}: {path}: {count} rows, where a field has one"
                ));
            }
        }
        for path in &written {
            if !order.contains(path) {
                out.push(format!(
                    "{file}: {path}: a row for no field the schema reads there"
                ));
            }
        }
        let rows_kept: Vec<&&str> = written.iter().filter(|path| order.contains(path)).collect();
        let walk_kept: Vec<&&str> = order.iter().filter(|path| written.contains(path)).collect();
        if rows_kept != walk_kept {
            out.push(format!(
                "{file}: the rows are not in the walk's order, which is the schema's paths sorted"
            ));
        }
    }
    for row in rows {
        let (file, path, kind, absent) = (
            row.file.as_str(),
            row.path.as_str(),
            row.kind.as_str(),
            row.absent.as_str(),
        );
        let Some(&need) = required.get(&(file, path)) else {
            continue;
        };
        let order = order_of(file);
        let holds = order
            .iter()
            .any(|other| other.starts_with(&format!("{path}.")));
        let at = format!("{file}: {path}");
        if !VALUES.contains(&kind)
            && !CONTAINERS.contains(&kind)
            && kind != RECORD
            && kind != REMOVED
        {
            out.push(format!("{at}: `{kind}` is no kind of the rules'"));
            continue;
        }
        if kind != RECORD && holds != CONTAINERS.contains(&kind) {
            out.push(format!(
                "{at}: `{kind}` for a field that {}",
                if holds {
                    "holds others: list, feature or settings"
                } else {
                    "holds a value"
                }
            ));
        }
        if kind == REMOVED && (need || !absent.starts_with(REMOVED_SAID)) {
            out.push(format!(
                "{at}: a removed key is never required, and its row says `{REMOVED_SAID}` and why"
            ));
        }
        let said = says_refused(absent);
        if kind == "choice" && !as_a_choice(absent) {
            out.push(format!(
                "{at}: a choice, and its row does not say `{CHOICE_SAID}` and where it applies (D7)"
            ));
        }
        if as_a_choice(absent) && !REFUSED_AS_A_CHOICE.contains(&kind) {
            out.push(format!(
                "{at}: `{CHOICE_SAID}` for {}, which is no choice's",
                article(kind)
            ));
        }
        if need && !said {
            out.push(format!(
                "{at}: required, and its row does not say `Refused:` and why"
            ));
        }
        if !need && said && !as_a_choice(absent) {
            out.push(format!(
                "{at}: has a default, and its row begins with a refusal"
            ));
        }
        if said && absent.split_whitespace().count() < 4 {
            out.push(format!("{at}: `Refused:` without a reason"));
        }
        if kind == "identity" && !need {
            out.push(format!(
                "{at}: an identity is always required, as nothing names the entry otherwise"
            ));
        }
        let gone: BTreeSet<&str> = rows
            .iter()
            .filter(|other| other.file == file && other.kind == REMOVED)
            .map(|other| other.path.as_str())
            .collect();
        let siblings = order.iter().any(|other| {
            parent(other) == parent(path)
                && other.contains('.')
                && *other != path
                && !gone.contains(other)
        });
        if need && GUESSED.contains(&kind) && (parent(path).is_empty() || siblings) {
            out.push(format!(
                "{at}: {} field is never required (D4) but as the one field of its block",
                article(kind)
            ));
        }
        if !need && ANSWERED.contains(&kind) && absent.to_lowercase().contains("refused") {
            out.push(format!(
                "{at}: {} field refused where it is absent, which its kind never is: \
                 required in some places, it is a fact",
                article(kind)
            ));
        }
        let container = rows
            .iter()
            .find(|other| other.file == file && other.path == parent(path));
        if need && container.is_some_and(|block| block.kind == "settings") {
            out.push(format!(
                "{at}: a field of a settings block is required, and a settings block's fields \
                 all have defaults"
            ));
        }
    }
    let known: BTreeSet<(&str, &str)> = walk
        .iter()
        .map(|walked| (walked.file.as_str(), walked.path.as_str()))
        .collect();
    let kept: Vec<&Listed> = rows
        .iter()
        .filter(|row| known.contains(&(row.file.as_str(), row.path.as_str())))
        .collect();
    let mut leaves = compared(&kept);
    leaves.sort_by_key(|(leaf, _)| *leaf);
    for (leaf, same) in leaves {
        let mut said: Vec<(String, &str)> = same
            .iter()
            .map(|row| (format!("{}: {}", row.file, row.path), row.kind.as_str()))
            .collect();
        said.sort();
        said.dedup();
        let values: BTreeSet<&str> = said
            .iter()
            .filter(|(_, kind)| VALUES.contains(kind))
            .map(|(_, kind)| family(kind))
            .collect();
        let holds = said.iter().any(|(_, kind)| CONTAINERS.contains(kind));
        if values.len() > 1 || (!values.is_empty() && holds) {
            let listing: Vec<String> = said
                .iter()
                .map(|(at, kind)| format!("{at} {kind}"))
                .collect();
            out.push(format!(
                "`{leaf}` is of more than one kind: {}",
                listing.join(", ")
            ));
        }
    }
    out
}

/// A breaker: its name, and the walk and the table it breaks.
type Breaker = (&'static str, Vec<Walked>, Vec<Listed>);

/// The table broken one way at a time: each must be refused.
#[expect(
    clippy::too_many_lines,
    reason = "one breaker after another, each a rule's, in the rules' order"
)]
fn breakers(walk: &[Walked], rows: &[Listed]) -> Vec<Breaker> {
    let mut out: Vec<Breaker> = Vec::new();
    let as_is = |broken: Vec<Listed>| (walk.to_vec(), broken);
    let swap = |row: &Listed, new: Listed| -> Vec<Listed> {
        rows.iter()
            .map(|other| {
                if other == row {
                    new.clone()
                } else {
                    other.clone()
                }
            })
            .collect()
    };
    let with = |row: &Listed, kind: Option<&str>, absent: Option<&str>| {
        swap(
            row,
            Listed::new(
                &row.file,
                &row.path,
                kind.unwrap_or(&row.kind),
                absent.unwrap_or(&row.absent),
            ),
        )
    };
    let mut push = |name: &'static str, (walk, rows): (Vec<Walked>, Vec<Listed>)| {
        out.push((name, walk, rows));
    };
    let first = &rows[0];
    let rest = rows[1..].to_vec();
    let leaf = rows
        .iter()
        .find(|row| VALUES.contains(&row.kind.as_str()) && !says_refused(&row.absent))
        .expect("a value's row with a default");
    let needed = rows
        .iter()
        .find(|row| row.absent.to_lowercase().starts_with("refused"))
        .expect("a required field's row");
    push("a field without its row", as_is(rest.clone()));
    let mut twice = rows.to_vec();
    twice.push(first.clone());
    push("a row twice", as_is(twice));
    let mut stray = rows.to_vec();
    stray.push(Listed::new(&first.file, "no.such.field", "fact", "none"));
    push("a row of no field", as_is(stray));
    let other = if first.file == "machine" {
        "project"
    } else {
        "machine"
    };
    push(
        "a row in the other file's section",
        as_is(swap(
            first,
            Listed::new(other, &first.path, &first.kind, &first.absent),
        )),
    );
    let mut moved = rest;
    moved.push(first.clone());
    push("the rows out of order", as_is(moved));
    push(
        "a kind of nobody's",
        as_is(with(leaf, Some("setting"), None)),
    );
    push(
        "a value's field as a list",
        as_is(with(leaf, Some("list"), None)),
    );
    push(
        "a required field without its reason",
        as_is(with(needed, None, Some("none"))),
    );
    push(
        "a default said as required",
        as_is(with(leaf, None, Some("Refused: it must be written"))),
    );
    push(
        "a default said as required, in lower case",
        as_is(with(leaf, None, Some("refused: it must be written"))),
    );
    push(
        "a reason of no words",
        as_is(with(needed, None, Some("Refused: yes"))),
    );
    if let Some(choice) = rows.iter().find(|row| row.kind == "choice") {
        push(
            "a choice said to have a default",
            as_is(with(choice, None, Some("none"))),
        );
    }
    if let Some(fact) = rows
        .iter()
        .find(|row| row.kind == "fact" && !says_refused(&row.absent))
    {
        let said = format!("{CHOICE_SAID}: where it applies");
        push(
            "a fact refused as a choice",
            as_is(with(fact, None, Some(&said))),
        );
    }
    if let Some(gone) = rows.iter().find(|row| row.kind == REMOVED) {
        push(
            "a removed key said to be absent as any",
            as_is(with(gone, None, Some("none"))),
        );
    }
    if let Some(fact) = rows
        .iter()
        .find(|row| says_refused(&row.absent) && row.kind == "fact")
    {
        push(
            "a required field said to be tuning",
            as_is(with(fact, Some("tuning"), None)),
        );
        push(
            "a required field said to be an opening",
            as_is(with(fact, Some("opening"), None)),
        );
    }
    let all: Vec<&Listed> = rows.iter().collect();
    let groups = compared(&all);
    let shared = groups.iter().find_map(|(_, same)| {
        let values: Vec<&&Listed> = same
            .iter()
            .filter(|row| VALUES.contains(&row.kind.as_str()))
            .collect();
        (values.len() > 1).then(|| *values[1])
    });
    if let Some(other) = shared {
        let kind = if other.kind == "derived" {
            "fact"
        } else {
            "derived"
        };
        push(
            "one leaf name of two kinds",
            as_is(with(other, Some(kind), None)),
        );
    }
    let group = |leaf: &str| -> Vec<&Listed> {
        groups
            .iter()
            .find(|(seen, _)| *seen == leaf)
            .map_or_else(Vec::new, |(_, same)| same.clone())
    };
    // A value appended at the walk's end, under a block of no list's, named
    // as a list is elsewhere -- and as no value is: two words in one, and
    // that alone.
    let roots: BTreeSet<&str> = rows
        .iter()
        .filter(|row| CONTAINERS.contains(&row.kind.as_str()) && !row.path.contains('.'))
        .map(|row| row.path.as_str())
        .collect();
    let held = rows.iter().find(|row| {
        CONTAINERS.contains(&row.kind.as_str())
            && row.path.contains('.')
            && !roots.contains(leaf_of(&row.path))
            && group(leaf_of(&row.path))
                .iter()
                .all(|other| CONTAINERS.contains(&other.kind.as_str()))
    });
    if let Some(held) = held {
        let added = format!("zz.{}", leaf_of(&held.path));
        let mut walked = walk.to_vec();
        walked.push(Walked::new(&held.file, &added, false));
        let mut table = rows.to_vec();
        table.push(Listed::new(&held.file, &added, "fact", "none"));
        push(
            "a leaf a list in one place and a value in another",
            (walked, table),
        );
    }
    // A test's field that is not its kind key, its name given to a value of
    // another kind and to nothing else: compared like any.
    let asked = rows.iter().find(|row| {
        row.path.starts_with("tests.")
            && !test_kind(&row.path, &row.absent)
            && VALUES.contains(&row.kind.as_str())
            && row.kind != "identity"
            && group(leaf_of(&row.path))
                .iter()
                .map(|other| other.path.as_str())
                .collect::<BTreeSet<_>>()
                == BTreeSet::from([row.path.as_str()])
    });
    if let Some(asked) = asked {
        let added = format!("zz.{}", leaf_of(&asked.path));
        let other = if family(&asked.kind) == "tuning" {
            "fact"
        } else {
            "tuning"
        };
        let mut walked = walk.to_vec();
        walked.push(Walked::new(&asked.file, &added, false));
        let mut table = rows.to_vec();
        table.push(Listed::new(&asked.file, &added, other, "none"));
        push("a test's field of two kinds", (walked, table));
    }
    // A field whose absence is an answer, said to be refused somewhere.
    let required: BTreeMap<(&str, &str), bool> = walk
        .iter()
        .map(|walked| {
            (
                (walked.file.as_str(), walked.path.as_str()),
                walked.required,
            )
        })
        .collect();
    let answered = rows.iter().find(|row| {
        ANSWERED.contains(&row.kind.as_str())
            && !required
                .get(&(row.file.as_str(), row.path.as_str()))
                .copied()
                .unwrap_or(true)
    });
    if let Some(answered) = answered {
        let said = format!("{}; refused on a virtual machine", answered.absent);
        push(
            "an answered field refused where it is absent",
            as_is(with(answered, None, Some(&said))),
        );
    }
    let child = rows
        .iter()
        .filter(|row| row.kind == "settings")
        .find_map(|block| {
            rows.iter().find(|row| {
                row.file == block.file
                    && parent(&row.path) == block.path
                    && VALUES.contains(&row.kind.as_str())
            })
        });
    if let Some(child) = child {
        let needs: Vec<Walked> = walk
            .iter()
            .map(|walked| {
                let mut walked = walked.clone();
                if walked.file == child.file && walked.path == child.path {
                    walked.required = true;
                }
                walked
            })
            .collect();
        push(
            "a settings block with a required field",
            (
                needs,
                with(child, None, Some("Refused: written whenever the block is")),
            ),
        );
    }
    if let Some(row) = rows.iter().find(|row| row.kind == "identity") {
        let loose: Vec<Walked> = walk
            .iter()
            .map(|walked| {
                let mut walked = walked.clone();
                if walked.file == row.file && walked.path == row.path {
                    walked.required = false;
                }
                walked
            })
            .collect();
        push(
            "an identity with a default",
            (loose, with(row, None, Some("none, and the entry unnamed"))),
        );
    }
    out
}

/// Verifies: REQ-CI-62, S-CLASS-9, S-CLASS-11, S-CLASS-12, S-CLASS-13. Technique: partition. Oracle: specification.
/// The valid partition: the repository's own table against the schema's
/// own walk -- one row per field the walk finds in its file's section, each
/// with a kind of the rules' and an absence that says what the kind
/// allows, each rule of docs/schema/rules.md, "Defaults and absence", a
/// finding where broken.
#[test]
fn every_field_is_a_row_of_its_file_s_section_with_its_kind_and_its_absence() {
    let rows = listed(&table());
    assert!(!rows.is_empty(), "docs/schema/fields.md has no row");
    let found = findings(&walk(), &rows);
    assert!(
        found.is_empty(),
        "docs/schema/fields.md -- one row per field, its kind of the rules', and Refused: \
         with why where it must be written (docs/schema/rules.md#defaults-and-absence):\n{}",
        found.join("\n")
    );
}

/// Verifies: REQ-CI-62, S-CLASS-9, S-CLASS-11, S-CLASS-12, S-CLASS-13. Technique: partition. Oracle: specification.
/// The invalid partition, one class per rule: the real table and walk
/// broken one way at a time, each rule's own breaker made from what the
/// table holds, and each refused with the finding its rule says.
#[test]
fn each_way_the_table_is_broken_is_found_as_its_rule_says() {
    let (walk, rows) = (walk(), listed(&table()));
    let expected: [(&str, &str); 22] = [
        ("a field without its row", ": 0 rows, where a field has one"),
        ("a row twice", ": 2 rows, where a field has one"),
        (
            "a row of no field",
            "no.such.field: a row for no field the schema reads there",
        ),
        (
            "a row in the other file's section",
            ": 0 rows, where a field has one",
        ),
        (
            "the rows out of order",
            "the rows are not in the walk's order",
        ),
        ("a kind of nobody's", "`setting` is no kind of the rules'"),
        (
            "a value's field as a list",
            "`list` for a field that holds a value",
        ),
        (
            "a required field without its reason",
            "required, and its row does not say `Refused:` and why",
        ),
        (
            "a default said as required",
            "has a default, and its row begins with a refusal",
        ),
        (
            "a default said as required, in lower case",
            "has a default, and its row begins with a refusal",
        ),
        ("a reason of no words", "`Refused:` without a reason"),
        (
            "a choice said to have a default",
            "a choice, and its row does not say `choice-not-written`",
        ),
        (
            "a fact refused as a choice",
            "`choice-not-written` for a fact, which is no choice's",
        ),
        (
            "a removed key said to be absent as any",
            "a removed key is never required",
        ),
        (
            "a required field said to be tuning",
            "a tuning field is never required (D4)",
        ),
        (
            "a required field said to be an opening",
            "an opening field is never required (D4)",
        ),
        ("one leaf name of two kinds", "is of more than one kind"),
        (
            "a leaf a list in one place and a value in another",
            "is of more than one kind",
        ),
        ("a test's field of two kinds", "is of more than one kind"),
        (
            "an answered field refused where it is absent",
            "refused where it is absent, which its kind never is",
        ),
        (
            "a settings block with a required field",
            "a field of a settings block is required",
        ),
        (
            "an identity with a default",
            "an identity is always required",
        ),
    ];
    let broken = breakers(&walk, &rows);
    let names: Vec<&str> = broken.iter().map(|(name, _, _)| *name).collect();
    let wanted: Vec<&str> = expected.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        names, wanted,
        "every breaker made from the table, none for want of a row to break"
    );
    for ((name, walk, rows), (_, finding)) in broken.iter().zip(expected) {
        let found = findings(walk, rows);
        assert!(
            found.iter().any(|said| said.contains(finding)),
            "{name}: not found as {finding:?}; found: {found:#?}"
        );
    }
}

/// Verifies: REQ-CI-62. Technique: boundary. Oracle: specification.
/// A table with no row, or a walk with no field, is no pass: one finding
/// per field, and per row, the other side lacks.
#[test]
fn an_empty_table_or_an_empty_walk_is_found_short_of_every_row() {
    let (walk, rows) = (walk(), listed(&table()));
    assert_eq!(
        findings(&walk, &[]).len(),
        walk.len(),
        "each field without a row"
    );
    assert!(
        listed("| `hostname` | fact | Refused: a machine has a name |\n").is_empty(),
        "a row under no file's heading is no row"
    );
    let unwalked = findings(&[], &rows);
    assert_eq!(
        unwalked
            .iter()
            .filter(|said| said.ends_with("a row for no field the schema reads there"))
            .count(),
        rows.len(),
    );
}

/// Verifies: REQ-CI-62. Technique: syntax. Oracle: specification.
/// A row is read only in its exact shape: a row, and each way a line of the
/// table falls short of one, as the rules' table writes it.
#[test]
fn a_row_is_read_in_its_shape_and_in_its_section() {
    let table = "## A machine's file\n\
                 | `dns.servers` | list | none |\n\
                 | `Hostname` | fact | none |\n\
                 | `hostname` | Fact | none |\n\
                 | `hostname` | fact | none\n\
                 ## The project file\n\
                 | `name` | identity | Refused: a project is named   |\n\
                 ## Elsewhere\n\
                 | `domain` | fact | none |\n";
    assert_eq!(
        listed(table),
        [
            Listed::new("machine", "dns.servers", "list", "none"),
            Listed::new(
                "project",
                "name",
                "identity",
                "Refused: a project is named  "
            ),
        ]
    );
}
