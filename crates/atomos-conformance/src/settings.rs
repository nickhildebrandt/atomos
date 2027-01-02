// SPDX-License-Identifier: Apache-2.0

//! The desktop's rulebook, R1.8: GNOME's customisability is the upper
//! bound of the atomos Desktop's (the owner, 2026-12-23 02:51,
//! D-20261223-0251-3; CONTRIBUTING §11b).
//!
//! Class P, positive: a setting has two homes, and the rule holds both to
//! GNOME's bound. The first is the table of the desktop's settings,
//! `docs/desktop/settings.tsv`, the source of the desktop's schemas: the
//! rule holds the keys of the schemas -- every `<key>` of every
//! `crates/<crate>/data/*.gschema.xml`, read by the one XML reader -- equal
//! to its rows: a key without its row is said at its schema's line, a row
//! without its key at the table's. Each row says what the key serves -- a
//! word of R1.8's list or the record that allows it -- and the GNOME
//! setting it matches: a key of GNOME's that `docs/desktop/gnome-keys.tsv`
//! pins, as each port's upstream has it, or `none: ` and the record that
//! allows a key GNOME does not have: an accepted decision -- its status
//! `accepted` or `amended`, which says it was decided, not who decided it
//! -- a roadmap row (`M12.22`) or a settled question (`Q-544`). A key the
//! app keeps rather than a person chooses -- the word `state` -- rests on
//! such a record too, or on a rule of the rulebook whose own paragraph
//! names it (`R23.13` names the window's keys). That a key is `state` the
//! table says, and the check cannot: a review reads the word.
//!
//! R1.8's words have one home, the model's closed `Way`: the rule reads
//! them from `crates/atomos-preferences-model/src/definition.rs` with the
//! crate's syntax reader -- the string of each arm of `Way::word`'s match,
//! in its order -- so no edge to the model's crate is needed. That file
//! missing, unreadable, or holding no such function, with each word a
//! literal, is a finding at it (fail closed), and the rows' words are then
//! held to none.
//!
//! The second home is the declaration in Rust of a person's setting on
//! atomos-preferences-model's `Person`: what it serves, `Serves::Way`, a
//! way the compiler holds to the list, or `Serves::Record` and its record,
//! and what admits it, `Admission::Gnome` and GNOME's schema and key, or
//! `Admission::Record` and the record that allows one GNOME lacks. In every
//! Rust file under `crates/` but the model's own crate, which defines and
//! tests the types, each `Admission::Gnome { schema, key }`,
//! `Admission::Record(..)` and `Serves::Record(..)` is read, in a macro's
//! arguments too where they are expressions: the key is held to the pin
//! and the record to the records of the tree, as a row's are, and the
//! finding is said at the declaration's line. A part written as no literal
//! is a finding too: the rule reads literals alone. The table keeps the
//! schemas' rows alone, and loses each row as its key leaves a schema for
//! a declaration, which is then the row. What the rule cannot see, said:
//! either type renamed by a `use ... as`, or a variant imported bare, which
//! review holds.
//!
//! A row whose word is `refused` ([`REFUSED`]) is a key of GNOME's that no
//! part of atomos reads, writes or defaults -- the screen lock's switches
//! of decision 0340 (R22.61) -- by GNOME's schema and key, and the record
//! that refuses it in place of a GNOME setting: no schema of the desktop
//! declares it, and the rule over the owned spellings (C-SPELLINGS-1,
//! [`crate::spellings`]) holds every string of the product's code and
//! every file of its data to naming it nowhere, an owned spelling owned by
//! no one.
//!
//! The Settings' own rows are not read here (roadmap M22.407, after
//! settingsscope): their GNOME match is a row of GNOME's Settings over a
//! system service, not a key a schema pins.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use atomos_roadmap::is_id as is_row;
use atomos_tsv::{Fields, Form, Refused};
use atomos_xml::{Bounds, Element, Spaces};
use syn::parse::Parser as _;
use syn::spanned::Spanned as _;
use syn::visit::{self, Visit};

use crate::lists::QUESTIONS;
use crate::lists::questions::questions;
use crate::syntax::{self, is_rust};
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rulebook's rule.
const PARAGRAPH: &str = "R1.8";

/// The table of the desktop's settings: the source.
pub(crate) const TABLE: &str = "docs/desktop/settings.tsv";

/// GNOME's keys, pinned.
pub(crate) const PINNED: &str = "docs/desktop/gnome-keys.tsv";

/// The decisions, a page each.
const DECISIONS: &str = "docs/decisions/";

/// The roadmap's pages, whose rows a key may rest on.
const ROADMAP: &str = atomos_roadmap::DIRECTORY;

/// The desktop's rulebook, whose rules a state key may rest on.
const RULEBOOK: &str = "docs/desktop/rules.md";

/// Where the desktop's crates are.
const CRATES: &str = "crates/";

/// The model's definitions, whose `Way::word` is the one home of R1.8's
/// words: the ways people differ that a setting may serve, and `state`.
const MODEL_DEFINITION: &str = "crates/atomos-preferences-model/src/definition.rs";

/// The model's own crate, which defines the declarations' types and tests
/// them: no declaration of a setting of the desktop's.
const MODEL: &str = "crates/atomos-preferences-model/";

/// What a file that declares a person's setting's parts holds: the paths
/// the rule reads, each the type and its variant. A file without any is
/// not parsed.
const DECLARING: [&[u8]; 3] = [b"Admission::Gnome", b"Admission::Record", b"Serves::Record"];

/// What a finding at a declaration begins with.
const DECLARED: &str = "a person's setting declared here";

/// The word of a key an app keeps rather than a person chooses.
const STATE: &str = "state";

/// The word of a key of GNOME's that no part of atomos reads, writes or
/// defaults: its row's last column the record that refuses it.
pub(crate) const REFUSED: &str = "refused";

/// What a GNOME match without one begins with.
const NONE: &str = "none: ";

/// What a schema may make its reader hold: far more than any the desktop
/// writes, which hold under a hundred keys in a few kilobytes.
const BOUNDS: Bounds = Bounds {
    bytes: 1 << 20,
    depth: 8,
    elements: 1 << 12,
    attributes: 16,
    declarations: 8,
    text: 1 << 16,
    namespaces: 8,
    definitions: 0,
};

/// The namespace a schema's names are read in: whether a name is in one.
/// Every element and attribute of GLib's schemas is in none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Namespaced(bool);

impl Spaces for Namespaced {
    fn named(namespace: Option<&[u8]>) -> Self {
        Self(namespace.is_some())
    }
}

/// No namespace: GLib's schemas'.
const NO_NAMESPACE: Namespaced = Namespaced(false);

/// A key of a schema, by the schema's id and its own name.
type Key = (String, String);

/// A place of a line: a file and the line's number from one.
type Place = (String, usize);

/// A row of the table: what the key serves and its GNOME match, and its
/// line.
struct Row {
    /// What the key serves.
    serves: String,
    /// Its GNOME match, as written.
    gnome: String,
    /// The table's line it is on.
    line: usize,
}

/// The table's form: the schema's id, the key, what it serves and the
/// GNOME setting it matches.
const SETTINGS: Form<4> = Form::new(["schema", "key", "serves", "gnome"]);

/// The form of GNOME's keys, pinned: the schema's id, the key, and the
/// project and release it was read at.
const GNOME_KEYS: Form<3> = Form::new(["schema", "key", "release"]);

/// The text of the file at `path`, empty where the tree holds none.
fn text(tree: &Tree, path: &str) -> String {
    tree.file(path).map_or_else(String::new, |bytes| {
        String::from_utf8_lossy(bytes).into_owned()
    })
}

/// A finding of the rule.
fn finding((path, line): Place, message: String) -> Finding {
    Finding {
        path,
        line,
        column: 0,
        rule: PARAGRAPH,
        message,
    }
}

/// Whether `path` is a schema of a desktop crate: a file named
/// `<id>.gschema.xml` directly in its crate's `data/`, the crate wherever
/// it lies ([`crate::domains::in_crate`]) -- a test's fixture is none.
fn schema_file(path: &str) -> bool {
    crate::domains::in_crate(path)
        .and_then(|krate| krate.within.strip_prefix("data/"))
        .is_some_and(|file| !file.contains('/') && file.ends_with(".gschema.xml"))
}

/// The line of `text` the key `name` of the schema `id` is declared on:
/// the first line naming it after the line that names the schema and
/// after the line `after` -- a declaration found already there.
fn line_of(text: &str, id: &str, name: &str, after: usize) -> usize {
    let schema = format!("id=\"{id}\"");
    let key = format!("name=\"{name}\"");
    let lines: Vec<&str> = text.lines().collect();
    let start = lines
        .iter()
        .position(|line| line.contains(&schema))
        .unwrap_or_default();
    lines
        .iter()
        .enumerate()
        .skip(start.max(after))
        .find(|(_, line)| line.contains(&key))
        .map_or(0, |(index, _)| index + 1)
}

/// Every key of the desktop's schemas, each at its place, and a finding
/// for each schema that cannot be read or is no GLib schema list, and for
/// each key declared a second time.
fn declared(tree: &Tree, findings: &mut Vec<Finding>) -> BTreeMap<Key, Place> {
    let mut keys = BTreeMap::new();
    for (path, bytes) in tree.under(&[CRATES]) {
        if !schema_file(path) {
            continue;
        }
        let root: Element<Namespaced> = match atomos_xml::read(bytes, &BOUNDS) {
            Ok(root) => root,
            // At the reader's place, with its reason.
            Err(error) => {
                findings.push(Finding {
                    column: usize::try_from(error.at.column()).unwrap_or(usize::MAX),
                    ..finding(
                        (
                            path.to_owned(),
                            usize::try_from(error.at.line()).unwrap_or(usize::MAX),
                        ),
                        format!(
                            "the schema cannot be read, so its keys cannot be held to {TABLE}: {}",
                            atomos_error::said(&error.why)
                        ),
                    )
                });
                continue;
            }
        };
        if !root.is(NO_NAMESPACE, "schemalist") {
            findings.push(finding(
                (path.to_owned(), 0),
                format!(
                    "the schema's root is no <schemalist> of GLib's, in no namespace, so its \
                     keys cannot be held to {TABLE}"
                ),
            ));
            continue;
        }
        let text = String::from_utf8_lossy(bytes);
        for schema in root.all(NO_NAMESPACE, "schema") {
            let id = schema.attribute("id").unwrap_or_default();
            for key in schema.all(NO_NAMESPACE, "key") {
                let name = key.attribute("name").unwrap_or_default();
                match keys.entry((id.to_owned(), name.to_owned())) {
                    Entry::Vacant(vacant) => {
                        vacant.insert((path.to_owned(), line_of(&text, id, name, 0)));
                    }
                    Entry::Occupied(occupied) => {
                        let (first, line) = occupied.get();
                        let after = if first == path { *line } else { 0 };
                        findings.push(finding(
                            (path.to_owned(), line_of(&text, id, name, after)),
                            format!(
                                "{id} {name} is declared already, in {first} on line {line}: \
                                 one schema, one place"
                            ),
                        ));
                    }
                }
            }
        }
    }
    keys
}

/// The keys of GNOME's schemas `docs/desktop/gnome-keys.tsv` pins, and a
/// finding for each of its rows not of its three columns.
fn pinned(tree: &Tree, findings: &mut Vec<Finding>) -> BTreeSet<Key> {
    let text = text(tree, PINNED);
    let mut keys = BTreeSet::new();
    for row in GNOME_KEYS.rows(&text) {
        match row {
            Ok(Fields {
                values: [schema, key, _],
                ..
            }) => {
                keys.insert((schema.to_owned(), key.to_owned()));
            }
            Err(Refused { line, .. }) => findings.push(finding(
                (PINNED.to_owned(), line),
                "a row is GNOME's schema, its key and the release it was read at, a tab \
                 between each"
                    .to_owned(),
            )),
        }
    }
    keys
}

/// The rows of the table, each by its key, and a finding for each row not
/// of its four columns and each key given a second row.
fn table(tree: &Tree, findings: &mut Vec<Finding>) -> BTreeMap<Key, Row> {
    let text = text(tree, TABLE);
    let mut rows = BTreeMap::new();
    for read in SETTINGS.rows(&text) {
        let Fields {
            line,
            values: [schema, key, serves, gnome],
        } = match read {
            Ok(fields) => fields,
            Err(Refused { line, .. }) => {
                findings.push(finding(
                    (TABLE.to_owned(), line),
                    "a row is the schema's id, the key, what it serves and the GNOME setting it \
                     matches, a tab between each"
                        .to_owned(),
                ));
                continue;
            }
        };
        let row = Row {
            serves: serves.to_owned(),
            gnome: gnome.to_owned(),
            line,
        };
        if let Some(first) = rows.insert((schema.to_owned(), key.to_owned()), row) {
            findings.push(finding(
                (TABLE.to_owned(), line),
                format!(
                    "{schema} {key} has a row already, on line {}: one row a key",
                    first.line
                ),
            ));
        }
    }
    rows
}

/// A key of GNOME's the table refuses ([`REFUSED`]): its line, its
/// schema, the key and the record that refuses it.
pub(crate) struct Refusal {
    /// Its row's line in the table, from one.
    pub(crate) line: usize,
    /// GNOME's schema.
    pub(crate) schema: String,
    /// The key.
    pub(crate) key: String,
    /// The record that refuses it.
    pub(crate) record: String,
}

/// The keys the table `text` refuses, in its order: each row in form whose
/// word is [`REFUSED`]. A row out of form is [`RULE`]'s finding.
pub(crate) fn refusals(text: &str) -> Vec<Refusal> {
    SETTINGS
        .rows(text)
        .filter_map(Result::ok)
        .filter(|fields| fields.values[2] == REFUSED)
        .map(
            |Fields {
                 line,
                 values: [schema, key, _, record],
             }| Refusal {
                line,
                schema: schema.to_owned(),
                key: key.to_owned(),
                record: record.to_owned(),
            },
        )
        .collect()
}

/// The records a key may rest on, read once from the tree.
struct Records {
    /// The decisions, each by its number, with whether it is accepted: its
    /// status begins `accepted` or `amended`.
    decisions: BTreeMap<String, bool>,
    /// The rows of the roadmap's milestones.
    rows: BTreeSet<String>,
    /// The questions, each by its id, with whether it is settled.
    questions: BTreeMap<String, bool>,
    /// The rulebook, as text.
    rulebook: String,
}

impl Records {
    /// The records of `tree`.
    fn of(tree: &Tree) -> Self {
        Self {
            decisions: tree
                .under(&[DECISIONS])
                .filter_map(|(path, bytes)| {
                    let file = path.strip_prefix(DECISIONS)?;
                    let (number, _) = file.split_once('-')?;
                    (!file.contains('/') && crate::syntax::has_extension(file, "md"))
                        .then(|| (number.to_owned(), in_force(&String::from_utf8_lossy(bytes))))
                })
                .collect(),
            rows: crate::roadmap::pages(tree)
                .milestones()
                .into_keys()
                .collect(),
            questions: questions(&text(tree, QUESTIONS))
                .into_iter()
                .map(|(id, question)| (id, !question.open))
                .collect(),
            rulebook: text(tree, RULEBOOK),
        }
    }

    /// Whether `id` is a record that allows a key GNOME does not have: an
    /// accepted decision -- its status `accepted` or `amended` -- a roadmap
    /// row or a settled question.
    fn allow(&self, id: &str) -> bool {
        if is_decision(id) {
            self.decisions.get(id) == Some(&true)
        } else if is_row(id) {
            self.rows.contains(id)
        } else {
            self.questions.get(id) == Some(&true)
        }
    }

    /// Whether `id` allows the key `key` that an app keeps rather than a
    /// person chooses: a record [`Records::allow`] takes, or a rule of the
    /// rulebook whose own paragraph names the key.
    fn allow_state(&self, id: &str, key: &str) -> bool {
        self.allow(id)
            || is_rule(id)
                && self
                    .rule(id)
                    .is_some_and(|paragraph| paragraph.contains(&format!("`{key}`")))
    }

    /// The paragraph of the rulebook's rule `id`: from its bold id to the
    /// next rule's or the next heading.
    fn rule(&self, id: &str) -> Option<&str> {
        let start = self.rulebook.find(&format!("**{id} "))?;
        let rest = &self.rulebook[start..];
        let end = [rest.find("\n- **R"), rest.find("\n#")]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(rest.len());
        Some(&rest[..end])
    }
}

/// Whether a decision's page says it is accepted: the status of its
/// header begins `accepted` or `amended`.
fn in_force(page: &str) -> bool {
    page.split_once("**Status:**").is_some_and(|(_, status)| {
        let status = status.trim_start();
        status.starts_with("accepted") || status.starts_with("amended")
    })
}

/// Whether `text` is a decision's number: four digits.
fn is_decision(text: &str) -> bool {
    text.len() == 4 && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether `text` is a rule's id of the rulebook: `R`, the section, a
/// point and the rule, in digits.
fn is_rule(text: &str) -> bool {
    text.strip_prefix('R')
        .and_then(|rest| rest.split_once('.'))
        .is_some_and(|(section, rule)| {
            [section, rule]
                .iter()
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        })
}

/// What is wrong with the row of the key `key`, where anything is: what it
/// serves held to `ways`, R1.8's words as the model says them -- to none
/// where none were read, which [`ways`] says at the model.
fn judged(
    key: &str,
    row: &Row,
    ways: &[String],
    pinned: &BTreeSet<Key>,
    records: &Records,
) -> Vec<String> {
    let mut wrong = Vec::new();
    if !ways.is_empty() && !ways.contains(&row.serves) && !records.allow(&row.serves) {
        wrong.push(format!(
            "it serves '{}', which is neither a word of R1.8's list ({}) nor an accepted \
             decision, a roadmap row or a settled question of the tree",
            row.serves,
            ways.join(", ")
        ));
    }
    if let Some(id) = row.gnome.strip_prefix(NONE) {
        if row.serves == STATE {
            if !records.allow_state(id, key) {
                wrong.push(format!(
                    "it rests on '{id}', which is no accepted decision, roadmap row or settled \
                     question of the tree, nor a rule of the rulebook that names `{key}`: name \
                     the record that brought the key"
                ));
            }
        } else if !records.allow(id) {
            wrong.push(format!(
                "it rests on '{id}', which is no accepted decision, roadmap row or settled \
                 question of the tree: name the record that allows a key GNOME does not have"
            ));
        }
    } else {
        let matched = row
            .gnome
            .split_once(' ')
            .map(|(schema, key)| (schema.to_owned(), key.to_owned()));
        if !matched.is_some_and(|key| pinned.contains(&key)) {
            wrong.push(format!(
                "its GNOME setting '{}' is no key {PINNED} pins: name GNOME's schema and key, a \
                 space between them, as the port's upstream has them, or '{NONE}' and the \
                 record that allows the key",
                row.gnome
            ));
        }
    }
    wrong
}

/// The value of `expression` where it is a string literal.
fn literal(expression: &syn::Expr) -> Option<String> {
    match expression {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(text),
            ..
        }) => Some(text.value()),
        _ => None,
    }
}

/// R1.8's words as `file`, the model's definitions, says them: the string
/// of each arm of the match on `self` that is the whole body of
/// `Way::word`, in the arms' order. None where the file holds no such
/// function, or an arm says its word by no literal.
fn way_words(file: &syn::File) -> Option<Vec<String>> {
    file.items.iter().find_map(|item| {
        let syn::Item::Impl(block) = item else {
            return None;
        };
        let named = block.trait_.is_none()
            && matches!(&*block.self_ty, syn::Type::Path(path) if path.path.is_ident("Way"));
        if !named {
            return None;
        }
        block.items.iter().find_map(|inner| match inner {
            syn::ImplItem::Fn(function) if function.sig.ident == "word" => {
                arms_words(&function.block)
            }
            _ => None,
        })
    })
}

/// The string of each arm of the match on `self` that is the whole of
/// `body`, in order; none where the body is no such match, holds no arm,
/// or an arm says its word by no literal.
fn arms_words(body: &syn::Block) -> Option<Vec<String>> {
    let [syn::Stmt::Expr(syn::Expr::Match(matched), None)] = body.stmts.as_slice() else {
        return None;
    };
    let on_self = matches!(&*matched.expr, syn::Expr::Path(path) if path.path.is_ident("self"));
    if !on_self || matched.arms.is_empty() {
        return None;
    }
    matched.arms.iter().map(|arm| literal(&arm.body)).collect()
}

/// R1.8's words, read from their one home, the model's `Way::word`
/// ([`MODEL_DEFINITION`]); none, and a finding at the model, where its
/// file is missing, is no Rust the rule can read, or says no words so.
fn ways(tree: &Tree, findings: &mut Vec<Finding>) -> Vec<String> {
    let place = || (MODEL_DEFINITION.to_owned(), 0);
    let Some(bytes) = tree.file(MODEL_DEFINITION) else {
        findings.push(finding(
            place(),
            "the model's definitions are missing, and with them `Way::word`, the one home of \
             R1.8's words, so the table's rows cannot be held to them: keep the model's `Way` \
             and its `word` here"
                .to_owned(),
        ));
        return Vec::new();
    };
    let file = match syntax::read(MODEL_DEFINITION, bytes, PARAGRAPH) {
        Ok(file) => file,
        Err(unread) => {
            findings.push(unread);
            return Vec::new();
        }
    };
    way_words(&file).unwrap_or_else(|| {
        findings.push(finding(
            place(),
            "holds no `impl Way` whose `fn word(self)` is a match on `self` that says each way's \
             word as a literal, the one home of R1.8's words, so the table's rows cannot be held \
             to them: write each word as a literal in its arm"
                .to_owned(),
        ));
        Vec::new()
    })
}

/// What a declaration of a person's setting names, as a file writes it.
enum Named {
    /// `Admission::Gnome`'s schema and key: the GNOME setting it matches.
    Gnome(String, String),
    /// `Admission::Record`'s record: what allows a setting GNOME lacks.
    Admitted(String),
    /// `Serves::Record`'s record: what allows what it serves.
    Served(String),
    /// One of them written as no literal: what it names.
    Unwritten(&'static str),
}

/// Whether the last two segments of `path` are `kind` and `variant`.
fn names(path: &syn::Path, kind: &str, variant: &str) -> bool {
    let mut segments = path.segments.iter().rev();
    let (Some(last), Some(before)) = (segments.next(), segments.next()) else {
        return false;
    };
    last.ident == variant && before.ident == kind
}

/// The parts of the declarations of persons' settings a file names, each
/// at its line.
struct Declarations(Vec<(usize, Named)>);

impl<'ast> Visit<'ast> for Declarations {
    fn visit_expr_struct(&mut self, made: &'ast syn::ExprStruct) {
        if names(&made.path, "Admission", "Gnome") {
            let part = |name: &str| {
                made.fields
                    .iter()
                    .find(|value| match &value.member {
                        syn::Member::Named(member) => member == name,
                        syn::Member::Unnamed(_) => false,
                    })
                    .and_then(|value| literal(&value.expr))
            };
            let named = match (part("schema"), part("key")) {
                (Some(schema), Some(key)) => Named::Gnome(schema, key),
                _ => Named::Unwritten("its GNOME setting"),
            };
            self.0.push((syntax::place(made.path.span()).0, named));
        }
        visit::visit_expr_struct(self, made);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(function) = &*call.func {
            let admitted = names(&function.path, "Admission", "Record");
            if admitted || names(&function.path, "Serves", "Record") {
                let record = match (call.args.len(), call.args.first()) {
                    (1, Some(argument)) => literal(argument),
                    _ => None,
                };
                let named = match (record, admitted) {
                    (Some(record), true) => Named::Admitted(record),
                    (Some(record), false) => Named::Served(record),
                    (None, true) => Named::Unwritten("the record that admits it"),
                    (None, false) => Named::Unwritten("the record it serves"),
                };
                self.0.push((syntax::place(function.path.span()).0, named));
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        // A macro's arguments, where they are expressions: an assertion's.
        // A `matches!`'s second is a pattern, which declares nothing.
        let parser = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
        if let Ok(expressions) = parser.parse2(invoked.tokens.clone()) {
            let matching = invoked
                .path
                .segments
                .last()
                .is_some_and(|last| last.ident == "matches");
            let taken = if matching { 1 } else { expressions.len() };
            for expression in expressions.iter().take(taken) {
                self.visit_expr(expression);
            }
        }
    }
}

/// What is wrong with what a declaration names, where anything is: a
/// GNOME setting `pinned` does not hold, a record `records` do not allow,
/// or a part the rule cannot read.
fn judged_declaration(named: &Named, pinned: &BTreeSet<Key>, records: &Records) -> Option<String> {
    match named {
        Named::Gnome(schema, key) => (!pinned.contains(&(schema.clone(), key.clone()))).then(|| {
            format!(
                "its GNOME setting '{schema} {key}' is no key {PINNED} pins: name GNOME's schema \
                 and key as the port's upstream has them, or `Admission::Record` and the record \
                 that allows a setting GNOME does not have"
            )
        }),
        Named::Admitted(record) => (!records.allow(record)).then(|| {
            format!(
                "it rests on '{record}', which is no accepted decision, roadmap row or settled \
                 question of the tree: name the record that allows a setting GNOME does not have"
            )
        }),
        Named::Served(record) => (!records.allow(record)).then(|| {
            format!(
                "it serves '{record}', which is no accepted decision, roadmap row or settled \
                 question of the tree: name the record that allows it, or the `Way` of R1.8's \
                 list it serves"
            )
        }),
        Named::Unwritten(what) => Some(format!(
            "it names {what} by no literal, and R1.8 reads literals alone: write the schema, key \
             or record as a literal where the declaration names it"
        )),
    }
}

/// Every declaration of a person's setting, in a Rust file under `crates/`
/// but the model's own crate, whose GNOME setting `pinned` does not hold,
/// whose record `records` do not allow, or whose part is no literal; and
/// every such file the rule cannot read.
fn declarations(
    tree: &Tree,
    pinned: &BTreeSet<Key>,
    records: &Records,
    findings: &mut Vec<Finding>,
) {
    for (path, bytes) in tree.under(&[CRATES]) {
        if !is_rust(path)
            || path.starts_with(MODEL)
            || !DECLARING.iter().any(|word| syntax::holds(bytes, word))
        {
            continue;
        }
        let file = match syntax::read(path, bytes, PARAGRAPH) {
            Ok(file) => file,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let mut found = Declarations(Vec::new());
        found.visit_file(&file);
        for (line, named) in &found.0 {
            if let Some(wrong) = judged_declaration(named, pinned, records) {
                findings.push(finding(
                    (path.to_owned(), *line),
                    format!("{DECLARED}: {wrong}"),
                ));
            }
        }
    }
}

/// Every key of the desktop's schemas without its row, every row without
/// its key, every row that does not say what its key serves and the GNOME
/// setting it matches, and every declaration of a person's setting whose
/// GNOME setting or record is none the tree holds.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    let ways = ways(tree, &mut findings);
    let keys = declared(tree, &mut findings);
    let pinned = pinned(tree, &mut findings);
    let rows = table(tree, &mut findings);
    let records = Records::of(tree);
    declarations(tree, &pinned, &records, &mut findings);
    for ((schema, key), place) in &keys {
        if !rows.contains_key(&(schema.clone(), key.clone())) {
            findings.push(finding(
                place.clone(),
                format!(
                    "the key {key} of {schema} has no row in {TABLE}: add one that says the way \
                     people differ it serves and the GNOME setting it matches (R1.8), or the \
                     record that allows it"
                ),
            ));
        }
    }
    for ((schema, key), row) in &rows {
        let place = (TABLE.to_owned(), row.line);
        if row.serves == REFUSED {
            if let Some(declared) = keys.get(&(schema.clone(), key.clone())) {
                findings.push(finding(
                    declared.clone(),
                    format!(
                        "declares the key {key} of {schema}, which {TABLE} refuses on its line \
                         {}: no part of atomos reads, writes or defaults it",
                        row.line
                    ),
                ));
            }
            if !records.allow(&row.gnome) {
                findings.push(finding(
                    place,
                    format!(
                        "{schema} {key}: it is refused by '{}', which is no accepted decision, \
                         roadmap row or settled question of the tree: name the record that \
                         refuses the key",
                        row.gnome
                    ),
                ));
            }
            continue;
        }
        if !keys.contains_key(&(schema.clone(), key.clone())) {
            findings.push(finding(
                place.clone(),
                format!(
                    "{schema} {key} is no key of the desktop's schemas \
                     (crates/<crate>/data/*.gschema.xml): the row goes with its key"
                ),
            ));
        }
        for wrong in judged(key, row, &ways, &pinned, &records) {
            findings.push(finding(place.clone(), format!("{schema} {key}: {wrong}")));
        }
    }
    findings
}

/// A schema of one key, `tab-width`, of an app's crate.
const SCHEMA: (&str, &str) = (
    "crates/atomos-alpha/data/de.ts13.atomos.Alpha.gschema.xml",
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- <key name=\"commented\"/> -->\n\
     <schemalist>\n  <schema id=\"de.ts13.atomos.Alpha\" path=\"/de/ts13/atomos/Alpha/\">\n    \
     <key name=\"tab-width\" type=\"u\">\n      <default>8</default>\n    </key>\n  </schema>\n\
     </schemalist>\n",
);

/// A test's fixture of a schema, which is no setting of the desktop.
const FIXTURE: (&str, &str) = (
    "crates/atomos-alpha/tests/fixtures/settings/de.ts13.atomos.Test.gschema.xml",
    "<schemalist>\n  <schema id=\"de.ts13.atomos.Test\">\n    <key name=\"x\" type=\"b\"/>\n  \
     </schema>\n</schemalist>\n",
);

/// A schema of another app's crate, whose keys rest on records, with an
/// element in a namespace.
const BETA: (&str, &str) = (
    "crates/atomos-beta/data/de.ts13.atomos.Beta.gschema.xml",
    "<schemalist xmlns:n=\"urn:atomos:note\">\n  <n:note/>\n  \
     <schema id=\"de.ts13.atomos.Beta\">\n    \
     <key name=\"autosave\" type=\"b\"/>\n    <key name=\"folder-show-hidden\" type=\"b\"/>\n    \
     <key name=\"window-maximized\" type=\"b\"/>\n    <key name=\"view\" type=\"s\"/>\n    \
     <key name=\"shown\" type=\"s\"/>\n  \
     </schema>\n</schemalist>\n",
);

/// GNOME's keys pinned: GNOME Text Editor's two.
const PINNED_KEYS: (&str, &str) = (
    PINNED,
    "# GNOME's keys.\norg.gnome.TextEditor\ttab-width\tgnome-text-editor 51.0\n\
     org.gnome.TextEditor\tindent-width\tgnome-text-editor 51.0\n",
);

/// The records: an accepted decision, the roadmap, a settled question and
/// an open one, the rulebook, and a proposed decision.
const RECORDS: [(&str, &str); 5] = [
    (
        "docs/decisions/0143-the-sound-recorder.md",
        "# 0143\n\n**Date:** 2026-12-20 \u{b7} **Status:** accepted (the owner's answers)\n",
    ),
    (
        "docs/planning/roadmap/M12.md",
        "# M12 -- The apps\n\n| ID | Item | Days | Source |\n|---|---|---|---|\n\
         | M12.22 | the folder pane | 1 | owner |\n",
    ),
    (
        QUESTIONS,
        "| ID | Answer |\n|---|---|\n| Q-544 | settled |\n| Q-545 | **Open** -- asked |\n",
    ),
    (
        RULEBOOK,
        "- **R23.13 Window state.** The kit remembers `window-width` and\n  \
         `window-maximized`.\n- **R23.14 Review.** It names `autosave`.\n## 24. Next\n",
    ),
    (
        "docs/decisions/0206-the-weather.md",
        "# 0206\n\n**Date:** 2026-12-21 \u{b7} **Status:** proposed\n",
    ),
];

/// The model's definitions: `Way::word`, R1.8's seven words.
const MODEL_WAYS: (&str, &str) = (
    MODEL_DEFINITION,
    "/// A way.\npub enum Way {\n    Language,\n    Keyboard,\n    Accessibility,\n    \
     Hardware,\n    Privacy,\n    Work,\n    State,\n}\n\n\
     impl Way {\n    /// Its word.\n    pub const fn word(self) -> &'static str {\n        \
     match self {\n            Self::Language => \"language\",\n            \
     Self::Keyboard => \"keyboard\",\n            \
     Self::Accessibility => \"accessibility\",\n            \
     Self::Hardware => \"hardware\",\n            Self::Privacy => \"privacy\",\n            \
     Self::Work => \"work\",\n            Self::State => \"state\",\n        }\n    }\n}\n",
);

/// Where the cases declare persons' settings: an app's crate's code.
const DECLARING_FILE: &str = "crates/atomos-alpha/src/settings.rs";

/// The table without a row, where the cases' settings are declared alone.
const NO_ROWS: (&str, &str) = (TABLE, "# The desktop's settings.\n");

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: PARAGRAPH,
    paragraph: PARAGRAPH,
    holds: "every key of the desktop's schemas has its row in docs/desktop/settings.tsv, which \
            says the way people differ it serves, a word of the model's Way, and the GNOME \
            setting it matches, a key docs/desktop/gnome-keys.tsv pins, or the record that \
            allows it; and every person's setting declared in Rust names a pinned key or a \
            record the tree holds",
    // Positive (decision 0279): the table matched to the keys the tree's
    // schemas declare, both ways, each row to the model's words, the
    // pinned keys and the records of the tree, and each declaration in
    // Rust to the pinned keys and the records.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &[
        CRATES,
        MODEL_DEFINITION,
        TABLE,
        PINNED,
        DECISIONS,
        ROADMAP,
        QUESTIONS,
        RULEBOOK,
    ],
    reads: Reads::Rust,
    check,
    breakers: &[
        Case {
            name: "a key without its row",
            files: &[
                MODEL_WAYS,
                SCHEMA,
                PINNED_KEYS,
                RECORDS[0],
                RECORDS[1],
                RECORDS[2],
                RECORDS[3],
                (TABLE, "# The desktop's settings.\n"),
            ],
            links: &[],
        },
        Case {
            name: "a row naming a GNOME key the pin does not hold",
            files: &[
                MODEL_WAYS,
                SCHEMA,
                PINNED_KEYS,
                RECORDS[0],
                RECORDS[1],
                RECORDS[2],
                RECORDS[3],
                (
                    TABLE,
                    "de.ts13.atomos.Alpha\ttab-width\twork\torg.gnome.TextEditor tab-size\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a row resting on a decision the tree does not hold",
            files: &[
                MODEL_WAYS,
                SCHEMA,
                PINNED_KEYS,
                RECORDS[0],
                RECORDS[1],
                RECORDS[2],
                RECORDS[3],
                (TABLE, "de.ts13.atomos.Alpha\ttab-width\twork\tnone: 0999\n"),
            ],
            links: &[],
        },
        Case {
            name: "a row of no key, a row of three columns and a second row of a key",
            files: &[
                MODEL_WAYS,
                SCHEMA,
                PINNED_KEYS,
                RECORDS[0],
                RECORDS[1],
                RECORDS[2],
                RECORDS[3],
                (
                    TABLE,
                    "de.ts13.atomos.Alpha\ttab-width\twork\torg.gnome.TextEditor tab-width\n\
                     de.ts13.atomos.Alpha\ttab-width\twork\tnone: M12.22\n\
                     de.ts13.atomos.Alpha\tgone\tstate\tnone: M12.22\n\
                     de.ts13.atomos.Alpha\tindent-width\twork\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a setting serving taste, and one resting on a rule of the rulebook",
            files: &[
                MODEL_WAYS,
                SCHEMA,
                PINNED_KEYS,
                RECORDS[0],
                RECORDS[1],
                RECORDS[2],
                RECORDS[3],
                (
                    TABLE,
                    "de.ts13.atomos.Alpha\ttab-width\ttaste\tnone: R23.13\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a schema that cannot be read, a pinned row of two columns and one with an \
                   empty cell",
            files: &[
                MODEL_WAYS,
                (SCHEMA.0, "<schemalist><schema id=\"x\">\n"),
                (
                    PINNED,
                    "org.gnome.TextEditor\ttab-width\n\
                     org.gnome.TextEditor\t\tgnome-text-editor 51.0\n",
                ),
                (TABLE, "# The desktop's settings.\n"),
            ],
            links: &[],
        },
        Case {
            name: "a setting on a proposed decision and on an open question, a state key on a \
                   rule that does not name it, a GNOME setting without its key",
            files: &[
                MODEL_WAYS,
                BETA,
                PINNED_KEYS,
                RECORDS[0],
                RECORDS[1],
                RECORDS[2],
                RECORDS[3],
                RECORDS[4],
                (
                    TABLE,
                    "de.ts13.atomos.Beta\tautosave\twork\tnone: 0206\n\
                     de.ts13.atomos.Beta\tfolder-show-hidden\tQ-545\tnone: Q-545\n\
                     de.ts13.atomos.Beta\tview\tstate\tnone: R23.14\n\
                     de.ts13.atomos.Beta\twindow-maximized\tstate\torg.gnome.TextEditor\n\
                     de.ts13.atomos.Beta\tshown\tstate\tnone: 0206\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a schema list in another namespace, and a key declared in two files",
            files: &[
                MODEL_WAYS,
                SCHEMA,
                PINNED_KEYS,
                (
                    "crates/atomos-gamma/data/de.ts13.atomos.Alpha.gschema.xml",
                    "<schemalist>\n<schema id=\"de.ts13.atomos.Alpha\">\n\
                     <key name=\"tab-width\" type=\"u\"/>\n</schema>\n</schemalist>\n",
                ),
                (
                    "crates/atomos-delta/data/de.ts13.atomos.Delta.gschema.xml",
                    "<schemalist xmlns=\"urn:other\"><schema id=\"d\"><key name=\"k\"/></schema>\
                     </schemalist>\n",
                ),
                (
                    TABLE,
                    "de.ts13.atomos.Alpha\ttab-width\twork\torg.gnome.TextEditor tab-width\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a key declared twice in one schema of one file",
            files: &[
                MODEL_WAYS,
                (
                    "crates/atomos-epsilon/data/de.ts13.atomos.Epsilon.gschema.xml",
                    "<schemalist>\n<schema id=\"de.ts13.atomos.Epsilon\">\n<key name=\"k\"/>\n\
                     <key name=\"k\"/>\n</schema>\n</schemalist>\n",
                ),
                (TABLE, "de.ts13.atomos.Epsilon\tk\tstate\tnone: M12.22\n"),
                RECORDS[1],
            ],
            links: &[],
        },
        Case {
            name: "a key of the desktop's schema its row refuses, and a refusal resting on a \
                   proposed decision",
            files: &[
                SCHEMA,
                PINNED_KEYS,
                RECORDS[0],
                RECORDS[4],
                (
                    TABLE,
                    "de.ts13.atomos.Alpha\ttab-width\trefused\t0143\n\
                     org.gnome.desktop.example\tswitch-off\trefused\t0206\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a person's setting declared matching a GNOME key the pin does not hold",
            files: &[
                MODEL_WAYS,
                PINNED_KEYS,
                RECORDS[0],
                RECORDS[1],
                RECORDS[2],
                RECORDS[3],
                NO_ROWS,
                (
                    DECLARING_FILE,
                    "const TAB: Person = Person {\n    serves: Serves::Way(Way::Work),\n    \
                     admitted_by: Admission::Gnome {\n        \
                     schema: \"org.gnome.TextEditor\",\n        key: \"tab-size\",\n    },\n};\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "persons' settings declared on a decision the tree does not hold, on a proposed \
                   one, and serving an open question",
            files: &[
                MODEL_WAYS,
                PINNED_KEYS,
                RECORDS[0],
                RECORDS[1],
                RECORDS[2],
                RECORDS[3],
                RECORDS[4],
                NO_ROWS,
                (
                    DECLARING_FILE,
                    "const A: Admission = Admission::Record(\"0999\");\n\
                     const B: Admission = Admission::Record(\"0206\");\n\
                     const S: Serves = atomos_preferences_model::Serves::Record(\"Q-545\");\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "persons' settings declared by no literal: a record by a constant, a GNOME \
                   schema by a constant in an assertion, a record by a macro",
            files: &[
                MODEL_WAYS,
                PINNED_KEYS,
                RECORDS[0],
                NO_ROWS,
                (
                    DECLARING_FILE,
                    "const A: Admission = Admission::Record(RECORD);\n\
                     fn f(p: &Person) {\n    \
                     assert_eq!(p.admitted_by, Admission::Gnome { schema: SCHEMA, \
                     key: \"tab-width\" });\n\
                     }\n\
                     const S: Serves = Serves::Record(concat!(\"01\", \"43\"));\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the model's definitions missing",
            files: &[
                SCHEMA,
                PINNED_KEYS,
                (
                    TABLE,
                    "de.ts13.atomos.Alpha\ttab-width\twork\torg.gnome.TextEditor tab-width\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the model's definitions without Way::word, another type's word beside them",
            files: &[
                (
                    MODEL_DEFINITION,
                    "impl Way {\n    pub const ALL: [Self; 0] = [];\n}\n\
                     impl Other {\n    pub const fn word(self) -> &'static str {\n        \
                     match self {\n            Self::A => \"a\",\n        }\n    }\n}\n",
                ),
                SCHEMA,
                PINNED_KEYS,
                (
                    TABLE,
                    "de.ts13.atomos.Alpha\ttab-width\twork\torg.gnome.TextEditor tab-width\n",
                ),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "keys with their rows: one matched to a pinned key, one serving what a decision \
               allows and resting on a question, one on a roadmap row, a state key on a rule of \
               the rulebook that names it, others on a question and a roadmap row; a name in a \
               namespace; the fixture of a test, which is no setting; persons' settings declared \
               matching a pinned key, serving an accepted decision through a constant, admitted \
               by a roadmap row through a helper, by a settled question by the whole path and \
               by an accepted decision, a record in an assertion, a pattern in a matches!, other \
               types' Admission; a declaration in the model's own crate",
        files: &[
            (
                DECLARING_FILE,
                "const SETTINGS_RECORD: Serves = Serves::Record(\"0143\");\n\
                 const TAB: Person = Person {\n    serves: SETTINGS_RECORD,\n    \
                 admitted_by: Admission::Gnome {\n        \
                 schema: \"org.gnome.TextEditor\",\n        key: \"tab-width\",\n    },\n};\n\
                 const FOLDER: DecidedBy = offered(Serves::Way(Way::Work), \
                 Admission::Record(\"M12.22\"));\n\
                 const VIEW: Admission = atomos_preferences_model::Admission::Record(\"Q-544\");\n\
                 const AUTOSAVE: Admission = Admission::Record(\"0143\");\n\
                 fn f(p: &Person, why: String, unit: &str) {\n    \
                 assert_eq!(p.serves, Serves::Record(\"0143\"));\n    \
                 assert!(matches!(p.serves, Serves::Record(record)));\n    \
                 let _ = (Admission::Held(why), Admission::new(unit));\n}\n",
            ),
            (
                "crates/atomos-preferences-model/src/lib.rs",
                "const BLANK: Admission = Admission::Record(\" \");\n",
            ),
            MODEL_WAYS,
            SCHEMA,
            BETA,
            FIXTURE,
            PINNED_KEYS,
            RECORDS[0],
            RECORDS[1],
            RECORDS[2],
            RECORDS[3],
            RECORDS[4],
            (
                TABLE,
                "# The desktop's settings.\n\n\
                 de.ts13.atomos.Alpha\ttab-width\twork\torg.gnome.TextEditor tab-width\n\
                 de.ts13.atomos.Beta\tautosave\t0143\tnone: Q-544\n\
                 de.ts13.atomos.Beta\tfolder-show-hidden\tstate\tnone: M12.22\n\
                 de.ts13.atomos.Beta\twindow-maximized\tstate\tnone: R23.13\n\
                 de.ts13.atomos.Beta\tview\tstate\tnone: Q-544\n\
                 de.ts13.atomos.Beta\tshown\tstate\tnone: M12.22\n\
                 org.gnome.desktop.example\tswitch-off\trefused\t0143\n",
            ),
        ],
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        DECLARING_FILE, MODEL_DEFINITION, RULE, Records, declarations, is_rule, line_of,
        schema_file, way_words, ways,
    };
    use crate::{Rule, Tree};

    /// What `rule` says of its breaker `case`, a line each, in order.
    fn said(rule: &Rule, case: usize) -> Vec<String> {
        let mut said: Vec<String> = (rule.check)(&rule.breakers[case].tree())
            .iter()
            .map(ToString::to_string)
            .collect();
        said.sort();
        said
    }

    /// Verifies: REQ-CI-776. Technique: partition (a refused key a schema
    /// declares, a refusal on a record out of force). Oracle: specification
    /// (decision 0340: no part of atomos declares a key it refuses).
    /// A refused key of the desktop's schema is said at its schema's line,
    /// and a refusal resting on a proposed decision at its row.
    #[test]
    fn a_refused_key_is_declared_nowhere_and_rests_on_a_record() {
        assert_eq!(
            said(&RULE, RULE.breakers.len() - 1),
            [
                "crates/atomos-alpha/data/de.ts13.atomos.Alpha.gschema.xml:5:0: declares the key \
                 tab-width of de.ts13.atomos.Alpha, which docs/desktop/settings.tsv refuses on its \
                 line 1: no part of atomos reads, writes or defaults it (R1.8)",
                "docs/desktop/settings.tsv:2:0: org.gnome.desktop.example switch-off: it \
                 is refused by '0206', which is no accepted decision, roadmap row or settled \
                 question of the tree: name the record that refuses the key (R1.8)",
            ]
        );
    }

    /// Verifies: REQ-CI-776. Technique: partition. Oracle: specification
    /// (the desktop's rulebook, R1.8).
    /// What the rule admits passes: a key matched to a pinned key of
    /// GNOME's, keys resting on a decision, a question and a roadmap row, a
    /// state key on a rule of the rulebook, and a test's fixture left
    /// aside; persons' settings declared in Rust matching a pinned key or
    /// on an accepted decision, a roadmap row or a settled question, a
    /// pattern and other types' `Admission` left aside, and the model's
    /// own crate.
    #[test]
    fn keys_with_their_rows_pass_and_a_test_s_fixture_is_no_setting() {
        for case in RULE.passers {
            let found = (RULE.check)(&case.tree());
            assert!(found.is_empty(), "{}: {found:?}", case.name);
        }
    }

    /// Verifies: REQ-CI-776. Technique: partition. Oracle: specification
    /// (R1.8: every key names what it serves and its GNOME setting).
    /// A key without its row is said at its schema's line, past a comment
    /// that names a key: the comment declares none.
    #[test]
    fn a_key_without_its_row_is_said_at_its_schema_s_line() {
        assert_eq!(
            said(&RULE, 0),
            [
                "crates/atomos-alpha/data/de.ts13.atomos.Alpha.gschema.xml:5:0: the key \
                 tab-width of de.ts13.atomos.Alpha has no row in docs/desktop/settings.tsv: add \
                 one that says the way people differ it serves and the GNOME setting it matches \
                 (R1.8), or the record that allows it (R1.8)"
            ]
        );
    }

    /// Verifies: REQ-CI-776. Technique: partition. Oracle: specification
    /// (R1.8: the GNOME setting a key matches is one GNOME has).
    /// A GNOME key the pin does not hold is said at the table's row.
    #[test]
    fn a_gnome_key_the_pin_does_not_hold_is_said() {
        assert_eq!(
            said(&RULE, 1),
            [
                "docs/desktop/settings.tsv:1:0: de.ts13.atomos.Alpha tab-width: its GNOME \
                 setting 'org.gnome.TextEditor tab-size' is no key docs/desktop/gnome-keys.tsv \
                 pins: name GNOME's schema and key, a space between them, as the port's \
                 upstream has them, or 'none: ' and the record that allows the key (R1.8)"
            ]
        );
    }

    /// Verifies: REQ-CI-776. Technique: partition. Oracle: specification
    /// (R1.8: a key GNOME does not have rests on the owner's decision).
    /// A decision the tree does not hold allows nothing.
    #[test]
    fn a_decision_the_tree_does_not_hold_allows_nothing() {
        assert_eq!(
            said(&RULE, 2),
            [
                "docs/desktop/settings.tsv:1:0: de.ts13.atomos.Alpha tab-width: it rests on \
                 '0999', which is no accepted decision, roadmap row or settled question of the \
                 tree: name the record that allows a key GNOME does not have (R1.8)"
            ]
        );
    }

    /// Verifies: REQ-CI-776. Technique: partition. Oracle: invariant (the
    /// table and the schemas' keys are one set, a row a key).
    /// A row of no key, a key's second row and a row short of a column
    /// are each said at their line.
    #[test]
    fn the_table_holds_one_row_a_key_and_no_other() {
        assert_eq!(
            said(&RULE, 3),
            [
                "docs/desktop/settings.tsv:2:0: de.ts13.atomos.Alpha tab-width has a row \
                 already, on line 1: one row a key (R1.8)",
                "docs/desktop/settings.tsv:3:0: de.ts13.atomos.Alpha gone is no key of the \
                 desktop's schemas (crates/<crate>/data/*.gschema.xml): the row goes with its \
                 key (R1.8)",
                "docs/desktop/settings.tsv:4:0: a row is the schema's id, the key, what it serves \
                 and the GNOME setting it matches, a tab between each (R1.8)"
            ]
        );
    }

    /// Verifies: REQ-CI-776. Technique: partition. Oracle: specification
    /// (R1.8's list; the rulebook's rules allow only what is no setting).
    /// A setting that serves no way people differ, and one resting on a
    /// rule of the rulebook rather than a record of the owner's, are said.
    #[test]
    fn taste_and_a_rule_of_the_rulebook_allow_no_setting() {
        assert_eq!(
            said(&RULE, 4),
            [
                "docs/desktop/settings.tsv:1:0: de.ts13.atomos.Alpha tab-width: it rests on \
                 'R23.13', which is no accepted decision, roadmap row or settled question of the \
                 tree: name the record that allows a key GNOME does not have (R1.8)",
                "docs/desktop/settings.tsv:1:0: de.ts13.atomos.Alpha tab-width: it serves \
                 'taste', which is neither a word of R1.8's list (language, keyboard, \
                 accessibility, hardware, privacy, work, state) nor an accepted decision, a \
                 roadmap row or a settled question of the tree (R1.8)"
            ]
        );
    }

    /// Verifies: REQ-CI-776. Technique: fault-injection -- a schema cut
    /// off before its end. Oracle: specification (XML 1.0: an element is
    /// closed).
    /// A schema the reader refuses is said whole, with the reader's
    /// reason, and a pinned row short of its release or with an empty cell
    /// is said.
    #[test]
    fn a_schema_that_cannot_be_read_and_a_short_pinned_row_are_said() {
        let said = said(&RULE, 5);
        assert_eq!(said.len(), 3, "{said:?}");
        assert_eq!(
            said[0],
            "crates/atomos-alpha/data/de.ts13.atomos.Alpha.gschema.xml:2:1: the schema cannot \
             be read, so its keys cannot be held to docs/desktop/settings.tsv: the document has \
             no root element, or leaves one open (R1.8)",
            "{said:?}"
        );
        for (row, line) in [(1, 1), (2, 2)] {
            assert_eq!(
                said[row],
                format!(
                    "docs/desktop/gnome-keys.tsv:{line}:0: a row is GNOME's schema, its key and \
                     the release it was read at, a tab between each (R1.8)"
                )
            );
        }
    }

    /// Verifies: REQ-CI-776. Technique: partition. Oracle: specification
    /// (R1.8: a key GNOME does not have rests on an accepted decision, a
    /// roadmap row or a settled question; a state key on one of them or on
    /// a rule that names it).
    /// A proposed decision and an open question allow no key, a setting's
    /// or a state key's; a rule of the rulebook allows only a state key its
    /// own paragraph names; a GNOME setting is a schema and its key.
    #[test]
    fn only_an_accepted_record_allows_a_key_and_a_rule_only_the_state_it_names() {
        assert_eq!(
            said(&RULE, 6),
            [
                "docs/desktop/settings.tsv:1:0: de.ts13.atomos.Beta autosave: it rests on '0206', \
                 which is no accepted decision, roadmap row or settled question of the tree: \
                 name the record that allows a key GNOME does not have (R1.8)",
                "docs/desktop/settings.tsv:2:0: de.ts13.atomos.Beta folder-show-hidden: it rests \
                 on 'Q-545', which is no accepted decision, roadmap row or settled question of \
                 the tree: name the record that allows a key GNOME does not have (R1.8)",
                "docs/desktop/settings.tsv:2:0: de.ts13.atomos.Beta folder-show-hidden: it serves \
                 'Q-545', which is neither a word of R1.8's list (language, keyboard, \
                 accessibility, hardware, privacy, work, state) nor an accepted decision, a \
                 roadmap row or a settled question of the tree (R1.8)",
                "docs/desktop/settings.tsv:3:0: de.ts13.atomos.Beta view: it rests on 'R23.14', \
                 which is no accepted decision, roadmap row or settled question of the tree, nor \
                 a rule of the rulebook that names `view`: name the record that brought the key \
                 (R1.8)",
                "docs/desktop/settings.tsv:4:0: de.ts13.atomos.Beta window-maximized: its GNOME \
                 setting 'org.gnome.TextEditor' is no key docs/desktop/gnome-keys.tsv pins: name \
                 GNOME's schema and key, a space between them, as the port's upstream has them, \
                 or 'none: ' and the record that allows the key (R1.8)",
                "docs/desktop/settings.tsv:5:0: de.ts13.atomos.Beta shown: it rests on '0206', \
                 which is no accepted decision, roadmap row or settled question of the tree, nor \
                 a rule of the rulebook that names `shown`: name the record that brought the key \
                 (R1.8)"
            ]
        );
    }

    /// Verifies: REQ-CI-776. Technique: boundary -- the second of two
    /// declarations of one key in one file. Oracle: the file's own lines.
    /// The second declaration is said on its own line, naming the first,
    /// whose place the table's finding keeps.
    #[test]
    fn a_key_declared_twice_in_one_file_is_said_at_its_second_line() {
        let path = "crates/atomos-epsilon/data/de.ts13.atomos.Epsilon.gschema.xml";
        assert_eq!(
            said(&RULE, 8),
            [format!(
                "{path}:4:0: de.ts13.atomos.Epsilon k is declared already, in {path} on line 3: \
                 one schema, one place (R1.8)"
            )]
        );
    }

    /// Verifies: REQ-CI-776. Technique: partition. Oracle: specification
    /// (GLib's schemas: a `<schemalist>` in no namespace; R8.1: one schema
    /// an app, one place a key).
    /// A schema list in another namespace is said, not passed over, and a
    /// key declared in a second file is said there with the first.
    #[test]
    fn a_foreign_root_and_a_key_declared_twice_are_said() {
        assert_eq!(
            said(&RULE, 7),
            [
                "crates/atomos-delta/data/de.ts13.atomos.Delta.gschema.xml:0:0: the schema's root \
                 is no <schemalist> of GLib's, in no namespace, so its keys cannot be held to \
                 docs/desktop/settings.tsv (R1.8)",
                "crates/atomos-gamma/data/de.ts13.atomos.Alpha.gschema.xml:3:0: \
                 de.ts13.atomos.Alpha tab-width is declared already, in \
                 crates/atomos-alpha/data/de.ts13.atomos.Alpha.gschema.xml on line 5: one \
                 schema, one place (R1.8)"
            ]
        );
    }

    /// Verifies: REQ-CI-776. Technique: partition, boundary. Oracle:
    /// specification (R3.4: what a crate compiles in is in its `data/`;
    /// R8.1: the schema's id is the app's).
    /// Only a schema in a crate's own `data/` is a setting of the desktop.
    #[test]
    fn a_schema_of_the_desktop_is_one_in_a_crate_s_data() {
        for path in [
            "crates/atomos-files/data/de.ts13.atomos.Files.gschema.xml",
            "crates/x/data/.gschema.xml",
        ] {
            assert!(schema_file(path), "{path}");
        }
        for path in [
            "crates/atomos-files/data/schemas/de.ts13.atomos.Files.gschema.xml",
            "crates/atomos-files/tests/fixtures/settings/de.ts13.atomos.Test.gschema.xml",
            "crates/atomos-files/data/de.ts13.atomos.Files.gschema.xml.in",
            "crates/atomos-files/data/de.ts13.atomos.Files.gschema.override",
            "data/de.ts13.atomos.Files.gschema.xml",
            "crates/data/de.ts13.atomos.Files.gschema.xml",
        ] {
            assert!(!schema_file(path), "{path}");
        }
    }

    /// Verifies: REQ-CI-776. Technique: partition, boundary. Oracle:
    /// specification (the rulebook's form of a rule's id,
    /// `R<section>.<rule>`).
    #[test]
    fn a_rule_s_id_is_its_form_alone() {
        for id in ["R1.8", "R23.13"] {
            assert!(is_rule(id), "{id}");
        }
        for not in [
            "R1", "R.8", "R1.", "1.8", "R1.8a", "r1.8", "R1.8.1", "M1.8", "",
        ] {
            assert!(!is_rule(not), "{not}");
        }
    }

    /// Verifies: REQ-CI-776. Technique: boundary -- a key of the same name
    /// in an earlier schema, and a schema whose key is not found. Oracle:
    /// the file's own lines.
    #[test]
    fn a_key_is_found_on_its_line_in_its_own_schema() {
        let text = "<schemalist>\n<schema id=\"a\">\n<key name=\"k\"/>\n</schema>\n\
                    <schema id=\"b\">\n<key name=\"k\"/>\n</schema>\n</schemalist>\n";
        assert_eq!(line_of(text, "a", "k", 0), 3);
        assert_eq!(line_of(text, "b", "k", 0), 6);
        assert_eq!(line_of(text, "b", "missing", 0), 0);
        assert_eq!(line_of(text, "a", "k", 3), 6);
        assert_eq!(line_of(text, "a", "k", 6), 0);
    }

    /// Verifies: REQ-CI-776. Technique: partition. Oracle: specification
    /// (R1.8: a setting matches a GNOME setting GNOME has).
    /// A person's setting declared in Rust matching a GNOME key the pin
    /// does not hold is said at its declaration's line.
    #[test]
    fn a_declared_gnome_key_the_pin_does_not_hold_is_said_at_its_line() {
        assert_eq!(
            said(&RULE, 9),
            [
                "crates/atomos-alpha/src/settings.rs:3:0: a person's setting declared here: its \
                 GNOME setting 'org.gnome.TextEditor tab-size' is no key \
                 docs/desktop/gnome-keys.tsv pins: name GNOME's schema and key as the port's \
                 upstream has them, or `Admission::Record` and the record that allows a setting \
                 GNOME does not have (R1.8)"
            ]
        );
    }

    /// Verifies: REQ-CI-776. Technique: partition. Oracle: specification
    /// (R1.8: a setting GNOME does not have rests on an accepted decision,
    /// a roadmap row or a settled question).
    /// A declaration admitted by a decision the tree does not hold or by a
    /// proposed one, and one serving an open question, are each said at
    /// their line, the whole path's too.
    #[test]
    fn a_declared_record_the_tree_does_not_allow_is_said_at_its_line() {
        let path = "crates/atomos-alpha/src/settings.rs";
        let rests = |line: usize, record: &str| {
            format!(
                "{path}:{line}:0: a person's setting declared here: it rests on '{record}', which \
                 is no accepted decision, roadmap row or settled question of the tree: name the \
                 record that allows a setting GNOME does not have (R1.8)"
            )
        };
        assert_eq!(
            said(&RULE, 10),
            [
                rests(1, "0999"),
                rests(2, "0206"),
                format!(
                    "{path}:3:0: a person's setting declared here: it serves 'Q-545', which is no \
                     accepted decision, roadmap row or settled question of the tree: name the \
                     record that allows it, or the `Way` of R1.8's list it serves (R1.8)"
                ),
            ]
        );
    }

    /// Verifies: REQ-CI-776. Technique: partition. Oracle: specification
    /// (the rule's own word: it reads literals alone, and fails closed).
    /// A record named by a constant, a GNOME schema by a constant within an
    /// assertion and a record by a macro are each said at their line.
    #[test]
    fn a_declaration_by_no_literal_is_said_at_its_line() {
        let path = "crates/atomos-alpha/src/settings.rs";
        let unwritten = |line: usize, what: &str| {
            format!(
                "{path}:{line}:0: a person's setting declared here: it names {what} by no \
                 literal, and R1.8 reads literals alone: write the schema, key or record as a \
                 literal where the declaration names it (R1.8)"
            )
        };
        assert_eq!(
            said(&RULE, 11),
            [
                unwritten(1, "the record that admits it"),
                unwritten(3, "its GNOME setting"),
                unwritten(5, "the record it serves"),
            ]
        );
    }

    /// Verifies: REQ-CI-776. Technique: fault-injection -- the model's
    /// definitions taken away, and `Way::word` taken out of them. Oracle:
    /// specification (R1.8's words have one home, the model's `Way`; the
    /// rule fails closed).
    /// Either is said at the model's file, as a whole.
    #[test]
    fn r1_8_s_words_without_their_home_are_said_at_the_model() {
        assert_eq!(
            said(&RULE, 12),
            [
                "crates/atomos-preferences-model/src/definition.rs:0:0: the model's definitions \
                 are missing, and with them `Way::word`, the one home of R1.8's words, so the \
                 table's rows cannot be held to them: keep the model's `Way` and its `word` here \
                 (R1.8)"
            ]
        );
        assert_eq!(
            said(&RULE, 13),
            [
                "crates/atomos-preferences-model/src/definition.rs:0:0: holds no `impl Way` whose \
                 `fn word(self)` is a match on `self` that says each way's word as a literal, the \
                 one home of R1.8's words, so the table's rows cannot be held to them: write each \
                 word as a literal in its arm (R1.8)"
            ]
        );
    }

    /// Verifies: REQ-CI-776. Technique: fault-injection. Oracle:
    /// specification (the rule fails closed: what it cannot read is said).
    /// The model's definitions and a declaring file that are no Rust are
    /// each said, and so are a record named by two arguments and a GNOME
    /// setting named by a tuple's members.
    #[test]
    fn what_the_rule_cannot_read_is_said() {
        let mut tree = Tree::new();
        tree.insert(MODEL_DEFINITION, "impl Way {");
        let mut findings = Vec::new();
        assert_eq!(ways(&tree, &mut findings), Vec::<String>::new());
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(
            findings[0]
                .to_string()
                .contains("is no Rust the rule can read"),
            "{findings:?}"
        );
        let said = |text: &str| {
            let mut tree = Tree::new();
            tree.insert(DECLARING_FILE, text);
            let mut findings = Vec::new();
            declarations(&tree, &BTreeSet::new(), &Records::of(&tree), &mut findings);
            findings.iter().map(ToString::to_string).collect::<Vec<_>>()
        };
        let unread = said("const A: Admission = Admission::Record(\"0143\"");
        assert_eq!(unread.len(), 1, "{unread:?}");
        assert!(
            unread[0].contains("is no Rust the rule can read"),
            "{unread:?}"
        );
        let two = said("const A: Admission = Admission::Record(\"0143\", \"Q-544\");");
        assert_eq!(two.len(), 1, "{two:?}");
        assert!(
            two[0].contains("names the record that admits it by no literal"),
            "{two:?}"
        );
        let tuple = said("const A: Admission = Admission::Gnome { 0: \"a\", 1: \"b\" };");
        assert_eq!(tuple.len(), 1, "{tuple:?}");
        assert!(
            tuple[0].contains("names its GNOME setting by no literal"),
            "{tuple:?}"
        );
    }

    /// Verifies: REQ-CI-776. Technique: partition, boundary. Oracle:
    /// specification (R1.8's words are the literals of `Way::word`'s arms,
    /// in their order).
    /// The words are read in the arms' order; an arm that says its word by
    /// a constant, a body that is more than the match, a match on another
    /// value, a trait's `word` and a match of no arm read none.
    #[test]
    fn a_way_s_words_are_its_arms_literals_in_order() {
        let read = |text: &str| way_words(&syn::parse_str::<syn::File>(text).expect("Rust"));
        assert_eq!(
            read(
                "impl Way { fn word(self) -> &'static str { match self { Self::B => \"b\", \
                 Self::A => \"a\" } } }"
            ),
            Some(vec!["b".to_owned(), "a".to_owned()])
        );
        for unread in [
            "impl Way { fn word(self) -> &'static str { match self { Self::A => A } } }",
            "impl Way { fn word(self) -> &'static str { let a = 1; match self { Self::A => \"a\" \
             } } }",
            "impl Way { fn word(self) -> &'static str { match other { Self::A => \"a\" } } }",
            "impl Word for Way { fn word(self) -> &'static str { match self { Self::A => \"a\" } \
             } }",
            "impl Way { fn word(self) -> &'static str { match self {} } }",
        ] {
            assert_eq!(read(unread), None, "{unread}");
        }
    }
}
