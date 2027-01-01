// SPDX-License-Identifier: Apache-2.0

//! C-APPS-1: the table of apps only grows (CONTRIBUTING §12b; decision
//! 0396 point 1).
//!
//! Each app of a person runs under a number of its own, made from the
//! app's index in the table of apps (`atomos_program_manifest::apps::APPS`),
//! as the user and group named by its short name. What an app leaves on a
//! person's disk is owned by that number, so a number given to a second
//! app would hand it the first one's files: a row's index, short name,
//! application ID and first release never change, no row is taken out,
//! and a retired row stays retired -- its index given no other app. A new
//! app is a row of a new index.
//!
//! The rule reads the table from its source by its syntax tree: each
//! `App { .. }` of the constant `APPS`, its fields as the table writes
//! them -- `index: index(<n>)`, `short: short("<name>")`, the application
//! ID as `identifier(&<program>)`, the first release as text, and
//! `retired:` as `None` or `Some("<release>")`. The ID is taken from
//! atomos's one table of programs (`crates/atomos-programs/src/table.rs`),
//! where the program's constant makes it, `name!(<parts>)`, and compared by
//! its value, so that an ID changed there alone is found as well; the
//! program's name, the table of programs' own, is not compared. A tree
//! without the file holds an empty table: every row a change writes into
//! one is new. A file the rule cannot read as that table, or a row whose
//! program has no ID, is compared as the change's base holds it, and
//! found.
//!
//! That every app of the catalogue -- every program of the table of
//! programs with an application ID -- has its row is held beside the
//! table, by its own test (`atomos-program-manifest`'s `tests/apps.rs`),
//! which reads the table of programs as compiled.
//!
//! **The change as a whole, for now.** The rule judges a change's last
//! tree against its base ([`ChangeRule::held`]): what the change as a
//! whole does to the table. Each commit of a change against the one
//! before it (`compared`) waits for the commit that brought the table in
//! to stand on develop, so that its hash can be named as the comparison's
//! introduction (atomos-ci's test of every introduction named): the table
//! comes in with this rule, and no commit can name its own hash. Until then
//! a row changed by one commit of a change and changed back by a later one
//! is not seen; no release is cut in between, so no number can be given
//! out. The comparison, its introduction and its breaker are owed by
//! roadmap M22.545's amendment of 2027-01-01 (term 2027-01-10).

use std::collections::BTreeMap;

use atomos_namespace::REVERSE_DOMAIN;
use syn::spanned::Spanned;

use crate::change::{Change, ChangeRule, LastTree, Pair};
use crate::{Class, Finding, Tree};

/// The rule's id.
const ID: &str = "C-APPS-1";

/// The table of apps' file.
const TABLE: &str = "crates/atomos-program-manifest/src/apps.rs";

/// atomos's one table of programs, whose program a row names and whose
/// application ID it takes: the ID the rule compares.
const PROGRAMS: &str = "crates/atomos-programs/src/table.rs";

/// What a finding closes with: the rule's reason and what to do instead.
const WHY: &str = "an app's number is made from its row's index, and what the app leaves on a \
                   person's disk is owned by it, so a row's index, short name, application ID \
                   and first release never change, no row is taken out and a retired row stays \
                   retired; a new app is a row of a new index after the last (decision 0396 \
                   point 1, C-APPS-1)";

/// The rule over a change as a whole: its last tree against its base.
pub(crate) const RULE: ChangeRule = ChangeRule {
    id: ID,
    paragraph: "\u{a7}12b",
    holds: "the table of apps only grows: the change as a whole keeps every row of its base \
            with its index, short name, application ID and first release, a retired row \
            retired, and gives no index or short name twice",
    class: Class::Security,
    places: &[TABLE, PROGRAMS],
    compared: None,
    held: Some(held),
    breakers: BREAKERS,
    passers: PASSERS,
};

/// A row of the table as the rule reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    /// Its line in the file, from one.
    line: usize,
    /// Its index, in digits.
    index: String,
    /// Its short name.
    short: String,
    /// Its application ID.
    id: String,
    /// The release whose table first holds it.
    first: String,
    /// The release it left the images in, if it has.
    retired: Option<String>,
}

/// What the change as a whole breaks: its last tree's table against its
/// base's, as [`grown`] judges a step against the tree before it. A base
/// whose table does not read is no table to hold the change to: the commit
/// that wrote it was found by the change that brought it.
fn held(last: &LastTree<'_>) -> Vec<Finding> {
    if table(last.base).is_none() {
        return Vec::new();
    }
    grown(&Change {
        before: last.base,
        parent: last.base,
        tree: last.tree,
        grants: last.base,
        earlier: &[last.base],
        today: last.today,
    })
}

/// The rows of `tree`'s table: none where it holds no file, nothing where
/// its file does not read as the table, or a row's program is none of the
/// table of programs' with an ID.
fn table(tree: &Tree) -> Option<Vec<Row>> {
    match tree.file(TABLE) {
        None => Some(Vec::new()),
        Some(text) => rows(text, &identifiers(tree)?),
    }
}

/// The application ID of every program of `tree`'s table of programs that
/// has one, by the name of its constant: each `const <NAME>: Program =
/// Program { identifier: Some(atomos_namespace::name!(<parts>)), .. }`, the
/// name the macro makes of its parts. Nothing where the file is not there
/// or is no Rust.
fn identifiers(tree: &Tree) -> Option<BTreeMap<String, String>> {
    let file = syn::parse_file(std::str::from_utf8(tree.file(PROGRAMS)?).ok()?).ok()?;
    let mut identifiers = BTreeMap::new();
    for item in &file.items {
        let syn::Item::Const(constant) = item else {
            continue;
        };
        let syn::Expr::Struct(program) = &*constant.expr else {
            continue;
        };
        let made = program.fields.iter().find_map(|field| match &field.member {
            syn::Member::Named(member) if member == "identifier" => made(&field.expr),
            _ => None,
        });
        if let Some(identifier) = made {
            identifiers.insert(constant.ident.to_string(), identifier);
        }
    }
    Some(identifiers)
}

/// The name `expression` makes, `Some(atomos_namespace::name!(<parts>))`:
/// the namespace's reverse domain and each literal part, joined by dots, as
/// the macro joins them.
fn made(expression: &syn::Expr) -> Option<String> {
    let syn::Expr::Call(call) = expression else {
        return None;
    };
    if !is_named(&call.func, "Some") || call.args.len() != 1 {
        return None;
    }
    let syn::Expr::Macro(made) = call.args.first()? else {
        return None;
    };
    if made.mac.path.segments.last()?.ident != "name" {
        return None;
    }
    let parts = made
        .mac
        .parse_body_with(
            syn::punctuated::Punctuated::<syn::LitStr, syn::Token![,]>::parse_terminated,
        )
        .ok()?;
    let parts: Vec<String> = parts.iter().map(syn::LitStr::value).collect();
    (!parts.is_empty()).then(|| format!("{REVERSE_DOMAIN}.{}", parts.join(".")))
}

/// The rows of the table's source `text`, in order, each ID found in
/// `identifiers`; nothing where it does not read as the table: no Rust, no
/// constant `APPS` of an array, a row that is no `App { .. }`, a field of a
/// row the rule cannot read or a program of no ID.
fn rows(text: &[u8], identifiers: &BTreeMap<String, String>) -> Option<Vec<Row>> {
    let file = syn::parse_file(std::str::from_utf8(text).ok()?).ok()?;
    let array = file.items.iter().find_map(|item| match item {
        syn::Item::Const(constant) if constant.ident == "APPS" => match &*constant.expr {
            syn::Expr::Array(array) => Some(array),
            _ => None,
        },
        _ => None,
    })?;
    array
        .elems
        .iter()
        .map(|expression| row(expression, identifiers))
        .collect()
}

/// The row `expression` writes, its ID found in `identifiers`.
fn row(expression: &syn::Expr, identifiers: &BTreeMap<String, String>) -> Option<Row> {
    let syn::Expr::Struct(row) = expression else {
        return None;
    };
    let field = |name: &str| {
        row.fields.iter().find_map(|field| match &field.member {
            syn::Member::Named(member) if member == name => Some(&field.expr),
            _ => None,
        })
    };
    let retired = match field("retired")? {
        syn::Expr::Path(path) if path.path.is_ident("None") => None,
        syn::Expr::Call(call) if is_named(&call.func, "Some") => Some(only_literal(call)?),
        _ => return None,
    };
    Some(Row {
        line: row.span().start().line,
        index: called("index", field("index")?)?,
        short: called("short", field("short")?)?,
        id: identified(field("id")?, identifiers)?,
        first: literal(field("first")?)?,
        retired,
    })
}

/// The literal `expression` calls the function `name` with, as the table
/// writes an index and a short name: `index(3)`, `short("files")`.
fn called(name: &str, expression: &syn::Expr) -> Option<String> {
    match expression {
        syn::Expr::Call(call) if is_named(&call.func, name) => only_literal(call),
        _ => None,
    }
}

/// The one argument of `call`, a literal.
fn only_literal(call: &syn::ExprCall) -> Option<String> {
    match call.args.iter().collect::<Vec<_>>()[..] {
        [argument] => literal(argument),
        _ => None,
    }
}

/// The application ID `expression` gives a row, as the table writes it:
/// taken from atomos's one table of programs, `identifier(&<program>)`, and
/// found there in `identifiers` by the program's constant.
fn identified(expression: &syn::Expr, identifiers: &BTreeMap<String, String>) -> Option<String> {
    let syn::Expr::Call(call) = expression else {
        return None;
    };
    if !is_named(&call.func, "identifier") || call.args.len() != 1 {
        return None;
    }
    let syn::Expr::Reference(reference) = call.args.first()? else {
        return None;
    };
    let syn::Expr::Path(path) = &*reference.expr else {
        return None;
    };
    let program = path.path.segments.last()?.ident.to_string();
    identifiers.get(&program).cloned()
}

/// Whether `function` is the plain name `name`.
fn is_named(function: &syn::Expr, name: &str) -> bool {
    matches!(function, syn::Expr::Path(path) if path.path.is_ident(name))
}

/// The text of the literal `expression`, a string's or an integer's digits.
fn literal(expression: &syn::Expr) -> Option<String> {
    match expression {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(text),
            ..
        }) => Some(text.value()),
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Int(number),
            ..
        }) => Some(number.base10_digits().to_owned()),
        _ => None,
    }
}

/// Each index and each short name of `rows` given a second time, by the
/// line of the row that gives it again and what is said of it.
fn given_twice(rows: &[Row]) -> Vec<(usize, String)> {
    let mut twice = Vec::new();
    let mut indexes = BTreeMap::new();
    let mut shorts = BTreeMap::new();
    for row in rows {
        if let Some(first) = indexes.insert(&row.index, row.line) {
            twice.push((
                row.line,
                format!(
                    "index {} is given twice, here and on line {first}",
                    row.index
                ),
            ));
        }
        if let Some(first) = shorts.insert(&row.short, row.line) {
            twice.push((
                row.line,
                format!(
                    "the short name {} is given twice, here and on line {first}",
                    row.short
                ),
            ));
        }
    }
    twice
}

/// Every place where the step of `change` breaks the rule against the tree
/// before it.
fn grown(change: &Change<'_>) -> Vec<Finding> {
    let Some(before) = table(change.before) else {
        return Vec::new();
    };
    let finding = |line: usize, message: String| Finding {
        path: TABLE.to_owned(),
        line,
        column: 0,
        rule: ID,
        message: format!("{message}: {WHY}"),
    };
    let Some(after) = table(change.tree) else {
        return vec![finding(
            0,
            "the table of apps does not read as the rule reads it -- the constant APPS, an \
             array of `App { .. }`, each with `index: index(<n>)`, `short: short(\"<name>\")`, \
             `id: identifier(&<program>)`, its first release as text and `retired:` as None \
             or Some(\"<release>\")"
                .to_owned(),
        )];
    };
    let mut findings: Vec<Finding> = given_twice(&after)
        .into_iter()
        .map(|(line, message)| finding(line, message))
        .collect();
    for old in &before {
        let Some(new) = after.iter().find(|row| row.index == old.index) else {
            // Its app under another index is renumbered; else it is gone.
            findings.push(match after.iter().find(|row| row.short == old.short) {
                Some(moved) => finding(
                    moved.line,
                    format!(
                        "the row {} is renumbered from index {} to {}",
                        old.short, old.index, moved.index
                    ),
                ),
                None => finding(
                    0,
                    format!(
                        "the row of index {} ({}) is taken out of the table",
                        old.index, old.short
                    ),
                ),
            });
            continue;
        };
        if let Some(retired) = &old.retired
            && new.short != old.short
        {
            findings.push(finding(
                new.line,
                format!(
                    "index {}, retired with {} in {retired}, is given again to {}",
                    old.index, old.short, new.short
                ),
            ));
        }
        let compared = [
            ("short name", &old.short, &new.short),
            ("application ID", &old.id, &new.id),
            ("first release", &old.first, &new.first),
        ];
        for (what, was, is) in compared {
            if was != is {
                findings.push(finding(
                    new.line,
                    format!(
                        "the row of index {} changes its {what} from {was} to {is}",
                        old.index
                    ),
                ));
            }
        }
        if let Some(retired) = &old.retired
            && new.retired.as_ref() != Some(retired)
        {
            findings.push(finding(
                new.line,
                format!(
                    "the row of index {} ({}), retired in {retired}, is retired no longer as it \
                     was",
                    old.index, old.short
                ),
            ));
        }
    }
    findings
}

/// The cases' tables, each row on a line of its own as the rule reads it:
/// the Calculator at index 0.
const CALCULATOR: &str = "pub const APPS: [App; 1] = [\n\
    App { index: index(0), short: short(\"calculator\"), id: identifier(&atomos_programs::CALCULATOR), \
    program: atomos_programs::CALCULATOR.name, first: \"1.0\", retired: None },\n];\n";

/// The Calculator, and the Clocks at index 1.
const CLOCKS: &str = "pub const APPS: [App; 2] = [\n\
    App { index: index(0), short: short(\"calculator\"), id: identifier(&atomos_programs::CALCULATOR), \
    program: atomos_programs::CALCULATOR.name, first: \"1.0\", retired: None },\n\
    App { index: index(1), short: short(\"clocks\"), id: identifier(&atomos_programs::CLOCKS), \
    program: atomos_programs::CLOCKS.name, first: \"1.0\", retired: None },\n];\n";

/// The Calculator, and the Clocks retired in 1.2.
const CLOCKS_RETIRED: &str = "pub const APPS: [App; 2] = [\n\
    App { index: index(0), short: short(\"calculator\"), id: identifier(&atomos_programs::CALCULATOR), \
    program: atomos_programs::CALCULATOR.name, first: \"1.0\", retired: None },\n\
    App { index: index(1), short: short(\"clocks\"), id: identifier(&atomos_programs::CLOCKS), \
    program: atomos_programs::CLOCKS.name, first: \"1.0\", retired: Some(\"1.2\") },\n];\n";

/// The Calculator, and the Clocks moved to index 2.
const CLOCKS_AT_2: &str = "pub const APPS: [App; 2] = [\n\
    App { index: index(0), short: short(\"calculator\"), id: identifier(&atomos_programs::CALCULATOR), \
    program: atomos_programs::CALCULATOR.name, first: \"1.0\", retired: None },\n\
    App { index: index(2), short: short(\"clocks\"), id: identifier(&atomos_programs::CLOCKS), \
    program: atomos_programs::CLOCKS.name, first: \"1.0\", retired: None },\n];\n";

/// The Calculator, and the Weather given the Clocks' index 1.
const WEATHER_AT_1: &str = "pub const APPS: [App; 2] = [\n\
    App { index: index(0), short: short(\"calculator\"), id: identifier(&atomos_programs::CALCULATOR), \
    program: atomos_programs::CALCULATOR.name, first: \"1.0\", retired: None },\n\
    App { index: index(1), short: short(\"weather\"), id: identifier(&atomos_programs::WEATHER), \
    program: atomos_programs::WEATHER.name, first: \"1.2\", retired: None },\n];\n";

/// The Calculator, and the Weather given the Calculator's index 0 too.
const WEATHER_AT_0: &str = "pub const APPS: [App; 2] = [\n\
    App { index: index(0), short: short(\"calculator\"), id: identifier(&atomos_programs::CALCULATOR), \
    program: atomos_programs::CALCULATOR.name, first: \"1.0\", retired: None },\n\
    App { index: index(0), short: short(\"weather\"), id: identifier(&atomos_programs::WEATHER), \
    program: atomos_programs::WEATHER.name, first: \"1.2\", retired: None },\n];\n";

/// The Calculator, and the Clocks at index 1 under the Calculator's short
/// name.
const CLOCKS_AS_CALCULATOR: &str = "pub const APPS: [App; 2] = [\n\
    App { index: index(0), short: short(\"calculator\"), id: identifier(&atomos_programs::CALCULATOR), \
    program: atomos_programs::CALCULATOR.name, first: \"1.0\", retired: None },\n\
    App { index: index(1), short: short(\"calculator\"), id: identifier(&atomos_programs::CLOCKS), \
    program: atomos_programs::CLOCKS.name, first: \"1.0\", retired: None },\n];\n";

/// A table of apps the rule cannot read: a row that is no `App { .. }`.
const UNREAD: &str = "pub const APPS: [App; 1] = [calculator()];\n";

/// The cases' table of programs: the Calculator's, the Clocks' and the
/// Weather's IDs, as atomos's table of programs makes them.
const PROGRAM_IDS: &str = "pub const CALCULATOR: Program = Program { name: \"atomos-calculator\", \
    identifier: Some(atomos_namespace::name!(\"Calculator\")) };\n\
    pub const CLOCKS: Program = Program { name: \"atomos-clocks\", \
    identifier: Some(atomos_namespace::name!(\"Clocks\")) };\n\
    pub const WEATHER: Program = Program { name: \"atomos-weather\", \
    identifier: Some(atomos_namespace::name!(\"Weather\")) };\n";

/// The same, the Clocks' ID moved to `de.ts13.atomos.World`.
const PROGRAM_IDS_MOVED: &str = "pub const CALCULATOR: Program = Program { name: \
    \"atomos-calculator\", identifier: Some(atomos_namespace::name!(\"Calculator\")) };\n\
    pub const CLOCKS: Program = Program { name: \"atomos-clocks\", \
    identifier: Some(atomos_namespace::name!(\"World\")) };\n\
    pub const WEATHER: Program = Program { name: \"atomos-weather\", \
    identifier: Some(atomos_namespace::name!(\"Weather\")) };\n";

/// The same, the Clocks with no ID.
const PROGRAM_IDS_GONE: &str = "pub const CALCULATOR: Program = Program { name: \
    \"atomos-calculator\", identifier: Some(atomos_namespace::name!(\"Calculator\")) };\n\
    pub const CLOCKS: Program = Program { name: \"atomos-clocks\", identifier: None };\n\
    pub const WEATHER: Program = Program { name: \"atomos-weather\", \
    identifier: Some(atomos_namespace::name!(\"Weather\")) };\n";

/// The changes the rule must find.
const BREAKERS: &[Pair] = &[
    Pair {
        name: "a row renumbered",
        says: "the row clocks is renumbered from index 1 to 2",
        base: &[(TABLE, CLOCKS), (PROGRAMS, PROGRAM_IDS)],
        tree: &[(TABLE, CLOCKS_AT_2), (PROGRAMS, PROGRAM_IDS)],
        today: "2026-12-31",
    },
    Pair {
        name: "a row's short name changed",
        says: "the row of index 1 changes its short name from clocks to weather",
        base: &[(TABLE, CLOCKS), (PROGRAMS, PROGRAM_IDS)],
        tree: &[(TABLE, WEATHER_AT_1), (PROGRAMS, PROGRAM_IDS)],
        today: "2026-12-31",
    },
    Pair {
        name: "a retired row's index given to another app",
        says: "index 1, retired with clocks in 1.2, is given again to weather",
        base: &[(TABLE, CLOCKS_RETIRED), (PROGRAMS, PROGRAM_IDS)],
        tree: &[(TABLE, WEATHER_AT_1), (PROGRAMS, PROGRAM_IDS)],
        today: "2026-12-31",
    },
    Pair {
        name: "a row taken out",
        says: "the row of index 1 (clocks) is taken out of the table",
        base: &[(TABLE, CLOCKS), (PROGRAMS, PROGRAM_IDS)],
        tree: &[(TABLE, CALCULATOR), (PROGRAMS, PROGRAM_IDS)],
        today: "2026-12-31",
    },
    Pair {
        name: "a retired row back in the images",
        says: "retired in 1.2, is retired no longer",
        base: &[(TABLE, CLOCKS_RETIRED), (PROGRAMS, PROGRAM_IDS)],
        tree: &[(TABLE, CLOCKS), (PROGRAMS, PROGRAM_IDS)],
        today: "2026-12-31",
    },
    Pair {
        name: "an index given twice by a new row",
        says: "index 0 is given twice, here and on line 2",
        base: &[(TABLE, CALCULATOR), (PROGRAMS, PROGRAM_IDS)],
        tree: &[(TABLE, WEATHER_AT_0), (PROGRAMS, PROGRAM_IDS)],
        today: "2026-12-31",
    },
    Pair {
        name: "a short name given twice by a new row",
        says: "the short name calculator is given twice, here and on line 2",
        base: &[(TABLE, CALCULATOR), (PROGRAMS, PROGRAM_IDS)],
        tree: &[(TABLE, CLOCKS_AS_CALCULATOR), (PROGRAMS, PROGRAM_IDS)],
        today: "2026-12-31",
    },
    Pair {
        name: "the table written in another form",
        says: "does not read as the rule reads it",
        base: &[(TABLE, CALCULATOR), (PROGRAMS, PROGRAM_IDS)],
        tree: &[(TABLE, UNREAD), (PROGRAMS, PROGRAM_IDS)],
        today: "2026-12-31",
    },
    Pair {
        name: "the table deleted",
        says: "the row of index 0 (calculator) is taken out of the table",
        base: &[(TABLE, CALCULATOR), (PROGRAMS, PROGRAM_IDS)],
        tree: &[(PROGRAMS, PROGRAM_IDS)],
        today: "2026-12-31",
    },
    Pair {
        name: "an app's ID changed in the table of programs alone",
        says: "the row of index 1 changes its application ID from de.ts13.atomos.Clocks to \
               de.ts13.atomos.World",
        base: &[(TABLE, CLOCKS), (PROGRAMS, PROGRAM_IDS)],
        tree: &[(TABLE, CLOCKS), (PROGRAMS, PROGRAM_IDS_MOVED)],
        today: "2026-12-31",
    },
    Pair {
        name: "a row's program with no ID in the table of programs",
        says: "does not read as the rule reads it",
        base: &[(TABLE, CLOCKS), (PROGRAMS, PROGRAM_IDS)],
        tree: &[(TABLE, CLOCKS), (PROGRAMS, PROGRAM_IDS_GONE)],
        today: "2026-12-31",
    },
];

/// The changes the rule must pass.
const PASSERS: &[Pair] = &[
    Pair {
        name: "a row added after the last",
        says: "",
        base: &[(TABLE, CALCULATOR), (PROGRAMS, PROGRAM_IDS)],
        tree: &[(TABLE, CLOCKS), (PROGRAMS, PROGRAM_IDS)],
        today: "2026-12-31",
    },
    Pair {
        name: "a row retired",
        says: "",
        base: &[(TABLE, CLOCKS), (PROGRAMS, PROGRAM_IDS)],
        tree: &[(TABLE, CLOCKS_RETIRED), (PROGRAMS, PROGRAM_IDS)],
        today: "2026-12-31",
    },
    Pair {
        name: "the table written for the first time",
        says: "",
        base: &[(PROGRAMS, PROGRAM_IDS)],
        tree: &[(TABLE, CLOCKS), (PROGRAMS, PROGRAM_IDS)],
        today: "2026-12-31",
    },
    // The commit that wrote the unread table was found by its own step;
    // the one that writes it back in its form has nothing to be compared
    // with.
    Pair {
        name: "a table the rule cannot read written back in its form",
        says: "",
        base: &[(TABLE, UNREAD), (PROGRAMS, PROGRAM_IDS)],
        tree: &[(TABLE, CALCULATOR), (PROGRAMS, PROGRAM_IDS)],
        today: "2026-12-31",
    },
];

#[cfg(test)]
mod tests {
    use super::{
        BREAKERS, CLOCKS_RETIRED, PASSERS, PROGRAM_IDS, PROGRAM_IDS_GONE, PROGRAMS, Row, TABLE,
        identifiers, rows, table,
    };
    use crate::Tree;

    /// Verifies: C-APPS-1. Technique: syntax. Oracle: specification (the
    /// table's form, `atomos_program_manifest::apps::APPS`, and the table
    /// of programs', `atomos_programs`'s, whose `name!` makes an app's ID).
    ///
    /// The rows are read as the table writes them, each at its line, its
    /// ID found in the table of programs; a row the rule cannot read, or
    /// whose program has no ID, leaves the whole table unread, never a
    /// shorter one.
    #[test]
    fn the_table_s_rows_are_read_as_it_writes_them() {
        let row = |line: usize, index: &str, short: &str, id: &str, retired: Option<&str>| Row {
            line,
            index: index.to_owned(),
            short: short.to_owned(),
            id: id.to_owned(),
            first: "1.0".to_owned(),
            retired: retired.map(str::to_owned),
        };
        let mut tree = Tree::new();
        tree.insert(PROGRAMS, PROGRAM_IDS.as_bytes());
        let ids = identifiers(&tree).expect("the table of programs reads");
        assert_eq!(
            ids.get("CLOCKS").map(String::as_str),
            Some("de.ts13.atomos.Clocks")
        );
        assert_eq!(
            rows(CLOCKS_RETIRED.as_bytes(), &ids),
            Some(vec![
                row(2, "0", "calculator", "de.ts13.atomos.Calculator", None),
                row(3, "1", "clocks", "de.ts13.atomos.Clocks", Some("1.2")),
            ])
        );
        for unread in [
            CLOCKS_RETIRED.replace("index(1)", "index(ONE)"),
            CLOCKS_RETIRED.replace("short(\"clocks\")", "\"clocks\""),
            CLOCKS_RETIRED.replace("Some(\"1.2\")", "Some(RELEASE)"),
            CLOCKS_RETIRED.replace("id: identifier(&atomos_programs::CLOCKS), ", ""),
            CLOCKS_RETIRED.replace(
                "identifier(&atomos_programs::CLOCKS)",
                "identifier(atomos_programs::CLOCKS)",
            ),
            CLOCKS_RETIRED.replace("atomos_programs::CLOCKS)", "atomos_programs::NOWHERE)"),
            CLOCKS_RETIRED.replace("APPS", "ROWS"),
            CLOCKS_RETIRED.replace("];", "]"),
            // An array behind a reference, not the table's array.
            CLOCKS_RETIRED.replace("[App; 2] = [", "&[App] = &["),
            CLOCKS_RETIRED.replace("Some(\"1.2\")", "Default::default()"),
            CLOCKS_RETIRED.replace("index(1)", "index(1, 2)"),
            // An ID written as text, not taken from the table of programs.
            CLOCKS_RETIRED.replace(
                "identifier(&atomos_programs::CLOCKS)",
                "\"de.ts13.atomos.Clocks\"",
            ),
            CLOCKS_RETIRED.replace(
                "identifier(&atomos_programs::CLOCKS)",
                "name_of(&atomos_programs::CLOCKS)",
            ),
            CLOCKS_RETIRED.replace(
                "identifier(&atomos_programs::CLOCKS)",
                "identifier(&clocks())",
            ),
        ] {
            assert_eq!(rows(unread.as_bytes(), &ids), None, "{unread}");
        }
        // The table of apps without the table of programs is unread, and
        // no table of apps is an empty one.
        let mut alone = Tree::new();
        alone.insert(TABLE, CLOCKS_RETIRED.as_bytes());
        assert_eq!(table(&alone), None);
        assert_eq!(table(&Tree::new()), Some(Vec::new()));
        let mut gone = Tree::new();
        gone.insert(PROGRAMS, PROGRAM_IDS_GONE.as_bytes());
        assert_eq!(
            identifiers(&gone).map(|ids| ids.contains_key("CLOCKS")),
            Some(false)
        );
    }

    /// Verifies: C-APPS-1. Technique: syntax. Oracle: specification
    /// (`atomos_namespace::name!`, which alone makes a program's ID in the
    /// table of programs, and `atomos_programs::Program`'s form).
    ///
    /// A program's ID is what `Some(atomos_namespace::name!(<parts>))`
    /// makes; every other item of the file, and every other way of writing
    /// an identifier, gives that program none.
    #[test]
    fn a_program_s_id_is_the_one_its_name_macro_makes() {
        let read = |text: &str| {
            let mut tree = Tree::new();
            tree.insert(PROGRAMS, text.as_bytes());
            identifiers(&tree).expect("the table of programs reads")
        };
        let ids = read(PROGRAM_IDS);
        // Items that are no program of the table are passed by.
        let beside =
            format!("use atomos_namespace::name;\npub const COUNT: usize = 3;\n{PROGRAM_IDS}");
        assert_eq!(read(&beside), ids);
        for written in [
            "Some(atomos_namespace::name!(\"Clocks\"), 0)",
            "Some(CLOCKS_ID)",
            "Some(atomos_namespace::other!(\"Clocks\"))",
            "Some(atomos_namespace::name!())",
            "Ok(atomos_namespace::name!(\"Clocks\"))",
        ] {
            let text = PROGRAM_IDS.replace("Some(atomos_namespace::name!(\"Clocks\"))", written);
            assert_ne!(text, PROGRAM_IDS, "{written}");
            let found = read(&text);
            assert!(!found.contains_key("CLOCKS"), "{written}");
            assert_eq!(found.len(), 2, "{written}");
        }
    }

    /// Verifies: C-APPS-1. Technique: exhaustive. Oracle: specification
    /// (decision 0279 §6: no check lands with a breaker that only deletes
    /// its input).
    ///
    /// Every case of the rule that writes a table of apps writes the table
    /// of programs beside it, the one its rows take their IDs from, so
    /// that no breaker is found only because that table is missing.
    #[test]
    fn every_case_with_a_table_of_apps_holds_the_table_of_programs() {
        for case in BREAKERS.iter().chain(PASSERS) {
            for files in [case.base, case.tree] {
                let writes = |place: &str| files.iter().any(|(path, _)| *path == place);
                if writes(TABLE) {
                    assert!(writes(PROGRAMS), "{}: no table of programs", case.name);
                    let mut tree = Tree::new();
                    for (path, text) in files {
                        tree.insert(*path, text.as_bytes());
                    }
                    assert!(identifiers(&tree).is_some(), "{}", case.name);
                }
            }
        }
    }
}
