// SPDX-License-Identifier: Apache-2.0

//! §7a rule 17: one owner table, and the refusals it generates.
//!
//! Where a function of the standard library or of a dependency is one
//! place's alone to call, a type or a macro one place's alone to name, or a
//! crate only named crates' to depend on, the wrong state is made
//! impossible by construction rather than looked for in the source's text
//! (decision 0259 §14): Clippy refuses the path as it resolves it --
//! `disallowed-methods`, `-types` and `-macros` in `clippy.toml` -- however
//! it is imported, renamed, taken as a pointer or written in a macro, and
//! cargo-deny refuses the crate over the resolved dependency graph -- the
//! `deny` list of `deny.toml`'s `[bans]`. Each such refusal is a row of one
//! table, `ci/owners.tsv`: what is refused, the places it is granted to,
//! and why. `cargo xtask format` writes both files' entries from it
//! ([`fixed`]), between a line [`BEGIN`] and a line [`END`]; this rule
//! holds them to it.
//!
//! A granted place lifts Clippy's refusal by an `#[expect]` of the lint,
//! with its reason (§5d rule 23). The rule holds every place that names one
//! of the three lints -- in an attribute, a `cfg_attr`, or a macro's tokens
//! -- to a row of the lint's kind that grants its file, and every granted
//! file to naming the lint, so that a grant is a line of the table that a
//! review sees, and the table says no grant the code does not use. A
//! file granted two functions of a kind may call either under one
//! `expect`; and since Clippy lifts a lint for all an attribute stands on,
//! the rule holds what a lift of `disallowed_methods` or `disallowed_types`
//! names to the rows that grant its file -- the launcher granted
//! `pidfd_spawn` names no `Command::new` where it lifts the lint, a
//! template's widget's module granted its stack no `glib::SendWeakRef` --
//! and the machine's launch to the three programs §15.9 grants it
//! (`owners::lifted`).
//!
//! A row may grant by a ledger beside or in place of files: an owner
//! `ci/<list>.tsv:<column>` grants every file that named column of the list
//! names, for as long as its row stands, so that a debt's grant ends with
//! its row, which C-LISTS-1 ends on its day. A pause kept as a debt is
//! granted so, by ci/pauses.tsv and ci/polls.tsv (§5d rule 44); a lift in a
//! file no ledger's row names is found where it stands, and a ledger's row
//! whose file lifts the lint nowhere at that row.
//!
//! A row of Clippy's kinds may be a double's dated debt ([`debt`]): a
//! double that stood on develop when the one-technology rule came, refused
//! to every new caller and granted to its present files until its last day,
//! by the owner's grant of the doubles alone (Q-715, D-20261226-2249) --
//! `until:`, `row:` and `granted: Q-715` between `resolves` and `why`, all
//! three or none, the day no later than the grant's last. The whole row is
//! the debt and ends as a whole; C-LISTS-1 holds its day and its row.
//!
//! A row may grant by place, too: the owner `test-code` grants a lift
//! that stands in test code -- a file outside a crate's code (its `tests/`,
//! `benches/` and `examples/`, the fuzz project) or an item `#[test]` or
//! `#[cfg(test)]` makes a test's -- as Clippy's own `allow-print-in-tests`
//! grants the print lints in a test, so that the tests take one grant, not
//! a row a file. A place is no file, and no lift is held to it.
//!
//! The `clippy` stage gives the three lints their level itself, last on
//! Clippy's command line, which no manifest's `[lints]`, workspace's lints
//! or `rustflags` lowers; what the source says comes after it, and Clippy
//! reads the refusals from `clippy.toml` alone. So the rule holds the
//! remaining ways around them shut: a lift or a lowering -- `allow`,
//! `expect`, `warn` -- of the group that holds the three lints, Clippy's
//! `style` or `all` or rustc's `warnings`, which no row can grant; a lint
//! of such an attribute named by a macro's variable, which no row can
//! read; a raw identifier read as the compiler reads it; a Clippy
//! configuration of a crate's own, `clippy.toml` or `.clippy.toml` below
//! the root, which Clippy would read in place of the root's; and a variable
//! of Clippy's, `CLIPPY_CONF_DIR` among them, named in Cargo's
//! configuration or in a literal a build script prints. A lint's former
//! name, `disallowed_method`, is refused by the build itself: rustc's
//! warning of a renamed lint is an error under `-D warnings`.
//!
//! `deny.toml` lets a path dependency of a crate never published go
//! without a version, for the fuzz targets' graph, which the bans hold
//! too; the rule holds every path dependency of the repository's manifests
//! to a crate of the workspace (`owners::dependencies`, §4).
//!
//! AFL's loop is refused but in the fuzz workspace's harness; a fuzz
//! target that runs no loop of AFL's at all would pass that refusal, so
//! the rule holds every target's `main` to one call of the harness
//! (`owners::harness`, CONTRIBUTING.md \u{a7}7, C-FUZZ-1).
//!
//! What it cannot see, said: a function of a crate the table names no row
//! for -- Clippy refuses what the table says; which functions start a
//! program or hold a lock is the table's, and its review's -- and a build
//! script that assembles the variable's name from pieces.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use atomos_tsv::Form;

use crate::flat::{Delimiter, Ident, Stream, Token};
use crate::syntax::{self, is_rust};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

pub mod debt;
mod dependencies;
mod harness;
mod lifted;

/// The rule's id (decision 0279).
const ID: &str = "C-OWNERS-1";

/// The table, from the repository's root.
pub const TABLE: &str = "ci/owners.tsv";

/// The table's form: the columns every row has, as its header declares
/// them.
const FORM: Form<5> = Form::new(COLUMNS);

/// The table's columns, as its header declares them.
const COLUMNS: [&str; 5] = ["kind", "item", "owners", "resolves", "why"];

/// Where a ledger a row may grant by is: a list of `ci/`, which C-LISTS-1
/// holds, one of whose named columns names the file each of its rows is
/// about.
const LEDGERS: &str = "ci/";

/// The place a row of Clippy's kinds may grant beside files and ledgers:
/// every lift that stands in test code, a test's file or an item a test's
/// attribute makes a test's (`syntax::is_production`,
/// `helpers::production_lexemes`).
pub(crate) const TEST_CODE: &str = "test-code";

/// Clippy's configuration, which holds the table's refusals by path.
pub const CLIPPY: &str = "clippy.toml";

/// cargo-deny's configuration, which holds the table's crates.
pub const DENY: &str = "deny.toml";

/// The line before the entries the table generates, in either file.
pub const BEGIN: &str = "# BEGIN ci/owners.tsv: written by `cargo xtask format` -- change the \
                         table, never these lines";

/// The line after them.
pub const END: &str = "# END ci/owners.tsv";

/// Cargo's configuration, whose environment Clippy runs in.
const CARGO: &str = ".cargo/";

/// The other name Clippy reads its configuration by.
const HIDDEN_CLIPPY: &str = ".clippy.toml";

/// This rule's own files, whose literals and cases name what it looks for.
const THIS_FILES: [&str; 2] = [
    "crates/atomos-conformance/src/owners/mod.rs",
    "crates/atomos-conformance/src/owners/tests.rs",
];

/// The variable that points Clippy at another configuration: named here
/// alone, where it is refused, and handed by the `clippy` stage's job of
/// the products' refusals ([`products`]) to point Clippy at the
/// configuration the table generates for a crate's product.
pub const CONFIGURATION_VARIABLE: &str = "CLIPPY_CONF_DIR";

/// How a row's fourth column begins that refuses its path in the product's
/// code of named crates alone ([`Row::product`]).
const PRODUCT_OF: &str = "product of ";

/// What every variable of Clippy's begins with.
const CLIPPY_VARIABLES: &str = "CLIPPY_";

/// The groups that hold the three lints: Clippy's, after `clippy::`.
const CLIPPY_GROUPS: [&str; 2] = ["style", "all"];

/// The lint group of rustc's that holds every warning, Clippy's among them.
const WARNINGS: &str = "warnings";

/// The places the rule reads: the table and the technology table with its
/// debts (whose packages `deny.toml`'s entries refuse too), the two files
/// they generate, the root's manifest, every Rust file that may lift a refusal and every
/// manifest whose path dependencies `deny.toml` lets go without a version,
/// and every configuration of Cargo's or Clippy's that could set the
/// refusals aside.
const PLACES: &[&str] = &[
    TABLE,
    crate::technologies::TABLE,
    crate::technologies::DEPENDENTS,
    LEDGERS,
    CLIPPY,
    DENY,
    dependencies::ROOT,
    "crates/",
    "fuzz/",
    CARGO,
    HIDDEN_CLIPPY,
];

/// What a row refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A function or method, which Clippy refuses where it is called or
    /// named as a value.
    Method,
    /// A type, which Clippy refuses where it is named.
    Type,
    /// A macro, which Clippy refuses where it is invoked.
    Macro,
    /// A crate, which cargo-deny refuses as a dependency.
    Crate,
}

impl Kind {
    /// The kinds, in the order their entries are written.
    const ALL: [Self; 4] = [Self::Method, Self::Type, Self::Macro, Self::Crate];

    /// The kind a table's first column names.
    pub(crate) fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.word() == word)
    }

    /// The kind's word in the table's first column.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Method => "method",
            Self::Type => "type",
            Self::Macro => "macro",
            Self::Crate => "crate",
        }
    }

    /// The lint of Clippy's that refuses it, where Clippy does.
    #[must_use]
    pub fn lint(self) -> Option<&'static str> {
        match self {
            Self::Method => Some("disallowed_methods"),
            Self::Type => Some("disallowed_types"),
            Self::Macro => Some("disallowed_macros"),
            Self::Crate => None,
        }
    }
}

/// A row of the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// Its line in the table, from one.
    pub line: usize,
    /// What it refuses.
    pub kind: Kind,
    /// The path Clippy resolves, or the crate's name.
    pub item: String,
    /// The files where an `expect` of the lint may stand, or the crates that
    /// may depend on the crate.
    pub owners: Vec<String>,
    /// Whether every crate can name the path: where not, Clippy is told to
    /// pass over a path that does not resolve in a crate (`allow-invalid`).
    pub everywhere: bool,
    /// The crates in whose product's code alone the path is refused -- each
    /// library, program and build script, compiled without its tests, as
    /// Clippy lints a crate it is pointed at -- where the row's
    /// fourth column says `product of <crate>,...`; none for a refusal of
    /// every crate's every target. Where the standard library's own is one
    /// crate's to leave alone, a refusal of the whole workspace would have
    /// to grant every other file that calls it, and one of the crate's
    /// every target every test that makes its fixtures: so it is refused in
    /// the configuration the table generates for those crates ([`products`]),
    /// which the `clippy` stage points Clippy at for their product's code.
    pub product: Vec<String>,
    /// Why.
    pub reason: String,
    /// The lines of comment just above it, each as written.
    pub comments: Vec<String>,
    /// Where the row is a double's dated debt, the day and the roadmap row
    /// that end it ([`crate::lists::debt::Debt`]); none where it stands.
    pub debt: Option<crate::lists::debt::Debt>,
}

/// The table: its rows, in its order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Table {
    /// The rows.
    pub rows: Vec<Row>,
}

/// What a table generating TOML says of a line that holds a control
/// character ([`holds_control`]).
pub(crate) const CONTROL: &str =
    "holds a control character, which the files it is written into could not hold: take it out";

/// Whether `line` holds a control character but the tab, which the TOML
/// a table's entries are written into could not hold as written: the one
/// guard of the owner table and the technology table (C-TECHNOLOGIES-1).
pub(crate) fn holds_control(line: &str) -> bool {
    line.chars()
        .any(|character| character.is_control() && character != '\t')
}

/// The table's text read: its rows, and a finding for every line that is
/// no row of its form -- one that holds a control character but the tab
/// among them, which the TOML a row or its comment is written into could
/// not hold as written.
#[must_use]
pub fn read(text: &str) -> (Table, Vec<Finding>) {
    let mut table = Table::default();
    let mut findings = Vec::new();
    let mut comments = Vec::new();
    let mut seen = BTreeSet::new();
    let listed = debt::listed(text);
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        if holds_control(line) {
            findings.push(at_row(number, CONTROL.to_owned()));
            continue;
        }
        if line.trim().is_empty() {
            comments.clear();
            continue;
        }
        if line.starts_with('#') {
            comments.push(line.to_owned());
            continue;
        }
        let taken = std::mem::take(&mut comments);
        match row(line, number, listed.get(&number)) {
            Ok(mut row) => {
                if seen.insert((row.kind, row.item.clone())) {
                    row.comments = taken;
                    table.rows.push(row);
                } else {
                    findings.push(at_row(
                        number,
                        format!(
                            "is a second row of the {} {}: one row a thing, its owners listed \
                             together",
                            row.kind.word(),
                            row.item
                        ),
                    ));
                }
            }
            Err(finding) => findings.push(finding),
        }
    }
    (table, findings)
}

/// A finding at the table's line `line`.
fn at_row(line: usize, message: String) -> Finding {
    Finding {
        path: TABLE.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// What a line that is no row of the table's form is told besides why.
const FORMED: &str = "a row is five columns, a tab between each: kind, item, owners, resolves, \
                      why -- and a double's debt, until:, row: and granted:, between resolves and \
                      why";

/// The line `line`, the table's `number`th, read as a row, or the finding at
/// it that says why it is none: its columns, a double's debt apart, as the
/// lists read it where they do (`listed`) -- and where they read it as no
/// row, why, as they say it -- else the line itself.
fn row(line: &str, number: usize, listed: Option<&debt::Listed>) -> Result<Row, Finding> {
    let refused = |message: String| at_row(number, message);
    let (named, debt) = match listed {
        Some(Ok(listed)) => (
            format!("{}\t{}", listed.subject, listed.why),
            debt::read(listed).map_err(|misdated| refused(atomos_error::said(&misdated)))?,
        ),
        Some(Err(misread)) => {
            return Err(refused(format!(
                "{}; {FORMED}",
                atomos_error::said(misread)
            )));
        }
        None => (line.to_owned(), None),
    };
    let [kind, item, owners, resolves, reason] = FORM
        .row(&named)
        .map_err(|misfit| refused(format!("{}; {FORMED}", atomos_error::said(&misfit))))?;
    let kind = Kind::read(kind).ok_or_else(|| {
        refused(format!(
            "names the kind \"{kind}\", which is none of method, type, macro and crate"
        ))
    })?;
    let clippy = kind.lint().is_some();
    let shaped = if clippy {
        is_path(item)
    } else {
        is_crate(item)
    };
    if !shaped {
        return Err(refused(format!(
            "names \"{item}\", which is no {}",
            if clippy {
                "path of Rust's"
            } else {
                "crate's name"
            }
        )));
    }
    let owners: Vec<String> = if owners == "-" {
        Vec::new()
    } else {
        owners.split(',').map(str::to_owned).collect()
    };
    if let Some(owner) = owners.iter().find(|owner| {
        if clippy {
            !(is_rust(owner) || ledger(owner).is_some() || *owner == TEST_CODE)
                || owner.contains(char::is_whitespace)
        } else {
            !is_crate(owner)
        }
    }) {
        return Err(refused(format!(
            "grants \"{owner}\", which is no {}: list them comma-separated, or `-` for none",
            if clippy {
                "Rust file's path, nor a ledger's column, `ci/<list>.tsv:<column>`, nor the place \
                 `test-code`"
            } else {
                "crate's name"
            }
        )));
    }
    if debt.is_some() && !clippy {
        return Err(refused(format!(
            "dates the crate {item}: a crate's double is a row of ci/dependencies.tsv, and a row \
             of this table carries a debt only where Clippy refuses its path"
        )));
    }
    if kind != Kind::Macro && owners.iter().any(|owner| owner == TEST_CODE) {
        return Err(refused(format!(
            "grants the place {TEST_CODE}, which a macro's row alone may: Clippy lifts a lint for \
             all an attribute stands on, and a place's lift is held to its rows by the macros it \
             invokes"
        )));
    }
    let (everywhere, product) = resolution(clippy, resolves, &refused)?;
    Ok(Row {
        line: number,
        kind,
        item: item.to_owned(),
        owners,
        everywhere,
        product,
        reason: reason.to_owned(),
        comments: Vec::new(),
        debt,
    })
}

/// Where a row refuses what it names, by its resolves column `resolves` --
/// a path's row (`clippy`) everywhere, where depended, or in the product of
/// the crates it lists, a crate's `-` -- or the row's finding, by
/// `refused`, of why the column says none.
fn resolution(
    clippy: bool,
    resolves: &str,
    refused: &dyn Fn(String) -> Finding,
) -> Result<(bool, Vec<String>), Finding> {
    let product: Vec<String> = match resolves.strip_prefix(PRODUCT_OF) {
        Some(crates) if clippy => crates.split(',').map(str::to_owned).collect(),
        _ => Vec::new(),
    };
    if let Some(name) = product.iter().find(|name| !is_crate(name)) {
        return Err(refused(format!(
            "refuses its path in the product of \"{name}\", which is no crate's name: list \
             them comma-separated after `{PRODUCT_OF}`"
        )));
    }
    let everywhere = match (clippy, resolves) {
        (true, "everywhere") => true,
        (true, _) if !product.is_empty() => true,
        (true, "where-depended") | (false, "-") => false,
        _ => {
            return Err(refused(format!(
                "says it resolves \"{resolves}\": a path resolves `everywhere` or \
                 `where-depended`, or is refused in the `{PRODUCT_OF}<crate>,...` alone, a \
                 crate `-`"
            )));
        }
    };
    Ok((everywhere, product))
}

/// The list and the column `owner` names, where it is a ledger's,
/// `ci/<list>.tsv:<column>`: a grant of every file the column names, each
/// for as long as its row stands, so that a debt's grant ends with its row.
pub(crate) fn ledger(owner: &str) -> Option<(&str, &str)> {
    let (list, column) = owner.split_once(':')?;
    let named = !column.is_empty()
        && column.chars().all(|character| {
            character.is_ascii_lowercase() || character == '-' || character == '_'
        });
    (list.starts_with(LEDGERS)
        && list
            .rsplit_once('.')
            .is_some_and(|(_, extension)| extension == "tsv")
        && list != TABLE
        && !list.contains(char::is_whitespace)
        && named)
        .then_some((list, column))
}

/// Where a file a ledger grants was granted: the list and its row's line.
type Origins<'a> = BTreeMap<(usize, String), (&'a str, usize)>;

/// `table` with each ledger among a row's owners replaced by the files its
/// column names, in the ledger's order; where each of those was granted,
/// by the row's line and the file; and a finding at the row for each
/// ledger that is not there or declares no such column. A file the column
/// names that is not there is the ledger's own rule's to say.
fn expanded<'a>(tree: &Tree, table: &'a Table) -> (Table, Origins<'a>, Vec<Finding>) {
    let mut findings = Vec::new();
    let mut origins = Origins::new();
    let mut rows = Vec::new();
    for row in &table.rows {
        let mut owners = Vec::new();
        for owner in &row.owners {
            let Some((list, name)) = ledger(owner).filter(|_| row.kind.lint().is_some()) else {
                owners.push(owner.clone());
                continue;
            };
            let Some(text) = tree.file(list) else {
                findings.push(at_row(
                    row.line,
                    format!("grants by {list}, which is not there: take it off the row"),
                ));
                continue;
            };
            let Some(named) = crate::lists::column(&String::from_utf8_lossy(text), name) else {
                findings.push(at_row(
                    row.line,
                    format!(
                        "grants by {list}'s column {name}, which the list does not declare: name                          one of the columns its head declares"
                    ),
                ));
                continue;
            };
            for (line, file) in named {
                origins
                    .entry((row.line, file.clone()))
                    .or_insert((list, line));
                if !owners.contains(&file) {
                    owners.push(file);
                }
            }
        }
        rows.push(Row {
            owners,
            ..row.clone()
        });
    }
    (Table { rows }, origins, findings)
}

/// Whether `item` is a path of Rust's: words joined by `::`.
pub(crate) fn is_path(item: &str) -> bool {
    item.contains("::")
        && item.split("::").all(|segment| {
            !segment.is_empty()
                && segment
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '_')
        })
}

/// Whether `name` is a crate's name as Cargo writes one.
pub(crate) fn is_crate(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|character| {
            character.is_ascii_lowercase()
                || character.is_ascii_digit()
                || character == '-'
                || character == '_'
        })
}

/// `text` as a TOML basic string, quoted.
fn quoted(text: &str) -> String {
    let mut said = String::from("\"");
    for character in text.chars() {
        match character {
            '"' => said.push_str("\\\""),
            '\\' => said.push_str("\\\\"),
            _ => said.push(character),
        }
    }
    said.push('"');
    said
}

/// The lines of comment of `row`, each indented as an entry of an array.
fn commented(said: &mut String, row: &Row) {
    for comment in &row.comments {
        said.push_str("    ");
        said.push_str(comment);
        said.push('\n');
    }
}

/// The entries the table generates in `clippy.toml`: its three lists of
/// refusals by path, between [`BEGIN`] and [`END`] -- every row's but those
/// of a product's code alone ([`Row::product`]).
#[must_use]
pub fn clippy_entries(table: &Table) -> String {
    entries(
        &table
            .rows
            .iter()
            .filter(|row| row.product.is_empty())
            .collect::<Vec<_>>(),
    )
}

/// The configuration Clippy reads for the product's code of some crates:
/// `clippy.toml` with the table's every refusal of the workspace and every
/// refusal of those crates' product alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Product {
    /// The crates, in the order of their names.
    pub crates: Vec<String>,
    /// The configuration's text.
    pub configuration: String,
}

/// The configurations the table generates for the product's code of the
/// crates its rows of a product name ([`Row::product`]), `clippy` the text
/// of `clippy.toml`: one for each set of crates refused the same paths, in
/// the order of their first crate's name; none where `clippy` holds no one
/// region of the table's entries.
#[must_use]
pub fn products(table: &Table, clippy: &str) -> Option<Vec<Product>> {
    let mut refused: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (index, row) in table.rows.iter().enumerate() {
        for name in &row.product {
            refused.entry(name).or_default().push(index);
        }
    }
    let mut alike: BTreeMap<&[usize], Vec<String>> = BTreeMap::new();
    for (name, rows) in &refused {
        alike.entry(rows).or_default().push((*name).to_owned());
    }
    let mut products = Vec::new();
    for (rows, crates) in alike {
        let configuration = written(
            clippy,
            &entries(
                &table
                    .rows
                    .iter()
                    .enumerate()
                    .filter_map(|(index, row)| {
                        (row.product.is_empty() || rows.contains(&index)).then_some(row)
                    })
                    .collect::<Vec<_>>(),
            ),
        )?;
        products.push(Product {
            crates,
            configuration,
        });
    }
    products.sort_by(|a, b| a.crates.cmp(&b.crates));
    Some(products)
}

/// The three lists of refusals by path of `rows`, between [`BEGIN`] and
/// [`END`].
fn entries(rows: &[&Row]) -> String {
    let mut said = format!("{BEGIN}\n");
    for (index, kind) in [Kind::Method, Kind::Type, Kind::Macro]
        .into_iter()
        .enumerate()
    {
        if index > 0 {
            said.push('\n');
        }
        let key = match kind {
            Kind::Method => "disallowed-methods",
            Kind::Type => "disallowed-types",
            _ => "disallowed-macros",
        };
        let rows: Vec<&Row> = rows
            .iter()
            .copied()
            .filter(|row| row.kind == kind)
            .collect();
        if rows.is_empty() {
            let _ = writeln!(said, "{key} = []");
            continue;
        }
        let _ = writeln!(said, "{key} = [");
        for row in rows {
            commented(&mut said, row);
            let _ = writeln!(
                said,
                "    {{ path = {}, reason = {}{} }},",
                quoted(&row.item),
                quoted(&row.reason),
                if row.everywhere {
                    ""
                } else {
                    ", allow-invalid = true"
                }
            );
        }
        said.push_str("]\n");
    }
    said.push_str(END);
    said.push('\n');
    said
}

/// The entries the table generates in `deny.toml`: `[bans]`'s `deny` list,
/// between [`BEGIN`] and [`END`].
#[must_use]
pub fn deny_entries(table: &Table) -> String {
    let mut said = format!("{BEGIN}\ndeny = [\n");
    for row in table.rows.iter().filter(|row| row.kind == Kind::Crate) {
        commented(&mut said, row);
        let wrappers = if row.owners.is_empty() {
            String::new()
        } else {
            let named: Vec<String> = row.owners.iter().map(|owner| quoted(owner)).collect();
            format!(", wrappers = [{}]", named.join(", "))
        };
        let _ = writeln!(
            said,
            "    {{ crate = {}{wrappers}, reason = {} }},",
            quoted(&row.item),
            quoted(&row.reason)
        );
    }
    said.push_str("]\n");
    said.push_str(END);
    said.push('\n');
    said
}

/// `file` with its one region from a line [`BEGIN`] to a line [`END`]
/// replaced by `entries`; nothing where it holds no such region, or more
/// than one.
#[must_use]
pub fn written(file: &str, entries: &str) -> Option<String> {
    let lines: Vec<&str> = file.split_inclusive('\n').collect();
    let at = |marker: &str| -> Vec<usize> {
        lines
            .iter()
            .enumerate()
            .filter(|(_, line)| line.trim_end_matches(['\n', '\r']) == marker)
            .map(|(index, _)| index)
            .collect()
    };
    let (begins, ends) = (at(BEGIN), at(END));
    let ([begin], [end]) = (begins.as_slice(), ends.as_slice()) else {
        return None;
    };
    if begin > end {
        return None;
    }
    let mut said: String = lines[..*begin].concat();
    said.push_str(entries);
    said.push_str(&lines[end + 1..].concat());
    Some(said)
}

/// What `cargo xtask format` writes of the owner table: each generated
/// file whose entries are not what the table generates, with its text
/// mended, and what it cannot mend.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Fixed {
    /// Each file to write, from the repository's root, and its text.
    pub written: Vec<(&'static str, String)>,
    /// What stops a file being written: a row of the table that is no row,
    /// or a file without its one region.
    pub unmended: Vec<Finding>,
}

/// The files the table at `table` generates, with the refusals the
/// technology table adds to its own (`technologies`,
/// [`crate::technologies::refusals`]), each of `files` -- its path from the
/// root and its text -- mended where its
/// entries are not the tables'. Nothing is written while a row of the
/// table is no row.
#[must_use]
pub fn fixed(table: &str, technologies: &[Row], files: &[(&'static str, &str)]) -> Fixed {
    let (read, unmended) = read(table);
    let mut fixed = Fixed {
        written: Vec::new(),
        unmended,
    };
    if !fixed.unmended.is_empty() {
        return fixed;
    }
    let refused = with_technologies(&read, technologies);
    for (path, text) in files {
        let entries = if *path == DENY {
            deny_entries(&refused)
        } else {
            clippy_entries(&read)
        };
        match written(text, &entries) {
            Some(mended) if mended != *text => fixed.written.push((*path, mended)),
            Some(_) => {}
            None => fixed.unmended.push(regionless(path)),
        }
    }
    fixed
}

/// `table` with the refusals of the technology table, `technologies`, after
/// its own rows: what `deny.toml`'s entries are generated from. A package of
/// a technology is refused once, in the technology table (C-TECHNOLOGIES-1
/// finds a row of this table that refuses one too).
fn with_technologies(table: &Table, technologies: &[Row]) -> Table {
    Table {
        rows: table.rows.iter().chain(technologies).cloned().collect(),
    }
}

/// The finding that `path` holds no one region of the table's entries.
fn regionless(path: &str) -> Finding {
    Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule: ID,
        message: format!(
            "holds no one region of the owner table's entries, a line \"{BEGIN}\" and, below \
             it, a line \"{END}\": put the two lines where the entries belong, then run cargo \
             xtask format"
        ),
    }
}

/// The finding that `path`, which the rule reads, is not in the tree.
fn absent(path: &str) -> Finding {
    Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule: ID,
        message: "is not there, and the owner table's refusals are read from it".to_owned(),
    }
}

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = configurations(tree);
    findings.extend(dependencies::outside(tree));
    findings.extend(harness::unharnessed(tree));
    let Some(bytes) = tree.file(TABLE) else {
        findings.push(absent(TABLE));
        return findings;
    };
    let text = String::from_utf8_lossy(bytes);
    let (table, unread) = read(&text);
    let declared = FORM.declared(&text);
    let readable = unread.is_empty() && declared.is_ok();
    if let Err(undeclared) = declared {
        findings.push(at_row(0, atomos_error::said(&undeclared)));
    }
    findings.extend(unread);
    if readable {
        let refused = with_technologies(&table, &crate::technologies::refusals_of(tree));
        for (path, entries) in [
            (CLIPPY, clippy_entries(&table)),
            (DENY, deny_entries(&refused)),
        ] {
            let Some(file) = tree.file(path) else {
                findings.push(absent(path));
                continue;
            };
            let file = String::from_utf8_lossy(file);
            match written(&file, &entries) {
                None => findings.push(regionless(path)),
                Some(mended) if mended != file => findings.push(Finding {
                    path: path.to_owned(),
                    line: first_difference(&file, &mended),
                    column: 0,
                    rule: ID,
                    message: if path == DENY {
                        format!(
                            "is not what {TABLE} and {} generate: change the tables, never the \
                             entries, and run cargo xtask format",
                            crate::technologies::TABLE
                        )
                    } else {
                        format!(
                            "is not what {TABLE} generates: change the table, never the \
                             entries, and run cargo xtask format"
                        )
                    },
                }),
                Some(_) => {}
            }
        }
    }
    findings.extend(unproduced(tree, &table));
    findings.extend(grants(tree, &table));
    findings
}

/// Every crate a row refuses its path in the product of that is no crate
/// of the workspace's, `crates/<name>/`: a refusal of nothing.
fn unproduced(tree: &Tree, table: &Table) -> Vec<Finding> {
    table
        .rows
        .iter()
        .flat_map(|row| row.product.iter().map(move |name| (row.line, name)))
        .filter(|(_, name)| tree.file(&format!("crates/{name}/Cargo.toml")).is_none())
        .map(|(line, name)| {
            at_row(
                line,
                format!(
                    "refuses its path in the product of {name}, which is no crate of the \
                     workspace's, crates/{name}/: name the crate whose product's code it is"
                ),
            )
        })
        .collect()
}

/// The first line, from one, at which `file` and `mended` differ.
fn first_difference(file: &str, mended: &str) -> usize {
    file.lines()
        .zip(mended.lines())
        .position(|(was, is)| was != is)
        .unwrap_or_else(|| file.lines().count().min(mended.lines().count()))
        + 1
}

/// Each lint's granted files, and the row that first grants each; and the
/// lints a row grants test code by place. A grant of a file that is not
/// there, but one a row's pattern expanded to, is said in `findings`.
fn granted_files<'a>(
    tree: &Tree,
    table: &'a Table,
    origins: &Origins<'_>,
    findings: &mut Vec<Finding>,
) -> (
    BTreeMap<&'static str, BTreeMap<&'a str, usize>>,
    BTreeSet<&'static str>,
) {
    let mut granted: BTreeMap<&str, BTreeMap<&str, usize>> = BTreeMap::new();
    let mut by_place: BTreeSet<&str> = BTreeSet::new();
    for row in &table.rows {
        let Some(lint) = row.kind.lint() else {
            continue;
        };
        for owner in &row.owners {
            if owner == TEST_CODE {
                by_place.insert(lint);
                continue;
            }
            granted
                .entry(lint)
                .or_default()
                .entry(owner.as_str())
                .or_insert(row.line);
            if tree.file(owner).is_none() && !origins.contains_key(&(row.line, owner.clone())) {
                findings.push(at_row(
                    row.line,
                    format!("grants {owner}, which is not there: take it off the row"),
                ));
            }
        }
    }
    (granted, by_place)
}

/// Every place that names one of Clippy's three lints of the table in a
/// file no row of the lint's kind grants, and every grant whose file names
/// none.
fn grants(tree: &Tree, table: &Table) -> Vec<Finding> {
    let (table, origins, mut findings) = expanded(tree, table);
    let table = &table;
    let renames = renames(tree);
    let (granted, by_place) = granted_files(tree, table, &origins, &mut findings);
    let mut named: BTreeSet<(&str, &str)> = BTreeSet::new();
    // The rows whose function each file's lifts name.
    let mut reached: BTreeMap<&str, BTreeSet<usize>> = BTreeMap::new();
    for (path, bytes) in tree.under(&["crates/", "fuzz/"]) {
        if !is_rust(path) {
            continue;
        }
        let reading = match syntax::lexed(path, bytes, ID) {
            Ok((_, reading)) => reading,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let tokens = reading.stream();
        let evaded = if THIS_FILES.contains(&path) {
            Vec::new()
        } else {
            evasions(tokens)
        };
        for (said, line, column) in evaded {
            findings.push(Finding {
                path: path.to_owned(),
                line,
                column,
                rule: ID,
                message: said,
            });
        }
        let mut lifts_methods = false;
        let mut lifts_types = false;
        // The places of the file's code outside its tests, read once and
        // where a lift a place grants asks.
        let mut production: Option<Option<BTreeSet<(usize, usize)>>> = None;
        let mut placed = false;
        for (lint, line, column) in lints(tokens) {
            named.insert((lint, path));
            lifts_methods |= Some(lint) == Kind::Method.lint();
            lifts_types |= Some(lint) == Kind::Type.lint();
            if granted
                .get(lint)
                .is_some_and(|files| files.contains_key(path))
            {
                continue;
            }
            if by_place.contains(lint)
                && production
                    .get_or_insert_with(|| outside_tests(path, bytes))
                    .as_ref()
                    .is_some_and(|outside| !outside.contains(&(line, column)))
            {
                placed = true;
                continue;
            }
            findings.push(Finding {
                path: path.to_owned(),
                line,
                column,
                rule: ID,
                message: format!(
                    "lifts clippy::{lint}, which no row of {TABLE} grants this file: call the \
                     owner the row names, or add the file to the row's owners with the reason"
                ),
            });
        }
        if placed {
            findings.extend(beyond_place(path, tokens, table));
        }
        if lifts_methods {
            let covered = lifted::covered(path, bytes, table, Kind::Method, &renames);
            findings.extend(covered.findings);
            reached.insert(path, covered.named);
        }
        if lifts_types {
            findings.extend(lifted::covered(path, bytes, table, Kind::Type, &renames).findings);
        }
    }
    findings.extend(unlifted(tree, &granted, &named, &origins));
    findings.extend(unnamed(table, &origins, &reached));
    findings
}

/// The names the root manifest's `[workspace.dependencies]` give the
/// crates it renames, by the word a path of each begins with: `gtk = {
/// package = "gtk4" }` names `gtk4` `gtk`. A root that cannot be read
/// renames nothing here; the manifests' own rules say why it cannot. A
/// member's own manifest is not read: no member renames a crate itself.
fn renames(tree: &Tree) -> lifted::Renames {
    let mut renames = lifted::Renames::new();
    let Ok(root) = crate::manifests::toml_of(tree, dependencies::ROOT, ID) else {
        return renames;
    };
    let dependencies = root
        .get("workspace")
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(toml::Value::as_table);
    for (name, entry) in dependencies.into_iter().flatten() {
        if let Some(package) = crate::manifests::renamed(entry) {
            renames
                .entry(package.replace('-', "_"))
                .or_default()
                .insert(name.replace('-', "_"));
        }
    }
    renames
}

/// Every invocation in the file at `path`, whose `tokens` lift a lint by
/// the place [`TEST_CODE`], of a macro a row of `table` refuses that grants
/// neither that place nor the file: Clippy lifts a lint for all an
/// attribute stands on, so a lift the place grants for one row's macros
/// would let the file invoke every other row's -- `tracing::warn!` under a
/// lift of `eprintln!` -- and the file is held to the place's rows. A macro
/// is matched by its last word, as it is invoked (`warn!`), whatever path
/// it is invoked by; one of another crate's of the same name is found too,
/// and is renamed or lifted no place.
fn beyond_place(path: &str, tokens: Stream<'_>, table: &Table) -> Vec<Finding> {
    let refused: BTreeMap<&str, &Row> = table
        .rows
        .iter()
        .filter(|row| {
            row.kind == Kind::Macro
                && !row
                    .owners
                    .iter()
                    .any(|owner| owner == TEST_CODE || owner == path)
        })
        .filter_map(|row| row.item.rsplit("::").next().map(|last| (last, row)))
        .collect();
    let mut findings = Vec::new();
    invoked(tokens, &mut |name, line, column| {
        if let Some(row) = refused.get(name) {
            findings.push(Finding {
                path: path.to_owned(),
                line,
                column,
                rule: ID,
                message: format!(
                    "invokes {name}!, which {TABLE}'s row {} refuses and grants no test code, in                      a file that lifts clippy::disallowed_macros by the place {TEST_CODE}: the                      lift would cover it, so call the owner the row names",
                    row.line
                ),
            });
        }
    });
    findings
}

/// Each macro `tokens` invoke, its last word, line and column, handed to
/// `found`: a word followed by `!` and a group, within every group too.
fn invoked(tokens: Stream<'_>, found: &mut impl FnMut(&str, usize, usize)) {
    let trees: Vec<Token<'_>> = tokens.into_iter().collect();
    for (index, tree) in trees.iter().enumerate() {
        match tree {
            Token::Group(group) => invoked(group.stream(), found),
            Token::Ident(name)
                if syntax::is_punct(trees.get(index + 1), '!')
                    && matches!(trees.get(index + 2), Some(Token::Group(_))) =>
            {
                let (line, column) = syntax::place(name.span());
                let word = name.as_str();
                found(word.strip_prefix("r#").unwrap_or(word), line, column);
            }
            _ => {}
        }
    }
}

/// The places, line and column, of the code of the file at `path` outside
/// its tests: none for a file of tests whole, and every lexeme's of a
/// crate's code but what a test's attribute makes a test's; nothing where
/// the file is a crate's code no rule can read, the product's whole (fail
/// closed): [`TEST_CODE`] grants nothing there.
fn outside_tests(path: &str, bytes: &[u8]) -> Option<BTreeSet<(usize, usize)>> {
    if !syntax::is_production(path) {
        return Some(BTreeSet::new());
    }
    crate::helpers::production_lexemes(path, bytes, ID)
        .ok()
        .map(|lexemes| {
            lexemes
                .iter()
                .map(|lexeme| (lexeme.line, lexeme.column))
                .collect()
        })
}

/// Every grant, of `granted` -- each lint's files and the row that first
/// grants each -- whose file is there and lifts the lint nowhere, `named`
/// holding each lint a file names: found at the ledger's row where a
/// ledger granted it, of `origins`, and else at the table's.
fn unlifted(
    tree: &Tree,
    granted: &BTreeMap<&str, BTreeMap<&str, usize>>,
    named: &BTreeSet<(&str, &str)>,
    origins: &Origins<'_>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (lint, files) in granted {
        for (file, line) in files {
            if tree.file(file).is_none() || named.contains(&(*lint, *file)) {
                continue;
            }
            findings.push(match origins.get(&(*line, (*file).to_owned())) {
                Some((list, at)) => Finding {
                    path: (*list).to_owned(),
                    line: *at,
                    column: 0,
                    rule: ID,
                    message: format!(
                        "names {file}, which {TABLE}'s row {line} grants clippy::{lint} by this \
                         list, and the file lifts it nowhere: take the row off"
                    ),
                },
                None => at_row(
                    *line,
                    format!(
                        "grants {file} clippy::{lint}, and the file lifts it nowhere: take it \
                         off the row"
                    ),
                ),
            });
        }
    }
    findings
}

/// Every grant of a free function -- a row whose path's word before the
/// function's is a module's, lowercase, so that it is called by its path
/// alone and a lift that calls it names it -- to a file whose lifts of
/// `clippy::disallowed_methods`, `reached`, name it nowhere: a grant the
/// file no longer uses, found where it was made -- the table's row, or the
/// ledger's -- so that the grants can only shrink with the code. A method
/// of a type, called on a value, is one a syntax tree does not see named
/// (`owners::lifted`); its grant is held by the lint's alone.
fn unnamed(
    table: &Table,
    origins: &Origins<'_>,
    reached: &BTreeMap<&str, BTreeSet<usize>>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for row in table.rows.iter().filter(|row| row.kind == Kind::Method) {
        let free = row
            .item
            .rsplit("::")
            .nth(1)
            .is_some_and(|module| module.starts_with(|first: char| first.is_ascii_lowercase()));
        if !free {
            continue;
        }
        for file in &row.owners {
            let Some(rows) = reached.get(file.as_str()) else {
                continue;
            };
            if rows.contains(&row.line) {
                continue;
            }
            let message = format!(
                "grants {file} {}, and its lifts of clippy::disallowed_methods name it nowhere: \
                 take the grant off",
                row.item
            );
            findings.push(match origins.get(&(row.line, file.clone())) {
                Some((list, at)) => Finding {
                    path: (*list).to_owned(),
                    line: *at,
                    column: 0,
                    rule: ID,
                    message,
                },
                None => at_row(row.line, message),
            });
        }
    }
    findings
}

/// Whether `word`, read as the compiler reads it -- a raw identifier
/// `r#x` as `x` -- is `name`.
fn is(word: &Ident<'_>, name: &str) -> bool {
    let word = word.as_str();
    word.strip_prefix("r#").unwrap_or(word) == name
}

/// The lints of the table's kinds `tokens` name, `clippy::disallowed_*`,
/// each with its line and column: in an attribute, a `cfg_attr`, or a
/// macro's tokens alike.
fn lints(tokens: Stream<'_>) -> Vec<(&'static str, usize, usize)> {
    let mut found = Vec::new();
    let trees: Vec<Token<'_>> = tokens.into_iter().collect();
    for (index, tree) in trees.iter().enumerate() {
        if let Token::Group(group) = tree {
            found.extend(lints(group.stream()));
            continue;
        }
        let Some((first, Token::Ident(name))) = clippy_path(&trees, index) else {
            continue;
        };
        if let Some(lint) = [Kind::Method, Kind::Type, Kind::Macro]
            .into_iter()
            .filter_map(Kind::lint)
            .find(|lint| is(name, lint))
        {
            let (line, column) = syntax::place(first.span());
            found.push((lint, line, column));
        }
    }
    found
}

/// The word `clippy` at `trees`' token `index` and the token after its
/// `::`, where a path of Clippy's begins there.
fn clippy_path<'t, 'a>(
    trees: &'t [Token<'a>],
    index: usize,
) -> Option<(&'t Ident<'a>, &'t Token<'a>)> {
    let Some(Token::Ident(first)) = trees.get(index) else {
        return None;
    };
    if !is(first, "clippy")
        || !syntax::is_punct(trees.get(index + 1), ':')
        || !syntax::is_punct(trees.get(index + 2), ':')
    {
        return None;
    }
    trees.get(index + 3).map(|after| (first, after))
}

/// Every way around the refusals `tokens` write, each with what it does,
/// its line and its column: a lift or a lowering -- `allow`, `expect`,
/// `warn` -- of the group that holds the three lints (Clippy's `style` or
/// `all`, rustc's `warnings`), a lint of such an attribute named by a
/// macro's variable, which no row can read, and the variable that points
/// Clippy at another configuration, written for a build script to set. In
/// an attribute, a `cfg_attr` or a macro's tokens alike.
fn evasions(tokens: Stream<'_>) -> Vec<(String, usize, usize)> {
    let mut found = Vec::new();
    let trees: Vec<Token<'_>> = tokens.into_iter().collect();
    for (index, tree) in trees.iter().enumerate() {
        match tree {
            Token::Group(group) => {
                let lowering = group.delimiter() == Delimiter::Parenthesis
                    && matches!(
                        index.checked_sub(1).and_then(|before| trees.get(before)),
                        Some(Token::Ident(word))
                            if ["allow", "expect", "warn"].iter().any(|level| is(word, level))
                    );
                if lowering {
                    found.extend(lowered(group.stream()));
                }
                found.extend(evasions(group.stream()));
            }
            Token::Literal(literal) if literal.as_str().contains(CONFIGURATION_VARIABLE) => {
                let (line, column) = syntax::place(literal.span());
                found.push((
                    format!(
                        "names {CONFIGURATION_VARIABLE}, which points Clippy at another \
                         configuration than clippy.toml, the owner table's refusals left behind"
                    ),
                    line,
                    column,
                ));
            }
            _ => {}
        }
    }
    found
}

/// The groups among one `allow`'s, `expect`'s or `warn`'s lints, `tokens`,
/// and a lint named by a macro's variable there.
fn lowered(tokens: Stream<'_>) -> Vec<(String, usize, usize)> {
    let trees: Vec<Token<'_>> = tokens.into_iter().collect();
    let mut found = Vec::new();
    for (index, tree) in trees.iter().enumerate() {
        let said = match tree {
            Token::Ident(word) => {
                let pathed = index > 0 && syntax::is_punct(trees.get(index - 1), ':');
                let group = if is(word, WARNINGS) && !pathed {
                    WARNINGS.to_owned()
                } else if let Some((_, Token::Ident(name))) = clippy_path(&trees, index)
                    && let Some(group) = CLIPPY_GROUPS.into_iter().find(|group| is(name, group))
                {
                    format!("clippy::{group}")
                } else {
                    continue;
                };
                (
                    word.span(),
                    format!(
                        "lifts {group}, the group that holds the owner table's refusals, which \
                         no row can grant: lift the one lint a row grants this file"
                    ),
                )
            }
            Token::Punct(dollar) if dollar.as_char() == '$' => (
                dollar.span(),
                "names a lint by a macro's variable, which no row can read: name the one lint \
                 a row grants this file"
                    .to_owned(),
            ),
            _ => continue,
        };
        let (line, column) = syntax::place(said.0);
        found.push((said.1, line, column));
    }
    found
}

/// The finding at `path`'s line `line` that it sets the refusals aside, as
/// `why` says.
fn aside(path: &str, line: usize, why: &str) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message: why.to_owned(),
    }
}

/// Every configuration in `tree` that would set the table's refusals
/// aside: a Clippy configuration but the root's, and any variable of
/// Clippy's named in Cargo's configuration, `CLIPPY_CONF_DIR` among them,
/// however its key is written. The level of the three lints is the
/// `clippy` stage's own, given last on Clippy's command line, which no
/// manifest's `[lints]`, workspace's lints or `rustflags` lowers.
fn configurations(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        let name = path.rsplit('/').next().unwrap_or(path);
        if (name == CLIPPY || name == HIDDEN_CLIPPY) && path != CLIPPY {
            findings.push(aside(
                path,
                0,
                "is a Clippy configuration of its own, which Clippy reads in place of \
                 clippy.toml for the crates below it, the owner table's refusals with it: the \
                 one configuration is clippy.toml",
            ));
        } else if path.starts_with(CARGO)
            && let Some(line) = String::from_utf8_lossy(bytes)
                .lines()
                .position(|line| line.contains(CLIPPY_VARIABLES))
        {
            findings.push(aside(
                path,
                line + 1,
                "names a variable of Clippy's, which may point it at another configuration \
                 than clippy.toml, the owner table's refusals left behind",
            ));
        }
    }
    findings
}

/// A table of one granted refusal and one crate, the passers' and most
/// breakers'.
const PASSING_TABLE: &str = "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n# The table's own.\n\n# The one way.\nmethod\tstd::process::Command::new\tcrates/atomos-alpha/src/run.rs\teverywhere\tone way to start a program\nmacro\tlog::warn\t-\twhere-depended\tthe catalogue\ncrate\tzbus\t-\t-\tthe own client\ncrate\tzeroize\tatomos-secret,atomos-beta\t-\tone secret type\n";

/// [`PASSING_TABLE`] with its method row a double's dated debt (Q-715):
/// the same refusal, its granted file the same.
const DOUBLE_TABLE: &str = "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n# The table's own.\n\n# The one way.\nmethod\tstd::process::Command::new\tcrates/atomos-alpha/src/run.rs\teverywhere\tuntil: 2027-01-31\trow: M3.222\tgranted: Q-715\tone way to start a program\nmacro\tlog::warn\t-\twhere-depended\tthe catalogue\ncrate\tzbus\t-\t-\tthe own client\ncrate\tzeroize\tatomos-secret,atomos-beta\t-\tone secret type\n";

/// [`DOUBLE_TABLE`] with its double's grant left out: a part of the debt.
const PARTLY_DATED_TABLE: &str = "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n# The table's own.\n\n# The one way.\nmethod\tstd::process::Command::new\tcrates/atomos-alpha/src/run.rs\teverywhere\tuntil: 2027-01-31\trow: M3.222\tone way to start a program\nmacro\tlog::warn\t-\twhere-depended\tthe catalogue\ncrate\tzbus\t-\t-\tthe own client\ncrate\tzeroize\tatomos-secret,atomos-beta\t-\tone secret type\n";

/// [`DOUBLE_TABLE`] with its double dated past the last day the grant of
/// the doubles gives.
const LATE_TABLE: &str = "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n# The table's own.\n\n# The one way.\nmethod\tstd::process::Command::new\tcrates/atomos-alpha/src/run.rs\teverywhere\tuntil: 2027-03-27\trow: M3.222\tgranted: Q-715\tone way to start a program\nmacro\tlog::warn\t-\twhere-depended\tthe catalogue\ncrate\tzbus\t-\t-\tthe own client\ncrate\tzeroize\tatomos-secret,atomos-beta\t-\tone secret type\n";

/// [`PASSING_TABLE`] under a header that declares four columns, `resolves`
/// left out, where its reader reads five.
const OTHER_COLUMNS: &str = "# kind: data\n# columns:\tkind\titem\towners\twhy\n# The table's own.\n\n# The one way.\nmethod\tstd::process::Command::new\tcrates/atomos-alpha/src/run.rs\teverywhere\tone way to start a program\nmacro\tlog::warn\t-\twhere-depended\tthe catalogue\ncrate\tzbus\t-\t-\tthe own client\ncrate\tzeroize\tatomos-secret,atomos-beta\t-\tone secret type\n";

/// What [`PASSING_TABLE`] generates in `clippy.toml`, below a line of the
/// file's own.
const PASSING_CLIPPY: &str = "doc-valid-idents = [\"OpenPGP\"]\n\n# BEGIN ci/owners.tsv: written by `cargo xtask format` -- change the table, never these lines\ndisallowed-methods = [\n    # The one way.\n    { path = \"std::process::Command::new\", reason = \"one way to start a program\" },\n]\n\ndisallowed-types = []\n\ndisallowed-macros = [\n    { path = \"log::warn\", reason = \"the catalogue\", allow-invalid = true },\n]\n# END ci/owners.tsv\n";

/// What [`PASSING_TABLE`] generates in `deny.toml`, within `[bans]`.
const PASSING_DENY: &str = "[bans]\nwildcards = \"deny\"\n# BEGIN ci/owners.tsv: written by `cargo xtask format` -- change the table, never these lines\ndeny = [\n    { crate = \"zbus\", reason = \"the own client\" },\n    { crate = \"zeroize\", wrappers = [\"atomos-secret\", \"atomos-beta\"], reason = \"one secret type\" },\n]\n# END ci/owners.tsv\n";

/// A table that grants the machine's launch `Command::new`, the launcher
/// and the supervisor `pidfd_spawn`, and no file `libc::system`.
const STARTING_TABLE: &str = "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n\nmethod\tstd::process::Command::new\tcrates/atomos-qemu/src/launch/mod.rs\teverywhere\tthe machine's programs\nmethod\tlibc::system\t-\twhere-depended\ta shell\nmethod\tatomos_syscall::spawn::pidfd_spawn\tcrates/atomos-compositor/src/shell/supervisor.rs,crates/atomos-confinement/src/launch.rs\twhere-depended\tthe helpers and the components\ncrate\tzbus\t-\t-\tthe own client\ncrate\tzeroize\tatomos-secret,atomos-beta\t-\tone secret type\n";

/// What [`STARTING_TABLE`] generates in `clippy.toml`; its crates are
/// [`PASSING_TABLE`]'s, and generate [`PASSING_DENY`].
const STARTING_CLIPPY: &str = "# BEGIN ci/owners.tsv: written by `cargo xtask format` -- change the table, never these lines\ndisallowed-methods = [\n    { path = \"std::process::Command::new\", reason = \"the machine's programs\" },\n    { path = \"libc::system\", reason = \"a shell\", allow-invalid = true },\n    { path = \"atomos_syscall::spawn::pidfd_spawn\", reason = \"the helpers and the components\", allow-invalid = true },\n]\n\ndisallowed-types = []\n\ndisallowed-macros = []\n# END ci/owners.tsv\n";

/// The machine's launch (\u{a7}15.9).
const MACHINE: &str = "crates/atomos-qemu/src/launch/mod.rs";

/// The helpers' launcher.
const LAUNCHER: &str = "crates/atomos-confinement/src/launch.rs";

/// The compositor's supervisor of the shell's components.
const SUPERVISOR: &str = "crates/atomos-compositor/src/shell/supervisor.rs";

/// The machine starting two of its three programs, each by its constant.
const MACHINE_STARTS: &str = "use std::process::Command;\n\nuse crate::machine::QEMU;\n\n#[expect(clippy::disallowed_methods, reason = \"the machine\")]\nfn qemu() -> Command {\n    Command::new(QEMU)\n}\n\n#[expect(clippy::disallowed_methods, reason = \"its TPM\")]\nfn emulated() {\n    let _ = std::process::Command::new(atomos_qemu::SWTPM).spawn();\n}\n";

/// The launcher calling the primitive it is granted, among words that
/// name no row: a local `system`, `Arc::clone`, a method's `clone`.
const LAUNCHER_STARTS: &str = "use std::sync::Arc;\n\nuse atomos_syscall::spawn;\n\n#[expect(clippy::disallowed_methods, reason = \"the one primitive\")]\nfn started_here(map: &Arc<u8>) {\n    let _ = spawn::pidfd_spawn();\n    let system = Arc::clone(map);\n    let _ = system.clone();\n}\n\nfn elsewhere() {\n    let _ = std::process::Command::new(\"refused by Clippy, not this rule\");\n}\n";

/// The supervisor calling the primitive under another name, and naming a
/// row in a macro's tokens outside its lift.
const SUPERVISOR_STARTS: &str = "use atomos_syscall::spawn::pidfd_spawn as start;\n\nimpl Supervisor {\n    #[expect(clippy::disallowed_methods, reason = \"a component\")]\n    fn spawn(&self) {\n        let _ = start();\n    }\n\n    fn said(&self) {\n        atomos_journal::event!(Info, &SAID, \"{:?}\", libc::system as usize);\n    }\n}\n";

/// The launcher starting a shell, by `Command::new` and by `libc::system`,
/// inside the lift that grants it `pidfd_spawn`.
const LAUNCHER_SHELL: &str = "use atomos_syscall::spawn;\n\n#[expect(clippy::disallowed_methods, reason = \"the one primitive\")]\nfn started_here() {\n    let _ = spawn::pidfd_spawn();\n    let _ = std::process::Command::new(\"/bin/sh\");\n    let _ = unsafe { libc::system(c\"true\".as_ptr()) };\n}\n";

/// The supervisor starting a shell inside its lift: `Command::new` under
/// another name, `libc::system` by a glob inside a macro's tokens.
const SUPERVISOR_SHELL: &str = "use std::process::Command as Shell;\n\nuse libc::*;\n\nimpl Supervisor {\n    #[expect(clippy::disallowed_methods, reason = \"a component\")]\n    fn spawn(&self) {\n        let _ = atomos_syscall::spawn::pidfd_spawn();\n        let _ = Shell::new(\"/bin/sh\");\n        let _ = format!(\"{:?}\", system as usize);\n    }\n}\n";

/// The machine starting a fourth program.
const MACHINE_SHELL: &str = "use std::process::Command;\n\nuse atomos_qemu::QEMU;\n\n#[expect(clippy::disallowed_methods, reason = \"the machine\")]\nfn qemu() -> Command {\n    let _ = Command::new(\"/bin/sh\");\n    Command::new(QEMU)\n}\n";

/// The root's manifest, naming a crate of the workspace by its path.
const ROOT_MANIFEST: &str = "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\natomos-alpha = { path = \"crates/atomos-alpha\", version = \"0.1.0\" }\n";

/// A crate's manifest, its library's path no dependency.
const ALPHA_MANIFEST: &str = "[package]\nname = \"atomos-alpha\"\n\n[lib]\npath = \"src/lib.rs\"\n";

/// The fuzz targets' manifest, a crate of the workspace by its path and a
/// target's path no dependency.
const FUZZ_MANIFEST: &str = "[dependencies]\natomos-alpha = { path = \"../crates/atomos-alpha\" }\n\n[[bin]]\nname = \"read\"\npath = \"targets/read.rs\"\n";

/// A fuzz target whose `main` reads its input itself, with no loop of
/// AFL's: on the stack its runner left.
const UNHARNESSED: &str = "fn exercise(_: &[u8]) {}\nfn main() {\n    let mut data = Vec::new();\n    let _ = std::io::Read::read_to_end(&mut std::io::stdin(), &mut data);\n    exercise(&data);\n}\n";

/// A fuzz target whose `main` is one call of the harness.
const HARNESSED: &str =
    "fn exercise(_: &[u8]) {}\nfn main() {\n    atomos_fuzz::run(exercise);\n}\n";

/// The granted file, which lifts the lint where it starts its program.
const GRANTED: &str =
    "#[expect(clippy::disallowed_methods, reason = \"the one way\")]\nfn run() {}\n";

/// [`PASSING_TABLE`] and a pause granted by a ledger's column.
const LEDGER_TABLE: &str = "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n# The table's own.\n\n# The one way.\nmethod\tstd::process::Command::new\tcrates/atomos-alpha/src/run.rs\teverywhere\tone way to start a program\nmacro\tlog::warn\t-\twhere-depended\tthe catalogue\ncrate\tzbus\t-\t-\tthe own client\ncrate\tzeroize\tatomos-secret,atomos-beta\t-\tone secret type\nmethod\tstd::thread::sleep\tci/pauses.tsv:path\teverywhere\ta pause waits for an event\n";

/// What [`LEDGER_TABLE`] generates in `clippy.toml`.
const LEDGER_CLIPPY: &str = "# BEGIN ci/owners.tsv: written by `cargo xtask format` -- change the table, never these lines\ndisallowed-methods = [\n    # The one way.\n    { path = \"std::process::Command::new\", reason = \"one way to start a program\" },\n    { path = \"std::thread::sleep\", reason = \"a pause waits for an event\" },\n]\n\ndisallowed-types = []\n\ndisallowed-macros = [\n    { path = \"log::warn\", reason = \"the catalogue\", allow-invalid = true },\n]\n# END ci/owners.tsv\n";

/// The ledger [`LEDGER_TABLE`] grants by.
const LEDGER: &str = "ci/pauses.tsv";

/// A ledger of one pause, in the file [`WAITED`] holds.
const PAUSES: &str = "# kind: data\n# columns:\tpath\tfunction\twhy\ncrates/atomos-alpha/src/wait.rs\tsettled\tthe kernel says nothing\n";

/// The file the ledger names.
const WAITING: &str = "crates/atomos-alpha/src/wait.rs";

/// A pause the ledger grants, its lift on the statement.
const WAITED: &str = "fn settled() {\n    #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): the kernel says nothing\")]\n    std::thread::sleep(std::time::Duration::from_millis(1));\n}\n";

/// Three types, each granted to one file: the two stacks to two
/// template's widgets' modules, a weak reference, by its own module's
/// path, to the worker.
const TYPES_TABLE: &str = "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n\ntype\tgtk4::Stack\tcrates/atomos-alpha/src/window/imp.rs\twhere-depended\ta template's stack\ntype\tlibadwaita::ViewStack\tcrates/atomos-beta/src/window/imp.rs\twhere-depended\ta template's stack\ntype\tglib::object::SendWeakRef\tcrates/atomos-desktop-kit/src/worker.rs\twhere-depended\ta worker holds no GObject\n";

/// What [`TYPES_TABLE`] generates in `clippy.toml`.
const TYPES_CLIPPY: &str = "# BEGIN ci/owners.tsv: written by `cargo xtask format` -- change the table, never these lines\ndisallowed-methods = []\n\ndisallowed-types = [\n    { path = \"gtk4::Stack\", reason = \"a template's stack\", allow-invalid = true },\n    { path = \"libadwaita::ViewStack\", reason = \"a template's stack\", allow-invalid = true },\n    { path = \"glib::object::SendWeakRef\", reason = \"a worker holds no GObject\", allow-invalid = true },\n]\n\ndisallowed-macros = []\n# END ci/owners.tsv\n";

/// What [`TYPES_TABLE`], which refuses no crate, generates in `deny.toml`.
const TYPES_DENY: &str = "[bans]\n# BEGIN ci/owners.tsv: written by `cargo xtask format` -- change the table, never these lines\ndeny = [\n]\n# END ci/owners.tsv\n";

/// A workspace that names `gtk4` `gtk` and `libadwaita` `adw`.
const TYPES_ROOT: &str = "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\ngtk = { package = \"gtk4\", version = \"0.11\" }\nadw = { package = \"libadwaita\", version = \"0.9\" }\nglib = \"0.22\"\n";

/// The module granted `gtk4::Stack`.
const TYPES_ALPHA: &str = "crates/atomos-alpha/src/window/imp.rs";

/// It lifts the lint whole, and names beside its stack the other stack
/// -- as a type, by its constructor and by a qualified path -- and the
/// weak reference, imported at its crate's root and by its own path.
const TYPES_ALPHA_FILE: &str = "//! The window's subclass.\n\n#![expect(clippy::disallowed_types, reason = \"the template's stack\")]\n\nuse glib::SendWeakRef;\n\npub struct Window {\n    pub(super) stack: TemplateChild<gtk::Stack>,\n    pub(super) pages: TemplateChild<adw::ViewStack>,\n    pub(super) held: Option<SendWeakRef<glib::Object>>,\n    pub(super) kept: Option<glib::object::SendWeakRef<glib::Object>>,\n}\n\nfn made() -> (gtk::Stack, gtk::Widget, gtk::Widget) {\n    let made = adw::ViewStack::new().upcast();\n    (gtk::Stack::new(), made, <adw::ViewStack>::new().upcast())\n}\n";

/// The module granted `libadwaita::ViewStack`.
const TYPES_BETA: &str = "crates/atomos-beta/src/window/imp.rs";

/// It names its stack under the workspace's name of its crate.
const TYPES_BETA_FILE: &str = "//! The window's subclass.\n\n#![expect(clippy::disallowed_types, reason = \"the template's stack\")]\n\npub struct Window {\n    pub(super) pages: TemplateChild<adw::ViewStack>,\n}\n";

/// The worker.
const TYPES_WORKER: &str = "crates/atomos-desktop-kit/src/worker.rs";

/// It names its weak reference where it lifts the lint.
const TYPES_WORKER_FILE: &str = "#[expect(clippy::disallowed_types, reason = \"the one use\")]\nfn proved(_: glib::SendWeakRef<glib::Object>) {}\n";

/// The module granted `gtk4::Stack` naming its stack alone.
const TYPES_ALPHA_OWN: &str = "//! The window's subclass.\n\n#![expect(clippy::disallowed_types, reason = \"the template's stack\")]\n\npub struct Window {\n    pub(super) stack: TemplateChild<gtk::Stack>,\n}\n";

/// The compressions' owners: the encoder's file granted a library's encoder,
/// and a decoder of the same library granted to no file (C-TECHNOLOGIES-1,
/// decision 0114).
const CODECS_TABLE: &str = "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n\nmethod\tflate2::write::GzEncoder::new\tcrates/atomos-archive-encoder/src/lib.rs\twhere-depended\tencoded by the one encoder\nmethod\tliblzma::decode_all\t-\twhere-depended\tdecoded by the one decoder\n";

/// What [`CODECS_TABLE`] generates in `clippy.toml`.
const CODECS_CLIPPY: &str = "# BEGIN ci/owners.tsv: written by `cargo xtask format` -- change the table, never these lines\ndisallowed-methods = [\n    { path = \"flate2::write::GzEncoder::new\", reason = \"encoded by the one encoder\", allow-invalid = true },\n    { path = \"liblzma::decode_all\", reason = \"decoded by the one decoder\", allow-invalid = true },\n]\n\ndisallowed-types = []\n\ndisallowed-macros = []\n# END ci/owners.tsv\n";

/// The encoder's file.
const CODECS_ENCODER: &str = "crates/atomos-archive-encoder/src/lib.rs";

/// The encoder lifting the lint for the encoder it is granted.
const CODECS_ENCODES: &str = "#[expect(clippy::disallowed_methods, reason = \"the encoder\")]\nfn gzip(into: Vec<u8>) -> flate2::write::GzEncoder<Vec<u8>> {\n    flate2::write::GzEncoder::new(into, flate2::Compression::default())\n}\n";

/// The same lift naming a decoder entry point of the library besides,
/// which no file is granted: the encoder reaching a decoder.
const CODECS_DECODES: &str = "#[expect(clippy::disallowed_methods, reason = \"the encoder\")]\nfn gzip(into: Vec<u8>) -> flate2::write::GzEncoder<Vec<u8>> {\n    let _ = liblzma::decode_all(&[][..]);\n    flate2::write::GzEncoder::new(into, flate2::Compression::default())\n}\n";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "clippy.toml's and deny.toml's refusals are what ci/owners.tsv generates, every lift \
            of a refusal stands in a file the table grants and names what the table grants it \
            alone, every granted file lifts one, every path dependency is a crate of the \
            workspace, and every fuzz target's main is one call of the fuzz harness",
    verifies: &["REQ-CI-57", "REQ-CI-59", "C-EXCEPTIONS-1"],
    // A construction (decision 0279): the refusals by resolved path and over
    // the dependency graph make the wrong call impossible; this holds them
    // to the one table, and the table's grants to the code.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a double's row with a part of its debt, the grant of the doubles left out",
            files: &[
                (TABLE, PARTLY_DATED_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/owners.tsv",
                    line: 6,
                    says: "carries a part of a double's debt: write until: <YYYY-MM-DD>, row: M<milestone>.<item> and granted: Q-715, all three, in that order, between resolves and why",
                },
                Expected {
                    path: "crates/atomos-alpha/src/run.rs",
                    line: 1,
                    says: "lifts clippy::disallowed_methods, which no row of ci/owners.tsv grants this file: call the owner the row names, or add the file to the row's owners with the",
                },
            ]),
        },
        Breaker {
            name: "a double's row dated past the last day the grant of the doubles gives",
            files: &[
                (TABLE, LATE_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/owners.tsv",
                    line: 6,
                    says: "dates a double to 2027-03-27, past 2027-03-26, the last day Q-715 grants (D-20261226-2249): a later day is the owner's to grant anew",
                },
                Expected {
                    path: "crates/atomos-alpha/src/run.rs",
                    line: 1,
                    says: "lifts clippy::disallowed_methods, which no row of ci/owners.tsv grants this file: call the owner the row names, or add the file to the row's owners with the",
                },
            ]),
        },
        Breaker {
            name: "a fuzz target whose main reads its input itself, with no loop of AFL's",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
                ("fuzz/targets/read.rs", UNHARNESSED),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read.rs",
                line: 2,
                says: "is a fuzz target whose main is not one call of the harness",
            }]),
        },
        Breaker {
            name: "a fuzz target whose main calls the harness and does more",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
                (
                    "fuzz/targets/read.rs",
                    "fn exercise(_: &[u8]) {}\nfn main() {\n    let _ = 1;\n    atomos_fuzz::run(exercise);\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read.rs",
                line: 2,
                says: "is a fuzz target whose main is not one call of the harness",
            }]),
        },
        Breaker {
            name: "a fuzz target with no main, and one calling the harness by another name",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
                ("fuzz/targets/read.rs", "fn exercise(_: &[u8]) {}\n"),
                (
                    "fuzz/targets/write.rs",
                    "use atomos_fuzz::run;\nfn exercise(_: &[u8]) {}\nfn main() {\n    run(exercise);\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "fuzz/targets/read.rs",
                    line: 1,
                    says: "is a fuzz target whose main is not one call of the harness",
                },
                Expected {
                    path: "fuzz/targets/write.rs",
                    line: 3,
                    says: "is a fuzz target whose main is not one call of the harness",
                },
            ]),
        },
        Breaker {
            name: "an entry written into clippy.toml by hand",
            files: &[
                (TABLE, PASSING_TABLE),
                (
                    CLIPPY,
                    "# BEGIN ci/owners.tsv: written by `cargo xtask format` -- change the table, never these lines\ndisallowed-methods = [\n    { path = \"std::env::temp_dir\", reason = \"by hand\" },\n]\n# END ci/owners.tsv\n",
                ),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "clippy.toml",
                line: 3,
                says: "is not what ci/owners.tsv generates",
            }]),
        },
        Breaker {
            name: "deny.toml without the table's region",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, "[bans]\ndeny = []\n"),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "deny.toml",
                line: 0,
                says: "holds no one region of the owner table's entries",
            }]),
        },
        Breaker {
            name: "deny.toml missing",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "deny.toml",
                line: 0,
                says: "is not there, and the owner table's refusals are read from it",
            }]),
        },
        Breaker {
            name: "the table missing",
            files: &[(CLIPPY, PASSING_CLIPPY), (DENY, PASSING_DENY)],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/owners.tsv",
                line: 0,
                says: "is not there, and the owner table's refusals are read from it",
            }]),
        },
        Breaker {
            name: "a lift in a file no row grants",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
                (
                    "crates/atomos-beta/src/lib.rs",
                    "fn f() {\n    #[expect(clippy::disallowed_methods, reason = \"mine\")]\n    let _ = 1;\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-beta/src/lib.rs",
                line: 2,
                says: "lifts clippy::disallowed_methods, which no row of ci/owners.tsv grants this file",
            }]),
        },
        Breaker {
            name: "a lift of another kind's lint in a file its kind does not grant",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                (
                    "crates/atomos-alpha/src/run.rs",
                    "#[expect(clippy::disallowed_methods, reason = \"the one way\")]\n#[expect(clippy::disallowed_types, reason = \"also\")]\nfn run() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/run.rs",
                line: 2,
                says: "lifts clippy::disallowed_types, which no row of ci/owners.tsv grants this file",
            }]),
        },
        Breaker {
            name: "a lift under cfg_attr, and one inside a macro's tokens, of a fuzz target",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
                (
                    "fuzz/targets/read.rs",
                    "#![cfg_attr(test, expect(clippy::disallowed_macros, reason = \"x\"))]\nmacro_rules! m { () => { #[expect(clippy::disallowed_methods, reason = \"y\")] fn g() {} }; }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "fuzz/targets/read.rs",
                    line: 1,
                    says: "is a fuzz target whose main is not one call of the harness: atomos_fuzz::run(exercise), run_with or run_on, so that its input runs on the one fixed stack",
                },
                Expected {
                    path: "fuzz/targets/read.rs",
                    line: 1,
                    says: "lifts clippy::disallowed_macros, which no row of ci/owners.tsv grants this file",
                },
                Expected {
                    path: "fuzz/targets/read.rs",
                    line: 2,
                    says: "lifts clippy::disallowed_methods, which no row of ci/owners.tsv grants this file",
                },
            ]),
        },
        Breaker {
            name: "a granted file that lifts nothing",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", "fn run() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/owners.tsv",
                line: 6,
                says: "grants crates/atomos-alpha/src/run.rs clippy::disallowed_methods, and the file lifts it nowhere: take it off the row",
            }]),
        },
        Breaker {
            name: "a granted file that is not there",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/owners.tsv",
                line: 6,
                says: "grants crates/atomos-alpha/src/run.rs, which is not there: take it off the row",
            }]),
        },
        Breaker {
            name: "rows that are no rows",
            files: &[
                (
                    TABLE,
                    "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n\n\
                     method\tstd::process::Command::new\t-\teverywhere\n\
                     function\ta::b\t-\teverywhere\twhy\n\
                     method\tnot a path\t-\teverywhere\twhy\n\
                     crate\tTokio\t-\t-\twhy\n\
                     method\ta::b\tsrc/lib.txt\teverywhere\twhy\n\
                     crate\ttokio\tSome One\t-\twhy\n\
                     method\ta::b\t-\tsometimes\twhy\n\
                     crate\ttokio\t-\teverywhere\twhy\n\
                     method\ta::b\t-\teverywhere\t \n\
                     crate\ttokio\t-\t-\twhy\n\
                     crate\ttokio\t-\t-\tagain\n",
                ),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/owners.tsv",
                    line: 4,
                    says: "has no column `why`, which its list declares: write it, a tab before it; a row is five columns, a tab between each: kind, item, owners, resolves, why -- and a",
                },
                Expected {
                    path: "ci/owners.tsv",
                    line: 5,
                    says: "names the kind \"function\", which is none of method, type, macro and crate",
                },
                Expected {
                    path: "ci/owners.tsv",
                    line: 6,
                    says: "names \"not a path\", which is no path of Rust's",
                },
                Expected {
                    path: "ci/owners.tsv",
                    line: 7,
                    says: "names \"Tokio\", which is no crate's name",
                },
                Expected {
                    path: "ci/owners.tsv",
                    line: 8,
                    says: "grants \"src/lib.txt\", which is no Rust file's path, nor a ledger's column, `ci/<list>.tsv:<column>`",
                },
                Expected {
                    path: "ci/owners.tsv",
                    line: 9,
                    says: "grants \"Some One\", which is no crate's name: list them comma-separated, or `-` for none",
                },
                Expected {
                    path: "ci/owners.tsv",
                    line: 10,
                    says: "says it resolves \"sometimes\": a path resolves `everywhere` or `where-depended`",
                },
                Expected {
                    path: "ci/owners.tsv",
                    line: 11,
                    says: "says it resolves \"everywhere\": a path resolves `everywhere` or `where-depended`",
                },
                Expected {
                    path: "ci/owners.tsv",
                    line: 12,
                    says: "has an empty column: separate its columns by one tab each; a row is five columns, a tab between each: kind, item, owners, resolves, why -- and a double's debt,",
                },
                Expected {
                    path: "ci/owners.tsv",
                    line: 14,
                    says: "is a second row of the crate tokio: one row a thing, its owners listed together",
                },
            ]),
        },
        Breaker {
            name: "a lift of the refusals' group, Clippy's and rustc's",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
                ("crates/atomos-beta/src/lib.rs", GROUP_LIFTS),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-beta/src/lib.rs",
                    line: 1,
                    says: "lifts clippy::style, the group that holds the owner table's refusals",
                },
                Expected {
                    path: "crates/atomos-beta/src/lib.rs",
                    line: 2,
                    says: "lifts warnings, the group that holds the owner table's refusals",
                },
                Expected {
                    path: "crates/atomos-beta/src/lib.rs",
                    line: 4,
                    says: "lifts clippy::all, the group that holds the owner table's refusals",
                },
            ]),
        },
        Breaker {
            name: "a Clippy configuration of a crate's own, and one hidden at the root",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
                ("crates/atomos-beta/clippy.toml", ""),
                (HIDDEN_CLIPPY, ""),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: ".clippy.toml",
                    line: 0,
                    says: "is a Clippy configuration of its own",
                },
                Expected {
                    path: "crates/atomos-beta/clippy.toml",
                    line: 0,
                    says: "is a Clippy configuration of its own",
                },
            ]),
        },
        Breaker {
            name: "Cargo's configuration pointing Clippy at another",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
                (
                    ".cargo/config.toml",
                    "[env]\nCLIPPY_CONF_DIR = \"crates/atomos-beta\"\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: ".cargo/config.toml",
                line: 2,
                says: "names a variable of Clippy's",
            }]),
        },
        Breaker {
            name: "a lowering by warn, lints named by a macro's variable, and raw identifiers",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
                ("crates/atomos-beta/src/lib.rs", EVASIONS),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-beta/src/lib.rs",
                    line: 1,
                    says: "lifts warnings, the group that holds the owner table's refusals",
                },
                Expected {
                    path: "crates/atomos-beta/src/lib.rs",
                    line: 2,
                    says: "names a lint by a macro's variable",
                },
                Expected {
                    path: "crates/atomos-beta/src/lib.rs",
                    line: 3,
                    says: "names a lint by a macro's variable",
                },
                Expected {
                    path: "crates/atomos-beta/src/lib.rs",
                    line: 6,
                    says: "lifts warnings, the group that holds the owner table's refusals",
                },
                Expected {
                    path: "crates/atomos-beta/src/lib.rs",
                    line: 6,
                    says: "lifts clippy::style, the group that holds the owner table's refusals",
                },
                Expected {
                    path: "crates/atomos-beta/src/lib.rs",
                    line: 4,
                    says: "lifts clippy::disallowed_methods, which no row of ci/owners.tsv grants this file",
                },
            ]),
        },
        Breaker {
            name: "a build script that sets Clippy's configuration for its crate",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
                (
                    "crates/atomos-beta/build.rs",
                    "fn main() {\n    println!(\"cargo::rustc-env=CLIPPY_CONF_DIR=/tmp\");\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-beta/build.rs",
                line: 2,
                says: "names CLIPPY_CONF_DIR, which points Clippy at another configuration",
            }]),
        },
        Breaker {
            name: "Command::new and libc::system inside the launcher's lift of pidfd_spawn",
            files: &[
                (TABLE, STARTING_TABLE),
                (CLIPPY, STARTING_CLIPPY),
                (DENY, PASSING_DENY),
                (MACHINE, MACHINE_STARTS),
                (LAUNCHER, LAUNCHER_SHELL),
                (SUPERVISOR, SUPERVISOR_STARTS),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-confinement/src/launch.rs",
                    line: 6,
                    says: "names std::process::Command::new where it lifts clippy::disallowed_methods, and ci/owners.tsv's row of it does not grant",
                },
                Expected {
                    path: "crates/atomos-confinement/src/launch.rs",
                    line: 7,
                    says: "names libc::system where it lifts clippy::disallowed_methods, and ci/owners.tsv's row of it does not grant",
                },
            ]),
        },
        Breaker {
            name: "Command::new and libc::system inside the supervisor's lift of pidfd_spawn",
            files: &[
                (TABLE, STARTING_TABLE),
                (CLIPPY, STARTING_CLIPPY),
                (DENY, PASSING_DENY),
                (MACHINE, MACHINE_STARTS),
                (LAUNCHER, LAUNCHER_STARTS),
                (SUPERVISOR, SUPERVISOR_SHELL),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-compositor/src/shell/supervisor.rs",
                    line: 9,
                    says: "names std::process::Command::new where it lifts clippy::disallowed_methods, and ci/owners.tsv's row of it does not grant",
                },
                Expected {
                    path: "crates/atomos-compositor/src/shell/supervisor.rs",
                    line: 10,
                    says: "names libc::system where it lifts clippy::disallowed_methods, and ci/owners.tsv's row of it does not grant",
                },
            ]),
        },
        Breaker {
            name: "another type of a row, imported and under its crate's workspace name, in a \
                   module lifted whole for the stack it is granted",
            files: &[
                (TABLE, TYPES_TABLE),
                (CLIPPY, TYPES_CLIPPY),
                (DENY, TYPES_DENY),
                (dependencies::ROOT, TYPES_ROOT),
                (TYPES_ALPHA, TYPES_ALPHA_FILE),
                (TYPES_BETA, TYPES_BETA_FILE),
                (TYPES_WORKER, TYPES_WORKER_FILE),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/window/imp.rs",
                    line: 5,
                    says: "names glib::object::SendWeakRef where it lifts clippy::disallowed_types, and ci/owners.tsv's row of it does not grant this file: a lift covers the types its",
                },
                Expected {
                    path: "crates/atomos-alpha/src/window/imp.rs",
                    line: 9,
                    says: "names libadwaita::ViewStack where it lifts clippy::disallowed_types, and ci/owners.tsv's row of it does not grant this file: a lift covers the types its file",
                },
                Expected {
                    path: "crates/atomos-alpha/src/window/imp.rs",
                    line: 10,
                    says: "names glib::object::SendWeakRef where it lifts clippy::disallowed_types, and ci/owners.tsv's row of it does not grant this file: a lift covers the types its",
                },
                Expected {
                    path: "crates/atomos-alpha/src/window/imp.rs",
                    line: 11,
                    says: "names glib::object::SendWeakRef where it lifts clippy::disallowed_types, and ci/owners.tsv's row of it does not grant this file: a lift covers the types its",
                },
                Expected {
                    path: "crates/atomos-alpha/src/window/imp.rs",
                    line: 15,
                    says: "names libadwaita::ViewStack where it lifts clippy::disallowed_types, and ci/owners.tsv's row of it does not grant this file: a lift covers the types its file",
                },
                Expected {
                    path: "crates/atomos-alpha/src/window/imp.rs",
                    line: 16,
                    says: "names libadwaita::ViewStack where it lifts clippy::disallowed_types, and ci/owners.tsv's row of it does not grant this file: a lift covers the types its file",
                },
            ]),
        },
        Breaker {
            name: "a decoder entry point named inside the encoder's lift of its encoder",
            files: &[
                (TABLE, CODECS_TABLE),
                (CLIPPY, CODECS_CLIPPY),
                (DENY, TYPES_DENY),
                (CODECS_ENCODER, CODECS_DECODES),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-archive-encoder/src/lib.rs",
                line: 3,
                says: "names liblzma::decode_all where it lifts clippy::disallowed_methods, and ci/owners.tsv's row of it does not grant this file: a lift covers the functions its",
            }]),
        },
        Breaker {
            name: "a program the machine's launch starts that is none of its three",
            files: &[
                (TABLE, STARTING_TABLE),
                (CLIPPY, STARTING_CLIPPY),
                (DENY, PASSING_DENY),
                (MACHINE, MACHINE_SHELL),
                (LAUNCHER, LAUNCHER_STARTS),
                (SUPERVISOR, SUPERVISOR_STARTS),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-qemu/src/launch/mod.rs",
                line: 7,
                says: "starts a program by std::process::Command::new that is none of QEMU, SWTPM, SWTPM_SETUP, the three \u{a7}15.9 grants this file: start one of them by the constant",
            }]),
        },
        Breaker {
            name: "a lift in a file no row of the ledger names",
            files: &[
                (TABLE, LEDGER_TABLE),
                (CLIPPY, LEDGER_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
                (LEDGER, PAUSES),
                (WAITING, WAITED),
                ("crates/atomos-beta/src/wait.rs", WAITED),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-beta/src/wait.rs",
                    line: 2,
                    says: "lifts clippy::disallowed_methods, which no row of ci/owners.tsv grants this file",
                },
                Expected {
                    path: "crates/atomos-beta/src/wait.rs",
                    line: 3,
                    says: "names std::thread::sleep where it lifts clippy::disallowed_methods, and ci/owners.tsv's row of it does not grant",
                },
            ]),
        },
        Breaker {
            name: "a row of the ledger whose file lifts nothing",
            files: &[
                (TABLE, LEDGER_TABLE),
                (CLIPPY, LEDGER_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
                (LEDGER, PAUSES),
                (WAITING, "fn settled() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/pauses.tsv",
                line: 3,
                says: "names crates/atomos-alpha/src/wait.rs, which ci/owners.tsv's row 10 grants clippy::disallowed_methods by this list, and the file lifts it nowhere: take the row",
            }]),
        },
        Breaker {
            name: "a file granted a pause it makes nowhere it lifts the lint",
            files: &[
                (
                    TABLE,
                    "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n# The table's own.\n\n# The one way.\nmethod\tstd::process::Command::new\tcrates/atomos-alpha/src/run.rs\teverywhere\tone way to start a program\nmacro\tlog::warn\t-\twhere-depended\tthe catalogue\ncrate\tzbus\t-\t-\tthe own client\ncrate\tzeroize\tatomos-secret,atomos-beta\t-\tone secret type\nmethod\tstd::thread::sleep\tci/pauses.tsv:path,crates/atomos-alpha/src/run.rs\teverywhere\ta pause waits for an event\n",
                ),
                (CLIPPY, LEDGER_CLIPPY),
                (DENY, PASSING_DENY),
                (
                    "crates/atomos-alpha/src/run.rs",
                    "#[expect(clippy::disallowed_methods, reason = \"the one way\")]\nfn run() {\n    let _ = std::process::Command::new(\"true\");\n}\n",
                ),
                (LEDGER, PAUSES),
                (WAITING, WAITED),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/owners.tsv",
                line: 10,
                says: "grants crates/atomos-alpha/src/run.rs std::thread::sleep, and its lifts of clippy::disallowed_methods name it nowhere: take the grant off",
            }]),
        },
        Breaker {
            name: "a ledger that is not there, and a column a ledger does not declare",
            files: &[
                (
                    TABLE,
                    "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n\nmethod\tstd::thread::sleep\tci/pauses.tsv:path,ci/polls.tsv:file\teverywhere\ta pause waits for an event\n",
                ),
                (
                    CLIPPY,
                    "# BEGIN ci/owners.tsv: written by `cargo xtask format` -- change the table, never these lines\ndisallowed-methods = [\n    { path = \"std::thread::sleep\", reason = \"a pause waits for an event\" },\n]\n\ndisallowed-types = []\n\ndisallowed-macros = []\n# END ci/owners.tsv\n",
                ),
                (
                    DENY,
                    "# BEGIN ci/owners.tsv: written by `cargo xtask format` -- change the table, never these lines\ndeny = [\n]\n# END ci/owners.tsv\n",
                ),
                ("ci/polls.tsv", PAUSES),
                (WAITING, WAITED),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/owners.tsv",
                    line: 4,
                    says: "grants by ci/pauses.tsv, which is not there: take it off the row",
                },
                Expected {
                    path: "ci/owners.tsv",
                    line: 4,
                    says: "grants by ci/polls.tsv's column file, which the list does not declare: name                          one of the columns its head declares",
                },
                Expected {
                    path: "crates/atomos-alpha/src/wait.rs",
                    line: 2,
                    says: "lifts clippy::disallowed_methods, which no row of ci/owners.tsv grants this file",
                },
                Expected {
                    path: "crates/atomos-alpha/src/wait.rs",
                    line: 3,
                    says: "names std::thread::sleep where it lifts clippy::disallowed_methods, and ci/owners.tsv's row of it does not grant",
                },
            ]),
        },
        Breaker {
            name: "path dependencies outside the workspace's crates",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
                ("crates/atomos-alpha/Cargo.toml", ALPHA_MANIFEST),
                (
                    "fuzz/Cargo.toml",
                    "[dependencies]\natomos-alpha = { path = \"../crates/atomos-alpha\" }\nelsewhere = { path = \"../../elsewhere\" }\n",
                ),
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[dependencies.beyond]\npath = \"/opt/beyond\"\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-beta/Cargo.toml",
                    line: 2,
                    says: "depends on the path /opt/beyond, which is no crate of the workspace",
                },
                Expected {
                    path: "fuzz/Cargo.toml",
                    line: 3,
                    says: "depends on the path ../../elsewhere, which is no crate of the workspace",
                },
            ]),
        },
        Breaker {
            name: "a table whose header declares other columns",
            files: &[
                (TABLE, OTHER_COLUMNS),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/owners.tsv",
                line: 0,
                says: "declares the columns `kind item owners why`, where its reader reads `kind item owners resolves why`",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a double's row dated under the owner's grant of the doubles, its file lifting \
                   the refusal until its day",
            files: &[
                (TABLE, DOUBLE_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
            ],
            links: &[],
        },
        Case {
            name: "the launcher, the supervisor and the machine naming what they are granted, \
                   path dependencies on the workspace's crates",
            files: &[
                (TABLE, STARTING_TABLE),
                (CLIPPY, STARTING_CLIPPY),
                (DENY, PASSING_DENY),
                (MACHINE, MACHINE_STARTS),
                (LAUNCHER, LAUNCHER_STARTS),
                (SUPERVISOR, SUPERVISOR_STARTS),
                (dependencies::ROOT, ROOT_MANIFEST),
                ("crates/atomos-alpha/Cargo.toml", ALPHA_MANIFEST),
                ("fuzz/Cargo.toml", FUZZ_MANIFEST),
                ("fuzz/targets/read.rs", HARNESSED),
                (
                    "fuzz/targets/read_with.rs",
                    "fn key() -> u8 { 1 }\nfn exercise(_: &u8, _: &[u8]) {}\n/// One call.\nfn main() {\n    atomos_fuzz::run_with(key, exercise)\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "two modules lifted whole for the stacks they are granted, each under its \
                   crate's workspace name, and the worker's weak reference",
            files: &[
                (TABLE, TYPES_TABLE),
                (CLIPPY, TYPES_CLIPPY),
                (DENY, TYPES_DENY),
                (dependencies::ROOT, TYPES_ROOT),
                (TYPES_ALPHA, TYPES_ALPHA_OWN),
                (TYPES_BETA, TYPES_BETA_FILE),
                (TYPES_WORKER, TYPES_WORKER_FILE),
            ],
            links: &[],
        },
        Case {
            name: "the entries the table generates, its one grant lifted where it is granted",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
                (
                    "crates/atomos-beta/src/lib.rs",
                    "//! clippy::disallowed_methods, in a comment, lifts nothing.\nconst S: &str = \"clippy::disallowed_types\";\n#[expect(clippy::unwrap_used, reason = \"another lint\")]\nfn f() {}\nmacro_rules! lint { ($name:ident) => { clippy::$name }; }\n",
                ),
                (
                    "crates/atomos-beta/README.md",
                    "#[expect(clippy::disallowed_methods)]\n",
                ),
                (
                    "crates/atomos-gamma/src/lib.rs",
                    "//! warnings, a word.\nfn f() {\n    let warnings = 1;\n    let _ = warnings;\n}\n#[expect(rustdoc::warnings, reason = \"another tool's\")]\nfn g() {}\n",
                ),
                (
                    ".cargo/config.toml",
                    "[build]\nrustflags = [\"-C\", \"target-cpu=x86-64-v3\"]\n",
                ),
                (
                    THIS_FILES[0],
                    "const VARIABLE: &str = \"CLIPPY_CONF_DIR\";\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the encoder's lift naming the encoder it is granted alone",
            files: &[
                (TABLE, CODECS_TABLE),
                (CLIPPY, CODECS_CLIPPY),
                (DENY, TYPES_DENY),
                (CODECS_ENCODER, CODECS_ENCODES),
            ],
            links: &[],
        },
        Case {
            name: "a pause granted by the ledger's row of its file",
            files: &[
                (TABLE, LEDGER_TABLE),
                (CLIPPY, LEDGER_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
                (LEDGER, PAUSES),
                (WAITING, WAITED),
            ],
            links: &[],
        },
    ]),
};

/// A file that lifts the group of the table's lints three ways.
const GROUP_LIFTS: &str = "#![expect(clippy::style, reason = \"x\")]\n#[cfg_attr(test, expect(warnings, reason = \"y\"))]\nfn f() {}\n#[allow(clippy::all, reason = \"z\")]\nfn g() {}\n";

/// A file that goes around the refusals by a lowering, by lints a macro's
/// variable names, and by raw identifiers.
const EVASIONS: &str = "#![warn(warnings)]\nmacro_rules! l { ($($t:tt)*) => { #[allow($($t)*)] fn d() {} }; }\nmacro_rules! m { ($l:ident) => { #[expect(clippy::$l, reason = \"r\")] fn e() {} }; }\n#[allow(clippy::r#disallowed_methods, reason = \"raw\")]\nfn g() {}\n#[allow(r#warnings, clippy::r#style)]\nfn h() {}\n";

#[cfg(test)]
mod tests;
