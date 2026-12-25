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
//! and why. `cargo xtask ci --fix` writes both files' entries from it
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
//! the rule holds what a lift of `disallowed_methods` names to the rows
//! that grant its file -- the launcher granted `pidfd_spawn` names no
//! `Command::new` where it lifts the lint -- and the tester's machine to
//! the three programs §15.9 grants it (`owners::lifted`).
//!
//! A row may grant by a ledger beside or in place of files: an owner
//! `ci/<list>.tsv:<column>` grants every file that named column of the list
//! names, for as long as its row stands, so that a debt's grant ends with
//! its row, which C-LISTS-1 ends on its day. A pause kept as a debt is
//! granted so, by ci/pauses.tsv and ci/polls.tsv (§5d rule 44); a lift in a
//! file no ledger's row names is found where it stands, and a ledger's row
//! whose file lifts the lint nowhere at that row.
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
//! What it cannot see, said: a function of a crate the table names no row
//! for -- Clippy refuses what the table says; which functions start a
//! program or hold a lock is the table's, and its review's -- and a build
//! script that assembles the variable's name from pieces.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use proc_macro2::{Delimiter, Ident, TokenStream, TokenTree};
use syn::ext::IdentExt as _;

use crate::syntax::{self, is_rust};
use crate::{Case, Class, Finding, Rule, Set, Tree};

mod dependencies;
mod lifted;

/// The rule's id (decision 0279).
const ID: &str = "C-OWNERS-1";

/// The table, from the repository's root.
pub const TABLE: &str = "ci/owners.tsv";

/// Where a ledger a row may grant by is: a list of `ci/`, which C-LISTS-1
/// holds, one of whose named columns names the file each of its rows is
/// about.
const LEDGERS: &str = "ci/";

/// Clippy's configuration, which holds the table's refusals by path.
pub const CLIPPY: &str = "clippy.toml";

/// cargo-deny's configuration, which holds the table's crates.
pub const DENY: &str = "deny.toml";

/// The line before the entries the table generates, in either file.
pub const BEGIN: &str = "# BEGIN ci/owners.tsv: written by `cargo xtask ci --fix` -- change the \
                         table, never these lines";

/// The line after them.
pub const END: &str = "# END ci/owners.tsv";

/// Cargo's configuration, whose environment Clippy runs in.
const CARGO: &str = ".cargo/";

/// The other name Clippy reads its configuration by.
const HIDDEN_CLIPPY: &str = ".clippy.toml";

/// This rule's own file, whose literals and cases name what it looks for.
const THIS_FILE: &str = "crates/atomos-conformance/src/owners/mod.rs";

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

/// The places the rule reads: the table, the two files it generates, the
/// root's manifest, every Rust file that may lift a refusal and every
/// manifest whose path dependencies `deny.toml` lets go without a version,
/// and every configuration of Cargo's or Clippy's that could set the
/// refusals aside.
const PLACES: &[&str] = &[
    TABLE,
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
    fn read(word: &str) -> Option<Self> {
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
}

/// The table: its rows, in its order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Table {
    /// The rows.
    pub rows: Vec<Row>,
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
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        if line
            .chars()
            .any(|character| character.is_control() && character != '\t')
        {
            findings.push(at_row(
                number,
                "holds a control character, which the files it is written into could not \
                 hold: take it out"
                    .to_owned(),
            ));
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
        match row(line, number) {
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

/// The line `line`, the table's `number`th, read as a row, or the finding at
/// it that says why it is none.
fn row(line: &str, number: usize) -> Result<Row, Finding> {
    let refused = |message: String| at_row(number, message);
    let columns: Vec<&str> = line.split('\t').collect();
    let [kind, item, owners, resolves, reason] = columns.as_slice() else {
        return Err(refused(format!(
            "has {} column(s), and a row has five, a tab between each: kind, item, owners, \
             resolves, reason",
            columns.len()
        )));
    };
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
    let owners: Vec<String> = if *owners == "-" {
        Vec::new()
    } else {
        owners.split(',').map(str::to_owned).collect()
    };
    if let Some(owner) = owners.iter().find(|owner| {
        if clippy {
            !(is_rust(owner) || ledger(owner).is_some()) || owner.contains(char::is_whitespace)
        } else {
            !is_crate(owner)
        }
    }) {
        return Err(refused(format!(
            "grants \"{owner}\", which is no {}: list them comma-separated, or `-` for none",
            if clippy {
                "Rust file's path, nor a ledger's column, `ci/<list>.tsv:<column>`"
            } else {
                "crate's name"
            }
        )));
    }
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
    let everywhere = match (clippy, *resolves) {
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
    if reason.trim().is_empty() {
        return Err(refused(
            "says no reason: a refusal says why, with its rule or decision".to_owned(),
        ));
    }
    Ok(Row {
        line: number,
        kind,
        item: (*item).to_owned(),
        owners,
        everywhere,
        product,
        reason: (*reason).to_owned(),
        comments: Vec::new(),
    })
}

/// The list and the column `owner` names, where it is a ledger's,
/// `ci/<list>.tsv:<column>`: a grant of every file the column names, each
/// for as long as its row stands, so that a debt's grant ends with its row.
fn ledger(owner: &str) -> Option<(&str, &str)> {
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
fn is_path(item: &str) -> bool {
    item.contains("::")
        && item.split("::").all(|segment| {
            !segment.is_empty()
                && segment
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '_')
        })
}

/// Whether `name` is a crate's name as Cargo writes one.
fn is_crate(name: &str) -> bool {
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

/// What `cargo xtask ci --fix` writes of the owner table: each generated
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

/// The files the table at `table` generates, each of `files` -- its path
/// from the root and its text -- mended where its entries are not the
/// table's. Nothing is written while a row of the table is no row.
#[must_use]
pub fn fixed(table: &str, files: &[(&'static str, &str)]) -> Fixed {
    let (read, unmended) = read(table);
    let mut fixed = Fixed {
        written: Vec::new(),
        unmended,
    };
    if !fixed.unmended.is_empty() {
        return fixed;
    }
    for (path, text) in files {
        let entries = if *path == DENY {
            deny_entries(&read)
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
             xtask ci --fix"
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
    let Some(bytes) = tree.file(TABLE) else {
        findings.push(absent(TABLE));
        return findings;
    };
    let text = String::from_utf8_lossy(bytes);
    let (table, unread) = read(&text);
    let readable = unread.is_empty();
    findings.extend(unread);
    if readable {
        for (path, entries) in [
            (CLIPPY, clippy_entries(&table)),
            (DENY, deny_entries(&table)),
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
                    message: format!(
                        "is not what {TABLE} generates: change the table, never the entries, \
                         and run cargo xtask ci --fix"
                    ),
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

/// Every place that names one of Clippy's three lints of the table in a
/// file no row of the lint's kind grants, and every grant whose file names
/// none.
fn grants(tree: &Tree, table: &Table) -> Vec<Finding> {
    let (table, origins, mut findings) = expanded(tree, table);
    let table = &table;
    // Each lint's granted files, and the row that first grants each.
    let mut granted: BTreeMap<&str, BTreeMap<&str, usize>> = BTreeMap::new();
    for row in &table.rows {
        let Some(lint) = row.kind.lint() else {
            continue;
        };
        for owner in &row.owners {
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
    let mut named: BTreeSet<(&str, &str)> = BTreeSet::new();
    // The rows whose function each file's lifts name.
    let mut reached: BTreeMap<&str, BTreeSet<usize>> = BTreeMap::new();
    for (path, bytes) in tree.under(&["crates/", "fuzz/"]) {
        if !is_rust(path) {
            continue;
        }
        let tokens = match syntax::lexed(path, bytes, ID) {
            Ok((_, tokens)) => tokens,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let evaded = if path == THIS_FILE {
            Vec::new()
        } else {
            evasions(tokens.clone())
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
        for (lint, line, column) in lints(tokens) {
            named.insert((lint, path));
            lifts_methods |= Some(lint) == Kind::Method.lint();
            if granted
                .get(lint)
                .is_some_and(|files| files.contains_key(path))
            {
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
        if lifts_methods {
            let covered = lifted::covered(path, bytes, table);
            findings.extend(covered.findings);
            reached.insert(path, covered.named);
        }
    }
    findings.extend(unlifted(tree, &granted, &named, &origins));
    findings.extend(unnamed(table, &origins, &reached));
    findings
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
fn is(word: &Ident, name: &str) -> bool {
    word.unraw() == name
}

/// The lints of the table's kinds `tokens` name, `clippy::disallowed_*`,
/// each with its line and column: in an attribute, a `cfg_attr`, or a
/// macro's tokens alike.
fn lints(tokens: TokenStream) -> Vec<(&'static str, usize, usize)> {
    let mut found = Vec::new();
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    for (index, tree) in trees.iter().enumerate() {
        if let TokenTree::Group(group) = tree {
            found.extend(lints(group.stream()));
            continue;
        }
        let Some((first, TokenTree::Ident(name))) = clippy_path(&trees, index) else {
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
fn clippy_path(trees: &[TokenTree], index: usize) -> Option<(&Ident, &TokenTree)> {
    let Some(TokenTree::Ident(first)) = trees.get(index) else {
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
fn evasions(tokens: TokenStream) -> Vec<(String, usize, usize)> {
    let mut found = Vec::new();
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    for (index, tree) in trees.iter().enumerate() {
        match tree {
            TokenTree::Group(group) => {
                let lowering = group.delimiter() == Delimiter::Parenthesis
                    && matches!(
                        index.checked_sub(1).and_then(|before| trees.get(before)),
                        Some(TokenTree::Ident(word))
                            if ["allow", "expect", "warn"].iter().any(|level| is(word, level))
                    );
                if lowering {
                    found.extend(lowered(group.stream()));
                }
                found.extend(evasions(group.stream()));
            }
            TokenTree::Literal(literal) if literal.to_string().contains(CONFIGURATION_VARIABLE) => {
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
fn lowered(tokens: TokenStream) -> Vec<(String, usize, usize)> {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    let mut found = Vec::new();
    for (index, tree) in trees.iter().enumerate() {
        let said = match tree {
            TokenTree::Ident(word) => {
                let pathed = index > 0 && syntax::is_punct(trees.get(index - 1), ':');
                let group = if is(word, WARNINGS) && !pathed {
                    WARNINGS.to_owned()
                } else if let Some((_, TokenTree::Ident(name))) = clippy_path(&trees, index)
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
            TokenTree::Punct(dollar) if dollar.as_char() == '$' => (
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
const PASSING_TABLE: &str = "# The table's own.\n\n# The one way.\nmethod\tstd::process::Command::new\tcrates/atomos-alpha/src/run.rs\teverywhere\tone way to start a program\nmacro\tlog::warn\t-\twhere-depended\tthe catalogue\ncrate\tzbus\t-\t-\tthe own client\ncrate\tzeroize\tatomos-secret,atomos-beta\t-\tone secret type\n";

/// What [`PASSING_TABLE`] generates in `clippy.toml`, below a line of the
/// file's own.
const PASSING_CLIPPY: &str = "doc-valid-idents = [\"OpenPGP\"]\n\n# BEGIN ci/owners.tsv: written by `cargo xtask ci --fix` -- change the table, never these lines\ndisallowed-methods = [\n    # The one way.\n    { path = \"std::process::Command::new\", reason = \"one way to start a program\" },\n]\n\ndisallowed-types = []\n\ndisallowed-macros = [\n    { path = \"log::warn\", reason = \"the catalogue\", allow-invalid = true },\n]\n# END ci/owners.tsv\n";

/// What [`PASSING_TABLE`] generates in `deny.toml`, within `[bans]`.
const PASSING_DENY: &str = "[bans]\nwildcards = \"deny\"\n# BEGIN ci/owners.tsv: written by `cargo xtask ci --fix` -- change the table, never these lines\ndeny = [\n    { crate = \"zbus\", reason = \"the own client\" },\n    { crate = \"zeroize\", wrappers = [\"atomos-secret\", \"atomos-beta\"], reason = \"one secret type\" },\n]\n# END ci/owners.tsv\n";

/// A table that grants the tester's machine `Command::new` -- no
/// `pidfd_spawn`, as QEMU's machine starts QEMU -- the launcher and the
/// supervisor `pidfd_spawn`, and no file `libc::system`.
const STARTING_TABLE: &str = "method\tstd::process::Command::new\tcrates/atomos-cli/src/testing/qemu/mod.rs\teverywhere\tthe machine's programs\nmethod\tlibc::system\t-\twhere-depended\ta shell\nmethod\tatomos_syscall::spawn::pidfd_spawn\tcrates/atomos-compositor/src/shell/supervisor.rs,crates/atomos-confinement/src/launch.rs\twhere-depended\tthe helpers and the components\ncrate\tzbus\t-\t-\tthe own client\ncrate\tzeroize\tatomos-secret,atomos-beta\t-\tone secret type\n";

/// What [`STARTING_TABLE`] generates in `clippy.toml`; its crates are
/// [`PASSING_TABLE`]'s, and generate [`PASSING_DENY`].
const STARTING_CLIPPY: &str = "# BEGIN ci/owners.tsv: written by `cargo xtask ci --fix` -- change the table, never these lines\ndisallowed-methods = [\n    { path = \"std::process::Command::new\", reason = \"the machine's programs\" },\n    { path = \"libc::system\", reason = \"a shell\", allow-invalid = true },\n    { path = \"atomos_syscall::spawn::pidfd_spawn\", reason = \"the helpers and the components\", allow-invalid = true },\n]\n\ndisallowed-types = []\n\ndisallowed-macros = []\n# END ci/owners.tsv\n";

/// The tester's machine (\u{a7}15.9).
const MACHINE: &str = "crates/atomos-cli/src/testing/qemu/mod.rs";

/// The helpers' launcher.
const LAUNCHER: &str = "crates/atomos-confinement/src/launch.rs";

/// The compositor's supervisor of the shell's components.
const SUPERVISOR: &str = "crates/atomos-compositor/src/shell/supervisor.rs";

/// The machine starting its three programs: the TPM's emulator and its
/// manufacturer by their constants, QEMU by asking its machine to start it.
const MACHINE_STARTS: &str = "use std::process::Command;\n\nuse atomos_qemu::tpm::SWTPM_SETUP;\n\n#[expect(clippy::disallowed_methods, reason = \"its TPM's manufacturer\")]\nfn manufactured() -> Command {\n    Command::new(SWTPM_SETUP)\n}\n\n#[expect(clippy::disallowed_methods, reason = \"its TPM\")]\nfn emulated() {\n    let _ = std::process::Command::new(atomos_qemu::SWTPM).spawn();\n}\n\nfn hypervisor(machine: &Machine) {\n    let _ = machine.started((), ());\n}\n";

/// The launcher calling the primitive it is granted, among words that
/// name no row: a local `system`, `Arc::clone`, a method's `clone`.
const LAUNCHER_STARTS: &str = "use std::sync::Arc;\n\nuse atomos_syscall::spawn;\n\n#[expect(clippy::disallowed_methods, reason = \"the one primitive\")]\nfn started_here(map: &Arc<u8>) {\n    let _ = spawn::pidfd_spawn();\n    let system = Arc::clone(map);\n    let _ = system.clone();\n}\n\nfn elsewhere() {\n    let _ = std::process::Command::new(\"refused by Clippy, not this rule\");\n}\n";

/// The supervisor calling the primitive under another name, and naming a
/// row in a macro's tokens outside its lift.
const SUPERVISOR_STARTS: &str = "use atomos_syscall::spawn::pidfd_spawn as start;\n\nimpl Supervisor {\n    #[expect(clippy::disallowed_methods, reason = \"a component\")]\n    fn spawn(&self) {\n        let _ = start();\n    }\n\n    fn said(&self) {\n        tracing::info!(\"{:?}\", libc::system as usize);\n    }\n}\n";

/// The launcher starting a shell, by `Command::new` and by `libc::system`,
/// inside the lift that grants it `pidfd_spawn`.
const LAUNCHER_SHELL: &str = "use atomos_syscall::spawn;\n\n#[expect(clippy::disallowed_methods, reason = \"the one primitive\")]\nfn started_here() {\n    let _ = spawn::pidfd_spawn();\n    let _ = std::process::Command::new(\"/bin/sh\");\n    let _ = unsafe { libc::system(c\"true\".as_ptr()) };\n}\n";

/// The supervisor starting a shell inside its lift: `Command::new` under
/// another name, `libc::system` by a glob inside a macro's tokens.
const SUPERVISOR_SHELL: &str = "use std::process::Command as Shell;\n\nuse libc::*;\n\nimpl Supervisor {\n    #[expect(clippy::disallowed_methods, reason = \"a component\")]\n    fn spawn(&self) {\n        let _ = atomos_syscall::spawn::pidfd_spawn();\n        let _ = Shell::new(\"/bin/sh\");\n        let _ = format!(\"{:?}\", system as usize);\n    }\n}\n";

/// The machine naming `pidfd_spawn`, which no row grants it: handed to its
/// machine's start, and called itself.
const MACHINE_SPAWNED: &str = "use std::process::Command;\n\nuse atomos_qemu::tpm::SWTPM_SETUP;\n\n#[expect(clippy::disallowed_methods, reason = \"its TPM's manufacturer\")]\nfn manufactured() -> Command {\n    Command::new(SWTPM_SETUP)\n}\n\n#[expect(clippy::disallowed_methods, reason = \"QEMU\")]\nfn hypervisor(machine: &Machine) {\n    let _ = machine.started(atomos_syscall::spawn::pidfd_spawn, (), ());\n}\n\n#[expect(clippy::disallowed_methods, reason = \"a shell\")]\nfn shell() {\n    let _ = atomos_syscall::spawn::pidfd_spawn(c\"/bin/sh\", &[], &[], &[], None);\n}\n";

/// The machine starting a fourth program.
const MACHINE_SHELL: &str = "use std::process::Command;\n\nuse atomos_qemu::tpm::SWTPM_SETUP;\n\n#[expect(clippy::disallowed_methods, reason = \"the machine\")]\nfn manufactured() -> Command {\n    let _ = Command::new(\"/bin/sh\");\n    Command::new(SWTPM_SETUP)\n}\n";

/// The root's manifest, naming a crate of the workspace by its path.
const ROOT_MANIFEST: &str = "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\natomos-alpha = { path = \"crates/atomos-alpha\", version = \"0.1.0\" }\n";

/// A crate's manifest, its library's path no dependency.
const ALPHA_MANIFEST: &str = "[package]\nname = \"atomos-alpha\"\n\n[lib]\npath = \"src/lib.rs\"\n";

/// The fuzz targets' manifest, a crate of the workspace by its path and a
/// target's path no dependency.
const FUZZ_MANIFEST: &str = "[dependencies]\natomos-alpha = { path = \"../crates/atomos-alpha\" }\n\n[[bin]]\nname = \"read\"\npath = \"targets/read.rs\"\n";

/// The granted file, which lifts the lint where it starts its program.
const GRANTED: &str =
    "#[expect(clippy::disallowed_methods, reason = \"the one way\")]\nfn run() {}\n";

/// [`PASSING_TABLE`] and a pause granted by a ledger's column.
const LEDGER_TABLE: &str = "# The table's own.\n\n# The one way.\nmethod\tstd::process::Command::new\tcrates/atomos-alpha/src/run.rs\teverywhere\tone way to start a program\nmacro\tlog::warn\t-\twhere-depended\tthe catalogue\ncrate\tzbus\t-\t-\tthe own client\ncrate\tzeroize\tatomos-secret,atomos-beta\t-\tone secret type\nmethod\tstd::thread::sleep\tci/pauses.tsv:path\teverywhere\ta pause waits for an event\n";

/// What [`LEDGER_TABLE`] generates in `clippy.toml`.
const LEDGER_CLIPPY: &str = "# BEGIN ci/owners.tsv: written by `cargo xtask ci --fix` -- change the table, never these lines\ndisallowed-methods = [\n    # The one way.\n    { path = \"std::process::Command::new\", reason = \"one way to start a program\" },\n    { path = \"std::thread::sleep\", reason = \"a pause waits for an event\" },\n]\n\ndisallowed-types = []\n\ndisallowed-macros = [\n    { path = \"log::warn\", reason = \"the catalogue\", allow-invalid = true },\n]\n# END ci/owners.tsv\n";

/// The ledger [`LEDGER_TABLE`] grants by.
const LEDGER: &str = "ci/pauses.tsv";

/// A ledger of one pause, in the file [`WAITED`] holds.
const PAUSES: &str = "# kind: data\n# columns:\tpath\tfunction\twhy\ncrates/atomos-alpha/src/wait.rs\tsettled\tthe kernel says nothing\n";

/// The file the ledger names.
const WAITING: &str = "crates/atomos-alpha/src/wait.rs";

/// A pause the ledger grants, its lift on the statement.
const WAITED: &str = "fn settled() {\n    #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): the kernel says nothing\")]\n    std::thread::sleep(std::time::Duration::from_millis(1));\n}\n";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}7a rule 17",
    holds: "clippy.toml's and deny.toml's refusals are what ci/owners.tsv generates, every lift \
            of a refusal stands in a file the table grants and names what the table grants it \
            alone, every granted file lifts one, and every path dependency is a crate of the \
            workspace",
    // A construction (decision 0279): the refusals by resolved path and over
    // the dependency graph make the wrong call impossible; this holds them
    // to the one table, and the table's grants to the code.
    class: Class::Construction,
    set: Set::Lint,
    places: PLACES,
    check,
    breakers: &[
        Case {
            name: "an entry written into clippy.toml by hand",
            files: &[
                (TABLE, PASSING_TABLE),
                (
                    CLIPPY,
                    "# BEGIN ci/owners.tsv: written by `cargo xtask ci --fix` -- change the table, never these lines\ndisallowed-methods = [\n    { path = \"std::env::temp_dir\", reason = \"by hand\" },\n]\n# END ci/owners.tsv\n",
                ),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
            ],
            links: &[],
        },
        Case {
            name: "deny.toml without the table's region",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, "[bans]\ndeny = []\n"),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
            ],
            links: &[],
        },
        Case {
            name: "deny.toml missing",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
            ],
            links: &[],
        },
        Case {
            name: "the table missing",
            files: &[(CLIPPY, PASSING_CLIPPY), (DENY, PASSING_DENY)],
            links: &[],
        },
        Case {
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
        },
        Case {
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
        },
        Case {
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
        },
        Case {
            name: "a granted file that lifts nothing",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", "fn run() {}\n"),
            ],
            links: &[],
        },
        Case {
            name: "a granted file that is not there",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
            ],
            links: &[],
        },
        Case {
            name: "rows that are no rows",
            files: &[
                (
                    TABLE,
                    "method\tstd::process::Command::new\t-\teverywhere\n\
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
        },
        Case {
            name: "a lift of the refusals' group, Clippy's and rustc's",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
                ("crates/atomos-beta/src/lib.rs", GROUP_LIFTS),
            ],
            links: &[],
        },
        Case {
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
        },
        Case {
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
        },
        Case {
            name: "a lowering by warn, lints named by a macro's variable, and raw identifiers",
            files: &[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
                ("crates/atomos-beta/src/lib.rs", EVASIONS),
            ],
            links: &[],
        },
        Case {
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
        },
        Case {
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
        },
        Case {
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
        },
        Case {
            name: "a program the tester's machine starts that is none of its three",
            files: &[
                (TABLE, STARTING_TABLE),
                (CLIPPY, STARTING_CLIPPY),
                (DENY, PASSING_DENY),
                (MACHINE, MACHINE_SHELL),
                (LAUNCHER, LAUNCHER_STARTS),
                (SUPERVISOR, SUPERVISOR_STARTS),
            ],
            links: &[],
        },
        Case {
            name: "pidfd_spawn in the tester's machine, which QEMU's machine starts",
            files: &[
                (TABLE, STARTING_TABLE),
                (CLIPPY, STARTING_CLIPPY),
                (DENY, PASSING_DENY),
                (MACHINE, MACHINE_SPAWNED),
                (LAUNCHER, LAUNCHER_STARTS),
                (SUPERVISOR, SUPERVISOR_STARTS),
            ],
            links: &[],
        },
        Case {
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
        },
        Case {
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
        },
        Case {
            name: "a file granted a pause it makes nowhere it lifts the lint",
            files: &[
                (
                    TABLE,
                    "# The table's own.\n\n# The one way.\nmethod\tstd::process::Command::new\tcrates/atomos-alpha/src/run.rs\teverywhere\tone way to start a program\nmacro\tlog::warn\t-\twhere-depended\tthe catalogue\ncrate\tzbus\t-\t-\tthe own client\ncrate\tzeroize\tatomos-secret,atomos-beta\t-\tone secret type\nmethod\tstd::thread::sleep\tci/pauses.tsv:path,crates/atomos-alpha/src/run.rs\teverywhere\ta pause waits for an event\n",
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
        },
        Case {
            name: "a ledger that is not there, and a column a ledger does not declare",
            files: &[
                (
                    TABLE,
                    "method\tstd::thread::sleep\tci/pauses.tsv:path,ci/polls.tsv:file\teverywhere\ta pause waits for an event\n",
                ),
                (
                    CLIPPY,
                    "# BEGIN ci/owners.tsv: written by `cargo xtask ci --fix` -- change the table, never these lines\ndisallowed-methods = [\n    { path = \"std::thread::sleep\", reason = \"a pause waits for an event\" },\n]\n\ndisallowed-types = []\n\ndisallowed-macros = []\n# END ci/owners.tsv\n",
                ),
                (
                    DENY,
                    "# BEGIN ci/owners.tsv: written by `cargo xtask ci --fix` -- change the table, never these lines\ndeny = [\n]\n# END ci/owners.tsv\n",
                ),
                ("ci/polls.tsv", PAUSES),
                (WAITING, WAITED),
            ],
            links: &[],
        },
        Case {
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
        },
    ],
    passers: &[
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
                (THIS_FILE, "const VARIABLE: &str = \"CLIPPY_CONF_DIR\";\n"),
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
    ],
};

/// A file that lifts the group of the table's lints three ways.
const GROUP_LIFTS: &str = "#![expect(clippy::style, reason = \"x\")]\n#[cfg_attr(test, expect(warnings, reason = \"y\"))]\nfn f() {}\n#[allow(clippy::all, reason = \"z\")]\nfn g() {}\n";

/// A file that goes around the refusals by a lowering, by lints a macro's
/// variable names, and by raw identifiers.
const EVASIONS: &str = "#![warn(warnings)]\nmacro_rules! l { ($($t:tt)*) => { #[allow($($t)*)] fn d() {} }; }\nmacro_rules! m { ($l:ident) => { #[expect(clippy::$l, reason = \"r\")] fn e() {} }; }\n#[allow(clippy::r#disallowed_methods, reason = \"raw\")]\nfn g() {}\n#[allow(r#warnings, clippy::r#style)]\nfn h() {}\n";

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::dependencies::ROOT;
    use super::{
        ALPHA_MANIFEST, BEGIN, CLIPPY, DENY, END, EVASIONS, FUZZ_MANIFEST, Fixed, GRANTED,
        GROUP_LIFTS, Kind, LAUNCHER, LAUNCHER_SHELL, LAUNCHER_STARTS, LEDGER, LEDGER_CLIPPY,
        LEDGER_TABLE, MACHINE, MACHINE_SHELL, MACHINE_SPAWNED, MACHINE_STARTS, PASSING_CLIPPY,
        PASSING_DENY, PASSING_TABLE, PAUSES, ROOT_MANIFEST, RULE, STARTING_CLIPPY, STARTING_TABLE,
        SUPERVISOR, SUPERVISOR_SHELL, SUPERVISOR_STARTS, TABLE, WAITING, clippy_entries,
        deny_entries, fixed, products, read, written,
    };
    use crate::Tree;

    /// The messages the rule says of `files`, each `path:line: message`.
    fn said(files: &[(&str, &str)]) -> Vec<String> {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        (RULE.check)(&tree)
            .into_iter()
            .map(|finding| format!("{}:{}: {}", finding.path, finding.line, finding.message))
            .collect()
    }

    /// Verifies: REQ-CI-57. Technique: exhaustive. Oracle: specification.
    /// Each row is generated into its file as the table's form says: a path
    /// with its reason, `allow-invalid` where it resolves only where
    /// depended, a crate with its wrappers, the lines of comment above it
    /// carried, a kind without rows an empty list.
    #[test]
    fn each_row_is_written_into_its_file_as_the_form_says() {
        let (table, unread) = read(PASSING_TABLE);
        assert_eq!(unread, []);
        assert_eq!(
            table.rows.iter().map(|row| row.line).collect::<Vec<_>>(),
            [4, 5, 6, 7]
        );
        assert_eq!(table.rows[0].comments, ["# The one way."]);
        assert_eq!(table.rows[1].comments, Vec::<String>::new());
        assert_eq!(
            written(PASSING_CLIPPY, &clippy_entries(&table)).as_deref(),
            Some(PASSING_CLIPPY)
        );
        assert_eq!(
            written(PASSING_DENY, &deny_entries(&table)).as_deref(),
            Some(PASSING_DENY)
        );
        assert!(clippy_entries(&table).starts_with(BEGIN));
        assert!(deny_entries(&table).ends_with(&format!("{END}\n")));
        // A reason's quotation marks and backslashes are escaped as TOML's.
        let (quoting, _) = read("crate\tx\t-\t-\ta \"b\" \\ c\n");
        assert!(deny_entries(&quoting).contains(r#"reason = "a \"b\" \\ c""#));
    }

    /// Verifies: REQ-CI-57. Technique: partition. Oracle: specification.
    /// A row of a product's code alone is no entry of `clippy.toml`, and is
    /// one of the configuration generated for each crate it names: crates
    /// refused the same paths share one, a crate refused more has its own,
    /// and each holds the workspace's refusals as well. A crate's name that
    /// is none, and a crate that is not the workspace's, are said at the row.
    #[test]
    fn a_refusal_of_a_product_s_code_is_written_into_its_crates_configuration_alone() {
        let table_text = format!(
            "{PASSING_TABLE}method\tstd::fs::read\t-\tproduct of atomos-beta,atomos-alpha\tresolved once\n\
             type\tstd::fs::File\tcrates/atomos-alpha/src/fixture.rs\tproduct of atomos-alpha\tresolved once\n"
        );
        let (table, unread) = read(&table_text);
        assert_eq!(unread, []);
        assert_eq!(table.rows[4].product, ["atomos-beta", "atomos-alpha"]);
        assert!(table.rows[4].everywhere, "it resolves where it is refused");
        assert_eq!(
            written(PASSING_CLIPPY, &clippy_entries(&table)).as_deref(),
            Some(PASSING_CLIPPY),
            "no entry of the workspace's"
        );
        let made = products(&table, PASSING_CLIPPY).expect("its one region");
        assert_eq!(
            made.iter()
                .map(|made| made.crates.clone())
                .collect::<Vec<_>>(),
            [
                vec!["atomos-alpha".to_owned()],
                vec!["atomos-beta".to_owned()]
            ]
        );
        let read_entry = "    { path = \"std::fs::read\", reason = \"resolved once\" },\n";
        let file_entry = "disallowed-types = [\n    { path = \"std::fs::File\", reason = \"resolved once\" },\n]\n";
        let workspace_entry = "    { path = \"std::process::Command::new\", reason = \"one way to start a program\" },\n";
        for made in &made {
            assert!(
                made.configuration
                    .starts_with("doc-valid-idents = [\"OpenPGP\"]\n")
            );
            assert!(
                made.configuration.contains(workspace_entry),
                "{}",
                made.configuration
            );
            assert!(
                made.configuration.contains(read_entry),
                "{}",
                made.configuration
            );
        }
        assert!(made[0].configuration.contains(file_entry));
        assert!(made[1].configuration.contains("disallowed-types = []\n"));
        assert_eq!(products(&table, "doc-valid-idents = []\n"), None);

        // Said at its row: no crate's name, and no crate of the workspace.
        let (_, unread) = read("method\ta::b\t-\tproduct of Atomos\twhy\n");
        assert_eq!(
            unread
                .iter()
                .map(|finding| (finding.line, finding.message.as_str()))
                .collect::<Vec<_>>(),
            [(
                1,
                "refuses its path in the product of \"Atomos\", which is no crate's name: list \
                 them comma-separated after `product of `"
            )]
        );
        let entries = clippy_entries(&table);
        let clippy = written(PASSING_CLIPPY, &entries).expect("its region");
        let found = said(&[
            (TABLE, &table_text),
            (CLIPPY, &clippy),
            (DENY, PASSING_DENY),
            (ROOT, ROOT_MANIFEST),
            ("crates/atomos-alpha/Cargo.toml", ALPHA_MANIFEST),
        ]);
        assert!(
            found.contains(
                &"ci/owners.tsv:8: refuses its path in the product of atomos-beta, which is no \
                  crate of the workspace's, crates/atomos-beta/: name the crate whose product's \
                  code it is"
                    .to_owned()
            ),
            "{found:#?}"
        );
        assert!(
            !found
                .iter()
                .any(|said| said.contains("product of atomos-alpha")),
            "{found:#?}"
        );

        // A lift is held to a row of a product's code where the row refuses
        // its path alone: the crate's library, programs and build script.
        let lifting = "#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f() {\n    let _ = std::fs::read(\"a\");\n}\n";
        let held = |path: &str| {
            super::lifted::covered(path, lifting.as_bytes(), &table)
                .findings
                .iter()
                .map(|finding| (finding.line, finding.column))
                .collect::<Vec<_>>()
        };
        assert_eq!(held("crates/atomos-alpha/src/lib.rs"), [(3, 13)]);
        assert_eq!(held("crates/atomos-alpha/build.rs"), [(3, 13)]);
        assert_eq!(held("crates/atomos-alpha/tests/a.rs"), []);
        assert_eq!(held("crates/atomos-alphabet/src/lib.rs"), []);
        assert_eq!(held("crates/atomos-gamma/src/lib.rs"), []);
    }

    /// Verifies: REQ-CI-57. Technique: partition. Oracle: specification.
    /// Each way a line is no row is said at its line, and nothing is
    /// generated from a table with one.
    #[test]
    fn each_line_that_is_no_row_is_said_at_its_line() {
        let (table, unread) = read(
            "a\tb\n\
             function\ta::b\t-\teverywhere\twhy\n\
             method\tnot a path\t-\teverywhere\twhy\n\
             method\ta::\t-\teverywhere\twhy\n\
             crate\tTokio\t-\t-\twhy\n\
             method\ta::b\tsrc/lib.txt\teverywhere\twhy\n\
             method\ta::b\tsrc/a b.rs\teverywhere\twhy\n\
             crate\ttokio\tSome One\t-\twhy\n\
             method\ta::b\t-\tsometimes\twhy\n\
             crate\ttokio\t-\teverywhere\twhy\n\
             method\ta::b\t-\teverywhere\t \n\
             crate\ttokio\t-\t-\twhy\n\
             crate\ttokio\t-\t-\tagain\n",
        );
        let lines: Vec<(usize, &str)> = unread
            .iter()
            .map(|finding| {
                assert_eq!((finding.path.as_str(), finding.rule), (TABLE, RULE.id));
                (
                    finding.line,
                    finding.message.split(',').next().unwrap_or(""),
                )
            })
            .collect();
        assert_eq!(
            lines,
            [
                (1, "has 2 column(s)"),
                (
                    2,
                    "names the kind \"function\"" // which is none of the four
                ),
                (3, "names \"not a path\""),
                (4, "names \"a::\""),
                (5, "names \"Tokio\""),
                (6, "grants \"src/lib.txt\""),
                (7, "grants \"src/a b.rs\""),
                (8, "grants \"Some One\""),
                (
                    9,
                    "says it resolves \"sometimes\": a path resolves `everywhere` or `where-depended`"
                ),
                (
                    10,
                    "says it resolves \"everywhere\": a path resolves `everywhere` or `where-depended`"
                ),
                (11, "says no reason: a refusal says why"),
                (13, "is a second row of the crate tokio: one row a thing"),
            ]
        );
        assert_eq!(table.rows.len(), 1);
        let unfixed = fixed("a\tb\n", &[(CLIPPY, PASSING_CLIPPY)]);
        assert_eq!(unfixed.written, Vec::<(&str, String)>::new());
        assert_eq!(unfixed.unmended.len(), 1);
    }

    /// Verifies: REQ-CI-57. Technique: state transition. Oracle:
    /// specification. The fix writes each file whose entries are not the
    /// table's, the rest of it as it was, writes nothing of a file already
    /// the table's, and says a file without its one region; once fixed, the
    /// rule finds nothing.
    #[test]
    fn the_fix_writes_the_table_s_entries_and_nothing_else() {
        let stale_clippy = PASSING_CLIPPY.replace("one way to start a program", "an old reason");
        let mended = fixed(
            PASSING_TABLE,
            &[(CLIPPY, &stale_clippy), (DENY, PASSING_DENY)],
        );
        assert_eq!(
            mended,
            Fixed {
                written: vec![(CLIPPY, PASSING_CLIPPY.to_owned())],
                unmended: Vec::new(),
            }
        );
        let regionless = fixed(PASSING_TABLE, &[(DENY, "[bans]\n")]);
        assert_eq!(regionless.written, Vec::<(&str, String)>::new());
        assert_eq!(regionless.unmended[0].path, DENY);
        // Two regions, an end before its beginning: no one region.
        let twice = format!("{BEGIN}\n{END}\n{BEGIN}\n{END}\n");
        assert_eq!(written(&twice, "x\n"), None);
        assert_eq!(written(&format!("{END}\n{BEGIN}\n"), "x\n"), None);
        assert_eq!(
            written(&format!("a\n{BEGIN}\nold\n{END}\nb\n"), "new\n").as_deref(),
            Some("a\nnew\nb\n")
        );
        assert_eq!(
            said(&[
                (TABLE, PASSING_TABLE),
                (CLIPPY, &mended.written[0].1),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
            ]),
            Vec::<String>::new()
        );
    }

    /// Verifies: REQ-CI-57. Technique: partition. Oracle: specification.
    /// A generated file that is not the table's is found at its first
    /// differing line, a missing file and a missing region at the file.
    #[test]
    fn a_file_that_is_not_the_table_s_is_found_where_it_departs() {
        let stale = PASSING_DENY.replace("the own client", "an old reason");
        assert_eq!(
            said(&[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, &stale),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
            ]),
            [format!(
                "deny.toml:5: is not what {TABLE} generates: change the table, never the entries, \
                 and run cargo xtask ci --fix"
            )]
        );
        // An entry cut short at the end: the first line one lacks.
        let short = PASSING_DENY.replace(&format!("{END}\n"), "");
        let found = said(&[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, &short),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
        ]);
        assert_eq!(found.len(), 1);
        assert!(
            found[0].starts_with("deny.toml:0: holds no one region"),
            "{found:?}"
        );
        let missing = said(&[
            (TABLE, PASSING_TABLE),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
        ]);
        assert_eq!(
            missing,
            ["clippy.toml:0: is not there, and the owner table's refusals are read from it"]
        );
        assert_eq!(
            said(&[(CLIPPY, PASSING_CLIPPY)]),
            ["ci/owners.tsv:0: is not there, and the owner table's refusals are read from it"]
        );
        assert_eq!(
            super::first_difference("a\nb\n", "a\nb\nc\n"),
            3,
            "past the shorter, the line after its last"
        );
    }

    /// Verifies: REQ-CI-59. Technique: partition. Oracle: specification.
    /// A lift of each of the three lints stands where its kind grants it,
    /// wherever it is written -- an attribute, an inner one, a `cfg_attr`, a
    /// macro's tokens -- and is found where no row of its kind grants it,
    /// at its own line and column; a comment and a string lift nothing.
    #[test]
    fn a_lift_stands_where_its_kind_grants_it_and_is_found_elsewhere() {
        let base = [
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
        ];
        let with = |path: &'static str, text: &'static str| {
            let mut files = base.to_vec();
            files.push((path, text));
            said(&files)
        };
        assert_eq!(
            with(
                "crates/atomos-beta/src/lib.rs",
                "fn f() {\n    let _ = 1; #[cfg_attr(test, expect(clippy::disallowed_types, reason = \"x\"))]\n    let _ = 2;\n}\n"
            ),
            [
                "crates/atomos-beta/src/lib.rs:2: lifts clippy::disallowed_types, which no row of \
              ci/owners.tsv grants this file: call the owner the row names, or add the file to \
              the row's owners with the reason"
            ]
        );
        let found = with(
            "crates/atomos-beta/tests/a.rs",
            "#![expect(clippy::disallowed_macros, reason = \"x\")]\nmacro_rules! m {\n    () => { #[expect(clippy::disallowed_methods, reason = \"y\")] fn g() {} };\n}\n",
        );
        let places: Vec<&str> = found
            .iter()
            .map(|said| said.split(": lifts").next().unwrap_or(""))
            .collect();
        assert_eq!(
            places,
            [
                "crates/atomos-beta/tests/a.rs:1",
                "crates/atomos-beta/tests/a.rs:3"
            ]
        );
        assert!(found[0].contains("clippy::disallowed_macros"));
        assert!(found[1].contains("clippy::disallowed_methods"));
        // The granted file's own lift of another kind is not granted by the
        // method row.
        let mut other = base.to_vec();
        other[3] = (
            "crates/atomos-alpha/src/run.rs",
            "#[expect(clippy::disallowed_methods, reason = \"a\")]\nfn run() {}\n#[expect(clippy::disallowed_types, reason = \"b\")]\nfn t() {}\n",
        );
        let found = said(&other);
        assert_eq!(found.len(), 1);
        assert!(
            found[0]
                .starts_with("crates/atomos-alpha/src/run.rs:3: lifts clippy::disallowed_types")
        );
        // Comments, strings, other lints and other files lift nothing.
        assert_eq!(
            with(
                "crates/atomos-beta/src/lib.rs",
                "// clippy::disallowed_methods\nconst S: &str = \"clippy::disallowed_types\";\n#[expect(clippy::unwrap_used, reason = \"r\")]\nfn f() { clippy::disallowed; }\n"
            ),
            Vec::<String>::new()
        );
        // A file no Rust can be read from is said, and read no further.
        let unread = with("crates/atomos-beta/src/lib.rs", "fn f() { \"unclosed }\n");
        assert_eq!(unread.len(), 1);
        assert!(unread[0].starts_with("crates/atomos-beta/src/lib.rs:0: is no Rust"));
    }

    /// Verifies: REQ-CI-59. Technique: partition. Oracle: specification.
    /// A grant is held to the code: one whose file lifts nothing of its
    /// lint, and one whose file is not there, are each said at the row that
    /// grants it.
    #[test]
    fn a_grant_the_code_does_not_use_is_said_at_its_row() {
        assert_eq!(
            said(&[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", "fn run() {}\n"),
            ]),
            [
                "ci/owners.tsv:4: grants crates/atomos-alpha/src/run.rs clippy::disallowed_methods, \
              and the file lifts it nowhere: take it off the row"
            ]
        );
        assert_eq!(
            said(&[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY)
            ]),
            [
                "ci/owners.tsv:4: grants crates/atomos-alpha/src/run.rs, which is not there: take \
              it off the row"
            ]
        );
        // A free function a ledger's row grants, its file lifting the lint
        // but naming it nowhere: said at the ledger's row that grants it.
        assert_eq!(
            said(&[
                (TABLE, LEDGER_TABLE),
                (CLIPPY, LEDGER_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
                (LEDGER, PAUSES),
                (
                    WAITING,
                    "fn settled() {\n    #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): the kernel says nothing\")]\n    drop(1);\n}\n",
                ),
            ]),
            [
                "ci/pauses.tsv:3: grants crates/atomos-alpha/src/wait.rs std::thread::sleep, and its \
              lifts of clippy::disallowed_methods name it nowhere: take the grant off"
            ]
        );
    }

    /// Verifies: REQ-CI-57. Technique: exhaustive. Oracle: specification.
    /// Each kind is named by its own word and lifted by its own lint, and
    /// cargo-deny's by none.
    #[test]
    fn each_kind_has_its_word_and_its_lint() {
        let kinds = Kind::ALL.map(|kind| (kind.word(), kind.lint()));
        assert_eq!(
            kinds,
            [
                ("method", Some("disallowed_methods")),
                ("type", Some("disallowed_types")),
                ("macro", Some("disallowed_macros")),
                ("crate", None),
            ]
        );
    }

    /// Verifies: REQ-CI-59. Technique: partition. Oracle: specification.
    /// Each way around the refusals is found where it is written: a lift of
    /// the group that holds them, Clippy's or rustc's, in an attribute or a
    /// `cfg_attr`, by `allow`, `expect` or `warn`, a raw identifier among
    /// them; a lint named by a macro's variable; and Clippy's configuration
    /// set by a build script.
    #[test]
    fn each_way_around_the_refusals_is_found_where_it_is_written() {
        let around = |path: &str, text: &str| {
            let mut found = said(&[
                (TABLE, PASSING_TABLE),
                (CLIPPY, PASSING_CLIPPY),
                (DENY, PASSING_DENY),
                ("crates/atomos-alpha/src/run.rs", GRANTED),
                (path, text),
            ]);
            found.retain(|said| said.starts_with(path));
            found
                .into_iter()
                .map(|said| said.split(": ").next().unwrap_or_default().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            around("crates/atomos-beta/src/lib.rs", GROUP_LIFTS),
            [
                "crates/atomos-beta/src/lib.rs:1",
                "crates/atomos-beta/src/lib.rs:2",
                "crates/atomos-beta/src/lib.rs:4",
            ]
        );
        assert_eq!(
            around("crates/atomos-beta/src/lib.rs", EVASIONS),
            [
                "crates/atomos-beta/src/lib.rs:1",
                "crates/atomos-beta/src/lib.rs:2",
                "crates/atomos-beta/src/lib.rs:3",
                "crates/atomos-beta/src/lib.rs:6",
                "crates/atomos-beta/src/lib.rs:6",
                "crates/atomos-beta/src/lib.rs:4",
            ]
        );
        assert_eq!(
            around(
                "crates/atomos-beta/build.rs",
                "fn main() {\n    println!(\"cargo::rustc-env=CLIPPY_CONF_DIR=/tmp\");\n}\n"
            ),
            ["crates/atomos-beta/build.rs:2"]
        );
        let lifted = said(&[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            ("crates/atomos-beta/src/lib.rs", GROUP_LIFTS),
        ]);
        assert!(
            lifted
                .iter()
                .any(|said| said.contains("lifts clippy::style, the group")),
            "{lifted:?}"
        );
        assert!(
            lifted
                .iter()
                .any(|said| said.contains("lifts warnings, the group")),
            "{lifted:?}"
        );
    }

    /// Verifies: REQ-CI-57. Technique: boundary. Oracle: specification.
    /// A reason is written as a TOML string: a quote and a backslash each
    /// escaped; and a line that holds a control character -- an escape a
    /// line pasted from a terminal keeps -- is no row, nor a comment, the
    /// files written from the table could hold.
    #[test]
    fn a_reason_is_written_as_a_toml_string_and_a_control_character_refused() {
        let (table, unread) = read("method\ta::b\t-\teverywhere\ta \"quoted\" \\ reason\n");
        assert_eq!(unread, []);
        assert!(
            clippy_entries(&table)
                .contains("{ path = \"a::b\", reason = \"a \\\"quoted\\\" \\\\ reason\" }"),
            "{}",
            clippy_entries(&table)
        );
        let (table, unread) = read("# a \u{1b}[1mcomment\nmethod\ta::b\t-\teverywhere\twhy\u{7}\n");
        assert_eq!(table.rows.len(), 0);
        let lines: Vec<usize> = unread.iter().map(|finding| finding.line).collect();
        assert_eq!(lines, [1, 2]);
        assert!(unread[0].message.starts_with("holds a control character"));
    }

    /// The places, `path:line:column`, of what the rule says whose message
    /// begins with `start`, of the starting table's files with `files` in
    /// place of theirs or beside them.
    fn starting(files: &[(&'static str, &'static str)], start: &str) -> Vec<String> {
        let mut all = vec![
            (TABLE, STARTING_TABLE),
            (CLIPPY, STARTING_CLIPPY),
            (DENY, PASSING_DENY),
            (MACHINE, MACHINE_STARTS),
            (LAUNCHER, LAUNCHER_STARTS),
            (SUPERVISOR, SUPERVISOR_STARTS),
        ];
        for (path, text) in files {
            match all.iter_mut().find(|(held, _)| held == path) {
                Some(slot) => slot.1 = text,
                None => all.push((path, text)),
            }
        }
        let mut tree = Tree::new();
        for (path, text) in &all {
            tree.insert(*path, text.as_bytes());
        }
        (RULE.check)(&tree)
            .into_iter()
            .filter(|finding| finding.message.starts_with(start))
            .map(|finding| format!("{}:{}:{}", finding.path, finding.line, finding.column))
            .collect()
    }

    /// Verifies: REQ-CI-59. Technique: partition. Oracle: specification.
    /// A lift of `clippy::disallowed_methods` covers the functions the table
    /// grants its file and no other, in the whole item it stands in: each
    /// other function a path inside names is found where it is named,
    /// however the lift is written -- on the file, the item, a statement or
    /// an arm, under `cfg_attr` -- and an item that lifts nothing is
    /// Clippy's; a file no syntax tree can be read from is said.
    #[test]
    fn a_lift_covers_the_functions_its_file_is_granted_and_no_other() {
        let (table, unread) = read(STARTING_TABLE);
        assert_eq!(unread, []);
        assert_eq!(
            written(STARTING_CLIPPY, &clippy_entries(&table)).as_deref(),
            Some(STARTING_CLIPPY)
        );
        assert_eq!(starting(&[], ""), Vec::<String>::new());
        // The launcher's and the supervisor's shells, and the machine's.
        assert_eq!(
            starting(&[(LAUNCHER, LAUNCHER_SHELL)], "names"),
            [format!("{LAUNCHER}:6:13"), format!("{LAUNCHER}:7:22")]
        );
        assert_eq!(
            starting(&[(SUPERVISOR, SUPERVISOR_SHELL)], "names"),
            [format!("{SUPERVISOR}:9:17"), format!("{SUPERVISOR}:10:33")]
        );
        assert_eq!(
            starting(&[(MACHINE, MACHINE_SHELL)], "starts"),
            [format!("{MACHINE}:7:13")]
        );
        // pidfd_spawn named at all: handed to QEMU's start, or called.
        assert_eq!(
            starting(&[(MACHINE, MACHINE_SPAWNED)], "names"),
            [format!("{MACHINE}:12:29"), format!("{MACHINE}:17:13")]
        );
        // A file's own lift and a crate renamed.
        assert_eq!(
            starting(
                &[(
                    LAUNCHER,
                    "#![expect(clippy::disallowed_methods, reason = \"x\")]\nextern crate alloc;\nextern crate libc as c;\nfn f() {\n    let _ = c::system;\n    let _ = atomos_syscall::spawn::pidfd_spawn;\n}\n"
                )],
                "names"
            ),
            [format!("{LAUNCHER}:5:13")]
        );
        // A statement's lift under cfg_attr lifts its function, an arm's
        // its function; a function that lifts nothing is Clippy's, and so is
        // a trait's default method beside one that lifts.
        assert_eq!(
            starting(
                &[(
                    LAUNCHER,
                    "/// Starts.\nfn f() {\n    #[cfg_attr(test, allow(clippy::disallowed_methods))]\n    let _ = atomos_syscall::spawn::pidfd_spawn;\n    let _ = libc::system;\n}\nfn g() {\n    let _ = libc::system;\n    match 1 {\n        #[expect(clippy::disallowed_methods, reason = \"y\")]\n        _ => std::process::Command::new(\"z\"),\n    };\n}\nfn h() {\n    let _ = std::process::Command::new(\"Clippy's\");\n}\ntrait T {\n    #[expect(clippy::disallowed_methods, reason = \"t\")]\n    fn t() {\n        let _ = libc::system;\n    }\n    fn u() {\n        let _ = libc::system;\n    }\n}\n"
                )],
                "names"
            ),
            [
                format!("{LAUNCHER}:5:13"),
                format!("{LAUNCHER}:8:13"),
                format!("{LAUNCHER}:11:14"),
                format!("{LAUNCHER}:20:17")
            ]
        );
        // A module named by `self` in a group; a file that lexes and is no
        // Rust a syntax tree can be read from.
        assert_eq!(
            starting(
                &[(
                    LAUNCHER,
                    "use std::process::{self};\n#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f() {\n    let _ = atomos_syscall::spawn::pidfd_spawn;\n    let _ = process::Command::new(\"a\");\n}\n"
                )],
                "names"
            ),
            [format!("{LAUNCHER}:5:13")]
        );
        assert_eq!(
            starting(
                &[(
                    LAUNCHER,
                    "#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn ;\n"
                )],
                "is no Rust"
            ),
            [format!("{LAUNCHER}:0:0")]
        );
    }

    /// Verifies: REQ-CI-59. Technique: partition. Oracle: specification.
    /// A path inside a lift is read as the file's imports read it -- a
    /// rename, a group, a module's own words, a glob -- and in a macro's
    /// tokens; the machine's start taken as a pointer or of a fourth
    /// program is found.
    #[test]
    fn a_lift_s_paths_are_read_as_the_file_s_imports_read_them() {
        // An import of an import, a glob of the parent, a type alias, a
        // module's re-export, `<T>::`, `Self` in an impl, a macro of the
        // file's own defined outside the lift; a module of another file.
        let file = "use libc as l;\nuse l::system as run;\nuse super::*;\ntype Shell = std::process::Command;\ntype Pair = (u8, u8);\nmod m {\n    pub use std::process::Command;\n}\nmacro_rules! sh {\n    () => {\n        std::process::Command::new(\"sh\")\n    };\n}\nimpl Make for std::process::Command {\n    #[expect(clippy::disallowed_methods, reason = \"x\")]\n    fn make() -> Self {\n        Self::new(\"sh\")\n    }\n}\n#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f() {\n    let _ = atomos_syscall::spawn::pidfd_spawn;\n    let _ = run;\n    let _ = <std::process::Command>::new(\"sh\");\n    let _ = Shell::new(\"sh\");\n    let _ = m::Command::new(\"sh\");\n    let _ = system;\n    let _: Pair = (1, 2);\n    let _ = sh!();\n}\n#[expect(clippy::disallowed_methods, reason = \"x\")]\nmod shell;\n";
        assert_eq!(
            starting(&[(LAUNCHER, file)], "names"),
            [
                format!("{LAUNCHER}:11:9"),
                format!("{LAUNCHER}:17:9"),
                format!("{LAUNCHER}:23:13"),
                format!("{LAUNCHER}:24:13"),
                format!("{LAUNCHER}:25:13"),
                format!("{LAUNCHER}:26:13"),
                format!("{LAUNCHER}:27:13")
            ]
        );
        assert_eq!(
            starting(&[(LAUNCHER, file)], "lifts clippy::disallowed_methods over"),
            [format!("{LAUNCHER}:32:5")]
        );
        // A word an import brings in is that import alone.
        assert_eq!(
            starting(
                &[(
                    LAUNCHER,
                    "use clap::Command;\n#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f() {\n    let _ = atomos_syscall::spawn::pidfd_spawn;\n    let _ = Command::new(\"clap's\");\n}\n"
                )],
                "names"
            ),
            Vec::<String>::new()
        );
        // The machine's program is a constant of atomos-qemu's, not one of
        // the file's own by the same name.
        assert_eq!(
            starting(
                &[(
                    MACHINE,
                    "use std::process::Command;\nconst QEMU: &str = \"/bin/sh\";\n#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f() {\n    let _ = Command::new(QEMU);\n}\n"
                )],
                "starts"
            ),
            [format!("{MACHINE}:5:13")]
        );
        // A lift a macro's tokens write, read whole.
        assert_eq!(
            starting(
                &[(
                    LAUNCHER,
                    "macro_rules! m {\n    () => {\n        #[expect(clippy::disallowed_methods, reason = \"y\")]\n        fn g() { let _ = libc::system; }\n    };\n}\n"
                )],
                "names"
            ),
            [format!("{LAUNCHER}:4:26")]
        );
        // A module's own word names its own crate's row, and no other
        // crate's.
        assert_eq!(
            starting(
                &[(
                    "crates/atomos-syscall/src/other.rs",
                    "#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f() {\n    let _ = crate::spawn::pidfd_spawn;\n    let _ = super::system;\n}\n"
                )],
                "names"
            ),
            ["crates/atomos-syscall/src/other.rs:3:13"]
        );
        // A module renamed in a group; a glob of the parent module, whose
        // names may be another file's imports, so that a word alone that is
        // a row's function is read as it; another word of the group.
        assert_eq!(
            starting(
                &[(
                    LAUNCHER,
                    "use std::process::{self as spawned, Stdio};\nuse super::*;\nfn g() {\n    let _ = atomos_syscall::spawn::pidfd_spawn;\n}\n#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f() {\n    let _ = spawned::Command::new(\"a\");\n    let _ = system;\n    let _ = Stdio::null();\n}\n"
                )],
                "names"
            ),
            [format!("{LAUNCHER}:8:13"), format!("{LAUNCHER}:9:13")]
        );
        // The machine's start taken as a pointer, one of a constant that is
        // neither of the two, and QEMU, which atomos-qemu's machine starts.
        assert_eq!(
            starting(
                &[(
                    MACHINE,
                    "use std::process::Command;\n#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f() {\n    let start = Command::new;\n    let _ = Command::new(atomos_qemu::OVMF);\n    let _ = Command::new(atomos_qemu::QEMU);\n}\n"
                )],
                "starts"
            ),
            [
                format!("{MACHINE}:4:17"),
                format!("{MACHINE}:5:13"),
                format!("{MACHINE}:6:13")
            ]
        );
    }

    /// Verifies: REQ-CI-57. Technique: partition. Oracle: specification.
    /// A path dependency of any manifest -- the root's, a crate's, the fuzz
    /// targets' -- that names no crate of the workspace is found at its
    /// line, in each table of dependencies and of patches, and a path that
    /// is no dependency's is passed.
    #[test]
    fn a_path_dependency_on_no_crate_of_the_workspace_is_found_at_its_line() {
        let base = [
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            ("crates/atomos-alpha/Cargo.toml", ALPHA_MANIFEST),
        ];
        let with = |path: &'static str, text: &'static str| {
            let mut files = base.to_vec();
            files.push((path, text));
            said(&files)
        };
        assert_eq!(with(ROOT, ROOT_MANIFEST), Vec::<String>::new());
        assert_eq!(with("fuzz/Cargo.toml", FUZZ_MANIFEST), Vec::<String>::new());
        let found = with(
            ROOT,
            "[workspace.dependencies]\na = { path = \"./crates/atomos-alpha\", version = \"0.1.0\" }\nb = { version = \"1\", path = \"crates/atomos-missing\" }\nc = { path = \"crates/atomos-alpha/sub\" }\nd = { path = \"../outside\" }\n\n[target.'cfg(unix)'.dependencies]\ne.path = \"/abs\"\n\n[patch.mirror]\nf = { path = \"beside/f\" }\n\n[[bin]]\npath = \"src/x.rs\"\n\n[dev-dependencies]\ng = { subpath = \"x\" }\npathless = { version = \"1\" }\nh = { path = '../single' }\n\n[replace]\n\"i:1.0.0\" = { path = \"../replaced\" }\n",
        );
        let places: Vec<&str> = found
            .iter()
            .map(|said| said.split(": depends on").next().unwrap_or(""))
            .collect();
        assert_eq!(
            places,
            [
                "Cargo.toml:3",
                "Cargo.toml:4",
                "Cargo.toml:5",
                "Cargo.toml:8",
                "Cargo.toml:11",
                "Cargo.toml:19",
                "Cargo.toml:22"
            ]
        );
        assert!(found[3].contains("the path /abs, which is no crate of the workspace"));
        // Every spelling of a dependency's path -- a header with a comment,
        // spaced or quoted, a dotted key before any header, a quoted key, a
        // string in three quotes or with an escape -- and what is none: a
        // comment, a crate named `path`, a target's file.
        let found = with(
            "crates/atomos-beta/Cargo.toml",
            "bin = [{ name = \"x\", path = \"src/x.rs\" }]\nlib.path = \"src/lib.rs\"\nbuild-dependencies.evil.path = \"/opt/evil\"\n\n[dependencies] # the crate's\n# old = { path = \"../x\" }\npath = \"1.0\"\na = { \"path\" = \"../../a\" }\nb = { path = \"\"\"../../../b\"\"\" }\nc = { path = \"../atomos-alpha\" } # \"quoted\" # twice\nd = { path = \"../../d\\\"#\" }\n\n[ \"dev-dependencies\" ]\ne = { path = \"../../e\" }\n",
        );
        let places: Vec<&str> = found
            .iter()
            .map(|said| said.split(": depends on").next().unwrap_or(""))
            .collect();
        assert_eq!(
            places,
            [
                "crates/atomos-beta/Cargo.toml:3",
                "crates/atomos-beta/Cargo.toml:8",
                "crates/atomos-beta/Cargo.toml:9",
                "crates/atomos-beta/Cargo.toml:11",
                "crates/atomos-beta/Cargo.toml:14"
            ]
        );
        // A manifest that is no TOML: one finding, where its reading
        // stopped.
        let found = with(
            "crates/atomos-beta/Cargo.toml",
            "[dependencies]\na = { path = \"unterminated }\n",
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with(
                "crates/atomos-beta/Cargo.toml:2: crates/atomos-beta/Cargo.toml is no TOML"
            ),
            "{found:?}"
        );
        // A crate's own manifest, relative to its directory.
        assert_eq!(
            with(
                "crates/atomos-beta/Cargo.toml",
                "[dependencies]\natomos-alpha = { path = \"../atomos-alpha\" }\nbeyond = { path = \"../../..\" }\n"
            )
            .len(),
            1
        );
    }

    /// Verifies: REQ-CI-57. Technique: specification-based. Oracle:
    /// specification (CONTRIBUTING §14). GLib and each binding built on it,
    /// every one of which gives its dependents GLib's main context, are rows
    /// of the repository's table, and no row lets a crate outside the
    /// desktop depend on one.
    #[test]
    fn glib_and_its_bindings_are_refused_outside_the_desktop() {
        let text =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/owners.tsv"))
                .expect("the table read");
        let (table, unread) = read(&text);
        assert_eq!(unread, []);
        let refused: BTreeMap<&str, &Vec<String>> = table
            .rows
            .iter()
            .filter(|row| row.kind == Kind::Crate)
            .map(|row| (row.item.as_str(), &row.owners))
            .collect();
        for binding in [
            "glib",
            "gio",
            "gio-unix",
            "glib-unix",
            "gtk4",
            "gdk4",
            "libadwaita",
            "pango",
            "cairo-rs",
            "gstreamer",
        ] {
            let wrappers = refused.get(binding).copied();
            assert!(wrappers.is_some(), "no row refuses {binding}");
            for outside in [
                "atomos-cli",
                "atomos-config",
                "atomos-dbus",
                "atomos-engine",
                "atomos-init",
                "atomos-modules",
                "atomos-oci",
                "atomos-syscall",
                "atomos-testkit",
            ] {
                assert!(
                    !wrappers
                        .into_iter()
                        .flatten()
                        .any(|wrapper| wrapper == outside),
                    "{outside} may depend on {binding}"
                );
            }
        }
    }

    /// Verifies: REQ-CI-643, REQ-CI-644, REQ-CI-645, REQ-CI-646, REQ-CI-647. Technique: exhaustive. Oracle: specification.
    ///
    /// Each function a construction of the test kit stands in place of is a
    /// row of the repository's table, by the path Clippy resolves: a
    /// property test's own case count (`properties::with_cases`, §5d rule 34), a
    /// program run to its end, or waited for, without an end of its own
    /// (`run::Command`, `run::finished`, `run::reaped`, `run::stopped`, rule
    /// 35), a timed wait (`waited`, rule 35), a mode
    /// or a copy (`mode`, `executable`, rule 36), a port read from a socket
    /// (`port::Port`, rule 37). And no owner of the first four's rows is a
    /// test of a crate's `tests/`, so that a test that calls one lifts the
    /// lint in a file no row grants, which the rule finds, and Clippy
    /// refuses the call: their owners are the constructions' own files and
    /// the products' one ways. A timed wait's row may grant a test by name,
    /// a window that is the case's own subject (§5d rule 44); a test it does
    /// not name is found, which the planted case of the timed waits shows.
    #[test]
    fn each_function_a_construction_stands_for_is_a_row_no_test_is_granted() {
        let text =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/owners.tsv"))
                .expect("the table read");
        let (table, unread) = read(&text);
        assert_eq!(unread, []);
        let refused: BTreeMap<&str, &Vec<String>> = table
            .rows
            .iter()
            .filter(|row| row.kind == Kind::Method)
            .map(|row| (row.item.as_str(), &row.owners))
            .collect();
        // Each construction, whether its rows hold every test out, and the
        // functions it stands in place of.
        let constructions: [(&str, bool, &[&str]); 5] = [
            (
                "properties::with_cases",
                true,
                &["proptest::test_runner::Config::with_cases"],
            ),
            (
                "port::Port",
                true,
                &[
                    "std::net::TcpListener::local_addr",
                    "std::net::UdpSocket::local_addr",
                ],
            ),
            (
                "run::Command, run::finished, run::reaped and run::stopped",
                true,
                &[
                    "std::process::Command::output",
                    "std::process::Command::status",
                    "std::process::Child::wait_with_output",
                    "std::process::Child::wait",
                    "std::process::Child::try_wait",
                ],
            ),
            (
                "mode and executable",
                true,
                &[
                    "std::os::unix::fs::PermissionsExt::from_mode",
                    "std::os::unix::fs::PermissionsExt::set_mode",
                    "std::os::unix::fs::OpenOptionsExt::mode",
                    "std::fs::copy",
                ],
            ),
            (
                "waited",
                false,
                &[
                    "std::sync::mpsc::Receiver::recv_timeout",
                    "std::sync::Condvar::wait_timeout",
                    "std::sync::Condvar::wait_timeout_while",
                    "std::sync::Condvar::wait_timeout_ms",
                    "std::net::TcpStream::connect_timeout",
                ],
            ),
        ];
        let mut held = 0;
        for (construction, no_test, items) in constructions {
            for item in items {
                let owners = refused.get(item).copied();
                assert!(
                    owners.is_some(),
                    "no row refuses {item}, which {construction} stands in place of"
                );
                held += 1;
                if !no_test {
                    continue;
                }
                let tests: Vec<&String> = owners
                    .into_iter()
                    .flatten()
                    .filter(|owner| owner.starts_with("tests/") || owner.contains("/tests/"))
                    .collect();
                assert_eq!(
                    tests,
                    Vec::<&String>::new(),
                    "the row of {item} grants a test what {construction} stands in place of"
                );
            }
        }
        assert_eq!(held, 17, "every function of the five constructions read");
    }

    /// A planted test of a crate's own, which no row grants.
    const BREACH: &str = "crates/atomos-beta/tests/refused.rs";

    /// What the rule says, each `path:line: message`, of a planted owner
    /// table `rows`, the `clippy.toml` and `deny.toml` it generates, and
    /// `files` beside them.
    fn planted(rows: &str, files: &[(&str, &str)]) -> Vec<String> {
        let (table, unread) = read(rows);
        assert_eq!(unread, []);
        let (clippy, deny) = (clippy_entries(&table), deny_entries(&table));
        let mut all = vec![
            (TABLE, rows),
            (CLIPPY, clippy.as_str()),
            (DENY, deny.as_str()),
        ];
        all.extend_from_slice(files);
        said(&all)
    }

    /// A construction's refusals planted: `rows` refuse the functions it
    /// stands in place of, by their real paths, and grant them the files
    /// `granted`, each calling what it is granted under its lift. Those
    /// alone pass. Beside them a test of a crate's `tests/`, `breach`, that
    /// calls the same under a lift of its own at its line `at` is found
    /// there, and nothing but the test is found.
    fn refused_in_a_test(rows: &str, granted: &[(&str, &str)], breach: &str, at: usize) {
        assert_eq!(
            planted(rows, granted),
            Vec::<String>::new(),
            "the construction lifts what it is granted"
        );
        let mut files = granted.to_vec();
        files.push((BREACH, breach));
        let found = planted(rows, &files);
        let lift = format!(
            "{BREACH}:{at}: lifts clippy::disallowed_methods, which no row of {TABLE} grants this \
             file: call the owner the row names, or add the file to the row's owners with the \
             reason"
        );
        assert!(found.contains(&lift), "{found:?}");
        assert!(
            found
                .iter()
                .all(|said| said.starts_with(&format!("{BREACH}:"))),
            "{found:?}"
        );
    }

    /// Verifies: REQ-CI-643. Technique: fault-injection. Oracle: specification.
    ///
    /// A case count of a property test's own: the row of
    /// `proptest::test_runner::Config::with_cases` grants the construction,
    /// `atomos_testkit::properties::with_cases`, which passes where it lifts the
    /// lint; a test that calls `Config::with_cases` under a lift of its own
    /// is found at the lift's line.
    #[test]
    fn a_test_s_own_case_count_is_refused_and_the_construction_passes() {
        refused_in_a_test(
            "method\tproptest::test_runner::Config::with_cases\tcrates/atomos-testkit/src/properties.rs\twhere-depended\ta property test runs its tier's case count (\u{a7}5d rule 34)\n",
            &[(
                "crates/atomos-testkit/src/properties.rs",
                "use proptest::test_runner::Config;\n\n#[expect(clippy::disallowed_methods, reason = \"the one way a test sets its own case count\")]\npub fn with_cases(count: u32, why: &'static str) -> Config {\n    Config::with_cases(count)\n}\n",
            )],
            "use proptest::test_runner::Config;\n\n#[expect(clippy::disallowed_methods, reason = \"a count of its own\")]\nfn config() -> Config {\n    Config::with_cases(4)\n}\n",
            3,
        );
    }

    /// Verifies: REQ-CI-644. Technique: fault-injection. Oracle: specification.
    ///
    /// A port read from a socket: the rows of
    /// `std::net::TcpListener::local_addr` and `std::net::UdpSocket::local_addr`
    /// grant the construction, `atomos_testkit::port::Port`, which passes
    /// where it lifts the lint; a test that reads either socket's port under
    /// a lift of its own is found at the lift's line.
    #[test]
    fn a_port_a_test_reads_from_a_socket_is_refused_and_the_construction_passes() {
        refused_in_a_test(
            "method\tstd::net::TcpListener::local_addr\tcrates/atomos-testkit/src/port.rs\teverywhere\ta port is read through Port (\u{a7}5d rule 37)\nmethod\tstd::net::UdpSocket::local_addr\tcrates/atomos-testkit/src/port.rs\teverywhere\ta port is read through Port (\u{a7}5d rule 37)\n",
            &[(
                "crates/atomos-testkit/src/port.rs",
                "use std::net::{TcpListener, UdpSocket};\n\n#[expect(clippy::disallowed_methods, reason = \"the one read of a test's socket's port\")]\nfn ports(listener: &TcpListener, socket: &UdpSocket) {\n    let _ = listener.local_addr();\n    let _ = socket.local_addr();\n}\n",
            )],
            "use std::net::{TcpListener, UdpSocket};\n\n#[expect(clippy::disallowed_methods, reason = \"the port read from the socket\")]\nfn ports(listener: &TcpListener, socket: &UdpSocket) {\n    let _ = listener.local_addr();\n    let _ = socket.local_addr();\n}\n",
            3,
        );
    }

    /// Verifies: REQ-CI-645. Technique: fault-injection. Oracle: specification.
    ///
    /// A program run to its end without an end of its own: the rows of
    /// `std::process::Command::output`, `std::process::Command::status` and
    /// `std::process::Child::wait_with_output` grant a test nothing -- its
    /// way is `atomos_testkit::run::Command` or `run::finished`, whose waits
    /// end within a Timeout category and call none of the three -- and grant
    /// the products' one ways: the in-image daemon `output`, the engine's
    /// sandbox `wait_with_output`, which pass where they lift the lint, and
    /// `status` no file. A test that calls all three under a lift of its own
    /// is found at the lift's line.
    #[test]
    fn a_program_a_test_waits_for_without_an_end_is_refused_and_the_one_ways_pass() {
        refused_in_a_test(
            "method\tstd::process::Command::output\tcrates/atomos-testd/src/answer/running.rs\teverywhere\ta program run to its end is waited for within a bound (\u{a7}5d rule 35)\nmethod\tstd::process::Command::status\t-\teverywhere\ta program run to its end is waited for within a bound (\u{a7}5d rule 35)\nmethod\tstd::process::Child::wait_with_output\tcrates/atomos-engine/src/sandbox/mod.rs\teverywhere\ta program run to its end is waited for within a bound (\u{a7}5d rule 35)\n",
            &[
                (
                    "crates/atomos-testd/src/answer/running.rs",
                    "#[expect(clippy::disallowed_methods, reason = \"the daemon's answer, a product's program and no test's\")]\npub(super) fn date_of(zone: Option<&str>) -> Result<std::process::Output, std::io::Error> {\n    dated(zone).output()\n}\n",
                ),
                (
                    "crates/atomos-engine/src/sandbox/mod.rs",
                    "#[expect(clippy::disallowed_methods, reason = \"the sandbox's one start of a program; no test's\")]\nfn ended(child: std::process::Child) -> Result<std::process::Output, std::io::Error> {\n    child.wait_with_output()\n}\n",
                ),
            ],
            "use std::process::Command;\n\n#[expect(clippy::disallowed_methods, reason = \"waited for to its end\")]\nfn ran(mut command: Command) {\n    let _ = command.output();\n    let _ = command.status();\n    let _ = command.spawn().map(std::process::Child::wait_with_output);\n}\n",
            3,
        );
    }

    /// Verifies: REQ-CI-645. Technique: fault-injection. Oracle: specification.
    ///
    /// A program a test started, waited for without an end of its own: the
    /// rows of `std::process::Child::wait` and `std::process::Child::try_wait`
    /// grant a test nothing -- its ways are `atomos_testkit::run::reaped`,
    /// `finished` and `stopped`, which end their wait within a Timeout
    /// category or kill first -- and grant the kit's own reaping and the
    /// QEMU machine's look at its end, which pass where they lift the lint.
    /// A test that waits and looks under a lift of its own is found at the
    /// lift's line.
    #[test]
    fn a_wait_of_a_test_s_own_for_its_program_is_refused_and_the_kit_s_ways_pass() {
        refused_in_a_test(
            "method\tstd::process::Child::wait\tcrates/atomos-testkit/src/run.rs\teverywhere\ta program a test started is reaped through run (\u{a7}5d rule 35)\nmethod\tstd::process::Child::try_wait\tcrates/atomos-testkit/src/qemu/mod.rs\teverywhere\ta program a test started is reaped through run (\u{a7}5d rule 35)\n",
            &[
                (
                    "crates/atomos-testkit/src/run.rs",
                    "#[expect(clippy::disallowed_methods, reason = \"the kit's one reaping, once the program ended or was killed\")]\npub fn stopped(child: &mut std::process::Child) {\n    let _ = child.kill();\n    let _ = child.wait();\n}\n",
                ),
                (
                    "crates/atomos-testkit/src/qemu/mod.rs",
                    "#[expect(clippy::disallowed_methods, reason = \"QEMU's end, waited for on its pidfd, asked without a wait\")]\nfn gone(guest: &mut std::process::Child) -> bool {\n    matches!(guest.try_wait(), Ok(Some(_)))\n}\n",
                ),
            ],
            "#[expect(clippy::disallowed_methods, reason = \"its end, however long\")]\nfn waited(mut child: std::process::Child) {\n    while child.try_wait().is_ok_and(|ended| ended.is_none()) {}\n    let _ = child.wait();\n}\n",
            1,
        );
    }

    /// Verifies: REQ-CI-646. Technique: fault-injection. Oracle: specification.
    ///
    /// A mode or a copy a test makes itself: the rows of
    /// `std::os::unix::fs::PermissionsExt::from_mode`,
    /// `std::os::unix::fs::OpenOptionsExt::mode` and `std::fs::copy` grant
    /// the construction, `atomos_testkit::mode`, which passes where it lifts
    /// the lint and names `copy`, and the row of
    /// `std::os::unix::fs::PermissionsExt::set_mode` no file. A test that
    /// calls all four under a lift of its own is found at the lift's line,
    /// and its `std::fs::copy` where the lift names it.
    #[test]
    fn a_mode_or_a_copy_a_test_makes_itself_is_refused_and_the_construction_passes() {
        refused_in_a_test(
            "method\tstd::os::unix::fs::PermissionsExt::from_mode\tcrates/atomos-testkit/src/mode.rs\teverywhere\ta test gives a file its mode through mode (\u{a7}5d rule 36)\nmethod\tstd::os::unix::fs::PermissionsExt::set_mode\t-\teverywhere\ta test gives a file its mode through mode (\u{a7}5d rule 36)\nmethod\tstd::os::unix::fs::OpenOptionsExt::mode\tcrates/atomos-testkit/src/mode.rs\teverywhere\ta test gives a file its mode through mode (\u{a7}5d rule 36)\nmethod\tstd::fs::copy\tcrates/atomos-testkit/src/mode.rs\teverywhere\ta test copies a file through mode::copied (\u{a7}5d rule 36)\n",
            &[(
                "crates/atomos-testkit/src/mode.rs",
                "use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};\n\n#[expect(clippy::disallowed_methods, reason = \"the one way a test gives a path its mode or copies a file\")]\nfn made(from: &std::path::Path, to: &std::path::Path) {\n    let _ = std::fs::Permissions::from_mode(0o644);\n    let _ = std::fs::OpenOptions::new().mode(0o600);\n    let _ = std::fs::copy(from, to);\n}\n",
            )],
            "use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};\n\n#[expect(clippy::disallowed_methods, reason = \"a mode of its own\")]\nfn made(from: &std::path::Path, to: &std::path::Path, mut permissions: std::fs::Permissions) {\n    permissions.set_mode(0o755);\n    let _ = std::fs::Permissions::from_mode(0o755);\n    let _ = std::fs::OpenOptions::new().mode(0o755);\n    let _ = std::fs::copy(from, to);\n}\n",
            3,
        );
    }

    /// Verifies: REQ-CI-647. Technique: fault-injection. Oracle: specification.
    ///
    /// A timed wait of a test's own: the rows of
    /// `std::sync::mpsc::Receiver::recv_timeout`,
    /// `std::sync::Condvar::wait_timeout_while` and
    /// `std::net::TcpStream::connect_timeout` grant the construction,
    /// `atomos_testkit::waited`, which passes where it lifts the lint, and
    /// the rows of `std::sync::Condvar::wait_timeout` and
    /// `std::sync::Condvar::wait_timeout_ms` no file. A test the rows do not
    /// name, which calls all five under a lift of its own, is found at the
    /// lift's line.
    #[test]
    fn a_timed_wait_of_a_test_s_own_is_refused_and_the_construction_passes() {
        let reason = "a wait with a bound takes a Timeout category (\u{a7}5d rule 35)";
        let rows = [
            (
                "std::sync::mpsc::Receiver::recv_timeout",
                "crates/atomos-testkit/src/waited.rs",
            ),
            ("std::sync::Condvar::wait_timeout", "-"),
            (
                "std::sync::Condvar::wait_timeout_while",
                "crates/atomos-testkit/src/waited.rs",
            ),
            ("std::sync::Condvar::wait_timeout_ms", "-"),
            (
                "std::net::TcpStream::connect_timeout",
                "crates/atomos-testkit/src/waited.rs",
            ),
        ]
        .map(|(item, owners)| format!("method\t{item}\t{owners}\teverywhere\t{reason}\n"))
        .concat();
        refused_in_a_test(
            &rows,
            &[(
                "crates/atomos-testkit/src/waited.rs",
                "use std::net::{SocketAddr, TcpStream};\nuse std::sync::mpsc::Receiver;\nuse std::sync::{Condvar, Mutex};\nuse std::time::Duration;\n\n#[expect(clippy::disallowed_methods, reason = \"the test kit's timed waits, each bound a Timeout category's\")]\nfn waits(receiver: &Receiver<()>, condvar: &Condvar, lock: &Mutex<bool>, address: &SocketAddr, bound: Duration) {\n    let _ = receiver.recv_timeout(bound);\n    let _ = lock.lock().map(|guard| condvar.wait_timeout_while(guard, bound, |held| !*held));\n    let _ = TcpStream::connect_timeout(address, bound);\n}\n",
            )],
            "use std::net::{SocketAddr, TcpStream};\nuse std::sync::mpsc::Receiver;\nuse std::sync::{Condvar, Mutex};\nuse std::time::Duration;\n\n#[expect(clippy::disallowed_methods, reason = \"a bound of its own\")]\nfn waits(receiver: &Receiver<()>, condvar: &Condvar, lock: &Mutex<bool>, address: &SocketAddr) {\n    let bound = Duration::from_secs(1);\n    let _ = receiver.recv_timeout(bound);\n    let _ = lock.lock().map(|guard| condvar.wait_timeout(guard, bound));\n    let _ = lock.lock().map(|guard| condvar.wait_timeout_while(guard, bound, |held| !*held));\n    let _ = lock.lock().map(|guard| condvar.wait_timeout_ms(guard, 1000));\n    let _ = TcpStream::connect_timeout(address, bound);\n}\n",
            6,
        );
    }
}
