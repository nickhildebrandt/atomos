// SPDX-License-Identifier: Apache-2.0

//! What the coverage stage holds a crate's lines to, read from the tree
//! (CONTRIBUTING §7, "Every line is covered"; decision 0358): which lines
//! of a crate's source are test code and measure nothing of the product,
//! and the three lists that say where a line may stay uncovered.
//!
//! - **Test code** is left out of the measurement: a file the compiler
//!   takes into a test build alone (the one predicate of
//!   `atomos_conformance::test_code`), and within any other file every item, field,
//!   variant, arm, statement or expression a test's attributes mark --
//!   `#[test]`, or a `cfg` whose predicate holds only in a test build --
//!   from its first attribute's line to its last token's, read by `syn` as
//!   the compiler reads it.
//! - **The lists**, each read by the lists' one reader (CONTRIBUTING §10,
//!   C-LISTS-1): the exceptions ([`EXCEPTIONS`]), code no test outside a
//!   running machine reaches, a whole file or the lines its `lines:`
//!   column names; the machines' list ([`MACHINES`]), code only a running
//!   machine reaches whose machines the release tier measures; and the
//!   gaps ([`GAPS`]), what each file was short by when the rule came in --
//!   no grant, but the whole tree's measure, which only falls. And the
//!   core ([`CORE`]), held to every line and on no list.
//!
//! - **The property tests**, which the measurement leaves out by their
//!   names, each a name no other test holds ([`properties`], C-TESTCODE-23).
//!
//! What a run measured is judged against them by the driver
//! (`atomos_ci::coverage`).

pub mod properties;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use atomos_tsv::declaration::declared;
use atomos_tsv::list::{Row, rows};
use syn::spanned::Spanned as _;
use syn::visit::Visit;

use crate::Tree;
use crate::syntax::{self, is_test};
use crate::test_code::TestCode;

/// The gaps: each file measured short of every line, and by how many.
pub const GAPS: &str = "ci/coverage-gaps.tsv";

/// The exceptions: code no test outside a running machine reaches.
pub const EXCEPTIONS: &str = "ci/coverage-exceptions.tsv";

/// The machines' list: code only a running machine reaches, measured in
/// the release tier's machines.
pub const MACHINES: &str = "ci/coverage-machines.tsv";

/// The core, held to every line.
pub const CORE: &str = "ci/core-paths.tsv";

/// The regions each critical file may keep unrun where the lines cannot
/// see them (section 7a rule 11, roadmap M0.132): what each was
/// measured short by when the rule came in, which only falls.
pub const REGIONS: &str = "ci/coverage-regions.tsv";

/// The places the coverage reads of a tree: its lists, the table of
/// levels that says which files are critical, and the crates.
pub const PLACES: &[&str] = &[
    GAPS,
    EXCEPTIONS,
    MACHINES,
    CORE,
    REGIONS,
    crate::specification::README,
    "crates/",
];

/// Which lines of a file are test code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TestLines {
    /// The whole file: the compiler takes it into a test build alone.
    File,
    /// The lines of the items a test's attributes mark, each from one.
    Lines(BTreeSet<usize>),
}

impl TestLines {
    /// Whether `line` is test code.
    #[must_use]
    pub fn holds(&self, line: usize) -> bool {
        match self {
            Self::File => true,
            Self::Lines(lines) => lines.contains(&line),
        }
    }
}

/// The test code of a tree's crates, read once from its module graph.
#[derive(Debug, Clone)]
pub struct Marking {
    /// Every file of the crates that is test code, read once in a run of
    /// the rules however many ask (`TestCode::of`).
    code: Arc<TestCode>,
}

impl Marking {
    /// The test code of the crates `tree` holds.
    #[must_use]
    pub fn of(tree: &Tree) -> Self {
        Self {
            code: TestCode::of(tree),
        }
    }

    /// The lines of the file at `path`, of `bytes`, that are test code; or
    /// why the file is no Rust that reads.
    ///
    /// # Errors
    ///
    /// The file is no Rust `syn` reads, said as the compiler would.
    pub fn test_lines(&self, path: &str, bytes: &[u8]) -> Result<TestLines, Unread> {
        if self.code.is_test_code(path) {
            return Ok(TestLines::File);
        }
        let file = syntax::read(path, bytes, "\u{a7}7").map_err(|finding| Unread::Rust {
            why: finding.message,
        })?;
        let mut marked = Marked::default();
        marked.visit_file(&file);
        Ok(TestLines::Lines(marked.lines))
    }
}

/// Why a file's test code could not be marked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// The file is no Rust the compiler reads: where and why, as the
    /// syntax's reader says it.
    #[error("{why}")]
    Rust {
        /// The reader's words.
        why: String,
    },
}

/// The lines a test's attributes mark, gathered from a file's syntax.
#[derive(Debug, Default)]
struct Marked {
    /// Every line marked.
    lines: BTreeSet<usize>,
}

impl Marked {
    /// `node`'s lines marked where `attributes` make it a test's: true
    /// where they did, and nothing within it is to be visited.
    fn marks(&mut self, attributes: &[syn::Attribute], node: &impl syn::spanned::Spanned) -> bool {
        if !is_test(attributes) {
            return false;
        }
        let span = node.span();
        let first = attributes
            .iter()
            .map(|attribute| attribute.span().start().line)
            .chain([span.start().line])
            .min()
            .unwrap_or(span.start().line);
        self.lines.extend(first..=span.end().line);
        true
    }
}

/// Each kind of node a test's attributes can mark: marked whole, or
/// visited within.
macro_rules! marking {
    ($($visit:ident: $node:ty => $walk:path;)*) => {
        impl<'ast> Visit<'ast> for Marked {
            $(
                fn $visit(&mut self, node: &'ast $node) {
                    if !self.marks(&node.attrs, node) {
                        $walk(self, node);
                    }
                }
            )*
        }
    };
}

marking! {
    visit_item_const: syn::ItemConst => syn::visit::visit_item_const;
    visit_item_enum: syn::ItemEnum => syn::visit::visit_item_enum;
    visit_item_extern_crate: syn::ItemExternCrate => syn::visit::visit_item_extern_crate;
    visit_item_fn: syn::ItemFn => syn::visit::visit_item_fn;
    visit_item_foreign_mod: syn::ItemForeignMod => syn::visit::visit_item_foreign_mod;
    visit_item_impl: syn::ItemImpl => syn::visit::visit_item_impl;
    visit_item_macro: syn::ItemMacro => syn::visit::visit_item_macro;
    visit_item_mod: syn::ItemMod => syn::visit::visit_item_mod;
    visit_item_static: syn::ItemStatic => syn::visit::visit_item_static;
    visit_item_struct: syn::ItemStruct => syn::visit::visit_item_struct;
    visit_item_trait: syn::ItemTrait => syn::visit::visit_item_trait;
    visit_item_trait_alias: syn::ItemTraitAlias => syn::visit::visit_item_trait_alias;
    visit_item_type: syn::ItemType => syn::visit::visit_item_type;
    visit_item_union: syn::ItemUnion => syn::visit::visit_item_union;
    visit_item_use: syn::ItemUse => syn::visit::visit_item_use;
    visit_impl_item_const: syn::ImplItemConst => syn::visit::visit_impl_item_const;
    visit_impl_item_fn: syn::ImplItemFn => syn::visit::visit_impl_item_fn;
    visit_impl_item_macro: syn::ImplItemMacro => syn::visit::visit_impl_item_macro;
    visit_impl_item_type: syn::ImplItemType => syn::visit::visit_impl_item_type;
    visit_trait_item_const: syn::TraitItemConst => syn::visit::visit_trait_item_const;
    visit_trait_item_fn: syn::TraitItemFn => syn::visit::visit_trait_item_fn;
    visit_trait_item_macro: syn::TraitItemMacro => syn::visit::visit_trait_item_macro;
    visit_trait_item_type: syn::TraitItemType => syn::visit::visit_trait_item_type;
    visit_foreign_item_fn: syn::ForeignItemFn => syn::visit::visit_foreign_item_fn;
    visit_foreign_item_static: syn::ForeignItemStatic => syn::visit::visit_foreign_item_static;
    visit_field: syn::Field => syn::visit::visit_field;
    visit_variant: syn::Variant => syn::visit::visit_variant;
    visit_arm: syn::Arm => syn::visit::visit_arm;
    visit_field_value: syn::FieldValue => syn::visit::visit_field_value;
    visit_local: syn::Local => syn::visit::visit_local;
    visit_stmt_macro: syn::StmtMacro => syn::visit::visit_stmt_macro;
    visit_expr_block: syn::ExprBlock => syn::visit::visit_expr_block;
    visit_expr_call: syn::ExprCall => syn::visit::visit_expr_call;
    visit_expr_method_call: syn::ExprMethodCall => syn::visit::visit_expr_method_call;
    visit_expr_macro: syn::ExprMacro => syn::visit::visit_expr_macro;
}

/// What an exception excepts of its file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Excepted {
    /// Every line: a row whose scope is `whole`.
    File,
    /// The lines its `lines:` column names, each from one.
    Lines(BTreeSet<usize>),
}

/// A row of the gaps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gap {
    /// The lines the file may be short by.
    pub lines: u64,
    /// Whether a test reaches the file by its timing: `varies:`.
    pub varies: bool,
    /// Its keyed columns and its grant, as written, which a written list
    /// keeps: `varies:`, `open:`, `granted:`.
    pub kept: Vec<String>,
}

/// A row of the machines' list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    /// The lines the file may be short by with its machines' tests.
    pub lines: u64,
    /// Whether its machines reach it by their timing: `varies:`.
    pub varies: bool,
    /// The lines it names, where its `lines:` column narrows it to them
    /// (Q-708, the coordinator's of 2026-12-29): those alone excused where
    /// no machine runs, each to be run where the machines do, and its
    /// file's other lines its gap's or held to 100 %; `None` for a row of
    /// the whole file.
    pub named: Option<BTreeSet<usize>>,
}

/// The three lists and the core, read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Lists {
    /// The gaps, by file.
    pub gaps: BTreeMap<String, Gap>,
    /// The exceptions, by file.
    pub exceptions: BTreeMap<String, Excepted>,
    /// The machines' list, by file.
    pub machines: BTreeMap<String, Machine>,
    /// The core's files.
    pub core: BTreeSet<String>,
    /// The regions each critical file may keep unrun, by file.
    pub regions: BTreeMap<String, u64>,
}

impl Lists {
    /// The lists `tree` holds, and apart, every row or list that does not
    /// read, said by its list and line: a list that is not there is one of
    /// none.
    #[must_use]
    pub fn read(tree: &Tree) -> (Self, Vec<String>) {
        let mut lists = Self::default();
        let mut wrong = Vec::new();
        for row in listed(tree, GAPS, &mut wrong) {
            let kept: Vec<String> = row
                .keyed
                .iter()
                .cloned()
                .chain(row.granted.iter().map(|grant| format!("granted: {grant}")))
                .collect();
            let gap = Gap {
                lines: row.figure.as_ref().map_or(0, |(_, lines)| *lines),
                varies: row.keyed.iter().any(|keyed| keyed.starts_with("varies:")),
                kept,
            };
            once(&mut lists.gaps, GAPS, &row, gap, &mut wrong);
        }
        for row in listed(tree, EXCEPTIONS, &mut wrong) {
            // Every row names its scope: `whole`, or the lines it excepts;
            // a row that names none is refused, never read as the whole
            // file (C-LISTS-1; archreview-r29 R29-9).
            let excepted = match row
                .keyed
                .iter()
                .find_map(|keyed| keyed.strip_prefix("lines: "))
            {
                None if row.whole => Ok(Excepted::File),
                None => Err(format!(
                    "{EXCEPTIONS}:{}: the exception {} names no scope: write `{}` for its whole \
                     file, or `lines: <a>-<b>,<c>` for the lines it excepts",
                    row.line,
                    row.first,
                    atomos_tsv::list::WHOLE
                )),
                Some(said) => numbers(said).map(Excepted::Lines).ok_or_else(|| {
                    format!(
                        "{EXCEPTIONS}:{}: the exception {} names its lines wrongly: write \
                         `lines: <a>-<b>,<c>`, each from one, a range rising",
                        row.line, row.first
                    )
                }),
            };
            match excepted {
                Ok(excepted) => once(
                    &mut lists.exceptions,
                    EXCEPTIONS,
                    &row,
                    excepted,
                    &mut wrong,
                ),
                Err(said) => wrong.push(said),
            }
        }
        for row in listed(tree, MACHINES, &mut wrong) {
            let lines = row.figure.as_ref().map_or(0, |(_, lines)| *lines);
            let named = row
                .keyed
                .iter()
                .find_map(|keyed| keyed.strip_prefix("lines: "))
                .map(|said| {
                    numbers(said).ok_or_else(|| {
                        format!(
                            "{MACHINES}:{}: the row of {} names its lines wrongly: write \
                             `lines: <a>-<b>,<c>`, each from one, a range rising",
                            row.line, row.first
                        )
                    })
                })
                .transpose();
            match named {
                // A row of named lines leaves none of them to its machines.
                Ok(Some(_)) if lines != 0 => wrong.push(format!(
                    "{MACHINES}:{}: the row of {} names its lines and allows {lines} of them \
                     short: a row of named lines has each run by its machines, its figure 0",
                    row.line, row.first
                )),
                Ok(named) => {
                    let machine = Machine {
                        lines,
                        varies: row.keyed.iter().any(|keyed| keyed.starts_with("varies:")),
                        named,
                    };
                    once(&mut lists.machines, MACHINES, &row, machine, &mut wrong);
                }
                Err(said) => wrong.push(said),
            }
        }
        for row in listed(tree, REGIONS, &mut wrong) {
            let regions = row.figure.as_ref().map_or(0, |(_, regions)| *regions);
            once(&mut lists.regions, REGIONS, &row, regions, &mut wrong);
        }
        lists.core = listed(tree, CORE, &mut wrong)
            .into_iter()
            .map(|row| row.first)
            .collect();
        (lists, wrong)
    }
}

/// `value` kept for `row`'s file in `list`, `named` the list's path; a
/// file listed twice said in `wrong`.
fn once<T>(
    list: &mut BTreeMap<String, T>,
    named: &str,
    row: &Row,
    value: T,
    wrong: &mut Vec<String>,
) {
    if list.insert(row.first.clone(), value).is_some() {
        wrong.push(format!(
            "{named}:{}: {} is listed twice: a file is one row",
            row.line, row.first
        ));
    }
}

/// The rows of the list at `path` of `tree`, read by the lists' one
/// reader; every place it does not read said in `wrong`.
fn listed(tree: &Tree, path: &str, wrong: &mut Vec<String>) -> Vec<Row> {
    let Some(bytes) = tree.file(path) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(bytes);
    let declaration = match declared(&text, path == GAPS || path == REGIONS) {
        Ok(declaration) => declaration,
        Err(malformed) => {
            wrong.extend(
                malformed
                    .into_iter()
                    .map(|(line, why)| format!("{path}:{line}: {why}")),
            );
            return Vec::new();
        }
    };
    let (rows, misread) = rows(&text, &declaration);
    wrong.extend(
        misread
            .into_iter()
            .map(|(line, why)| format!("{path}:{line}: {why}")),
    );
    rows
}

/// The lines `said` names -- `130-134,140` or `48`, each from one, a range
/// rising -- or none where it names them wrongly.
#[must_use]
pub fn numbers(said: &str) -> Option<BTreeSet<usize>> {
    let mut lines = BTreeSet::new();
    for part in said.split(',') {
        let part = part.trim();
        let (start, end) = part.split_once('-').unwrap_or((part, part));
        let number = |text: &str| {
            text.parse::<usize>()
                .ok()
                .filter(|number| *number > 0 && text.bytes().all(|byte| byte.is_ascii_digit()))
        };
        let (start, end) = (number(start)?, number(end)?);
        if end < start {
            return None;
        }
        lines.extend(start..=end);
    }
    Some(lines)
}

/// Line numbers said as runs: `3, 7-9`.
#[must_use]
pub fn ranges(numbers: &BTreeSet<usize>) -> String {
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for number in numbers {
        match runs.last_mut() {
            Some((_, end)) if *end + 1 == *number => *end = *number,
            _ => runs.push((*number, *number)),
        }
    }
    runs.iter()
        .map(|(start, end)| {
            if start == end {
                start.to_string()
            } else {
                format!("{start}-{end}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The gaps' list as written from a measurement: its header, then a row
/// for each file of `uncovered` short of a line, on no other list but a
/// row of the machines' list that names its lines -- whose file `uncovered`
/// counts short by the lines outside them -- nor in the core, keeping what `lists`' row of it said of its timing,
/// its row and its grant -- and, for a file that varies, the larger of the
/// lines measured and the lines its row allowed.
#[must_use]
pub fn written_gaps(uncovered: &BTreeMap<String, u64>, lists: &Lists) -> String {
    let mut text = String::from(
        "# Each file measured short of 100 % line coverage, and the uncovered\n\
         # lines it may keep -- only ever fewer (CONTRIBUTING.md 7, M0.8). A third\n\
         # column, `varies: <why>`, for a file a test reaches by its timing, or\n\
         # `open: <row>`, for lines a later row of the roadmap is to cover.\n\
         # @generated by cargo xtask build coverage-gaps.\n\
         # The whole tree's measure, judged against this list where the whole\n\
         # tree is (the release tier, and the daily run on develop); a landing\n\
         # judges its own lines alone, and a row is no grant to them (decision\n\
         # 0358). Exceptions: each row admits lines short of 100 %; whether each\n\
         # becomes a debt is the owner's question F-C3, and until then a crate's\n\
         # lines only fall, summed with the machines' list's, but by the owner's\n\
         # grant, `granted: Q-<n>` at the row's end (C-LISTS-2).\n\
         # kind: exceptions\n\
         # columns:\tpath\t#lines\t[varies:]\t[open:]\n",
    );
    for (path, lines) in uncovered {
        if *lines == 0
            || lists.exceptions.contains_key(path)
            || lists
                .machines
                .get(path)
                .is_some_and(|machine| machine.named.is_none())
            || lists.core.contains(path)
        {
            continue;
        }
        let row = lists.gaps.get(path);
        let lines = match row {
            Some(gap) if gap.varies => (*lines).max(gap.lines),
            _ => *lines,
        };
        let mut columns = vec![path.clone(), lines.to_string()];
        columns.extend(row.map_or_else(Vec::new, |gap| gap.kept.clone()));
        text.push_str(&columns.join("\t"));
        text.push('\n');
    }
    text
}

/// The regions' list as written from a measurement, `unrun` each critical
/// file's regions no test ran that the lines cannot see: its header, then
/// a row for each file short of one.
#[must_use]
pub fn written_regions(unrun: &BTreeMap<String, u64>) -> String {
    let mut text = String::from(
        "# Each critical file measured short of every region -- the regions no\n\
         # test runs on lines that run, which line coverage cannot see -- and the\n\
         # regions it may keep unrun, only ever fewer (CONTRIBUTING.md 7a rule 11;\n\
         # decision 0259 section 6; roadmap M0.132).\n\
         # @generated by cargo xtask build coverage-gaps.\n\
         # The whole tree's measure, judged against this list where the whole\n\
         # tree is; a landing judges the regions of its own lines alone, and a\n\
         # row is no grant to them. A file is critical by the table of levels\n\
         # of docs/specification/README.md.\n\
         # kind: exceptions\n\
         # columns:\tpath\t#regions\n\
         # subjects:\tpath: path\n",
    );
    for (path, regions) in unrun.iter().filter(|(_, regions)| **regions > 0) {
        text.push_str(&[path.clone(), regions.to_string()].join("\t"));
        text.push('\n');
    }
    text
}

#[cfg(test)]
mod tests;
