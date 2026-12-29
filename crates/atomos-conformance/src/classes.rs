// SPDX-License-Identifier: Apache-2.0

//! A rule's class, said by what it tests (decision 0412 point 10; decision
//! 0279 §2, as amended 2026-12-27 and 2026-12-29; CONTRIBUTING §7a rule
//! 19).
//!
//! A rule's class was its own word: every rule said P, C, T, B or S, and
//! the two classes 0279 counts as debts -- R, a scan for a forbidden text,
//! and H, one incident's symptom -- stood empty while rules of both kinds
//! stood among the rest. The class is now held by what the rule names:
//!
//! - **A construction names what it tests** ([`Class::Construction`]): an
//!   item of a crate, a row of the owner table, a lint the workspace's
//!   manifest denies. The rule [`RULE`] (C-RULES-2) finds each in the tree:
//!   the item through the modules of its crate, the row by its kind and
//!   item in `ci/owners.tsv`, the lint at `deny` or `forbid` in the root
//!   manifest's `[workspace.lints]`. That a construction names one at all
//!   the crate holds when it compiles ([`crate::registry`]). That the
//!   construction is found is held, not that the rule's check reads it:
//!   which construction a rule tests stays its author's word and review's.
//! - **A rule that reads a literal text names it** ([`Rule::spellings`]),
//!   each with why no construction reaches it -- data no type reaches -- or
//!   as a debt. Which texts a rule reads is no word of its own either: the
//!   registry's test renames, in each of the rule's cases, the words its
//!   files hold, every place a word stands at once, and a word whose new
//!   name turns a breaker into a passer, or a passer into a breaker, is a
//!   text the rule reads (this module's tests, `read`). A consistent
//!   renaming keeps every relation the tree's files hold among themselves,
//!   so that a rule that holds the tree to its own tables answers the same;
//!   only a rule that knows a text of its own answers otherwise. The test
//!   holds each rule's spellings to what its cases show, both ways, and a
//!   spelling with no reason makes its rule a debt.
//! - **A debt is a row** of `ci/rule-debts.tsv` ([`DEBTS`], a list of
//!   exceptions: its last day and the roadmap row whose work converts the
//!   rule). [`RULE`] holds every rule of [`Class::Scan`] and
//!   [`Class::Historical`] to its row and every row to such a rule, and
//!   C-LISTS-1 the rows' days and carriers.
//!
//! What a renaming leaves alone, and so what the test cannot see a rule
//! read: the language's keywords, which no rule but the compiler defines;
//! the words of the paths of the case's files and of the places the rule
//! reads, which tie a file's text to where it lies; the registry's rules'
//! ids, and, for C-RULES-2 alone, the constructions the registry names,
//! the oracle it holds the tree to; the words of a list's comment and
//! declaration lines and a debt's columns, which atomos-tsv, the lists' one
//! reader, reads; a word that begins with a digit or follows a backslash,
//! a number's or an escape's; and words of fewer than two letters. Where
//! two words each renamed alone change the answer, the test sees one of
//! them, a rule's own spelling first; and a text the rule reads that its
//! cases never hold it cannot see at all: the rule's cases are its
//! specification (decision 0279 §1), and a spelling no case holds is one
//! no breaker proves.
//!
//! A text a construction reaches is one that a type, an owners row, a lint
//! or a positive oracle -- a whole stated, a dictionary -- would refuse or
//! make needless, so that the rule's list of texts could go: a rule that
//! refuses such a text is a debt. A text the rule reads to know a form --
//! a name of the language, of a library's macro or of the workspace's own
//! item, read in the syntax tree before any type resolves (decision 0279
//! §3: stage 1 reads the tree without a build), a key of a file's format,
//! a word of a page -- or whose subject is a name a person chose, is
//! reached by none, and says so ([`SYNTAX`] and the reasons beside it).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use atomos_tsv::list;

use crate::listed::Listed;
use crate::syntax;
use crate::{
    CHANGE_RULES, Case, Class, Construction, Finding, RULES, Reach, Reads, Rule, Set, Spelling,
    Tree,
};

/// The id of [`RULE`] (decision 0279).
const ID: &str = "C-RULES-2";

/// The list of the rules that are debts.
pub(crate) const DEBTS: &str = "ci/rule-debts.tsv";

/// The columns [`DEBTS`] declares.
const DEBT_COLUMNS: [&str; 2] = ["rule", "why"];

/// The owner table, whose rows a construction may name.
const OWNERS: &str = "ci/owners.tsv";

/// The root of the crate whose registry the rule holds to the tree.
const REGISTRY_ROOT: &str = "crates/atomos-conformance/src/lib.rs";

/// The root manifest, whose `[workspace.lints]` a construction may name.
const MANIFEST: &str = "Cargo.toml";

/// Where the crates are, whose items a construction may name.
const CRATES: &str = "crates/";

/// The crate of the checks themselves: an item of it is no construction,
/// for a check is what a construction makes needless (decision 0412 point
/// 10).
const CHECKS: &str = "atomos_conformance";

/// cargo-deny's configuration, whose bans a construction may name.
const DENY: &str = "deny.toml";

/// The script whose clippy stage denies lints on its command line.
const LEGACY: &str = "ci/legacy.sh";

/// The line that opens the clippy stage's function in [`LEGACY`].
const CLIPPY_STAGE: &str = "stage_clippy() {";

/// The driver's plan, whose jobs' arguments deny lints too.
const PLAN: &str = "crates/atomos-ci/src/plan.rs";

/// What the rule reads.
const PLACES: &[&str] = &[CRATES, MANIFEST, OWNERS, DEBTS, DENY, LEGACY];

/// How a row of the debts' list is written, for a finding that says it.
const FORM: &str = "<rule>, a tab, until: <YYYY-MM-DD>, a tab, row: M<n>.<k>, a tab, then why";

/// Why no construction reaches a name of the language or its standard
/// library that a rule reads to know a form.
pub(crate) const SYNTAX: &str = "a name of Rust or of its standard library, read in the syntax \
                                 tree to know a form before any type resolves (decision 0279 \
                                 \u{a7}3); no lint holds the form";

/// Why no construction reaches a name of a library's macro or attribute.
pub(crate) const LIBRARY: &str = "a name of a library's macro, derive or attribute, read before \
                                  it expands, where no type is yet";

/// Why no construction reaches a name of the workspace's own item that a
/// rule recognises a form by.
pub(crate) const OWN_ITEM: &str = "a name of the workspace's own item, by which the rule knows a \
                                   form in the syntax tree before any type resolves (decision \
                                   0279 \u{a7}3)";

/// Why no construction reaches the subject of a rule of names.
pub(crate) const NAMED: &str = "the rule's subject is a name a person chose, which no type \
                                chooses (\u{a7}5d rules 14 to 19)";

/// Why no construction reaches a word of Cargo's files.
pub(crate) const CARGO: &str = "a key, a name or a directory of Cargo's manifest and layout, read \
                                as Cargo reads them: a file's text no type of the workspace \
                                reaches";

/// Why no construction reaches a word of a page or a list of ours.
pub(crate) const PAGE: &str = "a word of the form of a page or a list of ours -- Markdown, a \
                               row, a mark -- which no type reaches";

/// Why no construction reaches a word of another program's file.
pub(crate) const FOREIGN: &str = "a word of another program's file -- a unit's, a stylesheet, an \
                                  interface definition, a settings schema, a tool's marker -- \
                                  which no type of the workspace reaches";

/// A rule of the registry, of either list, as this rule reads it.
#[derive(Debug, Clone, Copy)]
struct Registered {
    id: &'static str,
    class: Class,
}

/// Every rule of the registry, of both lists, by its id and class.
fn registered() -> Vec<Registered> {
    RULES
        .iter()
        .map(|rule| Registered {
            id: rule.id,
            class: rule.class,
        })
        .chain(CHANGE_RULES.iter().map(|rule| Registered {
            id: rule.id,
            class: rule.class,
        }))
        .collect()
}

/// A finding of the rule.
fn finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// Every place where `tree` does not hold what a rule of the registry says
/// of its class.
fn check(tree: &Tree) -> Vec<Finding> {
    // The registry is the conformance crate's: a tree without its root --
    // an index made up for a test of the driver -- holds no registry to be
    // held.
    if tree.file(REGISTRY_ROOT).is_none() {
        return Vec::new();
    }
    judged(&registered(), tree)
}

/// Every place where `tree` does not hold what `rules` say of their
/// classes: a construction a rule names that the tree does not hold, a
/// debt without its row, and a row of no debt.
fn judged(rules: &[Registered], tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for rule in rules {
        if let Class::Construction(named) = rule.class {
            for construction in named {
                if let Construction::Item(path) = *construction
                    && path.split("::").next() == Some(CHECKS)
                {
                    findings.push(finding(
                        REGISTRY_ROOT,
                        0,
                        format!(
                            "{} names `{path}`, an item of the checks' own crate, as the \
                             construction it tests: a check is no construction -- name the type, \
                             owners row, lint or ban that leaves the wrong state unwritten, or \
                             class the rule by what it is (decision 0412 point 10)",
                            rule.id
                        ),
                    ));
                } else if let Some(missing) = unresolved(construction, tree) {
                    findings.push(finding(
                        &missing.0,
                        0,
                        format!(
                            "holds no {}, which {} names as the construction it tests: name \
                             what the rule tests, or restore it",
                            missing.1, rule.id
                        ),
                    ));
                }
            }
        }
    }
    if let Some(absent) = Listed::absent(tree, DEBTS, ID) {
        findings.push(absent);
        return findings;
    }
    let (list, misread) = Listed::read(tree, DEBTS, 1, ID, FORM);
    findings.extend(misread);
    let listed: BTreeMap<&str, usize> = list
        .rows()
        .into_iter()
        .filter_map(|(key, line)| key.first().map(|id| (id.as_str(), line)))
        .collect();
    for rule in rules.iter().filter(|rule| rule.class.is_debt()) {
        if !listed.contains_key(rule.id) {
            findings.push(finding(
                DEBTS,
                0,
                format!(
                    "has no row for {}, a debt of class {}: a debt stands only as a row, its \
                     day and the roadmap row whose work converts it",
                    rule.id,
                    rule.class.letter()
                ),
            ));
        }
    }
    for (id, line) in listed {
        match rules.iter().find(|rule| rule.id == id) {
            Some(rule) if rule.class.is_debt() => {}
            Some(rule) => findings.push(finding(
                DEBTS,
                line,
                format!(
                    "names {id}, whose class is {}, no debt: take the row out, the list only \
                     shrinks",
                    rule.class.letter()
                ),
            )),
            None => findings.push(finding(
                DEBTS,
                line,
                format!("names {id}, a rule of no list: take the row out"),
            )),
        }
    }
    findings
}

/// Where `tree` does not hold `construction`: the file it is sought in --
/// an item's crate's root, the owner table, the root manifest -- and what
/// it lacks, said.
fn unresolved(construction: &Construction, tree: &Tree) -> Option<(String, String)> {
    match *construction {
        Construction::Item(path) => {
            (!item_defined(tree, path)).then(|| (crate_root(tree, path), format!("item `{path}`")))
        }
        Construction::Owner(kind, item) => (!owner_row(tree, kind, item)).then(|| {
            (
                OWNERS.to_owned(),
                format!("row `{kind}\t{item}` of the owner table"),
            )
        }),
        Construction::Lint(lint) => (!lint_denied(tree, lint) && !clippy_stage_denies(tree, lint))
            .then(|| {
                (
                    MANIFEST.to_owned(),
                    format!("lint `{lint}` at deny or forbid, nor the clippy stage's -D"),
                )
            }),
        Construction::Ban(name) => (!banned(tree, name))
            .then(|| (DENY.to_owned(), format!("ban of `{name}` in [bans] deny"))),
    }
}

/// Whether the clippy stage denies `lint` on its command line: `-D`
/// before it among the words of [`LEGACY`]'s `stage_clippy` -- split where
/// the shell splits an array's words, at a space, a parenthesis, `=`, a
/// quote or a line's continuation -- or among the strings of an array of
/// the driver's plan ([`PLAN`]).
fn clippy_stage_denies(tree: &Tree, lint: &str) -> bool {
    let script = String::from_utf8_lossy(tree.file(LEGACY).unwrap_or_default());
    let words: Vec<&str> = script
        .lines()
        .skip_while(|line| !line.starts_with(CLIPPY_STAGE))
        .take_while(|line| *line != "}")
        .flat_map(|line| {
            line.split(|character: char| {
                character.is_whitespace() || matches!(character, '(' | ')' | '=' | '"' | '\\')
            })
        })
        .filter(|word| !word.is_empty())
        .collect();
    if words.windows(2).any(|pair| pair == ["-D", lint]) {
        return true;
    }
    parsed(tree, PLAN).is_some_and(|file| {
        let mut arrays = Arrays::default();
        syn::visit::Visit::visit_file(&mut arrays, &file);
        arrays.0.iter().any(|strings| {
            strings
                .windows(2)
                .any(|pair| pair[0] == "-D" && pair[1] == lint)
        })
    })
}

/// The strings of every array of string literals a file writes, each
/// array's in its order.
#[derive(Default)]
struct Arrays(Vec<Vec<String>>);

impl<'ast> syn::visit::Visit<'ast> for Arrays {
    fn visit_expr_array(&mut self, array: &'ast syn::ExprArray) {
        self.0.push(
            array
                .elems
                .iter()
                .filter_map(|element| match element {
                    syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(text),
                        ..
                    }) => Some(text.value()),
                    _ => None,
                })
                .collect(),
        );
        syn::visit::visit_expr_array(self, array);
    }
}

/// Whether `deny.toml`'s `[bans] deny` holds the crate `name`: an entry
/// that is its name, or a table whose `crate` or `name` is, a version
/// after `@` aside.
fn banned(tree: &Tree, name: &str) -> bool {
    let text = String::from_utf8_lossy(tree.file(DENY).unwrap_or_default());
    let Ok(configuration) = text.parse::<toml::Table>() else {
        return false;
    };
    let named = |spec: &str| spec.split('@').next() == Some(name);
    configuration
        .get("bans")
        .and_then(|bans| bans.get("deny"))
        .and_then(toml::Value::as_array)
        .is_some_and(|entries| {
            entries.iter().any(|entry| match entry {
                toml::Value::String(spec) => named(spec),
                toml::Value::Table(table) => ["crate", "name"].iter().any(|key| {
                    table
                        .get(*key)
                        .and_then(toml::Value::as_str)
                        .is_some_and(named)
                }),
                _ => false,
            })
        })
}

/// The directory of the sources of the crate the item `path` names
/// first, from the root.
fn sources(path: &str) -> String {
    let name = path.split("::").next().unwrap_or_default();
    format!("{CRATES}{}/src/", name.replace('_', "-"))
}

/// The root of the crate the item `path` names first: its library's, or
/// its program's where it has no library.
fn crate_root(tree: &Tree, path: &str) -> String {
    let directory = sources(path);
    let library = format!("{directory}lib.rs");
    if tree.file(&library).is_some() {
        library
    } else {
        format!("{directory}main.rs")
    }
}

/// Whether the owner table holds a row of `kind` for `item`.
fn owner_row(tree: &Tree, kind: &str, item: &str) -> bool {
    let text = String::from_utf8_lossy(tree.file(OWNERS).unwrap_or_default());
    crate::owners::read(&text)
        .0
        .rows
        .iter()
        .any(|row| row.kind.word() == kind && row.item == item)
}

/// Whether the root manifest's `[workspace.lints]` sets `lint` --
/// `<tool>::<name>` -- to `deny` or `forbid`, as a level or a table's
/// `level`.
fn lint_denied(tree: &Tree, lint: &str) -> bool {
    let Some((tool, name)) = lint.split_once("::") else {
        return false;
    };
    let text = String::from_utf8_lossy(tree.file(MANIFEST).unwrap_or_default());
    let Ok(manifest) = text.parse::<toml::Table>() else {
        return false;
    };
    let level = manifest
        .get("workspace")
        .and_then(|workspace| workspace.get("lints"))
        .and_then(|lints| lints.get(tool))
        .and_then(|lints| lints.get(name));
    let level = match level {
        Some(toml::Value::String(level)) => Some(level.as_str()),
        Some(toml::Value::Table(table)) => table.get("level").and_then(toml::Value::as_str),
        _ => None,
    };
    matches!(level, Some("deny" | "forbid"))
}

/// Whether a crate of `tree` defines the item `path` names: its first
/// segment the crate, by its name with `_` for `-`, the segments between
/// its modules from the crate's root -- each inline, or a file of its own
/// -- and its last an item of the last of them, or a function of an `impl`
/// of a type named by the segment before it.
fn item_defined(tree: &Tree, path: &str) -> bool {
    let within: Vec<&str> = path.split("::").skip(1).collect();
    // The root the finding names, and no other: a library that does not
    // parse holds no item, whatever a program beside it holds.
    parsed(tree, &crate_root(tree, path))
        .is_some_and(|file| defined_within(tree, &file.items, &sources(path), &within))
}

/// Whether the module of `items`, whose modules of a file of their own lie
/// in `folder`, defines the item `within` names from it ([`item_defined`]).
fn defined_within(tree: &Tree, items: &[syn::Item], folder: &str, within: &[&str]) -> bool {
    match within {
        [] => false,
        [name] => names_item(items, name),
        [owner, name] if has_method(items, owner, name) => true,
        [module, rest @ ..] => {
            let Some(declared) = items.iter().find_map(|item| match item {
                syn::Item::Mod(declared) if declared.ident == module => Some(declared),
                _ => None,
            }) else {
                return false;
            };
            let below = format!("{folder}{module}/");
            if let Some((_, inline)) = &declared.content {
                return defined_within(tree, inline, &below, rest);
            }
            [format!("{folder}{module}.rs"), format!("{below}mod.rs")]
                .iter()
                .find_map(|file| parsed(tree, file))
                .is_some_and(|file| defined_within(tree, &file.items, &below, rest))
        }
    }
}

/// The file at `path` of `tree`, read as Rust.
fn parsed(tree: &Tree, path: &str) -> Option<std::rc::Rc<syn::File>> {
    syntax::read(path, tree.file(path)?, ID).ok()
}

/// Whether `items` define an item named `name`.
fn names_item(items: &[syn::Item], name: &str) -> bool {
    items.iter().any(|item| {
        let ident = match item {
            syn::Item::Const(item) => &item.ident,
            syn::Item::Enum(item) => &item.ident,
            syn::Item::Fn(item) => &item.sig.ident,
            syn::Item::Static(item) => &item.ident,
            syn::Item::Struct(item) => &item.ident,
            syn::Item::Trait(item) => &item.ident,
            syn::Item::Type(item) => &item.ident,
            syn::Item::Union(item) => &item.ident,
            syn::Item::Macro(item) => match &item.ident {
                Some(ident) => ident,
                None => return false,
            },
            _ => return false,
        };
        ident == name
    })
}

/// Whether `items` hold an `impl` of the type `owner` with a function
/// `name`.
fn has_method(items: &[syn::Item], owner: &str, name: &str) -> bool {
    items.iter().any(|item| match item {
        syn::Item::Impl(block) => {
            let syn::Type::Path(implemented) = block.self_ty.as_ref() else {
                return false;
            };
            implemented
                .path
                .segments
                .last()
                .is_some_and(|segment| segment.ident == owner)
                && block.items.iter().any(|inner| {
                    matches!(inner, syn::ImplItem::Fn(function) if function.sig.ident == name)
                })
        }
        _ => false,
    })
}

/// A tree of [`RULE`]'s cases: every construction the registry's rules
/// name, where the rule finds it, and the list of debts whose rows are
/// `$before`, the registry's debts but the first (`C-BINARIES-1`), then
/// `$after`. Of a row the rule reads its id alone; each stands in the
/// list's form, its day and its carrier as `ci/rule-debts.tsv` writes
/// them. A rule that names another construction, or becomes or stops
/// being a debt, changes this tree too.
macro_rules! held {
    ($($before:literal),* ; $($after:literal),*) => {
        &[
            (REGISTRY_ROOT, "//! The registry.\n"),
            (
                LEGACY,
                "stage_clippy() {\n    local refusals=(-D clippy::disallowed_methods -D \
                 clippy::disallowed_types\n        -D clippy::disallowed_macros)\n}\n",
            ),
            (
                DENY,
                concat!(
                    "[bans]\ndeny = [\n",
                    "    { crate = \"brotli\", wrappers = [\"atomos-a\"] },\n",
                    "    { crate = \"image-webp\", wrappers = [\"atomos-a\"] },\n",
                    "    { crate = \"moxcms\", wrappers = [\"atomos-a\"] },\n",
                    "    { crate = \"netlink-packet-core\", wrappers = [\"atomos-a\"] },\n",
                    "    { crate = \"netlink-packet-route\", wrappers = [\"atomos-a\"] },\n",
                    "    { crate = \"png\", wrappers = [\"atomos-a\"] },\n",
                    "    { crate = \"xcursor\", wrappers = [\"atomos-a\"] },\n",
                    "    { crate = \"zune-jpeg\", wrappers = [\"atomos-a\"] },\n",
                    "]\n",
                ),
            ),
            ("crates/atomos-config/src/lib.rs", "pub mod schema;\n"),
            ("crates/atomos-config/src/schema/mod.rs", "pub mod registry;\n"),
            (
                "crates/atomos-config/src/schema/registry/mod.rs",
                "pub trait Described {}\n",
            ),
            ("crates/atomos-cryptography/src/lib.rs", "pub mod digest;\n"),
            (
                "crates/atomos-cryptography/src/digest.rs",
                "pub struct Framed(State);\n",
            ),
            ("crates/atomos-hardware/src/lib.rs", "pub mod level;\n"),
            (
                "crates/atomos-hardware/src/level.rs",
                "pub const BASELINE: Level = Level::V3;\n",
            ),
            ("crates/atomos-journal/src/lib.rs", "pub mod notify;\n"),
            (
                "crates/atomos-journal/src/notify.rs",
                "pub fn last_words() {}\n",
            ),
            ("crates/atomos-preferences-model/src/lib.rs", "mod value;\n"),
            (
                "crates/atomos-preferences-model/src/value.rs",
                "pub struct Setting<T>(T);\nimpl<T> Setting<T> {\n    pub const fn new() {}\n}\n\
                 pub struct Preference<T>(T);\nimpl<T> Preference<T> {\n    pub const fn new() {}\n}\n",
            ),
            ("crates/atomos-testkit/src/lib.rs", "pub mod shallow;\n"),
            (
                "crates/atomos-testkit/src/shallow.rs",
                "pub fn directory() {}\n",
            ),
            ("crates/atomos-view/src/lib.rs", "mod view;\n"),
            (
                "crates/atomos-view/src/view.rs",
                "pub struct ViewContext<'a, S: 'static, P: 'static = ()>(&'a S, P);\n",
            ),
            (
                DEBTS,
                concat!(
                    "# kind: exceptions\n# columns:\trule\twhy\n",
                    $($before,)*
                    "C-GOLDEN-1\tuntil: 2027-03-29\trow: M0.155\twhy\n",
                    "C-HARDENING-2\tuntil: 2027-03-29\trow: M0.155\twhy\n",
                    "C-HELPERS-3\tuntil: 2027-03-29\trow: M0.155\twhy\n",
                    "C-HELPERS-4\tuntil: 2027-03-29\trow: M0.155\twhy\n",
                    "C-HELPERS-5\tuntil: 2027-03-29\trow: M0.155\twhy\n",
                    "C-JOURNAL-1\tuntil: 2027-03-29\trow: M0.155\twhy\n",
                    "C-MODULES-1\tuntil: 2027-03-29\trow: M0.155\twhy\n",
                    "C-MOTION-1\tuntil: 2027-03-29\trow: M0.155\twhy\n",
                    "C-NAMES-1\tuntil: 2027-03-29\trow: M0.155\twhy\n",
                    "C-PANIC-1\tuntil: 2027-03-29\trow: M0.155\twhy\n",
                    "C-PORTS-1\tuntil: 2027-03-29\trow: M0.155\twhy\n",
                    "C-PROCESS-3\tuntil: 2027-03-29\trow: M0.155\twhy\n",
                    "C-TESTCODE-6\tuntil: 2027-03-29\trow: M24.9\twhy\n",
                    "C-TESTCODE-7\tuntil: 2027-03-29\trow: M0.155\twhy\n",
                    "C-WAITS-1\tuntil: 2027-03-29\trow: M0.155\twhy\n",
                    "R15.3\tuntil: 2027-03-29\trow: M0.155\twhy\n",
                    "R22.61\tuntil: 2027-03-29\trow: M0.155\twhy\n",
                    "R23.4\tuntil: 2027-03-29\trow: M0.155\twhy\n",
                    $($after,)*
                ),
            ),
        ]
    };
}

/// The rule (decision 0412 point 10).
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}7a rule 19",
    holds: "every construction a rule names is in the tree, and no item of the checks' own \
            crate; every rule of a debt's class is a row of ci/rule-debts.tsv, and every row \
            such a rule",
    class: Class::Positive,
    spellings: &[crate::Spelling {
        text: "stage_clippy",
        unreached: Some(
            "the name of the clippy stage's function in ci/legacy.sh, where the stage's command \
             line is written until it is ported (decision 0200)",
        ),
    }],
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: &[
        Case {
            name: "the registry with none of what its constructions name, and no debts' list",
            files: &[
                (REGISTRY_ROOT, "pub mod owners;\n"),
                (MANIFEST, "[workspace]\n"),
            ],
            links: &[],
        },
        Case {
            name: "a debt without its row",
            files: held!(;),
            links: &[],
        },
        Case {
            name: "a row of a rule of an admitted class",
            files: held!("C-BINARIES-1\tuntil: 2027-03-29\trow: M0.155\twhy\n"; "C-RULES-2\tuntil: 2027-03-29\trow: M0.155\twhy\n"),
            links: &[],
        },
        Case {
            name: "a row of no rule",
            files: held!("C-BINARIES-1\tuntil: 2027-03-29\trow: M0.155\twhy\n"; "a-rule-of-no-list\tuntil: 2027-03-29\trow: M0.155\twhy\n"),
            links: &[],
        },
        Case {
            name: "a row out of the list's form",
            files: held!("C-BINARIES-1\tuntil: 2027-03-29\trow: M0.155\twhy\n"; "C-BINARIES-1 written without its columns\n"),
            links: &[],
        },
    ],
    passers: &[
        Case {
            name: "the registry's constructions and debts, each where it names it",
            files: held!("C-BINARIES-1\tuntil: 2027-03-29\trow: M0.155\twhy\n";),
            links: &[],
        },
        Case {
            name: "an index made up without the registry's crate",
            files: &[(MANIFEST, "[workspace]\n")],
            links: &[],
        },
    ],
};

/// The mark CONTRIBUTING's table of the rules begins with
/// (`ci/generated.tsv`, rule C-GENERATED-1): the part it begins ends before
/// the next section of the page.
pub const TABLE_MARK: &str = "<!-- @generated by `cargo xtask build golden --package \
                              atomos-conformance --test classes` from \
                              atomos_conformance::RULES and CHANGE_RULES and ci/rule-debts.tsv, \
                              from here to the next section; never edited by hand. -->";

/// The stage that runs a rule of `set`.
fn stage(set: Set) -> &'static str {
    match set {
        Set::Lint => "lint",
        Set::Unsafe => "unsafe",
        Set::Docs => "docs",
        Set::Deps => "deps",
    }
}

/// A rule of either list as the table says it.
struct Said {
    id: &'static str,
    paragraph: &'static str,
    stage: &'static str,
    class: Class,
    spellings: &'static [Spelling],
}

/// What `construction` is, as the table says it.
fn construction_said(construction: &Construction) -> String {
    match *construction {
        Construction::Item(path) => format!("`{path}`"),
        Construction::Owner(kind, item) => format!("the owners row `{kind} {item}`"),
        Construction::Lint(lint) => format!("the lint `{lint}`"),
        Construction::Ban(name) => format!("the ban of `{name}`"),
    }
}

/// The table of every rule of the registry, of both lists, in the order of
/// their ids -- each with the paragraph that states it, the stage that runs
/// it, its class and what makes it of that class: the constructions it
/// names, the texts it reads, each with its reason's number in the list
/// above the table, and the row of `debts`, the text of
/// `ci/rule-debts.tsv`, that a debt stands as -- the part of CONTRIBUTING
/// that follows [`TABLE_MARK`] (decision 0412 point 10).
#[must_use]
pub fn table(debts: &str) -> String {
    let mut rules: Vec<Said> = RULES
        .iter()
        .map(|rule| Said {
            id: rule.id,
            paragraph: rule.paragraph,
            stage: stage(rule.set),
            class: rule.class,
            spellings: rule.spellings,
        })
        .chain(CHANGE_RULES.iter().map(|rule| Said {
            id: rule.id,
            paragraph: rule.paragraph,
            stage: "lint, over a change",
            class: rule.class,
            spellings: rule.spellings,
        }))
        .collect();
    rules.sort_by(|left, right| left.id.cmp(right.id));
    // The debts' list as atomos-tsv reads it; a row it refuses is C-RULES-2's
    // and C-LISTS-1's finding, and here a debt with no row.
    let rows: BTreeMap<String, (String, String)> = list::declaration(debts, &DEBT_COLUMNS)
        .into_iter()
        .flat_map(|declaration| list::rows(debts, &declaration).0)
        .filter_map(|row| Some((row.first, (row.until?, row.ended_by?))))
        .collect();
    let mut reasons: Vec<&str> = Vec::new();
    let mut body = String::new();
    for rule in &rules {
        let mut named: Vec<String> = Vec::new();
        if let Class::Construction(constructions) = rule.class {
            named.extend(constructions.iter().map(construction_said));
        }
        if !rule.spellings.is_empty() {
            let texts: Vec<String> = rule
                .spellings
                .iter()
                .map(|spelling| match spelling.unreached {
                    Some(reason) => {
                        let number = reasons
                            .iter()
                            .position(|known| *known == reason)
                            .unwrap_or_else(|| {
                                reasons.push(reason);
                                reasons.len() - 1
                            });
                        format!("`{}` ({})", spelling.text, number + 1)
                    }
                    None if rule.class == Class::Historical => {
                        format!("`{}` (one incident's)", spelling.text)
                    }
                    None => format!("`{}` (a construction reaches it)", spelling.text),
                })
                .collect();
            named.push(format!("reads {}", texts.join(", ")));
        }
        if rule.class.is_debt() {
            named.push(match rows.get(rule.id) {
                Some((until, row)) => format!("a debt until {until}, converted by {row}"),
                None => "a debt with no row".to_owned(),
            });
        }
        let named = if named.is_empty() {
            "--".to_owned()
        } else {
            named.join("; ")
        };
        let _ = writeln!(
            body,
            "| {} | {} | {} | {} | {named} |",
            rule.id,
            rule.paragraph,
            rule.stage,
            rule.class.letter()
        );
    }
    let mut table = String::from(
        "Why no construction reaches a text a rule reads, by the number the table gives it:\n\n",
    );
    for (number, reason) in reasons.iter().enumerate() {
        let _ = writeln!(table, "{}. {reason}.", number + 1);
    }
    table.push_str(
        "\n| Rule | Stated in | Stage | Class | What makes it of its class |\n\
         | --- | --- | --- | --- | --- |\n",
    );
    table.push_str(&body);
    table
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{Registered, construction_said, judged, table};
    use crate::{
        CHANGE_RULES, Case, Class, Construction, Finding, RULES, Reach, Reads, Rule, Set, Spelling,
        Tree,
    };

    // The renaming by which the registry's test finds the texts a rule
    // reads (REQ-CI-6172): a test's own oracle, so the tests' alone.

    /// The keywords of the Rust language -- strict, reserved and weak --
    /// which a renaming leaves as they are: the compiler, not a rule, defines
    /// them (the Rust Reference, "Keywords"). A built-in attribute's name, or
    /// a name of the standard library, is renamed like any other: a rule that
    /// reads one shows it.
    const LANGUAGE: &[&str] = &[
        "Self",
        "abstract",
        "as",
        "async",
        "await",
        "become",
        "box",
        "break",
        "const",
        "continue",
        "crate",
        "do",
        "dyn",
        "else",
        "enum",
        "extern",
        "false",
        "final",
        "fn",
        "for",
        "gen",
        "if",
        "impl",
        "in",
        "let",
        "loop",
        "macro",
        "macro_rules",
        "match",
        "mod",
        "move",
        "mut",
        "override",
        "priv",
        "pub",
        "raw",
        "ref",
        "return",
        "safe",
        "self",
        "static",
        "struct",
        "super",
        "trait",
        "true",
        "try",
        "type",
        "typeof",
        "union",
        "unsafe",
        "unsized",
        "use",
        "virtual",
        "where",
        "while",
        "yield",
    ];

    /// Whether `byte` may stand in a word.
    fn in_word(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || byte == b'_'
    }

    /// Every word of `text`: a run of ASCII letters, digits and `_` with a
    /// letter in it, as the language writes a name.
    fn words_of(text: &[u8]) -> impl Iterator<Item = &str> {
        text.split(|byte| !in_word(*byte))
            .filter(|word| word.iter().any(u8::is_ascii_alphabetic))
            .filter_map(|word| std::str::from_utf8(word).ok())
    }

    /// The words a renaming of `tree` may change, for a rule that reads
    /// `places`: every word of its files but the language's keywords, those
    /// of a path of the tree or of a place the rule reads, the registry's
    /// names (its constructions' only where `constructions`, for the rule
    /// that holds the tree to them), a list's declaration and its debt's
    /// columns, a number's, and those of one letter.
    fn renamable(tree: &Tree, places: &[&str], constructions: bool) -> BTreeSet<String> {
        let mut kept: BTreeSet<&str> = LANGUAGE.iter().copied().collect();
        // A debt's and a grant's columns are atomos-tsv's grammar, read by its
        // own type, as a list's declaration in its `#` lines below.
        kept.extend(atomos_tsv::declaration::DEBT_KEYS);
        for path in tree.files.keys().chain(&tree.links) {
            kept.extend(words_of(path.as_bytes()));
        }
        for place in places {
            kept.extend(words_of(place.as_bytes()));
        }
        for name in registry_names(constructions) {
            kept.extend(words_of(name.as_bytes()));
        }
        for (path, bytes) in &tree.files {
            if crate::syntax::has_extension(path, "tsv") {
                for line in bytes.split(|byte| *byte == b'\n') {
                    if line.starts_with(b"#") {
                        kept.extend(words_of(line));
                    }
                }
            }
        }
        let mut words = BTreeSet::new();
        for bytes in tree.files.values() {
            for word in words_of(bytes) {
                let number = word.starts_with(|character: char| character.is_ascii_digit());
                if word.len() > 1 && !number && !kept.contains(word) {
                    words.insert(word.to_owned());
                }
            }
        }
        words
    }

    /// The registry's own names: every rule's id, of both lists, and, where
    /// `constructions`, every construction a rule names -- the oracle a
    /// case's files are tied to, as a path ties a file's text to where it
    /// lies.
    fn registry_names(constructions: bool) -> impl Iterator<Item = &'static str> {
        let classes = RULES
            .iter()
            .map(|rule| (rule.id, rule.class))
            .chain(CHANGE_RULES.iter().map(|rule| (rule.id, rule.class)));
        classes.flat_map(move |(id, class)| {
            let named: &[Construction] = match class {
                Class::Construction(named) if constructions => named,
                _ => &[],
            };
            std::iter::once(id).chain(named.iter().flat_map(|construction| match *construction {
                Construction::Item(path) | Construction::Lint(path) | Construction::Ban(path) => {
                    [path, ""]
                }
                Construction::Owner(kind, item) => [kind, item],
            }))
        })
    }

    /// `word` renamed: each of its characters twice, which keeps its order
    /// among the words renamed with it and holds none of its parts of two
    /// characters or more but those of one character twice.
    fn renamed(word: &str) -> String {
        word.chars()
            .flat_map(|character| [character, character])
            .collect()
    }

    /// `bytes` with every word of `renames` renamed where it stands whole,
    /// but after a backslash, where it is an escape's.
    fn renamed_text(bytes: &[u8], renames: &BTreeMap<&str, String>) -> Vec<u8> {
        let mut text = Vec::with_capacity(bytes.len());
        let mut start = 0;
        while start < bytes.len() {
            let end = start
                + bytes[start..]
                    .iter()
                    .position(|byte| in_word(*byte) != in_word(bytes[start]))
                    .unwrap_or(bytes.len() - start);
            let run = &bytes[start..end];
            match std::str::from_utf8(run)
                .ok()
                .and_then(|word| renames.get(word))
            {
                Some(new) if in_word(bytes[start]) && !text.ends_with(b"\\") => {
                    text.extend_from_slice(new.as_bytes());
                }
                _ => text.extend_from_slice(run),
            }
            start = end;
        }
        text
    }

    /// `tree` with each of `words` renamed in every file.
    fn renamed_tree(tree: &Tree, words: &BTreeSet<&str>) -> Tree {
        let renames: BTreeMap<&str, String> =
            words.iter().map(|word| (*word, renamed(word))).collect();
        let mut new = Tree::new();
        for (path, bytes) in &tree.files {
            new.insert(path.clone(), renamed_text(bytes, &renames));
        }
        for path in &tree.links {
            new.insert_link(path.clone());
        }
        new
    }

    /// The words of `case` whose renaming changes what a rule answers --
    /// `found` says whether it finds anything in a tree -- for a breaker, that
    /// it finds nothing, and for a passer, that it finds something: the
    /// smallest set whose renaming changes it, each word of it needed (a
    /// breaker that holds two texts the rule refuses needs both renamed). None
    /// where renaming every word at once changes nothing.
    ///
    /// Where either of two words renamed changes the answer, the set keeps one:
    /// a word one of `spellings` names before one none names, so that a rule's
    /// own spellings explain what it reads where they can. And a word a
    /// spelling names joins the set where renaming every other word changes
    /// nothing: the rule reads it too, where a word's renaming undoes
    /// another's (`forbid` beside `warn`, each a lint level the rule tells
    /// apart).
    fn read_in(
        tree: &Tree,
        rule: (&str, &[&str], &[Spelling]),
        breaker: bool,
        found: &dyn Fn(&Tree) -> bool,
    ) -> BTreeSet<String> {
        let (id, places, spellings) = rule;
        // A case that does not answer as its kind would show nothing true.
        assert_eq!(found(tree), breaker, "a case of {id} answers as its kind");
        let all = renamable(tree, places, id == super::ID);
        let changes = |words: &BTreeSet<&str>| found(&renamed_tree(tree, words)) != breaker;
        let mut needed: BTreeSet<&str> = all.iter().map(String::as_str).collect();
        if !changes(&needed) {
            return BTreeSet::new();
        }
        let every = needed.clone();
        let named = |word: &str| spellings.iter().any(|spelling| names(spelling, word));
        let (spelt, unspelt): (Vec<&str>, Vec<&str>) =
            all.iter().map(String::as_str).partition(|word| named(word));
        for word in unspelt.into_iter().chain(spelt.iter().copied()) {
            let mut without = needed.clone();
            without.remove(word);
            if changes(&without) {
                needed = without;
            }
        }
        for word in spelt {
            let mut without = every.clone();
            without.remove(word);
            if !changes(&without) {
                needed.insert(word);
            }
        }
        needed.into_iter().map(str::to_owned).collect()
    }

    /// Every text `rule`'s cases show it reading, each with the cases that
    /// show it ([`read_in`]).
    fn read(rule: &Rule) -> BTreeMap<String, BTreeSet<&'static str>> {
        let mut read: BTreeMap<String, BTreeSet<&'static str>> = BTreeMap::new();
        let found = |tree: &Tree| !(rule.check)(tree).is_empty();
        for (cases, breaker) in [(rule.breakers, true), (rule.passers, false)] {
            for case in cases {
                for word in read_in(
                    &case.tree(),
                    (rule.id, rule.places, rule.spellings),
                    breaker,
                    &found,
                ) {
                    read.entry(word).or_default().insert(case.name);
                }
            }
        }
        read
    }

    /// Every text `rule`, a rule over a change, shows reading in its cases:
    /// each case's base and tree renamed alike ([`read`]).
    fn read_over_a_change(rule: &crate::ChangeRule) -> BTreeMap<String, BTreeSet<&'static str>> {
        let mut read: BTreeMap<String, BTreeSet<&'static str>> = BTreeMap::new();
        for (cases, breaker) in [(rule.breakers, true), (rule.passers, false)] {
            for case in cases {
                let Some(history) = case.history() else {
                    continue;
                };
                // Both trees, as one, with the base's paths apart: a word is
                // renamed in both alike.
                let mut joined = Tree::new();
                for (path, bytes) in &history.base.tree.files {
                    joined.insert(format!("base\u{0}{path}"), bytes.clone());
                }
                for (path, bytes) in &history.last().files {
                    joined.insert(path.clone(), bytes.clone());
                }
                let found = |tree: &Tree| {
                    let mut base = Tree::new();
                    let mut last = Tree::new();
                    for (path, bytes) in &tree.files {
                        match path.strip_prefix("base\u{0}") {
                            Some(path) => base.insert(path, bytes.clone()),
                            None => last.insert(path.clone(), bytes.clone()),
                        }
                    }
                    let changed = crate::History {
                        base: crate::Step {
                            name: history.base.name.clone(),
                            tree: base.clone(),
                        },
                        start: Some(crate::Step {
                            name: history.base.name.clone(),
                            tree: base,
                        }),
                        steps: vec![crate::Step {
                            name: "the change".to_owned(),
                            tree: last,
                        }],
                        today: history.today,
                        based: history.based.clone(),
                    };
                    !crate::check_history(&[*rule], &changed).findings.is_empty()
                };
                for word in read_in(
                    &joined,
                    (rule.id, rule.places, rule.spellings),
                    breaker,
                    &found,
                ) {
                    read.entry(word).or_default().insert(case.name);
                }
            }
        }
        read
    }

    /// Whether `spelling` names the text `word`, whatever their case: one of
    /// the spelling's own words stands in the word as a run of its parts --
    /// the parts a name is made of, between `_` and where a lower case
    /// letter meets an upper one -- as `target/debug` names `debug`,
    /// `Error` names `ConfigError` and `expect_used` names
    /// `option_expect_used`, and `rs` names no `errors`; or the spelling
    /// begins with `-`, a suffix, and the word ends with it, as `-ize`
    /// names `serialize`.
    fn names(spelling: &Spelling, word: &str) -> bool {
        let lower = |part: &str| part.to_ascii_lowercase();
        let parts: Vec<String> = parts_of(word).map(lower).collect();
        let suffix = spelling.text.starts_with('-');
        words_of(spelling.text.as_bytes()).any(|own| {
            let own_parts: Vec<String> = parts_of(own).map(lower).collect();
            (!own_parts.is_empty()
                && parts
                    .windows(own_parts.len())
                    .any(|run| run == own_parts.as_slice()))
                || (suffix && lower(word).ends_with(&lower(own)))
        })
    }

    /// The parts a name is made of: its runs between `_`, each cut again
    /// where a lower case letter or a digit meets an upper case one.
    fn parts_of(name: &str) -> impl Iterator<Item = &str> {
        name.split('_')
            .filter(|part| !part.is_empty())
            .flat_map(|part| {
                let bytes = part.as_bytes();
                let mut cuts: Vec<usize> = (1..bytes.len())
                    .filter(|&at| {
                        bytes[at].is_ascii_uppercase() && !bytes[at - 1].is_ascii_uppercase()
                    })
                    .collect();
                cuts.insert(0, 0);
                cuts.push(bytes.len());
                cuts.windows(2)
                    .map(|cut| &part[cut[0]..cut[1]])
                    .collect::<Vec<_>>()
            })
    }

    /// Whether `text` is a word no renaming changes ([`renamable`]): the
    /// language's, or a debt's column of atomos-tsv's grammar -- a rule may read
    /// it, and no case can show it.
    fn unrenamed(text: &str) -> bool {
        LANGUAGE.contains(&text) || atomos_tsv::declaration::DEBT_KEYS.contains(&text)
    }

    /// What is wrong with what `id` says it reads, `spellings`, against what
    /// its cases show it reading, `read`, and its class: a text read that no
    /// spelling names, a spelling no case shows read (but a word no renaming
    /// changes, [`unrenamed`]), and a spelling with no
    /// reason in a rule of no debt's class -- each said.
    fn misread(
        id: &str,
        class: Class,
        spellings: &[Spelling],
        read: &BTreeMap<String, BTreeSet<&'static str>>,
    ) -> Vec<String> {
        let mut wrong = Vec::new();
        for (word, cases) in read {
            if !spellings.iter().any(|spelling| names(spelling, word)) {
                wrong.push(format!(
                    "{id} reads the text `{word}` (renamed in {cases:?}, its answer changes), which \
                     none of its spellings names: name it, with why no construction reaches it, or \
                     as a debt"
                ));
            }
        }
        for spelling in spellings {
            if !read.keys().any(|word| names(spelling, word)) && !unrenamed(spelling.text) {
                wrong.push(format!(
                    "{id} names the spelling `{}`, which none of its cases shows it reading: a case \
                     that holds it, or the spelling out",
                    spelling.text
                ));
            }
            if spelling.unreached.is_none() && !class.is_debt() {
                wrong.push(format!(
                    "{id} reads `{}`, which a construction reaches, and is of class {}: a debt, of \
                     class R",
                    spelling.text,
                    class.letter()
                ));
            }
        }
        wrong
    }

    /// A rule that refuses the abbreviation `idx` in a crate's code: a
    /// scan for a literal text.
    fn abbreviations(tree: &Tree) -> Vec<Finding> {
        tree.under(&["crates/"])
            .filter(|(_, bytes)| words_of(bytes).any(|word| word == "idx"))
            .map(|(path, _)| Finding {
                path: path.to_owned(),
                line: 0,
                column: 0,
                rule: "C-OURS-1",
                message: "idx".to_owned(),
            })
            .collect()
    }

    /// The scan, declared positive, naming no spelling.
    const SCAN: Rule = Rule {
        id: "C-OURS-1",
        paragraph: "\u{a7}0",
        holds: "no abbreviation",
        class: Class::Positive,
        spellings: &[],
        set: Set::Lint,
        reach: Reach::Tree,
        places: &["crates/"],
        reads: Reads::Text,
        check: abbreviations,
        breakers: &[Case {
            name: "an index abbreviated",
            files: &[(
                "crates/a/src/lib.rs",
                "fn first(items: &[u8]) { let idx = 0; }\n",
            )],
            links: &[],
        }],
        passers: &[Case {
            name: "an index written out",
            files: &[(
                "crates/a/src/lib.rs",
                "fn first(items: &[u8]) { let index = 0; }\n",
            )],
            links: &[],
        }],
    };

    /// A rule that holds every constant a crate's code defines to a list:
    /// a table matched to the tree, which knows no text of its own but the
    /// language's keyword.
    fn listed(tree: &Tree) -> Vec<Finding> {
        let list = String::from_utf8_lossy(tree.file("ci/names.tsv").unwrap_or_default());
        tree.under(&["crates/"])
            .flat_map(|(path, bytes)| {
                let words: Vec<&str> = words_of(bytes).collect();
                words
                    .windows(2)
                    .filter(|pair| pair[0] == "const")
                    .filter(|pair| !list.lines().any(|line| line == pair[1]))
                    .map(|_| Finding {
                        path: path.to_owned(),
                        line: 0,
                        column: 0,
                        rule: "C-OURS-2",
                        message: "unlisted".to_owned(),
                    })
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The table rule.
    const TABLE: Rule = Rule {
        id: "C-OURS-2",
        check: listed,
        places: &["crates/", "ci/names.tsv"],
        breakers: &[Case {
            name: "a name the list lacks",
            files: &[
                ("crates/a/src/lib.rs", "const name_alpha: u8 = 0;\n"),
                ("ci/names.tsv", "name_beta\n"),
            ],
            links: &[],
        }],
        passers: &[Case {
            name: "a name the list has",
            files: &[
                ("crates/a/src/lib.rs", "const name_alpha: u8 = 0;\n"),
                ("ci/names.tsv", "name_alpha\n"),
            ],
            links: &[],
        }],
        ..SCAN
    };

    /// Verifies: REQ-CI-6172 (decision 0412 point 10). Technique:
    /// metamorphic -- a consistent renaming of a case's words. Oracle:
    /// specification: a rule that refuses a text of its own answers
    /// otherwise once the text is renamed, and the renamed word is what it
    /// reads; a rule that holds the tree to its own table answers the same
    /// under any renaming, and reads no text.
    #[test]
    fn a_rule_reads_the_texts_whose_renaming_changes_its_answer() {
        let scanned = read(&SCAN);
        assert_eq!(
            scanned.keys().map(String::as_str).collect::<Vec<_>>(),
            ["idx"]
        );
        assert_eq!(scanned["idx"], BTreeSet::from(["an index abbreviated"]));
        assert_eq!(read(&TABLE), BTreeMap::new());
    }

    /// Verifies: REQ-CI-6172 (decision 0412 point 10). Technique: partition
    /// of what a rule names against what it reads. Oracle: specification
    /// (CONTRIBUTING §7a rule 19, point 4): a literal-spelling rule declared
    /// positive without a debt row is refused, as is a spelling it names
    /// and does not read; a spelling with its reason is admitted; one
    /// without makes its rule a debt.
    #[test]
    fn a_rule_names_each_text_it_reads_with_why_or_is_a_debt() {
        let shown = read(&SCAN);
        // A breaker: the scan, declared positive, naming nothing.
        let said = misread(SCAN.id, SCAN.class, SCAN.spellings, &shown);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains("reads the text `idx`"), "{said:?}");
        // A breaker: the spelling named without a reason, the rule positive.
        let debt = [Spelling {
            text: "idx",
            unreached: None,
        }];
        let said = misread(SCAN.id, Class::Positive, &debt, &shown);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains("a debt, of class R"), "{said:?}");
        // A passer: the same, a debt of class R.
        assert_eq!(
            misread(SCAN.id, Class::Scan, &debt, &shown),
            Vec::<String>::new()
        );
        // A passer: the spelling named with its reason.
        let reasoned = [Spelling {
            text: "idx",
            unreached: Some("a word of a name, which no type reaches"),
        }];
        assert_eq!(
            misread(SCAN.id, Class::Positive, &reasoned, &shown),
            Vec::<String>::new()
        );
        // A breaker: a spelling no case shows read.
        let unshown = [Spelling {
            text: "items",
            unreached: Some("a word of a name"),
        }];
        let said = misread(SCAN.id, Class::Positive, &unshown, &shown);
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(
            said[1].contains("none of its cases shows it reading"),
            "{said:?}"
        );
        // A passer: a word no renaming changes, the language's or a debt's
        // column, named though no case can show it.
        for text in ["fn", "until"] {
            let unrenamed = [
                reasoned[0],
                Spelling {
                    text,
                    unreached: Some("a word of the grammar"),
                },
            ];
            assert_eq!(
                misread(SCAN.id, Class::Positive, &unrenamed, &shown),
                Vec::<String>::new()
            );
        }
    }

    /// Verifies: REQ-CI-6172 (decision 0412 point 10). Technique: exhaustive,
    /// over the registry. Oracle: the registry's own cases: every rule
    /// names each text its cases show it reading, and no other, each with
    /// why no construction reaches it or as its debt.
    #[test]
    fn every_rule_names_the_texts_it_reads() {
        let mut wrong = Vec::new();
        for rule in RULES {
            wrong.extend(misread(rule.id, rule.class, rule.spellings, &read(rule)));
        }
        for rule in CHANGE_RULES {
            wrong.extend(misread(
                rule.id,
                rule.class,
                rule.spellings,
                &read_over_a_change(rule),
            ));
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Verifies: REQ-CI-6172. Technique: boundary -- a word at the text's
    /// start and end, beside punctuation, inside a longer word. Oracle:
    /// specification: a word is renamed where it stands whole, and nowhere
    /// inside another nor after a backslash; its new name keeps its order
    /// among the words renamed with it; and a spelling names a word only
    /// as a run of the word's parts, or as a suffix it marks so.
    #[test]
    fn a_word_is_renamed_where_it_stands_whole() {
        let renames = BTreeMap::from([("ab", renamed("ab"))]);
        assert_eq!(
            String::from_utf8_lossy(&renamed_text(b"ab ab_c (ab) abc\tab", &renames)),
            "aabb ab_c (aabb) abc\taabb"
        );
        assert!(renamed("ab") < renamed("ac") && renamed("ab") < renamed("abc"));
        assert!(!renamed("idx").contains("idx"));
        // An escape's word stays as it is, and so does the text it escapes.
        assert_eq!(
            String::from_utf8_lossy(&renamed_text(b"\\ab ab", &renames)),
            "\\ab aabb"
        );
        // A spelling names its own words whole, whatever their case.
        let spelling = |text| Spelling {
            text,
            unreached: None,
        };
        assert!(names(&spelling("target/debug"), "debug"));
        assert!(names(&spelling("API"), "api"));
        assert!(names(&spelling("Error"), "ConfigError"));
        assert!(names(&spelling("prop_"), "prop_map"));
        assert!(names(&spelling("expect_used"), "option_expect_used"));
        assert!(names(&spelling("-ize"), "serialize"));
        assert!(!names(&spelling("ize"), "serialize"));
        assert!(!names(&spelling("rs"), "errors"));
        assert!(!names(&spelling("restriction"), "rs"));
        assert!(!names(&spelling("expect_used"), "expect"));
    }

    /// A registry of one construction of each kind, and one debt.
    const NAMED: &[Registered] = &[
        Registered {
            id: "C-OURS-1",
            class: Class::Construction(&[
                Construction::Item("atomos_alpha::table::Row::read"),
                Construction::Item("atomos_alpha::inline::Kind"),
                Construction::Owner("method", "std::thread::sleep"),
                Construction::Lint("clippy::print_stderr"),
                Construction::Lint("clippy::unwrap_used"),
                Construction::Lint("clippy::indexing_slicing"),
                Construction::Ban("gix"),
                Construction::Ban("png"),
            ]),
        },
        Registered {
            id: "C-OURS-2",
            class: Class::Scan,
        },
        Registered {
            id: "C-OURS-3",
            class: Class::Positive,
        },
        Registered {
            id: "C-OURS-4",
            class: Class::Construction(&[Construction::Item("atomos_conformance::owners::fixed")]),
        },
    ];

    /// The tree of `files`.
    fn tree(files: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, *text);
        }
        tree
    }

    /// What holds [`NAMED`].
    const HELD: &[(&str, &str)] = &[
        (
            "crates/atomos-alpha/src/lib.rs",
            "mod table;\npub mod inline { pub enum Kind {} }\n",
        ),
        (
            "crates/atomos-alpha/src/table/mod.rs",
            "pub struct Row;\nimpl Row { pub fn read() {} }\n",
        ),
        (
            "ci/owners.tsv",
            "# kind: data\nmethod\tstd::thread::sleep\t-\teverywhere\twhy\n",
        ),
        (
            "Cargo.toml",
            "[workspace.lints.clippy]\nprint_stderr = { level = \"deny\", priority = 1 }\n",
        ),
        (
            "ci/rule-debts.tsv",
            "# kind: exceptions\n# columns:\trule\twhy\nC-OURS-2\tuntil: 2027-01-31\trow: M0.1\twhy\n",
        ),
        (
            "ci/legacy.sh",
            "stage_clippy() {\n    local refusals=(-D clippy::disallowed_methods\n        \
             -D clippy::unwrap_used)\n}\n",
        ),
        (
            "crates/atomos-ci/src/plan.rs",
            "pub const PANICS: [&str; 4] = [\"--\", \"-D\", \"clippy::indexing_slicing\", OTHER];\n",
        ),
        (
            "deny.toml",
            "[bans]\ndeny = [\"gix@0.70\", { crate = \"png\", wrappers = [\"atomos-alpha\"] }]\n",
        ),
        ("crates/atomos-conformance/src/lib.rs", "pub mod owners;\n"),
        (
            "crates/atomos-conformance/src/owners.rs",
            "pub fn fixed() {}\n",
        ),
    ];

    /// Verifies: REQ-CI-6171. Technique: partition of the items a module
    /// defines by name (the Rust Reference, "Items"), of a lint's level as
    /// the manifest writes it, and of a ban's configuration that does not
    /// parse. Oracle: specification: an item is found whatever its kind, a
    /// function of an `impl` only of the type it names, a lint only at
    /// `deny` or `forbid`, by a level or a table's, and no ban where the
    /// configuration is unread.
    #[test]
    fn an_item_and_a_lint_are_found_in_every_form_they_are_written_in() {
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-alpha/src/lib.rs",
            "static S: u8 = 0;\ntrait T {}\nunion U { a: u8 }\nmacro_rules! m { () => {} }\n\
             m!();\nimpl T for (u8, u8) {}\nimpl Kept { fn keep() {} }\nuse std::fmt;\n",
        );
        for found in ["S", "T", "U", "m", "Kept::keep"] {
            assert!(
                super::item_defined(&tree, &format!("atomos_alpha::{found}")),
                "{found}"
            );
        }
        for missing in ["fmt", "u8::keep", "Kept::lose", "atomos_alpha"] {
            let path = if missing == "atomos_alpha" {
                missing.to_owned()
            } else {
                format!("atomos_alpha::{missing}")
            };
            assert!(!super::item_defined(&tree, &path), "{path}");
        }
        let manifest = |text: &str| {
            let mut tree = Tree::new();
            tree.insert("Cargo.toml", text);
            tree
        };
        let lints = manifest(
            "[workspace.lints.clippy]\nprint_stderr = \"deny\"\ndbg_macro = { level = \"forbid\" }\n\
             todo = \"warn\"\nexit = 1\n",
        );
        assert!(super::lint_denied(&lints, "clippy::print_stderr"));
        assert!(super::lint_denied(&lints, "clippy::dbg_macro"));
        for refused in [
            "clippy::todo",
            "clippy::exit",
            "clippy::absent",
            "print_stderr",
        ] {
            assert!(!super::lint_denied(&lints, refused), "{refused}");
        }
        assert!(!super::lint_denied(
            &manifest("[workspace\n"),
            "clippy::print_stderr"
        ));
        let mut unread = Tree::new();
        unread.insert("deny.toml", "[bans\ndeny = [\"gix\"]\n");
        assert!(!super::banned(&unread, "gix"));
    }

    /// Verifies: REQ-CI-6171 (decision 0412 point 10). Technique: partition
    /// of a construction's kinds, each held and each missing -- an item, an
    /// owners row, a lint by the manifest, by the script's clippy stage and
    /// by the plan's arguments, a ban by its name and by its table -- an
    /// item of the checks' own crate, and a debt with and without its row.
    /// Oracle: specification: a construction is found in the tree, a check
    /// is none, a debt stands as its row, and a row names a debt.
    #[test]
    fn a_construction_is_found_and_a_debt_is_its_row() {
        let said = |files: &[(&str, &str)]| -> Vec<String> {
            judged(NAMED, &tree(files))
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        // All held but the item of the checks' own crate, which no tree
        // makes a construction.
        let checks = "crates/atomos-conformance/src/lib.rs:0:0: C-OURS-4 names \
                      `atomos_conformance::owners::fixed`, an item of the checks' own crate, as \
                      the construction it tests: a check is no construction -- name the type, \
                      owners row, lint or ban that leaves the wrong state unwritten, or class \
                      the rule by what it is (decision 0412 point 10) (C-RULES-2, \u{a7}7a rule \
                      19)";
        assert_eq!(said(HELD), [checks]);
        // Each construction gone, and the debt's row: each said.
        let bare: Vec<(&str, &str)> = vec![
            ("crates/atomos-alpha/src/lib.rs", "mod table;\n"),
            ("crates/atomos-alpha/src/table/mod.rs", "pub struct Row;\n"),
            ("ci/owners.tsv", "# kind: data\n"),
            (
                "Cargo.toml",
                "[workspace.lints.clippy]\nprint_stderr = \"warn\"\n",
            ),
            (
                "ci/rule-debts.tsv",
                "# kind: exceptions\n# columns:\trule\twhy\nC-OURS-3\tuntil: 2027-01-31\trow: M0.1\twhy\nC-OURS-9\tuntil: 2027-01-31\trow: M0.1\twhy\n",
            ),
            // A lint the stage warns of, and one denied outside its
            // function; an array whose -D stands before another lint; a ban
            // of another crate, and of a crate by a key cargo-deny does not
            // read.
            (
                "ci/legacy.sh",
                "stage_clippy() {\n    cargo clippy -- -W clippy::unwrap_used\n}\n\
                 stage_other() {\n    cargo clippy -- -D clippy::unwrap_used\n}\n",
            ),
            (
                "crates/atomos-ci/src/plan.rs",
                "pub const PANICS: [&str; 4] = [\"-D\", \"clippy::panic\", \"-W\", \"clippy::indexing_slicing\"];\n",
            ),
            (
                "deny.toml",
                "[bans]\ndeny = [\"gixx\", { package = \"png\" }, 3]\n",
            ),
        ];
        assert_eq!(
            said(&bare),
            [
                "crates/atomos-alpha/src/lib.rs:0:0: holds no item \
                 `atomos_alpha::table::Row::read`, which C-OURS-1 names as the construction it tests: name what the rule tests, or restore it \
                 (C-RULES-2, \u{a7}7a rule 19)",
                "crates/atomos-alpha/src/lib.rs:0:0: holds no item \
                 `atomos_alpha::inline::Kind`, which C-OURS-1 names as the construction it tests: name what the rule tests, or restore it \
                 (C-RULES-2, \u{a7}7a rule 19)",
                "ci/owners.tsv:0:0: holds no row `method\tstd::thread::sleep` of the owner \
                 table, which C-OURS-1 names as the construction it tests: name what the rule \
                 tests, or restore it (C-RULES-2, \u{a7}7a rule 19)",
                "Cargo.toml:0:0: holds no lint `clippy::print_stderr` at deny or forbid, nor the \
                 clippy stage's -D, which C-OURS-1 names as the construction it tests: name what \
                 the rule tests, or restore it (C-RULES-2, \u{a7}7a rule 19)",
                "Cargo.toml:0:0: holds no lint `clippy::unwrap_used` at deny or forbid, nor the \
                 clippy stage's -D, which C-OURS-1 names as the construction it tests: name what \
                 the rule tests, or restore it (C-RULES-2, \u{a7}7a rule 19)",
                "Cargo.toml:0:0: holds no lint `clippy::indexing_slicing` at deny or forbid, nor \
                 the clippy stage's -D, which C-OURS-1 names as the construction it tests: name \
                 what the rule tests, or restore it (C-RULES-2, \u{a7}7a rule 19)",
                "deny.toml:0:0: holds no ban of `gix` in [bans] deny, which C-OURS-1 names as the \
                 construction it tests: name what the rule tests, or restore it (C-RULES-2, \
                 \u{a7}7a rule 19)",
                "deny.toml:0:0: holds no ban of `png` in [bans] deny, which C-OURS-1 names as the \
                 construction it tests: name what the rule tests, or restore it (C-RULES-2, \
                 \u{a7}7a rule 19)",
                checks,
                "ci/rule-debts.tsv:0:0: has no row for C-OURS-2, a debt of class R: a debt \
                 stands only as a row, its day and the roadmap row whose work converts it \
                 (C-RULES-2, \u{a7}7a rule 19)",
                "ci/rule-debts.tsv:3:0: names C-OURS-3, whose class is P, no debt: take the row \
                 out, the list only shrinks (C-RULES-2, \u{a7}7a rule 19)",
                "ci/rule-debts.tsv:4:0: names C-OURS-9, a rule of no list: take the row out \
                 (C-RULES-2, \u{a7}7a rule 19)",
            ]
        );
    }

    /// Verifies: REQ-CI-6173 (decision 0412 point 10). Technique:
    /// exhaustive over the registry's rules, and partition of what makes a
    /// rule of its class -- a construction of each kind, a text with its
    /// reason, one a construction reaches and one of an incident, a debt
    /// with its row and one without. Oracle: specification: one row a rule, in the order of the
    /// ids, each saying its class and what makes it so, and each reason
    /// once, numbered.
    #[test]
    fn the_table_says_every_rule_with_what_makes_its_class() {
        let said = table(
            "# kind: exceptions\n# columns:\trule\twhy\n\
             C-PANIC-1\tuntil: 2027-03-29\trow: M0.155\twhy\n\
             C-TESTCODE-6\tuntil: 2027-03-29\trow: M24.9\twhy\n",
        );
        let rows: Vec<&str> = said
            .lines()
            .filter(|line| line.starts_with("| C-") || line.starts_with("| R"))
            .collect();
        assert_eq!(rows.len(), RULES.len() + CHANGE_RULES.len() + 1);
        assert_eq!(
            rows[0],
            "| Rule | Stated in | Stage | Class | What makes it of its class |"
        );
        let ids: Vec<&str> = rows[1..]
            .iter()
            .map(|row| {
                row.split(" | ")
                    .next()
                    .unwrap_or_default()
                    .trim_start_matches("| ")
            })
            .collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        assert_eq!(ids, sorted);
        let row = |id: &str| -> &str {
            rows.iter()
                .find(|row| row.starts_with(&format!("| {id} |")))
                .copied()
                .unwrap_or_else(|| panic!("{id} has a row"))
        };
        assert!(
            row("C-RULES-2")
                .starts_with("| C-RULES-2 | \u{a7}7a rule 19 | lint | P | reads `stage_clippy` ("),
            "{}",
            row("C-RULES-2")
        );
        let syntax = said
            .lines()
            .find_map(|line| {
                line.strip_suffix(&format!(" {}.", super::SYNTAX))
                    .and_then(|number| number.strip_suffix('.'))
            })
            .unwrap_or_else(|| panic!("the reasons name SYNTAX: {said}"));
        assert_eq!(
            row("C-PROCESSOR-2"),
            format!(
                "| C-PROCESSOR-2 | \u{a7}5 processor | lint | C | \
                 `atomos_hardware::level::BASELINE`; reads `xsave` ({syntax}) |"
            )
        );
        assert!(
            row("C-TESTCODE-6").contains("(one incident's)")
                && row("C-TESTCODE-6").ends_with("a debt until 2027-03-29, converted by M24.9 |"),
            "{}",
            row("C-TESTCODE-6")
        );
        assert!(
            row("C-PANIC-1").ends_with(
                "reads `unwrap_used` (a construction reaches it), `expect_used` (a construction \
                 reaches it), `restriction` (a construction reaches it); a debt until 2027-03-29, \
                 converted by M0.155 |"
            ),
            "{}",
            row("C-PANIC-1")
        );
        assert!(
            row("C-NAMES-1").ends_with("; a debt with no row |"),
            "{}",
            row("C-NAMES-1")
        );
        // A list that declares no columns gives no debt its row.
        let undeclared = table("C-PANIC-1\tuntil: 2027-03-29\trow: M0.155\twhy\n");
        assert!(!undeclared.contains("converted by M0.155"), "{undeclared}");
        assert!(
            row("C-LISTS-1").contains("| lint, over a change |"),
            "{}",
            row("C-LISTS-1")
        );
        assert!(said.starts_with(
            "Why no construction reaches a text a rule reads, by the number the table gives it:\n\n1. "
        ));
        assert_eq!(said.matches(&format!("{}.", super::SYNTAX)).count(), 1);
        assert_eq!(
            construction_said(&Construction::Owner("method", "std::thread::sleep")),
            "the owners row `method std::thread::sleep`"
        );
        assert_eq!(
            construction_said(&Construction::Ban("gix")),
            "the ban of `gix`"
        );
        assert_eq!(
            construction_said(&Construction::Lint("clippy::print_stderr")),
            "the lint `clippy::print_stderr`"
        );
    }
}
