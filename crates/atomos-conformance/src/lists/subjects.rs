// SPDX-License-Identifier: Apache-2.0

//! What a list's rows name (CONTRIBUTING §10, rule C-LISTS-3; the owner's
//! weekly sweep, D-20261225-0926-6, made a check): every row of a list of
//! `ci/` names a thing the tree has, so that the commit that takes a
//! thing away takes its rows with it, and no row outlives its subject.
//!
//! A list says what a named column's every cell names in its header's
//! `# subjects:` line ([`atomos_tsv::declaration::Subject`]), one kind a
//! column ([`Kind`]):
//!
//! - `path` -- a file, a link or a directory of the tree, a directory
//!   written with its `/` or without;
//! - `crate` -- a package one of the workspace's locks holds,
//!   `Cargo.lock` or `fuzz/Cargo.lock`: a crate of the workspace, or one
//!   it depends on;
//! - `item in <column>` -- an item the file of the row's `<column>`
//!   defines: the cell's last segment, `linking` of `Daemon::linking`, the
//!   name of a `fn`, a `struct`, an `enum`, a `union`, a `trait`, a `type`,
//!   a `const`, a `static` or a `mod` among the file's tokens, those of a
//!   macro's body included -- a `proptest!` block's tests;
//! - `mutation in <column>` -- a mutation as cargo-mutants names it, whose
//!   function ([`mutated`]) the file of the row's `<column>` names as a
//!   word -- the rule by which `cargo xtask __continuous import` strikes a
//!   survivor of code that is gone, the same function;
//! - `user of <column>` -- the file that starts or uses what the row's
//!   `<column>` names: `<path>`, the file naming the column's value as a
//!   word, or `<path> (<word>)`, the file naming that word -- the program a
//!   package of `ci/tools.tsv` brings. A record of `docs/` uses nothing: it
//!   is the user of a row only where the row's `stages` are `by-hand`, a
//!   tool of a measurement done by hand, whose record is all that uses it;
//!   a row a stage needs names the code or the script that starts the
//!   program, opens the device or checks the setting. And `ci/host-setup.sh`,
//!   which sets up every row and names each to do it, is the user of a row
//!   only by a program it starts itself, `ci/host-setup.sh (<program>)`.
//!
//! Every list is judged so, those a program writes too (the lists' `WRITTEN`):
//! a row of code that is gone is struck by the list's writer, as its
//! header says, never by hand. And `clippy.toml`'s `doc-valid-idents` are
//! held alike: each word one the documentation of the Rust sources Clippy
//! lints writes -- the workspace's crates and the fuzz targets' package --,
//! read from their tokens as the compiler reads them: every `doc`
//! attribute, a `///`, `//!`, `/** */` or `/*! */` comment or one written
//! `#[doc = "..."]`, and no plain comment, `////` among them, nor a string.
//!
//! What it guarantees, and what it does not: an item is found by its
//! definition, as the lexer reads the file -- a comment names nothing -- but
//! not whether the definition is compiled, a `#[cfg]` aside; a mutated
//! function and a tool's user's word are found as the import's rule finds a
//! function, a whole word anywhere in the file's text ([`names`]; a function
//! among the file's words read once, `words`, which answers alike), that
//! the file names it, not that it defines it; a crate of a lock may stand
//! there for another crate's sake. A file the item's row names that does not
//! lex is said as no Rust the rule can read (fail closed).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;

use atomos_tsv::declaration::{Column, Declaration, WHY, declared};
use atomos_tsv::list::rows;

use super::{lists, open};
use crate::flat::{Delimiter, Stream, Token};
use crate::syntax::is_punct;
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The id of the rule (decision 0279), of §10.
const ID: &str = "C-LISTS-3";

/// The configuration of Clippy, whose words of the documentation are held.
pub(crate) const CLIPPY: &str = "clippy.toml";

/// The key of Clippy's configuration that lists the words the
/// documentation writes as they are spelled.
const IDENTS: &str = "doc-valid-idents";

/// The entry of [`IDENTS`] that keeps Clippy's own words beside the list's:
/// no word of the documentation.
const DEFAULTS: &str = "..";

/// The places of the Rust sources Clippy lints, whose documentation
/// `doc-valid-idents` serves: the workspace's crates and the fuzz targets'
/// package.
const LINTED: &[&str] = &["crates/", "fuzz/"];

/// Where the tree's records are -- what was measured, decided or planned,
/// written down --, which start no program, open no device and check no
/// setting.
const RECORDS: &str = "docs/";

/// The column of `ci/tools.tsv` that names the stages a tool is needed by,
/// and its word for none: a tool of a measurement done by hand, the one
/// row a record may be the user of.
const STAGES: (&str, &str) = ("stages", "by-hand");

/// The script that sets up every row of `ci/tools.tsv` as root, naming
/// each row to set it up: the user of a row only by a program it starts
/// itself.
const SETUP: &str = "ci/host-setup.sh";

/// The locks whose packages a `crate` cell names.
const LOCKS: [&str; 2] = ["Cargo.lock", "fuzz/Cargo.lock"];

/// The keywords an item's definition begins with, its name after them.
const DEFINES: [&str; 9] = [
    "fn", "struct", "enum", "union", "trait", "type", "const", "static", "mod",
];

/// The lists a program writes, each with the command that strikes a row
/// of code that is gone: the list's own writer's rule, run without the
/// router's results.
const STRUCK_BY: &[(&str, &str)] = &[("ci/mutants-survived.tsv", "cargo xtask campaign prune")];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}10",
    holds: "every row of a list of ci/ names a thing the tree has, in every column whose kind the \
            list's header declares -- a path, a crate of the locks, an item or a mutated function \
            a file names, the file that uses a tool -- and every word of clippy.toml's \
            doc-valid-idents is one a documentation comment writes",
    // Positive (decision 0279): each row is matched to what it names.
    class: Class::Positive,
    spellings: &[
        // A word of Clippy's key `doc-valid-idents`, another program's file.
        crate::Spelling {
            text: "valid",
            unreached: Some(crate::classes::FOREIGN),
        },
        // A key of Cargo's lock file.
        crate::Spelling {
            text: "version",
            unreached: Some(crate::classes::CARGO),
        },
    ],
    set: Set::Lint,
    reach: Reach::Tree,
    places: &[""],
    // An item's definition and a documentation's words, of a file's
    // tokens alone.
    reads: Reads::Tokens,
    check,
    breakers: BREAKERS,
    passers: PASSERS,
};

/// What every cell of a column names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A file, a link or a directory of the tree.
    Path,
    /// A package of one of the workspace's locks.
    Crate,
    /// An item the file of the named column names: the cell's last segment.
    Item(String),
    /// A mutation whose function the file of the named column names.
    Mutation(String),
    /// The file that uses what the named column names.
    User(String),
}

impl Kind {
    /// The kind `written` says, of a list whose named columns are
    /// `columns`: none where it is no kind, or names a column the list does
    /// not have.
    #[must_use]
    pub fn of(written: &str, columns: &[&str]) -> Option<Self> {
        let column = |prefix: &str| {
            written
                .strip_prefix(prefix)
                .filter(|column| columns.contains(column))
                .map(str::to_owned)
        };
        match written {
            "path" => Some(Self::Path),
            "crate" => Some(Self::Crate),
            _ => column("item in ")
                .map(Self::Item)
                .or_else(|| column("mutation in ").map(Self::Mutation))
                .or_else(|| column("user of ").map(Self::User)),
        }
    }
}

/// The name of the function a mutation is made in, as cargo-mutants names
/// it: the last part of the path after ` in ` -- `replace || with && in
/// Store::get`, `delete match arm None in main` -- or, where the mutation
/// replaces a function's body, the path it replaces -- `replace
/// <impl Display for Job>::fmt -> std::fmt::Result with Ok(Default::default())`.
/// None where the mutation names no function as a Rust identifier: what it
/// cannot read, it does not guess.
#[must_use]
pub fn mutated(mutation: &str) -> Option<&str> {
    let path = if let Some((_, path)) = mutation.rsplit_once(" in ") {
        path
    } else {
        let replaced = mutation.strip_prefix("replace ")?;
        let end = replaced.find(" -> ").or_else(|| replaced.rfind(" with "))?;
        &replaced[..end]
    };
    last_segment(path).filter(|name| is_identifier(name))
}

/// The part of `path` after its last `::` outside any `<...>`: the item a
/// path names; none where its angle brackets do not pair.
fn last_segment(path: &str) -> Option<&str> {
    let mut depth = 0_u32;
    let mut start = 0;
    let bytes = path.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        match byte {
            b'<' => depth += 1,
            b'>' => depth = depth.checked_sub(1)?,
            b':' if depth == 0 && bytes.get(index + 1) == Some(&b':') => start = index + 2,
            _ => {}
        }
    }
    (depth == 0).then(|| &path[start..])
}

/// Whether `name` is a Rust identifier of ASCII: a letter or `_`, then
/// letters, digits and `_` -- the one answer of the workspace's readers of
/// Rust's names, the rules' and the CI's.
#[must_use]
pub fn is_identifier(name: &str) -> bool {
    name.bytes()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Whether `text` holds `word` as a word of Rust: no letter, digit or `_`
/// on either side of it. An empty word is held by no text.
#[must_use]
pub fn names(text: &str, word: &str) -> bool {
    let part =
        |byte: Option<&u8>| byte.is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
    !word.is_empty()
        && text.match_indices(word).any(|(start, _)| {
            let bytes = text.as_bytes();
            !part(start.checked_sub(1).and_then(|before| bytes.get(before)))
                && !part(bytes.get(start + word.len()))
        })
}

/// What a row's cells are resolved against: the tree, and the packages of
/// its locks; and what a file names and defines, each read once a file,
/// however many rows name it -- a list a program writes names one file in
/// many rows.
struct Resolver<'t> {
    /// The tree.
    tree: &'t Tree,
    /// Every package its locks hold, by name.
    packages: BTreeSet<String>,
    /// The words of Rust of each file a row's function was looked up in
    /// ([`words`]), by the file's path; none where the tree does not have
    /// it.
    words_by_file: BTreeMap<String, Option<BTreeSet<&'t [u8]>>>,
    /// The items each file a row's item was looked up in defines
    /// ([`definitions`]), or why it is no Rust the rule can read, by the
    /// file's path; none where the tree does not have it.
    definitions_by_file: BTreeMap<String, Option<Result<BTreeSet<String>, Finding>>>,
}

impl<'t> Resolver<'t> {
    /// The resolver of `tree`. A lock that does not read holds no package
    /// here; the dependency rules say why it does not read.
    fn of(tree: &'t Tree) -> Self {
        let packages = LOCKS
            .iter()
            .filter_map(|lock| tree.file(lock))
            .filter_map(|bytes| atomos_cargo::lock::read(&String::from_utf8_lossy(bytes)).ok())
            .flat_map(|lock| lock.packages.into_iter().map(|package| package.name))
            .collect();
        Self {
            tree,
            packages,
            words_by_file: BTreeMap::new(),
            definitions_by_file: BTreeMap::new(),
        }
    }

    /// Whether the tree holds `path`: a file, a link, or a directory with a
    /// file beneath it, written with its `/` or without.
    fn holds(&self, path: &str) -> bool {
        !path.is_empty()
            && (self.tree.holds(path)
                || self
                    .tree
                    .holds_under(&format!("{}/", path.trim_end_matches('/'))))
    }

    /// The text of the file at `path`, where the tree holds one: borrowed
    /// where it is UTF-8, as a source is.
    fn text(&self, path: &str) -> Option<std::borrow::Cow<'t, str>> {
        self.tree.file(path).map(String::from_utf8_lossy)
    }

    /// Why `cell`, of the kind `kind`, names nothing the tree has, its row's
    /// other cells by their column `cells`; none where it does.
    fn unresolved(
        &mut self,
        kind: &Kind,
        cell: &str,
        cells: &dyn Fn(&str) -> String,
    ) -> Option<String> {
        match kind {
            Kind::Path => {
                (!self.holds(cell)).then(|| format!("names {cell}, which the tree does not have"))
            }
            Kind::Crate => (!self.packages.contains(cell)).then(|| {
                format!(
                    "names the crate {cell}, which neither {} nor {} holds",
                    LOCKS[0], LOCKS[1]
                )
            }),
            Kind::Item(column) => {
                let file = cells(column);
                let word = last_segment(cell).unwrap_or(cell);
                match self.definitions_of(&file) {
                    None => Some(format!(
                        "names `{cell}` in {file}, which the tree does not have"
                    )),
                    Some(Err(unread)) => Some(format!(
                        "names `{cell}` in {file}, which {}",
                        unread.message
                    )),
                    Some(Ok(defined)) => (!defined.contains(word))
                        .then(|| format!("names `{cell}`, which {file} no longer defines")),
                }
            }
            Kind::Mutation(column) => {
                let file = cells(column);
                match mutated(cell) {
                    // An identifier, so a word of Rust in a text exactly
                    // where it is one of the text's words ([`words`]).
                    Some(function) => match self.words_of(&file) {
                        None => Some(format!(
                            "names the function {function} in {file}, which the tree does not \
                             have"
                        )),
                        Some(words) => (!words.contains(function.as_bytes())).then(|| {
                            format!("names the function {function}, which {file} no longer names")
                        }),
                    },
                    // A mutation whose function is no identifier is held as
                    // the import holds it: by its file alone.
                    None => (!self.holds(&file))
                        .then(|| format!("names {file}, which the tree does not have")),
                }
            }
            Kind::User(column) => {
                let name = cells(column);
                let (file, word) = match cell.split_once(" (") {
                    None => (cell, name.as_str()),
                    Some((file, word)) => match word.strip_suffix(')') {
                        Some(word) => (file, word),
                        None => {
                            return Some(format!(
                                "writes `{cell}`, which is no user: `<path>`, or `<path> (<word>)` \
                                 with its closing parenthesis"
                            ));
                        }
                    },
                };
                let stages = cells(STAGES.0);
                if file.starts_with(RECORDS) && stages != STAGES.1 {
                    return Some(format!(
                        "names the record {file} as the user of `{name}`, which the stages \
                         {stages} need: a record starts no program, opens no device and checks no \
                         setting -- the user is the code or the script that does, and a row \
                         nothing uses goes; a record is the user of a tool of a measurement done \
                         by hand alone, its stages `{}`",
                        STAGES.1
                    ));
                }
                if file == SETUP && word == name {
                    return Some(format!(
                        "names {SETUP} as the user of `{name}`, the script that sets up every row \
                         and names each to do it: the user is the file that starts the program, \
                         opens the device or checks the setting, or `{SETUP} (<program>)` where \
                         the script starts a program of the row itself"
                    ));
                }
                self.unnamed(file, word, &format!("`{word}`"))
            }
        }
    }

    /// The words of Rust of the file at `file` ([`words`]), read the first
    /// time a row asks; none where the tree does not have it.
    fn words_of(&mut self, file: &str) -> Option<&BTreeSet<&'t [u8]>> {
        let tree = self.tree;
        self.words_by_file
            .entry(file.to_owned())
            .or_insert_with(|| tree.file(file).map(words))
            .as_ref()
    }

    /// The items the file at `file` defines ([`definitions`]), lexed the
    /// first time a row asks, or why it is no Rust the rule can read; none
    /// where the tree does not have it.
    fn definitions_of(&mut self, file: &str) -> Option<&Result<BTreeSet<String>, Finding>> {
        let tree = self.tree;
        self.definitions_by_file
            .entry(file.to_owned())
            .or_insert_with(|| {
                tree.file(file).map(|bytes| {
                    crate::syntax::lexed(file, bytes, ID).map(|(_, tokens)| {
                        let mut defined = BTreeSet::new();
                        definitions(tokens.stream(), &mut defined);
                        defined
                    })
                })
            })
            .as_ref()
    }

    /// Why the file at `file` does not name `word`, said as `said`; none
    /// where it does.
    fn unnamed(&self, file: &str, word: &str, said: &str) -> Option<String> {
        match self.text(file) {
            None => Some(format!(
                "names {said} in {file}, which the tree does not have"
            )),
            Some(text) if !names(&text, word) => {
                Some(format!("names {said}, which {file} no longer names"))
            }
            Some(_) => None,
        }
    }
}

/// Every word of Rust of the file `bytes`: each run of ASCII letters,
/// digits and `_`, as [`names`] bounds a word. An identifier is a word of
/// Rust in a file's text exactly where it is one of these, so that every
/// row of a file looks its function up here, the file read once. Read
/// from the bytes, which hold the text's every letter, digit and `_` where
/// [`names`] reads them -- a byte that is no character's, or one of a
/// character beyond ASCII, is none of them either way.
fn words(bytes: &[u8]) -> BTreeSet<&[u8]> {
    bytes
        .split(|byte| !(byte.is_ascii_alphanumeric() || *byte == b'_'))
        .filter(|word| !word.is_empty())
        .collect()
}

/// Every item `tokens` define, at any depth, added to `defined`: the name
/// after each of [`DEFINES`].
fn definitions(tokens: Stream<'_>, defined: &mut BTreeSet<String>) {
    let mut after_keyword = false;
    for token in tokens {
        match token {
            Token::Ident(ident) => {
                let name = crate::syntax::unraw(&ident);
                let keyword = DEFINES.contains(&name.as_str());
                if after_keyword {
                    defined.insert(name);
                }
                after_keyword = keyword;
            }
            Token::Group(group) => {
                definitions(group.stream(), defined);
                after_keyword = false;
            }
            Token::Punct(_) | Token::Literal(_) => after_keyword = false,
        }
    }
}

/// What mends a row of the list at `path` whose subject is gone: a list a
/// program writes, its writer's strike ([`STRUCK_BY`]); any other, the
/// row taken off with its subject.
fn mend(path: &str) -> String {
    STRUCK_BY
        .iter()
        .find(|(list, _)| *list == path)
        .map_or_else(
            || "the row goes with its subject, or names what the tree has".to_owned(),
            |(_, strike)| {
                format!("the list's writer strikes the row: run `{strike}`, never by hand")
            },
        )
}

/// The named columns of `declaration` but the reason, in order: what a
/// row's named cells stand for.
fn named(declaration: &Declaration) -> Vec<&str> {
    declaration
        .columns
        .iter()
        .filter_map(|column| match column {
            Column::Named(name) if name != WHY => Some(name.as_str()),
            _ => None,
        })
        .collect()
}

/// Every row of the list at `path`, `text`, whose cells of a declared kind
/// name nothing the tree has, and every kind the list's header declares
/// that is none. A list whose declaration does not read is C-LISTS-1's.
fn list_findings(path: &str, text: &str, resolver: &mut Resolver<'_>) -> Vec<Finding> {
    let Ok(declaration) = declared(text, open(path)) else {
        return Vec::new();
    };
    let columns = named(&declaration);
    let mut kinds = Vec::new();
    let mut findings = Vec::new();
    for subject in &declaration.subjects {
        match Kind::of(&subject.kind, &columns) {
            Some(kind) => kinds.push((&subject.column, kind)),
            None => findings.push(finding(
                path,
                header_line(text),
                format!(
                    "declares that `{}` names `{}`, which is no kind: a column names a `path`, a \
                     `crate`, an `item in <column>`, a `mutation in <column>` or the `user of \
                     <column>`, each <column> a named column of the list",
                    subject.column, subject.kind
                ),
            )),
        }
    }
    if kinds.is_empty() {
        return findings;
    }
    let mended = mend(path);
    for row in rows(text, &declaration).0 {
        let cells: Vec<&str> = row.named().collect();
        let cell = |column: &str| {
            columns
                .iter()
                .position(|named| *named == column)
                .and_then(|index| cells.get(index))
                .map_or_else(String::new, |cell| (*cell).to_owned())
        };
        for (column, kind) in &kinds {
            if let Some(why) = resolver.unresolved(kind, &cell(column), &cell) {
                findings.push(finding(path, row.line, format!("{why}: {mended}")));
            }
        }
    }
    findings
}

/// The line of `text`'s `# subjects:`, from one; nought where it has none.
fn header_line(text: &str) -> usize {
    text.lines()
        .position(|line| {
            line.strip_prefix('#')
                .is_some_and(|comment| comment.trim_start().starts_with("subjects:"))
        })
        .map_or(0, |index| index + 1)
}

/// A finding of the rule at `line` of `path`.
fn finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// Of the words `listed`, those no documentation of the Rust sources of
/// `tree` Clippy lints writes ([`LINTED`]) as a run of letters and digits
/// of a `doc` attribute among a file's tokens ([`struck`]): each word
/// struck from them as the first comment that writes it is read, and the
/// reading stopped once none is left. A file that does not lex writes none
/// here; the compiler and the rules that read it refuse it.
fn unwritten<'w>(tree: &Tree, mut listed: BTreeSet<&'w str>) -> BTreeSet<&'w str> {
    if listed.is_empty() {
        return listed;
    }
    for (path, bytes) in tree.under(LINTED) {
        if !crate::syntax::is_rust(path) {
            continue;
        }
        if let Ok((_, tokens)) = crate::syntax::lexed(path, bytes, ID)
            && struck(tokens.stream(), &mut listed).is_break()
        {
            break;
        }
    }
    listed
}

/// `listed` without the words of every `doc` attribute among `tokens`, at
/// any depth: an attribute's `#`, an inner one's `!`, and its brackets
/// holding `doc = "<text>"` -- each documentation comment, as the lexer
/// reads it, and one written so --, each run of letters and digits of its
/// text. The tokens are walked as they come, the two before a group kept
/// to tell an attribute's, and the walk breaks off once no word is left.
fn struck(tokens: Stream<'_>, listed: &mut BTreeSet<&str>) -> ControlFlow<()> {
    let (mut before, mut last): (Option<Token<'_>>, Option<Token<'_>>) = (None, None);
    for token in tokens {
        if let Token::Group(group) = token {
            let attribute = group.delimiter() == Delimiter::Bracket
                && (is_punct(last.as_ref(), '#')
                    || (is_punct(last.as_ref(), '!') && is_punct(before.as_ref(), '#')));
            let documentation = if attribute {
                doc_text(group.stream())
            } else {
                None
            };
            match documentation {
                Some(text) => {
                    for word in text
                        .split(|character: char| !character.is_ascii_alphanumeric())
                        .filter(|word| !word.is_empty())
                    {
                        listed.remove(word);
                    }
                }
                None => struck(group.stream(), listed)?,
            }
            if listed.is_empty() {
                return ControlFlow::Break(());
            }
        }
        (before, last) = (last, Some(token));
    }
    ControlFlow::Continue(())
}

/// The text of an attribute whose tokens within its brackets are `body`,
/// where it is `doc = "<text>"`, a string literal its value: its first
/// four tokens read, no more.
fn doc_text(body: Stream<'_>) -> Option<&str> {
    let mut body = body.into_iter();
    match (body.next(), body.next(), body.next(), body.next()) {
        (
            Some(Token::Ident(name)),
            Some(Token::Punct(equals)),
            Some(Token::Literal(literal)),
            None,
        ) if name.as_str() == "doc" && equals.as_char() == '=' => literal.value(),
        _ => None,
    }
}

/// Every word of Clippy's `doc-valid-idents` no documentation comment
/// writes, at its line of [`CLIPPY`]; and the file, where it does not read.
fn idents(tree: &Tree) -> Vec<Finding> {
    let Some(bytes) = tree.file(CLIPPY) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(bytes);
    let table: toml::Table = match toml::from_str(&text) {
        Ok(table) => table,
        Err(refused) => {
            return vec![finding(
                CLIPPY,
                0,
                format!("is no TOML Clippy reads: {}", refused.message()),
            )];
        }
    };
    let Some(listed) = table.get(IDENTS).and_then(toml::Value::as_array) else {
        return Vec::new();
    };
    let unwritten = unwritten(
        tree,
        listed
            .iter()
            .filter_map(toml::Value::as_str)
            .filter(|word| *word != DEFAULTS)
            .collect(),
    );
    listed
        .iter()
        .filter_map(toml::Value::as_str)
        .filter(|word| unwritten.contains(word))
        .map(|word| {
            let quoted = format!("\"{word}\"");
            let line = text
                .lines()
                .position(|line| line.contains(&quoted))
                .map_or(0, |index| index + 1);
            finding(
                CLIPPY,
                line,
                format!(
                    "{IDENTS} names {word}, which no documentation of the Rust sources Clippy lints \
                     writes: the word goes with the last text that wrote it"
                ),
            )
        })
        .collect()
}

/// Every row of a list of `tree` that names what the tree has not, and
/// every word of Clippy's documentation no comment writes.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut resolver = Resolver::of(tree);
    let mut findings: Vec<Finding> = lists(tree)
        .into_iter()
        .flat_map(|(path, text)| list_findings(path, &text, &mut resolver))
        .collect();
    findings.extend(idents(tree));
    findings
}

/// A list of paths, `ci/core-paths.tsv`'s form: data.
const PATHS: &str = "ci/core-paths.tsv";

/// The trees that break the rule.
const BREAKERS: &[Case] = &[
    Case {
        name: "a data list's row naming a file that is gone",
        files: &[(
            PATHS,
            "# kind: data\n# columns:\tpath\twhy\n# subjects:\tpath: path\n\
             crates/a/src/gone.rs\tthe core\n",
        )],
        links: &[],
    },
    Case {
        name: "an exception list's debt naming a folder that is gone",
        files: &[
            (
                "ci/temporary-code.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\n# subjects:\tpath: path\n\
                 crates/a/src/move\tuntil: 2027-01-16\trow: M0.8\tthe program of a move\n",
            ),
            ("crates/a/src/moved/mod.rs", "fn f() {}\n"),
        ],
        links: &[],
    },
    Case {
        name: "a written list's survivor of a function its file no longer names",
        files: &[
            (
                "ci/mutants-survived.tsv",
                "# kind: exceptions\n# columns:\tpath\tmutation\tmutants\tat\tseen\trevision\n\
                 # subjects:\tpath: path\tmutation: mutation in path\n\
                 crates/a/src/lib.rs\treplace < with <= in gone\t1\t1:1\t2026-12-09\td3e45266\n",
            ),
            ("crates/a/src/lib.rs", "fn kept() {}\n"),
        ],
        links: &[],
    },
    Case {
        name: "a crate no lock holds",
        files: &[
            (
                "ci/root-examples.tsv",
                "# kind: data\n# columns:\tcrate\twhy\n# subjects:\tcrate: crate\n\
                 atomos-gone\tits example\n",
            ),
            (
                "Cargo.lock",
                "version = 4\n\n[[package]]\nname = \"atomos-kept\"\nversion = \"0.1.0\"\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "an item its file no longer names",
        files: &[
            (
                "ci/pauses.tsv",
                "# kind: data\n# columns:\tpath\tfunction\twhy\n\
                 # subjects:\tpath: path\tfunction: item in path\n\
                 crates/a/src/lib.rs\tDaemon::linking\ta pause\n",
            ),
            ("crates/a/src/lib.rs", "impl Daemon { fn linked() {} }\n"),
        ],
        links: &[],
    },
    Case {
        name: "a tool whose user no longer starts it",
        files: &[
            (
                "ci/tools.tsv",
                "# kind: data\n# columns:\tkind\tname\tused by\twhy\n\
                 # subjects:\tused by: user of name\n\
                 package\tnetsniff-ng\tcrates/a/src/lib.rs (trafgen)\tthe floods\n",
            ),
            ("crates/a/src/lib.rs", "fn flood() {}\n"),
        ],
        links: &[],
    },
    Case {
        name: "a tool a stage needs whose user is a record",
        files: &[
            (
                "ci/tools.tsv",
                "# kind: data\n# columns:\tkind\tname\tstages\tused by\twhy\n\
                 # subjects:\tused by: user of name\n\
                 package\tnghttp2-client\ttests\tdocs/measurements/0353-web-traffic-at-the-ingress.md\t\
                 nghttp, the HTTP/2 client of the ingress oracles\n",
            ),
            (
                "docs/measurements/0353-web-traffic-at-the-ingress.md",
                "# Web traffic at the ingress\n\nnghttp2-client's nghttp drove the streams.\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a tool whose user is the script that sets every row up",
        files: &[
            (
                "ci/tools.tsv",
                "# kind: data\n# columns:\tkind\tname\tstages\tused by\twhy\n\
                 # subjects:\tused by: user of name\n\
                 setting\tperf-events\tby-hand\tci/host-setup.sh\tperf may profile\n",
            ),
            (
                "ci/host-setup.sh",
                "if named perf-events; then\n    echo 'kernel.perf_event_paranoid = 2'\nfi\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a kind that is none",
        files: &[(
            PATHS,
            "# kind: data\n# columns:\tpath\twhy\n# subjects:\tpath: file\n",
        )],
        links: &[],
    },
    Case {
        name: "a word of the documentation no comment writes",
        files: &[
            (CLIPPY, "doc-valid-idents = [\"VirtualBox\", \"..\"]\n"),
            ("crates/a/src/lib.rs", "//! A VMware guest.\n"),
        ],
        links: &[],
    },
];

/// The trees that keep the rule.
const PASSERS: &[Case] = &[
    Case {
        name: "every row names what the tree has",
        files: &[
            (
                PATHS,
                "# kind: data\n# columns:\tpath\twhy\n# subjects:\tpath: path\n\
                 crates/a/src/lib.rs\tthe core\ncrates/a/src/\tits folder\ncrates/a\tits crate\n",
            ),
            (
                "ci/pauses.tsv",
                "# kind: data\n# columns:\tpath\tfunction\twhy\n\
                 # subjects:\tpath: path\tfunction: item in path\n\
                 crates/a/src/lib.rs\tDaemon::linking\ta pause\n",
            ),
            (
                "ci/mutants-survived.tsv",
                "# kind: exceptions\n# columns:\tpath\tmutation\tmutants\tat\tseen\trevision\n\
                 # subjects:\tpath: path\tmutation: mutation in path\n\
                 crates/a/src/lib.rs\treplace < with <= in Daemon::linking\t1\t1:1\t2026-12-09\t\
                 d3e45266\n\
                 crates/a/src/lib.rs\tdelete match arm in <impl Display for Daemon<'_>>\t1\t1:1\t\
                 2026-12-09\td3e45266\n",
            ),
            (
                "ci/tools.tsv",
                "# kind: data\n# columns:\tkind\tname\tstages\tused by\twhy\n\
                 # subjects:\tused by: user of name\n\
                 package\tnetsniff-ng\ttests\tcrates/a/src/lib.rs (trafgen)\tthe floods\n\
                 package\tgit\tall\tcrates/a/src/lib.rs\tthe tree\n\
                 package\tiperf3\tby-hand\tdocs/measurements/0043-firewall.md\tthe throughput\n\
                 package\tacl\ttests\tci/host-setup.sh (setfacl)\tthe devices' access\n",
            ),
            (
                "docs/measurements/0043-firewall.md",
                "# The firewall\n\niperf3 measured the throughput.\n",
            ),
            ("ci/host-setup.sh", "setfacl -m \"u:${who}:rw\" /dev/kvm\n"),
            (
                "ci/root-examples.tsv",
                "# kind: data\n# columns:\tcrate\twhy\n# subjects:\tcrate: crate\n\
                 atomos-kept\tits example\nafl\tthe fuzz targets' runtime\n",
            ),
            (
                "Cargo.lock",
                "version = 4\n\n[[package]]\nname = \"atomos-kept\"\nversion = \"0.1.0\"\n",
            ),
            (
                "fuzz/Cargo.lock",
                "version = 4\n\n[[package]]\nname = \"afl\"\nversion = \"0.18.0\"\n",
            ),
            (
                "crates/a/src/lib.rs",
                "//! The daemon's VirtualBox guest.\nimpl Daemon { fn linking() { git(); trafgen(); } }\n",
            ),
            (CLIPPY, "doc-valid-idents = [\"VirtualBox\", \"..\"]\n"),
        ],
        links: &[],
    },
    Case {
        name: "a list that declares no subjects",
        files: &[(
            PATHS,
            "# kind: data\n# columns:\tpath\twhy\ncrates/a/src/gone.rs\tthe core\n",
        )],
        links: &[],
    },
];

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Kind, RULE, is_identifier, mutated, names};
    use crate::Tree;

    /// What the rule says of `files`, each finding as the driver says it.
    fn said(files: &[(&str, &str)]) -> Vec<String> {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        (RULE.check)(&tree)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Verifies: REQ-CI-6182. Technique: decision table over a kind's
    /// words. Oracle: specification (CONTRIBUTING §10, C-LISTS-3: five
    /// kinds, each `<column>` a named column of the list).
    #[test]
    fn a_kind_is_read_by_its_words_and_its_column() {
        let columns = ["path", "name"];
        for (written, kind) in [
            ("path", Some(Kind::Path)),
            ("crate", Some(Kind::Crate)),
            ("item in path", Some(Kind::Item("path".to_owned()))),
            ("mutation in path", Some(Kind::Mutation("path".to_owned()))),
            ("user of name", Some(Kind::User("name".to_owned()))),
            ("item in file", None),
            ("user of why", None),
            ("file", None),
            ("Path", None),
            ("item path", None),
        ] {
            assert_eq!(Kind::of(written, &columns), kind, "{written}");
        }
    }

    /// Verifies: REQ-CI-6182. Technique: equivalence partitioning of
    /// mutations by the way cargo-mutants names their function -- an
    /// operator's or an arm's `in <path>`, a body replaced with or without
    /// a return type, an `impl`'s method -- and what names none as an
    /// identifier. Oracle: cargo-mutants' names, as its lists write them.
    #[test]
    fn a_mutation_names_the_function_it_is_made_in() {
        for (mutation, name) in [
            ("replace || with && in Store::get", Some("get")),
            ("delete match arm Some(\"x\") in main", Some("main")),
            ("replace f -> bool with true", Some("f")),
            ("replace Root::clients with ()", Some("clients")),
            (
                "replace <impl serde::de::Visitor<'de> for Visitor>::expecting -> \
                 std::fmt::Result with Ok(Default::default())",
                Some("expecting"),
            ),
            (
                "delete field protocol from struct Offer expression in a_stranger",
                Some("a_stranger"),
            ),
            ("delete ! in <impl Display for Job>::fmt", Some("fmt")),
            ("replace + with -", None),
            ("swap x", None),
            ("replace <impl A for B> with ()", None),
            ("replace + with - in <impl A for B>>::f", None),
            ("replace + with - in a::9b", None),
            ("replace + with - in a::", None),
        ] {
            assert_eq!(mutated(mutation), name, "{mutation}");
        }
    }

    /// Verifies: REQ-CI-39, REQ-CI-6182. Technique: partition. Oracle:
    /// specification -- the Rust reference's identifiers of ASCII: a
    /// letter or `_`, then letters, digits and `_`.
    #[test]
    fn an_identifier_begins_with_a_letter_or_an_underscore() {
        for (word, wanted) in [
            ("_", true),
            ("a1_b", true),
            ("Store", true),
            ("1a", false),
            ("", false),
            ("a-b", false),
            ("::", false),
            ("a\u{e9}", false),
        ] {
            assert_eq!(is_identifier(word), wanted, "{word}");
        }
    }

    /// Verifies: REQ-CI-6182. Technique: equivalence partitioning of
    /// where a word stands in a text: alone, at either end, or as a part of
    /// a longer word, which is no mention of it. Oracle: Rust's
    /// identifiers, letters, digits and `_`.
    #[test]
    fn a_word_is_named_only_as_a_word_of_its_own() {
        assert!(names("fn get() {}", "get"));
        assert!(names("get", "get"));
        assert!(names("x.get", "get"));
        assert!(names("/dev/kvm opened", "/dev/kvm"));
        assert!(!names("fn get_all() {}", "get"));
        assert!(!names("forget", "get"));
        assert!(!names("getter forget", "get"));
        assert!(!names("", "get"));
        assert!(!names("get", ""));
    }

    /// Verifies: REQ-CI-6182. Technique: decision table, for each kind,
    /// over what the tree holds of a row's subject -- there, moved to
    /// another place, gone, misspelt -- each but the first a finding at the
    /// row's line naming the subject. Oracle: the files the tree holds
    /// (`git ls-files`'s paths), the packages of its lock, and the words of
    /// the file a row names.
    #[test]
    fn a_row_resolves_only_where_the_tree_has_its_subject() {
        let lock = "version = 4\n\n[[package]]\nname = \"atomos-kept\"\nversion = \"0.1.0\"\n";
        let paths = |cell: &str| {
            format!(
                "# kind: data\n# columns:\tpath\twhy\n# subjects:\tpath: path\n{cell}\tthe core\n"
            )
        };
        let crates = |cell: &str| {
            format!(
                "# kind: data\n# columns:\tcrate\twhy\n# subjects:\tcrate: crate\n{cell}\tits example\n"
            )
        };
        let items = |cell: &str| {
            format!(
                "# kind: data\n# columns:\tpath\tfunction\twhy\n\
                 # subjects:\tfunction: item in path\ncrates/a/src/lib.rs\t{cell}\ta pause\n"
            )
        };
        let mutations = |cell: &str| {
            format!(
                "# kind: exceptions\n# columns:\tpath\tmutation\tmutants\tat\tseen\trevision\n\
                 # subjects:\tmutation: mutation in path\n\
                 crates/a/src/lib.rs\t{cell}\t1\t1:1\t2026-12-09\td3e45266\n"
            )
        };
        let users = |cell: &str| {
            format!(
                "# kind: data\n# columns:\tkind\tname\tused by\twhy\n\
                 # subjects:\tused by: user of name\npackage\tgit\t{cell}\tthe tree\n"
            )
        };
        let source = "impl Daemon { fn linking() { git(); trafgen(); } }\n";
        for (list, text, findings) in [
            ("ci/core-paths.tsv", paths("crates/a/src/lib.rs"), 0),
            ("ci/core-paths.tsv", paths("crates/b/src/lib.rs"), 1),
            ("ci/core-paths.tsv", paths("crates/a/src/gone.rs"), 1),
            ("ci/core-paths.tsv", paths("crates/a/src/lib.r"), 1),
            ("ci/root-examples.tsv", crates("atomos-kept"), 0),
            ("ci/root-examples.tsv", crates("atomos-gone"), 1),
            ("ci/root-examples.tsv", crates("atomos-kep"), 1),
            ("ci/pauses.tsv", items("Daemon::linking"), 0),
            ("ci/pauses.tsv", items("Other::linked"), 1),
            ("ci/pauses.tsv", items("Daemon::link"), 1),
            ("ci/pauses.tsv", items("a>b"), 1),
            ("ci/pauses.tsv", items("git"), 1),
            ("ci/pauses.tsv", items("Daemon"), 1),
            (
                "ci/mutants-survived.tsv",
                mutations("delete ! in linking"),
                0,
            ),
            (
                "ci/mutants-survived.tsv",
                mutations("delete ! in linked"),
                1,
            ),
            ("ci/mutants-survived.tsv", mutations("replace + with -"), 0),
            ("ci/tools.tsv", users("crates/a/src/lib.rs"), 0),
            ("ci/tools.tsv", users("crates/a/src/lib.rs (trafgen)"), 0),
            ("ci/tools.tsv", users("crates/a/src/lib.rs (tshark)"), 1),
            ("ci/tools.tsv", users("crates/b/src/lib.rs"), 1),
            ("ci/tools.tsv", users("crates/a/src/lib.rs (trafgen"), 1),
        ] {
            let found = said(&[
                (list, text.as_str()),
                ("crates/a/src/lib.rs", source),
                ("Cargo.lock", lock),
            ]);
            assert_eq!(found.len(), findings, "{text}: {found:?}");
            for finding in found {
                assert!(
                    finding.starts_with(&format!("{list}:4:0: names "))
                        || finding.starts_with(&format!("{list}:4:0: writes ")),
                    "{finding}"
                );
            }
        }
        // A mutation whose function is no identifier is held by its file.
        let gone = said(&[(
            "ci/mutants-survived.tsv",
            mutations("replace + with -").as_str(),
        )]);
        assert_eq!(
            gone,
            [
                "ci/mutants-survived.tsv:4:0: names crates/a/src/lib.rs, which the tree does not \
                 have: the list's writer strikes the row: run `cargo xtask campaign prune`, \
                 never by hand (C-LISTS-3, \u{a7}10)"
            ]
        );
    }

    /// Verifies: REQ-CI-6182. Technique: decision table over who a tool's
    /// user is -- code, a script by a program it starts, the setup script by
    /// the row's own name, a record -- and whether a stage needs the row or
    /// it is a tool of a measurement done by hand (`by-hand`). Oracle:
    /// specification (CONTRIBUTING \u{a7}10, C-LISTS-3; the coordinator's
    /// ruling on archreview finding 1): a record uses nothing, so it is the
    /// user of a `by-hand` row alone, and the setup script names every row
    /// to set it up.
    #[test]
    fn a_record_or_the_setup_script_is_no_user_of_what_a_stage_needs() {
        let found = |stages: &str, name: &str, user: &str| {
            said(&[
                (
                    "ci/tools.tsv",
                    &format!(
                        "# kind: data\n# columns:\tkind\tname\tstages\tused by\twhy\n\
                         # subjects:\tused by: user of name\n\
                         package\t{name}\t{stages}\t{user}\twhy\n"
                    ),
                ),
                ("crates/a/src/lib.rs", "fn f() { iperf3(); setfacl(); }\n"),
                (
                    "ci/host-setup.sh",
                    "if named iperf3; then setfacl -m x; fi\n",
                ),
                (
                    "docs/measurements/0043-firewall.md",
                    "iperf3 and setfacl ran.\n",
                ),
            ])
            .len()
        };
        let record = "docs/measurements/0043-firewall.md";
        for (stages, name, user, findings) in [
            ("tests", "iperf3", "crates/a/src/lib.rs", 0),
            ("by-hand", "iperf3", "crates/a/src/lib.rs", 0),
            ("by-hand", "iperf3", record, 0),
            ("tests", "iperf3", record, 1),
            ("tests,by-hand", "iperf3", record, 1),
            (
                "by-hand",
                "acl",
                "docs/measurements/0043-firewall.md (setfacl)",
                0,
            ),
            (
                "tests",
                "acl",
                "docs/measurements/0043-firewall.md (setfacl)",
                1,
            ),
            ("tests", "acl", "ci/host-setup.sh (setfacl)", 0),
            ("tests", "iperf3", "ci/host-setup.sh", 1),
            ("by-hand", "iperf3", "ci/host-setup.sh", 1),
            ("by-hand", "iperf3", "ci/host-setup.sh (iperf3)", 1),
        ] {
            assert_eq!(
                found(stages, name, user),
                findings,
                "{stages} {name} {user}"
            );
        }
    }

    /// Verifies: REQ-CI-6182, REQ-CI-600. Technique: specification-based,
    /// the rule's breakers said in full. Oracle: CONTRIBUTING §10 -- a row
    /// whose subject is gone is said at its line with what it names and
    /// how it is mended: by hand where the list is kept by hand, by its
    /// writer where a program writes it.
    #[test]
    fn a_gone_subject_is_said_at_its_row_with_its_mend() {
        let said_of = |case: usize| -> Vec<String> {
            (RULE.check)(&RULE.breakers[case].tree())
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            said_of(0),
            [
                "ci/core-paths.tsv:4:0: names crates/a/src/gone.rs, which the tree does not have: \
                 the row goes with its subject, or names what the tree has (C-LISTS-3, \u{a7}10)"
            ]
        );
        assert_eq!(
            said_of(1),
            [
                "ci/temporary-code.tsv:4:0: names crates/a/src/move, which the tree does not \
                 have: the row goes with its subject, or names what the tree has (C-LISTS-3, \
                 \u{a7}10)"
            ]
        );
        assert_eq!(
            said_of(2),
            [
                "ci/mutants-survived.tsv:4:0: names the function gone, which crates/a/src/lib.rs \
                 no longer names: the list's writer strikes the row: run `cargo xtask campaign \
                 prune`, never by hand (C-LISTS-3, \u{a7}10)"
            ]
        );
        assert!(
            said_of(3)[0].contains("names the crate atomos-gone, which neither Cargo.lock nor")
        );
        assert!(said_of(4)[0].contains("names `Daemon::linking`, which crates/a/src/lib.rs no"));
        assert!(said_of(5)[0].contains("names `trafgen`, which crates/a/src/lib.rs no longer"));
        assert_eq!(
            said_of(6),
            ["ci/tools.tsv:4:0: names the record \
                 docs/measurements/0353-web-traffic-at-the-ingress.md as the user of \
                 `nghttp2-client`, which the stages tests need: a record starts no program, opens \
                 no device and checks no setting -- the user is the code or the script that does, \
                 and a row nothing uses goes; a record is the user of a tool of a measurement \
                 done by hand alone, its stages `by-hand`: the row goes with its subject, or names \
                 what the tree has (C-LISTS-3, \u{a7}10)"]
        );
        assert_eq!(
            said_of(7),
            [
                "ci/tools.tsv:4:0: names ci/host-setup.sh as the user of `perf-events`, the \
                 script that sets up every row and names each to do it: the user is the file that \
                 starts the program, opens the device or checks the setting, or \
                 `ci/host-setup.sh (<program>)` where the script starts a program of the row \
                 itself: the row goes with its subject, or names what the tree has (C-LISTS-3, \
                 \u{a7}10)"
            ]
        );
        assert_eq!(
            said_of(8),
            [
                "ci/core-paths.tsv:3:0: declares that `path` names `file`, which is no kind: a \
                 column names a `path`, a `crate`, an `item in <column>`, a `mutation in <column>` \
                 or the `user of <column>`, each <column> a named column of the list (C-LISTS-3, \
                 \u{a7}10)"
            ]
        );
        assert_eq!(
            said_of(9),
            [
                "clippy.toml:1:0: doc-valid-idents names VirtualBox, which no documentation of \
                 the Rust sources Clippy lints writes: the word goes with the last text that \
                 wrote it (C-LISTS-3, \u{a7}10)"
            ]
        );
    }

    /// Verifies: REQ-CI-6182, REQ-CI-600. Technique: metamorphic. Oracle:
    /// invariant -- taking away the code a row names turns no finding into
    /// one; taking the row away with it turns it back into none.
    #[test]
    fn the_row_goes_with_the_code() {
        let header = "# kind: exceptions\n# columns:\tpath\twhy\n# subjects:\tpath: path\n";
        let row = format!("{header}crates/a/src/move\tuntil: 2027-01-16\trow: M0.8\twhy\n");
        let list = "ci/temporary-code.tsv";
        assert_eq!(
            said(&[
                (list, row.as_str()),
                ("crates/a/src/move/mod.rs", "fn f() {}\n")
            ]),
            Vec::<String>::new()
        );
        assert_eq!(said(&[(list, row.as_str())]).len(), 1);
        assert_eq!(said(&[(list, header)]), Vec::<String>::new());
    }

    /// Verifies: REQ-CI-6182. Technique: equivalence partitioning of where
    /// an item's name stands in its file: defined by each keyword, at any
    /// depth -- in an `impl`, in a macro's body, raw --, or only called,
    /// written in a comment or a string, and a file that is gone or does
    /// not lex. Oracle: the lexer's tokens, as the compiler reads them.
    #[test]
    fn an_item_resolves_only_where_its_file_defines_it() {
        let found = |source: &str, cell: &str| {
            said(&[
                (
                    "ci/pauses.tsv",
                    &format!(
                        "# kind: data\n# columns:\tpath\tfunction\twhy\n\
                         # subjects:\tfunction: item in path\ncrates/a/src/lib.rs\t{cell}\twhy\n"
                    ),
                ),
                ("crates/a/src/lib.rs", source),
            ])
        };
        for keyword in [
            "fn", "struct", "enum", "union", "trait", "type", "const", "static", "mod",
        ] {
            assert_eq!(
                found(&format!("pub {keyword} item"), "item"),
                Vec::<String>::new()
            );
        }
        for defined in [
            "impl A { pub(crate) const fn item() {} }",
            "proptest! { #[test] fn item(x in 0..1) {} }",
            "fn r#item() {}",
            "mod tests { mod nested { fn item() {} } }",
        ] {
            assert_eq!(found(defined, "A::item"), Vec::<String>::new(), "{defined}");
        }
        for undefined in [
            "fn other() { item(); }",
            "// fn item\nfn other() {}",
            "const NAME: &str = \"fn item\";",
            "fn other() { let item = 1; }",
        ] {
            assert_eq!(
                found(undefined, "item"),
                [
                    "ci/pauses.tsv:4:0: names `item`, which crates/a/src/lib.rs no longer defines: \
                  the row goes with its subject, or names what the tree has (C-LISTS-3, \u{a7}10)"
                ],
                "{undefined}"
            );
        }
        let unread = found("fn item( {", "item");
        assert_eq!(unread.len(), 1);
        assert!(
            unread[0].starts_with(
                "ci/pauses.tsv:4:0: names `item` in crates/a/src/lib.rs, which is no Rust the rule \
                 can read"
            ),
            "{unread:?}"
        );
        let gone = said(&[(
            "ci/pauses.tsv",
            "# kind: data\n# columns:\tpath\tfunction\twhy\n\
             # subjects:\tfunction: item in path\ncrates/a/src/gone.rs\titem\twhy\n",
        )]);
        assert_eq!(
            gone,
            [
                "ci/pauses.tsv:4:0: names `item` in crates/a/src/gone.rs, which the tree does not have: \
              the row goes with its subject, or names what the tree has (C-LISTS-3, \u{a7}10)"
            ]
        );
    }

    /// Verifies: REQ-CI-6182. Technique: partition of the rows of one
    /// file, each looked up in the file read once -- one row held and one
    /// stale, of a mutation's function and of an item, and two rows of a
    /// file the tree does not have and of one that does not lex. Oracle:
    /// specification -- each row said by its own subject at its own line,
    /// as though it were the file's only row.
    #[test]
    fn each_row_of_a_file_read_once_is_held_by_its_own_subject() {
        let source = "impl Daemon { fn linking() { git(); trafgen(); } }\n";
        let mutations = |file: &str, functions: [&str; 2]| {
            format!(
                "# kind: exceptions\n# columns:\tpath\tmutation\tmutants\tat\tseen\trevision\n\
                 # subjects:\tmutation: mutation in path\n\
                 {file}\tdelete ! in {}\t1\t1:1\t2026-12-09\td3e45266\n\
                 {file}\tdelete ! in {}\t1\t1:1\t2026-12-09\td3e45266\n",
                functions[0], functions[1]
            )
        };
        let items = |file: &str, cells: [&str; 2]| {
            format!(
                "# kind: data\n# columns:\tpath\tfunction\twhy\n\
                 # subjects:\tfunction: item in path\n\
                 {file}\t{}\ta pause\n{file}\t{}\ta pause\n",
                cells[0], cells[1]
            )
        };
        let mend =
            "the row goes with its subject, or names what the tree has (C-LISTS-3, \u{a7}10)";
        let strike = "the list's writer strikes the row: run `cargo xtask campaign prune`, never by hand \
             (C-LISTS-3, \u{a7}10)";
        let list = "ci/mutants-survived.tsv";
        let lib = "crates/a/src/lib.rs";
        assert_eq!(
            said(&[
                (list, mutations(lib, ["linking", "linked"]).as_str()),
                (lib, source)
            ]),
            [format!(
                "{list}:5:0: names the function linked, which {lib} no longer names: {strike}"
            )]
        );
        assert_eq!(
            said(&[
                (list, mutations(lib, ["linked", "linking"]).as_str()),
                (lib, source)
            ]),
            [format!(
                "{list}:4:0: names the function linked, which {lib} no longer names: {strike}"
            )]
        );
        let gone = "crates/a/src/gone.rs";
        assert_eq!(
            said(&[
                (list, mutations(gone, ["linking", "linked"]).as_str()),
                (lib, source)
            ]),
            [(4, "linking"), (5, "linked")].map(|(line, function)| {
                format!(
                    "{list}:{line}:0: names the function {function} in {gone}, which the tree \
                     does not have: {strike}"
                )
            })
        );
        let pauses = "ci/pauses.tsv";
        assert_eq!(
            said(&[
                (pauses, items(lib, ["Daemon::linking", "git"]).as_str()),
                (lib, source)
            ]),
            [format!(
                "{pauses}:5:0: names `git`, which {lib} no longer defines: {mend}"
            )]
        );
        let unread = said(&[
            (pauses, items(lib, ["linking", "linked"]).as_str()),
            (lib, "fn linking( {"),
        ]);
        assert_eq!(unread.len(), 2, "{unread:?}");
        for (finding, (line, cell)) in unread.iter().zip([(4, "linking"), (5, "linked")]) {
            assert!(
                finding.starts_with(&format!(
                    "{pauses}:{line}:0: names `{cell}` in {lib}, which is no Rust the rule can read"
                )),
                "{finding}"
            );
        }
    }

    /// Verifies: REQ-CI-6182. Technique: partition of the bytes beside a
    /// function's name in a file that is no UTF-8 -- a byte that is no
    /// character's, either side, and one of a character beyond ASCII.
    /// Oracle: [`names`] over the file's text as the rule read it before
    /// it read a file's words once, `String::from_utf8_lossy`'s: a word
    /// there is a word here.
    #[test]
    fn a_function_beside_bytes_of_no_character_is_a_word_as_the_text_has_it() {
        let source: &[u8] = b"fn linking() {}\n// \xffgone\xc3x l\xc3\xa9\n";
        let text = String::from_utf8_lossy(source);
        for (function, held) in [
            ("linking", true),
            ("gone", true),
            ("x", true),
            ("l", true),
            ("gonex", false),
            ("linked", false),
        ] {
            assert_eq!(names(&text, function), held, "{function}");
            let mut tree = Tree::new();
            tree.insert(
                "ci/mutants-survived.tsv",
                format!(
                    "# kind: exceptions\n# columns:\tpath\tmutation\tmutants\tat\tseen\trevision\n\
                     # subjects:\tmutation: mutation in path\n\
                     crates/a/src/lib.rs\tdelete ! in {function}\t1\t1:1\t2026-12-09\td3e45266\n"
                ),
            );
            tree.insert("crates/a/src/lib.rs", source);
            assert_eq!((RULE.check)(&tree).is_empty(), held, "{function}");
        }
    }

    /// Verifies: REQ-CI-6182. Technique: partition of where the words of
    /// `doc-valid-idents` are written among the files read in order -- each
    /// in the first, one in the first and one only in the last, and one in
    /// no file -- and of the list's entries, a word twice and `..`. Oracle:
    /// specification -- a word is held by any file's documentation,
    /// however late it is read, and said otherwise, once each time it is
    /// listed.
    #[test]
    fn a_word_written_only_in_the_last_file_read_is_held() {
        let found = |listed: &str, last: &str| {
            said(&[
                ("clippy.toml", listed),
                ("crates/a/src/lib.rs", "//! The VirtualBox guest.\n"),
                ("crates/b/src/lib.rs", "//! Nothing listed.\n"),
                ("fuzz/targets/z.rs", last),
            ])
        };
        let both = "doc-valid-idents = [\"VirtualBox\", \"PipeWire\", \"..\"]\n";
        assert_eq!(found(both, "//! PipeWire's graph.\n"), Vec::<String>::new());
        assert_eq!(
            found(both, "/// PipeWire\nfn f() {}\n"),
            Vec::<String>::new()
        );
        let unwritten = found(both, "// PipeWire\n");
        assert_eq!(unwritten.len(), 1, "{unwritten:?}");
        assert!(
            unwritten[0].starts_with("clippy.toml:1:0: doc-valid-idents names PipeWire, which"),
            "{unwritten:?}"
        );
        let twice = "doc-valid-idents = [\"PipeWire\", \"PipeWire\"]\n";
        assert_eq!(found(twice, "// PipeWire\n").len(), 2);
        assert_eq!(found(twice, "//! PipeWire\n"), Vec::<String>::new());
    }

    /// Verifies: REQ-CI-6182. Technique: equivalence partitioning of what
    /// the rule reads besides the rows: a list whose declaration does not
    /// read (C-LISTS-1's), a lock that does not read, and Clippy's
    /// configuration absent, not TOML, without the key, and its defaults'
    /// `..`. Oracle: specification -- each is no finding of this rule but
    /// Clippy's file that does not read.
    #[test]
    fn what_does_not_read_is_another_rule_s_or_said_once() {
        assert_eq!(
            said(&[(
                "ci/core-paths.tsv",
                "# columns:\tpath\twhy\n# subjects:\tpath: path\ncrates/gone\twhy\n",
            )]),
            Vec::<String>::new()
        );
        let crates = "# kind: data\n# columns:\tcrate\twhy\n# subjects:\tcrate: crate\nafl\twhy\n";
        assert_eq!(
            said(&[
                ("ci/root-examples.tsv", crates),
                ("Cargo.lock", "[[package]\n")
            ])
            .len(),
            1
        );
        assert_eq!(
            said(&[("crates/a/src/lib.rs", "//! x\n")]),
            Vec::<String>::new()
        );
        assert_eq!(
            said(&[("clippy.toml", "too-many-lines-threshold = 100\n")]),
            Vec::<String>::new()
        );
        assert_eq!(
            said(&[("clippy.toml", "doc-valid-idents = [\"..\"]\n")]),
            Vec::<String>::new()
        );
        let unread = said(&[("clippy.toml", "doc-valid-idents = [\n")]);
        assert_eq!(unread.len(), 1);
        assert!(
            unread[0].starts_with("clippy.toml:0:0: is no TOML Clippy reads"),
            "{unread:?}"
        );
        // A word of an inner and of an outer documentation comment counts,
        // a word of a plain comment or of code does not.
        let words = |source: &str| {
            said(&[
                ("clippy.toml", "doc-valid-idents = [\"PipeWire\"]\n"),
                ("crates/a/src/lib.rs", source),
                // A file of the sources that is no Rust writes no word.
                ("crates/a/Cargo.toml", "# PipeWire\n/// PipeWire\n"),
            ])
            .len()
        };
        assert_eq!(words("//! PipeWire's graph.\n"), 0);
        assert_eq!(words("    /// The PipeWire node.\nfn f() {}\n"), 0);
        assert_eq!(words("// PipeWire\nfn pipewire() { PipeWire(); }\n"), 1);
        assert_eq!(words("/// PipeWires\n"), 1);
    }

    /// Verifies: REQ-CI-6182. Technique: equivalence partitioning of where
    /// a word of `doc-valid-idents` stands in the Rust sources Clippy lints:
    /// a documentation comment of each form, a `doc` attribute written as
    /// one, at any depth and in the fuzz targets' package -- each holding it
    /// -- and a plain comment of four slashes, a string that looks like a
    /// comment, an attribute of another name, a file that does not lex and
    /// one Clippy does not lint -- each none. Oracle: the Rust reference's
    /// documentation comments, which the lexer turns into `doc`
    /// attributes, as Clippy's `doc_markdown` reads them.
    #[test]
    fn a_word_is_held_by_the_documentation_the_lexer_reads() {
        let held = |path: &str, source: &str| {
            said(&[
                ("clippy.toml", "doc-valid-idents = [\"PipeWire\"]\n"),
                (path, source),
            ])
            .is_empty()
        };
        let lib = "crates/a/src/lib.rs";
        for source in [
            "/// The PipeWire node.\nfn f() {}\n",
            "//! PipeWire's graph.\n",
            "/** The PipeWire node. */\nfn f() {}\n",
            "/*! PipeWire's graph. */\n",
            "#[doc = \"The PipeWire node.\"]\nfn f() {}\n",
            "#![doc = \"PipeWire's graph.\"]\n",
            "mod a { impl B { /// The PipeWire node.\n fn f() {} } }\n",
            "#[doc = \"A \\\"PipeWire\\\" node.\"]\nfn f() {}\n",
        ] {
            assert!(held(lib, source), "{source}");
        }
        assert!(held("fuzz/src/lib.rs", "//! PipeWire's graph.\n"));
        assert!(held("fuzz/targets/a.rs", "//! PipeWire's graph.\n"));
        for (path, source) in [
            (lib, "//// PipeWire\nfn f() {}\n"),
            (lib, "const S: &str = \"/// PipeWire\";\n"),
            (lib, "const S: &str = \"\n/// PipeWire\n\";\n"),
            (lib, "#[cfg(doc = \"PipeWire\")]\nfn f() {}\n"),
            (lib, "fn f() { vec![doc = \"PipeWire\"]; }\n"),
            (lib, "/// PipeWire\nfn f( {\n"),
            ("ci/manual.py", "# PipeWire\n"),
            ("docs/a.rs", "/// PipeWire\n"),
        ] {
            assert!(!held(path, source), "{path}: {source}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6182. Technique: property. Oracle: invariant --
        /// of a list's rows over paths the tree has and paths it has not,
        /// in any number and order, the findings are exactly the rows whose
        /// path is gone, each at its own line, and the others none.
        #[test]
        fn the_findings_are_exactly_the_rows_whose_subject_is_gone(
            present in prop::collection::vec(any::<bool>(), 0..24),
        ) {
            let mut list = "# kind: data\n# columns:\tpath\twhy\n# subjects:\tpath: path\n"
                .to_owned();
            let mut files = Vec::new();
            let mut expected = Vec::new();
            for (index, there) in present.iter().enumerate() {
                let path = format!("crates/a/src/f{index}.rs");
                list.push_str(&path);
                list.push_str("\tthe core\n");
                if *there {
                    files.push((path, "fn f() {}\n"));
                } else {
                    expected.push(format!(
                        "ci/core-paths.tsv:{}:0: names {path}, which the tree does not have: the \
                         row goes with its subject, or names what the tree has (C-LISTS-3, \
                         \u{a7}10)",
                        index + 4
                    ));
                }
            }
            let mut tree: Vec<(&str, &str)> = vec![("ci/core-paths.tsv", list.as_str())];
            tree.extend(files.iter().map(|(path, text)| (path.as_str(), *text)));
            prop_assert_eq!(said(&tree), expected);
        }
    }
}
