// SPDX-License-Identifier: Apache-2.0

//! A helper two places need is written once (§5d rules 8, 27, 28 and 32,
//! and §7's one verifier of units), and nothing else writes what it
//! writes.
//!
//! Each helper is the construction; each rule here holds the rest of the
//! code to it, so that a second copy cannot come back:
//!
//! - [`BUILD_SCRIPTS`], §5d rule 8: code two build scripts share is in
//!   atomos-epoch -- no `fn` and no `const` but `main` is defined at the top
//!   level of two build scripts.
//! - [`JOURNAL`], §5d rule 27: a journal line's priority is atomos-journal's
//!   `Priority`, never a string of the product's code that begins with the
//!   digits `<N>`; and atomos-keyring, atomos-dyndns and atomos-login, which
//!   write the journal on their standard error, write it through their one
//!   `say`, with no `eprint!` or `eprintln!` elsewhere.
//! - [`WRITTEN_ONCE`], §5d rule 28: bytes become hexadecimal through the
//!   `hex` crate (decision 0053) -- a string that is one byte as two digits
//!   and nothing else, `{byte:02x}`, or a table of the sixteen digits, is a
//!   copy of it, in tests too; a byte inside a wider format (a hardware
//!   address, `%XX`, `\xNN`) is that format's --, the kernel's mount
//!   table is named by atomos-mounts alone, and the kernel's randomness is
//!   drawn through decision 0074's two sources: no string names its device,
//!   `/dev/urandom` or `/dev/random`, and no `RandomState` is made only to
//!   hash random bits out of -- `RandomState::new()` or `::default()` with a
//!   method called on it at once; a state kept, a table's keys against
//!   floods, and every `HashMap::new()` pass by construction.
//! - [`RECORD`], §5d rule 32: a build's record has one writer, atomos-engine's
//!   manifest module -- a key only the record has, written as a JSON key in
//!   a string or before a `json!`'s colon anywhere else, is a record written
//!   by hand, which stage 3 at 0dd5b3f5 found saying nothing of what its
//!   image needs.
//! - [`VERIFIER`], §7: systemd's verifier is asked through atomos-testkit's
//!   `systemd::verify`, which looks units up where an image has them and
//!   never in the machine's own configuration, whose foreign units --
//!   Defender's socket on the build VMs -- failed three oracle tests
//!   (2026-12-18). Elsewhere, the program named by a string -- its name or a
//!   path ending in it -- with a string `"verify"` in the same statement, or
//!   a string that runs it so, is a verifier that reads the machine's units
//!   again.
//!
//! A Rust file is read by the compiler's lexer, its comments and its
//! documentation gone and each literal one token, read by its value; the
//! rules of the product's code ([`JOURNAL`]) leave out its tests: an item a
//! test's attribute is on, read as `syn` reads the attribute, and a module
//! `#![cfg(test)]` makes one. A file the lexer refuses is a finding (fail
//! closed), and so is one whose groups nest deeper than every rule reads
//! (`syntax::DEEPEST`); an attribute longer than a rule reads in a row is
//! read as no test's, its item as the product's code.
//! What the rules cannot see, said: a name held in a constant first -- the
//! verifier's, a priority's digits --, a device's path put together from
//! pieces, a state bound first and hashed once, and a copy written another
//! way than these, which review holds.

use std::collections::BTreeMap;

use proc_macro2::{Delimiter, Group, Punct, Spacing, TokenStream, TokenTree};
use syn::parse::Parser;

use crate::syntax::{self, DEEPEST, LONGEST, is_rust, is_test, within_crate};
use crate::{Case, Class, Finding, Reach, Rule, Set, Tree};

/// The id of [`BUILD_SCRIPTS`] (decision 0279).
const BUILD_SCRIPTS_ID: &str = "C-HELPERS-1";

/// The id of [`JOURNAL`] (decision 0279).
const JOURNAL_ID: &str = "C-HELPERS-2";

/// The id of [`WRITTEN_ONCE`] (decision 0279).
const WRITTEN_ONCE_ID: &str = "C-HELPERS-3";

/// The id of [`RECORD`] (decision 0279).
const RECORD_ID: &str = "C-HELPERS-4";

/// The id of [`VERIFIER`] (decision 0279).
const VERIFIER_ID: &str = "C-HELPERS-5";

/// The places the rules that read every Rust file read: the crates and
/// the fuzz targets.
const SOURCES: &[&str] = &["crates/", "fuzz/targets/"];

/// The crates, which the rules of build scripts and of the product's code
/// read.
const CRATES: &[&str] = &["crates/"];

/// This file, whose cases write what its rules find.
const OWN_SOURCE: &str = "crates/atomos-conformance/src/helpers.rs";

/// The one reader of the kernel's mount table.
const MOUNTS: &str = "crates/atomos-mounts/src/";

/// The crate whose `Priority` writes a journal line's digits.
const JOURNAL_CRATE: &str = "crates/atomos-journal/";

/// The programs that write the journal on their standard error, through
/// their one `say`.
const JOURNALLING: &[&str] = &[
    "crates/atomos-dyndns/src/",
    "crates/atomos-keyring/src/",
    "crates/atomos-login/src/",
];

/// The one writer of a build's record.
const RECORD_WRITER: &str = "crates/atomos-engine/src/manifest.rs";

/// The keys only a build's record has.
const RECORD_KEYS: &[&str] = &[
    "durations",
    "outputs",
    "hardware_warnings",
    "initramfs",
    "steps",
    "tooling",
];

/// The one place that starts systemd's verifier.
const UNIT_VERIFIER: &str = "crates/atomos-testkit/src/systemd.rs";

/// The verifier's program.
const ANALYSER: &str = "systemd-analyze";

/// What a lexeme is, as the rules here and the hardening rules read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A string, byte string or C string literal, by its value.
    Text(String),
    /// An identifier or a keyword.
    Name(String),
    /// A punctuation character, and whether it joins the next one.
    Punct(char, bool),
    /// Where a group opens or closes: the lexemes on either side of it are
    /// no neighbours.
    Edge,
}

/// A lexeme of a file, at its place, in the order of the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Lexeme {
    /// What it is.
    pub(crate) kind: Kind,
    /// Its line, from one.
    pub(crate) line: usize,
    /// Its column, from one.
    pub(crate) column: usize,
    /// Whether a function named `say` encloses it.
    pub(crate) within_say: bool,
}

/// The keywords that begin an item: before one, a `,` is no item's end.
const ITEM_KEYWORDS: &[&str] = &[
    "const",
    "enum",
    "extern",
    "fn",
    "impl",
    "macro_rules",
    "mod",
    "static",
    "struct",
    "trait",
    "type",
    "union",
    "use",
];

/// The value of `literal`, where it is a string, a byte string or a C
/// string; none for a number or a character.
fn value(literal: &proc_macro2::Literal) -> Option<String> {
    match syn::Lit::new(literal.clone()) {
        syn::Lit::Str(string) => Some(string.value()),
        syn::Lit::ByteStr(bytes) => Some(String::from_utf8_lossy(&bytes.value()).into_owned()),
        syn::Lit::CStr(string) => Some(string.value().to_string_lossy().into_owned()),
        _ => None,
    }
}

/// Whether `group` is a documentation comment's attribute, `[doc = ..]`,
/// which is a comment: it may name what the rules find.
fn is_documentation(group: &Group) -> bool {
    let mut tokens = group.stream().into_iter();
    group.delimiter() == Delimiter::Bracket
        && matches!(tokens.next(), Some(TokenTree::Ident(word)) if word == "doc")
        && syntax::is_punct(tokens.next().as_ref(), '=')
}

/// Whether `group` holds more than [`LONGEST`] tokens, at any depth:
/// counted without recursing, and no further than past the bound.
fn is_past_longest(group: &Group) -> bool {
    let mut open = vec![group.stream().into_iter()];
    let mut counted = 0;
    while let Some(tokens) = open.last_mut() {
        let Some(token) = tokens.next() else {
            open.pop();
            continue;
        };
        counted += 1;
        if counted > LONGEST {
            return true;
        }
        if let TokenTree::Group(inner) = token {
            open.push(inner.stream().into_iter());
        }
    }
    false
}

/// Whether `group`, an attribute's brackets, makes what it is on a test's,
/// as [`is_test`] reads the attribute: `test`, or a `cfg` that holds only
/// in a test build. syn's parser, which reads it, recurses on each group
/// and prefix within: an attribute of more than [`LONGEST`] tokens -- no
/// `cfg` the code writes -- is read as none, and what it is on as the
/// product's code (fail closed).
fn is_test_attribute(group: &Group) -> bool {
    let named = matches!(
        group.stream().into_iter().next(),
        Some(TokenTree::Ident(word)) if word == "test" || word == "cfg"
    );
    if !named || is_past_longest(group) {
        return false;
    }
    let attribute: TokenStream = [
        TokenTree::Punct(Punct::new('#', Spacing::Alone)),
        TokenTree::Group(group.clone()),
    ]
    .into_iter()
    .collect();
    syn::Attribute::parse_outer
        .parse2(attribute)
        .is_ok_and(|attributes| is_test(&attributes))
}

/// What a test's attribute at a token makes a test's: the item it begins,
/// or, inside, the rest of the module it stands in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tested {
    /// The item the attribute is on.
    Item,
    /// The rest of the module: an inner attribute, `#![cfg(test)]`.
    Module,
}

/// What the attribute that begins at `tokens[index]`, where one does, makes
/// a test's.
fn tested(tokens: &[TokenTree], index: usize) -> Option<Tested> {
    if !syntax::is_punct(tokens.get(index), '#') {
        return None;
    }
    let inner = syntax::is_punct(tokens.get(index + 1), '!');
    match tokens.get(index + 1 + usize::from(inner)) {
        Some(TokenTree::Group(group))
            if group.delimiter() == Delimiter::Bracket && is_test_attribute(group) =>
        {
            Some(if inner { Tested::Module } else { Tested::Item })
        }
        _ => None,
    }
}

/// Where the item that begins at `tokens[start]` ends, the index after its
/// last token: its braces, its `;`, or a `,` before any item's keyword --
/// a field's, a variant's, an arm's or an element's -- or the group's end.
fn after_item(tokens: &[TokenTree], start: usize) -> usize {
    let mut item = false;
    for (index, token) in tokens.iter().enumerate().skip(start) {
        match token {
            TokenTree::Group(group) if group.delimiter() == Delimiter::Brace => return index + 1,
            TokenTree::Punct(punct)
                if punct.as_char() == ';' || (punct.as_char() == ',' && !item) =>
            {
                return index + 1;
            }
            TokenTree::Ident(word) => item |= ITEM_KEYWORDS.iter().any(|keyword| word == keyword),
            _ => {}
        }
    }
    tokens.len()
}

/// The lexemes of `stream` into `lexemes`, its groups opened and its
/// documentation left out -- and where `production` says so, every item and
/// module a test's attribute makes a test's; `within_say` says whether a
/// function named `say` encloses the stream, and `depth` how many groups
/// do. A group nested [`DEEPEST`] deep is not opened: its line and column
/// are the error, so that the reading recurses no deeper than that.
fn flatten(
    stream: TokenStream,
    production: bool,
    within_say: bool,
    depth: usize,
    lexemes: &mut Vec<Lexeme>,
) -> Result<(), (usize, usize)> {
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    // Whether `fn say` was read, whose body is the next braces; and
    // whether the last token was `fn`.
    let mut saying = false;
    let mut after_fn = false;
    let mut index = 0;
    while let Some(token) = tokens.get(index) {
        let test = if production {
            tested(&tokens, index)
        } else {
            None
        };
        match test {
            Some(Tested::Item) => {
                index = after_item(&tokens, index);
                continue;
            }
            Some(Tested::Module) => return Ok(()),
            None => index += 1,
        }
        let was_fn = std::mem::take(&mut after_fn);
        let (line, column) = syntax::place(token.span());
        let at = |kind| Lexeme {
            kind,
            line,
            column,
            within_say,
        };
        match token {
            TokenTree::Group(group) => {
                if is_documentation(group) {
                    continue;
                }
                if depth + 1 >= DEEPEST {
                    return Err((line, column));
                }
                let body = saying && group.delimiter() == Delimiter::Brace;
                saying &= !body;
                lexemes.push(at(Kind::Edge));
                flatten(
                    group.stream(),
                    production,
                    within_say || body,
                    depth + 1,
                    lexemes,
                )?;
                lexemes.push(at(Kind::Edge));
            }
            TokenTree::Ident(word) => {
                let name = word.to_string();
                saying |= was_fn && name == "say";
                after_fn = name == "fn";
                lexemes.push(at(Kind::Name(name)));
            }
            TokenTree::Punct(punct) => {
                saying &= punct.as_char() != ';';
                lexemes.push(at(Kind::Punct(
                    punct.as_char(),
                    punct.spacing() == Spacing::Joint,
                )));
            }
            TokenTree::Literal(literal) => {
                if let Some(text) = value(literal) {
                    lexemes.push(at(Kind::Text(text)));
                }
            }
        }
    }
    Ok(())
}

/// The lexemes of the file at `path` ([`flatten`]); or the finding of
/// `rule` that it is no Rust the rule can read: the lexer refuses it, or
/// its groups nest deeper than [`DEEPEST`], as `syntax::read` bounds every
/// file a rule reads.
fn lexemes(
    path: &str,
    bytes: &[u8],
    rule: &'static str,
    production: bool,
) -> Result<Vec<Lexeme>, Finding> {
    let (_, tokens) = syntax::lexed(path, bytes, rule)?;
    let mut lexemes = Vec::new();
    flatten(tokens, production, false, 0, &mut lexemes).map_err(|(line, column)| Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule,
        message: format!(
            "is no Rust the rule can read (line {line}, column {column}: groups nested more than \
             {DEEPEST} deep)"
        ),
    })?;
    Ok(lexemes)
}

/// Every lexeme of the file at `path`, its tests' too; or the finding of
/// `rule` that it is no Rust the rule can read.
pub(crate) fn every_lexeme(
    path: &str,
    bytes: &[u8],
    rule: &'static str,
) -> Result<Vec<Lexeme>, Finding> {
    lexemes(path, bytes, rule, false)
}

/// The lexemes of the code of the file at `path` outside its tests -- an
/// item `#[test]` or `#[cfg(test)]` makes a test's, from its attribute to
/// its braces, its `;` or, for a field, a variant or an arm, its `,`; and
/// a module that `#![cfg(test)]` makes one, a file of tests whole; or the
/// finding of `rule` that it is no Rust the rule can read. The tokens are
/// what the lexer reads, as the order rules read theirs: a file the lexer
/// reads that is no Rust syntax is the compiler's to refuse in every stage
/// that builds, and syn's parser, which recurses, costs three times the
/// lexer's reading.
pub(crate) fn production_lexemes(
    path: &str,
    bytes: &[u8],
    rule: &'static str,
) -> Result<Vec<Lexeme>, Finding> {
    lexemes(path, bytes, rule, true)
}

/// A finding of `rule` at `lexeme` of `path`, saying `message`.
fn at(path: &str, lexeme: &Lexeme, rule: &'static str, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line: lexeme.line,
        column: lexeme.column,
        rule,
        message,
    }
}

/// What `found` finds in the lexemes of every Rust file of the crates and
/// the fuzz targets but this one, each read whole, its tests too; a file
/// the lexer refuses is a finding, and so is a tree with none to read.
fn every_source(
    tree: &Tree,
    rule: &'static str,
    found: impl Fn(&str, &[Lexeme]) -> Vec<Finding>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let judged = |path: &str| is_rust(path) && path != OWN_SOURCE;
    for (path, bytes) in tree.under(SOURCES).filter(|(path, _)| judged(path)) {
        match every_lexeme(path, bytes, rule) {
            Ok(lexemes) => findings.extend(found(path, &lexemes)),
            Err(unread) => findings.push(unread),
        }
    }
    if !tree.holds_any(SOURCES, judged) {
        findings.push(Finding {
            path: SOURCES[0].to_owned(),
            line: 0,
            column: 0,
            rule,
            message: "holds no Rust file, nor do the fuzz targets: the rule reads every one, \
                      and has none to read"
                .to_owned(),
        });
    }
    findings
}

/// Whether `text` is one byte written as two hexadecimal digits and
/// nothing else, or the table of the sixteen digits.
fn is_hexadecimal_by_hand(text: &str) -> bool {
    text == "0123456789abcdef"
        || text == "0123456789ABCDEF"
        || text
            .strip_prefix('{')
            .and_then(|rest| {
                rest.strip_suffix(":02x}")
                    .or_else(|| rest.strip_suffix(":02X}"))
            })
            .is_some_and(|name| {
                name.chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '_')
            })
}

/// Whether `text` is the path of the kernel's mount table: a process's
/// `mountinfo` or `mounts`, or `/proc/mounts`.
fn is_mount_table(text: &str) -> bool {
    text == "/proc/mounts"
        || text
            .strip_prefix("/proc/")
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(process, file)| {
                (process == "self"
                    || process == "thread-self"
                    || (!process.is_empty() && process.bytes().all(|byte| byte.is_ascii_digit())))
                    && (file == "mountinfo" || file == "mounts")
            })
}

/// Whether `text` names the kernel's randomness by its device:
/// `/dev/urandom` or `/dev/random`, the whole string.
fn is_random_device(text: &str) -> bool {
    text == "/dev/urandom" || text == "/dev/random"
}

/// Whether the lexemes from `index` draw from a hasher's state made where
/// it is used: `RandomState::new()` or `RandomState::default()`, a method
/// called on it at once -- `.build_hasher()`, `.hash_one(..)` --, so that
/// what it hashes is random bits and the keys go with the statement. A
/// state kept -- bound, a field, an element -- is a table's keys, and no
/// draw.
fn draws_from_a_fresh_state(lexemes: &[Lexeme], index: usize) -> bool {
    let kinds = |offset: usize| lexemes.get(index + offset).map(|lexeme| &lexeme.kind);
    matches!(kinds(0), Some(Kind::Name(name)) if name == "RandomState")
        && kinds(1) == Some(&Kind::Punct(':', true))
        && kinds(2) == Some(&Kind::Punct(':', false))
        && matches!(kinds(3), Some(Kind::Name(name)) if name == "new" || name == "default")
        && kinds(4) == Some(&Kind::Edge)
        && kinds(5) == Some(&Kind::Edge)
        && matches!(kinds(6), Some(Kind::Punct('.', _)))
}

/// §5d rule 28: every string that writes bytes as hexadecimal by hand,
/// every one outside atomos-mounts that names the kernel's mount table,
/// every one that names the kernel's randomness by its device, and every
/// draw from a hasher's state made for it.
fn written_once(tree: &Tree) -> Vec<Finding> {
    every_source(tree, WRITTEN_ONCE_ID, |path, lexemes| {
        let mut findings = Vec::new();
        for (index, lexeme) in lexemes.iter().enumerate() {
            if draws_from_a_fresh_state(lexemes, index) {
                findings.push(at(
                    path,
                    lexeme,
                    WRITTEN_ONCE_ID,
                    "draws random bits from a RandomState made for it: \
                     atomos_syscall_process::random::fill, the kernel's randomness for what \
                     is not secret, or atomos_cryptography::random for what is (decision 0074)"
                        .to_owned(),
                ));
            }
            let Kind::Text(text) = &lexeme.kind else {
                continue;
            };
            if is_random_device(text) {
                findings.push(at(
                    path,
                    lexeme,
                    WRITTEN_ONCE_ID,
                    format!(
                        "names the kernel's randomness by its device, {text}: \
                         atomos_syscall_process::random::fill, or random::Source for a reader, \
                         for what is not secret, atomos_cryptography::random for what is \
                         (decision 0074)"
                    ),
                ));
            }
            if is_hexadecimal_by_hand(text) {
                findings.push(at(
                    path,
                    lexeme,
                    WRITTEN_ONCE_ID,
                    format!(
                        "writes bytes as hexadecimal by hand, \"{text}\": hex::encode, or \
                         hex::encode_upper -- the hex crate is the one place (decision 0053)"
                    ),
                ));
            }
            if !path.starts_with(MOUNTS) && is_mount_table(text) {
                findings.push(at(
                    path,
                    lexeme,
                    WRITTEN_ONCE_ID,
                    format!(
                        "names the kernel's mount table, {text}, outside atomos-mounts: read it \
                         with atomos_mounts::table(), or a table in hand with atomos_mounts::read"
                    ),
                ));
            }
        }
        findings
    })
}

/// Whether `text` begins with a journal line's priority as its digits,
/// `<0>` to `<7>`.
fn is_priority(text: &str) -> bool {
    matches!(text.as_bytes(), [b'<', b'0'..=b'7', b'>', ..])
}

/// Whether the lexeme at `index` names a macro that writes to standard
/// error, invoked: `eprint` or `eprintln`, then `!` and its group.
fn prints(lexemes: &[Lexeme], index: usize) -> Option<&str> {
    let Kind::Name(name) = &lexemes[index].kind else {
        return None;
    };
    let invoked = matches!(
        lexemes.get(index + 1).map(|next| &next.kind),
        Some(Kind::Punct('!', _))
    ) && lexemes
        .get(index + 2)
        .is_some_and(|next| next.kind == Kind::Edge);
    (invoked && (name == "eprint" || name == "eprintln")).then_some(name.as_str())
}

/// §5d rule 27: in the code of every crate's `src/` outside its tests but
/// atomos-journal's, every string that begins with a priority's digits;
/// in the three programs that write the journal on their standard error,
/// every `eprint!` outside their `say`; and each of the three, absent.
fn journal(tree: &Tree) -> Vec<Finding> {
    let mut findings: Vec<Finding> = JOURNALLING
        .iter()
        .filter(|place| !tree.holds_under(place))
        .map(|place| Finding {
            path: (*place).to_owned(),
            line: 0,
            column: 0,
            rule: JOURNAL_ID,
            message: "is not there, and the rule holds its program to its one say: point the \
                      rule at where it went"
                .to_owned(),
        })
        .collect();
    for (path, bytes) in tree.under(CRATES).filter(|(path, _)| {
        is_rust(path) && within_crate(path).starts_with("src/") && !path.starts_with(JOURNAL_CRATE)
    }) {
        let lexemes = match production_lexemes(path, bytes, JOURNAL_ID) {
            Ok(lexemes) => lexemes,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let journalling = JOURNALLING.iter().any(|place| path.starts_with(place));
        for (index, lexeme) in lexemes.iter().enumerate() {
            if let Kind::Text(text) = &lexeme.kind
                && is_priority(text)
            {
                findings.push(at(
                    path,
                    lexeme,
                    JOURNAL_ID,
                    format!(
                        "writes a journal priority as the digits {}: name it, \
                         atomos_journal::Priority, said through the program's one say",
                        &text[..3]
                    ),
                ));
            }
            if let Some(name) =
                prints(&lexemes, index).filter(|_| journalling && !lexeme.within_say)
            {
                findings.push(at(
                    path,
                    lexeme,
                    JOURNAL_ID,
                    format!(
                        "writes to standard error with {name}! outside the program's say: say \
                         it through say(Priority, ...), the one function the program writes a \
                         journal line with"
                    ),
                ));
            }
        }
    }
    findings
}

/// A name a build script defines: the script, and the line and column of
/// the name.
type Definition<'a> = (&'a str, (usize, usize));

/// §5d rule 8: every `fn` and `const` but `main` defined at the top level of
/// two build scripts, found once, at the first.
fn build_scripts(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut defined: BTreeMap<(&str, String), Vec<Definition<'_>>> = BTreeMap::new();
    for (path, bytes) in tree
        .under(CRATES)
        .filter(|(path, _)| within_crate(path) == "build.rs")
    {
        let file = match syntax::read(path, bytes, BUILD_SCRIPTS_ID) {
            Ok(file) => file,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        for item in &file.items {
            let (kind, name) = match item {
                syn::Item::Fn(function) => ("fn", &function.sig.ident),
                syn::Item::Const(constant) => ("const", &constant.ident),
                _ => continue,
            };
            if name != "main" {
                defined
                    .entry((kind, name.to_string()))
                    .or_default()
                    .push((path, syntax::place(name.span())));
            }
        }
    }
    for ((kind, name), scripts) in defined {
        if let [(first, (line, column)), others @ ..] = scripts.as_slice()
            && !others.is_empty()
        {
            let others: Vec<&str> = others.iter().map(|(path, _)| *path).collect();
            findings.push(Finding {
                path: (*first).to_owned(),
                line: *line,
                column: *column,
                rule: BUILD_SCRIPTS_ID,
                message: format!(
                    "defines {kind} {name}, which {} define(s) too: write it once, in \
                     atomos-epoch, the build scripts' build-dependency crate",
                    others.join(" and ")
                ),
            });
        }
    }
    findings
}

/// The keys of a build's record that `text` writes as JSON keys: each
/// quoted, a colon after it.
fn record_keys(text: &str) -> Vec<&'static str> {
    RECORD_KEYS
        .iter()
        .copied()
        .filter(|key| {
            let quoted = format!("\"{key}\"");
            text.match_indices(&quoted)
                .any(|(start, _)| text[start + quoted.len()..].trim_start().starts_with(':'))
        })
        .collect()
}

/// §5d rule 32: outside the manifest module, every key only a build's
/// record has, written as a JSON key in a string, or as a string a colon
/// follows -- a `json!`'s key.
fn record(tree: &Tree) -> Vec<Finding> {
    every_source(tree, RECORD_ID, |path, lexemes| {
        if path == RECORD_WRITER {
            return Vec::new();
        }
        let mut findings = Vec::new();
        for (index, lexeme) in lexemes.iter().enumerate() {
            let Kind::Text(text) = &lexeme.kind else {
                continue;
            };
            let mut keys = record_keys(text);
            let keyed = matches!(
                lexemes.get(index + 1).map(|next| &next.kind),
                Some(Kind::Punct(':', _))
            );
            keys.extend(
                RECORD_KEYS
                    .iter()
                    .copied()
                    .filter(|key| keyed && text == key),
            );
            for key in keys {
                findings.push(at(
                    path,
                    lexeme,
                    RECORD_ID,
                    format!(
                        "writes a build's record by hand, its key \"{key}\": begin it with \
                         atomos_engine::manifest::Manifest::of and write it with .json(); change \
                         what it made where a test needs what no build writes"
                    ),
                ));
            }
        }
        findings
    })
}

/// Whether `text` is the verifier's program: its name, or a path that ends
/// in it.
fn is_analyser(text: &str) -> bool {
    text.strip_suffix(ANALYSER).is_some_and(|before| {
        before.is_empty() || (before.ends_with('/') && !before.contains(char::is_whitespace))
    })
}

/// Whether `rest`, what follows the verifier's name in a script, is a
/// space, its options and `verify`, and a space.
fn verifies(rest: &str) -> bool {
    if !rest.starts_with(char::is_whitespace) {
        return false;
    }
    let mut rest = rest.trim_start();
    while let Some(end) = rest.find(char::is_whitespace) {
        let word = &rest[..end];
        if word == "verify" {
            return true;
        }
        if !word.starts_with('-') || word.len() < 2 {
            return false;
        }
        rest = rest[end..].trim_start();
    }
    false
}

/// Whether `text` is a script that runs the verifier: its name after the
/// script's start, a space or a shell's separator, then `verify`.
fn runs_verifier(text: &str) -> bool {
    text.match_indices(ANALYSER).any(|(start, _)| {
        text[..start]
            .chars()
            .next_back()
            .is_none_or(|before| before.is_whitespace() || ";&|('\"/".contains(before))
            && verifies(&text[start + ANALYSER.len()..])
    })
}

/// For each of `lexemes`, whether a string `"verify"` follows it in its
/// statement, before the next `;`: read in one pass from the end, so that
/// a file of many names and no `;` is read once, not once for each.
fn verified_later(lexemes: &[Lexeme]) -> Vec<bool> {
    let mut ahead = false;
    let mut verified: Vec<bool> = lexemes
        .iter()
        .rev()
        .map(|lexeme| {
            let later = ahead;
            match &lexeme.kind {
                Kind::Punct(';', _) => ahead = false,
                Kind::Text(text) if text == "verify" => ahead = true,
                _ => {}
            }
            later
        })
        .collect();
    verified.reverse();
    verified
}

/// §7: outside the testkit's `systemd::verify`, every string that names
/// the verifier with a string `"verify"` in its statement, and every one
/// that runs it so.
fn verifier(tree: &Tree) -> Vec<Finding> {
    every_source(tree, VERIFIER_ID, |path, lexemes| {
        if path == UNIT_VERIFIER {
            return Vec::new();
        }
        let verified = verified_later(lexemes);
        let mut findings = Vec::new();
        for (lexeme, verified) in lexemes.iter().zip(verified) {
            let Kind::Text(text) = &lexeme.kind else {
                continue;
            };
            let started = if is_analyser(text) {
                verified
            } else {
                runs_verifier(text)
            };
            if started {
                findings.push(at(
                    path,
                    lexeme,
                    VERIFIER_ID,
                    format!(
                        "starts {ANALYSER} verify itself, which reads the machine's own units: \
                         start the command line atomos_testkit::systemd::verify makes -- the \
                         units looked up where an image has them"
                    ),
                ));
            }
        }
        findings
    })
}

/// §5d rule 8.
pub(crate) const BUILD_SCRIPTS: Rule = Rule {
    id: BUILD_SCRIPTS_ID,
    paragraph: "\u{a7}5d rule 8",
    holds: "code two build scripts share is written once, in atomos-epoch",
    // A construction (decision 0279): atomos-epoch holds what the build
    // scripts share, and this holds every build script to it. Measurement
    // 0182 knows no lint for a copy; the positive form, one build-dependency
    // crate each script's every helper comes from, is review's.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::Tree,
    places: CRATES,
    check: build_scripts,
    breakers: &[
        Case {
            name: "a function two build scripts define",
            files: &[
                (
                    "crates/atomos-alpha/build.rs",
                    "fn main() {}\nfn epoch() -> u64 { 0 }\n",
                ),
                (
                    "crates/atomos-beta/build.rs",
                    "fn main() {}\n\nfn epoch() -> u64 { 1 }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a constant three build scripts define",
            files: &[
                (
                    "crates/atomos-alpha/build.rs",
                    "pub const EPOCH: u64 = 0;\n",
                ),
                ("crates/atomos-beta/build.rs", "const EPOCH: u64 = 0;\n"),
                ("crates/atomos-gamma/build.rs", "const EPOCH: u64 = 0;\n"),
            ],
            links: &[],
        },
        Case {
            name: "a build script that does not parse",
            files: &[("crates/atomos-alpha/build.rs", "fn main( {")],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "main in every script, a name once each, and the same name elsewhere",
        files: &[
            (
                "crates/atomos-alpha/build.rs",
                "fn main() { fn epoch() {} }\nconst MAIN: u8 = 0;\nstatic EPOCH: u8 = 0;\n",
            ),
            (
                "crates/atomos-beta/build.rs",
                "fn main() { fn epoch() {} }\nconst main: u8 = 0;\nstatic EPOCH: u8 = 0;\n",
            ),
            ("crates/atomos-beta/src/lib.rs", "const MAIN: u8 = 0;\n"),
            ("crates/atomos-beta/tools/build.rs", "const MAIN: u8 = 0;\n"),
        ],
        links: &[],
    }],
};

/// The three programs that write the journal on their standard error, each
/// with its one `say`: what [`JOURNAL`]'s cases are laid beside.
const SAYING: [(&str, &str); 3] = [
    (
        "crates/atomos-dyndns/src/main.rs",
        "fn say(priority: Priority, text: impl std::fmt::Display) {\n    \
         eprintln!(\"{priority}atomos-dyndns: {text}\");\n}\n",
    ),
    (
        "crates/atomos-keyring/src/lib.rs",
        "pub fn say(priority: Priority, text: impl std::fmt::Display) {\n    \
         eprintln!(\"{priority}atomos-keyring: {text}\");\n}\n",
    ),
    (
        "crates/atomos-login/src/lib.rs",
        "pub fn say(priority: Priority, text: impl std::fmt::Display) {\n    \
         eprintln!(\"{priority}atomos-login: {text}\");\n}\n",
    ),
];

/// §5d rule 27.
pub(crate) const JOURNAL: Rule = Rule {
    id: JOURNAL_ID,
    paragraph: "\u{a7}5d rule 27",
    holds: "a program inside an image writes a journal line through its one say, with the \
            priority named",
    // A construction (decision 0279): atomos-journal's Priority and each
    // program's say are the one way, and this holds the rest of the code
    // to them. Measurement 0182 names the construction of the second half,
    // `say(Priority, ...)` with eprint! refused by Clippy outside it; the
    // digits written by hand have none.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: CRATES,
    check: journal,
    breakers: &[
        Case {
            name: "a priority written as its digits in a daemon's code",
            files: &[
                SAYING[0],
                SAYING[1],
                SAYING[2],
                (
                    "crates/atomos-alpha/src/journal.rs",
                    "pub const SLOW: &str = \"<4>atomos-alpha: slow\";\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an eprintln outside the keyring's say",
            files: &[
                SAYING[0],
                SAYING[1],
                SAYING[2],
                (
                    "crates/atomos-keyring/src/give.rs",
                    "fn give() { std::eprintln!(\"given\"); }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an eprint in a macro's closure, beside a say of its own",
            files: &[
                SAYING[0],
                SAYING[1],
                (
                    "crates/atomos-login/src/lib.rs",
                    "pub fn say(text: &str) { eprintln!(\"{text}\"); }\n\
                     fn f() { glib::clone!(move || eprint!(\"x\")); }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a priority after the module of tests, which the shell's check cut away",
            files: &[
                SAYING[0],
                SAYING[1],
                SAYING[2],
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "#[cfg(test)]\nmod tests {}\n\nconst LATE: &str = \"<5>atomos-alpha: late\";\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a journalling program gone",
            files: &[SAYING[1], SAYING[2]],
            links: &[],
        },
        Case {
            name: "a source that does not parse",
            files: &[
                SAYING[0],
                SAYING[1],
                SAYING[2],
                ("crates/atomos-alpha/src/lib.rs", "fn f( {"),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "the say of each, priorities in the journal's crate and in tests, and look-alikes",
        files: &[
            SAYING[0],
            SAYING[1],
            SAYING[2],
            (
                "crates/atomos-keyring/src/give.rs",
                "//! eprintln! is the say's alone; <3> is a priority.\n\
                 impl Keyring { fn say(&self) { let f = || eprintln!(\"x\"); f(); } }\n\
                 fn not_say() -> bool { eprint != 1 }\n\
                 fn g() { let say = 1; let x = [say]; }\n\
                 #[cfg(test)]\nmod tests {\n    #[test]\n    fn f() { eprintln!(\"<3>\"); }\n}\n",
            ),
            (
                "crates/atomos-keyring/src/tests.rs",
                "#![cfg(test)]\nfn f() { eprintln!(\"x\"); }\n",
            ),
            (
                "crates/atomos-journal/src/lib.rs",
                "pub const ERR: &str = \"<3>\";\n",
            ),
            (
                "crates/atomos-alpha/src/lib.rs",
                "const A: &str = \"<8>\";\nconst B: &str = \"x <3>\";\nconst C: char = '<';\n\
                 fn f() { eprintln!(\"elsewhere, another rule's\"); }\n",
            ),
            (
                "crates/atomos-alpha/tests/a.rs",
                "const A: &str = \"<3>\";\n",
            ),
            ("crates/atomos-alpha/build.rs", "const A: &str = \"<3>\";\n"),
        ],
        links: &[],
    }],
};

/// §5d rule 28.
pub(crate) const WRITTEN_ONCE: Rule = Rule {
    id: WRITTEN_ONCE_ID,
    paragraph: "\u{a7}5d rule 28",
    holds: "bytes become hexadecimal through the hex crate, the kernel's mount table is named \
            by atomos-mounts alone, and the kernel's randomness is drawn through its named \
            sources",
    // A construction (decision 0279): the hex crate, atomos-mounts and
    // decision 0074's two sources of randomness are the one place of each,
    // and this holds every other source to them.
    // Measurement 0182: a literal's copy has no construction; its positive
    // form is review's.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: SOURCES,
    check: written_once,
    breakers: &[
        Case {
            name: "a byte formatted as two hexadecimal digits",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f(byte: u8) -> String { format!(\"{byte:02x}\") }\n",
            )],
            links: &[],
        },
        Case {
            name: "the sixteen digits as a table, in a test",
            files: &[(
                "crates/atomos-alpha/tests/a.rs",
                "const DIGITS: &[u8; 16] = b\"0123456789ABCDEF\";\n",
            )],
            links: &[],
        },
        Case {
            name: "the mount table named in a fuzz target, a process's own",
            files: &[(
                "fuzz/targets/read_mounts.rs",
                "const TABLE: &str = \"/proc/1/mountinfo\";\n",
            )],
            links: &[],
        },
        Case {
            name: "the mount table named in a crate's code",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f() { let _ = std::fs::read(c\"/proc/mounts\"); }\n",
            )],
            links: &[],
        },
        Case {
            name: "a source the lexer refuses",
            files: &[("crates/atomos-alpha/src/lib.rs", "fn f() { \"open }")],
            links: &[],
        },
        Case {
            name: "no Rust file to read",
            files: &[("crates/atomos-alpha/Cargo.toml", "")],
            links: &[],
        },
        Case {
            name: "random bits hashed by a RandomState made for them",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn id() -> u64 {\n    let mut drawn = std::hash::RandomState::new().build_hasher();\n    \
                 drawn.write_u8(0);\n    drawn.finish()\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a value hashed by a default RandomState, in a test",
            files: &[(
                "crates/atomos-alpha/tests/a.rs",
                "fn f() -> u64 { RandomState::default().hash_one(1) }\n",
            )],
            links: &[],
        },
        Case {
            name: "the kernel's randomness opened by its device",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f() { let _ = std::fs::File::open(\"/dev/urandom\"); }\n",
            )],
            links: &[],
        },
        Case {
            name: "the waiting device named in a fuzz target, a C string",
            files: &[("fuzz/targets/a.rs", "const R: &CStr = c\"/dev/random\";\n")],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "bytes inside wider formats, the mount table's reader, a table's hashing keys, the \
               devices inside a guest's command, and documentation",
        files: &[
            (
                "crates/atomos-alpha/src/lib.rs",
                "/// \"{byte:02x}\" by hand, and /proc/self/mountinfo.\n\
                 fn f(a: u8, b: u8) -> String { format!(\"{a:02x}:{b:02x}%{a:02X}\\\\x{b:02x}\") }\n\
                 const W: &str = \"{byte:04x}\";\nconst X: &str = \"{byte-x:02x}\";\n\
                 const Y: &str = \"0123456789abcdefg\";\nconst Z: &str = \"/proc/self/mountinfo2\";\n\
                 const P: &str = \"/proc//mounts\";\nconst Q: &str = \"/proc/x1/mounts\";\n\
                 const N: u8 = 0x0f;\n\
                 /// RandomState::new().build_hasher() and \"/dev/urandom\", said.\n\
                 struct Keys { keys: [RandomState; 2] }\n\
                 fn k() -> Keys { Keys { keys: [RandomState::new(), RandomState::default()] } }\n\
                 fn h(keys: &Keys) -> u64 { keys.keys[0].hash_one(1) ^ keys.keys[1].build_hasher().finish() }\n\
                 fn m() -> HashMap<u8, u8> { HashMap::new() }\n\
                 const U: &str = \"/dev/urandom0\";\nconst G: &str = \"head -c 8 /dev/urandom\";\n",
            ),
            (
                "crates/atomos-mounts/src/lib.rs",
                "pub const MOUNTINFO: &str = \"/proc/self/mountinfo\";\n",
            ),
            (
                "fuzz/targets/a.rs",
                "const A: &str = \"/proc/thread-self/x\";\n",
            ),
        ],
        links: &[],
    }],
};

/// §5d rule 32.
pub(crate) const RECORD: Rule = Rule {
    id: RECORD_ID,
    paragraph: "\u{a7}5d rule 32 build record",
    holds: "a build's record is begun by Manifest::of and written by .json(), never by hand",
    // A construction (decision 0279): atomos-engine's Manifest is the
    // record's one type and writer, and this holds every other source to
    // it. Measurement 0182: "the build record one type"; a string cannot be
    // refused by a lint, so a JSON key written by hand is found here.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: SOURCES,
    check: record,
    breakers: &[
        Case {
            name: "a test's record written as a raw string",
            files: &[(
                "crates/atomos-installer/tests/record.rs",
                "const RECORD: &str = r#\"{\"outputs\": [], \"tooling\" : {}}\"#;\n",
            )],
            links: &[],
        },
        Case {
            name: "a record's key before a json! colon",
            files: &[(
                "crates/atomos-alpha/tests/a.rs",
                "fn f() { let _ = serde_json::json!({ \"steps\": [] }); }\n",
            )],
            links: &[],
        },
        Case {
            name: "a record's key escaped in a string",
            files: &[(
                "fuzz/targets/read_record.rs",
                "const R: &[u8] = b\"{\\\"initramfs\\\"\\n: 1}\";\n",
            )],
            links: &[],
        },
        Case {
            name: "a source the lexer refuses",
            files: &[("crates/atomos-alpha/tests/a.rs", "fn f() { \"open }")],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "the manifest module, and a key's word that is no JSON key",
        files: &[
            (
                "crates/atomos-engine/src/manifest.rs",
                "const R: &str = r#\"{\"outputs\": []}\"#;\nfn f() { json!({ \"steps\": 1 }); }\n",
            ),
            (
                "crates/atomos-alpha/src/lib.rs",
                "/// {\"outputs\": []}\n\
                 fn f(k: &str) -> u8 { match k { \"outputs\" => 1, _ => 0 } }\n\
                 const A: &str = \"{\\\"outputsx\\\": 1}\";\nconst B: &str = \"steps: 1\";\n\
                 fn g() { h((\"steps\"), x: 1); let _ = json!({ \"requirements\": [] }); }\n",
            ),
        ],
        links: &[],
    }],
};

/// §7, the one verifier of units.
pub(crate) const VERIFIER: Rule = Rule {
    id: VERIFIER_ID,
    paragraph: "\u{a7}7 unit verifier",
    holds: "systemd's verifier is started through atomos_testkit::systemd::verify alone",
    // A construction (decision 0279): the testkit's systemd::verify is the
    // one way, and this holds every other source to it. Measurement 0182:
    // "systemd::verify in the testkit"; the program is named by a string,
    // which no lint refuses, so the name and its verb are found here.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: SOURCES,
    check: verifier,
    breakers: &[
        Case {
            name: "the verifier by name, and verify in the same statement",
            files: &[(
                "crates/atomos-modules/tests/units.rs",
                "fn f(unit: &str) {\n    \
                 let _ = atomos_testkit::run::command(\"systemd-analyze\")\n        \
                 .args([\"--man=no\", \"verify\", unit]);\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "the verifier by its path",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f() { g(\"/usr/bin/systemd-analyze\", h(\"verify\")); }\n",
            )],
            links: &[],
        },
        Case {
            name: "a script that runs it with options",
            files: &[(
                "fuzz/targets/a.rs",
                "const SCRIPT: &str = \"set -e;systemd-analyze --no-pager -q verify /a.service\";\n",
            )],
            links: &[],
        },
        Case {
            name: "a source the lexer refuses",
            files: &[("crates/atomos-alpha/src/lib.rs", "fn f() { \"open }")],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "the testkit's verify, other statements and verbs, and a name held first",
        files: &[
            (
                "crates/atomos-testkit/src/systemd.rs",
                "fn verify() { command(\"systemd-analyze\").arg(\"verify\"); }\n",
            ),
            (
                "crates/atomos-alpha/src/lib.rs",
                "/// systemd-analyze verify a.service\n\
                 const ANALYZE: &str = \"systemd-analyze\";\n\
                 fn f() { command(ANALYZE).arg(\"verify\"); }\n\
                 fn g() { let _ = \"/usr/bin/systemd-analyze\"; h(\"verify\"); }\n\
                 const A: &str = \"systemd-analyze verify: failed\";\n\
                 const B: &str = \"systemd-analyze security a.service\";\n\
                 const C: &str = \"my-systemd-analyze verify a\";\n\
                 const D: &str = \"a b/systemd-analyze\";\nfn i() { j(D, \"verify\"); }\n\
                 const E: &str = \"systemd-analyze - verify a\";\n\
                 const F: &str = \"systemd-analyze verify\";\n\
                 const G: &str = \"systemd-analyzeverify a\";\n",
            ),
        ],
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use atomos_testkit::timeout::Timeout;

    use super::{
        BUILD_SCRIPTS, JOURNAL, Kind, RECORD, VERIFIER, WRITTEN_ONCE, every_lexeme,
        is_hexadecimal_by_hand, is_mount_table, production_lexemes, record_keys, runs_verifier,
    };
    use crate::syntax::DEEPEST;
    use crate::{Finding, Rule, Tree};

    /// What `rule` says of `case`'s tree, each finding as the driver
    /// shows it.
    fn said(rule: &Rule, tree: &Tree) -> Vec<String> {
        (rule.check)(tree).iter().map(Finding::to_string).collect()
    }

    /// Verifies: REQ-CI-55. Technique: partition. Oracle: specification.
    /// A byte as two digits alone, or the sixteen digits, is hexadecimal by
    /// hand; a byte inside a wider format, or a wider field, is not.
    #[test]
    fn hexadecimal_by_hand_is_one_byte_as_two_digits_and_nothing_else() {
        for by_hand in [
            "{b:02x}",
            "{:02X}",
            "{byte_1:02x}",
            "0123456789abcdef",
            "0123456789ABCDEF",
        ] {
            assert!(is_hexadecimal_by_hand(by_hand), "{by_hand}");
        }
        for format in [
            "{a:02x}:{b:02x}",
            "%{b:02X}",
            "{b:04x}",
            "{b-1:02x}",
            "{b:02x}\n",
            "0123456789AbCdEf",
            "",
        ] {
            assert!(!is_hexadecimal_by_hand(format), "{format}");
        }
    }

    /// Verifies: REQ-CI-55. Technique: partition. Oracle: specification.
    /// The mount table is a process's mountinfo or mounts, or /proc/mounts.
    #[test]
    fn the_mount_table_is_each_process_s_and_the_kernel_s_own() {
        for table in [
            "/proc/mounts",
            "/proc/self/mountinfo",
            "/proc/thread-self/mounts",
            "/proc/42/mountinfo",
        ] {
            assert!(is_mount_table(table), "{table}");
        }
        for other in [
            "/proc/self/mountstats",
            "/proc//mountinfo",
            "/proc/4a/mounts",
            "/proc/self/mountinfo/x",
            "/proc/mountinfo",
            "/sys/self/mounts",
        ] {
            assert!(!is_mount_table(other), "{other}");
        }
    }

    /// Verifies: REQ-CI-55. Technique: partition. Oracle: specification.
    /// A record's key is found where it is quoted and a colon follows,
    /// spaces between; a key's word alone, or a longer word, is not one.
    #[test]
    fn a_record_s_key_is_quoted_and_followed_by_a_colon() {
        assert_eq!(
            record_keys("{\"tooling\": {}, \"outputs\"\n : []}"),
            ["outputs", "tooling"]
        );
        assert_eq!(record_keys("{\"steps\" ,: 1}"), Vec::<&str>::new());
        assert_eq!(record_keys("{\"stepsx\": 1}"), Vec::<&str>::new());
        assert_eq!(record_keys("hardware_warnings: 1"), Vec::<&str>::new());
        assert_eq!(record_keys("\"hardware_warnings\":"), ["hardware_warnings"]);
    }

    /// Verifies: REQ-CI-55. Technique: boundary. Oracle: specification.
    /// A script runs the verifier where its name starts a command and
    /// `verify` follows its options, a space after it.
    #[test]
    fn a_script_runs_the_verifier_by_its_name_options_and_verb() {
        for script in [
            "systemd-analyze verify a.service",
            "x && /usr/bin/systemd-analyze  --root=/r -q verify a",
            "(systemd-analyze verify\ta)",
            "'systemd-analyze verify a'",
        ] {
            assert!(runs_verifier(script), "{script}");
        }
        for other in [
            "systemd-analyze verify",
            "systemd-analyze verify: a",
            "systemd-analyze - verify a",
            "systemd-analyze security verify a",
            "systemd-analyzeverify a",
            "xsystemd-analyze verify a",
            "systemd-analyze",
            "systemd-analyze --no-pager",
        ] {
            assert!(!runs_verifier(other), "{other}");
        }
    }

    /// Verifies: REQ-CI-55. Technique: partition. Oracle: specification.
    /// A file's lexemes are its strings by value, its names and its
    /// punctuation, with its groups' edges; its documentation and its
    /// numbers are none.
    #[test]
    fn a_file_is_read_as_its_lexemes_documentation_aside() {
        let lexemes = every_lexeme(
            "a.rs",
            b"/// \"doc\"\nconst A: &[u8] = br\"x\\n\";\nconst B: u8 = 1;\n#[doc = \"d\"]\nfn f() {}\n",
            "\u{a7}0",
        )
        .expect("Rust");
        let kinds: Vec<Kind> = lexemes.into_iter().map(|lexeme| lexeme.kind).collect();
        let name = |word: &str| Kind::Name(word.to_owned());
        assert_eq!(
            kinds,
            [
                Kind::Punct('#', false),
                name("const"),
                name("A"),
                Kind::Punct(':', false),
                Kind::Punct('&', false),
                Kind::Edge,
                name("u8"),
                Kind::Edge,
                Kind::Punct('=', false),
                Kind::Text("x\\n".to_owned()),
                Kind::Punct(';', false),
                name("const"),
                name("B"),
                Kind::Punct(':', false),
                name("u8"),
                Kind::Punct('=', false),
                Kind::Punct(';', false),
                Kind::Punct('#', false),
                name("fn"),
                name("f"),
                Kind::Edge,
                Kind::Edge,
                Kind::Edge,
                Kind::Edge,
            ]
        );
    }

    /// Verifies: REQ-CI-55. Technique: partition. Oracle: specification.
    /// The product's code leaves out every kind of item, field, element
    /// and arm a test's attribute is on, nested ones too, and a module of
    /// tests; what follows each is read again.
    #[test]
    fn the_product_s_code_leaves_out_each_kind_of_test_item() {
        let text = "#[cfg(test)]\nfn a() { \"a\"; }\n\
                    #[cfg(test)]\nimpl A { fn b() { \"b\"; } }\n\
                    #[cfg(test)]\nmod c { const C: &str = \"c\"; }\n\
                    #[cfg(test)]\nmod d;\n\
                    #[cfg(test)]\n#[expect(dead_code, reason = \"x\")]\nconst E: &str = \"e\";\n\
                    impl G { #[test] fn g() { \"g\"; } fn h() { \"h\"; } }\n\
                    mod i { #[test] fn i() { \"i\"; } const J: &str = \"j\"; }\n\
                    #[inline]\nfn k() { \"k\"; }\n\
                    #[cfg(not(test))]\nconst L: &str = \"l\";\n\
                    struct M { #[cfg(test)] n: &'static str, o: &'static str }\n\
                    fn p() { let _ = [#[cfg(test)] \"q\", \"r\"]; \
                    match x { #[cfg(test)] Q => \"s\", _ => \"t\" } }\n\
                    mod u { #![cfg(test)] const U: &str = \"u\"; }\n\
                    #[cfg(feature = \"w\")]\nconst V: &str = \"v\";\n\
                    #[cfg(test)]\nfn w()";
        let read = production_lexemes("a.rs", text.as_bytes(), "\u{a7}0").expect("Rust");
        let texts: Vec<&str> = read
            .iter()
            .filter_map(|lexeme| match &lexeme.kind {
                Kind::Text(text) => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(texts, ["h", "j", "k", "l", "r", "t", "w", "v"]);
        let whole = production_lexemes(
            "a.rs",
            b"//! Tests.\n#![cfg(test)]\nconst A: &str = \"a\";\n",
            "\u{a7}0",
        )
        .expect("Rust");
        assert_eq!(
            whole.iter().map(|lexeme| &lexeme.kind).collect::<Vec<_>>(),
            [&Kind::Punct('#', false), &Kind::Punct('!', false)]
        );
        let unread = production_lexemes("a.rs", b"fn f( {", "\u{a7}0").expect_err("no Rust");
        assert_eq!((unread.path.as_str(), unread.line), ("a.rs", 0));
    }

    /// Verifies: REQ-CI-55. Technique: partition. Oracle: specification.
    /// Each kind of copy is found at its literal, with what to do instead.
    #[test]
    fn each_copy_is_found_at_its_literal_with_its_one_place() {
        assert_eq!(
            said(&WRITTEN_ONCE, &WRITTEN_ONCE.breakers[0].tree()),
            [
                "crates/atomos-alpha/src/lib.rs:1:36: writes bytes as hexadecimal by hand, \
                 \"{byte:02x}\": hex::encode, or hex::encode_upper -- the hex crate is the one \
                 place (decision 0053) (C-HELPERS-3, \u{a7}5d rule 28)"
            ]
        );
        assert_eq!(
            said(&WRITTEN_ONCE, &WRITTEN_ONCE.breakers[2].tree()),
            [
                "fuzz/targets/read_mounts.rs:1:21: names the kernel's mount table, \
                 /proc/1/mountinfo, outside atomos-mounts: read it with atomos_mounts::table(), \
                 or a table in hand with atomos_mounts::read (C-HELPERS-3, \u{a7}5d rule 28)"
            ]
        );
        assert_eq!(
            said(&WRITTEN_ONCE, &WRITTEN_ONCE.breakers[5].tree()),
            [
                "crates/:0:0: holds no Rust file, nor do the fuzz targets: the rule reads every \
                 one, and has none to read (C-HELPERS-3, \u{a7}5d rule 28)"
            ]
        );
        assert_eq!(
            said(&WRITTEN_ONCE, &WRITTEN_ONCE.breakers[6].tree()),
            [
                "crates/atomos-alpha/src/lib.rs:2:32: draws random bits from a RandomState made \
                 for it: atomos_syscall_process::random::fill, the kernel's randomness for what \
                 is not secret, or atomos_cryptography::random for what is (decision 0074) \
                 (C-HELPERS-3, \u{a7}5d rule 28)"
            ]
        );
        assert_eq!(
            said(&WRITTEN_ONCE, &WRITTEN_ONCE.breakers[7].tree()),
            [
                "crates/atomos-alpha/tests/a.rs:1:17: draws random bits from a RandomState made \
                 for it: atomos_syscall_process::random::fill, the kernel's randomness for what \
                 is not secret, or atomos_cryptography::random for what is (decision 0074) \
                 (C-HELPERS-3, \u{a7}5d rule 28)"
            ]
        );
        assert_eq!(
            said(&WRITTEN_ONCE, &WRITTEN_ONCE.breakers[8].tree()),
            [
                "crates/atomos-alpha/src/lib.rs:1:38: names the kernel's randomness by its \
                 device, /dev/urandom: atomos_syscall_process::random::fill, or random::Source \
                 for a reader, for what is not secret, atomos_cryptography::random for what is \
                 (decision 0074) (C-HELPERS-3, \u{a7}5d rule 28)"
            ]
        );
        assert_eq!(
            said(&WRITTEN_ONCE, &WRITTEN_ONCE.breakers[9].tree()),
            [
                "fuzz/targets/a.rs:1:18: names the kernel's randomness by its device, \
                 /dev/random: atomos_syscall_process::random::fill, or random::Source for a \
                 reader, for what is not secret, atomos_cryptography::random for what is \
                 (decision 0074) (C-HELPERS-3, \u{a7}5d rule 28)"
            ]
        );
        assert_eq!(
            said(&RECORD, &RECORD.breakers[0].tree()),
            [
                "crates/atomos-installer/tests/record.rs:1:22: writes a build's record by \
                 hand, its key \"outputs\": begin it with atomos_engine::manifest::Manifest::of \
                 and write it with .json(); change what it made where a test needs what no \
                 build writes (C-HELPERS-4, \u{a7}5d rule 32 build record)",
                "crates/atomos-installer/tests/record.rs:1:22: writes a build's record by \
                 hand, its key \"tooling\": begin it with atomos_engine::manifest::Manifest::of \
                 and write it with .json(); change what it made where a test needs what no \
                 build writes (C-HELPERS-4, \u{a7}5d rule 32 build record)"
            ]
        );
        let keyed = (RECORD.check)(&RECORD.breakers[1].tree());
        assert_eq!(
            keyed
                .iter()
                .map(|finding| (finding.line, finding.column))
                .collect::<Vec<_>>(),
            [(1, 38)]
        );
        assert_eq!(
            said(&VERIFIER, &VERIFIER.breakers[1].tree()),
            [
                "crates/atomos-alpha/src/lib.rs:1:12: starts systemd-analyze verify itself, \
                 which reads the machine's own units: start the command line \
                 atomos_testkit::systemd::verify makes -- the units looked up where an image \
                 has them (C-HELPERS-5, \u{a7}7 unit verifier)"
            ]
        );
    }

    /// Verifies: REQ-CI-55. Technique: partition. Oracle: specification.
    /// A priority's digits and an eprint outside the say are found where
    /// they are written; a journalling program gone is found by its place.
    #[test]
    fn the_journal_s_findings_say_where_and_what_to_do() {
        assert_eq!(
            said(&JOURNAL, &JOURNAL.breakers[0].tree()),
            [
                "crates/atomos-alpha/src/journal.rs:1:24: writes a journal priority as the \
                 digits <4>: name it, atomos_journal::Priority, said through the program's one \
                 say (C-HELPERS-2, \u{a7}5d rule 27)"
            ]
        );
        assert_eq!(
            said(&JOURNAL, &JOURNAL.breakers[1].tree()),
            [
                "crates/atomos-keyring/src/give.rs:1:18: writes to standard error with \
                 eprintln! outside the program's say: say it through say(Priority, ...), the \
                 one function the program writes a journal line with (C-HELPERS-2, \u{a7}5d rule 27)"
            ]
        );
        let found = (JOURNAL.check)(&JOURNAL.breakers[2].tree());
        assert_eq!(
            found
                .iter()
                .map(|finding| (finding.path.as_str(), finding.line, finding.column))
                .collect::<Vec<_>>(),
            [("crates/atomos-login/src/lib.rs", 2, 31)]
        );
        assert_eq!(
            said(&JOURNAL, &JOURNAL.breakers[4].tree()),
            [
                "crates/atomos-dyndns/src/:0:0: is not there, and the rule holds its program to \
                 its one say: point the rule at where it went (C-HELPERS-2, \u{a7}5d rule 27)"
            ]
        );
    }

    /// Verifies: REQ-CI-55. Technique: combinatorial. Oracle:
    /// specification. A name two or three build scripts define is found
    /// once, at the first, naming the others.
    #[test]
    fn a_name_build_scripts_share_is_found_once_naming_each_script() {
        assert_eq!(
            said(&BUILD_SCRIPTS, &BUILD_SCRIPTS.breakers[0].tree()),
            ["crates/atomos-alpha/build.rs:2:4: defines fn epoch, which \
                 crates/atomos-beta/build.rs define(s) too: write it once, in atomos-epoch, the \
                 build scripts' build-dependency crate (C-HELPERS-1, \u{a7}5d rule 8)"]
        );
        let found = (BUILD_SCRIPTS.check)(&BUILD_SCRIPTS.breakers[1].tree());
        assert_eq!(found.len(), 1);
        assert!(
            found[0].message.starts_with(
                "defines const EPOCH, which crates/atomos-beta/build.rs and \
                 crates/atomos-gamma/build.rs define(s) too"
            ),
            "{}",
            found[0].message
        );
    }

    /// Verifies: REQ-CI-55. Technique: boundary. Oracle: specification.
    /// Groups nested one less deep than every rule reads are read; nested
    /// that deep, or 2,000 deep, the file is a finding at the group that
    /// goes past, in both readings, and never a recursion that deep.
    #[test]
    fn groups_nested_past_the_bound_are_a_finding_not_a_recursion() {
        let nested =
            |depth: usize| format!("const A: u8 = {}1{};", "(".repeat(depth), ")".repeat(depth));
        assert!(every_lexeme("a.rs", nested(DEEPEST - 1).as_bytes(), "\u{a7}0").is_ok());
        for depth in [DEEPEST, 2_000] {
            for read in [every_lexeme, production_lexemes] {
                let unread = read("a.rs", nested(depth).as_bytes(), "\u{a7}0").expect_err("deep");
                assert_eq!(
                    unread.to_string(),
                    format!(
                        "a.rs:0:0: is no Rust the rule can read (line 1, column {}: groups nested \
                         more than {DEEPEST} deep) (\u{a7}0)",
                        14 + DEEPEST
                    )
                );
            }
        }
    }

    /// Verifies: REQ-CI-55. Technique: stress. Oracle: specification.
    /// A test's attribute of 100,000 prefixes in a row, which syn's parser
    /// would recurse on once each, is read as none within a bound: the item
    /// it is on stays the product's code (fail closed). One just long
    /// enough to be read is still a test's.
    #[test]
    fn an_attribute_past_the_longest_is_read_as_no_test_s() {
        let texts = |text: &str| -> Vec<String> {
            production_lexemes("a.rs", text.as_bytes(), "\u{a7}0")
                .expect("Rust")
                .into_iter()
                .filter_map(|lexeme| match lexeme.kind {
                    Kind::Text(text) => Some(text),
                    _ => None,
                })
                .collect()
        };
        let started = Instant::now();
        let long = format!(
            "#[cfg(all(test, feature = {}x))]\nconst A: &str = \"a\";\n",
            "!".repeat(100_000)
        );
        assert_eq!(texts(&long), ["a"]);
        assert!(started.elapsed() < Timeout::Answer.duration());
        let read = format!(
            "#[cfg(all(test, feature = {}x))]\nconst A: &str = \"a\";\n",
            "!".repeat(400)
        );
        assert_eq!(texts(&read), Vec::<String>::new());
    }

    /// Verifies: REQ-CI-55. Technique: stress. Oracle: specification.
    /// A statement is read once for all of its names of the verifier: 50,000
    /// of them before one `"verify"` and no `;` are each found within a
    /// bound, and a `;` ends what a name's statement holds.
    #[test]
    fn a_statement_is_read_once_for_all_its_names_of_the_verifier() {
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-alpha/src/lib.rs",
            format!(
                "fn f() {{ g({}\"verify\"); \"systemd-analyze\"; h(\"verify\"); }}",
                "\"systemd-analyze\", ".repeat(50_000)
            ),
        );
        let started = Instant::now();
        let found = (VERIFIER.check)(&tree);
        assert!(started.elapsed() < Timeout::Answer.duration());
        assert_eq!(found.len(), 50_000);
        assert!(found.iter().all(|finding| finding.line == 1));
    }
}
