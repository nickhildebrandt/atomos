// SPDX-License-Identifier: Apache-2.0

//! A helper two places need is written once (§5d rules 8, 28 and 32, and
//! §7's one verifier of units), and nothing else writes what it writes.
//!
//! Each helper is the construction; each rule here holds the rest of the
//! code to it, so that a second copy cannot come back:
//!
//! - [`BUILD_SCRIPTS`], §5d rule 8: code two build scripts share is in
//!   atomos-epoch -- no `fn` and no `const` but `main` is defined at the top
//!   level of two build scripts.
//! - [`WRITTEN_ONCE`], §5d rule 28: bytes become hexadecimal through
//!   atomos-hexadecimal (decision 0053) -- a string that is one byte as two
//!   digits and nothing else, `{byte:02x}`, or a table of the sixteen digits, is a
//!   copy of it, in tests too; a byte inside a wider format (a hardware
//!   address, `%XX`, `\xNN`) is that format's --, the kernel's mount
//!   table is named by atomos-mounts alone, the kernel's randomness is
//!   drawn through decision 0074's two sources -- the typed
//!   `random::Source` holds every reader of it -- and no `RandomState` is
//!   made only to hash random bits out of -- `RandomState::new()` or
//!   `::default()` with a method called on it at once; a state kept, a
//!   table's keys against floods, and every `HashMap::new()` pass by
//!   construction --, and a seeded stream is drawn from
//!   atomos-syscall-process's `random::Seeded`, the workspace's one
//!   generator: a step of a known generator written by hand -- its
//!   constant handed to `wrapping_mul` or `wrapping_add`, as a number or
//!   as a constant the file defines by one, `SplitMix64`'s, xorshift64*'s or
//!   a congruential generator's ([`STREAM_STEPS`]), or a xorshift's three
//!   shifts of a value xored with itself -- is a second implementation of
//!   it, in tests too, but in that module.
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
//! rules of the product's code (the digests' and the hardening's) leave out
//! its tests: an item a test's attribute is on, read as `syn` reads the
//! attribute, and a module `#![cfg(test)]` makes one. A file the lexer refuses is a finding (fail
//! closed), and so is one whose groups nest deeper than every rule reads
//! (`syntax::DEEPEST`); an attribute longer than a rule reads in a row is
//! read as no test's, its item as the product's code.
//! What the rules cannot see, said: a name held in a constant first -- the
//! verifier's --, a device's path put together from pieces, a state bound
//! first and hashed once, and a copy written another way than these, which
//! review holds.
//!
//! §5d rule 27 (C-HELPERS-2), a journal entry an instance of a message of
//! the journal's catalogue said through atomos-journal, is a construction
//! and no rule here -- a rule a book states ([`crate::registry::STATED`]): a `Priority` writes no `<N>`, only an entry does, and the free text
//! of a program not yet converted is refused by Clippy beyond the debts of
//! `ci/journal-unidentified.tsv` (`ci/owners.tsv`, §7a rule 17).

use std::collections::BTreeMap;
use std::sync::Arc;

use syn::parse::Parser;

use crate::flat::{self, Delimiter, Group, Spacing, Stream, Token};
use crate::syntax::{self, DEEPEST, LONGEST, is_rust, is_test, within_crate};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The id of [`BUILD_SCRIPTS`] (decision 0279).
const BUILD_SCRIPTS_ID: &str = "C-HELPERS-1";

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

/// The workspace's one seeded generator, `Seeded`.
const SEEDED_STREAM: &str = "crates/atomos-syscall-process/src/random.rs";

/// A known generator's step, as a hand-written stream takes it: the method
/// that takes the constant, the constant, and whose it is.
const STREAM_STEPS: &[(&str, u128, &str)] = &[
    (
        "wrapping_add",
        0x9e37_79b9_7f4a_7c15,
        "SplitMix64's increment",
    ),
    (
        "wrapping_mul",
        0xbf58_476d_1ce4_e5b9,
        "SplitMix64's first mixer",
    ),
    (
        "wrapping_mul",
        0x94d0_49bb_1331_11eb,
        "SplitMix64's second mixer",
    ),
    (
        "wrapping_mul",
        0x2545_f491_4f6c_dd1d,
        "xorshift64*'s multiplier",
    ),
    (
        "wrapping_mul",
        6_364_136_223_846_793_005,
        "Knuth's MMIX multiplier",
    ),
    (
        "wrapping_add",
        1_442_695_040_888_963_407,
        "Knuth's MMIX increment",
    ),
    ("wrapping_mul", 1_664_525, "Numerical Recipes' multiplier"),
    (
        "wrapping_add",
        1_013_904_223,
        "Numerical Recipes' increment",
    ),
    (
        "wrapping_mul",
        1_103_515_245,
        "the C standard's example multiplier",
    ),
    ("wrapping_mul", 22_695_477, "Borland's multiplier"),
    ("wrapping_mul", 69_069, "Marsaglia's multiplier"),
    (
        "wrapping_mul",
        0x5_deec_e66d,
        "java.util.Random's multiplier",
    ),
    (
        "wrapping_mul",
        0xd134_2543_de82_ef95,
        "Steele and Vigna's multiplier",
    ),
];

/// The one writer of a build's record.
const RECORD_WRITER: &str = "crates/atomos-engine/src/manifest.rs";

/// The keys only a build's record has.
const RECORD_KEYS: &[&str] = &[
    "durations",
    "outputs",
    "hardware_warnings",
    "hardware_configuration",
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
fn value(literal: &flat::Literal<'_>) -> Option<String> {
    literal.text_value().map(|(value, _)| value.to_owned())
}

/// Whether `group` is a documentation comment's attribute, `[doc = ..]`,
/// which is a comment: it may name what the rules find.
fn is_documentation(group: &Group<'_>) -> bool {
    let mut tokens = group.stream().into_iter();
    group.delimiter() == Delimiter::Bracket
        && matches!(tokens.next(), Some(Token::Ident(word)) if word == "doc")
        && syntax::is_punct(tokens.next().as_ref(), '=')
}

/// Whether `group` holds more than [`LONGEST`] tokens, at any depth:
/// counted without recursing, and no further than past the bound.
fn is_past_longest(group: &Group<'_>) -> bool {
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
        if let Token::Group(inner) = token {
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
fn is_test_attribute(group: &Group<'_>) -> bool {
    let named = matches!(
        group.stream().into_iter().next(),
        Some(Token::Ident(word)) if word == "test" || word == "cfg"
    );
    if !named || is_past_longest(group) {
        return false;
    }
    let attribute: proc_macro2::TokenStream = [
        proc_macro2::TokenTree::Punct(proc_macro2::Punct::new('#', proc_macro2::Spacing::Alone)),
        proc_macro2::TokenTree::Group(proc_macro2::Group::new(
            Delimiter::Bracket,
            flat::rebuilt(group.stream()),
        )),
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
fn tested(tokens: &[Token<'_>], index: usize) -> Option<Tested> {
    if !syntax::is_punct(tokens.get(index), '#') {
        return None;
    }
    let inner = syntax::is_punct(tokens.get(index + 1), '!');
    match tokens.get(index + 1 + usize::from(inner)) {
        Some(Token::Group(group))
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
fn after_item(tokens: &[Token<'_>], start: usize) -> usize {
    let mut item = false;
    for (index, token) in tokens.iter().enumerate().skip(start) {
        match token {
            Token::Group(group) if group.delimiter() == Delimiter::Brace => return index + 1,
            Token::Punct(punct) if punct.as_char() == ';' || (punct.as_char() == ',' && !item) => {
                return index + 1;
            }
            Token::Ident(word) => item |= ITEM_KEYWORDS.iter().any(|keyword| word == keyword),
            _ => {}
        }
    }
    tokens.len()
}

/// The lexemes of `stream` into `lexemes`, its groups opened and its
/// documentation left out -- and where `production` says so, every item and
/// module a test's attribute makes a test's; `depth` says how many groups
/// enclose the stream. A group nested [`DEEPEST`] deep is not opened: its
/// line and column are the error, so that the reading recurses no deeper
/// than that.
fn flatten(
    stream: Stream<'_>,
    production: bool,
    depth: usize,
    lexemes: &mut Vec<Lexeme>,
) -> Result<(), (usize, usize)> {
    let tokens: Vec<Token<'_>> = stream.into_iter().collect();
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
        let (line, column) = syntax::place(token.span());
        let at = |kind| Lexeme { kind, line, column };
        match token {
            Token::Group(group) => {
                if is_documentation(group) {
                    continue;
                }
                if depth + 1 >= DEEPEST {
                    return Err((line, column));
                }
                lexemes.push(at(Kind::Edge));
                flatten(group.stream(), production, depth + 1, lexemes)?;
                lexemes.push(at(Kind::Edge));
            }
            Token::Ident(word) => {
                lexemes.push(at(Kind::Name(word.to_string())));
            }
            Token::Punct(punct) => {
                lexemes.push(at(Kind::Punct(
                    punct.as_char(),
                    punct.spacing() == Spacing::Joint,
                )));
            }
            Token::Literal(literal) => {
                if let Some(text) = value(literal) {
                    lexemes.push(at(Kind::Text(text)));
                }
            }
        }
    }
    Ok(())
}

/// The lexemes of a file's `tokens` ([`flatten`]), of its code outside its
/// tests where `production` says so; or the line and column where its
/// groups nest deeper than [`DEEPEST`], as `syntax::read` bounds every file
/// a rule reads ([`nested`]).
fn lexemes(tokens: Stream<'_>, production: bool) -> Result<Vec<Lexeme>, (usize, usize)> {
    let mut lexemes = Vec::new();
    flatten(tokens, production, 0, &mut lexemes)?;
    Ok(lexemes)
}

/// Why a file whose groups nest past [`DEEPEST`] at `line` and `column` is
/// no Rust a rule can read, as its finding says it.
fn nested((line, column): (usize, usize)) -> String {
    format!("line {line}, column {column}: groups nested more than {DEEPEST} deep")
}

/// Every lexeme of a file, its tests' too ([`every_lexeme`]).
struct Every(Arc<[Lexeme]>);

/// The lexemes of a file's code outside its tests ([`production_lexemes`]).
struct Production(Arc<[Lexeme]>);

/// Every lexeme of the file at `path`, its tests' too; or the finding of
/// `rule` that it is no Rust the rule can read. Read once a run, for every
/// rule that reads it ([`syntax::from_tokens`]).
pub(crate) fn every_lexeme(
    path: &str,
    bytes: &[u8],
    rule: &'static str,
) -> Result<Arc<[Lexeme]>, Finding> {
    syntax::from_tokens(path, bytes, rule, |tokens| {
        lexemes(tokens, false)
            .map(|lexemes| Every(lexemes.into()))
            .map_err(nested)
    })
    .map(|every| Arc::clone(&every.0))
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
) -> Result<Arc<[Lexeme]>, Finding> {
    syntax::from_tokens(path, bytes, rule, |tokens| {
        lexemes(tokens, true)
            .map(|lexemes| Production(lexemes.into()))
            .map_err(nested)
    })
    .map(|production| Arc::clone(&production.0))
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

/// The steps of known generators a file's tokens write by hand, each the
/// line and column of its constant and whose it is ([`STREAM_STEPS`]).
struct Steps(Vec<(usize, usize, &'static str)>);

/// What a method's parenthesised arguments are, where they are one: a
/// number, or a constant named by a path, its last segment and its place.
enum Argument {
    /// A literal number.
    Number(u128),
    /// A constant named by a path (`GAMMA`, `Self::GAMMA`): its last
    /// segment.
    Named(String),
}

/// The one argument `arguments` hand a method, where they are parenthesised
/// and a number or a path, with the place it is written at.
fn argument(arguments: &Group<'_>) -> Option<(Argument, (usize, usize))> {
    if arguments.delimiter() != Delimiter::Parenthesis {
        return None;
    }
    let tokens: Vec<Token<'_>> = arguments.stream().into_iter().collect();
    match tokens.as_slice() {
        [Token::Literal(literal)] => Some((
            Argument::Number(number(literal)?),
            syntax::place(literal.span()),
        )),
        [.., Token::Ident(last)]
            if tokens.iter().all(|token| match token {
                Token::Ident(_) => true,
                Token::Punct(punct) => punct.as_char() == ':',
                _ => false,
            }) =>
        {
            Some((
                Argument::Named(last.as_str().to_owned()),
                syntax::place(last.span()),
            ))
        }
        _ => None,
    }
}

/// The value of an integer literal, its suffix left aside.
fn number(literal: &flat::Literal<'_>) -> Option<u128> {
    syn::parse_str::<syn::LitInt>(literal.as_str())
        .ok()?
        .base10_parse::<u128>()
        .ok()
}

/// Whose step a method `method` makes with the constant `value`, where
/// [`STREAM_STEPS`] knows it.
fn whose(method: &str, value: u128) -> Option<&'static str> {
    STREAM_STEPS
        .iter()
        .find(|(called, constant, _)| *called == method && *constant == value)
        .map(|(_, _, whose)| *whose)
}

/// A shift a statement makes of a value xored with itself: the text of
/// what it shifts, whether it shifts left, and where its count is.
type Shift = (String, bool, (usize, usize));

/// A shift a statement of one level makes: `x ^= x << n;` or `>>`, the
/// text of what it shifts, whether it shifts left, and where its count is.
fn shift(statement: &[Token<'_>]) -> Option<Shift> {
    let assigned = statement.iter().position(|token| {
        matches!(token, Token::Punct(punct) if punct.as_char() == '^'
            && punct.spacing() == Spacing::Joint)
    })?;
    let (target, rest) = statement.split_at(assigned);
    let [
        _,
        Token::Punct(equals),
        operand @ ..,
        Token::Punct(first),
        Token::Punct(second),
        Token::Literal(count),
    ] = rest
    else {
        return None;
    };
    let text = |tokens: &[Token<'_>]| {
        tokens
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    };
    (equals.as_char() == '='
        && first.as_char() == second.as_char()
        && matches!(first.as_char(), '<' | '>')
        && !target.is_empty()
        && text(target) == text(operand)
        && number(count).is_some())
    .then(|| {
        (
            text(target),
            first.as_char() == '<',
            syntax::place(count.span()),
        )
    })
}

/// Every xorshift of one level's `tokens`: three statements in a row that
/// each xor a value with itself shifted, left, right, left, or right,
/// left, right -- the step of Marsaglia's generators, found at its first
/// count.
fn xorshifts(tokens: &[Token<'_>]) -> Vec<(usize, usize, &'static str)> {
    let shifts: Vec<Option<Shift>> = tokens
        .split(|token| matches!(token, Token::Punct(punct) if punct.as_char() == ';'))
        .map(shift)
        .collect();
    shifts
        .windows(3)
        .filter_map(|three| match three {
            [
                Some((a, left_a, place)),
                Some((b, left_b, _)),
                Some((c, left_c, _)),
            ] if a == b && b == c && left_a != left_b && left_b != left_c => {
                Some((place.0, place.1, "a xorshift's three shifts"))
            }
            _ => None,
        })
        .collect()
}

/// Every step of a known generator `tokens` write by hand: a method of
/// [`STREAM_STEPS`] called with its constant alone, written as a number or
/// as a constant the file defines by one, and a xorshift's three shifts
/// ([`xorshifts`]). Each level of groups is read as a list of its own,
/// without recursing, so that no nesting the lexer reads is too deep.
fn steps(tokens: Stream<'_>) -> Steps {
    let mut found = Vec::new();
    let mut constants: BTreeMap<String, u128> = BTreeMap::new();
    let mut named: Vec<(&'static str, String, (usize, usize))> = Vec::new();
    let mut levels = vec![tokens];
    while let Some(level) = levels.pop() {
        let tokens: Vec<Token<'_>> = level.into_iter().collect();
        for (index, token) in tokens.iter().enumerate() {
            match token {
                Token::Group(group) => {
                    if let Some(Token::Ident(method)) =
                        index.checked_sub(1).and_then(|before| tokens.get(before))
                        && let Some((called, _, _)) =
                            STREAM_STEPS.iter().find(|(called, _, _)| *method == called)
                        && let Some((argument, place)) = argument(group)
                    {
                        match argument {
                            Argument::Number(value) => {
                                if let Some(whose) = whose(called, value) {
                                    found.push((place.0, place.1, whose));
                                }
                            }
                            Argument::Named(name) => named.push((*called, name, place)),
                        }
                    }
                    levels.push(group.stream());
                }
                // `const NAME: T = <number>;`, a constant a step may name.
                Token::Ident(word) if word == "const" => {
                    if let Some(Token::Ident(name)) = tokens.get(index + 1)
                        && matches!(tokens.get(index + 2),
                            Some(Token::Punct(colon)) if colon.as_char() == ':')
                        && let Some(equals) = tokens[index + 1..].iter().position(
                            |token| matches!(token, Token::Punct(punct) if punct.as_char() == '='),
                        )
                        && let Some(Token::Literal(literal)) = tokens.get(index + 2 + equals)
                        && let Some(value) = number(literal)
                    {
                        constants.insert(name.as_str().to_owned(), value);
                    }
                }
                _ => {}
            }
        }
        found.extend(xorshifts(&tokens));
    }
    for (called, name, place) in named {
        if let Some(whose) = constants.get(&name).and_then(|value| whose(called, *value)) {
            found.push((place.0, place.1, whose));
        }
    }
    found.sort_unstable();
    Steps(found)
}

/// §5d rule 28's seeded stream: every step of a known generator written by
/// hand outside [`SEEDED_STREAM`].
fn seeded_streams(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    let judged = |path: &str| is_rust(path) && path != OWN_SOURCE && path != SEEDED_STREAM;
    for (path, bytes) in tree.under(SOURCES).filter(|(path, _)| judged(path)) {
        if !syntax::holds(bytes, b"wrapping_") && !syntax::holds(bytes, b"^=") {
            continue;
        }
        // A file the lexer refuses is the rule's finding already.
        let Ok(found) =
            syntax::from_tokens(path, bytes, WRITTEN_ONCE_ID, |tokens| Ok(steps(tokens)))
        else {
            continue;
        };
        for (line, column, whose) in &found.0 {
            findings.push(Finding {
                path: path.to_owned(),
                line: *line,
                column: *column,
                rule: WRITTEN_ONCE_ID,
                message: format!(
                    "steps a seeded stream by hand, with {whose}: draw from \
                     atomos_syscall_process::random::Seeded, the workspace's one generator"
                ),
            });
        }
    }
    findings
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
/// every draw from a hasher's state made for it, and every seeded stream
/// stepped by hand ([`seeded_streams`]).
fn written_once(tree: &Tree) -> Vec<Finding> {
    let mut findings = seeded_streams(tree);
    findings.extend(every_source(tree, WRITTEN_ONCE_ID, |path, lexemes| {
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
            if is_hexadecimal_by_hand(text) {
                findings.push(at(
                    path,
                    lexeme,
                    WRITTEN_ONCE_ID,
                    format!(
                        "writes bytes as hexadecimal by hand, \"{text}\": \
                         atomos_hexadecimal::encode, or atomos_hexadecimal::encode_upper -- \
                         atomos-hexadecimal is the one place (decision 0053)"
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
    }));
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
    statement: "code two build scripts share is written once, in atomos-epoch",
    verifies: &["REQ-CI-55"],
    // A construction (decision 0279): atomos-epoch holds what the build
    // scripts share, and this holds every build script to it. Measurement
    // 0182 knows no lint for a copy; the positive form, one build-dependency
    // crate each script's every helper comes from, is review's.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::Tree,
    places: CRATES,
    reads: Reads::Rust,
    check: build_scripts,
    breakers: Cases::of(&[
        Breaker {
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
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/build.rs",
                line: 2,
                says: "defines fn epoch, which crates/atomos-beta/build.rs define(s) too",
            }]),
        },
        Breaker {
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
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/build.rs",
                line: 1,
                says: "crates/atomos-beta/build.rs and crates/atomos-gamma/build.rs define(s) too",
            }]),
        },
        Breaker {
            name: "a build script that does not parse",
            files: &[("crates/atomos-alpha/build.rs", "fn main( {")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/build.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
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
    }]),
};

/// §5d rule 28.
pub(crate) const WRITTEN_ONCE: Rule = Rule {
    id: WRITTEN_ONCE_ID,
    statement: "bytes become hexadecimal through atomos-hexadecimal, the kernel's mount table is \
            named by atomos-mounts alone, the kernel's randomness is drawn through its named sources, \
            and a seeded stream is drawn from Seeded",
    verifies: &["REQ-CI-55"],
    // A construction (decision 0279): atomos-hexadecimal, atomos-mounts,
    // decision 0074's two sources of randomness and `Seeded` are the one
    // place of each, and this holds every other source to them.
    // Measurement 0182: a literal's copy has no construction; its positive
    // form is review's.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: SOURCES,
    reads: Reads::Tokens,
    check: written_once,
    breakers: Cases::of(&[
        Breaker {
            name: "a byte formatted as two hexadecimal digits",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f(byte: u8) -> String { format!(\"{byte:02x}\") }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "writes bytes as hexadecimal by hand",
            }]),
        },
        Breaker {
            name: "the sixteen digits as a table, in a test",
            files: &[(
                "crates/atomos-alpha/tests/a.rs",
                "const DIGITS: &[u8; 16] = b\"0123456789ABCDEF\";\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/a.rs",
                line: 1,
                says: "writes bytes as hexadecimal by hand",
            }]),
        },
        Breaker {
            name: "the mount table named in a fuzz target, a process's own",
            files: &[(
                "fuzz/targets/read_mounts.rs",
                "const TABLE: &str = \"/proc/1/mountinfo\";\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read_mounts.rs",
                line: 1,
                says: "names the kernel's mount table, /proc/1/mountinfo, outside atomos-mounts",
            }]),
        },
        Breaker {
            name: "the mount table named in a crate's code",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f() { let _ = std::fs::read(c\"/proc/mounts\"); }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "names the kernel's mount table, /proc/mounts, outside atomos-mounts",
            }]),
        },
        Breaker {
            name: "a source the lexer refuses",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f(x: u64) { x.wrapping_add(1); \"open }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "no Rust file to read",
            files: &[("crates/atomos-alpha/Cargo.toml", "")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/",
                line: 0,
                says: "holds no Rust file, nor do the fuzz targets",
            }]),
        },
        Breaker {
            name: "SplitMix64 stepped by hand in a test",
            files: &[(
                "crates/atomos-alpha/tests/a.rs",
                "fn next(state: &mut u64) -> u64 {\n    \
                 *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);\n    *state\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/a.rs",
                line: 2,
                says: "steps a seeded stream by hand, with SplitMix64's increment: draw from atomos_syscall_process::random::Seeded, the workspace's one generator",
            }]),
        },
        Breaker {
            name: "a congruential generator stepped by hand in a crate's code",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f(x: u32) -> u32 { x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223) }\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 1,
                    says: "steps a seeded stream by hand, with Numerical Recipes' multiplier: draw from atomos_syscall_process::random::Seeded, the workspace's one generator",
                },
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 1,
                    says: "steps a seeded stream by hand, with Numerical Recipes' increment: draw from atomos_syscall_process::random::Seeded, the workspace's one generator",
                },
            ]),
        },
        Breaker {
            name: "a xorshift stepped by hand in a test",
            files: &[(
                "crates/atomos-alpha/tests/a.rs",
                "fn next(state: &mut u64) -> u64 {\n    *state ^= *state << 13;\n    \
                 *state ^= *state >> 7;\n    *state ^= *state << 17;\n    *state\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/a.rs",
                line: 2,
                says: "steps a seeded stream by hand, with a xorshift's three shifts: draw from atomos_syscall_process::random::Seeded, the workspace's one generator",
            }]),
        },
        Breaker {
            name: "SplitMix64 stepped by a constant of its file",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "struct S;\nimpl S {\n    const GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;\n    \
                 fn next(state: u64) -> u64 {\n        state.wrapping_add(Self::GAMMA)\n    }\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 5,
                says: "steps a seeded stream by hand, with SplitMix64's increment: draw from atomos_syscall_process::random::Seeded, the workspace's one generator",
            }]),
        },
        Breaker {
            name: "random bits hashed by a RandomState made for them",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn id() -> u64 {\n    let mut drawn = std::hash::RandomState::new().build_hasher();\n    \
                 drawn.write_u8(0);\n    drawn.finish()\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 2,
                says: "draws random bits from a RandomState made for it: atomos_syscall_process::random::fill, the kernel's randomness for what is not secret, or",
            }]),
        },
        Breaker {
            name: "a value hashed by a default RandomState, in a test",
            files: &[(
                "crates/atomos-alpha/tests/a.rs",
                "fn f() -> u64 { RandomState::default().hash_one(1) }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/a.rs",
                line: 1,
                says: "draws random bits from a RandomState made for it: atomos_syscall_process::random::fill, the kernel's randomness for what is not secret, or",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "the one generator, a seed and a hash by the golden ratio",
            files: &[
                (
                    SEEDED_STREAM,
                    "fn draw(state: u64) -> u64 { state.wrapping_mul(0xbf58_476d_1ce4_e5b9) }\n",
                ),
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "fn f() -> Seeded { Seeded::new(0x9e37_79b9_7f4a_7c15) }\n\
                     fn g(key: u64) -> u64 { key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32 }\n\
                     fn h(x: u64) -> u64 { u64::wrapping_mul(x, 69_069) }\n\
                     const LIMIT: u64 = 1_664_525;\n\
                     fn m(mut x: u64) -> u64 { x ^= x >> 33; x ^= x << 7; x.wrapping_add(LIMIT) }\n\
                     mod wrapping_add {}\n\
                     fn n(x: u64) -> u64 { x.wrapping_add(f().b) }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "bytes inside wider formats, the mount table's reader, a table's hashing keys, \
                   and documentation",
            files: &[
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "/// \"{byte:02x}\" by hand, and /proc/self/mountinfo.\n\
                 fn f(a: u8, b: u8) -> String { format!(\"{a:02x}:{b:02x}%{a:02X}\\\\x{b:02x}\") }\n\
                 const W: &str = \"{byte:04x}\";\nconst X: &str = \"{byte-x:02x}\";\n\
                 const Y: &str = \"0123456789abcdefg\";\nconst Z: &str = \"/proc/self/mountinfo2\";\n\
                 const P: &str = \"/proc//mounts\";\nconst Q: &str = \"/proc/x1/mounts\";\n\
                 const N: u8 = 0x0f;\n\
                 /// RandomState::new().build_hasher(), said.\n\
                 struct Keys { keys: [RandomState; 2] }\n\
                 fn k() -> Keys { Keys { keys: [RandomState::new(), RandomState::default()] } }\n\
                 fn h(keys: &Keys) -> u64 { keys.keys[0].hash_one(1) ^ keys.keys[1].build_hasher().finish() }\n\
                 fn m() -> HashMap<u8, u8> { HashMap::new() }\n",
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
        },
    ]),
};

/// §5d rule 32.
pub(crate) const RECORD: Rule = Rule {
    id: RECORD_ID,
    statement: "a build's record is begun by Manifest::of and written by .json(), never by hand",
    verifies: &["REQ-CI-55"],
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
    reads: Reads::Tokens,
    check: record,
    breakers: Cases::of(&[
        Breaker {
            name: "a test's record written as a raw string",
            files: &[(
                "crates/atomos-installer/tests/record.rs",
                "const RECORD: &str = r#\"{\"outputs\": [], \"tooling\" : {}}\"#;\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-installer/tests/record.rs",
                    line: 1,
                    says: "writes a build's record by hand, its key \"outputs\"",
                },
                Expected {
                    path: "crates/atomos-installer/tests/record.rs",
                    line: 1,
                    says: "writes a build's record by hand, its key \"tooling\"",
                },
            ]),
        },
        Breaker {
            name: "a record's key before a json! colon",
            files: &[(
                "crates/atomos-alpha/tests/a.rs",
                "fn f() { let _ = serde_json::json!({ \"steps\": [] }); }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/a.rs",
                line: 1,
                says: "writes a build's record by hand, its key \"steps\"",
            }]),
        },
        Breaker {
            name: "a record's key escaped in a string",
            files: &[(
                "fuzz/targets/read_record.rs",
                "const R: &[u8] = b\"{\\\"initramfs\\\"\\n: 1}\";\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read_record.rs",
                line: 1,
                says: "writes a build's record by hand, its key \"initramfs\"",
            }]),
        },
        Breaker {
            name: "a source the lexer refuses",
            files: &[("crates/atomos-alpha/tests/a.rs", "fn f() { \"open }")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/a.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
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
    }]),
};

/// §7, the one verifier of units.
pub(crate) const VERIFIER: Rule = Rule {
    id: VERIFIER_ID,
    statement: "systemd's verifier is started through atomos_testkit::systemd::verify alone",
    verifies: &["REQ-CI-55", "C-ORACLE-4"],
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
    reads: Reads::Tokens,
    check: verifier,
    breakers: Cases::of(&[
        Breaker {
            name: "the verifier by name, and verify in the same statement",
            files: &[(
                "crates/atomos-modules/tests/units.rs",
                "fn f(unit: &str) {\n    \
                 let _ = atomos_testkit::run::command(\"systemd-analyze\")\n        \
                 .args([\"--man=no\", \"verify\", unit]);\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-modules/tests/units.rs",
                line: 2,
                says: "starts systemd-analyze verify itself",
            }]),
        },
        Breaker {
            name: "the verifier by its path",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f() { g(\"/usr/bin/systemd-analyze\", h(\"verify\")); }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "starts systemd-analyze verify itself",
            }]),
        },
        Breaker {
            name: "a script that runs it with options",
            files: &[(
                "fuzz/targets/a.rs",
                "const SCRIPT: &str = \"set -e;systemd-analyze --no-pager -q verify /a.service\";\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/a.rs",
                line: 1,
                says: "starts systemd-analyze verify itself",
            }]),
        },
        Breaker {
            name: "a source the lexer refuses",
            files: &[("crates/atomos-alpha/src/lib.rs", "fn f() { \"open }")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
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
    }]),
};

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use atomos_testkit::timeout::Timeout;

    use super::{
        BUILD_SCRIPTS, Kind, RECORD, VERIFIER, WRITTEN_ONCE, every_lexeme, is_hexadecimal_by_hand,
        is_mount_table, production_lexemes, record_keys, runs_verifier,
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
        let kinds: Vec<Kind> = lexemes.iter().map(|lexeme| lexeme.kind.clone()).collect();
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
            said(&WRITTEN_ONCE, &WRITTEN_ONCE.breakers.all()[0].tree()),
            [
                "crates/atomos-alpha/src/lib.rs:1:36: writes bytes as hexadecimal by hand, \
                 \"{byte:02x}\": atomos_hexadecimal::encode, or \
                 atomos_hexadecimal::encode_upper -- atomos-hexadecimal is the one place \
                 (decision 0053) (C-HELPERS-3)"
            ]
        );
        assert_eq!(
            said(&WRITTEN_ONCE, &WRITTEN_ONCE.breakers.all()[2].tree()),
            [
                "fuzz/targets/read_mounts.rs:1:21: names the kernel's mount table, \
                 /proc/1/mountinfo, outside atomos-mounts: read it with atomos_mounts::table(), \
                 or a table in hand with atomos_mounts::read (C-HELPERS-3)"
            ]
        );
        assert_eq!(
            said(&WRITTEN_ONCE, &WRITTEN_ONCE.breakers.all()[5].tree()),
            [
                "crates/:0:0: holds no Rust file, nor do the fuzz targets: the rule reads every \
                 one, and has none to read (C-HELPERS-3)"
            ]
        );
        assert_eq!(
            said(&WRITTEN_ONCE, &WRITTEN_ONCE.breakers.all()[10].tree()),
            [
                "crates/atomos-alpha/src/lib.rs:2:32: draws random bits from a RandomState made \
                 for it: atomos_syscall_process::random::fill, the kernel's randomness for what \
                 is not secret, or atomos_cryptography::random for what is (decision 0074) \
                 (C-HELPERS-3)"
            ]
        );
        assert_eq!(
            said(&WRITTEN_ONCE, &WRITTEN_ONCE.breakers.all()[11].tree()),
            [
                "crates/atomos-alpha/tests/a.rs:1:17: draws random bits from a RandomState made \
                 for it: atomos_syscall_process::random::fill, the kernel's randomness for what \
                 is not secret, or atomos_cryptography::random for what is (decision 0074) \
                 (C-HELPERS-3)"
            ]
        );
        assert_eq!(
            said(&RECORD, &RECORD.breakers.all()[0].tree()),
            [
                "crates/atomos-installer/tests/record.rs:1:22: writes a build's record by \
                 hand, its key \"outputs\": begin it with atomos_engine::manifest::Manifest::of \
                 and write it with .json(); change what it made where a test needs what no \
                 build writes (C-HELPERS-4)",
                "crates/atomos-installer/tests/record.rs:1:22: writes a build's record by \
                 hand, its key \"tooling\": begin it with atomos_engine::manifest::Manifest::of \
                 and write it with .json(); change what it made where a test needs what no \
                 build writes (C-HELPERS-4)"
            ]
        );
        let keyed = (RECORD.check)(&RECORD.breakers.all()[1].tree());
        assert_eq!(
            keyed
                .iter()
                .map(|finding| (finding.line, finding.column))
                .collect::<Vec<_>>(),
            [(1, 38)]
        );
        assert_eq!(
            said(&VERIFIER, &VERIFIER.breakers.all()[1].tree()),
            [
                "crates/atomos-alpha/src/lib.rs:1:12: starts systemd-analyze verify itself, \
                 which reads the machine's own units: start the command line \
                 atomos_testkit::systemd::verify makes -- the units looked up where an image \
                 has them (C-HELPERS-5)"
            ]
        );
    }

    /// Verifies: REQ-CI-55. Technique: partition. Oracle: specification.
    /// A seeded stream stepped by hand is found at each constant, naming
    /// whose it is -- written as a number, as a constant of its file, or as
    /// a xorshift's three shifts.
    #[test]
    fn a_seeded_stream_stepped_by_hand_is_found_at_each_constant() {
        let drawn = "draw from atomos_syscall_process::random::Seeded, the workspace's one \
                     generator (C-HELPERS-3)";
        assert_eq!(
            said(&WRITTEN_ONCE, &WRITTEN_ONCE.breakers.all()[6].tree()),
            [format!(
                "crates/atomos-alpha/tests/a.rs:2:33: steps a seeded stream by hand, with \
                 SplitMix64's increment: {drawn}"
            )]
        );
        assert_eq!(
            said(&WRITTEN_ONCE, &WRITTEN_ONCE.breakers.all()[7].tree()),
            [
                format!(
                    "crates/atomos-alpha/src/lib.rs:1:38: steps a seeded stream by hand, with \
                     Numerical Recipes' multiplier: {drawn}"
                ),
                format!(
                    "crates/atomos-alpha/src/lib.rs:1:62: steps a seeded stream by hand, with \
                     Numerical Recipes' increment: {drawn}"
                )
            ]
        );
        assert_eq!(
            said(&WRITTEN_ONCE, &WRITTEN_ONCE.breakers.all()[8].tree()),
            [format!(
                "crates/atomos-alpha/tests/a.rs:2:25: steps a seeded stream by hand, with a \
                 xorshift's three shifts: {drawn}"
            )]
        );
        assert_eq!(
            said(&WRITTEN_ONCE, &WRITTEN_ONCE.breakers.all()[9].tree()),
            [format!(
                "crates/atomos-alpha/src/lib.rs:5:34: steps a seeded stream by hand, with \
                 SplitMix64's increment: {drawn}"
            )]
        );
    }

    /// Verifies: REQ-CI-55. Technique: combinatorial. Oracle:
    /// specification. A name two or three build scripts define is found
    /// once, at the first, naming the others.
    #[test]
    fn a_name_build_scripts_share_is_found_once_naming_each_script() {
        assert_eq!(
            said(&BUILD_SCRIPTS, &BUILD_SCRIPTS.breakers.all()[0].tree()),
            ["crates/atomos-alpha/build.rs:2:4: defines fn epoch, which \
                 crates/atomos-beta/build.rs define(s) too: write it once, in atomos-epoch, the \
                 build scripts' build-dependency crate (C-HELPERS-1)"]
        );
        let found = (BUILD_SCRIPTS.check)(&BUILD_SCRIPTS.breakers.all()[1].tree());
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
                .iter()
                .filter_map(|lexeme| match &lexeme.kind {
                    Kind::Text(text) => Some(text.clone()),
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
