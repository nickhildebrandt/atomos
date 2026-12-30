// SPDX-License-Identifier: Apache-2.0

//! §5d rule 11's caller: every public item is a name of code (C-SURFACE-2).
//!
//! An item a crate makes visible beyond its module -- `pub`, `pub(crate)`,
//! `pub(super)` -- exists for a caller: the
//! compiler's `dead_code` lint leaves every item a library exports alone,
//! so that one nothing calls stands unseen, written and kept for nobody
//! (the weekly sweep of 2026-12-25, D-20261225-0926-6). Here every such item
//! of a crate's code outside its tests is held to a name of it elsewhere in
//! the code: an identifier, an inline argument of a format string
//! (`"{NAME}"`), or a path written as a string (`"crate::module::item"`),
//! counted over every Rust file of the crates and the fuzz targets, the
//! item's own definitions taken away.
//!
//! The names are counted apart by where they stand. A name in a crate's code
//! outside its tests is a caller. A name only in tests -- a crate's `tests/`,
//! `benches/` and `examples/`, what `#[cfg(test)]` makes a test's, a file
//! only test code declares (the `tests.rs` of a `#[cfg(test)] mod tests;`,
//! read by the crate's `TestCode`), and the fuzz targets and their library --
//! makes the item the tests' alone: no finding, a seam the tests reach,
//! counted by [`tests_alone`] in families -- the crate that defines it, and
//! whose tests name it: its own, other crates', the fuzz targets' -- which
//! the lint stage's verdict says and lists where its caller sets
//! `ATOMOS_LINT_TESTS_ALONE=1`. An item no code names at all is a finding at
//! its definition, with no list of exceptions: code comes with what calls it
//! (the coordinator's ruling of 2026-12-29), and an item built ahead of its
//! caller waits as a patch beside the brief of the work that calls it.
//!
//! A module is judged by what it holds, never by its own name: a module
//! whose items only the tests inside it name is the tests', as those items
//! are, and one whose items nothing names is found by them.
//!
//! A comment, a documentation comment and a rustdoc link name nothing: an
//! item only a document links is a finding too, kept by a caller, or gone.
//! Generated code -- a file marked `@generated`, or the bindings `cargo xtask
//! binding` writes from a crate's `bindings.list` -- is its generator's to
//! judge, by what its list holds; its items are counted as callers of others,
//! never judged here. A program's `main` and an `extern` function, which the
//! C side calls, are no items a Rust caller names; a `pub use`, and its
//! alias, define nothing, but give an item a path, which §5d rule 11's one
//! public path holds (C-SURFACE-1); and an item declared inside a macro's
//! invocation -- `foreign_type!`'s borrowed type -- is the macro's input,
//! which its expansion names.
//!
//! What the rule cannot see, said: it counts names, never resolves them, so
//! that an item shares its name's callers with every item of that name -- a
//! method `new` is named wherever any `new` is called. It finds what no
//! code names under any meaning, a lower bound of what is unused; the
//! compiler's own probe of every item, which resolves each use, is the
//! measure beyond it (clarity round 11's strand M2).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::flat::{self, Token};
use crate::helpers::{Kind, Lexeme, every_lexeme, production_lexemes};
use crate::syntax::{self, has_extension, is_production, within_crate};
use crate::test_code::TestCode;
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
pub(crate) const ID: &str = "C-SURFACE-2";

/// The places whose Rust the rule reads: the crates, the fuzz targets and
/// their library.
const SOURCES: &[&str] = &["crates/", "fuzz/src/", "fuzz/targets/"];

/// How far into a file its mark of generated code is looked for: the
/// mark's first five lines (C-GENERATED-1) and the bindings' header.
const HEAD: usize = 2048;

/// The marks by which a file says a program wrote it.
const GENERATED: &[&[u8]] = &[b"@generated", b"change bindings.list or bindings.h"];

/// The keywords after which an item's name follows.
const ITEM_KEYWORDS: &[&str] = &[
    "const", "enum", "fn", "mod", "static", "struct", "trait", "type", "union",
];

/// The words that may stand between an item's visibility and its keyword.
const QUALIFIERS: &[&str] = &["async", "const", "default", "safe", "unsafe"];

/// An item a crate's code defines visibly beyond its module.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Defined {
    /// The file that defines it.
    path: String,
    /// Its name.
    name: String,
    /// The line and column of its name.
    place: (usize, usize),
}

/// The names the code writes, counted by where they stand.
#[derive(Debug, Default)]
struct Named {
    /// In a crate's code outside its tests.
    product: BTreeMap<String, usize>,
    /// In the tests and the fuzz targets, each with whose tests write it:
    /// a crate's directory, or [`FUZZ`].
    tests: BTreeMap<String, BTreeSet<String>>,
}

/// Whose tests the fuzz project's targets and library are.
const FUZZ: &str = "fuzz";

/// Whose tests a file at `path` holds: its crate's directory, or the fuzz
/// project's.
fn whose(path: &str) -> &str {
    path.strip_prefix("crates/")
        .and_then(|rest| rest.split('/').next())
        .unwrap_or(FUZZ)
}

/// Whether `bytes` say in their head that a program wrote them.
fn is_generated(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(HEAD)];
    GENERATED
        .iter()
        .any(|mark| head.windows(mark.len()).any(|window| window == *mark))
}

/// Whether `text` is an identifier.
fn is_identifier(text: &str) -> bool {
    let mut characters = text.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && characters.all(|character| character.is_ascii_alphanumeric() || character == '_')
}

/// The names a string's text gives the code: each inline argument of a
/// format string, `{name}` or `{name:..}`, and every segment of a path the
/// string is, `a::b::c`.
fn names_in_text(text: &str) -> Vec<&str> {
    let mut names = Vec::new();
    if text.contains("::") && text.split("::").all(is_identifier) {
        names.extend(text.split("::"));
    }
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        if let Some(escaped) = after.strip_prefix('{') {
            rest = escaped;
            continue;
        }
        let end = after
            .find(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
            .unwrap_or(after.len());
        let name = &after[..end];
        if is_identifier(name) {
            names.push(name);
        }
        rest = after;
    }
    names
}

/// Every name `lexemes` write, into `counts`.
fn count(lexemes: &[Lexeme], counts: &mut BTreeMap<String, usize>) {
    for lexeme in lexemes {
        match &lexeme.kind {
            Kind::Name(name) => *counts.entry(name.clone()).or_default() += 1,
            Kind::Text(text) => {
                for name in names_in_text(text) {
                    *counts.entry(name.to_owned()).or_default() += 1;
                }
            }
            _ => {}
        }
    }
}

/// Whether the lexeme at `index` is the name `word`.
fn is_word(lexemes: &[Lexeme], index: usize, word: &str) -> bool {
    matches!(lexemes.get(index).map(|lexeme| &lexeme.kind), Some(Kind::Name(name)) if name == word)
}

/// Whether the lexeme after `index` is a name no keyword of an item or a
/// qualifier: the name a `const` at `index` defines.
fn is_name_after(lexemes: &[Lexeme], index: usize) -> bool {
    matches!(
        lexemes.get(index + 1).map(|lexeme| &lexeme.kind),
        Some(Kind::Name(name))
            if !ITEM_KEYWORDS.contains(&name.as_str())
                && !QUALIFIERS.contains(&name.as_str())
                && name != "extern"
    )
}

/// Where the visibility that begins with `pub` at `index` ends: past its
/// group, `pub(crate)`, `pub(super)` or `pub(in path)`, where it has one.
fn after_visibility(lexemes: &[Lexeme], index: usize) -> usize {
    let next = index + 1;
    if lexemes.get(next).map(|lexeme| &lexeme.kind) != Some(&Kind::Edge) {
        return next;
    }
    lexemes[next + 1..]
        .iter()
        .position(|lexeme| lexeme.kind == Kind::Edge)
        .map_or(lexemes.len(), |close| next + 1 + close + 1)
}

/// The items `lexemes`, a crate's code outside its tests, define visibly
/// beyond their module: `pub` and its restricted forms before an item's
/// keyword and its name.
fn definitions(path: &str, lexemes: &[Lexeme]) -> Vec<Defined> {
    let mut found = Vec::new();
    let defined = |lexeme: &Lexeme, name: &str| Defined {
        path: path.to_owned(),
        name: name.to_owned(),
        place: (lexeme.line, lexeme.column),
    };
    for index in 0..lexemes.len() {
        if !is_word(lexemes, index, "pub") {
            continue;
        }
        let mut at = after_visibility(lexemes, index);
        if is_word(lexemes, at, "use") {
            continue;
        }
        let mut foreign = false;
        loop {
            match lexemes.get(at).map(|lexeme| &lexeme.kind) {
                // `const` is a qualifier only before `fn` and its other
                // qualifiers; before a name it is the item's keyword.
                Some(Kind::Name(word))
                    if QUALIFIERS.contains(&word.as_str())
                        && (word != "const" || !is_name_after(lexemes, at)) =>
                {
                    at += 1;
                }
                Some(Kind::Name(word)) if word == "extern" => {
                    foreign = true;
                    at += 1;
                }
                Some(Kind::Text(_)) if foreign => at += 1,
                _ => break,
            }
        }
        let Some(Kind::Name(keyword)) = lexemes.get(at).map(|lexeme| &lexeme.kind) else {
            continue;
        };
        if !ITEM_KEYWORDS.contains(&keyword.as_str()) || foreign {
            continue;
        }
        // A module is judged by what it holds -- its items, each named or
        // not, and its private code by the compiler's `dead_code` -- never by
        // its own name, which the tests inside it never write.
        if keyword == "mod" {
            continue;
        }
        // A `static`'s `mut` stands before its name.
        let named = at + 1 + usize::from(is_word(lexemes, at + 1, "mut"));
        if let Some(Kind::Name(name)) = lexemes.get(named).map(|lexeme| &lexeme.kind)
            && name != "main"
        {
            found.push(defined(&lexemes[named], name));
        }
    }
    found
}

/// The place of each `pub` that `lexemes`, a crate's code, write right
/// after `#[cfg(test)]`: an item or a field only the crate's own tests
/// compile, which no other crate can reach.
fn gated(lexemes: &[Lexeme]) -> Vec<(usize, usize)> {
    let edge = |at: usize| lexemes.get(at).map(|lexeme| &lexeme.kind) == Some(&Kind::Edge);
    let mut found = Vec::new();
    for index in 0..lexemes.len() {
        let attribute = matches!(lexemes[index].kind, Kind::Punct('#', _))
            && edge(index + 1)
            && is_word(lexemes, index + 2, "cfg")
            && edge(index + 3)
            && is_word(lexemes, index + 4, "test")
            && edge(index + 5)
            && edge(index + 6);
        if attribute && is_word(lexemes, index + 7, "pub") && !edge(index + 8) {
            let public = &lexemes[index + 7];
            found.push((public.line, public.column));
        }
    }
    found
}

/// The groups of a file's macro invocations, `name! { .. }` and
/// `macro_rules! name { .. }`, each from where it opens to where it closes:
/// what is declared inside is the macro's input.
struct Invoked(Vec<((usize, usize), (usize, usize))>);

/// Every group of a macro's invocation in `tokens`, outermost first, none
/// opened: what lies within one is within it. Groups are opened without
/// recursing.
fn invocations(tokens: flat::Stream<'_>) -> Invoked {
    let mut found = Vec::new();
    let mut open = vec![tokens.into_iter().collect::<Vec<Token<'_>>>()];
    while let Some(level) = open.pop() {
        for (index, token) in level.iter().enumerate() {
            let Token::Group(group) = token else {
                continue;
            };
            let bang = |at: usize| syntax::is_punct(level.get(at), '!');
            let invoked = (index >= 2
                && bang(index - 1)
                && matches!(level.get(index - 2), Some(Token::Ident(_))))
                || (index >= 3
                    && matches!(level.get(index - 1), Some(Token::Ident(_)))
                    && bang(index - 2)
                    && matches!(level.get(index - 3), Some(Token::Ident(word)) if word == "macro_rules"));
            if invoked {
                found.push((
                    syntax::place(group.span_open()),
                    syntax::place(group.span_close()),
                ));
            } else {
                open.push(group.stream().into_iter().collect());
            }
        }
    }
    Invoked(found)
}

/// Whether `path` is a crate's own code, which defines what the rule
/// judges: a Rust file under its `src/`.
fn defines(path: &str) -> bool {
    path.starts_with("crates/") && within_crate(path).starts_with("src/")
}

/// What the rule reads of a tree: the items defined, the names counted,
/// and the files the lexer refused -- read once in a run of the rules
/// ([`syntax::derived`]), for the rule and for [`tests_alone`] both.
struct Reading {
    /// The items defined visibly beyond their modules.
    defined: Vec<Defined>,
    /// The names the code writes.
    named: Named,
    /// A finding for each file the lexer refused.
    unread: Vec<Finding>,
    /// Each `pub` of a crate's code under `#[cfg(test)]`, by its file and
    /// place ([`gated`]).
    gated: Vec<(String, (usize, usize))>,
}

impl Reading {
    /// What the rule reads of `tree`, once in a run of the rules.
    fn of(tree: &Tree) -> Arc<Self> {
        syntax::derived(tree, read)
    }

    /// Each item defined with the times its name is defined, which its own
    /// definitions write and so never count as a caller of it.
    fn judged(&self) -> impl Iterator<Item = (&Defined, Option<&BTreeSet<String>>)> {
        let mut definitions: BTreeMap<&str, usize> = BTreeMap::new();
        for item in &self.defined {
            *definitions.entry(item.name.as_str()).or_default() += 1;
        }
        self.defined.iter().filter_map(move |item| {
            let own = definitions.get(item.name.as_str()).copied().unwrap_or(0);
            (self.named.product.get(&item.name).copied().unwrap_or(0) <= own)
                .then(|| (item, self.named.tests.get(&item.name)))
        })
    }
}

/// The items defined, the names counted, and the files the lexer refused.
fn read(tree: &Tree) -> Reading {
    let code = TestCode::of(tree);
    let mut defined = Vec::new();
    let mut named = Named::default();
    let mut unread = Vec::new();
    let mut gated_items = Vec::new();
    for (path, bytes) in tree
        .under(SOURCES)
        .filter(|(path, _)| has_extension(path, "rs"))
    {
        let tests = !is_production(path) || path.starts_with("fuzz/") || code.is_test_code(path);
        // A test's file is read whole; a product's, whole and outside its
        // tests, each reading a finding where the lexer refuses the file.
        let lexed = every_lexeme(path, bytes, ID).and_then(|every| {
            if tests {
                Ok((every, None))
            } else {
                production_lexemes(path, bytes, ID).map(|production| (every, Some(production)))
            }
        });
        let (every, production) = match lexed {
            Ok(both) => both,
            Err(finding) => {
                unread.push(finding);
                continue;
            }
        };
        let mut all = BTreeMap::new();
        count(&every, &mut all);
        let Some(production) = production else {
            for name in all.into_keys() {
                named
                    .tests
                    .entry(name)
                    .or_default()
                    .insert(whose(path).to_owned());
            }
            continue;
        };
        let mut product = BTreeMap::new();
        count(&production, &mut product);
        for (name, times) in all {
            if times > product.get(&name).copied().unwrap_or(0) {
                named
                    .tests
                    .entry(name)
                    .or_default()
                    .insert(whose(path).to_owned());
            }
        }
        for (name, times) in product {
            *named.product.entry(name).or_default() += times;
        }
        if defines(path) && !is_generated(bytes) {
            gated_items.extend(
                gated(&every)
                    .into_iter()
                    .map(|place| (path.to_owned(), place)),
            );
            // A file the lexer refuses is a finding already.
            let invoked = syntax::from_tokens(path, bytes, ID, |tokens| Ok(invocations(tokens)))
                .map_or_default(|invoked| invoked.0.clone());
            defined.extend(definitions(path, &production).into_iter().filter(|item| {
                !invoked
                    .iter()
                    .any(|(opens, closes)| *opens < item.place && item.place < *closes)
            }));
        }
    }
    Reading {
        defined,
        named,
        unread,
        gated: gated_items,
    }
}

/// A finding of the rule at `path`, `line` and `column`.
fn finding(path: &str, (line, column): (usize, usize), message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message,
    }
}

/// §5d rule 11's caller: every item defined visibly beyond its module that
/// no code names, and every `pub` a crate's own tests alone compile.
fn check(tree: &Tree) -> Vec<Finding> {
    let reading = Reading::of(tree);
    let mut findings = reading.unread.clone();
    for (path, place) in &reading.gated {
        findings.push(finding(
            path,
            *place,
            "makes an item or a field `pub` under #[cfg(test)], which only the crate's own \
             tests compile and no other crate reaches: pub(crate), or a feature where another \
             crate's tests or the fuzz targets reach it"
                .to_owned(),
        ));
    }
    for (item, _) in reading.judged().filter(|(_, tests)| tests.is_none()) {
        findings.push(finding(
            &item.path,
            item.place,
            format!(
                "defines {}, which no code names -- no caller, no test, no fuzz target: take it \
                 out, and bring it back with the work that calls it",
                item.name
            ),
        ));
    }
    findings
}

/// The items of one crate that only tests and fuzz targets name, by whose
/// tests name them: a family of seams the lint stage counts and lists,
/// never a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Family {
    /// The crate's directory under `crates/`, which defines them.
    pub defined_in: String,
    /// Whose tests name them, a word each joined by "and": "its own tests",
    /// "other crates' tests", "the fuzz targets".
    pub named_by: String,
    /// Each item, `<path>:<line> <name>`, in the order of their places.
    pub items: Vec<String>,
}

/// Every item a crate's code makes visible beyond its module that only
/// tests and fuzz targets name, in families by the crate that defines them
/// and whose tests name them ([`Family`]), in that order: C-SURFACE-2's
/// count of what it passes, read in the same run as the rule.
#[must_use]
pub fn tests_alone(tree: &Tree) -> Vec<Family> {
    let reading = Reading::of(tree);
    let mut families: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for (item, tests) in reading.judged() {
        let Some(tests) = tests else {
            continue;
        };
        let defined_in = whose(&item.path);
        let words = [
            (tests.contains(defined_in), "its own tests"),
            (
                tests.iter().any(|by| by != defined_in && by != FUZZ),
                "other crates' tests",
            ),
            (tests.contains(FUZZ), "the fuzz targets"),
        ];
        let named_by: Vec<&str> = words
            .iter()
            .filter(|(holds, _)| *holds)
            .map(|(_, word)| *word)
            .collect();
        families
            .entry((defined_in.to_owned(), named_by.join(" and ")))
            .or_default()
            .push(format!("{}:{} {}", item.path, item.place.0, item.name));
    }
    families
        .into_iter()
        .map(|((defined_in, named_by), items)| Family {
            defined_in,
            named_by,
            items,
        })
        .collect()
}

/// §5d rule 11's caller.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}5d rule 11",
    holds: "every item a crate's code makes visible beyond its module is named by other code",
    // Positive (decision 0279): the surface is held to its callers, an
    // oracle the code itself is; nothing is written that a construction
    // could refuse, since a caller comes after the item.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: SOURCES,
    // Its files' tokens, lexed once a run (the helpers' lexemes).
    reads: Reads::Tokens,
    check,
    breakers: &[
        Case {
            name: "a constant only a documentation comment and a rustdoc link name",
            files: &[
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "/// Says [`LARGEST`].\npub fn f() {}\n/// The bound.\npub const LARGEST: u8 = 8;\n\
                     pub fn g() { f(); }\n",
                ),
                (
                    "crates/atomos-beta/src/lib.rs",
                    "fn h() { atomos_alpha::g(); }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a function of the crate's, restricted, named only in a message's words",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "pub(crate) fn spare() {}\nfn said() -> &'static str { \"spare\" }\n",
            )],
            links: &[],
        },
        Case {
            name: "a type and a field pub under the tests' gate",
            files: &[
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "#[cfg(test)]\npub type Seam = u8;\npub struct S {\n    #[cfg(test)]\n    \
                     pub seam: Seam,\n}\n",
                ),
                (
                    "crates/atomos-beta/src/lib.rs",
                    "fn f(s: atomos_alpha::S) {}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a source the lexer refuses",
            files: &[("crates/atomos-alpha/src/lib.rs", "fn f() { \"open }")],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "items named by another crate, a format argument, a path in a string, a test, a \
                fuzz target or the fuzz targets' library; a module only its own tests reach; \
                generated code; main and an extern function",
        files: &[
            (
                "crates/atomos-alpha/src/lib.rs",
                "pub const CALLED: u8 = 1;\npub const SAID: &str = \"x\";\npub mod pathed {}\n\
                 pub(crate) fn tested() {}\npub fn fuzzed() {}\npub fn harnessed() {}\n\
                 pub fn main() {}\npub extern \"C\" fn exported() {}\n\
                 pub use inner::Length as Width;\nmod inner { pub(crate) type Length = u8; }\n\
                 foreign_type! { pub(crate) struct Owned; pub(crate) struct OwnedRef; }\n\
                 pub use inner::Length as Unnamed;\n\
                 pub fn speak() -> String { format!(\"{SAID}: {{literal}} {}\", \"atomos_alpha::pathed\") }\n\
                 pub mod within { pub fn reached() {}\n\
                 #[cfg(test)]\nmod tests { #[test]\n fn t() { super::reached(); } } }\n\
                 #[cfg(test)]\npub(crate) fn gated() {}\n\
                 #[cfg(any(test, feature = \"harness\"))]\npub fn featured() {}\n\
                 #[cfg(test)]\nmod tests { #[test]\n fn runs() { super::tested(); super::gated(); } }\n",
            ),
            (
                "crates/atomos-beta/src/lib.rs",
                "pub fn h() -> u8 { atomos_alpha::CALLED + atomos_alpha::speak().len() as u8 }\n\
                 pub fn w(width: atomos_alpha::Width) -> u8 { width }\n",
            ),
            (
                "crates/atomos-beta/tests/a.rs",
                "fn t() { atomos_beta::h(); atomos_beta::w(1); }\n",
            ),
            (
                "fuzz/targets/a.rs",
                "fn main() { atomos_alpha::fuzzed(); atomos_alpha::featured(); }\n",
            ),
            (
                "fuzz/src/lib.rs",
                "pub fn harness() { atomos_alpha::harnessed(); }\n",
            ),
            (
                "crates/atomos-gamma/src/generated/a.rs",
                "// @generated by a scanner\npub const UNCALLED: u8 = 1;\n",
            ),
            (
                "crates/atomos-gamma/src/raw/ffi.rs",
                "// Do not edit: change bindings.list or bindings.h and run the binding\n\
                 pub const UNBOUND: u8 = 1;\n",
            ),
        ],
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use super::{Family, RULE, SOURCES, names_in_text, tests_alone};
    use crate::Tree;

    /// The tree of `files`, each a path and its text.
    fn tree(files: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        tree
    }

    /// What the rule says of `files`, as `(path, line, message)` each.
    fn said(files: &[(&str, &str)]) -> Vec<(String, usize, String)> {
        (RULE.check)(&tree(files))
            .into_iter()
            .map(|finding| (finding.path, finding.line, finding.message))
            .collect()
    }

    /// The finding of an item `ITEM` at line 1 of crates/atomos-alpha's
    /// root that no code names.
    fn unnamed() -> Vec<(String, usize, String)> {
        vec![(
            "crates/atomos-alpha/src/lib.rs".to_owned(),
            1,
            "defines ITEM, which no code names -- no caller, no test, no fuzz target: take it \
             out, and bring it back with the work that calls it"
                .to_owned(),
        )]
    }

    /// Verifies: REQ-CI-6187. Technique: decision table, the item's
    /// callers -- named by other code; by a test alone, of its own crate,
    /// of another crate, of a fuzz target or of the fuzz targets' library;
    /// by nothing -- and an item a test module's own file defines, which
    /// is the tests'. With no list of exceptions, the table has no row of a
    /// listed item: an item nothing names is a finding whatever a roadmap
    /// row says of its caller. Oracle: specification (CONTRIBUTING §5d
    /// rule 11).
    #[test]
    fn each_caller_of_an_item_decides_its_verdict_as_the_table_does() {
        let definition = (
            "crates/atomos-alpha/src/lib.rs",
            "pub const ITEM: u8 = 1;\n",
        );
        let callers = [
            (
                "crates/atomos-beta/src/lib.rs",
                "fn f() -> u8 { atomos_alpha::ITEM }\n",
            ),
            (
                "crates/atomos-alpha/tests/a.rs",
                "fn f() -> u8 { atomos_alpha::ITEM }\n",
            ),
            (
                "crates/atomos-beta/tests/a.rs",
                "fn f() -> u8 { atomos_alpha::ITEM }\n",
            ),
            ("fuzz/targets/a.rs", "fn main() { atomos_alpha::ITEM; }\n"),
            (
                "fuzz/src/lib.rs",
                "pub fn f() -> u8 { atomos_alpha::ITEM }\n",
            ),
        ];
        for caller in callers {
            assert_eq!(said(&[definition, caller]), [], "{caller:?}");
        }
        assert_eq!(said(&[definition]), unnamed());
        // A roadmap row that names the item's coming caller admits nothing.
        let planned = (
            "docs/planning/roadmap.md",
            "| M0.1 | ITEM's caller | 1 | 0 | |\n",
        );
        assert_eq!(said(&[definition, planned]), unnamed());
        let declaring = (
            "crates/atomos-beta/src/lib.rs",
            "//! Beta.\n#[cfg(test)]\nmod tests;\n",
        );
        let test_module = (
            "crates/atomos-beta/src/tests.rs",
            "pub(crate) const UNNAMED: u8 = 1;\n",
        );
        assert_eq!(said(&[declaring, test_module]), []);
    }

    /// Verifies: REQ-CI-6187. Technique: partition, a `pub` under the
    /// tests' gate on an item and on a field, `pub(crate)` there, and a
    /// feature's gate. Oracle: specification (CONTRIBUTING §5d rule 11: a
    /// seam one crate's tests reach is `pub(crate)`).
    #[test]
    fn a_pub_only_the_crate_s_tests_compile_is_found_and_a_restricted_one_passes() {
        let gated = "makes an item or a field `pub` under #[cfg(test)], which only the crate's \
                     own tests compile and no other crate reaches: pub(crate), or a feature \
                     where another crate's tests or the fuzz targets reach it";
        assert_eq!(
            (RULE.check)(&RULE.breakers[2].tree())
                .into_iter()
                .map(|finding| (finding.line, finding.column, finding.message))
                .collect::<Vec<_>>(),
            [(2, 1, gated.to_owned()), (5, 5, gated.to_owned())]
        );
    }

    /// Verifies: REQ-CI-6187. Technique: partition of whose tests name an
    /// item -- its own crate's (a test target, and a `#[cfg(test)]` module
    /// of its own source), another crate's, the fuzz targets' and their
    /// library's, and each pair -- and an item a caller names, which no
    /// family holds. Oracle: specification (CONTRIBUTING §5d rule 11, the
    /// test-only items' families).
    #[test]
    fn an_item_only_tests_name_is_counted_in_its_crate_s_family_by_whose_tests_name_it() {
        let families = tests_alone(&tree(&[
            (
                "crates/atomos-alpha/src/lib.rs",
                "pub fn own() {}\npub fn others() {}\npub fn fuzzed() {}\npub fn both() {}\n\
                 pub fn called() {}\npub fn inner() {}\n\
                 #[cfg(test)]\nmod tests { fn t() { super::inner(); } }\n",
            ),
            (
                "crates/atomos-alpha/tests/a.rs",
                "fn t() { atomos_alpha::own(); atomos_alpha::both(); }\n",
            ),
            (
                "crates/atomos-beta/src/lib.rs",
                "fn f() { atomos_alpha::called(); }\n",
            ),
            (
                "crates/atomos-beta/tests/a.rs",
                "fn t() { atomos_alpha::others(); }\n",
            ),
            (
                "fuzz/targets/a.rs",
                "fn main() { atomos_alpha::fuzzed(); }\n",
            ),
            ("fuzz/src/lib.rs", "pub fn f() { atomos_alpha::both(); }\n"),
        ]));
        let family = |named_by: &str, items: &[&str]| Family {
            defined_in: "atomos-alpha".to_owned(),
            named_by: named_by.to_owned(),
            items: items.iter().map(|item| (*item).to_owned()).collect(),
        };
        assert_eq!(
            families,
            [
                family(
                    "its own tests",
                    &[
                        "crates/atomos-alpha/src/lib.rs:1 own",
                        "crates/atomos-alpha/src/lib.rs:6 inner"
                    ]
                ),
                family(
                    "its own tests and the fuzz targets",
                    &["crates/atomos-alpha/src/lib.rs:4 both"]
                ),
                family(
                    "other crates' tests",
                    &["crates/atomos-alpha/src/lib.rs:2 others"]
                ),
                family(
                    "the fuzz targets",
                    &["crates/atomos-alpha/src/lib.rs:3 fuzzed"]
                ),
            ]
        );
    }

    /// Verifies: REQ-CI-6187. Technique: scenario, the tree as the driver
    /// reads it from the index -- the files under the rule's places alone
    /// -- of an item only the fuzz targets' library names. Oracle: the
    /// same item judged in the whole tree, which the library's name keeps.
    #[test]
    fn the_driver_hands_the_rule_the_fuzz_targets_library_that_names_an_item() {
        let files = [
            (
                "crates/atomos-alpha/src/lib.rs",
                "pub const ITEM: u8 = 1;\n",
            ),
            (
                "fuzz/src/lib.rs",
                "pub fn f() -> u8 { atomos_alpha::ITEM }\n",
            ),
        ];
        let whole = tree(&files);
        let mut indexed = Tree::new();
        for (path, bytes) in whole.under(RULE.places) {
            indexed.insert(path, bytes);
        }
        assert_eq!(indexed.len(), files.len());
        assert_eq!((RULE.check)(&indexed), []);
        assert_eq!(RULE.places, SOURCES);
    }

    /// Verifies: REQ-CI-6187. Technique: partition, a format string's
    /// arguments inline, by place and by position, a path, prose. Oracle:
    /// specification (`std::fmt`'s grammar of an argument; a path's
    /// segments joined by `::`).
    #[test]
    fn a_string_names_an_inline_argument_and_a_path_and_nothing_else() {
        assert_eq!(
            names_in_text("{SAID}: {{literal}} {width:>4} {} {0}"),
            ["SAID", "width"]
        );
        assert_eq!(
            names_in_text("atomos_alpha::module::Item"),
            ["atomos_alpha", "module", "Item"]
        );
        assert_eq!(names_in_text("a word, and spare"), [] as [&str; 0]);
        assert_eq!(names_in_text("a::b c"), [] as [&str; 0]);
    }
}
