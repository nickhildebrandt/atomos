// SPDX-License-Identifier: Apache-2.0

//! §5d rule 25: the `use` items of one scope -- a file, a module, a
//! function's body, a macro's -- are one run, nothing but attributes and
//! comments between them, of four groups in this order: std (`std`,
//! `core`, `alloc`); external and workspace crates; `crate`, `super`,
//! `self` and what the file declares (a test's `common`, an enum whose
//! variants a function imports: a `mod`, `enum`, `struct`, `trait`, `type`
//! or `union` of its name anywhere in the file); then the re-exports, `pub
//! use` of any visibility. A path from `::` is a crate's, whatever its
//! name. One blank line lies between two groups and none within one;
//! within a group rustfmt's sorting stands.
//!
//! Mended, a scope's imports are written again as that run, where its first
//! one stood -- or past the `mod` declarations that alone stood between its
//! first and a later one, so that a test's `mod common;` stays before its
//! `use common::` -- each with the comments and attributes right above it;
//! rustfmt sorts them within each group after. A scope with an import that
//! shares its line with other code is left as it is, said, to be mended by
//! hand.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};

use super::{PLACES, Source, every_file};
use crate::syntax::is_punct;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
pub(super) const ID: &str = "C-FORM-4";

/// The four groups, in their order, as a finding names them.
const GROUPS: [&str; 4] = [
    "std",
    "external and workspace crates",
    "crate, super and what the file declares",
    "re-exports",
];

/// The crates of the first group.
const STD: [&str; 3] = ["std", "core", "alloc"];

/// The first names of a path of the crate itself.
const LOCAL: [&str; 3] = ["crate", "super", "self"];

/// The keywords that declare a name an import may start with.
const DECLARING: [&str; 6] = ["mod", "enum", "struct", "trait", "type", "union"];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a scope's imports are one run of four groups -- std; external and workspace \
                crates; crate, super and what the file declares; re-exports -- a blank line \
                between two groups and none within one",
    verifies: &[],
    // Positive (decision 0279): the groups are stated, and every scope's
    // imports are held to them.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "the crate's import before std's",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "use crate::a;\n\nuse std::fmt;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-ci/src/plan.rs",
                line: 3,
                says: "an import of std after one of crate, super and what the file declares",
            }]),
        },
        Breaker {
            name: "a re-export before the crate's import",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "pub(crate) use a::b;\n\nuse crate::c;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-ci/src/plan.rs",
                line: 3,
                says: "an import of crate, super and what the file declares after one of \
                       re-exports",
            }]),
        },
        Breaker {
            name: "a blank line inside the group of std",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "use std::fmt;\n\nuse std::io;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-ci/src/plan.rs",
                line: 3,
                says: "a blank line inside the group of std",
            }]),
        },
        Breaker {
            name: "no blank line between two groups",
            files: &[(
                "fuzz/targets/plan.rs",
                "use std::fmt;\nuse serde::Serialize;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/plan.rs",
                line: 2,
                says: "no blank line between the groups of std and external and workspace crates",
            }]),
        },
        Breaker {
            name: "an import apart from the others of its scope",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "use std::fmt;\n\nfn f() {}\n\nuse std::io;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-ci/src/plan.rs",
                line: 5,
                says: "an import apart from the others of its scope",
            }]),
        },
        Breaker {
            name: "super before std in a function's body",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "fn f() {\n    use super::a;\n\n    use std::fmt;\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-ci/src/plan.rs",
                line: 4,
                says: "an import of std after one of crate, super and what the file declares",
            }]),
        },
        Breaker {
            name: "what the file declares among the crates",
            files: &[(
                "crates/atomos-ci/tests/plan.rs",
                "mod common;\n\nuse common::a;\nuse serde::Serialize;\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-ci/tests/plan.rs",
                    line: 4,
                    says: "an import of external and workspace crates after one of crate, super \
                           and what the file declares",
                },
                Expected {
                    path: "crates/atomos-ci/tests/plan.rs",
                    line: 4,
                    says: "no blank line between the groups of crate, super and what the file \
                           declares and external and workspace crates",
                },
            ]),
        },
        Breaker {
            name: "std from :: among the crates, before std",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "use ::std::fmt;\n\nuse std::io;\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-ci/src/plan.rs",
                line: 3,
                says: "an import of std after one of external and workspace crates",
            }]),
        },
        Breaker {
            name: "imports a macro writes, out of their groups",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "macro_rules! m {\n    () => {\n        use crate::a;\n        use std::fmt;\n    \
                 };\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-ci/src/plan.rs",
                    line: 4,
                    says: "an import of std after one of crate, super and what the file declares",
                },
                Expected {
                    path: "crates/atomos-ci/src/plan.rs",
                    line: 4,
                    says: "no blank line between the groups of crate, super and what the file \
                           declares and std",
                },
            ]),
        },
        Breaker {
            name: "a file that is no Rust",
            files: &[("crates/atomos-ci/src/plan.rs", "use std::fmt;\n}\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-ci/src/plan.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a tree with no Rust file",
            files: &[("README.md", "use crate::a;\nuse std::fmt;\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "*.rs",
                line: 0,
                says: "the tree holds no Rust file",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "the four groups, with comments and attributes among them",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "//! A module.\n\nuse std::fmt;\n// Why core.\nuse core::mem;\n\n\
                 #[cfg(unix)]\nuse serde::Serialize;\n\nuse crate::a;\nuse self::b;\nuse super::c;\n\n\
                 /// A re-export.\npub use d::e;\npub(crate) use f::g;\npub(in crate::h) use i::j;\n",
            )],
            links: &[],
        },
        Case {
            name: "a test's module declared before its imports, and a declared enum",
            files: &[(
                "crates/atomos-ci/tests/plan.rs",
                "mod common;\n\nuse std::fmt;\n\nuse common::a;\n\nfn f() {\n    use serde::Serialize;\n\n    \
                 use Colour::Red;\n}\n\nenum Colour {\n    Red,\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "what is no import: a precise capture, a macro's crate, a string",
            files: &[
                (
                    "crates/atomos-ci/src/plan.rs",
                    "use std::fmt;\n\nfn f<'a>(x: &'a u8) -> impl Sized + use<'a> {\n    x\n}\n\n\
                     macro_rules! m {\n    () => {\n        use $crate::a;\n    };\n}\n\n\
                     const A: &str = \"use std::io;\";\n",
                ),
                ("docs/plan.md", "use crate::a;\nuse std::fmt;\n"),
            ],
            links: &[],
        },
    ]),
};

/// One `use` item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Import {
    /// The byte its first token starts at: `pub` or `use`.
    start: usize,
    /// The byte of its `;`.
    end: usize,
    /// Its group, an index of [`GROUPS`].
    group: usize,
    /// The line, from nought, it starts on.
    first: usize,
    /// The line, from nought, it ends on.
    last: usize,
}

/// What lies between an import and the one before it in its scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Between {
    /// Nothing but attributes and comments: one run.
    Attributes,
    /// `mod` declarations, and attributes and comments beside them.
    Modules,
    /// Other code.
    Code,
}

/// The names `tokens` declare, anywhere: after `mod`, `enum`, `struct`,
/// `trait`, `type` or `union`.
fn declared(tokens: TokenStream, names: &mut BTreeSet<String>) {
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    for pair in tokens.windows(2) {
        if let [TokenTree::Ident(keyword), TokenTree::Ident(name)] = pair
            && DECLARING.iter().any(|each| keyword == each)
        {
            names.insert(name.to_string());
        }
    }
    for token in tokens {
        if let TokenTree::Group(group) = token {
            declared(group.stream(), names);
        }
    }
}

/// Each scope of `tokens` with its imports, and theirs inside it: each
/// import with what lies between it and the one before.
fn scopes(
    source: &Source<'_>,
    tokens: TokenStream,
    own: &BTreeSet<String>,
    found: &mut Vec<Vec<(Import, Between)>>,
) {
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    let mut imports = Vec::new();
    let mut after = 0;
    let mut at = 0;
    while at < tokens.len() {
        if let Some((import, next)) = import(source, &tokens, at, own) {
            imports.push((import, between(&tokens[after..at])));
            after = next;
            at = next;
            continue;
        }
        if let TokenTree::Group(group) = &tokens[at] {
            scopes(source, group.stream(), own, found);
        }
        at += 1;
    }
    if !imports.is_empty() {
        found.push(imports);
    }
}

/// The import that starts at `tokens[at]`, and where the tokens after it
/// start; none where no import starts there.
fn import(
    source: &Source<'_>,
    tokens: &[TokenTree],
    at: usize,
    own: &BTreeSet<String>,
) -> Option<(Import, usize)> {
    let (visible, keyword) = if is_word(tokens.get(at), "use") {
        (false, at)
    } else if is_word(tokens.get(at), "pub") {
        let restricted = matches!(
            tokens.get(at + 1),
            Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis
        );
        (true, at + 1 + usize::from(restricted))
    } else {
        return None;
    };
    if !is_word(tokens.get(keyword), "use") {
        return None;
    }
    let rooted = matches!(
        tokens.get(keyword + 1),
        Some(TokenTree::Punct(colon)) if colon.as_char() == ':' && colon.spacing() == Spacing::Joint
    ) && is_punct(tokens.get(keyword + 2), ':');
    let name = keyword + 1 + 2 * usize::from(rooted);
    let Some(TokenTree::Ident(first)) = tokens.get(name) else {
        return None;
    };
    let semicolon = name
        + tokens[name..]
            .iter()
            .position(|token| is_punct(Some(token), ';'))?;
    let first = first.to_string();
    let group = if visible {
        3
    } else if !rooted && STD.contains(&first.as_str()) {
        0
    } else if !rooted && (LOCAL.contains(&first.as_str()) || own.contains(&first)) {
        2
    } else {
        1
    };
    let start = tokens[at].span().byte_range().start;
    let end = tokens[semicolon].span().byte_range().start;
    Some((
        Import {
            start,
            end,
            group,
            first: source.line(start),
            last: source.line(end),
        },
        semicolon + 1,
    ))
}

/// Whether `token` is the identifier `word`.
fn is_word(token: Option<&TokenTree>, word: &str) -> bool {
    matches!(token, Some(TokenTree::Ident(ident)) if ident == word)
}

/// The attribute that starts at `tokens[at]` -- `#[...]` or `#![...]` --
/// and where the tokens after it start; none where none starts there.
fn attribute(tokens: &[TokenTree], at: usize) -> Option<usize> {
    let rest = tokens.get(at..)?;
    match rest {
        [TokenTree::Punct(hash), TokenTree::Group(group), ..]
            if hash.as_char() == '#' && group.delimiter() == Delimiter::Bracket =>
        {
            Some(at + 2)
        }
        [
            TokenTree::Punct(hash),
            TokenTree::Punct(bang),
            TokenTree::Group(group),
            ..,
        ] if hash.as_char() == '#'
            && bang.as_char() == '!'
            && group.delimiter() == Delimiter::Bracket =>
        {
            Some(at + 3)
        }
        _ => None,
    }
}

/// The `mod` declaration that starts at `tokens[at]` -- `mod name;`, of any
/// visibility -- and where the tokens after it start; none where none
/// starts there.
fn module(tokens: &[TokenTree], at: usize) -> Option<usize> {
    let rest = tokens.get(at..)?;
    let rest = match rest {
        [TokenTree::Ident(public), TokenTree::Group(group), more @ ..]
            if public == "pub" && group.delimiter() == Delimiter::Parenthesis =>
        {
            more
        }
        [TokenTree::Ident(public), more @ ..] if public == "pub" => more,
        _ => rest,
    };
    match rest {
        [
            TokenTree::Ident(keyword),
            TokenTree::Ident(_),
            TokenTree::Punct(semicolon),
            ..,
        ] if keyword == "mod" && semicolon.as_char() == ';' => Some(tokens.len() - rest.len() + 3),
        _ => None,
    }
}

/// What `tokens`, between two imports of a scope, are.
fn between(tokens: &[TokenTree]) -> Between {
    let mut at = 0;
    let mut modules = false;
    while at < tokens.len() {
        if let Some(next) = attribute(tokens, at) {
            at = next;
        } else if let Some(next) = module(tokens, at) {
            modules = true;
            at = next;
        } else {
            return Between::Code;
        }
    }
    if modules {
        Between::Modules
    } else {
        Between::Attributes
    }
}

/// Every scope of `source` with its imports.
fn every_scope(source: &Source<'_>) -> Vec<Vec<(Import, Between)>> {
    let mut own = BTreeSet::new();
    declared(source.tokens.clone(), &mut own);
    let mut found = Vec::new();
    scopes(source, source.tokens.clone(), &own, &mut found);
    found
}

/// Each departure of one scope's imports from the groups: the import, and
/// what is wrong.
fn departures(source: &Source<'_>, scope: &[(Import, Between)]) -> Vec<(Import, String)> {
    let mut found = Vec::new();
    let mut highest = 0;
    for (at, (import, between)) in scope.iter().enumerate() {
        if import.group < highest {
            found.push((
                *import,
                format!(
                    "an import of {} after one of {}",
                    GROUPS[import.group], GROUPS[highest]
                ),
            ));
        }
        highest = highest.max(import.group);
        let Some((previous, _)) = at.checked_sub(1).map(|before| scope[before]) else {
            continue;
        };
        if *between != Between::Attributes {
            found.push((
                *import,
                "an import apart from the others of its scope, other items between".to_owned(),
            ));
            continue;
        }
        let blank =
            (previous.last + 1..import.first).any(|line| source.line_text(line).trim().is_empty());
        if import.group == previous.group && blank {
            found.push((
                *import,
                format!("a blank line inside the group of {}", GROUPS[import.group]),
            ));
        } else if import.group != previous.group && !blank {
            found.push((
                *import,
                format!(
                    "no blank line between the groups of {} and {}",
                    GROUPS[previous.group], GROUPS[import.group]
                ),
            ));
        }
    }
    found
}

/// The finding of `import` in the file at `path`, saying `message`.
fn finding(path: &str, source: &Source<'_>, import: &Import, message: String) -> Finding {
    let (line, column) = source.place(import.start);
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message,
    }
}

/// Every departure from the groups in every Rust file of `tree`.
fn check(tree: &Tree) -> Vec<Finding> {
    every_file(tree, ID, |path, source| {
        every_scope(source)
            .iter()
            .flat_map(|scope| departures(source, scope))
            .map(|(import, message)| finding(path, source, &import, message))
            .collect()
    })
}

/// The lines an outer attribute stands on, a doc comment's not counted.
fn attribute_lines(source: &Source<'_>, tokens: TokenStream, lines: &mut BTreeSet<usize>) {
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    for pair in tokens.windows(2) {
        if let [TokenTree::Punct(hash), TokenTree::Group(group)] = pair
            && hash.as_char() == '#'
            && group.delimiter() == Delimiter::Bracket
        {
            let start = hash.span().byte_range().start;
            if source
                .text
                .get(start..)
                .is_some_and(|rest| rest.starts_with('#'))
            {
                let end = group.span().byte_range().end;
                lines.extend(source.line(start)..=source.line(end.saturating_sub(1)));
            }
        }
    }
    for token in tokens {
        if let TokenTree::Group(group) = token {
            attribute_lines(source, group.stream(), lines);
        }
    }
}

/// One import's lines with the comments and attributes right above it: the
/// first, the last, and its group.
type Piece = (usize, usize, usize);

/// Each import's lines with the comments and attributes right above it;
/// none where an import shares a line with other code.
fn pieces(
    source: &Source<'_>,
    scope: &[(Import, Between)],
    attributed: &BTreeSet<usize>,
) -> Option<Vec<Piece>> {
    let text = source.text;
    let mut found = Vec::new();
    for (import, _) in scope {
        let line_start = source.starts[import.first];
        let line_end = text
            .get(import.end..)
            .and_then(|rest| rest.find('\n'))
            .map_or(text.len(), |at| import.end + at);
        let before = text.get(line_start..import.start).unwrap_or_default();
        let after = text
            .get(import.end + 1..line_end)
            .unwrap_or_default()
            .trim();
        if !before.trim().is_empty() || (!after.is_empty() && !after.starts_with("//")) {
            return None;
        }
        let mut top = import.first;
        while top > 0 {
            let above = source.line_text(top - 1).trim();
            let comment = above.starts_with("//") && !above.starts_with("//!");
            if above.is_empty() || !(comment || attributed.contains(&(top - 1))) {
                break;
            }
            top -= 1;
        }
        found.push((top, import.last, import.group));
    }
    Some(found)
}

/// One scope's imports in their groups, and the lines they leave: their
/// own, and the blank lines between two of them.
fn regrouped(source: &Source<'_>, pieces: &[Piece]) -> (Vec<String>, BTreeSet<usize>) {
    let mut block: Vec<String> = Vec::new();
    for group in 0..GROUPS.len() {
        let mut members = pieces.iter().filter(|piece| piece.2 == group).peekable();
        if members.peek().is_some() && !block.is_empty() {
            block.push(String::new());
        }
        for (top, last, _) in members {
            block.extend((*top..=*last).map(|line| source.line_text(line).to_owned()));
        }
    }
    let mut gone = BTreeSet::new();
    for (at, (top, last, _)) in pieces.iter().enumerate() {
        gone.extend(*top..=*last);
        if let Some((next, _, _)) = pieces.get(at + 1) {
            let gap = last + 1..*next;
            if gap
                .clone()
                .all(|line| source.line_text(line).trim().is_empty())
            {
                gone.extend(gap);
            }
        }
    }
    (block, gone)
}

/// Which import a scope's regrouped imports stand at: the first, or past
/// the `mod` declarations that alone lie between the first and a later
/// one.
fn head(scope: &[(Import, Between)]) -> usize {
    let mut head = 0;
    for (at, (_, between)) in scope.iter().enumerate().skip(1) {
        match between {
            Between::Attributes => {}
            Between::Modules => head = at,
            Between::Code => break,
        }
    }
    head
}

/// `source`'s text with every scope's imports in their groups, `None`
/// where none had to move; and each scope it could not mend, an import of
/// it sharing its line with other code.
pub(super) fn fixed(path: &str, source: &Source<'_>) -> (Option<String>, Vec<Finding>) {
    let mut attributed = BTreeSet::new();
    attribute_lines(source, source.tokens.clone(), &mut attributed);
    let mut inserted: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut gone = BTreeSet::new();
    let mut unmended = Vec::new();
    for scope in every_scope(source) {
        if departures(source, &scope).is_empty() {
            continue;
        }
        let Some(pieces) = pieces(source, &scope, &attributed) else {
            unmended.push(finding(
                path,
                source,
                &scope[0].0,
                "an import shares its line with other code; move these by hand".to_owned(),
            ));
            continue;
        };
        let (block, left) = regrouped(source, &pieces);
        inserted.insert(pieces[head(&scope)].0, block);
        gone.extend(left);
    }
    if inserted.is_empty() {
        return (None, unmended);
    }
    let mut written: Vec<String> = Vec::new();
    let mut after_block = false;
    for (at, line) in source.lines.iter().enumerate() {
        if let Some(block) = inserted.remove(&at) {
            if written
                .last()
                .is_some_and(|last| !last.trim().is_empty() && !last.trim_end().ends_with('{'))
            {
                written.push(String::new());
            }
            written.extend(block);
            after_block = true;
        }
        if gone.contains(&at) {
            continue;
        }
        if after_block && !line.trim().is_empty() && !line.trim().starts_with('}') {
            written.push(String::new());
        }
        after_block = false;
        written.push((*line).to_owned());
    }
    (Some(written.join("\n")), unmended)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{RULE, Source, fixed};
    use crate::Tree;

    /// The findings of the rule over one file, as (line, column, message).
    fn found(text: &str) -> Vec<(usize, usize, String)> {
        let mut tree = Tree::new();
        tree.insert("crates/atomos-ci/src/a.rs", text);
        (RULE.check)(&tree)
            .into_iter()
            .map(|finding| (finding.line, finding.column, finding.message))
            .collect()
    }

    /// The file `text` mended: its new text, or `None` where nothing moved,
    /// and the messages of what was left unmended.
    fn mend(text: &str) -> (Option<String>, Vec<(usize, String)>) {
        let source = Source::read("a.rs", text.as_bytes(), "\u{a7}0").expect("Rust");
        let (text, left) = fixed("a.rs", &source);
        (
            text,
            left.into_iter()
                .map(|finding| (finding.line, finding.message))
                .collect(),
        )
    }

    #[test]
    fn each_departure_is_said_where_its_import_starts() {
        // One case of each kind of finding, oracle: rule 25's text.
        let cases: &[(&str, (usize, usize, &str))] = &[
            (
                "use crate::a;\n\nuse std::fmt;\n",
                (
                    3,
                    1,
                    "an import of std after one of crate, super and what the file declares",
                ),
            ),
            (
                "use std::fmt;\n\n    use std::io;\n",
                (3, 5, "a blank line inside the group of std"),
            ),
            (
                "use std::fmt;\n#[cfg(unix)]\nuse serde::Serialize;\n",
                (
                    3,
                    1,
                    "no blank line between the groups of std and external and workspace crates",
                ),
            ),
            (
                "use std::fmt;\nconst A: u8 = 0;\nuse std::io;\n",
                (
                    3,
                    1,
                    "an import apart from the others of its scope, other items between",
                ),
            ),
            (
                "pub use a::b;\n\nuse c::d;\n",
                (
                    3,
                    1,
                    "an import of external and workspace crates after one of re-exports",
                ),
            ),
        ];
        for (text, (line, column, message)) in cases {
            assert_eq!(
                found(text),
                [(*line, *column, (*message).to_owned())],
                "{text}"
            );
        }
    }

    #[test]
    fn an_import_apart_is_not_also_held_to_the_blank_lines() {
        // Two findings of one import: out of its group, and apart; the
        // blank line between the two is not counted.
        assert_eq!(
            found("use crate::a;\nmod b;\nuse std::fmt;\n"),
            [
                (
                    3,
                    1,
                    "an import of std after one of crate, super and what the file declares"
                        .to_owned()
                ),
                (
                    3,
                    1,
                    "an import apart from the others of its scope, other items between".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn each_scope_is_held_apart_from_the_others() {
        // The file's, a module's, a function's and a closure's, each in
        // order of its own and a nested scope between two of the file's.
        let text = "use std::fmt;\n\nmod a {\n    use super::b;\n}\n\nfn f() {\n    use crate::c;\n    \
                    let g = || {\n        use std::io;\n    };\n}\n";
        assert_eq!(found(text), []);
    }

    #[test]
    fn the_group_of_a_name_is_its_crate_s_or_the_file_s() {
        // Partition of a path's first name: std's three crates, the
        // crate's three roots, what the file declares by each of the six
        // keywords, a crate, a crate from ::, and std from ::.
        let declared =
            "mod m {}\nenum E {}\nstruct S;\ntrait T {}\ntype Y = u8;\nunion U { a: u8 }\n";
        for (first, group) in [
            ("std", 0),
            ("core", 0),
            ("alloc", 0),
            ("crate", 2),
            ("super", 2),
            ("self", 2),
            ("m", 2),
            ("E", 2),
            ("S", 2),
            ("T", 2),
            ("Y", 2),
            ("U", 2),
            ("serde", 1),
            ("::serde", 1),
            ("::std", 1),
        ] {
            // An import of every other group after it: the first two
            // groups found after a later one, the others between.
            let text = format!("use {first}::x;\n\nuse ::zz::y;\n\nuse zz::z;\n\n{declared}");
            let said: Vec<String> = found(&text)
                .into_iter()
                .map(|(_, _, message)| message)
                .collect();
            let expected: Vec<String> = match group {
                0 => vec!["a blank line inside the group of external and workspace crates".to_owned()],
                1 => vec![
                    "a blank line inside the group of external and workspace crates".to_owned(),
                    "a blank line inside the group of external and workspace crates".to_owned(),
                ],
                _ => vec![
                    "an import of external and workspace crates after one of crate, super and what the file declares".to_owned(),
                    "an import of external and workspace crates after one of crate, super and what the file declares".to_owned(),
                    "a blank line inside the group of external and workspace crates".to_owned(),
                ],
            };
            assert_eq!(said, expected, "{first}");
        }
    }

    #[test]
    fn mending_regroups_a_scope_where_its_first_import_stood() {
        // Oracle: the legacy's fix (`imports --fix`) of the same text --
        // comments and attributes go with their import, a re-export
        // written after a function joins the run, and a blank line stands
        // between the block and the code around it.
        let text = "//! A module.\nuse crate::a;\n// Why std.\n#[cfg(unix)]\nuse std::fmt;\nfn f() {}\n\npub use b::c;\n";
        assert_eq!(
            mend(text),
            (
                Some(
                    "//! A module.\n\n// Why std.\n#[cfg(unix)]\nuse std::fmt;\n\nuse crate::a;\n\n\
                     pub use b::c;\n\nfn f() {}\n\n"
                        .to_owned()
                ),
                Vec::new()
            )
        );
    }

    #[test]
    fn mending_leaves_a_scope_in_order_as_it_is() {
        assert_eq!(mend("use std::fmt;\n\nuse crate::a;\n"), (None, Vec::new()));
    }

    #[test]
    fn mending_keeps_a_test_s_modules_before_its_imports() {
        // Oracle: the legacy's fix of the same text.
        let text = "use crate::a;\nmod common;\n#[cfg(unix)]\npub(crate) mod other;\nuse common::b;\nuse std::fmt;\n\nfn f() {}\n";
        assert_eq!(
            mend(text).0.as_deref(),
            Some(
                "mod common;\n#[cfg(unix)]\npub(crate) mod other;\n\nuse std::fmt;\n\nuse crate::a;\nuse common::b;\n\nfn f() {}\n"
            )
        );
    }

    #[test]
    fn mending_a_function_s_scope_puts_no_blank_line_after_its_brace() {
        // Oracle: the legacy's fix of the same text.
        let text = "fn f() {\n    use super::a;\n    use std::fmt;\n}\n";
        assert_eq!(
            mend(text).0.as_deref(),
            Some("fn f() {\n    use std::fmt;\n\n    use super::a;\n}\n")
        );
    }

    #[test]
    fn an_import_that_shares_its_line_is_left_and_said() {
        // Partition: code before it on its line, code after it, and a
        // comment after it, which is no code. Oracle: the legacy's fix,
        // which says the third and mends the fourth alike; the first two
        // it did not see, reading only an import that starts its line --
        // a deliberate difference: every `use` item is one.
        for text in [
            "use crate::a; use std::fmt;\n",
            "fn f() {} use crate::a;\nuse std::fmt;\n",
            "use crate::a; const A: u8 = 0;\nuse std::fmt;\n",
        ] {
            assert_eq!(
                mend(text),
                (
                    None,
                    vec![(
                        1,
                        "an import shares its line with other code; move these by hand".to_owned()
                    )]
                ),
                "{text}"
            );
        }
        assert_eq!(
            mend("use crate::a; // why\nuse std::fmt;\n").0.as_deref(),
            Some("use std::fmt;\n\nuse crate::a; // why\n")
        );
    }

    #[test]
    fn a_doc_comment_and_an_attribute_over_lines_go_with_their_import() {
        // Oracle: the legacy's fix of the same text.
        let text = "use crate::a;\n/// A re-export.\n#[cfg(all(\n    unix,\n    test\n))]\npub use b::c;\nuse std::fmt;\n";
        assert_eq!(
            mend(text).0.as_deref(),
            Some(
                "use std::fmt;\n\nuse crate::a;\n\n/// A re-export.\n#[cfg(all(\n    unix,\n    test\n))]\npub use b::c;\n"
            )
        );
    }

    /// A line of a generated scope: an import of each group, a blank line,
    /// a comment, an attribute, a module, or other code.
    const LINES: &[&str] = &[
        "use std::fmt;",
        "use core::mem;",
        "use serde::Serialize;",
        "use ::clap::Parser;",
        "use crate::a;",
        "use super::b;",
        "use common::c;",
        "pub use d::e;",
        "pub(crate) use f::g;",
        "",
        "// A comment.",
        "#[cfg(unix)]",
        "mod common;",
        "const A: u8 = 0;",
        "fn f() {}",
    ];

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property, oracle the rule itself: whatever a scope's lines,
        /// mended -- at a file's scope and in a function's -- the rule
        /// finds nothing in it but what the mending said it left, and
        /// mending it again moves nothing.
        #[test]
        fn a_mended_file_passes_and_mended_again_is_unchanged(
            chosen in proptest::collection::vec(proptest::sample::select(LINES), 0..14),
            nested in any::<bool>(),
        ) {
            let body: String = chosen.iter().flat_map(|line| [*line, "\n"]).collect();
            // An attribute last stands over the function after the scope.
            // The functions' names are their own: the coverage stage reads
            // a property test's body for names it skips by.
            let text = if nested {
                format!("fn enclosing_the_mended_scope() {{\n{body}let _ = 0;\n}}\n")
            } else {
                format!("{body}fn after_the_mended_scope() {{}}\n")
            };
            let (fixed, left) = mend(&text);
            let fixed = fixed.unwrap_or(text);
            prop_assert_eq!(&left, &Vec::new(), "{}", fixed);
            prop_assert_eq!(found(&fixed), [], "{}", fixed);
            prop_assert_eq!(mend(&fixed), (None, Vec::new()), "{}", fixed);
        }
    }
}
