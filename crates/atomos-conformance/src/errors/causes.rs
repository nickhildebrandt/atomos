// SPDX-License-Identifier: Apache-2.0

//! §6 and §5d rule 22, an error says its cause once: it names the cause in
//! its own message or returns it as `source()`, never both. A layer that
//! does both makes a printed chain repeat its innermost cause once per
//! layer above it.
//!
//! In every Rust file of the tree, its tests' too, no message of an error
//! type `atomos_error::error!` declares (§5d rule 22) -- the
//! `#[error("...")]` of a struct, or of an enum's variant -- prints a field
//! the error also returns as `source()`: one marked `#[source]` or
//! `#[from]`. A message prints a field by its name or its index in a
//! placeholder of its literal, `{source}`, `{0:?}` -- an escaped `{{` is no
//! placeholder -- unless a named argument after the literal, `source =
//! ...`, takes the name; or as an argument after the literal: a named
//! field by its name bare, `source`, `source.kind()`, which the macro binds,
//! and a tuple's field by its index, `.0`. `#[error(transparent)]` prints
//! nothing of its own, and an `#[error]` on an enum itself is no variant's
//! message. The syntax tree holds the type the macro declares as its item
//! (`crate::syntax`).
//!
//! It ports `check_error_causes`, whose Python found `#[error(` in the
//! text with its comments blanked and its literals masked, and read the
//! struct or the variant after it, its fields split at their commas. It
//! reads the same from the syntax tree: the enum's variants, which the
//! Python held as it held a struct, and the files it read, every `*.rs`
//! file of the tree. It differs where the text was not the item: a struct
//! whose generics nest, `<T: Into<String>>`, or that has a `where` clause,
//! the Python passed over without reading its fields, and a message in a
//! macro's tokens it read. An argument after the literal is read from its
//! tokens as the Python read the text: a dot right before a name, and not
//! right after a name, a literal, a dot or a closing `)` or `]`; and,
//! since the macro binds a named field by its name, a name bare.

use std::collections::BTreeSet;

use proc_macro2::{Delimiter, LineColumn, Spacing, TokenTree};
use syn::visit::Visit;

use super::{Place, judged};
use crate::syntax::{is_rust, place, unraw};
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-ERROR-6";

/// Every file of the tree, of which the rule reads the Rust: where the
/// check it ports read.
const PLACES: &[&str] = &[""];

/// §6, an error says its cause once.
pub(crate) const CAUSES: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}6 causes",
    holds: "no error type's message prints a field its error also returns as source()",
    // Positive (decision 0279): every error's message and fields, read
    // from the syntax tree, against the paragraph's form: the cause once.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: &[
        Case {
            name: "a struct that prints its source by name",
            files: &[(
                "crates/atomos-image/src/disk.rs",
                "atomos_error::error! {\n#[error(\"{path}: {source}\")]\n#[derive(Debug)]\n\
                 pub struct Unreadable { path: String, #[source] source: std::io::Error }\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "variants that print a #[from] by index and #[source]s by arguments",
            files: &[(
                "crates/atomos-dyndns/src/update.rs",
                "atomos_error::error! {\n#[derive(Debug)]\npub enum Error {\n    \
                 #[error(\"the server: {0}\")]\n    Unreachable(#[from] std::io::Error),\n    \
                 #[error(\"{}: {}\", server, cause.kind())]\n    \
                 Refused { server: String, #[source] cause: Refusal },\n    \
                 #[error(\"{}\", .0)]\n    Closed(#[source] Refusal),\n}\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a message in a fuzz target",
            files: &[(
                "fuzz/targets/read_x.rs",
                "atomos_error::error! {\n#[error(\"{0:?}\")]\n#[derive(Debug)]\n\
                 struct Broken(#[source] Inner);\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a file that does not parse",
            files: &[("crates/atomos-image/tests/disk.rs", "struct {")],
            links: &[],
        },
        Case {
            name: "a symbolic link to a Rust file",
            files: &[],
            links: &["crates/atomos-image/src/disk.rs"],
        },
    ],
    passers: &[Case {
        name: "a cause said once, escaped braces, shadowed names, reached and called names and no message",
        files: &[
            (
                "crates/atomos-image/src/disk.rs",
                "atomos_error::error! {\n#[derive(Debug)]\npub enum Error {\n    \
                 #[error(\"{path} cannot be read\")]\n    \
                 Unreadable { path: String, #[source] source: std::io::Error },\n    \
                 #[error(\"{{source}} {source}\", source = \"x\")]\n    \
                 Escaped { #[source] source: std::io::Error },\n    \
                 #[error(transparent)]\n    Io(#[from] std::io::Error),\n    \
                 #[error(\"{0}\")]\n    Said(String),\n    \
                 #[error(\"{}\", self.source)]\n    Owned { #[source] source: Inner },\n    \
                 #[error(\"{}\", f(a).source)]\n    Called { #[source] source: Inner },\n    \
                 #[error(\"{} {}\", source(), source!(), x::source, path == other)]\n    \
                 Named { path: u8, other: u8, #[source] source: Inner },\n    \
                 #[error(\"{}\", path.display())]\n    \
                 Missing { path: PathBuf, #[source] cause: Inner },\n    \
                 #[error(fmt = said)]\n    Formatted { #[source] source: Inner },\n    \
                 #[error(\"{source}\")]\n    Unit,\n}\n}\n\
                 atomos_error::error! {\n#[error(\"{}\", .0)]\n#[derive(Debug)]\nstruct Plain(u8);\n}\n\
                 #[error(\"{source}\")]\nenum Whole { A { #[source] source: Inner } }\n\
                 #[error[\"{source}\"]]\nstruct Bracketed { #[source] source: Inner }\n\
                 #[error = \"{source}\"]\nstruct Named { #[source] source: Inner }\n\
                 #[error(b\"{source}\")]\nstruct Bytes { #[source] source: Inner }\n",
            ),
            (
                "docs/x.md",
                "#[error(\"{source}\")]\nstruct S { source: Inner }\n",
            ),
        ],
        links: &[],
    }],
};

/// Every message of the tree's Rust that prints what its error returns as
/// `source()`.
fn check(tree: &Tree) -> Vec<Finding> {
    let files = tree.under(PLACES).filter(|(path, _)| is_rust(path));
    judged(tree, PLACES, files, ID, |_, file| {
        let mut said = Said::default();
        said.visit_file(file);
        said.places
    })
    .0
}

/// The messages that print what they return as `source()`, read.
#[derive(Debug, Default)]
struct Said {
    /// The places that break the rule.
    places: Vec<Place>,
}

impl Said {
    /// Each `#[error(...)]` of `attributes`, the struct's or the variant's
    /// named `ident`, judged against its `fields`.
    fn judge(&mut self, ident: &syn::Ident, attributes: &[syn::Attribute], fields: &syn::Fields) {
        for attribute in attributes {
            let syn::Meta::List(list) = &attribute.meta else {
                continue;
            };
            if !list.path.is_ident("error")
                || !matches!(list.delimiter, syn::MacroDelimiter::Paren(_))
            {
                continue;
            }
            let tokens: Vec<TokenTree> = list.tokens.clone().into_iter().collect();
            let twice: Vec<String> = returned(fields)
                .intersection(&printed(&tokens))
                .map(|field| format!("{{{field}}}"))
                .collect();
            if twice.is_empty() {
                continue;
            }
            let (line, column) = place(attribute.pound_token.span);
            self.places.push((
                line,
                column,
                format!(
                    "{} prints {} in its message and returns it as source() as well, where an \
                     error says its cause once: take the field out of #[error(...)] and keep it \
                     as source() where the cause is an error a caller may inspect; print it and \
                     return no source where it is a text only read",
                    unraw(ident),
                    twice.join(", ")
                ),
            ));
        }
    }
}

impl<'ast> Visit<'ast> for Said {
    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        self.judge(&item.ident, &item.attrs, &item.fields);
        syn::visit::visit_item_struct(self, item);
    }

    fn visit_variant(&mut self, variant: &'ast syn::Variant) {
        self.judge(&variant.ident, &variant.attrs, &variant.fields);
        syn::visit::visit_variant(self, variant);
    }
}

/// The fields of `fields` the error returns as `source()`, each by its
/// name, or its index where it has none: one marked `#[source]` or
/// `#[from]`.
fn returned(fields: &syn::Fields) -> BTreeSet<String> {
    fields
        .iter()
        .enumerate()
        .filter_map(|(index, field)| {
            let label = field
                .ident
                .as_ref()
                .map_or_else(|| index.to_string(), unraw);
            let marked = field.attrs.iter().any(|attribute| {
                attribute
                    .path()
                    .segments
                    .first()
                    .is_some_and(|first| first.ident == "source" || first.ident == "from")
            });
            marked.then_some(label)
        })
        .collect()
}

/// The fields a message, the tokens of its `#[error(...)]`, prints: each
/// placeholder of its literal no named argument takes, each argument
/// written `.name` and each name bare. None where its first token is no
/// string literal.
fn printed(tokens: &[TokenTree]) -> BTreeSet<String> {
    let Some((TokenTree::Literal(first), rest)) = tokens.split_first() else {
        return BTreeSet::new();
    };
    let syn::Lit::Str(literal) = syn::Lit::new(first.clone()) else {
        return BTreeSet::new();
    };
    let named = named(rest);
    let mut printed: BTreeSet<String> = placeholders(&literal.value())
        .into_iter()
        .filter(|name| !named.contains(name))
        .collect();
    printed.extend(dotted(rest));
    printed.extend(bare(rest));
    printed
}

/// Whether `character` is one of a name's: a letter, a digit or `_`.
fn is_word(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

/// The names of the placeholders of `text`, a message: `{name}` and
/// `{name:spec}`, each after `{{` and `}}` are taken out, read from left
/// to right and none within another.
pub(crate) fn placeholders(text: &str) -> BTreeSet<String> {
    let characters: Vec<char> = text.replace("{{", "").replace("}}", "").chars().collect();
    let mut names = BTreeSet::new();
    let mut at = 0;
    while at < characters.len() {
        let start = at + 1;
        at = start;
        if characters.get(start - 1) != Some(&'{') {
            continue;
        }
        let name: String = characters
            .get(start..)
            .unwrap_or_default()
            .iter()
            .take_while(|character| is_word(**character))
            .collect();
        let after = start + name.chars().count();
        let end = match characters.get(after) {
            Some('}') => Some(after),
            Some(':') => characters
                .iter()
                .skip(after)
                .position(|character| *character == '}')
                .map(|offset| after + offset),
            _ => None,
        };
        if let (false, Some(end)) = (name.is_empty(), end) {
            names.insert(name);
            at = end + 1;
        }
    }
    names
}

/// The names the arguments `rest` give by name, `name = ...`: each
/// argument between its commas that starts so, `==` and `=>` aside.
fn named(rest: &[TokenTree]) -> BTreeSet<String> {
    rest.split(|token| matches!(token, TokenTree::Punct(punct) if punct.as_char() == ','))
        .filter_map(|argument| match argument {
            [TokenTree::Ident(name), TokenTree::Punct(equals), after @ ..]
                if equals.as_char() == '=' =>
            {
                let doubled = equals.spacing() == Spacing::Joint
                    && matches!(after.first(), Some(TokenTree::Punct(next)) if matches!(next.as_char(), '=' | '>'));
                (!doubled).then(|| unraw(name))
            }
            _ => None,
        })
        .collect()
}

/// A token of the arguments, its groups opened: what it is, and where it
/// starts and ends.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Piece {
    /// A word -- a name, or a literal's text -- or a punctuation's or a
    /// delimiter's character.
    kind: Kind,
    /// Where it starts.
    start: LineColumn,
    /// Where it ends.
    end: LineColumn,
}

/// What a [`Piece`] is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    /// A name or a literal.
    Word(String),
    /// A punctuation's character, or a group's opening delimiter.
    Mark(char),
    /// A group's closing delimiter.
    Close(char),
}

/// `tokens` as pieces in the order of the text, each group's delimiters
/// around what it holds.
fn pieces(tokens: &[TokenTree], into: &mut Vec<Piece>) {
    for token in tokens {
        let span = token.span();
        let (kind, start, end) = match token {
            TokenTree::Group(group) => {
                let delimiters = match group.delimiter() {
                    Delimiter::Parenthesis => Some(('(', ')')),
                    Delimiter::Bracket => Some(('[', ']')),
                    Delimiter::Brace => Some(('{', '}')),
                    Delimiter::None => None,
                };
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                let Some((open, close)) = delimiters else {
                    pieces(&inner, into);
                    continue;
                };
                let (opening, closing) = (group.span_open(), group.span_close());
                into.push(Piece {
                    kind: Kind::Mark(open),
                    start: opening.start(),
                    end: opening.end(),
                });
                pieces(&inner, into);
                (Kind::Close(close), closing.start(), closing.end())
            }
            TokenTree::Punct(punct) => (Kind::Mark(punct.as_char()), span.start(), span.end()),
            TokenTree::Ident(word) => (Kind::Word(word.to_string()), span.start(), span.end()),
            TokenTree::Literal(word) => (Kind::Word(word.to_string()), span.start(), span.end()),
        };
        into.push(Piece { kind, start, end });
    }
}

/// The names of the arguments `rest` gives as `.name`: a dot right before
/// a name or an index, and not right after a name, a literal, a dot or a
/// closing `)` or `]` -- where it reaches into a value, `self.source`,
/// `f().source`.
fn dotted(rest: &[TokenTree]) -> BTreeSet<String> {
    let mut all = Vec::new();
    pieces(rest, &mut all);
    let mut names = BTreeSet::new();
    for (at, dot) in all.iter().enumerate() {
        if dot.kind != Kind::Mark('.') {
            continue;
        }
        let before = at.checked_sub(1).and_then(|before| all.get(before));
        let reaches = before.is_some_and(|before| {
            before.end == dot.start
                && matches!(
                    before.kind,
                    Kind::Word(_) | Kind::Mark('.') | Kind::Close(')' | ']')
                )
        });
        let Some(Piece {
            kind: Kind::Word(word),
            start,
            ..
        }) = all.get(at + 1)
        else {
            continue;
        };
        let name: String = word
            .chars()
            .take_while(|character| is_word(*character))
            .collect();
        if !reaches && *start == dot.end && !name.is_empty() {
            names.insert(name);
        }
    }
    names
}

/// The names the arguments `rest` give bare, as `atomos_error::error!`
/// binds a named field: a name -- no keyword, no literal -- neither reached
/// into nor along a path, right after a `.` or a `:`, nor called or a path's
/// segment, right before a `(`, a `!` or a `:`, nor an argument's own name,
/// right before a `=` that is no `==` or `=>`.
fn bare(rest: &[TokenTree]) -> BTreeSet<String> {
    let mut all = Vec::new();
    pieces(rest, &mut all);
    let mut names = BTreeSet::new();
    for (at, piece) in all.iter().enumerate() {
        let Kind::Word(word) = &piece.kind else {
            continue;
        };
        let Ok(name) = syn::parse_str::<syn::Ident>(word) else {
            continue;
        };
        let mark = |at: Option<usize>| match at.and_then(|at| all.get(at)) {
            Some(Piece {
                kind: Kind::Mark(mark),
                ..
            }) => Some(*mark),
            _ => None,
        };
        let reached = matches!(mark(at.checked_sub(1)), Some('.' | ':'));
        let called = matches!(mark(Some(at + 1)), Some('(' | '!' | ':'));
        let argument =
            mark(Some(at + 1)) == Some('=') && !matches!(mark(Some(at + 2)), Some('=' | '>'));
        if !reached && !called && !argument {
            names.insert(unraw(&name));
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{CAUSES, placeholders, printed};
    use crate::Tree;

    /// What the rule finds in `files`, each finding as it is said.
    fn found(files: &[(&str, &str)]) -> Vec<String> {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        (CAUSES.check)(&tree)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// What the message `attribute`, the tokens in an `#[error(...)]`,
    /// prints.
    fn prints(attribute: &str) -> Vec<String> {
        let tokens: proc_macro2::TokenStream = attribute.parse().expect("tokens");
        let tokens: Vec<proc_macro2::TokenTree> = tokens.into_iter().collect();
        printed(&tokens).into_iter().collect()
    }

    /// Verifies: REQ-CI-42. Technique: partition (each breaker: a struct,
    /// three variants, a fuzz target). Oracle: specification --
    /// `check_error_causes`' failure and action, one message, at the
    /// attribute's place.
    #[test]
    fn each_message_that_prints_its_source_is_said_at_its_attribute() {
        let said = |case: usize| -> Vec<String> {
            (CAUSES.check)(&CAUSES.breakers[case].tree())
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            said(0),
            [
                "crates/atomos-image/src/disk.rs:2:1: Unreadable prints {source} in its message \
                 and returns it as source() as well, where an error says its cause once: take \
                 the field out of #[error(...)] and keep it as source() where the cause is an \
                 error a caller may inspect; print it and return no source where it is a text \
                 only read (C-ERROR-6, \u{a7}6 causes)"
            ]
        );
        let heads: Vec<String> = said(1)
            .iter()
            .map(|finding| {
                finding
                    .split(" in its message")
                    .next()
                    .unwrap_or_default()
                    .to_owned()
            })
            .collect();
        assert_eq!(
            heads,
            [
                "crates/atomos-dyndns/src/update.rs:4:5: Unreachable prints {0}",
                "crates/atomos-dyndns/src/update.rs:6:5: Refused prints {cause}",
                "crates/atomos-dyndns/src/update.rs:8:5: Closed prints {0}",
            ]
        );
        assert!(said(2)[0].starts_with("fuzz/targets/read_x.rs:2:1: Broken prints {0}"));
        assert!(said(3)[0].contains("is no Rust the rule can read"));
        assert!(said(4)[0].starts_with("crates/atomos-image/src/disk.rs:0:0: "));
    }

    /// Verifies: REQ-CI-42. Technique: partition (each form a message
    /// prints a field in, and its near forms). Oracle: specification -- the
    /// Python's `printed`: placeholders less the named arguments, and the
    /// arguments `.name` not reached through a value; and the names bare
    /// the macro binds, not reached, called or named.
    #[test]
    fn a_message_prints_its_placeholders_its_dotted_and_its_bare_arguments() {
        for (attribute, said) in [
            ("\"{a} {b:?} {c:>8} {0}\"", &["0", "a", "b", "c"][..]),
            ("\"{{a}} {{{b}}} {:?} {} {a.b}\"", &["b"]),
            ("\"{a:{b}\"", &["a"]),
            ("\"{a:\"", &[]),
            ("\"{\"", &[]),
            ("\"{a}\", a = 1", &[]),
            ("\"{a}\", a == 1, b => 2", &["a", "b"]),
            (
                "r#\"{a}\"#, .b, .0, (.c), [.d], {.e}",
                &["0", "a", "b", "c", "d", "e"],
            ),
            (
                "\"\", x.a, f().b, v[0].c, ..d, \"s\".e, .0.1",
                &["0", "v", "x"],
            ),
            ("\"\", x .a, . b", &["a", "x"]),
            ("\"\", r#type, self, g!(h), i::j, k: l", &["h", "type"]),
            ("\"\", .\"s\"", &[]),
            ("transparent", &[]),
            ("fmt = said", &[]),
            ("b\"{a}\"", &[]),
            ("1", &[]),
            ("", &[]),
        ] {
            assert_eq!(prints(attribute), said, "{attribute}");
        }
    }

    /// Verifies: REQ-CI-42. Technique: boundary (a group without
    /// delimiters, as a macro's expansion leaves one). Oracle:
    /// specification -- an invisible group adds no character to the text
    /// the Python read: its tokens are read as if it were not there.
    #[test]
    fn an_invisible_group_s_tokens_are_read_as_its_neighbours() {
        let tokens: proc_macro2::TokenStream = "\"\", .a".parse().expect("tokens");
        let mut tokens: Vec<proc_macro2::TokenTree> = tokens.into_iter().collect();
        let inner: proc_macro2::TokenStream = tokens.split_off(2).into_iter().collect();
        tokens.push(proc_macro2::TokenTree::Group(proc_macro2::Group::new(
            proc_macro2::Delimiter::None,
            inner,
        )));
        assert_eq!(printed(&tokens).into_iter().collect::<Vec<_>>(), ["a"]);
    }

    /// Verifies: REQ-CI-42. Technique: boundary (a placeholder at the
    /// text's ends, and one in the spec of another). Oracle: specification
    /// -- the Python's expression, read from left to right.
    #[test]
    fn placeholders_are_read_from_left_to_right_none_within_another() {
        let names = |text: &str| placeholders(text).into_iter().collect::<Vec<_>>();
        assert_eq!(names("{a}"), ["a"]);
        assert_eq!(names("{a:{b} {c}"), ["a", "c"]);
        assert_eq!(
            names("{a:{b}} {c}"),
            ["a"],
            "the spec runs to the first brace that stays"
        );
        assert_eq!(names("}{a}{"), ["a"]);
        assert_eq!(names(""), [] as [String; 0]);
    }

    /// Verifies: REQ-CI-42. Technique: partition (a field returned by each
    /// mark, and none: a field named `source` without one). Oracle:
    /// specification -- `atomos_error::error!`'s `source()`: `#[source]`
    /// or `#[from]`.
    #[test]
    fn a_field_is_returned_by_its_mark_alone() {
        let text = "#[error(\"{a} {b} {c} {d} {source} {r}\")]\nstruct S { #[source] a: X, \
                    #[from] b: X, #[serde(default)] c: X, d: X, source: X, #[source] r#r: X }\n\
                    #[error(\"{0} {1}\")]\nstruct T(#[from] X, X);\n";
        let found = found(&[("crates/a/src/lib.rs", text)]);
        let heads: Vec<&str> = found
            .iter()
            .map(|finding| finding.split(" in its message").next().unwrap_or_default())
            .collect();
        assert_eq!(
            heads,
            [
                "crates/a/src/lib.rs:1:1: S prints {a}, {b}, {r}",
                "crates/a/src/lib.rs:3:1: T prints {0}"
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-42. Technique: metamorphic (a file that is no
        /// Rust added). Oracle: invariant -- a file the rule does not read
        /// changes no finding, and any text read never panics the rule.
        #[test]
        fn a_file_that_is_no_rust_added_changes_no_finding(text in ".{0,200}") {
            let rust = ("crates/a/src/lib.rs", "#[error(\"{0}\")]\nstruct S(#[from] X);\n");
            let before = found(&[rust]);
            let after = found(&[rust, ("crates/a/src/notes.txt", text.as_str())]);
            prop_assert_eq!(before, after);
            let _ = found(&[("crates/a/src/lib.rs", text.as_str())]);
            if let Ok(tokens) = text.parse::<proc_macro2::TokenStream>() {
                let tokens: Vec<proc_macro2::TokenTree> = tokens.into_iter().collect();
                let _ = printed(&tokens);
            }
        }
    }
}
