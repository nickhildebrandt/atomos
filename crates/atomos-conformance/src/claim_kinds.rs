// SPDX-License-Identifier: Apache-2.0

//! §5d rule 28 claims: a claim's kind is told by its type, never by its
//! word.
//!
//! The claims file has one definition for both sides of the workspace,
//! `atomos_test_world::claim` (archreview-r20 R20-13): the build writes a
//! `Check` and every reader -- the test daemon inside an image, the prober,
//! `atomos test` -- reads one by `claim::read`, which refuses a line it
//! cannot read at its field. A reader of its own -- a line split at its
//! tabs and its fourth field compared with a kind's word -- reads what the
//! format's one reader would refuse, and a kind it was not written for
//! passes it unseen: the string claim, which the test daemon read until
//! the typed claim replaced it (block claimtyped3), answered an unknown
//! kind only inside a booted image. Deciding by a kind is a `match` on
//! `Check`, which the compiler holds to every kind.
//!
//! [`RULE`]: in the code of every crate outside its tests -- a Rust file
//! under a crate's `src/` that is no test code (a test module's file, one
//! declared under `#[cfg(test)]`, aside: [`TestCode`]), its test modules
//! and test functions aside -- but the claims' own module
//! (`crates/atomos-test-world/src/claim/`), a string literal that is the
//! word of a kind of claim, compared: an operand of `==` or `!=`, of `eq`
//! or `ne`, what `contains` is asked and an element of an array or a
//! `vec!` whose `contains` is asked, a byte string as well, or a literal
//! pattern -- a `match` arm's, an `if let`'s, a `matches!`'s, by any path
//! -- and as well inside a macro's arguments that read as expressions (an
//! `assert_eq!`'s, a `format!`'s), where one of `assert_eq!`'s or
//! `assert_ne!`'s two compared operands is the word. The
//! words are the kinds of the table in `docs/boot/testd.md`, which the
//! claims' writer is held to by its own test, each of them with a hyphen in
//! it: a word of one part -- `http`, `kept`, `steps` -- is one of many
//! other things as well, and its constant is `atomos-test-world`'s own. A
//! page whose table the rule cannot find, a file it cannot read, and a tree
//! that holds the claims' module but not the page, are findings (fail
//! closed); a tree with neither -- a fixture's -- names no word. Attributes
//! are not read: a doc comment, an expectation's reason. What it cannot
//! see, said: a word of one part, a word built at run time or held in a
//! constant or a variable before it is compared, and a comparison inside a
//! macro whose arguments are no expressions; review holds them.

use std::collections::BTreeSet;

use syn::parse::Parser as _;
use syn::visit::{self, Visit};

use crate::syntax;
use crate::test_code::TestCode;
use crate::{Case, Class, Finding, Reach, Rule, Set, Tree};

/// The id of the rule (decision 0279).
const ID: &str = "C-CLAIMS-1";

/// The paragraph that states it.
const PARAGRAPH: &str = "\u{a7}5d rule 28 claims";

/// The specification whose table of kinds names the words.
const SPECIFICATION: &str = "docs/boot/testd.md";

/// The crates, and the specification.
const PLACES: &[&str] = &["crates/", SPECIFICATION];

/// The claims' own module, where the words are written and read.
const FORMAT: &str = "crates/atomos-test-world/src/claim/";

/// The head of the table of kinds.
const TABLE: &str = "| Kind | Fields |";

/// What a finding says, after the word.
const FOUND: &str = "is a claim's kind compared as a word: read the claims by \
                     atomos_test_world::claim::read and decide by a match on its Check";

/// Every word of a kind of the table in `text` that has a hyphen in it:
/// the first cell of each row, its words apart by commas, each in
/// backticks. None where the table is not there.
fn kinds(text: &str) -> Option<BTreeSet<String>> {
    let mut rows = text
        .lines()
        .skip_while(|line| *line != TABLE)
        .skip(2)
        .take_while(|line| line.starts_with('|'))
        .peekable();
    rows.peek()?;
    Some(
        rows.filter_map(|row| row.split('|').nth(1))
            .flat_map(|cell| cell.split(','))
            .map(|word| word.trim().trim_matches('`'))
            .filter(|word| word.contains('-'))
            .map(str::to_owned)
            .collect(),
    )
}

/// The compared words of a file, by their places.
struct Reader<'k> {
    /// The words.
    kinds: &'k BTreeSet<String>,
    /// What it found: each word and where.
    found: Vec<(String, (usize, usize))>,
}

impl Reader<'_> {
    /// `literal`, where it is a kind's word, as a string or as bytes:
    /// found.
    fn literal(&mut self, literal: &syn::Lit) {
        let (word, span) = match literal {
            syn::Lit::Str(text) => (text.value(), text.span()),
            syn::Lit::ByteStr(bytes) => match String::from_utf8(bytes.value()) {
                Ok(word) => (word, bytes.span()),
                Err(_) => return,
            },
            _ => return,
        };
        if self.kinds.contains(&word) {
            self.found.push((word, syntax::place(span)));
        }
    }

    /// The elements of a list whose `contains` is asked -- an array, a
    /// `vec!`, either behind references or parentheses -- each compared
    /// with what is asked.
    fn listed(&mut self, list: &syn::Expr) {
        match list {
            syn::Expr::Reference(reference) => self.listed(&reference.expr),
            syn::Expr::Paren(inner) => self.listed(&inner.expr),
            syn::Expr::Array(array) => {
                let mut literals = Literals(self);
                for element in &array.elems {
                    literals.visit_expr(element);
                }
            }
            syn::Expr::Macro(invoked) if named(&invoked.mac.path) == "vec" => {
                let parser =
                    syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
                if let Ok(elements) = parser.parse2(invoked.mac.tokens.clone()) {
                    let mut literals = Literals(self);
                    for element in &elements {
                        literals.visit_expr(element);
                    }
                }
            }
            _ => {}
        }
    }
}

/// The string literals of an expression, at any depth.
struct Literals<'r, 'k>(&'r mut Reader<'k>);

/// The macros whose first two arguments are compared with each other.
const COMPARING: &[&str] = &[
    "assert_eq",
    "assert_ne",
    "debug_assert_eq",
    "debug_assert_ne",
];

/// The last segment of `path`: a macro's or a method's name, by any path.
fn named(path: &syn::Path) -> String {
    path.segments
        .last()
        .map_or_else(String::new, |segment| segment.ident.to_string())
}

impl<'ast> Visit<'ast> for Literals<'_, '_> {
    fn visit_lit(&mut self, literal: &'ast syn::Lit) {
        self.0.literal(literal);
    }
}

impl<'ast> Visit<'ast> for Reader<'_> {
    fn visit_attribute(&mut self, _attribute: &'ast syn::Attribute) {}

    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if !syntax::is_test(&module.attrs) {
            visit::visit_item_mod(self, module);
        }
    }

    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        if !syntax::is_test(&function.attrs) {
            visit::visit_item_fn(self, function);
        }
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if !syntax::is_test(&function.attrs) {
            visit::visit_impl_item_fn(self, function);
        }
    }

    fn visit_expr_binary(&mut self, binary: &'ast syn::ExprBinary) {
        if matches!(binary.op, syn::BinOp::Eq(_) | syn::BinOp::Ne(_)) {
            let mut literals = Literals(self);
            literals.visit_expr(&binary.left);
            literals.visit_expr(&binary.right);
        }
        visit::visit_expr_binary(self, binary);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let method = call.method.to_string();
        if method == "eq" || method == "ne" {
            let mut literals = Literals(self);
            literals.visit_expr(&call.receiver);
            for argument in &call.args {
                literals.visit_expr(argument);
            }
        } else if method == "contains" {
            // What is asked, compared with each element or each part of
            // what it is asked of, and a list's elements.
            self.listed(&call.receiver);
            let mut literals = Literals(self);
            for argument in &call.args {
                literals.visit_expr(argument);
            }
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_pat(&mut self, pattern: &'ast syn::Pat) {
        if let syn::Pat::Lit(literal) = pattern {
            self.literal(&literal.lit);
        }
        visit::visit_pat(self, pattern);
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        let name = named(&invoked.path);
        // `matches!`'s pattern after its expression, and its guard.
        if name == "matches" {
            let parser = |input: syn::parse::ParseStream<'_>| {
                let expression: syn::Expr = input.parse()?;
                let _: syn::Token![,] = input.parse()?;
                let pattern = syn::Pat::parse_multi_with_leading_vert(input)?;
                let guard = if input.peek(syn::Token![if]) {
                    let _: syn::Token![if] = input.parse()?;
                    Some(input.parse::<syn::Expr>()?)
                } else {
                    None
                };
                let _: Option<syn::Token![,]> = input.parse()?;
                Ok((expression, pattern, guard))
            };
            if let Ok((expression, pattern, guard)) = parser.parse2(invoked.tokens.clone()) {
                self.visit_expr(&expression);
                self.visit_pat(&pattern);
                if let Some(guard) = guard {
                    self.visit_expr(&guard);
                }
            }
            return;
        }
        // Any other macro's arguments, where they read as expressions: the
        // comparisons inside them, and `assert_eq!`'s operands.
        let parser = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
        if let Ok(arguments) = parser.parse2(invoked.tokens.clone()) {
            if COMPARING.contains(&name.as_str()) {
                let mut literals = Literals(self);
                for operand in arguments.iter().take(2) {
                    literals.visit_expr(operand);
                }
            }
            for argument in &arguments {
                self.visit_expr(argument);
            }
        }
    }
}

/// Every kind's word compared in the code of the crates.
fn check(tree: &Tree) -> Vec<Finding> {
    // A tree without the page and without the claims' module -- a
    // fixture's -- names no kind to hold its code to; one with the module
    // has lost its page, or holds it under another name.
    let Some(page) = tree.file(SPECIFICATION) else {
        if tree.under(&[FORMAT]).next().is_none() {
            return Vec::new();
        }
        return vec![Finding {
            path: SPECIFICATION.to_owned(),
            line: 0,
            column: 0,
            rule: ID,
            message: format!("is not there, while the claims' module under {FORMAT} is"),
        }];
    };
    let table = std::str::from_utf8(page).ok().and_then(kinds);
    let Some(kinds) = table else {
        return vec![Finding {
            path: SPECIFICATION.to_owned(),
            line: 0,
            column: 0,
            rule: ID,
            message: format!("holds no table of the kinds of claim under {TABLE:?}"),
        }];
    };
    let code = TestCode::of(tree);
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(&["crates/"]) {
        if !code.is_product(path) || path.starts_with(FORMAT) {
            continue;
        }
        // A word compared is a word the file holds.
        if !kinds
            .iter()
            .any(|word| syntax::holds(bytes, word.as_bytes()))
        {
            continue;
        }
        let file = match syntax::read(path, bytes, ID) {
            Ok(file) => file,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let mut reader = Reader {
            kinds: &kinds,
            found: Vec::new(),
        };
        reader.visit_file(&file);
        // A word compared inside a comparison is found by both: once.
        reader.found.sort_by_key(|(_, place)| *place);
        reader.found.dedup();
        findings.extend(
            reader
                .found
                .into_iter()
                .map(|(word, (line, column))| Finding {
                    path: path.to_owned(),
                    line,
                    column,
                    rule: ID,
                    message: format!("{word:?} {FOUND}"),
                }),
        );
    }
    findings
}

/// The table of kinds every case reads its words from.
const SPECIFIED: (&str, &str) = (
    SPECIFICATION,
    "# testd\n\n| Kind | Fields |\n| --- | --- |\n| `file-equals` | path, contents |\n\
     | `names-reloaded` | network, name, asking |\n\
     | `command-succeeds`, `command-reports` | the argument vector |\n| `http` | a page |\n\n\
     After the table.\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: PARAGRAPH,
    holds: "a claim's kind is told by its type: the claims are read by their one reader, and \
            code decides by a kind by a match on its Check, never by comparing its word",
    // A construction (decision 0279): the typed claim and its one reader
    // are the way, and this holds the code to them.
    class: Class::Construction,
    set: Set::Lint,
    // The words are the specification's: a finding rests on another file.
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: &[
        Case {
            name: "a claims line's fourth field compared with a kind's word",
            files: &[
                SPECIFIED,
                (
                    "crates/atomos-alpha/src/reloading.rs",
                    "fn reloaded(line: &str) -> bool {\n    \
                     let fields: Vec<&str> = line.split('\\t').collect();\n    \
                     fields.get(3) == Some(&\"names-reloaded\")\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a kind's word as a match arm's, a matches!'s and an if let's pattern, and \
                   compared unequal, in a method",
            files: &[
                SPECIFIED,
                (
                    "crates/atomos-alpha/src/answer.rs",
                    "impl Claim {\n    fn f(&self, kind: &str) -> u8 {\n        \
                     if kind != \"file-equals\" { return 0; }\n        \
                     if let Some(\"command-reports\") = self.word() { return 3; }\n        \
                     match kind {\n            \"command-succeeds\" => 1,\n            \
                     _ => u8::from(matches!(kind, \"command-reports\" | \"x\")),\n        \
                     }\n    }\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a kind's word asked by eq, by an array's, a vec!'s and a slice's contains, \
                   asked of contains, by std::matches!, by matches! with a guard, compared inside \
                   assert_eq!, debug_assert! and format!, compared inside a comparison, and as \
                   bytes",
            files: &[
                SPECIFIED,
                (
                    "crates/atomos-alpha/src/kinds.rs",
                    "fn f(kind: &str, fields: &[&str]) -> bool {\n    \
                     assert_eq!(kind, \"command-reports\");\n    \
                     debug_assert!(kind != \"file-equals\");\n    \
                     let _ = format!(\"{}\", kind == \"names-reloaded\");\n    \
                     [\"file-equals\", \"x\"].contains(&fields[3])\n        \
                     || kind.eq(\"command-succeeds\")\n        \
                     || std::matches!(kind, \"names-reloaded\")\n        \
                     || matches!(kind, \"file-equals\" if fields.is_empty())\n    \
                     || (kind == \"command-succeeds\") != fields.is_empty()\n    \
                     || fields.contains(&\"names-reloaded\")\n    \
                     || vec![\"file-equals\"].contains(&kind)\n    \
                     || (&[\"command-reports\"]).contains(&kind)\n    \
                     || kind.as_bytes() == b\"file-equals\"\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a specification without its table of kinds",
            files: &[
                (SPECIFICATION, "# testd\n\nNo table.\n"),
                ("crates/atomos-alpha/src/lib.rs", "fn f() {}\n"),
            ],
            links: &[],
        },
        Case {
            name: "the claims' module without the specification's page",
            files: &[(
                "crates/atomos-test-world/src/claim/format.rs",
                "fn f() {}\n",
            )],
            links: &[],
        },
        Case {
            name: "a file of a crate's code that does not parse",
            files: &[
                SPECIFIED,
                (
                    "crates/atomos-alpha/src/broken.rs",
                    "fn f( { \"names-reloaded\" == kind }",
                ),
            ],
            links: &[],
        },
    ],
    passers: &[
        Case {
            name: "a tree without the specification's page: no word to hold its code to",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f(kind: &str) -> bool { kind == \"file-equals\" }\n",
            )],
            links: &[],
        },
        Case {
            name: "the claims' own module, a test module, in its file or in its own, a test \
               function, a test target, a word of one part, a word of no kind, a kind's word \
               handed on, listed or in a doc comment, a matches! of no pattern, bytes that are no \
               text, a vec! of no list, a test method, a file of no word, and a match on the \
               typed claim",
            files: &[
                SPECIFIED,
                (
                    "crates/atomos-test-world/src/claim/format.rs",
                    "fn read(word: &str) -> u8 {\n    match word {\n        \
                 \"names-reloaded\" => 1,\n        _ => u8::from(word == \"file-equals\"),\n    \
                 }\n}\n",
                ),
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "/// Reads `names-reloaded` as \"command-succeeds\" is read.\n\
                 #[doc = \"file-equals\"]\n\
                 fn f(check: &Check, scheme: &str, word: &str) -> u8 {\n    \
                 told(\"names-reloaded\");\n    \
                 if scheme == \"http\" || word == \"name-reloaded\" { return 2; }\n    \
                 match check {\n        Check::NamesReloaded { .. } => 1,\n        \
                 _ => 0,\n    }\n}\n\
                 #[cfg(test)]\nmod tests {\n    \
                 fn g(kind: &str) -> bool { kind == \"file-equals\" }\n}\n\
                 #[test]\nfn h() { assert!(\"command-succeeds\" != \"file-equals\"); }\n\
                 #[cfg(test)]\nmod outside;\n\
                 fn listed() -> Vec<&'static str> { vec![\"file-equals\", \"names-reloaded\"] }\n\
                 fn unread(kind: &str) -> bool { matches!(kind) }\n\
                 fn bytes(kind: &[u8]) -> bool { kind == b\"\\xff\" }\n\
                 mod inner {\n    \
                 fn g(kind: &str) -> bool { vec![0; 2].contains(&kind.len()) }\n}\n\
                 impl Check {\n    #[test]\n    \
                 fn t() { assert!(\"file-equals\" != \"names-reloaded\"); }\n}\n",
                ),
                (
                    "crates/atomos-alpha/src/plain.rs",
                    "fn f(kind: &str) -> bool { kind == \"plain\" }\n",
                ),
                (
                    "crates/atomos-alpha/src/outside.rs",
                    "fn g(kind: &str) -> bool { kind == \"file-equals\" }\n",
                ),
                (
                    "crates/atomos-alpha/tests/claims.rs",
                    "fn f(kind: &str) -> bool { kind == \"command-succeeds\" }\n",
                ),
            ],
            links: &[],
        },
    ],
};

#[cfg(test)]
mod tests {
    use super::RULE;

    #[test]
    fn what_it_finds_says_the_word_where_and_why() {
        let found = (RULE.check)(&RULE.breakers[0].tree());
        assert_eq!(
            found.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "crates/atomos-alpha/src/reloading.rs:3:28: \"names-reloaded\" is a claim's kind \
                 compared as a word: read the claims by atomos_test_world::claim::read and \
                 decide by a match on its Check (C-CLAIMS-1, \u{a7}5d rule 28 claims)"
            ]
        );
    }

    #[test]
    fn each_compared_word_of_a_breaker_is_found_at_its_place() {
        let at = |index: usize| {
            (RULE.check)(&RULE.breakers[index].tree())
                .iter()
                .map(|finding| (finding.path.clone(), finding.line, finding.column))
                .collect::<Vec<_>>()
        };
        let answer = "crates/atomos-alpha/src/answer.rs".to_owned();
        assert_eq!(
            at(1),
            [
                (answer.clone(), 3, 20),
                (answer.clone(), 4, 21),
                (answer.clone(), 6, 13),
                (answer, 7, 42),
            ]
        );
        let kinds = "crates/atomos-alpha/src/kinds.rs".to_owned();
        assert_eq!(
            at(2),
            [
                (kinds.clone(), 2, 22),
                (kinds.clone(), 3, 27),
                (kinds.clone(), 4, 35),
                (kinds.clone(), 5, 6),
                (kinds.clone(), 6, 20),
                (kinds.clone(), 7, 32),
                (kinds.clone(), 8, 27),
                (kinds.clone(), 9, 17),
                (kinds.clone(), 10, 25),
                (kinds.clone(), 11, 13),
                (kinds.clone(), 12, 11),
                (kinds, 13, 27),
            ]
        );
        // A table it cannot find, a page lost beside the claims' module,
        // and a file it cannot read, as a whole.
        assert_eq!(at(3), [("docs/boot/testd.md".to_owned(), 0, 0)]);
        assert_eq!(at(4), [("docs/boot/testd.md".to_owned(), 0, 0)]);
        assert_eq!(
            at(5),
            [("crates/atomos-alpha/src/broken.rs".to_owned(), 0, 0)]
        );
    }

    #[test]
    fn the_words_are_the_specification_s_kinds_with_a_hyphen() {
        // The oracle: the table of the claims' specification itself, whose
        // kinds the claims' writer is held to.
        let text = include_str!("../../../docs/boot/testd.md");
        let kinds = super::kinds(text).unwrap_or_default();
        assert!(kinds.contains("names-reloaded"), "{kinds:?}");
        assert!(kinds.contains("command-succeeds"), "{kinds:?}");
        assert!(kinds.contains("listeners-declared"), "{kinds:?}");
        assert!(kinds.iter().all(|word| word.contains('-')));
        assert!(!kinds.contains("http"));
    }
}
