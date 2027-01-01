// SPDX-License-Identifier: Apache-2.0

//! §12d, a program's last words: a program tells systemd it stops
//! (`sd_notify(3)`'s `STOPPING=1`) through `atomos-journal` alone, by
//! `notify::last_words`, which says its last lines after (decision 0256
//! §1, "The last entries of a program that ends").
//!
//! journald learns a datagram's unit from its sender's `/proc` as it takes
//! the datagram: a program that says its last line by the native protocol
//! and ends at once leaves it under no unit, by chance. The process's
//! journal says its entries without fields of their own by its stream once
//! the process told it stops, and the stream keeps its unit. A program that told the stop by
//! hand and said its line before -- or forgot the stop and said its line
//! by the socket -- is what `last_words` makes impossible to write: it
//! tells the stop first, then runs the saying.
//!
//! [`RULE`]: in every Rust file of a crate's code -- its `src/` and its
//! build script, test code aside: a test function, an item under a `cfg`
//! that holds only in a test build -- but atomos-journal's, which keeps
//! the one telling, and this rule's own, a string literal one of whose
//! lines is `STOPPING=1`:
//! in code, and among a macro's tokens. A test asserts what its program
//! told, and is passed. Attributes are not read: a doc comment that names
//! the word. A file the rule cannot read is a finding (fail closed). What
//! it cannot see, said, which review holds: the word made at run time --
//! `concat!`, a format of pieces, bytes read from a file.

use proc_macro2::{TokenStream, TokenTree};
use syn::visit::{self, Visit};

use crate::syntax::{self, is_production};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The id of the rule (decision 0279).
const ID: &str = "C-JOURNAL-2";

/// The crates: every program's code lies in one.
const PLACES: &[&str] = &["crates/"];

/// The places that hold the word by right: the crate that keeps the one
/// telling of the stop, and this rule, which names what it looks for.
const OWN: &[&str] = &[
    "crates/atomos-journal/",
    "crates/atomos-conformance/src/journal_stops.rs",
];

/// The line that tells systemd a service stops.
const STOPPING: &str = "STOPPING=1";

/// What a finding says.
const FOUND: &str = "systemd told it stops by hand: a last line said before the telling, or \
                     without it, goes by journald's socket and may lose its unit as the program \
                     ends; tell it by atomos_journal::notify::last_words, which says the last \
                     lines after";

/// Whether `value` holds the line [`STOPPING`].
fn tells_the_stop(value: &str) -> bool {
    value.lines().any(|line| line == STOPPING)
}

/// The places of the literals that tell the stop in a file's code.
struct Reader {
    places: Vec<(usize, usize)>,
}

impl Reader {
    /// The literals of `tokens`, a macro's, at any depth.
    fn tokens(&mut self, tokens: TokenStream) {
        for token in tokens {
            match &token {
                TokenTree::Group(group) => self.tokens(group.stream()),
                TokenTree::Literal(literal) => {
                    if syntax::string_value_of(&token).is_some_and(|value| tells_the_stop(&value)) {
                        self.places.push(syntax::place(literal.span()));
                    }
                }
                TokenTree::Ident(_) | TokenTree::Punct(_) => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for Reader {
    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {
        // A doc comment, an expectation's reason: no telling.
    }

    fn visit_item(&mut self, item: &'ast syn::Item) {
        let attributes = match item {
            syn::Item::Fn(function) => &function.attrs,
            syn::Item::Mod(module) => &module.attrs,
            syn::Item::Impl(block) => &block.attrs,
            syn::Item::Const(constant) => &constant.attrs,
            syn::Item::Static(value) => &value.attrs,
            _ => return visit::visit_item(self, item),
        };
        if !syntax::is_test(attributes) {
            visit::visit_item(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if !syntax::is_test(&function.attrs) {
            visit::visit_impl_item_fn(self, function);
        }
    }

    fn visit_lit_str(&mut self, literal: &'ast syn::LitStr) {
        if tells_the_stop(&literal.value()) {
            self.places.push(syntax::place(literal.span()));
        }
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        self.tokens(invoked.tokens.clone());
    }
}

/// Every telling of the stop by hand in the crates' code.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        if !is_production(path) || OWN.iter().any(|own| path.starts_with(own)) {
            continue;
        }
        // Every telling the rule finds holds the word: a file without it
        // has none.
        if !syntax::holds(bytes, STOPPING.as_bytes()) {
            continue;
        }
        let file = match syntax::read(path, bytes, ID) {
            Ok(file) => file,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let mut reader = Reader { places: Vec::new() };
        reader.visit_file(&file);
        findings.extend(reader.places.into_iter().map(|(line, column)| Finding {
            path: path.to_owned(),
            line,
            column,
            rule: ID,
            message: FOUND.to_owned(),
        }));
    }
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a program tells systemd it stops by atomos-journal's last_words alone, which says \
            its last lines after, by the stream that keeps their unit",
    verifies: &[],
    // A construction (decision 0279): last_words tells the stop before the
    // saying, and this holds every telling to it.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "the stop told by hand before a last line, and in a state of two lines",
            files: &[(
                "crates/atomos-alpha/src/main.rs",
                "fn main() {\n    \
                 supervisor.tell(\"STOPPING=1\");\n    \
                 say(journal, Priority::Error, \"ended\");\n    \
                 notify(socket, \"STATUS=closing\\nSTOPPING=1\");\n}",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/main.rs",
                    line: 2,
                    says: "systemd told it stops by hand: a last line said before the telling",
                },
                Expected {
                    path: "crates/atomos-alpha/src/main.rs",
                    line: 4,
                    says: "systemd told it stops by hand: a last line said before the telling",
                },
            ]),
        },
        Breaker {
            name: "the stop among a macro's tokens, in a build script and in a module of a \
                   test's name that is the crate's code",
            files: &[
                (
                    "crates/atomos-alpha/build.rs",
                    "fn main() { told!(systemd, (\"STOPPING=1\")); }",
                ),
                (
                    "crates/atomos-alpha/src/tests/end.rs",
                    "pub fn end(s: &mut S) { s.tell(r\"STOPPING=1\"); }",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/build.rs",
                    line: 1,
                    says: "systemd told it stops by hand: a last line said before the telling",
                },
                Expected {
                    path: "crates/atomos-alpha/src/tests/end.rs",
                    line: 1,
                    says: "systemd told it stops by hand: a last line said before the telling",
                },
            ]),
        },
        Breaker {
            name: "a file of the crate's code that does not parse",
            files: &[(
                "crates/atomos-alpha/src/broken.rs",
                "fn f( { \"STOPPING=1\" }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/broken.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "last_words, a test's assertion of what was told, a doc comment, other words, \
               and the journal's own telling",
        files: &[
            (
                "crates/atomos-alpha/src/main.rs",
                "use atomos_journal::notify::last_words;\n\
                 #[cfg(test)]\nconst TOLD: &str = \"STOPPING=1\";\n\
                 #[cfg(test)]\nstatic SAID: &str = \"STOPPING=1\";\n\
                 /// Tells `STOPPING=1` by last_words.\n\
                 fn main() {\n    \
                 last_words(&mut systemd, || say(journal, Priority::Error, \"ended\"));\n    \
                 supervisor.tell(\"READY=1\\nSTATUS=STOPPING=1\");\n    \
                 supervisor.tell(\"STOPPING=0\");\n}\n\
                 #[cfg(test)]\nmod tests {\n    \
                 #[test]\n    fn t() { assert_eq!(told, [\"STOPPING=1\"]); }\n}\n\
                 impl S {\n    #[test]\n    fn u() { assert_eq!(told, \"STOPPING=1\"); }\n}",
            ),
            (
                "crates/atomos-alpha/tests/program.rs",
                "fn f() { assert_eq!(told, b\"STOPPING=1\"); assert_eq!(said, \"STOPPING=1\"); }",
            ),
            (
                "crates/atomos-journal/src/notify.rs",
                "pub fn last_words() { supervisor.tell(\"STOPPING=1\"); }",
            ),
            (
                "crates/atomos-alpha/src/notes.md",
                "supervisor.tell(\"STOPPING=1\")",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::RULE;

    /// Verifies: decision 0256 §1 (a program's last words keep its unit).
    /// Technique: partition of where the word stands -- code, a state of
    /// two lines, a macro's tokens, a build script, a module named for
    /// tests that is the crate's code, a file that does not parse. Oracle:
    /// each telling found at its literal's place, with the rule's words.
    #[test]
    fn each_stop_told_by_hand_is_found_at_its_literal() {
        let found = |index: usize| {
            (RULE.check)(&RULE.breakers.all()[index].tree())
                .iter()
                .map(|finding| (finding.path.clone(), finding.line, finding.column))
                .collect::<Vec<_>>()
        };
        let main = "crates/atomos-alpha/src/main.rs".to_owned();
        assert_eq!(found(0), [(main.clone(), 2, 21), (main, 4, 20)]);
        assert_eq!(
            found(1),
            [
                ("crates/atomos-alpha/build.rs".to_owned(), 1, 29),
                ("crates/atomos-alpha/src/tests/end.rs".to_owned(), 1, 32),
            ]
        );
        assert_eq!(
            found(2),
            [("crates/atomos-alpha/src/broken.rs".to_owned(), 0, 0)]
        );
        let said = (RULE.check)(&RULE.breakers.all()[0].tree())[0].to_string();
        assert!(
            said.ends_with(
                "systemd told it stops by hand: a last line said before the telling, or \
                 without it, goes by journald's socket and may lose its unit as the program \
                 ends; tell it by atomos_journal::notify::last_words, which says the last \
                 lines after (C-JOURNAL-2)"
            ),
            "{said}"
        );
    }
}
