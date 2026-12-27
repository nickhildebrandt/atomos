// SPDX-License-Identifier: Apache-2.0

//! §5d rule 44 deadlines, a window test waits through the kit: no deadline
//! on the clock made in a test target the desktop's harness runs. Rule 44
//! refuses a pause (C-TEST-44); this holds the waits that pause nothing but
//! look at the clock between turns of a loop of their own.
//!
//! A gate machine runs its tests at two to four times its processors, and
//! fourteen apps' copies of a wait that looked at the clock between looks
//! ended there while the app was still kept from a processor (2026-12-23).
//! A window test waits for its event by `atomos_desktop_testkit::main_loop`
//! -- the main loop blocked until the dispatch that tells of it -- lets
//! time pass as its subject by `main_loop::ran_for`, waits off the main
//! loop on the kernel's event where there is one -- a pidfd readable, a
//! file moved in -- and bounds any other wait off the main loop -- a fake
//! service's thread -- by `atomos_testkit::own_time::Within`. That is the
//! construction; this rule holds every window test target to it.
//!
//! [`RULE`]: in every Rust file of a test target the desktop's harness
//! runs -- a crate's `tests/<target>.rs` that names
//! `atomos_desktop_testkit::harness`, what lies beneath its
//! `tests/<target>/`, and the crate's `tests/common/`, which such a target
//! takes its shared modules from -- a deadline made on the clock:
//! `Instant::now()`, by that path or a longer one that ends in it, added to
//! (`+`) or given to `checked_add`, in code or in a macro's arguments where
//! they are expressions. A measurement on the clock -- `Instant::now()`
//! kept and its `elapsed()` read -- is no deadline, and the rule passes it.
//! A file the rule cannot read is a finding (fail closed). What it cannot
//! see, said: a deadline made from an `Instant` kept first (`let now =
//! Instant::now(); now + bound`), and a target that reaches the harness by
//! another path than its module's; review holds them.

use syn::parse::Parser as _;
use syn::spanned::Spanned as _;
use syn::visit::{self, Visit};

use crate::syntax::{self, is_rust, within_crate};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The id of the rule (decision 0279).
const ID: &str = "C-WAITS-1";

/// The crates: every window test target lies in one.
const PLACES: &[&str] = &["crates/"];

/// What a finding says.
const FOUND: &str = "a deadline on the clock in a window test, which a loaded machine's run \
                     queue spends before the app has run; wait by \
                     atomos_desktop_testkit::main_loop, or bound a wait off the main loop by \
                     atomos_testkit::own_time::Within";

/// What names a target the desktop's harness runs.
const HARNESS: &[u8] = b"atomos_desktop_testkit::harness";

/// A test target the desktop's harness runs.
pub(crate) struct Harnessed {
    /// Its crate's folder: its package's name.
    pub(crate) krate: String,
    /// The target's name.
    pub(crate) name: String,
    /// Its places, from the repository's root: its root file, its
    /// directory, and its crate's `tests/common/`.
    pub(crate) places: [String; 3],
}

impl Harnessed {
    /// Whether `path` lies in one of its places.
    pub(crate) fn holds(&self, path: &str) -> bool {
        self.places
            .iter()
            .any(|place| path.starts_with(place.as_str()))
    }
}

/// The test targets the desktop's harness runs: each a crate's
/// `tests/<target>.rs` that names `atomos_desktop_testkit::harness`.
pub(crate) fn targets(tree: &Tree) -> Vec<Harnessed> {
    let mut targets = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        let Some((krate, target)) = crate::domains::in_crate(path).and_then(|krate| {
            krate
                .within
                .strip_prefix("tests/")
                .map(|target| (krate, target))
        }) else {
            continue;
        };
        let Some(name) = target.strip_suffix(".rs") else {
            continue;
        };
        if name.contains('/') || !bytes.windows(HARNESS.len()).any(|window| window == HARNESS) {
            continue;
        }
        targets.push(Harnessed {
            krate: krate.folder.to_owned(),
            name: name.to_owned(),
            places: [
                path.to_owned(),
                format!("{}/tests/{name}/", krate.directory),
                format!("{}/tests/common/", krate.directory),
            ],
        });
    }
    targets
}

/// Whether `path` is a Rust source of a test target: no fixture's or
/// golden file's.
pub(crate) fn is_source(path: &str) -> bool {
    let within = within_crate(path);
    is_rust(path) && !within.starts_with("tests/fixtures/") && !within.starts_with("tests/golden/")
}

/// Whether `expression` is a call of `Instant::now`, by any path that ends
/// in it.
fn is_now(expression: &syn::Expr) -> bool {
    let syn::Expr::Call(call) = expression else {
        return false;
    };
    let syn::Expr::Path(function) = &*call.func else {
        return false;
    };
    let names: Vec<String> = function
        .path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect();
    call.args.is_empty() && names.ends_with(&["Instant".to_owned(), "now".to_owned()])
}

/// The deadlines of a file, by their places.
struct Reader {
    places: Vec<(usize, usize)>,
}

impl<'ast> Visit<'ast> for Reader {
    fn visit_expr_binary(&mut self, binary: &'ast syn::ExprBinary) {
        if matches!(binary.op, syn::BinOp::Add(_)) && is_now(&binary.left) {
            self.places.push(syntax::place(binary.left.span()));
        }
        visit::visit_expr_binary(self, binary);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if call.method == "checked_add" && is_now(&call.receiver) {
            self.places.push(syntax::place(call.receiver.span()));
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        // A macro's arguments, where they are expressions: an assertion's.
        let parser = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
        if let Ok(expressions) = parser.parse2(invoked.tokens.clone()) {
            for expression in &expressions {
                self.visit_expr(expression);
            }
        }
    }
}

/// Every deadline on the clock in the test targets the desktop's harness
/// runs.
fn check(tree: &Tree) -> Vec<Finding> {
    let targets = targets(tree);
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        if !is_source(path) || !targets.iter().any(|target| target.holds(path)) {
            continue;
        }
        // Every deadline the rule finds is named by `Instant`: a file
        // without it has none.
        if !bytes.windows(7).any(|window| window == b"Instant") {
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
    statement: "a window test waits by the kit's main loop, or bounds a wait off it on the test's own \
            time, never by a deadline on the clock",
    verifies: &[],
    // A construction (decision 0279): the kit's waits, the kernel's events
    // and `Within` are the ways, and no window test makes a bound of its
    // own on the clock.
    class: Class::Construction,
    set: Set::Lint,
    // A file is judged by whether its target's root names the harness: a
    // finding rests on another file.
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a deadline on the clock in a wait of a target the harness runs",
            files: &[(
                "crates/atomos-alpha/tests/window.rs",
                "use atomos_desktop_testkit::harness::Harness;\n\
                 fn until(done: impl Fn() -> bool) {\n    \
                 let deadline = Instant::now() + Timeout::Answer.duration();\n    \
                 while !done() {\n        assert!(Instant::now() < deadline);\n    }\n}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/window.rs",
                line: 3,
                says: "a deadline on the clock in a window test",
            }]),
        },
        Breaker {
            name: "deadlines by the whole path, by checked_add and in an assertion, in a part of \
                   the target and in the crate's shared modules",
            files: &[
                (
                    "crates/atomos-alpha/tests/print.rs",
                    "use atomos_desktop_testkit::harness::{Harness, Test};\nmod common;\n",
                ),
                (
                    "crates/atomos-alpha/tests/print/parts.rs",
                    "fn f() {\n    let end = std::time::Instant::now().checked_add(PAUSE);\n    \
                     assert!(std::time::Instant::now() + PAUSE > later());\n}",
                ),
                (
                    "crates/atomos-alpha/tests/common/daemon.rs",
                    "fn f() { let deadline = Instant::now() + BOUND; }",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/tests/common/daemon.rs",
                    line: 1,
                    says: "a deadline on the clock in a window test",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/print/parts.rs",
                    line: 2,
                    says: "a deadline on the clock in a window test",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/print/parts.rs",
                    line: 3,
                    says: "a deadline on the clock in a window test",
                },
            ]),
        },
        Breaker {
            name: "a file of the target that does not parse",
            files: &[
                (
                    "crates/atomos-alpha/tests/window.rs",
                    "use atomos_desktop_testkit::harness::Harness;\n",
                ),
                (
                    "crates/atomos-alpha/tests/window/broken.rs",
                    "fn f( { Instant::now() }",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/window/broken.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the kit's waits, own time's bound, a measurement on the clock and a sum of a call \
               of no path in a target the harness runs, and deadlines where it runs none",
        files: &[
            (
                "crates/atomos-alpha/tests/window.rs",
                "use atomos_desktop_testkit::harness::Harness;\n\
                 fn f(window: &Window) {\n    \
                 main_loop::until(\"shown\", || window.is_visible());\n    \
                 main_loop::ran_for(PAUSE);\n    \
                 let within = Within::new(Timeout::Answer.duration());\n    \
                 while !within.passed() {}\n    \
                 let began = Instant::now();\n    \
                 assert!(began.elapsed() >= PAUSE);\n    \
                 let _ = (chosen_clock())() + PAUSE;\n}",
            ),
            (
                "crates/atomos-alpha/tests/window/plain.rs",
                "fn f() -> u32 { 1 + 2 }",
            ),
            (
                "crates/atomos-alpha/tests/window/notes.md",
                "Instant::now() + BOUND",
            ),
            (
                "crates/atomos-alpha/tests/fixtures/rust/wait.rs",
                "fn f() { let deadline = Instant::now() + BOUND; }",
            ),
            (
                "crates/atomos-alpha/tests/service.rs",
                "fn f() { let deadline = Instant::now() + BOUND; }",
            ),
            (
                "crates/atomos-alpha/tests/service/part.rs",
                "fn f() { let deadline = Instant::now() + BOUND; }",
            ),
            (
                "crates/atomos-alpha/src/window.rs",
                "fn f() { let deadline = Instant::now() + BOUND; }",
            ),
            (
                "crates/atomos-beta/tests/common/mod.rs",
                "fn f() { let deadline = Instant::now() + BOUND; }",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::RULE;

    #[test]
    fn what_it_finds_says_where_and_why() {
        let found = (RULE.check)(&RULE.breakers.all()[0].tree());
        assert_eq!(
            found.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "crates/atomos-alpha/tests/window.rs:3:20: a deadline on the clock in a window \
                 test, which a loaded machine's run queue spends before the app has run; wait by \
                 atomos_desktop_testkit::main_loop, or bound a wait off the main loop by \
                 atomos_testkit::own_time::Within (C-WAITS-1)"
            ]
        );
    }

    #[test]
    fn each_deadline_of_a_breaker_is_found_at_its_place() {
        let at = |index: usize| {
            (RULE.check)(&RULE.breakers.all()[index].tree())
                .iter()
                .map(|finding| (finding.line, finding.column))
                .collect::<Vec<_>>()
        };
        // The shared module first, as the tree orders its paths.
        assert_eq!(at(1), [(1, 25), (2, 15), (3, 13)]);
        // A file it cannot read is found as a whole.
        assert_eq!(at(2), [(0, 0)]);
    }
}
