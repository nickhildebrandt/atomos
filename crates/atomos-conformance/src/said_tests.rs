// SPDX-License-Identifier: Apache-2.0

//! §5d rule 27 said: a window test named for what its app says asserts
//! the journal's entry.
//!
//! The desktop's harness keeps what the app in a test's process says to
//! its journal, and a test waits for an entry by
//! `atomos_desktop_testkit::journal::awaited` (block saidtests, decision
//! 0256's amendment of 2026-12-25). A test whose name promises that
//! something is said, told or warned of and that waits for no entry checks
//! less than its name says: the line taken out of the app, it stays green.
//!
//! [`RULE`]: in every test target the desktop's harness runs -- as §5d rule
//! 44 deadlines reads them ([`window_waits::targets`]) -- a test, made by
//! `Test::new` or `Test::ignored` or by a function of the target that
//! hands its parameters to them (`test(name, body)`), its body a
//! function's path or a closure, whose name has the word `said`, `told` or
//! `warned` (the name's words, cut at every character that is no letter or
//! digit), and whose body neither calls `journal::awaited`,
//! `journal::count` or `journal::recorded`, by a path that ends in them,
//! nor calls a function of the target that does, at any depth -- a
//! function by its name, a method by its own, and a function handed on as
//! a value by its name, as a call. Calls in a macro's arguments count
//! where they are expressions. `ci/said-tests.tsv` lists the tests whose
//! word means no journal entry -- what the window shows, a peer is sent, a
//! check reports -- each by its crate, its target and its name, as a debt
//! its roadmap row ends; a row that names no such test is a finding, so
//! the list only shrinks, and so is the list absent where the harness runs
//! a target. A test whose name is no string literal or whose body is
//! neither, and a file the rule cannot read, are findings (fail closed).
//! What it cannot see, said: a function kept in a variable of another
//! name and called through it, and two functions of one name in a target,
//! either of which counts for both.

use std::collections::{BTreeMap, BTreeSet};

use syn::parse::Parser as _;
use syn::spanned::Spanned as _;
use syn::visit::{self, Visit};

use crate::listed::Listed;
use crate::syntax;
use crate::window_waits::{self, is_source};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The id of the rule (decision 0279).
const ID: &str = "C-TESTCODE-7";

/// The crates: every window test target lies in one.
const PLACES: &[&str] = &["crates/", LIST];

/// The list of the tests whose word is no journal entry's.
const LIST: &str = "ci/said-tests.tsv";

/// How a row of the list is written, as a finding of a row without a
/// column says.
const FORM: &str = "the crate, a tab, the target, a tab, the test's name, a tab, its debt's \
                    until: and row:, and why its word is no journal entry";

/// The words of a test's name that promise an entry.
const WORDS: &[&str] = &["said", "told", "warned"];

/// The kit's calls that assert what was said, after `journal::`.
const ASSERTING: &[&str] = &["awaited", "count", "recorded"];

/// What a finding of an unlisted test says.
const FOUND: &str = "is named for what is said, told or warned of and waits for no journal \
                     entry: wait for it by atomos_desktop_testkit::journal::awaited, or, where \
                     its word is what the window shows, a peer is sent or a check reports, list \
                     it in ci/said-tests.tsv with why";

/// What a finding of a test the rule cannot read says.
const UNREAD: &str = "makes a test whose name is no string literal or whose body is no \
                      function's path or closure, which the rule cannot read: give the name as \
                      a literal and the body as a path or a closure, here or to the target's \
                      function that hands them to Test::new";

/// Whether the test's `name` has a word of [`WORDS`].
fn promises(name: &str) -> bool {
    name.split(|character: char| !character.is_ascii_alphanumeric())
        .any(|word| WORDS.contains(&word))
}

/// The idents of `path`'s segments.
fn segments(path: &syn::Path) -> Vec<String> {
    path.segments
        .iter()
        .map(|segment| syntax::unraw(&segment.ident))
        .collect()
}

/// A test the harness runs: its name, its body's function, and where it
/// is made.
struct Made {
    name: String,
    body: String,
    path: String,
    place: (usize, usize),
}

/// A call that may make a test: `Test::new` or `Test::ignored`, or a
/// function of the target called with two arguments or more, which makes
/// one where it hands its own parameters on to them.
struct Making {
    /// The called path's segments.
    callee: Vec<String>,
    /// The function the call is in.
    within: Option<String>,
    /// The first argument: the name.
    name: Argument,
    /// The last argument, where it is a path: the body's function.
    body: Option<String>,
    /// The file and the place of the call.
    path: String,
    place: (usize, usize),
}

/// A test's name as a call gives it.
enum Argument {
    /// A string literal.
    Literal(String),
    /// A path of one segment: a parameter, where the call is in a function
    /// that has it.
    Named(String),
    /// Anything else.
    Other,
}

impl Making {
    /// Whether it calls `Test::new` or `Test::ignored`.
    fn is_kit_s(&self) -> bool {
        let mut back = self.callee.iter().rev();
        back.next()
            .is_some_and(|last| last == "new" || last == "ignored")
            && back.next().is_some_and(|kind| kind == "Test")
    }
}

/// What a target's files say: each function's calls, the functions that
/// assert an entry themselves, and the tests.
#[derive(Default)]
struct Reader {
    /// The function being read, innermost last.
    within: Vec<String>,
    /// Each function's calls, by its name.
    calls: BTreeMap<String, BTreeSet<String>>,
    /// The functions that call the kit's assertions.
    asserting: BTreeSet<String>,
    /// The calls that may make a test.
    makings: Vec<Making>,
    /// Each function's parameters, by its name.
    parameters: BTreeMap<String, BTreeSet<String>>,
    /// The file being read.
    path: String,
}

impl Reader {
    /// Notes a call of `name` in the function being read.
    fn called(&mut self, name: String) {
        if let Some(caller) = self.within.last() {
            self.calls.entry(caller.clone()).or_default().insert(name);
        }
    }

    /// Reads a function `name` of the signature `signature`, whose body
    /// `read` visits.
    fn function(&mut self, signature: &syn::Signature, read: impl FnOnce(&mut Self)) {
        let name = syntax::unraw(&signature.ident);
        self.calls.entry(name.clone()).or_default();
        let parameters = self.parameters.entry(name.clone()).or_default();
        for input in &signature.inputs {
            if let syn::FnArg::Typed(typed) = input
                && let syn::Pat::Ident(parameter) = &*typed.pat
            {
                parameters.insert(syntax::unraw(&parameter.ident));
            }
        }
        self.within.push(name);
        read(self);
        self.within.pop();
    }

    /// Notes `call`, of the path `callee`, where it may make a test.
    fn made(&mut self, call: &syn::ExprCall, callee: Vec<String>) {
        if call.args.len() < 2 {
            return;
        }
        let name = match call.args.first() {
            Some(syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(name),
                ..
            })) => Argument::Literal(name.value()),
            Some(syn::Expr::Path(path)) if path.path.segments.len() == 1 => segments(&path.path)
                .pop()
                .map_or(Argument::Other, Argument::Named),
            _ => Argument::Other,
        };
        let place = syntax::place(call.span());
        let body = match call.args.last() {
            Some(syn::Expr::Path(body)) => segments(&body.path).pop(),
            Some(syn::Expr::Closure(closure)) => Some(self.closure(closure, place)),
            _ => None,
        };
        let making = Making {
            callee,
            within: self.within.last().cloned(),
            name,
            body,
            path: self.path.clone(),
            place,
        };
        if making.is_kit_s() || making.callee.len() == 1 {
            self.makings.push(making);
        }
    }

    /// Notes each of `arguments` that is a function's name, handed on as a
    /// value -- `silent(texts)` runs `texts` -- as a call.
    fn handed(&mut self, arguments: &syn::punctuated::Punctuated<syn::Expr, syn::Token![,]>) {
        for argument in arguments {
            if let syn::Expr::Path(path) = argument
                && path.path.segments.len() == 1
                && let Some(name) = segments(&path.path).pop()
            {
                self.called(name);
            }
        }
    }

    /// Reads `closure`, a test's body at `place`, as a function of its own,
    /// and its name: one no function of Rust can have.
    fn closure(&mut self, closure: &syn::ExprClosure, place: (usize, usize)) -> String {
        let name = format!("the closure at {}:{}:{}", self.path, place.0, place.1);
        let mut inner = Self::default();
        inner.within.push(name.clone());
        inner.visit_expr(&closure.body);
        if inner.asserting.contains(&name) {
            self.asserting.insert(name.clone());
        }
        let calls = inner.calls.remove(&name).unwrap_or_default();
        self.calls.entry(name.clone()).or_default().extend(calls);
        name
    }

    /// The functions of the target that make a test of their parameters:
    /// `Test::new` or `Test::ignored` given one of them as the name.
    fn makers(&self) -> BTreeSet<&str> {
        self.makings
            .iter()
            .filter(|making| making.is_kit_s())
            .filter_map(|making| {
                let within = making.within.as_deref()?;
                let Argument::Named(name) = &making.name else {
                    return None;
                };
                self.parameters
                    .get(within)
                    .is_some_and(|parameters| parameters.contains(name))
                    .then_some(within)
            })
            .collect()
    }

    /// The tests the target makes, and a finding for each test whose name
    /// or body the rule cannot read.
    fn tests(&self) -> (Vec<Made>, Vec<Finding>) {
        let makers = self.makers();
        let mut tests = Vec::new();
        let mut unread = Vec::new();
        for making in &self.makings {
            let by_a_maker = making
                .callee
                .first()
                .is_some_and(|callee| making.callee.len() == 1 && makers.contains(callee.as_str()));
            let a_maker_s_own = making.is_kit_s()
                && matches!(making.name, Argument::Named(_))
                && making
                    .within
                    .as_deref()
                    .is_some_and(|within| makers.contains(within));
            if !(making.is_kit_s() || by_a_maker) || a_maker_s_own {
                continue;
            }
            match (&making.name, &making.body) {
                (Argument::Literal(name), Some(body)) => tests.push(Made {
                    name: name.clone(),
                    body: body.clone(),
                    path: making.path.clone(),
                    place: making.place,
                }),
                _ => unread.push(Finding {
                    path: making.path.clone(),
                    line: making.place.0,
                    column: making.place.1,
                    rule: ID,
                    message: UNREAD.to_owned(),
                }),
            }
        }
        (tests, unread)
    }
}

impl<'ast> Visit<'ast> for Reader {
    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.function(&item.sig, |reader| {
            visit::visit_item_fn(reader, item);
        });
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.function(&item.sig, |reader| {
            visit::visit_impl_item_fn(reader, item);
        });
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(function) = &*call.func {
            let names = segments(&function.path);
            let mut back = names.iter().rev();
            let asserts = back
                .next()
                .is_some_and(|last| ASSERTING.contains(&last.as_str()))
                && back.next().is_some_and(|module| module == "journal");
            if asserts && let Some(caller) = self.within.last() {
                self.asserting.insert(caller.clone());
            }
            if let Some(last) = names.last() {
                self.called(last.clone());
            }
            self.handed(&call.args);
            self.made(call, names);
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.called(syntax::unraw(&call.method));
        self.handed(&call.args);
        visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        // A macro's arguments, where they are expressions: an assertion's,
        // and `vec!`'s list of the tests.
        let parser = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
        if let Ok(expressions) = parser.parse2(invoked.tokens.clone()) {
            for expression in &expressions {
                self.visit_expr(expression);
            }
        }
    }
}

/// The functions of `reader` that assert an entry, themselves or by a
/// function they call, at any depth.
fn asserting(reader: &Reader) -> BTreeSet<&str> {
    let mut reached: BTreeSet<&str> = reader.asserting.iter().map(String::as_str).collect();
    loop {
        let more: Vec<&str> = reader
            .calls
            .iter()
            .filter(|(name, calls)| {
                !reached.contains(name.as_str())
                    && calls.iter().any(|call| reached.contains(call.as_str()))
            })
            .map(|(name, _)| name.as_str())
            .collect();
        if more.is_empty() {
            return reached;
        }
        reached.extend(more);
    }
}

/// Every test named for an entry that asserts none and that the list does
/// not name, every row of the list that names no such test, and every file
/// or row the rule cannot read.
fn check(tree: &Tree) -> Vec<Finding> {
    let targets = window_waits::targets(tree);
    // A tree without a target the harness runs holds the rule without
    // the list; one with them does not.
    if !targets.is_empty()
        && let Some(absent) = Listed::absent(tree, LIST, ID)
    {
        return vec![absent];
    }
    let (list, mut findings) = Listed::read(tree, LIST, 3, ID, FORM);
    let mut kept = Vec::new();
    for target in targets {
        let mut reader = Reader::default();
        for (path, bytes) in tree.under(PLACES) {
            if !is_source(path) || !target.holds(path) {
                continue;
            }
            match syntax::read(path, bytes, ID) {
                Ok(file) => {
                    path.clone_into(&mut reader.path);
                    reader.visit_file(&file);
                }
                Err(unread) => {
                    if !findings.contains(&unread) {
                        findings.push(unread);
                    }
                }
            }
        }
        let asserting = asserting(&reader);
        let (tests, unread) = reader.tests();
        findings.extend(unread);
        for test in &tests {
            if !promises(&test.name) || asserting.contains(test.body.as_str()) {
                continue;
            }
            let key = [
                target.krate.as_str(),
                target.name.as_str(),
                test.name.as_str(),
            ];
            if list.admits(&key) {
                kept.push(key.map(str::to_owned).to_vec());
                continue;
            }
            findings.push(Finding {
                path: test.path.clone(),
                line: test.place.0,
                column: test.place.1,
                rule: ID,
                message: format!("{} {FOUND}", test.name),
            });
        }
    }
    findings.extend(list.unused(tree, &kept, ID, |key| {
        format!(
            "lists {}'s test {} of its target {}, which is no test named for what is said that \
             waits for no entry",
            key[0], key[2], key[1]
        )
    }));
    findings
}

/// The list, its header alone.
const HEADER: (&str, &str) = (LIST, "# The tests whose word is no journal entry's.\n");

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a window test named for what is said, told or warned of waits for the journal's \
            entry, or ci/said-tests.tsv names it with why, and the list names no other",
    verifies: &[],
    // Positive (decision 0279): every test the harness runs is read
    // against its name, and the list of exceptions is matched to the tests
    // that wait for no entry, both ways.
    class: Class::Positive,
    set: Set::Lint,
    // A test is judged by its target, whose root names the harness, and by
    // the list: a finding rests on other files.
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a test named said that waits for no entry, its body in the target's part",
            files: &[
                HEADER,
                (
                    "crates/atomos-alpha/tests/window.rs",
                    "use atomos_desktop_testkit::harness::{Harness, Test};\nmod parts;\n\
                     fn main() {\n    Harness::new(vec![Test::new(\"a_failure_is_said\", \
                     parts::failed)]).run();\n}\n",
                ),
                (
                    "crates/atomos-alpha/tests/window/parts.rs",
                    "pub(crate) fn failed() {\n    shown();\n}\nfn shown() {\n    \
                     until(\"the toast\", || true);\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/window.rs",
                line: 4,
                says: "a_failure_is_said is named for what is said, told or warned of and waits for no journal",
            }]),
        },
        Breaker {
            name: "a row of the list whose test waits for its entry, and one whose test is gone",
            files: &[
                (
                    LIST,
                    "atomos-alpha\twindow\ta_failure_is_said\tuntil: 2027-03-25\trow: M0.1\tshown\n\
                     atomos-alpha\twindow\ta_test_gone_is_told\tuntil: 2027-03-25\trow: M0.1\tgone\n",
                ),
                (
                    "crates/atomos-alpha/tests/window.rs",
                    "use atomos_desktop_testkit::harness::Test;\n\
                     fn tests() -> Vec<Test> {\n    \
                     vec![Test::ignored(\"a_failure_is_said\", \"slow\", failed)]\n}\n\
                     fn failed() {\n    let _ = journal::awaited(Sought::Failure(\"x\"));\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/said-tests.tsv",
                    line: 1,
                    says: "lists atomos-alpha's test a_failure_is_said of its target window, which is no test named",
                },
                Expected {
                    path: "ci/said-tests.tsv",
                    line: 2,
                    says: "lists atomos-alpha's test a_test_gone_is_told of its target window, which is no test",
                },
            ]),
        },
        Breaker {
            name: "a test made through the target's own maker, named told, that waits for no \
                   entry, and a test whose name is no literal",
            files: &[
                HEADER,
                (
                    "crates/atomos-alpha/tests/window.rs",
                    "use atomos_desktop_testkit::harness::{Harness, Test};\n\
                     fn main() {\n    let name = \"a_change_is_said\";\n    \
                     Harness::new(vec![test(\"a_change_is_told\", shown), Test::new(name, \
                     shown)]).run();\n}\n\
                     const fn test(name: &'static str, body: fn()) -> Test {\n    \
                     Test::new(name, body)\n}\nfn shown() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/tests/window.rs",
                    line: 4,
                    says: "makes a test whose name is no string literal or whose body is no function's path or",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/window.rs",
                    line: 4,
                    says: "a_change_is_told is named for what is said, told or warned of and waits for no journal",
                },
            ]),
        },
        Breaker {
            name: "a file of the target that does not parse, and no list",
            files: &[(
                "crates/atomos-alpha/tests/window.rs",
                "use atomos_desktop_testkit::harness::Harness;\nfn f( {",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/said-tests.tsv",
                line: 0,
                says: "is no file of the tree, and the rule reads its exceptions there",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "entries waited for in the body, through a helper and a method, counted in an \
               assertion and read from the record, and in a test the target's own maker makes; \
               a listed test; words that only hold the letters; a call of two arguments that \
               makes no test; and a target the harness does not run",
        files: &[
            (
                LIST,
                "atomos-alpha\twindow\tthe_toast_is_said\tuntil: 2027-03-25\trow: M0.1\tshown\n",
            ),
            (
                "crates/atomos-alpha/tests/window.rs",
                "use atomos_desktop_testkit::harness::{Harness, Test};\nmod parts;\n\
                 fn main() {\n    Harness::new(vec![\n        \
                 Test::new(\"a_failure_is_said\", failed),\n        \
                 Test::new(\"conversation::a_refusal_is_told\", parts::refused),\n        \
                 Test::new(\"a_limit_is_warned_once\", warned),\n        \
                 Test::new(\"the_record_is_said\", recorded),\n        \
                 Test::new(\"the_toast_is_said\", toasted),\n        \
                 Test::new(\"saidness_untold_warnedly\", plain),\n        \
                 test(\"a_change_is_told\", failed),\n        \
                 Test::new(\"a_closure_s_entry_is_said\", || silent(failed)),\n        \
                 until(\"a_failure_is_said\", plain),\n    ]).run();\n}\n\
                 const fn test(name: &'static str, body: fn()) -> Test {\n    \
                 Test::new(name, body)\n}\n\
                 fn failed() {\n    let _ = atomos_desktop_testkit::journal::awaited(\
                 Sought::Failure(\"x\"));\n}\n\
                 fn warned() {\n    assert_eq!(journal::count(Sought::Failure(\"x\")), 1);\n}\n\
                 fn recorded() {\n    assert!(journal::recorded().is_empty());\n}\n\
                 fn toasted() {}\nfn plain() {}\n",
            ),
            (
                "crates/atomos-alpha/tests/window/parts.rs",
                "pub(crate) fn refused() {\n    Daemon::new().refusal();\n}\n\
                 impl Daemon {\n    fn refusal(&self) {\n        said_by_the_journal();\n    \
                 }\n}\nfn said_by_the_journal() {\n    \
                 let _ = journal::awaited(Sought::Failure(\"y\"));\n}\n",
            ),
            (
                "crates/atomos-alpha/tests/service.rs",
                "fn f() { Test::new(\"a_failure_is_said\", g); }\n",
            ),
            (
                "crates/atomos-alpha/tests/fixtures/window.rs",
                "Test::new(\"a_failure_is_said\", g)",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::{RULE, promises};

    /// Verifies: REQ-CI-42. Technique: partition (each word, a word inside
    /// another, a module's path before the name). Oracle: specification --
    /// the rule's words.
    #[test]
    fn a_name_promises_an_entry_by_a_whole_word() {
        assert!(promises("a_failure_is_said"));
        assert!(promises("told_once"));
        assert!(promises("conversation::a_refusal_is_warned_of"));
        assert!(!promises("saidness_untold_warnedly"));
        assert!(!promises("a_failure_is_shown"));
    }

    /// Verifies: REQ-CI-42. Technique: partition (an unlisted test, a row
    /// used no more, a row whose test is gone, a test the target's maker
    /// makes, a name that is no literal, an unreadable file, an absent
    /// list). Oracle: specification -- the rule's findings, each at
    /// its place.
    #[test]
    fn each_finding_says_where_and_why() {
        let said = |case: usize| -> Vec<String> {
            (RULE.check)(&RULE.breakers.all()[case].tree())
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            said(0),
            [
                "crates/atomos-alpha/tests/window.rs:4:23: a_failure_is_said is named for what is \
                 said, told or warned of and waits for no journal entry: wait for it by \
                 atomos_desktop_testkit::journal::awaited, or, where its word is what the window \
                 shows, a peer is sent or a check reports, list it in ci/said-tests.tsv with why \
                 (C-TESTCODE-7)"
            ]
        );
        assert_eq!(
            said(1),
            [
                "ci/said-tests.tsv:1:0: lists atomos-alpha's test a_failure_is_said of its target \
                 window, which is no test named for what is said that waits for no entry: take \
                 the row out, the list only shrinks (C-TESTCODE-7)",
                "ci/said-tests.tsv:2:0: lists atomos-alpha's test a_test_gone_is_told of its \
                 target window, which is no test named for what is said that waits for no entry: \
                 take the row out, the list only shrinks (C-TESTCODE-7)",
            ]
        );
        assert_eq!(
            said(2),
            [
                "crates/atomos-alpha/tests/window.rs:4:56: makes a test whose name is no string \
                 literal or whose body is no function's path or closure, which the rule cannot \
                 read: give the name as a literal and the body as a path or a closure, here or to \
                 the target's function that hands them to Test::new (C-TESTCODE-7)",
                "crates/atomos-alpha/tests/window.rs:4:23: a_change_is_told is named for what is \
                 said, told or warned of and waits for no journal entry: wait for it by \
                 atomos_desktop_testkit::journal::awaited, or, where its word is what the window \
                 shows, a peer is sent or a check reports, list it in ci/said-tests.tsv with why \
                 (C-TESTCODE-7)",
            ]
        );
        let unread = (RULE.check)(&RULE.breakers.all()[3].tree());
        assert_eq!(
            unread
                .iter()
                .map(|finding| (finding.path.as_str(), finding.line))
                .collect::<Vec<_>>(),
            [("ci/said-tests.tsv", 0)]
        );
        let mut listed = RULE.breakers.all()[3].tree();
        listed.insert(super::LIST, "# header\n");
        let unread = (RULE.check)(&listed);
        assert_eq!(
            unread
                .iter()
                .map(|finding| (finding.path.as_str(), finding.line))
                .collect::<Vec<_>>(),
            [("crates/atomos-alpha/tests/window.rs", 0)]
        );
    }
}
