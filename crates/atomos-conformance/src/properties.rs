// SPDX-License-Identifier: Apache-2.0

//! §5d rule 51: every property test keeps its failing cases beside it.
//!
//! proptest keeps the seed of each case it found failing in a file it
//! reads again before any new case. Where that file lies is its
//! configuration's to say, and proptest's own default cannot place it for
//! a test under a crate's `tests/` (`atomos_testkit::properties` says
//! why). So every block of `proptest!` opens with the testkit's one
//! configuration, which reads them beside the test's own file -- and
//! writes a case newly found there too, or, in a run of the driver, into
//! the run's own directory that `ATOMOS_PROPTEST_KEPT` names, the checkout
//! left unwritten and the case said for its author to commit beside it:
//! `#![proptest_config(atomos_testkit::properties::configuration())]`, or
//! `with_cases(n)` of the same module where the test runs another count
//! than its tier's (§5d rule 34) -- in the testkit's own code, through
//! `crate::properties`.
//!
//! [`RULE`] reads every Rust file of the crates but the tests' fixtures
//! and goldens, and finds each invocation of a macro named `proptest`
//! whose first inner attribute is not that configuration, called by that
//! path; and every file of kept cases, `<file>.`[`EXTENSION`], that lies
//! beside no `<file>.rs`, or beside one that holds no block of `proptest!`
//! -- the cases of a test that is gone or moved, which no test reads
//! again. A file the rule cannot read is a finding (fail closed).

use proc_macro2::{Span, TokenStream};
use syn::parse::{Parse, ParseStream};
use syn::visit::{self, Visit};

use crate::syntax::{self, within_crate};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-TESTCODE-5";

/// The extension of a file of kept cases: the testkit's
/// `atomos_testkit::properties::EXTENSION`, which a test of this crate
/// holds it to.
pub(crate) const EXTENSION: &str = "proptest-regressions";

/// The crates the rule reads: every one.
const PLACES: &[&str] = &["crates/"];

/// The crate that holds the configuration.
const TESTKIT: &str = "crates/atomos-testkit/src/";

/// What a finding says, after what it found.
const INSTEAD: &str = "a property test's block opens with \
                       #![proptest_config(atomos_testkit::properties::configuration())], or \
                       with_cases(n) of that module with why on the line above, which keeps \
                       its failing cases beside it";

/// The inner attributes a macro's tokens open with, and the rest.
struct Opening {
    attributes: Vec<syn::Attribute>,
}

impl Parse for Opening {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let attributes = input.call(syn::Attribute::parse_inner)?;
        input.parse::<TokenStream>()?;
        Ok(Self { attributes })
    }
}

/// Where a block of `proptest!` whose `tokens` follow its name at `span`
/// departs from the one configuration, and how; none where it opens with
/// it. `module` is the path the configuration is reached by.
fn departure(span: Span, tokens: &TokenStream, module: &[&str]) -> Option<(Span, String)> {
    let Ok(opening) = syn::parse2::<Opening>(tokens.clone()) else {
        return Some((span, format!("its tokens cannot be read; {INSTEAD}")));
    };
    let Some(first) = opening.attributes.first() else {
        return Some((
            span,
            format!("runs by proptest's own configuration; {INSTEAD}"),
        ));
    };
    let at = first.pound_token.spans[0];
    if !first.path().is_ident("proptest_config") {
        return Some((at, format!("opens with another attribute; {INSTEAD}")));
    }
    let called =
        first
            .parse_args::<syn::Expr>()
            .ok()
            .and_then(|configuration| match configuration {
                syn::Expr::Call(call) => match *call.func {
                    syn::Expr::Path(function) => Some((function.path, call.args.len())),
                    _ => None,
                },
                _ => None,
            });
    let Some((path, arguments)) = called else {
        return Some((
            at,
            format!("is configured by no function's call; {INSTEAD}"),
        ));
    };
    let words: Vec<String> = path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect();
    let expected = match words.last().map(String::as_str) {
        Some("configuration") => Some(0),
        Some("with_cases") => Some(1),
        _ => None,
    };
    let through = path.leading_colon.is_none()
        && words.len() == module.len() + 1
        && words.iter().zip(module).all(|(word, part)| word == part)
        && expected == Some(arguments);
    let place = path
        .segments
        .first()
        .map_or(at, |segment| segment.ident.span());
    (!through).then(|| {
        (
            place,
            format!("is configured by {}; {INSTEAD}", words.join("::")),
        )
    })
}

/// The reader of a Rust file: how many blocks of `proptest!` it holds, and
/// every one of them that does not open with the one configuration.
struct Reader<'a> {
    module: &'a [&'a str],
    blocks: usize,
    places: Vec<(Span, String)>,
}

impl<'ast> Visit<'ast> for Reader<'_> {
    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        let segments = &invoked.path.segments;
        if let (Some(first), Some(last)) = (segments.first(), segments.last())
            && last.ident == "proptest"
        {
            self.blocks += 1;
            if let Some(place) = departure(first.ident.span(), &invoked.tokens, self.module) {
                self.places.push(place);
            }
        }
        visit::visit_macro(self, invoked);
    }
}

/// Why the cases kept for the test `<stem>.rs` are read by no test: none
/// where that file holds a block of `proptest!`, or cannot be read (its
/// own reading is the finding then).
fn unread_cases(tree: &Tree, stem: &str) -> Option<&'static str> {
    const NONE: &str = "holds no block of proptest!";
    let test = format!("{stem}.rs");
    let Some(bytes) = tree.file(&test) else {
        return Some("is not beside it");
    };
    if std::str::from_utf8(bytes).is_ok_and(|text| !text.contains("proptest")) {
        return Some(NONE);
    }
    let Ok(file) = syntax::read(&test, bytes, ID) else {
        return None;
    };
    let mut reader = Reader {
        module: &[],
        blocks: 0,
        places: Vec::new(),
    };
    reader.visit_file(&file);
    (reader.blocks == 0).then_some(NONE)
}

/// Every block of `proptest!` in the crates that does not open with the one
/// configuration.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        if let Some(stem) = path
            .strip_suffix(EXTENSION)
            .and_then(|rest| rest.strip_suffix('.'))
        {
            if let Some(why) = unread_cases(tree, stem) {
                findings.push(Finding {
                    path: path.to_owned(),
                    line: 0,
                    column: 0,
                    rule: ID,
                    message: format!(
                        "keeps the failing cases of no test: {stem}.rs, whose cases they are, \
                         {why}; move it beside its test, or remove it with the test"
                    ),
                });
            }
            continue;
        }
        let within = within_crate(path);
        if !syntax::is_rust(path)
            || within.starts_with("tests/fixtures/")
            || within.starts_with("tests/golden/")
            || std::str::from_utf8(bytes).is_ok_and(|text| !text.contains("proptest"))
        {
            continue;
        }
        let module: &[&str] = if path.starts_with(TESTKIT) {
            &["crate", "properties"]
        } else {
            &["atomos_testkit", "properties"]
        };
        match syntax::read(path, bytes, ID) {
            Err(unread) => findings.push(unread),
            Ok(file) => {
                let mut reader = Reader {
                    module,
                    blocks: 0,
                    places: Vec::new(),
                };
                reader.visit_file(&file);
                findings.extend(reader.places.into_iter().map(|(span, message)| {
                    let (line, column) = syntax::place(span);
                    Finding {
                        path: path.to_owned(),
                        line,
                        column,
                        rule: ID,
                        message,
                    }
                }));
            }
        }
    }
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every property test keeps its failing cases beside it, by the testkit's one \
            configuration, and every file of kept cases lies beside its test",
    verifies: &["REQ-CI-593"],
    // Positive (decision 0279): what every block of proptest! is -- one
    // that opens with the testkit's configuration -- stated of each.
    class: Class::Positive,
    set: Set::Lint,
    // The tree's: a file of kept cases is judged by the test beside it.
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a block by proptest's own configuration",
            files: &[(
                "crates/atomos-a/tests/kept.rs",
                "proptest! {\n    #[test]\n    fn kept_cases_breaker_by_default(x in 0..9_u8) {}\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/tests/kept.rs",
                line: 1,
                says: "runs by proptest's own configuration",
            }]),
        },
        Breaker {
            name: "a configuration made in place",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "mod tests {\n    proptest::proptest! {\n        \
                 #![proptest_config(ProptestConfig::with_cases(64))]\n        #[test]\n        \
                 fn kept_cases_breaker_made_in_place(x in 0..9_u8) {}\n    }\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 3,
                says: "is configured by ProptestConfig::with_cases;",
            }]),
        },
        Breaker {
            name: "the testkit's configuration by another path, or another of its functions",
            files: &[
                (
                    "crates/atomos-a/tests/imported.rs",
                    "use atomos_testkit::properties;\nproptest! {\n    \
                     #![proptest_config(properties::configuration())]\n}\n",
                ),
                (
                    "crates/atomos-a/tests/crate.rs",
                    "proptest! {\n    #![proptest_config(crate::properties::configuration())]\n}\n",
                ),
                (
                    "crates/atomos-a/tests/rooted.rs",
                    "proptest! {\n    \
                     #![proptest_config(::atomos_testkit::properties::configuration())]\n}\n",
                ),
                (
                    "crates/atomos-a/tests/counted.rs",
                    "proptest! {\n    \
                     #![proptest_config(atomos_testkit::properties::with_cases())]\n}\n",
                ),
                (
                    "crates/atomos-a/tests/other.rs",
                    "proptest! {\n    \
                     #![proptest_config(atomos_testkit::properties::kept(1))]\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/tests/counted.rs",
                    line: 2,
                    says: "is configured by atomos_testkit::properties::with_cases;",
                },
                Expected {
                    path: "crates/atomos-a/tests/crate.rs",
                    line: 2,
                    says: "is configured by crate::properties::configuration;",
                },
                Expected {
                    path: "crates/atomos-a/tests/imported.rs",
                    line: 3,
                    says: "is configured by properties::configuration;",
                },
                Expected {
                    path: "crates/atomos-a/tests/other.rs",
                    line: 2,
                    says: "is configured by atomos_testkit::properties::kept;",
                },
                Expected {
                    path: "crates/atomos-a/tests/rooted.rs",
                    line: 2,
                    says: "is configured by atomos_testkit::properties::configuration;",
                },
            ]),
        },
        Breaker {
            name: "the kept cases of a test that is gone",
            files: &[
                (
                    "crates/atomos-a/tests/gone.proptest-regressions",
                    "cc 01 # shrinks to x = 1\n",
                ),
                ("crates/atomos-a/src/moved.proptest-regressions", ""),
                ("crates/atomos-a/src/moved/mod.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/moved.proptest-regressions",
                    line: 0,
                    says: "is not beside it",
                },
                Expected {
                    path: "crates/atomos-a/tests/gone.proptest-regressions",
                    line: 0,
                    says: "is not beside it",
                },
            ]),
        },
        Breaker {
            name: "the kept cases of a test whose properties moved to another file",
            files: &[
                (
                    "crates/atomos-a/src/no_property.rs",
                    "// Its properties moved: proptest! {}\nconst SAID: &str = \"proptest! {}\";\n",
                ),
                ("crates/atomos-a/src/no_property.proptest-regressions", ""),
                ("crates/atomos-a/src/plain.rs", "fn f() {}\n"),
                ("crates/atomos-a/src/plain.proptest-regressions", ""),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/no_property.proptest-regressions",
                    line: 0,
                    says: "holds no block of proptest!",
                },
                Expected {
                    path: "crates/atomos-a/src/plain.proptest-regressions",
                    line: 0,
                    says: "holds no block of proptest!",
                },
            ]),
        },
        Breaker {
            name: "another attribute first, a value, a closure and an unreadable block",
            files: &[
                (
                    "crates/atomos-a/tests/first.rs",
                    "proptest! {\n    #![doc = \"a\"]\n    \
                     #![proptest_config(atomos_testkit::properties::configuration())]\n}\n",
                ),
                (
                    "crates/atomos-a/tests/value.rs",
                    "proptest! {\n    #![proptest_config(CONFIGURATION)]\n}\n",
                ),
                (
                    "crates/atomos-a/tests/method.rs",
                    "proptest! {\n    #![proptest_config(made.clone()())]\n}\n",
                ),
                (
                    "crates/atomos-a/tests/closure.rs",
                    "fn f() { proptest!(|(x in 0..9_u8)| {}); }\n",
                ),
                (
                    "crates/atomos-a/tests/unreadable.rs",
                    "proptest! { #![ ] }\n",
                ),
                ("crates/atomos-a/tests/broken.proptest-regressions", ""),
                ("crates/atomos-a/tests/broken.rs", "proptest! {}\n}\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/tests/broken.rs",
                    line: 0,
                    says: "is no Rust the rule can read",
                },
                Expected {
                    path: "crates/atomos-a/tests/closure.rs",
                    line: 1,
                    says: "runs by proptest's own configuration",
                },
                Expected {
                    path: "crates/atomos-a/tests/first.rs",
                    line: 2,
                    says: "opens with another attribute",
                },
                Expected {
                    path: "crates/atomos-a/tests/method.rs",
                    line: 2,
                    says: "is configured by no function's call",
                },
                Expected {
                    path: "crates/atomos-a/tests/unreadable.rs",
                    line: 1,
                    says: "its tokens cannot be read",
                },
                Expected {
                    path: "crates/atomos-a/tests/value.rs",
                    line: 2,
                    says: "is configured by no function's call",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "both of the testkit's configurations, in a crate and in the testkit, and kept \
               cases beside their tests",
        files: &[
            (
                "crates/atomos-a/tests/kept.rs",
                "proptest! {\n    \
                 #![proptest_config(atomos_testkit::properties::configuration())]\n    \
                 #[test]\n    fn kept_cases_passer_tiered(x in 0..9_u8) {}\n}\n\
                 proptest::proptest! {\n    // Fewer: each case boots nothing, but reads a lot.\n    \
                 #![proptest_config(atomos_testkit::properties::with_cases(16))]\n    \
                 #[test]\n    fn kept_cases_passer_counted(x in 0..9_u8) {}\n}\n\
                 const SAID: &str = \"proptest! {}\";\nprop_compose! { fn made()(x in 0..9_u8) -> u8 { x } }\n",
            ),
            (
                "crates/atomos-testkit/src/qemu.rs",
                "mod tests {\n    proptest! {\n        \
                 #![proptest_config(crate::properties::configuration())]\n    }\n}\n",
            ),
            (
                "crates/atomos-a/tests/fixtures/rust/kept.rs",
                "proptest! {}\n",
            ),
            ("crates/atomos-a/data/kept.txt", "proptest! {}\n"),
            (
                "crates/atomos-a/tests/kept.proptest-regressions",
                "cc 01 # shrinks to x = 1\n",
            ),
            ("crates/atomos-testkit/src/qemu.proptest-regressions", ""),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use crate::Tree;

    /// Verifies: REQ-CI-593.
    ///
    /// §5d rule 51. Technique: specification
    /// (one name in two crates). Oracle: the testkit's extension, which
    /// every property test keeps its cases by.
    #[test]
    fn the_extension_read_is_the_one_the_testkit_keeps_cases_by() {
        assert_eq!(super::EXTENSION, atomos_testkit::properties::EXTENSION);
    }

    /// Verifies: REQ-CI-593.
    ///
    /// §5d rule 51. Technique: partition (each way a
    /// block departs). Oracle: specification -- the rule's finding names
    /// the block's line and what configures it.
    #[test]
    fn a_departing_block_is_found_at_its_line_with_what_configures_it() {
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-a/tests/kept.rs",
            "fn f() {}\n\nproptest! {\n    #![proptest_config(made::configuration())]\n}\n",
        );
        tree.insert("crates/atomos-a/tests/plain.rs", "\nproptest! {}\n");
        let said: Vec<String> = super::check(&tree)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            said,
            [
                format!(
                    "crates/atomos-a/tests/kept.rs:4:24: is configured by \
                     made::configuration; {} (C-TESTCODE-5)",
                    super::INSTEAD
                ),
                format!(
                    "crates/atomos-a/tests/plain.rs:2:1: runs by proptest's own \
                     configuration; {} (C-TESTCODE-5)",
                    super::INSTEAD
                ),
            ]
        );
    }
}
