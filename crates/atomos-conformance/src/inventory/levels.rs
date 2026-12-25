// SPDX-License-Identifier: Apache-2.0

//! §7's headline, no module without tests: every module of atomos-modules
//! is named by a test of the crate.
//!
//! A test names a module where one of the crate's tests -- any Rust file
//! under `crates/atomos-modules/tests/` -- writes its id as a string
//! literal, `"time"`, or its module by its path from the crate,
//! `atomos_modules::time` or `atomos_modules::{account, time}`, a `use`'s
//! group read as the compiler reads it. Where the assertion has to reach --
//! the levels L3 and L4, the running machine -- is held where the levels
//! live: the derived expectations, the daemon that answers them on a booted
//! machine, and atomos-config's test that refuses a setting with no live
//! claim. A tree with no module to read is a finding: a rule with nothing
//! to read holds nothing (§10).
//!
//! It ports the shell's `check_test_levels`, which searched every file
//! under `tests/` for the id in quotes and for the module's file name after
//! `atomos_modules::`, by regular expression. It answers otherwise where the
//! text is not the code: an id in a comment, or in a golden case's or a
//! fixture's text file, names no module here; a module in a directory's
//! `mod.rs` is named by its directory's name, where the shell looked for
//! `atomos_modules::mod`; and a module named inside a group's nested path,
//! `atomos_modules::{systemd::time}`, is `systemd::time`, which the
//! shell's expression took for `time`. A byte string, `b"time"`, names
//! none: an id is text.

use std::collections::BTreeSet;

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::{MODULES, modules};
use crate::syntax::{self, is_punct, string_value, unraw};
use crate::unsafety::{is_separator, streams};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-INVENTORY-1";

/// Where the crate's tests are.
const TESTS: &str = "crates/atomos-modules/tests/";

/// What the rule reads: the modules and the tests.
const PLACES: &[&str] = &[MODULES, TESTS];

/// The crate's library, whose paths name its modules.
const LIBRARY: &str = "atomos_modules";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every module of atomos-modules is named by a test of the crate, by its id or its path",
    verifies: &["REQ-CI-42"],
    // A property over the inventory of the tests (decision 0279): each
    // module has a test that names it.
    class: Class::TestRegistry,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a module no test names",
            files: &[
                (
                    "crates/atomos-modules/src/time.rs",
                    "pub const ID: ModuleId = ModuleId::new(\"time\");\n",
                ),
                (
                    "crates/atomos-modules/tests/timeout.rs",
                    "#[test]\nfn a_timeout_ends() { let timeout = \"timeout\"; }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-modules/src/time.rs",
                line: 1,
                says: "is named by no test",
            }]),
        },
        Breaker {
            name: "a module named only in a comment",
            files: &[
                (
                    "crates/atomos-modules/src/time.rs",
                    "pub const ID: ModuleId = ModuleId::new(\"time\");\n",
                ),
                (
                    "crates/atomos-modules/tests/time.rs",
                    "// \"time\", atomos_modules::time\n#[test]\nfn f() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-modules/src/time.rs",
                line: 1,
                says: "is named by no test",
            }]),
        },
        Breaker {
            name: "the modules moved away",
            files: &[(
                "crates/atomos-modules/tests/time.rs",
                "#[test]\nfn f() { let _ = \"time\"; }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-modules/src/",
                line: 0,
                says: "holds no module",
            }]),
        },
        Breaker {
            name: "a test that does not lex",
            files: &[
                (
                    "crates/atomos-modules/src/time.rs",
                    "pub const ID: ModuleId = ModuleId::new(\"time\");\n",
                ),
                (
                    "crates/atomos-modules/tests/time.rs",
                    "fn f() { \"time\"; \"open }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-modules/tests/time.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a module that does not lex",
            files: &[
                (
                    "crates/atomos-modules/src/time.rs",
                    "pub const ID: &str = \"time;\n",
                ),
                (
                    "crates/atomos-modules/tests/time.rs",
                    "#[test]\nfn f() { let _ = \"time\"; }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-modules/src/time.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "modules named by an id, a path and a group",
        files: &[
            (
                "crates/atomos-modules/src/time.rs",
                "pub const ID: ModuleId = ModuleId::new(\"time\");\n",
            ),
            (
                "crates/atomos-modules/src/backup/mod.rs",
                "pub const ID: ModuleId = ModuleId::new(\"backup\");\n",
            ),
            (
                "crates/atomos-modules/src/account.rs",
                "pub const ID: ModuleId = ModuleId::new(\"account\");\n",
            ),
            (
                "crates/atomos-modules/src/systemd/mounts.rs",
                "pub fn f() {}\n",
            ),
            (
                "crates/atomos-modules/tests/time.rs",
                "#[test]\nfn f() { assert_eq!(id(), \"time\"); }\n",
            ),
            (
                "crates/atomos-modules/tests/backup.rs",
                "use atomos_modules::{account, backup::{self, Plan}};\n",
            ),
            ("crates/atomos-modules/tests/golden/time/a.txt", "\"x\"\n"),
        ],
        links: &[],
    }]),
};

/// Every module no test names, and every file the rule cannot read.
fn check(tree: &Tree) -> Vec<Finding> {
    let (modules, unread) = modules(tree, ID);
    if !unread.is_empty() {
        return unread;
    }
    if modules.is_empty() {
        return vec![Finding {
            path: MODULES.to_owned(),
            line: 0,
            column: 0,
            rule: ID,
            message: "holds no module -- no file declares `pub const ID: ModuleId = \
                      ModuleId::new(\"<id>\");` -- and the test levels' rule reads them: a rule \
                      with nothing to read holds nothing \
                      (\u{a7}10); point the rule at where the modules went, or remove it with what \
                      it held"
                .to_owned(),
        }];
    }
    let mut findings = Vec::new();
    let mut texts: BTreeSet<String> = BTreeSet::new();
    let mut paths: Vec<Vec<String>> = Vec::new();
    for (path, bytes) in tree.under(&[TESTS]) {
        if !syntax::is_rust(path) {
            continue;
        }
        let tokens = match syntax::lexed(path, bytes, ID) {
            Ok((_, tokens)) => tokens,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        for stream in streams(tokens) {
            texts.extend(stream.iter().filter_map(string_value));
            for (at, token) in stream.iter().enumerate() {
                if matches!(token, TokenTree::Ident(word) if word == LIBRARY)
                    && is_separator(&stream, at + 1)
                {
                    paths.extend(named(&stream[at + 3..]));
                }
            }
        }
    }
    // A test the rule cannot read may name any module: what it cannot
    // read is the finding, not every module it may name.
    if !findings.is_empty() {
        return findings;
    }
    for module in modules {
        let named =
            texts.contains(&module.id) || paths.iter().any(|path| path.starts_with(&module.name));
        if !named {
            let (line, column) = module.place;
            findings.push(Finding {
                path: module.path,
                line,
                column,
                rule: ID,
                message: format!(
                    "module \"{}\" is named by no test under {TESTS} -- neither its id as a \
                     string nor its path {LIBRARY}::{}: no module without tests, and a module \
                     nothing names is one nothing exercises",
                    module.id,
                    module.name.join("::")
                ),
            });
        }
    }
    findings
}

/// The paths of the crate the tokens after `atomos_modules::` name, each
/// as its segments: one for a path, one for each leaf of a `use`'s groups.
/// Read from a stack, however deep the groups nest.
fn named(after: &[TokenTree]) -> Vec<Vec<String>> {
    let mut named = Vec::new();
    let mut groups: Vec<(Vec<String>, Vec<TokenTree>)> = Vec::new();
    walk(Vec::new(), after, &mut named, &mut groups);
    while let Some((prefix, piece)) = groups.pop() {
        walk(prefix, &piece, &mut named, &mut groups);
    }
    named
}

/// The path that `tokens` go on with after `prefix`: to its end, which is
/// a path named, or to a `{..}` group, each of whose comma-separated pieces
/// goes on from it.
fn walk(
    mut prefix: Vec<String>,
    tokens: &[TokenTree],
    named: &mut Vec<Vec<String>>,
    groups: &mut Vec<(Vec<String>, Vec<TokenTree>)>,
) {
    let mut at = 0;
    while let Some(TokenTree::Ident(segment)) = tokens.get(at) {
        prefix.push(unraw(segment));
        if !is_separator(tokens, at + 1) {
            break;
        }
        at += 3;
    }
    match tokens.get(at) {
        Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace => {
            groups.extend(
                pieces(group.stream())
                    .into_iter()
                    .map(|piece| (prefix.clone(), piece)),
            );
        }
        _ => named.push(prefix),
    }
}

/// The comma-separated pieces of a `use`'s group.
fn pieces(stream: TokenStream) -> Vec<Vec<TokenTree>> {
    let mut pieces = Vec::new();
    let mut piece = Vec::new();
    for token in stream {
        if is_punct(Some(&token), ',') {
            pieces.push(std::mem::take(&mut piece));
        } else {
            piece.push(token);
        }
    }
    pieces.push(piece);
    pieces
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{RULE, check, named};
    use crate::Tree;

    /// The paths `source`, the tokens after `atomos_modules::`, names.
    fn paths(source: &str) -> Vec<String> {
        let tokens: Vec<proc_macro2::TokenTree> = source
            .parse::<proc_macro2::TokenStream>()
            .expect("tokens")
            .into_iter()
            .collect();
        let mut said: Vec<String> = named(&tokens).iter().map(|path| path.join("::")).collect();
        said.sort();
        said
    }

    /// Each finding of `tree`: its path, line, column and message.
    fn found(tree: &Tree) -> Vec<String> {
        check(tree).iter().map(ToString::to_string).collect()
    }

    /// Verifies: REQ-CI-42. Technique: partition (a path, a group, a nested
    /// group with `self`, a raw identifier, an empty piece, a path cut
    /// short). Oracle: specification -- the Rust reference's use
    /// declarations: a group's leaves each go on from its prefix.
    #[test]
    fn a_use_s_groups_are_read_to_each_leaf_from_their_prefix() {
        assert_eq!(paths("time::ID"), ["time::ID"]);
        assert_eq!(paths("time;"), ["time"]);
        assert_eq!(
            paths("{account, backup::{self, Plan}, r#loop}"),
            ["account", "backup::Plan", "backup::self", "loop"]
        );
        assert_eq!(paths("{time,}"), ["", "time"]);
        assert_eq!(paths("time:: ;"), ["time"]);
        assert_eq!(paths(""), [""]);
    }

    /// Verifies: REQ-CI-42. Technique: partition (each of the rule's
    /// findings: a module named by nothing, by a comment alone, no module,
    /// a test that does not lex). Oracle: specification -- §7's "no module
    /// without tests" and the shell's messages.
    #[test]
    fn each_breaker_is_found_at_the_module_s_id_or_the_file_it_cannot_read() {
        let said: Vec<Vec<String>> = RULE
            .breakers
            .all()
            .iter()
            .map(|breaker| found(&breaker.tree()))
            .collect();
        let unnamed = "crates/atomos-modules/src/time.rs:1:11: module \"time\" is named by no test \
                       under crates/atomos-modules/tests/ -- neither its id as a string nor its \
                       path atomos_modules::time: no module without tests, and a module nothing \
                       names is one nothing exercises (C-INVENTORY-1)";
        assert_eq!(said[0], [unnamed]);
        assert_eq!(said[1], [unnamed]);
        assert_eq!(
            said[2],
            [
                "crates/atomos-modules/src/:0:0: holds no module -- no file declares `pub const ID: \
              ModuleId = ModuleId::new(\"<id>\");` -- and the test levels' rule reads them: a rule with nothing to \
              read holds nothing (\u{a7}10); point the rule at where the modules went, or remove \
              it with what it held (C-INVENTORY-1)"
            ]
        );
        // A test it cannot read is the one finding: what it names is not
        // known.
        assert_eq!(said[3].len(), 1, "{:?}", said[3]);
        assert!(
            said[3][0].starts_with(
                "crates/atomos-modules/tests/time.rs:0:0: is no Rust the rule can read"
            ),
            "{:?}",
            said[3]
        );
        // A module it cannot read is the one finding, as above.
        assert_eq!(said[4].len(), 1, "{:?}", said[4]);
        assert!(
            said[4][0]
                .starts_with("crates/atomos-modules/src/time.rs:0:0: is no Rust the rule can read"),
            "{:?}",
            said[4]
        );
    }

    /// Verifies: REQ-CI-42. Technique: partition (the shell's departures:
    /// a module in a `mod.rs`, a nested group's path, a byte string, a
    /// text file under `tests/`). Oracle: specification -- the Rust
    /// reference's module paths and string literals.
    #[test]
    fn a_module_is_named_by_the_code_and_not_by_the_text_around_it() {
        let tree = |test: (&str, &str)| {
            let mut tree = Tree::new();
            tree.insert(
                "crates/atomos-modules/src/backup/mod.rs",
                "pub const ID: ModuleId = ModuleId::new(\"backup\");\n",
            );
            tree.insert(
                "crates/atomos-modules/src/time.rs",
                "pub const ID: ModuleId = ModuleId::new(\"time\");\n",
            );
            tree.insert(test.0, test.1);
            check(&tree)
                .iter()
                .map(|finding| finding.path.clone())
                .collect::<Vec<_>>()
        };
        let both = [
            "crates/atomos-modules/src/backup/mod.rs",
            "crates/atomos-modules/src/time.rs",
        ];
        // The directory's name names a mod.rs's module.
        assert_eq!(
            tree((
                "crates/atomos-modules/tests/a.rs",
                "use atomos_modules::backup;\nconst T: &str = r\"time\";\n"
            )),
            [] as [&str; 0]
        );
        // A nested group's path is the nested module's, and a byte string
        // is no id.
        assert_eq!(
            tree((
                "crates/atomos-modules/tests/a.rs",
                "use atomos_modules::{systemd::time, x::backup};\nconst B: &[u8] = b\"time\";\n"
            )),
            both
        );
        // A golden case's text names nothing.
        assert_eq!(
            tree((
                "crates/atomos-modules/tests/golden/time/a.txt",
                "\"time\" \"backup\"\n"
            )),
            both
        );
        // Another crate's tests name nothing of this one.
        assert_eq!(
            tree((
                "crates/atomos-other/tests/a.rs",
                "use atomos_modules::{backup, time};\n"
            )),
            both
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-42. Technique: metamorphic. Oracle: invariant
        /// -- a test file added that names one module more takes that
        /// module's finding away and leaves every other.
        #[test]
        fn a_test_that_names_one_module_takes_its_finding_alone(
            // A module's name is an identifier: a keyword, `mod`, names
            // no module a crate can hold.
            ids in proptest::collection::btree_set(
                "[a-z]{1,8}".prop_filter("an identifier, no keyword", |id| {
                    syn::parse_str::<syn::Ident>(id).is_ok()
                }),
                1..6,
            ),
            pick in 0usize..6,
            by_path in any::<bool>(),
        ) {
            let mut tree = Tree::new();
            for id in &ids {
                tree.insert(
                    format!("crates/atomos-modules/src/{id}.rs"),
                    format!("pub const ID: ModuleId = ModuleId::new(\"{id}\");\n"),
                );
            }
            tree.insert("crates/atomos-modules/tests/none.rs", "#[test]\nfn f() {}\n");
            let before = check(&tree);
            prop_assert_eq!(before.len(), ids.len());
            let chosen = ids.iter().nth(pick % ids.len()).expect("one of them");
            let naming = if by_path {
                format!("use atomos_modules::{chosen}::ID;\n")
            } else {
                format!("const A: &str = \"{chosen}\";\n")
            };
            tree.insert("crates/atomos-modules/tests/one.rs", naming);
            let after = check(&tree);
            let expected: Vec<_> = before
                .into_iter()
                .filter(|finding| finding.path != format!("crates/atomos-modules/src/{chosen}.rs"))
                .collect();
            prop_assert_eq!(after, expected);
        }
    }
}
