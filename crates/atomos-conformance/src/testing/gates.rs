// SPDX-License-Identifier: Apache-2.0

//! §5d rule 33: a test that asks a program is ignored with the one reason,
//! `an oracle: needs <programs>, and the mechanism stage runs it`, which an
//! oracle group of the mechanism stage runs, and sits with its topic -- in
//! no file named `*_oracle.rs`. A measurement, run by hand, is the one
//! other form: `a measurement: run it with --ignored when <when>`. Any
//! other reason, and an ignore without one, is found unless
//! `ci/ignore-reasons.tsv` names the test with why; a row whose test has
//! one of the two forms now, or is gone, is found too, so that the list
//! only shrinks. A test that needs something outside the machine is behind
//! the feature named for it once per file -- `#![cfg(feature = "...")]`
//! before the file's first item, or `required-features` for a `harness =
//! false` target -- so a `cfg` or `cfg_attr` that names a feature anywhere
//! else in a file of a crate's `tests/` is found; `tests/golden/`, whose
//! Rust is a generator's output gated as the generator writes it, is not
//! held to that. A test of a `harness = false` target of the atomos Desktop
//! is ignored the same way, by `Test::ignored("<name>", "<reason>", ...)`
//! (decision 0104), in a file of a crate's `tests/`: its name and reason are
//! read from the call and held to the same two forms.
//!
//! The oracle groups are `ci/oracles.tsv`, which the mechanism stage runs:
//! an oracle test is named by a group of its crate that has no filter, or
//! by one whose filter is a part of the test's name, as cargo's filter
//! matches -- an oracle no group names is ignored and never run, a check
//! nobody notices losing (the review of 2026-12-16, finding 4).
//!
//! It ports `check_test_gates`, whose Python kept the literals in the text
//! it read, so as to read the harness's calls: here an `#[ignore]` or a
//! `cfg(feature` written in a string is none, where the check found it.
//! It departs from it besides in what its expressions did not see: a
//! reason written as a raw string, which it read as no ignore at all; a
//! feature named in a `cfg` after another predicate, `cfg(all(unix,
//! feature = "qemu"))`, which it read only where the feature came first;
//! and a reason with an escape, which is read as the compiler reads it. A
//! finding of an oracle no group names is at its ignore.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{Delimiter, Ident, Span, TokenStream, TokenTree};

use super::{crate_of, function_at, sources};
use crate::listed::Listed;
use crate::syntax::{is_punct, place, string_value, unraw, within_crate};
use crate::test_code::CRATES;
use crate::unsafety::{attribute, is_separator, streams};
use crate::{Case, Class, Finding, Reach, Rule, Set, Tree};

/// The paragraph.
const PARAGRAPH: &str = "\u{a7}5d rule 33";

/// The list of the exceptions, from the root.
const LIST: &str = "ci/ignore-reasons.tsv";

/// A row of the list, as its header writes it.
const FORM: &str = "<path>, a tab, the test, a tab, why it is ignored as neither an oracle nor \
                    a measurement";

/// The oracle groups of the mechanism stage, from the root.
const ORACLES: &str = "ci/oracles.tsv";

/// The oracle's reason, before its programs and after them.
const ORACLE: (&str, &str) = ("an oracle: needs ", ", and the mechanism stage runs it");

/// The measurement's reason, before what says when.
const MEASUREMENT: &str = "a measurement: run it with --ignored when ";

/// What an ignored test's finding asks for.
const FORMS: &str = "write #[ignore = \"an oracle: needs <programs>, and the mechanism stage \
                     runs it\"], or \"a measurement: run it with --ignored when <when>\"; any \
                     other reason is a row of ci/ignore-reasons.tsv with why";

/// A place in a file: its line and column, from one.
type Place = (usize, usize);

/// The groups the cases name: one of the crate `atomos-a` without a
/// filter, one of `atomos-b` with one.
const GROUPS: (&str, &str) = (
    ORACLES,
    "# The groups.\natomos-a\tmsgfmt\tmsgfmt compiles the catalogues\natomos-b\t/usr/bin/zdump unshare\tfilter: the_zone_\twhy\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    paragraph: PARAGRAPH,
    holds: "a test is ignored as an oracle an oracle group runs or as a measurement, and a \
            feature gates a whole file of tests/",
    // Positive (decision 0279): each ignore's reason is matched against its
    // two forms and the oracle groups, the list of the exceptions both
    // ways, and a feature's gate against the rule's written form.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[LIST, ORACLES],
    },
    places: &[CRATES, LIST, ORACLES],
    check,
    breakers: &[
        Case {
            name: "an ignore without a reason, and one for a reason of neither form",
            files: &[
                GROUPS,
                (
                    "crates/atomos-a/src/lib.rs",
                    "#[cfg(test)]\nmod tests {\n    #[test]\n    #[ignore]\n    fn a_b_c() {}\n\n    \
                     #[ignore = \"slow\"]\n    #[test]\n    fn d_e_f() {}\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a harnessed test ignored for a reason of neither form",
            files: &[
                GROUPS,
                (
                    "crates/atomos-a/tests/window.rs",
                    "fn main() {\n    run(&[Test::ignored(\"a_window_opens\", \"flaky\", opens)]);\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an oracle no group names",
            files: &[
                GROUPS,
                (
                    "crates/atomos-b/tests/zones.rs",
                    "#[test]\n#[ignore = \"an oracle: needs zdump, and the mechanism stage runs \
                     it\"]\nfn every_place_s_offset() {}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "rows whose test has a form now or is gone, and a row without its reason",
            files: &[
                GROUPS,
                (
                    LIST,
                    "crates/atomos-a/src/lib.rs\ta_b_c\twhy\ncrates/atomos-a/src/lib.rs\tgone\twhy\n\
                     crates/atomos-a/src/lib.rs\tlater\n",
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "#[test]\n#[ignore = \"a measurement: run it with --ignored when asked\"]\n\
                     fn a_b_c() {}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a file of oracle tests of its own",
            files: &[GROUPS, ("crates/atomos-a/tests/keys_oracle.rs", "")],
            links: &[],
        },
        Case {
            name: "a feature's gate below the file's first item",
            files: &[
                GROUPS,
                (
                    "crates/atomos-a/tests/qemu.rs",
                    "#![cfg(unix)]\nuse std::fs;\n#[cfg_attr(not(feature = \"qemu\"), ignore)]\n\
                     #[test]\nfn a_machine_boots() {}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an oracle group without its columns, and no groups at all",
            files: &[(ORACLES, "atomos-a\tmsgfmt\n")],
            links: &[],
        },
        Case {
            name: "no oracle groups",
            files: &[("crates/atomos-a/src/lib.rs", "fn f() {}\n")],
            links: &[],
        },
        Case {
            name: "a file the lexer refuses",
            files: &[GROUPS, ("crates/atomos-a/src/lib.rs", "fn f() { \"open }")],
            links: &[],
        },
        Case {
            name: "a group that gives no reason, and one that gives another's",
            files: &[
                (
                    ORACLES,
                    "atomos-a\tmsgfmt\t-\natomos-b\tnft\tthe tool reads it\n\
                     atomos-c\tip\tthe tool reads it\n",
                ),
                ("crates/atomos-a/src/lib.rs", "fn f() {}\n"),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "oracles a group names, a measurement, a listed reason, a harnessed oracle, a \
               file's gate, a golden, and ignores in comments and strings",
        files: &[
            GROUPS,
            (
                LIST,
                "# The exceptions.\ncrates/atomos-a/src/lib.rs\tneeds_root\twhy\n",
            ),
            (
                "crates/atomos-a/src/lib.rs",
                "// #[ignore]\nconst S: &str = \"#[ignore = \\\"slow\\\"] #[cfg(feature = \\\"x\\\")]\";\n\
                 #[cfg(test)]\nmod tests {\n    #[test]\n    #[ignore = \"an oracle: needs msgfmt, \
                 and the mechanism stage runs it\"]\n    fn msgfmt_agrees() {}\n\n    #[test]\n    \
                 #[ignore = \"a measurement: run it with --ignored when the disk is new\"]\n    \
                 fn the_disk_is_fast() {}\n\n    #[test]\n    #[ignore = \"root\"]\n    \
                 fn needs_root() {}\n\n    #[cfg(feature = \"kms\")]\n    mod kms {}\n\n    \
                 fn other() { Test::ignored(\"x\", \"y\", z); }\n}\n",
            ),
            (
                "crates/atomos-b/tests/zones.rs",
                "#![cfg(feature = \"network\")]\n#![cfg(unix)]\n#[test]\n#[ignore = \"an oracle: \
                 needs zdump, and the mechanism stage runs it\"]\nfn the_zone_of_every_place() {}\n\
                 fn main() {\n    Test::ignored(\"the_zone_s_name\", \"an oracle: needs zdump, and \
                 the mechanism stage runs it\", f);\n    Test::ignored(\"not a name\", \"y\", f);\n    \
                 Test::ignored(\"x\", REASON, f);\n}\n#[ignore = 1]\nfn odd() {}\n",
            ),
            (
                "crates/atomos-b/tests/golden/a/out.rs",
                "use x;\n#[cfg(feature = \"kms\")]\nfn f() {}\n",
            ),
        ],
        links: &[],
    }],
};

/// The form an ignore's reason has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// An oracle's: the mechanism stage runs it.
    Oracle,
    /// A measurement's: run by hand.
    Measurement,
}

/// The form `reason` has, where it is one of the two, word for word: on
/// one line, the programs or the time said, starting with a character that
/// is no whitespace.
fn form(reason: &str) -> Option<Form> {
    let said = |rest: &str| {
        !reason.contains('\n') && rest.starts_with(|first: char| !first.is_whitespace())
    };
    let (before, after) = ORACLE;
    if let Some(programs) = reason
        .strip_prefix(before)
        .and_then(|rest| rest.strip_suffix(after))
        && said(programs)
    {
        return Some(Form::Oracle);
    }
    reason
        .strip_prefix(MEASUREMENT)
        .filter(|when| said(when))
        .map(|_| Form::Measurement)
}

/// An oracle group of the mechanism stage.
#[derive(Debug)]
struct Group {
    /// Its crate.
    crate_name: String,
    /// The filter that names its tests; empty where it runs every oracle
    /// test of its crate.
    filter: String,
}

/// The oracle groups of `tree`, and the findings for a row that lacks a
/// column, or for the list's absence.
fn groups(tree: &Tree) -> (Vec<Group>, Vec<Finding>) {
    let Some(bytes) = tree.file(ORACLES) else {
        return (
            Vec::new(),
            vec![Finding {
                path: ORACLES.to_owned(),
                line: 0,
                column: 0,
                rule: PARAGRAPH,
                message: "is no file of the tree, and every oracle test is held to it: restore \
                          the oracle groups"
                    .to_owned(),
            }],
        );
    };
    let mut groups = Vec::new();
    let mut findings = Vec::new();
    let text = std::str::from_utf8(bytes).unwrap_or_else(|why| {
        findings.push(Finding {
            path: ORACLES.to_owned(),
            line: 0,
            column: 0,
            rule: PARAGRAPH,
            message: format!("is no UTF-8 text ({why}): write the oracle groups as text"),
        });
        ""
    });
    let mut given: BTreeMap<&str, usize> = BTreeMap::new();
    for (index, row) in text.lines().enumerate() {
        if row.is_empty() || row.starts_with('#') {
            continue;
        }
        let columns: Vec<&str> = row.split('\t').collect();
        // The filter is the keyed column `filter: <filter>`, which a group
        // of every oracle test of its crate leaves out.
        let read = match columns.as_slice() {
            [crate_name, programs, why] => Some((*crate_name, *programs, "", *why)),
            [crate_name, programs, filter, why] => filter
                .strip_prefix("filter: ")
                .filter(|filter| !filter.is_empty())
                .map(|filter| (*crate_name, *programs, filter, *why)),
            _ => None,
        };
        if let Some((crate_name, programs, filter, why)) = read
            && !crate_name.is_empty()
            && !programs.is_empty()
            && !why.is_empty()
        {
            groups.push(Group {
                crate_name: crate_name.to_owned(),
                filter: filter.to_owned(),
            });
            let said = |message: String| Finding {
                path: ORACLES.to_owned(),
                line: index + 1,
                column: 0,
                rule: PARAGRAPH,
                message,
            };
            let why = why.trim();
            if why == "-" {
                findings.push(said(
                    "gives its group no reason: say what its programs hold the tests to".to_owned(),
                ));
            } else if let Some(first) = given.get(why) {
                findings.push(said(format!(
                    "gives the reason line {first} gives: say what this group's programs hold \
                     its tests to, as no other group says it"
                )));
            } else {
                given.insert(why, index + 1);
            }
        } else {
            findings.push(Finding {
                path: ORACLES.to_owned(),
                line: index + 1,
                column: 0,
                rule: PARAGRAPH,
                message: "is no oracle group: write <crate>, a tab, the programs, a tab, \
                          `filter: ` and the filter and a tab where it names some tests, why"
                    .to_owned(),
            });
        }
    }
    (groups, findings)
}

/// A test ignored.
#[derive(Debug)]
struct Ignored {
    /// Its name; `?` where the ignore stands on no function.
    name: String,
    /// Its reason, where it gives one.
    reason: Option<String>,
    /// Where the ignore is.
    at: Span,
}

/// Every test `tokens` ignore: by `#[ignore]` or `#[ignore = "..."]`, and,
/// where the file is `harnessed`, by the Desktop harness's
/// `Test::ignored("<name>", "<reason>", ...)`.
fn ignored(tokens: TokenStream, harnessed: bool) -> Vec<Ignored> {
    let mut found = Vec::new();
    for stream in streams(tokens) {
        for at in 0..stream.len() {
            found.extend(ignore_at(&stream, at));
            if harnessed {
                found.extend(harness_call(&stream, at));
            }
        }
    }
    found
}

/// The test the attribute at `at` of `stream` ignores, where it is
/// `#[ignore]`, or `#[ignore = "..."]` with a string's reason.
fn ignore_at(stream: &[TokenTree], at: usize) -> Option<Ignored> {
    let (false, body) = attribute(stream, at)? else {
        return None;
    };
    let reason = match body.as_slice() {
        [TokenTree::Ident(word)] if word == "ignore" => None,
        [TokenTree::Ident(word), equals, literal]
            if word == "ignore" && is_punct(Some(equals), '=') =>
        {
            Some(string_value(literal)?)
        }
        _ => return None,
    };
    Some(Ignored {
        name: function_at(stream, at + 2)
            .as_ref()
            .map_or_else(|| "?".to_owned(), unraw),
        reason,
        at: stream[at].span(),
    })
}

/// The test the call `Test::ignored("<name>", "<reason>", ...)` at `at` of
/// `stream` ignores, where one starts there and names its test by a word.
fn harness_call(stream: &[TokenTree], at: usize) -> Option<Ignored> {
    let is_word = |token: Option<&TokenTree>, word: &str| matches!(token, Some(TokenTree::Ident(ident)) if ident == word);
    if !(is_word(stream.get(at), "Test")
        && is_separator(stream, at + 1)
        && is_word(stream.get(at + 3), "ignored"))
    {
        return None;
    }
    let Some(TokenTree::Group(arguments)) = stream.get(at + 4) else {
        return None;
    };
    let arguments: Vec<TokenTree> = arguments.stream().into_iter().collect();
    let name = string_value(arguments.first()?)?;
    let reason = string_value(arguments.get(2)?)?;
    let word = !name.is_empty()
        && name
            .chars()
            .all(|each| each.is_alphanumeric() || each == '_');
    (word && is_punct(arguments.get(1), ',')).then(|| Ignored {
        name,
        reason: Some(reason),
        at: stream[at].span(),
    })
}

/// Whether `predicate`, a `cfg`'s, names a feature anywhere in it.
fn names_a_feature(predicate: &[TokenTree]) -> bool {
    predicate.iter().any(|token| match token {
        TokenTree::Ident(word) => word == "feature",
        TokenTree::Group(group) => names_a_feature(&group.stream().into_iter().collect::<Vec<_>>()),
        _ => false,
    })
}

/// Every `cfg` and `cfg_attr` below the first item of the file of `tokens`
/// -- past its inner attributes -- whose predicate names a feature.
fn feature_gates(tokens: TokenStream) -> Vec<Ident> {
    let file: Vec<TokenTree> = tokens.into_iter().collect();
    let mut head = 0;
    while let Some((true, _)) = attribute(&file, head) {
        head += 3;
    }
    let below: TokenStream = file.into_iter().skip(head).collect();
    let mut found = Vec::new();
    for stream in streams(below) {
        for (at, token) in stream.iter().enumerate() {
            let (TokenTree::Ident(word), Some(TokenTree::Group(group))) =
                (token, stream.get(at + 1))
            else {
                continue;
            };
            if group.delimiter() != Delimiter::Parenthesis {
                continue;
            }
            let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
            let predicate = if word == "cfg" {
                arguments.as_slice()
            } else if word == "cfg_attr" {
                let comma = arguments
                    .iter()
                    .position(|token| is_punct(Some(token), ','))
                    .unwrap_or(arguments.len());
                &arguments[..comma]
            } else {
                continue;
            };
            if names_a_feature(predicate) {
                found.push(word.clone());
            }
        }
    }
    found
}

/// A finding of the rule at `at` of the file at `path`.
fn finding(path: &str, (line, column): Place, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule: PARAGRAPH,
        message,
    }
}

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let (listed, mut findings) = Listed::read(tree, LIST, 2, PARAGRAPH, FORM);
    let (groups, unread) = groups(tree);
    findings.extend(unread);
    let (files, unreadable) = sources(tree, PARAGRAPH, |_| true);
    findings.extend(unreadable);
    let mut excepted: Vec<Vec<String>> = Vec::new();
    let mut formed: BTreeSet<Vec<String>> = BTreeSet::new();
    for (path, tokens) in files {
        let inside = within_crate(path);
        let tests = inside.starts_with("tests/");
        for Ignored { name, reason, at } in ignored(tokens.clone(), tests) {
            let key = vec![path.to_owned(), name.clone()];
            match reason.as_deref().and_then(form) {
                Some(found) => {
                    let crate_name = crate_of(path);
                    let named = groups.iter().any(|group| {
                        group.crate_name == crate_name && name.contains(group.filter.as_str())
                    });
                    if found == Form::Oracle && !named {
                        findings.push(finding(
                            path,
                            place(at),
                            format!(
                                "ignores {name} as an oracle the mechanism stage runs, and no \
                                 oracle group of {ORACLES} names it: add a row of {crate_name}, \
                                 the programs it needs and the test's name or a part of it"
                            ),
                        ));
                    }
                    formed.insert(key);
                }
                None if listed.admits(&[path, &name]) => excepted.push(key),
                None => {
                    let said = match reason.as_deref() {
                        Some(reason) if !reason.is_empty() => format!("for \"{reason}\""),
                        _ => "without a reason".to_owned(),
                    };
                    findings.push(finding(
                        path,
                        place(at),
                        format!("ignores {name} {said}: {FORMS}"),
                    ));
                }
            }
        }
        if !tests || inside.starts_with("tests/golden/") {
            continue;
        }
        if path.ends_with("_oracle.rs") {
            findings.push(finding(
                path,
                (0, 0),
                "keeps oracle tests in a file of their own: move them into the file of their \
                 topic, where an oracle test sits with its topic"
                    .to_owned(),
            ));
        }
        for gate in feature_gates(tokens) {
            findings.push(finding(
                path,
                place(gate.span()),
                "gates by a feature below the file's first item: gate the whole file, \
                 #![cfg(feature = \"...\")] at its head, or a harness = false target with \
                 required-features"
                    .to_owned(),
            ));
        }
    }
    findings.extend(listed.unused(tree, &excepted, PARAGRAPH, |key| {
        let named: Vec<&str> = key.iter().rev().map(String::as_str).collect();
        let now = if formed.contains(key) {
            "whose reason has one of the two forms now"
        } else {
            "which ignores no such test"
        };
        format!("lists {}, {now}", named.join(" in "))
    }));
    findings
}

#[cfg(test)]
mod tests {
    use proc_macro2::TokenTree;
    use proptest::prelude::*;

    use super::{FORMS, Form, PARAGRAPH, RULE, check, form, harness_call};
    use crate::Tree;
    use crate::syntax::lexed;

    /// Each finding of `tree`, as it is said, in order.
    fn found(tree: &Tree) -> Vec<String> {
        let mut said: Vec<String> = check(tree).iter().map(ToString::to_string).collect();
        said.sort();
        said
    }

    /// A finding at `at`, saying `said`, as the rule says it.
    fn said(at: &str, said: &str) -> String {
        format!("{at}: {said} ({PARAGRAPH})")
    }

    /// Verifies: REQ-CI-42. Technique: partition (each failure kind of
    /// `check_test_gates`, and the oracle groups' list absent or broken).
    /// Oracle: specification -- `check_test_gates`'s findings on the same
    /// files.
    #[test]
    fn each_breaker_is_found_as_the_legacy_check_found_it() {
        let lib = "crates/atomos-a/src/lib.rs";
        let list = "ci/ignore-reasons.tsv";
        let gate = "gates by a feature below the file's first item: gate the whole file, \
                    #![cfg(feature = \"...\")] at its head, or a harness = false target with \
                    required-features";
        let shrinks = "take the row out, the list only shrinks";
        let expected: Vec<Vec<String>> = vec![
            vec![
                said(
                    &format!("{lib}:4:5"),
                    &format!("ignores a_b_c without a reason: {FORMS}"),
                ),
                said(
                    &format!("{lib}:7:5"),
                    &format!("ignores d_e_f for \"slow\": {FORMS}"),
                ),
            ],
            vec![said(
                "crates/atomos-a/tests/window.rs:2:11",
                &format!("ignores a_window_opens for \"flaky\": {FORMS}"),
            )],
            vec![said(
                "crates/atomos-b/tests/zones.rs:2:1",
                "ignores every_place_s_offset as an oracle the mechanism stage runs, and no \
                 oracle group of ci/oracles.tsv names it: add a row of atomos-b, the programs it \
                 needs and the test's name or a part of it",
            )],
            vec![
                said(
                    &format!("{list}:1:0"),
                    &format!(
                        "lists a_b_c in {lib}, whose reason has one of the two forms now: \
                         {shrinks}"
                    ),
                ),
                said(
                    &format!("{list}:2:0"),
                    &format!("lists gone in {lib}, which ignores no such test: {shrinks}"),
                ),
                said(
                    &format!("{list}:3:0"),
                    &format!(
                        "lists {lib} without all of its columns: write <path>, a tab, the test, \
                         a tab, why it is ignored as neither an oracle nor a measurement"
                    ),
                ),
                said(
                    &format!("{list}:3:0"),
                    &format!("lists later in {lib}, which ignores no such test: {shrinks}"),
                ),
            ],
            vec![said(
                "crates/atomos-a/tests/keys_oracle.rs:0:0",
                "keeps oracle tests in a file of their own: move them into the file of their \
                 topic, where an oracle test sits with its topic",
            )],
            vec![said("crates/atomos-a/tests/qemu.rs:3:3", gate)],
            vec![
                said(
                    "ci/oracles.tsv:1:0",
                    "is no oracle group: write <crate>, a tab, the programs, a tab, `filter: ` and \
                     the filter and a tab where it names some tests, why",
                ),
                said(
                    "crates/:0:0",
                    "holds no Rust file to read: nothing to read is no pass",
                ),
            ],
            vec![said(
                "ci/oracles.tsv:0:0",
                "is no file of the tree, and every oracle test is held to it: restore the oracle \
                 groups",
            )],
            vec![said(
                &format!("{lib}:0:0"),
                "is no Rust the rule can read (line 1, column 10: cannot parse string into token \
                 stream; the compiler refuses it too)",
            )],
            vec![
                said(
                    "ci/oracles.tsv:1:0",
                    "gives its group no reason: say what its programs hold the tests to",
                ),
                said(
                    "ci/oracles.tsv:3:0",
                    "gives the reason line 2 gives: say what this group's programs hold its \
                     tests to, as no other group says it",
                ),
            ],
        ];
        let found: Vec<Vec<String>> = RULE
            .breakers
            .iter()
            .map(|case| found(&case.tree()))
            .collect();
        assert_eq!(found, expected);
    }

    /// Verifies: REQ-CI-42. Technique: fault-injection. Oracle:
    /// specification -- oracle groups the rule cannot read fail closed.
    #[test]
    fn oracle_groups_that_are_no_text_are_a_finding() {
        let mut tree = Tree::new();
        tree.insert("ci/oracles.tsv", b"atomos-a\tnft\t\xff\t-\n".as_slice());
        tree.insert("crates/atomos-a/src/lib.rs", "fn f() {}\n");
        let found = found(&tree);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with("ci/oracles.tsv:0:0: is no UTF-8 text"),
            "{found:?}"
        );
    }

    /// Verifies: REQ-CI-42. Technique: partition (a group of every oracle
    /// test, one with its filter keyed, a fourth column without the key, a
    /// key without a filter, a fifth column). Oracle: specification -- the
    /// list's declared columns, `[filter:]` a column a row may have.
    #[test]
    fn a_filter_is_the_column_its_key_names() {
        let mut tree = Tree::new();
        tree.insert(
            "ci/oracles.tsv",
            "atomos-a\tmsgfmt\tthe catalogues\natomos-b\tnft\tfilter: rules_\tthe rules\n\
             atomos-c\tip\trules_\tthe routes\natomos-d\tip\tfilter: \tthe links\n\
             atomos-e\tip\tfilter: a\tthe names\textra\n",
        );
        tree.insert(
            "crates/atomos-b/src/lib.rs",
            "#[test]\n#[ignore = \"an oracle: needs nft, and the mechanism stage runs it\"]\n\
             fn the_rules_load() {}\n",
        );
        let found = found(&tree);
        let lines: Vec<&str> = found
            .iter()
            .map(|finding| finding.split(": ").next().unwrap_or_default())
            .collect();
        assert_eq!(
            lines,
            [
                "ci/oracles.tsv:3:0",
                "ci/oracles.tsv:4:0",
                "ci/oracles.tsv:5:0"
            ],
            "{found:?}"
        );
    }

    /// Verifies: REQ-CI-42. Technique: boundary (each form word for word,
    /// empty where its programs or time go, starting with a space, over two
    /// lines, the oracle's ending twice). Oracle: specification -- rule 33's
    /// two forms, the legacy check's expressions `an oracle: needs \S.*, and
    /// the mechanism stage runs it` and `a measurement: run it with
    /// --ignored when \S.*`.
    #[test]
    fn a_reason_has_a_form_only_word_for_word() {
        for (reason, expected) in [
            (
                "an oracle: needs msgfmt, and the mechanism stage runs it",
                Some(Form::Oracle),
            ),
            (
                "an oracle: needs a, and the mechanism stage runs it, and the mechanism stage \
                 runs it",
                Some(Form::Oracle),
            ),
            ("an oracle: needs , and the mechanism stage runs it", None),
            ("an oracle: needs  x, and the mechanism stage runs it", None),
            (
                "an oracle: needs x\ny, and the mechanism stage runs it",
                None,
            ),
            ("an oracle: needs x, and the oracle stage runs it", None),
            (
                "a measurement: run it with --ignored when asked",
                Some(Form::Measurement),
            ),
            ("a measurement: run it with --ignored when ", None),
            ("a measurement: run it with --ignored when \tasked", None),
            ("a measurement: run it with --ignored when asked\n", None),
            ("slow", None),
        ] {
            assert_eq!(form(reason), expected, "{reason}");
        }
    }

    /// Verifies: REQ-CI-42. Technique: partition (the call whole; its
    /// path alone, another path, no arguments, a name that is no word, a
    /// reason that is no literal, a separator that is no comma). Oracle:
    /// specification -- the legacy check's expression
    /// `Test::ignored\(\s*"(\w+)"\s*,\s*"(...)"`.
    #[test]
    fn a_harness_call_is_read_only_whole() {
        for (source, expected) in [
            ("Test::ignored(\"a_b\", \"why\", f)", Some(("a_b", "why"))),
            ("Test::ignored;", None),
            ("Test::new(\"a_b\", \"why\", f)", None),
            ("Other::ignored(\"a_b\", \"why\", f)", None),
            ("Test::ignored()", None),
            ("Test::ignored(\"a b\", \"why\", f)", None),
            ("Test::ignored(\"\", \"why\", f)", None),
            ("Test::ignored(\"a_b\", WHY, f)", None),
            ("Test::ignored(\"a_b\"; \"why\")", None),
        ] {
            let (_, tokens) = lexed("a.rs", source.as_bytes(), "\u{a7}0").expect("Rust");
            let stream: Vec<TokenTree> = tokens.into_iter().collect();
            let found = harness_call(&stream, 0);
            assert_eq!(
                found.as_ref().map(|called| (
                    called.name.as_str(),
                    called.reason.as_deref().unwrap_or("-")
                )),
                expected,
                "{source}"
            );
        }
    }

    /// Verifies: REQ-CI-42. Technique: partition (the departures the module
    /// names: a raw string's reason, a feature after another predicate, an
    /// escape; and the gates and calls the check passed: `cfg!`, a
    /// `cfg_attr`'s attribute, a `target_feature`, a call outside tests/).
    /// Oracle: specification -- rule 33 as CONTRIBUTING.md writes it.
    #[test]
    fn what_the_legacy_expressions_did_not_see_is_read_as_the_compiler_reads_it() {
        let mut tree = Tree::new();
        tree.insert(super::GROUPS.0, super::GROUPS.1);
        tree.insert(
            "crates/atomos-a/tests/a.rs",
            "#![cfg(feature = \"x\")]\nfn f() {\n    if cfg!(feature = \"x\") {}\n}\n\
             #[cfg(all(unix, feature = \"qemu\"))]\nfn g() {}\n\
             #[cfg_attr(unix, doc = \"feature\")]\n#[cfg(target_feature = \"avx2\")]\nfn h() {}\n\
             #[cfg_attr(any(feature = \"kms\"), ignore)]\nfn i() {}\n\
             #[cfg[feature]]\nfn j() {}\n\
             #[test]\n#[ignore = r\"slow\"]\nfn a_raw_reason() {}\n\
             #[test]\n#[ignore = \"a measurement: run it with --ignored when \\\"asked\\\"\"]\n\
             fn an_escaped_reason() {}\n\
             #[ignore]\nstruct NoFunction;\n",
        );
        let gate = "gates by a feature below the file's first item: gate the whole file, \
                    #![cfg(feature = \"...\")] at its head, or a harness = false target with \
                    required-features";
        let a = "crates/atomos-a/tests/a.rs";
        assert_eq!(
            found(&tree),
            [
                said(&format!("{a}:10:3"), gate),
                said(
                    &format!("{a}:15:1"),
                    &format!("ignores a_raw_reason for \"slow\": {FORMS}"),
                ),
                said(
                    &format!("{a}:20:1"),
                    &format!("ignores ? without a reason: {FORMS}")
                ),
                said(&format!("{a}:5:3"), gate),
            ]
        );
    }

    proptest! {
        /// Verifies: REQ-CI-42. Technique: property. Oracle: invariant --
        /// any text in a file of the tests is read without a panic, and
        /// every finding is of that file.
        #[test]
        fn any_text_is_read_without_a_panic(text in ".{0,300}") {
            let mut tree = Tree::new();
            tree.insert(super::GROUPS.0, super::GROUPS.1);
            tree.insert("crates/atomos-a/tests/a.rs", text.as_bytes());
            for finding in check(&tree) {
                prop_assert_eq!(finding.path, "crates/atomos-a/tests/a.rs");
            }
        }

        /// Verifies: REQ-CI-42. Technique: metamorphic. Oracle: invariant --
        /// a file whose oracle a group names, added to a tree, leaves its
        /// findings as they were.
        #[test]
        fn a_named_oracle_added_changes_no_finding(
            // Every breaker that holds Rust of the crates, to which one
            // more file is no more than that.
            index in proptest::sample::select(vec![0usize, 1, 2, 3, 4, 5, 7, 8]),
        ) {
            let base = RULE.breakers[index].tree();
            let mut grown = base.clone();
            grown.insert(
                "crates/atomos-z/src/lib.rs",
                "#[test]\n#[ignore = \"a measurement: run it with --ignored when asked\"]\n\
                 fn another_crate_s_measurement_is_run_by_hand() {}\n",
            );
            prop_assert_eq!(check(&grown), check(&base));
        }
    }
}
