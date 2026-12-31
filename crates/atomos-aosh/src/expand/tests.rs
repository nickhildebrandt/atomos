// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/expand.rs`; upstream's tests grouped by topic and
//! named by what they show, and tests added.
//!
//! The tests of expansion, by topic: braces, wildcards, variables, command
//! substitutions, the home directory, the completion of paths and the
//! display of values; fish 4.10.0's own tests of `src/expand.rs` among them.

use std::cell::Cell;
use std::collections::BTreeSet;

use atomos_aosh_common::{UnescapeFlags, UnescapeStringStyle, unescape_string};
use atomos_aosh_feature_flags::{FeatureFlag, with_overridden_feature};
use atomos_aosh_widestring::ANY_STRING;
use rand::rngs::SmallRng;

use super::{
    ExpandFlags, ExpandResultCode, expand_braces, expand_escape_string, expand_escape_variable,
    expand_one, expand_string, expand_tilde, expand_to_command_and_args, expand_to_receiver,
    replace_home_directory_with_tilde,
};
use crate::{
    abbrs::{self, Abbreviation, with_abbrs, with_abbrs_mut},
    complete::{CompletionList, CompletionReceiver},
    env::{EnvMode, EnvStackSetResult},
    operation_context::{EXPANSION_LIMIT_DEFAULT, OperationContext, no_cancel},
    parse_constants::ParseErrorList,
    parser::{Parser, ParserEnvSetMode},
    prelude::*,
    tests::prelude::*,
};

/// The words `items` name, as the Shell's strings.
fn wide(items: &[&str]) -> Vec<WString> {
    items.iter().map(|item| WString::from(*item)).collect()
}

/// Expand `input` with `flags` in `parser`: how it ended, the words in
/// their order and the errors' texts.
fn expand_in(
    parser: &mut Parser,
    input: &str,
    flags: ExpandFlags,
) -> (ExpandResultCode, Vec<WString>, Vec<WString>) {
    let mut output = CompletionList::new();
    let mut errors = ParseErrorList::new();
    let ctx =
        &mut OperationContext::foreground(parser, Box::new(no_cancel), EXPANSION_LIMIT_DEFAULT);
    let result = expand_string(
        WString::from(input),
        &mut output,
        flags,
        ctx,
        Some(&mut errors),
    );
    (
        result.result,
        output.into_iter().map(|c| c.completion).collect(),
        errors.into_iter().map(|error| error.text).collect(),
    )
}

/// The words `input` expands to in `parser`, where its expansion succeeds.
fn words(parser: &mut Parser, input: &str) -> Vec<WString> {
    let (result, words, errors) = expand_in(parser, input, ExpandFlags::default());
    assert_eq!(result, ExpandResultCode::Ok, "{input}: {errors:?}");
    words
}

/// The words `input` expands to with no parser, variable or command: what
/// braces and wildcards alone make of it.
fn words_alone(input: &str) -> Vec<WString> {
    let mut output = CompletionList::new();
    let mut errors = ParseErrorList::new();
    let result = expand_string(
        WString::from(input),
        &mut output,
        ExpandFlags::FAIL_ON_CMDSUBST,
        &mut OperationContext::empty(),
        Some(&mut errors),
    );
    assert!(
        matches!(
            result.result,
            ExpandResultCode::Ok | ExpandResultCode::WildcardNoMatch
        ),
        "{input}: {errors:?}"
    );
    output.into_iter().map(|c| c.completion).collect()
}

/// A parser with a scope of the local variables given.
fn parser_with(variables: &[(&str, &[&str])]) -> TestParser {
    let mut parser = TestParser::new();
    parser.vars().push(true);
    for (name, values) in variables {
        let set = parser.set_var(
            &WString::from(*name),
            ParserEnvSetMode::new(EnvMode::LOCAL),
            wide(values),
        );
        assert_eq!(set, EnvStackSetResult::Ok, "setting {name}");
    }
    parser
}

mod braces {
    use std::rc::Rc;

    use rand::RngExt as _;

    use super::{
        Cell, ExpandFlags, ExpandResultCode, SmallRng, UnescapeFlags, UnescapeStringStyle,
        expand_braces, property, unescape_string, wide, words_alone,
    };
    use crate::{
        builtins::STATUS_EXPAND_ERROR, complete::CompletionReceiver,
        operation_context::OperationContext, parse_constants::ParseErrorList, prelude::*,
    };

    /// Verifies: REQ-SHELL-47. Technique: partition. Oracle: reference.
    ///
    /// fish 4.10.0's `tests/checks/braces.fish` and `doc_src/language.rst`
    /// (Brace expansion) give each word and its expansion.
    #[test]
    fn a_brace_list_expands_into_its_elements_in_order() {
        let cases: &[(&str, &[&str])] = &[
            ("x-{1,2}", &["x-1", "x-2"]),
            ("a{b,c,d}e", &["abe", "ace", "ade"]),
            ("input.{c,h,txt}", &["input.c", "input.h", "input.txt"]),
            ("file{,.bak}", &["file", "file.bak"]),
            ("{,,/usr}/bin", &["/bin", "/bin", "/usr/bin"]),
            ("foo-{1,2{3,4}}", &["foo-1", "foo-23", "foo-24"]),
            (
                "foo-{bar, baz-{far, faz}}",
                &["foo-bar", "foo-baz-far", "foo-baz-faz"],
            ),
            (
                "foo-{bar, baz-{far ,faz}}",
                &["foo-bar", "foo-baz-far", "foo-baz-faz"],
            ),
            ("foo-{,,,}", &["foo-", "foo-", "foo-", "foo-"]),
            ("foo-{,\\,,}", &["foo-", "foo-,", "foo-"]),
            ("{a, hello\nwo  rld }", &["a", "hello\nwo  rld"]),
        ];
        for (input, expected) in cases {
            assert_eq!(words_alone(input), wide(expected), "{input}");
        }
    }

    /// Verifies: REQ-SHELL-47. Technique: partition. Oracle: reference.
    ///
    /// fish 4.10.0's `tests/checks/braces.fish` and `doc_src/language.rst`:
    /// a pair with no comma (or variable) between its braces is no list.
    #[test]
    fn a_brace_pair_without_a_comma_stays_literal_text() {
        let cases: &[(&str, &[&str])] = &[
            ("x-{1}", &["x-{1}"]),
            ("foo-{}", &["foo-{}"]),
            ("HEAD@{2}", &["HEAD@{2}"]),
            ("{{a,b}}", &["{a}", "{b}"]),
            ("foo-{{},{}}", &["foo-{}", "foo-{}"]),
            ("foo-{{a},{}}", &["foo-{a}", "foo-{}"]),
            ("foo-{\"\"}", &["foo-{}"]),
            (".{  foo  bar  }.", &[".{  foo  bar  }."]),
            ("{hello\nworld}", &["{hello\nworld}"]),
        ];
        for (input, expected) in cases {
            assert_eq!(words_alone(input), wide(expected), "{input}");
        }
    }

    /// Verifies: REQ-SHELL-47. Technique: partition. Oracle: specification.
    ///
    /// A closing brace without its opening one is no word the tokenizer
    /// passes (fish 4.10.0's `tests/checks/expansion.fish`, "Unexpected
    /// '}' for unopened brace"); where expansion meets it all the same it
    /// refuses the word, and refuses an unclosed brace outside completion.
    #[test]
    fn an_unbalanced_brace_is_refused_as_mismatched() {
        for input in ["a}b,c{", "a{b,c"] {
            let mut output = CompletionReceiver::new(EXPANSION_LIMIT);
            let mut list = ParseErrorList::new();
            let result = expand_braces(
                unescaped(input),
                ExpandFlags::default(),
                &OperationContext::empty(),
                &mut output,
                &mut Some(&mut list),
            );
            assert_eq!(result.result, ExpandResultCode::Error, "{input}");
            let texts: Vec<WString> = list.into_iter().map(|error| error.text).collect();
            assert_eq!(texts, wide(&["Mismatched braces"]), "{input}");
            assert!(output.take().is_empty(), "{input}");
        }
    }

    /// Verifies: REQ-SHELL-52. Technique: partition. Oracle: specification.
    ///
    /// A word being completed may lack its closing brace: completion goes on
    /// with the element the person is typing, as if they had closed the list
    /// after it (fish 4.10.0 `doc_src/interactive.rst`, Tab Completion
    /// completes the token at the cursor).
    #[test]
    fn an_unclosed_brace_is_completed_from_its_last_element() {
        for (input, expected) in [("a{b,c", "ac"), ("a{bc", "abc")] {
            let mut output = CompletionReceiver::new(EXPANSION_LIMIT);
            let result = expand_braces(
                unescaped(input),
                ExpandFlags {
                    for_completions: true,
                    ..ExpandFlags::default()
                },
                &OperationContext::empty(),
                &mut output,
                &mut None,
            );
            assert_eq!(result.result, ExpandResultCode::Ok, "{input}");
            let words: Vec<WString> = output.take().into_iter().map(|c| c.completion).collect();
            assert_eq!(words, wide(&[expected]), "{input}");
        }
    }

    /// `groups` brace lists of two elements in a row after an `x`, unescaped:
    /// a word of 2 to the power of `groups` words.
    fn doubling(groups: usize) -> WString {
        unescaped(&format!("x{}", "{a,b}".repeat(groups)))
    }

    /// A context of no variables whose cancellation is asked through
    /// `polls`, counting each question, and is answered yes from the
    /// `cancel_from`th on.
    fn polled(polls: &Rc<Cell<usize>>, cancel_from: usize) -> OperationContext<'static> {
        let mut ctx = OperationContext::empty();
        let polls = Rc::clone(polls);
        ctx.cancel_checker = Box::new(move || {
            polls.set(polls.get() + 1);
            polls.get() >= cancel_from
        });
        ctx
    }

    /// Verifies: REQ-SHELL-500 (S2-03; aoshf1's fuzz finding). Technique:
    /// boundary (30 lists, 2^30 words, against a bound of 1,024).
    /// Oracle: specification (`doc_src/language.rst`: an expansion past
    /// the limit is refused, "Expansion produced too many results"); the
    /// work done is counted by the cancellation's polls, one per element.
    #[test]
    fn braces_past_the_limit_are_refused_once_and_their_work_ends_there() {
        let polls = Rc::new(Cell::new(0));
        let ctx = polled(&polls, usize::MAX);
        let mut output = CompletionReceiver::new(EXPANSION_LIMIT);
        let mut list = ParseErrorList::new();
        let result = expand_braces(
            doubling(30),
            ExpandFlags::default(),
            &ctx,
            &mut output,
            &mut Some(&mut list),
        );
        assert_eq!(result.result, ExpandResultCode::Error);
        assert_eq!(result.status, STATUS_EXPAND_ERROR);
        let texts: Vec<WString> = list.into_iter().map(|error| error.text).collect();
        assert_eq!(texts, wide(&["Expansion produced too many results"]));
        // A depth-first walk to the limit's next word visits each of the
        // words before it and the lists above them: at most twice the
        // words, and the 30 lists of the way down.
        let bound = 2 * (EXPANSION_LIMIT + 1) + 2 * 30;
        assert!(
            (EXPANSION_LIMIT..=bound).contains(&polls.get()),
            "{} polls",
            polls.get()
        );
    }

    /// Verifies: REQ-SHELL-500 (S2-03). Technique: state-transition
    /// (cancelled at the 100th element). Oracle: specification (a
    /// cancelled expansion ends, `ExpandResultCode::Cancel`).
    #[test]
    fn a_cancelled_brace_expansion_ends_at_once() {
        let polls = Rc::new(Cell::new(0));
        let ctx = polled(&polls, 100);
        let mut output = CompletionReceiver::new(EXPANSION_LIMIT);
        let result = expand_braces(
            doubling(30),
            ExpandFlags::default(),
            &ctx,
            &mut output,
            &mut None,
        );
        assert_eq!(result.result, ExpandResultCode::Cancel);
        assert_eq!(polls.get(), 100);
        assert!(output.take().len() < 100);
    }

    /// The receiver's bound in these tests: far above what they expand to.
    const EXPANSION_LIMIT: usize = 1024;

    /// `input` unescaped as expansion unescapes a word, its braces made
    /// the internal characters `expand_braces` reads.
    fn unescaped(input: &str) -> WString {
        unescape_string(
            &WString::from(input),
            UnescapeStringStyle::Script(UnescapeFlags {
                special: true,
                incomplete: true,
                ..Default::default()
            }),
        )
        .unwrap()
    }

    /// A part of a generated word: a letter, a brace list of two elements or
    /// more, or a brace pair around one word, which stays literal.
    #[derive(Debug)]
    enum Part {
        Letter(char),
        List(Vec<Vec<Part>>),
        Literal(Vec<Part>),
    }

    /// A word of `1..=4` parts; deeper than 3 only letters.
    fn draw_word(rng: &mut SmallRng, depth: u32, allow_empty: bool) -> Vec<Part> {
        let low = usize::from(!allow_empty);
        (0..rng.random_range(low..=3))
            .map(|_| draw_part(rng, depth))
            .collect()
    }

    fn draw_part(rng: &mut SmallRng, depth: u32) -> Part {
        let choice = if depth >= 3 {
            0
        } else {
            rng.random_range(0..6)
        };
        match choice {
            0..=2 => Part::Letter(['a', 'b', 'c'][rng.random_range(0..3)]),
            3 | 4 => Part::List(
                (0..rng.random_range(2..=3))
                    .map(|_| draw_word(rng, depth + 1, true))
                    .collect(),
            ),
            _ => Part::Literal(draw_word(rng, depth + 1, true)),
        }
    }

    /// The word as a person types it.
    fn render(word: &[Part]) -> String {
        word.iter()
            .map(|part| match part {
                Part::Letter(c) => c.to_string(),
                Part::List(elements) => format!(
                    "{{{}}}",
                    elements
                        .iter()
                        .map(|element| render(element))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                Part::Literal(inner) => format!("{{{}}}", render(inner)),
            })
            .collect()
    }

    /// The reference expansion, from `doc_src/language.rst` (Brace
    /// expansion, Combining lists): a list gives each element's words in
    /// order, a pair without a comma keeps its braces around its words, and
    /// the parts of a word combine in all combinations, the first varying
    /// fastest ("`$a$b` ... same as `{x,y,z}{1,2,3}`: x1 y1 z1 x2 y2 z2 x3 y3
    /// z3").
    fn reference(word: &[Part]) -> Vec<String> {
        word.iter().fold(vec![String::new()], |prefixes, part| {
            let options: Vec<String> = match part {
                Part::Letter(c) => vec![c.to_string()],
                Part::List(elements) => elements
                    .iter()
                    .flat_map(|element| reference(element))
                    .collect(),
                Part::Literal(inner) => reference(inner)
                    .into_iter()
                    .map(|w| format!("{{{w}}}"))
                    .collect(),
            };
            options
                .iter()
                .flat_map(|option| {
                    prefixes
                        .iter()
                        .map(move |prefix| format!("{prefix}{option}"))
                })
                .collect()
        })
    }

    /// Verifies: REQ-SHELL-47. Technique: property. Oracle: reference.
    ///
    /// The reference is the model of `reference`, written from fish
    /// 4.10.0's `doc_src/language.rst`, never from this module.
    #[test]
    fn generated_brace_words_expand_as_the_reference_model_says() {
        property(
            "generated_brace_words_expand_as_the_reference_model_says",
            |rng| draw_word(rng, 0, false),
            |word| {
                let input = render(word);
                let expected: Vec<WString> = reference(word)
                    .iter()
                    .map(|w| WString::from(w.as_str()))
                    .collect();
                let actual = words_alone(&input);
                if actual == expected {
                    Ok(())
                } else {
                    Err(format!(
                        "{input:?}: expanded to {actual:?}, the reference says {expected:?}"
                    ))
                }
            },
        );
    }
}

mod wildcards {
    use rand::RngExt as _;

    use super::{
        BTreeSet, ExpandFlags, ExpandResultCode, FeatureFlag, SmallRng, expand_in, property, wide,
        with_overridden_feature, words_alone,
    };
    use crate::{prelude::*, tests::prelude::*};

    /// A directory of files and directories made for one test, removed when
    /// it ends.
    struct Tree {
        root: atomos_syscall_process::temporary::TemporaryDirectory,
    }

    impl Tree {
        /// A tree of the entries given, relative paths, a directory where it
        /// ends with `/`.
        fn of(entries: &[&str]) -> Tree {
            let root = crate::tests::prelude::scratch_directory();
            for entry in entries {
                let path = root.path().join(entry);
                if entry.ends_with('/') {
                    std::fs::create_dir_all(&path).unwrap();
                } else {
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    std::fs::write(&path, []).unwrap();
                }
            }
            Tree { root }
        }

        /// The tree's directory, ending with `/`.
        fn prefix(&self) -> String {
            format!("{}/", self.root.path().to_str().unwrap())
        }

        /// The words `pattern`, relative to the tree, expands to, made
        /// relative again.
        fn expand(&self, pattern: &str) -> Vec<String> {
            let prefix = self.prefix();
            words_alone(&format!("{prefix}{pattern}"))
                .into_iter()
                .map(|word| word.to_string().strip_prefix(&prefix).unwrap().to_owned())
                .collect()
        }

        /// The words `pattern` expands to where the tree is the current
        /// directory, as a person who went there with `cd` sees them.
        fn expand_here(&self, pattern: &str) -> BTreeSet<String> {
            let mut parser = TestParser::new();
            let mut pushed = vec![];
            parser.pushd(&mut pushed, self.root.path().to_str().unwrap());
            let (result, words, errors) = expand_in(&mut parser, pattern, ExpandFlags::default());
            parser.popd(&mut pushed);
            assert_eq!(result, ExpandResultCode::Ok, "{pattern}: {errors:?}");
            words.iter().map(ToString::to_string).collect()
        }
    }

    /// The tree of fish 4.10.0's expansion test.
    const EXPANSION_TREE: &[&str] = &[
        ".foo",
        "bb/x",
        "bar",
        "bax/xxx",
        "baz/xxx",
        "baz/yyy",
        "lol/nub/q",
        "lol/nub/zzz",
        "aaa/",
        "aaa2/x",
    ];

    /// Verifies: REQ-SHELL-48. Technique: partition. Oracle: specification.
    ///
    /// `doc_src/language.rst` (Wildcards): `*` matches within one name, `**`
    /// descends, and a hidden name is matched only by a pattern with a dot
    /// in its place, never `.` or `..` (fish-shell issue 270).
    #[test]
    fn wildcards_match_names_and_descend_as_documented() {
        let tree = Tree::of(EXPANSION_TREE);
        let cases: &[(&str, &[&str])] = &[
            (".*", &[".foo"]),
            ("./.*", &["./.foo"]),
            ("*/xxx", &["bax/xxx", "baz/xxx"]),
            ("*z/xxx", &["baz/xxx"]),
            ("**z/xxx", &["baz/xxx"]),
            ("**/q", &["lol/nub/q"]),
            (
                "b**",
                &[
                    "bar", "bax", "bax/xxx", "baz", "baz/xxx", "baz/yyy", "bb", "bb/x",
                ],
            ),
            ("b*/", &["bax/", "baz/", "bb/"]),
            ("b**/", &["bax/", "baz/", "bb/"]),
        ];
        for (pattern, expected) in cases {
            let actual: BTreeSet<String> = tree.expand(pattern).into_iter().collect();
            let expected: BTreeSet<String> =
                expected.iter().map(|path| (*path).to_owned()).collect();
            assert_eq!(actual, expected, "{pattern}");
        }
    }

    /// Verifies: REQ-SHELL-48. Technique: scenario. Oracle: reference.
    ///
    /// fish 4.10.0's `tests/checks/glob.fish`: hidden names only by a dot,
    /// a trailing slash only directories, `**` at any depth (and a literal
    /// `**/` in the same directory too, fish-shell issue 7222), a link loop
    /// only once. A symbolic link to a directory, which fish descended as a
    /// directory of its own, is not descended into under `**`
    /// (REQ-SHELL-503, S2-05: the coordinator's answer to S2's Q1).
    #[test]
    fn fish_s_glob_checks_hold() {
        let _serial = serial();
        test_init();
        let names = |paths: &[&str]| -> BTreeSet<String> {
            paths.iter().map(|path| (*path).to_owned()).collect()
        };

        let tree = Tree::of(&[".hidden", "visible", "abc1", "abc2/"]);
        assert_eq!(tree.expand_here("*"), names(&["abc1", "abc2", "visible"]));
        assert_eq!(tree.expand_here(".*"), names(&[".hidden"]));
        assert_eq!(tree.expand_here("*/"), names(&["abc2/"]));

        let tree = Tree::of(&["dir1/child1/anyfile", "dir2/"]);
        std::os::unix::fs::symlink("../dir1/child1", tree.root.path().join("dir2/link2")).unwrap();
        assert_eq!(
            tree.expand_here("**/anyfile"),
            names(&["dir1/child1/anyfile"])
        );

        let tree = Tree::of(&["dir1/child2/grandchild1/differentfile"]);
        std::os::unix::fs::symlink(
            "../../child2/grandchild1",
            tree.root.path().join("dir1/child2/grandchild1/link2"),
        )
        .unwrap();
        assert_eq!(
            tree.expand_here("**/differentfile"),
            names(&["dir1/child2/grandchild1/differentfile"])
        );

        let tree = Tree::of(&["dir_a1/dir_a2/dir_a3/file_a", "dir_b1/dir_b2/dir_b3/file_b"]);
        let cases: &[(&str, &[&str])] = &[
            (
                "**/file_*",
                &["dir_a1/dir_a2/dir_a3/file_a", "dir_b1/dir_b2/dir_b3/file_b"],
            ),
            ("**a3/file_*", &["dir_a1/dir_a2/dir_a3/file_a"]),
            (
                "**",
                &[
                    "dir_a1",
                    "dir_a1/dir_a2",
                    "dir_a1/dir_a2/dir_a3",
                    "dir_a1/dir_a2/dir_a3/file_a",
                    "dir_b1",
                    "dir_b1/dir_b2",
                    "dir_b1/dir_b2/dir_b3",
                    "dir_b1/dir_b2/dir_b3/file_b",
                ],
            ),
            (
                "**/",
                &[
                    "dir_a1/",
                    "dir_a1/dir_a2/",
                    "dir_a1/dir_a2/dir_a3/",
                    "dir_b1/",
                    "dir_b1/dir_b2/",
                    "dir_b1/dir_b2/dir_b3/",
                ],
            ),
            (
                "**a2/**",
                &["dir_a1/dir_a2/dir_a3", "dir_a1/dir_a2/dir_a3/file_a"],
            ),
        ];
        for (pattern, expected) in cases {
            assert_eq!(tree.expand_here(pattern), names(expected), "{pattern}");
        }

        let tree = Tree::of(&["bar", "foo/bar"]);
        assert_eq!(tree.expand_here("**/bar"), names(&["bar", "foo/bar"]));
    }

    /// Verifies: REQ-SHELL-48. Technique: partition. Oracle: specification.
    ///
    /// A word without a wildcard is no pattern, and keeps its slashes.
    #[test]
    fn a_word_without_a_wildcard_is_kept_as_written() {
        let tree = Tree::of(EXPANSION_TREE);
        assert_eq!(tree.expand("////baz/xxx"), ["////baz/xxx"]);
        assert_eq!(tree.expand("missing"), ["missing"]);
    }

    /// Verifies: REQ-SHELL-48. Technique: partition. Oracle: specification.
    ///
    /// `doc_src/language.rst`: "Wildcard matches are sorted case
    /// insensitively ... naturally sorted, so that the strings '1' '5' and
    /// '12' would be sorted like 1, 5, 12."
    #[test]
    fn wildcard_matches_are_sorted_naturally_and_ignoring_case() {
        let tree = Tree::of(&["12", "5", "1", "B", "a", "c"]);
        assert_eq!(tree.expand("*"), ["1", "5", "12", "a", "B", "c"]);
    }

    /// Verifies: REQ-SHELL-48. Technique: partition. Oracle: specification.
    ///
    /// `doc_src/language.rst`: where a wildcard matches nothing, the
    /// expansion gives no word and says so, for its caller to refuse the
    /// command or to give no argument.
    #[test]
    fn a_wildcard_that_matches_nothing_gives_no_word() {
        let _serial = serial();
        test_init();
        let tree = Tree::of(EXPANSION_TREE);
        let mut parser = TestParser::new();
        let pattern = format!("{}nothing*", tree.prefix());
        let (result, words, errors) = expand_in(&mut parser, &pattern, ExpandFlags::default());
        assert_eq!(result, ExpandResultCode::WildcardNoMatch);
        assert!(words.is_empty() && errors.is_empty());
    }

    /// Verifies: REQ-SHELL-48. Technique: partition. Oracle: specification.
    ///
    /// `?` is one character but `/` where the `qmark-noglob` feature is off,
    /// and itself where it is on (its default).
    #[test]
    fn a_question_mark_globs_only_where_its_feature_is_off() {
        let tree = Tree::of(&["ab", "ac", "abc", ".a"]);
        with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, false, || {
            let actual: BTreeSet<String> = tree.expand("a?").into_iter().collect();
            assert_eq!(actual, ["ab", "ac"].map(String::from).into());
            assert_eq!(tree.expand("?a"), Vec::<String>::new());
        });
        with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, true, || {
            assert_eq!(tree.expand("a?"), ["a?"]);
        });
    }

    /// Verifies: REQ-SHELL-48. Technique: partition. Oracle: reference.
    ///
    /// Skipping wildcards (as `set`'s and completion's callers ask) gives
    /// them back as `?` and `*`, a recursive `**` as one `*`, as fish 4.10.0
    /// does.
    #[test]
    fn skipped_wildcards_come_back_as_question_marks_and_stars() {
        let _serial = serial();
        test_init();
        let mut parser = TestParser::new();
        let flags = ExpandFlags {
            skip_wildcards: true,
            ..ExpandFlags::default()
        };
        let (result, words, _) = expand_in(&mut parser, "a*b**c", flags);
        assert_eq!(result, ExpandResultCode::Ok);
        assert_eq!(
            words,
            wide(&["a*b*c"]),
            "a recursive wildcard comes back as one `*`"
        );
        with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, false, || {
            let (_, words, _) = expand_in(&mut parser, "a?", flags);
            assert_eq!(words, wide(&["a?"]));
        });
    }

    /// One generated case: a tree of entries (relative paths, `true` for a
    /// directory) and a pattern.
    #[derive(Debug)]
    struct GlobCase {
        entries: Vec<(String, bool)>,
        pattern: String,
    }

    /// The names a generated directory holds some of.
    const NAMES: [&str; 5] = ["a", "b", "ab", "ba", ".a"];

    fn draw_entries(
        rng: &mut SmallRng,
        parent: &str,
        depth: u32,
        entries: &mut Vec<(String, bool)>,
    ) {
        for name in NAMES {
            if rng.random_range(0..2) == 0 {
                continue;
            }
            let path = format!("{parent}{name}");
            let is_dir = depth < 2 && rng.random_range(0..5) < 2;
            entries.push((path.clone(), is_dir));
            if is_dir {
                draw_entries(rng, &format!("{path}/"), depth + 1, entries);
            }
        }
    }

    fn draw_segment(rng: &mut SmallRng) -> String {
        match rng.random_range(0..8) {
            0 => "**".to_owned(),
            1 | 2 => NAMES[rng.random_range(0..NAMES.len())].to_owned(),
            _ => {
                let mut segment = String::new();
                if rng.random_range(0..5) == 0 {
                    segment.push('.');
                }
                for _ in 0..rng.random_range(1..=3) {
                    let token = ['a', 'b', '*', '?'][rng.random_range(0..4)];
                    // `**` inside a segment is no case of this model.
                    if !(token == '*' && segment.ends_with('*')) {
                        segment.push(token);
                    }
                }
                segment
            }
        }
    }

    fn draw_glob_case(rng: &mut SmallRng) -> GlobCase {
        let mut entries = vec![];
        draw_entries(rng, "", 0, &mut entries);
        let pattern = (0..rng.random_range(1..=3))
            .map(|_| draw_segment(rng))
            .collect::<Vec<_>>()
            .join("/");
        GlobCase { entries, pattern }
    }

    /// Whether `name` matches the segment `segment` (no `**` in it): `*`
    /// any characters, `?` one, a hidden name only where the segment begins
    /// with its dot (`doc_src/language.rst`, Wildcards).
    fn name_matches(segment: &[char], name: &[char]) -> bool {
        if name.first() == Some(&'.') && segment.first() != Some(&'.') {
            return false;
        }
        glob(segment, name)
    }

    /// Whether `pattern` matches all of `name`: `*` any characters, `?` one.
    fn glob(pattern: &[char], name: &[char]) -> bool {
        match pattern.split_first() {
            None => name.is_empty(),
            Some(('*', rest)) => (0..=name.len()).any(|skip| glob(rest, &name[skip..])),
            Some(('?', rest)) => !name.is_empty() && glob(rest, &name[1..]),
            Some((c, rest)) => name.first() == Some(c) && glob(rest, &name[1..]),
        }
    }

    /// Whether the path's components match the segments, by the
    /// documentation: `**` alone matches one or more names that are not
    /// hidden, and as an intermediate segment none as well.
    fn components_match(segments: &[String], components: &[&str]) -> bool {
        let Some((segment, rest)) = segments.split_first() else {
            return components.is_empty();
        };
        if segment == "**" {
            let visible = |c: &&str| !c.starts_with('.');
            if rest.is_empty() {
                return !components.is_empty() && components.iter().all(visible);
            }
            return components_match(rest, components)
                || (components.len() > 1
                    && visible(&components[0])
                    && components_match(segments, &components[1..]));
        }
        let Some((first, others)) = components.split_first() else {
            return false;
        };
        let segment: Vec<char> = segment.chars().collect();
        let first: Vec<char> = first.chars().collect();
        name_matches(&segment, &first)
            && (rest.is_empty() == others.is_empty())
            && components_match(rest, others)
    }

    /// The reference expansion of the case: a pattern without a wildcard
    /// is itself, one with a wildcard every entry it matches.
    fn glob_reference(case: &GlobCase) -> BTreeSet<String> {
        if !case.pattern.contains(['*', '?']) {
            return [case.pattern.clone()].into();
        }
        let segments: Vec<String> = case.pattern.split('/').map(str::to_owned).collect();
        case.entries
            .iter()
            .filter(|(path, _)| components_match(&segments, &path.split('/').collect::<Vec<_>>()))
            .map(|(path, _)| path.clone())
            .collect()
    }

    /// Verifies: REQ-SHELL-48. Technique: property. Oracle: reference.
    ///
    /// Generated patterns over generated trees expand to what the model of
    /// `glob_reference`, written from fish 4.10.0's `doc_src/language.rst`,
    /// says, each path once.
    #[test]
    fn generated_patterns_expand_over_generated_trees_as_the_model_says() {
        with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, false, || {
            property(
                "generated_patterns_expand_over_generated_trees_as_the_model_says",
                draw_glob_case,
                |case| {
                    let entries: Vec<String> = case
                        .entries
                        .iter()
                        .map(|(path, is_dir)| {
                            if *is_dir {
                                format!("{path}/")
                            } else {
                                path.clone()
                            }
                        })
                        .collect();
                    let tree = Tree::of(&entries.iter().map(String::as_str).collect::<Vec<_>>());
                    let actual = tree.expand(&case.pattern);
                    let unique: BTreeSet<String> = actual.iter().cloned().collect();
                    if unique.len() != actual.len() {
                        return Err(format!("a path given twice: {actual:?}"));
                    }
                    let expected = glob_reference(case);
                    if unique == expected {
                        Ok(())
                    } else {
                        Err(format!(
                            "expanded to {unique:?}, the model says {expected:?}"
                        ))
                    }
                },
            );
        });
    }
}

mod variables {
    use rand::RngExt as _;

    use super::{ExpandFlags, ExpandResultCode, SmallRng, expand_in, parser_with, wide, words};
    use crate::{
        history::{History, HistoryId, MemoryHistoryId},
        prelude::*,
        tests::prelude::*,
    };

    /// Verifies: REQ-SHELL-49. Technique: partition. Oracle: specification.
    ///
    /// `doc_src/language.rst` (Variable expansion, Combining lists): each
    /// element its own word, combined with the text and lists around it.
    #[test]
    fn a_list_expands_to_one_word_per_element_combined_with_its_neighbours() {
        let _serial = serial();
        test_init();
        let mut parser = parser_with(&[
            ("foo", &["x", "y", "z"]),
            ("a", &["x", "y", "z"]),
            ("b", &["1", "2", "3"]),
            ("c", &[]),
            ("WORD", &["cat"]),
        ]);
        let cases: &[(&str, &[&str])] = &[
            ("$foo", &["x", "y", "z"]),
            ("1$foo", &["1x", "1y", "1z"]),
            (
                "$a$b",
                &["x1", "y1", "z1", "x2", "y2", "z2", "x3", "y3", "z3"],
            ),
            (
                "{good,bad}\" \"$foo",
                &["good x", "bad x", "good y", "bad y", "good z", "bad z"],
            ),
            ("{$c}word", &[]),
            ("\"$c\"word", &["word"]),
            ("$nonexistentvariable", &[]),
            ("\"$WORD\"s", &["cats"]),
            ("{$WORD}s", &["cats"]),
        ];
        for (input, expected) in cases {
            assert_eq!(words(&mut parser, input), wide(expected), "{input}");
        }
    }

    /// Verifies: REQ-SHELL-49. Technique: partition. Oracle: specification.
    ///
    /// `doc_src/language.rst` (Quoting variables): a quoted variable is
    /// one word, its elements joined by spaces, a path variable's by colons,
    /// an empty or missing one the empty string.
    #[test]
    fn a_quoted_variable_is_one_word_joined_by_its_delimiter() {
        let _serial = serial();
        test_init();
        let mut parser = parser_with(&[
            ("foo", &["1", "2", "3"]),
            ("MYPATH", &["/a", "/b"]),
            ("empty", &[]),
        ]);
        let cases: &[(&str, &[&str])] = &[
            ("\"$foo\"", &["1 2 3"]),
            ("\"$MYPATH\"", &["/a:/b"]),
            ("\"$empty\"", &[""]),
            ("\"$missing\"", &[""]),
            ("x\"$missing\"y", &["xy"]),
            ("\"$empty$foo\"", &["1 2 3"]),
            ("\"$foo[1]$foo[3]\"", &["13"]),
            ("\"$$missing\"", &[""]),
            ("", &[""]),
        ];
        for (input, expected) in cases {
            assert_eq!(words(&mut parser, input), wide(expected), "{input}");
        }
    }

    /// Verifies: REQ-SHELL-49. Technique: boundary. Oracle: specification.
    ///
    /// `doc_src/language.rst` (Slices): every example of the section, its
    /// lists made variables.
    #[test]
    fn slices_select_elements_and_ranges_as_documented() {
        let _serial = serial();
        test_init();
        let ten = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "10"];
        let mut parser = parser_with(&[
            ("var", &["one", "two", "three", "four"]),
            ("ten", &ten),
            ("five", &["1", "2", "3", "4", "5"]),
            ("one", &["one"]),
            ("index", &["2"]),
            ("letters", &["a", "b", "c", "d"]),
            ("n", &["-3"]),
        ]);
        let cases: &[(&str, &[&str])] = &[
            ("$var[2]", &["two"]),
            ("$var[1..3]", &["one", "two", "three"]),
            ("$ten[1 2 3]", &["1", "2", "3"]),
            ("$ten[2..5]", &["2", "3", "4", "5"]),
            ("$ten[7..]", &["7", "8", "9", "10"]),
            ("$ten[..2]", &["1", "2"]),
            ("$ten[2..5 1..3]", &["2", "3", "4", "5", "1", "2", "3"]),
            (
                "$ten[-1..1]",
                &["10", "9", "8", "7", "6", "5", "4", "3", "2", "1"],
            ),
            ("$one[2..-1]", &[]),
            ("$one[-3..1]", &[]),
            ("$five[2..16]", &["2", "3", "4", "5"]),
            ("$five[17..18]", &[]),
            ("$five[2..-2]", &["2", "3", "4"]),
            ("$five[2..-16]", &[]),
            ("$five[-2..1]", &["4", "3", "2", "1"]),
            ("$five[-16..2]", &[]),
            ("$five[ 2 .. 3 ]", &["2", "3"]),
            ("$five[9]", &[]),
            ("$five[-9]", &[]),
            ("$letters[$index]", &["b"]),
            ("$ten[$n..-1]", &["8", "9", "10"]),
            ("$missing[1]", &[]),
        ];
        for (input, expected) in cases {
            assert_eq!(words(&mut parser, input), wide(expected), "{input}");
        }
    }

    /// Verifies: REQ-SHELL-49. Technique: partition. Oracle: specification.
    ///
    /// `doc_src/language.rst` (Dereferencing variables): every example.
    #[test]
    fn a_variable_named_by_a_variable_is_expanded_from_the_inside_out() {
        let _serial = serial();
        test_init();
        let mut parser = parser_with(&[
            ("listone", &["1", "2", "3"]),
            ("listtwo", &["4", "5", "6"]),
            ("var", &["listone", "listtwo"]),
            ("list", &["1", "2", "3", "4", "5"]),
            ("name", &["list"]),
        ]);
        let cases: &[(&str, &[&str])] = &[
            ("$$var", &["1", "2", "3", "4", "5", "6"]),
            ("$$var[1]", &["1", "2", "3"]),
            ("$$var[2][3]", &["6"]),
            ("$$var[..][2]", &["2", "5"]),
            ("$$name[1]", &["1", "2", "3", "4", "5"]),
            ("$$name[1..-1][1..3]", &["1", "2", "3"]),
        ];
        for (input, expected) in cases {
            assert_eq!(words(&mut parser, input), wide(expected), "{input}");
        }
    }

    /// Verifies: REQ-SHELL-49. Technique: decision-table. Oracle: reference.
    ///
    /// fish 4.10.0's `tests/checks/expansion.fish` ("Test expansion of
    /// variables"): a dereference, quoted or not, with or without a
    /// prefix, over a variable that is missing, empty, holds the empty
    /// string, names an empty, a one- or a two-element list.
    #[test]
    fn dereferences_expand_as_fish_s_checks_say() {
        type Table<'t> = &'t [(&'t str, &'t [&'t str])];
        let _serial = serial();
        test_init();
        let forms = ["\"$$foo\"", "$$foo", "\"prefix$$foo\"", "prefix$$foo"];
        let scenarios: &[(Table, [&[&str]; 4])] = &[
            (&[("foo", &[])], [&[""], &[], &["prefix"], &[]]),
            (&[("foo", &[""])], [&[""], &[], &["prefix"], &[]]),
            (
                &[("foo", &["bar"]), ("bar", &[])],
                [&[""], &[], &["prefix"], &[]],
            ),
            (
                &[("foo", &["bar"]), ("bar", &["baz"])],
                [&["baz"], &["baz"], &["prefixbaz"], &["prefixbaz"]],
            ),
            (
                &[("foo", &["bar"]), ("bar", &["baz", "quux"])],
                [
                    &["baz quux"],
                    &["baz", "quux"],
                    &["prefixbaz quux"],
                    &["prefixbaz", "prefixquux"],
                ],
            ),
            (
                &[
                    ("foo", &["bar", "fooer", "fooest"]),
                    ("bar", &["baz", "quux"]),
                    ("fooer", &[]),
                    ("fooest", &[]),
                ],
                [
                    &["baz quux fooer fooest"],
                    &["baz", "quux"],
                    &["prefixbaz quux fooer fooest"],
                    &["prefixbaz", "prefixquux"],
                ],
            ),
            (
                &[
                    ("foo", &["bar", "fooer", "fooest"]),
                    ("bar", &["baz", "quux"]),
                    ("fooer", &[""]),
                    ("fooest", &[]),
                ],
                [
                    &["baz quux fooer fooest"],
                    &["baz", "quux", ""],
                    &["prefixbaz quux fooer fooest"],
                    &["prefixbaz", "prefixquux", "prefix"],
                ],
            ),
            (
                &[
                    ("foo", &["bar", "", "fooest"]),
                    ("bar", &["baz", "quux"]),
                    ("fooest", &[]),
                ],
                [
                    &["baz quux  fooest"],
                    &["baz", "quux"],
                    &["prefixbaz quux  fooest"],
                    &["prefixbaz", "prefixquux"],
                ],
            ),
        ];
        for (variables, expected) in scenarios {
            let mut parser = parser_with(variables);
            for (input, expected) in forms.iter().zip(expected) {
                assert_eq!(
                    words(&mut parser, input),
                    wide(expected),
                    "{input} with {variables:?}"
                );
            }
        }
    }

    /// Verifies: REQ-SHELL-49. Technique: boundary. Oracle: reference.
    ///
    /// fish 4.10.0's `tests/checks/expansion.fish` ("Slices"): slices past
    /// either end of a list, of an empty list, quoted or not, and an index
    /// taken from a slice of another list.
    #[test]
    fn slices_past_a_list_s_ends_expand_as_fish_s_checks_say() {
        let _serial = serial();
        test_init();
        let mut parser = parser_with(&[
            ("foo", &["bar", "", "fooest"]),
            ("empty", &[]),
            ("abc", &["a", "b", "c"]),
            ("outer", &["out1", "out2"]),
            ("inner", &["1", "2"]),
            ("IFS", &["\n \t"]),
        ]);
        let cases: &[(&str, &[&str])] = &[
            ("$foo[-5..2]", &[]),
            ("$foo[-2..-1]", &["", "fooest"]),
            ("$foo[-10..-5]", &[]),
            ("(printf '%s\\n' $foo)[-5..2]", &[]),
            ("(printf '%s\\n' $foo)[-2..-1]", &["", "fooest"]),
            ("(printf '%s\\n' $foo)[-10..-5]", &[]),
            ("\"$empty[1]\"", &[""]),
            ("$empty[1]", &[]),
            ("\"$empty[-1]\"", &[""]),
            ("$empty[-1]", &[]),
            ("\"$empty[2]\"", &[""]),
            ("$empty[2]", &[]),
            ("\"$empty[1 2]\"", &[""]),
            ("$empty[1 2]", &[]),
            ("\"$empty[2 1]\"", &[""]),
            ("$empty[2 1]", &[]),
            ("$abc[17]", &[]),
            ("$abc[-17]", &[]),
            ("$abc[17..18]", &[]),
            ("$abc[4..-2]", &[]),
            ("$outer[$inner[2]]", &["out2"]),
            ("$outer[$inner[2..1]]", &["out2", "out1"]),
        ];
        for (input, expected) in cases {
            assert_eq!(words(&mut parser, input), wide(expected), "{input}");
        }
    }

    /// The elements of a list of `size` a slice `[first..last]` selects,
    /// by their positions, read off the language's rules rather than
    /// computed as the expander does: a negative index counts from the
    /// list's end (`doc_src/language.rst`, Slices); a range runs from its
    /// first end to its last, backwards where only its first end is
    /// negative or both are of one sign and the first is the greater, and
    /// selects those of the list's positions it passes (none where it is
    /// forced to run away from its last end).
    fn selected_positions(size: i64, first: i64, last: i64) -> Vec<i64> {
        let position = |index: i64| {
            if index > 0 {
                i128::from(index)
            } else {
                i128::from(size) + i128::from(index) + 1
            }
        };
        let (from, to) = (position(first), position(last));
        let backwards = if (first > 0) == (last > 0) {
            from > to
        } else {
            first < 0
        };
        // A range forced the other way than its ends lie passes nothing.
        let passed = |k: i64| {
            let k = i128::from(k);
            if backwards {
                to <= k && k <= from
            } else {
                from <= k && k <= to
            }
        };
        let mut positions: Vec<i64> = (1..=size).filter(|&k| passed(k)).collect();
        if backwards {
            positions.reverse();
        }
        positions
    }

    /// Verifies: REQ-SHELL-501 (S2-04). Technique: boundary (each end at
    /// `i64::MIN`, past the start, -1, 1, the last, past the end and
    /// `i64::MAX`, in both directions). Oracle: specification
    /// (`selected_positions`: the positions a range passes, of the list's).
    #[test]
    fn a_range_s_ends_anywhere_select_only_the_list_s_elements() {
        let _serial = serial();
        test_init();
        let letters = ["a", "b", "c"];
        let mut parser = parser_with(&[("abc", &letters)]);
        let ends = [i64::MIN, -4, -1, 1, 3, 4, i64::MAX];
        for first in ends {
            for last in ends {
                let expected: Vec<&str> = selected_positions(3, first, last)
                    .into_iter()
                    .map(|k| letters[usize::try_from(k - 1).unwrap()])
                    .collect();
                let input = format!("$abc[{first}..{last}]");
                assert_eq!(words(&mut parser, &input), wide(&expected), "{input}");
            }
        }
    }

    /// Verifies: REQ-SHELL-501 (S2-04). Technique: property (lists of 0 to
    /// 6 elements, ends from -9 to 9). Oracle: specification
    /// (`selected_positions`).
    #[test]
    fn generated_ranges_select_as_the_language_s_rules_say() {
        let _serial = serial();
        test_init();
        let values = ["1", "2", "3", "4", "5", "6"];
        property(
            "generated_ranges_select_as_the_language_s_rules_say",
            |rng| {
                let end = |rng: &mut SmallRng| {
                    let index: i64 = rng.random_range(1..=9);
                    if rng.random_bool(0.5) { -index } else { index }
                };
                (rng.random_range(0..=6_usize), end(rng), end(rng))
            },
            |&(size, first, last)| {
                let mut parser = parser_with(&[("list", &values[..size])]);
                let input = format!("$list[{first}..{last}]");
                let expected: Vec<String> =
                    selected_positions(i64::try_from(size).unwrap_or(0), first, last)
                        .iter()
                        .map(i64::to_string)
                        .collect();
                let expected: Vec<&str> = expected.iter().map(String::as_str).collect();
                let actual = words(&mut parser, &input);
                if actual == wide(&expected) {
                    Ok(())
                } else {
                    Err(format!("{input} of {size}: {actual:?}, not {expected:?}"))
                }
            },
        );
    }

    /// Verifies: REQ-SHELL-501 (S2-04, the clamp keeps fish's results).
    /// Technique: partition (a first range selecting nothing, past the list
    /// or forced away from its end, then `..N`; one selecting something,
    /// then `..N`). Oracle: fish 4.10.0 (while nothing is selected, a range
    /// with no start begins at the first element: `$a[5..6 ..2]` of three
    /// elements is `a b`).
    #[test]
    fn a_range_with_no_start_after_ranges_selecting_nothing_begins_at_the_first() {
        let _serial = serial();
        test_init();
        let mut parser = parser_with(&[("abc", &["a", "b", "c"])]);
        let cases: &[(&str, &[&str])] = &[
            ("$abc[5..6 ..2]", &["a", "b"]),
            ("$abc[-9..-5 ..1]", &["a"]),
            ("$abc[3..-9 ..2]", &["a", "b"]),
        ];
        for (input, expected) in cases {
            assert_eq!(words(&mut parser, input), wide(expected), "{input}");
        }
        // Once a range selected something, a missing start is no index.
        let (result, _, errors) = expand_in(&mut parser, "$abc[3..3 ..2]", ExpandFlags::default());
        assert_eq!(result, ExpandResultCode::Error);
        assert_eq!(errors, wide(&["Invalid index value"]));
    }

    /// Verifies: REQ-SHELL-501 (S2-04, its reproduction: probe 4, E-F1).
    /// Technique: boundary. Oracle: specification (an index past the list
    /// selects nothing; a missing variable slices as one value).
    #[test]
    fn a_range_of_billions_taken_from_a_value_selects_the_list_alone() {
        let _serial = serial();
        test_init();
        let mut parser = parser_with(&[("a", &["x"]), ("n", &["-3000000000..-1"])]);
        assert_eq!(words(&mut parser, "$a[$n]"), wide(&["x"]));
        assert_eq!(words(&mut parser, "\"$a[$n]\""), wide(&["x"]));
        assert_eq!(words(&mut parser, "$nosuch[-1..-3000000000]"), wide(&[]));
    }

    /// Verifies: REQ-SHELL-501 (S2-04). Technique: boundary (a slice of
    /// 524,288 elements, and of one more). Oracle: specification
    /// (`doc_src/language.rst`: an expansion past its limit of 524,288
    /// results is refused, "Expansion produced too many results").
    #[test]
    fn a_slice_selecting_past_the_expansion_limit_is_refused() {
        let _serial = serial();
        test_init();
        let values: Vec<String> = (1..=1024).map(|i| i.to_string()).collect();
        let values: Vec<&str> = values.iter().map(String::as_str).collect();
        // `$IFS` as the Shell starts with it, which splits a substitution's
        // output into lines.
        let mut parser = parser_with(&[("list", &values), ("IFS", &["\n \t"])]);
        // 512 whole ranges of 1,024 are the limit, quoted (one word) or not.
        let at_limit = "1..-1 ".repeat(512);
        let (result, words, _) = expand_in(
            &mut parser,
            &format!("\"$list[{at_limit}]\""),
            ExpandFlags::default(),
        );
        assert_eq!(result, ExpandResultCode::Ok);
        assert_eq!(words.len(), 1);
        for input in [
            format!("$list[{at_limit} 1]"),
            format!("\"$list[{at_limit} 1]\""),
            format!("(printf '%s\\n' $list)[{at_limit} 1]"),
        ] {
            let (result, words, errors) = expand_in(&mut parser, &input, ExpandFlags::default());
            assert_eq!(result, ExpandResultCode::Error, "{input}");
            assert!(words.is_empty(), "{input}");
            assert_eq!(
                errors,
                wide(&["Expansion produced too many results"]),
                "{input}"
            );
        }
    }

    /// Verifies: REQ-SHELL-49. Technique: partition. Oracle: reference.
    ///
    /// fish 4.10.0's `tests/checks/expansion.fish` and `slices.fish`: the
    /// texts of a zero index, an index that is no number, and an empty
    /// variable name.
    #[test]
    fn a_bad_index_or_an_empty_name_is_refused_with_its_text() {
        let _serial = serial();
        test_init();
        let mut parser = parser_with(&[("foo", &["a"])]);
        let cases: &[(&str, &str)] = &[
            ("$foo[0]", "array indices start at 1, not 0."),
            ("$foo[1..0]", "array indices start at 1, not 0."),
            ("$foo[-0]", "array indices start at 1, not 0."),
            ("$foo[d]", "Invalid index value"),
            ("\"$foo[d]\"", "Invalid index value"),
            ("$foo[1..d]", "Invalid index value"),
        ];
        for (input, text) in cases {
            let (result, words, errors) = expand_in(&mut parser, input, ExpandFlags::default());
            assert_eq!(result, ExpandResultCode::Error, "{input}");
            assert!(words.is_empty(), "{input}");
            assert_eq!(errors, wide(&[*text]), "{input}");
        }
        let (result, _, errors) = expand_in(&mut parser, "$", ExpandFlags::default());
        assert_eq!(result, ExpandResultCode::Error);
        assert_eq!(
            errors.len(),
            1,
            "an empty variable name is said once: {errors:?}"
        );
    }

    /// Verifies: REQ-SHELL-49. Technique: partition. Oracle: reference.
    ///
    /// fish 4.10.0's `tests/pexpects/generic.py` and `history.py`:
    /// `$history[1]` is the command entered last, `$history[2]` the one
    /// before.
    #[test]
    fn the_history_variable_lists_the_last_commands_newest_first() {
        let _serial = serial();
        test_init();
        let history = History::new(HistoryId::Memory(MemoryHistoryId::PrivateMode));
        history.clear();
        history.add_commandline(L!("echo first").to_owned());
        history.add_commandline(L!("echo second").to_owned());
        let mut parser = parser_with(&[("fish_history", &[""])]);
        assert_eq!(words(&mut parser, "$history[1]"), wide(&["echo second"]));
        assert_eq!(words(&mut parser, "$history[2]"), wide(&["echo first"]));
        assert_eq!(
            words(&mut parser, "$history"),
            wide(&["echo second", "echo first"])
        );
        assert_eq!(
            words(&mut parser, "\"$history\""),
            wide(&["echo second echo first"])
        );
        history.clear();
    }

    /// Verifies: REQ-SHELL-49. Technique: partition. Oracle: specification.
    ///
    /// Skipping variables (as completion asks) keeps `$` and the slice's
    /// brackets as typed.
    #[test]
    fn skipped_variables_stay_as_typed() {
        let _serial = serial();
        test_init();
        let mut parser = parser_with(&[("foo", &["a"])]);
        let flags = ExpandFlags {
            skip_variables: true,
            ..ExpandFlags::default()
        };
        let (result, words, _) = expand_in(&mut parser, "foo\\$bar$foo[1]", flags);
        assert_eq!(result, ExpandResultCode::Ok);
        assert_eq!(words, wide(&["foo$bar$foo[1]"]));
    }
}

mod substitutions {
    use std::sync::atomic::Ordering;

    use super::{
        ExpandFlags, ExpandResultCode, expand_in, expand_one, expand_string,
        expand_to_command_and_args, expand_to_receiver, parser_with, wide, words,
    };
    use crate::{
        builtins::STATUS_READ_TOO_MUCH,
        complete::{CompletionList, CompletionReceiver},
        env::READ_BYTE_LIMIT,
        operation_context::{EXPANSION_LIMIT_DEFAULT, OperationContext, no_cancel},
        parse_constants::ParseErrorList,
        prelude::*,
        tests::prelude::*,
    };

    /// Verifies: REQ-SHELL-50. Technique: partition. Oracle: specification.
    ///
    /// `doc_src/language.rst` (Command substitution, Combining lists,
    /// Slices) and fish 4.10.0's `tests/checks/braces.fish`: the
    /// examples, with `printf` and `echo` for the programs.
    #[test]
    fn a_substitution_gives_its_lines_as_words_or_one_quoted_word() {
        let _serial = serial();
        test_init();
        let mut parser = parser_with(&[("b", &["1", "2", "3"]), ("IFS", &[IFS])]);
        let cases: &[(&str, &[&str])] = &[
            ("(printf '%s\\n' a b)", &["a", "b"]),
            ("$(printf '%s\\n' a b)", &["a", "b"]),
            ("\"$(printf '%s\\n' a b)\"", &["a\nb"]),
            ("\"$(printf 'a\\n\\n\\n')\"", &["a"]),
            ("(echo x)$b", &["x1", "x2", "x3"]),
            ("(printf '%s' '')banana", &[]),
            ("(printf '%s\\n' '')banana", &["banana"]),
            ("\"$(printf '%s' '')\"banana", &["banana"]),
            (
                "(printf '%s\\n' 1 2 3 4 5 6 7 8 9 10)[2..5]",
                &["2", "3", "4", "5"],
            ),
            ("(printf '%s\\n' 1 2 3)[-1..1]", &["3", "2", "1"]),
            ("(echo one)[2..-1]", &[]),
            ("(echo one)[-3..1]", &[]),
            ("()[1]", &[]),
            ("{a(echo ,)b}", &["{a,b}"]),
            ("\"(pwd)\"", &["(pwd)"]),
            ("(echo a)(echo b)", &["ab"]),
            ("\"x$(echo a)y$(echo b)z\"", &["xaybz"]),
            (
                "(printf '%s\\n' a b)-(printf '%s\\n' 1 2)",
                &["a-1", "a-2", "b-1", "b-2"],
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(words(&mut parser, input), wide(expected), "{input}");
        }
    }

    /// Verifies: REQ-SHELL-50. Technique: partition. Oracle: reference.
    ///
    /// fish 4.10.0's `tests/checks/expansion.fish` and `cmdsub.fish`: a
    /// substitution's slice refused, `()` outside `$()` refused in command
    /// position.
    #[test]
    fn a_bad_slice_of_a_substitution_is_refused_with_its_text() {
        let _serial = serial();
        test_init();
        let mut parser = TestParser::new();
        let cases: &[(&str, &str)] = &[
            ("()[d]", "Invalid index value"),
            ("(echo x)[0]", "array indices start at 1, not 0."),
        ];
        for (input, text) in cases {
            let (result, words, errors) = expand_in(&mut parser, input, ExpandFlags::default());
            assert_eq!(result, ExpandResultCode::Error, "{input}");
            assert!(words.is_empty(), "{input}");
            assert_eq!(errors, wide(&[*text]), "{input}");
        }
    }

    /// `$IFS` as the Shell starts with it (`doc_src/language.rst`, Special
    /// variables), which splits a substitution's output into lines.
    const IFS: &str = "\n \t";

    /// The text fish 4.10.0's `tests/checks/cmdsub.fish` names for `()`
    /// in command position.
    const ONLY_DOLLAR: &str =
        "Only `$()` command substitutions are allowed in command position. Try `$(your-cmd) ...`";

    /// Verifies: REQ-SHELL-50. Technique: partition. Oracle: reference.
    ///
    /// fish 4.10.0's `tests/checks/cmdsub.fish` and `expansion.fish`: a
    /// command's name admits `$()` alone; what it expands to is the
    /// command and its first arguments.
    #[test]
    fn a_command_name_admits_only_a_dollar_substitution() {
        let _serial = serial();
        test_init();
        let mut parser = parser_with(&[("IFS", &[IFS]), ("empty", &[])]);
        let ctx = &mut OperationContext::foreground(
            &mut parser,
            Box::new(no_cancel),
            EXPANSION_LIMIT_DEFAULT,
        );

        let mut command = WString::new();
        let mut arguments = vec![];
        let mut errors = ParseErrorList::new();
        let result = expand_to_command_and_args(
            L!("(echo ls)"),
            ctx,
            &mut command,
            Some(&mut arguments),
            Some(&mut errors),
            false,
            false,
        );
        assert_eq!(result.result, ExpandResultCode::Error);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].text, WString::from(ONLY_DOLLAR));

        let result = expand_to_command_and_args(
            L!("$(printf '%s\\n' ls -l)"),
            ctx,
            &mut command,
            Some(&mut arguments),
            None,
            false,
            false,
        );
        assert_eq!(result.result, ExpandResultCode::Ok);
        assert_eq!(
            (command.clone(), arguments.clone()),
            (L!("ls").to_owned(), wide(&["-l"]))
        );

        let result =
            expand_to_command_and_args(L!("$(echo x)"), ctx, &mut command, None, None, true, false);
        assert_eq!(result.result, ExpandResultCode::Ok);
        assert_eq!(command, L!("$(echo x)"));

        let result =
            expand_to_command_and_args(L!("plain"), ctx, &mut command, None, None, false, false);
        assert_eq!(result.result, ExpandResultCode::Ok);
        assert_eq!(command, L!("plain"));

        // A name that expands to nothing names no command.
        let mut command = WString::new();
        let result =
            expand_to_command_and_args(L!("$empty"), ctx, &mut command, None, None, false, false);
        assert_eq!(result.result, ExpandResultCode::Ok);
        assert_eq!(command, L!(""));
    }

    /// Verifies: REQ-SHELL-50. Technique: partition. Oracle: specification.
    ///
    /// A word that may run nothing refuses a substitution as a command's
    /// name does, and an unclosed one is refused as mismatched.
    #[test]
    fn a_substitution_is_refused_where_nothing_may_run_or_it_is_unclosed() {
        let _serial = serial();
        test_init();
        let mut parser = TestParser::new();
        let (result, words, errors) =
            expand_in(&mut parser, "a(echo b)", ExpandFlags::FAIL_ON_CMDSUBST);
        assert_eq!(result, ExpandResultCode::Error);
        assert_eq!(words, wide(&[]));
        assert_eq!(errors, wide(&[ONLY_DOLLAR]));

        let (result, _, errors) =
            expand_in(&mut parser, "a$(echo b", ExpandFlags::FAIL_ON_CMDSUBST);
        assert_eq!(result, ExpandResultCode::Error);
        assert_eq!(errors, wide(&[ONLY_DOLLAR]));

        let (result, _, errors) = expand_in(&mut parser, "a(echo b", ExpandFlags::default());
        assert_eq!(result, ExpandResultCode::Error);
        assert_eq!(errors, wide(&["Mismatched parenthesis"]));
    }

    /// Verifies: REQ-SHELL-50. Technique: boundary. Oracle: reference.
    ///
    /// fish 4.10.0's `tests/checks/cmdsub-limit.fish` and
    /// `doc_src/language.rst`: output beyond `fish_read_limit` fails the
    /// substitution with status 122 and its text.
    #[test]
    fn output_beyond_the_read_limit_fails_the_substitution() {
        let _serial = serial();
        test_init();
        let mut parser = TestParser::new();
        let before = READ_BYTE_LIMIT.swap(4, Ordering::Relaxed);
        let (result, words, errors) = expand_in(
            &mut parser,
            "(printf '%s' abcdefgh)",
            ExpandFlags::default(),
        );
        READ_BYTE_LIMIT.store(before, Ordering::Relaxed);
        assert_eq!(result, ExpandResultCode::Error);
        assert_eq!(words, wide(&[]));
        assert_eq!(
            errors,
            wide(&["Too much data emitted by command substitution so it was discarded"])
        );
    }

    /// Verifies: REQ-SHELL-50. Technique: partition. Oracle: reference.
    ///
    /// fish 4.10.0's `tests/checks/command-not-found.fish`: a command that
    /// is not found fails the substitution, which says so.
    #[test]
    fn an_unknown_command_fails_the_substitution() {
        let _serial = serial();
        test_init();
        let mut parser = TestParser::new().suppressing_stderr();
        let (result, words, errors) = expand_in(
            &mut parser,
            "(aosh-test-no-such-command-anywhere)",
            ExpandFlags::default(),
        );
        assert_eq!(result, ExpandResultCode::Error);
        assert_eq!(words, wide(&[]));
        assert_eq!(errors, wide(&["Unknown command"]));
    }

    /// Verifies: REQ-SHELL-50. Technique: partition. Oracle: reference.
    ///
    /// fish 4.10.0's `doc_src/language.rst` (The status variable): 123, a
    /// command name that was invalid -- here one that expanded to nothing
    /// -- and 126, a command found but not executable; the texts are fish
    /// 4.10.0's for those statuses.
    #[test]
    fn an_invalid_or_not_executable_command_fails_the_substitution_and_says_which() {
        let _serial = serial();
        test_init();
        let mut parser = TestParser::new().suppressing_stderr();
        for (source, text) in [
            ("($aosh_m5_never_set)", "Commandname was invalid"),
            ("(/etc/passwd)", "Command not executable"),
        ] {
            let (result, words, errors) = expand_in(&mut parser, source, ExpandFlags::default());
            assert_eq!(result, ExpandResultCode::Error, "{source}");
            assert_eq!(words, wide(&[]), "{source}");
            assert_eq!(errors, wide(&[text]), "{source}");
        }
    }

    /// Verifies: REQ-SHELL-50. Technique: partition. Oracle: reference.
    ///
    /// fish 4.10.0's `tests/checks/syntax-error-location.fish`: a
    /// substitution whose commands fail to run says why -- an invalid
    /// argument (a read-only loop variable, a redirection to no
    /// descriptor), an expansion error, an unmatched wildcard.
    #[test]
    fn a_substitution_that_fails_to_run_says_why() {
        let _serial = serial();
        test_init();
        let mut parser = TestParser::new().suppressing_stderr();
        let cases: &[(&str, &str)] = &[
            ("(for status in foo; end)", "Invalid arguments"),
            ("(echo <&foo)", "Invalid arguments"),
            (
                "(set -l foo 1 2 3; for $foo in foo; end)",
                "Expansion error",
            ),
            ("(echo /aosh-test-no-such-name*)", "Unmatched wildcard"),
        ];
        for (input, text) in cases {
            let (result, words, errors) = expand_in(&mut parser, input, ExpandFlags::default());
            assert_eq!(result, ExpandResultCode::Error, "{input}");
            assert_eq!(words, wide(&[]), "{input}");
            assert_eq!(errors, wide(&[*text]), "{input}");
        }
    }

    /// Verifies: REQ-SHELL-502 (S2-08, its reproduction: probe 4, E-F4).
    /// Technique: partition (the failing substitution second in a word,
    /// unquoted and quoted). Oracle: reference (fish 4.10.0's
    /// `tests/checks/cmdsub-limit.fish`: output beyond `fish_read_limit`
    /// fails the substitution with its text) and specification (a word
    /// fails where a substitution in it fails, wherever it stands; the
    /// error names the failing substitution's place).
    #[test]
    fn a_failing_second_substitution_fails_its_word_at_its_place() {
        let _serial = serial();
        test_init();
        let mut parser = parser_with(&[("IFS", &[IFS])]);
        let before = READ_BYTE_LIMIT.swap(4, Ordering::Relaxed);
        let cases = [
            ("(echo ok)(printf '%s' abcdefgh)", 9),
            ("\"$(echo ok)$(printf '%s' abcdefgh)\"", 12),
            ("a(echo ok)b(echo ok)c(printf '%s' abcdefgh)", 21),
        ];
        let mut outcomes = Vec::new();
        for (input, _) in cases {
            let mut output = CompletionList::new();
            let mut errors = ParseErrorList::new();
            let ctx = &mut OperationContext::foreground(
                &mut parser,
                Box::new(no_cancel),
                EXPANSION_LIMIT_DEFAULT,
            );
            let result = expand_string(
                WString::from(input),
                &mut output,
                ExpandFlags::default(),
                ctx,
                Some(&mut errors),
            );
            outcomes.push((result, output, errors));
        }
        READ_BYTE_LIMIT.store(before, Ordering::Relaxed);
        for ((input, place), (result, output, errors)) in cases.iter().zip(outcomes) {
            assert_eq!(result.result, ExpandResultCode::Error, "{input}");
            assert_eq!(result.status, STATUS_READ_TOO_MUCH, "{input}");
            assert!(output.is_empty(), "{input}");
            let found: Vec<(WString, usize)> = errors
                .into_iter()
                .map(|error| (error.text, error.source_start))
                .collect();
            assert_eq!(found, [(WString::from(TOO_MUCH), *place)], "{input}");
        }
    }

    /// The text of a substitution whose output passed `fish_read_limit`.
    const TOO_MUCH: &str = "Too much data emitted by command substitution so it was discarded";

    /// Verifies: REQ-SHELL-50. Technique: boundary. Oracle: specification.
    ///
    /// A substitution's words beyond what the caller may take are refused
    /// as too many.
    #[test]
    fn a_substitution_past_the_limit_is_refused() {
        let _serial = serial();
        test_init();
        let mut parser = parser_with(&[("IFS", &[IFS])]);
        let input = "(printf '%s\\n' a b c)";
        let ctx = &mut OperationContext::foreground(
            &mut parser,
            Box::new(no_cancel),
            EXPANSION_LIMIT_DEFAULT,
        );
        let mut output = CompletionReceiver::new(2);
        let mut errors = ParseErrorList::new();
        let result = expand_to_receiver(
            WString::from(input),
            &mut output,
            ExpandFlags::default(),
            ctx,
            Some(&mut errors),
        );
        assert_eq!(result, ExpandResultCode::Error, "{input}");
        let texts: Vec<WString> = errors.into_iter().map(|error| error.text).collect();
        assert_eq!(
            texts,
            wide(&["Expansion produced too many results"]),
            "{input}"
        );
    }

    /// Verifies: REQ-SHELL-50. Technique: partition. Oracle: specification.
    ///
    /// A closing parenthesis no substitution opened fails a word that may
    /// run nothing.
    #[test]
    fn an_unopened_parenthesis_fails_where_nothing_may_run() {
        let _serial = serial();
        test_init();
        let mut parser = TestParser::new();
        let (result, words, _) = expand_in(&mut parser, "a)b", ExpandFlags::FAIL_ON_CMDSUBST);
        assert_eq!(result, ExpandResultCode::Error);
        assert_eq!(words, wide(&[]));
    }

    /// Verifies: REQ-SHELL-49. Technique: partition. Oracle: specification.
    ///
    /// A command's name expands to one word or fails.
    #[test]
    fn expanding_to_one_word_fails_for_several() {
        let _serial = serial();
        test_init();
        let mut parser = parser_with(&[("one", &["a"]), ("two", &["a", "b"])]);
        let ctx = &mut OperationContext::foreground(
            &mut parser,
            Box::new(no_cancel),
            EXPANSION_LIMIT_DEFAULT,
        );
        let mut word = L!("$one").to_owned();
        assert!(expand_one(&mut word, ExpandFlags::default(), ctx, None));
        assert_eq!(word, L!("a"));
        let mut word = L!("$two").to_owned();
        assert!(!expand_one(&mut word, ExpandFlags::default(), ctx, None));
        let mut word = L!("clean").to_owned();
        assert!(expand_one(&mut word, ExpandFlags::default(), ctx, None));
        assert_eq!(word, L!("clean"));
    }
}

mod home {
    use std::collections::HashMap;

    use super::{
        ExpandFlags, FeatureFlag, expand_in, expand_tilde, parser_with,
        replace_home_directory_with_tilde, wide, with_overridden_feature, words,
    };
    use crate::{prelude::*, tests::prelude::*};

    /// The home directory `/etc/passwd` gives the account `name`, read
    /// from the file itself: the oracle of `~name`.
    fn passwd_home(name: &str) -> Option<String> {
        std::fs::read_to_string("/etc/passwd")
            .unwrap()
            .lines()
            .map(|line| line.split(':').collect::<Vec<_>>())
            .find(|fields| fields.first() == Some(&name))
            .map(|fields| fields[5].to_owned())
    }

    /// Verifies: REQ-SHELL-51. Technique: partition. Oracle: specification.
    ///
    /// `doc_src/language.rst` (Home directory expansion): `~` and `~/` the
    /// person's home, `~name` the account's, a quoted or escaped tilde
    /// itself.
    #[test]
    fn a_leading_tilde_expands_to_a_home_directory() {
        let _serial = serial();
        test_init();
        let mut parser = parser_with(&[("HOME", &["/home/testuser"])]);
        let root = passwd_home("root").unwrap();
        let cases: Vec<(&str, Vec<String>)> = vec![
            ("~", vec!["/home/testuser".to_owned()]),
            ("~/Music", vec!["/home/testuser/Music".to_owned()]),
            ("~root", vec![root.clone()]),
            ("~root/x", vec![format!("{root}/x")]),
            (
                "~aosh-no-such-account",
                vec!["~aosh-no-such-account".to_owned()],
            ),
            ("\\~", vec!["~".to_owned()]),
            ("'~'", vec!["~".to_owned()]),
            ("a~", vec!["a~".to_owned()]),
        ];
        for (input, expected) in cases {
            let expected: Vec<&str> = expected.iter().map(String::as_str).collect();
            assert_eq!(words(&mut parser, input), wide(&expected), "{input}");
        }
    }

    /// Verifies: REQ-SHELL-51. Technique: partition. Oracle: specification.
    ///
    /// Without a home directory, `~` stands for none: it expands to the
    /// empty string, and no path is shortened to it.
    #[test]
    fn without_a_home_directory_a_tilde_names_none() {
        let _serial = serial();
        test_init();
        let mut parser = parser_with(&[("HOME", &[])]);
        assert_eq!(words(&mut parser, "~"), wide(&[""]));
        let vars = TestEnvironment {
            vars: HashMap::new(),
        };
        assert_eq!(
            replace_home_directory_with_tilde("/home/x/", &vars),
            "/home/x/"
        );
    }

    /// Verifies: REQ-SHELL-51. Technique: partition. Oracle: specification.
    ///
    /// The tilde alone is expanded by `expand_tilde`; a path below the home
    /// directory is shown with `~/` for it, other paths as they are.
    #[test]
    fn a_home_directory_is_shown_as_a_tilde_and_back() {
        let vars = TestEnvironment {
            vars: HashMap::from([(L!("HOME").to_owned(), L!("/home/testuser").to_owned())]),
        };
        let mut word = L!("~/x").to_owned();
        expand_tilde(&mut word, &vars);
        assert_eq!(word, L!("/home/testuser/x"));
        let mut word = L!("x~").to_owned();
        expand_tilde(&mut word, &vars);
        assert_eq!(word, L!("x~"));

        let rhdwt = replace_home_directory_with_tilde;
        assert_eq!(rhdwt("/home/testuser/", &vars), "~/");
        assert_eq!(rhdwt("/home/testuser/Documents/", &vars), "~/Documents/");
        assert_eq!(rhdwt("/home/testuser", &vars), "/home/testuser");
        assert_eq!(rhdwt("/other/path/", &vars), "/other/path/");
        assert_eq!(rhdwt("relative/path", &vars), "relative/path");
        let slashed = TestEnvironment {
            vars: HashMap::from([(L!("HOME").to_owned(), L!("/home/testuser/").to_owned())]),
        };
        assert_eq!(rhdwt("/home/testuser/a", &slashed), "~/a");
    }

    /// Verifies: REQ-SHELL-51. Technique: partition. Oracle: reference.
    ///
    /// fish 4.10.0's `tests/checks/expansion.fish`: `%self` alone is the
    /// Shell's process ID unless the `remove-percent-self` feature is on;
    /// with text around it, escaped or quoted it is itself.
    #[test]
    fn percent_self_alone_is_the_shell_s_process_id() {
        let _serial = serial();
        test_init();
        let mut parser = parser_with(&[]);
        let pid = std::process::id().to_string();
        with_overridden_feature(FeatureFlag::RemovePercentSelf, false, || {
            assert_eq!(words(&mut parser, "%self"), wide(&[pid.as_str()]));
            for input in ["%selfNOT", "NOT%self", "\\%self", "\"%self\"", "'%self'"] {
                let expected = input.trim_matches(['"', '\'', '\\']);
                assert_eq!(words(&mut parser, input), wide(&[expected]), "{input}");
            }
        });
        with_overridden_feature(FeatureFlag::RemovePercentSelf, true, || {
            assert_eq!(words(&mut parser, "%self"), wide(&["%self"]));
        });
    }

    /// Verifies: REQ-SHELL-52. Technique: partition. Oracle: specification.
    ///
    /// A completion of a word that began with `~` keeps the tilde where it
    /// asks for it, as the person typed it (fish-shell issue 647).
    #[test]
    fn a_completed_path_keeps_the_tilde_typed() {
        let _serial = serial();
        test_init();
        let tree = crate::tests::prelude::scratch_directory();
        std::fs::write(tree.path().join("abc"), []).unwrap();
        let home = tree.path().to_str().unwrap().to_owned();
        let mut parser = parser_with(&[("HOME", &[home.as_str()])]);
        let flags = ExpandFlags {
            preserve_home_tildes: true,
            ..ExpandFlags::default()
        };
        let (_, words, _) = expand_in(&mut parser, "~/a*", flags);
        assert_eq!(words, wide(&["~/abc"]));
        let (_, words, _) = expand_in(&mut parser, "x/a*", flags);
        assert_eq!(words, wide(&[]));
        let typed_out = format!("{home}/a*");
        let (_, words, _) = expand_in(&mut parser, &typed_out, flags);
        assert_eq!(words, [WString::from(format!("{home}/abc"))]);
        let completing = ExpandFlags {
            for_completions: true,
            ..flags
        };
        let (_, words, _) = expand_in(&mut parser, "~/A", completing);
        assert_eq!(words, wide(&["~/abc"]));
        // A completion that only adds to the word has no home directory to give back.
        let (_, words, _) = expand_in(&mut parser, "~/a", completing);
        assert_eq!(words, wide(&["bc"]));
    }
}

mod completion_paths {
    use std::{collections::BTreeSet, os::unix::fs::PermissionsExt as _};

    use super::{ANY_STRING, ExpandFlags, expand_in, parser_with, wide};
    use crate::{
        env::{EnvMode, EnvSetMode, EnvStackSetResult},
        expand::{ForCdArgument, PathFilter},
        prelude::*,
        tests::prelude::*,
    };

    /// The tree of fish 4.10.0's expansion test, made in a new directory.
    fn tree() -> atomos_syscall_process::temporary::TemporaryDirectory {
        let root = crate::tests::prelude::scratch_directory();
        for directory in ["bb", "baz", "bax", "lol/nub", "aaa", "aaa2"] {
            std::fs::create_dir_all(root.path().join(directory)).unwrap();
        }
        for file in [
            ".foo",
            "bb/x",
            "bar",
            "bax/xxx",
            "baz/xxx",
            "baz/yyy",
            "lol/nub/q",
            "lol/nub/zzz",
            "aaa2/x",
        ] {
            std::fs::write(root.path().join(file), []).unwrap();
        }
        root
    }

    /// The completions of `input` with `flags`, as a set.
    fn completions(parser: &mut TestParser, input: &str, flags: ExpandFlags) -> BTreeSet<WString> {
        expand_in(parser, input, flags).1.into_iter().collect()
    }

    /// Verifies: REQ-SHELL-52, REQ-SHELL-53. Technique: partition. Oracle: reference.
    ///
    /// fish 4.10.0's own test of expansion for completion: a path completes
    /// ignoring case, by prefix, and fuzzily where asked, without reaching
    /// past a valid directory's name (fish-shell issue 3211) and across
    /// repeated slashes (fish-shell issue 3185).
    #[test]
    fn a_path_is_completed_by_case_prefix_and_fuzzy_match() {
        let _serial = serial();
        test_init();
        let root = tree();
        let base = format!("{}/", root.path().to_str().unwrap());
        let mut parser = TestParser::new();
        let completing = ExpandFlags {
            for_completions: true,
            ..ExpandFlags::default()
        };
        let fuzzy = ExpandFlags {
            fuzzy_match: true,
            ..completing
        };
        let any = ANY_STRING.to_string();
        let set = |items: Vec<String>| -> BTreeSet<WString> {
            items
                .iter()
                .map(|item| WString::from(item.as_str()))
                .collect()
        };
        let cases: Vec<(String, ExpandFlags, Vec<String>)> = vec![
            (
                format!("{base}BA"),
                completing,
                vec![
                    format!("{base}bar"),
                    format!("{base}bax/"),
                    format!("{base}baz/"),
                ],
            ),
            (format!("{base}bb/yyy"), completing, vec![]),
            (format!("{base}bb/x"), fuzzy, vec![String::new()]),
            (
                format!("{base}b/xx*"),
                fuzzy,
                vec![format!("{base}bax/xx{any}"), format!("{base}baz/xx{any}")],
            ),
            (
                format!("{base}*/nu/zz"),
                fuzzy,
                vec![format!("{base}{any}/nub/zzz")],
            ),
            (
                format!("{base}b/yyy"),
                fuzzy,
                vec![format!("{base}baz/yyy")],
            ),
            (format!("{base}aa/x"), fuzzy, vec![format!("{base}aaa2/x")]),
            (format!("{base}aaa/x"), fuzzy, vec![]),
        ];
        for (input, flags, expected) in cases {
            assert_eq!(
                completions(&mut parser, &input, flags),
                set(expected),
                "{input}"
            );
        }

        let mut pushed = vec![];
        parser.pushd(&mut pushed, root.path().to_str().unwrap());
        assert_eq!(
            completions(&mut parser, "b/xx", fuzzy),
            wide(&["bax/xxx", "baz/xxx"]).into_iter().collect()
        );
        assert_eq!(
            completions(&mut parser, "l///n", fuzzy),
            wide(&["lol///nub/"]).into_iter().collect()
        );
        parser.popd(&mut pushed);
    }

    /// Verifies: REQ-SHELL-52, REQ-SHELL-53. Technique: partition. Oracle: specification.
    ///
    /// A path whose directory is written out completes the directory's
    /// entries; a fuzzy directory is found only where no directory has the
    /// name written (a file of that name is none), and nowhere below a
    /// directory that is missing; a directory found by a substring makes
    /// its completions as fuzzy as itself.
    #[test]
    fn a_path_completes_within_its_directory_or_a_fuzzy_one() {
        let _serial = serial();
        test_init();
        let root = tree();
        let base = format!("{}/", root.path().to_str().unwrap());
        let mut parser = TestParser::new();
        let completing = ExpandFlags {
            for_completions: true,
            ..ExpandFlags::default()
        };
        let fuzzy = ExpandFlags {
            fuzzy_match: true,
            ..completing
        };
        assert_eq!(
            completions(&mut parser, &format!("{base}baz/"), completing),
            wide(&["xxx", "yyy"]).into_iter().collect()
        );
        assert!(completions(&mut parser, &format!("{base}missing/"), completing).is_empty());
        assert!(completions(&mut parser, &format!("{base}bar/x"), fuzzy).is_empty());
        assert!(completions(&mut parser, &format!("{base}missing/aa/x"), fuzzy).is_empty());
        assert_eq!(
            completions(&mut parser, &format!("{base}z/yy"), fuzzy),
            [format!("{base}baz/yyy")]
                .iter()
                .map(|path| WString::from(path.as_str()))
                .collect()
        );
    }

    /// Set the parser's `$PWD` to `path`, as `cd` leaves it: the logical
    /// path, its symbolic links kept.
    fn set_pwd(parser: &TestParser, path: &str) {
        let set = parser.vars().set_one(
            L!("PWD"),
            EnvSetMode::new_at_early_startup(EnvMode::GLOBAL_EXPORTED),
            WString::from(path),
        );
        assert_eq!(set, EnvStackSetResult::Ok, "setting PWD to {path}");
    }

    /// The flags of completing `cd`'s argument, for an autosuggestion or a
    /// tab.
    fn for_cd(for_autosuggestion: bool) -> ExpandFlags {
        ExpandFlags {
            for_completions: true,
            path_filter: Some(PathFilter::Directory {
                for_cd_argument: Some(ForCdArgument { for_autosuggestion }),
            }),
            ..ExpandFlags::default()
        }
    }

    /// Verifies: REQ-SHELL-52. Technique: scenario. Oracle: reference.
    ///
    /// fish 4.10.0's `tests/checks/cd.fish`: within a directory reached by
    /// a symbolic link, `cd ../` completes the link's parent (the logical
    /// path) while `ls ../` completes the physical one; `cd .` completes
    /// `./` and `../`; `cd`'s argument completes from `$CDPATH` and from
    /// the current directory.
    #[test]
    fn cd_completes_logical_paths_and_from_cdpath() {
        let _serial = serial();
        test_init();
        let root = crate::tests::prelude::scratch_directory();
        let base = root.path().to_str().unwrap().to_owned();
        for directory in [
            "somewhere/a1",
            "somewhere/a2",
            "somewhere/a3",
            "through/the/looking/glass",
            "through/the/looking/d1",
            "through/the/looking/d2",
            "through/the/looking/d3",
            "cdpath-dir/target",
            "cwd/local",
        ] {
            std::fs::create_dir_all(format!("{base}/{directory}")).unwrap();
        }
        for file in ["b1", "b2", "b3"] {
            std::fs::write(format!("{base}/through/the/looking/{file}"), []).unwrap();
        }
        std::os::unix::fs::symlink(
            format!("{base}/through/the/looking/glass"),
            format!("{base}/somewhere/rabbithole"),
        )
        .unwrap();
        let mut parser = parser_with(&[("CDPATH", &[&format!("{base}/cdpath-dir")])]);
        let completing = ExpandFlags {
            for_completions: true,
            ..ExpandFlags::default()
        };

        set_pwd(&parser, &format!("{base}/somewhere/rabbithole"));
        assert_eq!(
            completions(&mut parser, "../", completing),
            wide(&["b1", "b2", "b3", "d1/", "d2/", "d3/", "glass/"])
                .into_iter()
                .collect()
        );
        assert_eq!(
            completions(&mut parser, "../", for_cd(false)),
            wide(&["a1/", "a2/", "a3/", "rabbithole/"])
                .into_iter()
                .collect()
        );

        set_pwd(&parser, &format!("{base}/cwd"));
        assert_eq!(
            completions(&mut parser, ".", for_cd(false)),
            wide(&["/", "./"]).into_iter().collect()
        );
        assert_eq!(
            completions(&mut parser, "tar", for_cd(false)),
            wide(&["get/"]).into_iter().collect()
        );
        assert_eq!(
            completions(&mut parser, "loc", for_cd(false)),
            wide(&["al/"]).into_iter().collect()
        );
        parser.vars().set_pwd_from_getcwd();
    }

    /// Verifies: REQ-SHELL-52. Technique: scenario. Oracle: specification.
    ///
    /// `doc_src/interactive.rst` (Autosuggestions): autosuggestions are "an
    /// efficient technique for navigating through directory hierarchies":
    /// `cd`'s suggestion goes on down a directory that holds one directory
    /// alone (and nothing else but hidden names), never the tab's; not
    /// into a directory it may not read, nor round a link loop twice.
    #[test]
    fn a_cd_suggestion_descends_a_directory_of_one_directory() {
        let _serial = serial();
        test_init();
        let root = crate::tests::prelude::scratch_directory();
        let base = root.path().to_str().unwrap().to_owned();
        for directory in [
            "only/deeper/deepest",
            "only/deeper/.hidden",
            "two/x",
            "two/y",
            "noread",
            "loopy",
        ] {
            std::fs::create_dir_all(format!("{base}/{directory}")).unwrap();
        }
        std::fs::write(format!("{base}/only/deeper/deepest/file"), []).unwrap();
        std::os::unix::fs::symlink(".", format!("{base}/loopy/back")).unwrap();
        let noread = format!("{base}/noread");
        std::fs::set_permissions(&noread, std::fs::Permissions::from_mode(0o000)).unwrap();
        let mut parser = TestParser::new();
        set_pwd(&parser, &base);
        let unreadable = completions(&mut parser, "nor", for_cd(true));
        std::fs::set_permissions(&noread, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(unreadable, wide(&["ead/"]).into_iter().collect());
        assert_eq!(
            completions(&mut parser, "loop", for_cd(true)),
            wide(&["y/back/"]).into_iter().collect()
        );
        assert_eq!(
            completions(&mut parser, "onl", for_cd(true)),
            wide(&["y/deeper/deepest/"]).into_iter().collect()
        );
        assert_eq!(
            completions(&mut parser, "onl", for_cd(false)),
            wide(&["y/"]).into_iter().collect()
        );
        assert_eq!(
            completions(&mut parser, "tw", for_cd(true)),
            wide(&["o/"]).into_iter().collect()
        );
        parser.vars().set_pwd_from_getcwd();
    }

    /// Verifies: REQ-SHELL-52. Technique: scenario. Oracle: reference.
    ///
    /// fish 4.10.0's `tests/checks/complete.fish` (fish-shell issue 952): a command's name
    /// completes from the directories of `$PATH`, but a name with a slash
    /// only relative to the current directory.
    #[test]
    fn a_command_completes_from_path_but_not_a_name_with_a_slash() {
        let _serial = serial();
        test_init();
        let root = crate::tests::prelude::scratch_directory();
        let base = root.path().to_str().unwrap().to_owned();
        let bin = format!("{base}/test6.tmp2.(paren).dir");
        std::fs::create_dir_all(format!("{bin}/subdir")).unwrap();
        for command in [
            "__test6_(paren)_command",
            "subdir/__test6_subdir_(paren)_command",
        ] {
            let path = format!("{bin}/{command}");
            std::fs::write(&path, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::create_dir_all(format!("{base}/cwd")).unwrap();
        let mut parser = parser_with(&[("PATH", &[&bin])]);
        set_pwd(&parser, &format!("{base}/cwd"));
        let commands = ExpandFlags {
            for_completions: true,
            path_filter: Some(PathFilter::ExecutableFile),
            ..ExpandFlags::default()
        };
        assert_eq!(
            completions(&mut parser, "__test6_", commands),
            wide(&["(paren)_command"]).into_iter().collect()
        );
        assert!(completions(&mut parser, "subdir/__test6_subdir", commands).is_empty());
        parser.vars().set_pwd_from_getcwd();
    }

    /// Verifies: REQ-SHELL-52. Technique: partition. Oracle: specification.
    ///
    /// The null character is never part of a file's name: a word holding
    /// one completes to nothing.
    #[test]
    fn a_word_with_a_null_character_completes_to_nothing() {
        let _serial = serial();
        test_init();
        let mut parser = TestParser::new();
        let completing = ExpandFlags {
            for_completions: true,
            ..ExpandFlags::default()
        };
        assert!(completions(&mut parser, "/bin/l\\0", completing).is_empty());
    }
}

mod display {
    use super::{expand_escape_string, expand_escape_variable};
    use crate::{
        env::{EnvVar, EnvVarFlags},
        prelude::*,
    };

    /// Verifies: REQ-SHELL-234. Technique: partition. Oracle: reference.
    ///
    /// fish 4.10.0's `tests/checks/set.fish` (`TESTVAR2 'a' 'b'`): a list
    /// is shown quoted element by element, one value quoted where it holds
    /// a space and escaped where it holds what quotes cannot.
    #[test]
    fn a_value_is_shown_quoted_or_escaped_so_that_it_reads_back() {
        let list = |values: &[&str]| {
            EnvVar::new_vec(
                values.iter().map(|value| WString::from(*value)).collect(),
                EnvVarFlags::default(),
            )
        };
        assert_eq!(expand_escape_variable(&list(&["a", "b"])), L!("'a' 'b'"));
        assert_eq!(expand_escape_variable(&list(&["a b"])), L!("'a b'"));
        assert_eq!(expand_escape_variable(&list(&["plain"])), L!("plain"));
        assert_eq!(
            expand_escape_variable(&list(&["a\tb", "c"])),
            L!("a\\tb 'c'")
        );
        assert_eq!(expand_escape_variable(&list(&[])), L!(""));
        assert_eq!(expand_escape_string(L!("a b")), L!("'a b'"));
        assert_eq!(expand_escape_string(L!("x")), L!("x"));
        assert_eq!(expand_escape_string(L!("a\nb c")), L!("a\\nb\\ c"));
    }
}

/// Verifies: REQ-SHELL-49. Technique: boundary. Oracle: reference.
///
/// fish 4.10.0's own test (fish-shell issue 7497): 64 elements combined 64
/// times is refused as too many, not expanded.
#[test]
fn an_expansion_past_its_limit_is_refused() {
    let _serial = serial();
    test_init();
    let values: Vec<String> = (1..=64).map(|i| i.to_string()).collect();
    let values: Vec<&str> = values.iter().map(String::as_str).collect();
    let mut parser = parser_with(&[("bigvar", &values)]);
    let mut errors = ParseErrorList::new();
    let ctx = &mut OperationContext::foreground(
        &mut parser,
        Box::new(no_cancel),
        EXPANSION_LIMIT_DEFAULT,
    );
    // We accept only 1024 completions.
    let mut output = CompletionReceiver::new(1024);
    let res = expand_to_receiver(
        WString::from("$bigvar".repeat(64).as_str()),
        &mut output,
        ExpandFlags::default(),
        ctx,
        Some(&mut errors),
    );
    assert_eq!(res, ExpandResultCode::Error);
    let texts: Vec<WString> = errors.into_iter().map(|error| error.text).collect();
    assert_eq!(texts, wide(&["Expansion produced too many results"]));
}

/// Verifies: REQ-SHELL-500 (S2-03, its reproduction: probe 4, `count`
/// of 20 lists printed 524,288 with status 0). Technique: boundary (2^19
/// words, within the limit; 2^20, past it). Oracle: specification
/// (`doc_src/language.rst`: an expansion past its limit of 524,288 results
/// is refused, "Expansion produced too many results", status 121).
#[test]
fn twenty_brace_lists_are_refused_past_the_documented_limit() {
    let _serial = serial();
    test_init();
    let mut parser = TestParser::new();
    let (result, words, _) = expand_in(&mut parser, &"{a,b}".repeat(19), ExpandFlags::default());
    assert_eq!(result, ExpandResultCode::Ok);
    assert_eq!(words.len(), 1 << 19);
    let mut output = CompletionList::new();
    let mut errors = ParseErrorList::new();
    let ctx = &mut OperationContext::foreground(
        &mut parser,
        Box::new(no_cancel),
        EXPANSION_LIMIT_DEFAULT,
    );
    let result = expand_string(
        WString::from("{a,b}".repeat(20).as_str()),
        &mut output,
        ExpandFlags::default(),
        ctx,
        Some(&mut errors),
    );
    assert_eq!(result.result, ExpandResultCode::Error);
    assert_eq!(result.status, crate::builtins::STATUS_EXPAND_ERROR);
    assert_eq!(output.len(), 0);
    let texts: Vec<WString> = errors.into_iter().map(|error| error.text).collect();
    assert_eq!(texts, wide(&["Expansion produced too many results"]));
}

/// Verifies: REQ-SHELL-49, REQ-SHELL-48. Technique: boundary. Oracle: specification.
///
/// Whatever stage makes more words than the caller may take -- a plain
/// word, a list, a wildcard's matches -- the expansion is refused as too
/// many, and a caller who may take them all gets them.
#[test]
fn every_stage_refuses_more_words_than_the_caller_takes() {
    let _serial = serial();
    test_init();
    let root = crate::tests::prelude::scratch_directory();
    for name in ["a", "b", "c"] {
        std::fs::write(root.path().join(name), []).unwrap();
    }
    let glob = format!("{}/*", root.path().to_str().unwrap());
    let mut parser = parser_with(&[("three", &["1", "2", "3"])]);
    let cases: [(&str, usize); 3] = [("plain", 1), ("$three", 3), (&glob, 3)];
    for (input, count) in cases {
        for limit in [count - 1, count] {
            let ctx = &mut OperationContext::foreground(
                &mut parser,
                Box::new(no_cancel),
                EXPANSION_LIMIT_DEFAULT,
            );
            let mut output = CompletionReceiver::new(limit);
            let mut errors = ParseErrorList::new();
            let result = expand_to_receiver(
                WString::from(input),
                &mut output,
                ExpandFlags::default(),
                ctx,
                Some(&mut errors),
            );
            let texts: Vec<WString> = errors.into_iter().map(|error| error.text).collect();
            if limit < count {
                assert_eq!(result, ExpandResultCode::Error, "{input} in {limit}");
                assert_eq!(
                    texts,
                    wide(&["Expansion produced too many results"]),
                    "{input} in {limit}"
                );
            } else {
                assert_eq!(result, ExpandResultCode::Ok, "{input} in {limit}");
                assert_eq!(output.len(), count, "{input} in {limit}");
            }
        }
    }
}

/// Verifies: REQ-SHELL-47, REQ-SHELL-49, REQ-SHELL-50. Technique: partition. Oracle: specification.
///
/// A caller who keeps no list of errors (as highlighting) is refused the
/// same words: an unbalanced brace, a substitution where nothing may run,
/// a `$` without a name, more words than it takes.
#[test]
fn a_refusal_without_a_list_of_errors_still_fails() {
    let _serial = serial();
    test_init();
    let mut parser = TestParser::new();
    for (input, flags, limit) in [
        ("{a", ExpandFlags::default(), 8),
        ("a}", ExpandFlags::default(), 8),
        ("a(echo b)", ExpandFlags::FAIL_ON_CMDSUBST, 8),
        ("$", ExpandFlags::default(), 8),
        ("plain", ExpandFlags::default(), 0),
    ] {
        let ctx = &mut OperationContext::foreground(
            &mut parser,
            Box::new(no_cancel),
            EXPANSION_LIMIT_DEFAULT,
        );
        let mut output = CompletionReceiver::new(limit);
        let result = expand_to_receiver(WString::from(input), &mut output, flags, ctx, None);
        assert_eq!(result, ExpandResultCode::Error, "{input}");
        assert_eq!(output.len(), 0, "{input}");
    }
}

/// Verifies: REQ-SHELL-48. Technique: boundary. Oracle: specification.
///
/// An expansion cancelled (control-C) at any point of its work ends as
/// cancelled with no word, or, cancelled after its last check, gives
/// every word; never a part of them.
#[test]
fn a_cancelled_expansion_gives_no_word_or_all() {
    let _serial = serial();
    test_init();
    let root = crate::tests::prelude::scratch_directory();
    for directory in ["x/y", "x/z"] {
        std::fs::create_dir_all(root.path().join(directory)).unwrap();
    }
    for file in ["x/y/a", "x/y/b", "x/z/a"] {
        std::fs::write(root.path().join(file), []).unwrap();
    }
    let base = root.path().to_str().unwrap();
    let mut parser = TestParser::new();
    for (input, every) in [
        (format!("{base}/**"), 6),
        (format!("{base}/*/*/a"), 2),
        (format!("{base}/x/*/"), 2),
        (format!("{base}/**/a"), 2),
    ] {
        let mut cancelled = 0;
        for checks_before_cancel in 0..64 {
            let checks = Cell::new(0_u32);
            let ctx = &mut OperationContext::foreground(
                &mut parser,
                Box::new(move || {
                    checks.set(checks.get() + 1);
                    checks.get() > checks_before_cancel
                }),
                EXPANSION_LIMIT_DEFAULT,
            );
            let mut output = CompletionReceiver::new(EXPANSION_LIMIT_DEFAULT);
            let result = expand_to_receiver(
                WString::from(input.as_str()),
                &mut output,
                ExpandFlags::default(),
                ctx,
                None,
            );
            if result == ExpandResultCode::Cancel {
                cancelled += 1;
                assert_eq!(output.len(), 0, "{input} after {checks_before_cancel}");
            } else {
                assert_eq!(result, ExpandResultCode::Ok, "{input}");
                assert_eq!(output.len(), every, "{input} after {checks_before_cancel}");
            }
        }
        assert!(cancelled > 1, "{input} was cancelled at {cancelled} points");
    }
}

/// Verifies: REQ-SHELL-233. Technique: partition. Oracle: specification.
///
/// fish 4.10.0 `doc_src/cmds/abbr.rst`: a command-position abbreviation
/// replaces its word there; a word no abbreviation names has none.
#[test]
fn an_abbreviation_replaces_its_word_in_its_position() {
    let _serial = serial();
    test_init();
    with_abbrs_mut(|abbrset| {
        for (name, replacement, position) in [
            ("gc", "git checkout", abbrs::Position::Command),
            ("foo", "bar", abbrs::Position::Command),
            ("gx", "git checkout", abbrs::Position::Command),
            ("yin", "yang", abbrs::Position::Anywhere),
        ] {
            abbrset.add(Abbreviation::new(
                WString::from(name),
                WString::from(name),
                WString::from(replacement),
                position,
                false,
            ));
        }
    });

    // Expand an abbreviation, enforcing we have no more than one result.
    let abbr_expand_1 = |token, position| -> Option<WString> {
        let result = with_abbrs(|abbrset| abbrset.r#match(token, position, L!("")));
        assert!(result.len() <= 1, "{token} has more than one abbreviation");
        result.into_iter().next().map(|found| found.replacement)
    };

    let command = abbrs::Position::Command;
    assert_eq!(abbr_expand_1(L!(""), command), None);
    assert_eq!(abbr_expand_1(L!("nothing"), command), None);
    assert_eq!(
        abbr_expand_1(L!("gc"), command),
        Some(L!("git checkout").into())
    );
    assert_eq!(abbr_expand_1(L!("foo"), command), Some(L!("bar").into()));
    assert_eq!(
        abbr_expand_1(L!("yin"), abbrs::Position::Anywhere),
        Some(L!("yang").into())
    );

    with_abbrs_mut(abbrs::AbbreviationSet::clear);
}

/// Verifies: REQ-SHELL-49. Technique: partition. Oracle: specification.
///
/// The result's own answers: an error with a status says failed, a
/// success and a wildcard's no-match do not.
#[test]
fn an_expansion_result_says_whether_it_failed() {
    assert!(super::ExpandResult::make_error(2).failed());
    assert!(super::ExpandResult::new(ExpandResultCode::Overflow).failed());
    assert!(super::ExpandResult::ok().success());
    assert!(super::ExpandResult::new(ExpandResultCode::WildcardNoMatch).success());
}
