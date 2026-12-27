// SPDX-License-Identifier: Apache-2.0

//! §5d rule 45: an absolute budget -- the code's cost held to a number of
//! processor time, not a share of a reference beside it -- is judged
//! through the one judgement, `atomos_testkit::budget::Absolute`, and is a
//! row of `ci/budgets.tsv` that the judgement measures, scoped to its test,
//! which the `budgets` stage of stage 3 runs one program at a time on a
//! machine reserved for it. On a shared machine the judgement leaves a
//! budget not judged where too few of its runs had their core to
//! themselves; on the reserved one too few fail it. A budget no row names
//! would be judged nowhere strictly.
//!
//! So the rule holds the table's absolute budgets and the code to each
//! other, both ways, by name: each `Absolute` a file of the crates declares
//! -- its name and a brace, a struct's literal -- names its test as a
//! string (`test:`), the name each run apart is run again by, and an
//! absolute budget's row names that test in its scope, of the file's crate
//! and in the target the file is of (a file under `tests/<name>` is of
//! `test/<name>`, one under `src/` of the crate's library); and each such
//! row's test is the test of an `Absolute` of its crate and target. The
//! judgement's own module, whose tests judge runs made up for them,
//! declares none of the product's. That the row's program lists the test,
//! and that it ran, the stage itself says: a test it cannot run fails it.
//! A row out of the table's form is C-BUDGETS-1's, and read here as none.
//!
//! And a budget written by hand, past the judgement, is found by what it
//! reads: test code -- a file of tests, or an item a test's attribute
//! makes a test's -- that reads processor time ([`MARKERS`], or a string
//! naming a `schedstat` of `/proc`) in a file that declares no `Absolute`
//! is a finding, unless `ci/processor-time-tests.tsv` ([`READERS`]) names
//! the file with the kind of its reading -- one of rule 45's others
//! ([`READINGS`]) -- and why. A row whose file reads none, or declares an
//! `Absolute`, is taken off.

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::{crate_of, sources};
use crate::budgets::{ABSOLUTE, Tested};
use crate::listed::Listed;
use crate::syntax::{is_punct, is_test_attribute, place, string_value};
use crate::test_code::{CRATES, TestCode};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The table of budgets, whose absolute budgets the `budgets` stage runs.
const LIST: &str = crate::budgets::LIST;

/// An absolute budget's scope, as the table's head writes it.
const FORM: &str = "test:<crate>/<target>/<test>, the target as cargo names it (test/<name> or \
                    lib/<name>) and the test as its program lists it";

/// The judgement's own module, whose tests' budgets are made up.
const JUDGEMENT: &str = "crates/atomos-testkit/src/budget/";

/// The kinds of target a row may name.
const KINDS: [&str; 2] = ["lib", "test"];

/// The list of the tests that read processor time for another of rule
/// 45's purposes, from the root.
const READERS: &str = "ci/processor-time-tests.tsv";

/// A row of [`READERS`], as its header writes it.
const READER_FORM: &str = "<path>, a tab, the kind of its reading, a tab, why";

/// The kinds of reading a row of [`READERS`] may say: rule 45's classes
/// other than the absolute budget, and the reader's own tests.
const READINGS: [&str; 6] = [
    "share",
    "liveness",
    "lower-bound",
    "kept-bound",
    "measurement",
    "subject",
];

/// The names whose use in test code reads processor time: a process's
/// and a thread's clock, and the judgement's own reading of a thread's.
const MARKERS: [&str; 3] = ["ProcessCpuTime", "ThreadCpuTime", "thread_time"];

/// Where the test code of `stream` first reads processor time -- a name of
/// [`MARKERS`], or a string naming a `schedstat` -- `testing` whether the
/// stream is test code already: an attribute a test's makes the item after
/// it, or an inner one the rest of its module, test code. Attributes,
/// documentation among them, are read for that alone.
fn reads_processor_time(stream: TokenStream, mut testing: bool) -> Option<(usize, usize)> {
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    // Whether the item to come is a test's, by an attribute before it.
    let mut item = false;
    let mut at = 0;
    while at < tokens.len() {
        let inner = is_punct(tokens.get(at + 1), '!');
        if is_punct(tokens.get(at), '#')
            && let Some(TokenTree::Group(body)) = tokens.get(at + 1 + usize::from(inner))
            && body.delimiter() == Delimiter::Bracket
        {
            let words: Vec<TokenTree> = body.stream().into_iter().collect();
            if is_test_attribute(&words) {
                testing |= inner;
                item |= !inner;
            }
            at += 2 + usize::from(inner);
            continue;
        }
        let tested = testing || item;
        match &tokens[at] {
            TokenTree::Group(group) => {
                if let Some(found) = reads_processor_time(group.stream(), tested) {
                    return Some(found);
                }
                item &= group.delimiter() != Delimiter::Brace;
            }
            TokenTree::Ident(word) if tested && MARKERS.iter().any(|marker| word == marker) => {
                return Some(place(word.span()));
            }
            TokenTree::Literal(literal) if tested && literal.to_string().contains("schedstat") => {
                return Some(place(literal.span()));
            }
            TokenTree::Punct(punct) => item &= punct.as_char() != ';',
            TokenTree::Ident(_) | TokenTree::Literal(_) => {}
        }
        at += 1;
    }
    None
}

/// An `Absolute { .. }` a file declares: its line and column, and the test
/// it names, where it names one as a string.
type Declared = ((usize, usize), Option<String>);

/// The absolute budgets `tokens` declare, read into `declared`, the tokens
/// inside each group as any others.
fn declared_in(tokens: TokenStream, declared: &mut Vec<Declared>) {
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    for (at, token) in tokens.iter().enumerate() {
        match token {
            TokenTree::Ident(word) if word == "Absolute" => {
                if let Some(TokenTree::Group(fields)) = tokens.get(at + 1)
                    && fields.delimiter() == Delimiter::Brace
                {
                    declared.push((place(word.span()), test_named(fields.stream())));
                }
            }
            TokenTree::Group(group) => declared_in(group.stream(), declared),
            TokenTree::Ident(_) | TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
}

/// Whether `tokens` name the testkit's budgets, `atomos_testkit::budget`,
/// whose `Absolute` alone is an absolute budget.
fn names_the_judgement(tokens: TokenStream) -> bool {
    let mut words = Vec::new();
    words_in(tokens, &mut words);
    words
        .windows(2)
        .any(|pair| pair[0] == "atomos_testkit" && pair[1] == "budget")
}

/// The identifiers of `tokens`, in order, those inside each group with
/// them.
fn words_in(tokens: TokenStream, words: &mut Vec<String>) {
    for token in tokens {
        match token {
            TokenTree::Ident(word) => words.push(word.to_string()),
            TokenTree::Group(group) => words_in(group.stream(), words),
            TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
}

/// The test the fields of an `Absolute`'s literal name: the string after
/// `test:`.
fn test_named(fields: TokenStream) -> Option<String> {
    let fields: Vec<TokenTree> = fields.into_iter().collect();
    fields.iter().enumerate().find_map(|(at, token)| {
        let named = matches!(token, TokenTree::Ident(word) if word == "test")
            && is_punct(fields.get(at + 1), ':');
        named
            .then(|| fields.get(at + 2).and_then(string_value))
            .flatten()
    })
}

/// Whether `target`, as a row names it, is the target the file at `path`
/// is of: `test/<name>` for a file under its crate's `tests/<name>`, and
/// for one under `src/` the library, `lib/<name>` by the crate's name as
/// cargo names its library -- the crate's, a `-` written `_` (no crate of
/// the workspace names its library otherwise). A path of no crate is of no
/// target.
fn of_target(path: &str, target: &str) -> bool {
    let (directory, name) = crate_of(path);
    let Some(within) = path
        .strip_prefix(directory)
        .and_then(|rest| rest.strip_prefix('/'))
        .filter(|_| !directory.is_empty())
    else {
        return false;
    };
    let mut parts = within.split('/');
    match (parts.next(), parts.next()) {
        (Some("tests"), Some(file)) => target
            .strip_prefix("test/")
            .is_some_and(|name| file.strip_suffix(".rs").unwrap_or(file) == name),
        (Some("src"), _) => target
            .strip_prefix("lib/")
            .is_some_and(|library| library == name.replace('-', "_")),
        _ => false,
    }
}

/// The findings of the files of `reading` -- each whose test code reads
/// processor time, where it first does, and that declares no absolute
/// budget -- that no row of `readers` names, and of each row of no kind of
/// rule 45's or whose file is none of them.
fn unsaid(readers: &Listed, reading: &[(&str, (usize, usize))]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let said = readers.rows();
    for (path, (line, column)) in reading {
        if said.iter().any(|(row, _)| row[0] == *path) {
            continue;
        }
        findings.push(Finding {
            path: (*path).to_owned(),
            line: *line,
            column: *column,
            rule: ID,
            message: format!(
                "its tests read processor time and it declares no absolute budget: judge the \
                 budget through atomos_testkit::budget::Absolute, or say the kind of the \
                 reading -- {} -- in a row of {READERS} ({READER_FORM})",
                READINGS.join(", ")
            ),
        });
    }
    for (row, line) in &said {
        let finding = |message: String| Finding {
            path: READERS.to_owned(),
            line: *line,
            column: 0,
            rule: ID,
            message,
        };
        if !READINGS.contains(&row[1].as_str()) {
            findings.push(finding(format!(
                "says the reading of {} is {}, no kind of rule 45's: {}",
                row[0],
                row[1],
                READINGS.join(", ")
            )));
        }
        if !reading.iter().any(|(path, _)| *path == row[0]) {
            findings.push(finding(format!(
                "names {}, whose tests read no processor time without an absolute budget: take \
                 the row off",
                row[0]
            )));
        }
    }
    findings
}

/// The absolute budgets of the table of `tree`, each the test its scope
/// names and its line; and the findings of the rows whose scope names none.
/// A table that is no text or a row out of its form is C-BUDGETS-1's, and
/// no row here.
fn absolute(tree: &Tree) -> (Vec<(Tested, usize)>, Vec<Finding>) {
    let text = tree
        .file(LIST)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .unwrap_or_default();
    let mut rows = Vec::new();
    let mut findings = Vec::new();
    for budget in crate::budgets::read(text)
        .into_iter()
        .filter_map(Result::ok)
    {
        if !budget.is_absolute() {
            continue;
        }
        match Tested::written(&budget.scope) {
            Some(tested) => rows.push((tested, budget.line)),
            None => findings.push(Finding {
                path: LIST.to_owned(),
                line: budget.line,
                column: 0,
                rule: ID,
                message: format!(
                    "{}: an absolute budget, measured by {ABSOLUTE}, whose scope {} names no \
                     test: write {FORM}",
                    budget.id, budget.scope
                ),
            }),
        }
    }
    (rows, findings)
}

/// Every absolute budget no row names the test of, and every absolute
/// budget's row that names no absolute budget's test of its crate and
/// target.
fn check(tree: &Tree) -> Vec<Finding> {
    let (rows, unscoped) = absolute(tree);
    let (readers, mut findings) = Listed::read(tree, READERS, 2, ID, READER_FORM);
    let (files, unread) = sources(tree, ID, |path| !path.starts_with(JUDGEMENT));
    findings.extend(unread);
    let code = TestCode::of(tree);
    let mut budgets: Vec<(&str, Declared)> = Vec::new();
    // The files whose test code reads processor time and that declare no
    // absolute budget, each with where it first reads it.
    let mut reading: Vec<(&str, (usize, usize))> = Vec::new();
    for (path, tokens) in files {
        let mut declared = Vec::new();
        // Only the testkit's judgement is an absolute budget: another
        // crate's type of the name -- atomos-http's absolute form of a
        // request's target -- is none.
        if names_the_judgement(tokens.clone()) {
            declared_in(tokens.clone(), &mut declared);
        }
        if declared.is_empty()
            && let Some(at) = reads_processor_time(tokens, code.is_test_code(path))
        {
            reading.push((path, at));
        }
        budgets.extend(declared.into_iter().map(|budget| (path, budget)));
    }
    findings.extend(unsaid(&readers, &reading));
    let names = |row: &Tested, path: &str, test: Option<&str>| {
        crate_of(path).1 == row.krate
            && test == Some(row.test.as_str())
            && of_target(path, &row.target)
    };
    for (path, ((line, column), test)) in &budgets {
        if rows
            .iter()
            .any(|(row, _)| names(row, path, test.as_deref()))
        {
            continue;
        }
        let message = match test {
            None => format!(
                "an absolute budget that names no test as a string (`test: \"..\"`), the name \
                 its runs apart and its row of {LIST} know it by"
            ),
            Some(test) => format!(
                "an absolute budget whose test {test} no row of {LIST} names in this file's \
                 target, so that no stage judges it on a machine reserved for it: add its row, \
                 a cpu-gate measured by {ABSOLUTE} whose scope is {FORM}"
            ),
        };
        findings.push(Finding {
            path: (*path).to_owned(),
            line: *line,
            column: *column,
            rule: ID,
            message,
        });
    }
    for (row, line) in rows {
        let finding = |message: String| Finding {
            path: LIST.to_owned(),
            line,
            column: 0,
            rule: ID,
            message,
        };
        if !row
            .target
            .split_once('/')
            .is_some_and(|(kind, _)| KINDS.contains(&kind))
        {
            findings.push(finding(format!(
                "names the target {}, which is no test/<name> or lib/<name> as cargo names a \
                 target of tests",
                row.target
            )));
        }
        if !budgets
            .iter()
            .any(|(path, (_, test))| names(&row, path, test.as_deref()))
        {
            findings.push(finding(format!(
                "names {} of {} in {}, which no absolute budget of that target of {CRATES}{} \
                 names as its test (atomos_testkit::budget::Absolute's `test`): take the row \
                 off, or judge the test's budget through it",
                row.test, row.target, row.krate, row.krate
            )));
        }
    }
    findings.extend(unscoped);
    findings
}

/// The table's head, as the cases write it.
const HEADER: &str = "# kind: data\n# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\t\
                      instrument\tmeasurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n";

/// The rule's id (decision 0279), beside §5d rule 45 in CONTRIBUTING.
const ID: &str = "C-BUDGETS-3";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every absolute budget is judged through atomos_testkit::budget::Absolute and named \
            by a row of ci/budgets.tsv that the judgement measures, its scope the test its \
            `test` names, which the budgets stage runs, and every such row names the test of \
            one; a test that reads processor time without one is a row of \
            ci/processor-time-tests.tsv, by the kind of its reading",
    verifies: &[],
    // Positive (decision 0279): the table's absolute budgets are what the
    // code declares, both ways, and the stage that runs them says each test
    // ran.
    class: Class::Positive,
    set: Set::Lint,
    // The table against the code, both ways: a row's finding rests on every
    // file a test of its name could be in.
    reach: Reach::Tree,
    places: &[CRATES, LIST, READERS],
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "an absolute budget no row names, and one that names no test",
            files: &[
                (LIST, HEADER),
                (
                    "crates/atomos-a/tests/speed.rs",
                    "use atomos_testkit::budget::Absolute;\n\
                     const WORK: Absolute = Absolute { test: \"the_work_keeps_its_budget\" };\n\
                     const MORE: Absolute = Absolute { what: \"more\" };\n\
                     #[test]\nfn the_work_keeps_its_budget() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/tests/speed.rs",
                    line: 2,
                    says: "an absolute budget whose test the_work_keeps_its_budget no row of ci/budgets.tsv names in this file's target, so that no stage judges it on a machine reserved for it",
                },
                Expected {
                    path: "crates/atomos-a/tests/speed.rs",
                    line: 3,
                    says: "an absolute budget that names no test as a string (`test",
                },
            ]),
        },
        Breaker {
            name: "a row of a test no absolute budget names",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\t\
                     instrument\tmeasurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n\
                     speed\twork\tprocessor-seconds\t\
                     test:atomos-a/test/speed/the_work_keeps_its_budget\tcpu-gate\t<= 0.01\t\
                     alone\tcrates/atomos-testkit/src/budget/mod.rs::judged_where\t0427\t\
                     STD-PERF-03\tcrates/atomos-testkit/src/budget/mod.rs::fails\tten ms\n\
                     other\twork\tprocessor-seconds\t\
                     test:atomos-a/test/other/the_work_that_went\tcpu-gate\t<= 0.01\t\
                     alone\tcrates/atomos-testkit/src/budget/mod.rs::judged_where\t0427\t\
                     STD-PERF-03\tcrates/atomos-testkit/src/budget/mod.rs::fails\tten ms\n",
                ),
                (
                    "crates/atomos-a/tests/speed.rs",
                    "use atomos_testkit::budget::Absolute;\n\
                     const WORK: Absolute = Absolute { test: \"the_work_keeps_its_budget\" };\n\
                     #[test]\nfn the_work_keeps_its_budget() {}\n",
                ),
                (
                    "crates/atomos-a/tests/other.rs",
                    "#[test]\nfn the_work_that_went() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/budgets.tsv",
                line: 4,
                says: "names the_work_that_went of test/other in atomos-a, which no absolute budget of that target of crates/atomos-a names as its test (atomos_testkit::budget::Absolute's `test`)",
            }]),
        },
        Breaker {
            name: "a row of another crate's test, of another target, of no target of tests, and \
                   one whose scope names no test",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\t\
                     instrument\tmeasurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n\
                     crate\twork\tprocessor-seconds\t\
                     test:atomos-b/test/speed/the_work_keeps_its_budget\tcpu-gate\t<= 0.01\t\
                     alone\tcrates/atomos-testkit/src/budget/mod.rs::judged_where\t0427\t\
                     STD-PERF-03\tcrates/atomos-testkit/src/budget/mod.rs::fails\tten ms\n\
                     target\twork\tprocessor-seconds\t\
                     test:atomos-a/test/slow/the_work_keeps_its_budget\tcpu-gate\t<= 0.01\t\
                     alone\tcrates/atomos-testkit/src/budget/mod.rs::judged_where\t0427\t\
                     STD-PERF-03\tcrates/atomos-testkit/src/budget/mod.rs::fails\tten ms\n\
                     kind\twork\tprocessor-seconds\t\
                     test:atomos-a/bin/speed/the_work_keeps_its_budget\tcpu-gate\t<= 0.01\t\
                     alone\tcrates/atomos-testkit/src/budget/mod.rs::judged_where\t0427\t\
                     STD-PERF-03\tcrates/atomos-testkit/src/budget/mod.rs::fails\tten ms\n\
                     untested\twork\tprocessor-seconds\t\
                     test:atomos-a/test/speed\tcpu-gate\t<= 0.01\t\
                     alone\tcrates/atomos-testkit/src/budget/mod.rs::judged_where\t0427\t\
                     STD-PERF-03\tcrates/atomos-testkit/src/budget/mod.rs::fails\tten ms\n",
                ),
                (
                    "crates/atomos-a/tests/speed.rs",
                    "use atomos_testkit::budget::Absolute;\n\
                     const WORK: Absolute = Absolute { test: \"the_work_keeps_its_budget\" };\n\
                     #[test]\nfn the_work_keeps_its_budget() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/tests/speed.rs",
                    line: 2,
                    says: "an absolute budget whose test the_work_keeps_its_budget no row of ci/budgets.tsv names in this file's target, so that no stage judges it on a machine reserved for it",
                },
                Expected {
                    path: "ci/budgets.tsv",
                    line: 3,
                    says: "names the_work_keeps_its_budget of test/speed in atomos-b, which no absolute budget of that target of crates/atomos-b names as its test (atomos_testkit::budget::Absolute's `test`)",
                },
                Expected {
                    path: "ci/budgets.tsv",
                    line: 4,
                    says: "names the_work_keeps_its_budget of test/slow in atomos-a, which no absolute budget of that target of crates/atomos-a names as its test (atomos_testkit::budget::Absolute's `test`)",
                },
                Expected {
                    path: "ci/budgets.tsv",
                    line: 5,
                    says: "names the target bin/speed, which is no test/<name> or lib/<name> as cargo names a target of tests",
                },
                Expected {
                    path: "ci/budgets.tsv",
                    line: 5,
                    says: "names the_work_keeps_its_budget of bin/speed in atomos-a, which no absolute budget of that target of crates/atomos-a names as its test (atomos_testkit::budget::Absolute's `test`)",
                },
                Expected {
                    path: "ci/budgets.tsv",
                    line: 6,
                    says: "untested: an absolute budget, measured by crates/atomos-testkit/src/budget/mod.rs::judged_where, whose scope test:atomos-a/test/speed names no test: write test:<crate>/<target>/<test>, the target as cargo names it (test/<name> or lib/<name>) and the test as its program lists it",
                },
            ]),
        },
        Breaker {
            name: "a test that reads processor time past the judgement and no row's, a row of \
                   no kind of rule 45's, and one of a file that reads none",
            files: &[
                (LIST, HEADER),
                (
                    "crates/atomos-a/tests/clock.rs",
                    "#[test]\nfn the_work_is_quick() {\n    \
                     let clock = ClockId::ThreadCpuTime(gettid());\n}\n",
                ),
                (
                    "crates/atomos-a/src/way.rs",
                    "#[cfg(test)]\nmod tests {\n    fn queued() -> String {\n        \
                     read(\"/proc/thread-self/schedstat\")\n    }\n}\n",
                ),
                (
                    READERS,
                    "# kind: data\n# columns:\tpath\tkind\twhy\n\
                     crates/atomos-a/tests/quiet.rs\tshare\ta cost against a reference\n\
                     crates/atomos-a/src/way.rs\tquick\tthe queue's wait\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/tests/clock.rs",
                    line: 3,
                    says: "its tests read processor time and it declares no absolute budget",
                },
                Expected {
                    path: "ci/processor-time-tests.tsv",
                    line: 3,
                    says: "names crates/atomos-a/tests/quiet.rs, whose tests read no processor time without an absolute budget",
                },
                Expected {
                    path: "ci/processor-time-tests.tsv",
                    line: 4,
                    says: "says the reading of crates/atomos-a/src/way.rs is quick, no kind of rule 45's",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "a test, a trial and a unit test each named by its row, and the judgement's own",
        files: &[
            (
                LIST,
                "# kind: data\n# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\t\
                 instrument\tmeasurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n\
                 speed\twork\tprocessor-seconds\t\
                 test:atomos-a/test/speed/the_work_keeps_its_budget\tcpu-gate\t<= 0.01\t\
                 alone\tcrates/atomos-testkit/src/budget/mod.rs::judged_where\t0427\t\
                 STD-PERF-03\tcrates/atomos-testkit/src/budget/mod.rs::fails\tten ms\n\
                 frame\twork\tprocessor-seconds\t\
                 test:atomos-b/test/confined/the_frame_keeps_its_budget\tcpu-gate\t<= 0.1\t\
                 alone\tcrates/atomos-testkit/src/budget/mod.rs::judged_where\t0427\t\
                 STD-PERF-03\tcrates/atomos-testkit/src/budget/mod.rs::fails\ta hundred ms\n\
                 conversion\twork\tprocessor-seconds\t\
                 test:atomos-c/lib/atomos_c/way::tests::the_frame_is_converted_in_time\t\
                 cpu-gate\t<= 0.033\talone\t\
                 crates/atomos-testkit/src/budget/mod.rs::judged_where\t0427\t\
                 STD-PERF-03\tcrates/atomos-testkit/src/budget/mod.rs::fails\ta frame\n\
                 stage-one\tthe commit tier's processor time\tprocessor-seconds\tstage:commit\t\
                 cpu-gate\t<= 230\tthe spread\tcrates/atomos-ci/src/times.rs::said\t0220\t\
                 STD-BUILD-09\tcrates/atomos-ci/src/times.rs::fails\tno absolute budget\n",
            ),
            (
                "crates/atomos-a/tests/speed.rs",
                "use atomos_testkit::budget::Absolute;\n\
                 const WORK: Absolute = Absolute { test: \"the_work_keeps_its_budget\" };\n\
                 #[test]\nfn the_work_keeps_its_budget() {}\n",
            ),
            (
                "crates/atomos-b/tests/confined/main.rs",
                "use atomos_testkit::budget::Absolute;\n\
                 const FRAME: Absolute = Absolute {\n    test: \"the_frame_keeps_its_budget\",\n    \
                 what: \"the frame\",\n};\n",
            ),
            (
                "crates/atomos-c/src/way.rs",
                "use atomos_testkit::budget::Absolute;\n\
                 #[cfg(test)]\nmod tests {\n    #[test]\n    fn the_frame_is_converted_in_time() {\n        \
                 const C: Absolute = Absolute { test: \"way::tests::the_frame_is_converted_in_time\" };\n    }\n}\n",
            ),
            (
                "crates/atomos-testkit/src/budget/mod.rs",
                "pub struct Absolute { pub test: &'static str }\n\
                 #[cfg(test)]\nmod tests {\n    const B: Absolute = Absolute { test: \"made_up\" };\n}\n",
            ),
            (
                "crates/atomos-f/src/form.rs",
                "pub struct Absolute { pub host: String }\n\
                 fn made() -> Absolute {\n    Absolute { host: String::new() }\n}\n",
            ),
            (
                "crates/atomos-d/src/clock.rs",
                "pub fn spent(pid: i32) -> Clock {\n    read(ClockId::ProcessCpuTime(pid))\n}\n\
                 #[cfg(test)]\nmod tests {\n    /// Not a /proc/<pid>/schedstat of its own.\n    \
                 #[test]\n    fn spends() {}\n}\n",
            ),
            (
                "crates/atomos-e/tests/paced.rs",
                "#[test]\nfn a_client_is_paced() {\n    let clock = ClockId::ThreadCpuTime(gettid());\n}\n",
            ),
            (
                READERS,
                "# kind: data\n# columns:\tpath\tkind\twhy\n\
                 crates/atomos-e/tests/paced.rs\tkept-bound\tthe quota the code keeps\n",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::{RULE, of_target};
    use crate::{Rule, Tree};

    /// The findings of `rule` on the files of `case`, each `path:line: message`.
    fn found(rule: &Rule, files: &[(&str, &str)]) -> Vec<String> {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        (rule.check)(&tree)
            .into_iter()
            .map(|finding| format!("{}:{}: {}", finding.path, finding.line, finding.message))
            .collect()
    }

    /// Verifies: REQ-CI-6086. Technique: partition (a budget no row names,
    /// one that names no test, a row of a test no budget names, of another
    /// crate's test, of another target, of no target of tests, of a scope
    /// that names no test; and passing, a row of another instrument).
    /// Oracle: specification -- §5d rule 45, the table's absolute budgets
    /// are what the code declares, both ways, by name.
    #[test]
    fn every_absolute_budget_is_a_row_and_every_row_an_absolute_budget_s_test() {
        let [missing, gone, misplaced, _] = RULE.breakers.all() else {
            panic!("four breakers");
        };
        let missing = found(&RULE, missing.files);
        assert_eq!(missing.len(), 2, "{missing:?}");
        assert!(
            missing[0].starts_with(
                "crates/atomos-a/tests/speed.rs:2: an absolute budget whose test \
                 the_work_keeps_its_budget no row of ci/budgets.tsv names"
            ),
            "{missing:?}"
        );
        assert!(
            missing[1].starts_with(
                "crates/atomos-a/tests/speed.rs:3: an absolute budget that names no test"
            ),
            "{missing:?}"
        );
        let gone = found(&RULE, gone.files);
        assert_eq!(
            gone,
            [
                "ci/budgets.tsv:4: names the_work_that_went of test/other in atomos-a, which no \
                 absolute budget of that target of crates/atomos-a names as its test \
                 (atomos_testkit::budget::Absolute's `test`): take the row off, or judge the \
                 test's budget through it"
            ],
        );
        let misplaced = found(&RULE, misplaced.files);
        assert_eq!(
            misplaced
                .iter()
                .map(|finding| finding.split(": ").next().unwrap_or_default())
                .collect::<Vec<_>>(),
            [
                "crates/atomos-a/tests/speed.rs:2",
                "ci/budgets.tsv:3",
                "ci/budgets.tsv:4",
                "ci/budgets.tsv:5",
                "ci/budgets.tsv:5",
                "ci/budgets.tsv:6",
            ],
            "{misplaced:?}"
        );
        assert!(misplaced[1].contains("of crates/atomos-b names"));
        assert!(misplaced[2].contains("of test/slow in atomos-a"));
        assert!(misplaced[3].contains("names the target bin/speed, which is no test/<name>"));
        assert_eq!(
            misplaced[5],
            "ci/budgets.tsv:6: untested: an absolute budget, measured by \
             crates/atomos-testkit/src/budget/mod.rs::judged_where, whose scope \
             test:atomos-a/test/speed names no test: write test:<crate>/<target>/<test>, the \
             target as cargo names it (test/<name> or lib/<name>) and the test as its program \
             lists it"
        );
        assert_eq!(
            found(&RULE, RULE.passers.all()[0].files),
            Vec::<String>::new()
        );
    }

    /// Verifies: REQ-CI-6086. Technique: partition (a test file reading a
    /// thread's clock, a product file's test module reading a schedstat
    /// with a row of no kind, a row of a file that reads none; and passing,
    /// a product's own reading, documentation, a listed reader and the
    /// budgets' files). Oracle: specification -- §5d rule 45, a test that
    /// reads processor time holds an absolute budget through the judgement
    /// or says the kind of its reading.
    #[test]
    fn a_test_that_reads_processor_time_holds_an_absolute_budget_or_says_its_kind() {
        let [.., unsaid] = RULE.breakers.all() else {
            panic!("a breaker");
        };
        assert_eq!(
            found(&RULE, unsaid.files),
            [
                "crates/atomos-a/tests/clock.rs:3: its tests read processor time and it declares \
                 no absolute budget: judge the budget through atomos_testkit::budget::Absolute, \
                 or say the kind of the reading -- share, liveness, lower-bound, kept-bound, \
                 measurement, subject -- in a row of ci/processor-time-tests.tsv (<path>, a tab, \
                 the kind of its reading, a tab, why)",
                "ci/processor-time-tests.tsv:3: names crates/atomos-a/tests/quiet.rs, whose tests \
                 read no processor time without an absolute budget: take the row off",
                "ci/processor-time-tests.tsv:4: says the reading of crates/atomos-a/src/way.rs is \
                 quick, no kind of rule 45's: share, liveness, lower-bound, kept-bound, \
                 measurement, subject",
            ]
        );
        assert_eq!(
            found(&RULE, RULE.passers.all()[0].files),
            Vec::<String>::new()
        );
    }

    /// Verifies: REQ-CI-6086. Technique: partition (a file of a test
    /// target, of a test target's directory, of the library, of neither, of
    /// no crate).
    /// Oracle: specification -- cargo's targets of tests.
    #[test]
    fn a_file_is_of_the_target_cargo_builds_it_in() {
        assert!(of_target("crates/atomos-a/tests/speed.rs", "test/speed"));
        assert!(!of_target("crates/atomos-a/tests/speed.rs", "test/slow"));
        assert!(of_target(
            "crates/atomos-a/tests/confined/main.rs",
            "test/confined"
        ));
        assert!(of_target("crates/atomos-a/src/way.rs", "lib/atomos_a"));
        // A library's name mistyped is no target cargo builds.
        assert!(!of_target(
            "crates/atomos-camera/src/way.rs",
            "lib/atomos_camra"
        ));
        assert!(!of_target("crates/atomos-a/src/way.rs", "lib/atomos-a"));
        assert!(!of_target("crates/atomos-a/src/way.rs", "test/way"));
        assert!(!of_target("crates/atomos-a/benches/speed.rs", "test/speed"));
        // A path of no crate, though it reads as a test's.
        assert!(!of_target("tests/speed.rs", "test/speed"));
    }
}
