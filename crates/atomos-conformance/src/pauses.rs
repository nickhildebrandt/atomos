// SPDX-License-Identifier: Apache-2.0

//! C-TEST-44 and C-CODE-44 (CONTRIBUTING.md §5d rule 44): a wait is written
//! on its event, never for a while -- every pause the code keeps names its
//! class, and the waits not yet converted are listed as debt, a test's apart
//! from a program's.
//!
//! The construction is clippy's: `disallowed-methods` refuses
//! `std::thread::sleep`, `sleep_until` and `park_timeout` ([`PAUSING`]) in
//! every crate (`clippy.toml`), and a pause the code still makes lifts the
//! refusal by an expectation on its statement whose reason begins with one
//! closed class ([`PauseClass`]), and says why after it:
//!
//! - `deadline: ` -- the pause is itself the bound of a wait: it ends at a
//!   deadline the code holds, or at the event a park is woken by;
//! - `protocol timer (<standard>, <section>): ` -- a time a standard
//!   prescribes, named by the standard and its section;
//! - `sampling: ` -- the period of a reading of a quantity no event
//!   reports;
//! - `remote backoff: ` -- a pause before asking again a peer across a
//!   network or a bus, which says nothing when it is ready;
//! - `exhaustion backoff: ` -- a pause before asking the kernel again for a
//!   resource it refused for want of it (descriptors, memory) and announces
//!   no return of;
//! - `human time: ` -- a time a person sees or makes: an animation's tick, a
//!   message left on the screen, a person's pace a test plays;
//! - `test subject: ` -- the time is what a test asserts or makes: a
//!   window in which nothing is to happen, a slow peer, a load;
//! - a debt, `debt (ci/pauses.tsv): ` or `debt (ci/polls.tsv): ` -- a pause
//!   that waits for a while where an event exists, not converted yet.
//!
//! A pause is read from what each lift of `clippy::disallowed_methods`
//! stands on (`owners::lifts`): a lift whose statement, item or arm names a
//! function of [`PAUSING`], however it is imported, says its class, and any
//! other start of its reason is a finding -- C-TEST-44's in a test's code,
//! C-CODE-44's in any other. A debt is listed with the file, the function,
//! how many such pauses it makes, the row's last day and the roadmap row
//! whose work converts them, and what they wait for:
//!
//! - **C-TEST-44**: a test's pause -- in a crate's `tests/`, `benches/` or
//!   `examples/`, a module file `tests.rs`, under `#[cfg(test)]` or
//!   `#[test]`, or in a test kit (a crate named `*testkit`) -- marked
//!   [`PAUSES`]' way, its row in `ci/pauses.tsv`;
//! - **C-CODE-44**: a program's own poll of a state the kernel or a peer
//!   says when it changes -- any other code -- marked [`POLLS`]' way, its
//!   row in `ci/polls.tsv`, which also names the row's owner: the work that
//!   converts it is its owner's, and its last day its owner's row's.
//!
//! Each rule holds its list and the code to each other, both ways (class
//! P, positive: the list is what the code marks):
//!
//! - a function with a marked pause has a row naming it, with their number;
//! - a row names a function that makes exactly that many marked pauses, in
//!   its file;
//! - a row has each of its columns, a function has one row, a mark sits
//!   on a statement inside a function, never on the function whole nor in a
//!   macro's tokens, and in the kind of code its list is for.
//!
//! A function is named by its place in its file: its inline modules, its
//! type -- `<Type as Trait>` in a trait's implementation -- and, for a
//! function inside a function, the outer one's name: `tests::S::waits`,
//! `<Pipe as Read>::read`, `outer::inner`. Two functions of one name in one
//! file are two rows.
//!
//! A row's last day and its roadmap row are the lists' own rule's to judge
//! against the day and the base (decision 0279 §5); these read one tree and
//! no clock. What a class's words claim -- that a time is a test's subject,
//! or that no event reports a sampled quantity -- is the review's to judge;
//! the rules hold that every kept pause makes the claim, in one of the
//! closed words.

use std::collections::BTreeMap;

use atomos_tsv::list::{self, Misread};

use crate::day::Day;
use crate::owners::lifts::{self, Lifts};
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The functions that pause a thread for a while: each refused by Clippy
/// everywhere, its kept calls each with its class.
const PAUSING: [&str; 3] = [
    "std::thread::sleep",
    "std::thread::sleep_until",
    "std::thread::park_timeout",
];

/// The lint whose lifts keep a pause.
const LINT: &str = "disallowed_methods";

/// One list of debts: the rule that holds it, the list, the mark, and the
/// kind of code its marks belong in.
#[derive(Debug)]
struct Debt {
    /// The rule's id: CONTRIBUTING.md's §5d rule 44, until the registry's
    /// ids land (decision 0279 §1).
    id: &'static str,
    /// The list of the debts.
    list: &'static str,
    /// The list's columns, as its header declares them: read by the lists'
    /// reader, for a row's count and owner are optional columns and every
    /// row carries a debt's columns (C-LISTS-1).
    columns: &'static [&'static str],
    /// What a marked pause's reason begins with.
    mark: &'static str,
    /// How a marked pause's reason is written in a file's text, as rustfmt
    /// leaves it: what the rule counts against the marks it reads.
    written: &'static str,
    /// Whether its marks are a test's: else a program's.
    tests: bool,
    /// What a pause it lists is called, in its findings.
    called: &'static str,
}

/// A test's pauses: C-TEST-44, `ci/pauses.tsv`.
const PAUSES: Debt = Debt {
    id: "C-TEST-44",
    list: "ci/pauses.tsv",
    columns: &["path", "function", "[sites:]", "why"],
    mark: "debt (ci/pauses.tsv): ",
    written: "reason = \"debt (ci/pauses.tsv): ",
    tests: true,
    called: "a test's pause",
};

/// A program's own polls: C-CODE-44, `ci/polls.tsv`.
const POLLS: Debt = Debt {
    id: "C-CODE-44",
    list: "ci/polls.tsv",
    columns: &["path", "function", "[sites:]", "[owner:]", "why"],
    mark: "debt (ci/polls.tsv): ",
    written: "reason = \"debt (ci/polls.tsv): ",
    tests: false,
    called: "a program's poll",
};

/// The class of a pause the code keeps, as its reason begins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PauseClass {
    /// The bound of a wait for an event.
    Deadline,
    /// A time a standard prescribes.
    ProtocolTimer,
    /// The period of a reading no event reports.
    Sampling,
    /// A pause before asking a peer again.
    RemoteBackoff,
    /// A pause before asking the kernel again for a resource it lacked.
    ExhaustionBackoff,
    /// A time a person sees or makes.
    HumanTime,
    /// The time a test asserts or makes.
    TestSubject,
    /// A debt of the list of a test's pauses, where `tests`, or of a
    /// program's polls.
    Debt {
        /// Whether the list is a test's.
        tests: bool,
    },
}

/// The classes whose reason is their words and then why, by their words.
const CLASSES: [(&str, PauseClass); 6] = [
    ("deadline: ", PauseClass::Deadline),
    ("sampling: ", PauseClass::Sampling),
    ("remote backoff: ", PauseClass::RemoteBackoff),
    ("exhaustion backoff: ", PauseClass::ExhaustionBackoff),
    ("human time: ", PauseClass::HumanTime),
    ("test subject: ", PauseClass::TestSubject),
];

/// What a protocol timer's reason begins with, before its standard.
const PROTOCOL_TIMER: &str = "protocol timer (";

/// What ends a protocol timer's source, before why.
const SOURCE_END: &str = "): ";

impl PauseClass {
    /// The class `reason` begins with, and says why after: none where it
    /// begins with no class, or says nothing after it.
    fn of(reason: &str) -> Option<Self> {
        let said = |why: &str| !why.trim().is_empty();
        for (words, class) in CLASSES {
            if let Some(why) = reason.strip_prefix(words) {
                return said(why).then_some(class);
            }
        }
        if let Some(rest) = reason.strip_prefix(PROTOCOL_TIMER) {
            let (source, why) = rest.split_once(SOURCE_END)?;
            let (standard, section) = source.split_once(", ")?;
            return (said(standard) && said(section) && said(why)).then_some(Self::ProtocolTimer);
        }
        [PAUSES, POLLS].into_iter().find_map(|debt| {
            reason
                .strip_prefix(debt.mark)
                .filter(|why| said(why))
                .map(|_| Self::Debt { tests: debt.tests })
        })
    }
}

/// The classes, as a finding names them.
fn classes() -> String {
    let mut said: Vec<String> = CLASSES
        .iter()
        .map(|(words, _)| format!("`{words}`"))
        .collect();
    said.insert(
        1,
        format!("`{PROTOCOL_TIMER}<standard>, <section>{SOURCE_END}`"),
    );
    said.push(format!("a debt, `{}` or `{}`", PAUSES.mark, POLLS.mark));
    said.join(", ")
}

/// A row of a list, as it is written.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    /// Its line in the list, from one.
    line: usize,
    /// How many marked pauses it says the function makes.
    sites: usize,
}

/// C-TEST-44's check.
fn check_pauses(tree: &Tree) -> Vec<Finding> {
    check(tree, &PAUSES)
}

/// C-CODE-44's check.
fn check_polls(tree: &Tree) -> Vec<Finding> {
    check(tree, &POLLS)
}

/// Whether `debt`'s rule reads the file at `path`, of `bytes`: a Rust file
/// that holds its mark, or that lifts the lint and names a function of
/// [`PAUSING`] by its last word, the word every path to it ends with.
fn reads(debt: &Debt, path: &str, bytes: &[u8]) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "rs")
        && (contains(bytes, debt.mark.as_bytes())
            || (contains(bytes, LINT.as_bytes())
                && PAUSING.iter().any(|pausing| {
                    pausing
                        .rsplit("::")
                        .next()
                        .is_some_and(|word| contains(bytes, word.as_bytes()))
                })))
}

/// Every place in `tree` where `debt`'s rule is broken: a kept pause of its
/// kind of code with no class, and every place its list and its marked
/// pauses part -- the Rust files [`reads`] takes, read once each, and a
/// file it takes that cannot be read a finding of its own.
fn check(tree: &Tree, debt: &Debt) -> Vec<Finding> {
    let mut findings = Vec::new();
    let rows = match tree.under(&[debt.list]).next() {
        Some((_, bytes)) => read_list(debt, bytes, &mut findings),
        None => BTreeMap::new(),
    };
    let mut marked = BTreeMap::new();
    for (path, bytes) in tree
        .under(&["crates/"])
        .filter(|(path, bytes)| reads(debt, path, bytes))
    {
        match lifts::read(path, bytes, debt.id) {
            Ok(file) => judge(debt, path, bytes, &file, &mut findings, &mut marked),
            Err(unread) => findings.push(unread),
        }
    }
    for ((path, function), (count, line)) in &marked {
        match rows.get(&(path.clone(), function.clone())) {
            None => findings.push(Finding {
                path: path.clone(),
                line: *line,
                column: 0,
                rule: debt.id,
                message: format!(
                    "{function} makes {count} pause(s) marked as a debt, and {} has no row \
                     for it: wait for the event instead, or add its row",
                    debt.list
                ),
            }),
            Some(row) if row.sites != *count => findings.push(Finding {
                path: debt.list.to_owned(),
                line: row.line,
                column: 0,
                rule: debt.id,
                message: format!(
                    "{path} {function}: the row says {} pause(s), the code marks {count}",
                    row.sites
                ),
            }),
            Some(_) => {}
        }
    }
    for ((path, function), row) in &rows {
        if !marked.contains_key(&(path.clone(), function.clone())) {
            findings.push(Finding {
                path: debt.list.to_owned(),
                line: row.line,
                column: 0,
                rule: debt.id,
                message: format!(
                    "{path} {function} marks no pause as a debt: the row is paid, take it out"
                ),
            });
        }
    }
    findings
}

/// The lifts of the Rust file at `path`, of `bytes` and read as `file`,
/// judged by `debt`'s rule: each kept pause of its kind of code held to a
/// class, and each pause marked as its debt counted into `marked`, by
/// function, with the line of each function's first; each mark the rule
/// cannot count is a finding.
fn judge(
    debt: &Debt,
    path: &str,
    bytes: &[u8],
    file: &Lifts,
    findings: &mut Vec<Finding>,
    marked: &mut BTreeMap<(String, String), (usize, usize)>,
) {
    let finding = |(line, column): (usize, usize), message: String| Finding {
        path: path.to_owned(),
        line,
        column,
        rule: debt.id,
        message,
    };
    let written = count(bytes, debt.written.as_bytes());
    let read = file
        .reasons
        .iter()
        .filter(|reason| reason.starts_with(debt.mark))
        .count();
    if written != read {
        findings.push(finding(
            (0, 0),
            format!(
                "{written} pause(s) are marked as a debt of {} in the text and {read} in \
                 attributes the rule reads: a mark it does not read has no function a row can \
                 name; mark the statement that pauses",
                debt.list
            ),
        ));
    }
    let pausing: Vec<Vec<String>> = PAUSING
        .iter()
        .map(|pausing| pausing.split("::").map(str::to_owned).collect())
        .collect();
    let other = if debt.tests { &POLLS } else { &PAUSES };
    for lift in &file.each {
        let reason = lift.reason.as_deref().unwrap_or_default();
        match PauseClass::of(reason) {
            // One finding for one lift: a mark of this list is this rule's
            // wherever it stands, a class or the other list's mark none of
            // its business.
            Some(PauseClass::Debt { tests }) if tests == debt.tests => {}
            Some(_) => continue,
            None => {
                if lift.tests == debt.tests && pausing.iter().any(|row| file.names(lift, row)) {
                    findings.push(finding(
                        lift.place,
                        format!(
                            "keeps a pause whose reason begins with no class: begin it with one \
                             of {}, and say why after it -- or wait for the event (\u{a7}5d \
                             rule 44)",
                            classes()
                        ),
                    ));
                }
                continue;
            }
        }
        if lift.tests != debt.tests {
            findings.push(finding(
                lift.place,
                format!(
                    "{} marked as a debt of {}, which lists {}: mark it `{}` and list it in {}",
                    other.called, debt.list, debt.called, other.mark, other.list
                ),
            ));
        } else if lift.in_tokens {
            findings.push(finding(
                lift.place,
                format!(
                    "a pause marked as a debt of {} in a macro's tokens, where no row can name \
                     the function the macro writes out: mark the statement outside the macro",
                    debt.list
                ),
            ));
        } else if lift.on_function {
            findings.push(finding(
                lift.place,
                format!(
                    "a whole function marked as a debt of {}: mark each pausing statement, so \
                     that each pause is counted",
                    debt.list
                ),
            ));
        } else if lift.function.is_empty() {
            findings.push(finding(
                lift.place,
                format!(
                    "a pause marked as a debt of {} outside a function: mark it on the statement \
                     inside the function that pauses",
                    debt.list
                ),
            ));
        } else {
            marked
                .entry((path.to_owned(), lift.function.clone()))
                .and_modify(|(count, _)| *count += 1)
                .or_insert((1, lift.place.0));
        }
    }
}

/// Whether `haystack` holds `needle`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    count(haystack, needle) > 0
}

/// How often `haystack` holds `needle`.
fn count(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .filter(|window| *window == needle)
        .count()
}

/// `debt`'s list's rows by file and function; each row that is not as the
/// list writes them, a finding.
fn read_list(
    debt: &Debt,
    bytes: &[u8],
    findings: &mut Vec<Finding>,
) -> BTreeMap<(String, String), Row> {
    let mut rows = BTreeMap::new();
    let text = String::from_utf8_lossy(bytes);
    let declaration = match list::declaration(&text, debt.columns) {
        Ok(declaration) => declaration,
        Err(undeclared) => {
            findings.push(Finding {
                path: debt.list.to_owned(),
                line: 0,
                column: 0,
                rule: debt.id,
                message: atomos_error::said(&undeclared),
            });
            return rows;
        }
    };
    let form = if debt.tests {
        "<path>, <function>, `sites: <n>`"
    } else {
        "<path>, <function>, `sites: <n>`, `owner: <the work's owner>`"
    };
    let wrong = |line: usize, why: &str| Finding {
        path: debt.list.to_owned(),
        line,
        column: 0,
        rule: debt.id,
        message: format!(
            "{why}: a row is {form}, `until: <YYYY-MM-DD>`, `row: M<milestone>.<item>` and what \
             the pauses wait for, by tabs"
        ),
    };
    let (written, misread) = list::rows(&text, &declaration);
    findings.extend(misread.into_iter().map(|(line, why)| match why {
        Misread::EmptyColumn => wrong(line, "an empty column"),
        _ => wrong(line, "not each column"),
    }));
    for row in written {
        let Some(sites) = keyed(&row, "sites")
            .filter(|count| count.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|count| count.parse::<usize>().ok())
            .filter(|count| *count > 0)
        else {
            findings.push(wrong(row.line, "no count of pauses"));
            continue;
        };
        if !debt.tests && keyed(&row, "owner").is_none() {
            findings.push(wrong(row.line, "no owner"));
            continue;
        }
        if row
            .until
            .as_deref()
            .is_none_or(|day| Day::written(day).is_none())
        {
            findings.push(wrong(row.line, "no last day"));
            continue;
        }
        if !row.ended_by.as_deref().is_some_and(atomos_roadmap::is_id) {
            findings.push(wrong(row.line, "no roadmap row"));
            continue;
        }
        let function = row.named().nth(1).unwrap_or_default().to_owned();
        let key = (row.first.clone(), function);
        if rows.contains_key(&key) {
            findings.push(wrong(row.line, "a second row of one function"));
            continue;
        }
        rows.insert(
            key,
            Row {
                line: row.line,
                sites,
            },
        );
    }
    rows
}

/// The value of the optional column `key` that `row` has, written `<key>:
/// <value>`, where it has it.
fn keyed<'r>(row: &'r list::Row, key: &str) -> Option<&'r str> {
    row.keyed
        .iter()
        .find_map(|said| said.strip_prefix(key)?.strip_prefix(": "))
}

/// A test file with one marked pause in `waits`.
const ONE_MARKED: &str = "fn waits() {\n    #[expect(clippy::disallowed_methods, reason = \"debt \
     (ci/pauses.tsv): a poll\")]\n    std::thread::sleep(D);\n}\n";

/// A program's file with one marked poll in `waits`.
const ONE_POLL: &str = "fn waits() {\n    #[expect(clippy::disallowed_methods, reason = \"debt \
     (ci/polls.tsv): a poll\")]\n    std::thread::sleep(D);\n}\n";

/// A file that keeps one pause of each class, each function of
/// [`PAUSING`] among them, beside a lift of another refused function whose
/// reason is its own and a lift whose reason is another lint's.
const EACH_CLASS: &str = "fn waits() {\n    \
     #[expect(clippy::disallowed_methods, reason = \"deadline: the session's timer\")]\n    \
     std::thread::park_timeout(D);\n    \
     #[expect(clippy::disallowed_methods, reason = \"protocol timer (RFC 6762, section 6): the \
     responder's delay\")]\n    std::thread::sleep(D);\n    \
     #[expect(clippy::disallowed_methods, reason = \"sampling: the load's period\")]\n    \
     std::thread::sleep_until(T);\n    \
     #[expect(clippy::disallowed_methods, reason = \"remote backoff: the server said later\")]\n    \
     std::thread::sleep(D);\n    \
     #[expect(clippy::disallowed_methods, reason = \"exhaustion backoff: no descriptor left\")]\n    \
     std::thread::sleep(D);\n    \
     #[expect(clippy::disallowed_methods, reason = \"human time: a person's typing\")]\n    \
     std::thread::sleep(D);\n    \
     #[expect(clippy::disallowed_methods, reason = \"test subject: the window nothing happens \
     in\")]\n    std::thread::sleep(D);\n    \
     #[expect(clippy::disallowed_methods, reason = \"the one way to start a helper\")]\n    \
     std::process::Command::new(P);\n    \
     #[expect(dead_code, reason = \"no pause\")]\n    fn unused() {}\n}\n";

/// C-TEST-44.
pub(crate) const RULE: Rule = Rule {
    id: PAUSES.id,
    paragraph: PAUSES.id,
    holds: "every pause a test or a test kit keeps names its class; every one marked as a debt \
            has its row in ci/pauses.tsv, and every row its marked pauses; no program's poll is \
            marked so",
    // A table matched to the tree (decision 0279's classes): the list
    // against the pauses the code marks, both ways, and every kept pause's
    // reason a class.
    class: Class::Positive,
    reach: Reach::Tree,
    places: &["ci/pauses.tsv", "crates/"],
    set: Set::Lint,
    reads: Reads::Rust,
    check: check_pauses,
    breakers: &[
        Case {
            name: "a test's pause whose reason begins with no class",
            files: &[(
                "crates/a/tests/t.rs",
                "fn waits() {\n    #[expect(clippy::disallowed_methods, reason = \"the kernel \
                 says nothing\")]\n    std::thread::sleep(D);\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a pause by a renamed import whose reason begins with no class",
            files: &[(
                "crates/a/tests/t.rs",
                "use std::thread::sleep as rest;\nfn waits() {\n    \
                 #[expect(clippy::disallowed_methods, reason = \"a settle\")]\n    rest(D);\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a test kit's whole function kept with no class, a park among its statements",
            files: &[(
                "crates/a-testkit/src/lib.rs",
                "#[expect(clippy::disallowed_methods, reason = \"a look again\")]\nfn waits() {\n    \
                 let _ = 1;\n    std::thread::park_timeout(D);\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a test's pause with no reason",
            files: &[(
                "crates/a/src/lib.rs",
                "#[cfg(test)]\nmod tests {\n    fn waits() {\n        \
                 #[expect(clippy::disallowed_methods)]\n        std::thread::sleep(D);\n    }\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a class that says nothing after it",
            files: &[(
                "crates/a/tests/t.rs",
                "fn waits() {\n    #[expect(clippy::disallowed_methods, reason = \"test subject: \
                 \")]\n    std::thread::sleep(D);\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a debt's mark that says nothing after it",
            files: &[(
                "crates/a/tests/t.rs",
                "fn waits() {\n    #[expect(clippy::disallowed_methods, reason = \"debt \
                 (ci/pauses.tsv): \")]\n    std::thread::sleep(D);\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a protocol timer that names no section",
            files: &[(
                "crates/a/tests/t.rs",
                "fn waits() {\n    #[expect(clippy::disallowed_methods, reason = \"protocol timer \
                 (RFC 6762): the delay\")]\n    std::thread::sleep(D);\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a class's words not at the reason's start",
            files: &[(
                "crates/a/tests/t.rs",
                "fn waits() {\n    #[expect(clippy::disallowed_methods, reason = \"a look, a test \
                 subject: none\")]\n    std::thread::sleep(D);\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a pause in a macro's tokens kept with no class",
            files: &[(
                "crates/a/tests/t.rs",
                "fn waits() {\n    run! {\n        #[expect(clippy::disallowed_methods, reason = \
                 \"a settle\")]\n        std::thread::sleep(D);\n    }\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a call of the file's own macro that pauses, kept with no class",
            files: &[(
                "crates/a/tests/t.rs",
                "macro_rules! settle {\n    () => { std::thread::sleep(D) };\n}\nfn waits() {\n    \
                 #[expect(clippy::disallowed_methods, reason = \"a settle\")]\n    settle!();\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a marked pause with no row",
            files: &[("crates/a/tests/t.rs", ONE_MARKED)],
            links: &[],
        },
        Case {
            name: "a row whose function marks no pause",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                ("crates/a/tests/t.rs", "fn waits() {}\n"),
            ],
            links: &[],
        },
        Case {
            name: "a row that counts otherwise than the code",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 2\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
        },
        Case {
            name: "a row of another function than the one marked",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\tother\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
        },
        Case {
            name: "a row with no last day",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 1\tuntil: 2027-02-30\trow: M0.171\ta poll\n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
        },
        Case {
            name: "a row with no roadmap row",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: 0.171\ta poll\n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
        },
        Case {
            name: "a debt's mark the text writes where no attribute gives it",
            files: &[(
                "crates/a/tests/t.rs",
                "const SAID: &str = r#\"reason = \"debt (ci/pauses.tsv): a poll\"\"#;\n",
            )],
            links: &[],
        },
        Case {
            name: "a row of five columns",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
        },
        Case {
            name: "a list whose header declares other columns",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\twhy\ncrates/a/tests/t.rs\twaits\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
        },
        Case {
            name: "a mark outside every function",
            files: &[(
                "crates/a/tests/t.rs",
                "#[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a \
                 poll\")]\nmod m {}\n",
            )],
            links: &[],
        },
        Case {
            name: "a file with a mark that does not parse",
            files: &[(
                "crates/a/tests/t.rs",
                "fn waits( { \"debt (ci/pauses.tsv): \"",
            )],
            links: &[],
        },
        Case {
            name: "a row that counts no pause",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 0\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
        },
        Case {
            name: "a row whose count is signed",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: +1\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
        },
        Case {
            name: "a row with an empty reason",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\t \n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
        },
        Case {
            name: "a second row of one function",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\ncrates/a/tests/t.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
        },
        Case {
            name: "a whole function marked",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                (
                    "crates/a/tests/t.rs",
                    "#[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\nfn waits() {\n    std::thread::sleep(D);\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a mark inside a macro's tokens",
            files: &[(
                "crates/a/tests/t.rs",
                "proptest! {\n    fn c_test_44_mark_in_the_tokens_of_a_macro() {\n        #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n        std::thread::sleep(D);\n    }\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a method's row named without its type",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                (
                    "crates/a/tests/t.rs",
                    "struct S;\nimpl S {\n    fn waits(&self) {\n        #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n        std::thread::sleep(D);\n    }\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "two functions of one name in one file, one row for both",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 2\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                (
                    "crates/a/tests/t.rs",
                    "fn waits() {\n    #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n    std::thread::sleep(D);\n}\nmod inner {\n    fn waits() {\n        #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n        std::thread::sleep(D);\n    }\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "one method of two traits' implementations for one type, one row for both",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\tS::run\tsites: 2\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                (
                    "crates/a/tests/t.rs",
                    "struct S;\nimpl A for S {\n    fn run(&self) {\n        #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n        std::thread::sleep(D);\n    }\n}\nimpl B for S {\n    fn run(&self) {\n        #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n        std::thread::sleep(D);\n    }\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a program's poll marked as a test's pause",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/src/lib.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                ("crates/a/src/lib.rs", ONE_MARKED),
            ],
            links: &[],
        },
    ],
    passers: &[
        Case {
            name: "a marked pause in a method, with its row",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\tS::waits\tsites: 2\tuntil: 2028-02-29\trow: M0.171\ta poll\n",
                ),
                (
                    "crates/a/tests/t.rs",
                    "struct S;\nimpl S {\n    fn waits(&self) {\n        \
                     #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): \
                     a poll\")]\n        std::thread::sleep(D);\n        let _ = || {\n            \
                     #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): \
                     a poll\")]\n            std::thread::sleep(D);\n        };\n    }\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a program's pause, left to its own rule, and another lint's expectation \
                   that gives a debt's reason",
            files: &[(
                "crates/a/src/lib.rs",
                "fn paces() {\n    #[expect(clippy::disallowed_methods, reason = \"input \
                 pacing\")]\n    std::thread::sleep(D);\n    #[expect(dead_code, reason = \
                 \"debt (ci/pauses.tsv): not this lint\")]\n    fn unused() {}\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a program's pause whose mark of a test's debt says nothing after it, left to \
                   C-CODE-44, which finds it without a class",
            files: &[(
                "crates/a/src/lib.rs",
                "fn waits() {\n    #[expect(clippy::disallowed_methods, reason = \"debt \
                 (ci/pauses.tsv): \")]\n    std::thread::sleep(D);\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a marked pause whose row the owner granted, citing the question",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\tgranted: Q-713\ta poll\n",
                ),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
        },
        Case {
            name: "a test's pause of each class, beside another function's lift and another \
                   lint's",
            files: &[("crates/a/tests/t.rs", EACH_CLASS)],
            links: &[],
        },
        Case {
            name: "a trait's provided method, a trait's implementation and a function inside a \
                   method, each with its row",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/tests/t.rs\tWaits::waits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\ncrates/a/tests/t.rs\t<S as Waits>::waits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\ncrates/a/tests/t.rs\tS::outer::inner\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                (
                    "crates/a/tests/t.rs",
                    "trait Waits {\n    fn waits(&self) {\n        #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n        std::thread::sleep(D);\n    }\n}\nstruct S;\nimpl Waits for S {\n    fn waits(&self) {\n        #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n        std::thread::sleep(D);\n    }\n}\nimpl S {\n    fn outer(&self) {\n        fn inner() {\n            #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n            std::thread::sleep(D);\n        }\n    }\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a library's test module and a test kit, each pause with its row, and a \
                   program's poll left to its own list",
            files: &[
                (
                    "ci/pauses.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\twhy\ncrates/a/src/lib.rs\ttests::waits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\ncrates/a-testkit/src/lib.rs\twaits\tsites: 1\tuntil: 2027-03-22\trow: M0.171\ta poll\n",
                ),
                (
                    "crates/a/src/lib.rs",
                    "fn polls() {\n    #[expect(clippy::disallowed_methods, reason = \"debt (ci/polls.tsv): a poll\")]\n    std::thread::sleep(D);\n}\n#[cfg(test)]\nmod tests {\n    fn waits() {\n        #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): a poll\")]\n        std::thread::sleep(D);\n    }\n}\n",
                ),
                ("crates/a-testkit/src/lib.rs", ONE_MARKED),
            ],
            links: &[],
        },
        Case {
            name: "no list and no mark",
            files: &[("crates/a/src/lib.rs", "fn f() {}\n")],
            links: &[],
        },
    ],
};

/// C-CODE-44.
pub(crate) const POLLS_RULE: Rule = Rule {
    id: POLLS.id,
    paragraph: POLLS.id,
    holds: "every pause a program keeps names its class; every poll marked as a debt has its \
            row in ci/polls.tsv, naming the work's owner, and every row its marked polls; no \
            test's pause is marked so",
    // A table matched to the tree, as C-TEST-44's.
    class: Class::Positive,
    reach: Reach::Tree,
    places: &["ci/polls.tsv", "crates/"],
    set: Set::Lint,
    reads: Reads::Rust,
    check: check_polls,
    breakers: &[
        Case {
            name: "a program's pause whose reason begins with no class",
            files: &[(
                "crates/a/src/lib.rs",
                "fn waits() {\n    #[expect(clippy::disallowed_methods, reason = \"a backoff no \
                 event can end\")]\n    std::thread::sleep(D);\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a program's park under a cfg_attr whose reason begins with no class",
            files: &[(
                "crates/a/src/lib.rs",
                "fn waits() {\n    #[cfg_attr(unix, expect(clippy::disallowed_methods, reason = \
                 \"looked at again\"))]\n    std::thread::park_timeout(D);\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a marked poll with no row",
            files: &[("crates/a/src/lib.rs", ONE_POLL)],
            links: &[],
        },
        Case {
            name: "a row that names no owner",
            files: &[
                (
                    "ci/polls.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\t[owner:]\twhy\ncrates/a/src/lib.rs\twaits\tsites: 1\towner: \tuntil: 2027-01-31\trow: M0.87\ta poll\n",
                ),
                ("crates/a/src/lib.rs", ONE_POLL),
            ],
            links: &[],
        },
        Case {
            name: "a row without its owner's column",
            files: &[
                (
                    "ci/polls.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\t[owner:]\twhy\ncrates/a/src/lib.rs\twaits\tsites: 1\tuntil: 2027-01-31\trow: M0.87\ta poll\n",
                ),
                ("crates/a/src/lib.rs", ONE_POLL),
            ],
            links: &[],
        },
        Case {
            name: "a test's pause marked as a program's poll",
            files: &[
                (
                    "ci/polls.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\t[owner:]\twhy\ncrates/a/src/lib.rs\ttests::waits\tsites: 1\towner: cirust6\tuntil: 2027-01-31\trow: M0.87\ta poll\n",
                ),
                (
                    "crates/a/src/lib.rs",
                    "#[cfg(test)]\nmod tests {\n    #[test]\n    fn waits() {\n        #[expect(clippy::disallowed_methods, reason = \"debt (ci/polls.tsv): a poll\")]\n        std::thread::sleep(D);\n    }\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a program's pause whose mark of a test's debt says nothing after it",
            files: &[(
                "crates/a/src/lib.rs",
                "fn waits() {\n    #[expect(clippy::disallowed_methods, reason = \"debt \
                 (ci/pauses.tsv): \")]\n    std::thread::sleep(D);\n}\n",
            )],
            links: &[],
        },
    ],
    passers: &[
        Case {
            name: "a program's poll with its row and its owner, beside a test's pause",
            files: &[
                (
                    "ci/polls.tsv",
                    "# kind: exceptions\n# columns:\tpath\tfunction\t[sites:]\t[owner:]\twhy\ncrates/a/src/lib.rs\twaits\tsites: 1\towner: cirust6\tuntil: 2027-01-31\trow: M0.87\ta poll\n",
                ),
                ("crates/a/src/lib.rs", ONE_POLL),
                ("crates/a/tests/t.rs", ONE_MARKED),
            ],
            links: &[],
        },
        Case {
            name: "a program's pause of each class, beside a test's pause with no class, left to \
                   its own rule",
            files: &[
                ("crates/a/src/lib.rs", EACH_CLASS),
                (
                    "crates/a/tests/t.rs",
                    "fn waits() {\n    #[expect(clippy::disallowed_methods, reason = \"a \
                     settle\")]\n    std::thread::sleep(D);\n}\n",
                ),
            ],
            links: &[],
        },
    ],
};

#[cfg(test)]
mod tests {
    use super::PauseClass;
    use crate::day::Day;

    /// Boundary values of the calendar: the last day of each kind of month
    /// and the day after it, and February in a leap year by each of the
    /// Gregorian rules (oracle: the Gregorian calendar's rules).
    /// Verifies: C-TEST-44, C-CODE-44
    #[test]
    fn a_day_is_one_the_calendar_has() {
        for (day, is) in [
            ("2027-01-31", true),
            ("2027-04-30", true),
            ("2027-04-31", false),
            ("2027-02-28", true),
            ("2027-02-29", false),
            ("2028-02-29", true),
            ("2100-02-29", false),
            ("2000-02-29", true),
            ("2027-13-01", false),
            ("2027-00-10", false),
            ("2027-01-00", false),
            ("2027-1-01", false),
            ("27-01-01", false),
            ("2027-01-01-01", false),
            ("2027-0a-01", false),
        ] {
            assert_eq!(Day::written(day).is_some(), is, "{day}");
        }
    }

    /// Equivalence partitioning of a kept pause's reason, with each
    /// class's boundaries: each class with something said after it, a
    /// protocol timer with its standard and its section, and a debt of
    /// either list, against no class, a class's words without their colon
    /// or not at the start, a class that says nothing after it, and a
    /// protocol timer that lacks its standard, its section or why (oracle:
    /// the closed list of CONTRIBUTING.md §5d rule 44).
    /// Verifies: C-TEST-44, C-CODE-44
    #[test]
    fn a_pause_s_reason_begins_with_one_class_of_the_closed_list() {
        for (reason, class) in [
            ("deadline: the session's timer", Some(PauseClass::Deadline)),
            (
                "protocol timer (RFC 6762, section 6): the responder's delay",
                Some(PauseClass::ProtocolTimer),
            ),
            ("sampling: the load's period", Some(PauseClass::Sampling)),
            (
                "remote backoff: the server",
                Some(PauseClass::RemoteBackoff),
            ),
            (
                "exhaustion backoff: no descriptor",
                Some(PauseClass::ExhaustionBackoff),
            ),
            ("human time: a person's typing", Some(PauseClass::HumanTime)),
            ("test subject: the window", Some(PauseClass::TestSubject)),
            (
                "debt (ci/pauses.tsv): a settle",
                Some(PauseClass::Debt { tests: true }),
            ),
            (
                "debt (ci/polls.tsv): a look",
                Some(PauseClass::Debt { tests: false }),
            ),
            ("the kernel says nothing", None),
            ("", None),
            ("deadline the session's timer", None),
            ("Deadline: the session's timer", None),
            ("a look, test subject: none", None),
            ("test subject: ", None),
            ("test subject:   ", None),
            ("debt (ci/pauses.tsv): ", None),
            ("debt (ci/other.tsv): a look", None),
            ("protocol timer (RFC 6762): the delay", None),
            ("protocol timer (, section 6): the delay", None),
            ("protocol timer (RFC 6762, ): the delay", None),
            ("protocol timer (RFC 6762, section 6): ", None),
            ("protocol timer (RFC 6762, section 6) the delay", None),
            ("protocol timer: RFC 6762 section 6", None),
        ] {
            assert_eq!(PauseClass::of(reason), class, "{reason:?}");
        }
    }
}
