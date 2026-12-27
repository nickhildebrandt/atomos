// SPDX-License-Identifier: Apache-2.0

//! C-ORACLES-2: an oracle test that asks the pinned environment is run only
//! by `pinned` groups of `ci/oracles.tsv`, and a `pinned` group runs one
//! (decision 0077, §5d rule 33).
//!
//! Class P, positive: the oracle groups held to the tests, both ways. A
//! test asks the pinned environment where its body reaches the variable
//! that names it to a test, the test kit's `oracle::ENVIRONMENT`
//! (`ATOMOS_ORACLES`): through `atomos_testkit::run::pinned`,
//! `run::pinned_orphanless`, `run::Kept::pinned`, `oracle::words`,
//! `oracle::path` or `oracle::laid_over`, or through any helper of its own
//! crate or of the test kit that calls one of them, as the call graph of
//! the crates' syntax trees reads it ([`super::calls`]). The mechanism stage
//! lays the environment out and names it only to a group whose programs say
//! `pinned`; a test it runs in any other group finds no environment and
//! fails, on every machine (foldtrain4, 2026-12-26: atomos-config's
//! `the_clock_is_waited_for_again_only_where_` group without it). And a
//! `pinned` group none of whose tests asks the environment lays it out for
//! nothing, or names the wrong tests.
//!
//! The groups that run a test are read as the mechanism stage runs them
//! (`oracle_group_resolved` in `ci/legacy.sh`): a group of the test's crate
//! with a filter runs it where the filter is a part of the test's name --
//! its modules within its target and its own, as libtest names it -- and a
//! group without one runs it where no group of the crate with a filter
//! does. A test is an oracle where it is ignored with an oracle's reason
//! (C-TESTCODE-4's form); C-TESTCODE-4 holds that a group runs it at all,
//! and reads the list's rows, so a row that is no group, and a list that
//! is absent or no text, are its findings and none of this rule's. The test
//! kit's constant is asked of a tree only where a group says `pinned`:
//! without one no test can stand where the environment is laid out, and a
//! tree without the test kit, a fixture's, breaks nothing.
//!
//! What it cannot see, said: what [`super::calls`] cannot -- a method
//! called on a value of another crate's type or of a type its file never
//! names, a function handed on by a bare name, a path a macro makes or a
//! test a macro's body defines (`proptest!`), a module a `#[path]` moves;
//! a test of a `harness = false` target, ignored by its harness's call,
//! which no group with a filter runs; a test target that
//! `required-features` keeps from the mechanism stage's groups with a
//! filter, whose tests it counts as run; and a test that names the
//! variable by its value, `"ATOMOS_ORACLES"`, rather than by the test
//! kit's constant. What it cannot see of a test's way to the environment
//! it reads as no way: a test that asks the environment only so stands in
//! an unpinned group unseen, and a `pinned` group whose tests all ask so
//! is found idle -- the remedy is the way written so that the reading
//! sees it, a call by its path or a method of a type the file names.

use std::collections::{HashMap, HashSet};

use super::calls::Index;
use super::groups::{Group, ORACLES, Row, rows};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-ORACLES-2";

/// The crate whose constant names the pinned environment to a test.
const KIT: &str = "atomos-testkit";

/// The constant's path in its crate.
const ENVIRONMENT: [&str; 2] = ["oracle", "ENVIRONMENT"];

/// Its file, where its absence is said.
const KIT_FILE: &str = "crates/atomos-testkit/src/oracle.rs";

/// The places the rule reads.
const PLACES: &[&str] = &["crates/", ORACLES];

/// The test kit, as the cases need it: the constant, the oracle's command
/// line read from it, and the one way a test starts a pinned program.
const ORACLE_KIT: (&str, &str) = (
    KIT_FILE,
    "pub const ENVIRONMENT: &str = \"ATOMOS_ORACLES\";\n\
     pub fn words(program: &str) -> Vec<OsString> {\n    \
     pinned(std::env::var_os(ENVIRONMENT).as_deref(), program)\n}\n",
);

/// The test kit's runner.
const RUN_KIT: (&str, &str) = (
    "crates/atomos-testkit/src/run.rs",
    "pub fn command(program: &str) -> Command { Command::new(program) }\n\
     pub fn pinned(program: &str) -> Command { started(crate::oracle::words(program)) }\n",
);

/// atomos-config's claim of the clock as it stood on foldtrain4's rebase,
/// shortened: a test of the library that asks the pinned bash through a
/// helper of its tests module.
const WAITING: (&str, &str) = (
    "crates/atomos-config/src/expectations/updates/waiting.rs",
    "pub fn claim() {}\n\n#[cfg(test)]\nmod tests {\n    \
     fn claimed(at: &str) -> bool {\n        \
     let ran = atomos_testkit::run::pinned(\"bash\")\n            \
     .args([\"-c\", at])\n            .output()\n            .expect(\"bash runs\");\n        \
     ran.status.success()\n    }\n\n    #[test]\n    \
     #[ignore = \"an oracle: needs the pinned bash, awk, cat, tr, sleep and mkdir, and the \
     mechanism stage runs it\"]\n    \
     fn the_clock_is_waited_for_again_only_where_it_was_set_as_the_claim_began() {\n        \
     assert!(claimed(\"x\"));\n    }\n}\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "an oracle test that asks the pinned environment is run by pinned groups alone, and \
                a pinned group runs one",
    verifies: &[],
    // Positive (decision 0279): the groups held to the tests' call graphs,
    // both ways.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "foldtrain4's rebase, 2026-12-26: a test that asks the pinned bash through a \
                   helper, in a group without `pinned`",
            files: &[
                ORACLE_KIT,
                RUN_KIT,
                WAITING,
                (
                    ORACLES,
                    "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n\
                     atomos-config\tbash sh awk cat tr sleep mkdir printf rm\tfilter: \
                     the_clock_is_waited_for_again_only_where_\tthe clock waited for\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/expectations/updates/waiting.rs",
                line: 14,
                says: "asks the pinned environment",
            }]),
        },
        Breaker {
            name: "a pinned group whose tests ask nothing of the environment, and one that runs \
                   no test",
            files: &[
                ORACLE_KIT,
                RUN_KIT,
                (
                    "crates/atomos-a/tests/zones.rs",
                    "#[test]\n#[ignore = \"an oracle: needs zdump, and the mechanism stage runs \
                     it\"]\nfn every_zone_changes_as_zdump_says() {\n    \
                     atomos_testkit::run::command(\"zdump\");\n}\n",
                ),
                (
                    ORACLES,
                    "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n\
                     atomos-a\tpinned /usr/bin/zdump unshare\tfilter: every_zone_\tzdump's \
                     table\natomos-a\tpinned /usr/bin/date\tfilter: the_date_\tthe date\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/oracles.tsv",
                    line: 3,
                    says: "lays the pinned environment out for its tests (`pinned`), and none of the oracle tests it",
                },
                Expected {
                    path: "ci/oracles.tsv",
                    line: 4,
                    says: "lays the pinned environment out for its tests (`pinned`), and none of the oracle tests it",
                },
            ]),
        },
        Breaker {
            name: "a test that asks the environment run by its crate's general group without \
                   `pinned` beside a pinned group of another test",
            files: &[
                ORACLE_KIT,
                RUN_KIT,
                (
                    "crates/atomos-a/tests/shells.rs",
                    "use atomos_testkit::run;\n\n#[test]\n#[ignore = \"an oracle: needs zsh, and \
                     the mechanism stage runs it\"]\nfn a_script_run_in_zsh_completes() {\n    \
                     run::pinned(\"zsh\");\n}\n\n#[test]\n#[ignore = \"an oracle: needs bash, \
                     and the mechanism stage runs it\"]\nfn bash_completes() {\n    \
                     run::pinned(\"bash\");\n}\n",
                ),
                (
                    ORACLES,
                    "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n\
                     atomos-a\tbash\tbash runs the script\natomos-a\tpinned /usr/bin/zsh\t\
                     filter: a_script_run_in_\tzsh runs it\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/tests/shells.rs",
                line: 10,
                says: "asks the pinned environment (atomos_a::tests::bash_completes ->",
            }]),
        },
        Breaker {
            name: "the test kit without the constant that names the environment, and a group \
                   that lays the environment out",
            files: &[
                RUN_KIT,
                (
                    ORACLES,
                    "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\natomos-a\tpinned /usr/bin/msgfmt\tmsgfmt compiles\n",
                ),
                ("crates/atomos-a/src/lib.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-testkit/src/oracle.rs",
                line: 0,
                says: "holds no constant oracle::ENVIRONMENT, which names the pinned environment to a test and",
            }]),
        },
        Breaker {
            name: "a file the parser refuses",
            files: &[
                ORACLE_KIT,
                (
                    ORACLES,
                    "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\natomos-a\tmsgfmt\tmsgfmt compiles\n",
                ),
                ("crates/atomos-a/src/lib.rs", "fn f( {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read (line 1, column 5",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "the clock's test in its group with `pinned`, a test that asks the machine's \
                   program in a group without it, and a group with `pinned` whose test asks \
                   through the crate's library",
            files: &[
                ORACLE_KIT,
                RUN_KIT,
                WAITING,
                (
                    "crates/atomos-config/tests/zones.rs",
                    "#[test]\n#[ignore = \"an oracle: needs zdump, and the mechanism stage runs \
                     it\"]\nfn every_zone_changes_as_zdump_says() {\n    \
                     atomos_testkit::run::command(\"zdump\");\n}\n\n#[test]\n#[ignore = \"an \
                     oracle: needs the pinned date, and the mechanism stage runs it\"]\n\
                     fn the_date_is_the_library_s() {\n    atomos_config::claim_dated();\n}\n",
                ),
                (
                    "crates/atomos-config/src/lib.rs",
                    "pub fn claim_dated() {\n    let _ = atomos_testkit::oracle::words(\"date\");\n}\n",
                ),
                (
                    ORACLES,
                    "# The groups.\n# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n\
                     atomos-config\tpinned /usr/bin/bash unshare\tfilter: \
                     the_clock_is_waited_for_again_only_where_\tthe clock waited for\n\
                     atomos-config\tzdump\tfilter: every_zone_\tzdump's table\n\
                     atomos-config\tpinned /usr/bin/date\tthe date\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a test of another crate that calls a crate's functions named as a helper of \
                   its tests module and of its programs that ask the environment, which no \
                   other crate can name, in a group without `pinned`",
            files: &[
                ORACLE_KIT,
                RUN_KIT,
                WAITING,
                (
                    "crates/atomos-config/src/lib.rs",
                    "pub fn claimed(at: &str) -> bool {\n    at.is_empty()\n}\n\
                     pub fn handed() {}\n",
                ),
                (
                    "crates/atomos-config/src/main.rs",
                    "fn handed() {\n    atomos_testkit::run::pinned(\"bash\");\n}\n",
                ),
                (
                    "crates/atomos-config/src/bin/claim.rs",
                    "fn claimed() {\n    atomos_testkit::run::pinned(\"bash\");\n}\n",
                ),
                (
                    "crates/atomos-b/tests/claims.rs",
                    "#[test]\n#[ignore = \"an oracle: needs msgfmt, and the mechanism stage runs \
                     it\"]\nfn a_claim_is_read() {\n    \
                     assert!(atomos_config::claimed(\"\"));\n    atomos_config::handed();\n}\n",
                ),
                (
                    ORACLES,
                    "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n\
                     atomos-config\tpinned /usr/bin/bash unshare\tfilter: \
                     the_clock_is_waited_for_again_only_where_\tthe clock waited for\n\
                     atomos-b\tmsgfmt\tmsgfmt compiles\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "no oracle groups at all: C-TESTCODE-4's to say",
            files: &[ORACLE_KIT, ("crates/atomos-a/src/lib.rs", "fn f() {}\n")],
            links: &[],
        },
    ]),
};

/// A finding of the rule.
fn finding(path: &str, (line, column): (usize, usize), message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message,
    }
}

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    let Some(text) = tree
        .file(ORACLES)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
    else {
        return found;
    };
    // A list whose header declares no columns, or others, is
    // C-TESTCODE-4's to say, as a row that is no group is.
    let Ok(listed) = rows(text) else {
        return found;
    };
    let groups: Vec<Group> = listed
        .into_iter()
        .filter_map(|row| match row {
            Row::Group(group) => Some(group),
            Row::Malformed(_) => None,
        })
        .collect();
    // A test is an oracle by its ignore's reason (C-TESTCODE-4).
    let index = Index::read(tree, crate::testing::is_oracle_reason, ID, &mut found);
    let path: Vec<String> = ENVIRONMENT
        .iter()
        .map(|segment| (*segment).to_owned())
        .collect();
    let Some(seed) = index.item(KIT, &path) else {
        // Without the constant no test can ask the environment, which
        // only a group that lays it out makes a fault.
        if !groups.iter().any(Group::pinned) {
            return found;
        }
        found.push(finding(
            KIT_FILE,
            (0, 0),
            format!(
                "holds no constant {}, which names the pinned environment to a test and which \
                 every test that asks the environment reaches: restore it, or name the \
                 constant that took its place here",
                ENVIRONMENT.join("::")
            ),
        ));
        return found;
    };
    let reached = index.reaching(seed);
    let mut asking: HashSet<usize> = HashSet::new();
    for test in &index.tests {
        let item = &index.items[test.item];
        let krate = item.krate;
        let named: Vec<&Group> = groups
            .iter()
            .filter(|group| {
                group.crate_name == krate
                    && !group.filter.is_empty()
                    && test.named.contains(group.filter.as_str())
            })
            .collect();
        let running: Vec<&Group> = if named.is_empty() {
            groups
                .iter()
                .filter(|group| group.crate_name == krate && group.filter.is_empty())
                .collect()
        } else {
            named
        };
        let asks = reached.contains_key(&test.item);
        for group in &running {
            if asks {
                asking.insert(group.line);
            }
        }
        if !asks {
            continue;
        }
        for group in running.iter().filter(|group| !group.pinned()) {
            found.push(finding(
                item.file,
                test.at,
                format!(
                    "asks the pinned environment ({}), and the group of {ORACLES} line {} runs \
                     it without `pinned`, so that ATOMOS_ORACLES names it no environment: add \
                     `pinned` to that group's programs",
                    way(&index, &reached, test.item),
                    group.line
                ),
            ));
        }
    }
    for group in groups.iter().filter(|group| group.pinned()) {
        if !asking.contains(&group.line) {
            found.push(finding(
                ORACLES,
                (group.line, 0),
                "lays the pinned environment out for its tests (`pinned`), and none of the \
                 oracle tests it runs asks it: take `pinned` out of its programs, or give it the \
                 tests that ask the environment"
                    .to_owned(),
            ));
        }
    }
    found
}

/// The way from the item at `from` to the environment, as a finding says
/// it: each item it names on its way, `a -> b -> c`.
fn way(index: &Index<'_>, reached: &HashMap<usize, usize>, from: usize) -> String {
    let mut said = vec![index.items[from].said()];
    let mut at = from;
    while let Some(next) = reached.get(&at).copied().filter(|next| *next != at) {
        said.push(index.items[next].said());
        at = next;
    }
    said.join(" -> ")
}

#[cfg(test)]
mod tests {
    use super::{ID, RULE, check};

    /// Each finding of the rule's breaker `at`, as it is said.
    fn found(at: usize) -> Vec<String> {
        check(&RULE.breakers.all()[at].tree())
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// A finding at `at`, saying `said`, as the rule says it.
    fn said(at: &str, said: &str) -> String {
        format!("{at}: {said} ({ID})")
    }

    /// Verifies: REQ-CI-6084. Technique: partition (foldtrain4's group
    /// without `pinned` for a test that asks through a helper; a pinned
    /// group whose test asks nothing, and one that runs none; a crate's
    /// general group running a test the pinned group's filter does not
    /// name; the test kit without its constant; a file the parser
    /// refuses). Oracle: specification -- the mechanism stage's choice of a
    /// test's groups (`oracle_group_resolved`), and the way a test reaches
    /// the environment, said from the test to the constant.
    #[test]
    fn each_breaker_is_found_with_the_way_to_the_environment() {
        let unpinned = |test: &str, at: &str, way: &str, line: usize| {
            said(
                at,
                &format!(
                    "asks the pinned environment ({test} -> {way}atomos_testkit::run::pinned -> \
                     atomos_testkit::oracle::words -> atomos_testkit::oracle::ENVIRONMENT), and \
                     the group of ci/oracles.tsv line {line} runs it without `pinned`, so that \
                     ATOMOS_ORACLES names it no environment: add `pinned` to that group's \
                     programs"
                ),
            )
        };
        let idle = |line: usize| {
            said(
                &format!("ci/oracles.tsv:{line}:0"),
                "lays the pinned environment out for its tests (`pinned`), and none of the \
                 oracle tests it runs asks it: take `pinned` out of its programs, or give it the \
                 tests that ask the environment",
            )
        };
        assert_eq!(
            found(0),
            vec![unpinned(
                "atomos_config::expectations::updates::waiting::tests::the_clock_is_waited_for_again_only_where_it_was_set_as_the_claim_began",
                "crates/atomos-config/src/expectations/updates/waiting.rs:14:5",
                "atomos_config::expectations::updates::waiting::tests::claimed -> ",
                3,
            )]
        );
        assert_eq!(found(1), vec![idle(3), idle(4)]);
        assert_eq!(
            found(2),
            vec![unpinned(
                "atomos_a::tests::bash_completes",
                "crates/atomos-a/tests/shells.rs:10:1",
                "",
                3,
            )]
        );
        assert_eq!(
            found(3),
            vec![said(
                "crates/atomos-testkit/src/oracle.rs:0:0",
                "holds no constant oracle::ENVIRONMENT, which names the pinned environment to a \
                 test and which every test that asks the environment reaches: restore it, or \
                 name the constant that took its place here",
            )]
        );
        let refused = found(4);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            refused[0].starts_with("crates/atomos-a/src/lib.rs:0:0: is no Rust the rule can read"),
            "{refused:?}"
        );
    }

    /// Verifies: REQ-CI-6084. Technique: partition (a list that is no text,
    /// a row that is no group, a list whose header declares no columns,
    /// groups none of which lays the environment
    /// out, a tree without the test kit). Oracle: specification -- what
    /// C-TESTCODE-4 finds of the list, this rule leaves to it, and the test
    /// kit's constant is asked of a tree only where a group lays the
    /// environment out.
    #[test]
    fn a_list_that_does_not_read_is_left_to_the_rule_of_the_groups() {
        let mut tree = crate::Tree::new();
        tree.insert("crates/atomos-a/src/lib.rs", "fn f() {}\n");
        tree.insert("ci/oracles.tsv", b"\xff".as_slice());
        assert_eq!(check(&tree), Vec::new());
        tree.insert(
            "ci/oracles.tsv",
            "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\natomos-a\tpinned\n",
        );
        assert_eq!(check(&tree), Vec::new());
        tree.insert(
            "ci/oracles.tsv",
            "# The groups.\n# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\natomos-a\tmsgfmt\tmsgfmt compiles\n",
        );
        assert_eq!(check(&tree), Vec::new());
        tree.insert("ci/oracles.tsv", "atomos-a\tpinned /usr/bin/sh\tsh runs\n");
        assert_eq!(check(&tree), Vec::new());
        tree.insert(
            "ci/oracles.tsv",
            "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\natomos-a\tpinned /usr/bin/sh\tsh runs\n",
        );
        assert_eq!(
            check(&tree)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec![said(
                "crates/atomos-testkit/src/oracle.rs:0:0",
                "holds no constant oracle::ENVIRONMENT, which names the pinned environment to a \
                 test and which every test that asks the environment reaches: restore it, or \
                 name the constant that took its place here",
            )]
        );
    }
}
