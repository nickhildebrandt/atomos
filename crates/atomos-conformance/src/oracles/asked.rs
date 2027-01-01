// SPDX-License-Identifier: Apache-2.0

//! C-ORACLES-2: an oracle test that asks the pinned environment is run only
//! by `pinned` groups of `ci/oracles.tsv`, and a `pinned` group runs one
//! (decision 0077, §5d rule 33); and every test that asks it is a
//! row of `ci/oracles-asked.tsv`, every row such a test.
//!
//! Class P, positive: the oracle groups and the list held to the tests,
//! both ways. A test asks the pinned environment where its body reaches the
//! variable that names it to a test, the test kit's `oracle::ENVIRONMENT`
//! (`ATOMOS_ORACLES`): through `atomos_testkit::run::pinned`,
//! `run::pinned_orphanless`, `run::Kept::pinned`, `oracle::words`,
//! `oracle::path` or `oracle::laid_over`, or through any helper of its own
//! crate or of the test kit that calls one of them, as the call graph of
//! the crates' syntax trees reads it ([`crate::calls`]). The mechanism stage
//! lays the environment out and names it only to a group whose programs say
//! `pinned`; a test it runs in any other group finds no environment and
//! fails, on every machine (foldtrain4, 2026-12-26: atomos-config's
//! `the_clock_is_waited_for_again_only_where_` group without it). And a
//! `pinned` group none of whose tests asks the environment lays it out for
//! nothing, or names the wrong tests.
//!
//! A test is named as libtest names it, by the module walk of the
//! programs that reads every module where the compiler does, a `#[path]`'s
//! among them ([`inventory::defined`]): its program's crate and target, and
//! its full name, its modules within its target and its own -- the lists'
//! one identity of a test. Any test that asks the environment -- an
//! oracle, a QEMU test of the effect stage (decision 0360: the pinned `iw`
//! its guest asks), or another -- fails where it is run without it: run by
//! name (2026-12-30, three sessions by `vm-qemu.sh`: "`ATOMOS_ORACLES`
//! names no environment laid out"), a runner cannot know it from the
//! test's name.
//! The rule derives the list of them, [`LIST`], each by that identity, in
//! order ([`listed`], which `cargo xtask build generated oracles-asked` writes),
//! and holds the tree's list to it: a test that asks and has no row is
//! found at the test, a row no such test is, and one out of order or
//! twice, at its line -- each naming the command; and a test function that
//! asks in a file no program's modules reach, which the list cannot name,
//! is found at the function, never passed over. Its head is the
//! command's; its mark and its declaration are held by the rules of
//! generated files and of the lists. A tree in which no test asks needs no
//! list.
//!
//! The groups that run a test are read as the mechanism stage runs them
//! (`oracle_group_resolved` in `ci/legacy.sh`): a group of the test's crate
//! with a filter runs it where the filter is a part of the test's full
//! name, and a group without one runs it where no group of the crate with
//! a filter does. A test is an oracle where it is ignored with an oracle's
//! reason (C-TESTCODE-4's form); C-TESTCODE-4 holds that a group runs it at
//! all, and reads the list's rows, so a row that is no group, and a list
//! that is absent or no text, are its findings and none of this rule's. The
//! test kit's constant is asked of a tree only where a group says `pinned`:
//! without one no test can stand where the environment is laid out, and a
//! tree without the test kit, a fixture's, breaks nothing.
//!
//! What it cannot see, said: what [`crate::calls`] cannot -- a method
//! called on a value of another crate's type or of a type its file never
//! names, a function handed on by a bare name, a path a macro makes or a
//! test a macro's body defines (`proptest!`), a module a `#[path]` moves
//! within a crate's `src/`, whose paths from `crate::`, `self::` and
//! `super::` the call graph reads from where its file lies (the way to
//! the constant alone: its tests' names are the module walk's); a module a
//! macro declares, which the module walk does not read, so that a test of
//! it that asks is found as one no program reaches; a test of a `harness =
//! false` target, ignored by its harness's call, which no group with a
//! filter runs and which is no function the reading names; a test target
//! that `required-features` keeps from the mechanism stage's groups with a
//! filter, whose tests it counts as run; and a test that names the
//! variable by its value, `"ATOMOS_ORACLES"`, rather than by the test
//! kit's constant. What it cannot see of a test's way to the environment
//! it reads as no way: a test that asks the environment only so stands in
//! an unpinned group unseen and goes unlisted, and a `pinned` group whose
//! tests all ask so is found idle -- the remedy is the way written so that
//! the reading sees it, a call by its path or a method of a type the file
//! names. Where the reading takes a path for more than it names, or a
//! call stands on a branch the test never takes (a helper that asks the
//! environment only for a machine it was told is pinned), or a test names
//! the constant without reading the variable (compares it in `assert_eq!`),
//! the list names a test more, which a run by name gives an environment it
//! does not ask (roadmap M0.695).

use std::collections::{BTreeSet, HashMap, HashSet};

use super::groups::{Group, ORACLES, Row, rows};
use crate::calls::{Index, TestFunction};
use crate::lists::identity::TestIdentity;
use crate::obsolete::inventory;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-ORACLES-2";

/// The crate whose constant names the pinned environment to a test.
const KIT: &str = "atomos-testkit";

/// The constant's path in its crate.
const ENVIRONMENT: [&str; 2] = ["oracle", "ENVIRONMENT"];

/// Its file, where its absence is said.
const KIT_FILE: &str = "crates/atomos-testkit/src/oracle.rs";

/// The list of the tests that ask the environment, which the rule derives
/// from the crates and holds.
pub const LIST: &str = "ci/oracles-asked.tsv";

/// The command that writes the list.
pub const GENERATOR: &str = "cargo xtask build generated oracles-asked";

/// The places the rule reads.
const PLACES: &[&str] = &["crates/", ORACLES, LIST];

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

/// atomos-config's library, whose modules reach the clock's file.
const CONFIG: (&str, &str) = (
    "crates/atomos-config/src/lib.rs",
    "pub mod expectations {\n    pub mod updates {\n        pub mod waiting;\n    }\n}\n",
);

/// A QEMU test of the test kit's acceptance target, in a module a `#[path]`
/// moves, that asks the environment through a helper two calls deep, as
/// the pinned `iw` its guest is given is asked (decision 0360).
const RADIOS: [(&str, &str); 2] = [
    (
        "crates/atomos-testkit/tests/qemu.rs",
        "#[path = \"qemu/radios.rs\"]\nmod radios;\n",
    ),
    (
        "crates/atomos-testkit/tests/qemu/radios.rs",
        "use std::path::PathBuf;\n\n#[test]\nfn the_radios_are_read_as_iw_reads_them() {\n    \
         let _ = environment();\n}\n\nfn environment() -> PathBuf {\n    laid()\n}\n\n\
         fn laid() -> PathBuf {\n    \
         PathBuf::from(std::env::var_os(atomos_testkit::oracle::ENVIRONMENT).unwrap_or_default())\n}\n",
    ),
];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "an oracle test that asks the pinned environment is run by pinned groups alone, and \
            a pinned group runs one; every test that asks it is a row of ci/oracles-asked.tsv, \
            and every row such a test",
    verifies: &[],
    // Positive (decision 0279): the groups and the list held to the
    // tests' call graphs, both ways.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "foldtrain4's rebase, 2026-12-26: a test that asks the pinned bash through a \
                   helper, in a group without `pinned`",
            files: &[
                ORACLE_KIT,
                RUN_KIT,
                CONFIG,
                WAITING,
                (
                    ORACLES,
                    "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n\
                     atomos-config\tbash sh awk cat tr sleep mkdir printf rm\tfilter: \
                     the_clock_is_waited_for_again_only_where_\tthe clock waited for\n",
                ),
                (
                    LIST,
                    "# @generated\n# kind: data\n# columns:\ttest\n\
                     atomos-config/lib/atomos_config/expectations::updates::waiting::tests::\
                     the_clock_is_waited_for_again_only_where_it_was_set_as_the_claim_began\n",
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
                    says: "lays the pinned environment out for its tests (`pinned`), and none of the oracle tests it runs asks it: take `pinned` out of its programs, or give it the tests",
                },
                Expected {
                    path: "ci/oracles.tsv",
                    line: 4,
                    says: "lays the pinned environment out for its tests (`pinned`), and none of the oracle tests it runs asks it: take `pinned` out of its programs, or give it the tests",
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
                (
                    LIST,
                    "# @generated\n# kind: data\n# columns:\ttest\n\
                     atomos-a/test/shells/a_script_run_in_zsh_completes\n\
                     atomos-a/test/shells/bash_completes\n",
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
        Breaker {
            name: "2026-12-30: a QEMU test that asks the environment through a helper two calls \
                   deep, in a module a `#[path]` moves, which the list does not name",
            files: &[
                ORACLE_KIT,
                RUN_KIT,
                RADIOS[0],
                RADIOS[1],
                (LIST, "# @generated\n# kind: data\n# columns:\ttest\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-testkit/tests/qemu/radios.rs",
                line: 4,
                says: "asks the pinned environment (atomos_testkit::tests::radios::the_radios_are_read_as_iw_reads_them -> atomos_testkit::tests::radios::environment ->",
            }]),
        },
        Breaker {
            name: "a test that asks the environment in a file no program's modules reach",
            files: &[
                ORACLE_KIT,
                RUN_KIT,
                ("crates/atomos-a/src/lib.rs", "fn f() {}\n"),
                (
                    "crates/atomos-a/src/stray.rs",
                    "#[test]\nfn asks() {\n    atomos_testkit::run::pinned(\"sh\");\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/stray.rs",
                line: 2,
                says: "asks the pinned environment (atomos_a::stray::asks -> atomos_testkit::run::pinned -> atomos_testkit::oracle::words -> atomos_testkit::oracle::ENVIRONMENT), and",
            }]),
        },
        Breaker {
            name: "a row whose test is gone",
            files: &[
                ORACLE_KIT,
                RUN_KIT,
                (
                    LIST,
                    "# @generated\n# kind: data\n# columns:\ttest\n\
                     atomos-a/test/shells/bash_completes\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/oracles-asked.tsv",
                line: 4,
                says: "names the test atomos-a/test/shells/bash_completes, and no test of the tree by that name asks the pinned environment: write the list again with `cargo xtask",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "the clock's test in its group with `pinned`, a test that asks the machine's \
                   program in a group without it, and a group with `pinned` whose test asks \
                   through the crate's library, each test that asks listed",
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
                    "pub mod expectations {\n    pub mod updates {\n        pub mod waiting;\n    \
                     }\n}\n\npub fn claim_dated() {\n    \
                     let _ = atomos_testkit::oracle::words(\"date\");\n}\n",
                ),
                (
                    ORACLES,
                    "# The groups.\n# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n\
                     atomos-config\tpinned /usr/bin/bash unshare\tfilter: \
                     the_clock_is_waited_for_again_only_where_\tthe clock waited for\n\
                     atomos-config\tzdump\tfilter: every_zone_\tzdump's table\n\
                     atomos-config\tpinned /usr/bin/date\tthe date\n",
                ),
                (
                    LIST,
                    "# @generated\n# kind: data\n# columns:\ttest\n\
                     atomos-config/lib/atomos_config/expectations::updates::waiting::tests::\
                     the_clock_is_waited_for_again_only_where_it_was_set_as_the_claim_began\n\
                     atomos-config/test/zones/the_date_is_the_library_s\n",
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
                    "pub mod expectations {\n    pub mod updates {\n        pub mod waiting;\n    \
                     }\n}\n\npub fn claimed(at: &str) -> bool {\n    at.is_empty()\n}\n\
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
                (
                    LIST,
                    "# @generated\n# kind: data\n# columns:\ttest\n\
                     atomos-config/lib/atomos_config/expectations::updates::waiting::tests::\
                     the_clock_is_waited_for_again_only_where_it_was_set_as_the_claim_began\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "no oracle groups at all: C-TESTCODE-4's to say",
            files: &[ORACLE_KIT, ("crates/atomos-a/src/lib.rs", "fn f() {}\n")],
            links: &[],
        },
        Case {
            name: "the QEMU test that asks through two helpers, listed by its name as libtest \
                   names it",
            files: &[
                ORACLE_KIT,
                RUN_KIT,
                RADIOS[0],
                RADIOS[1],
                (
                    LIST,
                    "# @generated\n# kind: data\n# columns:\ttest\n\
                     atomos-testkit/test/qemu/radios::the_radios_are_read_as_iw_reads_them\n",
                ),
            ],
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

/// What the rule reads of a tree: the crates' items and test functions,
/// which items reach the environment, and the tests each test function is.
struct Read<'t> {
    /// The items and test functions, as the call graph reads them.
    index: Index<'t>,
    /// The test kit's constant, where the tree holds it.
    seed: Option<usize>,
    /// Every item that reaches the constant, with the item it names next
    /// on its way there; none without the constant.
    reached: HashMap<usize, usize>,
    /// The tests each test function of [`Index::tests`] is, in its order,
    /// by the lists' one identity, as the module walk of the programs names
    /// them: none for a function no program's modules reach.
    names: Vec<BTreeSet<TestIdentity>>,
}

impl Read<'_> {
    /// The rows of the list: each test that asks the environment, as the
    /// list writes it, in its order.
    fn rows(&self) -> BTreeSet<String> {
        self.asking()
            .flat_map(|(_, names)| names.iter().map(ToString::to_string))
            .collect()
    }

    /// Each test function that asks the environment, with the tests it is.
    fn asking(&self) -> impl Iterator<Item = (&TestFunction, &BTreeSet<TestIdentity>)> {
        self.index
            .tests
            .iter()
            .zip(&self.names)
            .filter(|(test, _)| self.reached.contains_key(&test.item))
    }
}

/// The crates of `tree` read, the findings for a file that does not read
/// in `found`.
fn read<'t>(tree: &'t Tree, found: &mut Vec<Finding>) -> Read<'t> {
    // A test is an oracle by its ignore's reason (C-TESTCODE-4).
    let index = Index::read(tree, crate::testing::is_oracle_reason, ID, found);
    let path: Vec<String> = ENVIRONMENT
        .iter()
        .map(|segment| (*segment).to_owned())
        .collect();
    let seed = index.item(KIT, &path);
    let reached = seed.map_or_default(|seed| index.reaching(seed));
    let defined = inventory::defined(tree);
    let names = index
        .tests
        .iter()
        .map(|test| {
            let file = index.items[test.item].file.to_owned();
            defined.get(&(file, test.at)).cloned().unwrap_or_default()
        })
        .collect();
    Read {
        index,
        seed,
        reached,
        names,
    }
}

/// The list of the tests of the crates `tree` holds that ask the pinned
/// environment, as `cargo xtask build generated oracles-asked` writes it: its
/// head, then each test by the lists' one identity, in order.
///
/// # Errors
///
/// The findings for a file of the crates that is no Rust the call graph
/// can read: what it holds could ask the environment, and a list without
/// it is none.
pub fn listed(tree: &Tree) -> Result<String, Vec<Finding>> {
    let mut found = Vec::new();
    let read = read(tree, &mut found);
    if found.is_empty() {
        Ok(text(&read.rows()))
    } else {
        Err(found)
    }
}

/// The list of `rows`: its head, which marks it written and declares its
/// one column, then the rows.
fn text(rows: &BTreeSet<String>) -> String {
    let mut text = format!(
        "# @generated by `{GENERATOR}` from the crates' Rust:\n\
         # never edited by hand. Every test that asks the oracles' pinned\n\
         # environment -- whose code reaches atomos_testkit::oracle::ENVIRONMENT,\n\
         # ATOMOS_ORACLES, itself or through its helpers, as C-ORACLES-2 reads the\n\
         # crates' call graph (CONTRIBUTING, section 7) -- an oracle, a QEMU test or\n\
         # any other, by the lists' one identity of a test:\n\
         # <crate>/<lib|bin|test>/<target>/<full name>, as libtest names it.\n\
         # Such a test fails where ATOMOS_ORACLES names no environment laid out,\n\
         # so a run of it by name lays the environment out first (docs/ci.md,\n\
         # \"A test that asks the pinned environment, run by name\"). The lint\n\
         # stage holds the list to the code, both ways.\n\
         # kind: data\n\
         # columns:\ttest\n"
    );
    for row in rows {
        text.push_str(row);
        text.push('\n');
    }
    text
}

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    let read = read(tree, &mut found);
    // A file that does not read is found already, and what it holds is
    // known neither to the list nor to the groups.
    if found.is_empty() {
        held_to_the_list(tree, &read, &mut found);
    }
    held_to_the_groups(tree, &read, &mut found);
    found
}

/// The findings of the list of the tests that ask the environment, held
/// to what `read` says asks it: a test function that asks it in a file no
/// program's modules reach, which no row can name, at the function; a
/// test that asks it and has no row, at the test; a row of no such test,
/// at the row; and a row that stands after
/// one it does not follow in order, or after itself, at the row. Its head
/// is the generator's, and what matters of it is held by the rules of the
/// lists and of generated files: its declaration (C-LISTS-1) and its mark
/// (C-GENERATED-1). A tree in which no test asks the environment needs no
/// list.
fn held_to_the_list(tree: &Tree, read: &Read<'_>, found: &mut Vec<Finding>) {
    for (test, _) in read.asking().filter(|(_, names)| names.is_empty()) {
        found.push(finding(
            read.index.items[test.item].file,
            test.at,
            format!(
                "asks the pinned environment ({}), and no program's modules reach its file, so \
                 that it is no test the list can name: declare its module where a program's \
                 modules read it, as the compiler reads them",
                way(&read.index, &read.reached, test.item)
            ),
        ));
    }
    let wanted = read.rows();
    let Some(bytes) = tree.file(LIST) else {
        if !wanted.is_empty() {
            found.push(finding(
                LIST,
                (0, 0),
                format!(
                    "is not there, and {} test(s) ask the pinned environment: write it with \
                     `{GENERATOR}`",
                    wanted.len()
                ),
            ));
        }
        return;
    };
    let written = String::from_utf8_lossy(bytes);
    let mut listed: BTreeSet<&str> = BTreeSet::new();
    let mut before: Option<&str> = None;
    for (at, row) in written.lines().enumerate() {
        if row.is_empty() || row.starts_with('#') {
            continue;
        }
        if !wanted.contains(row) {
            found.push(finding(
                LIST,
                (at + 1, 0),
                format!(
                    "names the test {row}, and no test of the tree by that name asks the pinned \
                     environment: write the list again with `{GENERATOR}`"
                ),
            ));
        } else if let Some(previous) = before.filter(|previous| *previous >= row) {
            found.push(finding(
                LIST,
                (at + 1, 0),
                format!(
                    "names the test {row} after {previous}: the list names each test once, in \
                     order -- write it again with `{GENERATOR}`"
                ),
            ));
        }
        listed.insert(row);
        before = Some(row);
    }
    for (test, names) in read.asking() {
        for name in names {
            let said = name.to_string();
            if !listed.contains(said.as_str()) {
                found.push(finding(
                    read.index.items[test.item].file,
                    test.at,
                    format!(
                        "asks the pinned environment ({}) as the test {said}, which {LIST} does \
                         not list, so that a run of it by name lays no environment out: write \
                         the list again with `{GENERATOR}`",
                        way(&read.index, &read.reached, test.item)
                    ),
                ));
            }
        }
    }
}

/// The findings of the oracle groups held to the tests that ask the
/// environment, both ways: an oracle test that asks it in a group without
/// `pinned`, and a `pinned` group none of whose oracle tests asks it.
fn held_to_the_groups(tree: &Tree, read: &Read<'_>, found: &mut Vec<Finding>) {
    let Some(text) = tree
        .file(ORACLES)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
    else {
        return;
    };
    // A list whose header declares no columns, or others, is
    // C-TESTCODE-4's to say, as a row that is no group is.
    let Ok(listed) = rows(text) else {
        return;
    };
    let groups: Vec<Group> = listed
        .into_iter()
        .filter_map(|row| match row {
            Row::Group(group) => Some(group),
            Row::Malformed(_) => None,
        })
        .collect();
    if read.seed.is_none() {
        // Without the constant no test can ask the environment, which
        // only a group that lays it out makes a fault.
        if groups.iter().any(Group::pinned) {
            found.push(finding(
                KIT_FILE,
                (0, 0),
                format!(
                    "holds no constant {}, which names the pinned environment to a test and \
                     which every test that asks the environment reaches: restore it, or name the \
                     constant that took its place here",
                    ENVIRONMENT.join("::")
                ),
            ));
        }
        return;
    }
    let mut asking: HashSet<usize> = HashSet::new();
    for (test, names) in read.index.tests.iter().zip(&read.names) {
        let Some(ignored) = test.oracle else {
            continue;
        };
        if !read.reached.contains_key(&test.item) {
            continue;
        }
        let runs = running(&groups, names);
        asking.extend(runs.iter().map(|group| group.line));
        let item = &read.index.items[test.item];
        for group in runs.iter().filter(|group| !group.pinned()) {
            found.push(finding(
                item.file,
                ignored,
                format!(
                    "asks the pinned environment ({}), and the group of {ORACLES} line {} runs \
                     it without `pinned`, so that ATOMOS_ORACLES names it no environment: add \
                     `pinned` to that group's programs",
                    way(&read.index, &read.reached, test.item),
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
}

/// The groups of `groups` that run a test that is the tests `names`, as
/// the mechanism stage chooses a test's groups (`oracle_group_resolved`),
/// each once, in their order: for each, the groups of its crate whose
/// filter is a part of its full name, or where none is, its crate's groups
/// without a filter.
fn running<'g>(groups: &'g [Group], names: &BTreeSet<TestIdentity>) -> Vec<&'g Group> {
    let mut running: Vec<&Group> = Vec::new();
    for name in names {
        let filtered: Vec<&Group> = groups
            .iter()
            .filter(|group| {
                group.crate_name == name.crate_name
                    && !group.filter.is_empty()
                    && name.test.contains(group.filter.as_str())
            })
            .collect();
        let chosen: Vec<&Group> = if filtered.is_empty() {
            groups
                .iter()
                .filter(|group| group.crate_name == name.crate_name && group.filter.is_empty())
                .collect()
        } else {
            filtered
        };
        for group in chosen {
            if !running.iter().any(|each| each.line == group.line) {
                running.push(group);
            }
        }
    }
    running.sort_by_key(|group| group.line);
    running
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
    use super::{ID, LIST, RULE, check, listed};
    use crate::Tree;

    /// The clock's test, as the list names it.
    const CLOCK: &str = "atomos-config/lib/atomos_config/expectations::updates::waiting::tests::\
                         the_clock_is_waited_for_again_only_where_it_was_set_as_the_claim_began";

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

    /// Verifies: REQ-CI-6084, REQ-CI-6210. Technique: partition
    /// (foldtrain4's group without `pinned` for a test that asks through a
    /// helper; a pinned group whose test asks nothing, and one that runs
    /// none; a crate's general group running a test the pinned group's
    /// filter does not name; the test kit without its constant; a file the
    /// parser refuses; a QEMU test in a module a `#[path]` moves that asks
    /// through a helper two calls deep and has no row; a test that asks in
    /// a file no program reaches; a row whose test is gone). Oracle:
    /// specification -- the mechanism stage's choice of a test's groups
    /// (`oracle_group_resolved`), the way a test reaches the environment,
    /// said from the test to the constant, and the list's rows, each a test
    /// by the name libtest gives it.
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
        // The way's items by the module the target's graph puts their file
        // in: the `#[path]` takes radios.rs to `radios` of the root.
        let radios = "atomos_testkit::tests::radios::";
        assert_eq!(
            found(5),
            vec![said(
                "crates/atomos-testkit/tests/qemu/radios.rs:4:4",
                &format!(
                    "asks the pinned environment ({radios}the_radios_are_read_as_iw_reads_them -> \
                     {radios}environment -> {radios}laid -> atomos_testkit::oracle::ENVIRONMENT) \
                     as the test atomos-testkit/test/qemu/radios::\
                     the_radios_are_read_as_iw_reads_them, which ci/oracles-asked.tsv does not \
                     list, so that a run of it by name lays no environment out: write the list \
                     again with `cargo xtask build generated oracles-asked`"
                ),
            )]
        );
        assert_eq!(
            found(6),
            vec![said(
                "crates/atomos-a/src/stray.rs:2:4",
                "asks the pinned environment (atomos_a::stray::asks -> \
                 atomos_testkit::run::pinned -> atomos_testkit::oracle::words -> \
                 atomos_testkit::oracle::ENVIRONMENT), and no program's modules reach its file, \
                 so that it is no test the list can name: declare its module where a program's \
                 modules read it, as the compiler reads them",
            )]
        );
        assert_eq!(
            found(7),
            vec![said(
                "ci/oracles-asked.tsv:4:0",
                "names the test atomos-a/test/shells/bash_completes, and no test of the tree by \
                 that name asks the pinned environment: write the list again with `cargo xtask \
                 build generated oracles-asked`",
            )]
        );
    }

    /// The tree of the rule's first passer, its list's rows `rows` where
    /// there are some, and without its list where there are none.
    fn listing(rows: &[&str]) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in RULE.passers.all()[0].files {
            if *path != LIST {
                tree.insert(*path, *text);
            }
        }
        if !rows.is_empty() {
            let mut text = "# @generated\n# kind: data\n# columns:\ttest\n".to_owned();
            for row in rows {
                text.push_str(row);
                text.push('\n');
            }
            tree.insert(LIST, text);
        }
        tree
    }

    /// Verifies: REQ-CI-6210. Technique: partition (the list absent where
    /// tests ask; its rows out of order; a row twice; the list as written).
    /// Oracle: specification -- the list names each test that asks the
    /// environment once, in order, and the command that writes it.
    #[test]
    fn the_list_names_each_test_that_asks_once_and_in_order() {
        let zones = "atomos-config/test/zones/the_date_is_the_library_s";
        let found = |rows: &[&str]| -> Vec<String> {
            check(&listing(rows))
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            found(&[]),
            vec![said(
                "ci/oracles-asked.tsv:0:0",
                "is not there, and 2 test(s) ask the pinned environment: write it with `cargo \
                 xtask build generated oracles-asked`",
            )]
        );
        assert_eq!(found(&[CLOCK, zones]), Vec::<String>::new());
        let after = |line: usize, row: &str, previous: &str| {
            said(
                &format!("ci/oracles-asked.tsv:{line}:0"),
                &format!(
                    "names the test {row} after {previous}: the list names each test once, in \
                     order -- write it again with `cargo xtask build generated oracles-asked`"
                ),
            )
        };
        assert_eq!(found(&[zones, CLOCK]), vec![after(5, CLOCK, zones)]);
        assert_eq!(found(&[CLOCK, CLOCK, zones]), vec![after(5, CLOCK, CLOCK)]);
    }

    /// Verifies: REQ-CI-6210. Technique: partition (the crates of the first
    /// passer; of a breaker with a file the parser refuses; of a tree in
    /// which nothing asks). Oracle: specification -- the generator's list
    /// is its head, which marks it written and declares its one column, and
    /// the tests that ask the environment in order; and it is the list the
    /// rule passes.
    #[test]
    fn the_list_is_written_as_the_rule_holds_it() {
        let tree = listing(&[]);
        let text = listed(&tree).expect("a list");
        assert!(
            text.starts_with("# @generated by `cargo xtask build generated oracles-asked` from"),
            "{text}"
        );
        assert!(
            text.ends_with(&format!(
                "# kind: data\n# columns:\ttest\n{CLOCK}\n\
                 atomos-config/test/zones/the_date_is_the_library_s\n"
            )),
            "{text}"
        );
        let mut written = tree.clone();
        written.insert(LIST, text);
        assert_eq!(check(&written), Vec::new());
        let refused =
            listed(&RULE.breakers.all()[4].tree()).expect_err("a file that does not read");
        assert_eq!(refused.len(), 1, "{refused:?}");
        let none = listed(&RULE.breakers.all()[1].tree()).expect("a list");
        assert!(none.ends_with("# columns:\ttest\n"), "{none}");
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

    /// Verifies: REQ-CI-6210. Technique: partition (one test function that
    /// is two tests -- a module two targets share -- whose groups are one
    /// group, and a test of another crate after it; a filter that is a part
    /// of one name and not of the other). Oracle: specification -- the
    /// mechanism stage's `oracle_group_resolved`: a group with a filter
    /// runs the tests whose full names it is a part of, a group without one
    /// the rest of its crate's, and a test is held to each group once.
    #[test]
    fn the_groups_that_run_a_test_are_each_named_once_in_their_order() {
        use std::collections::BTreeSet;

        use super::{Group, TestIdentity, running};

        let group = |line: usize, crate_name: &str, filter: &str| Group {
            line,
            crate_name: crate_name.to_owned(),
            programs: "pinned".to_owned(),
            filter: filter.to_owned(),
            why: "it runs".to_owned(),
        };
        let groups = [
            group(7, "atomos-a", ""),
            group(4, "atomos-a", "radios::"),
            group(5, "atomos-b", ""),
        ];
        let names = |written: &[&str]| -> BTreeSet<TestIdentity> {
            written
                .iter()
                .map(|each| TestIdentity::of(each).expect("an identity"))
                .collect()
        };
        let lines = |names: &BTreeSet<TestIdentity>| -> Vec<usize> {
            running(&groups, names)
                .iter()
                .map(|group| group.line)
                .collect()
        };
        assert_eq!(
            lines(&names(&[
                "atomos-a/test/one/common::asked",
                "atomos-a/test/two/common::asked",
            ])),
            [7]
        );
        assert_eq!(
            lines(&names(&[
                "atomos-a/test/one/common::asked",
                "atomos-a/test/qemu/radios::asked",
                "atomos-b/lib/atomos_b/tests::asked",
            ])),
            [4, 5, 7]
        );
        assert_eq!(lines(&BTreeSet::new()), Vec::<usize>::new());
    }
}
