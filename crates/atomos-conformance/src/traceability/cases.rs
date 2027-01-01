// SPDX-License-Identifier: Apache-2.0

//! The cases of the traceability check: a breaker for each kind of
//! finding of each rule, and the trees each must pass.

use crate::{Breaker, Case, Cases, Expected, Pair, PairBreaker};

/// A page of the specification: a requirement in force (line 3), one
/// superseded (line 4), one not met until a row carries it (line 5), one in
/// force verified by inspection alone (line 6) and one in force verified by
/// property (line 7).
const PAGE: (&str, &str) = (
    "docs/specification/ci.md",
    "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
     | --- | --- | --- | --- | --- | --- | --- |\n\
     | REQ-CI-1 | x | y | in force | functional.correctness | critical | test: partition, boundary |\n\
     | REQ-CI-2 | x | y | superseded by Q-1 | functional.correctness | minor | test: partition |\n\
     | REQ-CI-3 | x | y | in force; not met until M8.30 | functional.correctness | major | test: boundary |\n\
     | REQ-CI-5 | x | y | in force | functional.correctness | minor | inspection: review |\n\
     | REQ-CI-4 | x | y | in force | functional.correctness | major | test: property |\n",
);

/// The configuration's rulebook, a numbered book: its one rule.
const RULEBOOK: (&str, &str) = (
    "docs/schema/rules.md",
    "# Rules\n\n- **S-WORD-1 (N1). One word, one sense.** Text.\n",
);

/// CONTRIBUTING's rule 4, which defines a rule's id, its table of rule 6,
/// the techniques a trace names, and its table of rule 7, the oracles.
const VOCABULARY: (&str, &str) = (
    "CONTRIBUTING.md",
    "4. **Every test names what it verifies** (C-TRACE-1).\n\n\
     6. **The techniques**:\n\n   | Technique | 29119-4 | Its coverage items |\n   | --- | --- | --- |\n   \
     | `partition` | 5.2.1 | x |\n   | `boundary` | 5.2.3 | x |\n   | `property` | 5.2.10 | x |\n   \
     | `syntax` | 5.2.4 | x |\n\n\
     7. **The oracles**:\n\n   | Oracle | What decides |\n   | --- | --- |\n   | `specification` | x |\n   \
     | `reference` | x |\n   | `relation` | x |\n   | `invariant` | x |\n   | `observation` | x |\n   \
     | `approved` | x |\n",
);

/// A member with two targets that run without libtest's harness.
const HARNESSED: (&str, &str) = (
    "crates/atomos-a/Cargo.toml",
    "[package]\nname = \"atomos-a\"\n\n[[test]]\nharness = false\nname = \"window\"\n\n\
     [[test]]\nharness = false\nname = \"alone\"\n\n[[test]]\nname = \"plain\"\n",
);

/// The breakers of C-TRACE-1.
pub(super) const TESTS_BREAKERS: &[Breaker] = &[
    Breaker {
        name: "a test without its trace line",
        files: &[(
            "crates/atomos-a/src/lib.rs",
            "#[cfg(test)]\nmod tests {\n    /// The plan is kept.\n    #[test]\n    \
             fn the_plan_is_kept() {}\n}\n",
        )],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/src/lib.rs",
            line: 5,
            says: "the test tests::the_plan_is_kept carries no `Verifies:` line",
        }]),
    },
    Breaker {
        name: "a trace line joined to the summary, and a list that runs on past its line",
        files: &[
            VOCABULARY,
            PAGE,
            (
                "crates/atomos-a/tests/plan.rs",
                "/// The plan is kept.\n/// Verifies: REQ-CI-1. Oracle: specification.\n#[test]\nfn the_plan_is_kept() {}\n\
                 \n/// Verifies: REQ-CI-1,\n/// REQ-CI-3\n/// Oracle: specification.\n#[test]\nfn the_list_runs_on() {}\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/tests/plan.rs",
                line: 4,
                says: "the test the_plan_is_kept has its `Verifies:` line joined to the paragraph \
                       before it",
            },
            Expected {
                path: "crates/atomos-a/tests/plan.rs",
                line: 10,
                says: "the test the_list_runs_on has a `Verifies:` list that does not end on its \
                       line",
            },
        ]),
    },
    Breaker {
        name: "a property test naming ids no book defines, and a test naming a superseded \
               requirement",
        files: &[
            VOCABULARY,
            PAGE,
            (
                "crates/atomos-a/tests/laws.rs",
                "proptest! {\n    /// Verifies: REQ-CI-9, API-999. Oracle: specification.\n    #[test]\n    \
                 fn an_unknown_id_is_named(x in 0_u8..) {}\n}\n\n/// Verifies: REQ-CI-2. Oracle: specification.\n\
                 #[test]\nfn a_superseded_requirement_is_named() {}\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/tests/laws.rs",
                line: 4,
                says: "verifies REQ-CI-9, which no book of the registry defines",
            },
            Expected {
                path: "crates/atomos-a/tests/laws.rs",
                line: 4,
                says: "verifies API-999, which no book of the registry defines",
            },
            Expected {
                path: "crates/atomos-a/tests/laws.rs",
                line: 9,
                says: "the test a_superseded_requirement_is_named verifies REQ-CI-2, which is \
                       superseded",
            },
        ]),
    },
    Breaker {
        name: "a harness's test of a closure, one of a function without its trace, and a \
               target whose main is its one test",
        files: &[
            HARNESSED,
            (
                "crates/atomos-a/tests/window.rs",
                "fn main() {\n    let tests = vec![\n        \
                 Trial::test(\"a_closure_runs_the_test\", || Ok(())),\n        \
                 Test::new(\"a_function_carries_no_trace\", carried),\n    ];\n}\n\n\
                 /// No trace.\nfn carried() {}\n",
            ),
            ("crates/atomos-a/tests/alone.rs", "fn main() {}\n"),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/tests/window.rs",
                line: 3,
                says: "the test a_closure_runs_the_test runs a closure",
            },
            Expected {
                path: "crates/atomos-a/tests/window.rs",
                line: 4,
                says: "the test a_function_carries_no_trace carries no `Verifies:` line",
            },
            Expected {
                path: "crates/atomos-a/tests/alone.rs",
                line: 1,
                says: "the test alone carries no `Verifies:` line",
            },
        ]),
    },
    Breaker {
        name: "harness targets declared every way cargo finds them, a manifest that is no TOML, \
               a test whose attributes syn does not read, and the fuzz targets' places",
        files: &[
            (
                "crates/atomos-b/Cargo.toml",
                "[package]\nname = \"atomos-b\"\n\n[[test]]\nharness = false\nname = \"run\"\n\
                 path = \"tests/run/main.rs\"\n\n[[test]]\nharness = false\nname = \"nested\"\n\n\
                 [[test]]\nharness = false\nname = \"refused\"\n\n[[test]]\nharness = false\n\n\
                 [[test]]\nharness = false\nname = \"missing\"\n\
                 path = \"./tests/../tests/missing.rs\"\n",
            ),
            (
                "crates/atomos-b/tests/run/main.rs",
                "fn main() {\n    Trial::test(\"a_run_ends\", ::atomos_b::ends);\n}\n",
            ),
            ("crates/atomos-b/tests/nested/main.rs", "fn main() {}\n"),
            ("crates/atomos-b/tests/refused.rs", "fn main() { \"open }"),
            (
                "crates/atomos-b/tests/attributes.rs",
                "#[test]\n#[=]\nfn an_attribute_is_unread() {}\n",
            ),
            ("crates/atomos-c/Cargo.toml", "[package\n"),
            ("fuzz/targets/common/mod.rs", "fn shared() {}\n"),
            ("fuzz/targets/read_refused.rs", "\"open"),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-b/tests/run/main.rs",
                line: 2,
                says: "the test a_run_ends runs a closure, or a function its target's files do \
                       not define",
            },
            Expected {
                path: "crates/atomos-b/tests/nested/main.rs",
                line: 1,
                says: "the test nested carries no `Verifies:` line",
            },
            Expected {
                path: "crates/atomos-b/tests/refused.rs",
                line: 0,
                says: "is no Rust the rule can read",
            },
            Expected {
                path: "crates/atomos-b/tests/attributes.rs",
                line: 3,
                says: "the test an_attribute_is_unread carries no `Verifies:` line",
            },
            Expected {
                path: "fuzz/targets/read_refused.rs",
                line: 0,
                says: "is no Rust the rule can read",
            },
            Expected {
                path: "crates/atomos-b/Cargo.toml",
                line: 0,
                says: "declares the test target missing, whose root \
                       crates/atomos-b/tests/missing.rs the tree does not hold",
            },
        ]),
    },
    Breaker {
        name: "a harness's table, a wrapper's call, a runner that is no path and one whose bare \
               name two modules define, and a target whose names are no string literals: a \
               loop's, a call's, none, a constant that holds a number, a closure handed no name, \
               a table whose rows name no runner, a name made in a function handed a runner, \
               beside a table or in a closure that shares a wrapper's name, a constant two \
               modules define apart, a row's word no constant holds, and a number",
        files: &[
            VOCABULARY,
            (
                "crates/atomos-b/Cargo.toml",
                "[package]\nname = \"atomos-b\"\n\n[[test]]\nharness = false\nname = \"table\"\n\n\
                 [[test]]\nharness = false\nname = \"unnamed\"\n",
            ),
            (
                "crates/atomos-b/tests/table.rs",
                "const TESTS: &[(&str, fn())] = &[(\"a_made_runner_runs\", make(1))];\n\
                 mod one;\nmod two;\n\
                 fn main() {\n    Trial::test(\"an_ambiguous_runner_runs\", twice);\n    \
                 Test::new(forwarded(), run);\n    checked(\"a_wrapped_test_runs\", run);\n}\n\n\
                 fn checked(name: &'static str, body: fn()) -> Trial {\n    \
                 Trial::test(name, body)\n}\n\n/// Verifies: REQ-CI-1. Oracle: specification.\nfn run() {}\n\
                 fn untraced() {}\ntype Check = fn() -> Result<(), Failed>;\n\
                 const CHECKS: &'static [(&str, Check)] = &[(\"an_aliased_runner_runs\", absent)];\n\
                 const fn made() -> u8 {\n    1\n}\n\
                 fn test(name: &'static str, body: fn()) -> Trial {\n    Trial::test(name, body)\n}\n\
                 fn more() {\n    \
                 let mixed = [(\"a_cast_row_runs\", run as fn()), (\"an_uncast_row_runs\", absent)];\n    \
                 atomos_testkit::budget::trial(\"a_shared_wrapper_runs\", || Ok(()));\n    \
                 runner.checked(\"a_method_is_no_wrapper\", absent);\n}\n\
                 #[path = \"./one.rs\"]\nmod again;\n\
                 static mut MORE: [(&str, fn()); 1] = [(\"a_mutable_row_runs\", run)];\n\
                 trait Runs {\n    fn runs(name: &str);\n}\n",
            ),
            ("crates/atomos-testkit/src/broken.rs", "Trial::test(\"open"),
            (
                "crates/atomos-testkit/src/budget.rs",
                "pub fn trial(name: &str, check: F) -> Trial {\n    Trial::test(name, check)\n}\n",
            ),
            (
                "crates/atomos-b/tests/one.rs",
                "/// Verifies: REQ-CI-1. Oracle: specification.\nfn twice() {}\n/// Verifies: REQ-CI-1. Oracle: specification.\nfn untraced() {}\n\
                 fn listed() {\n    Trial::test(\"a_super_runner_runs\", super::untraced);\n    \
                 Trial::test(\"a_self_runner_runs\", self::untraced);\n    \
                 Trial::test(\"a_runner_past_the_root_runs\", super::super::run);\n}\n",
            ),
            (
                "crates/atomos-b/tests/two.rs",
                "/// Verifies: REQ-CI-1. Oracle: specification.\nfn twice() {}\n",
            ),
            (
                "crates/atomos-b/tests/unnamed.rs",
                "fn main() {\n    for name in NAMES {\n        Trial::test(name, run);\n    }\n    \
                 Test::new(prefix(), run);\n    Trial::test();\n}\n\
                 const COUNT: usize = 1;\nfn more() {\n    \
                 let wrap = |body: fn()| Trial::test(prefix(), body);\n    \
                 [(\"a_row\", 1)].into_iter().map(|(name, _)| Trial::test(name, run));\n    \
                 Trial::test(COUNT, run);\n}\n\
                 fn handed(run: fn()) {\n    Trial::test(format!(\"case_{}\", 1), run);\n}\n\
                 fn clash() {\n    let trial = |name: &'static str, f: fn()| Trial::test(name, f);\n}\n\
                 fn other() {\n    let trial = |n: u8| Trial::test(format!(\"{n}\"), run);\n    \
                 [(\"a_listed_row\", run as fn())].into_iter();\n    \
                 Trial::test(format!(\"x\"), run);\n}\n\
                 mod one {\n    const NAME: &str = \"first\";\n}\n\
                 mod two {\n    const NAME: &str = \"second\";\n}\n\
                 fn named() {\n    Trial::test(NAME, run);\n}\n\
                 const ROWS: [(&str, fn()); 1] = [(UNKNOWN, run)];\n\
                 /// Verifies: REQ-CI-1. Oracle: specification.\nfn run() {}\n\
                 fn numbered() {\n    Trial::test(7, run);\n}\n",
            ),
            PAGE,
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-b/tests/table.rs",
                line: 1,
                says: "the test a_made_runner_runs runs a closure",
            },
            Expected {
                path: "crates/atomos-b/tests/table.rs",
                line: 5,
                says: "the test an_ambiguous_runner_runs runs a closure, or a function its \
                       target's files do not define once by its path",
            },
            Expected {
                path: "crates/atomos-b/tests/table.rs",
                line: 6,
                says: "registers the tests of the target table by names that are no string \
                       literals",
            },
            Expected {
                path: "crates/atomos-b/tests/table.rs",
                line: 18,
                says: "the test an_aliased_runner_runs runs a closure",
            },
            Expected {
                path: "crates/atomos-b/tests/table.rs",
                line: 26,
                says: "the test an_uncast_row_runs runs a closure",
            },
            Expected {
                path: "crates/atomos-b/tests/table.rs",
                line: 27,
                says: "the test a_shared_wrapper_runs runs a closure",
            },
            Expected {
                path: "crates/atomos-b/tests/one.rs",
                line: 6,
                says: "the test a_super_runner_runs carries no `Verifies:` line",
            },
            Expected {
                path: "crates/atomos-testkit/src/broken.rs",
                line: 0,
                says: "is no Rust the rule can read",
            },
            Expected {
                path: "crates/atomos-b/tests/one.rs",
                line: 8,
                says: "the test a_runner_past_the_root_runs runs a closure",
            },
            Expected {
                path: "crates/atomos-b/tests/unnamed.rs",
                line: 3,
                says: "registers the tests of the target unnamed by names that are no string \
                       literals",
            },
            Expected {
                path: "crates/atomos-b/tests/unnamed.rs",
                line: 5,
                says: "registers the tests of the target unnamed by names that are no string \
                       literals",
            },
            Expected {
                path: "crates/atomos-b/tests/unnamed.rs",
                line: 0,
                says: "registers the tests of the target unnamed by names that are no string \
                       literals",
            },
            Expected {
                path: "crates/atomos-b/tests/unnamed.rs",
                line: 10,
                says: "registers the tests of the target unnamed by names that are no string \
                       literals",
            },
            Expected {
                path: "crates/atomos-b/tests/unnamed.rs",
                line: 11,
                says: "registers the tests of the target unnamed by names that are no string \
                       literals",
            },
            Expected {
                path: "crates/atomos-b/tests/unnamed.rs",
                line: 12,
                says: "registers the tests of the target unnamed by names that are no string \
                       literals",
            },
            Expected {
                path: "crates/atomos-b/tests/unnamed.rs",
                line: 15,
                says: "registers the tests of the target unnamed by names that are no string \
                       literals",
            },
            Expected {
                path: "crates/atomos-b/tests/unnamed.rs",
                line: 21,
                says: "registers the tests of the target unnamed by names that are no string \
                       literals",
            },
            Expected {
                path: "crates/atomos-b/tests/unnamed.rs",
                line: 23,
                says: "registers the tests of the target unnamed by names that are no string \
                       literals",
            },
            Expected {
                path: "crates/atomos-b/tests/unnamed.rs",
                line: 32,
                says: "registers the tests of the target unnamed by names that are no string \
                       literals",
            },
            Expected {
                path: "crates/atomos-b/tests/unnamed.rs",
                line: 38,
                says: "registers the tests of the target unnamed by names that are no string \
                       literals",
            },
            Expected {
                path: "crates/atomos-b/tests/unnamed.rs",
                line: 34,
                says: "registers the tests of the target unnamed by names that are no string \
                       literals",
            },
        ]),
    },
    Breaker {
        name: "a list whose declaration names one column before its reason, which lists no test",
        files: &[
            PAGE,
            (
                "crates/atomos-a/src/lib.rs",
                "#[cfg(test)]\nmod tests {\n    #[test]\n    fn owes_its_trace() {}\n}\n",
            ),
            (
                "ci/untraced-tests.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\n\
                 crates/atomos-a/src/lib.rs\tuntil: 2027-01-31\trow: M0.8\towes its trace\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/src/lib.rs",
            line: 4,
            says: "the test tests::owes_its_trace carries no `Verifies:` line",
        }]),
    },
    Breaker {
        name: "techniques written by no name of rule 6's table",
        files: &[
            PAGE,
            VOCABULARY,
            (
                "crates/atomos-a/tests/named.rs",
                "/// Verifies: REQ-CI-1. Technique: equivalence partitioning, boundary. Oracle: specification.\n#[test]\n\
                 fn a_class_is_named_loosely() {}\n\n\
                 /// Verifies: REQ-CI-4. Technique: property-based. Oracle: invariant.\n#[test]\n\
                 fn a_property_is_named_loosely() {}\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/tests/named.rs",
                line: 3,
                says: "the test a_class_is_named_loosely names equivalence as a technique, which \
                       is no name of rule 6's table",
            },
            Expected {
                path: "crates/atomos-a/tests/named.rs",
                line: 7,
                says: "the test a_property_is_named_loosely names property-based as a technique, \
                       which is no name of rule 6's table",
            },
        ]),
    },
    Breaker {
        name: "a technique and an oracle named where CONTRIBUTING holds no table of rule 6 or 7 \
               to read",
        files: &[
            PAGE,
            (
                "crates/atomos-a/tests/named.rs",
                "/// Verifies: REQ-CI-1. Technique: partition. Oracle: specification.\n#[test]\nfn a_class_is_named() {}\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/tests/named.rs",
                line: 3,
                says: "the test a_class_is_named names partition as a technique, which is no name \
                       of rule 6's table",
            },
            Expected {
                path: "crates/atomos-a/tests/named.rs",
                line: 3,
                says: "the test a_class_is_named names specification as the oracle of its \
                       `Verifies: REQ-CI-1` line, which is no word of rule 7's table",
            },
        ]),
    },
    Breaker {
        name: "a test naming no oracle, one misspelt, a technique in the oracle's place, two \
               oracles, and one line of two without its oracle",
        files: &[
            PAGE,
            VOCABULARY,
            (
                "crates/atomos-a/tests/decided.rs",
                "/// Verifies: REQ-CI-1. Technique: partition.\n#[test]\nfn no_oracle_decides() {}\n\n\
                 /// Verifies: REQ-CI-1. Technique: partition. Oracle: specifcation.\n#[test]\n\
                 fn a_misspelt_oracle_decides() {}\n\n\
                 /// Verifies: REQ-CI-1. Technique: partition. Oracle: partition.\n#[test]\n\
                 fn a_technique_decides() {}\n\n\
                 /// Verifies: REQ-CI-1. Technique: partition. Oracle: specification, reference.\n\
                 #[test]\nfn two_oracles_decide() {}\n\n\
                 /// Verifies: REQ-CI-1. Oracle: specification.\n///\n/// Verifies: REQ-CI-4. \
                 Technique: property.\n#[test]\nfn one_line_names_none() {}\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/tests/decided.rs",
                line: 3,
                says: "the test no_oracle_decides names no oracle on its `Verifies: REQ-CI-1` line",
            },
            Expected {
                path: "crates/atomos-a/tests/decided.rs",
                line: 7,
                says: "the test a_misspelt_oracle_decides names specifcation as the oracle of its \
                       `Verifies: REQ-CI-1` line, which is no word of rule 7's table",
            },
            Expected {
                path: "crates/atomos-a/tests/decided.rs",
                line: 11,
                says: "the test a_technique_decides names partition as the oracle of its \
                       `Verifies: REQ-CI-1` line, which is no word of rule 7's table",
            },
            Expected {
                path: "crates/atomos-a/tests/decided.rs",
                line: 15,
                says: "the test two_oracles_decide names specification and reference as the \
                       oracles of its `Verifies: REQ-CI-1` line",
            },
            Expected {
                path: "crates/atomos-a/tests/decided.rs",
                line: 21,
                says: "the test one_line_names_none names no oracle on its `Verifies: REQ-CI-4` \
                       line",
            },
        ]),
    },
    Breaker {
        name: "a fuzz target without its trace",
        files: &[(
            "fuzz/targets/read_plan.rs",
            "//! Any plan, read.\n#![no_main]\nfuzz_target!(|data: &[u8]| {});\n",
        )],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "fuzz/targets/read_plan.rs",
            line: 1,
            says: "the test read_plan carries no `Verifies:` line",
        }]),
    },
    Breaker {
        name: "a row whose test is traced now, one whose test is gone, and one row for two tests \
               of one name",
        files: &[
            VOCABULARY,
            PAGE,
            (
                "crates/atomos-a/src/lib.rs",
                "#[cfg(test)]\nmod tests {\n    /// Verifies: REQ-CI-1. Oracle: specification.\n    #[test]\n    \
                 fn the_plan_is_kept() {}\n}\n",
            ),
            (
                "ci/untraced-tests.tsv",
                "# kind: exceptions\n# columns:\tpath\ttest\twhy\n\
                 crates/atomos-a/src/lib.rs\ttests::the_plan_is_kept\tuntil: 2027-01-31\trow: \
                 M0.8\tuntraced\n\
                 crates/atomos-a/src/lib.rs\ttests::gone\tuntil: 2027-01-31\trow: M0.8\tuntraced\n\
                 crates/atomos-a/tests/twice.rs\tthe_same_test_twice\tuntil: 2027-01-31\trow: \
                 M0.8\tuntraced\n",
            ),
            (
                "crates/atomos-a/tests/twice.rs",
                "#[cfg(feature = \"a\")]\n#[test]\nfn the_same_test_twice() {}\n\n\
                 #[cfg(not(feature = \"a\"))]\n#[test]\nfn the_same_test_twice() {}\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/untraced-tests.tsv",
                line: 3,
                says: "names the test tests::the_plan_is_kept of crates/atomos-a/src/lib.rs, \
                       which says what it verifies now: take the row off",
            },
            Expected {
                path: "ci/untraced-tests.tsv",
                line: 4,
                says: "names the test tests::gone of crates/atomos-a/src/lib.rs, which the tree \
                       does not hold: take the row off",
            },
            Expected {
                path: "crates/atomos-a/tests/twice.rs",
                line: 7,
                says: "the test the_same_test_twice carries no `Verifies:` line",
            },
        ]),
    },
    Breaker {
        name: "a file the lexer refuses",
        files: &[("crates/atomos-a/src/lib.rs", "fn f() { \"open }")],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/src/lib.rs",
            line: 0,
            says: "is no Rust the rule can read",
        }]),
    },
];

/// The trees C-TRACE-1 passes.
pub(super) const TESTS_PASSERS: &[Case] = &[Case {
    name: "tests traced to a requirement in force, one not met, a rule of the registry and one \
           of a numbered book; a harness's tests registered every way in every kind of module \
           file, a fuzz target's and a listed test; tests in comments, strings and macros' \
           patterns; names its table and its wrapper hand on, and a function handed a table of \
           a runner's alias; a name a constant holds, a binding's closure that wraps, a table \
           a statement begins, one of a structure that holds a runner and a function mapped \
           over a collection; each of rule 7's six oracles, written before the techniques or \
           after them",
    files: &[
        PAGE,
        RULEBOOK,
        VOCABULARY,
        HARNESSED,
        (
            "crates/atomos-a/src/lib.rs",
            "// #[test]\n// fn untraced_in_a_comment() {}\n\
             const S: &str = \"#[test] fn untraced_in_a_string() {}\";\n\
             macro_rules! case {\n    ($name:ident) => {\n        #[test]\n        \
             fn $name() {}\n    };\n}\n\
             #[cfg(test)]\nmod tests {\n    /// The plan is kept.\n    ///\n    \
             /// Verifies: REQ-CI-1, REQ-CI-3. Technique: partition. Oracle: specification.\n    \
             #[test]\n    fn the_plan_is_kept() {}\n\n    \
             /// Verifies: C-TRACE-1, S-WORD-1. Oracle: specification.\n    #[tokio::test]\n    \
             async\tfn the_rules_are_named() {}\n\n    \
             proptest! {\n        /// Verifies: REQ-CI-4. Technique: property. Oracle: invariant.\n        \
             #[test]\n        fn every_input_is_read(x in 0_u8..) {}\n    }\n\n    \
             #[test]\n    fn waits_for_its_trace() {}\n}\n",
        ),
        (
            "crates/atomos-a/tests/window.rs",
            "#[path = \"window/common.rs\"]\nmod common;\nmod cases;\npub(crate) mod nested;\n\
             mod inline {\n    #[path = \"deep.rs\"]\n    mod deep;\n    mod deeper;\n}\n\
             const TESTS: &[(&str, fn())] = &[(\"a_window_is_tabled\", tabled)];\n\
             const FILES: [(&str, &str); 1] = [(\"notes.txt\", \"Notes.\")];\n\
             static KINDS: [(&str, Kind); 1] = [(\"plain\", Kind::Plain)];\n\
             fn main() {\n    let (first, second) = (1, 2);\n    let later;\n    \
             later = first + second;\n    \
             let more = [(\"a_let_test_runs\", tabled as fn(),)];\n    \
             let tests = vec![\n        \
             Trial::test(\"a_window_opens\", common::opens),\n    ];\n    \
             run(&[Test { name: \"a_window_closes\", body: closes }]);\n}\n\n\
             /// Verifies: REQ-CI-1. Oracle: specification.\nfn closes() {}\n\n/// Verifies: REQ-CI-1. Oracle: specification.\nfn tabled() {}\n\n\
             fn listed() -> Vec<Trial> {\n    \
             TESTS.iter().map(|(name, run)| Trial::test(name, *run)).collect()\n}\n\n\
             fn checked(name: &'static str, body: fn()) -> Trial {\n    Trial::test(name, body)\n}\n\n\
             type Named = (&'static str, fn(&Path));\n\
             const NAMED: &[Named] = &[(\"a_named_test_runs\", named)];\n\
             fn trials(tests: &'static [Named]) -> Vec<Trial> {\n    \
             tests.iter().map(|&(name, test)| Trial::test(name, move || test(Path::new(\".\")))).collect()\n}\n\n\
             /// Verifies: REQ-CI-1. Oracle: specification.\nfn named(_: &Path) {}\n\
             const CLOSED: &str = \"a_constant_names_its_test\";\n\
             fn more() -> Vec<Trial> {\n    \
             let trial = |name: &'static str, test: fn()| {\n        \
             Trial::test(name, move || test())\n    };\n    \
             vec![trial(\"a_closure_wraps_its_test\", tabled), Trial::test(CLOSED, tabled)]\n}\n\
             fn inline() -> Vec<Trial> {\n    \
             [(\"an_inline_row_runs\", tabled as fn())]\n        .into_iter()\n        \
             .map(|(name, test)| Trial::test(name, test))\n        .collect()\n}\n\
             struct Test {\n    name: &'static str,\n    body: fn(),\n}\n\
             const TOPICS: [(&[Test], u8); 1] =\n    \
             [(&[Test { name: \"a_topic_test_runs\", body: tabled }], 1)];\n\
             fn topics() -> Vec<Trial> {\n    \
             TOPICS.iter().flat_map(|(tests, _)| tests.iter()).map(|test| Trial::test(test.name, test.body)).collect()\n}\n\
             const ROWED: &str = \"a_constant_names_its_row\";\n\
             const ROWS: [(&str, fn()); 1] = [(ROWED, tabled)];\n\
             trait Named {\n    const NAME: &str;\n}\n\
             fn family() -> Vec<Trial> {\n    (0..2).map(member).collect()\n}\n\
             fn member(case: u8) -> Trial {\n    let name = format!(\"case_{case}\");\n    \
             Trial::test(name.clone(), tabled)\n}\n",
        ),
        (
            "crates/atomos-a/tests/window/common.rs",
            "/// Verifies: REQ-CI-4. Oracle: specification.\npub(crate) fn opens() {}\n",
        ),
        (
            "crates/atomos-a/tests/cases.rs",
            "pub(crate) fn cases() -> Vec<Trial> {\n    \
             vec![Trial::test(\"a_case_runs\", crate::cases::runs)]\n}\n\n\
             /// Verifies: REQ-CI-1. Oracle: specification.\nfn runs() {}\n\n/// No trace.\nfn opens() {}\n",
        ),
        ("crates/atomos-a/tests/nested/mod.rs", "mod inner;\n"),
        (
            "crates/atomos-a/tests/nested/inner.rs",
            "fn more() -> Trial {\n    Trial::test(\"an_inner_test_runs\", ran)\n}\n\n\
             /// Verifies: REQ-CI-1. Oracle: specification.\nfn ran() {}\n",
        ),
        (
            "crates/atomos-a/tests/inline/deep.rs",
            "fn deep() -> Trial {\n    Trial::test(\"a_deep_test_runs\", deep_run)\n}\n\n\
             /// Verifies: REQ-CI-1. Oracle: specification.\nfn deep_run() {}\n",
        ),
        (
            "crates/atomos-a/tests/alone.rs",
            "/// Verifies: REQ-CI-1. Oracle: specification.\nfn main() {}\n",
        ),
        (
            "crates/atomos-a/tests/oracles.rs",
            "/// Verifies: REQ-CI-1. Oracle: specification.\n#[test]\nfn by_the_requirement() {}\n\n\
             /// Verifies: REQ-CI-1. Oracle: Reference (the kernel's own reader).\n#[test]\n\
             fn by_another_reader() {}\n\n\
             /// Verifies: REQ-CI-1. Technique: property. Oracle: relation\n#[test]\n\
             fn by_a_round_trip() {}\n\n\
             /// Verifies: REQ-CI-1. Oracle: invariant Technique: property.\n#[test]\n\
             fn by_a_bound() {}\n\n\
             /// Verifies: REQ-CI-1.\n/// Oracle: observation.\n#[test]\nfn by_the_system() {}\n\n\
             /// Verifies: REQ-CI-1. Oracle: approved.\n#[test]\nfn by_a_golden() {}\n",
        ),
        (
            "fuzz/targets/read_plan.rs",
            "//! Any plan, read.\n//!\n//! Verifies: REQ-CI-1. Oracle: specification.\n#![no_main]\n\
             fuzz_target!(|data: &[u8]| {});\n",
        ),
        (
            "ci/untraced-tests.tsv",
            "# kind: exceptions\n# columns:\tpath\ttest\twhy\n\
             crates/atomos-a/src/lib.rs\ttests::waits_for_its_trace\tuntil: 2027-01-31\trow: \
             M0.8\tuntraced\n",
        ),
    ],
    links: &[],
}];

/// The breakers of C-TRACE-3.
pub(super) const REQUIREMENTS_BREAKERS: &[Breaker] = &[
    Breaker {
        name: "a technique no test of its requirement names, and a requirement no test verifies",
        files: &[
            PAGE,
            (
                "crates/atomos-a/src/lib.rs",
                "#[cfg(test)]\nmod tests {\n    /// Verifies: REQ-CI-1. Technique: partition, \
                 boundaries.\n    #[test]\n    fn the_plan_is_kept() {}\n}\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "docs/specification/ci.md",
                line: 3,
                says: "REQ-CI-1 demands the technique boundary, which no test that verifies it \
                       names",
            },
            Expected {
                path: "docs/specification/ci.md",
                line: 7,
                says: "REQ-CI-4 is verified by no test, and its row demands the technique property",
            },
        ]),
    },
    Breaker {
        name: "a row whose technique a test names now, and one no requirement demands",
        files: &[
            PAGE,
            (
                "fuzz/targets/read_plan.rs",
                "//! Verifies: REQ-CI-1. Technique: partition.\n#![no_main]\n",
            ),
            (
                "ci/unverified-requirements.tsv",
                "# kind: exceptions\n# columns:\trequirement\ttechnique\twhy\n\
                 REQ-CI-1\tpartition\tuntil: 2027-01-31\trow: M0.8\tunverified\n\
                 REQ-CI-2\tpartition\tuntil: 2027-01-31\trow: M0.8\tunverified\n\
                 REQ-CI-1\tboundary\tuntil: 2027-01-31\trow: M0.8\tunverified\n\
                 REQ-CI-4\tproperty\tuntil: 2027-01-31\trow: M0.8\tunverified\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/unverified-requirements.tsv",
                line: 3,
                says: "names REQ-CI-1 and partition, which a test of it names now: take the row off",
            },
            Expected {
                path: "ci/unverified-requirements.tsv",
                line: 4,
                says: "names REQ-CI-2 and partition, which no requirement in force and met \
                       demands: take the row off",
            },
        ]),
    },
    Breaker {
        name: "a file the lexer refuses",
        files: &[PAGE, ("crates/atomos-a/src/lib.rs", "fn f() { \"open }")],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            },
            Expected {
                path: "docs/specification/ci.md",
                line: 3,
                says: "REQ-CI-1 is verified by no test, and its row demands the technique \
                       boundary",
            },
            Expected {
                path: "docs/specification/ci.md",
                line: 3,
                says: "REQ-CI-1 is verified by no test, and its row demands the technique \
                       partition",
            },
            Expected {
                path: "docs/specification/ci.md",
                line: 7,
                says: "REQ-CI-4 is verified by no test, and its row demands the technique property",
            },
        ]),
    },
];

/// The trees C-TRACE-3 passes.
pub(super) const REQUIREMENTS_PASSERS: &[Case] = &[Case {
    name: "every technique of a requirement in force and met named by a test of it, by a \
           harness's and a fuzz target's too, the one owed listed; a requirement not met, one \
           verified by inspection and one superseded untested",
    files: &[
        PAGE,
        HARNESSED,
        (
            "crates/atomos-a/src/lib.rs",
            "#[cfg(test)]\nmod tests {\n    /// Verifies: REQ-CI-1. Technique: partition (a, \
             b). Oracle: specification.\n    #[test]\n    fn the_plan_is_kept() {}\n}\n",
        ),
        (
            "crates/atomos-a/tests/window.rs",
            "fn main() {\n    Trial::test(\"a_window_opens\", opens);\n}\n\n\
             /// Verifies: REQ-CI-4.\n/// Technique: property.\nfn opens() {}\n",
        ),
        ("crates/atomos-a/tests/alone.rs", "fn main() {}\n"),
        (
            "fuzz/targets/read_plan.rs",
            "//! Verifies: REQ-CI-1, REQ-CI-4. Technique: syntax.\n#![no_main]\n",
        ),
        (
            "ci/unverified-requirements.tsv",
            "# kind: exceptions\n# columns:\trequirement\ttechnique\twhy\n\
             REQ-CI-1\tboundary\tuntil: 2027-01-31\trow: M0.8\tunverified\n",
        ),
    ],
    links: &[],
}];

/// The breakers of C-TRACE-12.
pub(super) const LISTS_BREAKERS: &[PairBreaker] = &[PairBreaker {
    name: "a test traced and a new one listed in its place with the same columns, a pair added, \
           and a test listed twice where the base listed it once",
    base: &[
        (
            "ci/untraced-tests.tsv",
            "# kind: exceptions\n# columns:\tpath\ttest\twhy\n\
                 crates/atomos-a/src/lib.rs\ttests::first\tuntil: 2027-01-31\trow: M0.8\towes\n\
                 crates/atomos-a/src/lib.rs\ttests::second\tuntil: 2027-01-31\trow: M0.8\towes\n",
        ),
        (
            "ci/unverified-requirements.tsv",
            "# kind: exceptions\n# columns:\trequirement\ttechnique\twhy\n\
                 REQ-CI-1\tpartition\tuntil: 2027-01-31\trow: M0.8\towed\n",
        ),
    ],
    tree: &[
        (
            "ci/untraced-tests.tsv",
            "# kind: exceptions\n# columns:\tpath\ttest\twhy\n\
                 crates/atomos-a/src/lib.rs\ttests::second\tuntil: 2027-01-31\trow: M0.8\towes\n\
                 crates/atomos-a/src/lib.rs\ttests::second\tuntil: 2027-01-31\trow: M0.8\towes\n\
                 crates/atomos-a/src/lib.rs\ttests::new_case\tuntil: 2027-01-31\trow: M0.8\towes\n",
        ),
        (
            "ci/unverified-requirements.tsv",
            "# kind: exceptions\n# columns:\trequirement\ttechnique\twhy\n\
                 REQ-CI-1\tpartition\tuntil: 2027-01-31\trow: M0.8\towed\n\
                 REQ-CI-2\tboundary\tuntil: 2027-01-31\trow: M0.8\towed\n",
        ),
    ],
    today: "2026-12-26",
    expects: Cases::of(&[
        Expected {
            path: "ci/untraced-tests.tsv",
            line: 4,
            says: "names the test tests::second of crates/atomos-a/src/lib.rs, which the base's \
                   list does not",
        },
        Expected {
            path: "ci/untraced-tests.tsv",
            line: 5,
            says: "names the test tests::new_case of crates/atomos-a/src/lib.rs, which the base's \
                   list does not",
        },
        Expected {
            path: "ci/unverified-requirements.tsv",
            line: 4,
            says: "names REQ-CI-2 and boundary, which the base's list does not",
        },
    ]),
}];

/// The changes C-TRACE-12 passes.
pub(super) const LISTS_PASSERS: &[Pair] = &[
    Pair {
        name: "both lists entered where the base has none, beside a list it declares",
        base: &[(
            "ci/fuzz-regressions.tsv",
            "# kind: data\n# columns:\ttarget\twhy\n",
        )],
        tree: &[
            (
                "ci/untraced-tests.tsv",
                "# kind: exceptions\n# columns:\tpath\ttest\twhy\n\
                 crates/atomos-a/src/lib.rs\ttests::first\tuntil: 2027-01-31\trow: M0.8\towes\n",
            ),
            (
                "ci/unverified-requirements.tsv",
                "# kind: exceptions\n# columns:\trequirement\ttechnique\twhy\n\
                 REQ-CI-1\tpartition\tuntil: 2027-01-31\trow: M0.8\towed\n",
            ),
        ],
        today: "2026-12-26",
    },
    Pair {
        name: "a row taken off each list, the others kept",
        base: &[
            (
                "ci/untraced-tests.tsv",
                "# kind: exceptions\n# columns:\tpath\ttest\twhy\n\
                 crates/atomos-a/src/lib.rs\ttests::first\tuntil: 2027-01-31\trow: M0.8\towes\n\
                     crates/atomos-a/src/lib.rs\ttests::second\tuntil: 2027-01-31\trow: M0.8\towes\n",
            ),
            (
                "ci/unverified-requirements.tsv",
                "# kind: exceptions\n# columns:\trequirement\ttechnique\twhy\n\
                 REQ-CI-1\tpartition\tuntil: 2027-01-31\trow: M0.8\towed\n\
                     REQ-CI-1\tboundary\tuntil: 2027-01-31\trow: M0.8\towed\n",
            ),
        ],
        tree: &[
            (
                "ci/untraced-tests.tsv",
                "# kind: exceptions\n# columns:\tpath\ttest\twhy\n\
                 crates/atomos-a/src/lib.rs\ttests::second\tuntil: 2027-01-31\trow: M0.8\towes\n",
            ),
            (
                "ci/unverified-requirements.tsv",
                "# kind: exceptions\n# columns:\trequirement\ttechnique\twhy\n\
                 REQ-CI-1\tboundary\tuntil: 2027-01-31\trow: M0.8\towed\n",
            ),
        ],
        today: "2026-12-26",
    },
];
