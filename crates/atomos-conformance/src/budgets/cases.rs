// SPDX-License-Identifier: Apache-2.0

//! The breakers and passers of the budgets' rules: trees and changes each
//! rule must find, and those it must pass.

use crate::{Breaker, Case, Cases, Expected, Pair, PairBreaker};

/// The table's head.
const HEAD: &str = concat!(
    "# The budgets.\n# kind: data\n",
    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\tmeasurement\trule\t",
    "breaker\t[accepted:]\t[follows:]\twhy\n",
);

/// A measurement record.
const RECORD: (&str, &str) = ("docs/measurements/0204-a-warm-build.md", "# 0204\n");

/// A crate with a function that measures and a test that breaks it.
const CODE: (&str, &str) = (
    "crates/a/src/lib.rs",
    "pub fn measured() {}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn fails() {}\n}\n",
);

/// The bench's scenarios: one, the lobby's cold build; and a quantity it
/// awaits, which is no scenario yet and has no shift.
const BENCH: (&str, &str) = (
    "crates/atomos-ci/src/bench/scenario.rs",
    concat!(
        "const ALL: &[Scenario] = &[Scenario { name: \"lobby-cold\" }];\n",
        "const AWAITED: [Awaited; 1] = [Awaited { name: \"databases\" }];\n",
    ),
);

/// A table of the four rows: a count, the bench's one scenario's two
/// shifts, and a measurement.
const TABLE: &str = concat!(
    "# The budgets.\n# kind: data\n",
    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\tmeasurement\trule\t",
    "breaker\t[accepted:]\t[follows:]\twhy\n",
    "warm-steps\tsteps a warm build runs\tsteps\tproject:office\tcount-gate\t= 0\texact\t",
    "crates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\t",
    "the warm build runs nothing\n",
    "bench-lobby-cold\tprocessor time of the lobby's cold build\tprocessor-seconds\t",
    "scenario:lobby-cold\tab-regression\t+3 %\tthe exact 99 % interval\tbench:lobby-cold\t0204\t",
    "STD-BUILD-01\tcrates/a/src/lib.rs::fails\ta build of minutes\n",
    "bench-lobby-cold-wall\twall time of the lobby's cold build\twall-seconds\t",
    "scenario:lobby-cold\tab-regression\t+2 %\tthe exact 95 % interval\tbench:lobby-cold\t0204\t",
    "STD-BUILD-01\tcrates/a/src/lib.rs::fails\ta build a person waits for\n",
    "start-wait\twhat a person waits\twall-seconds\tapp:calculator\tmeasurement\t-\t",
    "a quiet machine\tcrates/a/src/lib.rs::measured\t0204\tSTD-PERF-08\t-\trecorded\n",
);

/// The table's path.
const LIST: &str = super::LIST;

/// The trees C-BUDGETS-1 must find.
pub(super) const ROWS_BREAKERS: &[Breaker] = &[
    Breaker {
        name: "a count gate that counts the wall clock",
        files: &[
            RECORD,
            CODE,
            BENCH,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n",
                    "warm-time\ttime of a warm build\twall-seconds\tproject:office\tcount-gate\t",
                    "<= 2\tnone\tcrates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\ta fast build\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/budgets.tsv",
                line: 3,
                says: "warm-time: counts the wall clock in a count-gate: a gate counts what the code controls -- processor time or a count --, and a wait on the clock is a",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 0,
                says: "the bench's scenario lobby-cold has no row of its processor time's shift: add one, an ab-regression in processor-seconds with instrument bench:lobby-cold (a",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 0,
                says: "the bench's scenario lobby-cold has no row of its wall time's shift: add one, an ab-regression in wall-seconds with instrument bench:lobby-cold (a wall time's",
            },
        ]),
    },
    Breaker {
        name: "a budget on a measurement record the tree does not hold",
        files: &[CODE, BENCH, (LIST, TABLE)],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/budgets.tsv",
                line: 4,
                says: "warm-steps: names the measurement 0204, which docs/measurements/ does not hold: a budget stands on a measurement record (decision 0279 section 4)",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 5,
                says: "bench-lobby-cold: names the measurement 0204, which docs/measurements/ does not hold: a budget stands on a measurement record (decision 0279 section 4)",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 6,
                says: "bench-lobby-cold-wall: names the measurement 0204, which docs/measurements/ does not hold: a budget stands on a measurement record (decision 0279 section 4)",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 7,
                says: "start-wait: names the measurement 0204, which docs/measurements/ does not hold: a budget stands on a measurement record (decision 0279 section 4)",
            },
        ]),
    },
    Breaker {
        name: "an instrument that is no function of its file, and a breaker that is no test",
        files: &[
            RECORD,
            BENCH,
            ("crates/a/src/lib.rs", "pub fn fails() {}\n"),
            (LIST, TABLE),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/budgets.tsv",
                line: 4,
                says: "warm-steps: its instrument crates/a/src/lib.rs::measured is no function of crates/a/src/lib.rs",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 4,
                says: "warm-steps: its breaker crates/a/src/lib.rs::fails is no test of crates/a/src/lib.rs: name the #[test] that proves the gate fails beyond its bound",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 5,
                says: "bench-lobby-cold: its breaker crates/a/src/lib.rs::fails is no test of crates/a/src/lib.rs: name the #[test] that proves the gate fails beyond its bound",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 6,
                says: "bench-lobby-cold-wall: its breaker crates/a/src/lib.rs::fails is no test of crates/a/src/lib.rs: name the #[test] that proves the gate fails beyond its bound",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 7,
                says: "start-wait: its instrument crates/a/src/lib.rs::measured is no function of crates/a/src/lib.rs",
            },
        ]),
    },
    Breaker {
        name: "a breaker in a file the tree does not hold",
        files: &[RECORD, BENCH, (LIST, TABLE)],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/budgets.tsv",
                line: 4,
                says: "warm-steps: its instrument crates/a/src/lib.rs::measured: crates/a/src/lib.rs is not in the tree",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 4,
                says: "warm-steps: its breaker crates/a/src/lib.rs::fails: crates/a/src/lib.rs is not in the tree",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 5,
                says: "bench-lobby-cold: its breaker crates/a/src/lib.rs::fails: crates/a/src/lib.rs is not in the tree",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 6,
                says: "bench-lobby-cold-wall: its breaker crates/a/src/lib.rs::fails: crates/a/src/lib.rs is not in the tree",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 7,
                says: "start-wait: its instrument crates/a/src/lib.rs::measured: crates/a/src/lib.rs is not in the tree",
            },
        ]),
    },
    Breaker {
        name: "one id on two rows",
        files: &[
            RECORD,
            CODE,
            BENCH,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n",
                    "warm-steps\tsteps a warm build runs\tsteps\tproject:office\tcount-gate\t= 0\t",
                    "exact\tcrates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tthe warm build runs nothing\n",
                    "warm-steps\tsteps a warm build runs\tsteps\tproject:lobby\tcount-gate\t= 0\t",
                    "exact\tcrates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tthe warm build runs nothing\n",
                    "bench-lobby-cold\tprocessor time of the lobby's cold build\t",
                    "processor-seconds\tscenario:lobby-cold\tab-regression\t+3 %\tthe interval\t",
                    "bench:lobby-cold\t0204\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\tminutes\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/budgets.tsv",
                line: 4,
                says: "warm-steps: the id stands on line 3 as well: a budget's id is its own",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 0,
                says: "the bench's scenario lobby-cold has no row of its wall time's shift: add one, an ab-regression in wall-seconds with instrument bench:lobby-cold (a wall time's",
            },
        ]),
    },
    Breaker {
        name: "a scenario of the bench without the row of its shift",
        files: &[
            RECORD,
            CODE,
            BENCH,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n",
                    "warm-steps\tsteps a warm build runs\tsteps\tproject:office\tcount-gate\t= 0\t",
                    "exact\tcrates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tthe warm build runs nothing\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/budgets.tsv",
                line: 0,
                says: "the bench's scenario lobby-cold has no row of its processor time's shift: add one, an ab-regression in processor-seconds with instrument bench:lobby-cold (a",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 0,
                says: "the bench's scenario lobby-cold has no row of its wall time's shift: add one, an ab-regression in wall-seconds with instrument bench:lobby-cold (a wall time's",
            },
        ]),
    },
    Breaker {
        name: "a scenario of the bench with the row of its processor time's shift alone",
        files: &[
            RECORD,
            CODE,
            BENCH,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n",
                    "bench-lobby-cold\tprocessor time of the lobby's cold build\t",
                    "processor-seconds\tscenario:lobby-cold\tab-regression\t+3 %\tthe interval\t",
                    "bench:lobby-cold\t0204\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\tminutes\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/budgets.tsv",
            line: 0,
            says: "the bench's scenario lobby-cold has no row of its wall time's shift",
        }]),
    },
    Breaker {
        name: "a scenario of the bench with two rows of its wall time's shift",
        files: &[
            RECORD,
            CODE,
            BENCH,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n",
                    "bench-lobby-cold\tprocessor time of the lobby's cold build\t",
                    "processor-seconds\tscenario:lobby-cold\tab-regression\t+3 %\tthe interval\t",
                    "bench:lobby-cold\t0204\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\tminutes\n",
                    "bench-lobby-cold-wall\twall time of the lobby's cold build\twall-seconds\t",
                    "scenario:lobby-cold\tab-regression\t+2 %\tthe interval\tbench:lobby-cold\t",
                    "0204\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\tminutes\n",
                    "bench-lobby-cold-clock\twall time of the lobby's cold build\twall-seconds\t",
                    "scenario:lobby-cold\tab-regression\t+5 %\tthe interval\tbench:lobby-cold\t",
                    "0204\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\tminutes\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/budgets.tsv",
            line: 5,
            says: "bench:lobby-cold has a second row of its wall time's shift: the bench reads one",
        }]),
    },
    Breaker {
        name: "a scenario of the bench with a gate and a measurement of its wall time",
        files: &[
            RECORD,
            CODE,
            BENCH,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n",
                    "bench-lobby-cold\tprocessor time of the lobby's cold build\t",
                    "processor-seconds\tscenario:lobby-cold\tab-regression\t+3 %\tthe interval\t",
                    "bench:lobby-cold\t0204\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\tminutes\n",
                    "bench-lobby-cold-wall\twall time of the lobby's cold build\twall-seconds\t",
                    "scenario:lobby-cold\tab-regression\t+2 %\tthe interval\tbench:lobby-cold\t",
                    "0204\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\tminutes\n",
                    "bench-lobby-cold-clock\twall time of the lobby's cold build\twall-seconds\t",
                    "scenario:lobby-cold\tmeasurement\t-\tthe interval\tbench:lobby-cold\t",
                    "0204\tSTD-BUILD-01\t-\tcounted\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/budgets.tsv",
            line: 5,
            says: "bench:lobby-cold has a second row of its wall time's shift: the bench reads one",
        }]),
    },
    Breaker {
        name: "a shift of a scenario the bench does not have",
        files: &[
            RECORD,
            CODE,
            (
                "crates/atomos-ci/src/bench/scenario.rs",
                "const ALL: &[Scenario] = &[Scenario { name: \"lobby-warm\" }];\n",
            ),
            (LIST, TABLE),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/budgets.tsv",
                line: 5,
                says: "bench-lobby-cold: bench:lobby-cold is no scenario of the bench (cargo xtask scenario list)",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 6,
                says: "bench-lobby-cold-wall: bench:lobby-cold is no scenario of the bench (cargo xtask scenario list)",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 0,
                says: "the bench's scenario lobby-warm has no row of its processor time's shift: add one, an ab-regression in processor-seconds with instrument bench:lobby-warm (a",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 0,
                says: "the bench's scenario lobby-warm has no row of its wall time's shift: add one, an ab-regression in wall-seconds with instrument bench:lobby-warm (a wall time's",
            },
        ]),
    },
    Breaker {
        name: "a shift of the bench in a tree without the bench",
        files: &[RECORD, CODE, (LIST, TABLE)],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/budgets.tsv",
                line: 5,
                says: "bench-lobby-cold: bench:lobby-cold names the bench, whose scenarios, crates/atomos-ci/src/bench/scenario.rs, the tree does not hold",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 6,
                says: "bench-lobby-cold-wall: bench:lobby-cold names the bench, whose scenarios, crates/atomos-ci/src/bench/scenario.rs, the tree does not hold",
            },
        ]),
    },
    Breaker {
        name: "a table that does not declare the budgets' columns",
        files: &[
            RECORD,
            CODE,
            BENCH,
            (
                LIST,
                "# kind: data\n# columns:\tid\twhy\nwarm-steps\tnothing\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/budgets.tsv",
                line: 0,
                says: "declares the columns id why, where the budgets' are id quantity unit scope class bound noise instrument measurement rule breaker [accepted:] [follows:] why:",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 0,
                says: "the bench's scenario lobby-cold has no row of its processor time's shift: add one, an ab-regression in processor-seconds with instrument bench:lobby-cold (a",
            },
            Expected {
                path: "ci/budgets.tsv",
                line: 0,
                says: "the bench's scenario lobby-cold has no row of its wall time's shift: add one, an ab-regression in wall-seconds with instrument bench:lobby-cold (a wall time's",
            },
        ]),
    },
];

/// The trees C-BUDGETS-1 must pass.
pub(super) const ROWS_PASSERS: &[Case] = &[
    Case {
        name: "no table: no budget, and the CI says a rule that read no file",
        files: &[RECORD, CODE],
        links: &[],
    },
    Case {
        name: "a count, both shifts of the bench's one scenario and a measurement, each on the tree",
        files: &[RECORD, CODE, BENCH, (LIST, TABLE)],
        links: &[],
    },
    Case {
        name: "a scenario of the bench whose wall time's row is a measurement, its gate off",
        files: &[
            RECORD,
            CODE,
            BENCH,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n",
                    "bench-lobby-cold\tprocessor time of the lobby's cold build\t",
                    "processor-seconds\tscenario:lobby-cold\tab-regression\t+3 %\tthe interval\t",
                    "bench:lobby-cold\t0204\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\tminutes\n",
                    "bench-lobby-cold-wall\twall time of the lobby's cold build\twall-seconds\t",
                    "scenario:lobby-cold\tmeasurement\t-\tthe interval\tbench:lobby-cold\t",
                    "0204\tSTD-BUILD-01\t-\tcounted, not gated\n",
                ),
            ),
        ],
        links: &[],
    },
    Case {
        name: "the head alone, in a tree without the bench",
        files: &[RECORD, CODE, (LIST, HEAD)],
        links: &[],
    },
];

/// The owner's questions on a base: Q-900 grants a slower lobby in the
/// table, its row bench-lobby-cold; Q-901 is open.
const QUESTIONS: (&str, &str) = (
    "docs/QUESTIONS.md",
    concat!(
        "| Q-900 | Granted (2026-12-24): ci/budgets.tsv's bench-lobby-cold may take 10 % more ",
        "for one release |\n",
        "| Q-901 | **Open** ci/budgets.tsv |\n",
    ),
);

/// [`BEFORE`] with the lobby's slower build accepted for one release by
/// the owner's grant Q-900.
const ACCEPTED: &str = concat!(
    "# kind: data\n",
    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\tmeasurement\trule\t",
    "breaker\t[accepted:]\t[follows:]\twhy\n",
    "bench-lobby-cold\tprocessor time\tprocessor-seconds\tscenario:lobby-cold\tab-regression\t+3 %\t",
    "the interval\tbench:lobby-cold\t0204\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\t",
    "accepted: +10 % for 0123456789abcdef0123456789abcdef01234567\tgranted: Q-900\t",
    "the lobby grows a page\n",
    "stage-one\tprocessor time of stage 1\tprocessor-seconds\tstage:commit\tcpu-gate\t<= 230\t",
    "three spreads\tcrates/a/src/lib.rs::measured\t0204\tSTD-BUILD-09\t",
    "crates/a/src/lib.rs::fails\tmeasured\n",
    "warm-steps\tsteps\tsteps\tproject:office\tcount-gate\t= 0\texact\t",
    "crates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\tnothing runs\n",
    "warm-wait\twall\twall-seconds\tscenario:lobby-cold\tab-regression\t+3 %\tthe interval\t",
    "bench:lobby-cold\t0204\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\tsaid\n",
);

/// A table of one measurement, recorded.
const MEASURED: &str = concat!(
    "# kind: data\n",
    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\tmeasurement\trule\t",
    "breaker\t[accepted:]\t[follows:]\twhy\n",
    "first-claim\tthe wait for the first claim\twall-seconds\tscenario:lobby-cold\tmeasurement\t-\t",
    "a quiet machine\tcrates/a/src/lib.rs::measured\t0204\tSTD-PERF-01\t-\tsaid\n",
);

/// A table whose lobby's shift is `+3 %`, and stage 1's bound at 230 s.
const BEFORE: &str = concat!(
    "# kind: data\n",
    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\tmeasurement\trule\t",
    "breaker\t[accepted:]\t[follows:]\twhy\n",
    "bench-lobby-cold\tprocessor time\tprocessor-seconds\tscenario:lobby-cold\tab-regression\t+3 %\t",
    "the interval\tbench:lobby-cold\t0204\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\tminutes\n",
    "stage-one\tprocessor time of stage 1\tprocessor-seconds\tstage:commit\tcpu-gate\t<= 230\t",
    "three spreads\tcrates/a/src/lib.rs::measured\t0204\tSTD-BUILD-09\t",
    "crates/a/src/lib.rs::fails\tmeasured\n",
    "warm-steps\tsteps\tsteps\tproject:office\tcount-gate\t= 0\texact\t",
    "crates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\tnothing runs\n",
    "warm-wait\twall\twall-seconds\tscenario:lobby-cold\tab-regression\t+3 %\tthe interval\t",
    "bench:lobby-cold\t0204\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\tsaid\n",
);

/// The changes C-BUDGETS-2 must find.
pub(super) const BASE_BREAKERS: &[PairBreaker] = &[
    PairBreaker {
        name: "an invariant count loosened with a reason, no grant",
        base: &[(LIST, BEFORE)],
        tree: &[
            RECORD,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n",
                    "bench-lobby-cold\tprocessor time\tprocessor-seconds\tscenario:lobby-cold\t",
                    "ab-regression\t+3 %\tthe interval\tbench:lobby-cold\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tminutes\n",
                    "stage-one\tprocessor time of stage 1\tprocessor-seconds\tstage:commit\t",
                    "cpu-gate\t<= 230\tthree spreads\tcrates/a/src/lib.rs::measured\t0204\t",
                    "STD-BUILD-09\tcrates/a/src/lib.rs::fails\tmeasured\n",
                    "warm-steps\tsteps\tsteps\tproject:office\tcount-gate\t<= 2\texact\t",
                    "crates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tnothing runs\n",
                    "warm-wait\twall\twall-seconds\tscenario:lobby-cold\tab-regression\t+3 %\t",
                    "the interval\tbench:lobby-cold\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tsaid\n",
                ),
            ),
        ],
        today: "2026-12-24",
        expects: Cases::of(&[Expected {
            path: "ci/budgets.tsv",
            line: 5,
            says: "warm-steps: count-gate = 0 steps by crates/a/src/lib.rs::measured at the base, count-gate <= 2 steps by crates/a/src/lib.rs::measured now: a count that does",
        }]),
    },
    PairBreaker {
        name: "stage 1's processor time loosened without the owner's grant",
        base: &[(LIST, BEFORE), QUESTIONS],
        tree: &[
            RECORD,
            QUESTIONS,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n",
                    "bench-lobby-cold\tprocessor time\tprocessor-seconds\tscenario:lobby-cold\t",
                    "ab-regression\t+3 %\tthe interval\tbench:lobby-cold\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tminutes\n",
                    "stage-one\tprocessor time of stage 1\tprocessor-seconds\tstage:commit\t",
                    "cpu-gate\t<= 240\tthree spreads\tcrates/a/src/lib.rs::measured\t0204\t",
                    "STD-BUILD-09\tcrates/a/src/lib.rs::fails\tgranted: Q-901\tmeasured again\n",
                    "warm-steps\tsteps\tsteps\tproject:office\tcount-gate\t= 0\texact\t",
                    "crates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tnothing runs\n",
                    "warm-wait\twall\twall-seconds\tscenario:lobby-cold\tab-regression\t+3 %\t",
                    "the interval\tbench:lobby-cold\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tsaid\n",
                ),
            ),
        ],
        today: "2026-12-24",
        expects: Cases::of(&[Expected {
            path: "ci/budgets.tsv",
            line: 4,
            says: "stage-one: cpu-gate <= 230 processor-seconds by crates/a/src/lib.rs::measured at the base, cpu-gate <= 240 processor-seconds by crates/a/src/lib.rs::measured",
        }]),
    },
    PairBreaker {
        name: "a shift accepted by a grant the change settles itself",
        base: &[(LIST, BEFORE)],
        tree: &[RECORD, QUESTIONS, (LIST, ACCEPTED)],
        today: "2026-12-24",
        expects: Cases::of(&[Expected {
            path: "ci/budgets.tsv",
            line: 3,
            says: "bench-lobby-cold: accepts +10 % for the release 0123456789abcdef0123456789abcdef01234567: processor time loosens only by the owner's grant: granted: Q-<n>, a",
        }]),
    },
    PairBreaker {
        name: "a shift judged on the clock in place of the processor",
        base: &[(LIST, BEFORE), QUESTIONS],
        tree: &[
            RECORD,
            QUESTIONS,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n",
                    "bench-lobby-cold\tprocessor time\twall-seconds\tscenario:lobby-cold\t",
                    "ab-regression\t+3 %\tthe interval\tbench:lobby-cold\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tminutes\n",
                    "stage-one\tprocessor time of stage 1\tprocessor-seconds\tstage:commit\t",
                    "cpu-gate\t<= 230\tthree spreads\tcrates/a/src/lib.rs::measured\t0204\t",
                    "STD-BUILD-09\tcrates/a/src/lib.rs::fails\tmeasured\n",
                    "warm-steps\tsteps\tsteps\tproject:office\tcount-gate\t= 0\texact\t",
                    "crates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tnothing runs\n",
                    "warm-wait\twall\twall-seconds\tscenario:lobby-cold\tab-regression\t+3 %\t",
                    "the interval\tbench:lobby-cold\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tsaid\n",
                ),
            ),
        ],
        today: "2026-12-24",
        expects: Cases::of(&[Expected {
            path: "ci/budgets.tsv",
            line: 3,
            says: "bench-lobby-cold: ab-regression +3 % processor-seconds by bench:lobby-cold at the base, ab-regression +3 % wall-seconds by bench:lobby-cold now: processor time",
        }]),
    },
    PairBreaker {
        name: "wall time loosened on the base's own measurement",
        base: &[(LIST, BEFORE), RECORD],
        tree: &[
            RECORD,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n",
                    "bench-lobby-cold\tprocessor time\tprocessor-seconds\tscenario:lobby-cold\t",
                    "ab-regression\t+3 %\tthe interval\tbench:lobby-cold\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tminutes\n",
                    "stage-one\tprocessor time of stage 1\tprocessor-seconds\tstage:commit\t",
                    "cpu-gate\t<= 230\tthree spreads\tcrates/a/src/lib.rs::measured\t0204\t",
                    "STD-BUILD-09\tcrates/a/src/lib.rs::fails\tmeasured\n",
                    "warm-steps\tsteps\tsteps\tproject:office\tcount-gate\t= 0\texact\t",
                    "crates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tnothing runs\n",
                    "warm-wait\twall\twall-seconds\tscenario:lobby-cold\tab-regression\t+5 %\t",
                    "the interval\tbench:lobby-cold\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tsaid\n",
                ),
            ),
        ],
        today: "2026-12-24",
        expects: Cases::of(&[Expected {
            path: "ci/budgets.tsv",
            line: 6,
            says: "warm-wait: ab-regression +3 % wall-seconds by bench:lobby-cold at the base, ab-regression +5 % wall-seconds by bench:lobby-cold now: wall time loosens with a",
        }]),
    },
    PairBreaker {
        name: "a gate's row dropped while it is still a gate",
        base: &[(LIST, BEFORE)],
        tree: &[
            RECORD,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n",
                    "bench-lobby-cold\tprocessor time\tprocessor-seconds\tscenario:lobby-cold\t",
                    "ab-regression\t+3 %\tthe interval\tbench:lobby-cold\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tminutes\n",
                    "warm-steps\tsteps\tsteps\tproject:office\tcount-gate\t= 0\texact\t",
                    "crates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tnothing runs\n",
                    "warm-wait\twall\twall-seconds\tscenario:lobby-cold\tab-regression\t+3 %\t",
                    "the interval\tbench:lobby-cold\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tsaid\n",
                ),
            ),
        ],
        today: "2026-12-24",
        expects: Cases::of(&[Expected {
            path: "ci/budgets.tsv",
            line: 0,
            says: "drops the cpu-gate stage-one: a gate is retired by making it a measurement first, with its justification, and its row goes after -- by the change, against the",
        }]),
    },
];

/// The changes C-BUDGETS-2 must pass.
pub(super) const BASE_PASSERS: &[Pair] = &[
    Pair {
        name: "every bound kept",
        base: &[(LIST, BEFORE)],
        tree: &[RECORD, (LIST, BEFORE)],
        today: "2026-12-24",
    },
    Pair {
        name: "bounds tightened",
        base: &[(LIST, BEFORE)],
        tree: &[
            RECORD,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n",
                    "bench-lobby-cold\tprocessor time\tprocessor-seconds\tscenario:lobby-cold\t",
                    "ab-regression\t+2 %\tthe interval\tbench:lobby-cold\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tminutes\n",
                    "stage-one\tprocessor time of stage 1\tprocessor-seconds\tstage:commit\t",
                    "cpu-gate\t<= 200\tthree spreads\tcrates/a/src/lib.rs::measured\t0204\t",
                    "STD-BUILD-09\tcrates/a/src/lib.rs::fails\tmeasured\n",
                    "warm-steps\tsteps\tsteps\tproject:office\tcount-gate\t= 0\texact\t",
                    "crates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tnothing runs\n",
                    "warm-wait\twall\twall-seconds\tscenario:lobby-cold\tab-regression\t+3 %\t",
                    "the interval\tbench:lobby-cold\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tsaid\n",
                ),
            ),
        ],
        today: "2026-12-24",
    },
    Pair {
        name: "a shift accepted for one release by the owner's grant settled on the base",
        base: &[(LIST, BEFORE), QUESTIONS],
        tree: &[RECORD, QUESTIONS, (LIST, ACCEPTED)],
        today: "2026-12-24",
    },
    Pair {
        name: "an accepted shift taken back, the row's own standing",
        base: &[(LIST, ACCEPTED), QUESTIONS],
        tree: &[RECORD, QUESTIONS, (LIST, BEFORE)],
        today: "2026-12-24",
    },
    Pair {
        name: "wall time loosened by a measurement the change brings",
        base: &[(LIST, BEFORE), RECORD],
        tree: &[
            RECORD,
            ("docs/measurements/0300-the-lobby-again.md", "# 0300\n"),
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n",
                    "bench-lobby-cold\tprocessor time\tprocessor-seconds\tscenario:lobby-cold\t",
                    "ab-regression\t+3 %\tthe interval\tbench:lobby-cold\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tminutes\n",
                    "stage-one\tprocessor time of stage 1\tprocessor-seconds\tstage:commit\t",
                    "cpu-gate\t<= 230\tthree spreads\tcrates/a/src/lib.rs::measured\t0204\t",
                    "STD-BUILD-09\tcrates/a/src/lib.rs::fails\tmeasured\n",
                    "warm-steps\tsteps\tsteps\tproject:office\tcount-gate\t= 0\texact\t",
                    "crates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tnothing runs\n",
                    "warm-wait\twall\twall-seconds\tscenario:lobby-cold\tab-regression\t+5 %\t",
                    "the interval\tbench:lobby-cold\t0300\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tsaid\n",
                ),
            ),
        ],
        today: "2026-12-24",
    },
    Pair {
        name: "a count that follows from the configuration loosened with its reason",
        base: &[(
            LIST,
            concat!(
                "# kind: data\n",
                "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                "measurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n",
                "office-packages\tpackages\tpackages\timage:gw\tcount-gate\t<= 400\texact\t",
                "crates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t",
                "crates/a/src/lib.rs::fails\tfollows: configuration\tthe gateway's\n",
            ),
        )],
        tree: &[(
            LIST,
            concat!(
                "# kind: data\n",
                "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                "measurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n",
                "office-packages\tpackages\tpackages\timage:gw\tcount-gate\t<= 420\texact\t",
                "crates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t",
                "crates/a/src/lib.rs::fails\tfollows: configuration\t",
                "the gateway's, and tcpdump it gains\n",
            ),
        )],
        today: "2026-12-24",
    },
    Pair {
        name: "a measurement's row dropped",
        base: &[(LIST, MEASURED)],
        tree: &[RECORD, (LIST, HEAD)],
        today: "2026-12-24",
    },
    Pair {
        name: "a base with stage 1's bound in its former table, and without this one",
        base: &[(
            super::FORMER[1],
            "# kind: data\n# columns:\tbound\tstep\twhy\n230\tM0.213\tmeasured\n",
        )],
        tree: &[RECORD, (LIST, TABLE)],
        today: "2026-12-24",
    },
];
