// SPDX-License-Identifier: Apache-2.0

//! The breakers and passers of the budgets' rules: trees and changes each
//! rule must find, and those it must pass.

use crate::{Case, Pair};

/// The table's head.
const HEAD: &str = concat!(
    "# The budgets.\n# kind: data\n",
    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\tmeasurement\trule\t",
    "breaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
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
    "breaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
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

/// A counted scenario's test, which opens a file of the examples by a
/// literal from its crate's directory, and one beside it by
/// `include_bytes!` from its own; a string that names no file; a comment
/// that names one, which the key leaves out.
const SCENARIO: (&str, &str) = (
    "crates/a/tests/t.rs",
    concat!(
        "#[test]\nfn work() {\n",
        "    // ../../examples/a/unread.yaml\n",
        "    let project = std::fs::read(\"../../examples/a/project.yaml\");\n",
        "    let data = include_bytes!(\"data/one.bin\");\n",
        "    assert!(project.is_ok() && !data.is_empty(), \"no file\");\n",
        "}\n",
    ),
);

/// The files the scenario opens.
const DATA: (&str, &str) = ("examples/a/project.yaml", "name: a\n");

/// The data beside the test.
const BESIDE: (&str, &str) = ("crates/a/tests/data/one.bin", "1");

/// The trees C-BUDGETS-1 must find.
pub(super) const ROWS_BREAKERS: &[Case] = &[
    Case {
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
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
                    "warm-time\ttime of a warm build\twall-seconds\tproject:office\tcount-gate\t",
                    "<= 2\tnone\tcrates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\ta fast build\n",
                ),
            ),
        ],
        links: &[],
    },
    Case {
        name: "a budget on a measurement record the tree does not hold",
        files: &[CODE, BENCH, (LIST, TABLE)],
        links: &[],
    },
    Case {
        name: "an instrument that is no function of its file, and a breaker that is no test",
        files: &[
            RECORD,
            BENCH,
            ("crates/a/src/lib.rs", "pub fn fails() {}\n"),
            (LIST, TABLE),
        ],
        links: &[],
    },
    Case {
        name: "a breaker in a file the tree does not hold",
        files: &[RECORD, BENCH, (LIST, TABLE)],
        links: &[],
    },
    Case {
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
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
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
    },
    Case {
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
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
                    "warm-steps\tsteps a warm build runs\tsteps\tproject:office\tcount-gate\t= 0\t",
                    "exact\tcrates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\tthe warm build runs nothing\n",
                ),
            ),
        ],
        links: &[],
    },
    Case {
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
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
                    "bench-lobby-cold\tprocessor time of the lobby's cold build\t",
                    "processor-seconds\tscenario:lobby-cold\tab-regression\t+3 %\tthe interval\t",
                    "bench:lobby-cold\t0204\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\tminutes\n",
                ),
            ),
        ],
        links: &[],
    },
    Case {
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
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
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
    },
    Case {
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
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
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
    },
    Case {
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
    },
    Case {
        name: "a shift of the bench in a tree without the bench",
        files: &[RECORD, CODE, (LIST, TABLE)],
        links: &[],
    },
    Case {
        name: "callgrind counting a cpu gate, and a count's shift that callgrind does not count",
        files: &[
            RECORD,
            CODE,
            BENCH,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
                    "work-time\tthe work\tprocessor-seconds\ttest:a/test/t/work\tcpu-gate\t",
                    "<= 2\tnone\tcallgrind\t0204\tSTD-PERF-03\tcrates/a/src/lib.rs::fails\tfast\n",
                    "work-steps\tthe work's steps\tsteps\tproject:office\tcount-gate\t+1 %\t",
                    "none\tcrates/a/src/lib.rs::measured\t0204\tSTD-PERF-03\t",
                    "crates/a/src/lib.rs::fails\tfew\n",
                    "work-files\tthe work's files\tfiles\ttest:a/test/t/work\tcount-gate\t",
                    "+1 %\tnone\tcallgrind\t0204\tSTD-PERF-03\tcrates/a/src/lib.rs::fails\tfew\n",
                    "work-scope\tthe work\tinstructions\tproject:office\tcount-gate\t",
                    "+1 %\tnone\tcallgrind\t0204\tSTD-PERF-03\tcrates/a/src/lib.rs::fails\tfew\n",
                    "work-cell\tthe work\tinstructions\tproject:office\tcount-gate\t",
                    "<= 9\tnone\tcrates/a/src/lib.rs::measured\t0204\tSTD-PERF-03\t",
                    "crates/a/src/lib.rs::fails\taccepted: +2 % for ",
                    "0123456789abcdef0123456789abcdef01234567\tfew\n",
                ),
            ),
        ],
        links: &[],
    },
    Case {
        name: "a counted scenario's test opening a file its row does not name, an input not \
               in the tree, and a test its file does not define",
        files: &[
            RECORD,
            CODE,
            SCENARIO,
            DATA,
            BESIDE,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
                    "work\tthe work's instructions\tinstructions\ttest:a/test/t/work\t",
                    "count-gate\t+1 %\texact\tcallgrind\t0204\tSTD-PERF-03\t",
                    "crates/a/src/lib.rs::fails\tinputs: crates/a/tests/data examples/gone\t",
                    "the work\n",
                    "other\tthe other's instructions\tinstructions\ttest:a/test/t/other\t",
                    "count-gate\t+1 %\texact\tcallgrind\t0204\tSTD-PERF-03\t",
                    "crates/a/src/lib.rs::fails\tthe other\n",
                    "unbuilt\tinstructions\tinstructions\ttest:a/test/absent/work\t",
                    "count-gate\t+1 %\texact\tcallgrind\t0204\tSTD-PERF-03\t",
                    "crates/a/src/lib.rs::fails\tnone\n",
                ),
            ),
        ],
        links: &[],
    },
    Case {
        name: "a counted scenario's cell naming a commit, an A/B regression's naming none, and \
               inputs on a row callgrind does not count",
        files: &[
            RECORD,
            CODE,
            BENCH,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
                    "work\tthe work's instructions\tinstructions\ttest:a/test/t/work\t",
                    "count-gate\t+1 %\texact\tcallgrind\t0204\tSTD-PERF-03\t",
                    "crates/a/src/lib.rs::fails\taccepted: +2 % for ",
                    "0123456789abcdef0123456789abcdef01234567\tthe work\n",
                    "bench-lobby-cold\tprocessor time\tprocessor-seconds\tscenario:lobby-cold\t",
                    "ab-regression\t+3 %\tthe interval\tbench:lobby-cold\t0204\tSTD-BUILD-01\t",
                    "crates/a/src/lib.rs::fails\taccepted: +5 %\ta build\n",
                    "warm-steps\tsteps\tsteps\tproject:office\tcount-gate\t= 0\texact\t",
                    "crates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\t",
                    "inputs: examples/a\tnothing\n",
                ),
            ),
        ],
        links: &[],
    },
    Case {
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
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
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
        name: "a counted scenario held to its shift against the base, a cell accepting more, \
               every file its test opens named among its inputs",
        files: &[
            RECORD,
            CODE,
            SCENARIO,
            DATA,
            BESIDE,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
                    "work\tthe work's instructions\tinstructions\ttest:a/test/t/work\t",
                    "count-gate\t+1 %\texact\tcallgrind\t0204\tSTD-PERF-03\t",
                    "crates/a/src/lib.rs::fails\taccepted: +2 %\tinputs: examples/a ",
                    "crates/a/tests/data\tgranted: Q-900\tthe work\n",
                    "heap\tthe work's bytes\tbytes\ttest:a/lib/a/tests::work\tcount-gate\t+0 %\t",
                    "exact\tcallgrind\t0204\tSTD-PERF-03\tcrates/a/src/lib.rs::fails\tnone\n",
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
    "breaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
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
    "breaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
    "first-claim\tthe wait for the first claim\twall-seconds\tscenario:lobby-cold\tmeasurement\t-\t",
    "a quiet machine\tcrates/a/src/lib.rs::measured\t0204\tSTD-PERF-01\t-\tsaid\n",
);

/// A table whose lobby's shift is `+3 %`, and stage 1's bound at 230 s.
const BEFORE: &str = concat!(
    "# kind: data\n",
    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\tmeasurement\trule\t",
    "breaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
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

/// The count gate alone, measured in the flat crate `atomos-a`: the base before
/// the repository's move.
const COUNTED_FLAT: &str = concat!(
    "# kind: data\n",
    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\tmeasurement\trule\t",
    "breaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
    "warm-steps\tsteps\tsteps\tproject:office\tcount-gate\t= 0\texact\t",
    "crates/atomos-a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t",
    "crates/atomos-a/src/lib.rs::fails\tnothing runs\n",
);

/// The same row, its crate moved to its place: its instrument and breaker
/// the same file and function in the same crate's folder.
const COUNTED_PLACED: &str = concat!(
    "# kind: data\n",
    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\tmeasurement\trule\t",
    "breaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
    "warm-steps\tsteps\tsteps\tproject:office\tcount-gate\t= 0\texact\t",
    "crates/tools/atomos-a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t",
    "crates/tools/atomos-a/src/lib.rs::fails\tnothing runs\n",
);

/// The same row measured by the same file and function of another crate.
const COUNTED_ELSEWHERE: &str = concat!(
    "# kind: data\n",
    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\tmeasurement\trule\t",
    "breaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
    "warm-steps\tsteps\tsteps\tproject:office\tcount-gate\t= 0\texact\t",
    "crates/tools/atomos-b/src/lib.rs::measured\t0204\tSTD-BUILD-01\t",
    "crates/tools/atomos-b/src/lib.rs::fails\tnothing runs\n",
);

/// A table of one counted scenario held to `+1 %`, no cell written.
const COUNTED_BEFORE: &str = concat!(
    "# kind: data\n",
    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\tmeasurement\trule\t",
    "breaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
    "work\tthe work's instructions\tinstructions\ttest:a/test/t/work\tcount-gate\t+1 %\texact\t",
    "callgrind\t0204\tSTD-PERF-03\tcrates/a/src/lib.rs::fails\tthe work\n",
);

/// The changes C-BUDGETS-2 must find.
pub(super) const BASE_BREAKERS: &[Pair] = &[
    Pair {
        name: "an instrument of the same file and function in another crate",
        says: "a count that does not follow from the configuration",
        base: &[(LIST, COUNTED_FLAT)],
        tree: &[RECORD, (LIST, COUNTED_ELSEWHERE)],
        today: "2026-12-24",
    },
    Pair {
        name: "an invariant count loosened with a reason, no grant",
        says: "a count that does not follow from the configuration",
        base: &[(LIST, BEFORE)],
        tree: &[
            RECORD,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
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
    },
    Pair {
        name: "stage 1's processor time loosened without the owner's grant",
        says: "processor time loosens only by the owner's grant",
        base: &[(LIST, BEFORE), QUESTIONS],
        tree: &[
            RECORD,
            QUESTIONS,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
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
    },
    Pair {
        name: "a shift accepted by a grant the change settles itself",
        says: "accepts +10 % for the release 0123456789abcdef0123456789abcdef01234567: processor \
               time loosens only by the owner's grant",
        base: &[(LIST, BEFORE)],
        tree: &[RECORD, QUESTIONS, (LIST, ACCEPTED)],
        today: "2026-12-24",
    },
    Pair {
        name: "a counted scenario's cell written without the owner's grant",
        says: "work: accepts +2 % for the change that brings it, while the base's row lacks it: \
               a count that does not follow from the configuration",
        base: &[(LIST, COUNTED_BEFORE)],
        tree: &[
            RECORD,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
                    "work\tthe work's instructions\tinstructions\ttest:a/test/t/work\t",
                    "count-gate\t+1 %\texact\tcallgrind\t0204\tSTD-PERF-03\t",
                    "crates/a/src/lib.rs::fails\taccepted: +2 %\tthe work\n",
                ),
            ),
        ],
        today: "2026-12-24",
    },
    Pair {
        name: "a shift judged on the clock in place of the processor",
        says: "bench-lobby-cold: ab-regression +3 % processor-seconds by bench:lobby-cold at the \
               base, ab-regression +3 % wall-seconds by bench:lobby-cold now: processor time \
               loosens only by the owner's grant",
        base: &[(LIST, BEFORE), QUESTIONS],
        tree: &[
            RECORD,
            QUESTIONS,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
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
    },
    Pair {
        name: "wall time loosened on the base's own measurement",
        says: "wall time loosens with a measurement record the change brings",
        base: &[(LIST, BEFORE), RECORD],
        tree: &[
            RECORD,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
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
    },
    Pair {
        name: "a gate's row dropped while it is still a gate",
        says: "drops the cpu-gate stage-one: a gate is retired by making it a measurement first",
        base: &[(LIST, BEFORE)],
        tree: &[
            RECORD,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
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
    },
];

/// The changes C-BUDGETS-2 must pass.
pub(super) const BASE_PASSERS: &[Pair] = &[
    Pair {
        name: "an instrument moved with its crate to its place, its bound kept",
        says: "",
        base: &[(LIST, COUNTED_FLAT)],
        tree: &[RECORD, (LIST, COUNTED_PLACED)],
        today: "2026-12-24",
    },
    Pair {
        name: "every bound kept",
        says: "",
        base: &[(LIST, BEFORE)],
        tree: &[RECORD, (LIST, BEFORE)],
        today: "2026-12-24",
    },
    Pair {
        name: "bounds tightened",
        says: "",
        base: &[(LIST, BEFORE)],
        tree: &[
            RECORD,
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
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
        says: "",
        base: &[(LIST, BEFORE), QUESTIONS],
        tree: &[RECORD, QUESTIONS, (LIST, ACCEPTED)],
        today: "2026-12-24",
    },
    Pair {
        name: "an accepted shift taken back, the row's own standing",
        says: "",
        base: &[(LIST, ACCEPTED), QUESTIONS],
        tree: &[RECORD, QUESTIONS, (LIST, BEFORE)],
        today: "2026-12-24",
    },
    Pair {
        name: "wall time loosened by a measurement the change brings",
        says: "",
        base: &[(LIST, BEFORE), RECORD],
        tree: &[
            RECORD,
            ("docs/measurements/0300-the-lobby-again.md", "# 0300\n"),
            (
                LIST,
                concat!(
                    "# kind: data\n",
                    "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                    "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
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
        says: "",
        base: &[(
            LIST,
            concat!(
                "# kind: data\n",
                "# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\tinstrument\t",
                "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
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
                "measurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n",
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
        says: "",
        base: &[(LIST, MEASURED)],
        tree: &[RECORD, (LIST, HEAD)],
        today: "2026-12-24",
    },
    Pair {
        name: "a base with stage 1's bound in its former table, and without this one",
        says: "",
        base: &[(
            super::FORMER[1],
            "# kind: data\n# columns:\tbound\tstep\twhy\n230\tM0.213\tmeasured\n",
        )],
        tree: &[RECORD, (LIST, TABLE)],
        today: "2026-12-24",
    },
];
