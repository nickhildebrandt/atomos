// SPDX-License-Identifier: Apache-2.0

//! The counts stage's tests: its readers of valgrind's files, its key and
//! its verdict over counts given, and the stage run whole over a fixture
//! workspace of one scenario, built by cargo, laid out by Git and counted
//! by valgrind -- a slowdown planted in its code failing it with the
//! function named, the same code passing.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use atomos_conformance::Day;
use atomos_conformance::budgets::{Accepted, Bound, COLUMNS, Tested, Unit};
use atomos_conformance::obsolete::Decision;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;

use super::{
    Cell, Counted, Differs, Error, HARNESS, Hands, Key, LIST, Machine, Measured, PROFILE, STEP,
    Scenario, Setting, Tool, Tree, Verdict, beside, built, cells_of, difference, holds, judged,
    per_cent, processor_said, ran, read, readings, said, shift, toolchain_said, within,
};
use crate::flakes::rounds::Unit as Program;
use crate::model::Tier;
use crate::run::Outcome;

/// The table's head and `rows`.
fn table(rows: &str) -> String {
    format!(
        "# The budgets.\n# kind: data\n# columns:\t{}\n{rows}",
        COLUMNS.join("\t")
    )
}

/// A counted row, `id`, of the test `test` (`<crate>/<target>/<test>`),
/// in `unit`, held to `bound`, `more` before its why.
fn counted_row(id: &str, test: &str, unit: &str, bound: &str, more: &str) -> String {
    format!(
        "{id}\tthe work's {unit}\t{unit}\ttest:{test}\tcount-gate\t{bound}\texact: one run\t\
         callgrind\t0498\tSTD-PERF-03\tcrates/a/src/lib.rs::fails\t{more}the work's cost\n"
    )
}

/// A cell accepting `thousandths` of a per cent, decided by the owner's
/// grant Q-901, for the roadmap row M0.1, until 2027-01-12.
fn cell(thousandths: u64) -> Accepted {
    Accepted {
        bound: Bound::written(&per_cent(thousandths)).expect("a shift"),
        decision: Decision::of("Q-901").expect("a question"),
        row: "M0.1".to_owned(),
        until: Day::written("2027-01-12").expect("a day"),
    }
}

/// What a cell writes after its shift.
const CELL: &str = " by Q-901 for M0.1 until 2027-01-12";

/// The cell's last day, which the verdicts are judged on unless a test
/// says another.
fn day() -> Day {
    Day::written("2027-01-12").expect("a day")
}

/// The scenario `atomos-a`'s `work`, held to `bound` thousandths of a per
/// cent, its cell accepting `accepted` where given.
fn scenario(bound: u64, accepted: Option<u64>) -> Scenario {
    Scenario {
        line: 4,
        id: "a-work".to_owned(),
        tested: Tested {
            krate: "atomos-a".to_owned(),
            target: "test/counted".to_owned(),
            test: "work".to_owned(),
        },
        unit: Unit::Instructions,
        bound,
        cell: accepted.map(cell),
        inputs: Vec::new(),
        why: "the work's cost".to_owned(),
    }
}

/// A count of `count` under the key of the processor `processor`, the
/// toolchain `toolchain` and the scenario's test `test`, its one input
/// the bytes `data`.
fn counted(count: u64, processor: &str, toolchain: &str, (test, data): (&str, &[u8])) -> Counted {
    Counted {
        key: Key {
            processor: processor.to_owned(),
            toolchain: toolchain.to_owned(),
            test: Some(test.to_owned()),
            inputs: vec![("examples/a/project.yaml".to_owned(), data.to_vec())],
        },
        count,
        files: Vec::new(),
    }
}

/// A count of `count` on the one key every test compares by.
fn of(count: u64) -> Counted {
    counted(
        count,
        "AMD EPYC 9V45",
        "rustc 1.101.0 (4fe83d837)",
        ("fn work () { }", b"name: a"),
    )
}

/// Verifies: REQ-CI-6143. Technique: partition (a counted row, with and
/// without a cell; a row of another instrument; a row out of the table's
/// form). Oracle: specification -- the table's form, a counted scenario a
/// count gate callgrind counts, scoped to its test.
#[test]
fn the_counted_scenarios_are_read_from_the_table_each_with_its_shift_and_its_cell() {
    let other = "stage-one\tprocessor\tprocessor-seconds\tstage:commit\tcpu-gate\t<= 230\tspreads\t\
                 crates/atomos-ci/src/times.rs::said\t0220\tSTD-BUILD-09\t\
                 crates/a/src/lib.rs::fails\tmeasured\n";
    let rows = format!(
        "{other}{}{}",
        counted_row(
            "a-work",
            "atomos-a/test/counted/work",
            "instructions",
            "+1 %",
            "granted: Q-901\t"
        ),
        counted_row(
            "a-heap",
            "atomos-a/lib/atomos_a/heap::tests::work",
            "bytes",
            "+0 %",
            &format!(
                "accepted: +2.5 %{CELL}\tinputs: examples/a crates/atomos-a/tests/data.bin\t\
                 granted: Q-902\t"
            ),
        ),
    );
    let scenarios = read(&table(&rows)).expect("read");
    assert_eq!(scenarios.len(), 2);
    assert_eq!(
        scenarios[0],
        Scenario {
            line: 5,
            ..scenario(1000, None)
        }
    );
    assert_eq!(scenarios[1].unit, Unit::Bytes);
    assert_eq!((scenarios[1].bound, scenarios[1].line), (0, 6));
    assert_eq!(scenarios[1].tested.target, "lib/atomos_a");
    assert_eq!(scenarios[1].cell, Some(cell(2500)));
    assert_eq!(
        scenarios[1].inputs,
        ["examples/a", "crates/atomos-a/tests/data.bin"]
    );
    let unformed = read_error(&table(
        &counted_row(
            "a-work",
            "atomos-a/test/counted/work",
            "instructions",
            "+1 %",
            "",
        )
        .replace("count-gate", "cpu-gate"),
    ));
    assert!(
        unformed.starts_with("ci/budgets.tsv:4: a-work: a cpu-gate counts no instructions"),
        "{unformed}"
    );
    assert_eq!(read(&table("")).expect("read"), Vec::new());
}

/// What reading `text` refused, said.
fn read_error(text: &str) -> String {
    read(text).map_or_else(
        |error| atomos_error::said(&error),
        |read| format!("{read:?}"),
    )
}

/// Verifies: REQ-CI-6143. Technique: boundary (the count at its bound,
/// one above; a bound of nought; a base of nought). Oracle: specification
/// -- `candidate <= base * (1 + bound)`, exactly in integers.
#[test]
fn a_count_is_held_to_its_shift_exactly_and_said_to_the_thousandth() {
    assert!(within(1_000_000, 1_010_000, 1000));
    assert!(!within(1_000_000, 1_010_001, 1000));
    assert!(within(1_000_000, 1_000_000, 0));
    assert!(!within(1_000_000, 1_000_001, 0));
    assert!(within(1_000_000, 1, 0));
    assert!(within(0, 0, 0) && !within(0, 1, 1000));
    assert!(within(u64::MAX, u64::MAX, 0));
    assert_eq!(shift(1_000_000, 1_010_000), "+1.000 %");
    assert_eq!(shift(1_000_000, 1_000_016), "+0.002 %");
    assert_eq!(shift(1_000_000, 990_000), "-1.000 %");
    assert_eq!(shift(0, 0), "+0.000 %");
    assert_eq!(shift(0, 7), "+inf %");
    assert_eq!(per_cent(1000), "+1 %");
    assert_eq!(per_cent(2500), "+2.5 %");
    assert_eq!(per_cent(0), "+0 %");
    assert_eq!(per_cent(1), "+0.001 %");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-CI-6143. Technique: property. Oracle: invariant --
    /// the verdict is the rational comparison, monotone in the count and
    /// in the bound, and an unchanged count is always held.
    #[test]
    fn the_shift_s_verdict_is_the_exact_comparison_and_monotone(
        base in 0_u64..=u64::MAX,
        candidate in 0_u64..=u64::MAX,
        bound in 0_u64..=200_000,
    ) {
        let exact = u128::from(candidate) * 100_000 <= u128::from(base) * (100_000 + u128::from(bound));
        prop_assert_eq!(within(base, candidate, bound), exact);
        prop_assert!(within(base, base, bound));
        if within(base, candidate, bound) {
            prop_assert!(within(base, candidate, bound + 1));
            prop_assert!(candidate == 0 || within(base, candidate - 1, bound));
        }
    }
}

/// Verifies: REQ-CI-6143. Technique: decision-table (held; grown; grown
/// within a cell the base's row lacks, past it, within one the base's row
/// holds already). Oracle: specification and the coordinator's rulings --
/// a red unless the row's cell accepts the shift for the change that
/// writes it, while the base's row lacks its trade, the cell and its
/// decision named (2026-12-28); a second step takes a decision and a
/// looser bound, never the decision alone (2026-12-29); a cell grown past
/// or landed already named in the red.
#[test]
fn a_cell_lets_a_shift_pass_for_the_change_that_brings_it_and_names_its_decision() {
    let on = day();
    let held = judged(
        &scenario(1000, None),
        &of(1_000_000),
        &of(1_010_000),
        (None, on),
    );
    assert_eq!(
        held,
        Verdict::Held {
            base: 1_000_000,
            candidate: 1_010_000
        }
    );
    assert!(!held.fails());
    let grew = judged(
        &scenario(1000, None),
        &of(1_000_000),
        &of(1_020_000),
        (None, on),
    );
    assert!(grew.fails());
    assert_eq!(
        said(&scenario(1000, None), &grew),
        "ci/budgets.tsv:4: a-work: atomos-a test/counted work, instructions: 1000000 on the \
         base, 1020000 on the candidate, +2.000 %, above its +1 %: find the cause below, mend \
         it, or accept the shift in the row's cell, accepted: +<n> % by <decision> for <row> \
         until <day>, with its justification (C-BUDGETS-2)"
    );
    let accepting = scenario(1000, Some(2500));
    let decided = |id: &str, shift: u64| Accepted {
        decision: Decision::of(id).expect("a decision"),
        ..cell(shift)
    };
    // The base's row lacks the cell's trade: none, a tighter shift by
    // another decision.
    for landed in [None, Some(decided("Q-902", 2000))] {
        let accepted = judged(
            &accepting,
            &of(1_000_000),
            &of(1_020_000),
            (landed.as_ref(), on),
        );
        assert!(!accepted.fails(), "{landed:?}");
        let line = said(&accepting, &accepted);
        assert!(
            line.ends_with(&format!(
                "accepted by its cell, accepted: +2.5 %{CELL}: the work's cost"
            )),
            "{line}"
        );
    }
    let past = judged(&accepting, &of(1_000_000), &of(1_030_000), (None, on));
    assert_eq!(
        past,
        Verdict::Grew {
            base: 1_000_000,
            candidate: 1_030_000,
            cell: Some(Cell::Exceeded(cell(2500)))
        }
    );
    assert!(
        said(&accepting, &past).contains(&format!(
            "above its +1 % and above its cell, accepted: +2.5 %{CELL}, too"
        )),
        "{past:?}"
    );
    // The base's row holds its trade: the same cell, or one kept with a
    // later day, a looser shift, or another decision alone.
    let later = Accepted {
        until: on.plus(1),
        ..cell(2500)
    };
    for landed in [cell(2500), later, cell(3000), decided("Q-902", 2500)] {
        let spent = judged(
            &accepting,
            &of(1_000_000),
            &of(1_020_000),
            (Some(&landed), on),
        );
        assert!(spent.fails());
        assert!(
            said(&accepting, &spent).contains(&format!(
                "its cell, accepted: +2.5 %{CELL}, is the base's row's already, spent when it \
                 landed: take it out of the row"
            )),
            "{spent:?}"
        );
    }
}

/// Verifies: REQ-CI-6143. Technique: boundary value -- a shift within its
/// cell judged the day after the cell's last. Oracle: the coordinator's
/// ruling of 2026-12-29: a cell past its day accepts nothing, and the red
/// names it, the day, and what to do.
#[test]
fn a_cell_past_its_last_day_accepts_nothing_and_says_what_to_do() {
    let accepting = scenario(1000, Some(2500));
    let after = day().plus(1);
    let lapsed = judged(&accepting, &of(1_000_000), &of(1_020_000), (None, after));
    assert_eq!(
        lapsed,
        Verdict::Grew {
            base: 1_000_000,
            candidate: 1_020_000,
            cell: Some(Cell::Lapsed {
                cell: cell(2500),
                today: after
            })
        }
    );
    assert!(
        said(&accepting, &lapsed).contains(&format!(
            "; its cell, accepted: +2.5 %{CELL}, is past its last day, it is 2027-01-13, and \
             accepts nothing: {}",
            atomos_conformance::budgets::RENEWED
        )),
        "{lapsed:?}"
    );
}

/// Verifies: REQ-CI-6143. Technique: partition (another processor's
/// model, another toolchain, the scenario's own file moved, the same
/// key). Oracle: specification -- a count of another processor's model is
/// never compared, and is refused with what to do; a toolchain or inputs
/// the change moves are said not compared.
#[test]
fn a_count_of_another_processor_s_model_is_refused_and_a_moved_key_is_not_compared() {
    let row = scenario(1000, None);
    let another = counted(
        1_000_000,
        "Intel Xeon 8573C",
        "rustc 1.101.0 (4fe83d837)",
        ("fn work () { }", b"name: a"),
    );
    let refused = judged(&row, &of(1_000_000), &another, (None, day()));
    assert!(refused.fails());
    assert!(matches!(
        refused,
        Verdict::Refused(Differs::Processor { .. })
    ));
    assert!(
        said(&row, &refused).contains(
            "the base was counted on AMD EPYC 9V45 and the candidate on Intel Xeon 8573C: a \
             count is compared on one processor's model alone"
        ) && said(&row, &refused).contains("count both trees on one machine"),
        "{refused:?}"
    );
    let toolchain = counted(
        5,
        "AMD EPYC 9V45",
        "rustc 1.102.0 (0123abcd)",
        ("fn work () { }", b"name: a"),
    );
    let moved = judged(&row, &of(1_000_000), &toolchain, (None, day()));
    assert!(!moved.fails());
    assert!(
        said(&row, &moved).contains(
            "not compared: the change moves the toolchain from rustc 1.101.0 (4fe83d837) to \
             rustc 1.102.0 (0123abcd)"
        ),
        "{moved:?}"
    );
    let rewritten = counted(
        5,
        "AMD EPYC 9V45",
        "rustc 1.101.0 (4fe83d837)",
        ("fn work () { more () ; }", b"name: a"),
    );
    let changed = judged(&row, &of(1_000_000), &rewritten, (None, day()));
    assert!(!changed.fails());
    assert_eq!(
        changed,
        Verdict::Uncompared(Differs::Inputs {
            path: "test function".to_owned()
        })
    );
    assert!(
        said(&row, &changed).contains("the change moves the scenario's own test function"),
        "{changed:?}"
    );
    let data = counted(
        5,
        "AMD EPYC 9V45",
        "rustc 1.101.0 (4fe83d837)",
        ("fn work () { }", b"name: b"),
    );
    assert_eq!(
        of(1).key.differs(&data.key),
        Some(Differs::Inputs {
            path: "examples/a/project.yaml".to_owned()
        })
    );
    let mut more = of(1);
    more.key
        .inputs
        .push(("examples/a/more.yaml".to_owned(), Vec::new()));
    assert_eq!(
        of(1).key.differs(&more.key),
        Some(Differs::Inputs {
            path: "examples/a/more.yaml".to_owned()
        })
    );
    assert_eq!(of(1).key.differs(&of(2).key), None);
}

/// Verifies: REQ-CI-6143. Technique: partition (each reader's line, its
/// absence, a count out of its form). Oracle: specification -- the
/// Callgrind format's `totals:` and `summary:`, valgrind's trace of
/// system calls, dhat's `Total:`, `callgrind_annotate`'s table, the
/// kernel's cpulist.
#[test]
fn valgrind_s_files_are_read_for_their_counts_and_refused_without_them() {
    let file = "version: 1\ncreator: callgrind-3.24.0\nevents: Ir\nsummary: 472169566\n\
                fn=(1) main\n3 17\ntotals: 472169566\n";
    assert_eq!(readings::instructions(file), Ok(472_169_566));
    assert_eq!(
        readings::instructions("events: Ir\nsummary: 1,234\n"),
        Ok(1234)
    );
    assert_eq!(
        readings::instructions("events: Ir\n"),
        Err(readings::Unread::Lineless("totals: or summary:"))
    );
    assert_eq!(
        readings::instructions("totals: many\n"),
        Err(readings::Unread::Countless("many".to_owned()))
    );
    assert!(readings::instructions("totals: 1,,2\n").is_err());
    assert!(readings::instructions("totals: 99999999999999999999999\n").is_err());
    let log = "==7== Command: ./a\nSYSCALL[7,1](  0) sys_read ( 3, 0x1, 8 ) --> [async] ... \n\
               SYSCALL[7,1](  1) sys_write ( 1, 0x2, 3 )[sync] --> Success(0x3)\n\
               SYSCALL[7,1](  0) ... [async] --> Success(0x8)\n\
               --7-- SYSCALL[ not a call\n";
    assert_eq!(readings::calls(log), 2);
    let dhat = "==12== Total:     1,000 bytes in 10 blocks\n==12== At t-gmax: 500 bytes\n";
    assert_eq!(readings::heap(dhat), Ok((10, 1000)));
    assert_eq!(
        readings::heap("==12== Total: some\n"),
        Err(readings::Unread::Countless("some".to_owned()))
    );
    assert_eq!(
        readings::heap("== Total: 1 bytes in 1 blocks\n"),
        Err(readings::Unread::Lineless("==<pid>== Total:"))
    );
    assert_eq!(
        readings::heap("==12== Total: many bytes in 1 blocks\n"),
        Err(readings::Unread::Countless(
            "many bytes in 1 blocks".to_owned()
        ))
    );
    assert_eq!(readings::functions("12 (34\n7 (1%)\n"), BTreeMap::new());
    let annotated = "Ir\n------\n4,374,985,313 (100.0%)  PROGRAM TOTALS\n\n\
                     1,650,138,480 (37.72%)  ???:gst_video_chroma_resample [/usr/lib/libgstvideo.so]\n\
                     320,500,800 ( 7.33%)  ???:0x5878b70 [/srv/work/base/target/a]\n\
                     10 ( 0.00%)  ???:0x5878b70 [/srv/work/candidate/target/a]\n\
                     7 ( 0.00%)  src/lib.rs:<a::B as a::C>::d\n\
                     Profiled target:  ./a (PID 7, part 1)\n";
    assert_eq!(
        readings::functions(annotated),
        BTreeMap::from([
            ("???:0x5878b70".to_owned(), 320_500_810),
            ("???:gst_video_chroma_resample".to_owned(), 1_650_138_480),
            ("src/lib.rs:<a::B as a::C>::d".to_owned(), 7),
        ])
    );
    assert_eq!(
        readings::processors("Name:\ta\nCpus_allowed_list:\t0-3,8,10-11\n"),
        Some(vec![0, 1, 2, 3, 8, 10, 11])
    );
    for refused in [
        "Cpus_allowed_list:\t3-1\n",
        "Cpus_allowed_list:\t\n",
        "Cpus_allowed_list:\ta\n",
        "Cpus_allowed_list:\t0-99999999\n",
        "Name:\ta\n",
    ] {
        assert_eq!(readings::processors(refused), None, "{refused}");
    }
}

/// Verifies: REQ-CI-6143. Technique: partition (one test passed, none,
/// two, a failed run, no summary, the last of two summaries). Oracle:
/// specification -- libtest's summary line; a scenario is counted only
/// where its one test ran and passed.
#[test]
fn a_run_counts_only_where_its_one_test_passed() {
    let summary = |result: &str| {
        format!(
            "running 1 test\ntest counted::work ... ok\n\ntest result: {result}; 0 failed; \
             0 ignored; 0 measured; 9 filtered out; finished in 0.31s\n"
        )
    };
    assert_eq!(readings::passed(&summary("ok. 1 passed")), Some(1));
    assert_eq!(readings::passed(&summary("ok. 0 passed")), Some(0));
    assert_eq!(readings::passed(&summary("ok. 2 passed")), Some(2));
    assert_eq!(readings::passed(&summary("FAILED. 0 passed")), None);
    assert_eq!(readings::passed("running 0 tests\n"), None);
    assert_eq!(
        readings::passed(&format!(
            "{}{}",
            summary("ok. 0 passed"),
            summary("ok. 1 passed")
        )),
        Some(1)
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-CI-6143. Technique: property. Oracle: round trip --
    /// a count written with or without its thousands' commas reads back as
    /// written, and a cpulist of single numbers reads back as listed.
    #[test]
    fn a_count_and_a_processor_list_read_back_as_written(
        count in 0_u64..=u64::MAX,
        listed in proptest::collection::vec(0_usize..4096, 1..16),
    ) {
        let digits = count.to_string();
        let grouped: String = digits
            .chars()
            .rev()
            .enumerate()
            .flat_map(|(place, digit)| {
                (place > 0 && place % 3 == 0).then_some(',').into_iter().chain([digit])
            })
            .collect::<Vec<char>>()
            .into_iter()
            .rev()
            .collect();
        prop_assert_eq!(readings::instructions(&format!("totals: {digits}\n")), Ok(count));
        prop_assert_eq!(readings::instructions(&format!("totals: {grouped}\n")), Ok(count));
        let written: Vec<String> = listed.iter().map(usize::to_string).collect();
        let status = format!("Cpus_allowed_list:\t{}\n", written.join(","));
        prop_assert_eq!(readings::processors(&status), Some(listed));
    }
}

/// Verifies: REQ-CI-6143. Technique: partition (functions grown, shrunk,
/// new, gone and unchanged). Oracle: specification -- the change of each,
/// the largest first by its size, ties by name, the unchanged left out.
#[test]
fn the_functions_that_changed_most_are_named_first_and_the_unchanged_left_out() {
    let base = BTreeMap::from([
        ("a".to_owned(), 100_u64),
        ("b".to_owned(), 50),
        ("gone".to_owned(), 30),
        ("same".to_owned(), 7),
    ]);
    let candidate = BTreeMap::from([
        ("a".to_owned(), 110_u64),
        ("b".to_owned(), 20),
        ("new".to_owned(), 30),
        ("same".to_owned(), 7),
    ]);
    assert_eq!(
        difference(&base, &candidate, 12),
        [
            ("b".to_owned(), -30),
            ("gone".to_owned(), -30),
            ("new".to_owned(), 30),
            ("a".to_owned(), 10)
        ]
    );
    assert_eq!(difference(&base, &candidate, 1).len(), 1);
}

/// Verifies: REQ-CI-6143. Technique: partition (a test target, a library
/// target, two of one crate; the workspace's other crates). Oracle:
/// specification -- the profile defined on the command line for both
/// trees, the workspace less every crate without a scenario, each target
/// once.
#[test]
fn cargo_builds_the_scenarios_in_the_counted_profile_of_the_workspace_less_the_rest() {
    let mut library = scenario(0, None);
    library.tested.target = "lib/atomos_a".to_owned();
    let tested = scenario(0, None);
    let workspace = ["atomos-a".to_owned(), "atomos-b".to_owned()];
    let words = built(&[&tested, &library, &tested], &workspace);
    let said = words.join(" ");
    assert!(
        said.starts_with(&format!("test --locked --profile {PROFILE} --config ")),
        "{said}"
    );
    for setting in [
        "profile.counted.inherits=\"release\"",
        "profile.counted.strip=\"none\"",
        "profile.counted.panic=\"unwind\"",
        "profile.counted.lto=false",
    ] {
        assert!(
            words.iter().any(|word| word == setting),
            "{setting}: {said}"
        );
    }
    assert!(
        said.ends_with(
            "--workspace --exclude atomos-b --lib --test counted --no-run --message-format=json"
        ),
        "{said}"
    );
    assert_eq!(Tool::of(Unit::Bytes), Tool::Dhat);
    assert_eq!(Tool::of(Unit::Allocations).word(), "dhat");
    assert_eq!(Tool::of(Unit::Calls), Tool::Callgrind);
    let measured = Measured {
        instructions: 1,
        calls: 2,
        allocations: 3,
        bytes: 4,
        files: Vec::new(),
    };
    assert_eq!(
        [
            Unit::Instructions,
            Unit::Calls,
            Unit::Allocations,
            Unit::Bytes
        ]
        .map(|unit| measured.of(unit)),
        [1, 2, 3, 4]
    );
}

/// Verifies: REQ-CI-6143. Technique: partition (a pin the toolchain
/// file's reader refuses; rustc's fields; cpuinfo with and without a
/// model). Oracle: specification -- what each file and program writes.
#[test]
fn what_the_pin_rustc_and_the_kernel_say_is_read() {
    // A pin its one reader refuses is said before rustc is asked.
    let unpinned = tempfile::tempdir().expect("a directory");
    std::fs::write(unpinned.path().join("rust-toolchain.toml"), "[toolchain]\n").expect("written");
    let refused = Machine.toolchain(&Tree {
        side: "base",
        root: unpinned.path().to_owned(),
        target: unpinned.path().join("target"),
    });
    assert!(
        matches!(&refused, Err(Error::Unpinned { path, .. }) if path.ends_with("rust-toolchain.toml")),
        "{refused:?}"
    );
    assert_eq!(
        toolchain_said("rustc 1.101.0\nbinary: rustc\ncommit-hash: 4fe83d837\nrelease: 1.101.0\n"),
        "rustc 1.101.0 (4fe83d837)"
    );
    assert_eq!(
        processor_said("processor\t: 0\nmodel name\t: AMD EPYC 9V45 96-Core Processor\n"),
        Some("AMD EPYC 9V45 96-Core Processor".to_owned())
    );
    assert_eq!(processor_said("processor\t: 0\n"), None);
    assert_eq!(
        beside(Path::new("/srv/work/blocks/atomos-a")),
        PathBuf::from("/srv/work/blocks/.atomos-a.counts-base")
    );
    assert_eq!(
        beside(Path::new("/")),
        PathBuf::from("/.atomos.counts-base")
    );
}

/// The real repository's rule, asked of what a change to atomos-jinja's
/// library reaches.
///
/// Verifies: REQ-CI-6143. Technique: scenario. Oracle: specification --
/// the affected stage's rule: the crate changed and those that depend on
/// it, and a path under `crates/` that no crate holds every crate.
#[test]
fn the_closure_is_the_affected_stage_s_rule_over_the_change() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let root = manifest.parent().expect("the repository's root");
    let reached = Machine
        .closure(root, "HEAD", &["crates/atomos-jinja/src/lib.rs".to_owned()])
        .expect("asked");
    let reached = reached.expect("not every crate");
    assert!(
        reached.contains("atomos-jinja") && reached.contains("atomos-template"),
        "{reached:?}"
    );
    assert_eq!(
        Machine
            .closure(root, "HEAD", &["crates/atomos-gone/src/lib.rs".to_owned()])
            .expect("asked"),
        None
    );
}

/// A fixture workspace of one crate, `fixture-work`, whose test
/// `the_work_is_done` is the scenario: its library's `work` runs
/// `ROUNDS` rounds, and `extra` -- where `planted` -- a fiftieth more, a
/// loop of its own; committed on `develop` before the plant, which stays
/// in the working tree.
struct Fixture {
    /// Its directory, removed when dropped, the base laid beside the
    /// repository inside it.
    _directory: tempfile::TempDir,
    /// The repository.
    root: PathBuf,
    /// Its one commit.
    commit: String,
}

/// The fixture's library: `work`, and the loop planted where `planted`.
fn library(planted: bool) -> String {
    let extra = if planted {
        "    for round in 0..std::hint::black_box(rounds / 50) {\n        \
         sum = extra(sum, round);\n    }\n"
    } else {
        ""
    };
    format!(
        "//! The work counted.\n\n/// The rounds of the work.\npub const ROUNDS: u64 = 4_000_000;\n\n\
         /// The work: `rounds` rounds of a sum.\n#[inline(never)]\npub fn work(rounds: u64) -> u64 {{\n    \
         let mut sum = 0_u64;\n    for round in 0..std::hint::black_box(rounds) {{\n        \
         sum = sum.wrapping_mul(31).wrapping_add(std::hint::black_box(round));\n    }}\n{extra}    sum\n}}\n\n\
         /// A round of the planted loop.\n#[inline(never)]\nfn extra(sum: u64, round: u64) -> u64 {{\n    \
         sum.wrapping_mul(37).wrapping_add(std::hint::black_box(round))\n}}\n"
    )
}

impl Fixture {
    /// The fixture, committed, its library planted in the working tree
    /// where `planted`.
    fn made(planted: bool) -> Self {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path().join("repository");
        let files = [
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"crates/fixture-work\"]\nresolver = \"3\"\n".to_owned(),
            ),
            (
                "Cargo.lock",
                "# This file is automatically @generated by Cargo.\n# It is not intended for manual \
                 editing.\nversion = 4\n\n[[package]]\nname = \"fixture-work\"\nversion = \"0.1.0\"\n"
                    .to_owned(),
            ),
            (
                "rust-toolchain.toml",
                include_str!("../../../../rust-toolchain.toml").to_owned(),
            ),
            (
                "crates/fixture-work/Cargo.toml",
                "[package]\nname = \"fixture-work\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
                 publish = false\n"
                    .to_owned(),
            ),
            ("crates/fixture-work/src/lib.rs", library(false)),
            (
                "crates/fixture-work/tests/counted.rs",
                "//! The scenario.\n\n#[test]\nfn the_work_is_done() {\n    \
                 assert_ne!(fixture_work::work(fixture_work::ROUNDS), 1);\n}\n"
                    .to_owned(),
            ),
            (
                "ci/budgets.tsv",
                table(&counted_row(
                    "fixture-work",
                    "fixture-work/test/counted/the_work_is_done",
                    "instructions",
                    "+1 %",
                    "",
                )),
            ),
        ];
        for (path, text) in &files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, text).expect("written");
        }
        let git = |arguments: &[&str]| {
            let said = crate::process::Program::new("git")
                .args([
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .args(arguments)
                .current_dir(&root)
                .output(Timeout::Start.duration())
                .expect("git");
            assert!(
                said.exit.success(),
                "{arguments:?}: {}",
                String::from_utf8_lossy(&said.errors)
            );
            String::from_utf8_lossy(&said.output).trim().to_owned()
        };
        git(&["init", "--quiet", "--initial-branch=develop"]);
        git(&["add", "-A"]);
        git(&["commit", "--quiet", "-m", "the work"]);
        let commit = git(&["rev-parse", "HEAD"]);
        if planted {
            std::fs::write(root.join("crates/fixture-work/src/lib.rs"), library(true))
                .expect("planted");
        }
        Self {
            _directory: directory,
            root,
            commit,
        }
    }

    /// The stage run over the fixture in the release tier, against its
    /// commit: how it came out and what it said.
    fn counted(&self) -> (Outcome, String) {
        let status = std::fs::read_to_string("/proc/self/status").expect("the status");
        let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").expect("cpuinfo");
        let setting = Setting {
            tier: Tier::Release,
            into: self.root.join("target/counts"),
            base: Some(self.commit.clone()),
            processors: readings::processors(&status).expect("processors"),
            model: processor_said(&cpuinfo).expect("a model"),
            target: self.root.join("target"),
            allowed: STEP,
        };
        let mut lines = Vec::new();
        let outcome = ran(
            &self.root,
            &setting,
            &mut |line: &str| lines.push(line.to_owned()),
            &mut Machine,
        );
        (outcome, lines.join("\n"))
    }
}

/// The test harness's report, left out of every count by the name
/// [`HARNESS`] gives it: the fixture's scenario counted only within it,
/// as callgrind's toggle alone counts, costs instructions -- none where
/// libtest names its formatters otherwise, the toggle matching nothing.
///
/// Verifies: REQ-CI-6143. Technique: scenario. Oracle: specification --
/// libtest writes its result line through its formatters, so a toggle
/// that names them counts that line's instructions, thousands of them.
#[test]
fn the_test_harness_s_report_is_left_out_by_the_name_libtest_gives_it() {
    let fixture = Fixture::made(false);
    let table = std::fs::read_to_string(fixture.root.join(LIST)).expect("the table");
    let scenarios = read(&table).expect("the scenario");
    let tree = Tree {
        side: "candidate",
        root: fixture.root.clone(),
        target: fixture.root.join("target"),
    };
    let programs = Machine
        .build(
            &tree,
            &scenarios.iter().collect::<Vec<_>>(),
            Instant::now() + STEP,
        )
        .expect("built");
    let program = programs.first().expect("the scenario's program");
    let into = fixture.root.join("target/harness");
    std::fs::create_dir_all(&into).expect("made");
    let mut out = std::ffi::OsString::from("--callgrind-out-file=");
    out.push(into.join("callgrind.out.%p"));
    let said = crate::process::Program::new("valgrind")
        .args(["--tool=callgrind", "--quiet"])
        .arg(out)
        .arg(format!("--toggle-collect={HARNESS}"))
        .arg(&program.program)
        .args(["--exact", "the_work_is_done", "--test-threads=1"])
        .current_dir(&program.directory)
        .output(STEP)
        .expect("valgrind");
    assert!(
        said.exit.success(),
        "{}",
        String::from_utf8_lossy(&said.errors)
    );
    let harness = super::measured_in(&into, Tool::Callgrind).expect("counted");
    assert!(
        harness.instructions > 1_000,
        "the harness's report counted {} instructions by {HARNESS}: libtest names its formatters \
         otherwise, and the count takes them in again",
        harness.instructions
    );
}

/// The breaker: a loop of a fiftieth more of the work planted in the
/// scenario's library.
///
/// Verifies: REQ-CI-6143. Technique: fault-injection. Oracle: specification
/// -- the scenario counted on the base and on the candidate in one run,
/// above its +1 % a failure whose line begins with its row's place, the
/// planted function named among those that changed most.
#[test]
fn a_planted_slowdown_of_two_per_cent_fails_with_its_function_named() {
    let fixture = Fixture::made(true);
    let (outcome, said) = fixture.counted();
    assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}\n{said}");
    assert!(
        said.contains("  FAIL  ci/budgets.tsv:4: fixture-work: fixture-work test/counted the_work_is_done, instructions:"),
        "{said}"
    );
    assert!(said.contains("above its +1 %"), "{said}");
    let named: Vec<&str> = said
        .lines()
        .skip_while(|line| !line.contains("the functions whose instructions changed most"))
        .skip(1)
        .take_while(|line| line.starts_with("        "))
        .collect();
    assert!(
        named
            .iter()
            .any(|line| line.trim_start().starts_with('+') && line.contains("fixture_work::extra")),
        "{said}"
    );
    // A function is named by its file and name alone, so that one the two
    // trees' builds hold alike is one function, not two of their paths.
    assert!(
        !named.is_empty() && named.iter().all(|line| !line.contains(" [/")),
        "{said}"
    );
    assert!(said.contains("the base laid out in "), "{said}");
}

/// The passer: the same code on both sides.
///
/// Verifies: REQ-CI-6143. Technique: scenario. Oracle: specification --
/// the same code counts the same on the base and on the candidate but
/// for what its trees' paths cost -- tens of instructions in tens of
/// millions, a thousandth of a per cent at the most -- and passes.
#[test]
fn the_same_code_counts_the_same_but_for_its_paths_and_passes() {
    let fixture = Fixture::made(false);
    let (outcome, said) = fixture.counted();
    assert_eq!(outcome, Outcome::Passed, "{said}");
    let line = said
        .lines()
        .find(|line| line.starts_with("  ok    ci/budgets.tsv:4: fixture-work"))
        .unwrap_or_else(|| panic!("no verdict: {said}"));
    // A thousandth of a per cent at the most: the paths, and where the
    // scenario's program is built instrumented, its profile's path too.
    assert!(
        ["-0.001 %", "-0.000 %", "0.000 %", "+0.000 %", "+0.001 %"]
            .iter()
            .any(|shift| line.contains(&format!(", {shift}, within its +1 %"))),
        "{line}"
    );
    // Each unit valgrind counts, from one run of callgrind tracing the
    // system calls and one of dhat, the instructions' files counted anew.
    // The harness's own calls and blocks move with the trees' paths: the
    // three held more loosely than the instructions.
    let rows: String = [
        ("fixture-instructions", "instructions", "+1 %"),
        ("fixture-calls", "calls", "+5 %"),
        ("fixture-allocations", "allocations", "+5 %"),
        ("fixture-bytes", "bytes", "+5 %"),
    ]
    .iter()
    .map(|(id, unit, bound)| {
        counted_row(
            id,
            "fixture-work/test/counted/the_work_is_done",
            unit,
            bound,
            "",
        )
    })
    .collect();
    std::fs::write(fixture.root.join("ci/budgets.tsv"), table(&rows)).expect("written");
    let (outcome, said) = fixture.counted();
    assert_eq!(outcome, Outcome::Passed, "{said}");
    for (line, unit) in [
        (4, "instructions"),
        (5, "calls"),
        (6, "allocations"),
        (7, "bytes"),
    ] {
        assert!(
            said.lines().any(
                |said| said.starts_with(&format!("  ok    ci/budgets.tsv:{line}: "))
                    && said.contains(&format!("the_work_is_done, {unit}: "))
                    && !said.contains(": 0 on the base")
            ),
            "{unit}: {said}"
        );
    }
}

/// A scenario the change brings, as a test of a target the base holds and
/// as a target of its own, and one the table names that no program holds.
///
/// Verifies: REQ-CI-6143. Technique: partition (a test the base's program
/// lacks, a test program the base lacks, a test no program holds).
/// Oracle: specification -- what the base lacks is counted on the
/// candidate alone and said not compared; a scenario whose test does not
/// run fails, never passes on two empty counts.
#[test]
fn a_scenario_the_change_brings_is_not_compared_and_one_never_run_fails() {
    let fixture = Fixture::made(false);
    let crate_path = fixture.root.join("crates/fixture-work");
    let mut counted = std::fs::read_to_string(crate_path.join("tests/counted.rs")).expect("read");
    counted.push_str(
        "\n#[test]\nfn the_new_work_is_done() {\n    \
         assert_ne!(fixture_work::work(fixture_work::ROUNDS / 2), 1);\n}\n",
    );
    std::fs::write(crate_path.join("tests/counted.rs"), counted).expect("written");
    std::fs::write(
        crate_path.join("tests/brought.rs"),
        "//! A scenario the change brings.\n\n#[test]\nfn the_brought_work_is_done() {\n    \
         assert_ne!(fixture_work::work(fixture_work::ROUNDS / 4), 1);\n}\n",
    )
    .expect("written");
    let rows: String = [
        "counted/the_work_is_done",
        "counted/the_new_work_is_done",
        "brought/the_brought_work_is_done",
        "counted/the_missing_work_is_done",
    ]
    .iter()
    .zip([
        "fixture-work",
        "fixture-new",
        "fixture-brought",
        "fixture-missing",
    ])
    .map(|(test, id)| {
        counted_row(
            id,
            &format!("fixture-work/test/{test}"),
            "instructions",
            "+1 %",
            "",
        )
    })
    .collect();
    std::fs::write(fixture.root.join("ci/budgets.tsv"), table(&rows)).expect("written");
    let (outcome, said) = fixture.counted();
    assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}\n{said}");
    for (line, verdict) in [
        // A test added beside the scenario's leaves its key alone: it is
        // still compared (the review's finding 1, R61-8's kind).
        (4, "on the candidate, "),
        (
            5,
            "not compared: the base holds no test the_new_work_is_done",
        ),
        (
            6,
            "not compared: the base holds no test the_brought_work_is_done",
        ),
    ] {
        assert!(
            said.lines().any(
                |said| said.starts_with(&format!("  ok    ci/budgets.tsv:{line}: "))
                    && said.contains(verdict)
            ),
            "{line}: {said}"
        );
    }
    assert!(
        said.lines().any(|line| line.starts_with("  FAIL  ci/budgets.tsv: fixture-work test/counted the_missing_work_is_done could not be counted on the candidate: it ran no test named the_missing_work_is_done")),
        "{said}"
    );
}

/// Verifies: REQ-CI-6143. Technique: partition (the base pins another
/// toolchain). Oracle: specification -- a change that moves the
/// toolchain's pin is not compared, nothing built, and passes.
#[test]
fn a_change_that_moves_the_toolchain_is_not_compared() {
    let fixture = Fixture::made(false);
    let setting = Setting {
        tier: Tier::Release,
        into: fixture.root.join("target/counts"),
        base: Some(fixture.commit.clone()),
        processors: vec![0],
        model: "AMD EPYC 9V45".to_owned(),
        target: fixture.root.join("target"),
        allowed: STEP,
    };
    let mut lines = Vec::new();
    let outcome = ran(
        &fixture.root,
        &setting,
        &mut |line: &str| lines.push(line.to_owned()),
        &mut Given {
            closure: None,
            built: Err("nothing is built where the toolchain moved".to_owned()),
            base: Tree {
                side: "base",
                root: fixture.root.clone(),
                target: fixture.root.join("target"),
            },
            moved: true,
            stays: true,
        },
    );
    let said = lines.join("\n");
    assert_eq!(outcome, Outcome::Passed, "{said}");
    assert!(
        said.contains(
            "  ok    ci/budgets.tsv:4: fixture-work: fixture-work test/counted the_work_is_done, \
             instructions: not compared: the change moves the toolchain from rustc 1.100.0 \
             (4fe83d837), pinned 1.100.0 to rustc 1.101.0 (4fe83d837), pinned 1.101.0"
        ),
        "{said}"
    );
    assert!(
        said.contains("  NOTE  the base's checkout beside the tree stays: ")
            && said.contains(".counts-base could not be read or written"),
        "{said}"
    );
}

/// Verifies: REQ-CI-6143. Technique: partition (each layout of a test
/// target, the library, one missing). Oracle: specification -- the tree
/// holds a scenario where cargo would find its target.
#[test]
fn a_tree_holds_a_scenario_where_its_target_s_file_is() {
    let fixture = Fixture::made(false);
    let tested = |target: &str| Tested {
        krate: "fixture-work".to_owned(),
        target: target.to_owned(),
        test: "the_work_is_done".to_owned(),
    };
    let tests = fixture.root.join("crates/fixture-work/tests");
    std::fs::create_dir_all(tests.join("apart")).expect("made");
    std::fs::write(
        tests.join("apart/main.rs"),
        "mod inner {\n    // what it does\n    #[test]\n    fn the_work_is_done() { assert!(true, \"data/a\"); }\n}\n",
    )
    .expect("written");
    std::fs::create_dir_all(fixture.root.join("data/b")).expect("made");
    std::fs::write(fixture.root.join("data/a"), "a").expect("written");
    std::fs::write(fixture.root.join("data/b/c"), "c").expect("written");
    for (target, held) in [
        ("test/counted", true),
        ("test/apart", true),
        ("lib/fixture_work", true),
        ("test/absent", false),
    ] {
        assert_eq!(holds(&fixture.root, &tested(target)), held, "{target}");
    }
    assert!(!holds(
        &fixture.root,
        &Tested {
            krate: "fixture-other".to_owned(),
            ..tested("lib/fixture_other")
        }
    ));
    // The key reads the test function from the file cargo builds the
    // target from, either layout, through its modules, its comments and
    // attributes left out; and the row's inputs, a directory's every file.
    let laid_out = Tree {
        side: "candidate",
        root: fixture.root.clone(),
        target: fixture.root.join("target"),
    };
    for (target, test, said) in [
        ("test/counted", "the_work_is_done", "ROUNDS"),
        ("test/apart", "inner::the_work_is_done", "\"data/a\""),
    ] {
        let apart = Scenario {
            tested: Tested {
                test: test.to_owned(),
                ..tested(target)
            },
            inputs: vec!["data".to_owned(), "absent".to_owned()],
            ..scenario(1000, None)
        };
        let key = super::key_of(&laid_out, &apart, "a model", "a toolchain");
        let text = key.test.unwrap_or_else(|| panic!("no test {test}"));
        assert!(
            text.starts_with("fn the_work_is_done")
                && text.contains(said)
                && !text.contains("what it does")
                && !text.contains('#'),
            "{text}"
        );
        assert_eq!(
            key.inputs,
            [
                ("data/a".to_owned(), b"a".to_vec()),
                ("data/b/c".to_owned(), b"c".to_vec()),
                ("absent".to_owned(), Vec::new()),
            ]
        );
    }
    // The base's checkout is laid anew each run and cleared as it ends;
    // its builds go where the stage says.
    for _ in 0..2 {
        let laid = Machine
            .lay(
                &fixture.root,
                &fixture.commit,
                &fixture.root.join("target/base"),
            )
            .expect("laid");
        assert!(holds(&laid.root, &tested("test/counted")), "{laid:?}");
        assert_eq!(laid.root, beside(&fixture.root).join("checkout"));
        assert_eq!(laid.target, fixture.root.join("target/base"));
    }
    Machine.clear(&fixture.root).expect("cleared");
    assert!(!beside(&fixture.root).exists());
    Machine.clear(&fixture.root).expect("nothing to clear");
    let refused = Machine.lay(
        Path::new("/proc/self/atomos"),
        &fixture.commit,
        Path::new("/proc/self/atomos-target"),
    );
    assert!(matches!(refused, Err(Error::File(..))), "{refused:?}");
}

/// Verifies: REQ-CI-6143. Technique: partition (each tool's files, a file
/// that says no count, no file of the tool, no directory). Oracle:
/// specification -- every process's file summed; a run whose files say
/// nothing is refused, never counted as nought.
#[test]
fn a_run_s_files_are_summed_and_a_run_without_them_refused() {
    let directory = tempfile::tempdir().expect("a directory");
    let into = directory.path();
    let write = |name: &str, text: &str| std::fs::write(into.join(name), text).expect("written");
    write("callgrind.out.1", "events: Ir\ntotals: 1,000\n");
    write("callgrind.out.2", "events: Ir\nsummary: 24\n");
    write(
        "valgrind.1",
        "SYSCALL[1,1](  0) sys_read ( 3 ) --> Success(0x1)\n==1== Total: 10 bytes in 2 blocks\n",
    );
    write("valgrind.2", "==2== Total: 5 bytes in 1 blocks\n");
    let measured = super::measured_in(into, Tool::Callgrind).expect("counted");
    assert_eq!(
        (measured.instructions, measured.calls, measured.files.len()),
        (1024, 1, 2)
    );
    let heaped = super::measured_in(into, Tool::Dhat).expect("counted");
    assert_eq!((heaped.allocations, heaped.bytes), (3, 15));
    // A file that says no count refuses the run; dhat's run writes no
    // callgrind file, so its log is read alone.
    write("valgrind.3", "==3== nothing\n");
    write("callgrind.out.3", "events: Ir\n");
    let refused = super::measured_in(into, Tool::Callgrind);
    assert!(
        matches!(&refused, Err(Error::Uncounted { path, .. }) if path.ends_with("callgrind.out.3")),
        "{refused:?}"
    );
    for name in ["callgrind.out.1", "callgrind.out.2", "callgrind.out.3"] {
        std::fs::remove_file(into.join(name)).expect("removed");
    }
    let refused = super::measured_in(into, Tool::Dhat);
    assert!(
        matches!(&refused, Err(Error::Uncounted { path, .. }) if path.ends_with("valgrind.3")),
        "{refused:?}"
    );
    let empty = tempfile::tempdir().expect("a directory");
    for tool in [Tool::Callgrind, Tool::Dhat] {
        let refused = super::measured_in(empty.path(), tool);
        assert!(matches!(refused, Err(Error::Fileless(_))), "{refused:?}");
    }
    let absent = super::measured_in(&empty.path().join("absent"), Tool::Callgrind);
    assert!(matches!(absent, Err(Error::File(..))), "{absent:?}");
}

/// Verifies: REQ-CI-6143. Technique: fault-injection (callgrind's files
/// gone before they are annotated). Oracle: specification -- a failure is
/// said with why its functions could not be named, never left silent.
#[test]
fn functions_that_cannot_be_annotated_are_said_so() {
    let gone = [PathBuf::from("/proc/self/atomos-gone/callgrind.out.1")];
    let refused = super::annotated(&gone, Timeout::Start.duration());
    assert!(
        matches!(&refused, Err(Error::Failed { program, .. }) if program == "callgrind_annotate"),
        "{refused:?}"
    );
    let mut lines = Vec::new();
    super::said_difference(&gone, &gone, &mut |line: &str| lines.push(line.to_owned()));
    assert!(
        lines.iter().any(
            |line| line.contains("the functions could not be named: callgrind_annotate failed")
        ),
        "{lines:?}"
    );
}

/// Verifies: REQ-CI-6143. Technique: partition (a machine that names no
/// model or no processor, a change with nothing before it, a base that
/// holds none of the scenarios, the job run where there is no table).
/// Oracle: specification -- what cannot be counted is said: a machine
/// unplaced fails, nothing before the change passes with that said, a
/// base without the scenarios builds nothing of them, and the job fails
/// without its table.
#[test]
fn the_stage_says_what_it_cannot_count_against() {
    let fixture = Fixture::made(false);
    let elsewhere = tempfile::tempdir().expect("a directory");
    let setting = Setting {
        tier: Tier::Release,
        into: fixture.root.join("target/counts"),
        base: Some(fixture.commit.clone()),
        processors: vec![0],
        model: "AMD EPYC 9V45".to_owned(),
        target: fixture.root.join("target"),
        allowed: STEP,
    };
    let run = |root: &Path, setting: &Setting| {
        let mut lines = Vec::new();
        let outcome = ran(
            root,
            setting,
            &mut |line: &str| lines.push(line.to_owned()),
            &mut Given {
                closure: None,
                built: Ok(Vec::new()),
                base: Tree {
                    side: "base",
                    root: elsewhere.path().to_owned(),
                    target: elsewhere.path().join("target"),
                },
                moved: false,
                stays: false,
            },
        );
        (outcome, lines.join("\n"))
    };
    for (unplaced, why) in [
        (
            Setting {
                model: String::new(),
                ..setting.clone()
            },
            "/proc/cpuinfo names no processor's model",
        ),
        (
            Setting {
                processors: Vec::new(),
                ..setting.clone()
            },
            "/proc/self/status names no processor this process may run on",
        ),
    ] {
        let (outcome, said) = run(&fixture.root, &unplaced);
        assert_eq!(outcome, Outcome::Failed(format!("counts: {why}")), "{said}");
    }
    let (outcome, said) = run(&fixture.root, &setting);
    assert!(matches!(outcome, Outcome::Failed(_)), "{said}");
    assert!(said.contains("the base's scenarios built in"), "{said}");
    assert!(
        said.contains("is no test program the candidate's cargo built"),
        "{said}"
    );
    let unborn = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(unborn.path().join("ci")).expect("made");
    std::fs::copy(
        fixture.root.join("ci/budgets.tsv"),
        unborn.path().join("ci/budgets.tsv"),
    )
    .expect("copied");
    let said = crate::process::Program::new("git")
        .args(["init", "--quiet"])
        .current_dir(unborn.path())
        .output(Timeout::Start.duration())
        .expect("git");
    assert!(said.exit.success());
    let (outcome, said) = run(
        unborn.path(),
        &Setting {
            base: None,
            ..setting.clone()
        },
    );
    assert_eq!(outcome, Outcome::Passed, "{said}");
    assert!(said.contains("the change has nothing before it"), "{said}");
    let log = elsewhere.path().join("counts.log");
    let outcome = super::run(
        elsewhere.path(),
        std::fs::File::create(&log).expect("a log"),
        &crate::task::Within {
            tier: Tier::Release,
            strict: false,
            run: elsewhere.path().join("run"),
            history: elsewhere.path().join("history"),
            driver: elsewhere.path().join("driver"),
            base: None,
            handed: crate::base::Handed::default(),
            cores: None,
            record: None,
            built_only: false,
        },
    );
    let said = std::fs::read_to_string(&log).expect("the log");
    assert!(matches!(outcome, Outcome::Failed(_)), "{said}");
    assert!(
        said.contains("  FAIL  counts: ci/budgets.tsv could not be read"),
        "{said}"
    );
}

/// Stand-in hands: a closure, a base and programs given, counting nothing
/// asked of them past the closure where `built` is none.
struct Given {
    /// What the rule answers.
    closure: Option<BTreeSet<String>>,
    /// The programs each build answers, or the failure.
    built: Result<Vec<Program>, String>,
    /// The base's tree.
    base: Tree,
    /// Whether the base pins another toolchain.
    moved: bool,
    /// Whether the base's checkout cannot be removed.
    stays: bool,
}

impl Hands for Given {
    fn closure(
        &mut self,
        _: &Path,
        _: &str,
        _: &[String],
    ) -> Result<Option<BTreeSet<String>>, Error> {
        Ok(self.closure.clone())
    }

    fn lay(&mut self, _: &Path, _: &str, _: &Path) -> Result<Tree, Error> {
        Ok(self.base.clone())
    }

    fn clear(&mut self, root: &Path) -> Result<(), Error> {
        if self.stays {
            return Err(Error::File(
                beside(root),
                std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            ));
        }
        Ok(())
    }

    fn build(&mut self, _: &Tree, _: &[&Scenario], _: Instant) -> Result<Vec<Program>, Error> {
        self.built.clone().map_err(|why| Error::Failed {
            program: "cargo test --no-run".to_owned(),
            status: 101,
            said: why,
        })
    }

    fn toolchain(&mut self, tree: &Tree) -> Result<String, Error> {
        let pinned = if self.moved && tree.side == "base" {
            "1.100.0"
        } else {
            "1.101.0"
        };
        Ok(format!("rustc {pinned} (4fe83d837), pinned {pinned}"))
    }
}

/// The stage's whole time holds its builds: past it once both trees are
/// built, nothing is counted and the stage fails, saying its time.
///
/// Verifies: REQ-CI-6143. Technique: boundary (no time at all). Oracle:
/// specification -- the whole stage, both builds included, within its
/// time, never a build's time outside it.
#[test]
fn the_stage_s_time_holds_both_builds_and_past_it_nothing_is_counted() {
    let fixture = Fixture::made(false);
    let setting = Setting {
        tier: Tier::Release,
        into: fixture.root.join("target/counts"),
        base: Some(fixture.commit.clone()),
        processors: vec![0],
        model: "AMD EPYC 9V45".to_owned(),
        target: fixture.root.join("target"),
        allowed: std::time::Duration::ZERO,
    };
    let mut lines = Vec::new();
    let outcome = ran(
        &fixture.root,
        &setting,
        &mut |line: &str| lines.push(line.to_owned()),
        &mut Given {
            closure: None,
            built: Ok(Vec::new()),
            base: Tree {
                side: "base",
                root: fixture.root.clone(),
                target: fixture.root.join("target"),
            },
            moved: false,
            stays: false,
        },
    );
    let said = lines.join("\n");
    assert!(matches!(outcome, Outcome::Failed(_)), "{said}");
    assert!(
        said.contains("the base's scenarios built in")
            && said.contains(
                "  FAIL  counts: the stage spent its 0 s before it counted a scenario, the base \
                 laid out and both trees built"
            )
            && said.ends_with("of its 0 s at the most, both builds included"),
        "{said}"
    );
    assert!(!said.contains("instructions:"), "{said}");
}

/// Verifies: REQ-CI-6143. Technique: partition (a closure without the
/// scenario's crate, one with it whose build fails, one whose program
/// cargo did not build; a table without a counted scenario). Oracle:
/// specification -- the feature tier counts the change's closure alone, a
/// scenario not built fails the stage, and nothing to count passes.
#[test]
fn the_feature_tier_counts_the_closure_and_a_scenario_not_built_fails() {
    let fixture = Fixture::made(false);
    let setting = Setting {
        tier: Tier::Feature,
        into: fixture.root.join("target/counts"),
        base: Some(fixture.commit.clone()),
        processors: vec![0],
        model: "AMD EPYC 9V45".to_owned(),
        target: fixture.root.join("target"),
        allowed: STEP,
    };
    let base = Tree {
        side: "base",
        root: fixture.root.clone(),
        target: fixture.root.join("target"),
    };
    let run = |closure: Option<BTreeSet<String>>, built: Result<Vec<Program>, String>| {
        let mut lines = Vec::new();
        let outcome = ran(
            &fixture.root,
            &setting,
            &mut |line: &str| lines.push(line.to_owned()),
            &mut Given {
                closure,
                built,
                base: base.clone(),
                moved: false,
                stays: false,
            },
        );
        (outcome, lines.join("\n"))
    };
    let (outcome, said) = run(Some(BTreeSet::from(["other".to_owned()])), Ok(Vec::new()));
    assert_eq!(outcome, Outcome::Passed, "{said}");
    assert!(
        said.contains("reaches, by the affected stage's rule: other"),
        "{said}"
    );
    assert!(
        said.contains("no counted scenario is in the change's closure"),
        "{said}"
    );
    let (outcome, said) = run(Some(BTreeSet::new()), Ok(Vec::new()));
    assert_eq!(outcome, Outcome::Passed, "{said}");
    assert!(
        said.contains("reaches, by the affected stage's rule: no crate"),
        "{said}"
    );
    let (outcome, said) = run(None, Err("error[E0425]: cannot find value".to_owned()));
    assert!(matches!(outcome, Outcome::Failed(_)), "{said}");
    assert!(
        said.contains("reaches every crate, by the affected stage's rule"),
        "{said}"
    );
    assert!(
        said.contains("  FAIL  counts: cargo test --no-run failed (exit 101): error[E0425]"),
        "{said}"
    );
    let (outcome, said) = run(None, Ok(Vec::new()));
    assert!(matches!(outcome, Outcome::Failed(_)), "{said}");
    assert!(
        said.contains(
            "  FAIL  ci/budgets.tsv: fixture-work test/counted is no test program the base's \
             cargo built, and the table counts the_work_is_done of it"
        ),
        "{said}"
    );
    std::fs::write(fixture.root.join("ci/budgets.tsv"), table("")).expect("emptied");
    let (outcome, said) = run(None, Ok(Vec::new()));
    assert_eq!(outcome, Outcome::Passed, "{said}");
    assert!(
        said.contains("names no counted scenario: nothing to count"),
        "{said}"
    );
    std::fs::remove_file(fixture.root.join("ci/budgets.tsv")).expect("removed");
    let (outcome, said) = run(None, Ok(Vec::new()));
    assert!(matches!(outcome, Outcome::Failed(_)), "{said}");
    assert!(
        said.contains("  FAIL  counts: ci/budgets.tsv could not be read"),
        "{said}"
    );
}

/// The cells the base's table holds: those of its counted rows, by their
/// ids, a row the candidate's reader refuses and a table not there said.
///
/// Verifies: REQ-CI-6143. Technique: example. Oracle: specification --
/// a cell the base's row holds is spent; one the reader cannot see is
/// said, never silently taken for none -- by the bench's rule too
/// (`atomos_conformance::budgets::Before`).
#[test]
fn the_base_s_cells_are_its_counted_rows_and_what_its_table_refuses_is_said() {
    let base = tempfile::tempdir().expect("a directory");
    let mut said = Vec::new();
    assert!(cells_of(base.path(), &mut |line| said.push(line.to_owned())).is_empty());
    std::fs::create_dir(base.path().join("ci")).expect("made");
    let rows = [
        counted_row(
            "a-work",
            "atomos-a/test/counted/work",
            "instructions",
            "+1 %",
            &format!("accepted: +2.5 %{CELL}\t"),
        ),
        counted_row(
            "b-work",
            "atomos-a/test/counted/other",
            "instructions",
            "+1 %",
            "",
        ),
        counted_row(
            "c-work",
            "atomos-a/test/counted/third",
            "minutes",
            "+1 %",
            &format!("accepted: +2 %{CELL}\t"),
        ),
    ]
    .concat();
    std::fs::write(base.path().join("ci/budgets.tsv"), table(&rows)).expect("written");
    let cells = cells_of(base.path(), &mut |line| said.push(line.to_owned()));
    assert_eq!(cells, BTreeMap::from([("a-work".to_owned(), cell(2500))]));
    let [none, refused] = <&[_; 2]>::try_from(said.as_slice()).expect("two sentences");
    assert_eq!(
        none,
        "the change's base holds no ci/budgets.tsv: no cell is spent by it"
    );
    assert!(
        refused.starts_with(
            "the candidate's reader refuses 1 of the rows of the change's base's \
             ci/budgets.tsv, the first at line "
        ) && refused.contains(": c-work: ")
            && refused.ends_with(": they hold no cell, and no cell of theirs is spent"),
        "{refused}"
    );
}
