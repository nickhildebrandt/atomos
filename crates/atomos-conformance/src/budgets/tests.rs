// SPDX-License-Identifier: Apache-2.0

//! The table of budgets' reader, its two rules and its cells, each against
//! rule 45's points and decision 0279 section 4.

use proptest::prelude::*;

use super::{
    ABSOLUTE, Amount, Bound, CALLGRIND, COLUMNS, COUNTED_UNITS, Decision, Gate, Holdings,
    Instrument, LIST, Place, ROWS_ID, SCENARIOS, Tested, Unit, Wrong, read,
};
use crate::{Change, Day, Finding, Tree};

/// What a cell writes after its bound: a settled question decided the
/// trade, for a roadmap row's work, until a day.
const CELL: &str = " by Q-900 for M0.1 until 2027-01-12";

/// The table's head and `rows`.
fn table(rows: &str) -> String {
    format!(
        "# The budgets.\n# kind: data\n# columns:\t{}\n{rows}",
        COLUMNS.join("\t")
    )
}

/// A row of a count gate, with `bound`, and `why`.
fn counted(bound: &str, why: &str) -> String {
    format!(
        "warm-steps\tsteps a warm build runs\tsteps\tproject:office\tcount-gate\t{bound}\t\
         exact\tcrates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t\
         crates/a/src/lib.rs::fails\t{why}\n"
    )
}

/// Example and partition over each column, one wrong at a time.
/// Oracle: the table's form (decision 0279 section 4, rule 45's
/// classes): each refusal names its line and its fault.
/// Verifies: C-BUDGETS-1
#[test]
fn a_row_is_read_as_its_columns_say_and_one_out_of_form_is_refused_by_its_fault() {
    let good = counted("= 0", "the warm build runs nothing");
    let read_good = read(&table(&good));
    let [budget] = <&[_; 1]>::try_from(read_good.as_slice()).expect("one row");
    let budget = budget.as_ref().expect("read");
    assert_eq!(
        (budget.line, budget.id.as_str(), budget.unit, budget.gate),
        (4, "warm-steps", Unit::Steps, Gate::Count)
    );
    assert_eq!(budget.bound, Bound::Exactly(Amount(0)));
    assert_eq!(
        budget.instrument,
        Instrument::Code(Place {
            path: "crates/a/src/lib.rs".to_owned(),
            function: "measured".to_owned()
        })
    );
    assert_eq!(budget.why, "the warm build runs nothing");
    let fields: Vec<&str> = good.trim_end().split('\t').collect();
    let with = |at: usize, value: &str| {
        let mut changed = fields.clone();
        changed[at] = value;
        format!("{}\n", changed.join("\t"))
    };
    for (row, fault) in [
        (with(0, "Warm"), "has the id `Warm`"),
        (with(0, "warm--steps"), "has the id `warm--steps`"),
        (with(2, "minutes"), "`minutes` is no unit"),
        (with(4, "gate"), "`gate` is no class of rule 45"),
        (
            with(2, "wall-seconds"),
            "counts the wall clock in a count-gate",
        ),
        (
            with(2, "processor-seconds"),
            "a count-gate counts no processor-seconds",
        ),
        (with(5, "about 3"), "`about 3` is no bound"),
        (with(3, "office"), "the scope `office` is no <kind>:<name>"),
        (with(3, "planet:earth"), "the scope `planet:earth`"),
        (with(7, "a test"), "`a test` is no instrument"),
        (with(8, "204"), "`204` is no measurement record's number"),
        (with(9, "std-build-01"), "`std-build-01` is no id"),
        (with(10, "-"), "a count-gate has its breaker"),
        (with(10, "fails"), "`fails` is no breaker"),
    ] {
        let said = read(&table(&row));
        assert!(
            matches!(said.as_slice(), [Err(Wrong { line: 4, why })] if why.contains(fault)),
            "{fault}: {said:?}"
        );
    }
    let undeclared = read("# kind: data\n# columns:\tid\twhy\na\tb\n");
    assert!(
        matches!(undeclared.as_slice(), [Err(Wrong { line: 0, why })] if why.contains("declares the columns id why")),
        "{undeclared:?}"
    );
}

/// Example and partition over a cell's fields, one wrong at a time,
/// and over the bounds of rows that admit one. Oracle: the cell's form (rule 45,
/// docs/ci.md): a looser bound of its row's kind, a decision, a roadmap
/// row and a day, on a row whose verdict reads it, each refusal naming
/// its fault.
/// Verifies: C-BUDGETS-1
#[test]
fn a_cell_is_read_as_its_form_says_and_stands_only_where_a_verdict_reads_it() {
    let good = counted("= 0", "the warm build runs nothing");
    // A cell: of its form, field by field, of its row's kind of bound
    // and looser than it.
    // The row's verdict one that reads its cell: stage 1's bound's.
    let read_by = good.replacen("crates/a/src/lib.rs::measured", super::READERS[0], 1);
    let celled = |accepted: &str| {
        read(&table(&read_by.replacen(
            "\tthe warm build",
            &format!("\taccepted: {accepted}\tthe warm build"),
            1,
        )))
    };
    let cell = celled(&format!("<= 2{CELL}"));
    assert!(
        matches!(cell.as_slice(), [Ok(budget)] if budget.accepted == Some(super::Accepted {
            bound: Bound::AtMost(Amount(2000)),
            decision: Decision::Question("Q-900".to_owned()),
            row: "M0.1".to_owned(),
            until: Day::written("2027-01-12").expect("a day"),
        })),
        "{cell:?}"
    );
    let [budget] = <&[_; 1]>::try_from(cell.as_slice()).expect("one row");
    let budget = budget.as_ref().expect("read");
    assert_eq!(
        budget.accepted.as_ref().map(ToString::to_string),
        Some(format!("accepted: <= 2{CELL}"))
    );
    for (accepted, fault) in [
        (
            format!("+10 %{CELL}"),
            "accepts +10 %, no bound of its own = 0's kind",
        ),
        (
            format!("<= 0{CELL}"),
            "accepts <= 0, no looser than its own = 0",
        ),
        ("<= 2 for M0.1 until 2027-01-12".to_owned(), "is no cell"),
        ("<= 2 by Q-900 for M0.1".to_owned(), "is no cell"),
        ("<= 2 by Q-900 until 2027-01-12".to_owned(), "is no cell"),
        (
            "about 2 by Q-900 for M0.1 until 2027-01-12".to_owned(),
            "is no cell",
        ),
        (
            "<= 2 by the coordinator for M0.1 until 2027-01-12".to_owned(),
            "is no cell",
        ),
        (
            "<= 2 by D-2026 for M0.1 until 2027-01-12".to_owned(),
            "is no cell",
        ),
        (
            "<= 2 by Q-900 for soon until 2027-01-12".to_owned(),
            "is no cell",
        ),
        (
            "<= 2 by Q-900 for M0.1 until 2027-02-30".to_owned(),
            "is no cell",
        ),
        (
            format!("+10 % for {}", "0".repeat(40)),
            "is no cell: accepted: <bound> by <decision> for <row> until <day>",
        ),
    ] {
        let said = celled(&accepted);
        assert!(
            matches!(said.as_slice(), [Err(Wrong { why, .. })] if why.contains(fault)),
            "{accepted}: {fault}: {said:?}"
        );
    }
    let registered = celled("<= 2 by D-20261229-0100-2 for M0.1 until 2027-01-12");
    assert!(
        matches!(registered.as_slice(), [Ok(budget)] if budget.accepted.as_ref().is_some_and(|accepted| accepted.decision == Decision::Registered("D-20261229-0100-2".to_owned()))),
        "{registered:?}"
    );
    // An A/B regression's row accepts a looser shift, and only one.
    let shifted = |accepted: &str| {
        read(&table(&format!(
            "bench-x\tthe cold build\tprocessor-seconds\tscenario:x\tab-regression\t+3 %\t\
             the interval\tbench:x\t0191\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\t\
             accepted: {accepted}{CELL}\twhy\n"
        )))
    };
    assert!(
        matches!(shifted("+10 %").as_slice(), [Ok(budget)] if budget.accepted.as_ref().is_some_and(|accepted| accepted.bound == Bound::Shift(Amount(10_000)))),
        "{:?}",
        shifted("+10 %")
    );
    assert!(
        matches!(shifted("+3 %").as_slice(), [Err(Wrong { why, .. })] if why.contains("accepts +3 %, no looser than its own +3 %")),
        "{:?}",
        shifted("+3 %")
    );
    assert!(
        matches!(shifted("<= 3").as_slice(), [Err(Wrong { why, .. })] if why.contains("accepts <= 3, no bound of its own +3 %'s kind")),
        "{:?}",
        shifted("<= 3")
    );
}

/// Partition of the rows that admit no cell: a measurement, an
/// absolute budget, a test holding its own number, a row held to the
/// judge's level. Oracle: rule 45 and docs/ci.md -- a cell stands only
/// on a gate whose verdict reads it, and is of its row's kind.
/// Verifies: C-BUDGETS-1
#[test]
fn a_row_whose_verdict_reads_no_cell_admits_none() {
    let good = counted("= 0", "the warm build runs nothing");
    let read_by = good.replacen("crates/a/src/lib.rs::measured", super::READERS[0], 1);
    // A row whose verdict reads no cell admits none: a measurement, an
    // absolute budget, a test that holds its own number; and a row held
    // to the judge's level, by no bound a cell's is of the kind of.
    let absolute = format!(
        "\tprocessor-seconds\ttest:atomos-a/test/speed/work\tcpu-gate\t<= 0.01\texact\t{ABSOLUTE}"
    );
    for (row, from, to, fault) in [
        (
            &good,
            "count-gate\t= 0",
            "measurement\t-",
            "a measurement does not judge",
        ),
        (
            &good,
            "\tsteps\tproject:office\tcount-gate\t= 0\texact\tcrates/a/src/lib.rs::measured",
            absolute.as_str(),
            "its verdict, crates/atomos-testkit/src/budget/mod.rs::judged_where, does not read",
        ),
        (
            &good,
            "count-gate\t= 0",
            "count-gate\t<= 1",
            "its verdict, crates/a/src/lib.rs::measured, does not read",
        ),
        (
            &read_by,
            "count-gate\t= 0",
            "count-gate\tlevel",
            "accepts <= 2, no bound of its own level's kind",
        ),
    ] {
        let row = row.replacen(from, to, 1).replacen(
            "\tthe warm build",
            &format!("\taccepted: <= 2{CELL}\tthe warm build"),
            1,
        );
        let said = read(&table(&row));
        assert!(
            matches!(said.as_slice(), [Err(Wrong { why, .. })] if why.contains(fault)),
            "{fault}: {said:?}"
        );
    }
    assert!(super::reads_cells(&Instrument::Bench("x".to_owned())));
    assert!(super::reads_cells(&Instrument::Callgrind));
}

/// Partition of callgrind's rows: a counted scenario read with its
/// shift and its cell, and each pairing broken -- another unit, a
/// scope that is no test, a count's shift by another instrument, a
/// cell on a count no version before judges. Oracle: decision 0279
/// section 4 as amended 2026-12-28.
/// Verifies: C-BUDGETS-1
#[test]
fn a_counted_scenario_is_a_count_gate_callgrind_counts_of_a_test_held_against_its_base() {
    let row = |unit: &str, scope: &str, bound: &str, instrument: &str, keyed: &str| {
        table(&format!(
            "work\tthe work's {unit}\t{unit}\t{scope}\tcount-gate\t{bound}\texact\t\
             {instrument}\t0498\tSTD-PERF-03\tcrates/a/src/lib.rs::fails\t{keyed}why\n"
        ))
    };
    let test = "test:atomos-a/test/counted/work";
    let read_one = |text: &str| read(text).into_iter().next().expect("a row");
    let budget = read_one(&row(
        "instructions",
        test,
        "+1 %",
        CALLGRIND,
        &format!("accepted: +3 %{CELL}\tinputs: examples/ci crates/atomos-a/tests/data.bin\t"),
    ))
    .expect("read");
    assert_eq!(
        budget.inputs,
        ["examples/ci", "crates/atomos-a/tests/data.bin"]
    );
    assert!(budget.is_counted() && !budget.is_absolute());
    assert_eq!(budget.instrument.to_string(), "callgrind");
    assert_eq!(budget.bound, Bound::Shift(Amount(1000)));
    assert_eq!(
        [budget.bound, Bound::Exactly(Amount(1000)), Bound::Level].map(Bound::shift_thousandths),
        [Some(1000), None, None]
    );
    assert_eq!(
        budget.accepted.map(|accepted| accepted.bound),
        Some(Bound::Shift(Amount(3000)))
    );
    for unit in COUNTED_UNITS {
        assert!(read_one(&row(unit.word(), test, "+0 %", CALLGRIND, "")).is_ok());
    }
    for (text, fault) in [
        (
            row("files", test, "+1 %", CALLGRIND, ""),
            "callgrind counts no files",
        ),
        (
            row("instructions", "project:office", "+1 %", CALLGRIND, ""),
            "callgrind counts a test, whose scope is test:<crate>/<target>/<test>",
        ),
        (
            row("instructions", test, "<= 9", CALLGRIND, ""),
            "callgrind counts for a count gate alone",
        ),
        (
            row(
                "steps",
                "project:office",
                "+1 %",
                "crates/a/src/lib.rs::measured",
                "",
            ),
            "a count gate is held by a shift against its base only where callgrind counts it",
        ),
        (
            row(
                "steps",
                "project:office",
                "<= 9",
                "crates/a/src/lib.rs::measured",
                &format!("accepted: +3 %{CELL}\t"),
            ),
            "its verdict, crates/a/src/lib.rs::measured, does not read",
        ),
    ] {
        let said = read_one(&text);
        assert!(
            matches!(&said, Err(Wrong { why, .. }) if why.contains(fault)),
            "{fault}: {said:?}"
        );
    }
}

/// Partition of a counted scenario's keyed cells: a cell that names a
/// commit, inputs on a row callgrind does not count, and inputs that
/// are no paths from the root -- climbing, empty, absolute. Oracle:
/// the coordinator's rulings of 2026-12-28 on the review of
/// countedsuite: the cell holds for the change that brings it -- no
/// commit it was written against -- and the key is the test and the
/// files its row names.
/// Verifies: C-BUDGETS-1
#[test]
fn a_counted_scenario_s_cell_names_no_commit_and_its_inputs_are_paths_from_the_root() {
    let row = |unit: &str, scope: &str, bound: &str, instrument: &str, keyed: &str| {
        table(&format!(
            "work\tthe work's {unit}\t{unit}\t{scope}\tcount-gate\t{bound}\texact\t\
             {instrument}\t0498\tSTD-PERF-03\tcrates/a/src/lib.rs::fails\t{keyed}why\n"
        ))
    };
    let test = "test:atomos-a/test/counted/work";
    for (text, fault) in [
        (
            row(
                "instructions",
                test,
                "+1 %",
                CALLGRIND,
                &format!("accepted: +3 % for {}\t", "0".repeat(40)),
            ),
            "is no cell: accepted: <bound> by <decision> for <row> until <day>",
        ),
        (
            row(
                "steps",
                "project:office",
                "<= 9",
                "crates/a/src/lib.rs::measured",
                "inputs: examples/ci\t",
            ),
            "names inputs, which only a counted scenario's row does",
        ),
        (
            row("instructions", test, "+1 %", CALLGRIND, "inputs: ../ci\t"),
            "`../ci` is no input",
        ),
        (
            row("instructions", test, "+1 %", CALLGRIND, "inputs: a  b\t"),
            "`` is no input",
        ),
        (
            row("instructions", test, "+1 %", CALLGRIND, "inputs: /etc\t"),
            "`/etc` is no input",
        ),
    ] {
        let said = read(&text).into_iter().next().expect("a row");
        assert!(
            matches!(&said, Err(Wrong { why, .. }) if why.contains(fault)),
            "{fault}: {said:?}"
        );
    }
}

/// Partition of a test's file: a test at the top, one in an inline
/// module, one in a module the file does not hold inline, no such
/// test, a file that is no Rust; and of a literal's path: down, up,
/// above the root, only the way, a format's braces. Oracle: the
/// coordinator's ruling of 2026-12-28 -- the key is the test function's
/// own item, its comments and attributes left out, and the files it
/// opens are the literals that name a path.
/// Verifies: C-BUDGETS-1
#[test]
fn a_test_is_read_as_its_item_and_its_literals_as_paths() {
    let file = "/// The test.\n#[test]\nfn top() {\n    // a comment\n    let _ = \"a/b\";\n}\n\
                mod inner {\n    mod deeper {\n        #[test]\n        fn work() { \
                assert!(true, \"{}\", concat!(\"x\", \"y\")); }\n    }\n}\nmod outside;\n";
    let top = super::test_item("t.rs", file.as_bytes(), "top").expect("top");
    assert_eq!(top.literals, ["a/b"]);
    assert!(
        top.text.starts_with("fn top")
            && !top.text.contains("comment")
            && !top.text.contains("The test"),
        "{}",
        top.text
    );
    let deep = super::test_item("t.rs", file.as_bytes(), "inner::deeper::work").expect("work");
    assert_eq!(deep.literals, ["{}", "x", "y"]);
    for absent in ["work", "inner::work", "outside::work", "inner::deeper::top"] {
        assert_eq!(
            super::test_item("t.rs", file.as_bytes(), absent),
            None,
            "{absent}"
        );
    }
    assert_eq!(super::test_item("t.rs", b"fn (", "top"), None);
    for (from, literal, path) in [
        (
            "crates/a",
            "tests/../../../examples/ci",
            Some("examples/ci"),
        ),
        (
            "crates/a/tests",
            "data/./one.bin",
            Some("crates/a/tests/data/one.bin"),
        ),
        ("crates/a", "/data/one.bin", Some("crates/a/data/one.bin")),
        ("crates/a", "tests/../../../..", None),
        ("crates/a", "tests/..", None),
        ("crates/a", "", None),
        ("crates/a", "{}/data", None),
        ("crates/a", "a\nb", None),
    ] {
        assert_eq!(
            super::resolved(from, literal).as_deref(),
            path,
            "{from} {literal}"
        );
    }
}

/// State transition of a cell across its versions before -- none, one
/// without the cell, one of another trade (a tighter bound by another
/// decision), one of the same (the same cell; one kept with another day
/// or another row; another decision alone; a tighter bound alone) -- on
/// each kind of row that admits one; and boundary values of its last day
/// in every standing: the day itself, the day after. Oracle: the study
/// qualityconcept §7.2 item 3 -- a decided trade accepts the step it was
/// decided for once, against the version before, and holds a number
/// until its day -- and the coordinator's rulings: a cell is spent once
/// the version before holds it (countedsuite's review); a second step
/// takes a decision and a looser bound, never the decision alone, and a
/// cell past its day accepts nothing (acceptedlist's review, findings 1
/// and 3).
/// Verifies: C-BUDGETS-2
#[test]
fn a_cell_holds_until_the_version_before_holds_it_and_lapses_after_its_day() {
    fn holds(budget: &super::Budget) -> super::Standing<'_> {
        super::Standing::Holds(budget.accepted.as_ref().expect("a cell"))
    }
    fn spent(budget: &super::Budget) -> super::Standing<'_> {
        super::Standing::Spent(budget.accepted.as_ref().expect("a cell"))
    }
    fn lapsed(budget: &super::Budget) -> super::Standing<'_> {
        super::Standing::Lapsed(budget.accepted.as_ref().expect("a cell"))
    }
    let rows = |cell: &str| {
        read(&table(&format!(
            "bench-x\tthe cold build\tprocessor-seconds\tscenario:x\tab-regression\t+3 %\t\
             the interval\tbench:x\t0191\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\t\
             {cell}minutes\n\
             work\tthe work's instructions\tinstructions\ttest:atomos-a/test/t/work\t\
             count-gate\t+1 %\texact\tcallgrind\t0498\tSTD-PERF-03\t\
             crates/a/src/lib.rs::fails\t{}the work\n\
             stage-one\tstage 1\tprocessor-seconds\tstage:commit\tcpu-gate\t<= 230\t\
             three spreads\tcrates/atomos-ci/src/times.rs::said\t0220\tSTD-BUILD-09\t\
             crates/a/src/lib.rs::fails\t{}measured\n",
            cell.replace("+10 %", "+3 %").replace("+5 %", "+2 %"),
            cell.replace("+10 %", "<= 240").replace("+5 %", "<= 235"),
        )))
        .into_iter()
        .map(|row| row.expect("a row"))
        .collect::<Vec<_>>()
    };
    let day = |written: &str| Day::written(written).expect("a day");
    let (on, after) = (day("2027-01-12"), day("2027-01-13"));
    let now = rows(&format!("accepted: +10 %{CELL}\t"));
    let [bench, work, stage] = <&[_; 3]>::try_from(now.as_slice()).expect("three rows");
    assert!(bench.compares() && work.compares() && !stage.compares());
    let without = rows("");
    // Another trade before: a tighter bound by another decision.
    let other = rows("accepted: +5 % by Q-901 for M0.1 until 2027-01-12\t");
    // The same trade before, its bookkeeping kept otherwise: a later
    // day, another roadmap row; another decision alone; a tighter bound
    // alone, by the same decision.
    let later = rows("accepted: +10 % by Q-900 for M0.1 until 2027-01-13\t");
    let moved = rows("accepted: +10 % by Q-900 for M0.2 until 2027-01-12\t");
    let redecided = rows("accepted: +10 % by Q-901 for M0.1 until 2027-01-12\t");
    let tighter = rows("accepted: +5 % by Q-900 for M0.1 until 2027-01-12\t");
    for (at, budget) in now.iter().enumerate() {
        for before in [None, Some(&without[at]), Some(&other[at])] {
            assert_eq!(
                budget.standing(before, on),
                Some(holds(budget)),
                "{}",
                budget.id
            );
            assert_eq!(
                budget.standing(before, after),
                Some(lapsed(budget)),
                "{}",
                budget.id
            );
        }
        // The version before holds the same trade: the step it accepted
        // landed -- but a number is held until its day.
        for before in [&now, &later, &moved, &redecided, &tighter] {
            for today in [on, after] {
                let landed = budget.standing(Some(&before[at]), today);
                if budget.compares() {
                    assert_eq!(landed, Some(spent(budget)), "{}", budget.id);
                } else if today == on {
                    assert_eq!(landed, Some(holds(budget)), "{}", budget.id);
                } else {
                    assert_eq!(landed, Some(lapsed(budget)), "{}", budget.id);
                }
            }
        }
        assert_eq!(
            without[at].standing(Some(&now[at]), on),
            None,
            "{}",
            budget.id
        );
    }
    let text = table(&format!(
        "bench-x\tthe cold build\tprocessor-seconds\tscenario:x\tab-regression\t+3 %\t\
         the interval\tbench:x\t0191\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\t\
         accepted: +10 %{CELL}\tminutes\n{}",
        counted("= 0", "nothing runs")
    ));
    assert_eq!(super::lapsed(&text, on), Vec::<String>::new());
    assert_eq!(
        super::lapsed(&text, after),
        [format!(
            "ci/budgets.tsv:4: bench-x: its cell, accepted: +10 %{CELL}, is past its last day, \
             it is 2027-01-13: mend the regression and take the cell out, or renew the cell: its \
             decision kept and its day moved alone, by a fresh grant in its row's granted:"
        )]
    );
}

/// Every row of the version before's table the candidate's reader reads
/// is held by its id, and what holds no cell is said once: no table, a
/// row out of its form, a table of other columns. Oracle: the
/// coordinator's ruling on acceptedlist's review, finding 2 -- a table of
/// the version before that does not read holds no cell, one rule for the
/// bench and the counts stage, said once.
/// Verifies: C-BUDGETS-2
#[test]
fn the_version_before_s_rows_are_read_alone_and_what_holds_no_cell_is_said_once() {
    let row = |id: &str, bound: &str| {
        format!(
            "{id}\tthe cold build\tprocessor-seconds\tscenario:x\tab-regression\t{bound}\t\
             the interval\tbench:x\t0191\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\tminutes\n"
        )
    };
    let whole = super::Before::read(Some(&table(&row("bench-x", "+3 %"))), "the release before");
    assert_eq!(
        (
            whole.rows.keys().map(String::as_str).collect::<Vec<_>>(),
            whole.said
        ),
        (vec!["bench-x"], None)
    );
    let none = super::Before::read(None, "the change's base");
    assert_eq!(
        (none.rows.len(), none.said.as_deref()),
        (
            0,
            Some("the change's base holds no ci/budgets.tsv: no cell is spent by it")
        )
    );
    // A row out of the table's form: a shift without its per cent.
    let refused = super::Before::read(
        Some(&table(&format!(
            "{}{}",
            row("bench-x", "+3 %"),
            row("bench-y", "+3")
        ))),
        "the release before",
    );
    assert_eq!(refused.rows.keys().collect::<Vec<_>>(), ["bench-x"]);
    let said = refused.said.expect("the refused row said");
    assert!(
        said.starts_with(
            "the candidate's reader refuses 1 of the rows of the release before's \
             ci/budgets.tsv, the first at line 5: "
        ) && said.ends_with(": they hold no cell, and no cell of theirs is spent"),
        "{said}"
    );
    let other = super::Before::read(Some("# columns: id why\nbench-x\tthe build\n"), "the base");
    assert_eq!(other.rows.len(), 0);
    let first = "the candidate's reader refuses 1 of the rows of the base's ci/budgets.tsv, the \
                 first at line 0: ";
    assert!(
        other
            .said
            .as_deref()
            .is_some_and(|said| said.starts_with(first)),
        "{other:?}"
    );
}

/// Exhaustive over rule 45's classes and the units: the table that
/// says which unit and which bound each class admits. Oracle: rule 45,
/// a gate counts what the code controls, and decision 0279's table of
/// the four classes.
/// Verifies: STD-PERF-03
#[test]
fn each_class_admits_the_units_and_bounds_rule_45_gives_it() {
    let admitted = |gate: Gate| -> Vec<&str> {
        Unit::ALL
            .into_iter()
            .filter(|unit| unit.admitted_by(gate))
            .map(Unit::word)
            .collect()
    };
    assert_eq!(
        admitted(Gate::Count),
        [
            "steps",
            "bytes",
            "packages",
            "components",
            "frames",
            "calls",
            "files",
            "entries",
            "exponent",
            "instructions",
            "allocations"
        ]
    );
    assert_eq!(admitted(Gate::Processor), ["processor-seconds", "exponent"]);
    assert_eq!(
        admitted(Gate::Regression),
        ["processor-seconds", "wall-seconds"]
    );
    assert_eq!(admitted(Gate::Measurement).len(), Unit::ALL.len());
    let bounds = ["= 1", "<= 1", "level", "+1 %", "+0 %", "-"]
        .map(|said| Bound::written(said).unwrap_or_else(|| panic!("{said} is a bound")));
    let held = |gate: Gate| -> Vec<String> {
        bounds
            .iter()
            .filter(|bound| bound.admitted_by(gate))
            .map(ToString::to_string)
            .collect()
    };
    assert_eq!(held(Gate::Count), ["= 1", "<= 1", "level", "+1 %", "+0 %"]);
    assert_eq!(held(Gate::Processor), ["<= 1", "level"]);
    assert_eq!(held(Gate::Regression), ["+1 %"]);
    assert_eq!(held(Gate::Measurement), ["-"]);
    for gate in Gate::ALL {
        assert_eq!(Gate::written(gate.word()), Some(gate));
        assert_eq!(gate.gates(), gate != Gate::Measurement);
    }
    for unit in Unit::ALL {
        assert_eq!(Unit::written(unit.word()), Some(unit));
    }
    assert!(
        !Bound::written("+0 %").is_some_and(|bound| bound.admitted_by(Gate::Regression)),
        "a regression's shift of nothing fails every change"
    );
    assert_eq!(Bound::written("+3 %").and_then(Bound::shift), Some(0.03));
    assert_eq!(
        bounds.map(Bound::number),
        [
            Some(Amount(1000)),
            Some(Amount(1000)),
            None,
            None,
            None,
            None
        ]
    );
    assert_eq!(Bound::written("<= 1").and_then(Bound::shift), None);
    // A change of the bound's kind no order compares is looser either
    // way: the moving level made a fixed bound, a count a shift.
    assert!(Bound::AtMost(Amount(1)).looser_than(Bound::Level));
    assert!(Bound::Level.looser_than(Bound::Exactly(Amount(1))));
    assert!(Bound::Shift(Amount(1)).looser_than(Bound::AtMost(Amount(1))));
    assert!(!Bound::Level.looser_than(Bound::Level));
}

/// Boundary values of a written number: no digits, a point at an end,
/// three places and four, the largest a `u64` of thousandths holds.
/// Oracle: the decimal's own value, in thousandths.
/// Verifies: C-BUDGETS-1
#[test]
fn a_number_is_read_in_thousandths_and_said_as_written() {
    for (written, thousandths) in [
        ("0", 0),
        ("230", 230_000),
        ("0.75", 750),
        ("12.5", 12_500),
        ("1.001", 1001),
        ("18446744073709551", 18_446_744_073_709_551_000),
    ] {
        let amount = Amount::written(written).unwrap_or_else(|| panic!("{written}"));
        assert_eq!(amount.thousandths(), thousandths, "{written}");
        assert_eq!(amount.to_string(), written);
    }
    for refused in [
        "",
        ".5",
        "5.",
        "1.0001",
        "-1",
        "1e3",
        "18446744073709552",
        "a",
    ] {
        assert_eq!(Amount::written(refused), None, "{refused}");
    }
    assert_eq!(
        Amount::written("1.50").map(|amount| amount.to_string()),
        Some("1.5".to_owned())
    );
}

/// Partition of an absolute budget's scope: a test of a test target,
/// one of the library by its module path, and scopes short of a part,
/// with a part empty, of another kind, or with a `/` in the test; and
/// a row the judgement measures against one another instrument
/// measures.
/// Oracle: the scope's form, `test:<crate>/<target>/<test>`, the target
/// as cargo names it.
/// Verifies: C-BUDGETS-3
#[test]
fn an_absolute_budget_s_scope_names_its_test_by_crate_target_and_name() {
    assert_eq!(
        Tested::written("test:atomos-a/test/speed/the_work_keeps_its_budget"),
        Some(Tested {
            krate: "atomos-a".to_owned(),
            target: "test/speed".to_owned(),
            test: "the_work_keeps_its_budget".to_owned(),
        })
    );
    assert_eq!(
        Tested::written("test:atomos-a/lib/atomos_a/way::tests::the_frame_is_converted")
            .map(|tested| (tested.target, tested.test)),
        Some((
            "lib/atomos_a".to_owned(),
            "way::tests::the_frame_is_converted".to_owned()
        ))
    );
    // Each scope read is written back as it was.
    for scope in [
        "test:atomos-a/test/speed/the_work_keeps_its_budget",
        "test:atomos-a/lib/atomos_a/way::tests::the_frame_is_converted",
    ] {
        assert_eq!(
            Tested::written(scope)
                .map(|tested| tested.scope())
                .as_deref(),
            Some(scope)
        );
    }
    for refused in [
        "test:atomos-a/test/speed",
        "test:atomos-a//speed/the_work",
        "test:/test/speed/the_work",
        "test:atomos-a/test/speed/",
        "test:atomos-a/test/speed/the/work",
        "crate:atomos-a/test/speed/the_work",
    ] {
        assert_eq!(Tested::written(refused), None, "{refused}");
    }
    let row = |instrument: &str| {
        format!(
            "work\tthe work's processor time\tprocessor-seconds\t\
             test:atomos-a/test/speed/the_work\tcpu-gate\t<= 0.01\tthe runs alone\t\
             {instrument}\t0427\tSTD-PERF-03\tcrates/a/src/lib.rs::fails\tten ms\n"
        )
    };
    let absolute = read(&table(&row(ABSOLUTE)));
    assert!(
        matches!(absolute.as_slice(), [Ok(budget)] if budget.is_absolute()),
        "{absolute:?}"
    );
    let other = read(&table(&row("crates/a/src/lib.rs::judged_where")));
    assert!(
        matches!(other.as_slice(), [Ok(budget)] if !budget.is_absolute()),
        "{other:?}"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Property: looser is a strict order within a kind of bound -- a
    /// bound is never looser than itself, and of two numbers of one
    /// kind exactly the larger is looser; the moving level made a fixed
    /// bound, or a fixed one the level, a change no order compares, is
    /// looser either way.
    /// Oracle: what a bound admits, the set of values it lets pass.
    /// Verifies: C-BUDGETS-2
    #[test]
    fn a_bound_is_looser_exactly_where_it_admits_more(a in 0_u64..1_000_000, b in 0_u64..1_000_000) {
        let (a, b) = (Amount(a), Amount(b));
        for make in [Bound::Exactly, Bound::AtMost, Bound::Shift] {
            prop_assert!(!make(a).looser_than(make(a)));
            prop_assert_eq!(make(b).looser_than(make(a)), b > a);
        }
        prop_assert_eq!(Bound::AtMost(b).looser_than(Bound::Exactly(a)), b > a || (b == a && a.0 > 0));
        prop_assert!(Bound::AtMost(b).looser_than(Bound::Level));
        prop_assert!(Bound::Exactly(b).looser_than(Bound::Level));
        prop_assert!(Bound::Level.looser_than(Bound::AtMost(a)));
        prop_assert!(Bound::Shift(a).looser_than(Bound::AtMost(b)));
        prop_assert!(!Bound::Level.looser_than(Bound::Level));
    }
}

/// What [`super::BASE`] finds of a change of one step from the base
/// `base` to `now`, the base the tree before it, on the day the cases
/// of a change are judged on.
fn held(base: &Tree, now: &Tree) -> Vec<Finding> {
    super::held_against_base(&Change {
        before: base,
        parent: base,
        tree: now,
        grants: base,
        earlier: &[base],
        today: Day::written("2026-12-24").expect("a day"),
    })
}

/// What [`held`] finds of a change from a table `base` to `now`.
fn change(base: &str, now: &str) -> Vec<Finding> {
    let tree = |text: &str| {
        let mut tree = Tree::new();
        tree.insert(LIST, text.as_bytes());
        tree
    };
    held(&tree(base), &tree(now))
}

/// State transition of a count's bound across a change: kept,
/// tightened, loosened with the base's reason, loosened with its own.
/// Oracle: decision 0279 section 4, a count loosens with the reason
/// the change cites.
/// Verifies: C-BUDGETS-2
#[test]
fn a_count_loosens_only_with_the_reason_the_change_cites() {
    // Marked as following from the configuration: its reason suffices.
    let followed =
        |bound: &str, why: &str| counted(bound, &format!("follows: configuration\t{why}"));
    let base = table(&followed("<= 10", "ten steps"));
    let judged = |now: &str| change(&base, &table(now));
    assert_eq!(judged(&followed("<= 10", "ten steps")), []);
    assert_eq!(judged(&followed("<= 9", "ten steps")), []);
    let found = judged(&followed("<= 11", "ten steps"));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].message.starts_with("warm-steps: count-gate <= 10 steps by crates/a/src/lib.rs::measured at the base, count-gate <= 11 steps by crates/a/src/lib.rs::measured now: a count that follows from the configuration loosens with the reason"), "{found:?}");
    assert_eq!(
        judged(&followed(
            "<= 11",
            "eleven: the office gains a machine (M15.70)"
        )),
        []
    );
    // Not marked, an invariant: its reason does not suffice, the
    // owner's grant does; and the mark added is a loosening itself.
    let unmarked = table(&counted("<= 10", "ten steps"));
    let invariant = |now: &str| change(&unmarked, &table(now));
    for now in [
        counted("<= 11", "eleven: a reason of its own"),
        followed("<= 10", "ten steps"),
    ] {
        let found = invariant(&now);
        assert!(
            matches!(found.as_slice(), [finding] if finding.message.contains("a count that does not follow from the configuration")),
            "{now}: {found:?}"
        );
    }
    // Made a measurement, the gate taken away: a loosening too.
    let measured = "warm-steps\tsteps a warm build runs\tsteps\tproject:office\tmeasurement\t-\t\
                    exact\tcrates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t-\tten steps\n";
    assert_eq!(judged(measured).len(), 1);
    // Counted in another unit or by another instrument at the same
    // bound: a loosening no order compares.
    for (from, to) in [
        ("\tsteps\t", "\tbytes\t"),
        ("lib.rs::measured", "lib.rs::other"),
    ] {
        let moved = followed("<= 10", "ten steps").replacen(from, to, 1);
        assert_eq!(judged(&moved).len(), 1, "{moved}");
    }
    // The gate's row gone: retired only once it is a measurement.
    let dropped = judged("");
    assert!(
        matches!(dropped.as_slice(), [found] if found.message.contains("drops the count-gate warm-steps")),
        "{dropped:?}"
    );
    let retired = change(&table(measured), &table(""));
    assert_eq!(retired, []);
    // A base without the table compares no row.
    assert_eq!(change("", &table(&counted("<= 99", "a"))).len(), 0);
}

/// Partition of the mark `follows:` over what it may stand on: a count
/// of a project, held above nought -- and a mark that is none, one on a
/// cpu gate, a stage's count, an exponent and a count held to nought.
/// Oracle: a count follows from a configuration only where there is
/// one, and an invariant or a growth is atomos's own.
/// Verifies: C-BUDGETS-1
#[test]
fn only_a_count_of_what_has_a_configuration_follows_from_it() {
    let marked = |row: String| {
        read(&table(&row.replacen(
            "\tten steps",
            "\tfollows: configuration\tten steps",
            1,
        )))
    };
    let good = marked(counted("<= 10", "ten steps"));
    assert!(
        matches!(good.as_slice(), [Ok(budget)] if budget.follows),
        "{good:?}"
    );
    let refused = |row: String, fault: &str| {
        let said = read(&table(&row));
        assert!(
            matches!(said.as_slice(), [Err(Wrong { why, .. })] if why.contains(fault)),
            "{fault}: {said:?}"
        );
    };
    refused(
        counted("<= 10", "follows: the moon\tten steps"),
        "`follows: the moon` is no mark",
    );
    for (from, to, why) in [
        (
            "project:office",
            "stage:commit",
            "its scope has no configuration",
        ),
        ("count-gate\t<= 10", "count-gate\t= 0", "held to nought"),
        ("\tsteps\t", "\texponent\t", "an exponent is the growth"),
        (
            "\tsteps\tproject:office\tcount-gate",
            "\tprocessor-seconds\tproject:office\tcpu-gate",
            "it is no count gate",
        ),
    ] {
        refused(
            counted("<= 10", "follows: configuration\tten steps").replacen(from, to, 1),
            why,
        );
    }
}

/// The base's records of decisions as the cases cite them: the
/// questions Q-900 and Q-904, settled, granting the table's bench-x,
/// Q-901, open, and Q-903, settled of stage-one; and the registered
/// decisions D-20261229-0100 of bench-x and D-20261229-0102 of another
/// table.
fn recorded(table_text: &str) -> Tree {
    let mut tree = Tree::new();
    tree.insert(LIST, table_text.as_bytes());
    tree.insert(
        super::QUESTIONS,
        "| Q-900 | Granted: ci/budgets.tsv's bench-x may take 10 % more |\n\
         | Q-901 | **Open** -- may it? |\n\
         | Q-903 | Granted: ci/budgets.tsv's stage-one may take more |\n\
         | Q-904 | Granted: ci/budgets.tsv's bench-x may take more, and longer |\n",
    );
    tree.insert(
        "docs/planning/decided.md",
        "| D-20261229-0100 | ci/budgets.tsv's bench-x may take 10 % more |\n\
         | D-20261229-0102 | the trade of another table |\n",
    );
    tree
}

/// State transition of a new row: added with a cell whose decision the
/// base records and does not; a cell's decision across the register's
/// states -- a settled question, an open one, a registered decision on
/// processor time and on wall time, one the register lacks, one of
/// another row's trade -- and boundary values of its last day: passed,
/// today, 92 days ahead, 93. Oracle: C-BUDGETS-2 as the coordinator ruled
/// on acceptedlist's review (finding 4) -- a cell is justified by its
/// decision, held to the row's class: the owner's grant for processor
/// time, a registered decision too for wall time; the row's `granted:`
/// takes no part; a trade is decided for its row before its cell cites
/// it, and is written to stand for a time, as a list's debt is
/// (CONTRIBUTING.md §10).
/// Verifies: C-BUDGETS-2
#[test]
fn a_new_row_s_cell_is_justified_by_its_decision_of_the_row_s_class() {
    let row = |unit: &str, cell: &str| {
        table(&format!(
            "bench-x\tthe cold build\t{unit}\tscenario:x\tab-regression\t+3 %\t\
             the interval\tbench:x\t0191\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\t\
             accepted: +10 % {cell}\tminutes\n"
        ))
    };
    let found = change(
        "",
        &row("processor-seconds", "by Q-900 for M0.1 until 2027-01-12"),
    );
    assert!(
        matches!(found.as_slice(), [decision] if decision.message.contains("bench-x: accepted: +10 % by Q-900 for M0.1 until 2027-01-12: it cites Q-900, which the base records as no decision")),
        "{found:?}"
    );
    let base = recorded("");
    let judged = |unit: &str, cell: &str| {
        let mut tree = Tree::new();
        tree.insert(LIST, row(unit, cell));
        held(&base, &tree)
    };
    let processor = |cell: &str| judged("processor-seconds", cell);
    assert_eq!(processor("by Q-900 for M0.1 until 2027-01-12"), []);
    assert_eq!(
        judged(
            "wall-seconds",
            "by D-20261229-0100 for M0.1 until 2027-01-12"
        ),
        [],
        "a registered decision of wall time, on a record the base has not"
    );
    assert_eq!(
        processor("by Q-900 for M0.1 until 2026-12-24"),
        [],
        "its day is today"
    );
    assert_eq!(
        processor("by Q-900 for M0.1 until 2027-03-26"),
        [],
        "its day is 92 days ahead"
    );
    let classed = "a trade of processor time or of a count is decided by the owner's grant: its \
                   decision is a question settled on the base, Q-<n>, that names ci/budgets.tsv \
                   and the row bench-x";
    for (cell, faults) in [
        (
            "by D-20261229-0100 for M0.1 until 2027-01-12",
            &[classed] as &[&str],
        ),
        (
            "by Q-901 for M0.1 until 2027-01-12",
            &["it cites Q-901, which the base records as no decision"],
        ),
        (
            "by Q-902 for M0.1 until 2027-01-12",
            &["it cites Q-902, which the base records as no decision"],
        ),
        (
            "by D-20261229-0101 for M0.1 until 2027-01-12",
            &[
                "it cites D-20261229-0101, which the base records as no decision",
                classed,
            ],
        ),
        (
            "by Q-903 for M0.1 until 2027-01-12",
            &[
                "it cites Q-903, which the base records as no decision of this trade -- a \
               question settled in docs/QUESTIONS.md, or an entry of the register of decisions \
               (docs/decisions/, docs/planning/decided.md), that names ci/budgets.tsv and the \
               row bench-x",
            ],
        ),
        (
            "by D-20261229-0102 for M0.1 until 2027-01-12",
            &[
                "it cites D-20261229-0102, which the base records as no decision of this trade",
                classed,
            ],
        ),
        (
            "by Q-900 for M0.1 until 2026-12-23",
            &["its last day has passed, it is 2026-12-24"],
        ),
        (
            "by Q-900 for M0.1 until 2027-03-27",
            &[
                "its last day is more than 92 days after 2026-12-24: a trade is accepted for a \
               time, as a debt of a list is, and decided again to stand longer",
            ],
        ),
    ] {
        let found = processor(cell);
        assert_eq!(found.len(), faults.len(), "{cell}: {found:?}");
        for (finding, fault) in found.iter().zip(faults) {
            assert!(finding.message.contains(fault), "{cell}: {found:?}");
        }
    }
}

/// Boundary values of a value measured against a row held to a
/// number: at its bound, past it and at its cell's number, past both;
/// on the cell's last day and the day after; a row without a cell; a row
/// held to no number. Oracle: rule 45 and docs/ci.md -- a reader's
/// verdict passes within the row's bound or its cell's while the cell
/// holds, and names the cell only where it was needed; past its day a
/// cell accepts nothing (acceptedlist's review, finding 1).
/// Verifies: C-BUDGETS-2
#[test]
fn a_reader_holds_a_value_to_the_bound_and_names_the_cell_where_needed() {
    let rows = read(&table(&format!(
        "stage-one\tstage 1\tprocessor-seconds\tstage:commit\tcpu-gate\t<= 230\t\
         three spreads\tcrates/atomos-ci/src/times.rs::said\t0220\tSTD-BUILD-09\t\
         crates/a/src/lib.rs::fails\taccepted: <= 240{CELL}\tmeasured\n\
         stage-two\tstage 2\tprocessor-seconds\tstage:commit\tcpu-gate\t<= 230\t\
         three spreads\tcrates/atomos-ci/src/times.rs::said\t0220\tSTD-BUILD-09\t\
         crates/a/src/lib.rs::fails\tmeasured\n\
         bench-x\tthe cold build\tprocessor-seconds\tscenario:x\tab-regression\t+3 %\t\
         the interval\tbench:x\t0191\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\tminutes\n"
    )));
    let rows = rows
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .expect("every row read");
    let [celled, plain, shifted] = <&[_; 3]>::try_from(rows.as_slice()).expect("three rows");
    let day = |written: &str| Day::written(written).expect("a day");
    let (on, after) = (day("2027-01-12"), day("2027-01-13"));
    let amount = |text: &str| Amount::written(text).expect("an amount");
    let measured = |value: &str| {
        let value = amount(value);
        move |bound: Amount| value <= bound
    };
    assert_eq!(
        celled.held_by(after, measured("230")),
        Ok("within its bound, <= 230".to_owned())
    );
    for accepted in ["230.001", "240"] {
        assert_eq!(
            celled.held_by(on, measured(accepted)),
            Ok(format!(
                "above its bound, <= 230, and accepted by its row's cell, accepted: <= \
                 240{CELL}"
            )),
            "{accepted}"
        );
    }
    let said = |judged: Result<String, super::Beyond>| {
        judged.map_err(|beyond| atomos_error::said(&beyond))
    };
    assert_eq!(
        said(celled.held_by(on, measured("240.001"))),
        Err(format!(
            "above its bound, <= 230, and its row's cell, accepted: <= 240{CELL}, too"
        ))
    );
    // Past its day the cell accepts nothing, at its own number too.
    for lapsed in ["230.001", "240"] {
        assert_eq!(
            said(celled.held_by(after, measured(lapsed))),
            Err(format!(
                "above its bound, <= 230, and its row's cell, accepted: <= 240{CELL}, is past \
                 its last day, it is 2027-01-13, and accepts nothing: mend the regression and \
                 take the cell out, or renew the cell: its decision kept and its day moved \
                 alone, by a fresh grant in its row's granted:"
            )),
            "{lapsed}"
        );
    }
    assert_eq!(
        said(plain.held_by(on, measured("230.001"))),
        Err("above its bound, <= 230".to_owned())
    );
    assert_eq!(
        said(shifted.held_by(on, measured("0"))),
        Err("held to no number, +3 %: a reader of a number judges nothing by it".to_owned())
    );
}

/// Partition of a cell's roadmap row: one the roadmap holds, one it
/// does not, a tree without the roadmap. Oracle: C-BUDGETS-1 -- a cell
/// names the roadmap row its trade is for, and the roadmap holds it.
/// Verifies: C-BUDGETS-1
#[test]
fn a_cell_s_roadmap_row_is_one_the_roadmap_holds() {
    let found = |roadmap: Option<&str>| {
        let mut tree = Tree::new();
        tree.insert(
            LIST,
            table(
                "bench-x\tthe cold build\tprocessor-seconds\tscenario:x\tab-regression\t\
                 +3 %\tthe interval\tbench:x\t0191\tSTD-BUILD-01\t\
                 crates/a/src/lib.rs::fails\taccepted: +10 % by Q-900 for M0.2 until \
                 2027-01-12\tminutes\n",
            ),
        );
        if let Some(roadmap) = roadmap {
            tree.insert("docs/planning/roadmap/M0.md", roadmap);
        }
        super::held_rows(&tree)
            .into_iter()
            .filter(|finding| finding.message.contains("its cell is for"))
            .map(|finding| (finding.line, finding.message))
            .collect::<Vec<_>>()
    };
    let held = "# M0 -- The work\n\n| ID | Item | Days | Source |\n|----|------|------|--------|\n\
                | M0.2 | the work | 1 | case |\n";
    assert_eq!(found(Some(held)), []);
    let unheld = (
        4,
        "bench-x: its cell is for M0.2, which docs/planning/roadmap/ does not hold: name the \
         roadmap row whose work the trade is for"
            .to_owned(),
    );
    assert_eq!(
        found(Some(&held.replace("M0.2", "M0.1"))),
        std::slice::from_ref(&unheld)
    );
    assert_eq!(found(None), [unheld]);
}

/// Fault injection into the tree the rows name: a table that is no
/// UTF-8, a scenarios' file and an instrument's file that do not parse,
/// a trait's function as an instrument, a scenario with two rows of its
/// shift; and a row short of columns, a bound not of its class, a
/// figure column. Oracle: C-BUDGETS-1 names each fault and nothing
/// passes unread.
/// Verifies: C-BUDGETS-1
#[test]
fn a_tree_the_rows_cannot_be_held_to_is_said_by_its_fault() {
    let mut broken = Tree::new();
    broken.insert(LIST, vec![0xff_u8, 0xfe]);
    let found = super::held_rows(&broken);
    assert!(
        matches!(found.as_slice(), [finding] if finding.message == "is no UTF-8 text"),
        "{found:?}"
    );
    let shift = |id: &str| {
        format!(
            "{id}\tthe cold build\tprocessor-seconds\tscenario:x\tab-regression\t+3 %\t\
             the interval\tbench:x\t0191\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\tminutes\n"
        )
    };
    let mut twice = Tree::new();
    twice.insert(
        LIST,
        table(&format!("{}{}", shift("bench-x"), shift("bench-x-again"))),
    );
    twice.insert(SCENARIOS, "fn (");
    let found = super::held_rows(&twice);
    assert!(
        found.iter().any(|finding| finding
            .message
            .contains("bench:x has a second row of its processor time's shift")),
        "{found:?}"
    );
    assert!(
        found.iter().any(|finding| finding.path == SCENARIOS),
        "the scenarios' file that does not parse is said: {found:?}"
    );
    let mut code = Tree::new();
    code.insert(
        "crates/a/src/lib.rs",
        "pub trait Measures {\n    fn measured(&self);\n}\n",
    );
    code.insert("crates/b/src/lib.rs", "fn (");
    let holdings = Holdings::of(&code);
    let functions = holdings
        .functions("crates/a/src/lib.rs", ROWS_ID)
        .unwrap_or_default();
    assert!(functions.every.contains("measured"));
    assert!(matches!(
        holdings.functions("crates/b/src/lib.rs", ROWS_ID),
        Err(super::Unheld::Unreadable { .. })
    ));
    for (row, fault) in [
        (
            &shift("bench-x").replace("+3 %", "<= 3") as &str,
            "a ab-regression is held by +<n> %",
        ),
        (
            &counted("= 0", "a")
                .replace("count-gate\t= 0", "cpu-gate\t= 0")
                .replace("\tsteps\t", "\tprocessor-seconds\t") as &str,
            "a cpu-gate is held by <= <n> or level",
        ),
        (
            &counted("= 0", "a")
                .replace("count-gate\t= 0", "measurement\t= 0")
                .replace("lib.rs::fails", "lib.rs::other") as &str,
            "a measurement is held by no bound",
        ),
        (
            &counted("= 0", "a").replace("count-gate\t= 0", "count-gate\t-") as &str,
            "a count-gate is held by = <n>, <= <n>, level, or +<n> % against the base where \
             callgrind counts it, not `-`",
        ),
    ] {
        let said = read(&table(row));
        assert!(
            matches!(said.as_slice(), [Err(Wrong { why, .. })] if why.contains(fault)),
            "{fault}: {said:?}"
        );
    }
    // A row of other columns than the table declares is C-LISTS-1's,
    // and never read here; one handed over all the same is refused.
    let short = super::budget(&crate::lists::Listed {
        line: 4,
        named: vec!["a".to_owned(); 3],
        keyed: Vec::new(),
        debt: false,
        granted: None,
        why: "w".to_owned(),
    });
    assert_eq!(short, Err(super::Misread::Count(3)));
    let figured = read("# kind: data\n# columns:\tid\t#ms\twhy\n");
    assert!(
        matches!(figured.as_slice(), [Err(Wrong { line: 0, why })] if why.contains("declares the columns id #ms why")),
        "{figured:?}"
    );
}

/// The bench row `bench-x` of class `class` with its bound, its cell
/// (`accepted`, empty for none, else ending in a tab) and its grant.
fn row(class: &str, bound: &str, accepted: &str, granted: &str) -> String {
    format!(
        "bench-x\tthe cold build\tprocessor-seconds\tscenario:x\t{class}\t{bound}\t\
         the interval\tbench:x\t0191\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\t\
         {accepted}granted: {granted}\tminutes\n"
    )
}

/// State transition of a row's cell across a change: kept, tightened,
/// tightened by a decision of its own (its day kept, or made later, or
/// its decision unrecorded), moved to another roadmap row or an earlier
/// day; renewed by a fresh
/// grant and by none; stepped beyond by a decision of its own and a
/// looser bound; loosened by its decision alone; decided anew alone.
/// Oracle: C-BUDGETS-2 as the coordinator ruled on acceptedlist's review
/// (findings 3 and 4): a cell renewed keeps its decision and moves its
/// day by a fresh grant; a second step takes a decision and a looser
/// bound, never the decision alone.
/// Verifies: C-BUDGETS-2
#[test]
fn a_shift_accepted_anew_takes_its_justification_and_one_kept_none() {
    let base = recorded(&table(&row(
        "ab-regression",
        "+3 %",
        &format!("accepted: +10 %{CELL}\t"),
        "Q-900",
    )));
    let judged = |accepted: &str, granted: &str| {
        let mut tree = Tree::new();
        tree.insert(
            LIST,
            table(&row("ab-regression", "+3 %", accepted, granted)),
        );
        held(&base, &tree)
    };
    for (kept, granted) in [
        (format!("accepted: +10 %{CELL}\t"), "Q-900"),
        (format!("accepted: +8 %{CELL}\t"), "Q-900"),
        (
            "accepted: +10 % by Q-900 for M0.2 until 2027-01-12\t".to_owned(),
            "Q-900",
        ),
        (
            "accepted: +10 % by Q-900 for M0.1 until 2027-01-01\t".to_owned(),
            "Q-900",
        ),
        (String::new(), "Q-900"),
        // Renewed: its decision kept, its day moved by a fresh grant.
        (
            "accepted: +10 % by Q-900 for M0.1 until 2027-01-13\t".to_owned(),
            "Q-904",
        ),
        // A second step: a looser bound by a decision of its own.
        (
            "accepted: +12 % by Q-904 for M0.1 until 2027-01-12\t".to_owned(),
            "Q-900",
        ),
        // Tightened by a decision of its own, its day kept: nothing given
        // away (the coordinator's ruling of 2026-12-29 09:55).
        (
            "accepted: +8 % by Q-904 for M0.1 until 2027-01-12\t".to_owned(),
            "Q-900",
        ),
    ] {
        assert_eq!(judged(&kept, granted), [], "{kept}");
    }
    for (anew, granted, fault) in [
        (
            "accepted: +10 % by Q-900 for M0.1 until 2027-01-13\t".to_owned(),
            "Q-900",
            "a cell renewed keeps its decision and moves its day by a fresh grant",
        ),
        (
            format!("accepted: +12 %{CELL}\t"),
            "Q-904",
            "its bound is looser than the base's cell's, accepted: +10 %",
        ),
        (
            "accepted: +10 % by Q-904 for M0.1 until 2027-01-12\t".to_owned(),
            "Q-900",
            "it cites another decision than the base's cell, accepted: +10 %",
        ),
        // Tightened by another decision, but kept longer: a renewal by
        // another decision.
        (
            "accepted: +8 % by Q-904 for M0.1 until 2027-01-13\t".to_owned(),
            "Q-900",
            "it cites another decision than the base's cell, accepted: +10 %",
        ),
        // Tightened by a decision the base does not record.
        (
            "accepted: +8 % by Q-901 for M0.1 until 2027-01-12\t".to_owned(),
            "Q-900",
            "it cites Q-901, which the base records as no decision",
        ),
        (
            "accepted: +12 % by D-20261229-0100 for M0.1 until 2027-01-12\t".to_owned(),
            "Q-900",
            "a trade of processor time or of a count is decided by the owner's grant",
        ),
    ] {
        let found = judged(&anew, granted);
        assert!(
            matches!(found.as_slice(), [finding] if finding.message.contains(fault)),
            "{anew}: {found:?}"
        );
    }
}

/// State transition of a row from a measurement to a gate with a cell.
/// Oracle: C-BUDGETS-2 (acceptedlist's review, finding 3): a measurement
/// made a gate tightens, so its cell is justified as a new row's.
/// Verifies: C-BUDGETS-2
#[test]
fn a_measurement_made_a_gate_with_a_cell_is_justified_as_a_new_row() {
    let measured = recorded(&table(
        &row("measurement", "-", "", "Q-903")
            .replace("lib.rs::fails", "lib.rs::none")
            .replace("crates/a/src/lib.rs::none", "-"),
    ));
    let mut gated = Tree::new();
    gated.insert(
        LIST,
        table(&row(
            "ab-regression",
            "+3 %",
            &format!("accepted: +10 %{CELL}\t"),
            "Q-900",
        )),
    );
    assert_eq!(held(&measured, &gated), []);
}

/// Verifies: C-BUDGETS-2. Technique: partition of two instruments' places.
/// Oracle: the domains' layout (roadmap M3.82) -- a crate moved to its
/// place keeps what its functions measure; another file, function,
/// crate or scenario is another instrument.
#[test]
fn an_instrument_of_a_crate_moved_to_its_place_measures_as_it_did() {
    let code = |text: &str| Instrument::written(text).expect("an instrument");
    let flat = code("crates/atomos-ci/src/times.rs::said");
    for (other, same) in [
        ("crates/atomos-ci/src/times.rs::said", true),
        ("crates/tools/atomos-ci/src/times.rs::said", true),
        ("crates/tools/atomos-ci/src/times.rs::other", false),
        ("crates/tools/atomos-ci/src/time.rs::said", false),
        ("crates/tools/atomos-cd/src/times.rs::said", false),
        ("bench:said", false),
    ] {
        assert_eq!(flat.measures_as(&code(other)), same, "{other}");
    }
    // A file of no crate's folder is held by its path alone.
    let placeless = code("crates/desktop/x.rs::said");
    assert!(placeless.measures_as(&code("crates/desktop/x.rs::said")));
    assert!(!placeless.measures_as(&code("crates/desktop/y.rs::said")));
    assert!(code("bench:said").measures_as(&code("bench:said")));
    assert!(!code("bench:said").measures_as(&code("bench:sad")));
}
