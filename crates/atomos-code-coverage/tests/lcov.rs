// SPDX-License-Identifier: Apache-2.0

//! LCOV's tracefile read by geninfo(1)'s grammar and written back (roadmap
//! M3.155, decision 0277 §9).
//!
//! `fixtures/lcov/coverage-py-7.6.info` is what coverage.py 7.6.0, Debian
//! trixie's `python3-coverage`, wrote of `fixtures/lcov/readings.py`, run
//! with `coverage run --branch readings.py` and reported with `coverage lcov`
//! -- the tool the coverage run converts Python's coverage with.

mod common;

use atomos_code_coverage::lcov::{self, Refusal};
use atomos_code_coverage::{Branch, Condition, Coverage, File, Function};
use proptest::prelude::*;

use common::line;

/// What `input` is refused for.
fn refused(input: &str) -> lcov::Error {
    lcov::read(input).expect_err("refused")
}

#[test]
fn what_coverage_py_writes_is_read_line_by_line_with_its_branches() {
    // Technique: a real tool's output. Oracle: readings.py itself -- the
    // request's path through it, known by construction: `answer` and
    // `calibrate` ran once each, their `return "unknown"` (line 7) and
    // `raise` (line 12) never did; the summaries say 10 lines and 2 of 4
    // branches.
    let coverage =
        lcov::read(include_str!("fixtures/lcov/coverage-py-7.6.info")).expect("coverage.py's");
    let file = &coverage.files["readings.py"];
    let ran: Vec<u32> = file
        .lines
        .iter()
        .filter(|(_, count)| **count > 0)
        .map(|(number, _)| number.get())
        .collect();
    assert_eq!(ran, [1, 4, 5, 6, 10, 11, 13, 16, 17]);
    assert_eq!(file.lines[&line(7)], 0);
    assert_eq!(file.lines[&line(12)], 0);
    assert_eq!(file.branches_hit(), (2, 4));
    assert_eq!(
        file.branches[&Branch {
            line: line(12),
            block: 1,
            exception: false,
            branch: "0".to_owned(),
        }],
        None,
        "`-`: the code that decides it never ran"
    );
}

#[test]
fn every_record_of_geninfo_s_grammar_is_read() {
    // Technique: equivalence partitioning over the grammar's records, each
    // once: a comment, TN with `,diff`, VER, both forms of functions (an
    // end and none), a branch of an exception, an untaken branch, MC/DC in
    // both senses, a line with a checksum, every summary. Oracle: geninfo(1),
    // "TRACEFILE FORMAT".
    let input = "#a comment\n\
                 TN:unit,diff\n\
                 SF:/src/a.c\n\
                 VER:4e3f1a\n\
                 FNL:0,3,9\n\
                 FNA:0,2,main\n\
                 FNA:0,2,main_alias\n\
                 FN:12,helper\n\
                 FNDA:0,helper\n\
                 FN:20,24,with,comma\n\
                 FNF:3\n\
                 FNH:1\n\
                 BRDA:5,e0,thrown,1\n\
                 BRDA:5,1,!enable,-\n\
                 BRF:2\n\
                 BRH:1\n\
                 MCDC:6,2,t,1,0,enable\n\
                 MCDC:6,2,f,0,0,enable\n\
                 MCDC:6,2,t,1,1,ready\n\
                 MRF:3\n\
                 MRH:2\n\
                 DA:3,2,d41d8cd98f00b204e9800998ecf8427e\n\
                 DA:4,0\n\
                 LF:2\n\
                 LH:1\n\
                 end_of_record\n";
    let coverage = lcov::read(input).expect("geninfo's grammar");
    let file = &coverage.files["/src/a.c"];
    assert_eq!(
        file.functions["main"],
        Function {
            line: line(3),
            end: Some(line(9)),
            count: 2
        }
    );
    assert_eq!(file.functions["main_alias"].count, 2);
    assert_eq!(
        file.functions["helper"],
        Function {
            line: line(12),
            end: None,
            count: 0
        }
    );
    assert_eq!(
        file.functions["with,comma"].end,
        Some(line(24)),
        "lcov's own pattern: an end where digits and a comma follow"
    );
    assert_eq!(
        file.branches[&Branch {
            line: line(5),
            block: 0,
            exception: true,
            branch: "thrown".to_owned()
        }],
        Some(1)
    );
    assert_eq!(file.branches_hit(), (1, 2));
    assert_eq!(file.conditions_hit(), (2, 3));
    assert_eq!(file.lines_hit(), (1, 2));
}

#[test]
fn what_lcov_s_own_reader_refuses_is_refused_with_its_line() {
    // Technique: one input per refusal of lcov's reader (lcovutil.pm,
    // `_read_info` and `define_function`, LCOV 2.3): a line numbered 0 in
    // DA, FN, BRDA and MCDC; FNL giving an index twice; FNA naming one
    // never given; an empty SF; a record it does not know; no section at
    // all; one function starting on two lines, in a section and across
    // two; functions of one start line ending on two; a condition given two
    // expressions, one of its group missing, and one without an expression.
    // Oracle: that reader's refusals, each an error unless a person passes
    // `--ignore-errors`.
    let section = |record: &str| format!("SF:a.py\n{record}\nend_of_record\n");
    for record in [
        "DA:0,1",
        "FN:0,f",
        "FN:3,0,f",
        "BRDA:0,0,0,1",
        "MCDC:0,1,t,1,0,x",
    ] {
        let error = refused(&section(record));
        assert_eq!(error.line, 2, "{record}");
        assert_eq!(error.refusal, Refusal::LineZero(record.to_owned()));
    }
    assert_eq!(
        refused(&section("FNL:0,3\nFNL:0,4")).refusal,
        Refusal::IndexTwice(0)
    );
    assert_eq!(
        refused(&section("FNA:7,1,f")).refusal,
        Refusal::UnknownFunction("FNA:7,1,f".to_owned())
    );
    assert_eq!(refused("SF:\nend_of_record\n").refusal, Refusal::Unnamed);
    assert_eq!(
        refused(&section("XY:1")).refusal,
        Refusal::Unknown("XY:1".to_owned())
    );
    let empty = refused("");
    assert_eq!((empty.line, empty.refusal), (0, Refusal::Empty));
    assert_eq!(refused("TN:x\n# nothing\n").refusal, Refusal::Empty);
    assert_eq!(
        refused(&section("FN:3,f\nFN:4,f")).refusal,
        Refusal::FunctionStartsTwice("f".to_owned(), 3, 4)
    );
    let across = refused("SF:a\nFN:3,f\nend_of_record\nSF:a\nFN:4,f\nend_of_record\n");
    assert_eq!(
        (across.line, across.refusal),
        (6, Refusal::FunctionStartsTwice("f".to_owned(), 3, 4))
    );
    assert_eq!(
        refused(&section("FNL:0,3,5\nFNA:0,1,f\nFNL:1,3,7\nFNA:1,1,g")).refusal,
        Refusal::EndsDisagree(3)
    );
    assert_eq!(
        refused(&section("MCDC:6,1,t,1,0,a\nMCDC:6,1,f,1,0,b")).refusal,
        Refusal::ExpressionsDisagree(6, 0)
    );
    assert_eq!(
        refused(&section("MCDC:6,3,t,1,0,a\nMCDC:6,3,t,1,2,c")).refusal,
        Refusal::ConditionsMissing(6, 3)
    );
    assert!(matches!(
        refused(&section("MCDC:6,1,t,1,0,")).refusal,
        Refusal::Malformed(..)
    ));
}

#[test]
fn a_line_numbered_0_is_refused_where_lcov_passes_it_too() {
    // Technique: a boundary lcov's own FNL pattern does not check. Oracle:
    // geninfo(1) -- a line number is the line a function starts on, and
    // lines are counted from 1.
    assert_eq!(
        refused("SF:a\nFNL:0,0\nend_of_record\n").refusal,
        Refusal::LineZero("FNL:0,0".to_owned())
    );
}

#[test]
fn every_refusal_says_its_line_and_what_is_wrong() {
    // Technique: equivalence partitioning over the refusals, each said once.
    // Oracle: the documented messages, a person's to read.
    let said = |input: &str| refused(input).to_string();
    assert_eq!(
        said("SF:a\nDA:x\nend_of_record\n"),
        "line 2 of the tracefile: \"DA:x\" is no DA record: geninfo(1) writes it as \
         DA:<line number>,<execution count>[,<checksum>]"
    );
    assert_eq!(
        said(""),
        "line 0 of the tracefile: it holds no source file's section, so no coverage at all"
    );
    for (input, message) in [
        (
            "XY:1\n",
            "\"XY:1\" is no record of geninfo(1)'s tracefile format",
        ),
        (
            "DA:1,1\n",
            "\"DA:1,1\" stands outside a source file's section: before its SF: or after its end_of_record",
        ),
        ("SF:\n", "SF: names no source file"),
        (
            "SF:a\nSF:b\n",
            "SF:b opens a section while the one of \"a\" is not ended by end_of_record",
        ),
        (
            "SF:a\nDA:0,1\n",
            "\"DA:0,1\" names line 0, where lines are counted from 1",
        ),
        (
            "SF:a\nFNL:1,1\nFNL:1,2\n",
            "FNL: gives the function index 1 a second time",
        ),
        (
            "SF:a\nFNA:1,1,f\n",
            "\"FNA:1,1,f\" counts a function no FNL: or FN: of its section gives",
        ),
        (
            "SF:a\n",
            "the tracefile ends inside the section of \"a\", which no end_of_record ends",
        ),
        (
            "SF:a\rb\n",
            "\"SF:a\\rb\" holds a carriage return within it, which no record of the format holds",
        ),
        (
            "SF:a\nFN:1,f\nFN:2,f\n",
            "the function \"f\" starts on line 1 and again on line 2",
        ),
        (
            "SF:a\nFNL:0,1,2\nFNA:0,0,f\nFNL:1,1,3\nFNA:1,0,g\nend_of_record\n",
            "the functions that start on line 1 end on different lines",
        ),
        (
            "SF:a\nMCDC:1,1,t,1,0,x\nMCDC:1,1,f,1,0,y\nend_of_record\n",
            "condition 0 of the decision on line 1 is given two expressions",
        ),
        (
            "SF:a\nMCDC:1,2,t,1,0,x\nend_of_record\n",
            "the decision on line 1 has 2 conditions, and not every one of them is given",
        ),
    ] {
        let error = refused(input);
        assert_eq!(error.refusal.to_string(), message, "{input:?}");
    }
}

#[test]
fn functions_starting_on_one_line_are_one_leader_with_each_name_its_alias() {
    // Technique: equivalence partitioning over functions sharing a start
    // line: two, ending on different lines -- two arrow functions a test
    // suite opens on one line. Oracle: lcov's model (`define_function`):
    // one function a start line, its names aliases, the latest end kept.
    let file = File {
        functions: [
            (
                "describe".to_owned(),
                Function {
                    line: line(1),
                    end: Some(line(9)),
                    count: 1,
                },
            ),
            (
                "it".to_owned(),
                Function {
                    line: line(1),
                    end: Some(line(4)),
                    count: 0,
                },
            ),
        ]
        .into(),
        ..File::default()
    };
    let coverage = Coverage {
        files: [("t.js".to_owned(), file)].into(),
    };
    let written = lcov::tracefile(&coverage).expect("writable");
    assert_eq!(
        written,
        "SF:t.js\nFNL:0,1,9\nFNA:0,1,describe\nFNA:0,0,it\nFNF:2\nFNH:1\nLF:0\nLH:0\nend_of_record\n"
    );
    let read = lcov::read(&written).expect("lcov's form");
    assert_eq!(read.files["t.js"].functions["it"].end, Some(line(9)));
}

#[test]
fn branches_named_by_numbers_are_written_in_their_numbers_order() {
    // Technique: boundary values of numbered names: 2 and 10, beside a name
    // of words and one with a leading zero. Oracle: gcc's and LLVM's
    // tracefiles, whose edges stand in the order of their numbers.
    let mut file = File::default();
    for name in ["10", "2", "!x", "02"] {
        file.branches.insert(
            Branch {
                line: line(1),
                block: 0,
                exception: false,
                branch: name.to_owned(),
            },
            Some(1),
        );
    }
    let written = lcov::tracefile(&Coverage {
        files: [("a.c".to_owned(), file)].into(),
    })
    .expect("writable");
    let names: Vec<&str> = written
        .lines()
        .filter_map(|record| record.strip_prefix("BRDA:1,0,"))
        .map(|rest| rest.rsplit_once(',').map_or(rest, |(name, _)| name))
        .collect();
    assert_eq!(names, ["02", "2", "10", "!x"]);
}

#[test]
fn a_file_cut_short_or_put_together_wrongly_is_refused() {
    // Technique: equivalence partitioning over a tracefile's structure: a
    // record before any SF, one after end_of_record, an SF inside a section,
    // a section never ended, a count FNDA gives a function no FN names, a
    // line that is no record at all, and a carriage return within a line
    // beside one that ends it. Oracle: geninfo(1)'s structure, a
    // section from SF to end_of_record.
    assert_eq!(
        refused("DA:1,1\n").refusal,
        Refusal::Outside("DA:1,1".to_owned())
    );
    assert_eq!(
        refused("end_of_record\n").refusal,
        Refusal::Outside("end_of_record".to_owned())
    );
    assert_eq!(
        refused("SF:a\nSF:b\n").refusal,
        Refusal::Unended("b".to_owned(), "a".to_owned())
    );
    let cut = refused("SF:a\nDA:1,1\n");
    assert_eq!(
        (cut.line, cut.refusal),
        (2, Refusal::Unterminated("a".to_owned()))
    );
    assert_eq!(
        refused("SF:a\nFNDA:1,f\nend_of_record\n").refusal,
        Refusal::UnknownFunction("FNDA:1,f".to_owned())
    );
    assert_eq!(
        refused("SF:a\nnonsense\nend_of_record\n").refusal,
        Refusal::Unknown("nonsense".to_owned())
    );
    assert_eq!(
        refused("SF:a\rb\nend_of_record\n").refusal,
        Refusal::CarriageReturn("SF:a\rb".to_owned()),
        "a carriage return within a line, where a reader could only keep it in a path"
    );
    assert!(
        lcov::read("SF:a\r\nDA:1,1\r\nend_of_record\r\n").is_ok(),
        "one before a line feed ends the line"
    );
}

#[test]
fn a_field_that_is_no_number_or_no_form_of_its_record_is_refused() {
    // Technique: boundary values and partitions of each record's fields: a
    // sign, a space, a count past 2^64, a missing field, a sense that is
    // neither t nor f, an index outside its group, an empty checksum and a
    // summary that is no number. Oracle: geninfo(1)'s forms, each field
    // digits where it is a number.
    for record in [
        "DA:+1,1",
        "DA:1, 1",
        "DA:1,18446744073709551616",
        "DA:1",
        "DA:1,1,",
        "DA:1,1,with space",
        "FNL:0",
        "FNL:0,1,2,3",
        "FNA:0,1",
        "FN:x,f",
        "FN:1,",
        "FNDA:x,f",
        "FNDA:1,",
        "BRDA:1,0,0",
        "BRDA:1,x,0,1",
        "BRDA:1,0,0,?",
        "MCDC:1,2,x,1,0,e",
        "MCDC:1,2,t,1,2,e",
        "MCDC:1,2,t,1,0",
        "VER:",
        "LF:many",
    ] {
        let input = format!("SF:a\nFNL:0,1\n{record}\nend_of_record\n");
        let error = refused(&input);
        assert!(
            matches!(error.refusal, Refusal::Malformed(..)),
            "{record}: {}",
            atomos_error::said(&error)
        );
        assert_eq!(error.line, 3, "{record}");
    }
}

#[test]
fn a_file_given_twice_and_a_line_given_twice_are_joined_by_their_higher_count() {
    // Technique: equivalence partitioning over repetition: one file in two
    // sections (two tests' names), one line twice in a section, one
    // function twice in a section, once with its end, and one branch three
    // times, never evaluated between two counts. Oracle: the join's
    // definition (the crate's documentation): the higher count, and a count
    // above never evaluated.
    let coverage = lcov::read(
        "TN:first\nSF:a\nDA:1,3\nDA:2,0\nend_of_record\n\
         TN:second\nSF:a\nDA:2,5\nDA:2,1\nend_of_record\n",
    )
    .expect("two sections");
    let lines: Vec<(u32, u64)> = coverage.files["a"]
        .lines
        .iter()
        .map(|(number, count)| (number.get(), *count))
        .collect();
    assert_eq!(lines, [(1, 3), (2, 5)]);
    let twice = lcov::read("SF:a\nFN:4,f\nFNDA:2,f\nFN:4,9,f\nFNDA:7,f\nend_of_record\n")
        .expect("one function twice");
    assert_eq!(
        twice.files["a"].functions["f"],
        Function {
            line: line(4),
            end: Some(line(9)),
            count: 7
        },
        "a function given twice on its line: its end where one gives it, its higher count"
    );
    let branch = lcov::read("SF:a\nBRDA:3,0,0,2\nBRDA:3,0,0,-\nBRDA:3,0,0,1\nend_of_record\n")
        .expect("one branch three times");
    let taken: Vec<Option<u64>> = branch.files["a"].branches.values().copied().collect();
    assert_eq!(
        taken,
        [Some(2)],
        "a branch given thrice: one branch, its higher count"
    );
}

#[test]
fn the_tracefile_is_written_in_geninfo_s_order_with_its_summaries() {
    // Technique: a golden of a small coverage holding every kind, a
    // function with its end and one without. Oracle: geninfo(1)'s order --
    // functions in LCOV 2.2's form, branches, conditions, lines -- each with
    // its summary counted, and FNL's end only where it is known.
    let mut file = File::default();
    file.lines.insert(line(2), 4);
    file.lines.insert(line(3), 0);
    file.functions.insert(
        "main".to_owned(),
        Function {
            line: line(1),
            end: Some(line(4)),
            count: 1,
        },
    );
    file.functions.insert(
        "unended".to_owned(),
        Function {
            line: line(3),
            end: None,
            count: 0,
        },
    );
    file.branches.insert(
        Branch {
            line: line(2),
            block: 0,
            exception: false,
            branch: "0".to_owned(),
        },
        Some(4),
    );
    file.branches.insert(
        Branch {
            line: line(2),
            block: 0,
            exception: true,
            branch: "1".to_owned(),
        },
        None,
    );
    file.conditions.insert(
        Condition {
            line: line(2),
            group: 1,
            index: 0,
            to_true: true,
            expression: "x".to_owned(),
        },
        1,
    );
    let coverage = Coverage {
        files: [("src/m.c".to_owned(), file)].into(),
    };
    assert_eq!(
        lcov::tracefile(&coverage).expect("writable"),
        "SF:src/m.c\nFNL:0,1,4\nFNA:0,1,main\nFNL:1,3\nFNA:1,0,unended\nFNF:2\nFNH:1\nBRDA:2,0,0,4\nBRDA:2,e0,1,-\n\
         BRF:2\nBRH:1\nMCDC:2,1,t,1,0,x\nMRF:1\nMRH:1\nDA:2,4\nDA:3,0\nLF:2\nLH:1\nend_of_record\n"
    );
}

#[test]
fn a_text_no_record_can_hold_is_refused_by_the_writer() {
    // Technique: equivalence partitioning over what a line cannot hold: a
    // line feed in a path, white space ending a name that ends its record,
    // an empty path and an empty name. Oracle: the reader -- each would
    // read back as something else.
    let with = |path: &str, name: &str| Coverage {
        files: [(
            path.to_owned(),
            File {
                functions: [(
                    name.to_owned(),
                    Function {
                        line: line(1),
                        end: None,
                        count: 0,
                    },
                )]
                .into(),
                ..File::default()
            },
        )]
        .into(),
    };
    for (path, name) in [
        ("a\nb", "f"),
        ("a", "f "),
        ("", "f"),
        ("a", ""),
        ("a\r", "f"),
    ] {
        assert!(
            lcov::tracefile(&with(path, name)).is_err(),
            "{path:?} {name:?}"
        );
    }
}

/// A coverage of one to three files, each holding any lines, functions,
/// branches and conditions a tracefile can hold as lcov reads one: the
/// functions of one start line ending alike, and every condition of a
/// decision given, each with one expression.
fn any_coverage_a_tracefile_holds() -> impl Strategy<Value = Coverage> {
    let text = "[a-z,!=()]{1,6}";
    let file = (
        proptest::collection::btree_map(1u32..40, any::<u64>(), 0..6),
        proptest::collection::btree_map(text, (1u32..40, any::<u64>()), 0..4),
        proptest::collection::btree_map(1u32..40, proptest::option::of(1u32..40), 0..40),
        proptest::collection::btree_map(
            (1u32..40, 0u32..3, any::<bool>(), text),
            proptest::option::of(any::<u64>()),
            0..4,
        ),
        proptest::collection::btree_map((1u32..40, 1u32..4, any::<bool>()), any::<u64>(), 0..3),
    )
        .prop_map(|(lines, functions, ends, branches, decisions)| File {
            lines: lines
                .into_iter()
                .map(|(number, count)| (line(number), count))
                .collect(),
            functions: functions
                .into_iter()
                .map(|(name, (start, count))| {
                    (
                        name,
                        Function {
                            line: line(start),
                            end: ends.get(&start).copied().flatten().map(line),
                            count,
                        },
                    )
                })
                .collect(),
            branches: branches
                .into_iter()
                .map(|((number, block, exception, branch), taken)| {
                    (
                        Branch {
                            line: line(number),
                            block,
                            exception,
                            branch,
                        },
                        taken,
                    )
                })
                .collect(),
            conditions: decisions
                .into_iter()
                .flat_map(|((number, group, to_true), taken)| {
                    (0..group).map(move |index| {
                        (
                            Condition {
                                line: line(number),
                                group,
                                index,
                                to_true,
                                expression: format!("c{number}x{index}"),
                            },
                            taken,
                        )
                    })
                })
                .collect(),
        });
    proptest::collection::btree_map("[a-z/]{1,8}[a-z]", file, 1..4)
        .prop_map(|files| Coverage { files })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn what_the_writer_writes_the_reader_reads_back_as_it_was(coverage in any_coverage_a_tracefile_holds()) {
        // Technique: property, a round trip over any coverage a tracefile
        // can hold. Oracle: the reader, an implementation of geninfo(1)'s
        // grammar of its own.
        let written = lcov::tracefile(&coverage).expect("writable");
        prop_assert_eq!(lcov::read(&written).expect("read back"), coverage);
    }

    #[test]
    fn the_reader_answers_every_input_with_a_coverage_or_a_refusal(input in "(SF:a\r?\n|DA:[0-9,]{0,5}\n|FNL:[0-9,]{0,5}\n|FNA:[0-9a-z,\r]{0,6}\n|FN:[0-9a-z,]{0,5}\n|end_of_record\n|BRDA:[0-9e,-]{0,8}\n|MCDC:[0-9tfx,]{0,10}\n|[A-Z]{1,4}:[0-9]{0,3}\n){0,12}") {
        // Technique: property, totality over sequences of the grammar's
        // pieces. Oracle: a reader is total -- it returns, and a coverage
        // it returns writes and reads back as itself.
        if let Ok(coverage) = lcov::read(&input) {
            let written = lcov::tracefile(&coverage).expect("what was read is writable");
            prop_assert_eq!(lcov::read(&written).expect("read back"), coverage);
        }
    }
}
