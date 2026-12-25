// SPDX-License-Identifier: Apache-2.0

//! The join of two coverages (roadmap M3.155): a merge that obeys the laws
//! of a join -- commutative, associative and idempotent -- so that the
//! coverage of a run is the same however its machines' records arrive, and
//! a record read twice counts once.

mod common;

use atomos_code_coverage::{Branch, Condition, Coverage, File, Function};
use proptest::prelude::*;

use common::line;

/// Any coverage of up to two files, from a small set of paths, lines,
/// names, branches and conditions, so that two drawn share some.
fn any_coverage_of_shared_parts() -> impl Strategy<Value = Coverage> {
    let file = (
        proptest::collection::btree_map(1u32..8, 0u64..5, 0..6),
        proptest::collection::btree_map(
            "[fg]",
            (1u32..8, proptest::option::of(1u32..8), 0u64..5),
            0..2,
        ),
        proptest::collection::btree_map(
            (1u32..8, 0u32..2, any::<bool>(), "[01]"),
            proptest::option::of(0u64..5),
            0..3,
        ),
        proptest::collection::btree_map(
            (1u32..8, 1u32..3, 0u32..2, any::<bool>(), "[xy]"),
            0u64..5,
            0..3,
        ),
    )
        .prop_map(|(lines, functions, branches, conditions)| File {
            lines: lines
                .into_iter()
                .map(|(number, count)| (line(number), count))
                .collect(),
            functions: functions
                .into_iter()
                .map(|(name, (start, end, count))| {
                    (
                        name,
                        Function {
                            line: line(start),
                            end: end.map(line),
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
            conditions: conditions
                .into_iter()
                .map(|((number, group, index, to_true, expression), taken)| {
                    (
                        Condition {
                            line: line(number),
                            group,
                            index,
                            to_true,
                            expression,
                        },
                        taken,
                    )
                })
                .collect(),
        });
    proptest::collection::btree_map("[ab]", file, 0..3).prop_map(|files| Coverage { files })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn the_join_is_commutative(a in any_coverage_of_shared_parts(), b in any_coverage_of_shared_parts()) {
        // Technique: property. Oracle: the law, a.b = b.a.
        prop_assert_eq!(a.join(&b), b.join(&a));
    }

    #[test]
    fn the_join_is_associative(a in any_coverage_of_shared_parts(), b in any_coverage_of_shared_parts(), c in any_coverage_of_shared_parts()) {
        // Technique: property. Oracle: the law, (a.b).c = a.(b.c).
        prop_assert_eq!(a.join(&b).join(&c), a.join(&b.join(&c)));
    }

    #[test]
    fn the_join_is_idempotent(a in any_coverage_of_shared_parts()) {
        // Technique: property. Oracle: the law, a.a = a.
        prop_assert_eq!(a.join(&a), a);
    }

    #[test]
    fn a_line_ran_in_the_join_exactly_where_it_ran_in_either(a in any_coverage_of_shared_parts(), b in any_coverage_of_shared_parts()) {
        // Technique: property. Oracle: what a join means for whether a line
        // ran -- exact, the union of what ran -- beside its count, the
        // higher.
        let joined = a.join(&b);
        for (path, file) in &joined.files {
            for (number, count) in &file.lines {
                let said = |coverage: &Coverage| {
                    coverage.files.get(path).and_then(|file| file.lines.get(number)).copied()
                };
                prop_assert_eq!(Some(*count), said(&a).max(said(&b)));
                prop_assert_eq!(*count > 0, said(&a).unwrap_or(0) > 0 || said(&b).unwrap_or(0) > 0);
            }
        }
    }
}

#[test]
fn two_records_joined_keep_each_part_either_names_with_its_higher_count() {
    // Technique: equivalence partitioning over what two records share: a
    // file both hold, one only the second holds, and within the shared file
    // a function, a branch and a condition both name. Oracle: the join's
    // definition (the crate's documentation): a function's earlier start,
    // later end and higher count; a branch's count above never evaluated; a
    // condition's higher count.
    let branch = Branch {
        line: line(2),
        block: 0,
        exception: false,
        branch: "0".to_owned(),
    };
    let condition = Condition {
        line: line(2),
        group: 1,
        index: 0,
        to_true: true,
        expression: "x".to_owned(),
    };
    let file = |start: u32, end: Option<u32>, count: u64, taken: Option<u64>| File {
        lines: [(line(2), count)].into(),
        functions: [(
            "f".to_owned(),
            Function {
                line: line(start),
                end: end.map(line),
                count,
            },
        )]
        .into(),
        branches: [(branch.clone(), taken)].into(),
        conditions: [(condition.clone(), count)].into(),
    };
    let first = Coverage {
        files: [("a".to_owned(), file(1, Some(5), 3, None))].into(),
    };
    let second = Coverage {
        files: [
            ("a".to_owned(), file(2, Some(9), 1, Some(4))),
            ("b".to_owned(), File::default()),
        ]
        .into(),
    };
    let joined = first.join(&second);
    assert_eq!(
        joined.files.keys().collect::<Vec<_>>(),
        ["a", "b"],
        "every file either holds"
    );
    let a = &joined.files["a"];
    assert_eq!(a.lines[&line(2)], 3);
    assert_eq!(
        a.functions["f"],
        Function {
            line: line(1),
            end: Some(line(9)),
            count: 3
        }
    );
    assert_eq!(a.branches[&branch], Some(4));
    assert_eq!(a.conditions[&condition], 3);
}

#[test]
fn a_file_renamed_onto_another_s_path_is_joined_with_it_and_one_given_no_path_left_out() {
    // Technique: equivalence partitioning over a renaming: a path kept, two
    // paths onto one, and one given none. Oracle: the documented meaning --
    // a repository's path for what a machine's path held.
    let file = |number: u32, count: u64| File {
        lines: [(line(number), count)].into(),
        ..File::default()
    };
    let coverage = Coverage {
        files: [
            ("/opt/app/a.py".to_owned(), file(1, 1)),
            ("/srv/app/a.py".to_owned(), file(2, 0)),
            ("/usr/lib/python3/x.py".to_owned(), file(3, 1)),
        ]
        .into(),
    };
    let renamed = coverage.renamed(|path| {
        path.strip_suffix("a.py")
            .filter(|directory| directory.ends_with("/app/"))
            .map(|_| "app/a.py".to_owned())
    });
    assert_eq!(renamed.files.len(), 1);
    assert_eq!(renamed.files["app/a.py"].lines_hit(), (1, 2));
}
