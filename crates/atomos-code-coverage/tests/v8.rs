// SPDX-License-Identifier: Apache-2.0

//! V8's coverage read and turned into lines and functions (roadmap M3.155,
//! decision 0277 §9).
//!
//! `fixtures/v8/coverage-1-2-0.json` is a coverage file in the form Node.js
//! writes into `NODE_V8_COVERAGE` -- `result`, `timestamp` and
//! `source-map-cache` -- of `fixtures/v8/server.js` after one request for
//! the latest reading, its ranges where V8 places them: the function's
//! own, the rest of the `then` block after its `return`, the `else` block,
//! and an arrow function never called; and a script of Node.js's own.

mod common;

use atomos_code_coverage::v8::{self, FunctionCoverage, Range, Script};
use atomos_code_coverage::{Function, lcov};
use proptest::prelude::*;

use common::line;

/// The fixture's source.
const SOURCE: &str = include_str!("fixtures/v8/server.js");

#[test]
fn a_request_s_path_through_the_service_is_what_the_lines_count() {
    // Technique: a fixture whose path is known by construction. Oracle: the
    // request for the latest reading -- it ran the function and its `then`
    // branch (lines 4 to 7), never the `else` (8 and 9); every other line
    // ran with the module; the arrow function was never called.
    let profile =
        v8::read(include_bytes!("fixtures/v8/coverage-1-2-0.json")).expect("V8's coverage");
    assert_eq!(profile.scripts.len(), 2);
    let script = &profile.scripts[0];
    assert_eq!(
        v8::path(&script.url).as_deref(),
        Some("/opt/readings/server.js")
    );
    let file = v8::file(script, SOURCE).expect("its source");
    let lines: Vec<(u32, u64)> = file
        .lines
        .iter()
        .map(|(number, count)| (number.get(), *count))
        .collect();
    assert_eq!(
        lines,
        [
            (1, 1),
            (2, 1),
            (4, 1),
            (5, 1),
            (6, 1),
            (7, 1),
            (8, 0),
            (9, 0),
            (10, 1),
            (12, 1)
        ]
    );
    let column = SOURCE
        .lines()
        .nth(11)
        .and_then(|text| text.find("() =>"))
        .expect("the arrow")
        + 1;
    assert_eq!(
        file.functions,
        [
            (
                "answer".to_owned(),
                Function {
                    line: line(4),
                    end: Some(line(10)),
                    count: 1
                }
            ),
            (
                format!("(anonymous)@12:{column}"),
                Function {
                    line: line(12),
                    end: Some(line(12)),
                    count: 0
                }
            ),
        ]
        .into()
    );
    let tracefile = lcov::tracefile(&atomos_code_coverage::Coverage {
        files: [("server.js".to_owned(), file)].into(),
    })
    .expect("writable");
    assert!(tracefile.contains("LF:10\nLH:8\n"), "{tracefile}");
}

#[test]
fn only_a_file_s_url_names_a_path() {
    // Technique: equivalence partitioning over URLs: a file's, one with its
    // characters percent-encoded, Node.js's own, one compiled from a string
    // (empty), a relative file URL, broken escapes, and an encoded slash
    // and NUL. Oracle: RFC 8089's `file` scheme, an absolute path after the
    // empty authority, and Node.js's `fileURLToPath`, which refuses the
    // last two.
    assert_eq!(v8::path("file:///a/b.js").as_deref(), Some("/a/b.js"));
    assert_eq!(
        v8::path("file:///a%20b/%C3%A9.js").as_deref(),
        Some("/a b/\u{e9}.js")
    );
    assert_eq!(v8::path("node:internal/main/run_main_module"), None);
    assert_eq!(v8::path(""), None);
    assert_eq!(v8::path("file://host/a.js"), None);
    assert_eq!(v8::path("file:///a%2"), None);
    assert_eq!(v8::path("file:///a%zz"), None);
    assert_eq!(v8::path("file:///a%+f"), None, "two hexadecimal digits");
    assert_eq!(
        v8::path("file:///a%2Fb"),
        None,
        "an encoded slash, as Node.js"
    );
    assert_eq!(v8::path("file:///a%00"), None, "an encoded NUL, as Node.js");
}

#[test]
fn a_file_url_is_read_as_rfc_8089_reads_it() {
    // Technique: equivalence partitioning over what RFC 8089 reads that
    // the splitter before atomos-uri did not: `localhost`, which the URL
    // standard makes the empty host, a URL without an authority and a
    // scheme in capitals; another host as an IPv6 literal, read as one
    // and refused as no host of this machine; a query and a fragment,
    // which a path holds escaped; and a path that is no UTF-8. Oracle: RFC
    // 8089 section 2 and Node.js's `fileURLToPath`.
    for url in ["file://localhost/a.js", "file:/a.js", "FILE:///a.js"] {
        assert_eq!(v8::path(url).as_deref(), Some("/a.js"), "{url}");
    }
    assert_eq!(v8::path("file://[::1]/a.js"), None, "another host");
    assert_eq!(v8::path("file:///a.mjs?v=1"), None, "a query");
    assert_eq!(v8::path("file:///a.js#x"), None, "a fragment");
    assert_eq!(
        v8::path("file:///a%3Fb%23c.js").as_deref(),
        Some("/a?b#c.js")
    );
    assert_eq!(v8::path("file:///a%FF.js"), None, "no UTF-8");
}

#[test]
fn offsets_count_utf_16_code_units_as_a_javascript_string_does() {
    // Technique: boundary values over characters of one, two and four
    // bytes of UTF-8 -- one and two UTF-16 code units -- before a range.
    // Oracle: ECMAScript's source text, a sequence of UTF-16 code units.
    let source = "a = '\u{e9}\u{1F600}';\nb();\n";
    // `b();` starts after 5 + 1 + 2 + 2 code units of line 1 and its line
    // feed: at 11.
    let script = Script {
        url: "file:///x.js".to_owned(),
        functions: vec![
            FunctionCoverage {
                name: String::new(),
                ranges: vec![Range {
                    start: 0,
                    end: 16,
                    count: 1,
                }],
            },
            FunctionCoverage {
                name: String::new(),
                ranges: vec![Range {
                    start: 11,
                    end: 15,
                    count: 0,
                }],
            },
        ],
    };
    let file = v8::file(&script, source).expect("fits");
    assert_eq!(file.lines[&line(1)], 1);
    assert_eq!(file.lines[&line(2)], 0);
    assert!(file.functions.contains_key("(anonymous)@2:1"));
}

#[test]
fn a_range_past_the_source_s_end_says_the_source_is_not_the_one_that_ran() {
    // Technique: a boundary: a range ending one code unit past the source.
    // Oracle: the source's length in UTF-16 code units.
    let script = Script {
        url: "file:///x.js".to_owned(),
        functions: vec![FunctionCoverage {
            name: "f".to_owned(),
            ranges: vec![Range {
                start: 0,
                end: 4,
                count: 1,
            }],
        }],
    };
    assert!(v8::file(&script, "f();").is_ok());
    let unmatched = v8::file(&script, "f()").expect_err("past its end");
    assert_eq!((unmatched.offset, unmatched.length), (4, 3));
}

#[test]
fn a_line_that_ends_one_block_and_begins_another_counts_what_encloses_both() {
    // Technique: equivalence partitioning over a line's place among ranges:
    // inside a block, ending a block and beginning another, and blank.
    // Oracle: the innermost range around all of a line's text.
    let source = "if (x) {\n  a();\n} else {\n  b();\n}\n\n";
    let end = 35;
    let script = Script {
        url: "file:///x.js".to_owned(),
        functions: vec![FunctionCoverage {
            name: String::new(),
            ranges: vec![
                Range {
                    start: 0,
                    end,
                    count: 1,
                },
                Range {
                    start: 7,
                    end: 17,
                    count: 0,
                },
            ],
        }],
    };
    let file = v8::file(&script, source).expect("fits");
    let lines: Vec<(u32, u64)> = file
        .lines
        .iter()
        .map(|(number, count)| (number.get(), *count))
        .collect();
    assert_eq!(lines, [(1, 1), (2, 0), (3, 1), (4, 1), (5, 1)]);
    assert!(file.functions.is_empty(), "the top level is no function");
}

#[test]
fn a_function_named_twice_in_a_file_is_told_apart_by_its_place() {
    // Technique: equivalence partitioning over names: one name given to two
    // functions. Oracle: the documented naming, `<name>@<line>:<column>`
    // for the second.
    let source = "function h() {}\nfunction h() {}\n";
    let function = |start| FunctionCoverage {
        name: "h".to_owned(),
        ranges: vec![Range {
            start,
            end: start + 15,
            count: 1,
        }],
    };
    let script = Script {
        url: "file:///x.js".to_owned(),
        functions: vec![function(0), function(16)],
    };
    let file = v8::file(&script, source).expect("fits");
    let names: Vec<&str> = file.functions.keys().map(String::as_str).collect();
    assert_eq!(names, ["h", "h@2:1"]);
}

#[test]
fn what_is_not_the_protocol_s_coverage_is_refused() {
    // Technique: equivalence partitioning over the protocol's types: a
    // member missing, a negative count, a function without a range, a range
    // ending before it starts, and what is no JSON. Oracle: the Chrome
    // DevTools Protocol's Profiler domain, every member required, offsets
    // and counts integers.
    let script = |function: &str| {
        format!(
            r#"{{"result":[{{"scriptId":"1","url":"file:///a.js","functions":[{function}]}}]}}"#
        )
    };
    for input in [
        r#"{"result":[{"url":"file:///a.js","functions":[]}]}"#.to_owned(),
        script(
            r#"{"functionName":"f","ranges":[{"startOffset":0,"endOffset":1,"count":-1}],"isBlockCoverage":true}"#,
        ),
        script(r#"{"functionName":"f","ranges":[{"startOffset":0,"endOffset":1,"count":1}]}"#),
        "not json".to_owned(),
        "{}".to_owned(),
    ] {
        assert!(
            matches!(v8::read(input.as_bytes()), Err(v8::Error::Malformed { .. })),
            "{input}"
        );
    }
    for (function, what) in [
        (
            r#"{"functionName":"f","ranges":[],"isBlockCoverage":true}"#,
            "without a range",
        ),
        (
            r#"{"functionName":"f","ranges":[{"startOffset":5,"endOffset":1,"count":1}],"isBlockCoverage":true}"#,
            "with a range that ends before it starts",
        ),
    ] {
        let error = v8::read(script(function).as_bytes()).expect_err("unfit");
        assert!(
            matches!(&error, v8::Error::Unfit { what: said, .. } if *said == what),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn every_line_terminator_of_ecmascript_ends_a_line() {
    // Technique: equivalence partitioning over ECMAScript's line
    // terminators: a carriage return alone, a carriage return and a line
    // feed, the line separator, the paragraph separator and a line feed.
    // Oracle: ECMA-262's LineTerminatorSequence, each one line's end.
    let source = "a();\rb();\r\nc();\u{2028}d();\u{2029}e();\n";
    let range = |start, end, count| Range { start, end, count };
    let script = Script {
        url: "file:///x.js".to_owned(),
        functions: vec![
            FunctionCoverage {
                name: String::new(),
                ranges: vec![range(0, 26, 1)],
            },
            FunctionCoverage {
                name: String::new(),
                ranges: vec![range(11, 15, 0)],
            },
            FunctionCoverage {
                name: String::new(),
                ranges: vec![range(21, 25, 0)],
            },
        ],
    };
    let file = v8::file(&script, source).expect("fits");
    let lines: Vec<(u32, u64)> = file
        .lines
        .iter()
        .map(|(number, count)| (number.get(), *count))
        .collect();
    assert_eq!(lines, [(1, 1), (2, 1), (3, 0), (4, 1), (5, 0)]);
    let names: Vec<&str> = file.functions.keys().map(String::as_str).collect();
    assert_eq!(names, ["(anonymous)@3:1", "(anonymous)@5:1"]);
}

#[test]
fn a_byte_order_mark_is_not_counted_as_node_js_takes_it_off() {
    // Technique: a boundary of the source: a byte order mark before its
    // first character. Oracle: Node.js's loaders, which take the mark off
    // before V8 compiles -- the script's top level then spans the rest.
    let script = Script {
        url: "file:///x.js".to_owned(),
        functions: vec![FunctionCoverage {
            name: String::new(),
            ranges: vec![Range {
                start: 0,
                end: 5,
                count: 1,
            }],
        }],
    };
    let file = v8::file(&script, "\u{feff}f();\n").expect("fits without the mark");
    assert_eq!(file.lines[&line(1)], 1);
    assert!(
        file.functions.is_empty(),
        "the top level, as without the mark"
    );
}

#[test]
fn a_function_is_placed_on_its_line_even_where_that_line_is_blank() {
    // Technique: boundary values of a place: a function whose range begins
    // on a blank line, and one with no range at all. Oracle: the source's
    // lines, counted as ECMAScript counts them; a function without a range
    // has no place and is not one.
    let source = "a\n\n  b\n";
    let script = Script {
        url: "file:///x.js".to_owned(),
        functions: vec![
            FunctionCoverage {
                name: "g".to_owned(),
                ranges: vec![Range {
                    start: 2,
                    end: 6,
                    count: 1,
                }],
            },
            FunctionCoverage {
                name: "none".to_owned(),
                ranges: Vec::new(),
            },
        ],
    };
    let file = v8::file(&script, source).expect("fits");
    assert_eq!(
        file.functions,
        [(
            "g".to_owned(),
            Function {
                line: line(2),
                end: Some(line(3)),
                count: 1
            }
        )]
        .into()
    );
}

#[test]
fn a_name_another_function_already_has_is_made_its_own() {
    // Technique: equivalence partitioning over names taken: a name given
    // again at a place whose name a method's key already took, and names a
    // report cannot write -- a line feed, white space at the end. Oracle:
    // the documented naming: each function its own name, every name one a
    // tracefile and Cobertura's XML hold.
    let line_of = |at: u64| Range {
        start: at * 15,
        end: at * 15 + 14,
        count: 1,
    };
    let function_at = |name: &str, at| FunctionCoverage {
        name: name.to_owned(),
        ranges: vec![line_of(at)],
    };
    let script = Script {
        url: "file:///x.js".to_owned(),
        functions: vec![
            function_at("h", 0),
            function_at("h@3:1", 1),
            function_at("h", 2),
            function_at("a\nb", 3),
            function_at("c ", 4),
        ],
    };
    let source = "function h(){}\n".repeat(5);
    let file = v8::file(&script, &source).expect("fits");
    let names: Vec<&str> = file.functions.keys().map(String::as_str).collect();
    assert_eq!(names, ["a\\u{a}b", "c\\u{20}", "h", "h@3:1", "h@3:1#2"]);
    let coverage = atomos_code_coverage::Coverage {
        files: [("x.js".to_owned(), file)].into(),
    };
    assert!(lcov::tracefile(&coverage).is_ok());
    assert!(atomos_code_coverage::cobertura::document(&coverage, "v", 0).is_ok());
}

#[test]
fn every_error_says_what_is_wrong() {
    // Technique: equivalence partitioning over the errors, each said once.
    // Oracle: the documented messages, a person's to read.
    let unmatched = v8::file(
        &Script {
            url: "file:///x.js".to_owned(),
            functions: vec![FunctionCoverage {
                name: "f".to_owned(),
                ranges: vec![Range {
                    start: 0,
                    end: 9,
                    count: 1,
                }],
            }],
        },
        "f();",
    )
    .expect_err("past its end");
    assert_eq!(
        unmatched.to_string(),
        "the coverage of \"file:///x.js\" reaches offset 9, past the end of its source at 4: the \
         source is not the one that ran"
    );
    let unfit = v8::read(
        br#"{"result":[{"scriptId":"1","url":"u","functions":[{"functionName":"f","ranges":[],"isBlockCoverage":true}]}]}"#,
    )
    .expect_err("unfit");
    assert_eq!(
        unfit.to_string(),
        "the coverage of \"u\" has a function \"f\" without a range"
    );
    let malformed = v8::read(b"[]").expect_err("malformed");
    assert!(
        atomos_error::said(&malformed).starts_with("not V8's coverage as Node.js writes it: "),
        "{}",
        atomos_error::said(&malformed)
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_line_counts_what_the_innermost_range_around_all_of_its_text_counts(
        source in "[a-z{}();\n ]{0,40}",
        ranges in proptest::collection::vec((0u64..45, 0u64..45, 0u64..3), 1..6),
    ) {
        // Technique: property over any source and any ranges, nested or
        // not. Oracle: a model by brute force -- for each line that holds
        // text, of every range around all of it the one that starts last,
        // then ends first, then V8 gave last -- the innermost where ranges
        // nest, as V8's do; a blank line counts nothing.
        let ranges: Vec<Range> = ranges
            .iter()
            .map(|(a, b, count)| Range { start: *a.min(b), end: *a.max(b), count: *count })
            .collect();
        let script = Script {
            url: "file:///x.js".to_owned(),
            functions: vec![FunctionCoverage { name: "f".to_owned(), ranges: ranges.clone() }],
        };
        let Ok(file) = v8::file(&script, &source) else {
            prop_assert!(ranges.iter().any(|range| range.end > u64::try_from(source.len()).expect("short")));
            return Ok(());
        };
        let mut expected = std::collections::BTreeMap::new();
        let mut start = 0u64;
        for (index, text) in source.split('\n').enumerate() {
            let length = u64::try_from(text.len()).expect("short");
            if let (Some(first), Some(last)) = (text.find(|c: char| c != ' '), text.rfind(|c: char| c != ' ')) {
                let (from, to) = (start + u64::try_from(first).expect("short"), start + u64::try_from(last).expect("short") + 1);
                let innermost = ranges
                    .iter()
                    .enumerate()
                    .filter(|(_, range)| range.start <= from && range.end >= to)
                    .max_by_key(|(order, range)| (range.start, std::cmp::Reverse(range.end), *order));
                if let Some((_, range)) = innermost {
                    expected.insert(u32::try_from(index + 1).expect("short"), range.count);
                }
            }
            start += length + 1;
        }
        let counted: std::collections::BTreeMap<u32, u64> =
            file.lines.iter().map(|(number, count)| (number.get(), *count)).collect();
        prop_assert_eq!(counted, expected);
    }
}
