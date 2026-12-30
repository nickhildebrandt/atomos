// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/parser-test.cc), by Christian Persch, under the
// LGPL-3.0-or-later, conveyed under the GPL-3.0-or-later as section 2 of the
// LGPL lets; the notice is in this crate's ATTRIBUTION.md; changed for atomos
// as docs/desktop/ports/terminal.md records.

//! VTE's parser test, case by case, through the parser's public interface;
//! the cases of the parser's private parts stand beside them (`argument`,
//! `string`, `charset`, `builder`, `tokeniser`). The tables of known
//! sequences, VTE 0.80.1's parser-seq.py's and this crate's own added
//! sequences', each with the command it codes for, are in
//! `common/sequences.rs`, which the sequences' tests share.

mod common;

use atomos_terminal_emulator::parser::{
    ARGUMENTS_MAX, Command, Introducer, Kind, Parser, STRING_MAX, Sequence, SequenceBuilder,
    StringTerminator, first_intermediate, later_intermediates, packed, packed_escape,
    parameter_character, without_parameter_character,
};
use proptest::prelude::{any, prop, proptest};

use common::sequences::{CONTROL, CSI, DCS, ESCAPE, SCI};

/// Feeds every character of `text`; what the last completed.
fn feed(parser: &mut Parser, text: &str) -> Kind {
    let mut kind = Kind::None;
    for character in text.chars() {
        kind = parser.feed(character);
    }
    kind
}

/// Feeds the sequence `builder` writes, C1 if `c1`.
fn feed_built(parser: &mut Parser, builder: &SequenceBuilder, c1: bool) -> Kind {
    feed(parser, &builder.to_text(c1))
}

/// The sequence parsed is the one built: its kind and its final (VTE's
/// `assert_equal`).
fn assert_equal(builder: &SequenceBuilder, sequence: &Sequence) {
    assert_eq!(sequence.kind(), builder.kind());
    assert_eq!(sequence.terminator(), builder.terminator());
}

/// The sequence parsed is the one built, its parameters too; a last
/// parameter left at its default may be lost (VTE's `assert_equal_full`).
fn assert_equal_full(builder: &SequenceBuilder, sequence: &Sequence) {
    assert_equal(builder, sequence);
    if matches!(sequence.kind(), Kind::Csi | Kind::Dcs) {
        let built = builder.arguments();
        if built.len() != sequence.size() {
            assert_eq!(built.len(), sequence.size() + 1);
            assert!(built.last().is_some_and(|last| last.is_default()));
        }
        for (index, argument) in built.iter().enumerate().take(sequence.size()) {
            assert_eq!(
                argument.value(-1),
                sequence.param(index, -1),
                "parameter {index}"
            );
        }
    }
}

/// A character of the ASCII range by its code.
fn ascii(code: u32) -> char {
    char::from_u32(code).unwrap_or('\0')
}

/// The parameters of VTE's tests: values at the bounds of each decimal
/// width, 16 bits, and the defaults between.
const PARAMS: [[i32; 16]; 2] = [
    [
        -1, 0, 1, 9, 10, 99, 100, 999, 1000, 9999, 10000, 65534, 65535, 65536, -1, -1,
    ],
    [1, -1, -1, -1, 1, -1, 1, 1, 1, -1, -1, -1, -1, 1, 1, 1],
];

/// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
/// parser-test (`test_seq_control`).
#[test]
fn each_control_executes_its_command() {
    let mut parser = Parser::new();
    for (control, name) in CONTROL {
        parser.reset();
        assert_eq!(parser.feed(control), Kind::Control, "{control:?}");
        assert_eq!(parser.sequence().command().word(), name, "{control:?}");
    }
}

/// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
/// parser-test (`test_seq_esc_invalid`).
#[test]
fn an_escape_of_a_c0_final_is_never_an_escape_sequence() {
    let mut parser = Parser::new();
    for code in 0..0x20 {
        parser.reset();
        let builder = SequenceBuilder::new(Kind::Escape, ascii(code));
        assert_ne!(
            feed_built(&mut parser, &builder, false),
            Kind::Escape,
            "{code}"
        );
    }
}

/// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
/// parser-test (`test_seq_esc_nF`).
#[test]
fn escape_sequences_of_up_to_four_intermediates_parse_to_their_final() {
    let mut parser = Parser::new();
    let mut check = |terminator: u32, intermediates: &[u32]| {
        let mut builder = SequenceBuilder::new(Kind::Escape, ascii(terminator));
        for &intermediate in intermediates {
            builder.append_intermediate(ascii(intermediate));
        }
        parser.reset();
        if feed_built(&mut parser, &builder, false) == Kind::Escape {
            assert_equal(&builder, parser.sequence());
        }
    };
    for terminator in 0x30..0x7f {
        check(terminator, &[]);
        for first in 0x20..0x30 {
            check(terminator, &[first]);
            for second in 0x20..0x30 {
                check(terminator, &[first, second]);
                for third in 0x20..0x30 {
                    check(terminator, &[first, second, third]);
                    for fourth in 0x20..0x30 {
                        check(terminator, &[first, second, third, fourth]);
                    }
                }
            }
        }
    }
}

/// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
/// parser-test (`test_seq_esc_Fpes`).
#[test]
fn escape_finals_without_intermediates_dispatch_but_the_introducers() {
    let mut parser = Parser::new();
    for code in 0x30..0x7f {
        parser.reset();
        let builder = SequenceBuilder::new(Kind::Escape, ascii(code));
        let kind = feed_built(&mut parser, &builder, false);
        let expected = if matches!(ascii(code), 'P' | 'X' | 'Z' | '_' | '[' | ']' | '^') {
            Kind::None
        } else {
            Kind::Escape
        };
        assert_eq!(kind, expected, "{code:#x}");
        if kind != Kind::None {
            assert_equal(&builder, parser.sequence());
        }
    }
}

/// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
/// parser-test (`test_seq_esc_known`).
#[test]
fn each_known_escape_sequence_codes_for_its_command() {
    let mut parser = Parser::new();
    for (terminator, intermediate, name) in ESCAPE {
        let mut builder = SequenceBuilder::new(Kind::Escape, terminator);
        builder.append_intermediate(intermediate.unwrap_or('\0'));
        if intermediate.is_none() {
            builder = SequenceBuilder::new(Kind::Escape, terminator);
        }
        assert_eq!(feed_built(&mut parser, &builder, false), Kind::Escape);
        assert_eq!(parser.sequence().command().word(), name);
    }
}

/// Feeds the control sequences of final `terminator`, parameter character
/// `parameter` and `intermediates`, with the first 0 to 16 of `params`,
/// introduced in C0 and in C1 (VTE's `test_seq_csi` of five arguments).
fn check_csi(
    parser: &mut Parser,
    terminator: u32,
    parameter: Option<char>,
    params: &[i32; 16],
    intermediates: &[u32],
) {
    let mut builder = SequenceBuilder::new(Kind::Csi, ascii(terminator));
    for &intermediate in intermediates {
        builder.append_intermediate(ascii(intermediate));
    }
    if let Some(parameter) = parameter {
        builder.set_parameter_character(parameter);
    }
    let expected = if terminator & 0xf0 == 0x30 {
        Kind::None
    } else {
        Kind::Csi
    };
    for count in 0..=16 {
        builder.reset_params();
        builder.append_params(&params[..count]);
        parser.reset();
        let kind = feed_built(parser, &builder, false);
        assert_eq!(kind, expected);
        if kind != Kind::None {
            assert_equal_full(&builder, parser.sequence());
        }
        if feed_built(parser, &builder, true) != Kind::None {
            assert_equal_full(&builder, parser.sequence());
        }
    }
}

/// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
/// parser-test (`test_seq_csi`).
#[test]
fn control_sequences_parse_to_their_parameters_and_final() {
    let mut parser = Parser::new();
    for params in &PARAMS {
        for parameter in [None, Some('<'), Some('='), Some('>'), Some('?')] {
            for terminator in 0x30..0x7f {
                check_csi(&mut parser, terminator, parameter, params, &[]);
                for first in 0x20..0x30 {
                    check_csi(&mut parser, terminator, parameter, params, &[first]);
                    for second in 0x20..0x30 {
                        check_csi(&mut parser, terminator, parameter, params, &[first, second]);
                    }
                }
            }
        }
    }
}

/// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
/// parser-test (`test_seq_csi_known`).
#[test]
fn each_known_control_sequence_codes_for_its_command() {
    let mut parser = Parser::new();
    for (terminator, parameter, intermediate, name) in CSI {
        let mut builder = SequenceBuilder::new(Kind::Csi, terminator);
        if let Some(parameter) = parameter {
            builder.set_parameter_character(parameter);
        }
        if let Some(intermediate) = intermediate {
            builder.append_intermediate(intermediate);
        }
        assert_eq!(feed_built(&mut parser, &builder, false), Kind::Csi);
        assert_eq!(parser.sequence().command().word(), name, "{terminator:?}");
    }
}

/// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
/// parser-test (`test_seq_sci`).
#[test]
fn a_single_character_function_takes_a_final_of_its_ranges_alone() {
    let mut parser = Parser::new();
    parser.reset();
    for code in (0x08..=0x0d).chain(0x20..=0x7e).chain(0x7f..=0xff) {
        let valid = code <= 0x7e;
        let builder = SequenceBuilder::new(Kind::Sci, ascii(code));
        for c1 in [false, true] {
            let kind = feed_built(&mut parser, &builder, c1);
            if valid {
                assert_eq!(kind, Kind::Sci, "{code:#x}");
                assert_equal_full(&builder, parser.sequence());
            } else {
                assert_ne!(kind, Kind::Sci, "{code:#x}");
            }
        }
    }
}

/// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
/// parser-test (`test_seq_sci_known`): VTE knows no single character
/// function, so each final codes for none.
#[test]
fn each_known_single_character_function_codes_for_its_command() {
    let mut parser = Parser::new();
    for code in (0x08..=0x0d).chain(0x20..=0x7e) {
        let builder = SequenceBuilder::new(Kind::Sci, ascii(code));
        assert_eq!(feed_built(&mut parser, &builder, false), Kind::Sci);
        let name = SCI
            .iter()
            .find(|&&(terminator, _)| terminator == ascii(code))
            .map_or("NONE", |&(_, name)| name);
        assert_eq!(parser.sequence().command().word(), name);
    }
}

/// Feeds the device control strings of final `terminator`, parameter
/// character `parameter`, `intermediates` and `string`, with the first 0
/// to 16 of `params`, in C0 and in C1 (VTE's `test_seq_dcs` of seven
/// arguments); `ignored` for a string too long to be dispatched.
fn check_dcs(
    parser: &mut Parser,
    terminator: u32,
    parameter: Option<char>,
    params: &[i32; 16],
    intermediates: &[u32],
    string: &str,
    ignored: bool,
) {
    let mut builder = SequenceBuilder::new(Kind::Dcs, ascii(terminator));
    for &intermediate in intermediates {
        builder.append_intermediate(ascii(intermediate));
    }
    if let Some(parameter) = parameter {
        builder.set_parameter_character(parameter);
    }
    builder.set_string(string);
    let parameter_final = terminator & 0xf0 == 0x30;
    // C0's ST, ESC \, ends a string ignored as an escape sequence.
    let expected_c0 = if parameter_final || ignored {
        Kind::Escape
    } else {
        Kind::Dcs
    };
    let expected_c1 = if parameter_final || ignored {
        Kind::None
    } else {
        Kind::Dcs
    };
    for count in 0..=16 {
        builder.reset_params();
        builder.append_params(&params[..count]);
        parser.reset();
        let kind = feed_built(parser, &builder, false);
        assert_eq!(kind, expected_c0);
        if kind == Kind::Escape {
            assert_eq!(parser.sequence().command(), Command::St);
        } else {
            assert_equal_full(&builder, parser.sequence());
            assert_eq!(parser.sequence().string_utf8(), string);
            assert!(parser.sequence().is_ripe() && !parser.sequence().is_st_c1());
        }
        let kind = feed_built(parser, &builder, true);
        assert_eq!(kind, expected_c1);
        if kind != Kind::None {
            assert_equal_full(&builder, parser.sequence());
            assert!(parser.sequence().is_c1() && parser.sequence().is_st_c1());
        }
    }
}

/// Feeds the device control strings of every final and up to two
/// intermediates (VTE's `test_seq_dcs` of four arguments).
fn check_dcs_all(parser: &mut Parser, parameter: Option<char>, params: &[i32; 16], string: &str) {
    for terminator in 0x40..0x7f {
        check_dcs(parser, terminator, parameter, params, &[], string, false);
    }
    for terminator in 0x30..0x7f {
        for first in 0x20..0x30 {
            check_dcs(
                parser,
                terminator,
                parameter,
                params,
                &[first],
                string,
                false,
            );
            for second in 0x20..0x30 {
                check_dcs(
                    parser,
                    terminator,
                    parameter,
                    params,
                    &[first, second],
                    string,
                    false,
                );
            }
        }
    }
}

/// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
/// parser-test (`test_seq_dcs`).
#[test]
fn device_control_strings_parse_to_their_parameters_final_and_string() {
    let mut parser = Parser::new();
    let long: String = std::iter::repeat_n('\u{100000}', STRING_MAX + 1).collect();
    check_dcs(&mut parser, 0x40, None, &PARAMS[1], &[], &long, true);
    for string in ["", "123;TESTING"] {
        for params in &PARAMS {
            for parameter in [None, Some('<'), Some('='), Some('>'), Some('?')] {
                check_dcs_all(&mut parser, parameter, params, string);
            }
        }
    }
}

/// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
/// parser-test (`test_seq_dcs_known`).
#[test]
fn each_known_device_control_string_codes_for_its_command() {
    let mut parser = Parser::new();
    for (terminator, parameter, intermediate, name) in DCS {
        let mut builder = SequenceBuilder::new(Kind::Dcs, terminator);
        if let Some(parameter) = parameter {
            builder.set_parameter_character(parameter);
        }
        if let Some(intermediate) = intermediate {
            builder.append_intermediate(intermediate);
        }
        assert_eq!(feed_built(&mut parser, &builder, false), Kind::Dcs);
        assert_eq!(parser.sequence().command().word(), name, "{terminator:?}");
    }
}

/// Parses `CSI <text> m`: a control sequence of SGR, whatever its
/// parameters (VTE's `test_seq_parse`).
fn parse_sgr(parser: &mut Parser, text: &str) {
    parser.reset();
    let kind = feed(parser, &format!("\u{9b}{text}m"));
    assert_eq!(kind, Kind::Csi, "{text}");
}

/// Verifies: REQ-TERMINAL-1. Technique: syntax. Oracle: VTE 0.80.1's
/// parser-test (`test_seq_csi_param`).
#[test]
fn parameters_and_subparameters_parse_with_their_finality() {
    let mut parser = Parser::new();
    let cases: [(&str, &[i32], &[bool]); 8] = [
        ("", &[], &[]),
        (";", &[-1, -1], &[false, false]),
        (":", &[-1, -1], &[true, false]),
        (";:", &[-1, -1, -1], &[false, true, false]),
        (
            "::;;",
            &[-1, -1, -1, -1, -1],
            &[true, true, false, false, false],
        ),
        (
            "1;2:3:4:5:6;7:8;9:0",
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 0],
            &[
                false, true, true, true, true, false, true, false, true, false,
            ],
        ),
        ("1;1;1;1;1;1;1;1;1;1;1;1;1;1;1;1", &[1; 16], &[false; 16]),
        (
            "1:1:1:1:1:1:1:1:1:1:1:1:1:1:1:1",
            &[1; 16],
            &[
                true, true, true, true, true, true, true, true, true, true, true, true, true, true,
                true, false,
            ],
        ),
    ];
    for (text, values, nonfinal) in cases {
        parse_sgr(&mut parser, text);
        let sequence = parser.sequence();
        assert_eq!(sequence.size(), values.len(), "{text}");
        for (index, (&value, &nonfinal)) in values.iter().zip(nonfinal).enumerate() {
            assert_eq!(sequence.param(index, -1), value, "{text}");
            assert_eq!(sequence.param_nonfinal(index), nonfinal, "{text}");
        }
        let finals = nonfinal.iter().filter(|&&nonfinal| !nonfinal).count();
        assert_eq!(sequence.size_final(), finals, "{text}");
    }
    parse_sgr(&mut parser, "65536");
    assert_eq!(parser.sequence().param(0, -1), 65535);
}

/// Verifies: REQ-TERMINAL-1. Technique: state-transition. Oracle: VTE
/// 0.80.1's parser-test (`test_seq_csi_clear`).
#[test]
fn parameters_of_an_aborted_sequence_are_cleared_for_the_next() {
    let mut parser = Parser::new();
    let mut first = SequenceBuilder::new(Kind::Csi, 'm');
    first.set_parameter_character('?');
    for index in 0..32 {
        first.append_param(127 * index + 17);
    }
    let written: Vec<char> = first.to_text(false).chars().collect();
    for length in 1..=written.len() {
        for count in 0..32 {
            let prefix: String = written[..length].iter().collect();
            feed(&mut parser, &prefix);
            let mut second = SequenceBuilder::new(Kind::Csi, 'n');
            second.set_parameter_character('>');
            for index in 0..count {
                second.append_param(257 * index + 31);
            }
            assert_eq!(feed_built(&mut parser, &second, false), Kind::Csi);
            let sequence = parser.sequence();
            assert_equal_full(&second, sequence);
            for index in sequence.size()..ARGUMENTS_MAX {
                assert!(sequence.param_default(index));
            }
        }
    }
}

/// Verifies: REQ-TERMINAL-2. Technique: boundary. Oracle: VTE 0.80.1's
/// parser-test (`test_seq_csi_max`).
#[test]
fn a_sequence_of_more_parameters_than_the_parser_holds_is_ignored() {
    let mut parser = Parser::new();
    let mut builder = SequenceBuilder::new(Kind::Csi, 'm');
    builder.set_parameter_character('?');
    for index in 0..32 {
        builder.append_param(index);
    }
    let mut text = builder.to_text(false);
    assert_eq!(feed(&mut parser, &text), Kind::Csi);
    assert_eq!(parser.sequence().size(), ARGUMENTS_MAX);
    text.pop();
    for more in [
        ":", ";", ":12345", ";12345", ":12345;", ";12345:", ":12345:",
    ] {
        parser.reset();
        feed(&mut parser, &text);
        feed(&mut parser, more);
        assert_eq!(parser.feed('m'), Kind::None, "{more}");
    }
    let mut dcs = SequenceBuilder::new(Kind::Dcs, 'q');
    dcs.append_params(&[0; 32]);
    let mut text = dcs.to_text(false);
    text.truncate(text.len() - 3);
    parser.reset();
    feed(&mut parser, &text);
    feed(&mut parser, ";1q");
    assert_eq!(feed(&mut parser, "data\u{1b}\\"), Kind::Escape);
    assert_eq!(parser.sequence().command(), Command::St);
}

/// Verifies: REQ-TERMINAL-1. Technique: specification. Oracle: VTE 0.80.1's
/// parser-test (`test_seq_glue_arg`).
#[test]
fn parameters_are_read_one_by_one_and_in_runs() {
    let mut parser = Parser::new();
    parse_sgr(&mut parser, ":0:1000;2;3;4;:;");
    let sequence = parser.sequence();
    assert_eq!(sequence.size(), 9);
    assert_eq!(sequence.size_final(), 6);
    assert_eq!(sequence.command(), Command::Sgr);
    assert_eq!(sequence.terminator(), 'm');
    let mut at = 0;
    let mut runs = Vec::new();
    for _ in 0..6 {
        at = sequence.next(at);
        runs.push(at);
    }
    assert_eq!(runs, [3, 4, 5, 6, 8, 9]);
    let values: Vec<i32> = (0..9).map(|index| sequence.param(index, -1)).collect();
    assert_eq!(values, [-1, 0, 1000, 2, 3, 4, -1, -1, -1]);
    assert_eq!(sequence.arguments().len(), 9);
    assert_eq!(sequence.param(0, -2), -2);
    assert_eq!(sequence.param_clamped(0, -2, 0, 100), 0);
    assert_eq!(sequence.param(2, -2), sequence.param(2, -1));
    assert_eq!(sequence.param_clamped(2, -2, 20, 100), 100);
    assert_eq!(sequence.param_clamped(2, -2, 200, 2000), 1000);
    assert_eq!(sequence.param_clamped(2, -2, 2000, 4000), 2000);
    assert_eq!(sequence.param_range(2, -2, 0, 999, 7), 7);
    assert_eq!(sequence.param_range(2, -2, 0, 1000, 7), 1000);

    assert!(!sequence.collect::<3>(0, -1).1);
    assert!(sequence.collect_subparams::<1>(0, -1).1);
    assert!(sequence.collect_subparams::<2>(0, -1).1);
    let (values, whole) = sequence.collect_subparams::<3>(0, -1);
    assert!(whole);
    assert_eq!(values, [-1, 0, 1000]);
    assert!(!sequence.collect_subparams::<4>(0, -1).1);

    let at = sequence.next(0);
    assert!(sequence.collect::<1>(at, -1).1);
    assert!(sequence.collect::<2>(at, -1).1);
    let (values, whole) = sequence.collect::<3>(at, -1);
    assert!(whole);
    assert_eq!(values, [2, 3, 4]);
    assert!(!sequence.collect::<4>(at, -1).1);

    let at = sequence.next(sequence.next(sequence.next(at)));
    assert!(!sequence.collect::<1>(at, -1).1);
    assert!(sequence.collect_subparams::<1>(at, -1).1);
    let (values, whole) = sequence.collect_subparams::<2>(at, -1);
    assert!(whole);
    assert_eq!(values, [-1, -1]);
    assert!(!sequence.collect_subparams::<3>(at, -1).1);
    let at = sequence.next(at);
    let (values, whole) = sequence.collect::<1>(at, -1);
    assert!(whole);
    assert_eq!(values, [-1]);
    // Parameters past the last are final and default.
    assert_eq!(sequence.collect::<2>(at, -1), ([-1, -1], true));
    assert_eq!(sequence.collect::<3>(at, -1), ([-1, -1, -1], true));

    assert_eq!(sequence.collect1(0, -2), -2);
    let at = sequence.next(0);
    assert_eq!(sequence.collect1(at, -1), 2);
    let at = sequence.next(at);
    assert_eq!(sequence.collect1(at, -1), 3);
    let at = sequence.next(at);
    assert_eq!(sequence.collect1(at, -1), 4);
    let at = sequence.next(at);
    assert_eq!(sequence.collect1(at, -3), -3);
    let at = sequence.next(at);
    assert_eq!(sequence.collect1(at, -1), -1);
    assert_eq!(sequence.collect1(at, 42), 42);
    assert_eq!(sequence.collect1_clamped(at, -1, 0, 100), 0);
    assert_eq!(sequence.collect1_clamped(at, 42, 0, 100), 42);
    assert_eq!(sequence.collect1_clamped(at, 42, 0, 10), 10);
    assert_eq!(sequence.collect1_clamped(at, 42, 100, 200), 100);
}

/// The parameters of `values`, -1 the default, as a run of subparameters
/// parsed: `CSI v0:v1:...:vn m`.
fn parse_run(parser: &mut Parser, values: &[i32]) {
    let text: Vec<String> = values
        .iter()
        .map(|&value| {
            if value == -1 {
                String::new()
            } else {
                value.to_string()
            }
        })
        .collect();
    parse_sgr(parser, &text.join(":"));
}

/// Verifies: REQ-TERMINAL-1. Technique: boundary. Oracle: VTE 0.80.1's
/// parser-test (`test_seq_glue_bignum`).
#[test]
fn a_run_of_up_to_four_subparameters_reads_as_one_number() {
    let mut parser = Parser::new();
    let cases: [(&[i32], bool); 17] = [
        (&[], true),
        (&[0], true),
        (&[11], true),
        (&[1, 0], true),
        (&[31, 0], true),
        (&[1, 65535], true),
        (&[65535, 0], true),
        (&[65535, 65535], true),
        (&[2, -1], true),
        (&[3, -1, -1], true),
        (&[5, -1, -1, -1], true),
        (&[1, -1, 1, -1], true),
        (&[2, 3, 5, 7], true),
        (&[65535, 65535, 65535, 65535], true),
        // Too many components.
        (&[1, -1, -1, -1, -1], false),
        // A leading default.
        (&[-1, 1], false),
        // A leading zero is no default.
        (&[0, 1], true),
    ];
    for (values, valid) in cases {
        parse_run(&mut parser, values);
        let number = parser.sequence().collect_number(0);
        if valid {
            let expected = values.iter().fold(0_u64, |number, &value| {
                (number << 16) + u64::try_from(value.max(0)).unwrap_or(0)
            });
            assert_eq!(number, Some(expected), "{values:?}");
        } else {
            assert_eq!(number, None, "{values:?}");
        }
    }
}

/// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
/// parser-test (`test_seq_glue_uchar`).
#[test]
fn a_character_reads_from_one_parameter_a_pair_or_two_halves() {
    let mut parser = Parser::new();
    // A default or zero parameter, read as the default or as zero.
    let zero_cases: [(i32, Option<u32>, Option<char>, u32); 6] = [
        (-1, None, Some(' '), 0x20),
        (-1, None, None, 0),
        (0, None, Some(' '), 0x20),
        (0, None, None, 0),
        (0, Some(0), None, 0x20),
        (0, Some(0x20), Some(' '), 0x20),
    ];
    for (value, zero, expected, default) in zero_cases {
        if value == -1 {
            parse_sgr(&mut parser, "");
        } else {
            parse_run(&mut parser, &[value]);
        }
        assert_eq!(parser.sequence().collect_char(0, default, zero), expected);
    }
    let mut check = |code: u32, valid: bool| {
        if code < 0x1_0000 {
            parse_run(&mut parser, &[i32::try_from(code).unwrap_or(0)]);
        } else {
            let high = i32::try_from(code >> 16).unwrap_or(0);
            let low = i32::try_from(code & 0xffff).unwrap_or(0);
            parse_run(&mut parser, &[high, low]);
        }
        let read = parser.sequence().collect_char(0, 0x20, None);
        if valid {
            assert_eq!(read.map(u32::from), Some(code), "{code:#x}");
        } else {
            assert_eq!(read, None, "{code:#x}");
        }
    };
    for code in 1..0x20 {
        check(code, false);
    }
    for code in 0x20..0x7f {
        check(code, true);
    }
    for code in 0x7f..0xa0 {
        check(code, false);
    }
    for code in 0xa0..0xd800 {
        check(code, true);
    }
    for code in 0xd800..0xe000 {
        check(code, false);
    }
    for code in 0xe000..0x11_0000 {
        check(code, true);
    }
    check(0x11_0000, false);
    for code in 0x1_0000..0x11_0000_u32 {
        let surrogate = code - 0x1_0000;
        let high = i32::try_from((surrogate >> 10) + 0xd800).unwrap_or(0);
        let low = i32::try_from((surrogate & 0x3ff) + 0xdc00).unwrap_or(0);
        parse_run(&mut parser, &[high, low]);
        let read = parser.sequence().collect_char(0, 0x20, None);
        assert_eq!(read.map(u32::from), Some(code), "{code:#x}");
    }
    parse_run(&mut parser, &[1, 2, 3]);
    assert_eq!(parser.sequence().collect_char(0, 0x20, None), None);
    parse_sgr(&mut parser, ";");
    assert_eq!(parser.sequence().collect_char(0, 0x20, None), Some(' '));
}

/// Feeds the OSC string `string` with `introducer` and `terminator`, C1 if
/// `c1`; what it completed, and that its string terminator is the one
/// written (VTE's `feed_parser_st`).
fn feed_osc(
    parser: &mut Parser,
    string: &str,
    c1: bool,
    introducer: Introducer,
    terminator: StringTerminator,
) -> Kind {
    let builder = SequenceBuilder::with_string(Kind::Osc, string);
    parser.reset();
    let kind = feed(parser, &builder.write(c1, introducer, terminator));
    if kind == Kind::Osc {
        let st = match (terminator, c1) {
            (StringTerminator::None, _) => '\0',
            (StringTerminator::Default, true) | (StringTerminator::C1, _) => '\u{9c}',
            (StringTerminator::Default, false) | (StringTerminator::C0, _) => '\\',
            (StringTerminator::Bel, _) => '\u{7}',
        };
        assert_eq!(parser.sequence().st(), st);
        assert_eq!(parser.sequence().is_st_bel(), st == '\u{7}');
        assert_eq!(parser.sequence().string_utf8(), string);
        assert_eq!(parser.sequence().string().len(), string.chars().count());
    }
    kind
}

/// Whether an OSC string of `introducer` and `terminator`, C1 if `c1`,
/// is dispatched: both C0, BEL being C0, or both C1 (VTE's
/// `controls_match`).
fn controls_match(c1: bool, introducer: Introducer, terminator: StringTerminator) -> Kind {
    let introducer = match introducer {
        Introducer::Default if c1 => Introducer::C1,
        Introducer::Default => Introducer::C0,
        other => other,
    };
    let terminator = match terminator {
        StringTerminator::Default if c1 => StringTerminator::C1,
        StringTerminator::Default => StringTerminator::C0,
        other => other,
    };
    match (introducer, terminator) {
        (Introducer::C0, StringTerminator::C0 | StringTerminator::Bel)
        | (Introducer::C1, StringTerminator::C1) => Kind::Osc,
        _ => Kind::Ignore,
    }
}

/// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
/// parser-test (`test_seq_osc`, `test_seq_glue_string`).
#[test]
fn an_osc_string_of_any_length_up_to_its_limit_is_dispatched_with_its_terminator() {
    let mut parser = Parser::new();
    let mut simple = |string: &str| {
        feed_osc(
            &mut parser,
            string,
            true,
            Introducer::Default,
            StringTerminator::Default,
        )
    };
    assert_eq!(simple(""), Kind::Osc);
    assert_eq!(simple("TEST"), Kind::Osc);
    for length in 0..STRING_MAX {
        let character =
            char::from_u32(0x1_0000 + u32::try_from(length).unwrap_or(0)).unwrap_or('a');
        let string: String = std::iter::repeat_n(character, length).collect();
        assert_eq!(simple(&string), Kind::Osc, "{length}");
    }
    let long: String = std::iter::repeat_n('\u{100000}', STRING_MAX + 1).collect();
    assert_eq!(simple(&long), Kind::Ignore);
    for introducer in [Introducer::Default, Introducer::C0, Introducer::C1] {
        for terminator in [
            StringTerminator::Default,
            StringTerminator::C0,
            StringTerminator::C1,
            StringTerminator::Bel,
        ] {
            for c1 in [false, true] {
                let kind = feed_osc(&mut parser, "TEST", c1, introducer, terminator);
                assert_eq!(kind, controls_match(c1, introducer, terminator));
            }
        }
    }
    let kind = feed_osc(
        &mut parser,
        "TEST",
        false,
        Introducer::Default,
        StringTerminator::None,
    );
    assert_eq!(kind, Kind::None);
}

/// Verifies: REQ-TERMINAL-1. Technique: state-transition. Oracle: VTE
/// 0.80.1's parser.hh (`set_dispatch_unripe`, `ignore_until_st`): no DCS of
/// VTE 0.80.1 is marked unripe, so asking for unripe dispatch changes
/// nothing, and ignoring to the terminator outside a string's data is no
/// change either.
#[test]
fn a_string_is_dispatched_ripe_and_ignored_to_its_end_when_asked() {
    let mut parser = Parser::new();
    parser.set_dispatch_unripe(true);
    assert_eq!(feed(&mut parser, "\u{1b}P$q"), Kind::None);
    parser.ignore_until_st();
    assert_eq!(feed(&mut parser, "m\u{1b}\\"), Kind::Escape);
    assert_eq!(feed(&mut parser, "\u{1b}P$qm\u{1b}\\"), Kind::Dcs);
    assert_eq!(parser.sequence().command(), Command::Decrqss);
    parser.ignore_until_st();
    assert_eq!(feed(&mut parser, "abc"), Kind::Graphic);
    assert_eq!(Parser::default().sequence().kind(), Kind::None);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-TERMINAL-2. Technique: property. Oracle: invariant
    /// (VTE's limits: 32 parameters, 4096 characters of a string).
    #[test]
    fn any_characters_fed_keep_the_parser_within_its_bounds(
        characters in prop::collection::vec(any::<char>(), 0..2048),
        controls in prop::collection::vec(0_u32..0x100, 0..512),
    ) {
        let mut parser = Parser::new();
        for character in characters
            .iter()
            .copied()
            .chain(controls.iter().filter_map(|&code| char::from_u32(code)))
        {
            let kind = parser.feed(character);
            let sequence = parser.sequence();
            assert!(sequence.size() <= ARGUMENTS_MAX);
            assert!(sequence.size_final() <= sequence.size());
            assert!(sequence.string().len() <= STRING_MAX);
            assert_ne!(kind, Kind::Apc);
        }
    }

    /// Verifies: REQ-TERMINAL-1. Technique: property. Oracle: relation (a
    /// control sequence written by the builder parses back to itself, VTE's
    /// `assert_equal_full`).
    #[test]
    fn a_control_sequence_built_parses_back_to_itself(
        terminator in 0x40_u32..0x7f,
        parameter in prop::option::of(0x3c_u32..0x40),
        intermediate in prop::option::of(0x20_u32..0x30),
        params in prop::collection::vec(-1_i32..70_000, 0..32),
        c1 in any::<bool>(),
    ) {
        let mut builder = SequenceBuilder::new(Kind::Csi, ascii(terminator));
        if let Some(parameter) = parameter {
            builder.set_parameter_character(ascii(parameter));
        }
        if let Some(intermediate) = intermediate {
            builder.append_intermediate(ascii(intermediate));
        }
        builder.append_params(&params);
        let mut parser = Parser::new();
        assert_eq!(feed_built(&mut parser, &builder, c1), Kind::Csi);
        assert_equal_full(&builder, parser.sequence());
    }
}

/// Verifies: REQ-TERMINAL-1. Technique: specification. Oracle: VTE 0.80.1's
/// parser.hh (`VTE_SEQ_INTERMEDIATE`, `VTE_SEQ_REMOVE_INTERMEDIATE`,
/// `VTE_SEQ_PARAMETER`, `VTE_SEQ_REMOVE_PARAMETER`): a sequence's
/// intermediates are packed as the dispatch reads them, and unpacked again.
#[test]
fn intermediates_are_packed_as_parsed_and_unpacked_again() {
    let mut parser = Parser::new();
    assert_eq!(feed(&mut parser, "\u{1b}[? !p"), Kind::Csi);
    let sequence = parser.sequence();
    let intermediates = sequence.intermediates();
    assert_eq!(intermediates, packed(Some('?'), &[' ', '!']));
    assert_eq!(sequence.intermediate_count(), 2);
    assert_eq!(parameter_character(intermediates), packed(Some('?'), &[]));
    assert_eq!(parameter_character(intermediates), 1);
    let without = without_parameter_character(intermediates);
    assert_eq!(without, packed_escape(&[' ', '!']));
    assert_eq!(
        without,
        without_parameter_character(packed(None, &[' ', '!']))
    );
    assert_eq!(first_intermediate(without), 1);
    assert_eq!(later_intermediates(without), packed_escape(&['!']));
    assert_eq!(first_intermediate(later_intermediates(without)), 2);

    assert_eq!(feed(&mut parser, "\u{1b}(B"), Kind::Escape);
    assert_eq!(parser.sequence().intermediates(), packed_escape(&['(']));
    assert_eq!(first_intermediate(parser.sequence().intermediates()), 9);
}

/// Verifies: REQ-TERMINAL-1. Technique: state-transition. Oracle: VTE
/// 0.80.1's parser.cc (`parse_host_csi`, `parse_host_dcs`): C1's ST right
/// after a device control string's introducer, or in the middle of a
/// control sequence or of a device control string's parameters and
/// intermediates, ends it ignored.
#[test]
fn a_string_terminator_inside_a_sequence_ends_it_ignored() {
    let mut parser = Parser::new();
    for text in [
        "\u{1b}P\u{9c}",
        "\u{90}\u{9c}",
        "\u{1b}[\u{9c}",
        "\u{1b}[1\u{9c}",
        "\u{1b}[ \u{9c}",
        "\u{1b}[ 1\u{9c}",
        "\u{1b}P1\u{9c}",
        "\u{1b}P \u{9c}",
    ] {
        parser.reset();
        assert_eq!(feed(&mut parser, text), Kind::Ignore, "{text:?}");
        assert_eq!(parser.sequence().command(), Command::None);
    }
    parser.reset();
    assert_eq!(feed(&mut parser, "\u{1b}P1:2;3$q"), Kind::None);
    assert_eq!(feed(&mut parser, "m\u{1b}\\"), Kind::Dcs);
    assert_eq!(parser.sequence().size(), 3);
    assert!(parser.sequence().param_nonfinal(0));
    for text in ["\u{1b}P1\u{1b}7", "\u{1b}P \u{1b}7"] {
        parser.reset();
        assert_eq!(feed(&mut parser, text), Kind::Escape, "{text:?}");
        assert_eq!(parser.sequence().command(), Command::Decsc);
    }
    // A parameter character after a parameter: ignored to the terminator.
    parser.reset();
    assert_eq!(feed(&mut parser, "\u{1b}P1?q"), Kind::None);
    assert_eq!(feed(&mut parser, "data\u{9c}"), Kind::None);
    assert_eq!(feed(&mut parser, "\u{1b}P1?qdata\u{1b}\\"), Kind::Escape);
    assert_eq!(parser.sequence().command(), Command::St);
}

/// Verifies: REQ-TERMINAL-1. Technique: state-transition. Oracle: VTE
/// 0.80.1's parser.cc (`parse_host_dcs`, its check that the terminator is
/// of the introducer's set): a device control string introduced in C0 and
/// ended in C1, or the other way round, is ignored.
#[test]
fn a_device_control_string_of_mixed_controls_is_ignored() {
    let mut parser = Parser::new();
    assert_eq!(feed(&mut parser, "\u{1b}P$qm\u{9c}"), Kind::Ignore);
    assert_eq!(parser.sequence().introducer(), 'P');
    assert_eq!(parser.sequence().st(), '\u{9c}');
    assert_eq!(feed(&mut parser, "\u{90}$qm\u{1b}\\"), Kind::Ignore);
    assert_eq!(parser.sequence().introducer(), '\u{90}');
    assert_eq!(feed(&mut parser, "\u{90}$qm\u{9c}"), Kind::Dcs);
}

/// Verifies: REQ-TERMINAL-2. Technique: boundary. Oracle: VTE 0.80.1's
/// parser.cc (`vte_seq_collect_intermediates`): intermediates past the
/// bits that hold them are lost, the sequence still parsed.
#[test]
fn intermediates_past_those_that_fit_are_lost() {
    let mut parser = Parser::new();
    assert_eq!(feed(&mut parser, "\u{1b}        0"), Kind::Escape);
    let sequence = parser.sequence();
    assert_eq!(sequence.intermediate_count(), 8);
    assert_eq!(sequence.command(), Command::None);
    assert_eq!(sequence.intermediates(), packed_escape(&[' '; 7]));
}

/// The characters of each class the state machine tells apart, in the
/// order of the rows of [`TRANSITIONS`]: a C0 control (BEL), ESC, an
/// intermediate, a digit, the two separators, a parameter character, a
/// final, the final of ST's ESC form, C1's ST, and a character past ASCII.
const CLASSES: [char; 11] = [
    '\u{7}', '\u{1b}', ' ', '1', ':', ';', '?', 'q', '\\', '\u{9c}', '\u{e9}',
];

/// Each state of the parser, by the text that leads to it from the ground
/// state, with what each character of [`CLASSES`] completes there: `N`
/// nothing, `C` a control, `E` an escape sequence, `S` a control sequence,
/// `D` a device control string, `O` an OSC string, `Z` a single character
/// function, `G` a graphic character, `I` an ignored sequence.
const TRANSITIONS: [(&str, &str); 17] = [
    ("", "CNGGGGGGGCG"),
    ("\u{1b}", "CNNEEEEEEII"),
    ("\u{1b} ", "CNNEEEEEEII"),
    ("\u{1b}[", "CNNNNNNSSIN"),
    ("\u{1b}[1", "CNNNNNNSSIN"),
    ("\u{1b}[ ", "CNNNNNNSSIN"),
    ("\u{1b}[1?", "CNNNNNNNNIN"),
    ("\u{1b}P", "INNNNNNNNIN"),
    ("\u{1b}P1", "INNNNNNNNIN"),
    ("\u{1b}P ", "INNNNNNNNIN"),
    ("\u{1b}Pq", "NNNNNNNNNIN"),
    ("\u{1b}P1?", "NNNNNNNNNNN"),
    ("\u{1b}]", "ONNNNNNNNIN"),
    ("\u{1b}X", "NNNNNNNNNIN"),
    ("\u{1b}Z", "INZZZZZZZII"),
    ("\u{1b}Pq\u{1b}", "CNNEEEEEDII"),
    ("\u{1b}]\u{1b}", "CNNEEEEEOII"),
];

/// The kind a letter of [`TRANSITIONS`] stands for.
fn kind_of(letter: char) -> Kind {
    match letter {
        'C' => Kind::Control,
        'E' => Kind::Escape,
        'S' => Kind::Csi,
        'D' => Kind::Dcs,
        'O' => Kind::Osc,
        'Z' => Kind::Sci,
        'G' => Kind::Graphic,
        'I' => Kind::Ignore,
        _ => Kind::None,
    }
}

/// Verifies: REQ-TERMINAL-1. Technique: state-transition. Oracle: VTE
/// 0.80.1's parser.hh (`feed`, its table of transitions by state and
/// character class) and ECMA-48 section 5: each state of the parser takes
/// each class of character to what VTE's table says; CAN, SUB, DELETE
/// and the C1 controls do the same from every state.
#[test]
fn each_state_takes_each_class_of_character_as_vte_s_table_says() {
    let mut parser = Parser::new();
    for (prefix, expected) in TRANSITIONS {
        for (character, letter) in CLASSES.into_iter().zip(expected.chars()) {
            parser.reset();
            feed(&mut parser, prefix);
            assert_eq!(
                parser.feed(character),
                kind_of(letter),
                "{prefix:?} then {character:?}"
            );
        }
        for (character, kind) in [
            ('\u{18}', Kind::Ignore),
            ('\u{1a}', Kind::Control),
            ('\u{7f}', Kind::None),
            ('\u{84}', Kind::Control),
            ('\u{98}', Kind::None),
            ('\u{90}', Kind::None),
            ('\u{9a}', Kind::None),
            ('\u{9d}', Kind::None),
            ('\u{9b}', Kind::None),
        ] {
            parser.reset();
            feed(&mut parser, prefix);
            assert_eq!(
                parser.feed(character),
                kind,
                "{prefix:?} then {character:?}"
            );
        }
    }
}

/// The parser held to VTE's own, as VTE's parser-cat writes what it reads:
/// VTE 0.80.1's parser-cat built from `tests/fixtures/parser-cat/` twice --
/// as VTE's build builds it, and as VTE's library parses, without the
/// sequences the library leaves out -- and the same written of the
/// emulator's parser.
mod parser_cat {
    use std::ffi::OsStr;
    use std::fmt::Write as _;
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;

    use atomos_syscall_process::replacement;
    use atomos_terminal_emulator::parser::{
        Command, Kind, Parser, Sequence, parameter_character, without_parameter_character,
    };
    use atomos_terminal_emulator::utf8::Decoder;
    use atomos_testkit::run::Run;
    use atomos_testkit::timeout::Timeout;
    use proptest::prelude::{Just, any, prop, prop_oneof, proptest};
    use proptest::strategy::Strategy as _;

    use super::common::sequences::{CONTROL, CSI, DCS, ESCAPE};

    /// The translation units of parser-cat, as VTE's `src/meson.build`
    /// lists them (`parser_cat_sources`).
    const UNITS: [&str; 5] = [
        "parser-cat.cc",
        "parser.cc",
        "utf8.cc",
        "debug.cc",
        "glib-glue.cc",
    ];

    /// What parser-cat's sources read of the `config.h` VTE's build
    /// writes: its version, and no debugging output (`VTE_DEBUG`, off in a
    /// release).
    const CONFIGURATION: &str = "#define VTE_DEBUG 0\n#define VERSION \"0.80.1\"\n";

    /// The arguments parser-cat is built with besides its sources, as
    /// VTE's build gives them: its standard of C++ (`cxx_req_std`), the
    /// optimisation of its default build type, `release`, with assertions
    /// kept (`b_ndebug=false`), and VTE's own compilation
    /// (`VTE_COMPILATION`, which `debug.h` asks).
    const BUILT_WITH: [&str; 3] = ["-std=gnu++20", "-O3", "-DVTE_COMPILATION"];

    /// The definition VTE's `src/meson.build` gives parser-cat and not its
    /// library: every sequence the library leaves out (`_VTE_NOQ`) kept in
    /// the tables, as the emulator keeps them all (the port's departure 8).
    const WITH_EVERY_SEQUENCE: &str = "-DPARSER_INCLUDE_NOP";

    /// What parser-cat is asked to write: without attributes, each graphic
    /// character by its code point.
    const WRITTEN: [&str; 2] = ["--plain", "--codepoints"];

    /// How VTE's parser-cat is built.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Build {
        /// As VTE's build builds it, every sequence in its tables.
        AsVteBuildsIt,
        /// As VTE's library parses: the sequences it leaves out known to
        /// no table (the port's departure 8).
        AsTheLibraryParses,
    }

    /// The directory beside the crate's manifest `path` names.
    fn beside_the_manifest(path: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
    }

    /// How long the compiler may take over parser-cat, either build: a
    /// minute. Measured on a build VM at 2.2 a core (138 of 64 processors'
    /// load over a minute, the compiler at `nice` 19 under `vm-run.sh`),
    /// six compiles of the five units, three of each build, took 2.6 to
    /// 5.0 s; a minute is twelve times the slowest.
    const COMPILED_WITHIN: Timeout = Timeout::Start;

    /// How long pkg-config and parser-cat may take over one input: a
    /// minute, as for any program a test starts.
    const RUN_WITHIN: Timeout = Timeout::Start;

    /// What `program` with `arguments` writes on its standard output, `input`
    /// on its standard input, `within` its bound; it ends well.
    fn said(program: &Path, arguments: &[&OsStr], input: &[u8], within: Timeout) -> Vec<u8> {
        let ran = Run::new(program)
            .args(arguments)
            .stdin(input.to_vec())
            .timeout(within)
            .output()
            .expect("the program ran within its time");
        assert!(
            ran.status.success(),
            "{} {arguments:?}: {}\n{}",
            program.display(),
            ran.status,
            String::from_utf8_lossy(&ran.stderr)
        );
        ran.stdout
    }

    /// VTE 0.80.1's parser-cat built as `build` says, once for the test's
    /// program, from the carried sources and the command tables VTE's own
    /// generator made of the carried `data/vte/parser-seq.py`
    /// (`tests/fixtures/parser-cat/generated/`), against the machine's
    /// GLib.
    fn parser_cat(build: Build) -> &'static Path {
        static AS_VTE_BUILDS_IT: OnceLock<PathBuf> = OnceLock::new();
        static AS_THE_LIBRARY_PARSES: OnceLock<PathBuf> = OnceLock::new();
        match build {
            Build::AsVteBuildsIt => AS_VTE_BUILDS_IT.get_or_init(|| built(build)),
            Build::AsTheLibraryParses => AS_THE_LIBRARY_PARSES.get_or_init(|| built(build)),
        }
    }

    /// VTE 0.80.1's parser-cat built as `build` says, kept in the tests'
    /// scratch directory: where.
    fn built(build: Build) -> PathBuf {
        let directory = tempfile::Builder::new()
            .prefix("parser-cat-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory to build parser-cat in");
        let place = directory.path();
        std::fs::write(place.join("config.h"), CONFIGURATION).expect("config.h written");
        let glib = String::from_utf8(said(
            Path::new("pkg-config"),
            &[
                OsStr::new("--cflags"),
                OsStr::new("--libs"),
                OsStr::new("glib-2.0"),
            ],
            &[],
            RUN_WITHIN,
        ))
        .expect("pkg-config's flags in UTF-8");
        let sources = beside_the_manifest("tests/fixtures/parser-cat");
        let tables = sources.join("generated");
        let units: Vec<PathBuf> = UNITS.iter().map(|unit| sources.join(unit)).collect();
        let program = place.join("parser-cat");
        let mut arguments: Vec<&OsStr> = BUILT_WITH.iter().map(OsStr::new).collect();
        if build == Build::AsVteBuildsIt {
            arguments.push(OsStr::new(WITH_EVERY_SEQUENCE));
        }
        arguments.extend([OsStr::new("-I"), place.as_os_str()]);
        arguments.extend([OsStr::new("-I"), tables.as_os_str()]);
        arguments.extend(units.iter().map(|unit| unit.as_os_str()));
        arguments.extend(glib.split_whitespace().map(OsStr::new));
        arguments.extend([OsStr::new("-o"), program.as_os_str()]);
        said(Path::new("c++"), &arguments, &[], COMPILED_WITHIN);
        // Kept beside the directory, which goes: moved into its place
        // whole, so that a run beside this one finds a whole program.
        let kept = Path::new(env!("CARGO_TARGET_TMPDIR")).join(match build {
            Build::AsVteBuildsIt => "parser-cat-0.80.1",
            Build::AsTheLibraryParses => "parser-cat-0.80.1-library",
        });
        replacement::moved(
            replacement::Name::path(&program),
            replacement::Name::path(&kept),
            replacement::Existing::Replaced,
        )
        .expect("parser-cat kept");
        kept
    }

    /// What VTE's parser-cat built as `build` says writes of `input`.
    fn vte_s(input: &[u8], build: Build) -> Vec<u8> {
        let written: Vec<&OsStr> = WRITTEN.iter().map(OsStr::new).collect();
        said(parser_cat(build), &written, input, RUN_WITHIN)
    }

    /// The names of the sequences the emulator adds to VTE's, from
    /// `data/added-sequences.tsv`.
    fn added() -> Vec<String> {
        std::fs::read_to_string(beside_the_manifest("data/added-sequences.tsv"))
            .expect("the added sequences")
            .lines()
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split('\t').nth(1).map(str::to_owned))
            .collect()
    }

    /// The functions VTE's library leaves out of its tables (departure 8):
    /// those its generated tables give as `_VTE_NOQ`, which are entries
    /// only where `PARSER_INCLUDE_NOP` is defined. A function VTE's parser
    /// codes for by its own code rather than by a table -- `DOCS`, `IRR`,
    /// `CnD`, `GnDMm` -- stays in the library, flagged a no-op or not.
    fn left_out() -> &'static [String] {
        static LEFT_OUT: OnceLock<Vec<String>> = OnceLock::new();
        LEFT_OUT.get_or_init(|| {
            let tables = beside_the_manifest("tests/fixtures/parser-cat/generated");
            let mut names = Vec::new();
            for entry in std::fs::read_dir(&tables).expect("VTE's generated tables") {
                let path = entry.expect("a generated table").path();
                if path.extension() != Some(OsStr::new("hh")) {
                    continue;
                }
                let table = std::fs::read_to_string(&path).expect("a generated table in UTF-8");
                names.extend(table.lines().filter_map(|line| {
                    let rest = line.strip_prefix("_VTE_NOQ(")?;
                    rest.split_once(',').map(|(name, _)| name.to_owned())
                }));
            }
            assert!(!names.is_empty(), "VTE's tables leave nothing out");
            names
        })
    }

    /// The function `sequence` codes for in VTE's tables as `build` has
    /// them, by the port's departures: none for a sequence the emulator
    /// adds (departure 11, the kitty keyboard protocol), which VTE's tables
    /// lack; VTE's own function alone for one that also codes for it,
    /// `DECRQUPSS_OR_KITTY_KEYBOARD_QUERY`; and none, in the library's
    /// tables, for a function VTE's library leaves out (departure 8,
    /// [`left_out`]).
    fn known_to_vte(sequence: &Sequence, added: &[String], build: Build) -> Command {
        let command = sequence.command();
        let word = command.word();
        if added.iter().any(|name| name == word) {
            return Command::None;
        }
        let own = added
            .iter()
            .find_map(|name| word.strip_suffix(&format!("_OR_{name}")))
            .and_then(|own| Command::ALL.into_iter().find(|known| known.word() == own))
            .unwrap_or(command);
        if build == Build::AsTheLibraryParses && left_out().iter().any(|name| name == own.word()) {
            Command::None
        } else {
            own
        }
    }

    /// `text` onto `line`.
    fn put(line: &mut Vec<u8>, text: &str) {
        line.extend_from_slice(text.as_bytes());
    }

    /// What parser-cat writes of `sequence` (its `PrettyPrinter::print_seq`
    /// with `--plain --codepoints`), coding for `command` in VTE's tables,
    /// onto `line`: its bytes, as parser-cat writes a final of a sequence
    /// its tables do not know as one byte, the character's code cut to its
    /// low eight bits.
    fn write_sequence(sequence: &Sequence, command: Command, line: &mut Vec<u8>) {
        let terminator = sequence.terminator();
        let code = u32::from(terminator);
        let word = command.word();
        match sequence.kind() {
            Kind::None => put(line, "{NONE}"),
            Kind::Ignore => put(line, "{IGNORE}"),
            Kind::Graphic => put(line, &format!("[{code:04X} {terminator}]")),
            Kind::Control | Kind::Escape => put(line, &format!("{{{word}}}")),
            Kind::Csi | Kind::Dcs if command != Command::None => {
                put(line, &format!("{{{word}"));
                write_parameters(sequence, line);
                put(line, "}");
            }
            kind @ (Kind::Csi | Kind::Dcs) => write_unknown(sequence, kind, line),
            Kind::Osc => put(line, &format!("{{OSC \"{}\"}}", sequence.string_utf8())),
            Kind::Sci if code <= 0x20 => put(line, &format!("{{SCI {}/{}}}", code / 16, code % 16)),
            Kind::Sci => {
                put(line, "{SCI ");
                line.extend_from_slice(&[low_byte(code), b'}']);
            }
            kind @ (Kind::Apc | Kind::Pm | Kind::Sos) => {
                panic!("the parser completes no {kind:?}")
            }
        }
    }

    /// What parser-cat writes of a control sequence or a device control
    /// string, `kind`, its tables do not know: its kind, its parameter
    /// character, its parameters, its intermediates and its final.
    fn write_unknown(sequence: &Sequence, kind: Kind, line: &mut Vec<u8>) {
        put(line, if kind == Kind::Csi { "{CSI" } else { "{DCS" });
        let intermediates = sequence.intermediates();
        let parameter = parameter_character(intermediates);
        if parameter != 0 {
            line.extend_from_slice(&[b' ', low_byte(0x40 - parameter)]);
        }
        write_parameters(sequence, line);
        let mut later = without_parameter_character(intermediates);
        while later != 0 {
            let intermediate = 0x20 + (later & 0x1f) - 1;
            if intermediate == 0x20 {
                put(line, " SP");
            } else {
                line.extend_from_slice(&[b' ', low_byte(intermediate)]);
            }
            later >>= 5;
        }
        line.extend_from_slice(&[b' ', low_byte(u32::from(sequence.terminator())), b'}']);
    }

    /// The low eight bits of `code`, as C++ keeps of a code point pushed
    /// onto a string of bytes.
    fn low_byte(code: u32) -> u8 {
        code.to_le_bytes()[0]
    }

    /// The parameters of `sequence` as parser-cat writes them (its
    /// `print_params`): a space before the first, each but those left
    /// empty by its value, a subparameter's run joined by `:`, the rest by
    /// `;`.
    fn write_parameters(sequence: &Sequence, line: &mut Vec<u8>) {
        let size = sequence.size();
        if size > 0 {
            line.push(b' ');
        }
        for index in 0..size {
            if !sequence.param_default(index) {
                put(line, &sequence.param(index, -1).to_string());
            }
            if index + 1 < size {
                line.push(if sequence.param_nonfinal(index) {
                    b':'
                } else {
                    b';'
                });
            }
        }
    }

    /// What parser-cat would write of `input` read by the emulator's UTF-8
    /// decoder and parser (its `Processor::process_data_utf8` and
    /// `PrettyPrinter`): the parser reset first, as parser-cat resets its
    /// own before each file, so that the sequence it holds is an ignored
    /// one; then each sequence the parser completes, a line ended after
    /// each LF and at the end.
    fn atomos_s(input: &[u8], added: &[String], build: Build) -> Vec<u8> {
        let mut decoder = Decoder::new();
        let mut parser = Parser::new();
        parser.reset();
        let mut written = Vec::new();
        let mut fed = |character: char, written: &mut Vec<u8>| {
            if parser.feed(character) != Kind::None {
                let sequence = parser.sequence();
                write_sequence(sequence, known_to_vte(sequence, added, build), written);
                if sequence.command() == Command::Lf {
                    written.push(b'\n');
                }
            }
        };
        decoder.decode_into(input, &mut |character| fed(character, &mut written));
        if let Some(character) = decoder.flush() {
            fed(character, &mut written);
        }
        written.push(b'\n');
        written
    }

    /// `written` with every graphic character written by its code point
    /// alone, `[0041 A]` as `[0041]`: parser-cat writes the character
    /// beside its code point where GLib's tables of the Unicode Character
    /// Database call it printable, which no table of the workspace says
    /// (not of the categories Cc, Cf, Cn and Cs), and the code point says
    /// which character it is. Both sides are written so before they are
    /// compared; a text that only looks so, such as `[0041 B]` in an OSC
    /// string, is left as it is.
    fn by_code_point(written: &[u8]) -> Vec<u8> {
        let mut normal = Vec::with_capacity(written.len());
        let mut at = 0;
        while let Some(&byte) = written.get(at) {
            normal.push(byte);
            at += 1;
            if byte != b'[' {
                continue;
            }
            let digits = written[at..]
                .iter()
                .take_while(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(*byte))
                .count();
            let character = std::str::from_utf8(&written[at..at + digits])
                .ok()
                .and_then(|digits| u32::from_str_radix(digits, 16).ok())
                .and_then(char::from_u32);
            let Some(character) = character.filter(|_| (4..=6).contains(&digits)) else {
                continue;
            };
            let after = at + digits;
            let ends = after + 1 + character.len_utf8();
            let mut encoded = [0; 4];
            if written.get(after) == Some(&b' ')
                && written.get(after + 1..ends)
                    == Some(character.encode_utf8(&mut encoded).as_bytes())
                && written.get(ends) == Some(&b']')
            {
                normal.extend_from_slice(&written[at..after]);
                at = ends;
            }
        }
        normal
    }

    /// Where the emulator's parser writes `input` other than VTE's
    /// parser-cat built as `build` says: none, or the two writings, by code
    /// point.
    fn departure(input: &[u8], added: &[String], build: Build) -> Option<(String, String)> {
        let vte = by_code_point(&vte_s(input, build));
        let atomos = by_code_point(&atomos_s(input, added, build));
        (vte != atomos).then(|| {
            (
                String::from_utf8_lossy(&vte).into_owned(),
                String::from_utf8_lossy(&atomos).into_owned(),
            )
        })
    }

    /// The inputs of the comparison: each known control, escape sequence,
    /// control sequence and device control string, with parameters,
    /// subparameters and a string; and the parser's bounds and edges --
    /// more parameters than it holds, a value past 16 bits, a string past
    /// 4096 characters, every string terminator, CAN and SUB inside each
    /// kind of sequence, C1 controls in UTF-8, ill-formed and truncated
    /// UTF-8.
    fn inputs() -> Vec<(String, Vec<u8>)> {
        let mut inputs = known();
        inputs.extend(edges());
        inputs.extend(ill_formed());
        inputs
    }

    /// Each known control, escape sequence, control sequence and device
    /// control string, by its name.
    fn known() -> Vec<(String, Vec<u8>)> {
        let mut inputs = Vec::new();
        for (control, name) in CONTROL {
            inputs.push((format!("control {name}"), control.to_string().into_bytes()));
        }
        for (terminator, intermediate, name) in ESCAPE {
            let intermediate = intermediate.map_or_default(String::from);
            inputs.push((
                format!("escape {name}"),
                format!("\u{1b}{intermediate}{terminator}").into_bytes(),
            ));
        }
        for (terminator, parameter, intermediate, name) in CSI {
            let parameter = parameter.map_or_default(String::from);
            let intermediate = intermediate.map_or_default(String::from);
            for parameters in ["", "1", "1;;65535:2:3;70000;0"] {
                inputs.push((
                    format!("control sequence {name} {parameters:?}"),
                    format!("\u{1b}[{parameter}{parameters}{intermediate}{terminator}")
                        .into_bytes(),
                ));
            }
        }
        for (terminator, parameter, intermediate, name) in DCS {
            let parameter = parameter.map_or_default(String::from);
            let intermediate = intermediate.map_or_default(String::from);
            inputs.push((
                format!("device control string {name}"),
                format!("\u{1b}P{parameter}1;2:3{intermediate}{terminator}data\u{1b}\\")
                    .into_bytes(),
            ));
        }
        inputs
    }

    /// The parser's bounds and edges in sequences and strings, each by what
    /// it is.
    fn edges() -> Vec<(String, Vec<u8>)> {
        let mut inputs = Vec::new();
        let many = (0..40).fold(String::new(), |mut many, number| {
            let _ = write!(many, "{number};");
            many
        });
        let long = "x".repeat(5000);
        for (name, input) in [
            (
                "more parameters than the parser holds",
                format!("\u{1b}[{many}m"),
            ),
            (
                "a value past 16 bits",
                "\u{1b}[99999999;4294967296H".to_owned(),
            ),
            (
                "an operating system command ended by BEL",
                "\u{1b}]0;title\u{7}".to_owned(),
            ),
            (
                "an operating system command ended by ST",
                "\u{1b}]2;title\u{1b}\\".to_owned(),
            ),
            (
                "an operating system command ended by C1 ST",
                "\u{1b}]2;title\u{9c}".to_owned(),
            ),
            (
                "an operating system command in C1",
                "\u{9d}8;;uri\u{9c}".to_owned(),
            ),
            (
                "a string past 4096 characters",
                format!("\u{1b}]2;{long}\u{7}"),
            ),
            (
                "a device control string past 4096",
                format!("\u{1b}P$q{long}\u{1b}\\"),
            ),
            (
                "CAN inside a control sequence",
                "\u{1b}[1;2\u{18}m".to_owned(),
            ),
            (
                "SUB inside a control sequence",
                "\u{1b}[1;2\u{1a}m".to_owned(),
            ),
            (
                "CAN inside a string",
                "\u{1b}]0;ti\u{18}tle\u{7}".to_owned(),
            ),
            (
                "ESC inside a control sequence",
                "\u{1b}[1;\u{1b}[2m".to_owned(),
            ),
            (
                "a C0 control inside a control sequence",
                "\u{1b}[1\nm".to_owned(),
            ),
            (
                "DEL inside a control sequence",
                "\u{1b}[1\u{7f}2m".to_owned(),
            ),
            (
                "designations VTE codes for by its own code, not its tables",
                "\u{1b}%0\u{1b}%G\u{1b}&@\u{1b}!@\u{1b}\"C\u{1b}$B\u{1b}$(C\u{1b}$-A".to_owned(),
            ),
            ("a C1 control sequence introducer", "\u{9b}2J".to_owned()),
            ("a C1 device control string", "\u{90}$qm\u{9c}".to_owned()),
            ("a start of string", "\u{98}text\u{9c}after".to_owned()),
            ("a privacy message", "\u{1b}^text\u{1b}\\after".to_owned()),
            (
                "an application program command",
                "\u{1b}_text\u{1b}\\after".to_owned(),
            ),
            (
                "a single character function",
                "\u{9a}x\u{1b}Z\u{1b}Z".to_owned(),
            ),
            (
                "graphic characters",
                "a\u{e9}\u{65e5}\u{1f642}e\u{301}\u{200b}".to_owned(),
            ),
            (
                "an intermediate after a parameter",
                "\u{1b}[1 q\u{1b}[?1$p".to_owned(),
            ),
            ("four intermediates", "\u{1b}[ !\"#m\u{1b} !\"#0".to_owned()),
            (
                "a parameter character after a parameter",
                "\u{1b}[1?m".to_owned(),
            ),
        ] {
            inputs.push((name.to_owned(), input.into_bytes()));
        }
        inputs
    }

    /// Ill-formed and truncated UTF-8, each by what it is.
    fn ill_formed() -> Vec<(String, Vec<u8>)> {
        let mut inputs = Vec::new();
        for (name, input) in [
            ("an ill-formed byte", &b"a\xffb"[..]),
            ("an overlong form", b"\xc0\xaf\xe0\x80\xaf"),
            ("a surrogate", b"\xed\xa0\x80"),
            ("a sequence cut by another", b"\xe6\x97\x1b[m"),
            ("a sequence cut by the end", b"x\xf0\x9f\x99"),
            ("past the last character", b"\xf4\x90\x80\x80"),
        ] {
            inputs.push((name.to_owned(), input.to_vec()));
        }
        inputs
    }

    /// Where the emulator's parser writes `input` other than VTE's
    /// parser-cat, in each build: a line for each build that differs.
    fn departures(input: &[u8], added: &[String]) -> Vec<String> {
        [Build::AsVteBuildsIt, Build::AsTheLibraryParses]
            .into_iter()
            .filter_map(|build| {
                departure(input, added, build).map(|(vte, atomos)| {
                    format!("{build:?}:\n  VTE:    {vte:?}\n  atomos: {atomos:?}")
                })
            })
            .collect()
    }

    /// Verifies: REQ-TERMINAL-1, REQ-TERMINAL-2. Technique: differential.
    /// Oracle: reference (VTE 0.80.1's parser-cat, built from VTE's own
    /// files as VTE builds it and as VTE's library parses): every known
    /// sequence and every bound and edge of the parser is read as VTE
    /// reads it, but where the port's departures 8 and 11 say otherwise.
    #[test]
    #[ignore = "an oracle: needs c++, pkg-config and GLib's headers, and the mechanism stage runs it"]
    fn every_known_sequence_and_bound_is_read_as_vte_s_parser_cat_reads_it() {
        let added = added();
        let departures: Vec<String> = inputs()
            .into_iter()
            .flat_map(|(name, input)| {
                departures(&input, &added)
                    .into_iter()
                    .map(move |found| format!("{name}, {found}"))
            })
            .collect();
        assert!(
            departures.is_empty(),
            "{} readings other than VTE's:\n{}",
            departures.len(),
            departures.join("\n")
        );
    }

    /// A piece of what a program writes: a byte of any value, or the
    /// pieces of sequences -- their introducers, parameters, intermediates,
    /// finals and terminators -- a C1 control in UTF-8, or any character.
    fn piece() -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
        prop_oneof![
            any::<u8>().prop_map(|byte| vec![byte]),
            prop::sample::select(vec![
                &b"\x1b"[..],
                b"\x1b[",
                b"\x1b]",
                b"\x1bP",
                b"\x1b\\",
                b"\x07",
                b"\x18",
                b"\x1a",
                b"\x7f",
                b";",
                b":",
            ])
            .prop_map(<[u8]>::to_vec),
            (0x20_u8..0x7f).prop_map(|byte| vec![byte]),
            prop::collection::vec(b'0'..=b'9', 1..8),
            (0x80_u32..0xa0).prop_map(|code| {
                char::from_u32(code)
                    .expect("a C1 control")
                    .to_string()
                    .into_bytes()
            }),
            any::<char>().prop_map(|character| character.to_string().into_bytes()),
            Just(b"\xe6\x97".to_vec()),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TERMINAL-1, REQ-TERMINAL-2. Technique: property,
        /// differential. Oracle: reference (VTE 0.80.1's parser-cat, built
        /// from VTE's own files as VTE builds it and as VTE's library
        /// parses): whatever a program writes is read as VTE reads it, but
        /// where the port's departures 8 and 11 say otherwise.
        #[test]
        #[ignore = "an oracle: needs c++, pkg-config and GLib's headers, and the mechanism stage runs it"]
        fn any_bytes_are_read_as_vte_s_parser_cat_reads_them(
            pieces in prop::collection::vec(piece(), 0..96),
        ) {
            let input = pieces.concat();
            let found = departures(&input, &added());
            assert!(found.is_empty(), "{input:?} is read otherwise:\n{}", found.join("\n"));
        }
    }
}
