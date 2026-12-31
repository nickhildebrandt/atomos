// SPDX-License-Identifier: GPL-3.0-or-later

//! Every known sequence fed to a terminal: each control, escape sequence,
//! control sequence and device control string of VTE 0.80.1's
//! parser-seq.py and this crate's additions, the control sequences and
//! strings with no parameter, with 0, with three, and with the largest a
//! parameter holds. Whatever a sequence does, or if VTE leaves it undone,
//! the terminal keeps its cursor on the screen and no row wider than the
//! screen, and a parser beside it reads the sequence as the function the
//! table names.

mod common;

use atomos_terminal_emulator::parser::{Command, Kind, Parser, SequenceBuilder};
use atomos_terminal_emulator::row::Row;
use atomos_terminal_emulator::terminal::Terminal;

use common::sequences::{CONTROL, CSI, DCS, ESCAPE};
use common::standard;

/// The parameters each control sequence and string is fed with: none, 0,
/// three, and the largest a parameter holds.
const PARAMETERS: [&[i32]; 4] = [&[], &[0], &[1, 2, 3], &[65535]];

/// The escape sequences whose function the parser reads from their
/// intermediates, as VTE's `parse_host_escape` does, the designations
/// among them, and sequences of no function, with the function each codes
/// for.
const OTHERS: [(&str, &str); 19] = [
    ("\u{1b} F", "ACS"),
    ("\u{1b} G", "ACS"),
    ("\u{1b}!@", "CnD"),
    ("\u{1b}\"C", "CnD"),
    ("\u{1b}$B", "GnDMm"),
    ("\u{1b}$(C", "GnDMm"),
    ("\u{1b}$-A", "GnDMm"),
    ("\u{1b}%G", "DOCS"),
    ("\u{1b}%@", "DOCS"),
    ("\u{1b}&@", "IRR"),
    ("\u{1b}(0", "GnDm"),
    ("\u{1b})B", "GnDm"),
    ("\u{1b}-A", "GnDm"),
    ("\u{1b}#0", "NONE"),
    ("\u{1b}$ 0", "NONE"),
    ("\u{1b}[<x", "NONE"),
    ("\u{1b}Pa\u{1b}\\", "NONE"),
    ("\u{1b}Z0", "NONE"),
    ("\u{1b}]0;title\u{7}", "OSC"),
];

/// The function of the last sequence `text` completes, read by a parser
/// of its own; `None` if it completes none.
fn parsed(text: &str) -> Option<Command> {
    let mut parser = Parser::new();
    let mut command = None;
    for character in text.chars() {
        if !matches!(parser.feed(character), Kind::None | Kind::Ignore) {
            command = Some(parser.sequence().command());
        }
    }
    command
}

/// The terminal's cursor is on the screen, or just past its last column
/// as a pending wrap leaves it, and no row of the screen is wider than
/// the screen.
fn assert_within_bounds(terminal: &Terminal, text: &str) {
    let cursor = terminal.cursor();
    assert!(
        (0..terminal.rows()).contains(&cursor.row),
        "{text:?}: {cursor:?}"
    );
    assert!(
        (0..=terminal.columns()).contains(&cursor.col),
        "{text:?}: {cursor:?}"
    );
    for row in 0..terminal.rows() {
        let width = terminal.row(row).map_or(0, Row::len);
        assert!(
            i64::try_from(width).is_ok_and(|width| width <= terminal.columns()),
            "{text:?}: row {row} of {width} cells"
        );
    }
}

/// Feeds `text` to a new terminal, which stays within its bounds; a
/// parser beside it reads the function `name`.
fn check(text: &str, name: &str) {
    assert_eq!(parsed(text).map(Command::word), Some(name), "{text:?}");
    let mut terminal = standard();
    terminal.feed(text.as_bytes());
    assert_within_bounds(&terminal, text);
}

/// The text of the sequence of `kind`, final `terminator`, parameter
/// character `parameter`, intermediate `intermediate` and `params`; a
/// device control string's data is `m`.
fn written(
    kind: Kind,
    terminator: char,
    parameter: Option<char>,
    intermediate: Option<char>,
    params: &[i32],
) -> String {
    let mut builder = SequenceBuilder::new(kind, terminator);
    if let Some(parameter) = parameter {
        builder.set_parameter_character(parameter);
    }
    if let Some(intermediate) = intermediate {
        builder.append_intermediate(intermediate);
    }
    builder.append_params(params);
    if kind == Kind::Dcs {
        builder.set_string("m");
    }
    builder.to_text(false)
}

/// Every known sequence, each with every set of parameters it takes,
/// with the function it codes for.
fn every_sequence() -> Vec<(String, &'static str)> {
    let mut sequences = Vec::new();
    for (control, name) in CONTROL {
        sequences.push((control.to_string(), name));
    }
    for (terminator, intermediate, name) in ESCAPE {
        let mut text = String::from('\u{1b}');
        text.extend(intermediate);
        text.push(terminator);
        sequences.push((text, name));
    }
    for params in PARAMETERS {
        for (terminator, parameter, intermediate, name) in CSI {
            let text = written(Kind::Csi, terminator, parameter, intermediate, params);
            sequences.push((text, name));
        }
        for (terminator, parameter, intermediate, name) in DCS {
            let text = written(Kind::Dcs, terminator, parameter, intermediate, params);
            sequences.push((text, name));
        }
    }
    for (text, name) in OTHERS {
        sequences.push((text.to_owned(), name));
    }
    sequences
}

/// Verifies: REQ-TERMINAL-2. Technique: boundary. Oracle: invariant (the
/// cursor on the screen, no row wider than it, VTE 0.80.1's bounds of
/// every handler) and VTE 0.80.1's parser-seq.py (the function each
/// sequence codes for).
#[test]
fn every_known_sequence_keeps_a_new_terminal_within_its_bounds() {
    let sequences = every_sequence();
    assert_eq!(sequences.len(), 52 + 48 + 4 * (205 + 22) + OTHERS.len());
    for (text, name) in &sequences {
        check(text, name);
    }
}

/// Verifies: REQ-TERMINAL-2. Technique: state-transition. Oracle:
/// invariant (the cursor on the screen and no row wider than it after
/// each sequence, whatever the ones before left set: margins, modes, the
/// other screen, the character sets).
#[test]
fn every_known_sequence_in_turn_keeps_one_terminal_within_its_bounds() {
    let mut terminal = standard();
    for (text, _) in every_sequence() {
        terminal.feed(text.as_bytes());
        terminal.feed(b"x\xc3\xa9\xe4\xb8\x80");
        assert_within_bounds(&terminal, &text);
    }
}

/// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
/// parser-seq.py (each function's name, and whether VTE leaves it
/// undone): every function has a name of its own, and those VTE leaves
/// undone are the ones it marks so.
#[test]
fn every_function_has_its_own_name_and_says_whether_it_is_left_undone() {
    let mut names: Vec<&str> = Command::ALL.into_iter().map(Command::word).collect();
    assert!(names.iter().all(|name| !name.is_empty()));
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), Command::ALL.len());
    let undone: Vec<&str> = Command::ALL
        .into_iter()
        .filter(|command| command.is_nop())
        .map(Command::word)
        .collect();
    for name in ["ACK", "BPH", "CnD", "DOCS", "GnDMm", "IRR", "XTERM_STM"] {
        assert!(undone.contains(&name), "{name}");
    }
    for name in ["NONE", "GRAPHIC", "ACS", "GnDm", "CUP", "SGR", "OSC"] {
        assert!(!undone.contains(&name), "{name}");
    }
}
