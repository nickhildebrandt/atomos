// SPDX-License-Identifier: Apache-2.0

//! Another's text as a terminal is shown it (`atomos-terminal-text`,
//! archreview R26-9): any bytes in their pieces, escaped and quoted, and read
//! back as a quoted value, never a panic -- the pieces put back are the
//! bytes, neither form hands a terminal a control but the escaped form's line
//! feed, the quoted form reads back into the bytes, and a text's width is its
//! characters' advances and its halves' sum.

/// One run: the input's pieces, its two forms and its width.
fn exercise(data: &[u8]) {
    use atomos_terminal_text::{Foreign, Piece, advances, unquoted, width};
    let foreign = Foreign::new(data);
    let mut back = Vec::new();
    for piece in foreign.pieces() {
        match piece {
            Piece::Text(text) => back.extend_from_slice(text.as_bytes()),
            Piece::Control(character, _) => {
                let mut buffer = [0; 4];
                back.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
            }
            Piece::Malformed(byte) => back.push(byte),
        }
    }
    assert_eq!(back, data);
    let acts = |character: char| {
        atomos_terminal_text::Control::of(character).is_some() && character != '\n'
    };
    let escaped = foreign.escaped();
    assert!(!escaped.chars().any(acts));
    let quoted = foreign.quoted();
    assert!(!quoted.chars().any(acts) && !quoted.contains('\n'));
    assert_eq!(unquoted(&quoted).as_deref(), Some(data));
    // The input itself, where it is a text, read as a quoted value would be.
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = unquoted(text);
    }
    assert_eq!(
        width(&escaped),
        advances(&escaped)
            .map(|(_, columns)| columns)
            .sum::<usize>()
    );
    // A text's width is its halves', but where the second begins with the
    // selector that widens the first's last character.
    let middle = (0..=escaped.len() / 2)
        .rev()
        .find(|&at| escaped.is_char_boundary(at))
        .unwrap_or(0);
    let (first, second) = escaped.split_at(middle);
    if !second.starts_with('\u{fe0f}') {
        assert_eq!(width(&escaped), width(first) + width(second));
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("escape_terminal_text: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
