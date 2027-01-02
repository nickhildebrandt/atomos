// SPDX-License-Identifier: Apache-2.0

//! Another's text as a terminal is shown it (`atomos-terminal-text`,
//! archreview R26-9): any bytes in their pieces, escaped and quoted, and read
//! back as a quoted value, never a panic -- the pieces put back are the
//! bytes, neither form hands a terminal a control but the escaped form's line
//! feed, the quoted form reads back into the bytes, a text's width is its
//! characters' advances and its halves' sum, and each character's width
//! class one its columns allow. Its seed `widths` holds a character of each
//! class.
//!
//! Checksums: none.

/// One run: the input's pieces, its two forms and its width.
fn exercise(data: &[u8]) {
    use atomos_terminal_text::{
        Foreign, Piece, WidthClass, advances, columns, unquoted, width, width_class,
    };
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
    // A character's columns are in doubt only where one or two of them rest
    // on its class: an ambiguous or private-use character takes one, an
    // emoji of emoji presentation two.
    for character in String::from_utf8_lossy(data).chars() {
        let allowed: &[usize] = match width_class(character) {
            WidthClass::Settled => &[0, 1, 2],
            WidthClass::Ambiguous | WidthClass::PrivateUse => &[1],
            WidthClass::EmojiPresentation => &[2],
        };
        assert!(allowed.contains(&columns(character)));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
