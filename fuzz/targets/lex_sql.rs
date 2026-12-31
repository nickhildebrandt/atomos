// SPDX-License-Identifier: Apache-2.0

//! SQL as the pooler's own lexer and classifier read it (decision 0158,
//! §7: every parser boundary), with plain strings taking backslash escapes
//! and without. Whatever the bytes are, the lexer refuses them or gives
//! tokens in order, apart and within the text; a refusal's place lies
//! within the text, at a character's first byte, or at the first byte that
//! does not read where the text is not UTF-8, its line and column counted
//! from one; every name and string reads or is refused without a crash;
//! and the classifier's statements lie within the text, in order.
//!
//! Checksums: none.

use atomos_pgwire::{classifier, lexer};

/// One run: the text lexed and classified under both string settings.
fn exercise(data: &[u8]) {
    for standard in [true, false] {
        match lexer::lex(data, standard) {
            Ok(tokens) => {
                let mut end = 0;
                for token in &tokens {
                    assert!(
                        end <= token.start && token.start < token.end && token.end <= data.len()
                    );
                    end = token.end;
                    let _ = lexer::name(data, token);
                    let _ = lexer::string(data, token, standard);
                }
            }
            Err(refused) => placed(data, &refused),
        }
        match classifier::classify(data, standard) {
            Ok(statements) => {
                let mut end = 0;
                for statement in &statements {
                    assert!(end <= statement.start && statement.start <= statement.end);
                    assert!(statement.end <= data.len());
                    end = statement.end;
                }
            }
            Err(refused) => placed(data, &refused),
        }
    }
    let _ = classifier::effects_of(data);
}

/// A refusal of `data` held to its place: within the text and at a
/// character's first byte, or, in a text that is not UTF-8, at its first
/// byte that does not read and for that; its line and column from one, the
/// column no further than the characters before it.
fn placed(data: &[u8], refused: &lexer::Error) {
    let location = refused.location();
    let at = location.offset();
    match std::str::from_utf8(data) {
        Ok(text) => {
            assert!(at < text.len() && text.is_char_boundary(at));
            assert_ne!(refused.fault(), lexer::Fault::Undecodable);
        }
        Err(undecodable) => {
            assert_eq!(at, undecodable.valid_up_to());
            assert_eq!(refused.fault(), lexer::Fault::Undecodable);
        }
    }
    let characters = String::from_utf8_lossy(&data[..at]).chars().count();
    let within = |place: u64| {
        usize::try_from(place).is_ok_and(|place| (1..=characters + 1).contains(&place))
    };
    assert!(within(location.line()) && within(location.column()));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
