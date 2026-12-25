// SPDX-License-Identifier: GPL-3.0-or-later

//! What polkit's agent helper says, as the polkit agent reads it (decision
//! 0244; §7: every parser boundary), and the authentication conversation
//! it drives. The input is cut in two where its first byte says, and each
//! piece is handed to the line reader as a connection hands it bytes: the
//! lines read are the lines read at once, an unreadable line last and
//! nothing after it, never a panic; every line is
//! held to the helper's bound; a message the helper escapes reads back as
//! it was; and the lines, with an answer after each prompt, drive GNOME
//! Shell's conversation, which ends at most once and is silent after.
//!
//! Checksums: none.

use atomos_polkit_agent_model::conversation::{Conversation, Effect, Event};
use atomos_polkit_agent_model::helper::{self, LINE_LIMIT, Lines, Said};

/// One run.
fn exercise(data: &[u8]) {
    let Some((&cut, bytes)) = data.split_first() else {
        return;
    };
    let cut = usize::from(cut).min(bytes.len());
    let mut whole = Lines::default();
    let at_once = whole.read(bytes);
    let mut pieces = Lines::default();
    let mut in_pieces = pieces.read(&bytes[..cut]);
    in_pieces.extend(pieces.read(&bytes[cut..]));
    assert_eq!(at_once, in_pieces);
    assert!(at_once.iter().rev().skip(1).all(Result::is_ok));
    for line in bytes.split(|byte| *byte == b'\n') {
        if let Ok(said) = helper::read(line) {
            assert!(line.len() < LINE_LIMIT);
            if let Said::Prompt { text, .. } | Said::Error(text) | Said::Info(text) = said {
                assert!(!text.contains('\0'));
            }
        }
    }
    let mut conversation = Conversation::new();
    let mut ends = 0;
    for line in at_once.into_iter().map_while(Result::ok) {
        let prompt = matches!(line, Said::Prompt { .. });
        let mut effects = conversation.on(Event::Said(line));
        if prompt {
            effects.extend(conversation.on(Event::Answered));
        }
        ends += effects
            .iter()
            .filter(|effect| matches!(effect, Effect::End(_)))
            .count();
        if conversation.ended() {
            assert!(conversation.on(Event::Lost).is_empty());
        }
    }
    assert!(ends <= 1);
    if let Ok(answer) = helper::answer(&String::from_utf8_lossy(bytes)) {
        let answer = answer.expose_secret();
        assert_eq!(answer.last(), Some(&b'\n'));
        assert!(!answer[..answer.len() - 1].contains(&b'\n'));
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_polkit_helper: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
