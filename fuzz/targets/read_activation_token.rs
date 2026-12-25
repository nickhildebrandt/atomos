// SPDX-License-Identifier: Apache-2.0

//! An activation token as a client hands it back to the compositor
//! (`xdg_activation_v1.activate`; §7: every parser boundary): any bytes,
//! read as text where they are UTF-8, are a token only where they are
//! exactly 32 lowercase hexadecimal digits, and a token read is written as
//! the very text it was read from -- never a panic, and never two texts
//! for one token.
//!
//! Checksums: none.

use atomos_wayland::activation::Token;

/// One run.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let read = Token::read(text);
    let well_formed = text.len() == 32
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    assert_eq!(read.is_some(), well_formed, "{text:?}");
    if let Some(token) = read {
        assert_eq!(token.to_string(), text);
        assert_eq!(Token::read(&token.to_string()), Some(token));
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
        eprintln!("read_activation_token: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
