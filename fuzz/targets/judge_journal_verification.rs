// SPDX-License-Identifier: Apache-2.0

//! What `journalctl --verify` and `journalctl --header` say of a sealed
//! journal's files, as `atomos_vault::sealing` holds it to proof that each
//! is sealed (Q-439): every file named in the input's first line, a `PASS:`
//! or `FAIL:` line each, the line after it and what it said before it, a
//! header's state, compatible flags and span, the stream a file's name
//! makes it the active file of -- and the verdict `atomos journal verify`
//! gives one file from both. What `journalctl` says of a file is
//! shaped by the file, which whoever was root on the machine could write.

use std::path::Path;

use atomos_vault::sealing::{
    Answer, Span, active_stream, archived, sealed_continuously, verdict, verified,
};

/// One run: the first line the files, separated by spaces; the rest what
/// `journalctl` said, read both as a verification and as a header -- and,
/// split at its first blank line, as one file's header and verification,
/// each answered with success or not by a bit of its first byte.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (named, said) = text.split_once('\n').unwrap_or((text, ""));
    let files: Vec<&Path> = named.split(' ').map(Path::new).collect();
    if let Err(unverified) = verified(said, &files) {
        let _ = unverified.to_string();
    }
    let _ = sealed_continuously(said);
    let _ = archived(said);
    let _ = Span::of(said).to_string();
    let _ = active_stream(files[0]);
    let (header, verification) = said.split_once("\n\n").unwrap_or((said, ""));
    let flags = data.first().copied().unwrap_or_default();
    let _ = verdict(
        files[0],
        &Answer {
            said: header.to_owned(),
            succeeded: flags & 1 == 0,
        },
        &Answer {
            said: verification.to_owned(),
            succeeded: flags & 2 == 0,
        },
    );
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
        eprintln!("judge_journal_verification: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
