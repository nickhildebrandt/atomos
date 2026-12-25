// SPDX-License-Identifier: Apache-2.0

//! What a `zfs` answered, said as `atomos_testkit::zfs_answers` says it -- what it
//! printed, its columns a pool makes its own normalised, sorted where ZFS
//! promises no order, and what it complained of -- and held to a recording
//! (§7: every parser boundary; the answers are a machine's OpenZFS's, or
//! the model's).
//!
//! The input's first byte names the columns a pool makes its own and
//! whether the lines are ordered; the rest, split at its first two NUL
//! bytes, is what was printed, what was complained of, and the recording.
//! Nothing panics. Every line said is a printed line after `> ` or a
//! complained one after `! `, one for each; a transcript holds to itself;
//! and held to the recording, it fails at a line where the two differ --
//! every line before it the same -- or where the recording goes on past
//! it, or holds where the two are the same lines.
//!
//! Checksums: none.

use atomos_testkit::zfs_answers::{Otherwise, Own, Said, held};

fn exercise(data: &[u8]) {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let own = [
        Own::Identity(usize::from(first & 3)),
        Own::Time(usize::from((first >> 2) & 3)),
        Own::Size(usize::from((first >> 4) & 3)),
    ];
    let ordered = first & 0x40 == 0;
    let mut parts = rest.splitn(3, |&byte| byte == 0);
    let printed = String::from_utf8_lossy(parts.next().unwrap_or_default());
    let complained = String::from_utf8_lossy(parts.next().unwrap_or_default());
    let answers = String::from_utf8_lossy(parts.next().unwrap_or_default());
    let mut said = Said::below("pool/root", "/work");
    said.printed(&printed, &own, ordered);
    said.complained(&complained);
    let transcript = said.transcript();
    let lines =
        |text: &str| -> Vec<String> { text.split_terminator('\n').map(str::to_owned).collect() };
    let (said_lines, recorded) = (lines(&transcript), lines(&answers));
    let (printed_lines, complained_lines) = (lines(&printed).len(), lines(&complained).len());
    assert_eq!(
        said_lines.len(),
        printed_lines + complained_lines,
        "a line said for each, and only those"
    );
    assert!(
        said_lines[..printed_lines]
            .iter()
            .all(|line| line.starts_with("> "))
            && said_lines[printed_lines..]
                .iter()
                .all(|line| line.starts_with("! ")),
        "a printed line after `> `, a complained one after `! `"
    );
    assert_eq!(
        held(&transcript, &transcript),
        Ok(()),
        "a transcript held to itself"
    );
    match held(&transcript, &answers) {
        Ok(()) => assert_eq!(said_lines, recorded, "held where the lines differ"),
        Err(Otherwise::Differs {
            line,
            answered,
            recorded: there,
        }) => {
            let at = line - 1;
            assert_eq!(said_lines[..at], recorded[..at], "a difference before");
            assert_eq!(said_lines[at], answered);
            assert_eq!(recorded.get(at), there.as_ref());
            assert_ne!(
                Some(&answered),
                there.as_ref(),
                "a difference where both are the same"
            );
        }
        Err(Otherwise::Less {
            line,
            recorded: more,
        }) => {
            assert_eq!(line, said_lines.len() + 1);
            assert_eq!(
                said_lines[..],
                recorded[..said_lines.len()],
                "less, yet otherwise"
            );
            assert_eq!(recorded[said_lines.len()], more);
        }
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
        eprintln!("hold_zfs_answers: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
