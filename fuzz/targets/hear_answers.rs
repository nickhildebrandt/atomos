// SPDX-License-Identifier: Apache-2.0

//! A console line as `atomos test` hears the test daemon, its prober and its
//! breaker say what they answered (§7: every parser boundary): an answer or a
//! broken claim's verdict, its claim's id and origin, or nothing, never a
//! panic; what is heard said again and heard as itself.

use atomos_test_world::answer::{Answer, Broken, Speaker, Told, Verdict, heard, told};

/// What `line` says of a claim in `speaker`'s words, said again: heard the
/// same, and the same once more -- what is said once is said for good.
fn again<V: Verdict + PartialEq + std::fmt::Debug>(line: &str, speaker: Speaker) {
    let Some(once) = heard::<V>(line, speaker) else {
        return;
    };
    let said = |told_: &Told<V>| told(speaker, &told_.id, &told_.origin, &told_.verdict);
    let twice = heard::<V>(&said(&once), speaker).expect("a line said is heard");
    let thrice = heard::<V>(&said(&twice), speaker).expect("a line said is heard");
    assert_eq!(twice, thrice);
    assert_eq!(said(&twice), said(&thrice));
}

/// One run: the line heard as each speaker's answer and as a broken claim.
fn exercise(data: &[u8]) {
    let line = String::from_utf8_lossy(data);
    for speaker in [Speaker::Machine, Speaker::Prober, Speaker::Breaker] {
        again::<Answer>(&line, speaker);
        again::<Broken>(&line, speaker);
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
        eprintln!("hear_answers: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
