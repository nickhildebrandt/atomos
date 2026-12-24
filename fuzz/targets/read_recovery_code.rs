// SPDX-License-Identifier: Apache-2.0

//! A recovery code as a person types it back from paper, read by the one
//! engine of every recovery code (`atomos-recovery`): white space, case,
//! hyphens and position numbers read past, each word looked up by its first
//! four letters on the list of the language asked for or told, the check of
//! the 27 words held under each kind's header, one word corrected, and the
//! kind's byte the words carry. The first byte chooses the kind asked for
//! and whether a language is; the rest is the text. Where the text is a
//! code, it is read again to the same code, a corrected position is one of
//! the 27, and its key is derived. What is typed is anyone's: a mistake, or
//! a paper someone else wrote.

use atomos_recovery::{
    KeyName, Kind, Language, PersonalRecoveryCode, ProjectRecoveryKey, Reading, ReleaseRoot, Scope,
    WORDS, read,
};

/// The text read as a code of the kind `K`, in `language` where one is
/// given: where it is one, read again to the same key.
fn exercised<K: Kind>(text: &str, language: Option<Language>) {
    let first: Result<Reading<K>, _> = read(text, language);
    let Ok(reading) = first else {
        return;
    };
    if let Some(correction) = reading.corrected() {
        assert!((1..=WORDS).contains(&correction.position));
    }
    let Ok(scope) = Scope::named("fuzz") else {
        return;
    };
    let again: Reading<K> = read(text, Some(reading.language())).expect("read once, read again");
    let first = reading.code().seed(&scope, KeyName::SshEd25519);
    let second = again.code().seed(&scope, KeyName::SshEd25519);
    if let (Ok(first), Ok(second)) = (first, second) {
        assert_eq!(first.expose_secret(), second.expose_secret());
    }
}

/// One run: the first byte the kind and language, the rest the text.
fn exercise(data: &[u8]) {
    let Some((choice, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let language = match choice / 3 % 3 {
        0 => None,
        1 => Some(Language::English),
        _ => Some(Language::German),
    };
    match choice % 3 {
        0 => exercised::<ProjectRecoveryKey>(text, language),
        1 => exercised::<PersonalRecoveryCode>(text, language),
        _ => exercised::<ReleaseRoot>(text, language),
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
        eprintln!("read_recovery_code: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
