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
//!
//! Checksums: the three check words, a Reed-Solomon code over GF(2048)
//! bound to the kind's header, by which the reader corrects one word and
//! refuses two -- recomputed by `recomputed`, which takes the text's bytes
//! as 24 words, writes them with their check words and puts one word
//! wrong where the input asks, so that the reader reaches the kind's byte,
//! the correction and the key behind the check.

use atomos_recovery::{
    KeyName, Kind, Language, PersonalRecoveryCode, ProjectRecoveryKey, Reading, ReleaseRoot, Scope,
    WORDS, harness, read,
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

/// The words `bytes` say, two bytes each, as a code of the kind `K` in
/// `language` writes them: 24 words, their three check words, and, where
/// the bytes after the 48 say so, one word put wrong -- the position and
/// the word it becomes.
fn recomputed<K: Kind>(language: Language, bytes: &[u8]) -> String {
    let mut data = [0_u16; WORDS - 3];
    for (word, pair) in data.iter_mut().zip(bytes.chunks(2)) {
        *word = pair
            .iter()
            .rev()
            .fold(0_u16, |word, byte| (word << 8) | u16::from(*byte));
    }
    let mut words = harness::checked::<K>(language, &data);
    if let [position, high, low, ..] = bytes.get(48..).unwrap_or_default() {
        words[usize::from(*position) % WORDS] = u16::from_be_bytes([*high, *low]);
    }
    words
        .iter()
        .map(|symbol| harness::word(language, *symbol))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The text read as a code of the kind `K`: as typed, or, where the choice
/// says so, the input's bytes written as such a code by [`recomputed`].
fn chosen<K: Kind>(text: &[u8], language: Option<Language>, written: bool) {
    if written {
        let words = recomputed::<K>(language.unwrap_or(Language::English), text);
        exercised::<K>(&words, language);
    } else if let Ok(text) = std::str::from_utf8(text) {
        exercised::<K>(text, language);
    }
}

/// One run: the first byte the kind, the language and whether the rest is
/// the text or the words to write as a code; the rest the text.
fn exercise(data: &[u8]) {
    let Some((choice, rest)) = data.split_first() else {
        return;
    };
    let language = match choice / 3 % 3 {
        0 => None,
        1 => Some(Language::English),
        _ => Some(Language::German),
    };
    let written = choice / 9 % 2 == 1;
    match choice % 3 {
        0 => chosen::<ProjectRecoveryKey>(rest, language, written),
        1 => chosen::<PersonalRecoveryCode>(rest, language, written),
        _ => chosen::<ReleaseRoot>(rest, language, written),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
