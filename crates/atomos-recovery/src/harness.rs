// SPDX-License-Identifier: Apache-2.0

//! The fuzz target's way past the three check words (CONTRIBUTING §7, "A
//! format that carries checksums is fuzzed past them"): the check words of
//! any 24 words, under a kind's header and a language's, as a ceremony
//! writes them, so that the reader is reached behind its check -- the kind's
//! byte, a correction and the key. Behind the feature `harness`, which no
//! build root of the main workspace turns on (`fuzzing-only`, C-CRYPTO-3),
//! as `atomos-archive-read`'s.

use crate::check::{self, DATA, WORDS};
use crate::{Kind, Language};

/// The 27 words of `data`, each taken as its 11 lowest bits, with the three
/// check words a code of the kind `K` in `language` has.
#[must_use]
pub fn checked<K: Kind>(language: Language, data: &[u16; DATA]) -> [u16; WORDS] {
    let mut held = [0_u16; DATA];
    for (to, from) in held.iter_mut().zip(data) {
        *to = from & 0x7ff;
    }
    let mut words = [0_u16; WORDS];
    words[..DATA].copy_from_slice(&held);
    words[DATA..].copy_from_slice(&check::checked(
        &crate::code::header(K::NAME, language),
        &held,
    ));
    words
}

/// The word `symbol`, its 11 lowest bits, stands for in `language`.
#[must_use]
pub fn word(language: Language, symbol: u16) -> &'static str {
    language.word_at(symbol & 0x7ff)
}

#[cfg(test)]
mod tests {
    use super::{checked, word};
    use crate::check::DATA;
    use crate::{Kind, Language, PersonalRecoveryCode, Reading, read};

    /// The text of `symbols` in `language`.
    fn text(language: Language, symbols: &[u16]) -> String {
        symbols
            .iter()
            .map(|symbol| word(language, *symbol))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Verifies: the fuzz target's way past the check words. Technique:
    /// equivalence partitioning -- the words as written, and with one word
    /// wrong. Oracle: the reader (`crate::read`), which corrects one word
    /// and names it: words the harness wrote with their check words read
    /// whole, and one wrong word among them is corrected where it lies.
    #[test]
    fn words_written_with_their_check_words_read_whole_and_one_wrong_is_corrected() {
        let language = Language::English;
        let mut data = [0_u16; DATA];
        for (index, word) in data.iter_mut().enumerate() {
            *word = u16::try_from(index * 77 + 5).expect("small") & 0x7ff;
        }
        // The first word carries the kind's byte, as every code's does.
        data[0] = u16::from(crate::code::tagged(PersonalRecoveryCode::NAME)) << 3;
        let words = checked::<PersonalRecoveryCode>(language, &data);
        let whole: Reading<PersonalRecoveryCode> =
            read(&text(language, &words), Some(language)).expect("whole");
        assert_eq!(whole.corrected(), None);
        let mut wrong = words;
        wrong[10] ^= 1;
        let corrected: Reading<PersonalRecoveryCode> =
            read(&text(language, &wrong), Some(language)).expect("corrected");
        assert_eq!(
            corrected.corrected().map(|correction| correction.position),
            Some(11)
        );
    }
}
