// SPDX-License-Identifier: Apache-2.0

//! A passphrase atomos proposes: eleven words of the code's own list in
//! the person's language, 121 bits -- one word list for everything atomos
//! shows as words, in place of the EFF list the standard named for it
//! (`Purpose::Passphrases`, phase 2 item 4).
//!
//! Eleven words of 2,048 are 121 bits: BSI TR-02102-1 (2026-01) Remark 6.4
//! (iii) asks a method of at least 120 bits of entropy for a password a
//! cryptographic secret is derived from directly -- an administrator's
//! seed file, a vault -- and grants nothing for the derivation's cost, so
//! Argon2id's does not stand in for an eleventh word (the coordinator's
//! ruling D2 on norms-r2-6, 2026-12-29). A word is known by its first four
//! letters, as a code's is.

use atomos_secret::SecretString;

use crate::code::Unmade;
use crate::words::Language;

/// How many words a proposal has: the standard's, eleven of 2,048, 121
/// bits ([`atomos_cryptography::policy::PASSPHRASES`]).
pub const PROPOSED: usize = atomos_cryptography::policy::PASSPHRASES.words;

// The list a proposal draws from is the one the standard counts its bits
// by: a list of another length would not build.
const _: () = assert!(atomos_cryptography::policy::PASSPHRASES.list == crate::words::LENGTH);

/// A new passphrase of eleven words of `language`'s list, one space between
/// each: every word drawn alone from the generator for what stays secret.
///
/// # Errors
///
/// [`Unmade`], where the machine gave no randomness.
pub fn proposal(language: Language) -> Result<SecretString, Unmade> {
    let mut words = Vec::with_capacity(PROPOSED);
    for _ in 0..PROPOSED {
        // Sixteen bits, of which the eleven a word is: 65,536 a multiple
        // of 2,048, so every word is as likely.
        let mut bytes = [0u8; 2];
        atomos_cryptography::random::private(&mut bytes)?;
        words.push(language.word_at(u16::from_be_bytes(bytes) & 0x7ff));
    }
    Ok(SecretString::from(words.join(" ")))
}

#[cfg(test)]
mod tests {
    use super::{PROPOSED, proposal};
    use crate::words::{Language, Lookup};

    /// Verifies: REQ-CRYPTO-152. Technique: boundary. Oracle: BSI
    /// TR-02102-1 (2026-01) Remark 6.4 (iii) -- a proposal carries at least
    /// 120 bits: its words times the bits of a word of a list of 2,048,
    /// and ten words, one fewer, would not.
    #[test]
    fn a_proposal_carries_at_least_the_120_bits_a_derived_key_asks() {
        for language in Language::ALL {
            let per_word = usize::try_from(language.words().len().ilog2()).expect("a few bits");
            assert_eq!(per_word, 11);
            assert!(PROPOSED * per_word >= 120, "{}", PROPOSED * per_word);
            assert!((PROPOSED - 1) * per_word < 120);
        }
    }

    #[test]
    fn a_proposal_is_eleven_words_of_the_language_s_list_and_another_each_time() {
        for language in Language::ALL {
            let one = proposal(language).expect("randomness");
            let words: Vec<&str> = one.expose_secret().split(' ').collect();
            assert_eq!(words.len(), PROPOSED);
            assert!(
                words
                    .iter()
                    .all(|word| matches!(language.looked_up(word), Lookup::Word(_))),
                "{words:?}"
            );
            let other = proposal(language).expect("randomness");
            assert_ne!(one.expose_secret(), other.expose_secret());
        }
    }
}
