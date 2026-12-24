// SPDX-License-Identifier: Apache-2.0

//! A passphrase atomos proposes: ten words of the code's own list in the
//! person's language, 110 bits -- one word list for everything atomos shows
//! as words, in place of the EFF list the standard named for it
//! (`Purpose::Passphrases`, phase 2 item 4).
//!
//! Ten words of 2,048 are 110 bits, beyond the 103 of eight of the EFF's
//! 7,776 the standard asked for; and a word is known by its first four
//! letters, as a code's is.

use atomos_secret::SecretString;

use crate::code::Unmade;
use crate::words::Language;

/// How many words a proposal has.
pub const PROPOSED: usize = 10;

/// A new passphrase of ten words of `language`'s list, one space between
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

    #[test]
    fn a_proposal_is_ten_words_of_the_language_s_list_and_another_each_time() {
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
