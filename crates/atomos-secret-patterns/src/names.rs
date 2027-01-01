// SPDX-License-Identifier: Apache-2.0

//! The words that name a secret, as CONTRIBUTING §5d rule 48 reads a field's
//! name: no derived `Debug` prints a field that holds a secret as plain text
//! or bytes. The words are here once, and one matcher over a name's words;
//! each reader keeps its own split of a name into words and its own
//! condition on what the named value holds: the lint stage's rule
//! (`atomos-conformance`, C-SECRET-1) a Rust field's type and documentation,
//! the Wayland generator (`atomos-wayland-scanner`) a message's string and
//! array arguments, and the generator of protocols (`atomos-cddl`) a
//! schema's member and what its value holds.

/// The words that name a secret held as text or bytes, by measurement over
/// the repository's 3,768 fields of a derived `Debug` that carry text or
/// bytes on 2026-12-22. `pin` is none: every field it named pins a key by
/// its digest or a BPF object by its path. Measured again on 2026-12-31
/// (secretequality), none of three more words names a secret: `passwd`
/// named six fields, each holding the user database's file, `/etc/passwd`,
/// or its path; `pwd` none, and wherever the repository writes it the
/// shell's working directory; `apikey` none, and an API key's field named
/// `api_key` or `ApiKey` is split into `api` and `key`, read as key
/// material.
pub const SECRET_WORDS: &[&str] = &[
    "authorization",
    "passphrase",
    "password",
    "private",
    "psk",
    "secret",
    "token",
];

/// The words that name a secret only as bytes, in the singular alone. Held
/// as text, a key or a credential is in this repository its name -- a
/// setting's key, a map's, a vault entry, a systemd credential's name: 71
/// fields of 71 measured. Of the six held as bytes, two are secrets
/// (PostgreSQL's cancel key, twice), three public keys their documentation
/// calls public, and one a type named `Key`, a digest things are looked up
/// by. Keys held as bytes in the plural are key codes, the Wayland
/// keyboard's pressed ones (`wl_keyboard.enter`).
pub const MATERIAL_WORDS: &[&str] = &["credential", "key"];

/// The words that say a name holds no secret, though a secret word is in
/// it: a name or a reference to one (`SecretReference`, `key_name`), a
/// handle (the desktop portal's `handle_token`, which names a request and
/// grants nothing), its absence (`NoSecrets`), or a public half
/// (`public_key`).
pub const CLEARING_WORDS: &[&str] = &["handle", "name", "no", "public", "reference"];

/// What a name says of the value it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Naming {
    /// A secret, held as text or bytes: a word of [`SECRET_WORDS`].
    Secret,
    /// Key material, a secret where it is held as bytes: a word of
    /// [`MATERIAL_WORDS`], in the singular.
    Material,
    /// No secret: no such word, or a word of [`CLEARING_WORDS`].
    Neither,
}

/// What a name of `words`, each in lower case, says of its value: neither
/// where a word of it, or that word's plural, clears it; a secret where a
/// word or its plural is one of [`SECRET_WORDS`]; material where a word is
/// one of [`MATERIAL_WORDS`]; neither otherwise.
#[must_use]
pub fn naming(words: &[&str]) -> Naming {
    let has = |lexicon: &[&str], plural: bool| {
        words.iter().any(|word| {
            lexicon
                .iter()
                .any(|entry| *word == *entry || (plural && word.strip_suffix('s') == Some(*entry)))
        })
    };
    if has(CLEARING_WORDS, true) {
        Naming::Neither
    } else if has(SECRET_WORDS, true) {
        Naming::Secret
    } else if has(MATERIAL_WORDS, false) {
        Naming::Material
    } else {
        Naming::Neither
    }
}

#[cfg(test)]
mod tests {
    use super::{CLEARING_WORDS, MATERIAL_WORDS, Naming, SECRET_WORDS, naming};

    /// Verifies: REQ-WEBPROTOCOL-12. Technique: decision-table. Oracle: specification.
    /// A clearing word, or its plural, clears a name before anything; a
    /// secret word or its plural names a secret; a material word names
    /// material in the singular alone; no word of the lists names neither.
    #[test]
    fn a_name_s_words_say_secret_material_or_neither() {
        for (words, said) in [
            (&["password"][..], Naming::Secret),
            (&["api", "tokens"][..], Naming::Secret),
            (&["private", "key"][..], Naming::Secret),
            (&["key"][..], Naming::Material),
            (&["cancel", "credential"][..], Naming::Material),
            (&["keys"][..], Naming::Neither),
            (&["credentials"][..], Naming::Neither),
            (&["key", "name"][..], Naming::Neither),
            (&["public", "key"][..], Naming::Neither),
            (&["handle", "token"][..], Naming::Neither),
            (&["no", "secrets"][..], Naming::Neither),
            (&["secret", "references"][..], Naming::Neither),
            (&["user"][..], Naming::Neither),
            (&["passwd"][..], Naming::Neither),
            (&["pwd"][..], Naming::Neither),
            (&[][..], Naming::Neither),
        ] {
            assert_eq!(naming(words), said, "{words:?}");
        }
    }

    /// Verifies: REQ-WEBPROTOCOL-12. Technique: exhaustive. Oracle: invariant.
    /// Every word of each list says what its list does alone, and the lists
    /// are sorted and share no word.
    #[test]
    fn every_word_of_each_list_says_its_list_alone() {
        for (list, said) in [
            (SECRET_WORDS, Naming::Secret),
            (MATERIAL_WORDS, Naming::Material),
            (CLEARING_WORDS, Naming::Neither),
        ] {
            assert!(list.windows(2).all(|pair| pair[0] < pair[1]), "{list:?}");
            for word in list {
                assert_eq!(naming(&[*word]), said, "{word}");
            }
        }
        for word in SECRET_WORDS {
            assert!(!MATERIAL_WORDS.contains(word) && !CLEARING_WORDS.contains(word));
        }
    }
}
