// SPDX-License-Identifier: Apache-2.0

//! An administrator's entry as a project's list holds one, for the tests of
//! every crate that reads, signs with or changes the list: written once
//! (CONTRIBUTING.md §5d rule 30), the vault's one type of it
//! (`atomos_vault::administrator::Administrator`).

use atomos_vault::administrator::{Administrator, PrivateKey};

/// The day [`entry`]'s key was made.
pub const CREATED: &str = "2026-12-12";

/// The day [`entry`]'s key expires: a year after [`CREATED`], the longest a
/// key is good for (Q-389).
pub const EXPIRES: &str = "2027-12-12";

/// The administrator `name`, by a public key of a key made for the test
/// alone, made on [`CREATED`] and good until [`EXPIRES`].
///
/// # Panics
///
/// Where no key can be made, or a day does not read: the test cannot go on.
#[must_use]
pub fn entry(name: &str) -> Administrator {
    Administrator {
        name: name.to_owned(),
        key: PrivateKey::generate()
            .and_then(|key| key.public())
            .expect("a key"),
        created: CREATED.parse().expect("a day"),
        expires: EXPIRES.parse().expect("a day"),
    }
}

#[cfg(test)]
mod tests {
    use super::{CREATED, EXPIRES, entry};

    /// Verifies: CONTRIBUTING.md §5d rule 30. Technique: partition, two
    /// entries. Oracle: specification (Q-389) -- each named as asked, its
    /// days a key's, a year long, and a key of its own.
    #[test]
    fn an_entry_is_named_as_asked_by_a_key_of_its_own_good_for_a_year() {
        let (nick, anna) = (entry("nick"), entry("anna"));
        assert_eq!((nick.name.as_str(), anna.name.as_str()), ("nick", "anna"));
        assert_eq!(
            (nick.created.to_string(), nick.expires.to_string()),
            (CREATED.to_owned(), EXPIRES.to_owned())
        );
        nick.bounded().expect("a year at most");
        assert_ne!(nick.key, anna.key);
    }
}
