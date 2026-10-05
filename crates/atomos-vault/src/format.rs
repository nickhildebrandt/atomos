// SPDX-License-Identifier: Apache-2.0

//! The file: what is on each line, and what a broken one says.
//!
//! Text, one entry per line, entry names in the clear. The reasoning is
//! [decision 0012](../../../docs/decisions/0012-the-vault-format.md); what is
//! here is the reading and the writing of it, and the refusals.

use std::collections::BTreeMap;

// Unpadded, which is what a PHC string uses and what keeps a `=` out of a file
// that is read by people.
use base64ct::{Base64Unpadded as Base64, Encoding as _};

use crate::Cost;

/// The first line of every vault, which is how one is recognised.
pub const MAGIC: &str = "atomos vault 1";

/// What separates an entry's name from what it holds.
///
/// A tab, and a name may not contain one — so a line has exactly two parts
/// however strange the name somebody chose.
const SEPARATOR: char = '\t';

/// How long a name may be.
const LONGEST_NAME: usize = 64;

/// What can go wrong with a vault.
///
/// Every variant says what was expected and what was found, because the person
/// reading it is holding a file they cannot open and has no other way to find
/// out why (§6).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The passphrase does not open this vault.
    #[error(
        "this passphrase does not open the vault. Nothing here says whether the passphrase or \
         the file is wrong, because the vault cannot tell the difference either"
    )]
    Passphrase,

    /// The file is not a vault, or is not all there.
    #[error("this is not a vault that can be read: {what}")]
    Damaged {
        /// What about it.
        what: String,
    },

    /// A key derivation nobody should accept.
    #[error(
        "the key derivation asks for m={}, t={}, p={}, and the floor is m={}, t={}, p={}. \
         Below it a stolen vault is a vault somebody opens, so this is refused rather than \
         warned about (decision 0001)",
        asked.m_cost, asked.t_cost, asked.p_cost,
        Cost::FLOOR.m_cost, Cost::FLOOR.t_cost, Cost::FLOOR.p_cost
    )]
    Weak {
        /// What the header asked for, or the caller.
        asked: Cost,
    },

    /// A key derivation no machine finishes.
    #[error(
        "the key derivation asks for m={}, t={}, p={}, and the most this project derives with \
         is m={}, t={}, p={}. The cost is read before anything in the vault can be checked, so \
         a damaged or rewritten header would otherwise hold the command for hours rather than \
         fail",
        asked.m_cost, asked.t_cost, asked.p_cost,
        Cost::CEILING.m_cost, Cost::CEILING.t_cost, Cost::CEILING.p_cost
    )]
    Excessive {
        /// What the header asked for, or the caller.
        asked: Cost,
    },

    /// A name a vault cannot hold.
    #[error(
        "{name:?} is not a usable entry name: {why}. A name is 1 to {LONGEST_NAME} characters \
         of a-z, 0-9, underscore and hyphen -- it is written in YAML as `vault:<name>` and it \
         is stored in the clear, so it is a name and not a sentence"
    )]
    Name {
        /// The name as it was given.
        name: String,
        /// What is wrong with it.
        why: &'static str,
    },

    /// No such entry.
    #[error("the vault holds no entry called {name:?}")]
    Missing {
        /// The name that was asked for.
        name: String,
    },

    /// The machine could not do something this needs.
    #[error("{what}")]
    Unusable {
        /// What it could not do.
        what: String,
    },
}

/// A vault as it was read, before anything is opened.
#[derive(Debug)]
pub(crate) struct File {
    /// The parameter line, which is also what the master key is sealed
    /// against.
    pub(crate) header: String,
    /// The master key, still wrapped.
    pub(crate) wrapped: Vec<u8>,
    /// The entries, still sealed, by name.
    pub(crate) entries: BTreeMap<String, Vec<u8>>,
}

/// The header line for a cost and a salt, in PHC form.
pub(crate) fn header(cost: Cost, salt: &[u8]) -> String {
    format!(
        "$argon2id$v=19$m={},t={},p={}${}",
        cost.m_cost,
        cost.t_cost,
        cost.p_cost,
        Base64::encode_string(salt)
    )
}

/// The cost and the salt a header carries.
///
/// Hand-read rather than through a PHC parser: what is needed is three numbers
/// and some bytes, and a parser that accepted more shapes than this writes
/// would be a parser accepting shapes nothing here produces.
pub(crate) fn parameters(header: &str) -> Result<(Cost, Vec<u8>), Error> {
    let damaged = |what: &str| Error::Damaged {
        what: what.to_owned(),
    };

    let mut parts = header.split('$');
    // A PHC string starts with an empty field, because it starts with `$`.
    if parts.next() != Some("") || parts.next() != Some("argon2id") {
        return Err(damaged("the header does not say argon2id"));
    }
    if parts.next() != Some("v=19") {
        return Err(damaged("the header is not Argon2 version 19"));
    }

    let written = parts
        .next()
        .ok_or_else(|| damaged("the header has no parameters"))?;
    let salt = parts
        .next()
        .ok_or_else(|| damaged("the header has no salt"))?;

    // As three answers rather than one accumulator: a header that leaves one
    // out is a header that is missing something, not one asking for zero.
    let (mut memory, mut passes, mut lanes) = (None, None, None);
    for parameter in written.split(',') {
        let (name, value) = parameter
            .split_once('=')
            .ok_or_else(|| damaged("a parameter with no value"))?;
        let value: u32 = value
            .parse()
            .map_err(|_| damaged("a parameter that is not a number"))?;
        match name {
            "m" => memory = Some(value),
            "t" => passes = Some(value),
            "p" => lanes = Some(value),
            _ => return Err(damaged("a parameter this version does not know")),
        }
    }
    let (Some(m_cost), Some(t_cost), Some(p_cost)) = (memory, passes, lanes) else {
        return Err(damaged("the header leaves out one of m, t and p"));
    };
    let cost = Cost {
        m_cost,
        t_cost,
        p_cost,
    };

    let salt = Base64::decode_vec(salt).map_err(|_| damaged("the salt is not base64"))?;
    if salt.len() < 16 {
        return Err(damaged("the salt is shorter than a salt"));
    }
    Ok((cost, salt))
}

/// Read a vault file into its parts.
pub(crate) fn read(written: &str) -> Result<File, Error> {
    let damaged = |what: &str| Error::Damaged {
        what: what.to_owned(),
    };

    let mut lines = written.lines();
    if lines.next() != Some(MAGIC) {
        return Err(damaged("the first line is not \"atomos vault 1\""));
    }
    let header = lines
        .next()
        .ok_or_else(|| damaged("there is no header line"))?
        .to_owned();
    // Read for its shape here, so that a file that cannot work says so before
    // anybody is asked for a passphrase.
    let _ = parameters(&header)?;

    let wrapped = lines
        .next()
        .ok_or_else(|| damaged("there is no master key line"))?;
    let wrapped =
        Base64::decode_vec(wrapped).map_err(|_| damaged("the master key line is not base64"))?;

    let mut entries = BTreeMap::new();
    for (number, line) in lines.enumerate() {
        if line.is_empty() {
            continue;
        }
        let (name, sealed) = line.split_once(SEPARATOR).ok_or_else(|| Error::Damaged {
            what: format!("entry {} has no tab in it", number + 1),
        })?;
        usable_name(name)?;
        let sealed = Base64::decode_vec(sealed).map_err(|_| Error::Damaged {
            what: format!("the entry {name:?} is not base64"),
        })?;
        // Twice is damage, not an update: a merge that kept both lines would
        // otherwise open with whichever came last, and say nothing.
        if entries.insert(name.to_owned(), sealed).is_some() {
            return Err(Error::Damaged {
                what: format!("the entry {name:?} is in it twice"),
            });
        }
    }

    Ok(File {
        header,
        wrapped,
        entries,
    })
}

/// A vault as it is written down.
pub(crate) fn write(header: &str, wrapped: &[u8], entries: &BTreeMap<String, Vec<u8>>) -> String {
    let mut out = String::with_capacity(entries.len() * 96 + 256);
    out.push_str(MAGIC);
    out.push('\n');
    out.push_str(header);
    out.push('\n');
    out.push_str(&Base64::encode_string(wrapped));
    out.push('\n');

    // In name order, because a map's order is not a decision anybody made and
    // the same content has to be the same bytes (§13).
    for (name, sealed) in entries {
        out.push_str(name);
        out.push(SEPARATOR);
        out.push_str(&Base64::encode_string(sealed));
        out.push('\n');
    }
    out
}

/// Whether a name is one a vault can hold.
///
/// # Errors
///
/// [`Error::Name`], saying which rule it broke.
pub(crate) fn usable_name(name: &str) -> Result<(), Error> {
    let refuse = |why| {
        Err(Error::Name {
            name: name.to_owned(),
            why,
        })
    };

    if name.is_empty() {
        return refuse("it is empty");
    }
    if name.len() > LONGEST_NAME {
        return refuse("it is longer than a name");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        return refuse(
            "it has something in it that is not a lowercase letter, a digit, an underscore or a hyphen",
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Error, MAGIC, header, parameters, read, usable_name, write};
    use crate::Cost;
    use std::collections::BTreeMap;

    /// A header a test can use, at the floor.
    fn a_header() -> String {
        header(Cost::FLOOR, &[7u8; 16])
    }

    #[test]
    fn a_header_says_the_three_parameters_and_the_salt() {
        let written = a_header();
        assert!(
            written.starts_with("$argon2id$v=19$m=65536,t=3,p=4$"),
            "{written}"
        );

        let (cost, salt) = parameters(&written).expect("read back");
        assert_eq!(cost, Cost::FLOOR);
        assert_eq!(salt, [7u8; 16]);
    }

    #[test]
    fn a_header_that_is_not_one_says_what_is_wrong_with_it() {
        for (broken, expected) in [
            (
                "$argon2i$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA",
                "argon2id",
            ),
            (
                "$argon2id$v=16$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA",
                "version",
            ),
            (
                "$argon2id$v=19$m=65536,t=3,q=4$AAAAAAAAAAAAAAAAAAAAAA",
                "does not know",
            ),
            (
                "$argon2id$v=19$m=lots,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA",
                "not a number",
            ),
            (
                "$argon2id$v=19$m,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA",
                "no value",
            ),
            ("$argon2id$v=19$m=65536,t=3,p=4$not base64!", "base64"),
            ("$argon2id$v=19$m=65536,t=3,p=4$AAAA", "shorter than a salt"),
            ("$argon2id$v=19$m=65536,t=3,p=4", "no salt"),
            ("", "argon2id"),
        ] {
            let Err(Error::Damaged { what }) = parameters(broken) else {
                panic!("{broken:?} is not a header");
            };
            assert!(what.contains(expected), "for {broken:?}: {what}");
        }
    }

    #[test]
    fn a_file_is_its_header_its_key_and_a_line_for_each_entry() {
        let mut entries = BTreeMap::new();
        entries.insert("second".to_owned(), vec![2u8; 8]);
        entries.insert("first".to_owned(), vec![1u8; 8]);

        let written = write(&a_header(), &[9u8; 8], &entries);
        let lines: Vec<&str> = written.lines().collect();
        assert_eq!(lines[0], MAGIC);
        assert_eq!(lines[1], a_header());
        assert_eq!(lines.len(), 5);
        assert!(lines[3].starts_with("first\t"), "in name order: {written}");
        assert!(lines[4].starts_with("second\t"), "{written}");

        let back = read(&written).expect("read back");
        assert_eq!(back.entries.len(), 2);
        assert_eq!(back.entries["first"], vec![1u8; 8]);
        assert_eq!(back.wrapped, vec![9u8; 8]);
    }

    #[test]
    fn the_same_entries_in_another_order_are_the_same_bytes() {
        let mut one = BTreeMap::new();
        one.insert("a".to_owned(), vec![1u8]);
        one.insert("b".to_owned(), vec![2u8]);
        let mut other = BTreeMap::new();
        other.insert("b".to_owned(), vec![2u8]);
        other.insert("a".to_owned(), vec![1u8]);

        assert_eq!(
            write(&a_header(), &[0u8; 4], &one),
            write(&a_header(), &[0u8; 4], &other)
        );
    }

    #[test]
    fn a_file_that_is_not_a_vault_says_so_before_anybody_is_asked_for_a_passphrase() {
        for (broken, expected) in [
            ("something else entirely\n", "first line"),
            ("atomos vault 1\n", "no header line"),
            (
                "atomos vault 1\n$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA\n",
                "no master key",
            ),
            (
                "atomos vault 1\n$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA\nnot base64!\n",
                "master key line is not base64",
            ),
            (
                "atomos vault 1\n$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA\nAAAA\nno tab here\n",
                "has no tab",
            ),
            (
                "atomos vault 1\n$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA\nAAAA\nname\tnot base64!\n",
                "not base64",
            ),
        ] {
            let Err(error) = read(broken) else {
                panic!("{broken:?} is not a vault");
            };
            assert!(
                error.to_string().contains(expected),
                "for {broken:?}: {error}"
            );
        }
    }

    #[test]
    fn a_name_is_a_name_and_not_a_sentence() {
        for good in ["a", "wlan_office", "pppoe-isp", "key9"] {
            usable_name(good).unwrap_or_else(|error| panic!("{good}: {error}"));
        }
        for (bad, expected) in [
            ("", "empty"),
            ("Wlan", "lowercase"),
            ("with space", "lowercase"),
            ("with\ttab", "lowercase"),
            // A letter that is not ASCII, written as an escape because §1
            // says this repository is ASCII English throughout.
            ("schl\u{fc}ssel", "lowercase"),
        ] {
            let Err(error) = usable_name(bad) else {
                panic!("{bad:?} is not a name");
            };
            assert!(error.to_string().contains(expected), "for {bad:?}: {error}");
        }
        let long = "a".repeat(65);
        assert!(usable_name(&long).is_err());
    }
}

#[cfg(test)]
mod properties {
    //! The reader against text nobody wrote (§7: every parser boundary): it
    //! reads or it refuses, and what was written is what is read.

    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::{MAGIC, header, read, write};
    use crate::Cost;

    /// One line of something that looks like a vault, often enough that the
    /// reader gets past its first checks.
    fn line() -> impl Strategy<Value = String> {
        prop_oneof![
            Just(MAGIC.to_owned()),
            "\\$argon2id\\$v=19\\$m=[0-9]{1,7},t=[0-9]{1,2},p=[0-9]{1,2}\\$[A-Za-z0-9+/]{0,30}",
            "[A-Za-z0-9+/=]{0,40}",
            "[a-z0-9_-]{0,12}\t[A-Za-z0-9+/=]{0,40}",
            ".{0,40}",
        ]
    }

    proptest! {
        #[test]
        fn any_text_is_read_or_refused_and_nothing_else(
            lines in prop::collection::vec(line(), 0..8)
        ) {
            let _ = read(&lines.join("\n"));
        }

        #[test]
        fn what_is_written_is_what_is_read(
            wrapped in prop::collection::vec(any::<u8>(), 0..64),
            entries in prop::collection::btree_map(
                "[a-z0-9_-]{1,12}",
                prop::collection::vec(any::<u8>(), 0..64),
                0..5,
            ),
        ) {
            let written = header(Cost::FLOOR, &[7u8; 16]);
            let file = read(&write(&written, &wrapped, &entries)).expect("it reads back");
            prop_assert_eq!(file.header, written);
            prop_assert_eq!(file.wrapped, wrapped);
            prop_assert_eq!(file.entries, entries.into_iter().collect::<BTreeMap<_, _>>());
        }
    }
}
