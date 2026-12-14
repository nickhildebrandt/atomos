// SPDX-License-Identifier: Apache-2.0

//! The project's administrators, as the image carries them: the ones whose
//! signature an update is accepted under (decision 0057, Q-352). The build
//! writes those the project's file admits -- its admissions checked there,
//! and the file itself a commit an administrator signed -- a line each: the
//! name, the day the key was made, the day it expires, and the key as
//! OpenSSH writes it. Lines beginning with `#` are the header every file
//! atomos writes carries.

use atomos_vault::administrator::{Administrator, PublicKey};

/// Where the build writes them.
pub const FILE: &str = "etc/atomos/administrators";

/// Why the list does not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A line that is no administrator.
    #[error("line {line} of the administrators the image carries is {why}")]
    Line {
        /// Its number, from one.
        line: usize,
        /// What about it.
        why: String,
    },
    /// No administrator at all: nobody could sign an update.
    #[error(
        "the image carries no administrator, so no update can be signed for it: the project's \
         file lists its administrators (decision 0057)"
    )]
    Nobody,
}

/// The administrators `text` lists.
///
/// # Errors
///
/// [`Error::Line`] for a line that is not a name, two days and a key, and
/// [`Error::Nobody`] for a list of none.
pub fn read(text: &str) -> Result<Vec<Administrator>, Error> {
    let mut listed = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let refused = |why: String| Error::Line {
            line: index + 1,
            why,
        };
        let mut words = line.splitn(4, ' ');
        let (Some(name), Some(created), Some(expires), Some(key)) =
            (words.next(), words.next(), words.next(), words.next())
        else {
            return Err(refused(
                "not a name, the day its key was made, the day it expires and the key".to_owned(),
            ));
        };
        let day = |written: &str| {
            written
                .parse()
                .map_err(|error: atomos_vault::administrator::Error| {
                    refused(atomos_journal::said(&error))
                })
        };
        listed.push(Administrator {
            name: name.to_owned(),
            created: day(created)?,
            expires: day(expires)?,
            key: PublicKey::read(key).map_err(|error| refused(atomos_journal::said(&error)))?,
        });
    }
    if listed.is_empty() {
        return Err(Error::Nobody);
    }
    Ok(listed)
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::PrivateKey;

    use super::{Error, read};

    #[test]
    fn each_line_is_an_administrator_with_their_key_and_its_days() {
        let key = PrivateKey::generate().expect("a key");
        let public = key.public().expect("its public half");
        let text =
            format!("# Written by atomos: updates.\n\nnick 2026-12-12 2027-12-12 {public}\n");
        let listed = read(&text).expect("read");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "nick");
        assert_eq!(listed[0].created.to_string(), "2026-12-12");
        assert_eq!(listed[0].expires.to_string(), "2027-12-12");
        assert_eq!(listed[0].key, public);
    }

    #[test]
    fn a_line_that_is_no_administrator_is_refused_by_its_number() {
        let key = PrivateKey::generate()
            .and_then(|key| key.public())
            .expect("a key");
        let refused = |text: &str| read(text).expect_err("refused").to_string();
        assert_eq!(
            refused("# header\nnick 2026-12-12\n"),
            "line 2 of the administrators the image carries is not a name, the day its key was \
             made, the day it expires and the key"
        );
        assert!(refused(&format!("nick 2026-02-30 2027-12-12 {key}\n")).contains("2026-02-30"));
        assert!(refused(&format!("nick 2026-12-12 someday {key}\n")).contains("someday"));
        assert!(
            refused("nick 2026-12-12 2027-12-12 ssh-rsa AAAA\n").contains("administrator's key")
        );
        assert!(matches!(read("# nobody\n"), Err(Error::Nobody)));
    }
}
