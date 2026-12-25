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

/// Where the build writes the public half of the project's recovery key
/// (Q-384), where it has one: what may give any approval of the velocity
/// brake alone, and what going from one administrator to two needs
/// (decision 0097). A line, the key as OpenSSH writes it, after the header.
pub const RECOVERY: &str = "etc/atomos/recovery";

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
    /// The recovery key's file names no key, or more than one.
    #[error(
        "the recovery key the image carries is not one key as OpenSSH writes it, a line after \
         the header"
    )]
    Recovery,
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
        listed.push(entry(index + 1, line)?);
    }
    if listed.is_empty() {
        return Err(Error::Nobody);
    }
    Ok(listed)
}

/// The recovery key `text` holds, as the build writes it: a line, the key
/// as OpenSSH writes it, after lines beginning with `#`.
///
/// # Errors
///
/// [`Error::Recovery`] for none, more than one, or what is not a key.
pub fn recovery(text: &str) -> Result<PublicKey, Error> {
    let mut keys = text
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let (Some(written), None) = (keys.next(), keys.next()) else {
        return Err(Error::Recovery);
    };
    PublicKey::read(written)
        .ok()
        .filter(|key| key.to_string() == written)
        .ok_or(Error::Recovery)
}

/// One administrator as a line of the list writes them: the name, the day
/// the key was made, the day it expires and the key, each after a space --
/// what the build writes into the image and an update's manifest declares
/// of the version it is for (decision 0097), the one way of writing both.
#[must_use]
pub fn line(administrator: &Administrator) -> String {
    format!(
        "{} {} {} {}",
        administrator.name, administrator.created, administrator.expires, administrator.key
    )
}

/// The administrator line `number` of a list, `text`, says, as [`line`]
/// writes them.
///
/// # Errors
///
/// [`Error::Line`] for what is not a name, two days and a key.
pub(crate) fn entry(number: usize, text: &str) -> Result<Administrator, Error> {
    let refused = |why: String| Error::Line { line: number, why };
    let mut words = text.splitn(4, ' ');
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
                refused(atomos_error::said(&error))
            })
    };
    Ok(Administrator {
        name: name.to_owned(),
        created: day(created)?,
        expires: day(expires)?,
        key: PublicKey::read(key).map_err(|error| refused(atomos_error::said(&error)))?,
    })
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::PrivateKey;

    use super::{Error, line, read, recovery};

    /// Verifies: REQ-UPDATE-185. Technique: partition. Oracle: specification.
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
        // Written as it was read: the one way of writing an entry.
        assert_eq!(
            format!("{}\n", line(&listed[0])),
            text.lines()
                .last()
                .map(|last| format!("{last}\n"))
                .expect("a line")
        );
    }

    #[test]
    fn the_recovery_key_is_one_key_after_the_header() {
        let public = PrivateKey::generate()
            .and_then(|key| key.public())
            .expect("a key");
        let text = format!("# Written by atomos: updates.\n\n{public}\n");
        assert_eq!(recovery(&text).expect("read"), public);
        for wrong in [
            "# header\n".to_owned(),
            format!("{public}\n{public}\n"),
            "ssh-ed25519 AAAA\n".to_owned(),
            format!("{public} comment\n"),
        ] {
            assert!(matches!(recovery(&wrong), Err(Error::Recovery)), "{wrong}");
        }
        assert!(Error::Recovery.to_string().contains("one key"));
    }

    /// Verifies: REQ-UPDATE-185. Technique: partition, syntax. Oracle: specification.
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
