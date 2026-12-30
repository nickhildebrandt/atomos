// SPDX-License-Identifier: Apache-2.0

//! The vault's passphrase from a credential systemd hands the keyring: on a
//! virtual machine, the one the hypervisor passes as `atomos.vault` (Q-123).
//!
//! systemd puts a unit's credentials in a directory of their own and names it
//! in `CREDENTIALS_DIRECTORY` (systemd.exec(5)); the file is the value as the
//! hypervisor gave it.

use std::path::Path;

use atomos_secret::SecretString;
use atomos_secret::credential::{self, Error};

/// The credential's name, as the configuration's summary says it (Q-123).
pub(crate) const NAME: &str = "atomos.vault";

/// The page of the atomos Manual whose section says how a hypervisor hands
/// the machine the credential, by its title, as the manual names it.
const PAGE: &str = "Trust and keys";

/// The section of [`PAGE`], by its heading. The message is read on the
/// machine's console as it starts, where no link is followed and no
/// repository is at hand: it names the page and the section as a reader
/// finds them in the manual's own table of contents.
const SECTION: &str = "The passphrase from a hypervisor";

/// Why a credential gave no passphrase.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Missing {
    /// systemd handed the keyring no credentials at all.
    #[error(
        "systemd handed the keyring no credentials; the unit imports `{NAME}`, so the hypervisor did not pass it"
    )]
    NoDirectory,
    /// The credential is not among them.
    #[error(
        "the hypervisor passed no credential `{NAME}`: give the machine its vault's passphrase as one, as the atomos Manual says on its page \"{PAGE}\", under \"{SECTION}\""
    )]
    NotPassed,
    /// It is there and cannot be read, or is not text.
    #[error("the credential `{NAME}` cannot be read")]
    Unreadable(#[source] Error),
}

/// The passphrase in the credential `atomos.vault` in `directory`, the value
/// of `CREDENTIALS_DIRECTORY`, read by the one reader of a credential
/// (`atomos_secret::credential`): one line break at its end is the end of
/// the line a file was written as, never part of a passphrase a person
/// types, and is not part of it here.
pub(crate) fn passphrase(directory: Option<&Path>) -> Result<SecretString, Missing> {
    credential::text(directory, NAME).map_err(|error| match error {
        Error::Ungiven => Missing::NoDirectory,
        Error::Absent { .. } => Missing::NotPassed,
        other => Missing::Unreadable(other),
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use atomos_secret::credential::Error;

    use super::{Missing, NAME, PAGE, SECTION, passphrase};

    fn holding(name: &str, value: Option<&[u8]>) -> tempfile::TempDir {
        let temporary = tempfile::Builder::new()
            .prefix(&format!("atomos-keyring-cred-{name}-"))
            .tempdir()
            .expect("a directory of the test's own");
        let path = temporary.path();
        if let Some(value) = value {
            fs::write(path.join(NAME), value).expect("the credential");
        }
        temporary
    }

    #[test]
    fn the_credential_is_the_passphrase_without_its_line_break() {
        for (name, written, expected) in [
            ("bare", &b"correct horse"[..], "correct horse"),
            ("lf", b"correct horse\n", "correct horse"),
            ("crlf", b"correct horse\r\n", "correct horse"),
            ("two", b"correct horse\n\n", "correct horse\n"),
            ("inner", b"correct\nhorse", "correct\nhorse"),
        ] {
            let temporary = holding(name, Some(written));
            let directory = temporary.path();
            let read = passphrase(Some(directory)).expect("read");
            assert_eq!(read.expose_secret(), expected, "{name}");
        }
    }

    #[test]
    fn a_missing_credential_names_the_manual_s_section_on_passing_one() {
        assert!(matches!(passphrase(None), Err(Missing::NoDirectory)));
        let temporary = holding("missing", None);
        let directory = temporary.path();
        let error = passphrase(Some(directory)).expect_err("missing");
        assert!(matches!(error, Missing::NotPassed));
        let said = error.to_string();
        assert!(
            said.contains(&format!("credential `{NAME}`")) && said.contains(SECTION),
            "{}",
            atomos_error::said(&error)
        );
        // How a hypervisor passes it is the manual's to say, never the
        // message's (roadmap M0.167).
        assert!(!said.contains("-smbios"), "{said}");
    }

    /// Verifies the page and the section the message names are a row of
    /// the sections the messages cite, which the manual's check finds in the
    /// built manual (`ci/manual-citations.tsv`, `cargo xtask manual check`).
    /// Technique: example. Oracle: the list's row of this crate.
    #[test]
    fn the_section_the_message_names_is_one_the_built_manual_is_held_to() {
        // The list by its path, named here so that a change to it tests
        // this.
        let listed = fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../ci/manual-citations.tsv"
        ))
        .expect("the list of the manual's cited sections");
        let rows: Vec<Vec<&str>> = listed
            .lines()
            .filter(|line| line.starts_with("atomos-keyring\t"))
            .map(|line| line.split('\t').collect())
            .collect();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!((rows[0][3], rows[0][4]), (PAGE, SECTION));
        let said = Missing::NotPassed.to_string();
        assert!(
            said.contains(&format!(
                "the atomos Manual says on its page \"{PAGE}\", under \"{SECTION}\""
            )),
            "{said}"
        );
    }

    #[test]
    fn a_credential_that_is_not_text_is_unreadable() {
        let temporary = holding("binary", Some(b"\xff\xfe"));
        let directory = temporary.path();
        assert!(matches!(
            passphrase(Some(directory)),
            Err(Missing::Unreadable(Error::Untext { .. }))
        ));
    }

    #[test]
    fn a_credential_there_but_not_readable_is_unreadable_and_not_missing() {
        // A directory where the file is: there, so not to be passed again,
        // and no passphrase to read.
        let temporary = holding("directory", None);
        let directory = temporary.path();
        fs::create_dir(directory.join(NAME)).expect("a directory in its place");
        let error = passphrase(Some(directory)).expect_err("a directory");
        assert!(
            matches!(&error, Missing::Unreadable(Error::Irregular { .. })),
            "{}",
            atomos_error::said(&error)
        );
    }
}
