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
        "the hypervisor passed no credential `{NAME}`: give the machine its vault's passphrase as one -- with QEMU, `-smbios type=11,value=io.systemd.credential:{NAME}=...`"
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

    use super::{Missing, NAME, passphrase};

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

    /// Verifies: REQ-VAULT-49. Technique: partition, boundary. Oracle: specification.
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

    /// Verifies: REQ-VAULT-47. Technique: partition. Oracle: specification.
    #[test]
    fn a_missing_credential_says_how_to_pass_one() {
        assert!(matches!(passphrase(None), Err(Missing::NoDirectory)));
        let temporary = holding("missing", None);
        let directory = temporary.path();
        let error = passphrase(Some(directory)).expect_err("missing");
        assert!(matches!(error, Missing::NotPassed));
        assert!(
            error
                .to_string()
                .contains("io.systemd.credential:atomos.vault="),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: REQ-VAULT-47. Technique: partition. Oracle: specification.
    #[test]
    fn a_credential_that_is_not_text_is_unreadable() {
        let temporary = holding("binary", Some(b"\xff\xfe"));
        let directory = temporary.path();
        assert!(matches!(
            passphrase(Some(directory)),
            Err(Missing::Unreadable(Error::Untext { .. }))
        ));
    }

    /// Verifies: REQ-VAULT-47. Technique: partition, fault-injection. Oracle: specification.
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
