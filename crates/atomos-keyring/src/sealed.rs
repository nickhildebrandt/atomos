// SPDX-License-Identifier: Apache-2.0

//! The vault's passphrase as the TPM keeps it (decision 0258): what the
//! unit that opens it before `sysinit.target` left for the keyring, read
//! once and taken away; and, where the vault opened from the seal atomos
//! Setup staged, the passphrase left for the unit that seals it again in
//! full.
//!
//! Both files are root's alone, under `/run`, which is memory: the
//! passphrase never reaches a disk in the clear.

use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::Path;

use atomos_secret::{Bytes, SecretString};

/// Where the unit that opens the passphrase before `sysinit.target` leaves
/// it: `atomos_config::schema::vault::OPENED`.
pub const OPENED: &str = "/run/atomos-vault/opened";

/// Where `atomos-init` says the seal it handed on is the one atomos Setup
/// staged: `atomos_config::schema::vault::STAGED`.
pub const STAGED: &str = "/run/atomos-init/vault-staged";

/// Where the keyring leaves the passphrase to be sealed again in full:
/// `atomos_config::schema::vault::TO_SEAL`.
pub const TO_SEAL: &str = "/run/atomos-keyring/seal/passphrase";

/// The passphrase the unit that opens it left at `path`, taken away once it
/// is read: none where it left none -- nothing was handed on to open, or it
/// did not open.
///
/// # Errors
///
/// The file is there and cannot be read or taken away, or is no text.
pub fn opened(path: &Path) -> Result<Option<SecretString>, std::io::Error> {
    let Some(read) = read(path)? else {
        return Ok(None);
    };
    std::fs::remove_file(path)?;
    as_text(read.expose_secret()).map(Some)
}

/// The passphrase the unit that opens it left at `path`, read and left
/// there for the keyring: what the early unit (Q-399) opens the early key
/// with, before the keyring starts. None where it left none.
///
/// # Errors
///
/// The file is there and cannot be read, or is no text.
pub fn kept(path: &Path) -> Result<Option<SecretString>, std::io::Error> {
    read(path)?
        .map(|read| as_text(read.expose_secret()))
        .transpose()
}

/// How long what the unit that opens leaves may be, in bytes: far more than
/// the 64 characters of the passphrase it opens.
const LONGEST: usize = 4096;

/// What is at `path`, read whole into [`Bytes`] -- at most [`LONGEST`]
/// bytes -- or none where nothing is.
fn read(path: &Path) -> Result<Option<Bytes>, std::io::Error> {
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    atomos_secret::whole(&mut file, LONGEST).map(Some)
}

/// `read` as the passphrase it holds: one line ending taken away, as the
/// hypervisor's credential's is -- what seals it writes none (decision
/// 0258), and a passphrase ends with none either.
fn as_text(read: &[u8]) -> Result<SecretString, std::io::Error> {
    let text = std::str::from_utf8(read).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the passphrase the TPM kept is no text",
        )
    })?;
    let text = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    Ok(SecretString::from(text))
}

/// `passphrase` left at `path` for the unit that seals it again: its
/// directory made root's alone where it is not there, the file written anew
/// at `0600`, never through what was there before.
///
/// # Errors
///
/// What the file system said.
#[expect(
    clippy::disallowed_methods,
    reason = "a passphrase left to seal is root's alone at 0600"
)]
pub fn left_to_seal(path: &Path, passphrase: &SecretString) -> Result<(), std::io::Error> {
    if let Some(directory) = path.parent() {
        match std::fs::DirBuilder::new().mode(0o700).create(directory) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(passphrase.expose_secret().as_bytes())?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use atomos_secret::SecretString;

    use super::{OPENED, STAGED, TO_SEAL, kept, left_to_seal, opened};

    #[test]
    fn its_places_are_the_ones_the_image_s_units_name() {
        use atomos_config::schema::vault;
        assert_eq!(OPENED, vault::OPENED);
        assert_eq!(STAGED, vault::STAGED);
        assert_eq!(TO_SEAL, vault::TO_SEAL);
    }

    fn directory() -> tempfile::TempDir {
        atomos_testkit::shallow::directory("keyring-sealed").expect("a directory of its own")
    }

    #[test]
    fn what_the_tpm_opened_is_read_once_and_taken_away() {
        let at = directory();
        let path = at.path().join("opened");
        assert!(opened(&path).expect("none").is_none());
        std::fs::write(&path, "the passphrase").expect("written");
        let read = opened(&path).expect("read").expect("there");
        assert_eq!(read.expose_secret(), "the passphrase");
        assert!(!path.exists());
        assert!(opened(&path).expect("none again").is_none());
        // No text: refused, and taken away all the same.
        std::fs::write(&path, [0xff, 0xfe]).expect("written");
        let refused = opened(&path).expect_err("no text");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(
            refused.to_string(),
            "the passphrase the TPM kept is no text"
        );
        assert!(!path.exists());
        // A directory in its place: read, and refused by the kernel.
        std::fs::create_dir(&path).expect("made");
        assert!(opened(&path).is_err());
        assert!(kept(&path).is_err());
    }

    #[test]
    fn what_cannot_be_opened_or_is_too_long_is_refused_never_read_as_nothing() {
        let at = directory();
        // A path through a file: the kernel refuses its opening (ENOTDIR),
        // which is no "nothing left".
        let file = at.path().join("file");
        std::fs::write(&file, "x").expect("written");
        let through = file.join("opened");
        assert_eq!(
            kept(&through).expect_err("refused").kind(),
            std::io::ErrorKind::NotADirectory
        );
        assert!(opened(&through).is_err());
        // Boundary: the bound read, one byte more refused.
        let path = at.path().join("opened");
        std::fs::write(&path, "a".repeat(super::LONGEST)).expect("written");
        assert_eq!(
            kept(&path)
                .expect("read")
                .expect("there")
                .expose_secret()
                .len(),
            super::LONGEST
        );
        std::fs::write(&path, "a".repeat(super::LONGEST + 1)).expect("written");
        assert_eq!(
            kept(&path).expect_err("too long").kind(),
            std::io::ErrorKind::FileTooLarge
        );
        assert!(opened(&path).is_err());
    }

    #[test]
    fn one_line_ending_after_the_passphrase_is_taken_away_and_no_more() {
        let at = directory();
        let path = at.path().join("opened");
        for (written, read) in [
            ("hunter2\n", "hunter2"),
            ("hunter2\r\n", "hunter2"),
            ("hunter2\n\n", "hunter2\n"),
            ("hunter2", "hunter2"),
        ] {
            std::fs::write(&path, written).expect("written");
            let kept = kept(&path).expect("read").expect("there");
            assert_eq!(kept.expose_secret(), read, "{written:?}");
        }
    }

    #[test]
    fn the_early_unit_reads_what_the_tpm_opened_and_leaves_it_for_the_keyring() {
        let at = directory();
        let path = at.path().join("opened");
        assert!(kept(&path).expect("none").is_none());
        std::fs::write(&path, "the passphrase").expect("written");
        let read = kept(&path).expect("read").expect("there");
        assert_eq!(read.expose_secret(), "the passphrase");
        assert!(path.exists());
        std::fs::write(&path, [0xff]).expect("written");
        assert_eq!(
            kept(&path).expect_err("no text").kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn a_passphrase_left_to_seal_is_root_s_alone_and_written_anew() {
        let at = directory();
        let path = at.path().join("seal").join("passphrase");
        left_to_seal(&path, &SecretString::from("first")).expect("left");
        let mode = |path: &std::path::Path| {
            std::fs::metadata(path).expect("there").permissions().mode() & 0o777
        };
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().expect("its directory")), 0o700);
        // Again, over what was left: written anew, its directory kept.
        left_to_seal(&path, &SecretString::from("second")).expect("left");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "second");
        // Its directory a file: refused.
        let blocked = at.path().join("blocked");
        std::fs::write(&blocked, "a file").expect("written");
        assert!(left_to_seal(&blocked.join("passphrase"), &SecretString::from("x")).is_err());
        // The file's place a directory with something in it: refused.
        let full = at.path().join("full").join("passphrase");
        std::fs::create_dir_all(full.join("in-the-way")).expect("made");
        assert!(left_to_seal(&full, &SecretString::from("x")).is_err());
        // Its directory's own directory not there: refused as it is made,
        // with nothing made.
        let nowhere = at.path().join("gone").join("seal").join("passphrase");
        assert_eq!(
            left_to_seal(&nowhere, &SecretString::from("x"))
                .expect_err("not made")
                .kind(),
            std::io::ErrorKind::NotFound
        );
        assert!(!at.path().join("gone").exists());
        // A path of nothing, which has no directory: refused as it is
        // written.
        assert!(left_to_seal(std::path::Path::new(""), &SecretString::from("x")).is_err());
    }
}
