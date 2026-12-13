// SPDX-License-Identifier: Apache-2.0

//! The image's signed PCR policy, handed on to systemd ([decision 0065]).
//!
//! systemd's stub lays what the UKI carries in `.pcrsig` and `.pcrpkey` into
//! the initramfs, as `/.extra/tpm2-pcr-signature.json` and
//! `/.extra/tpm2-pcr-public-key.pem`. systemd reads them there only while it
//! runs in an initramfs -- which on an atomos machine it never does: the
//! initramfs is `atomos-init`'s. So PID 1 copies both into the new root's
//! `/run/systemd/` before it hands over, where the service manager and
//! `systemd-creds` look for them once the system runs: the signature that
//! opens what is sealed to the key, and the key a secret is sealed to. Both
//! or neither: the stub writes the two together, and an image fitted for a
//! test carries neither.
//!
//! [decision 0065]: ../../../docs/decisions/0065-the-signed-pcr-policy.md

use std::path::{Path, PathBuf};

/// Where systemd's stub lays them, in the initramfs.
pub const FROM: &str = "/.extra";

/// Where systemd looks for them once the system runs, under the new root.
pub const TO: &str = "run/systemd";

/// The two files, by the names systemd gives them in both places.
pub const FILES: [&str; 2] = ["tpm2-pcr-signature.json", "tpm2-pcr-public-key.pem"];

/// Why the policy was not handed on: never a reason to stop the boot, said
/// as a warning -- nothing sealed to the policy opens then, and that says
/// itself where it is asked.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// One of the two is there and the other is not.
    #[error("{there} is there and {missing} is not; the stub lays both")]
    Half {
        /// The one that is there.
        there: PathBuf,
        /// The one that is not.
        missing: PathBuf,
    },
    /// A file that could not be read, or written.
    #[error("{path}: {why}")]
    Copied {
        /// The file.
        path: PathBuf,
        /// What the kernel said.
        why: std::io::Error,
    },
}

/// Both files from `from` into `root`'s [`TO`], read-only, where the image
/// carries a signed policy: whether it does.
///
/// # Errors
///
/// [`Error::Half`] where one is there without the other, and
/// [`Error::Copied`] where one cannot be read or written.
pub fn hand(from: &Path, root: &Path) -> Result<bool, Error> {
    use std::os::unix::fs::PermissionsExt as _;
    let [signature, key] = FILES.map(|file| from.join(file));
    match (signature.is_file(), key.is_file()) {
        (false, false) => return Ok(false),
        (true, false) => {
            return Err(Error::Half {
                there: signature,
                missing: key,
            });
        }
        (false, true) => {
            return Err(Error::Half {
                there: key,
                missing: signature,
            });
        }
        (true, true) => {}
    }
    let to = root.join(TO);
    std::fs::create_dir_all(&to).map_err(|why| Error::Copied {
        path: to.clone(),
        why,
    })?;
    for file in FILES {
        let (source, target) = (from.join(file), to.join(file));
        std::fs::copy(&source, &target)
            .and_then(|_| std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o444)))
            .map_err(|why| Error::Copied { path: target, why })?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::{Error, FILES, TO, hand};

    fn directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-init-policy-")
            .tempdir()
            .expect("a directory")
    }

    #[test]
    fn the_stub_s_signature_and_key_are_handed_to_systemd_read_only() {
        let (from, root) = (directory(), directory());
        std::fs::write(from.path().join(FILES[0]), b"{\"sha256\":[]}").expect("written");
        std::fs::write(from.path().join(FILES[1]), b"-----BEGIN PUBLIC KEY-----").expect("written");
        assert!(hand(from.path(), root.path()).expect("handed"));
        for (file, contents) in FILES
            .iter()
            .zip([b"{\"sha256\":[]}".as_slice(), b"-----BEGIN PUBLIC KEY-----"])
        {
            let path = root.path().join(TO).join(file);
            assert_eq!(std::fs::read(&path).expect("there"), contents);
            let mode = std::fs::metadata(&path)
                .expect("there")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o444, "{}", path.display());
        }
        assert_eq!(TO, "run/systemd");
    }

    #[test]
    fn an_image_without_a_signed_policy_hands_nothing_on() {
        // An image fitted for a test carries none.
        let (from, root) = (directory(), directory());
        assert!(!hand(from.path(), root.path()).expect("nothing to hand"));
        assert!(!root.path().join(TO).exists());
        assert!(!hand(&from.path().join("absent"), root.path()).expect("nothing"));
    }

    #[test]
    fn one_without_the_other_is_said_naming_both() {
        for (there, missing) in [(FILES[0], FILES[1]), (FILES[1], FILES[0])] {
            let (from, root) = (directory(), directory());
            std::fs::write(from.path().join(there), b"x").expect("written");
            let error = hand(from.path(), root.path()).expect_err("half");
            assert!(matches!(error, Error::Half { .. }));
            let said = error.to_string();
            assert!(said.contains(there) && said.contains(missing), "{said}");
            assert!(!root.path().join(TO).exists());
        }
    }

    #[test]
    fn a_place_that_cannot_be_written_is_said_naming_it() {
        let (from, root) = (directory(), directory());
        for file in FILES {
            std::fs::write(from.path().join(file), b"x").expect("written");
        }
        // `run` a file where a directory belongs.
        std::fs::write(root.path().join("run"), b"a file").expect("written");
        let said = hand(from.path(), root.path())
            .expect_err("unwritable")
            .to_string();
        assert!(said.contains("run/systemd"), "{said}");
        // And a file where the copy goes that cannot be written over.
        let (from, root) = (from, directory());
        let to = root.path().join(TO);
        std::fs::create_dir_all(to.join(FILES[0])).expect("a directory in its place");
        let said = hand(from.path(), root.path())
            .expect_err("unwritable")
            .to_string();
        assert!(said.contains(FILES[0]), "{said}");
    }
}
