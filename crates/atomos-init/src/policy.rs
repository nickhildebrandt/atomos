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
//! opens what is sealed to the key, and the key a secret is sealed to.
//! Beside them, the public half of the `ready` phase's key, which the build
//! laid at the end of the initramfs
//! ([`atomos_image_names::READY_POLICY_KEY`]): the key a person's wraps are
//! sealed to, whose policy the same signature carries. All three in the
//! system; the first key alone in atomos Setup, whose profile of the UKI is
//! handed the base's `.pcrpkey` and not the system's own `.pcrsig`
//! (decision 0260) -- the key a credential staged there is sealed to; and
//! none where the image carries no policy, as an image fitted for a test
//! does not. Whether a start is Setup's is the kernel's line's
//! (`crate::boot::Options::setup`), not what the files are: the key without
//! its signature at the system's start is an image the stub was not handed
//! whole, a signature without its key is no state the stub leaves, and a
//! signature without the `ready` phase's key no image the build signed.
//! Nor is a signature at Setup's start, whose profile carries none: the
//! stub lays the two files after the image's own archive, so that what any
//! archive before it held there is laid over, but at Setup's start it lays
//! the key alone, and a signature found beside it was laid by an archive
//! the image does not carry -- a boot entry's initrd, which systemd's stub
//! takes from release 261 on (REQ-BOOT-255).
//!
//! Where the stub lays them is `atomos_image_names::policy`'s, and where
//! systemd and the device signer read them the interface's
//! ([`atomos_init_interface::policy`]).
//!
//! [decision 0065]: ../../../docs/decisions/0065-the-signed-pcr-policy.md

use std::path::{Path, PathBuf};

use atomos_image_names::policy::FILES;
use atomos_init_interface::policy::TO;

/// Where the build lays the `ready` phase's key in the initramfs.
pub const READY_FROM: &str = atomos_image_names::READY_POLICY_KEY;

/// What the `ready` phase's key is handed on as, beside [`FILES`] under
/// [`TO`]: the name it has in the initramfs.
pub const READY_KEY: &str = "tpm2-pcr-ready-public-key.pem";

/// What of the policy was handed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handed {
    /// The signature and both keys: the system's start.
    Both,
    /// The key alone: atomos Setup's start (decision 0260), where nothing
    /// sealed to the policy is to open, and a credential is sealed to the
    /// key.
    Key,
    /// Neither: an image that carries no policy.
    Nothing,
}

atomos_error::error! {
    /// Why the policy was not handed on: never a reason to stop the boot, said
    /// as a warning -- nothing sealed to the policy opens then, and that says
    /// itself where it is asked.
    #[derive(Debug)]
    pub enum Error {
        /// The signature is there and its key is not.
        #[error(
            "{signature} is there and {key} is not; the stub lays the key wherever it lays the signature", signature = signature.display(), key = key.display()
        )]
        Unkeyed {
            /// The signature.
            signature: PathBuf,
            /// Its key, missing.
            key: PathBuf,
        },
        /// A signature is there at atomos Setup's start, whose profile the stub
        /// hands the key alone.
        #[error(
            "{signature} is there at atomos Setup's start, whose profile the stub hands no signature: \
             an archive the image does not carry laid it, and nothing of the policy is handed on", signature = signature.display()
        )]
        SignedAtSetup {
            /// The signature.
            signature: PathBuf,
        },
        /// The signature and its key are there and the `ready` phase's key is
        /// not: no image the build signed, which lays it wherever it signs.
        #[error(
            "{signature} is there and {ready} is not; the build lays the `ready` phase's key wherever \
             it signs the policy", signature = signature.display(), ready = ready.display()
        )]
        Unready {
            /// The signature.
            signature: PathBuf,
            /// The `ready` phase's key, missing.
            ready: PathBuf,
        },
        /// The key is there and its signature is not, and the start is the
        /// system's, which the stub hands both.
        #[error(
            "{key} is there and {signature} is not, at a start of the system's, which the stub hands \
             both; only atomos Setup's is handed the key alone", key = key.display(), signature = signature.display()
        )]
        Unsigned {
            /// The key.
            key: PathBuf,
            /// Its signature, missing.
            signature: PathBuf,
        },
        /// A file that could not be read, or written.
        #[error("{path}: {why}", path = path.display())]
        Copied {
            /// The file.
            path: PathBuf,
            /// What the kernel said.
            why: std::io::Error,
        },
    }
}

/// What of the policy is in `from` -- and the `ready` phase's key at
/// `ready` -- copied into `root`'s [`TO`], read-only: both files and the
/// `ready` phase's key, the first key alone at atomos Setup's start --
/// `setup`, as the kernel's line says -- or nothing ([`Handed`]).
///
/// # Errors
///
/// [`Error::Unkeyed`] where the signature is there without its key,
/// [`Error::SignedAtSetup`] where it is there at Setup's start,
/// [`Error::Unsigned`] where the key is there without its signature at a
/// start that is not Setup's, [`Error::Unready`] where the signature and
/// its key are there without the `ready` phase's key at a start that is
/// not Setup's, and [`Error::Copied`] where one cannot be read or written.
/// Nothing is handed on after any of the first four.
pub fn hand(from: &Path, ready: &Path, root: &Path, setup: bool) -> Result<Handed, Error> {
    use std::os::unix::fs::PermissionsExt as _;
    let [signature, key] = FILES.map(|file| from.join(file));
    let (handed, files): (Handed, &[&str]) = match (signature.is_file(), key.is_file(), setup) {
        (false, false, _) => return Ok(Handed::Nothing),
        (true, false, _) => return Err(Error::Unkeyed { signature, key }),
        (true, true, true) => return Err(Error::SignedAtSetup { signature }),
        (false, true, true) => (Handed::Key, &FILES[1..]),
        (false, true, false) => return Err(Error::Unsigned { key, signature }),
        (true, true, false) if !ready.is_file() => {
            return Err(Error::Unready {
                signature,
                ready: ready.to_owned(),
            });
        }
        (true, true, false) => (Handed::Both, &FILES),
    };
    let to = root.join(TO);
    std::fs::create_dir_all(&to).map_err(|why| Error::Copied {
        path: to.clone(),
        why,
    })?;
    let sources = files.iter().map(|file| (from.join(file), *file));
    let ready = (handed == Handed::Both).then(|| (ready.to_owned(), READY_KEY));
    for (source, file) in sources.chain(ready) {
        let target = to.join(file);
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the file copied just here, read-only for everyone"
        )]
        std::fs::copy(&source, &target)
            .and_then(|_| std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o444)))
            .map_err(|why| Error::Copied { path: target, why })?;
    }
    Ok(handed)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};

    use atomos_image_names::policy::FILES;
    use atomos_init_interface::policy::TO;

    use super::{Error, Handed, READY_FROM, READY_KEY, hand};

    fn directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-init-policy-")
            .tempdir()
            .expect("a directory")
    }

    /// Where a test's `from` lays the `ready` phase's key.
    fn ready(from: &Path) -> PathBuf {
        from.join(READY_KEY)
    }

    /// `path`'s permission bits.
    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).expect("there").permissions().mode() & 0o777
    }

    /// Verifies: REQ-BOOT-263. Technique: partition. Oracle: specification.
    #[test]
    fn the_ready_key_is_handed_on_by_the_name_the_build_lays_it_under() {
        // One name in both places, as the stub's two files have.
        assert_eq!(READY_FROM, "/atomos/tpm2-pcr-ready-public-key.pem");
        assert_eq!(
            Path::new(READY_FROM).file_name(),
            Some(std::ffi::OsStr::new(READY_KEY))
        );
    }

    /// Verifies: REQ-BOOT-89, REQ-BOOT-263. Technique: decision-table. Oracle: specification.
    #[test]
    fn the_stub_s_signature_and_both_keys_are_handed_to_systemd_read_only() {
        let (from, root) = (directory(), directory());
        std::fs::write(from.path().join(FILES[0]), b"{\"sha256\":[]}").expect("written");
        std::fs::write(from.path().join(FILES[1]), b"-----BEGIN PUBLIC KEY-----").expect("written");
        std::fs::write(ready(from.path()), b"the ready key").expect("written");
        assert_eq!(
            hand(from.path(), &ready(from.path()), root.path(), false).expect("handed"),
            Handed::Both
        );
        for (file, contents) in FILES.iter().chain([&READY_KEY]).zip([
            b"{\"sha256\":[]}".as_slice(),
            b"-----BEGIN PUBLIC KEY-----",
            b"the ready key",
        ]) {
            let path = root.path().join(TO).join(file);
            assert_eq!(std::fs::read(&path).expect("there"), contents);
            assert_eq!(mode(&path), 0o444, "{}", path.display());
        }
        assert_eq!(TO, "run/systemd");
    }

    /// Verifies: REQ-BOOT-93, REQ-BOOT-263. Technique: partition. Oracle: specification.
    #[test]
    fn an_image_without_a_signed_policy_hands_nothing_on() {
        // An image fitted for a test carries none -- whatever the `ready`
        // phase's key of the image it was made from its initramfs holds.
        let (from, root) = (directory(), directory());
        for laid in [false, true] {
            if laid {
                std::fs::write(ready(from.path()), b"the ready key").expect("written");
            }
            assert_eq!(
                hand(from.path(), &ready(from.path()), root.path(), false)
                    .expect("nothing to hand"),
                Handed::Nothing
            );
            assert!(!root.path().join(TO).exists());
        }
        assert_eq!(
            hand(
                &from.path().join("absent"),
                &ready(from.path()),
                root.path(),
                false
            )
            .expect("nothing"),
            Handed::Nothing
        );
    }

    /// Verifies: REQ-BOOT-90, REQ-BOOT-263. Technique: decision-table. Oracle: specification.
    #[test]
    fn atomos_setup_is_handed_the_first_key_alone() {
        // Setup's profile is handed the base's `.pcrpkey` and not the
        // system's `.pcrsig` (decision 0260): the key goes on, and no
        // signature is made up beside it, nor the `ready` phase's key, whose
        // policy nothing there is to open -- judged by the line, though the
        // `ready` phase's key is there too. A signature there is said
        // (REQ-BOOT-255, below).
        let (from, root) = (directory(), directory());
        std::fs::write(from.path().join(FILES[1]), b"-----BEGIN PUBLIC KEY-----").expect("written");
        std::fs::write(ready(from.path()), b"the ready key").expect("written");
        assert_eq!(
            hand(from.path(), &ready(from.path()), root.path(), true).expect("handed"),
            Handed::Key
        );
        let to = root.path().join(TO);
        assert_eq!(
            std::fs::read(to.join(FILES[1])).expect("there"),
            b"-----BEGIN PUBLIC KEY-----"
        );
        assert_eq!(mode(&to.join(FILES[1])), 0o444);
        assert!(!to.join(FILES[0]).exists());
        assert!(!to.join(READY_KEY).exists());
    }

    /// Verifies: REQ-BOOT-255. Technique: partition -- a signature beside
    /// the key at atomos Setup's start, whose profile the stub hands none.
    /// Oracle: decision 0260 (Setup is handed the key alone) -- a
    /// signature there is an archive's of the start's own, said, and
    /// nothing is handed on, the `ready` phase's key neither.
    #[test]
    fn a_signature_at_atomos_setup_s_start_is_said_and_nothing_handed() {
        let (from, root) = (directory(), directory());
        for file in FILES.iter().chain([&READY_KEY]) {
            std::fs::write(from.path().join(file), b"x").expect("written");
        }
        let error =
            hand(from.path(), &ready(from.path()), root.path(), true).expect_err("signed at Setup");
        assert!(matches!(error, Error::SignedAtSetup { .. }));
        let said = atomos_error::said(&error);
        assert!(
            said.contains(FILES[0]) && said.contains("atomos Setup's start"),
            "{said}"
        );
        assert!(!root.path().join(TO).exists());
    }

    /// Verifies: REQ-BOOT-91. Technique: decision-table. Oracle: specification.
    #[test]
    fn the_key_without_its_signature_at_the_system_s_start_is_said_and_not_handed() {
        // A UKI whose system profile carries `.pcrpkey` and no `.pcrsig`:
        // no Setup start, so neither a key handed on as if it were one --
        // which the host key's sealer would seal to and nothing open -- nor
        // a word below a warning.
        let (from, root) = (directory(), directory());
        std::fs::write(from.path().join(FILES[1]), b"-----BEGIN PUBLIC KEY-----").expect("written");
        let error =
            hand(from.path(), &ready(from.path()), root.path(), false).expect_err("unsigned");
        assert!(matches!(error, Error::Unsigned { .. }));
        let said = atomos_error::said(&error);
        assert!(
            said.contains(FILES[0]) && said.contains(FILES[1]) && said.contains("atomos Setup"),
            "{said}"
        );
        assert!(!root.path().join(TO).exists());
    }

    /// Verifies: REQ-BOOT-267. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_signature_without_the_ready_key_at_the_system_s_start_is_said_and_nothing_handed() {
        // No image the build signed: it lays the `ready` phase's key wherever
        // it signs. Nothing is handed on, so that nothing opens under half a
        // policy, and the warning names both files.
        let (from, root) = (directory(), directory());
        for file in FILES {
            std::fs::write(from.path().join(file), b"x").expect("written");
        }
        let error =
            hand(from.path(), &ready(from.path()), root.path(), false).expect_err("unready");
        assert!(matches!(error, Error::Unready { .. }));
        let said = atomos_error::said(&error);
        assert!(
            said.contains(FILES[0])
                && said.contains(READY_KEY)
                && said.contains("wherever it signs the policy"),
            "{said}"
        );
        assert!(!root.path().join(TO).exists());
    }

    /// Verifies: REQ-BOOT-92. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_signature_without_its_key_is_said_naming_both() {
        let (from, root) = (directory(), directory());
        std::fs::write(from.path().join(FILES[0]), b"x").expect("written");
        for setup in [false, true] {
            assert!(matches!(
                hand(from.path(), &ready(from.path()), root.path(), setup),
                Err(Error::Unkeyed { .. })
            ));
        }
        let error =
            hand(from.path(), &ready(from.path()), root.path(), false).expect_err("unkeyed");
        let said = atomos_error::said(&error);
        assert!(said.contains(FILES[0]) && said.contains(FILES[1]), "{said}");
        assert!(!root.path().join(TO).exists());
    }

    /// Verifies: REQ-BOOT-94, REQ-BOOT-263. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_place_that_cannot_be_written_is_said_naming_it() {
        let (from, root) = (directory(), directory());
        for file in FILES.iter().chain([&READY_KEY]) {
            std::fs::write(from.path().join(file), b"x").expect("written");
        }
        // `run` a file where a directory belongs.
        std::fs::write(root.path().join("run"), b"a file").expect("written");
        let said = hand(from.path(), &ready(from.path()), root.path(), false)
            .expect_err("unwritable")
            .to_string();
        assert!(said.contains("run/systemd"), "{said}");
        // And a file where a copy goes that cannot be written over: the
        // signature's, and the `ready` phase's key's.
        for file in [FILES[0], READY_KEY] {
            let root = directory();
            let to = root.path().join(TO);
            std::fs::create_dir_all(to.join(file)).expect("a directory in its place");
            let said = hand(from.path(), &ready(from.path()), root.path(), false)
                .expect_err("unwritable")
                .to_string();
            assert!(said.contains(file), "{said}");
        }
    }
}
