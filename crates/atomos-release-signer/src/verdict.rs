// SPDX-License-Identifier: Apache-2.0

//! The tier verdict's key, without which the signer does not start (the
//! owner, 2026-12-23 02:29, D-20261223-0229: the release key signs a
//! version by itself once all its tests and analyses are green; decision
//! 0115 as amended on 2026-12-26; roadmap M2.14).
//!
//! What says "all green" is a verdict signed by the gate's host over the
//! tree's digest, which the signer is to check before it signs -- with the
//! version, the revocation list and a rate limit. That verdict is not built
//! yet. Until it is, the signer refuses to run at all unless the verdict's
//! public key is configured for its unit, `LoadCredential=` loading it from
//! `/etc/atomos/release-verdict-key.pem` into the unit's credentials
//! directory ([`CREDENTIAL`]): the owner places that file only when the
//! verdict exists, so that no one -- an agent's lane on the publishing
//! builder least of all -- has a release signed before the gate's verdict
//! can be checked. A missing key is refused by the manager, which starts no
//! unit whose credential is not there, and by the signer itself, which
//! reads it before it opens the release key or takes a request.

use std::fs;
use std::path::{Path, PathBuf};

use atomos_cryptography::signature::{PublicKey, Unreadable};
use atomos_release_record::exchange::LONGEST_FILE;

/// The credential's name, under `$CREDENTIALS_DIRECTORY`.
pub const CREDENTIAL: &str = "atomos-release-verdict-key";

/// Why the signer does not start: no verdict's key configured.
#[derive(Debug, thiserror::Error)]
pub enum Unconfigured {
    /// Not there, or not read.
    #[error(
        "no tier verdict's key is configured ({}): the signer signs nothing until the gate's signed verdict can be checked (D-20261223-0229; docs/releases.md, \"The owner's key step\")",
        path.display()
    )]
    Absent {
        /// Where it was looked for.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A link, no regular file, or longer than any public key.
    #[error("the tier verdict's key {} is no regular file of a public key's size", path.display())]
    Irregular {
        /// Where.
        path: PathBuf,
    },
    /// No public half of a composite key.
    #[error("the tier verdict's key {} is no public half of a composite key", path.display())]
    Unread {
        /// Where.
        path: PathBuf,
        /// Why.
        #[source]
        source: Unreadable,
    },
}

/// The tier verdict's public key, as the unit's credential in `directory`
/// holds it.
///
/// # Errors
///
/// [`Unconfigured`]: not there, a link or no regular file, or no public
/// half of a composite key.
pub fn configured(directory: &Path) -> Result<PublicKey, Unconfigured> {
    let path = directory.join(CREDENTIAL);
    let absent = |source| Unconfigured::Absent {
        path: path.clone(),
        source,
    };
    let named = fs::symlink_metadata(&path).map_err(absent)?;
    if !named.file_type().is_file() || named.len() > LONGEST_FILE {
        return Err(Unconfigured::Irregular { path: path.clone() });
    }
    let text = fs::read(&path).map_err(absent)?;
    PublicKey::read_pem(&text).map_err(|source| Unconfigured::Unread { path, source })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use atomos_cryptography::signature::SigningKey;
    use atomos_secret::Key;

    use super::{CREDENTIAL, Unconfigured, configured};

    /// Verifies: REQ-SIGN-208. Technique: partition -- the verdict's key
    /// there, absent, a directory, a link, not a key, longer than any.
    /// Oracle: D-20261223-0229 as the coordinator ruled it on 2026-12-27:
    /// no signer runs before the verdict's key is configured.
    #[test]
    fn the_signer_takes_a_verdict_s_key_alone_and_refuses_anything_else() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join(CREDENTIAL);
        let absent = configured(directory.path()).expect_err("refused");
        assert!(matches!(&absent, Unconfigured::Absent { .. }), "{absent:?}");
        let said = atomos_error::said(&absent);
        assert!(
            said.contains("no tier verdict's key is configured"),
            "{said}"
        );
        assert!(said.contains("D-20261223-0229"), "{said}");

        let public = SigningKey::from_seed(&Key::new(Box::new([9; 32])))
            .expect("a key")
            .public();
        fs::write(&path, public.to_pem().expect("its PEM")).expect("written");
        assert_eq!(
            configured(directory.path())
                .expect("configured")
                .fingerprint(),
            public.fingerprint()
        );

        fs::write(&path, "no key\n").expect("written");
        assert!(matches!(
            configured(directory.path()),
            Err(Unconfigured::Unread { .. })
        ));
        fs::write(&path, vec![b'a'; (1 << 20) + 1]).expect("written");
        assert!(matches!(
            configured(directory.path()),
            Err(Unconfigured::Irregular { .. })
        ));
        fs::remove_file(&path).expect("removed");
        fs::create_dir(&path).expect("made");
        assert!(matches!(
            configured(directory.path()),
            Err(Unconfigured::Irregular { .. })
        ));
        fs::remove_dir(&path).expect("removed");
        let elsewhere = directory.path().join("elsewhere.pem");
        fs::write(&elsewhere, public.to_pem().expect("its PEM")).expect("written");
        std::os::unix::fs::symlink(&elsewhere, &path).expect("linked");
        assert!(matches!(
            configured(directory.path()),
            Err(Unconfigured::Irregular { .. })
        ));
    }
}
