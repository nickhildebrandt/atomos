// SPDX-License-Identifier: Apache-2.0

//! Rust's releases, believed only as the Rust project signs them (decision
//! 0045, Q-283): `cargo xtask rust-release verify --signature <signature>
//! <manifest>`, the check the CI's toolchain snapshot asks of every
//! manifest it keeps -- the stable release's, and the candidate's that
//! dev-static.rust-lang.org publishes, signed, before the release (roadmap
//! M0.279) -- by the engine's own
//! reader and the key it pins, which the CI's driver links none of
//! (decision 0200). It reads the two files it is handed, reaches no
//! network, and says the release as one line of JSON on standard output:
//! its version, its version line whole, the SHA-256 of the manifest, and
//! the SHA-256 of every artefact for the GNU target or for every target, by
//! `<package> <target>`. The driver reads that line by its own copy of the
//! format, as it reads every program's it starts.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use atomos_engine::programs::toolchain::{self, RUST, Refused};

atomos_error::error! {
    /// Why a release was not verified.
    #[derive(Debug)]
    pub(crate) enum Error {
        /// A file handed over could not be read.
        #[error("{} could not be read", path.display())]
        Unread {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The manifest is not believed.
        #[error("{} is not a release of Rust's as its project signs one", path.display())]
        Refused {
            /// The manifest.
            path: PathBuf,
            /// Why.
            #[source]
            why: Refused,
        },
    }
}

/// The manifest at `manifest`, verified as of `now` by the signature at
/// `signature` against the Rust project's release key atomos pins: the
/// release it is of, as the line of JSON the task says.
///
/// # Errors
///
/// [`Error`]: a file could not be read, or the manifest is not believed.
pub(crate) fn verify(manifest: &Path, signature: &Path, now: SystemTime) -> Result<String, Error> {
    let read = |path: &Path| {
        std::fs::read(path).map_err(|source| Error::Unread {
            path: path.to_owned(),
            source,
        })
    };
    let release =
        toolchain::verified(&RUST, &read(manifest)?, &read(signature)?, now).map_err(|why| {
            Error::Refused {
                path: manifest.to_owned(),
                why,
            }
        })?;
    Ok(atomos_json::json!({
        "version": release.manifest.version,
        "said": release.said,
        "digest": release.digest,
        "artefacts": release.artefacts,
    })
    .to_string())
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    use super::{Error, verify};

    /// The Rust project's own manifest of 1.100.1 and its signature, as
    /// static.rust-lang.org serves them.
    fn fixture(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rust")
            .join(name)
    }

    /// 2026-12-23, a moment after the release was signed.
    fn now() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_hours(499_440)
    }

    /// Verifies: REQ-CI-15. Technique: equivalence partitioning -- the
    /// Rust project's own signed release, a byte of it changed, a
    /// signature by another key, a signature's file that holds none, a file
    /// that is not there. Oracle: the Rust project's manifest and its hashes, as
    /// rustup installed 1.100.1 from it; Q-283, the key's pin.
    #[test]
    fn the_rust_project_s_own_release_is_believed_and_nothing_else() {
        let manifest = fixture("channel-rust-1.100.1.toml");
        let signature = fixture("channel-rust-1.100.1.toml.asc");
        let said = verify(&manifest, &signature, now())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let release: atomos_json::Value = atomos_json::from_str(&said).expect("one line of JSON");
        assert!(!said.contains('\n'), "{said}");
        assert_eq!(release["version"], "1.100.1");
        assert_eq!(release["said"], "1.100.1 (20ddd0171 2026-11-25)");
        assert_eq!(
            release["digest"],
            "5b7037aed7436905b9c8ebc5af92554df9e045408a294a8f08f216ff7687d273"
        );
        assert_eq!(
            release["artefacts"]["rustc x86_64-unknown-linux-gnu"],
            "e8e8f0a79da23a7526aea34f2da59e96ea8f51e4ef5e5a3831f71f41e63a495e"
        );
        assert!(release["artefacts"]["rust-src *"].is_string(), "{said}");
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let changed = directory.path().join("channel-rust-1.100.1.toml");
        let mut bytes = std::fs::read(&manifest).expect("the fixture");
        let at = bytes.len() / 2;
        bytes[at] ^= 1;
        std::fs::write(&changed, bytes).expect("written");
        let refused = verify(&changed, &signature, now()).expect_err("a byte changed");
        assert!(
            matches!(refused, Error::Refused { .. })
                && atomos_error::said(&refused).starts_with(&format!(
                    "{} is not a release of Rust's as its project signs one: its manifest: ",
                    changed.display()
                )),
            "{}",
            atomos_error::said(&refused)
        );
        // Signed by another key: a well-formed signature by a key the
        // keyring does not hold -- the engine's test toolchain project's own
        // Ed25519 key, a copy of its signature of its manifest of 1.100.1
        // (atomos-engine's tests/fixtures/programs/make-fixtures.sh).
        let another = fixture("signed-by-another-key.asc");
        // Its verdict falls at the key, before any byte is compared: the one
        // signature names a key that is not the one atomos pins.
        let refused = verify(&manifest, &another, now()).expect_err("another key");
        let said = atomos_error::said(&refused);
        let issuer = said
            .strip_prefix(&format!(
                "{} is not a release of Rust's as its project signs one: its manifest: no \
                 signature on it holds: ",
                manifest.display()
            ))
            .and_then(|rest| rest.strip_suffix(": not a key the image trusts to sign now"))
            .unwrap_or_else(|| panic!("{said}"));
        // A version-4 fingerprint, or the key ID that ends one, never Rust's.
        assert!(
            matches!(issuer.len(), 16 | 40)
                && issuer.bytes().all(|digit| digit.is_ascii_hexdigit())
                && !"108F66205EAEB0AAA8DD5E1C85AB96E6FA1BE5FE".ends_with(issuer),
            "the issuer, a key not Rust's: {said}"
        );
        // No signature: a signature's file that holds none.
        let empty = directory.path().join("empty.asc");
        std::fs::write(&empty, "").expect("written");
        let refused = verify(&manifest, &empty, now()).expect_err("no signature");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "{} is not a release of Rust's as its project signs one: its manifest: not a \
                 well-formed OpenPGP file: a file that does not start as an armoured signature",
                manifest.display()
            )
        );
        let absent = directory.path().join("absent.asc");
        let unread = verify(&manifest, &absent, now()).expect_err("no signature");
        assert_eq!(
            unread.to_string(),
            format!("{} could not be read", absent.display())
        );
    }
}
