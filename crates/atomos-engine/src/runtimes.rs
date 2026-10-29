// SPDX-License-Identifier: Apache-2.0

//! The runtimes an app is built and run on, fetched by atomos (Q-168, Q-206).
//!
//! Each is its project's own release, checked before anything of it is used
//! against the project's signing key, whose fingerprint atomos carries --
//! here, and in [decision 0043](../../../docs/decisions/0043-runtime-signing-keys.md)
//! -- so that a key that changed stops the build rather than being trusted
//! because a release said so. What a project calls its newest release is
//! asked once and pinned in the project's lock file ([`crate::lock`]); a
//! build that finds a pin fetches that release and holds it to the digest
//! the pin names as well as to the signature (§13).
//!
//! **Bun** (Q-140, Q-206): its release on GitHub, `bun-linux-x64.zip`, held
//! to the `SHASUMS256.txt.asc` its maintainers' release key, "Robobun",
//! signs; the binary inside it is the runtime.

use std::time::SystemTime;

use crate::openpgp::{self, Keyring};

/// Fetching a file given where it is and how large it is at most.
pub type Fetch<'a> = dyn Fn(&str, u64) -> Result<Vec<u8>, String> + 'a;

/// What one of a project's releases is, as a pin holds it: its version, and
/// the SHA-256 of the archive it was fetched as.
pub use atomos_modulekit::material::Pinned;

/// A runtime, fetched and verified: what its pin is, and its program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetched {
    /// The release it is.
    pub pin: Pinned,
    /// The program, as the release ships it.
    pub program: Vec<u8>,
}

/// Why a runtime could not be had.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// What its project published could not be fetched.
    #[error("{runtime}: fetching {what}: {why}")]
    Fetching {
        /// The runtime.
        runtime: &'static str,
        /// What was fetched.
        what: String,
        /// Why not.
        why: String,
    },
    /// What its project published does not hold up.
    #[error("{runtime}: {why}")]
    Refused {
        /// The runtime.
        runtime: &'static str,
        /// What is wrong.
        why: String,
    },
}

/// The key Bun's releases are signed with: "Robobun <robobun@oven.sh>",
/// Ed25519, `F3DC C08A 8572 C074 9B3E 1888 8EAB 4D40 A7B2 2B59`, as
/// keys.openpgp.org serves it for that address (decision 0043).
const BUN_KEY: &[u8] = include_bytes!("../keys/bun.asc");

/// Its fingerprint, which the signature is held to as well as the key file:
/// a key file replaced by another that also verifies is no key change
/// atomos would notice otherwise.
pub const BUN_FINGERPRINT: &str = "F3DCC08A8572C0749B3E18888EAB4D40A7B22B59";

/// Where Bun's releases are, and what GitHub says the newest is.
const BUN_RELEASES: &str = "https://github.com/oven-sh/bun/releases/download";
const BUN_NEWEST: &str = "https://api.github.com/repos/oven-sh/bun/releases/latest";

/// The archive of Bun for this machine, and the program in it.
const BUN_ARCHIVE: &str = "bun-linux-x64.zip";
const BUN_PROGRAM: &str = "bun-linux-x64/bun";

/// The most a release's archive, its checksums and GitHub's answer may be.
const LARGEST_ARCHIVE: u64 = 256 << 20;
const LARGEST_SUMS: u64 = 1 << 20;
const LARGEST_ANSWER: u64 = 1 << 20;

/// A file of a runtime's project, fetched as a build fetches one: by the
/// archive's client, bounded in size and in time. What comes back is held to
/// its project's signature before it is believed.
///
/// # Errors
///
/// Why it could not be fetched, in words.
pub fn fetched(url: &str, limit: u64) -> Result<Vec<u8>, String> {
    atomos_oci::archive::fetch(url, limit).map_err(|error| error.to_string())
}

/// The runtimes the configuration's apps are built on, which the build is
/// pinned to: each once, by name.
#[must_use]
pub fn wanted(config: &atomos_config::Config) -> std::collections::BTreeSet<&'static str> {
    config
        .apps
        .iter()
        .filter(|app| app.preset.is_some())
        .filter_map(|app| app.runtime.as_ref())
        .map(|runtime| runtime.value.word())
        .collect()
}

/// The version of Bun's newest release, as GitHub's `releases/latest`
/// names its tag: `bun-v1.4.4` is `1.4.4`.
///
/// # Errors
///
/// [`Error`] where GitHub does not answer, or answers with no tag of Bun's.
pub fn newest_bun(fetch: &Fetch<'_>) -> Result<String, Error> {
    let answer = fetch(BUN_NEWEST, LARGEST_ANSWER).map_err(|why| Error::Fetching {
        runtime: "bun",
        what: "which release is the newest".to_owned(),
        why,
    })?;
    let text = String::from_utf8_lossy(&answer);
    let tag = text
        .split("\"tag_name\"")
        .nth(1)
        .and_then(|rest| rest.split('"').nth(1))
        .ok_or_else(|| Error::Refused {
            runtime: "bun",
            why: "GitHub names no tag for its newest release".to_owned(),
        })?;
    tag.strip_prefix("bun-v")
        .filter(|version| version_like(version))
        .map(str::to_owned)
        .ok_or_else(|| Error::Refused {
            runtime: "bun",
            why: format!("{tag:?} is no tag of a release of Bun's"),
        })
}

/// What Bun's release `version` is pinned as, from its checksums alone --
/// verified at `now` against Bun's key -- without fetching its archive: what
/// a build that finds no pin writes into the lock file.
///
/// # Errors
///
/// [`Error`] where the checksums cannot be fetched, are not signed by Bun's
/// key, or name no archive for this machine.
pub fn bun_pin(version: &str, fetch: &Fetch<'_>, now: SystemTime) -> Result<Pinned, Error> {
    let refused = |why: String| Error::Refused {
        runtime: "bun",
        why,
    };
    if !version_like(version) {
        return Err(refused(format!("{version:?} is no version of Bun's")));
    }
    let sums = fetch(
        &format!("{BUN_RELEASES}/bun-v{version}/SHASUMS256.txt.asc"),
        LARGEST_SUMS,
    )
    .map_err(|why| Error::Fetching {
        runtime: "bun",
        what: format!("the checksums of {version}"),
        why,
    })?;
    let mut keyring = Keyring::default();
    keyring
        .read(BUN_KEY)
        .map_err(|error| refused(format!("its key, as atomos carries it: {error}")))?;
    let verified = openpgp::verify(&keyring, &sums, now)
        .map_err(|error| refused(format!("the checksums of {version}: {error}")))?;
    if !verified
        .signers
        .iter()
        .any(|signer| signer.eq_ignore_ascii_case(BUN_FINGERPRINT))
    {
        return Err(refused(format!(
            "the checksums of {version} are signed by {}, not by Bun's key {BUN_FINGERPRINT}",
            verified.signers.join(", ")
        )));
    }
    let digest = summed(&verified.text, BUN_ARCHIVE).ok_or_else(|| {
        refused(format!(
            "the signed checksums of {version} name no {BUN_ARCHIVE}"
        ))
    })?;
    Ok(Pinned {
        version: version.to_owned(),
        digest,
    })
}

/// Bun's release `version`, fetched and verified at `now` -- and, where a
/// pin names the digest it was fetched with before, held to that too.
///
/// # Errors
///
/// [`Error`] where it cannot be fetched, its checksums are not signed by
/// Bun's key, its archive is not the one they name -- or not the one the
/// pin names -- or holds no program.
pub fn bun(
    version: &str,
    pinned: Option<&str>,
    fetch: &Fetch<'_>,
    now: SystemTime,
) -> Result<Fetched, Error> {
    let refused = |why: String| Error::Refused {
        runtime: "bun",
        why,
    };
    let signed = bun_pin(version, fetch, now)?;
    if let Some(pinned) = pinned.filter(|pinned| !pinned.eq_ignore_ascii_case(&signed.digest)) {
        return Err(refused(format!(
            "{version}'s {BUN_ARCHIVE} is signed as {}, and the lock file pins {pinned}: the \
             release was replaced since it was pinned",
            signed.digest
        )));
    }
    let archive = fetch(
        &format!("{BUN_RELEASES}/bun-v{version}/{BUN_ARCHIVE}"),
        LARGEST_ARCHIVE,
    )
    .map_err(|why| Error::Fetching {
        runtime: "bun",
        what: format!("{BUN_ARCHIVE} of {version}"),
        why,
    })?;
    let digest = sha256(&archive).map_err(refused)?;
    if digest != signed.digest {
        return Err(refused(format!(
            "{BUN_ARCHIVE} of {version} is {digest}, and its signed checksum {}",
            signed.digest
        )));
    }
    let program = crate::zip::entries(&archive)
        .map_err(|error| refused(format!("{BUN_ARCHIVE} of {version}: {error}")))?
        .into_iter()
        .find(|entry| entry.path == BUN_PROGRAM && entry.executable)
        .ok_or_else(|| refused(format!("{BUN_ARCHIVE} of {version} holds no {BUN_PROGRAM}")))?
        .contents;
    Ok(Fetched {
        pin: signed,
        program,
    })
}

/// The checksum a `sha256sum` listing gives `file`, in lower-case hex.
fn summed(listing: &str, file: &str) -> Option<String> {
    listing.lines().find_map(|line| {
        let (sum, name) = line.split_once(char::is_whitespace)?;
        let name = name.trim_start().trim_start_matches('*');
        (name == file && sum.len() == 64 && sum.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then(|| sum.to_ascii_lowercase())
    })
}

/// Whether `version` is numbers apart by dots: `1.4.4`.
fn version_like(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 32
        && version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// The SHA-256 of `bytes`, in lower-case hex.
fn sha256(bytes: &[u8]) -> Result<String, String> {
    openssl::hash::hash(openssl::hash::MessageDigest::sha256(), bytes)
        .map(|sum| crate::manifest::hex(&sum))
        .map_err(|error| format!("hashing: {error}"))
}

#[cfg(test)]
mod tests {
    use super::{BUN_FINGERPRINT, BUN_KEY, newest_bun, summed, version_like};

    #[test]
    fn the_key_atomos_carries_is_the_one_it_names() {
        let mut keyring = crate::openpgp::Keyring::default();
        keyring.read(BUN_KEY).expect("the key reads");
        assert_eq!(keyring.fingerprints(), [BUN_FINGERPRINT.to_owned()]);
    }

    #[test]
    fn the_newest_release_is_the_tag_github_names() {
        let answered = |body: &'static str| move |_: &str, _: u64| Ok(body.as_bytes().to_vec());
        assert_eq!(
            newest_bun(&answered(
                r#"{"url":"x","tag_name":"bun-v1.4.4","name":"Bun v1.4.4"}"#
            ))
            .expect("a version"),
            "1.4.4"
        );
        for body in [
            r#"{"tag_name":"v1.4.4"}"#,
            r#"{"tag_name":"bun-v1.4.4; rm"}"#,
            "{}",
        ] {
            assert!(newest_bun(&answered(body)).is_err(), "{body}");
        }
        assert!(newest_bun(&|_: &str, _: u64| Err("offline".to_owned())).is_err());
    }

    #[test]
    fn a_checksum_is_the_listing_s_line_for_the_file() {
        let listing = format!(
            "{}  bun-darwin-aarch64.zip\n{}  bun-linux-x64.zip\n{} *bun-linux-x64-baseline.zip\n",
            "a".repeat(64),
            "B".repeat(64),
            "c".repeat(64)
        );
        assert_eq!(summed(&listing, "bun-linux-x64.zip"), Some("b".repeat(64)));
        assert_eq!(
            summed(&listing, "bun-linux-x64-baseline.zip"),
            Some("c".repeat(64))
        );
        assert_eq!(summed(&listing, "bun-linux-arm64.zip"), None);
        assert_eq!(
            summed("xyz  bun-linux-x64.zip\n", "bun-linux-x64.zip"),
            None
        );
    }

    #[test]
    fn a_version_is_numbers_apart_by_dots() {
        for good in ["1.4.4", "26.13.0", "1"] {
            assert!(version_like(good), "{good}");
        }
        for bad in ["", "1..4", "v1.4", "1.4.4-canary", "1.4/../x"] {
            assert!(!version_like(bad), "{bad}");
        }
    }
}
