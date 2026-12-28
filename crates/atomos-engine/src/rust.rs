// SPDX-License-Identifier: Apache-2.0

//! A release of Rust's toolchain, as the Rust project releases it (decision
//! 0045, Q-283): believed only through the detached signature the project's
//! release key makes over the release's manifest, `channel-rust-<version>.toml`,
//! and read only then -- the version it is of, and for the GNU target the
//! address and SHA-256 of `rustc`, `cargo` and `rust-std` and of every
//! artefact rustup installs a toolchain from.
//!
//! - **The key** is carried in the source, `data/rust/release-key.asc`, as
//!   `static.rust-lang.org/rust-key.gpg.ascii` serves it, and its pin beside
//!   it here -- the SHA-256 of its key packet, as a version-4 fingerprint
//!   frames it ([`Keyring::pinned`]): a signature counts only where that key
//!   made it. Its own signatures are SHA-1, which count for nothing, so it
//!   is **pinned** (Q-283) -- its primary signs on its pin alone, and its
//!   file holds that key and no other.
//!   Its fingerprint, `108F 6620 5EAE B0AA A8DD 5E1C 85AB 96E6 FA1B E5FE`,
//!   names it, as the Rust project publishes it, and pins nothing.
//! - **The manifest** is verified by atomos's own OpenPGP reader, and only
//!   then read ([`verified`]): the one way a manifest of Rust's is believed,
//!   by the CI's toolchain snapshot (`cargo xtask rust verify`, roadmap
//!   M0.279), which holds a candidate and its release to what it names.
//!
//! The release programs are built by the one entry, `cargo xtask release
//! programs` (decision 0318), with the toolchain the workspace's
//! `rust-toolchain.toml` pins; nothing here fetches or lays one.

use std::collections::BTreeMap;
use std::time::SystemTime;

use atomos_cargo::configuration::basic_string;

use crate::openpgp::{Keyring, verify_detached};

/// Where a project releases Rust's toolchain, and the key it signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Project<'a> {
    /// Where its releases are: every manifest and component is fetched from
    /// below it, and a manifest naming a component elsewhere is refused.
    pub releases: &'a str,
    /// Its release key, as it publishes it: an OpenPGP public key, armoured
    /// or not.
    pub key: &'a [u8],
    /// That key's pin, sixty-four hexadecimal digits: the SHA-256 of its
    /// key packet ([`Keyring::pinned`]), what atomos trusts, rather than
    /// whatever key the file holds.
    pub pin: &'a str,
}

/// The Rust project's own: its release key, "Rust Language (Tag and Release
/// Signing Key)", RSA 4096.
pub const RUST: Project<'static> = Project {
    releases: atomos_oci::bases::RUST_RELEASES,
    key: include_bytes!("../data/rust/release-key.asc"),
    pin: "53708a784e2f189c735ebaad3b86c082d564855a59f90318d905dcd52b79b7be",
};

/// The target every program is built for (§3: the GNU target), the one the
/// workspace's pin may name.
const TARGET: &str = atomos_toolchain_file::TARGET;

/// The components of a toolchain atomos takes, and the folder each keeps its
/// files under in its tarball.
const COMPONENTS: [(&str, &str); 3] = [
    ("cargo", "cargo"),
    ("rust-std", "rust-std-x86_64-unknown-linux-gnu"),
    ("rustc", "rustc"),
];

/// A component, as a release's manifest names it for the GNU target
/// ([`atomos_toolchain_file::TARGET`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// Where its `.tar.xz` is.
    pub url: String,
    /// Its SHA-256, in lower-case hexadecimal.
    pub sha256: String,
}

/// What a release's manifest says, of what a toolchain is made from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// The release it is of: `1.100.1`.
    pub version: String,
    /// Each of `cargo`, `rust-std` and `rustc` that is there for the GNU
    /// target ([`atomos_toolchain_file::TARGET`]), by its name.
    pub components: BTreeMap<String, Component>,
}

/// A release, as its signed manifest names it whole: what the CI holds a
/// candidate and its release to -- the toolchain snapshot's candidate, recorded before the
/// release and compared with it on its day (roadmap M0.279).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// What it says of a toolchain for the GNU target
    /// ([`atomos_toolchain_file::TARGET`]), as [`read`] reads it.
    pub manifest: Manifest,
    /// `[pkg.rust]`'s version whole, its commit and its day with it:
    /// `1.101.0 (4fe83d837 2026-12-22)`.
    pub said: String,
    /// The SHA-256 of the manifest's bytes, which name every byte of the
    /// release.
    pub digest: String,
    /// The SHA-256 of the `.tar.xz` of every package the manifest has for
    /// the GNU target ([`atomos_toolchain_file::TARGET`]) or for every target, by `<package> <target>`: `rustc
    /// x86_64-unknown-linux-gnu`, `rust-src *` -- each artefact rustup
    /// installs a toolchain from, and two builds of one release are the same
    /// bytes exactly where these are.
    pub artefacts: BTreeMap<String, String>,
}

/// Why a release's manifest does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// It is not text.
    #[error("it is not UTF-8")]
    NotText,
    /// It names no release as one.
    #[error("it names no release of Rust's: {0:?}")]
    Unversioned(String),
    /// A component's address or hash is not one.
    #[error("{component} has no address and SHA-256 that read as such")]
    Component {
        /// The component.
        component: String,
    },
}

/// Why a release's manifest is not believed.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// The release key atomos carries does not read, or is not the one it
    /// pins alone.
    #[error("the release key atomos carries: {0}")]
    Key(crate::openpgp::Error),
    /// The signature over its manifest does not hold.
    #[error("its manifest: {0}")]
    Unsigned(crate::openpgp::Error),
    /// Its manifest, signed, does not read.
    #[error("its manifest: {0}")]
    Manifest(Malformed),
}

/// What a release's manifest, `bytes`, says: the version it is of, and the
/// components of a toolchain for the GNU target
/// ([`atomos_toolchain_file::TARGET`]). Read only once its signature held; a
/// component the manifest does not have for the target is not in the
/// answer.
///
/// # Errors
///
/// [`Malformed`]: bytes that are not text, no version that reads as a
/// release, or a component whose address or hash does not read.
pub fn read(bytes: &[u8]) -> Result<Manifest, Malformed> {
    let text = std::str::from_utf8(bytes).map_err(|_| Malformed::NotText)?;
    // `1.100.1 (20ddd0171 2026-11-25)`: the version, before its commit.
    let said = field(text, "pkg.rust", "version").unwrap_or_default();
    let version = said.split(' ').next().unwrap_or_default();
    if !atomos_toolchain_file::is_release(version) {
        return Err(Malformed::Unversioned(said.to_owned()));
    }
    let mut components = BTreeMap::new();
    for (component, _) in COMPONENTS {
        let section = format!("pkg.{component}.target.{TARGET}");
        let said = |key: &str| field(text, &section, key);
        if said("available") != Some("true") {
            continue;
        }
        let (Some(url), Some(sha256)) = (said("xz_url"), said("xz_hash")) else {
            return Err(Malformed::Component {
                component: component.to_owned(),
            });
        };
        if !sha256_like(sha256) || url.contains(char::is_whitespace) {
            return Err(Malformed::Component {
                component: component.to_owned(),
            });
        }
        components.insert(
            component.to_owned(),
            Component {
                url: url.to_owned(),
                sha256: sha256.to_owned(),
            },
        );
    }
    Ok(Manifest {
        version: version.to_owned(),
        components,
    })
}

/// The SHA-256 of the `.tar.xz` of every package a release's manifest,
/// `text`, has available for the GNU target
/// ([`atomos_toolchain_file::TARGET`]) or for every target (`"*"`), by
/// `<package> <target>`, as [`Release::artefacts`] keeps them: one pass over
/// the text, each table's keys read as every field of the manifest is, the
/// first of a key in a table the one that counts. A table of another target,
/// of no package, one not available, and a hash that is no SHA-256 are not
/// in the answer.
#[must_use]
pub fn artefacts(text: &str) -> BTreeMap<String, String> {
    // Each table's `available` and `xz_hash` as first said, read or not.
    type Said = Option<Option<String>>;
    let mut tables: BTreeMap<String, (Said, Said)> = BTreeMap::new();
    let mut current = None;
    for line in text.lines().map(str::trim) {
        if let Some(header) = line.strip_prefix('[') {
            current = header
                .strip_suffix(']')
                .filter(|header| !header.starts_with('['))
                .and_then(artefact);
            continue;
        }
        let (Some(table), Some((name, value))) = (&current, line.split_once('=')) else {
            continue;
        };
        let (available, hash) = tables.entry(table.clone()).or_default();
        let said = value_of(value.trim()).map(str::to_owned);
        match name.trim() {
            "available" => {
                available.get_or_insert(said);
            }
            "xz_hash" => {
                hash.get_or_insert(said);
            }
            _ => {}
        }
    }
    tables
        .into_iter()
        .filter_map(|(table, (available, hash))| {
            match (available.flatten().as_deref(), hash.flatten()) {
                (Some("true"), Some(hash)) if sha256_like(&hash) => Some((table, hash)),
                _ => None,
            }
        })
        .collect()
}

/// The artefact a table of a release's manifest, `header` without its
/// brackets, is of: `pkg.<package>.target.<target>` for [`TARGET`] or every
/// target (`"*"`), as `<package> <target>`; none for any other table.
fn artefact(header: &str) -> Option<String> {
    let (package, target) = header.strip_prefix("pkg.")?.split_once(".target.")?;
    let target = match target {
        TARGET => TARGET,
        "\"*\"" => "*",
        _ => return None,
    };
    let named = !package.is_empty()
        && package
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    named.then(|| format!("{package} {target}"))
}

/// The release a manifest, `manifest`, signed by `signature`, is of,
/// verified as of `now` against the key `project` carries: the one way a
/// manifest of Rust's is believed, by the CI's toolchain snapshot (`cargo
/// xtask rust verify`).
///
/// # Errors
///
/// [`Refused`]: the key `project` carries does not read or is not the one
/// it pins, the signature does not hold, or the manifest it holds over does
/// not read.
pub fn verified(
    project: &Project<'_>,
    manifest: &[u8],
    signature: &[u8],
    now: SystemTime,
) -> Result<Release, Refused> {
    signed(project, manifest, signature, now)?;
    let read = read(manifest).map_err(Refused::Manifest)?;
    // Text, as it read: what is not is refused above.
    let text = String::from_utf8_lossy(manifest);
    Ok(Release {
        manifest: read,
        said: field(&text, "pkg.rust", "version")
            .unwrap_or_default()
            .to_owned(),
        digest: hex::encode(atomos_cryptography::digest::content(manifest)),
        artefacts: artefacts(&text),
    })
}

/// That `signature` is a signature over `manifest` by the key `project`
/// carries -- the one key in the keyring it is checked against, its file
/// holding that key alone ([`Keyring::pinned`]) -- as of `now`.
fn signed(
    project: &Project<'_>,
    manifest: &[u8],
    signature: &[u8],
    now: SystemTime,
) -> Result<(), Refused> {
    let keyring = Keyring::pinned(project.key, &[project.pin]).map_err(Refused::Key)?;
    verify_detached(&keyring, manifest, signature, now)
        .map(|_| ())
        .map_err(Refused::Unsigned)
}

/// The string or the boolean `text`, read as TOML, says for `key` in its
/// table `[section]` -- the top of the file where `section` is empty -- and
/// nothing else of TOML: what a release's manifest writes there are `key =
/// "value"` lines, and a value with a quote or a backslash
/// in it is none of the ones asked for.
fn field<'a>(text: &'a str, section: &str, key: &str) -> Option<&'a str> {
    let mut current = "";
    for line in text.lines().map(str::trim) {
        if let Some(header) = line.strip_prefix('[') {
            // A table of an array, `[[...]]`, is no table asked for.
            current = header
                .strip_suffix(']')
                .filter(|header| !header.starts_with('['))
                .unwrap_or("\n");
            continue;
        }
        if current != section {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        if name.trim() != key {
            continue;
        }
        return value_of(value.trim());
    }
    None
}

/// A value of a release's manifest, `value` trimmed, as read: a string, or
/// a boolean as its word; nothing else of TOML.
fn value_of(value: &str) -> Option<&str> {
    basic_string(value).or_else(|| ["true", "false"].contains(&value).then_some(value))
}

/// Whether `word` is a SHA-256 as a manifest writes one: 64 lower-case
/// hexadecimal digits.
fn sha256_like(word: &str) -> bool {
    word.len() == 64
        && word
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::{Malformed, Project, RUST, Refused, artefacts, field, read, signed, verified};

    /// A fixture of the reader's tests, by its name in `tests/fixtures/rust/`.
    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/rust")
                .join(name),
        )
        .expect("a fixture")
    }

    /// The test toolchain's project, as the fixtures sign for it: its key,
    /// made by `make-fixtures.sh`.
    fn signing() -> Project<'static> {
        let pin = String::from_utf8(fixture("release-key.pin")).expect("text");
        Project {
            releases: "https://rust.test/dist",
            key: Vec::leak(fixture("release-key.asc")),
            pin: String::leak(pin.trim().to_owned()),
        }
    }

    /// Verifies: REQ-CI-15. Technique: equivalence partitioning -- the
    /// manifest as its project signed it, a byte of it changed, another
    /// project's key, another manifest's signature. Oracle: specification
    /// -- Q-283, a manifest believed only through its signature; the
    /// fixtures' own hashes.
    #[test]
    fn a_signed_manifest_is_its_release_whole_and_any_other_bytes_are_refused() {
        let now = std::time::SystemTime::now();
        let bytes = fixture("dist/channel-rust-1.100.1.toml");
        let signature = fixture("dist/channel-rust-1.100.1.toml.asc");
        let release = verified(&signing(), &bytes, &signature, now).expect("signed");
        assert_eq!(release.manifest, read(&bytes).expect("it reads"));
        assert_eq!(release.said, "1.100.1 (0000000 2026-11-27)");
        assert_eq!(
            release.digest,
            hex::encode(atomos_cryptography::digest::content(&bytes))
        );
        let hashes: Vec<(&str, &str)> = release
            .artefacts
            .iter()
            .map(|(artefact, hash)| (artefact.as_str(), hash.as_str()))
            .collect();
        let held = |component: &str| release.manifest.components[component].sha256.as_str();
        assert_eq!(
            hashes,
            [
                ("cargo x86_64-unknown-linux-gnu", held("cargo")),
                ("rust-std x86_64-unknown-linux-gnu", held("rust-std")),
                ("rustc x86_64-unknown-linux-gnu", held("rustc")),
            ]
        );
        let mut changed = bytes.clone();
        let at = changed.len() - 2;
        changed[at] ^= 1;
        for (project, manifest, signature) in [
            (signing(), &changed, &signature),
            (RUST, &bytes, &signature),
            (
                signing(),
                &bytes,
                &fixture("dist/channel-rust-0.0.0.toml.asc"),
            ),
        ] {
            let refused = verified(&project, manifest, signature, now).expect_err("refused");
            assert!(
                matches!(refused, Refused::Unsigned(_)),
                "{}",
                atomos_error::said(&refused)
            );
        }
        let unread = verified(
            &signing(),
            &fixture("dist/channel-rust-0.0.0.toml"),
            &fixture("dist/channel-rust-0.0.0.toml.asc"),
            now,
        )
        .expect_err("signed, and no release");
        assert!(
            matches!(unread, Refused::Manifest(Malformed::Unversioned(_))),
            "{}",
            atomos_error::said(&unread)
        );
    }

    /// Technique: equivalence partitioning over a manifest's tables -- the
    /// GNU target's, every target's (`"*"`), another target's, an array's,
    /// a table of no package; a package not available, one without a hash,
    /// a hash that is no SHA-256, a key said twice, a value of no string.
    /// Oracle: specification -- the manifest's format, as rustup reads it.
    #[test]
    fn every_artefact_for_the_target_or_every_target_is_named_by_its_hash() {
        let (one, two, three) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        let text = format!(
            "manifest-version = \"2\"\nxz_hash = \"{one}\"\n\
             [pkg.rustc.target.x86_64-unknown-linux-gnu]\navailable = true\nxz_url = \"u\"\n\
             xz_hash = \"{one}\"\nxz_hash = \"{two}\"\n\
             [pkg.rust-src.target.\"*\"]\navailable = true\nxz_hash = \"{two}\"\n\
             [pkg.rustc.target.aarch64-unknown-linux-gnu]\navailable = true\nxz_hash = \"{three}\"\n\
             [pkg.miri.target.x86_64-unknown-linux-gnu]\navailable = false\nxz_hash = \"{three}\"\n\
             [pkg.rls.target.x86_64-unknown-linux-gnu]\navailable = true\n\
             [pkg.cargo.target.x86_64-unknown-linux-gnu]\navailable = true\nxz_hash = \"abc\"\n\
             [pkg.clippy.target.x86_64-unknown-linux-gnu]\navailable = 1\navailable = true\n\
             xz_hash = \"{three}\"\n\
             [[pkg.rustc.target.x86_64-unknown-linux-gnu.components]]\nxz_hash = \"{three}\"\n\
             [pkg..target.x86_64-unknown-linux-gnu]\navailable = true\nxz_hash = \"{three}\"\n\
             [pkg.a b.target.x86_64-unknown-linux-gnu]\navailable = true\nxz_hash = \"{three}\"\n\
             [renames.clippy]\nxz_hash = \"{three}\"\n"
        );
        let found = artefacts(&text);
        let found: Vec<(&str, &str)> = found
            .iter()
            .map(|(artefact, hash)| (artefact.as_str(), hash.as_str()))
            .collect();
        assert_eq!(
            found,
            [
                ("rust-src *", two.as_str()),
                ("rustc x86_64-unknown-linux-gnu", one.as_str()),
            ],
            "the first of a key counts, a value of no string too"
        );
        assert!(artefacts("").is_empty());
    }

    #[test]
    fn a_field_is_a_string_or_a_boolean_under_its_own_table_alone() {
        let text = "manifest-version = \"2\"\ndate = \"2026-11-27\"\n\n[pkg.rust]\nversion = \
                    \"1.100.1 (20ddd0171 2026-11-25)\"\n[[pkg.rust.target.x.components]]\n\
                    version = \"other\"\n[pkg.rustc.target.x]\navailable = true\nxz_url = \
                    \"https://r/x.tar.xz\"\nquoted = \"a\\\"b\"\nnumber = 2\nbare\n";
        assert_eq!(field(text, "", "date"), Some("2026-11-27"));
        assert_eq!(
            field(text, "pkg.rust", "version"),
            Some("1.100.1 (20ddd0171 2026-11-25)")
        );
        assert_eq!(field(text, "pkg.rustc.target.x", "available"), Some("true"));
        assert_eq!(
            field(text, "pkg.rustc.target.x", "xz_url"),
            Some("https://r/x.tar.xz")
        );
        for (section, key) in [
            ("pkg.rustc.target.x", "quoted"),
            ("pkg.rustc.target.x", "number"),
            ("pkg.rustc.target.x", "bare"),
            ("pkg.rustc.target.x", "date"),
            ("pkg.rust.target.x.components", "version"),
            ("absent", "version"),
        ] {
            assert_eq!(field(text, section, key), None, "{section} {key}");
        }
    }

    /// A manifest's text: `rust`'s version, and for each component whether it
    /// is available and its address and hash.
    fn text_of(version: &str, components: &[(&str, &str, &str, &str)]) -> String {
        let head = format!("manifest-version = \"2\"\n[pkg.rust]\nversion = \"{version}\"\n");
        components
            .iter()
            .map(|(component, available, url, hash)| {
                format!(
                    "[pkg.{component}.target.x86_64-unknown-linux-gnu]\navailable = {available}\n\
                     xz_url = \"{url}\"\nxz_hash = \"{hash}\"\n"
                )
            })
            .fold(head, |text, table| text + &table)
    }

    #[test]
    fn a_manifest_says_its_release_and_the_components_there_for_the_target() {
        let hash = "a".repeat(64);
        let text = text_of(
            "1.100.1 (20ddd0171 2026-11-25)",
            &[
                ("cargo", "true", "https://r/cargo.tar.xz", &hash),
                ("rustc", "true", "https://r/rustc.tar.xz", &hash),
                ("rust-std", "false", "https://r/std.tar.xz", &hash),
                ("clippy", "true", "https://r/clippy.tar.xz", &hash),
            ],
        );
        let read = read(text.as_bytes()).expect("it reads");
        assert_eq!(read.version, "1.100.1");
        assert_eq!(
            read.components
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["cargo", "rustc"],
            "what is not available, and what is no component of a toolchain, is not there"
        );
        assert_eq!(read.components["rustc"].url, "https://r/rustc.tar.xz");
        assert_eq!(read.components["rustc"].sha256, hash);
    }

    #[test]
    fn a_manifest_without_a_release_or_with_a_broken_component_is_refused() {
        assert_eq!(
            read(text_of("nightly (abc 2026-11-25)", &[]).as_bytes()),
            Err(Malformed::Unversioned(
                "nightly (abc 2026-11-25)".to_owned()
            ))
        );
        assert_eq!(
            read(b"[pkg.cargo]\nversion = \"0.101.0\"\n"),
            Err(Malformed::Unversioned(String::new()))
        );
        let broken = |url: &str, hash: &str| {
            read(text_of("1.100.1", &[("cargo", "true", url, hash)]).as_bytes())
        };
        let refused = Err(Malformed::Component {
            component: "cargo".to_owned(),
        });
        assert_eq!(broken("https://r/c.tar.xz", "abc"), refused);
        assert_eq!(broken("https://r/a b.tar.xz", &"a".repeat(64)), refused);
        assert_eq!(
            read(
                b"[pkg.rust]\nversion = \"1.100.1\"\n[pkg.cargo.target.x86_64-unknown-linux-gnu]\n\
                  available = true\n"
            ),
            refused,
            "available, and nowhere"
        );
        assert_eq!(read(b"\xff"), Err(Malformed::NotText));
    }

    /// Verifies: REQ-SIGN-34. Technique: partition. Oracle: specification.
    #[test]
    fn the_rust_key_is_the_one_its_pin_names_and_signs_nothing_else() {
        let mut keyring = crate::openpgp::Keyring::default();
        keyring.read(RUST.key).expect("the Rust project's key");
        assert_eq!(keyring.pins(), [RUST.pin]);
        assert_eq!(
            keyring.fingerprints(),
            ["108F66205EAEB0AAA8DD5E1C85AB96E6FA1BE5FE"],
            "the key the Rust project publishes under that name"
        );
        let refused = signed(
            &RUST,
            b"manifest",
            b"not a signature",
            std::time::SystemTime::now(),
        )
        .expect_err("no signature");
        assert!(
            matches!(refused, Refused::Unsigned(_)),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(
            refused.to_string().starts_with("its manifest: "),
            "{}",
            atomos_error::said(&refused)
        );
        let other = super::Project {
            pin: "0000000000000000000000000000000000000000000000000000000000000000",
            ..RUST
        };
        let unpinned =
            signed(&other, b"", b"", std::time::SystemTime::now()).expect_err("another key");
        assert_eq!(
            unpinned.to_string(),
            format!(
                "the release key atomos carries: the key file is to hold the pin \
                 0000000000000000000000000000000000000000000000000000000000000000 alone, and \
                 holds the pin {}",
                RUST.pin
            )
        );
        let unread = super::Project {
            key: b"not a key",
            ..RUST
        };
        let said = signed(&unread, b"", b"", std::time::SystemTime::now()).expect_err("no key");
        assert!(
            matches!(said, Refused::Key(_)),
            "{}",
            atomos_error::said(&said)
        );
        assert!(
            said.to_string()
                .starts_with("the release key atomos carries: "),
            "{}",
            atomos_error::said(&said)
        );
    }
}
