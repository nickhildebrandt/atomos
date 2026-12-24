// SPDX-License-Identifier: Apache-2.0

//! Rust's toolchain, as the Rust project releases it (decision 0045, Q-283):
//! the release the workspace's `rust-toolchain.toml` names, believed only
//! through the detached signature the project's release key makes over the
//! release's manifest, and every component held to the SHA-256 that manifest
//! names.
//!
//! - **The key** is carried in the source, `data/rust/release-key.asc`, as
//!   `static.rust-lang.org/rust-key.gpg.ascii` serves it, and its pin beside
//!   it here -- the SHA-256 of its key packet, as a version-4 fingerprint
//!   frames it ([`Keyring::anchor`]): a signature counts only where that key
//!   made it. Its own signatures are SHA-1, which count for nothing, so it
//!   is **anchored by its pin** (Q-283) -- its primary signs on that alone.
//!   Its fingerprint, `108F 6620 5EAE B0AA A8DD 5E1C 85AB 96E6 FA1B E5FE`,
//!   names it, as the Rust project publishes it, and pins nothing.
//! - **The manifest**, `channel-rust-<version>.toml`, is fetched with its
//!   `.asc`, verified by atomos's own OpenPGP reader, and only then read: the
//!   version it is of, and for `x86_64-unknown-linux-gnu` the address and the
//!   SHA-256 of `rustc`, `cargo` and `rust-std`, each as `.tar.xz`. A
//!   manifest of another release than the one asked for is refused.
//! - **The components** are fetched from where the Rust project releases
//!   and nowhere else, held to their hashes, and kept in the blob store by
//!   them -- the downloads every build shares. Their `bin/` and `lib/` are
//!   one tree, which the environment holds where rustup lays a toolchain,
//!   `/rustup/toolchains/<version>-x86_64-unknown-linux-gnu`.
//!
//! What a toolchain is for an environment is the version and the digest of
//! its manifest, which names every byte of it: that is what a build of the
//! image programs records.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::time::SystemTime;

use atomos_modulekit::rootfs::{Content, Entry};

use super::Error;
use crate::openpgp::{Keyring, verify_detached};
use crate::run::Download;
use crate::store::Cache;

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
    /// key packet ([`Keyring::anchor`]), what atomos trusts, rather than
    /// whatever key the file holds.
    pub pin: &'a str,
}

/// The Rust project's own: its release key, "Rust Language (Tag and Release
/// Signing Key)", RSA 4096.
pub const RUST: Project<'static> = Project {
    releases: "https://static.rust-lang.org/dist",
    key: include_bytes!("../../data/rust/release-key.asc"),
    pin: "53708a784e2f189c735ebaad3b86c082d564855a59f90318d905dcd52b79b7be",
};

/// The target every program is built for (§3: the GNU target).
pub const TARGET: &str = "x86_64-unknown-linux-gnu";

/// The components of a toolchain atomos takes, and the folder each keeps its
/// files under in its tarball.
const COMPONENTS: [(&str, &str); 3] = [
    ("cargo", "cargo"),
    ("rust-std", "rust-std-x86_64-unknown-linux-gnu"),
    ("rustc", "rustc"),
];

/// The largest manifest read: one is under a mebibyte.
const LARGEST_MANIFEST: u64 = 8 << 20;

/// The largest signature read.
const LARGEST_SIGNATURE: u64 = 64 << 10;

/// The largest component fetched: `rustc`'s is under a hundred mebibytes.
const LARGEST_COMPONENT: u64 = 512 << 20;

/// The most a toolchain may hold unpacked: one is under a gibibyte.
const LARGEST_UNPACKED: u64 = 4 << 30;

/// A component, as a release's manifest names it for [`TARGET`].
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
    /// Each of `cargo`, `rust-std` and `rustc` that is there for [`TARGET`], by
    /// its name.
    pub components: BTreeMap<String, Component>,
}

/// Why a manifest or a toolchain file does not read.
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

/// Why a release's toolchain was not taken.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// Its manifest, or the signature over it, could not be fetched.
    #[error(transparent)]
    Unfetched(crate::upstream::Unfetched),
    /// The release key atomos carries does not read.
    #[error("the release key atomos carries: {0}")]
    Key(crate::openpgp::Error),
    /// The release key atomos carries is another than the one it pins.
    #[error("the release key atomos carries is not the key of {0}, which it pins")]
    Unanchored(String),
    /// The signature over its manifest does not hold.
    #[error("its manifest: {0}")]
    Unsigned(crate::openpgp::Error),
    /// Its manifest, signed, does not read.
    #[error("its manifest: {0}")]
    Manifest(Malformed),
    /// The manifest fetched is of another release.
    #[error("{url} is the manifest of {release}")]
    Other {
        /// Where it was fetched from.
        url: String,
        /// The release it is of.
        release: String,
    },
    /// Its manifest has no component atomos takes.
    #[error("its manifest has no {0} for {TARGET}")]
    Absent(&'static str),
    /// Its manifest has a component somewhere else than where the project
    /// releases.
    #[error("its manifest has {component} at {url}, which is not where the project releases")]
    Elsewhere {
        /// The component.
        component: &'static str,
        /// Where the manifest has it.
        url: String,
    },
    /// A component could not be had as its manifest names it.
    #[error("{component}: {why}")]
    Unheld {
        /// The component.
        component: &'static str,
        /// Why.
        why: super::Unheld,
    },
    /// A component did not unpack.
    #[error("{component}: {why}")]
    Unpacked {
        /// The component.
        component: &'static str,
        /// Why.
        why: super::Unpacked,
    },
    /// A file is in two of its components.
    #[error("{0} is in two of its components")]
    Twice(String),
    /// Its components hold no program a build needs.
    #[error("it holds no {0}")]
    Incomplete(&'static str),
}

/// The release of Rust's toolchain `text`, a `rust-toolchain.toml`, names:
/// its `[toolchain]`'s `channel`, which must be a whole stable version,
/// `1.100.1` -- §2's toolchain, never a channel that moves.
///
/// # Errors
///
/// [`Malformed::Unversioned`] for a file that names none, or names a channel
/// rather than a release.
pub fn named(text: &str) -> Result<String, Malformed> {
    let channel = field(text, "toolchain", "channel").unwrap_or_default();
    if released(channel) {
        Ok(channel.to_owned())
    } else {
        Err(Malformed::Unversioned(channel.to_owned()))
    }
}

/// What a release's manifest, `bytes`, says: the version it is of, and the
/// components of a toolchain for [`TARGET`]. Read only once its signature
/// held; a component the manifest does not have for the target is not in
/// the answer, which the caller refuses.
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
    if !released(version) {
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
        if !super::sha256_like(sha256) || url.contains(char::is_whitespace) {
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

/// A toolchain, fetched and verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toolchain {
    /// The release it is.
    pub version: String,
    /// The SHA-256 of its signed manifest, which names every byte of it.
    pub manifest: String,
    /// Its files, by path below its own root: `bin/rustc`, `bin/cargo`,
    /// `lib/...`.
    pub files: BTreeMap<String, Entry>,
}

/// The release `version` of `project`, verified as of `now`: its manifest
/// held to the key `project` carries, and the components of a toolchain for
/// [`TARGET`] -- from the blob store where an earlier build kept them, and
/// else fetched with `download` -- each held to the hash it names.
///
/// # Errors
///
/// [`Error::Toolchain`], saying which part could not be had or did not hold.
pub fn fetched(
    project: &Project<'_>,
    version: &str,
    (cache, download): (&Cache, &Download<'_>),
    now: SystemTime,
) -> Result<Toolchain, Error> {
    let refused = |why: Refused| Error::Toolchain {
        version: version.to_owned(),
        why,
    };
    let (manifest, digest) = manifest(project, version, download, now).map_err(refused)?;
    let files = components(project, &manifest, (cache, download)).map_err(refused)?;
    Ok(Toolchain {
        version: manifest.version,
        manifest: digest,
        files,
    })
}

/// The manifest of `project`'s release `version`, fetched with `download`
/// and held as of `now` to the key `project` carries: what it says, and its
/// SHA-256.
fn manifest(
    project: &Project<'_>,
    version: &str,
    download: &Download<'_>,
    now: SystemTime,
) -> Result<(Manifest, String), Refused> {
    let at = format!("{}/channel-rust-{version}.toml", project.releases);
    let fetch = |url: &str, most: u64| download(url, most).map_err(Refused::Unfetched);
    let manifest = fetch(&at, LARGEST_MANIFEST)?;
    let signature = fetch(&format!("{at}.asc"), LARGEST_SIGNATURE)?;
    signed(project, &manifest, &signature, now)?;
    let read = read(&manifest).map_err(Refused::Manifest)?;
    if read.version != version {
        return Err(Refused::Other {
            url: at,
            release: read.version,
        });
    }
    Ok((
        read,
        atomos_hexadecimal::encode(atomos_cryptography::digest::sha256(&manifest)),
    ))
}

/// The components of a toolchain `manifest` names, each from the blob store
/// or fetched with `download` from below `project`'s releases and held to
/// its hash: their `bin/` and `lib/` one tree, holding `rustc` and `cargo`.
fn components(
    project: &Project<'_>,
    manifest: &Manifest,
    (cache, download): (&Cache, &Download<'_>),
) -> Result<BTreeMap<String, Entry>, Refused> {
    let mut files = BTreeMap::new();
    let mut left = LARGEST_UNPACKED;
    for (component, folder) in COMPONENTS {
        let Some(named) = manifest.components.get(component) else {
            return Err(Refused::Absent(component));
        };
        let below = named
            .url
            .strip_prefix(project.releases)
            .is_some_and(|path| path.starts_with('/') && !path.contains(".."));
        if !below {
            return Err(Refused::Elsewhere {
                component,
                url: named.url.clone(),
            });
        }
        let bytes = super::held(
            cache,
            download,
            &named.url,
            &named.sha256,
            LARGEST_COMPONENT,
        )
        .map_err(|why| Refused::Unheld { component, why })?;
        let outer = format!("{component}-{}-{TARGET}", manifest.version);
        let unpacked = unpacked(&bytes, (&outer, folder), &mut left)
            .map_err(|why| Refused::Unpacked { component, why })?;
        merged(&mut files, unpacked)?;
    }
    match ["bin/rustc", "bin/cargo"]
        .into_iter()
        .find(|program| !files.contains_key(*program))
    {
        Some(program) => Err(Refused::Incomplete(program)),
        None => Ok(files),
    }
}

/// That `signature` is a signature over `manifest` by the key `project`
/// carries -- the one key in the keyring it is checked against -- as of
/// `now`.
fn signed(
    project: &Project<'_>,
    manifest: &[u8],
    signature: &[u8],
    now: SystemTime,
) -> Result<(), Refused> {
    let mut keyring = Keyring::default();
    keyring.read(project.key).map_err(Refused::Key)?;
    if !keyring.anchor(project.pin) {
        return Err(Refused::Unanchored(project.pin.to_owned()));
    }
    verify_detached(&keyring, manifest, signature, now)
        .map(|_| ())
        .map_err(Refused::Unsigned)
}

/// Each file of `into` and of `more` once: a directory both hold is one, a
/// file both hold is refused.
fn merged(into: &mut BTreeMap<String, Entry>, more: Vec<(String, Entry)>) -> Result<(), Refused> {
    for (path, entry) in more {
        match into.get(&path) {
            Some(held)
                if matches!(held.content, Content::Directory)
                    && matches!(entry.content, Content::Directory) => {}
            Some(_) => return Err(Refused::Twice(path)),
            None => {
                into.insert(path, entry);
            }
        }
    }
    Ok(())
}

/// The `bin/` and `lib/` of a component's `.tar.xz`, `archive`, whose every
/// member is under `outer` -- by path below `outer/folder` -- each at most
/// what `left` leaves, which it takes from.
fn unpacked(
    archive: &[u8],
    (outer, folder): (&str, &str),
    left: &mut u64,
) -> Result<Vec<(String, Entry)>, super::Unpacked> {
    let xz = liblzma::read::XzDecoder::new(archive).take(left.saturating_add(1 << 20));
    let members = super::tarball(xz, outer, left)?;
    let below = format!("{folder}/");
    Ok(members
        .into_iter()
        .filter_map(|(path, entry)| {
            let path = path.strip_prefix(&below)?;
            let kept = ["bin", "lib"]
                .iter()
                .any(|top| path == *top || path.starts_with(&format!("{top}/")));
            kept.then(|| (path.to_owned(), entry))
        })
        .collect())
}

/// The string or the boolean `text`, read as TOML, says for `key` in its
/// table `[section]` -- the top of the file where `section` is empty -- and
/// nothing else of TOML: what a release's manifest and a toolchain file write
/// there are `key = "value"` lines, and a value with a quote or a backslash
/// in it is none of the ones asked for.
pub(crate) fn field<'a>(text: &'a str, section: &str, key: &str) -> Option<&'a str> {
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
        let value = value.trim();
        return super::basic_string(value)
            .or_else(|| ["true", "false"].contains(&value).then_some(value));
    }
    None
}

/// Whether `version` is one of Rust's stable releases by its whole number:
/// three numbers apart by dots, `1.100.1`.
fn released(version: &str) -> bool {
    version.len() <= 32
        && version.split('.').count() == 3
        && version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_modulekit::rootfs::Entry;

    use super::{
        Component, Malformed, Manifest, Project, RUST, Refused, components, fetched, field,
        manifest, merged, named, read, released, signed,
    };
    use crate::programs::tests::{fixture, serving, tar, xz};
    use crate::store::Cache;

    /// The test toolchain's project: its key, made by `make-fixtures.sh`.
    fn project(key: &[u8], pin: &str) -> Project<'static> {
        Project {
            releases: "https://rust.test/dist",
            key: Vec::leak(key.to_vec()),
            pin: String::leak(pin.to_owned()),
        }
    }

    /// The test toolchain's project, as the fixtures sign for it.
    fn signing() -> Project<'static> {
        let pin = String::from_utf8(fixture("release-key.pin")).expect("text");
        project(&fixture("release-key.asc"), pin.trim())
    }

    /// Every file of the test toolchain's releases, by its address.
    fn releases() -> BTreeMap<String, Vec<u8>> {
        let mut files = BTreeMap::new();
        for name in [
            "channel-rust-1.100.1.toml",
            "channel-rust-1.100.1.toml.asc",
            "channel-rust-1.100.2.toml",
            "channel-rust-1.100.2.toml.asc",
            "channel-rust-0.0.0.toml",
            "channel-rust-0.0.0.toml.asc",
            "2026-11-27/cargo-1.100.1-x86_64-unknown-linux-gnu.tar.xz",
            "2026-11-27/rustc-1.100.1-x86_64-unknown-linux-gnu.tar.xz",
            "2026-11-27/rust-std-1.100.1-x86_64-unknown-linux-gnu.tar.xz",
        ] {
            files.insert(
                format!("https://rust.test/dist/{name}"),
                fixture(&format!("dist/{name}")),
            );
        }
        files
    }

    #[test]
    fn a_release_is_its_signed_manifest_and_the_components_it_names() {
        let download = serving(releases());
        let now = std::time::SystemTime::now();
        let toolchain =
            fetched(&signing(), "1.100.1", (&Cache::none(), &download), now).expect("the release");
        assert_eq!(toolchain.version, "1.100.1");
        assert_eq!(
            toolchain.manifest,
            atomos_hexadecimal::encode(atomos_cryptography::digest::sha256(&fixture(
                "dist/channel-rust-1.100.1.toml"
            )))
        );
        let files: Vec<&str> = toolchain.files.keys().map(String::as_str).collect();
        for held in [
            "bin/cargo",
            "bin/rustc",
            "lib/librustc_driver.so",
            "lib/rustlib/x86_64-unknown-linux-gnu/lib/libstd.rlib",
        ] {
            assert!(files.contains(&held), "{held} in {files:?}");
        }
        assert!(
            files
                .iter()
                .all(|path| path.starts_with("bin") || path.starts_with("lib")),
            "nothing but bin/ and lib/: {files:?}"
        );
    }

    #[test]
    fn a_manifest_of_another_release_or_key_or_none_is_refused() {
        let download = serving(releases());
        let now = std::time::SystemTime::now();
        let refused = |project: &Project<'_>, version: &str| {
            manifest(project, version, &download, now).expect_err("refused")
        };
        let other = refused(&signing(), "1.100.2");
        assert_eq!(
            other.to_string(),
            "https://rust.test/dist/channel-rust-1.100.2.toml is the manifest of 1.100.1"
        );
        assert!(
            matches!(other, Refused::Other { .. }),
            "{}",
            atomos_error::said(&other)
        );
        let unversioned = refused(&signing(), "0.0.0");
        assert!(
            matches!(
                &unversioned,
                Refused::Manifest(Malformed::Unversioned(said)) if said.is_empty()
            ),
            "{unversioned}"
        );
        let absent = refused(&signing(), "9.9.9");
        assert!(matches!(absent, Refused::Unfetched(_)), "{absent}");
        assert!(
            absent.to_string().contains("channel-rust-9.9.9.toml"),
            "{absent}"
        );
        let rust_s = Project {
            releases: "https://rust.test/dist",
            ..RUST
        };
        let forged = refused(&rust_s, "1.100.1");
        assert!(matches!(forged, Refused::Unsigned(_)), "{forged}");
        let mut unsigned = releases();
        unsigned.remove("https://rust.test/dist/channel-rust-1.100.1.toml.asc");
        let download = serving(unsigned);
        let refused = manifest(&signing(), "1.100.1", &download, now).expect_err("no signature");
        assert!(
            matches!(refused, Refused::Unfetched(_))
                && refused
                    .to_string()
                    .contains("channel-rust-1.100.1.toml.asc"),
            "{}",
            atomos_error::said(&refused)
        );
        let Err(crate::programs::Error::Toolchain { version, why }) =
            fetched(&signing(), "1.100.1", (&Cache::none(), &download), now)
        else {
            panic!("a toolchain without its signature is refused");
        };
        assert_eq!(version, "1.100.1");
        assert!(
            why.to_string().contains(".asc"),
            "{}",
            atomos_error::said(&why)
        );
    }

    /// A component's tarball of `files`, below its folders as the Rust
    /// project's are.
    fn component(name: &str, folder: &str, files: &[&str]) -> Vec<u8> {
        let outer = format!("{name}-1.100.1-x86_64-unknown-linux-gnu");
        let names: Vec<String> = files
            .iter()
            .map(|file| format!("{outer}/{folder}/{file}"))
            .collect();
        let members: Vec<(&str, u8, &[u8], &str)> = names
            .iter()
            .map(|name| (name.as_str(), b'0', &b"x"[..], ""))
            .collect();
        xz(&tar(&members))
    }

    /// A manifest naming `tarballs`, each of a component, at its address
    /// below the test releases, with its hash.
    fn naming(tarballs: &[(&str, &[u8])]) -> (Manifest, BTreeMap<String, Vec<u8>>) {
        let mut served = BTreeMap::new();
        let mut components = BTreeMap::new();
        for (name, bytes) in tarballs {
            let url = format!("https://rust.test/dist/{name}.tar.xz");
            served.insert(url.clone(), bytes.to_vec());
            components.insert(
                (*name).to_owned(),
                Component {
                    url,
                    sha256: atomos_hexadecimal::encode(atomos_cryptography::digest::sha256(bytes)),
                },
            );
        }
        let manifest = Manifest {
            version: "1.100.1".to_owned(),
            components,
        };
        (manifest, served)
    }

    #[test]
    fn components_missing_elsewhere_broken_clashing_or_without_a_program_are_refused() {
        let cargo = component("cargo", "cargo", &["bin/cargo"]);
        let rustc = component("rustc", "rustc", &["bin/rustc"]);
        let std = component(
            "rust-std",
            "rust-std-x86_64-unknown-linux-gnu",
            &["lib/rustlib/libstd.rlib"],
        );
        let refused = |tarballs: &[(&str, &[u8])]| {
            let (manifest, served) = naming(tarballs);
            components(&signing(), &manifest, (&Cache::none(), &serving(served)))
                .expect_err("refused")
        };
        let absent = refused(&[("rustc", &rustc), ("rust-std", &std)]);
        assert_eq!(
            absent.to_string(),
            "its manifest has no cargo for x86_64-unknown-linux-gnu"
        );
        assert!(matches!(absent, Refused::Absent("cargo")), "{absent}");
        let clashing = component("rustc", "rustc", &["bin/rustc", "bin/cargo"]);
        let twice = refused(&[("cargo", &cargo), ("rustc", &clashing), ("rust-std", &std)]);
        assert_eq!(twice.to_string(), "bin/cargo is in two of its components");
        assert!(
            matches!(&twice, Refused::Twice(path) if path == "bin/cargo"),
            "{}",
            atomos_error::said(&twice)
        );
        let without = component("rustc", "rustc", &["lib/librustc_driver.so"]);
        let incomplete = refused(&[("cargo", &cargo), ("rustc", &without), ("rust-std", &std)]);
        assert_eq!(incomplete.to_string(), "it holds no bin/rustc");
        assert!(
            matches!(incomplete, Refused::Incomplete("bin/rustc")),
            "{incomplete}"
        );
        let broken = refused(&[("cargo", b"not xz"), ("rustc", &rustc), ("rust-std", &std)]);
        assert!(
            broken.to_string().starts_with("cargo: it does not read"),
            "{broken}"
        );
        assert!(
            matches!(
                broken,
                Refused::Unpacked {
                    component: "cargo",
                    why: crate::programs::Unpacked::Unreadable(_),
                }
            ),
            "{broken}"
        );
        let (mut manifest, served) =
            naming(&[("cargo", &cargo), ("rustc", &rustc), ("rust-std", &std)]);
        let download = serving(served);
        for elsewhere in [
            "https://example.org/cargo.tar.xz",
            "https://rust.test/dist/../cargo.tar.xz",
            "https://rust.test/distant/cargo.tar.xz",
        ] {
            manifest.components.get_mut("cargo").expect("named").url = elsewhere.to_owned();
            let refused = components(&signing(), &manifest, (&Cache::none(), &download))
                .expect_err("not where the project releases");
            assert_eq!(
                refused.to_string(),
                format!(
                    "its manifest has cargo at {elsewhere}, which is not where the project releases"
                )
            );
            assert!(
                matches!(&refused, Refused::Elsewhere { component: "cargo", url } if url == elsewhere),
                "{}",
                atomos_error::said(&refused)
            );
        }
        manifest.components.get_mut("cargo").expect("named").url =
            "https://rust.test/dist/rustc.tar.xz".to_owned();
        let other = components(&signing(), &manifest, (&Cache::none(), &download))
            .expect_err("another file than its hash names");
        assert!(
            other.to_string().contains("has the SHA-256"),
            "{}",
            atomos_error::said(&other)
        );
        assert!(
            matches!(
                other,
                Refused::Unheld {
                    component: "cargo",
                    why: crate::programs::Unheld::Mismatched { .. },
                }
            ),
            "{}",
            atomos_error::said(&other)
        );
    }

    #[test]
    fn a_toolchain_file_names_a_whole_stable_release_or_is_refused() {
        let file = |channel: &str| {
            format!("# Pinned.\n[toolchain]\nchannel = \"{channel}\"\ncomponents = [\"rustfmt\"]\n")
        };
        assert_eq!(named(&file("1.100.1")).as_deref(), Ok("1.100.1"));
        for refused in ["stable", "nightly", "1.100", "1.100.1-beta.1", "1..1", ""] {
            assert_eq!(
                named(&file(refused)),
                Err(Malformed::Unversioned(refused.to_owned())),
                "{refused}"
            );
        }
        assert_eq!(
            named("[package]\nchannel = \"1.100.1\"\n"),
            Err(Malformed::Unversioned(String::new())),
            "a channel outside [toolchain] is none"
        );
        let workspace = include_str!("../../../../rust-toolchain.toml");
        assert!(named(workspace).is_ok(), "the workspace's own reads");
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

    #[test]
    fn a_release_is_three_numbers_apart_by_dots() {
        assert!(released("1.100.1"));
        for not in ["1.100", "1.100.1.0", "1.a.1", "", "1..1", &"1.".repeat(20)] {
            assert!(!released(not), "{not}");
        }
    }

    #[test]
    fn components_share_their_directories_and_never_a_file() {
        let mut tree = BTreeMap::new();
        merged(
            &mut tree,
            vec![
                ("lib".to_owned(), Entry::directory(0o755)),
                ("lib/a".to_owned(), Entry::file("a", 0o644)),
            ],
        )
        .expect("the first");
        merged(
            &mut tree,
            vec![
                ("lib".to_owned(), Entry::directory(0o755)),
                ("lib/b".to_owned(), Entry::file("b", 0o644)),
            ],
        )
        .expect("a directory both hold is one");
        assert_eq!(tree.len(), 3);
        let twice = merged(
            &mut tree,
            vec![("lib/a".to_owned(), Entry::file("c", 0o644))],
        )
        .expect_err("a file both hold is refused");
        assert!(
            matches!(&twice, Refused::Twice(path) if path == "lib/a"),
            "{}",
            atomos_error::said(&twice)
        );
    }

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
        let unanchored =
            signed(&other, b"", b"", std::time::SystemTime::now()).expect_err("another key");
        assert_eq!(
            unanchored.to_string(),
            "the release key atomos carries is not the key of \
             0000000000000000000000000000000000000000000000000000000000000000, which it pins"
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
