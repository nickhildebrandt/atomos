// SPDX-License-Identifier: Apache-2.0

//! npm's lock, `package-lock.json`, as npm 7 and later write it -- version
//! 2 or 3 of its format, whose `packages` name every package by the place
//! it is installed at ([npm's documentation of the file]) -- read within
//! its bounds and pinned ([`Lock::pins`]).
//!
//! - **An entry pinned** is a package from the registry,
//!   `registry.npmjs.org`, or a host the project declares, over HTTPS, held
//!   to its `integrity`: Subresource Integrity's hashes, of which npm looks
//!   a package up by the strongest ([W3C Subresource Integrity] section
//!   3.3; ssri's order of algorithms), and which atomos pins by where it is
//!   a SHA-512 or a SHA-256.
//! - **Nothing to fetch**: the project itself (the entry `""`); the
//!   project's own files -- a workspace's member, and a link or a `file:`
//!   to a directory or an archive inside the project's tree --; a package
//!   bundled inside another's file (`inBundle`); and an optional package
//!   for another platform than the build's, which npm skips there.
//! - **Refused**: everything else, by [`crate::Refusal`]; a lock of version
//!   1, which holds no `packages`.
//!
//! [npm's documentation of the file]: https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json
//! [W3C Subresource Integrity]: https://www.w3.org/TR/SRI/

use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;
use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, Visitor};

use crate::address;
use crate::{Admitted, Integrity, Pinned, Pins, Platform, Refusal, Refusals, Refused};

/// npm's registry, which every entry of a lock may be fetched from.
pub const REGISTRY: &str = "registry.npmjs.org";

/// The largest lock read: a monorepo's of tens of thousands of packages is
/// a few tens of megabytes.
pub const LARGEST: usize = 64 << 20;

/// The most entries a lock holds and is read: no more are kept in memory
/// while it is read.
pub const MOST: usize = 250_000;

/// Subresource Integrity's algorithms in the order npm's reader of hashes,
/// ssri, ranks them, the strongest last (its `DEFAULT_PRIORITY`), as far as
/// Node.js offers them and ssri reads their names: npm's cache looks a
/// package up by the strongest its lock names, and below every one of these
/// ranks a name ssri knows no hash of -- `sha3`, whose names with a length
/// its pattern of a name, `[a-z0-9]+`, cuts short.
const PRIORITY: [&str; 7] = [
    "md5",
    "whirlpool",
    "sha1",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
];

/// Why a lock could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Larger than [`LARGEST`].
    #[error("package-lock.json is {length} bytes, more than the {LARGEST} atomos reads")]
    TooLarge {
        /// Its length, in bytes.
        length: usize,
    },
    /// Not JSON, or not shaped as npm writes its lock.
    #[error("package-lock.json is not npm's lock as npm 7 and later write it")]
    Unreadable(#[source] atomos_json::Error),
    /// A version of the format atomos does not read.
    #[error(
        "package-lock.json is of lockfileVersion {0}, and atomos reads versions 2 and 3, whose \
         `packages` name every package: `npm install --package-lock-only` writes it anew"
    )]
    Version(u64),
    /// A lock of version 2 or 3 without its `packages`.
    #[error("package-lock.json names no `packages`, which its lockfileVersion {0} always has")]
    Unpackaged(u64),
    /// More entries than [`MOST`].
    #[error("package-lock.json holds {count} packages, more than the {MOST} atomos reads")]
    TooMany {
        /// How many it holds.
        count: usize,
    },
}

/// A lock, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lock {
    entries: Vec<(String, Entry)>,
}

/// The file as npm writes it, of which atomos reads the format's version
/// and the packages.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct File {
    lockfile_version: u64,
    packages: Option<Packages>,
}

/// The lock's `packages`, by their places, read until [`MOST`]; past it,
/// only counted.
enum Packages {
    /// Every entry, in the order of their places; a place written twice is
    /// the last, as JavaScript's `JSON.parse` reads it.
    Read(BTreeMap<String, Entry>),
    /// More than [`MOST`]: how many.
    TooMany(usize),
}

impl<'de> Deserialize<'de> for Packages {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(Counted)
    }
}

/// What reads [`Packages`]: each entry kept until [`MOST`], every one after
/// read and let go.
struct Counted;

impl<'de> Visitor<'de> for Counted {
    type Value = Packages;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the packages, by the places they are installed at")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Packages, A::Error> {
        let mut read = BTreeMap::new();
        let mut beyond = 0;
        while let Some(place) = map.next_key::<String>()? {
            match map.next_value_seed(Kept(read.len() < MOST))? {
                Some(entry) => {
                    read.insert(place, entry);
                }
                None => beyond += 1,
            }
        }
        Ok(if beyond == 0 {
            Packages::Read(read)
        } else {
            Packages::TooMany(MOST + beyond)
        })
    }
}

/// One entry's fields, read into an [`Entry`] where it is kept and read
/// and let go where it is not: one reading of a value either way.
struct Kept(bool);

impl<'de> DeserializeSeed<'de> for Kept {
    type Value = Option<Entry>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        if self.0 {
            Entry::deserialize(deserializer).map(Some)
        } else {
            IgnoredAny::deserialize(deserializer).map(|_| None)
        }
    }
}

/// One package of the lock, by the place it is installed at.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the lock's own fields, each true or false apart from the others: a record of them"
)]
#[serde(rename_all = "camelCase")]
struct Entry {
    /// The package's own name where it differs from its place's -- an
    /// alias, or a workspace's member.
    name: Option<String>,
    version: Option<String>,
    resolved: Option<String>,
    integrity: Option<String>,
    #[serde(default)]
    link: bool,
    #[serde(default)]
    in_bundle: bool,
    #[serde(default)]
    optional: bool,
    #[serde(default)]
    has_install_script: bool,
    os: Option<Names>,
    cpu: Option<Names>,
    libc: Option<Names>,
}

/// A list of platforms' names, as npm writes it from a package's manifest:
/// a list, or one name alone.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(from = "Written")]
struct Names(Vec<String>);

/// [`Names`] as written.
#[derive(Deserialize)]
#[serde(untagged)]
enum Written {
    One(String),
    Many(Vec<String>),
}

impl From<Written> for Names {
    fn from(written: Written) -> Self {
        match written {
            Written::One(name) => Self(vec![name]),
            Written::Many(names) => Self(names),
        }
    }
}

impl Lock {
    /// `bytes`, the project's `package-lock.json`, read.
    ///
    /// # Errors
    ///
    /// [`Error`]: a file larger than [`LARGEST`] or with more than [`MOST`]
    /// packages, one that is not npm's lock, or of a version other than 2
    /// or 3, or one without its packages.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > LARGEST {
            return Err(Error::TooLarge {
                length: bytes.len(),
            });
        }
        let file: File = atomos_json::from_slice(bytes).map_err(Error::Unreadable)?;
        if !matches!(file.lockfile_version, 2 | 3) {
            return Err(Error::Version(file.lockfile_version));
        }
        match file.packages {
            None => Err(Error::Unpackaged(file.lockfile_version)),
            Some(Packages::TooMany(count)) => Err(Error::TooMany { count }),
            Some(Packages::Read(read)) => Ok(Self {
                entries: read.into_iter().collect(),
            }),
        }
    }

    /// What the lock pins, every entry admitted by `admitted`.
    ///
    /// # Errors
    ///
    /// [`Refusals`]: every entry refused, each with its reason.
    pub fn pins(&self, admitted: &Admitted) -> Result<Pins, Refusals> {
        let mut pins = Pins::default();
        let mut refused = Vec::new();
        for (place, entry) in &self.entries {
            match judged(place, entry, admitted) {
                Ok(Judged::Download(pinned)) => pins.downloads.push(pinned),
                Ok(Judged::Own) => pins.own.push(place.clone()),
                Ok(Judged::Elsewhere) => pins.elsewhere.push(place.clone()),
                Ok(Judged::Nothing) => {}
                Err(refusal) => refused.push(Refused {
                    entry: place.clone(),
                    refusal,
                }),
            }
        }
        Refusals::of(refused).map_or(Ok(pins), Err)
    }
}

/// What one entry is to the build.
enum Judged {
    /// A download, pinned.
    Download(Pinned),
    /// The project's own files, in its tree.
    Own,
    /// An optional package for another platform.
    Elsewhere,
    /// The project itself, or a package inside another's file.
    Nothing,
}

/// The entry installed at `place`, judged.
fn judged(place: &str, entry: &Entry, admitted: &Admitted) -> Result<Judged, Refusal> {
    if place.is_empty() {
        return Ok(Judged::Nothing);
    }
    if !inside(place) {
        return Err(Refusal::Path(place.to_owned()));
    }
    if entry.in_bundle && entry.resolved.is_none() {
        // Inside another package's file, which brings it: npm writes no
        // address for it. One the project bundles itself has its address,
        // and npm fetches it as any other.
        return Ok(Judged::Nothing);
    }
    if entry.link {
        return match &entry.resolved {
            Some(target) if inside(target) => Ok(Judged::Own),
            Some(target) => Err(Refusal::Path(target.clone())),
            None => Err(Refusal::NoAddress),
        };
    }
    let Some(installed) = installed_name(place) else {
        // A place outside every `node_modules`: a workspace's member,
        // whose files are the project's.
        return Ok(Judged::Own);
    };
    if entry.optional && !for_platform(entry, admitted.platform()) {
        return Ok(Judged::Elsewhere);
    }
    let url = entry.resolved.as_deref().ok_or(Refusal::NoAddress)?;
    if url.strip_prefix("file:").is_some_and(inside) {
        // A directory or an archive inside the project's tree: its own
        // files, which npm reads where they lie.
        return Ok(Judged::Own);
    }
    address::admitted(url, REGISTRY, admitted)?;
    let integrity = strongest(entry.integrity.as_deref().ok_or(Refusal::NoHash)?)?;
    Ok(Judged::Download(Pinned {
        entry: place.to_owned(),
        name: entry.name.clone().unwrap_or_else(|| installed.to_owned()),
        version: entry.version.clone().unwrap_or_default(),
        url: url.to_owned(),
        integrity,
        install_script: entry.has_install_script,
    }))
}

/// Whether `path`, relative to the project's root, stays inside it: no
/// absolute path, no home directory, no step above where it is, and only
/// printable ASCII, as a package's place is written -- no `%`, which npm
/// would read as a character written in hexadecimal, a `/` or a `.` among
/// them.
fn inside(path: &str) -> bool {
    let path = path.trim_start_matches("./");
    path.bytes()
        .all(|byte| byte.is_ascii_graphic() && !b"\\:%".contains(&byte))
        && !address::is_path(path)
        && path.split('/').all(|part| !part.is_empty() && part != "..")
}

/// The name a package installed at `place` has: what follows its last
/// `node_modules/`, a scope's two parts included; none for a place outside
/// every `node_modules`.
fn installed_name(place: &str) -> Option<&str> {
    const MODULES: &str = "node_modules/";
    let start = match place.rfind("/node_modules/") {
        Some(slash) => slash + 1,
        None => place.starts_with(MODULES).then_some(0)?,
    };
    Some(&place[start + MODULES.len()..]).filter(|name| !name.is_empty())
}

/// Whether a package that names platforms is for `platform`, as npm judges
/// it (npm-install-checks' `checkPlatform`): each of `os` and `cpu` it
/// names admits the platform's, and a `libc` it names admits the
/// platform's C library -- which npm knows on Linux alone.
fn for_platform(entry: &Entry, platform: &Platform) -> bool {
    let admitted = |names: &Option<Names>, value: &str| {
        names.as_ref().is_none_or(|names| admits(&names.0, value))
    };
    admitted(&entry.os, platform.os)
        && admitted(&entry.cpu, platform.cpu)
        && entry
            .libc
            .as_ref()
            .is_none_or(|libc| platform.os == "linux" && admits(&libc.0, platform.libc))
}

/// Whether a list of npm's names admits `value`, as npm-install-checks'
/// `checkList` does: `["any"]` admits everything; `!value` in it excludes
/// `value`; and a list naming any without `!` admits only what it names.
fn admits(list: &[String], value: &str) -> bool {
    if list == ["any"] {
        return true;
    }
    let excluded = list
        .iter()
        .any(|named| named.strip_prefix('!') == Some(value));
    let positive: Vec<&String> = list
        .iter()
        .filter(|named| !named.starts_with('!'))
        .collect();
    !excluded && (positive.is_empty() || positive.iter().any(|named| *named == value))
}

/// The hash Subresource Integrity's `written` pins a package by: the first
/// of the strongest algorithm it names, in ssri's order ([`PRIORITY`]) --
/// the one npm's cache looks the package up by -- where that is SHA-512 or
/// SHA-256; each `algorithm-base64`, options after `?` left aside.
fn strongest(written: &str) -> Result<Integrity, Refusal> {
    let mut hashes = Vec::new();
    for token in written.split_ascii_whitespace() {
        let token = token.split_once('?').map_or(token, |(hash, _)| hash);
        let Some((algorithm, encoded)) = token.split_once('-') else {
            return Err(Refusal::MalformedHash(token.to_owned()));
        };
        hashes.push((algorithm, encoded, token));
    }
    let rank = |algorithm: &str| PRIORITY.iter().position(|known| *known == algorithm);
    // Each algorithm's name said with its characters made safe for a
    // terminal, the known ones apart from those neither npm nor atomos
    // knows, which ssri passes over.
    let named = |known: bool| {
        hashes
            .iter()
            .filter(|(algorithm, _, _)| rank(algorithm).is_some() == known)
            .map(|(algorithm, _, _)| algorithm.escape_debug().to_string())
            .collect::<Vec<_>>()
            .join(" and ")
    };
    let Some(&(algorithm, encoded, token)) = hashes
        .iter()
        .rev()
        .max_by_key(|(algorithm, _, _)| rank(algorithm))
    else {
        return Err(Refusal::NoHash);
    };
    match algorithm {
        "sha512" => Ok(Integrity::Sha512(decoded(token, encoded)?)),
        "sha256" => Ok(Integrity::Sha256(decoded(token, encoded)?)),
        _ if rank(algorithm).is_none() => Err(Refusal::UnknownHash(named(false))),
        _ if rank(algorithm) > rank("sha256") => {
            Err(Refusal::UnsupportedHash(algorithm.to_owned()))
        }
        _ => Err(Refusal::WeakHash(named(true))),
    }
}

/// The `N` bytes `encoded`, standard base64 as Subresource Integrity
/// writes a hash, read exactly: padded, and the canonical text alone, which
/// [`atomos_cryptography::base64::decode`] takes and nothing else.
fn decoded<const N: usize>(token: &str, encoded: &str) -> Result<[u8; N], Refusal> {
    let malformed = || Refusal::MalformedHash(token.to_owned());
    let bytes = atomos_cryptography::base64::decode(encoded).map_err(|_| malformed())?;
    if atomos_cryptography::base64::encode(&bytes) != encoded {
        return Err(malformed());
    }
    bytes.try_into().map_err(|_| malformed())
}

#[cfg(test)]
mod tests {
    use super::{Entry, Names, admits, for_platform, inside, installed_name, strongest};
    use crate::{Integrity, Platform, Refusal};

    /// The names `names`, as a list.
    fn list(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// Verifies: REQ-ECOSYSTEM-2. Technique: boundary, partition -- each
    /// kind of list npm-install-checks' `checkList` tells apart: empty,
    /// `any`, named, named among others, excluded, excluded and named.
    /// Oracle: reference -- `checkList` and `checkPlatform` of
    /// npm-install-checks, as npm 7 and later install by them.
    #[test]
    fn a_platform_list_admits_what_it_names_and_nothing_it_excludes() {
        assert!(admits(&list(&[]), "linux"));
        assert!(admits(&list(&["any"]), "linux"));
        assert!(admits(&list(&["linux"]), "linux"));
        assert!(admits(&list(&["darwin", "linux"]), "linux"));
        assert!(!admits(&list(&["darwin"]), "linux"));
        assert!(!admits(&list(&["!linux"]), "linux"));
        assert!(admits(&list(&["!win32"]), "linux"));
        assert!(!admits(&list(&["linux", "!linux"]), "linux"));
    }

    /// Verifies: REQ-ECOSYSTEM-2. Technique: partition -- a package for
    /// another C library, for any operating system, and naming a C library
    /// where the platform knows none. Oracle: reference --
    /// npm-install-checks' `checkPlatform`, whose C library is known on
    /// Linux alone.
    #[test]
    fn a_package_is_for_a_platform_whose_operating_system_processor_and_c_library_it_admits() {
        let musl = Entry {
            os: Some(Names(list(&["linux"]))),
            cpu: Some(Names(list(&["x64"]))),
            libc: Some(Names(list(&["musl"]))),
            ..Entry::default()
        };
        assert!(!for_platform(&musl, &Platform::BUILD));
        let glibc = Entry {
            libc: Some(Names(list(&["glibc"]))),
            ..Entry::default()
        };
        assert!(for_platform(&glibc, &Platform::BUILD));
        assert!(for_platform(&Entry::default(), &Platform::BUILD));
        let darwin = Platform {
            os: "darwin",
            ..Platform::BUILD
        };
        assert!(
            !for_platform(&glibc, &darwin),
            "a C library named is one no platform but Linux has"
        );
        assert!(for_platform(&Entry::default(), &darwin));
    }

    /// Verifies: REQ-ECOSYSTEM-1. Technique: partition -- places inside
    /// the tree, and each way out of it. Oracle: specification -- decision
    /// 0326 point 21, a path refused where atomos or the command would
    /// follow it outside the project.
    #[test]
    fn a_place_is_inside_the_project_only_without_a_step_above_or_a_root() {
        for place in ["node_modules/a", "packages/web", "./packages/web", "a/b/c"] {
            assert!(inside(place), "{place}");
        }
        for place in [
            "",
            "..",
            "../a",
            "a/../../b",
            "/srv/a",
            "~/a",
            "a//b",
            "c:/a",
            "a\\b",
            "./",
            "a b",
            "a\nb",
            "caf\u{e9}",
            "vendor%2F..%2Fsecret.tgz",
            "%2e%2e/x.tgz",
        ] {
            assert!(!inside(place), "{place:?}");
        }
    }

    /// Verifies: REQ-ECOSYSTEM-1. Technique: partition -- a place at the
    /// top, scoped, nested and in a workspace, and one outside every
    /// `node_modules`. Oracle: specification -- npm's documentation of the
    /// lock, which names a package by the place it is installed at.
    #[test]
    fn a_place_s_name_is_what_follows_its_last_node_modules() {
        assert_eq!(installed_name("node_modules/a"), Some("a"));
        assert_eq!(installed_name("node_modules/@s/a"), Some("@s/a"));
        assert_eq!(
            installed_name("node_modules/a/node_modules/@s/b"),
            Some("@s/b")
        );
        assert_eq!(installed_name("packages/web/node_modules/b"), Some("b"));
        assert_eq!(installed_name("packages/web"), None);
        assert_eq!(installed_name("node_modules/"), None);
    }

    /// Verifies: REQ-ECOSYSTEM-4. Technique: partition -- each algorithm
    /// alone, the strongest among several in either order, options, a
    /// stronger algorithm atomos pins nothing by, only weaker ones, none,
    /// and every malformed form. Oracle: reference -- ssri's choice of the
    /// strongest hash, which npm's cache looks a package up by.
    #[test]
    fn the_hash_npm_looks_a_package_up_by_is_pinned_where_it_is_sha_512_or_sha_256() {
        let sha512 = atomos_cryptography::base64::encode(&[7; 64]);
        let sha256 = atomos_cryptography::base64::encode(&[9; 32]);
        assert_eq!(
            strongest(&format!("sha512-{sha512}")),
            Ok(Integrity::Sha512([7; 64]))
        );
        assert_eq!(
            strongest(&format!("sha1-AAAA sha256-{sha256}?opt sha512-{sha512}")),
            Ok(Integrity::Sha512([7; 64]))
        );
        assert_eq!(
            strongest(&format!("sha512-{sha512} sha256-{sha256}")),
            Ok(Integrity::Sha512([7; 64]))
        );
        assert_eq!(
            strongest(&format!("sha1-AAAA sha256-{sha256}")),
            Ok(Integrity::Sha256([9; 32]))
        );
        assert_eq!(
            strongest(&format!("sha256-{sha256} sha384-AAAA")),
            Err(Refusal::UnsupportedHash("sha384".to_owned()))
        );
        assert_eq!(
            strongest(&format!("sha3-AAAA sha512-{sha512}")),
            Ok(Integrity::Sha512([7; 64]))
        );
        assert_eq!(
            strongest("sha1-Zm9v md5-Zm9v"),
            Err(Refusal::WeakHash("sha1 and md5".to_owned()))
        );
        assert_eq!(
            strongest("blake3-Zm9v"),
            Err(Refusal::UnknownHash("blake3".to_owned()))
        );
        assert_eq!(
            strongest(&format!("SHA512-{sha512}")),
            Err(Refusal::UnknownHash("SHA512".to_owned()))
        );
        assert_eq!(
            strongest("sha1-Zm9v blake3-Zm9v"),
            Err(Refusal::WeakHash("sha1".to_owned()))
        );
        assert_eq!(strongest(""), Err(Refusal::NoHash));
        for malformed in [
            "sha512".to_owned(),
            "sha512-!!!!".to_owned(),
            format!("sha512-{sha256}"),
            format!("sha256-{}", sha256.trim_end_matches('=')),
            // The last character's unused bits set: read by a lenient
            // decoder, and written back otherwise.
            format!("sha256-{}l=", &sha256[..sha256.len() - 2]),
        ] {
            assert!(
                matches!(strongest(&malformed), Err(Refusal::MalformedHash(_))),
                "{malformed}"
            );
        }
    }
}
