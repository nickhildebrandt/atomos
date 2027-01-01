// SPDX-License-Identifier: Apache-2.0

//! A project's dependencies as its language's ecosystem pins them
//! ([decision 0326] point 21, roadmap M15.92): the lock the ecosystem's own
//! tool writes, read within its bounds, every entry either a download
//! pinned by its hash -- which atomos fetches outside the build, through its
//! one cache, so that the project's command runs without a network -- or a
//! refusal naming the entry and why.
//!
//! - **What an entry may name** ([`Admitted`]): an address over HTTPS on
//!   the ecosystem's registry or on a host the project declares, and a
//!   SHA-512 or SHA-256 hash ([`Integrity`]) -- for Go, its `h1:`, a SHA-256
//!   over the files a module holds. Every other entry is [`Refused`]: a
//!   path, version control, plain HTTP, an address with a credential in it,
//!   a host nobody declared, another registry, a weaker hash or none --
//!   atomos's fetcher runs outside the build, and a path it followed would
//!   put the builder's own files into the cache, while an entry without a
//!   strong hash has nothing to pin.
//! - **Every refusal at once.** A lock is refused whole, naming each entry
//!   it refuses ([`Refusals`]), so that one run says all there is to mend.
//! - **The project's own files** are no download: a place inside the
//!   project's tree -- a workspace's member, a link or a `file:` to a
//!   directory or an archive there, a crate without a source, a module
//!   replaced by a directory -- is the command's to read where it lies, and
//!   nothing is fetched for it.
//! - **Install scripts are said, never run here** ([`Pinned::install_script`]):
//!   whether one runs is the person's, allowed by the package's name, in
//!   the project command's own sandbox. A crate's `build.rs` is no install
//!   script, and Go has none ([decision 0326] point 21).
//! - **No input or output.** A caller hands the lock's bytes, fetches what
//!   [`Pins`] names, and holds each file to its pin ([`Integrity::holds`]).
//!
//! The ecosystems, each a module: [`npm`] (`package-lock.json`), [`cargo`]
//! (`Cargo.lock`, and each crate unpacked as Cargo's directory source reads it) and
//! [`go`] (`go.sum` with `go.mod`).
//!
//! ```
//! use atomos_ecosystem::{Admitted, npm};
//!
//! let lock = br#"{
//!   "name": "page", "lockfileVersion": 3,
//!   "packages": {
//!     "": { "name": "page", "dependencies": { "is-number": "^7.0.0" } },
//!     "node_modules/is-number": {
//!       "version": "7.0.0",
//!       "resolved": "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz",
//!       "integrity": "sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng=="
//!     }
//!   }
//! }"#;
//! let pins = npm::Lock::read(lock)?.pins(&Admitted::registry_alone())?;
//! assert_eq!(pins.downloads.len(), 1);
//! assert_eq!(pins.downloads[0].name, "is-number");
//! assert!(pins.downloads[0].integrity.digest().starts_with("sha512:e350a27e"));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! [decision 0326]: ../../../docs/decisions/0326-a-project-s-build-time-commands.md

#![forbid(unsafe_code)]

mod address;
pub mod cargo;
pub mod go;
pub mod npm;

use std::collections::BTreeSet;
use std::fmt;

/// A hash a lock pins a download by, of an algorithm strong enough to pin
/// it: SHA-512 or SHA-256 of the file ([decision 0326] point 21), or Go's
/// `h1:` -- a SHA-256 over the files a module's zip holds, or over its
/// `go.mod` alone (dirhash's `Hash1`), which measurement 0399 recomputed for
/// every line of five projects' `go.sum`.
///
/// [decision 0326]: ../../../docs/decisions/0326-a-project-s-build-time-commands.md
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Integrity {
    /// A SHA-256 (FIPS 180-4) of the file: what Cargo pins a crate by.
    Sha256([u8; 32]),
    /// A SHA-512 (FIPS 180-4) of the file: what npm pins by.
    Sha512([u8; 64]),
    /// Go's `h1:` of a module's zip: over every file it holds, by name.
    GoZip([u8; 32]),
    /// Go's `h1:` of a module's `go.mod`, as the one file `go.mod`.
    GoMod([u8; 32]),
}

impl Integrity {
    /// The hash as its lock writes it, for a person to compare: `sha256:`
    /// or `sha512:` and the hexadecimal digits, as the OCI image
    /// specification writes a digest; Go's as `go.sum` writes it, `h1:` and
    /// its base64.
    #[must_use]
    pub fn digest(&self) -> String {
        match self {
            Self::Sha256(_) | Self::Sha512(_) => {
                format!("{}:{}", self.algorithm(), self.hexadecimal())
            }
            Self::GoZip(hash) | Self::GoMod(hash) => {
                format!("h1:{}", atomos_cryptography::base64::encode(hash))
            }
        }
    }

    /// The algorithm's name, as a digest and npm's cache write it:
    /// `sha256` or `sha512`; Go's `h1`.
    #[must_use]
    pub fn algorithm(&self) -> &'static str {
        match self {
            Self::Sha256(_) => "sha256",
            Self::Sha512(_) => "sha512",
            Self::GoZip(_) | Self::GoMod(_) => "h1",
        }
    }

    /// The hash in lower-case hexadecimal.
    #[must_use]
    pub fn hexadecimal(&self) -> String {
        match self {
            Self::Sha256(bytes) | Self::GoZip(bytes) | Self::GoMod(bytes) => {
                atomos_hexadecimal::encode(bytes)
            }
            Self::Sha512(bytes) => atomos_hexadecimal::encode(bytes),
        }
    }

    /// Whether `bytes` are the file this pins: their SHA-256 or SHA-512, or
    /// for Go, the `h1:` of the files the zip holds ([`go::hash_of_zip`]) or
    /// of the one file `go.mod` ([`go::hash_of_go_mod`]).
    #[must_use]
    pub fn holds(&self, bytes: &[u8]) -> bool {
        match self {
            Self::Sha256(hash) => atomos_cryptography::digest::content(bytes) == *hash,
            Self::Sha512(hash) => atomos_cryptography::digest::Pinned::read(*hash).pins(bytes),
            Self::GoZip(hash) => go::hash_of_zip(bytes).is_ok_and(|held| held == *hash),
            Self::GoMod(hash) => go::hash_of_go_mod(bytes) == *hash,
        }
    }
}

/// The hash as its lock writes it ([`Integrity::digest`]).
impl fmt::Display for Integrity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.digest())
    }
}

/// One download a lock pins: an entry atomos fetches, by its address, and
/// holds to its hash.
///
/// A record of what the lock says; [`npm::Lock::pins`] is what makes one,
/// after its address and its hash were admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pinned {
    /// The entry as the lock names it: for npm, the place the package is
    /// installed at (`node_modules/a/node_modules/b`); for Cargo, the
    /// crate's name and version (`memchr 2.8.3`); for Go, a line of
    /// `go.sum` without its hash (`golang.org/x/text v0.3.0/go.mod`).
    pub entry: String,
    /// The package's name in its registry: for Go, the module's path.
    pub name: String,
    /// Its version, as the lock writes it.
    pub version: String,
    /// The address it is fetched from: HTTPS, on the registry or a host
    /// the project declares.
    pub url: String,
    /// The hash it is held to.
    pub integrity: Integrity,
    /// Whether the package runs a script when it is installed -- for npm,
    /// `preinstall`, `install` or `postinstall`, or a `binding.gyp`
    /// node-gyp builds. Off unless the person allows it by the package's
    /// name ([decision 0326] point 21). Never for a crate or a module.
    ///
    /// [decision 0326]: ../../../docs/decisions/0326-a-project-s-build-time-commands.md
    pub install_script: bool,
}

/// What a lock pins, once every entry it holds is admitted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Pins {
    /// Every download, in the order of the places the lock names them by.
    pub downloads: Vec<Pinned>,
    /// Entries that are the project's own files -- for npm, a workspace's
    /// member, linked from inside the project's tree; for Cargo, a crate
    /// without a source; for Go, a module replaced by a directory inside
    /// the tree: nothing to fetch.
    pub own: Vec<String>,
    /// Optional entries for another platform than the build's, which the
    /// ecosystem's tool skips there: not fetched.
    pub elsewhere: Vec<String>,
}

/// Where the build runs a project's command, as an ecosystem names a
/// platform a package is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    /// The operating system, as Node.js's `process.platform` names it.
    pub os: &'static str,
    /// The processor, as Node.js's `process.arch` names it.
    pub cpu: &'static str,
    /// The C library, as npm names it on Linux.
    pub libc: &'static str,
}

impl Platform {
    /// atomos's build: Linux on x86-64, with the GNU C library (decision
    /// 0301's processor baseline, Debian's C library).
    pub const BUILD: Self = Self {
        os: "linux",
        cpu: "x64",
        libc: "glibc",
    };
}

/// What a project admits beyond its ecosystem's registry: the hosts it
/// declares, and the platform the build runs on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted {
    /// Hosts besides the registry an entry may be fetched from, by name, in
    /// lower case and without a trailing dot.
    hosts: BTreeSet<String>,
    /// The platform the project's command runs on.
    platform: Platform,
}

impl Admitted {
    /// The ecosystem's registry and `hosts`, the project declares, on
    /// `platform`: each host by its name, as DNS compares names -- whatever
    /// its case, a trailing dot or none.
    #[must_use]
    pub fn new<'a>(hosts: impl IntoIterator<Item = &'a str>, platform: Platform) -> Self {
        Self {
            hosts: hosts.into_iter().map(host_name).collect(),
            platform,
        }
    }

    /// The ecosystem's registry alone, on atomos's build.
    #[must_use]
    pub fn registry_alone() -> Self {
        Self::new([], Platform::BUILD)
    }

    /// Whether the project declares `host`.
    #[must_use]
    pub fn declares(&self, host: &str) -> bool {
        self.hosts.contains(&host_name(host))
    }

    /// The platform the project's command runs on.
    #[must_use]
    pub fn platform(&self) -> &Platform {
        &self.platform
    }
}

/// The `N` bytes `encoded` is, standard base64 as Subresource Integrity and
/// `go.sum` write a hash (RFC 4648 section 4), read exactly: padded, the
/// last character's unused bits nought -- the one reader of base64 reads
/// its canonical writing alone -- so that one hash has one spelling.
fn exactly<const N: usize>(encoded: &str) -> Option<[u8; N]> {
    atomos_cryptography::base64::decode(encoded)
        .ok()?
        .try_into()
        .ok()
}

/// `host` as one name is spelled once: in lower case, without the trailing
/// dot of a fully qualified name (RFC 4343, RFC 1034 section 3.1).
fn host_name(host: &str) -> String {
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

atomos_error::error! {
    /// Why an entry of a lock is not pinned.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// A path outside the project's tree -- `file:`, `link:`, a directory,
        /// a place npm would install at -- which atomos's fetcher, or the
        /// command, would follow on the builder's own disk.
        #[error(
            "it names the path {0:?}, which atomos's fetcher would follow on the builder's own disk"
        )]
        Path(String),
        /// Version control, which pins no file by a hash -- npm's `git+`, a
        /// Cargo git dependency, whose entry carries no checksum.
        #[error(
            "it names version control, {0:?}, which pins no file by a hash: vendor it into the \
             project's tree, or fetch it as a download a recipe pins"
        )]
        VersionControl(String),
        /// A registry other than the ecosystem's own, whose files atomos has no
        /// address for without asking the registry where they are, which pins
        /// nothing.
        #[error(
            "it comes from {0:?}, a registry other than the ecosystem's own, whose files atomos \
             has no pinned address for: vendor it into the project's tree"
        )]
        OtherRegistry(String),
        /// A name or a version its registry would never publish, which would
        /// name a file outside the place atomos lays it.
        #[error("its name or version, {0:?}, is none its registry publishes")]
        Misnamed(String),
        /// The same file pinned twice by different hashes, of which the
        /// ecosystem's tool would take either.
        #[error("it is pinned twice, by {0} and by {1}, of which only one can be the file")]
        Contradictory(String, String),
        /// An address over plain HTTP, which anybody on the way may change.
        #[error("it is fetched over plain HTTP, {0:?}, which anybody on the way may change")]
        PlainHttp(String),
        /// An address that carries a credential, which no download atomos
        /// fetches for a command carries (decision 0326 point 9).
        #[error(
            "its address carries a credential, which never enters a command's download (decision \
             0326 point 9)"
        )]
        Credential,
        /// A host neither the registry nor declared by the project.
        #[error(
            "it is fetched from {0}, which is not the registry and which the project does not declare"
        )]
        UndeclaredHost(String),
        /// An address atomos fetches nothing from: another scheme, no host, or
        /// a host that is an IPv6 address.
        #[error("its address {0:?} is no HTTPS address atomos fetches from")]
        Unaddressable(String),
        /// An address that does not read as a URI reference (RFC 3986), said
        /// by why alone: it may carry a credential that was not read as one.
        #[error("its address is no URI reference")]
        Unread(#[source] atomos_uri::Error),
        /// No address at all.
        #[error(
            "it names no address to fetch it from (npm writes none under its setting \
             `omit-lockfile-registry-resolved`)"
        )]
        NoAddress,
        /// Hashes, none of them SHA-512 or SHA-256, all weaker -- npm's
        /// `sha1-` of old packages, which npm keeps on every refresh of the
        /// lock and writes anew only for an entry it resolves afresh (tried
        /// with npm 11.21.3, 2026-12-26).
        #[error(
            "it is pinned by {0}, weaker than the SHA-512 or SHA-256 atomos holds a download to: \
             take the entry out of package-lock.json and run `npm install --package-lock-only`, \
             and npm resolves it afresh with the SHA-512 the registry publishes"
        )]
        WeakHash(String),
        /// Hashes only of algorithms neither npm's reader of hashes nor atomos
        /// knows -- a name in capitals, an algorithm of another standard --,
        /// which pin nothing either can hold a file to.
        #[error(
            "it is pinned by {0}, which names no hash algorithm npm or atomos knows: npm writes \
             sha512- in lower case"
        )]
        UnknownHash(String),
        /// A hash of another algorithm than SHA-512 or SHA-256 stronger than
        /// any it names of those two, which the ecosystem's tool would look the
        /// file up by.
        #[error(
            "it is pinned by {0}, which atomos holds no download to: SHA-512 or SHA-256, the \
             strongest the entry names"
        )]
        UnsupportedHash(String),
        /// No hash.
        #[error("it names no hash, so nothing pins what is fetched")]
        NoHash,
        /// A line of `go.sum` of a hash other than `h1:`, the one `go` writes
        /// and holds a module to.
        #[error(
            "it is pinned by {0}, not by h1:, the one hash go writes and holds a module to: \
             `go mod tidy` writes go.sum's lines anew"
        )]
        NotH1(String),
        /// A module `go.mod` requires whose own `go.mod` no line of `go.sum`
        /// pins, which `go` would fetch unpinned.
        #[error(
            "go.sum pins no go.mod of it, which go would fetch unpinned: `go mod tidy` writes the \
             lines go.sum lacks"
        )]
        Unsummed,
        /// A hash that is not written as its algorithm's.
        #[error("its hash {0:?} is not written as a hash of its algorithm")]
        MalformedHash(String),
    }
}

/// One entry a lock holds and atomos does not pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The entry as the lock names it.
    pub entry: String,
    /// Why.
    pub refusal: Refusal,
}

atomos_error::error! {
    /// Every entry of a lock that is refused, at least one, in the order of the
    /// places the lock names them by: the lock is refused whole, so that one
    /// run says all there is to mend.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Refusals(Vec<Refused>);
}

impl Refusals {
    /// `refused`, where it holds one refusal or more.
    fn of(refused: Vec<Refused>) -> Option<Self> {
        (!refused.is_empty()).then_some(Self(refused))
    }

    /// Every entry refused, each with why.
    #[must_use]
    pub fn refused(&self) -> &[Refused] {
        &self.0
    }
}

/// Each entry said with its refusal, a line each, the entry's characters
/// made safe for a terminal.
impl fmt::Display for Refusals {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.0.len();
        let head = format!(
            "{count} {} of the lock {} not pinned",
            if count == 1 { "entry" } else { "entries" },
            if count == 1 { "is" } else { "are" }
        );
        let said: Vec<String> =
            std::iter::once(head)
                .chain(self.0.iter().map(|refused| {
                    format!("  {}: {}", refused.entry.escape_debug(), refused.refusal)
                }))
                .collect();
        formatter.write_str(&said.join("\n"))
    }
}
