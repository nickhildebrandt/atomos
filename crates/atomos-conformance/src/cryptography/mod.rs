// SPDX-License-Identifier: Apache-2.0

//! The cryptography audit of the `contract` stage (CONTRIBUTING §4, "The
//! one cryptography crate"; decision 0074): `atomos-cryptography` is the
//! one crate of the workspace that chooses cryptography.
//!
//! The rule is held on what Cargo resolved, never on what a manifest's text
//! seems to say (the standard's section 5.4, rule 1): the graph `cargo
//! metadata --all-features` gives of both workspaces -- the main one and
//! `fuzz/` -- with every dependency edge under the name the dependent's
//! code calls it by, whichever section, target or feature declared it, and
//! however it was renamed. The CI's driver asks Cargo and hands the graphs
//! in ([`Graph`]); this module reads no file and starts no program.
//!
//! - **The crates** ([`CRATES`]). Every package of either lock that is
//!   cryptographic -- by its crates.io category `cryptography`, by a
//!   `links` key naming a native cryptography library, or by a name of the
//!   lexicon -- is a row, with its kind: `policy` (what atomos-cryptography
//!   is built on), `legacy` (read-only, standing exception EX-7), `memory`
//!   (a secret's memory: wiping, constant time) or `non-security`. An
//!   unlisted one is a finding, whatever its name.
//! - **The edges** ([`DEPENDENTS`], `dependency` rows). Every edge into a
//!   cryptographic package that is not `memory` -- from a member of either
//!   workspace but atomos-cryptography, or from a package that is not
//!   cryptographic itself, which is how a crate pulls cryptography in
//!   transitively -- is a row `dependent/package` with its kind (`normal`,
//!   `build`, `dev`); a row admits that kind and the narrower ones.
//! - **The files** (`file` rows). A member with such an edge can name the
//!   package in its code; every Rust file that does -- by a path from the
//!   crate's root, `::openssl::`, `use {openssl, ..}` or `extern crate`,
//!   under the name the member gave it -- is a row with its scope: `test`
//!   where every naming is test code (`tests/`, a `#[cfg(test)]` or
//!   `#[test]` item, or a module only those declare), `code` where any is
//!   not, `public` where the file's public API hands a cryptographic type
//!   on. A row admits its scope and the narrower ones. A member without the
//!   edge cannot name the package: the compiler refuses it, so nothing else
//!   needs reading.
//! - **The policy's own API.** atomos-cryptography hands no cryptographic
//!   crate's type to its dependents: no `pub` item of its code names one,
//!   so that a crate without a row holds no OpenSSL object to call.
//! - **Each row's end** is an item of the standard's phase-2 plan (`phase
//!   2, item 4`), a standing exception [`EXCEPTIONS`] defines (`EX-n`),
//!   `test` for a test's own reference or fixture, `audit` for the TLS
//!   checker, or `non-security` for a third party's edge; `test` admits
//!   test code alone.
//! - **A breach is a debt or a grant.** A row of atomos's own code -- a
//!   member's `dependency` row, or a `file` row -- that a phase-2 item
//!   ends admits a breach of the one cryptography crate, and is a debt: its
//!   `until:` and `row:` before its why. One a standing exception ends
//!   stands by the owner's grant, its `granted:`. What the change adds
//!   against its base is the lists' rules' (C-LISTS-1 and C-LISTS-2, §10),
//!   which read those columns; a row that matches nothing is a finding of
//!   this audit's.
//!
//! Ported from `ci/cryptography.py` (decision 0200, slice CI-5c), finding
//! for finding: what it found is said in its words, in its order -- but its
//! own comparison with the `affected` stage's base, a second rule on the
//! list's base beside C-LISTS-2, which the port ended by making the rows of
//! atomos's own code debts and grants (roadmap M0.86).

mod words;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use self::words::{Scopes, Words, exposures, namings, scopes};
use crate::Tree;

/// The table of the cryptographic packages of both locks, each with its
/// kind and why.
pub const CRATES: &str = "ci/cryptography-crates.tsv";

/// The table of the edges and files that still name cryptography outside
/// the policy, each with its scope, its end and why.
pub const DEPENDENTS: &str = "ci/cryptography-dependents.tsv";

/// The policy's source that defines the standing exceptions.
pub const EXCEPTIONS: &str = "crates/atomos-cryptography/src/policy.rs";

/// The crate that is the policy.
pub const POLICY: &str = "atomos-cryptography";

/// The one crate that binds OpenSSL (decision 0261): rust-openssl adopted,
/// where every `unsafe` that touches the library is. It is cryptographic by
/// its manifest's category, as every crate is, and no member but the policy
/// may depend on it at all -- not by a row of the list, which admits
/// nothing here: a crate asks the policy.
pub const BOUNDARY: &str = "atomos-openssl";

/// The policy's feature that compiles the TLS checker's handshake, which
/// offers what the policy refuses (Q-249, decisions 0074 and 0261).
const AUDIT_FEATURE: &str = "audit";

/// The one member that may enable [`AUDIT_FEATURE`] and name the policy's
/// `tls::audit`.
const AUDITOR: &str = "atomos-testd";

/// Packages that are development throughout -- built for the fuzzer,
/// shipped nowhere: their edges are held as `dev`, their files as test
/// code.
const DEVELOPMENT: &[&str] = &["atomos-fuzz"];

/// The lexicon: crates that do cryptography by their names -- OpenSSL and
/// its bindings, the `RustCrypto` family, the other libraries of cryptography
/// in Rust's ecosystem, and the sources of randomness a crate could draw
/// from without the policy. A crate's category or `links` is the first
/// net; the lexicon catches what carries neither.
const LEXICON: &[&str] = &[
    "aead",
    "aes",
    "aes-gcm",
    "aes-gcm-siv",
    "aes-kw",
    "aes-siv",
    "age",
    "argon2",
    "aws-lc-rs",
    "aws-lc-sys",
    "balloon-hash",
    "bcrypt",
    "blake2",
    "blake3",
    "blowfish",
    "boring",
    "boring-sys",
    "camellia",
    "cast5",
    "ccm",
    "chacha20",
    "chacha20poly1305",
    "cipher",
    "cmac",
    "crypto-bigint",
    "crypto-common",
    "crypto_box",
    "crypto_secretbox",
    "ctr",
    "curve25519-dalek",
    "der",
    "des",
    "digest",
    "dsa",
    "ecdsa",
    "ed25519",
    "ed25519-dalek",
    "ed448",
    "ed448-goldilocks",
    "elliptic-curve",
    "fastrand",
    "foreign-types",
    "getrandom",
    "gost94",
    "hkdf",
    "hmac",
    "hpke",
    "k256",
    "libcrux",
    "libsodium-sys",
    "md-5",
    "md2",
    "md4",
    "md5",
    "ml-dsa",
    "ml-kem",
    "native-tls",
    "oqs",
    "oqs-sys",
    "openssl",
    "openssl-macros",
    "openssl-sys",
    "orion",
    "p224",
    "p256",
    "p384",
    "p521",
    "pbkdf2",
    "pgp",
    "pkcs1",
    "pkcs8",
    "poly1305",
    "polyval",
    "rand",
    "rand_chacha",
    "rand_core",
    "rand_hc",
    "rand_isaac",
    "rc2",
    "rc4",
    "rcgen",
    "ring",
    "ripemd",
    "rsa",
    "rustls",
    "rustls-pki-types",
    "rustls-webpki",
    "salsa20",
    "scrypt",
    "sec1",
    "sequoia-openpgp",
    "sha1",
    "sha1-checked",
    "sha1_smol",
    "sha2",
    "sha3",
    "signature",
    "slh-dsa",
    "sm3",
    "sm4",
    "sodiumoxide",
    "spki",
    "ssh-cipher",
    "ssh-key",
    "streebog",
    "tiger",
    "twofish",
    "universal-hash",
    "webpki",
    "webpki-roots",
    "whirlpool",
    "x25519-dalek",
    "x448",
    "x509-cert",
    "x509-parser",
    "yescrypt",
    "zeroize",
    "secrecy",
    "subtle",
];

/// Crates whose name begins so are cryptographic too.
const PREFIXES: &[&str] = &[
    "pqcrypto",
    "rustls-",
    "tokio-openssl",
    "openssl-",
    "libcrux-",
];

/// The beginnings of the `links` keys of native cryptography libraries,
/// matched whatever their case.
const LINKS: &[&str] = &[
    "openssl",
    "ssl",
    "crypto",
    "sodium",
    "aws_lc",
    "aws-lc",
    "boringssl",
    "bssl",
    "mbedtls",
    "wolfssl",
    "gnutls",
    "nettle",
    "gcrypt",
    "oqs",
    "ring_core",
    "ring-core",
    "botan",
];

/// The kinds of a row of [`CRATES`].
const CRATE_KINDS: &[&str] = &["policy", "legacy", "memory", "non-security"];

/// The kinds of a row of [`DEPENDENTS`].
const ROW_KINDS: &[&str] = &["dependency", "file"];

/// A `dependency` row's scopes, each admitting the ones before it.
const DEPENDENCY_SCOPES: &[&str] = &["dev", "build", "normal"];

/// A `file` row's scopes, each admitting the ones before it.
const FILE_SCOPES: &[&str] = &["test", "code", "public"];

/// The kind of a dependency edge, as Cargo declares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// `[dev-dependencies]`: the tests' alone.
    Dev,
    /// `[build-dependencies]`: the build script's.
    Build,
    /// `[dependencies]`: the crate's own code's.
    Normal,
}

impl Kind {
    /// The kind as a row of [`DEPENDENTS`] writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Build => "build",
            Self::Normal => "normal",
        }
    }
}

/// A package of a resolved graph, as `cargo metadata` describes it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Package {
    /// Its identifier in the graph.
    pub id: String,
    /// Its name.
    pub name: String,
    /// Its version.
    pub version: String,
    /// Its crates.io categories.
    pub categories: Vec<String>,
    /// The native library its `links` key names, where it has one.
    pub links: Option<String>,
    /// Its directory, from the repository's root: where its manifest is.
    pub directory: String,
    /// Its dependencies as its manifest declares them.
    pub dependencies: Vec<Declaration>,
    /// Its features, each with what it turns on.
    pub features: BTreeMap<String, Vec<String>>,
}

/// A dependency as a package's manifest declares it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Declaration {
    /// The package depended on, by its name.
    pub name: String,
    /// The name the manifest gives it, where it renames it.
    pub rename: Option<String>,
    /// The features the declaration turns on.
    pub features: Vec<String>,
}

/// An edge of a resolved graph: the package depended on, the name the
/// dependent's code calls it by, and every kind it is declared under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dependency {
    /// The identifier of the package depended on.
    pub package: String,
    /// The name the dependent's code calls it by.
    pub name: String,
    /// Each kind it is declared under, for any target.
    pub kinds: Vec<Kind>,
}

/// A package's edges in a resolved graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// The identifier of the dependent.
    pub id: String,
    /// Its edges.
    pub dependencies: Vec<Dependency>,
}

/// What Cargo resolved for one workspace, every feature on.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Graph {
    /// Every package of the lock, in Cargo's order.
    pub packages: Vec<Package>,
    /// The identifiers of the workspace's members, in Cargo's order.
    pub members: Vec<String>,
    /// Every package's edges.
    pub nodes: Vec<Node>,
}

/// A finding of the audit: where, and what is wrong there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// The row, package, file or line it is about.
    pub place: String,
    /// What is wrong, and what to do.
    pub why: String,
}

impl Said {
    /// A finding at `place`.
    fn at(place: impl Into<String>, why: impl Into<String>) -> Self {
        Self {
            place: place.into(),
            why: why.into(),
        }
    }
}

impl fmt::Display for Said {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.place, self.why)
    }
}

/// What the audit could not read, and so could not judge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unread(pub String);

impl fmt::Display for Unread {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Whether `package` does cryptography: by its category, by its native
/// library, or by its name.
#[must_use]
pub fn cryptographic(package: &Package) -> bool {
    let name = package.name.as_str();
    package
        .categories
        .iter()
        .any(|category| category == "cryptography")
        || package.links.as_deref().is_some_and(|links| {
            LINKS.iter().any(|native| {
                links
                    .get(..native.len())
                    .is_some_and(|start| start.eq_ignore_ascii_case(native))
            })
        })
        || LEXICON.contains(&name)
        || PREFIXES.iter().any(|prefix| name.starts_with(prefix))
}

/// An edge of a graph, by names: the dependent, the package, the name the
/// dependent's code calls it by, and one kind it is declared under.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Edge<'a> {
    dependent: &'a str,
    package: &'a str,
    name: &'a str,
    kind: Kind,
}

/// Each edge of `graph`, once per kind it is declared under, any target:
/// a development package's every edge as `dev`.
///
/// # Errors
///
/// [`Unread`] for an edge of a package the graph does not describe.
fn edges(graph: &Graph) -> Result<Vec<Edge<'_>>, Unread> {
    let named = described(graph);
    let name_of = |id: &str| {
        named
            .get(id)
            .map(|package| package.name.as_str())
            .ok_or_else(|| {
                Unread(format!(
                    "the graph names a package {id:?} it does not describe"
                ))
            })
    };
    let mut found = Vec::new();
    for node in &graph.nodes {
        let dependent = name_of(&node.id)?;
        for dependency in &node.dependencies {
            let package = name_of(&dependency.package)?;
            let kinds: BTreeSet<Kind> = dependency.kinds.iter().copied().collect();
            for kind in kinds {
                found.push(Edge {
                    dependent,
                    package,
                    name: &dependency.name,
                    kind: if DEVELOPMENT.contains(&dependent) {
                        Kind::Dev
                    } else {
                        kind
                    },
                });
            }
        }
    }
    Ok(found)
}

/// The packages of `graph` by their identifiers.
fn described(graph: &Graph) -> BTreeMap<&str, &Package> {
    graph
        .packages
        .iter()
        .map(|package| (package.id.as_str(), package))
        .collect()
}

/// The packages of `graph` by their names, the last of a name standing.
fn by_name(graph: &Graph) -> BTreeMap<&str, &Package> {
    graph
        .packages
        .iter()
        .map(|package| (package.name.as_str(), package))
        .collect()
}

/// Each member of `graph`: its name and its directory.
///
/// # Errors
///
/// [`Unread`] for a member the graph does not describe.
fn members(graph: &Graph) -> Result<Vec<(&str, &str)>, Unread> {
    let named = described(graph);
    graph
        .members
        .iter()
        .map(|id| {
            named
                .get(id.as_str())
                .map(|package| (package.name.as_str(), package.directory.as_str()))
                .ok_or_else(|| Unread(format!("the graph's member {id:?} is no package of it")))
        })
        .collect()
}

/// A row of a table: its fields, and its line from one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    fields: Vec<String>,
    /// The keys of the debt's and the grant's columns it carries.
    marks: BTreeSet<String>,
    line: usize,
}

/// The keys of a debt's and a grant's columns, which the lists' rules read
/// (§10) and a row of the audit's tables may carry beside its fields.
const MARKS: [&str; 3] = ["until", "row", "granted"];

/// The rows of the table at `path`, `text`: each `width` fields apart by
/// tabs, none empty, the one at `kind_at` of `kinds`, beside a debt's or a
/// grant's columns ([`MARKS`]), which are set apart; blank lines and those
/// beginning with `#` are none.
///
/// # Errors
///
/// [`Unread`] for a row of another form, naming its line.
fn table(
    path: &str,
    text: &str,
    width: usize,
    kind_at: usize,
    kinds: &[&str],
) -> Result<Vec<Row>, Unread> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let mut marks = BTreeSet::new();
        let mut fields = Vec::new();
        for field in line.split('\t') {
            match MARKS.into_iter().find(|key| {
                field
                    .strip_prefix(key)
                    .is_some_and(|rest| rest.starts_with(": "))
            }) {
                Some(key) => {
                    marks.insert(key.to_owned());
                }
                None => fields.push(field.to_owned()),
            }
        }
        if fields.len() != width
            || !kinds.contains(&fields[kind_at].as_str())
            || fields.iter().any(String::is_empty)
        {
            return Err(Unread(format!(
                "{name}:{}: a row is {width} fields apart by tabs, the {} one of {}",
                index + 1,
                if kind_at == 0 { "first" } else { "second" },
                kinds.join(", ")
            )));
        }
        found.push(Row {
            fields,
            marks,
            line: index + 1,
        });
    }
    Ok(found)
}

/// The standing exceptions the policy's `source` defines, as its lists
/// write them: `=> "EX-n"`, an `EX-n` of digits and a `b` or none.
fn exceptions(source: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut rest = source;
    while let Some(start) = rest.find("=> \"EX-") {
        let after = &rest[start + "=> \"EX-".len()..];
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        let lettered = usize::from(after[digits..].starts_with('b'));
        if digits > 0 && after[digits + lettered..].starts_with('"') {
            found.insert(format!("EX-{}", &after[..digits + lettered]));
        }
        rest = &rest[start + 1..];
    }
    found
}

/// The items of the standard's phase-2 plan (its section 6): 1 to 28, and
/// 1a.
fn is_item(item: &str) -> bool {
    item == "1a" || (1..=28).any(|number: u8| number.to_string() == item)
}

/// The items of a row's end, `2, 3 and 5 to 8`: apart by `, `, ` and ` or
/// ` to `, whichever comes first.
fn items(text: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut start = 0;
    let mut at = 0;
    while at < text.len() {
        if let Some(separator) = [", ", " and ", " to "]
            .into_iter()
            .find(|separator| text[at..].starts_with(separator))
        {
            found.push(&text[start..at]);
            at += separator.len();
            start = at;
        } else {
            at += text[at..].chars().next().map_or(1, char::len_utf8);
        }
    }
    found.push(&text[start..]);
    found
}

/// What is wrong with a row's end, `ends`, its row admitting `scope`, the
/// policy's standing exceptions `standing`; none where it is an end.
fn unended(ends: &str, scope: &str, standing: &BTreeSet<String>) -> Option<String> {
    let listed = ends
        .strip_prefix("phase 2, items ")
        .or_else(|| ends.strip_prefix("phase 2, item "))
        .filter(|listed| {
            !listed.is_empty()
                && listed.chars().all(|character| {
                    character.is_ascii_digit()
                        || character.is_ascii_lowercase()
                        || character == ' '
                        || character == ','
                })
        });
    let exception = ends.strip_prefix("EX-").is_some_and(|number| {
        let number = number.strip_suffix('b').unwrap_or(number);
        !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
    });
    if listed.is_none() && !exception && !["test", "audit", "non-security"].contains(&ends) {
        return Some(format!(
            "{} is no end: a phase-2 item, EX-n, test, audit or non-security",
            quoted(ends)
        ));
    }
    if exception && !standing.contains(ends) {
        return Some(format!("{ends} is no standing exception of policy.rs's"));
    }
    if let Some(listed) = listed {
        let unknown: Vec<&str> = items(listed)
            .into_iter()
            .filter(|item| !is_item(item))
            .collect();
        if !unknown.is_empty() {
            return Some(format!("phase 2 has no item {}", unknown.join(", ")));
        }
    }
    if ends == "test" && scope != "test" && scope != "dev" {
        return Some(format!(
            "`test` ends test code alone, and the row admits {scope}"
        ));
    }
    None
}

/// `text` quoted as the Python audit quoted it (`repr`): in single
/// quotes, or in double quotes where it holds a single quote and no double
/// one; a backslash, the quote and a control character escaped.
fn quoted(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut said = String::from(quote);
    for character in text.chars() {
        match character {
            '\\' => said.push_str("\\\\"),
            '\n' => said.push_str("\\n"),
            '\r' => said.push_str("\\r"),
            '\t' => said.push_str("\\t"),
            _ if character == quote => {
                said.push('\\');
                said.push(character);
            }
            _ if character.is_ascii_control() => {
                let _ = write!(said, "\\x{:02x}", u32::from(character));
            }
            _ => said.push(character),
        }
    }
    said.push(quote);
    said
}

/// The place of `scope` among `scopes`: how wide it is.
fn breadth(scopes: &[&str], scope: &str) -> Option<usize> {
    scopes.iter().position(|each| *each == scope)
}

/// The scopes a row of `kind` may have.
fn scopes_of(kind: &str) -> &'static [&'static str] {
    if kind == "dependency" {
        DEPENDENCY_SCOPES
    } else {
        FILE_SCOPES
    }
}

/// A row of [`DEPENDENTS`], read: its scope and its line.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Listed {
    scope: String,
    line: usize,
}

/// A row of [`DEPENDENTS`] as a debt or a grant reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    kind: String,
    subject: String,
    ends: String,
    /// The keys of the debt's and the grant's columns it carries.
    marks: BTreeSet<String>,
    line: usize,
}

/// A workspace as the audit reads its files.
#[derive(Debug, Clone)]
struct Workspace {
    /// Its members, name and directory, in order.
    members: Vec<(String, String)>,
    /// The names the policy gave a cryptographic package there.
    policy: BTreeSet<String>,
}

/// The audit, read as far as the graphs and the tables say: what is found
/// so far, and what the files of the members still have to say. The
/// driver asks it which places of the index to read ([`Audit::places`]),
/// and hands those in ([`Audit::findings`]).
#[derive(Debug, Clone)]
pub struct Audit {
    /// The findings so far, in order.
    said: Vec<Said>,
    /// The kinds of the listed crates, by name.
    kinds: BTreeMap<String, String>,
    /// The rows of [`CRATES`]: name and line.
    crate_rows: Vec<(String, usize)>,
    /// The rows of [`DEPENDENTS`], in order.
    listed: Vec<Entry>,
    /// The rows of [`DEPENDENTS`] by kind and subject.
    by_subject: BTreeMap<(String, String), Listed>,
    /// The cryptographic packages of either lock.
    seen_crates: BTreeSet<String>,
    /// Every edge found into cryptography, with the kinds it is declared
    /// under.
    dependencies: BTreeMap<String, BTreeSet<Kind>>,
    /// The names each member gave a cryptographic package it depends on.
    holding: BTreeMap<String, BTreeSet<String>>,
    /// Every member of either workspace.
    own: BTreeSet<String>,
    /// Each workspace, in order.
    workspaces: Vec<Workspace>,
}

impl Audit {
    /// The audit of `graphs`, the main workspace's and the fuzz
    /// workspace's, against [`CRATES`], [`DEPENDENTS`] and [`EXCEPTIONS`]
    /// as `data` holds them.
    ///
    /// # Errors
    ///
    /// [`Unread`] where `data` lacks a file, a table holds a row of
    /// another form, or a graph names a package it does not describe.
    pub fn read(data: &Tree, graphs: &[Graph]) -> Result<Self, Unread> {
        let text = |path: &str| {
            data.file(path)
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
                .ok_or_else(|| {
                    Unread(format!(
                        "{path} is not in the index, and the audit reads it"
                    ))
                })
        };
        let crate_rows = table(CRATES, &text(CRATES)?, 3, 1, CRATE_KINDS)?;
        let rows = table(DEPENDENTS, &text(DEPENDENTS)?, 5, 0, ROW_KINDS)?;
        let standing = exceptions(&text(EXCEPTIONS)?);
        let mut audit = Self {
            said: Vec::new(),
            kinds: BTreeMap::new(),
            crate_rows: Vec::new(),
            listed: Vec::new(),
            by_subject: BTreeMap::new(),
            seen_crates: BTreeSet::new(),
            dependencies: BTreeMap::new(),
            holding: BTreeMap::new(),
            own: BTreeSet::new(),
            workspaces: Vec::new(),
        };
        for Row { fields, line, .. } in crate_rows {
            let name = fields[0].clone();
            if audit.kinds.contains_key(&name) {
                audit.said.push(Said::at(
                    format!("{CRATES}:{line}"),
                    format!("{name} is listed twice"),
                ));
            }
            audit.kinds.insert(name.clone(), fields[1].clone());
            audit.crate_rows.push((name, line));
        }
        for Row {
            fields,
            marks,
            line,
        } in rows
        {
            // Five fields each, as the table's reading holds.
            let (kind, subject, scope, ends) = (
                fields[0].clone(),
                fields[1].clone(),
                fields[2].clone(),
                fields[3].clone(),
            );
            let place = format!("{DEPENDENTS}:{line}");
            let key = (kind.clone(), subject.clone());
            if audit.by_subject.contains_key(&key) {
                audit
                    .said
                    .push(Said::at(&place, format!("{subject} is listed twice")));
            }
            let allowed = scopes_of(&kind);
            if breadth(allowed, &scope).is_none() {
                audit.said.push(Said::at(
                    &place,
                    format!(
                        "{scope} is no scope of a {kind} row: {}",
                        allowed.join(", ")
                    ),
                ));
            }
            if let Some(wrong) = unended(&ends, &scope, &standing) {
                audit.said.push(Said::at(&place, wrong));
            }
            audit.by_subject.insert(
                key,
                Listed {
                    scope: scope.clone(),
                    line,
                },
            );
            audit.listed.push(Entry {
                kind,
                subject,
                ends,
                marks,
                line,
            });
        }
        for graph in graphs {
            audit.resolved(graph)?;
        }
        Ok(audit)
    }

    /// What `graph` resolved: its cryptographic packages, each listed, and
    /// its edges into cryptography.
    fn resolved(&mut self, graph: &Graph) -> Result<(), Unread> {
        let packages = by_name(graph);
        let workspace: Vec<(String, String)> = members(graph)?
            .into_iter()
            .map(|(name, directory)| (name.to_owned(), directory.to_owned()))
            .collect();
        let inside: BTreeSet<&str> = workspace.iter().map(|(name, _)| name.as_str()).collect();
        self.own
            .extend(inside.iter().map(|name| (*name).to_owned()));
        for package in &graph.packages {
            if !cryptographic(package) || !self.seen_crates.insert(package.name.clone()) {
                continue;
            }
            if !self.kinds.contains_key(&package.name) {
                self.said.push(Said::at(
                    CRATES,
                    format!(
                        "{} {} does cryptography and is not listed: list it with its kind and why, \
                         or drop what pulls it in",
                        package.name, package.version
                    ),
                ));
            }
        }
        self.said.extend(audit_enabled(graph));
        let mut policy = BTreeSet::new();
        for edge in edges(graph)? {
            if edge.package == BOUNDARY && edge.dependent != POLICY {
                self.said.push(Said::at(
                    format!("{}/{}", edge.dependent, edge.package),
                    format!(
                        "depends on {BOUNDARY} ({}): {POLICY} alone binds OpenSSL (decision \
                         0261); ask it for what the crate needs",
                        edge.kind.word()
                    ),
                ));
                continue;
            }
            if !packages
                .get(edge.package)
                .is_some_and(|package| cryptographic(package))
                || self
                    .kinds
                    .get(edge.package)
                    .is_some_and(|kind| kind == "memory")
            {
                continue;
            }
            if edge.dependent == POLICY {
                policy.insert(edge.name.to_owned());
                continue;
            }
            if !inside.contains(edge.dependent)
                && packages
                    .get(edge.dependent)
                    .is_some_and(|package| cryptographic(package))
            {
                continue;
            }
            self.dependencies
                .entry(format!("{}/{}", edge.dependent, edge.package))
                .or_default()
                .insert(edge.kind);
            if inside.contains(edge.dependent) {
                self.holding
                    .entry(edge.dependent.to_owned())
                    .or_default()
                    .insert(edge.name.to_owned());
            }
        }
        self.workspaces.push(Workspace {
            members: workspace,
            policy,
        });
        Ok(())
    }

    /// The places of the index whose Rust files the audit reads: the
    /// directory of each member -- whose Rust may name the policy's
    /// `tls::audit` -- but the auditor's where it depends on no
    /// cryptography, and the policy's `src/`, each ending in `/` -- or the
    /// empty place, every file, for a member at the root.
    #[must_use]
    pub fn places(&self) -> Vec<String> {
        let mut places: Vec<String> = self
            .workspaces
            .iter()
            .flat_map(|workspace| &workspace.members)
            .filter_map(|(name, directory)| {
                let under = if directory.is_empty() {
                    String::new()
                } else {
                    format!("{directory}/")
                };
                if name == POLICY {
                    Some(format!("{under}src/"))
                } else {
                    (name != AUDITOR || self.holding.contains_key(name)).then_some(under)
                }
            })
            .collect();
        places.sort();
        places.dedup();
        places
    }

    /// Every finding, in order: the tables' and the graphs', then the
    /// policy's public API, then each edge and file that names
    /// cryptography against its row, each row that matches nothing, each
    /// crate no lock holds, and each row of atomos's own code that admits a
    /// breach without saying so, read from `sources`, the Rust files of
    /// [`Audit::places`].
    #[must_use]
    pub fn findings(&self, sources: &Tree) -> Vec<Said> {
        let mut said = self.said.clone();
        let files = self.named(sources, &mut said);
        let seen = self.dependencies.iter().map(|(subject, kinds)| {
            let widest = kinds.iter().max().map_or(Kind::Dev, |kind| *kind);
            (
                ("dependency", subject.clone()),
                widest.word().to_owned(),
                None,
            )
        });
        let seen_files = files.iter().map(|(shown, found)| {
            let widest = found.iter().map(|(scope, _)| *scope).max().unwrap_or(0);
            let line = found
                .iter()
                .filter(|(scope, _)| *scope == widest)
                .map(|(_, line)| *line)
                .min();
            (
                ("file", shown.clone()),
                FILE_SCOPES[widest].to_owned(),
                line,
            )
        });
        let mut matched = BTreeSet::new();
        for ((kind, subject), scope, line) in seen.chain(seen_files) {
            let key = (kind.to_owned(), subject.clone());
            let place = line.map_or_else(|| subject.clone(), |line| format!("{subject}:{line}"));
            match self.by_subject.get(&key) {
                None => said.push(Said::at(
                    place,
                    format!(
                        "{} cryptography ({scope}) outside {POLICY}: ask it, or list `{kind}\t{subject}\t{scope}` \
                         with the item of the phase-2 plan that moves it there",
                        if kind == "dependency" { "depends on" } else { "names" },
                    ),
                )),
                Some(row) => {
                    let allowed = scopes_of(kind);
                    // A row of no scope of its kind is a finding of its own,
                    // above; it admits nothing to compare.
                    if let (Some(found), Some(admitted)) = (breadth(allowed, &scope), breadth(allowed, &row.scope))
                        && found > admitted
                    {
                        said.push(Said::at(
                            place,
                            format!(
                                "is {scope}, wider than its row's {} ({DEPENDENTS}:{})",
                                row.scope, row.line
                            ),
                        ));
                    }
                }
            }
            matched.insert(key);
        }
        said.extend(self.unmatched(&matched));
        said
    }

    /// Each file of a member that names cryptography, by its path from the
    /// root, with the scope's place among the file scopes and the line of
    /// each naming; the policy's public API's findings, and each file the
    /// compiler cannot read, added to `said`.
    fn named(
        &self,
        sources: &Tree,
        said: &mut Vec<Said>,
    ) -> BTreeMap<String, BTreeSet<(usize, usize)>> {
        let mut files: BTreeMap<String, BTreeSet<(usize, usize)>> = BTreeMap::new();
        for Workspace { members, policy } in &self.workspaces {
            for (crate_name, directory) in members {
                if crate_name == POLICY {
                    said.extend(policy_api(sources, directory, policy));
                    continue;
                }
                let names = self.holding.get(crate_name);
                if crate_name == AUDITOR && names.is_none() {
                    continue;
                }
                for found in read(sources, directory, crate_name) {
                    match found {
                        Ok(file) => {
                            if crate_name != AUDITOR {
                                said.extend(audit_paths(&file.words.words).into_iter().map(|at| {
                                    Said::at(
                                        format!("{}:{}", file.shown, file.words.lines[at]),
                                        format!(
                                            "names {POLICY}'s tls::audit, the TLS checker's \
                                             handshake: {AUDITOR} alone may (decisions 0074 \
                                             and 0261)"
                                        ),
                                    )
                                }));
                            }
                            for (scope, line) in
                                names.map_or_else(Vec::new, |names| file.namings(names))
                            {
                                files
                                    .entry(file.shown.clone())
                                    .or_default()
                                    .insert((scope, line));
                            }
                        }
                        Err(unread) => said.push(unread),
                    }
                }
            }
        }
        files
    }

    /// Each row that matches nothing `matched` holds, each listed crate no
    /// lock holds, and each row of atomos's own code that admits a breach
    /// without saying so ([`Audit::unmarked`]).
    fn unmatched(&self, matched: &BTreeSet<(String, String)>) -> Vec<Said> {
        let mut said = Vec::new();
        let mut unmatched: Vec<(&(String, String), &Listed)> = self
            .by_subject
            .iter()
            .filter(|(key, _)| !matched.contains(*key))
            .collect();
        unmatched.sort_by_key(|(_, row)| row.line);
        for ((kind, subject), row) in unmatched {
            said.push(Said::at(
                format!("{DEPENDENTS}:{}", row.line),
                format!(
                    "the {kind} {subject} names cryptography no more: strike the row (the list only \
                     shrinks)"
                ),
            ));
        }
        for (name, line) in &self.crate_rows {
            if !self.seen_crates.contains(name) {
                said.push(Said::at(
                    format!("{CRATES}:{line}"),
                    format!("{name} is in neither lock, or does no cryptography: strike the row"),
                ));
            }
        }
        said.extend(self.unmarked());
        said
    }

    /// Each row of atomos's own code -- a member's edge, or a file -- that
    /// admits a breach and does not say so: one a phase-2 item ends without
    /// its debt's columns, one a standing exception ends without the
    /// owner's grant.
    fn unmarked(&self) -> Vec<Said> {
        let mut said = Vec::new();
        for entry in &self.listed {
            if entry.kind == "dependency"
                && !self
                    .own
                    .contains(entry.subject.split('/').next().unwrap_or_default())
            {
                continue;
            }
            let place = format!("{DEPENDENTS}:{}", entry.line);
            let marked = |key: &str| entry.marks.contains(key);
            if entry.ends.starts_with("phase 2, item") && !(marked("until") && marked("row")) {
                said.push(Said::at(
                    place,
                    format!(
                        "{} admits a breach of the one cryptography crate, which {} ends: it \
                         is a debt -- write `until: <YYYY-MM-DD>` and `row: M<milestone>.<item>`, the \
                         roadmap row that ends it, before its why (\u{a7}10, C-LISTS-1)",
                        entry.subject, entry.ends
                    ),
                ));
            } else if entry.ends.starts_with("EX-") && !marked("granted") {
                said.push(Said::at(
                    place,
                    format!(
                        "{} stands by {}, a standing exception: it is the owner's grant -- write \
                         `granted: Q-<n>`, the settled question, before its why (\u{a7}10, \
                         C-LISTS-1)",
                        entry.subject, entry.ends
                    ),
                ));
            }
        }
        said
    }
}

/// Each package of `graph` but the auditor that enables the policy's
/// feature `audit`: by a dependency of its on the policy, or by a feature of
/// its own that names it (`atomos-cryptography/audit`, `?/audit`, under the
/// name the dependency is given).
fn audit_enabled(graph: &Graph) -> Vec<Said> {
    let mut said = Vec::new();
    for package in &graph.packages {
        if package.name == AUDITOR {
            continue;
        }
        let declared: Vec<&Declaration> = package
            .dependencies
            .iter()
            .filter(|dependency| dependency.name == POLICY)
            .collect();
        let mut enabling = declared.iter().any(|dependency| {
            dependency
                .features
                .iter()
                .any(|feature| feature == AUDIT_FEATURE)
        });
        let wanted: BTreeSet<String> = declared
            .iter()
            .map(|dependency| dependency.rename.as_deref().unwrap_or(POLICY))
            .flat_map(|name| ["", "?"].map(|mark| format!("{name}{mark}/{AUDIT_FEATURE}")))
            .collect();
        enabling = enabling
            || package
                .features
                .values()
                .flatten()
                .any(|value| wanted.contains(value));
        if enabling {
            said.push(Said::at(
                format!("{}/{POLICY}", package.name),
                format!(
                    "enables `{AUDIT_FEATURE}`, the TLS checker's handshake that offers what \
                     the policy refuses: {AUDITOR} alone may (decisions 0074 and 0261)"
                ),
            ));
        }
    }
    said
}

/// The indices of `audit` named under `tls` in `words`: `tls::audit`, or
/// inside a `tls::{..}` group -- and of every way `tls` could be named so
/// that this reading would not see it: `tls` imported under another name
/// (`tls as t`, `tls::{self as t}`) or by a glob (`tls::*`).
fn audit_paths(words: &[String]) -> Vec<usize> {
    let word = |at: usize| words.get(at).map_or("", String::as_str);
    let mut found = Vec::new();
    for (at, current) in words.iter().enumerate() {
        if current == "tls" && word(at + 1) == "as" {
            found.push(at);
        }
        if current != "tls" || word(at + 1) != "::" {
            continue;
        }
        match word(at + 2) {
            "audit" | "*" => found.push(at + 2),
            "{" => {
                let mut depth = 0_usize;
                let mut inner = at + 2;
                while inner < words.len() {
                    match word(inner) {
                        "{" => depth += 1,
                        "}" => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        "audit" | "*" if matches!(word(inner - 1), "{" | ",") => found.push(inner),
                        "self" if word(inner + 1) == "as" => found.push(inner),
                        _ => {}
                    }
                    inner += 1;
                }
            }
            _ => {}
        }
    }
    found
}

/// A Rust file of a member, read.
struct File {
    /// Its path from the repository's root.
    shown: String,
    /// Its path from the member's directory.
    relative: String,
    /// Its words.
    words: Words,
    /// Which of them are test code.
    test: Vec<bool>,
    /// Whether the file says it is test code (`#![cfg(test)]`).
    whole: bool,
    /// Whether the file is test code throughout.
    all_test: bool,
}

impl File {
    /// Each naming of the crates `names` in the file, as a scope's place
    /// among [`FILE_SCOPES`] and a line: test code, code, and a public
    /// declaration's exposure.
    fn namings(&self, names: &BTreeSet<String>) -> Vec<(usize, usize)> {
        let marked = namings(&self.words.words, names).into_iter().map(|index| {
            (
                usize::from(!(self.all_test || self.test[index])),
                self.words.lines[index],
            )
        });
        let exposed = if self.all_test {
            Vec::new()
        } else {
            exposures(&self.words.words, &self.test, names)
        };
        marked
            .chain(
                exposed
                    .into_iter()
                    .map(|index| (2, self.words.lines[index])),
            )
            .collect()
    }
}

/// The directory a file's modules are declared from: its own directory for
/// `lib.rs`, `main.rs` and `mod.rs` (`mod_only`: for `mod.rs` alone), and
/// a directory of its stem's name for any other.
fn declaring(relative: &str, mod_only: bool) -> String {
    let (parent, name) = relative.rsplit_once('/').unwrap_or(("", relative));
    let own = if mod_only {
        name == "mod.rs"
    } else {
        ["lib.rs", "main.rs", "mod.rs"].contains(&name)
    };
    if own {
        parent.to_owned()
    } else {
        joined(parent, name.strip_suffix(".rs").unwrap_or(name))
    }
}

/// `name` in the directory `parent`, which may be the member's own.
fn joined(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}/{name}")
    }
}

/// Every Rust file of the member `crate_name` in `directory`, but a
/// build's own output: read, with its scope; or a finding where it is no
/// Rust the compiler reads.
fn read(sources: &Tree, directory: &str, crate_name: &str) -> Vec<Result<File, Said>> {
    let under = if directory.is_empty() {
        String::new()
    } else {
        format!("{directory}/")
    };
    let mut read: BTreeMap<String, (String, Words, Scopes)> = BTreeMap::new();
    let mut unread = Vec::new();
    let mut declared_test: BTreeSet<String> = BTreeSet::new();
    let places = [under.as_str()];
    for (path, bytes) in sources.under(&places) {
        let relative = &path[under.len()..];
        let parts: Vec<&str> = relative.split('/').collect();
        if !crate::syntax::is_rust(path) || parts[..parts.len() - 1].contains(&"target") {
            continue;
        }
        let tokens = match crate::syntax::lexed(path, bytes, "\u{a7}4") {
            Ok((_, tokens)) => tokens,
            Err(finding) => {
                unread.push(Err(Said::at(path, finding.message)));
                continue;
            }
        };
        let words = Words::of(tokens);
        let scoped = scopes(&words.words);
        let here = declaring(relative, false);
        for (name, test) in &scoped.declared {
            if *test || scoped.whole {
                declared_test.insert(joined(&here, &format!("{name}.rs")));
                declared_test.insert(joined(&here, &format!("{name}/mod.rs")));
            }
        }
        read.insert(relative.to_owned(), (path.to_owned(), words, scoped));
    }
    // A module a test's module declares is a test's too, however deep.
    let mut changed = true;
    while changed {
        changed = false;
        let known: Vec<String> = declared_test
            .iter()
            .filter(|relative| read.contains_key(*relative))
            .cloned()
            .collect();
        for relative in known {
            let here = declaring(&relative, true);
            for (name, _) in &read[&relative].2.declared {
                for child in [
                    joined(&here, &format!("{name}.rs")),
                    joined(&here, &format!("{name}/mod.rs")),
                ] {
                    changed |= declared_test.insert(child);
                }
            }
        }
    }
    let mut found: Vec<Result<File, Said>> = read
        .into_iter()
        .map(|(relative, (shown, words, scoped))| {
            let first = relative.split('/').next().unwrap_or_default();
            let all_test = scoped.whole
                || declared_test.contains(&relative)
                || ["tests", "benches", "examples"].contains(&first)
                || DEVELOPMENT.contains(&crate_name);
            Ok(File {
                shown,
                relative,
                words,
                test: scoped.test,
                whole: scoped.whole,
                all_test,
            })
        })
        .collect();
    found.extend(unread);
    found
}

/// The findings of atomos-cryptography's public API in `directory`: a
/// declaration that hands on a type of the cryptographic crates `names`,
/// the names the policy gave them, but a secret's memory's.
fn policy_api(sources: &Tree, directory: &str, names: &BTreeSet<String>) -> Vec<Said> {
    let mut said = Vec::new();
    for found in read(sources, directory, POLICY) {
        let file = match found {
            Ok(file) => file,
            Err(unread) => {
                said.push(unread);
                continue;
            }
        };
        if !file.relative.starts_with("src/") || file.whole {
            continue;
        }
        let listed: Vec<&str> = names.iter().map(String::as_str).collect();
        for index in exposures(&file.words.words, &file.test, names) {
            said.push(Said::at(
                format!("{}:{}", file.shown, file.words.lines[index]),
                format!(
                    "{POLICY} hands a type of {} to its dependents: wrap it in a type of its own, so \
                     that a crate without a row holds no object of the library",
                    listed.join(", ")
                ),
            ));
        }
    }
    said
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        AUDITOR, Audit, BOUNDARY, CRATES, DEPENDENTS, Declaration, Dependency, EXCEPTIONS, Graph,
        Kind, Node, POLICY, Package, Said, Unread, audit_paths, cryptographic, edges, exceptions,
        items, quoted, unended,
    };
    use crate::Tree;

    /// A package of a scenario: its name, categories and `links`.
    type Described = (&'static str, &'static [&'static str], Option<&'static str>);

    /// An edge of a scenario: the dependent, the package, the name the
    /// dependent calls it by, and its kind, `None` for `normal`.
    type Declared = (
        &'static str,
        &'static str,
        &'static str,
        Option<&'static str>,
    );

    /// A repository of two members, `atomos-x` and the policy, as the
    /// Python audit's breakers laid it: its files, the policy's `lib.rs`,
    /// the two tables, the edges and packages of the main workspace beside
    /// the two members, `openssl` and the policy's edge into it, the fuzz
    /// workspace's where it has one -- and what the Python audit said of
    /// it, the oracle, or why it could not read it, or for what the port
    /// says that it did not, the specification.
    struct Scenario {
        name: &'static str,
        files: &'static [(&'static str, &'static str)],
        policy: &'static str,
        crates: &'static [&'static str],
        rows: &'static [&'static str],
        edges: &'static [Declared],
        packages: &'static [Described],
        fuzz: Option<(&'static [Described], &'static [Declared])>,
        said: Result<&'static [&'static str], &'static str>,
    }

    /// A package as `cargo metadata` describes it, of version 1.
    fn described((name, categories, links): Described, directory: &str) -> Package {
        Package {
            id: name.to_owned(),
            name: name.to_owned(),
            version: "1".to_owned(),
            categories: categories
                .iter()
                .map(|category| (*category).to_owned())
                .collect(),
            links: links.map(str::to_owned),
            directory: directory.to_owned(),
            ..Package::default()
        }
    }

    /// A graph of `packages`, `members` of them, with `declared` edges.
    fn graph(packages: Vec<Package>, members: &[&str], declared: &[Declared]) -> Graph {
        let nodes = packages
            .iter()
            .map(|package| Node {
                id: package.id.clone(),
                dependencies: declared
                    .iter()
                    .filter(|(dependent, ..)| *dependent == package.id)
                    .map(|(_, package, name, kind)| Dependency {
                        package: (*package).to_owned(),
                        name: (*name).to_owned(),
                        kinds: vec![match *kind {
                            None => Kind::Normal,
                            Some("dev") => Kind::Dev,
                            Some(_) => Kind::Build,
                        }],
                    })
                    .collect(),
            })
            .collect();
        Graph {
            packages,
            members: members.iter().map(|member| (*member).to_owned()).collect(),
            nodes,
        }
    }

    /// What the audit says of `scenario`: each finding as the stage says it,
    /// or why it could not read it.
    fn audited(scenario: &Scenario) -> Result<Vec<String>, Unread> {
        audited_shaped(scenario, |_| {})
    }

    /// What the audit says of `scenario`, its member `atomos-x` as `shaped`
    /// declares it: its dependencies and features as its manifest says them.
    fn audited_shaped(
        scenario: &Scenario,
        shaped: impl Fn(&mut Package),
    ) -> Result<Vec<String>, Unread> {
        let mut tree = Tree::new();
        for (path, text) in scenario.files {
            tree.insert(*path, *text);
        }
        tree.insert(EXCEPTIONS, "Self::Ex7 => \"EX-7\",\n");
        tree.insert("crates/atomos-cryptography/src/lib.rs", scenario.policy);
        let table = |rows: &[&str]| rows.iter().flat_map(|row| [*row, "\n"]).collect::<String>();
        tree.insert(CRATES, table(scenario.crates));
        tree.insert(DEPENDENTS, table(scenario.rows));
        let mut packages = vec![
            described(("atomos-x", &[], None), "crates/atomos-x"),
            described((POLICY, &[], None), "crates/atomos-cryptography"),
            described(("openssl", &["cryptography"], None), ""),
        ];
        packages.extend(
            scenario
                .packages
                .iter()
                .map(|package| described(*package, "")),
        );
        shaped(&mut packages[0]);
        let mut declared = vec![(POLICY, "openssl", "openssl", None)];
        declared.extend_from_slice(scenario.edges);
        let main = graph(packages, &["atomos-x", POLICY], &declared);
        let fuzz = scenario
            .fuzz
            .map_or_else(Graph::default, |(described_more, declared)| {
                let mut packages = vec![described(("atomos-fuzz", &[], None), "fuzz")];
                packages.extend(described_more.iter().map(|package| described(*package, "")));
                graph(packages, &["atomos-fuzz"], declared)
            });
        let audit = Audit::read(&tree, &[main, fuzz])?;
        // The driver hands in the places the audit asks for, and no more.
        let places = audit.places();
        let mut sources = Tree::new();
        let asked: Vec<&str> = places.iter().map(String::as_str).collect();
        for (path, bytes) in tree.under(&asked) {
            sources.insert(path, bytes);
        }
        Ok(audit
            .findings(&sources)
            .iter()
            .map(ToString::to_string)
            .collect())
    }

    /// The scenarios: the Python audit's ten breakers, each a way around
    /// the rule the review of decision 0074 named, and its fixed cases'
    /// passers and faults, each with what `ci/cryptography.py` said of it
    /// (run on 2026-12-23 over the same trees and graphs; the record is
    /// measurement's differential, cirust5c).
    const SCENARIOS: &[Scenario] = &[
        Scenario {
            name: "a target's dependency",
            files: &[("crates/atomos-x/src/lib.rs", "")],
            policy: "pub fn f() {}\n",
            crates: &["openssl\tpolicy\tOpenSSL"],
            rows: &[],
            edges: &[("atomos-x", "ring", "ring", None)],
            packages: &[("ring", &[], Some("ring_core_0_17"))],
            fuzz: None,
            said: Ok(&[
                "ci/cryptography-crates.tsv: ring 1 does cryptography and is not listed: list it with its kind and why, or drop what pulls it in",
                "atomos-x/ring: depends on cryptography (normal) outside atomos-cryptography: ask it, or list `dependency\tatomos-x/ring\tnormal` with the item of the phase-2 plan that moves it there",
            ]),
        },
        Scenario {
            name: "a renamed dependency named in code",
            files: &[(
                "crates/atomos-x/src/lib.rs",
                "fn f() { tls::sha::sha1(b\"\"); }\n",
            )],
            policy: "pub fn f() {}\n",
            crates: &["openssl\tpolicy\tOpenSSL"],
            rows: &[
                "dependency\tatomos-x/openssl\tnormal\tphase 2, item 4\tuntil: 2027-03-01\trow: M4.114\twhy",
            ],
            edges: &[("atomos-x", "openssl", "tls", None)],
            packages: &[],
            fuzz: None,
            said: Ok(&[
                "crates/atomos-x/src/lib.rs:1: names cryptography (code) outside atomos-cryptography: ask it, or list `file\tcrates/atomos-x/src/lib.rs\tcode` with the item of the phase-2 plan that moves it there",
            ]),
        },
        Scenario {
            name: "an absolute path",
            files: &[(
                "crates/atomos-x/src/new.rs",
                "fn f() { ::openssl::sha::sha1(b\"\"); }\n",
            )],
            policy: "pub fn f() {}\n",
            crates: &["openssl\tpolicy\tOpenSSL"],
            rows: &[
                "dependency\tatomos-x/openssl\tnormal\tphase 2, item 4\tuntil: 2027-03-01\trow: M4.114\twhy",
            ],
            edges: &[("atomos-x", "openssl", "openssl", None)],
            packages: &[],
            fuzz: None,
            said: Ok(&[
                "crates/atomos-x/src/new.rs:1: names cryptography (code) outside atomos-cryptography: ask it, or list `file\tcrates/atomos-x/src/new.rs\tcode` with the item of the phase-2 plan that moves it there",
            ]),
        },
        Scenario {
            name: "code in a file listed for its tests",
            files: &[(
                "crates/atomos-x/src/lib.rs",
                "fn f() { openssl::sha::sha1(b\"\"); }\n#[cfg(test)]\nmod tests {\n    fn t() { openssl::x(); }\n}\n",
            )],
            policy: "pub fn f() {}\n",
            crates: &["openssl\tpolicy\tOpenSSL"],
            rows: &[
                "dependency\tatomos-x/openssl\tnormal\tphase 2, item 4\tuntil: 2027-03-01\trow: M4.114\twhy",
                "file\tcrates/atomos-x/src/lib.rs\ttest\ttest\twhy",
            ],
            edges: &[("atomos-x", "openssl", "openssl", None)],
            packages: &[],
            fuzz: None,
            said: Ok(&[
                "crates/atomos-x/src/lib.rs:1: is code, wider than its row's test (ci/cryptography-dependents.tsv:2)",
            ]),
        },
        Scenario {
            name: "a dependency's kind widened",
            files: &[("crates/atomos-x/src/lib.rs", "")],
            policy: "pub fn f() {}\n",
            crates: &["openssl\tpolicy\tOpenSSL"],
            rows: &["dependency\tatomos-x/openssl\tdev\ttest\twhy"],
            edges: &[("atomos-x", "openssl", "openssl", None)],
            packages: &[],
            fuzz: None,
            said: Ok(&[
                "atomos-x/openssl: is normal, wider than its row's dev (ci/cryptography-dependents.tsv:1)",
            ]),
        },
        Scenario {
            name: "a transitive crate by its category",
            files: &[("crates/atomos-x/src/lib.rs", "")],
            policy: "pub fn f() {}\n",
            crates: &["openssl\tpolicy\tOpenSSL"],
            rows: &[],
            edges: &[
                ("atomos-x", "web", "web", None),
                ("web", "k512", "k512", None),
            ],
            packages: &[("web", &[], None), ("k512", &["cryptography"], None)],
            fuzz: None,
            said: Ok(&[
                "ci/cryptography-crates.tsv: k512 1 does cryptography and is not listed: list it with its kind and why, or drop what pulls it in",
                "web/k512: depends on cryptography (normal) outside atomos-cryptography: ask it, or list `dependency\tweb/k512\tnormal` with the item of the phase-2 plan that moves it there",
            ]),
        },
        Scenario {
            name: "a transitive pull",
            files: &[("crates/atomos-x/src/lib.rs", "")],
            policy: "pub fn f() {}\n",
            crates: &["openssl\tpolicy\tOpenSSL"],
            rows: &[],
            edges: &[
                ("atomos-x", "client", "client", None),
                ("client", "openssl", "openssl", None),
            ],
            packages: &[("client", &[], None)],
            fuzz: None,
            said: Ok(&[
                "client/openssl: depends on cryptography (normal) outside atomos-cryptography: ask it, or list `dependency\tclient/openssl\tnormal` with the item of the phase-2 plan that moves it there",
            ]),
        },
        Scenario {
            name: "a breach that says it not: a debt without its columns, a grant without its question",
            files: &[("crates/atomos-x/src/lib.rs", "use openssl::sha;\n")],
            policy: "pub fn f() {}\n",
            crates: &["openssl\tpolicy\tOpenSSL", "client-crypto\tnon-security\tC"],
            rows: &[
                "dependency\tatomos-x/openssl\tnormal\tphase 2, item 4\tuntil: 2027-03-01\twhy",
                "file\tcrates/atomos-x/src/lib.rs\tcode\tEX-7\twhy",
                "dependency\tclient/openssl\tnormal\tphase 2, item 4\twhy",
            ],
            edges: &[
                ("atomos-x", "openssl", "openssl", None),
                ("atomos-x", "client", "client", None),
                ("client", "openssl", "openssl", None),
            ],
            packages: &[
                ("client", &[], None),
                ("client-crypto", &["cryptography"], None),
            ],
            fuzz: None,
            said: Ok(&[
                "ci/cryptography-dependents.tsv:1: atomos-x/openssl admits a breach of the one cryptography crate, which phase 2, item 4 ends: it is a debt -- write `until: <YYYY-MM-DD>` and `row: M<milestone>.<item>`, the roadmap row that ends it, before its why (\u{a7}10, C-LISTS-1)",
                "ci/cryptography-dependents.tsv:2: crates/atomos-x/src/lib.rs stands by EX-7, a standing exception: it is the owner's grant -- write `granted: Q-<n>`, the settled question, before its why (\u{a7}10, C-LISTS-1)",
            ]),
        },
        Scenario {
            name: "the policy's public API",
            files: &[("crates/atomos-x/src/lib.rs", "")],
            policy: "pub struct E {\n    pub why: openssl::error::ErrorStack,\n}\n",
            crates: &["openssl\tpolicy\tOpenSSL"],
            rows: &[],
            edges: &[],
            packages: &[],
            fuzz: None,
            said: Ok(&[
                "crates/atomos-cryptography/src/lib.rs:2: atomos-cryptography hands a type of openssl to its dependents: wrap it in a type of its own, so that a crate without a row holds no object of the library",
            ]),
        },
        Scenario {
            name: "an end that is none",
            files: &[("crates/atomos-x/src/lib.rs", "")],
            policy: "pub fn f() {}\n",
            crates: &["openssl\tpolicy\tOpenSSL"],
            rows: &[
                "dependency\tatomos-x/openssl\tnormal\tphase 2, item 40\tuntil: 2027-03-01\trow: M4.114\twhy",
            ],
            edges: &[("atomos-x", "openssl", "openssl", None)],
            packages: &[],
            fuzz: None,
            said: Ok(&["ci/cryptography-dependents.tsv:1: phase 2 has no item 40"]),
        },
        Scenario {
            name: "every naming listed in its scope passes",
            files: &[
                (
                    "crates/atomos-x/src/lib.rs",
                    "use openssl::sha;\n#[cfg(test)]\nmod tests;\n",
                ),
                (
                    "crates/atomos-x/src/tests.rs",
                    "use openssl::x;\nmod deep;\n",
                ),
                ("crates/atomos-x/src/tests/deep.rs", "use openssl::y;\n"),
                ("crates/atomos-x/tests/it.rs", "use openssl::z;\n"),
                ("crates/atomos-x/examples/e.rs", "use openssl::e;\n"),
                ("crates/atomos-x/target/debug/x.rs", "use openssl::t;\n"),
                ("crates/atomos-x/src/plain.rs", "//! Nothing.\n"),
                (
                    "crates/atomos-x/src/whole.rs",
                    "#![cfg(test)]\nuse openssl::w;\n",
                ),
                ("crates/atomos-x/build.rs", "fn main() {}\n"),
            ],
            policy: "//! The policy.\n#![cfg(test)]\npub fn f() -> openssl::X {}\n",
            crates: &["openssl\tpolicy\tOpenSSL"],
            rows: &[
                "dependency\tatomos-x/openssl\tdev\ttest\twhy",
                "file\tcrates/atomos-x/src/lib.rs\tcode\tphase 2, items 2 to 5 and 18\tuntil: 2027-03-01\trow: M4.114\twhy",
                "file\tcrates/atomos-x/src/tests.rs\ttest\ttest\twhy",
                "file\tcrates/atomos-x/src/tests/deep.rs\ttest\ttest\twhy",
                "file\tcrates/atomos-x/tests/it.rs\ttest\ttest\twhy",
                "file\tcrates/atomos-x/examples/e.rs\ttest\ttest\twhy",
                "file\tcrates/atomos-x/src/whole.rs\ttest\ttest\twhy",
            ],
            edges: &[("atomos-x", "openssl", "openssl", Some("dev"))],
            packages: &[],
            fuzz: None,
            said: Ok(&[]),
        },
        Scenario {
            name: "the tables' own faults",
            files: &[("crates/atomos-x/src/lib.rs", "")],
            policy: "pub fn f() {}\n",
            crates: &[
                "# kinds",
                "",
                "openssl\tpolicy\tOpenSSL",
                "openssl\tlegacy\tagain",
                "ring\tpolicy\tR",
            ],
            rows: &[
                "dependency\tatomos-x/openssl\tnormal\tphase 2, items 2 to 5 and 30\tuntil: 2027-03-01\trow: M4.114\twhy",
                "dependency\tatomos-x/openssl\tnormal\tEX-7\tgranted: Q-1\twhy",
                "file\tcrates/atomos-x/src/a.rs\tnormal\tEX-9\tgranted: Q-1\twhy",
                "file\tcrates/atomos-x/src/b.rs\tcode\ttest\twhy",
                "file\tcrates/atomos-x/src/c.rs\ttest\tit's\twhy",
                "file\tcrates/atomos-x/src/d.rs\ttest\tEX-7b\tgranted: Q-1\twhy",
                "dependency\tatomos-x/gone\tdev\taudit\twhy",
                "file\tcrates/atomos-x/src/e.rs\ttest\tphase 2, item 1a\tuntil: 2027-03-01\trow: M4.114\twhy",
                "file\tcrates/atomos-x/src/f.rs\ttest\tsay \"no\"\\\twhy",
            ],
            edges: &[("atomos-x", "openssl", "openssl", None)],
            packages: &[],
            fuzz: None,
            said: Ok(&[
                "ci/cryptography-crates.tsv:4: openssl is listed twice",
                "ci/cryptography-dependents.tsv:1: phase 2 has no item 30",
                "ci/cryptography-dependents.tsv:2: atomos-x/openssl is listed twice",
                "ci/cryptography-dependents.tsv:3: normal is no scope of a file row: test, code, public",
                "ci/cryptography-dependents.tsv:3: EX-9 is no standing exception of policy.rs's",
                "ci/cryptography-dependents.tsv:4: `test` ends test code alone, and the row admits code",
                "ci/cryptography-dependents.tsv:5: \"it's\" is no end: a phase-2 item, EX-n, test, audit or non-security",
                "ci/cryptography-dependents.tsv:6: EX-7b is no standing exception of policy.rs's",
                "ci/cryptography-dependents.tsv:9: 'say \"no\"\\\\' is no end: a phase-2 item, EX-n, test, audit or non-security",
                "ci/cryptography-dependents.tsv:3: the file crates/atomos-x/src/a.rs names cryptography no more: strike the row (the list only shrinks)",
                "ci/cryptography-dependents.tsv:4: the file crates/atomos-x/src/b.rs names cryptography no more: strike the row (the list only shrinks)",
                "ci/cryptography-dependents.tsv:5: the file crates/atomos-x/src/c.rs names cryptography no more: strike the row (the list only shrinks)",
                "ci/cryptography-dependents.tsv:6: the file crates/atomos-x/src/d.rs names cryptography no more: strike the row (the list only shrinks)",
                "ci/cryptography-dependents.tsv:7: the dependency atomos-x/gone names cryptography no more: strike the row (the list only shrinks)",
                "ci/cryptography-dependents.tsv:8: the file crates/atomos-x/src/e.rs names cryptography no more: strike the row (the list only shrinks)",
                "ci/cryptography-dependents.tsv:9: the file crates/atomos-x/src/f.rs names cryptography no more: strike the row (the list only shrinks)",
                "ci/cryptography-crates.tsv:5: ring is in neither lock, or does no cryptography: strike the row",
            ]),
        },
        Scenario {
            name: "a crates row of two fields",
            files: &[],
            policy: "pub fn f() {}\n",
            crates: &["openssl\tpolicy"],
            rows: &[],
            edges: &[],
            packages: &[],
            fuzz: None,
            said: Err(
                "cryptography-crates.tsv:1: a row is 3 fields apart by tabs, the second one of policy, legacy, memory, non-security",
            ),
        },
        Scenario {
            name: "a dependents row of another kind",
            files: &[],
            policy: "pub fn f() {}\n",
            crates: &["openssl\tpolicy\tOpenSSL"],
            rows: &["edge\tx\tdev\ttest\twhy"],
            edges: &[],
            packages: &[],
            fuzz: None,
            said: Err(
                "cryptography-dependents.tsv:1: a row is 5 fields apart by tabs, the first one of dependency, file",
            ),
        },
        Scenario {
            name: "the fuzzer's edges and files are development",
            files: &[
                ("fuzz/targets/t.rs", "use openssl::sha;\n"),
                ("crates/atomos-x/src/lib.rs", ""),
            ],
            policy: "pub fn f() {}\n",
            crates: &[
                "openssl\tpolicy\tOpenSSL",
                "openssl-sys\tpolicy\tsys",
                "zeroize\tmemory\tZ",
            ],
            rows: &[
                "dependency\tatomos-fuzz/openssl\tdev\ttest\twhy",
                "file\tfuzz/targets/t.rs\ttest\ttest\twhy",
            ],
            edges: &[
                ("atomos-x", "zeroize", "zeroize", None),
                ("openssl", "openssl-sys", "ffi", None),
            ],
            packages: &[
                ("zeroize", &[], None),
                ("openssl-sys", &[], Some("OpenSSL")),
            ],
            fuzz: Some((
                &[
                    ("openssl", &["cryptography"], None),
                    ("tokio-openssl-x", &[], None),
                ],
                &[
                    ("atomos-fuzz", "openssl", "openssl", None),
                    ("atomos-fuzz", "openssl", "openssl", Some("build")),
                ],
            )),
            said: Ok(&[
                "ci/cryptography-crates.tsv: tokio-openssl-x 1 does cryptography and is not listed: list it with its kind and why, or drop what pulls it in",
            ]),
        },
        Scenario {
            name: "a public API listed as code",
            files: &[(
                "crates/atomos-x/src/lib.rs",
                "use openssl::x509::X509;\npub fn f() -> X509 { todo!() }\n",
            )],
            policy: "pub fn f() {}\n",
            crates: &["openssl\tpolicy\tOpenSSL"],
            rows: &[
                "dependency\tatomos-x/openssl\tnormal\tphase 2, item 4\tuntil: 2027-03-01\trow: M4.114\twhy",
                "file\tcrates/atomos-x/src/lib.rs\tcode\tphase 2, item 4\tuntil: 2027-03-01\trow: M4.114\twhy",
            ],
            edges: &[("atomos-x", "openssl", "openssl", None)],
            packages: &[],
            fuzz: None,
            said: Ok(&[
                "crates/atomos-x/src/lib.rs:2: is public, wider than its row's code (ci/cryptography-dependents.tsv:2)",
            ]),
        },
    ];

    /// Verifies: REQ-CI-39. Technique: partition. Oracle: specification
    /// (the Python audit's answers, ported finding for finding).
    /// Each way around the rule is found -- a target's dependency, a
    /// renamed one named in code, an absolute path, code in a file listed
    /// for its tests, a kind widened, a transitive crate by its category, a
    /// transitive pull, a breach of atomos's own code that says it not, the
    /// policy handing OpenSSL's type on, an end that is none -- and a tree
    /// whose every naming is listed in its scope passes, in the Python
    /// audit's words and order.
    #[test]
    fn each_way_around_the_rule_is_found_as_the_python_audit_found_it() {
        for scenario in SCENARIOS {
            let said = audited(scenario);
            match scenario.said {
                Ok(wanted) => assert_eq!(
                    said.as_deref().map_err(|unread| unread.0.clone()),
                    Ok(wanted
                        .iter()
                        .map(|line| (*line).to_owned())
                        .collect::<Vec<_>>()
                        .as_slice()),
                    "{}",
                    scenario.name
                ),
                Err(why) => assert_eq!(said, Err(Unread(why.to_owned())), "{}", scenario.name),
            }
        }
    }

    /// Verifies: REQ-CI-39. Technique: partition. Oracle: specification
    /// (decision 0261; `ci/cryptography.py`'s breakers, ported).
    /// The binding is the policy's alone, whatever a row says; the TLS
    /// checker's handshake is the auditor's alone: its feature enabled by a
    /// dependency's features or by a feature of the member's own under the
    /// name it gives the policy, and its module named, are each found.
    #[test]
    fn the_binding_and_the_checker_s_handshake_are_the_policy_s_and_the_auditor_s_alone() {
        let bound = Scenario {
            name: "a dependency on the binding",
            files: &[("crates/atomos-x/src/lib.rs", "")],
            policy: "pub fn f() {}\n",
            crates: &[
                "openssl\tpolicy\tOpenSSL",
                "atomos-openssl\tpolicy\tthe binding",
            ],
            rows: &["dependency\tatomos-x/atomos-openssl\tnormal\taudit\twhy"],
            edges: &[("atomos-x", BOUNDARY, "atomos_openssl", None)],
            packages: &[(BOUNDARY, &["cryptography"], None)],
            fuzz: None,
            said: Ok(&[]),
        };
        let said = audited(&bound).expect("read");
        assert_eq!(
            said[0],
            "atomos-x/atomos-openssl: depends on atomos-openssl (normal): atomos-cryptography \
             alone binds OpenSSL (decision 0261); ask it for what the crate needs"
        );
        assert!(
            !said.iter().any(|line| line.contains("in neither lock")),
            "the binding is cryptographic by its category: {said:?}"
        );
        // Its category is what makes it so, as for every crate: without it,
        // its row is one of no cryptography's.
        let uncategorised = Scenario {
            packages: &[(BOUNDARY, &[], None)],
            ..bound
        };
        assert!(
            audited(&uncategorised).expect("read").contains(
                &"ci/cryptography-crates.tsv:2: atomos-openssl is in neither lock, or does no \
                  cryptography: strike the row"
                    .to_owned()
            ),
            "{:?}",
            audited(&uncategorised)
        );
        let plain = naming(&[("crates/atomos-x/src/lib.rs", "")], &[]);
        let enabled = |shaped: &dyn Fn(&mut Package)| {
            audited_shaped(&plain, shaped)
                .expect("read")
                .iter()
                .any(|line| {
                    line.starts_with(
                        "atomos-x/atomos-cryptography: enables `audit`, the TLS \
                                      checker's handshake",
                    )
                })
        };
        assert!(!enabled(&|_| {}));
        assert!(enabled(&|package| {
            package.dependencies = vec![Declaration {
                name: POLICY.to_owned(),
                rename: None,
                features: vec!["audit".to_owned()],
            }];
        }));
        assert!(enabled(&|package| {
            package.dependencies = vec![Declaration {
                name: POLICY.to_owned(),
                rename: Some("c".to_owned()),
                features: Vec::new(),
            }];
            package
                .features
                .insert("checks".to_owned(), vec!["c?/audit".to_owned()]);
        }));
        // A feature of its own that names another crate's `audit`.
        assert!(!enabled(&|package| {
            package.dependencies = vec![Declaration {
                name: POLICY.to_owned(),
                rename: Some("c".to_owned()),
                features: Vec::new(),
            }];
            package
                .features
                .insert("checks".to_owned(), vec!["other/audit".to_owned()]);
        }));
        let named = naming(
            &[(
                "crates/atomos-x/src/lib.rs",
                "use atomos_cryptography::tls::{self, audit};\n",
            )],
            &[],
        );
        assert!(
            audited(&named).expect("read").contains(
                &"crates/atomos-x/src/lib.rs:1: names atomos-cryptography's tls::audit, the TLS \
                  checker's handshake: atomos-testd alone may (decisions 0074 and 0261)"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-CI-39. Technique: partition. Oracle: specification
    /// (decisions 0074 and 0261).
    /// The auditor, atomos-testd, may name the TLS checker's handshake, and
    /// nothing is said of it; what else it names of cryptography is judged
    /// as any member's naming.
    #[test]
    fn the_auditor_names_the_checker_s_handshake_and_is_judged_for_the_rest() {
        let auditor = naming(
            &[(
                "crates/atomos-x/src/lib.rs",
                "use atomos_cryptography::tls::audit::Met;\nfn f() { openssl::x(); }\n",
            )],
            &[],
        );
        let said = audited_shaped(&auditor, |package| AUDITOR.clone_into(&mut package.name))
            .expect("read");
        assert!(
            !said
                .iter()
                .any(|line| line.contains("names atomos-cryptography's tls::audit")),
            "{said:?}"
        );
        assert!(
            said.iter()
                .any(|line| line.starts_with("crates/atomos-x/src/lib.rs:2")),
            "{said:?}"
        );
    }

    /// Verifies: REQ-CI-39. Technique: partition. Oracle: specification
    /// (`ci/cryptography.py`'s own cases, ported).
    /// `audit` is found under `tls` by a path, in a group, and every way
    /// `tls` could be named past this reading -- renamed or by a glob --
    /// and nowhere else: a binding, a string or a comment is no naming.
    #[test]
    fn the_checker_s_module_is_found_however_tls_is_named() {
        let words = |text: &str| -> Vec<String> {
            let (_, tokens) =
                crate::syntax::lexed("a.rs", text.as_bytes(), "\u{a7}4").expect("lexed");
            super::Words::of(tokens).words
        };
        for (text, named) in [
            ("use atomos_cryptography::tls::audit::Met;", true),
            (
                "let met = atomos_cryptography::tls::audit::handshake(x);",
                true,
            ),
            ("use atomos_cryptography::tls::{self, audit};", true),
            ("use atomos_cryptography::tls::{Client, audit::Met};", true),
            ("use atomos_cryptography::tls::{Client, Server};", false),
            ("use atomos_cryptography::tls as t;", true),
            ("use atomos_cryptography::tls::{self as t, Client};", true),
            ("use atomos_cryptography::tls::*;", true),
            ("use atomos_cryptography::tls::{Client, *};", true),
            ("use atomos_cryptography::tls::{self, Client};", false),
            (
                "use atomos_cryptography::tls::{client::{Client, Server}, audit};",
                true,
            ),
            (
                "use atomos_cryptography::tls::{client::{Client, Server}, Server};",
                false,
            ),
            ("fn f() { let tls = 1; }", false),
            ("fn f() { let audit = tls::Client::machine(); }", false),
            ("const W: &str = \"tls::audit\";", false),
            ("// tls::audit in a comment", false),
        ] {
            assert_eq!(!audit_paths(&words(text)).is_empty(), named, "{text}");
        }
    }

    /// A scenario of `atomos-x` naming `openssl` in `files`, its edge a
    /// normal one, with the rows `rows`.
    fn naming(
        files: &'static [(&'static str, &'static str)],
        rows: &'static [&'static str],
    ) -> Scenario {
        Scenario {
            name: "naming",
            files,
            policy: "pub fn f() {}\n",
            crates: &["openssl\tpolicy\tOpenSSL"],
            rows,
            edges: &[("atomos-x", "openssl", "openssl", None)],
            packages: &[],
            fuzz: None,
            said: Ok(&[]),
        }
    }

    /// Verifies: REQ-CI-39. Technique: fault-injection. Oracle: specification.
    /// Where the Python audit stopped -- a file the compiler
    /// cannot read, a row of no scope compared with what is found -- the
    /// port says what it is and judges the rest: a file it cannot read is a
    /// finding naming it, never a pass.
    #[test]
    fn what_the_python_audit_stopped_at_is_said_and_the_rest_judged() {
        let unread = naming(
            &[("crates/atomos-x/src/lib.rs", "fn f() { openssl::x( }\n")],
            &[
                "dependency\tatomos-x/openssl\tnormal\tphase 2, item 4\tuntil: 2027-03-01\trow: M4.114\twhy",
            ],
        );
        let said = audited(&unread).expect("read");
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with("crates/atomos-x/src/lib.rs: is no Rust the rule can read"),
            "{said:?}"
        );
        // The policy's own file, alike.
        let mut policy = naming(
            &[],
            &[
                "dependency\tatomos-x/openssl\tnormal\tphase 2, item 4\tuntil: 2027-03-01\trow: M4.114\twhy",
            ],
        );
        policy.policy = "pub fn f( {\n";
        let said = audited(&policy).expect("read");
        assert!(
            said[0].starts_with("crates/atomos-cryptography/src/lib.rs: is no Rust"),
            "{said:?}"
        );
        // A row of no scope of its kind, its subject found: the scope is
        // said, and nothing is compared with it.
        let unscoped = naming(
            &[("crates/atomos-x/src/lib.rs", "use openssl::x;\n")],
            &[
                "dependency\tatomos-x/openssl\tnormal\tphase 2, item 4\tuntil: 2027-03-01\trow: M4.114\twhy",
                "file\tcrates/atomos-x/src/lib.rs\twide\tphase 2, item 4\tuntil: 2027-03-01\trow: M4.114\twhy",
            ],
        );
        assert_eq!(
            audited(&unscoped).expect("read"),
            [
                "ci/cryptography-dependents.tsv:2: wide is no scope of a file row: test, code, public"
            ]
        );
    }

    /// Verifies: REQ-CI-39. Technique: fault-injection. Oracle: specification.
    /// What the audit cannot read is no pass: a table or the
    /// policy's exceptions absent from the index, an edge or a member of a
    /// package the graph does not describe.
    #[test]
    fn what_the_audit_cannot_read_stops_it_saying_what() {
        let mut tree = Tree::new();
        assert_eq!(
            Audit::read(&tree, &[]).map(|_| ()),
            Err(Unread(format!(
                "{CRATES} is not in the index, and the audit reads it"
            )))
        );
        tree.insert(CRATES, "");
        tree.insert(DEPENDENTS, "");
        assert_eq!(
            Audit::read(&tree, &[]).map(|_| ()),
            Err(Unread(format!(
                "{EXCEPTIONS} is not in the index, and the audit reads it"
            )))
        );
        tree.insert(EXCEPTIONS, "");
        let package = |id: &str| Package {
            id: id.to_owned(),
            name: id.to_owned(),
            ..Package::default()
        };
        let member = Graph {
            packages: vec![package("a")],
            members: vec!["b".to_owned()],
            nodes: Vec::new(),
        };
        assert_eq!(
            Audit::read(&tree, &[member]).map(|_| ()),
            Err(Unread(
                "the graph's member \"b\" is no package of it".to_owned()
            ))
        );
        for (node, edge) in [("x", "a"), ("a", "x")] {
            let dangling = Graph {
                packages: vec![package("a")],
                members: vec!["a".to_owned()],
                nodes: vec![Node {
                    id: node.to_owned(),
                    dependencies: vec![Dependency {
                        package: edge.to_owned(),
                        name: "a".to_owned(),
                        kinds: vec![Kind::Normal],
                    }],
                }],
            };
            assert_eq!(
                Audit::read(&tree, &[dangling]).map(|_| ()),
                Err(Unread(
                    "the graph names a package \"x\" it does not describe".to_owned()
                ))
            );
        }
    }

    /// Verifies: REQ-CI-39. Technique: partition. Oracle: specification.
    /// The audit asks for the directory of every member -- any may name the
    /// TLS checker's handshake -- but the auditor's, which may, unless it
    /// depends on cryptography itself; for the policy's `src/`; each once,
    /// and for every file where a member is the repository's root.
    #[test]
    fn the_audit_asks_for_the_members_directories_and_the_policy_s_source() {
        let mut tree = Tree::new();
        tree.insert(CRATES, "openssl\tpolicy\tO\n");
        tree.insert(DEPENDENTS, "");
        tree.insert(EXCEPTIONS, "");
        let packages = vec![
            Package {
                id: "r".to_owned(),
                name: "root".to_owned(),
                ..Package::default()
            },
            Package {
                id: "p".to_owned(),
                name: POLICY.to_owned(),
                directory: "crates/atomos-cryptography".to_owned(),
                ..Package::default()
            },
            Package {
                id: "q".to_owned(),
                name: "quiet".to_owned(),
                directory: "crates/quiet".to_owned(),
                ..Package::default()
            },
            Package {
                id: "t".to_owned(),
                name: "atomos-testd".to_owned(),
                directory: "crates/atomos-testd".to_owned(),
                ..Package::default()
            },
            Package {
                id: "o".to_owned(),
                name: "openssl".to_owned(),
                ..Package::default()
            },
        ];
        let graph = Graph {
            packages,
            members: ["r", "p", "q", "t"].map(str::to_owned).to_vec(),
            nodes: vec![Node {
                id: "r".to_owned(),
                dependencies: vec![Dependency {
                    package: "o".to_owned(),
                    name: "openssl".to_owned(),
                    kinds: vec![Kind::Normal, Kind::Normal],
                }],
            }],
        };
        let audit = Audit::read(&tree, &[graph.clone(), graph]).expect("read");
        assert_eq!(
            audit.places(),
            ["", "crates/atomos-cryptography/src/", "crates/quiet/"]
        );
        // A member at the root is read from the root: its file's naming,
        // listed nowhere, is a finding at its path from the root.
        let mut sources = Tree::new();
        sources.insert("src/lib.rs", "use openssl::x;\n");
        assert_eq!(
            audit
                .findings(&sources)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "root/openssl: depends on cryptography (normal) outside atomos-cryptography: ask \
                 it, or list `dependency\troot/openssl\tnormal` with the item of the phase-2 plan \
                 that moves it there",
                "src/lib.rs:1: names cryptography (code) outside atomos-cryptography: ask it, or \
                 list `file\tsrc/lib.rs\tcode` with the item of the phase-2 plan that moves it \
                 there"
            ]
        );
    }

    /// Verifies: REQ-CI-39. Technique: partition. Oracle: specification
    /// (the Python audit's fixed cases). A package is cryptographic by its
    /// category, by a native library's `links` whatever its case, by a
    /// name of the lexicon or by a prefix, and by nothing else.
    #[test]
    fn a_package_is_cryptographic_by_category_native_library_or_name() {
        for (described_package, wanted) in [
            (("openssl", &["cryptography"][..], None), true),
            (("openssl-sys", &[][..], Some("openssl")), true),
            (("k256", &[][..], None), true),
            (("pqcrypto-mlkem", &[][..], None), true),
            (("new-cipher", &["cryptography", "no-std"][..], None), true),
            (("aws-lc-sys", &[][..], Some("aws_lc_0_29_0")), true),
            (("native", &[][..], Some("OpenSSL3")), true),
            (("libz-sys", &["compression"][..], Some("z")), false),
            (("hex", &["encoding"][..], None), false),
            (("short", &[][..], Some("ss")), false),
        ] {
            let (name, categories, links): Described = described_package;
            let package = Package {
                name: name.to_owned(),
                categories: categories
                    .iter()
                    .map(|category| (*category).to_owned())
                    .collect(),
                links: links.map(str::to_owned),
                ..Package::default()
            };
            assert_eq!(cryptographic(&package), wanted, "{name}");
        }
    }

    /// Verifies: REQ-CI-39. Technique: partition. Oracle: specification
    /// (the Python audit's fixed case). An edge is read once for each kind
    /// it is declared under, by the dependent's name for the package, and
    /// the fuzzer's every edge as a development one.
    #[test]
    fn an_edge_is_read_once_a_kind_by_the_name_the_dependent_gives_it() {
        let package = |id: &str, name: &str| Package {
            id: id.to_owned(),
            name: name.to_owned(),
            ..Package::default()
        };
        let graph = Graph {
            packages: vec![
                package("a", "atomos-x"),
                package("o", "openssl"),
                package("f", "atomos-fuzz"),
            ],
            members: vec!["a".to_owned()],
            nodes: vec![
                Node {
                    id: "a".to_owned(),
                    dependencies: vec![Dependency {
                        package: "o".to_owned(),
                        name: "tls".to_owned(),
                        kinds: vec![Kind::Normal, Kind::Dev],
                    }],
                },
                Node {
                    id: "f".to_owned(),
                    dependencies: vec![Dependency {
                        package: "o".to_owned(),
                        name: "openssl".to_owned(),
                        kinds: vec![Kind::Normal],
                    }],
                },
            ],
        };
        let read: Vec<(&str, &str, &str, &str)> = edges(&graph)
            .expect("read")
            .iter()
            .map(|edge| (edge.dependent, edge.package, edge.name, edge.kind.word()))
            .collect();
        assert_eq!(
            read,
            [
                ("atomos-x", "openssl", "tls", "dev"),
                ("atomos-x", "openssl", "tls", "normal"),
                ("atomos-fuzz", "openssl", "openssl", "dev"),
            ]
        );
        assert_eq!(Kind::Build.word(), "build");
    }

    /// Verifies: REQ-CI-39. Technique: partition. Oracle: specification
    /// (the Python audit's fixed cases). A row's end is an item of phase 2,
    /// a standing exception, `test` for test code alone, `audit` or
    /// `non-security`, and each other end is said with what it is.
    #[test]
    fn a_row_s_end_is_an_item_an_exception_or_a_word_of_its_own() {
        let standing: BTreeSet<String> = ["EX-7".to_owned()].into();
        for (ends, scope, wanted) in [
            ("phase 2, items 2 to 5 and 18", "code", None),
            ("phase 2, item 29", "code", Some("phase 2 has no item 29")),
            ("phase 2, item 1a", "code", None),
            (
                "phase 2, items ",
                "code",
                Some(
                    "'phase 2, items ' is no end: a phase-2 item, EX-n, test, audit or non-security",
                ),
            ),
            (
                "phase 2, item X",
                "code",
                Some(
                    "'phase 2, item X' is no end: a phase-2 item, EX-n, test, audit or non-security",
                ),
            ),
            ("EX-7", "code", None),
            (
                "EX-10",
                "code",
                Some("EX-10 is no standing exception of policy.rs's"),
            ),
            (
                "EX-",
                "code",
                Some("'EX-' is no end: a phase-2 item, EX-n, test, audit or non-security"),
            ),
            (
                "test",
                "code",
                Some("`test` ends test code alone, and the row admits code"),
            ),
            ("test", "dev", None),
            ("audit", "code", None),
            (
                "someday",
                "code",
                Some("'someday' is no end: a phase-2 item, EX-n, test, audit or non-security"),
            ),
        ] {
            assert_eq!(unended(ends, scope, &standing).as_deref(), wanted, "{ends}");
        }
        assert_eq!(items("2, 3 and 5 to 8"), ["2", "3", "5", "8"]);
        assert_eq!(items("\u{e9}, 1"), ["\u{e9}", "1"]);
        assert_eq!(
            exceptions(
                "Self::A => \"EX-1\",\nSelf::B => \"EX-2b\",\n=> \"EX-3c\", => \"EX-\" => \"EX-4bb\""
            ),
            ["EX-1".to_owned(), "EX-2b".to_owned()].into()
        );
    }

    /// Verifies: REQ-CI-39. Technique: partition. Oracle: specification
    /// (Python's `repr`, which the audit said an end in). An end is quoted
    /// in single quotes, in double ones where it holds a single quote and no
    /// double one, its backslashes, quotes and control characters escaped.
    #[test]
    fn an_end_is_quoted_as_the_python_audit_quoted_it() {
        for (text, wanted) in [
            ("plain", "'plain'"),
            ("it's", "\"it's\""),
            ("it's \"x\"", "'it\\'s \"x\"'"),
            ("a\\b", "'a\\\\b'"),
            ("\n\r\t\u{1}", "'\\n\\r\\t\\x01'"),
        ] {
            assert_eq!(quoted(text), wanted, "{text}");
        }
    }

    /// Verifies: REQ-CI-39. Technique: partition. Oracle: specification.
    /// A finding is said as its place, a colon and why; what could not be
    /// read, as why.
    #[test]
    fn a_finding_is_said_with_its_place() {
        assert_eq!(
            Said {
                place: "p".to_owned(),
                why: "w".to_owned()
            }
            .to_string(),
            "p: w"
        );
        assert_eq!(Unread("why".to_owned()).to_string(), "why");
    }
}
