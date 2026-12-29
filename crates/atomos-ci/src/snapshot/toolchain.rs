// SPDX-License-Identifier: Apache-2.0

//! The toolchain snapshot's refresh: Rust's current stable release, and
//! the candidate of the next one (decision 0200, Q3; roadmap M0.279).
//!
//! Rust's releases follow a train of six weeks, and the release's own
//! build is published, signed, on `dev-static.rust-lang.org` about two
//! days before its day: the bytes `static.rust-lang.org` publishes then,
//! unless the release team builds it again. So a release need not reach
//! the gates as a red that no commit caused: each refresh records the
//! candidate as `next` beside `stable`, the candidate stage runs the tree
//! under it ahead ([`crate::candidate`]), and on the day the refresh that
//! first sees the release compares its artefacts with the candidate's --
//! the same bytes, and what ran under the candidate counts for the
//! release; other bytes, and the gates run again before the pin moves.
//!
//! Every manifest is believed only as the Rust project signs it (decision
//! 0045, Q-283): fetched with its detached signature, and handed to the
//! engine's own reader, which the driver links none of (decision 0200), as
//! a program of its own -- `cargo xtask rust-release verify`, the copy the jobs'
//! install laid beside the task program, or a checkout's own, built first
//! -- whose one line of JSON names the release ([`Release`]). A stable
//! release older than the newest one recorded is refused: a signed
//! manifest replayed, or a mirror behind, never moves the pin back. The
//! stable releases and their days, and the stamp, are kept after this part
//! by the list of Rust's manifests ([`super::refresh`], [`STABLE`]): this
//! part writes neither, and fails the refresh before them. A candidate
//! refused, or one that cannot be had, is said and changes nothing: the
//! stable release alone decides whether the snapshot is current, so that
//! nothing about a candidate ever turns a gate red before the release.
//!
//! The candidate stage leaves its word in a place of its own beside the
//! snapshot ([`GATED_PLACE`], [`gated_of`]): the digest of the candidate the
//! tree passed under. A pass counts for those bytes alone -- a candidate
//! built again, or a release built again since its candidate, sends the
//! gates again. The refresh reads the word and writes nothing there: on a
//! gate host the stage runs as an account of its own, which reads the
//! snapshot and can write none of it, and the snapshot's account can write
//! nothing of the stage's (CONTRIBUTING §2). A word left for a candidate
//! taken back or released stays, and counts for its bytes alone.
//!
//! The record of every stable release believed is kept beside it
//! ([`BELIEVED`]): the hashes of the artefacts a toolchain of it is made
//! of. Where rustup installs a release on a machine -- the release the
//! tree pins, before a gate runs under it -- what it installed is held to
//! that record ([`as_recorded`]; `cargo xtask validate schedule toolchain-snapshot
//! <release>`): rustup checks each download against the manifest it
//! fetches, over TLS alone, and keeps that manifest beside what it
//! installed, so a toolchain whose kept manifest names the record's hash
//! for each of its artefacts, and no form of download the record does not
//! hold, was downloaded as the bytes the Rust project signed. A
//! release the snapshot keeps no record of -- one that was never the
//! stable release while it refreshed -- is believed from its own
//! manifest and signature first, and kept ([`believed`]).
//!
//! What the refresh says that a person must act on begins with
//! [`ATTENTION`]: a candidate that appeared, one built again, a candidate
//! refused, and the release compared with its candidate.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_cryptography::tls::revocation::Checked;
use atomos_syscall_process::supervision;

use super::{Error, FETCHING, REFRESHING, STABLE, last, version_of, written};
use crate::fetch::{Body, Fetch, fetched};
use crate::process::Program;

/// Where the Rust project publishes its releases: rustup's distribution
/// server, below which `dist/channel-rust-stable.toml` says the stable
/// release and `dist/channel-rust-<version>.toml` is each release's
/// manifest.
pub const RELEASES: &str = "https://static.rust-lang.org";

/// Where the release's own builds are published before their day, signed
/// as the release is: rustup's distribution server for a candidate
/// (`RUSTUP_DIST_SERVER`).
pub const CANDIDATES: &str = "https://dev-static.rust-lang.org";

/// The file the candidate's record is, in the snapshot's place: its
/// [`Release`] as JSON.
pub const NEXT: &str = "next";

/// The directory, in the snapshot's place, that keeps the record of each
/// release believed -- the stable release's at each refresh, and that of
/// each other release a toolchain was held to ([`believed`]) -- a file by
/// its version: its [`Release`] as JSON.
pub const BELIEVED: &str = "believed";

/// The file the candidate stage writes in its place ([`GATED_PLACE`]) when
/// the tree passed under the candidate: the digest of the candidate's
/// manifest, a line.
pub const GATED: &str = "gated";

/// The candidate stage's own place, in rustup's home beside the snapshot's
/// ([`super::Places::of`]): its account's, which the snapshot's account
/// reads.
pub const GATED_PLACE: &str = "atomos-candidate";

/// The candidate stage's word ([`GATED`]) beside the toolchain snapshot at
/// `place`.
#[must_use]
pub fn gated_of(place: &Path) -> PathBuf {
    atomos_syscall_process::replacement::directory_of(place)
        .join(GATED_PLACE)
        .join(GATED)
}

/// The word what the refresh says begins with where a person must act.
pub const ATTENTION: &str = "attention:";

/// The program that holds `cargo xtask rust-release verify`, and the name of the
/// copy the jobs' install lays beside the task program.
pub const VERIFIER: &str = "atomos-manual-build";

/// `cargo xtask rust-release verify` as the copy the jobs' install laid in
/// `libexec` runs it: the scheduled job's, which keeps no checkout.
#[must_use]
pub fn installed(libexec: &Path) -> Verifier {
    Verifier::Built(Program::new(libexec.join(VERIFIER)).args(["rust-release", "verify"]))
}

/// `cargo xtask rust-release verify` as a checkout at `root` runs it:
/// built there first, by cargo.
#[must_use]
pub fn checkout(root: &Path) -> Verifier {
    Verifier::Checkout(Program::cargo().current_dir(root))
}

/// How long building the verifier may take: the engine and its
/// dependencies from nothing, on a laptop's cores.
pub const BUILDING: Duration = Duration::from_hours(1);

/// What believes a release's manifest.
#[derive(Debug, Clone)]
pub enum Verifier {
    /// A program built already: `cargo xtask rust-release verify`, to which
    /// the signature's path, after `--signature`, and the manifest's are
    /// added.
    Built(Program),
    /// A checkout's own, built by this cargo in its working directory
    /// before the refresh asks it.
    Checkout(Program),
}

/// Why the verifier was not built.
#[derive(Debug, thiserror::Error)]
pub enum Unbuilt {
    /// cargo could not be run.
    #[error(transparent)]
    Run(#[from] supervision::Error),
    /// cargo failed.
    #[error("cargo ended with status {status}: {said}")]
    Failed {
        /// Its exit status.
        status: i32,
        /// What it said.
        said: String,
    },
    /// cargo named no program of the verifier's it built.
    #[error("cargo named no program it built")]
    Unnamed,
}

/// The verifier built by `cargo` -- in the product's own debug profile,
/// in its working directory's workspace -- within [`BUILDING`]: the
/// program cargo says it built.
///
/// # Errors
///
/// [`Unbuilt`]: cargo could not be run, failed, or named no program.
pub fn built(cargo: Program) -> Result<PathBuf, Unbuilt> {
    let said = cargo
        .args([
            "build",
            "--quiet",
            "--message-format",
            "json-render-diagnostics",
            "--package",
            VERIFIER,
        ])
        .output(BUILDING)?;
    if !said.exit.success() {
        return Err(Unbuilt::Failed {
            status: said.exit.status(),
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        });
    }
    String::from_utf8_lossy(&said.output)
        .lines()
        .filter_map(|line| atomos_json::from_str::<atomos_json::Value>(line).ok())
        .filter(|message| message["target"]["name"] == VERIFIER)
        .find_map(|message| message["executable"].as_str().map(PathBuf::from))
        .ok_or(Unbuilt::Unnamed)
}

/// The largest manifest fetched: one is under a mebibyte.
const LARGEST_MANIFEST: u64 = 8 << 20;

/// A release, as the verifier says it: what the candidate is recorded by,
/// and the release compared with.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    /// Its version: `1.101.0`.
    pub version: String,
    /// Its version line whole: `1.101.0 (4fe83d837 2026-12-22)`.
    pub said: String,
    /// The SHA-256 of its manifest.
    pub digest: String,
    /// The SHA-256 of every artefact for the GNU target or for every
    /// target, by `<package> <target>`.
    pub artefacts: BTreeMap<String, String>,
}

/// The release `text` says, as the verifier writes one and the candidate's
/// record keeps it: the driver's own copy of the format.
///
/// # Errors
///
/// The text is no such record.
pub fn read(text: &[u8]) -> Result<Release, atomos_json::Error> {
    atomos_json::from_slice(text)
}

/// Where the refresh takes a release from, and what believes it.
#[derive(Debug, Clone)]
pub struct Sources {
    /// What fetches a manifest, its signature and the list of Rust's
    /// manifests: the one HTTPS client, by the driver's policy
    /// ([`atomos_http_agent::policy::DRIVER`]).
    pub client: atomos_https::Client,
    /// What verifies one.
    pub verifier: Verifier,
    /// The distribution server of the releases, below which
    /// `dist/channel-rust-stable.toml` and
    /// `dist/channel-rust-<version>.toml` are.
    pub releases: String,
    /// The distribution server of the candidates, below which
    /// `dist/channel-rust-<version>.toml` is.
    pub candidates: String,
}

impl Sources {
    /// Rust's own, believed by `verifier`, each server's chain judged as
    /// `checked` says: by the run's revocation source
    /// ([`crate::fetch::checked`]).
    #[must_use]
    pub fn rust(verifier: Verifier, checked: Checked) -> Self {
        Self {
            client: atomos_https::Client::new(atomos_http_agent::policy::DRIVER, checked),
            verifier,
            releases: RELEASES.to_owned(),
            candidates: CANDIDATES.to_owned(),
        }
    }
}

/// Where the distribution server `server` has the manifest of `channel`:
/// `stable`, or a release by its version.
#[must_use]
pub fn manifest_at(server: &str, channel: &str) -> String {
    format!("{server}/dist/channel-rust-{channel}.toml")
}

/// The releases that may follow `stable`, in the order they would: its
/// next point release, `1.100.2` after `1.100.1`, which the release team
/// stages on the candidates' server as it does the train's; then the next
/// of the train, its minor version one up, `1.101.0`. None past the range
/// of the numbers, or for a version that is none.
#[must_use]
pub fn next_of(stable: &str) -> Vec<String> {
    let Some([major, minor, patch]) = numbers(stable) else {
        return Vec::new();
    };
    [
        patch
            .checked_add(1)
            .map(|patch| format!("{major}.{minor}.{patch}")),
        minor
            .checked_add(1)
            .map(|minor| format!("{major}.{minor}.0")),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// The three numbers of the release `version`, in their order: none for a
/// version that is none.
fn numbers(version: &str) -> Option<[u64; 3]> {
    let mut parts = version.split('.').map(str::parse::<u64>);
    let (Some(Ok(major)), Some(Ok(minor)), Some(Ok(patch)), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    Some([major, minor, patch])
}

/// Each artefact whose bytes differ between `before` and `after`, said:
/// one's hash then the other's, or that one of them has none. Empty where
/// they are the same release.
#[must_use]
pub fn differing(before: &Release, after: &Release) -> Vec<String> {
    let short = |hash: Option<&String>| {
        hash.map_or_else(|| "none".to_owned(), |hash| hash.chars().take(12).collect())
    };
    let mut names: Vec<&String> = before.artefacts.keys().collect();
    names.extend(after.artefacts.keys());
    names.sort();
    names.dedup();
    names
        .into_iter()
        .filter(|name| before.artefacts.get(*name) != after.artefacts.get(*name))
        .map(|name| {
            format!(
                "{name}: {} then {}",
                short(before.artefacts.get(name)),
                short(after.artefacts.get(name))
            )
        })
        .collect()
}

/// `release`'s record kept in `place`'s [`BELIEVED`], under its version.
///
/// # Errors
///
/// [`Error::Written`]: it could not be written.
fn kept_believed(place: &Path, release: &Release) -> Result<(), Error> {
    let believed = place.join(BELIEVED);
    std::fs::create_dir_all(&believed).map_err(|source| Error::Written {
        path: believed.clone(),
        source,
    })?;
    // A record of strings alone, which JSON always says.
    let text = atomos_json::to_string(release).unwrap_or_default();
    written(&believed.join(&release.version), &format!("{text}\n"))
}

/// The record of Rust's release `version`, as the snapshot in `place`
/// keeps it -- the stable release's, kept by each refresh -- or, where it
/// keeps none that reads, its manifest fetched from `sources`' releases
/// with its signature, believed as every manifest is, and kept: the
/// release, and what is said of where it came from.
///
/// # Errors
///
/// [`Error`]: `version` is no release; the manifest could not be had or
/// believed, or is another release's; or the record could not be kept.
pub fn believed(
    place: &Path,
    sources: &Sources,
    version: &str,
) -> Result<(Release, String), Error> {
    if version_of(version).as_deref() != Some(version) {
        return Err(Error::Unfit(format!("{version:?} is no release of Rust's")));
    }
    let path = place.join(BELIEVED).join(version);
    // A record kept that is not one of this release is said, never passed
    // over: it is replaced only by the release's manifest believed anew.
    let refused = match std::fs::read(&path).map(|text| read(&text)) {
        Err(_) => None,
        Ok(Ok(release)) if release.version == version => {
            return Ok((
                release,
                format!(
                    "the record of Rust {version} the toolchain snapshot keeps, {}",
                    path.display()
                ),
            ));
        }
        Ok(Ok(release)) => Some(format!("it is the record of Rust {}", release.version)),
        Ok(Err(why)) => Some(format!("it does not read as a record: {why}")),
    };
    let scratch = place.join(format!(".believing-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).map_err(|source| Error::Written {
        path: scratch.clone(),
        source,
    })?;
    let url = manifest_at(&sources.releases, version);
    let fetched =
        verifier_of(sources).and_then(|verifier| published(sources, &verifier, &url, &scratch));
    let _ = std::fs::remove_dir_all(&scratch);
    let release = fetched?.ok_or_else(|| Error::Unfit(format!("{url} is not published")))?;
    if release.version != version {
        return Err(Error::Unfit(format!(
            "{url} is the manifest of Rust {}",
            release.version
        )));
    }
    kept_believed(place, &release)?;
    let believed = format!(
        "Rust {version} believed from {url} by its signature, and its record kept in {}",
        path.display()
    );
    Ok((
        release,
        match refused {
            None => believed,
            Some(why) => format!(
                "{ATTENTION} the record kept in {} is refused, {why}; {believed}",
                path.display()
            ),
        },
    ))
}

/// The file in a toolchain rustup installed that records the artefacts it
/// installed, by package and target.
pub const INSTALLED: &str = "lib/rustlib/multirust-config.toml";

/// The file in a toolchain rustup installed that is the manifest it
/// installed from, and checked each download against.
pub const INSTALLED_FROM: &str = "lib/rustlib/multirust-channel-manifest.toml";

/// Why a toolchain rustup installed is not the release recorded.
#[derive(Debug, thiserror::Error)]
pub enum Unmatched {
    /// A file of rustup's could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A file of rustup's is no TOML: what the reader said.
    #[error("{} is no TOML: {said}", path.display())]
    NoToml {
        /// The file.
        path: PathBuf,
        /// What the reader said.
        said: String,
    },
    /// rustup installed another release than the one recorded.
    #[error("rustup installed Rust {installed:?}, not the release recorded, {recorded}")]
    Released {
        /// The release rustup's manifest names.
        installed: String,
        /// The release recorded.
        recorded: String,
    },
    /// rustup's record of the toolchain names no artefact.
    #[error("rustup's record of {} names no artefact", .0.display())]
    Unrecorded(PathBuf),
    /// An artefact installed is not the one recorded.
    #[error("rustup installed other bytes than the release recorded: {}", .0.join("; "))]
    Differing(Vec<String>),
}

/// The file at `path`, read as TOML.
///
/// # Errors
///
/// [`Unmatched::Unread`] or [`Unmatched::NoToml`].
fn table_of(path: &Path) -> Result<toml::Table, Unmatched> {
    std::fs::read_to_string(path)
        .map_err(|source| Unmatched::Unread {
            path: path.to_owned(),
            source,
        })?
        .parse()
        .map_err(|unread: toml::de::Error| Unmatched::NoToml {
            path: path.to_owned(),
            said: unread.message().trim().to_owned(),
        })
}

/// The forms a manifest's target table names an artefact's download in
/// that a record speaks for: gzip's (`url`, `hash`), which rustup takes
/// only where there is no other, and xz's, whose hash the record holds.
/// A form rustup would take before xz -- zstd's, `zst_url` and `zst_hash`
/// -- is one the record cannot vouch for.
pub const DOWNLOADS: [&str; 4] = ["url", "hash", "xz_url", "xz_hash"];

/// The artefacts rustup installed into `toolchain`, as its own record of
/// them says ([`INSTALLED`]), each as `release`'s record names it, by the
/// manifest rustup kept beside them and checked each download against
/// ([`INSTALLED_FROM`]), whose release is the record's: its xz hash the
/// record's, and no form of download named but gzip's and xz's
/// ([`DOWNLOADS`]). How many. rustup takes an artefact only by that
/// manifest's hash of the form it fetched, so a toolchain as recorded is
/// one whose downloads were the bytes the record believed -- as rustup
/// checked them when it installed them, not the files as they are now.
///
/// # Errors
///
/// [`Unmatched`]: a record could not be read, or what differs.
pub fn as_recorded(toolchain: &Path, release: &Release) -> Result<usize, Unmatched> {
    let config = table_of(&toolchain.join(INSTALLED))?;
    let manifest = table_of(&toolchain.join(INSTALLED_FROM))?;
    let installed_release = manifest
        .get("pkg")
        .and_then(|pkg| pkg.get("rust"))
        .and_then(|rust| rust.get("version"))
        .and_then(toml::Value::as_str)
        .unwrap_or_default();
    if installed_release != release.said {
        return Err(Unmatched::Released {
            installed: installed_release.to_owned(),
            recorded: release.said.clone(),
        });
    }
    let installed: Vec<(String, String)> = config
        .get("components")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .map(|component| {
            let word = |key: &str| {
                component
                    .get(key)
                    .and_then(toml::Value::as_str)
                    .unwrap_or_default()
                    .to_owned()
            };
            (word("pkg"), word("target"))
        })
        .collect();
    let mut differing = Vec::new();
    for (package, target) in &installed {
        let table = manifest
            .get("pkg")
            .and_then(|pkg| pkg.get(package))
            .and_then(|package| package.get("target"))
            .and_then(|targets| targets.get(target))
            .and_then(toml::Value::as_table);
        // rustup takes the xz form only where its address stands beside
        // its hash; without it, it takes gzip's, which the record does not
        // hold.
        let hash = table
            .filter(|table| table.contains_key("xz_url"))
            .and_then(|table| table.get("xz_hash"))
            .and_then(toml::Value::as_str);
        let wanted = release.artefacts.get(&format!("{package} {target}"));
        if hash.is_none() || hash != wanted.map(String::as_str) {
            differing.push(format!(
                "{package} {target}: {} installed, {} recorded",
                hash.unwrap_or("none"),
                wanted.map_or("none", String::as_str)
            ));
        }
        let mut unvouched: Vec<&str> = table
            .into_iter()
            .flat_map(toml::Table::keys)
            .map(String::as_str)
            .filter(|key| {
                (key.ends_with("url") || key.ends_with("hash")) && !DOWNLOADS.contains(key)
            })
            .collect();
        unvouched.sort_unstable();
        if !unvouched.is_empty() {
            differing.push(format!(
                "{package} {target}: downloaded by a form the record does not hold ({})",
                unvouched.join(", ")
            ));
        }
    }
    match (installed.len(), differing.is_empty()) {
        (0, _) => Err(Unmatched::Unrecorded(toolchain.to_owned())),
        (count, true) => Ok(count),
        (_, false) => Err(Unmatched::Differing(differing)),
    }
}

/// The candidate recorded in `place`: none where there is no record; a
/// record that does not read is none too, and said.
fn recorded(place: &Path, said: &mut Vec<String>) -> Option<Release> {
    let path = place.join(NEXT);
    let text = std::fs::read(&path).ok()?;
    match read(&text) {
        Ok(release) => Some(release),
        Err(why) => {
            said.push(format!(
                "{} does not read as a candidate's record ({why}): it is replaced",
                path.display()
            ));
            None
        }
    }
}

/// The candidate recorded in `place`, for a run that judges against the
/// snapshot: none where there is none, or none that reads.
#[must_use]
pub fn candidate(place: &Path) -> Option<Release> {
    recorded(place, &mut Vec::new())
}

/// The manifest at `url` and its signature, fetched into `into` by
/// `sources`' client and verified: the release it is of; none where the
/// server says it publishes none (404).
fn published(
    sources: &Sources,
    verifier: &Program,
    url: &str,
    into: &Path,
) -> Result<Option<Release>, Error> {
    let manifest = into.join("channel.toml");
    let signature = into.join("channel.toml.asc");
    for (from, to) in [
        (url.to_owned(), &manifest),
        (format!("{url}.asc"), &signature),
    ] {
        let got = fetched(
            &sources.client,
            &Fetch::new(&from, FETCHING, LARGEST_MANIFEST),
            Body::File(to),
        )
        .map_err(|source| Error::Unfetched {
            what: "a release's manifest",
            address: from.clone(),
            source,
        })?;
        match got.status {
            200 => {}
            404 if *to == manifest => return Ok(None),
            // A manifest published without its signature is no release
            // believed, never one that is not there.
            404 => {
                return Err(Error::Unbelieved(format!(
                    "{url} is published without its signature, {from}: it is not believed"
                )));
            }
            code => {
                return Err(Error::Unfit(format!(
                    "{from} was answered with HTTP status {code}"
                )));
            }
        }
    }
    let said = verifier
        .clone()
        .arg("--signature")
        .arg(&signature)
        .arg(&manifest)
        .output(REFRESHING)
        .map_err(|source| Error::Fetched {
            what: "the verifier's word on a release's manifest",
            source,
        })?;
    if !said.exit.success() {
        // The verifier's words, the files named by where they came from;
        // the signature's first, whose path holds the manifest's.
        let words = last(&said.errors);
        return Err(Error::Unbelieved(
            words
                .strip_prefix("error: ")
                .unwrap_or(&words)
                .replace(&signature.display().to_string(), &format!("{url}.asc"))
                .replace(&manifest.display().to_string(), url),
        ));
    }
    read(&said.output)
        .map(Some)
        .map_err(|why| Error::Unfit(format!("the verifier said no release of {url}: {why}")))
}

/// The toolchain's snapshot in `place` refreshed from `sources`: the
/// stable release believed, and refused where it is older than the newest
/// one the list kept; the candidate after it looked for and recorded; the
/// release compared with the candidate recorded for it. The list's
/// releases and the stamp are [`super::refresh`]'s, after this. What a
/// person is told, a line each.
///
/// # Errors
///
/// The stable release could not be had or believed, or a file not
/// written. Nothing about a candidate fails it.
pub fn refresh(place: &Path, sources: &Sources) -> Result<Vec<String>, Error> {
    std::fs::create_dir_all(place).map_err(|source| Error::Written {
        path: place.to_owned(),
        source,
    })?;
    // One refresh at a time: each may see the release first and remove
    // `next`.
    let _alone = super::adopted::alone(place, super::adopted::REFRESH_WAIT)?;
    let scratch = place.join(format!(".fetching-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).map_err(|source| Error::Written {
        path: scratch.clone(),
        source,
    })?;
    let refreshed = refreshed(place, sources, &scratch);
    let _ = std::fs::remove_dir_all(&scratch);
    refreshed
}

/// The program that verifies a manifest for `sources`: the one built
/// already, or a checkout's own, built first.
///
/// # Errors
///
/// [`Error::Unbuilt`]: the checkout's could not be built.
fn verifier_of(sources: &Sources) -> Result<Program, Error> {
    Ok(match &sources.verifier {
        Verifier::Built(verifier) => verifier.clone(),
        Verifier::Checkout(cargo) => Program::new(built(cargo.clone()).map_err(Error::Unbuilt)?)
            .args(["rust-release", "verify"]),
    })
}

/// [`refresh`], its downloads in `scratch`.
fn refreshed(place: &Path, sources: &Sources, scratch: &Path) -> Result<Vec<String>, Error> {
    let verifier = verifier_of(sources)?;
    let channel = manifest_at(&sources.releases, "stable");
    let stable = published(sources, &verifier, &channel, scratch)?
        .ok_or_else(|| Error::Unfit(format!("{channel} is not published")))?;
    let version = version_of(&stable.version).ok_or_else(|| {
        Error::Unfit(format!(
            "the stable release is {}, no version",
            stable.version
        ))
    })?;
    // The newest stable release the list kept at the refresh before
    // ([`super::releases_of`]): none where it kept none that reads.
    let before = std::fs::read_to_string(place.join(STABLE))
        .ok()
        .and_then(|text| super::releases_of(&text))
        .and_then(|releases| releases.last().map(|newest| newest.version.to_string()));
    if let Some(kept) = before
        .as_deref()
        .map(str::trim)
        .filter(|kept| numbers(&version) < numbers(kept))
    {
        return Err(Error::Unfit(format!(
            "{channel} says Rust {version}, older than the stable release recorded, {kept}: a \
             manifest replayed or a mirror behind is not taken"
        )));
    }
    // Its record before anything else changes: a stable release is never
    // one whose artefacts' hashes the snapshot cannot say, and a refresh
    // that cannot keep it leaves the candidate's record and its pass.
    kept_believed(place, &stable)?;
    let mut said = Vec::new();
    let mut record = recorded(place, &mut said);
    if let Some(candidate) = record.take_if(|candidate| candidate.version == version) {
        let gated = std::fs::read_to_string(gated_of(place)).ok();
        said.push(released(
            &candidate,
            &stable,
            gated.as_deref().map(str::trim),
        ));
        // The record goes with its release; the stage's word is the
        // stage's, and counts for its bytes alone.
        said.extend(removed(&place.join(NEXT)));
    } else if before.as_deref().map(str::trim) != Some(version.as_str()) && before.is_some() {
        said.push(format!(
            "{ATTENTION} Rust {} is the stable release, and no candidate of it was recorded here: \
             no gate ran under it ahead, so the pin commit is gated under the release itself",
            stable.said
        ));
    }
    // Never none: a stable release is at most 32 bytes long
    // (atomos_toolchain_file::is_release), too short for both of its last
    // numbers to be at their top.
    let following = next_of(&version);
    said.extend(looked_for(
        place,
        sources,
        &verifier,
        scratch,
        &following,
        record.as_ref(),
    ));
    Ok(said)
}

/// What is said of the release `stable`, for which `candidate` was
/// recorded, and under which the candidate stage passed where `gated` is
/// its digest: its artefacts the candidate's, or which differ.
fn released(candidate: &Release, stable: &Release, gated: Option<&str>) -> String {
    let differ = differing(candidate, stable);
    let digest: String = candidate.digest.chars().take(12).collect();
    if differ.is_empty() && gated == Some(candidate.digest.as_str()) {
        format!(
            "{ATTENTION} Rust {} is the stable release, every artefact the candidate's \
             ({digest}), and this machine's candidate stage passed under {digest}: what ran \
             under the candidate counts for the release, and the pin commit gated under it lands \
             with the snapshot refreshed on every gate machine, the coordinator's act",
            stable.said
        )
    } else if differ.is_empty() {
        format!(
            "{ATTENTION} Rust {} is the stable release, every artefact the candidate's \
             ({digest}), and this machine records no pass of the candidate stage under \
             {digest}: what ran under the candidate counts only where a gate machine's stage \
             passed under {digest}, and otherwise the gates run under the release before the pin \
             commit lands",
            stable.said
        )
    } else {
        format!(
            "{ATTENTION} Rust {} is the stable release, built again since its candidate ({}): \
             what ran under the candidate does not count, and the gates run again under the \
             release before the pin commit lands",
            stable.said,
            differ.join(", ")
        )
    }
}

/// The candidates of the releases `following`, looked for on the
/// candidates' server in their order, and the first published recorded
/// in `place` against `record`, the one recorded before: what is said of
/// them. None published, the record goes.
fn looked_for(
    place: &Path,
    sources: &Sources,
    verifier: &Program,
    scratch: &Path,
    following: &[String],
    record: Option<&Release>,
) -> Vec<String> {
    let mut said = Vec::new();
    for next in following {
        let url = manifest_at(&sources.candidates, next);
        match published(sources, verifier, &url, scratch) {
            Ok(None) => said.push(format!(
                "no candidate of Rust {next} is published on {}",
                sources.candidates
            )),
            Ok(Some(candidate)) if candidate.version == *next => {
                said.extend(taken(place, sources, &candidate, record));
                return said;
            }
            Ok(Some(candidate)) => {
                said.push(format!(
                    "{ATTENTION} the candidate of Rust {next} is not taken: {url} is the manifest \
                     of {}; {}",
                    candidate.version,
                    kept(record)
                ));
                return said;
            }
            Err(why) => {
                said.push(format!(
                    "{ATTENTION} the candidate of Rust {next} is not taken: {}; {}",
                    atomos_error::said(&why),
                    kept(record)
                ));
                return said;
            }
        }
    }
    // The record of a candidate taken back goes; the stage's word on it
    // counts for its bytes alone.
    said.extend(removed(&place.join(NEXT)));
    said
}

/// `candidate`, published and believed, recorded in `place` against
/// `record`, the one recorded before: what is said of it.
fn taken(
    place: &Path,
    sources: &Sources,
    candidate: &Release,
    record: Option<&Release>,
) -> Vec<String> {
    let path = place.join(NEXT);
    // A record of strings alone, which JSON always says.
    let text = atomos_json::to_string(candidate).unwrap_or_default();
    let said = match record.filter(|record| record.version == candidate.version) {
        Some(record) if record == candidate => format!(
            "the candidate of Rust {} is as recorded ({})",
            candidate.said,
            path.display()
        ),
        Some(record) => format!(
            "{ATTENTION} the candidate of Rust {} was built again ({}): what ran under the one \
             before does not count; cargo xtask test candidate runs the tree under this one",
            candidate.said,
            differing(record, candidate).join(", ")
        ),
        None => format!(
            "{ATTENTION} Rust {} is signed on {}, the release's own build before its day: \
             cargo xtask test candidate runs the tree under it, and the pin commit waits for the \
             release",
            candidate.said, sources.candidates
        ),
    };
    match written(&path, &format!("{text}\n")) {
        Ok(()) => vec![said],
        Err(why) => vec![
            said,
            format!(
                "{ATTENTION} the candidate is not recorded: {}",
                atomos_error::said(&why)
            ),
        ],
    }
}

/// What becomes of the candidate recorded, `record`, when no other is
/// taken.
fn kept(record: Option<&Release>) -> String {
    record.map_or_else(
        || "none is recorded".to_owned(),
        |record| format!("the one recorded, {}, stays", record.said),
    )
}

/// `path` removed, where it is: what is said where it could not be.
fn removed(path: &Path) -> Option<String> {
    match std::fs::remove_file(path) {
        Err(why) if why.kind() != std::io::ErrorKind::NotFound => Some(format!(
            "{ATTENTION} {} could not be removed: {}",
            path.display(),
            atomos_error::said(&why)
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use atomos_testkit::http::{Answer, Asked, Cut};

    use super::{
        ATTENTION, BELIEVED, INSTALLED, INSTALLED_FROM, NEXT, Release, Sources, Verifier,
        as_recorded, believed, differing, next_of, read, refresh,
    };
    use crate::fetch::tests::World;
    use crate::process::Program;
    use crate::snapshot::{Error, STABLE, STAMP};

    /// What the tests' servers answer by.
    type Served = Box<dyn Fn(&Asked<'_>) -> Answer + Send + Sync>;

    /// The answer of the tests' servers to `asked`, from the files below
    /// `server`, each under the path the request asks for: the file, `200`;
    /// none, `404`; a file of its name and `.status` beside it, that
    /// status; one with `.down`, a connection lost on the way -- the
    /// answer's head, then the connection closed before its body.
    fn served(server: &Path, asked: &Asked<'_>) -> Answer {
        let file = server.join(asked.request().target().trim_start_matches('/'));
        let beside = |suffix: &str| {
            let mut name = file.clone().into_os_string();
            name.push(suffix);
            PathBuf::from(name)
        };
        if beside(".down").exists() {
            return Answer::new(200)
                .with_body(vec![0; 8])
                .cut_after(0, Cut::Closed);
        }
        if let Ok(status) = std::fs::read_to_string(beside(".status")) {
            return Answer::new(status.trim().parse().expect("a status"));
        }
        std::fs::read(&file).map_or_else(
            |_| Answer::new(404),
            |bytes| Answer::new(200).with_body(bytes),
        )
    }

    /// The verifier as the tests' own: a manifest whose signature says
    /// `signed` is believed, and said as it is -- the server's manifests
    /// are the releases' records -- and any other refused, in the words of
    /// `cargo xtask rust-release verify`; the signature's path after
    /// `--signature`, and the manifest's last.
    const VERIFIER: &str = r#"#!/bin/bash
manifest=${@: -1} signature=${@: -2:1}
[ "$(cat "$signature")" = signed ] || { echo "error: $manifest is not a release of Rust's as its project signs one: its manifest: a signature by no key of the keyring" >&2; exit 1; }
cat "$manifest"
"#;

    /// cargo as the tests' own: the verifier's build said as cargo says
    /// it, the program it built the tests' verifier; or failed.
    const CARGO: &str = r#"#!/bin/bash
[ -n "$ATOMOS_FIXTURE_UNBUILT" ] && { echo "error: could not compile" >&2; exit 101; }
echo '{"reason":"build-script-executed"}'
[ -n "$ATOMOS_FIXTURE_UNNAMED" ] && exit 0
printf '{"reason":"compiler-artifact","target":{"name":"atomos-manual-build"},"executable":"%s"}\n' "$ATOMOS_FIXTURE_VERIFIER"
"#;

    /// The servers' files, a place and the programs, in a directory of the
    /// test's own; the servers, a world of HTTPS on the loopback answering
    /// from the files ([`served`]): the releases' below `/static.test`, the
    /// candidates' below `/dev-static.test`.
    struct Fixture {
        directory: tempfile::TempDir,
        world: World<Served>,
    }

    impl Fixture {
        fn new() -> Self {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let server = directory.path().join("server");
            let answer: Served = Box::new(move |asked: &Asked<'_>| served(&server, asked));
            let fixture = Self {
                directory,
                world: World::start(answer),
            };
            atomos_testkit::executable::write(fixture.path("verifier"), VERIFIER, 0o755);
            atomos_testkit::executable::write(fixture.path("cargo"), CARGO, 0o755);
            fixture
        }

        fn path(&self, name: &str) -> PathBuf {
            self.directory.path().join(name)
        }

        fn place(&self) -> PathBuf {
            self.path("place")
        }

        /// The releases' distribution server.
        fn releases(&self) -> String {
            self.world.url("/static.test")
        }

        /// The candidates' distribution server.
        fn candidates(&self) -> String {
            self.world.url("/dev-static.test")
        }

        fn sources(&self) -> Sources {
            Sources {
                client: self.world.client.clone(),
                verifier: Verifier::Built(Program::new(self.path("verifier"))),
                releases: self.releases(),
                candidates: self.candidates(),
            }
        }

        /// `said` with the servers' addresses written as the tests name
        /// them, `https://static.test` and `https://dev-static.test`.
        fn named(&self, said: &str) -> String {
            said.replace(&self.candidates(), "https://dev-static.test")
                .replace(&self.releases(), "https://static.test")
        }

        /// Each of `said`, [`named`](Self::named).
        fn named_all(&self, said: &[String]) -> Vec<String> {
            said.iter().map(|line| self.named(line)).collect()
        }

        /// `text` served at `address`: its host's name the first part of
        /// its path, `static.test/dist/...`.
        fn serve(&self, address: &str, text: &str) {
            let path = self.path("server").join(address);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, text).expect("written");
        }

        /// `release` served at `manifest`, signed or not.
        fn publish(&self, manifest: &str, release: &Release, signed: bool) {
            self.serve(
                manifest,
                &atomos_json::to_string(release).expect("a record"),
            );
            self.serve(
                &format!("{manifest}.asc"),
                if signed { "signed" } else { "forged" },
            );
        }

        fn unpublish(&self, manifest: &str) {
            let path = self.path("server").join(manifest);
            let _ = std::fs::remove_file(&path);
        }

        /// The refresh, then the list's part after it as the snapshot's
        /// own refresh takes it ([`listed`](Self::listed)).
        fn refreshed(&self) -> Vec<String> {
            let said = refresh(&self.place(), &self.sources())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            self.listed();
            self.named_all(&said)
        }

        /// What the snapshot's own refresh does after this part
        /// ([`crate::snapshot::refresh`]): the stable release served kept
        /// as the newest the list of Rust's manifests names, in the form
        /// this program writes, and the place stamped.
        fn listed(&self) {
            let served =
                std::fs::read(self.path("server").join(STABLE_AT)).expect("the stable release");
            let stable = super::read(&served).expect("a release's record");
            let releases =
                crate::snapshot::releases_of(&format!("{} 2026-12-22\n", stable.version))
                    .expect("a release and its day");
            crate::snapshot::listed(&self.place(), &releases).expect("listed and stamped");
        }

        fn refused(&self) -> String {
            self.named(&atomos_error::said(
                &refresh(&self.place(), &self.sources()).expect_err("refused"),
            ))
        }

        fn recorded(&self) -> Option<Release> {
            super::candidate(&self.place())
        }

        /// The candidate stage's word that the tree passed under `release`.
        fn gated(&self, release: &Release) {
            let gated = super::gated_of(&self.place());
            std::fs::create_dir_all(gated.parent().expect("its place")).expect("made");
            std::fs::write(gated, format!("{}\n", release.digest)).expect("written");
        }
    }

    const STABLE_AT: &str = "static.test/dist/channel-rust-stable.toml";
    const NEXT_AT: &str = "dev-static.test/dist/channel-rust-1.101.0.toml";
    const POINT_AT: &str = "dev-static.test/dist/channel-rust-1.100.2.toml";

    /// What a refresh says first where the stable release is 1.100.1 and
    /// no point release after it is staged.
    const NO_POINT: &str = "no candidate of Rust 1.100.2 is published on https://dev-static.test";

    /// A release's record: `version`, its rustc's hash of `rustc` and its
    /// standard library's sources' of `a`.
    fn release(version: &str, rustc: char) -> Release {
        Release {
            version: version.to_owned(),
            said: format!("{version} (0123abcde 2026-12-22)"),
            digest: rustc.to_string().repeat(64),
            artefacts: BTreeMap::from([
                (
                    "rustc x86_64-unknown-linux-gnu".to_owned(),
                    rustc.to_string().repeat(64),
                ),
                ("rust-src *".to_owned(), "a".repeat(64)),
            ]),
        }
    }

    /// Verifies: REQ-CI-15. Technique: boundary values over the train --
    /// a point release, a minor release, the top of each number, versions
    /// that are none. Oracle: Rust's release train, a minor version every
    /// six weeks, and point releases between, each staged before its day.
    #[test]
    fn the_releases_that_follow_are_the_next_point_release_then_the_next_minor_one() {
        assert_eq!(next_of("1.100.1"), ["1.100.2", "1.101.0"]);
        assert_eq!(next_of("1.99.0"), ["1.99.1", "1.100.0"]);
        let top = u64::MAX;
        assert_eq!(next_of(&format!("1.{top}.0")), [format!("1.{top}.1")]);
        assert_eq!(next_of(&format!("1.99.{top}")), ["1.100.0"]);
        assert_eq!(next_of(&format!("1.{top}.{top}")), Vec::<String>::new());
        for none in ["1.100", "1.100.1.0", "1.x.0", "", "1.100.-1"] {
            assert_eq!(next_of(none), Vec::<String>::new(), "{none:?}");
        }
    }

    #[test]
    fn two_releases_differ_by_each_artefact_s_bytes() {
        let first = release("1.101.0", 'b');
        assert_eq!(differing(&first, &first.clone()), Vec::<String>::new());
        let mut second = release("1.101.0", 'c');
        second.artefacts.remove("rust-src *");
        second
            .artefacts
            .insert("cargo x86_64-unknown-linux-gnu".to_owned(), "d".repeat(64));
        assert_eq!(
            differing(&first, &second),
            [
                "cargo x86_64-unknown-linux-gnu: none then dddddddddddd",
                "rust-src *: aaaaaaaaaaaa then none",
                "rustc x86_64-unknown-linux-gnu: bbbbbbbbbbbb then cccccccccccc",
            ]
        );
    }

    /// Verifies: REQ-CI-15, REQ-CI-17. Technique: state transition testing
    /// over a release's way through the snapshot -- no candidate, one that
    /// appears, the same again, one built again, one with a wrong
    /// signature, one of another version, the release the candidate's
    /// bytes, the next stable release with none recorded. Oracle:
    /// specification -- roadmap M0.279: `stable` moves only with the
    /// release, a candidate believed only by its signature, a respin sends
    /// the gates again, and nothing about a candidate fails the refresh.
    #[test]
    fn a_release_reaches_the_snapshot_as_its_candidate_first_and_is_compared_with_it() {
        let fixture = Fixture::new();
        let stable = release("1.100.1", 's');
        fixture.publish(STABLE_AT, &stable, true);
        let said =
            fixture.named_all(&refresh(&fixture.place(), &fixture.sources()).expect("refreshed"));
        assert_eq!(said[0], NO_POINT);
        assert_eq!(
            said[1],
            "no candidate of Rust 1.101.0 is published on https://dev-static.test"
        );
        assert_eq!(said.len(), 2, "{said:?}");
        let read = |name: &str| std::fs::read_to_string(fixture.place().join(name)).ok();
        // The releases and the stamp are the list's to keep, after this
        // part.
        assert!(read(STABLE).is_none() && read(STAMP).is_none() && fixture.recorded().is_none());
        fixture.listed();
        // The candidate appears: recorded, the stable release as it was.
        let candidate = release("1.101.0", 'b');
        fixture.publish(NEXT_AT, &candidate, true);
        let said = fixture.refreshed();
        assert_eq!(said[0], NO_POINT);
        assert_eq!(
            said[1],
            format!(
                "{ATTENTION} Rust 1.101.0 (0123abcde 2026-12-22) is signed on https://dev-static.test, \
                 the release's own build before its day: cargo xtask test candidate runs the tree \
                 under it, and the pin commit waits for the release"
            )
        );
        assert_eq!(fixture.recorded().as_ref(), Some(&candidate));
        assert_eq!(read(STABLE).as_deref(), Some("1.100.1 2026-12-22\n"));
        // Nothing red before the release: the stable release is what a
        // run judges the pin by, and the candidate rides beside it.
        let places = crate::snapshot::Places {
            rustup_home: Some(fixture.path("rustup")),
            ..crate::snapshot::Places::default()
        };
        std::fs::create_dir_all(fixture.path("rustup")).expect("made");
        let moved = |from: &std::path::Path, to: &std::path::Path| {
            use atomos_syscall_process::replacement::{Existing, Name, moved};
            moved(Name::path(from), Name::path(to), Existing::Refused)
        };
        moved(
            &fixture.place(),
            &fixture.path("rustup/atomos-toolchain-snapshot"),
        )
        .expect("moved");
        let found = crate::snapshot::Snapshots::found(&places, jiff::Timestamp::now());
        assert_eq!(
            found.toolchain.expect("current").held,
            "1.100.1 2026-12-22\n"
        );
        assert_eq!(found.candidate.as_ref(), Some(&candidate));
        moved(
            &fixture.path("rustup/atomos-toolchain-snapshot"),
            &fixture.place(),
        )
        .expect("moved back");
        // The same again: said, and nothing asked of anyone.
        let said = fixture.refreshed();
        assert!(
            said[1]
                .starts_with("the candidate of Rust 1.101.0 (0123abcde 2026-12-22) is as recorded"),
            "{said:?}"
        );
        // Built again: the gates run again under the new bytes.
        let respun = release("1.101.0", 'c');
        fixture.publish(NEXT_AT, &respun, true);
        let said = fixture.refreshed();
        assert_eq!(
            said[1],
            format!(
                "{ATTENTION} the candidate of Rust 1.101.0 (0123abcde 2026-12-22) was built again \
                 (rustc x86_64-unknown-linux-gnu: bbbbbbbbbbbb then cccccccccccc): what ran under \
                 the one before does not count; cargo xtask test candidate runs the tree under this one"
            )
        );
        assert_eq!(fixture.recorded().as_ref(), Some(&respun));
        // A wrong signature, and a manifest of another release: refused,
        // the record kept, the refresh passed.
        fixture.publish(NEXT_AT, &release("1.101.0", 'f'), false);
        let said = fixture.refreshed();
        assert!(
            said[1].starts_with(&format!(
                "{ATTENTION} the candidate of Rust 1.101.0 is not taken: \
                 https://dev-static.test/dist/channel-rust-1.101.0.toml is not a release of Rust's as \
                 its project signs one: its manifest: a signature by no key of the keyring; the one \
                 recorded, 1.101.0 (0123abcde 2026-12-22), stays"
            )),
            "{said:?}"
        );
        fixture.publish(NEXT_AT, &release("1.102.0", 'f'), true);
        let said = fixture.refreshed();
        assert!(
            said[1].ends_with(
                "channel-rust-1.101.0.toml is the manifest of 1.102.0; the one recorded, 1.101.0 \
                 (0123abcde 2026-12-22), stays"
            ),
            "{said:?}"
        );
        assert_eq!(fixture.recorded().as_ref(), Some(&respun));
        assert_eq!(read(STABLE).as_deref(), Some("1.100.1 2026-12-22\n"));
    }

    /// Verifies: REQ-CI-15. Technique: scenario -- the release its
    /// candidate's bytes, then the next release with no candidate recorded.
    /// Oracle: specification -- roadmap M0.279: what ran under the
    /// candidate counts for the release, and its record goes with it;
    /// REQ-CI-6205: the stage's word is read from a place of the stage's
    /// account, in which the refresh writes nothing.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_release_that_is_its_candidate_s_bytes_counts_and_one_without_a_candidate_is_said() {
        use std::os::unix::fs::PermissionsExt as _;
        let fixture = Fixture::new();
        let read = |name: &str| std::fs::read_to_string(fixture.place().join(name)).ok();
        let respun = release("1.101.0", 'c');
        fixture.publish(STABLE_AT, &release("1.100.1", 's'), true);
        fixture.publish(NEXT_AT, &respun, true);
        fixture.refreshed();
        fixture.gated(&respun);
        // The release, the candidate's bytes, under which the tree passed:
        // what ran under it counts -- read from the stage's own place,
        // which the refresh's account cannot write in.
        let stage = super::gated_of(&fixture.place());
        let stage = stage.parent().expect("its place");
        std::fs::set_permissions(stage, std::fs::Permissions::from_mode(0o555)).expect("read-only");
        fixture.publish(STABLE_AT, &respun, true);
        let said = fixture.refreshed();
        std::fs::set_permissions(stage, std::fs::Permissions::from_mode(0o755))
            .expect("writable again");
        assert!(
            !said
                .iter()
                .any(|line| line.contains("could not be removed")),
            "{said:?}"
        );
        assert_eq!(
            said[0],
            format!(
                "{ATTENTION} Rust 1.101.0 (0123abcde 2026-12-22) is the stable release, every \
                 artefact the candidate's (cccccccccccc), and this machine's candidate stage \
                 passed under cccccccccccc: what ran under the candidate counts for the release, \
                 and the pin commit gated under it lands with the snapshot refreshed on every gate \
                 machine, the coordinator's act"
            )
        );
        assert_eq!(
            said[1..3],
            [
                "no candidate of Rust 1.101.1 is published on https://dev-static.test",
                "no candidate of Rust 1.102.0 is published on https://dev-static.test"
            ]
        );
        assert_eq!(read(STABLE).as_deref(), Some("1.101.0 2026-12-22\n"));
        assert!(
            fixture.recorded().is_none(),
            "the candidate's record goes with its release"
        );
        // The stage's word is the stage's: read, never written, and it
        // counts for its bytes alone.
        assert_eq!(
            std::fs::read_to_string(super::gated_of(&fixture.place())).ok(),
            Some(format!("{}\n", respun.digest))
        );
        // The next release, no candidate of it ever recorded here.
        fixture.publish(STABLE_AT, &release("1.102.0", 'g'), true);
        let said = fixture.refreshed();
        assert!(
            said[0].starts_with(&format!(
                "{ATTENTION} Rust 1.102.0 (0123abcde 2026-12-22) is the stable release, and no \
                 candidate of it was recorded here"
            )),
            "{said:?}"
        );
    }

    /// Verifies: REQ-CI-15. Technique: scenario -- a candidate the tree
    /// passed under, built again, then released as the second build; and
    /// the release built again after its candidate was recorded. Oracle:
    /// specification -- roadmap M0.279: a pass counts for the bytes it ran
    /// under alone, and the gates run again before the pin moves.
    #[test]
    fn a_release_built_again_since_its_candidate_sends_the_gates_again() {
        let fixture = Fixture::new();
        let first = release("1.101.0", 'b');
        fixture.publish(STABLE_AT, &release("1.100.1", 's'), true);
        fixture.publish(NEXT_AT, &first, true);
        fixture.refreshed();
        fixture.gated(&first);
        let respun = release("1.101.0", 'c');
        fixture.publish(NEXT_AT, &respun, true);
        fixture.refreshed();
        fixture.publish(STABLE_AT, &respun, true);
        let said = fixture.refreshed();
        assert_eq!(
            said[0],
            format!(
                "{ATTENTION} Rust 1.101.0 (0123abcde 2026-12-22) is the stable release, every \
                 artefact the candidate's (cccccccccccc), and this machine records no pass of the \
                 candidate stage under cccccccccccc: what ran under the candidate counts only where \
                 a gate machine's stage passed under cccccccccccc, and otherwise the gates run under \
                 the release before the pin commit lands"
            )
        );
        // A release built again since the candidate recorded.
        let fixture = Fixture::new();
        fixture.publish(STABLE_AT, &release("1.100.1", 's'), true);
        fixture.publish(NEXT_AT, &first, true);
        fixture.refreshed();
        fixture.gated(&first);
        fixture.publish(STABLE_AT, &release("1.101.0", 'c'), true);
        let said = fixture.refreshed();
        assert_eq!(
            said[0],
            format!(
                "{ATTENTION} Rust 1.101.0 (0123abcde 2026-12-22) is the stable release, built again \
                 since its candidate (rustc x86_64-unknown-linux-gnu: bbbbbbbbbbbb then \
                 cccccccccccc): what ran under the candidate does not count, and the gates run \
                 again under the release before the pin commit lands"
            )
        );
    }

    /// Verifies: REQ-CI-15. Technique: error guessing -- the stable
    /// release unsigned, unpublished, of no version, answered with a
    /// server's error, said as no record, its connection lost on the way,
    /// its server answering nobody; the verifier not there; a candidate's
    /// connection lost, a record that does not read, a train at its end. Oracle: specification -- the stable release fails
    /// the refresh and leaves the snapshot as it was; nothing about a
    /// candidate fails it.
    #[test]
    fn a_stable_release_not_believed_fails_the_refresh_and_a_candidate_never_does() {
        let fixture = Fixture::new();
        fixture.publish(STABLE_AT, &release("1.100.1", 's'), false);
        assert_eq!(
            fixture.refused(),
            "https://static.test/dist/channel-rust-stable.toml is not a release of Rust's as its \
             project signs one: its manifest: a signature by no key of the keyring"
        );
        assert!(!fixture.place().join(STAMP).exists());
        fixture.unpublish(STABLE_AT);
        assert_eq!(
            fixture.refused(),
            "https://static.test/dist/channel-rust-stable.toml is not published"
        );
        fixture.publish(STABLE_AT, &release("nightly", 's'), true);
        assert_eq!(
            fixture.refused(),
            "the stable release is nightly, no version"
        );
        fixture.serve(STABLE_AT, "{}");
        assert!(fixture.refused().starts_with(
            "the verifier said no release of https://static.test/dist/channel-rust-stable.toml: "
        ),);
        fixture.serve(&format!("{STABLE_AT}.status"), "503");
        assert_eq!(
            fixture.refused(),
            "https://static.test/dist/channel-rust-stable.toml was answered with HTTP status 503"
        );
        fixture.serve(&format!("{STABLE_AT}.down"), "");
        let refused = fixture.refused();
        assert!(
            refused.starts_with(
                "a release's manifest could not be fetched from \
                 https://static.test/dist/channel-rust-stable.toml: its answer was not read"
            ),
            "{refused}"
        );
        // A server nobody answers at: a port held bound and never
        // listening, which refuses for as long as it is held.
        let (_held, refusing) = atomos_testkit::listening::refusing();
        let nowhere = Sources {
            releases: format!("https://localhost:{}", refusing.port()),
            ..fixture.sources()
        };
        let refused = refresh(&fixture.place(), &nowhere).expect_err("nobody answers");
        assert!(
            matches!(
                &refused,
                Error::Unfetched {
                    what: "a release's manifest",
                    source: crate::fetch::Unfetched::Unanswered(_),
                    ..
                }
            ),
            "{}",
            atomos_error::said(&refused)
        );
        std::fs::remove_file(fixture.path(&format!("server/{STABLE_AT}.down"))).expect("removed");
        std::fs::remove_file(fixture.path(&format!("server/{STABLE_AT}.status"))).expect("removed");
        fixture.publish(STABLE_AT, &release("1.100.1", 's'), true);
        let unverified = Sources {
            verifier: Verifier::Built(Program::new(fixture.path("none"))),
            ..fixture.sources()
        };
        let refused = refresh(&fixture.place(), &unverified).expect_err("no verifier");
        assert!(
            atomos_error::said(&refused)
                .starts_with("the verifier's word on a release's manifest could not be fetched: "),
            "{}",
            atomos_error::said(&refused)
        );
        // A candidate out of reach, over a record that does not read.
        std::fs::create_dir_all(fixture.place()).expect("made");
        std::fs::write(fixture.place().join(NEXT), "not JSON").expect("written");
        fixture.serve(&format!("{NEXT_AT}.down"), "");
        let said = fixture.refreshed();
        assert!(
            said[0].starts_with(&format!(
                "{} does not read as a candidate's record (",
                fixture.place().join(NEXT).display()
            )),
            "{said:?}"
        );
        assert_eq!(said[1], NO_POINT);
        assert!(
            said[2].starts_with(&format!(
                "{ATTENTION} the candidate of Rust 1.101.0 is not taken: a release's manifest could \
                 not be fetched from https://dev-static.test/dist/channel-rust-1.101.0.toml: its \
                 answer was not read"
            )) && said[2].ends_with("; none is recorded"),
            "{said:?}"
        );
        assert_eq!(said.len(), 3, "{said:?}");
    }

    /// Technique: error guessing -- the refresh's own scratch directory's
    /// name taken by a file. Oracle: specification -- the refresh's
    /// downloads have nowhere to go, and it fails saying where.
    #[test]
    fn a_scratch_directory_that_cannot_be_made_fails_the_refresh() {
        let fixture = Fixture::new();
        let scratch = fixture
            .place()
            .join(format!(".fetching-{}", std::process::id()));
        std::fs::create_dir_all(fixture.place()).expect("made");
        std::fs::write(&scratch, "a file").expect("written");
        let refused = refresh(&fixture.place(), &fixture.sources()).expect_err("a file");
        assert!(
            matches!(&refused, Error::Written { path, .. } if *path == scratch),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Technique: error guessing -- a place that is a file. Oracle:
    /// specification -- the refresh's downloads have nowhere to go, and it
    /// fails saying where.
    #[test]
    fn a_place_that_cannot_hold_the_downloads_fails_the_refresh() {
        let fixture = Fixture::new();
        std::fs::write(fixture.place(), "a file").expect("written");
        let refused = refresh(&fixture.place(), &fixture.sources()).expect_err("a file");
        assert!(
            matches!(&refused, Error::Written { path, .. } if path.starts_with(fixture.place())),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-CI-15. Technique: scenario -- a signed manifest of an
    /// older release than the one recorded. Oracle: specification -- a
    /// manifest replayed or a mirror behind never moves the pin back.
    #[test]
    fn a_stable_release_older_than_the_one_recorded_is_refused() {
        let fixture = Fixture::new();
        fixture.publish(STABLE_AT, &release("1.100.1", 's'), true);
        fixture.refreshed();
        fixture.publish(STABLE_AT, &release("1.99.0", 's'), true);
        assert_eq!(
            fixture.refused(),
            "https://static.test/dist/channel-rust-stable.toml says Rust 1.99.0, older than the \
             stable release recorded, 1.100.1: a manifest replayed or a mirror behind is not taken"
        );
        assert_eq!(
            std::fs::read_to_string(fixture.place().join(crate::snapshot::STABLE)).ok(),
            Some("1.100.1 2026-12-22\n".to_owned())
        );
    }

    /// Verifies: REQ-CI-15. Technique: scenario -- a checkout's own
    /// verifier, built by cargo before the refresh asks it, and a build
    /// that fails. Oracle: specification -- the release tier believes a
    /// manifest by the checkout's verifier, and a verifier not built is
    /// said as such, not as a manifest refused.
    #[test]
    fn a_checkout_s_verifier_is_built_before_it_is_asked() {
        let fixture = Fixture::new();
        fixture.publish(STABLE_AT, &release("1.100.1", 's'), true);
        let cargo = Program::new(fixture.path("cargo"))
            .env("ATOMOS_FIXTURE_VERIFIER", fixture.path("verifier"));
        let built = Sources {
            verifier: Verifier::Checkout(cargo.clone()),
            ..fixture.sources()
        };
        let said = refresh(&fixture.place(), &built)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            fixture.named(&said[0]),
            NO_POINT,
            "the stable release, 1.100.1, believed"
        );
        let unbuilt = Sources {
            verifier: Verifier::Checkout(cargo.env("ATOMOS_FIXTURE_UNBUILT", "1")),
            ..fixture.sources()
        };
        assert_eq!(
            atomos_error::said(&refresh(&fixture.place(), &unbuilt).expect_err("unbuilt")),
            "the verifier, atomos-manual-build, could not be built: cargo ended with status 101: \
             error: could not compile"
        );
        let unnamed = Program::new(fixture.path("cargo")).env("ATOMOS_FIXTURE_UNNAMED", "1");
        assert!(matches!(
            super::built(unnamed),
            Err(super::Unbuilt::Unnamed)
        ));
        assert!(matches!(
            super::built(Program::new(fixture.path("none"))),
            Err(super::Unbuilt::Run(_))
        ));
    }

    /// Technique: error guessing -- the candidate's record a directory, so
    /// that it can be neither written nor removed. Oracle: specification
    /// -- nothing about a candidate fails the refresh: what could not be
    /// done is said, for a person to act on.
    #[test]
    fn a_record_that_cannot_be_written_or_removed_is_said() {
        let fixture = Fixture::new();
        fixture.publish(STABLE_AT, &release("1.100.1", 's'), true);
        fixture.publish(NEXT_AT, &release("1.101.0", 'b'), true);
        let held = fixture.place().join(NEXT);
        std::fs::create_dir_all(held.join("kept")).expect("made");
        let said = fixture.refreshed();
        assert!(
            said[2].starts_with(&format!("{ATTENTION} the candidate is not recorded: ")),
            "{said:?}"
        );
        fixture.unpublish(NEXT_AT);
        let said = fixture.refreshed();
        assert!(
            said[2].starts_with(&format!(
                "{ATTENTION} {} could not be removed: ",
                held.display()
            )),
            "{said:?}"
        );
        assert_eq!(said.len(), 3, "{said:?}");
    }

    /// Verifies: REQ-CI-15. Technique: scenario -- a point release staged
    /// on the candidates' server beside the train's next release, then
    /// released. Oracle: specification -- a point release reaches the lines
    /// as a planned commit as the train's releases do: its candidate is the
    /// one recorded, the one that follows first, and the release is compared
    /// with it.
    #[test]
    fn a_point_release_is_recorded_as_the_candidate_before_the_next_of_the_train() {
        let fixture = Fixture::new();
        let point = release("1.100.2", 'p');
        fixture.publish(STABLE_AT, &release("1.100.1", 's'), true);
        fixture.publish(POINT_AT, &point, true);
        fixture.publish(NEXT_AT, &release("1.101.0", 'b'), true);
        let said = fixture.refreshed();
        assert!(
            said[0].starts_with(&format!(
                "{ATTENTION} Rust 1.100.2 (0123abcde 2026-12-22) is signed on https://dev-static.test"
            )),
            "{said:?}"
        );
        assert_eq!(fixture.recorded().as_ref(), Some(&point));
        fixture.gated(&point);
        fixture.publish(STABLE_AT, &point, true);
        let said = fixture.refreshed();
        assert!(
            said[0].starts_with(&format!(
                "{ATTENTION} Rust 1.100.2 (0123abcde 2026-12-22) is the stable release, every \
                 artefact the candidate's (pppppppppppp), and this machine's candidate stage \
                 passed under pppppppppppp"
            )),
            "{said:?}"
        );
        // Then the train's next release, staged still: its candidate now.
        assert_eq!(
            said[1],
            "no candidate of Rust 1.100.3 is published on https://dev-static.test"
        );
        assert_eq!(
            fixture.recorded().map(|next| next.version).as_deref(),
            Some("1.101.0")
        );
    }

    /// Verifies: REQ-CI-15. Technique: scenario -- a refresh started while
    /// another holds the snapshot's lock. Oracle: specification -- one
    /// refresh at a time, and none while the candidate stage leaves its
    /// word: the second waits for the lock before it reads or removes
    /// anything, and runs once it is let go.
    #[test]
    fn a_refresh_waits_for_the_one_that_holds_the_snapshot() {
        let fixture = Fixture::new();
        fixture.publish(STABLE_AT, &release("1.100.1", 's'), true);
        std::fs::create_dir_all(fixture.place()).expect("made");
        let held = crate::snapshot::adopted::alone(&fixture.place(), std::time::Duration::ZERO)
            .expect("the lock");
        let (place, sources) = (fixture.place(), fixture.sources());
        let waiting = std::thread::spawn(move || refresh(&place, &sources));
        // While it is held, the lock is no one else's: an ask that does not
        // wait is refused, and the refresh begun has written nothing.
        assert!(
            crate::snapshot::adopted::alone(&fixture.place(), std::time::Duration::ZERO).is_err()
        );
        assert!(!fixture.place().join(STAMP).exists());
        drop(held);
        let said = waiting
            .join()
            .expect("the refresh's thread")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let said = fixture.named_all(&said);
        assert_eq!(said.first().map(String::as_str), Some(NO_POINT), "{said:?}");
    }

    /// The list of Rust's manifests as its server writes it
    /// (`manifests.txt`): two stable releases, a series' manifest and a
    /// nightly's, which the snapshot keeps none of.
    const LIST: &str = "static.rust-lang.org/dist/2025-12-11/channel-rust-1.92.0.toml\n\
                        static.rust-lang.org/dist/2025-12-11/channel-rust-1.92.toml\n\
                        static.rust-lang.org/dist/2025-10-30/channel-rust-1.91.0.toml\n\
                        static.rust-lang.org/dist/2025-12-12/channel-rust-nightly.toml\n";

    /// Where the list is served.
    const LIST_AT: &str = "static.test/manifests.txt";

    /// Verifies: REQ-CI-15. Technique: equivalence partitions over the
    /// servers' answers, the whole of the toolchain's refresh -- the stable
    /// release believed and the list served; the list answered with a
    /// server's error, its connection lost on the way, and one that lists
    /// no release, each after the stable release was believed. Oracle:
    /// specification -- every stable release kept with its day, the
    /// candidate looked for, the stamp written once the list is kept, and
    /// a list not had failing the refresh, saying why, with no stamp and no
    /// releases kept (roadmap M0.279).
    #[test]
    fn the_stable_releases_are_kept_with_their_days_and_a_list_not_had_fails_the_refresh() {
        use crate::snapshot::Kind;
        use crate::snapshot::adopted::Given;
        let fixture = Fixture::new();
        fixture.publish(STABLE_AT, &release("1.92.0", 's'), true);
        let place = fixture.place();
        let refreshed = || {
            crate::snapshot::refresh(
                Kind::Toolchain,
                Some(&place),
                &Given::Recorded,
                &fixture.sources(),
            )
            .map(|said| fixture.named_all(&said))
            .map_err(|refused| fixture.named(&atomos_error::said(&refused)))
        };
        let failures = [
            (
                None,
                "the list of Rust's manifests could not be fetched: https://static.test/manifests.txt \
                 was answered with HTTP status 404",
            ),
            (
                Some((format!("{LIST_AT}.down"), String::new())),
                "the list of Rust's manifests could not be fetched from \
                 https://static.test/manifests.txt: its answer was not read",
            ),
            (
                Some((LIST_AT.to_owned(), "<html>moved</html>\n".to_owned())),
                "the list of Rust's manifests names no stable release",
            ),
        ];
        for (served, wanted) in failures {
            if let Some((at, text)) = &served {
                fixture.serve(at, text);
            }
            let why = refreshed().expect_err("no list");
            assert!(why.contains(wanted), "{wanted}: {why}");
            assert!(
                !place.join(STAMP).exists() && !place.join(STABLE).exists(),
                "{wanted}: nothing kept of the list, nothing stamped"
            );
            if let Some((at, _)) = served {
                fixture.unpublish(&at);
            }
        }
        fixture.serve(LIST_AT, LIST);
        let said = refreshed().unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(
            std::fs::read_to_string(place.join(STABLE)).expect("kept"),
            "1.91.0 2025-10-30\n1.92.0 2025-12-11\n"
        );
        let last = said.last().expect("the stamp said");
        assert!(
            last.starts_with("the toolchain snapshot refreshed at ")
                && last.ends_with(": 2 stable releases, the newest 1.92.0 2025-12-11"),
            "{said:?}"
        );
        assert!(place.join(STAMP).is_file());
        assert!(
            said.iter().any(|line| line
                == "no candidate of Rust 1.93.0 is published on https://dev-static.test"),
            "{said:?}"
        );
        let asked: Vec<String> = fixture.world.server.record(|record| {
            record
                .exchanges
                .iter()
                .map(|exchange| exchange.request.target().to_owned())
                .collect()
        });
        for wanted in [
            "/static.test/dist/channel-rust-stable.toml",
            "/static.test/dist/channel-rust-stable.toml.asc",
            "/dev-static.test/dist/channel-rust-1.93.0.toml",
            "/static.test/manifests.txt",
        ] {
            assert!(
                asked.iter().any(|path| path == wanted),
                "{wanted}: {asked:?}"
            );
        }
    }

    /// The record the snapshot in `place` keeps of `version`, where it
    /// keeps one that reads.
    fn kept(place: &std::path::Path, version: &str) -> Option<Release> {
        std::fs::read(place.join(BELIEVED).join(version))
            .ok()
            .and_then(|text| read(&text).ok())
    }

    /// Verifies: REQ-CI-637. Technique: state transition testing over a
    /// release's record -- kept by the refresh that believed the stable
    /// release, none kept and the release's own manifest believed and
    /// kept, none kept and a manifest refused, a record kept that does not
    /// read or is another release's. Oracle: specification -- a release's
    /// hashes are taken only as the Rust project signs them (Q-283), and a
    /// manifest refused keeps nothing.
    #[test]
    fn a_release_s_record_is_the_one_kept_or_its_own_manifest_believed_and_kept() {
        let fixture = Fixture::new();
        let stable = release("1.100.1", 's');
        fixture.publish(STABLE_AT, &stable, true);
        fixture.refreshed();
        let place = fixture.place();
        assert_eq!(kept(&place, "1.100.1"), Some(stable.clone()));
        // The stable release's record is the one kept: the server serves
        // no `channel-rust-1.100.1.toml`, so a fetch would have failed.
        let (record, said) =
            believed(&place, &fixture.sources(), "1.100.1").expect("the record kept");
        let said = fixture.named(&said);
        assert_eq!(record, stable);
        assert_eq!(
            said,
            format!(
                "the record of Rust 1.100.1 the toolchain snapshot keeps, {}",
                place.join(BELIEVED).join("1.100.1").display()
            )
        );
        // One never the stable release here: its own manifest, believed.
        let older = release("1.99.0", 'o');
        fixture.publish("static.test/dist/channel-rust-1.99.0.toml", &older, true);
        let (record, said) = believed(&place, &fixture.sources(), "1.99.0").expect("believed");
        let said = fixture.named(&said);
        assert_eq!(record, older);
        assert_eq!(
            said,
            format!(
                "Rust 1.99.0 believed from https://static.test/dist/channel-rust-1.99.0.toml by \
                 its signature, and its record kept in {}",
                place.join(BELIEVED).join("1.99.0").display()
            )
        );
        assert_eq!(kept(&place, "1.99.0"), Some(older));
        // A manifest refused, absent or another release's keeps nothing.
        let refused = |version: &str| {
            let why = believed(&place, &fixture.sources(), version)
                .map(|(record, _)| record)
                .expect_err("refused");
            assert_eq!(kept(&place, version), None, "{version}");
            fixture.named(&atomos_error::said(&why))
        };
        fixture.publish(
            "static.test/dist/channel-rust-1.98.0.toml",
            &release("1.98.0", 'f'),
            false,
        );
        assert_eq!(
            refused("1.98.0"),
            "https://static.test/dist/channel-rust-1.98.0.toml is not a release of Rust's as its \
             project signs one: its manifest: a signature by no key of the keyring"
        );
        assert_eq!(
            refused("1.97.0"),
            "https://static.test/dist/channel-rust-1.97.0.toml is not published"
        );
        fixture.serve(
            "static.test/dist/channel-rust-1.94.0.toml",
            &atomos_json::to_string(&release("1.94.0", 'u')).expect("a record"),
        );
        assert_eq!(
            refused("1.94.0"),
            "https://static.test/dist/channel-rust-1.94.0.toml is published without its \
             signature, https://static.test/dist/channel-rust-1.94.0.toml.asc: it is not believed"
        );
        fixture.publish(
            "static.test/dist/channel-rust-1.96.0.toml",
            &release("1.96.1", 'p'),
            true,
        );
        assert_eq!(
            refused("1.96.0"),
            "https://static.test/dist/channel-rust-1.96.0.toml is the manifest of Rust 1.96.1"
        );
        for none in ["stable", "1.96", "../1.96.0"] {
            assert_eq!(
                refused(none),
                format!("{none:?} is no release of Rust's"),
                "{none}"
            );
        }
    }

    /// Verifies: REQ-CI-637. Technique: error guessing -- a record kept
    /// under the release's name that does not read, and one of another
    /// release. Oracle: specification -- detect and warn: the record is
    /// refused and said with `attention:`, and replaced only by the
    /// release's own manifest believed anew.
    #[test]
    fn a_kept_record_not_the_release_s_is_said_and_believed_anew() {
        let fixture = Fixture::new();
        let place = fixture.place();
        std::fs::create_dir_all(place.join(BELIEVED)).expect("made");
        // A record kept that does not read, or is another release's, is
        // believed anew from the release's manifest.
        let point = release("1.95.0", 'q');
        fixture.publish("static.test/dist/channel-rust-1.95.0.toml", &point, true);
        let path = place.join(BELIEVED).join("1.95.0");
        for (wrong, why) in [
            (
                "not JSON".to_owned(),
                "it does not read as a record: expected ident at line 1 column 2",
            ),
            (
                atomos_json::to_string(&release("1.95.1", 'r')).expect("a record"),
                "it is the record of Rust 1.95.1",
            ),
        ] {
            std::fs::write(&path, wrong).expect("written");
            let (record, said) = believed(&place, &fixture.sources(), "1.95.0").expect("believed");
            let said = fixture.named(&said);
            assert_eq!(record, point);
            assert_eq!(
                said,
                format!(
                    "{ATTENTION} the record kept in {} is refused, {why}; Rust 1.95.0 believed \
                     from https://static.test/dist/channel-rust-1.95.0.toml by its signature, and \
                     its record kept in {}",
                    path.display(),
                    path.display()
                )
            );
            assert_eq!(kept(&place, "1.95.0"), Some(point.clone()));
        }
    }

    /// Verifies: REQ-CI-637. Technique: error guessing -- the snapshot's
    /// place under a file, its directory of records a file. Oracle:
    /// specification -- a release believed and not kept fails, and a
    /// refresh that cannot keep the stable release's record changes
    /// nothing: neither `stable` nor the candidate's record and pass.
    #[test]
    fn a_record_that_cannot_be_kept_fails_where_it_was_to_be_kept() {
        let fixture = Fixture::new();
        fixture.publish(STABLE_AT, &release("1.100.1", 's'), true);
        fixture.publish(
            "static.test/dist/channel-rust-1.99.0.toml",
            &release("1.99.0", 'o'),
            true,
        );
        let file = fixture.path("a-file");
        std::fs::write(&file, "x").expect("written");
        let refused = believed(&file, &fixture.sources(), "1.99.0").expect_err("under a file");
        assert!(
            atomos_error::said(&refused).starts_with(&format!(
                "{} could not be written: ",
                file.join(format!(".believing-{}", std::process::id()))
                    .display()
            )),
            "{}",
            atomos_error::said(&refused)
        );
        let place = fixture.place();
        std::fs::create_dir_all(&place).expect("made");
        std::fs::write(place.join(BELIEVED), "a file").expect("written");
        let refused = believed(&place, &fixture.sources(), "1.99.0").expect_err("no records");
        assert!(
            atomos_error::said(&refused).starts_with(&format!(
                "{} could not be written: ",
                place.join(BELIEVED).display()
            )),
            "{}",
            atomos_error::said(&refused)
        );
        // The refresh fails before anything changes: the candidate's
        // record stays (the stage's word is the stage's, never the
        // refresh's to change).
        let candidate = release("1.100.1", 'c');
        std::fs::write(
            place.join(NEXT),
            atomos_json::to_string(&candidate).expect("a record"),
        )
        .expect("written");
        assert!(fixture.refused().starts_with(&format!(
            "{} could not be written: ",
            place.join(BELIEVED).display()
        )));
        assert!(!place.join(STABLE).exists());
        assert!(!place.join(STAMP).exists());
        assert_eq!(fixture.recorded(), Some(candidate));
    }

    /// A toolchain as rustup installs one, in `toolchain`: its record of
    /// the artefacts it installed, `config`, and the manifest it installed
    /// from, of the release `said`, whose xz hash of rustc is all `rustc`
    /// and of the standard library's sources all `a`, as [`release`]'s.
    fn installed(toolchain: &std::path::Path, config: &str, said: &str, rustc: char) {
        std::fs::create_dir_all(toolchain.join("lib/rustlib")).expect("made");
        std::fs::write(toolchain.join(INSTALLED), config).expect("written");
        std::fs::write(
            toolchain.join(INSTALLED_FROM),
            format!(
                "manifest-version = \"2\"\n[pkg.rust]\nversion = \"{said}\"\n\
                 [pkg.rustc.target.x86_64-unknown-linux-gnu]\navailable = true\nxz_url = \"https://static.rust-lang.org/dist/artefact.tar.xz\"\nxz_hash = \"{}\"\n\
                 [pkg.rust-src.target.\"*\"]\navailable = true\nxz_url = \"https://static.rust-lang.org/dist/artefact.tar.xz\"\nxz_hash = \"{}\"\n",
                rustc.to_string().repeat(64),
                "a".repeat(64)
            ),
        )
        .expect("written");
    }

    /// rustup's record of the artefacts it installed: rustc for the GNU
    /// target, and the standard library's sources for every target.
    const CONFIG: &str = "config_version = \"1\"\n\n[[components]]\npkg = \"rust-src\"\n\
                          target = \"*\"\nis_extension = true\n\n[[components]]\npkg = \"rustc\"\n\
                          target = \"x86_64-unknown-linux-gnu\"\nis_extension = false\n";

    /// Verifies: REQ-CI-637. Technique: equivalence partitioning over
    /// rustup's records -- none, one that does not read, one that names no
    /// artefact, an artefact neither names a hash of, one of other bytes,
    /// another release, every artefact the record's. Oracle: specification
    /// -- as recorded only where every artefact rustup installed was taken
    /// by the hash the signed manifest names, and only for the release
    /// recorded.
    #[test]
    fn a_toolchain_is_as_its_release_s_record_artefact_by_artefact() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let toolchain = directory.path();
        let recorded = release("1.101.0", 'b');
        let said = "1.101.0 (0123abcde 2026-12-22)";
        let refused = || {
            as_recorded(toolchain, &recorded)
                .map_err(|error| atomos_error::said(&error))
                .expect_err("refused")
        };
        assert!(
            refused().starts_with(&format!(
                "{} could not be read: ",
                toolchain.join(INSTALLED).display()
            )),
            "{}",
            refused()
        );
        installed(toolchain, "[[components\n", said, 'b');
        assert!(refused().starts_with(&format!(
            "{} is no TOML: ",
            toolchain.join(INSTALLED).display()
        )));
        installed(toolchain, "config_version = \"1\"\n", said, 'b');
        assert_eq!(
            refused(),
            format!(
                "rustup's record of {} names no artefact",
                toolchain.display()
            )
        );
        installed(
            toolchain,
            "[[components]]\npkg = \"cargo\"\ntarget = \"x86_64-unknown-linux-gnu\"\n",
            said,
            'b',
        );
        assert_eq!(
            refused(),
            "rustup installed other bytes than the release recorded: cargo \
             x86_64-unknown-linux-gnu: none installed, none recorded"
        );
        installed(toolchain, CONFIG, said, 'c');
        assert_eq!(
            refused(),
            format!(
                "rustup installed other bytes than the release recorded: rustc \
                 x86_64-unknown-linux-gnu: {} installed, {} recorded",
                "c".repeat(64),
                "b".repeat(64)
            )
        );
        installed(toolchain, CONFIG, "1.101.0 (fedcba987 2026-12-24)", 'b');
        assert_eq!(
            refused(),
            "rustup installed Rust \"1.101.0 (fedcba987 2026-12-24)\", not the release recorded, \
             1.101.0 (0123abcde 2026-12-22)"
        );
        std::fs::write(toolchain.join(INSTALLED_FROM), "[pkg\n").expect("written");
        assert!(refused().starts_with(&format!(
            "{} is no TOML: ",
            toolchain.join(INSTALLED_FROM).display()
        )));
        installed(toolchain, CONFIG, said, 'b');
        assert_eq!(as_recorded(toolchain, &recorded).ok(), Some(2));
    }

    /// Verifies: REQ-CI-637. Technique: equivalence partitioning over what
    /// the record does not speak for -- an artefact of a target it lacks,
    /// one the kept manifest names no hash of, one downloadable in a form
    /// rustup takes before xz. Oracle: specification -- the record vouches
    /// for the GNU target's and every target's artefacts by their xz hash
    /// alone, so nothing else installed passes.
    #[test]
    fn what_the_record_does_not_speak_for_is_never_as_recorded() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let toolchain = directory.path();
        let recorded = release("1.101.0", 'b');
        let said = "1.101.0 (0123abcde 2026-12-22)";
        let refused = || {
            as_recorded(toolchain, &recorded)
                .map_err(|error| atomos_error::said(&error))
                .expect_err("refused")
        };
        // A target the record does not speak for: what rustup installed of
        // it is no artefact the Rust project's signature was read for.
        installed(
            toolchain,
            &format!(
                "{CONFIG}\n[[components]]\npkg = \"rust-std\"\ntarget = \"x86_64-unknown-linux-musl\"\n"
            ),
            said,
            'b',
        );
        std::fs::write(
            toolchain.join(INSTALLED_FROM),
            format!(
                "{}[pkg.rust-std.target.x86_64-unknown-linux-musl]\navailable = true\nxz_url = \"https://static.rust-lang.org/dist/artefact.tar.xz\"\nxz_hash = \"{}\"\n",
                std::fs::read_to_string(toolchain.join(INSTALLED_FROM)).expect("read"),
                "m".repeat(64)
            ),
        )
        .expect("written");
        assert_eq!(
            refused(),
            format!(
                "rustup installed other bytes than the release recorded: rust-std \
                 x86_64-unknown-linux-musl: {} installed, none recorded",
                "m".repeat(64)
            )
        );
        // The kept manifest names no hash of an artefact the record has.
        installed(toolchain, CONFIG, said, 'b');
        let manifest = std::fs::read_to_string(toolchain.join(INSTALLED_FROM)).expect("read");
        std::fs::write(
            toolchain.join(INSTALLED_FROM),
            manifest.replacen(&format!("xz_hash = \"{}\"", "b".repeat(64)), "", 1),
        )
        .expect("written");
        assert_eq!(
            refused(),
            format!(
                "rustup installed other bytes than the release recorded: rustc \
                 x86_64-unknown-linux-gnu: none installed, {} recorded",
                "b".repeat(64)
            )
        );
        // The record's xz hash without its address: rustup takes gzip's
        // download instead, which the record does not hold.
        std::fs::write(
            toolchain.join(INSTALLED_FROM),
            manifest.replacen(
                "xz_url = \"https://static.rust-lang.org/dist/artefact.tar.xz\"\n",
                "url = \"https://elsewhere.test/rustc.tar.gz\"\nhash = \"g\"\n",
                1,
            ),
        )
        .expect("written");
        assert_eq!(
            refused(),
            format!(
                "rustup installed other bytes than the release recorded: rustc \
                 x86_64-unknown-linux-gnu: none installed, {} recorded",
                "b".repeat(64)
            )
        );
        // A form rustup takes before xz, which the record cannot vouch for:
        // the xz hash the record's, and the download another's.
        std::fs::write(
            toolchain.join(INSTALLED_FROM),
            manifest.replacen(
                "[pkg.rustc.target.x86_64-unknown-linux-gnu]\n",
                &format!(
                    "[pkg.rustc.target.x86_64-unknown-linux-gnu]\nzst_url = \"https://elsewhere.test/rustc.tar.zst\"\nzst_hash = \"{}\"\n",
                    "z".repeat(64)
                ),
                1,
            ),
        )
        .expect("written");
        assert_eq!(
            refused(),
            "rustup installed other bytes than the release recorded: rustc \
             x86_64-unknown-linux-gnu: downloaded by a form the record does not hold (zst_hash, \
             zst_url)"
        );
    }

    /// Verifies: REQ-CI-637, REQ-CI-15. Technique: state transition testing
    /// -- a candidate's manifest published without its signature, with no
    /// candidate recorded and with one recorded. Oracle: specification -- a
    /// manifest without its signature is no candidate believed, said as
    /// such, never one that is not published: the record before it stays,
    /// and the refresh, which a candidate never fails, takes the stable
    /// release.
    #[test]
    fn a_candidate_published_without_its_signature_is_said_and_never_taken() {
        let fixture = Fixture::new();
        fixture.publish(STABLE_AT, &release("1.100.1", 's'), true);
        fixture.serve(
            POINT_AT,
            &atomos_json::to_string(&release("1.100.2", 'p')).expect("a record"),
        );
        let unsigned = |kept: &str| {
            format!(
                "{ATTENTION} the candidate of Rust 1.100.2 is not taken: \
                 https://dev-static.test/dist/channel-rust-1.100.2.toml is published without its \
                 signature, https://dev-static.test/dist/channel-rust-1.100.2.toml.asc: it is not \
                 believed; {kept}"
            )
        };
        let said = fixture.refreshed();
        assert_eq!(said[0], unsigned("none is recorded"), "{said:?}");
        assert_eq!(fixture.recorded(), None);
        assert_eq!(
            std::fs::read_to_string(fixture.place().join(STABLE)).ok(),
            Some("1.100.1 2026-12-22\n".to_owned())
        );
        let recorded = release("1.100.2", 'q');
        std::fs::write(
            fixture.place().join(NEXT),
            atomos_json::to_string(&recorded).expect("a record"),
        )
        .expect("written");
        let said = fixture.refreshed();
        assert_eq!(
            said[0],
            unsigned("the one recorded, 1.100.2 (0123abcde 2026-12-22), stays"),
            "{said:?}"
        );
        assert_eq!(fixture.recorded(), Some(recorded));
    }

    /// Verifies: REQ-CI-590 (CONTRIBUTING.md §5d rule 38). Technique:
    /// boundary values of the list of Rust's manifests' bound, the longest
    /// list taken and a byte past it (`atomos_testkit::bound::holds`):
    /// one release's line, then empty lines to the length. Oracle: one as
    /// long as the bound is fetched whole and names its release, and one a
    /// byte longer is refused for its length.
    #[test]
    fn a_list_of_manifests_longer_than_any_is_refused() {
        let fixture = Fixture::new();
        let sources = fixture.sources();
        let line = "static.rust-lang.org/dist/2025-12-11/channel-rust-1.92.0.toml\n";
        let releases = atomos_testkit::bound::holds(
            crate::snapshot::LARGEST_LIST,
            |length| {
                let length = usize::try_from(length).expect("a size");
                fixture.serve(
                    &format!("static.test/{}", crate::snapshot::MANIFESTS),
                    &format!("{line}{}", "\n".repeat(length - line.len())),
                );
                crate::snapshot::stable_releases(&sources)
            },
            |error| {
                matches!(
                    error,
                    Error::Unfetched {
                        source: crate::fetch::Unfetched::Unread(unread),
                        ..
                    } if matches!(**unread, atomos_http_agent::Unread::Oversized { .. })
                )
            },
        );
        assert_eq!(crate::snapshot::said(&releases), "1.92.0 2025-12-11\n");
    }

    /// Verifies: REQ-CI-637 (CONTRIBUTING.md §5d rule 38). Technique:
    /// boundary values of a manifest's bound, the largest manifest taken
    /// and a byte past it (`atomos_testkit::bound::holds`). Oracle: one as
    /// long as the bound is fetched whole and handed to the verifier --
    /// which says it is no release, as it is none -- and one a byte longer
    /// is refused for its length, the verifier never asked.
    #[test]
    fn a_manifest_longer_than_any_is_refused_before_it_is_verified() {
        let fixture = Fixture::new();
        let sources = fixture.sources();
        let manifest = "static.test/dist/channel-rust-1.90.0.toml";
        fixture.serve(&format!("{manifest}.asc"), "signed");
        atomos_testkit::bound::holds(
            super::LARGEST_MANIFEST,
            |length| {
                let length = usize::try_from(length).expect("a size");
                fixture.serve(manifest, &"a".repeat(length));
                match believed(&fixture.place(), &sources, "1.90.0") {
                    Err(Error::Unfit(why))
                        if why.starts_with("the verifier said no release of ") =>
                    {
                        Ok(())
                    }
                    other => other.map(|_| ()),
                }
            },
            |error| {
                matches!(
                    error,
                    Error::Unfetched {
                        source: crate::fetch::Unfetched::Unread(unread),
                        ..
                    } if matches!(**unread, atomos_http_agent::Unread::Oversized { .. })
                )
            },
        );
    }
}
