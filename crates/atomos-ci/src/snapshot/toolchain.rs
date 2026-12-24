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
//! a program of its own -- `cargo xtask rust verify`, the copy the jobs'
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
//! The candidate stage leaves its word beside the record ([`GATED`]): the
//! digest of the candidate the tree passed under. A pass counts for those
//! bytes alone -- a candidate built again, or a release built again since
//! its candidate, sends the gates again.
//!
//! What the refresh says that a person must act on begins with
//! [`ATTENTION`]: a candidate that appeared, one built again, a candidate
//! refused, and the release compared with its candidate.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{Error, REFRESHING, STABLE, last, version_of, written};
use crate::process::{self, Program};

/// Where Rust's stable channel says its release.
pub const CHANNEL: &str = "https://static.rust-lang.org/dist/channel-rust-stable.toml";

/// Where the release's own builds are published before their day, signed
/// as the release is: rustup's distribution server for a candidate
/// (`RUSTUP_DIST_SERVER`).
pub const CANDIDATES: &str = "https://dev-static.rust-lang.org";

/// The file the candidate's record is, in the snapshot's place: its
/// [`Release`] as JSON.
pub const NEXT: &str = "next";

/// The file the candidate stage writes in the snapshot's place when the
/// tree passed under the candidate: the digest of the candidate's
/// manifest, a line.
pub const GATED: &str = "gated";

/// The word what the refresh says begins with where a person must act.
pub const ATTENTION: &str = "attention:";

/// The program that holds `cargo xtask rust verify`, and the name of the
/// copy the jobs' install lays beside the task program.
pub const VERIFIER: &str = "atomos-manual-build";

/// `cargo xtask rust verify` as the copy the jobs' install laid in
/// `libexec` runs it: the scheduled job's, which keeps no checkout.
#[must_use]
pub fn installed(libexec: &Path) -> Verifier {
    Verifier::Built(Program::new(libexec.join(VERIFIER)).args(["rust", "verify"]))
}

/// `cargo xtask rust verify` as a checkout at `root` runs it: built there
/// first, as `cargo xtask rust` builds it, by cargo.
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
    /// A program built already: `cargo xtask rust verify`, to which the
    /// manifest's and its signature's paths are added.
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
    Run(#[from] process::Error),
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
            "--locked",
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
    /// What fetches a manifest: curl.
    pub fetch: Program,
    /// What verifies one.
    pub verifier: Verifier,
    /// Where the stable channel's manifest is.
    pub stable: String,
    /// The distribution server of the candidates, below which
    /// `dist/channel-rust-<version>.toml` is.
    pub candidates: String,
}

impl Sources {
    /// Rust's own, believed by `verifier`.
    #[must_use]
    pub fn rust(verifier: Verifier) -> Self {
        Self {
            fetch: Program::new("curl"),
            verifier,
            stable: CHANNEL.to_owned(),
            candidates: CANDIDATES.to_owned(),
        }
    }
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

/// The manifest at `url` and its signature, fetched into `into` with
/// `sources` and verified: the release it is of; none where the server
/// says it publishes none (404).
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
        let said = sources
            .fetch
            .clone()
            .args([
                "--silent",
                "--show-error",
                "--location",
                "--max-time",
                "120",
                "--max-filesize",
                &LARGEST_MANIFEST.to_string(),
                "--write-out",
                "%{http_code}",
                "--output",
            ])
            .arg(to)
            .arg(&from)
            .output(REFRESHING)
            .map_err(|source| Error::Fetched {
                what: "a release's manifest",
                source,
            })?;
        if !said.exit.success() {
            return Err(Error::Refused {
                what: "a release's manifest",
                said: last(&said.errors),
            });
        }
        match String::from_utf8_lossy(&said.output).trim() {
            "200" => {}
            "404" => return Ok(None),
            code => {
                return Err(Error::Unfit(format!(
                    "{from} was answered with HTTP status {code}"
                )));
            }
        }
    }
    let said = verifier
        .clone()
        .arg(&manifest)
        .arg(&signature)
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
    // One refresh at a time, and none while the candidate stage leaves its
    // word: each may see the release first and remove `next` and `gated`.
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

/// [`refresh`], its downloads in `scratch`.
fn refreshed(place: &Path, sources: &Sources, scratch: &Path) -> Result<Vec<String>, Error> {
    let verifier = match &sources.verifier {
        Verifier::Built(verifier) => verifier.clone(),
        Verifier::Checkout(cargo) => {
            Program::new(built(cargo.clone()).map_err(Error::Unbuilt)?).args(["rust", "verify"])
        }
    };
    let stable = published(sources, &verifier, &sources.stable, scratch)?
        .ok_or_else(|| Error::Unfit(format!("{} is not published", sources.stable)))?;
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
            "{} says Rust {version}, older than the stable release recorded, {kept}: a manifest \
             replayed or a mirror behind is not taken",
            sources.stable
        )));
    }
    let mut said = Vec::new();
    let mut record = recorded(place, &mut said);
    if let Some(candidate) = record.take_if(|candidate| candidate.version == version) {
        let gated = std::fs::read_to_string(place.join(GATED)).ok();
        said.push(released(
            &candidate,
            &stable,
            gated.as_deref().map(str::trim),
        ));
        // The record goes with its release, and the stage's word on it.
        said.extend(removed(&place.join(NEXT)));
        said.extend(removed(&place.join(GATED)));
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
        let url = format!("{}/dist/channel-rust-{next}.toml", sources.candidates);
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
    // The record of a candidate taken back goes, and the stage's word on
    // it.
    said.extend(removed(&place.join(NEXT)));
    said.extend(removed(&place.join(GATED)));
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
             before does not count; cargo xtask ci candidate runs the tree under this one",
            candidate.said,
            differing(record, candidate).join(", ")
        ),
        None => format!(
            "{ATTENTION} Rust {} is signed on {}, the release's own build before its day: \
             cargo xtask ci candidate runs the tree under it, and the pin commit waits for the \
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
    use std::path::PathBuf;

    use super::{ATTENTION, GATED, NEXT, Release, Sources, Verifier, differing, next_of, refresh};
    use crate::process::Program;
    use crate::snapshot::{Error, STABLE, STAMP};

    /// curl as the tests' own: the file the address names below the
    /// server's directory, `ATOMOS_FIXTURE_SERVER`, written where it is
    /// asked and answered 200, or 404 where there is none; a file of the
    /// name with `.down` beside it, a network that is down; with `.status`,
    /// that status.
    const CURL: &str = r#"#!/bin/bash
while [ $# -gt 1 ]; do [ "$1" = --output ] && output=$2; shift; done
file="$ATOMOS_FIXTURE_SERVER/${1#https://}"
[ -e "$file.down" ] && { echo "curl: (6) Could not resolve host" >&2; exit 6; }
[ -e "$file.status" ] && { cat "$file.status"; exit 0; }
[ -e "$file" ] || { printf 404; exit 0; }
cp "$file" "$output" && printf 200
"#;

    /// The verifier as the tests' own: a manifest whose signature says
    /// `signed` is believed, and said as it is -- the server's manifests
    /// are the releases' records -- and any other refused, in the words of
    /// `cargo xtask rust verify`; the two paths its last arguments, after
    /// `rust verify` where it was built from a checkout.
    const VERIFIER: &str = r#"#!/bin/bash
manifest=${@: -2:1} signature=${@: -1}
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

    /// A server, a place and the programs, in a directory of the test's
    /// own.
    struct Fixture {
        directory: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let fixture = Self {
                directory: tempfile::tempdir().expect("a directory of the test's own"),
            };
            atomos_testkit::executable::write(fixture.path("curl"), CURL, 0o755);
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

        fn sources(&self) -> Sources {
            Sources {
                fetch: Program::new(self.path("curl"))
                    .env("ATOMOS_FIXTURE_SERVER", self.path("server")),
                verifier: Verifier::Built(Program::new(self.path("verifier"))),
                stable: "https://static.test/dist/channel-rust-stable.toml".to_owned(),
                candidates: "https://dev-static.test".to_owned(),
            }
        }

        /// `text` served at `address`, below `https://`.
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
            said
        }

        /// What the snapshot's own refresh does after this part
        /// ([`crate::snapshot::refresh`]): the stable release served kept
        /// as the newest the list of Rust's manifests names, and the place
        /// stamped.
        fn listed(&self) {
            let served =
                std::fs::read(self.path("server").join(STABLE_AT)).expect("the stable release");
            let stable = super::read(&served).expect("a release's record");
            std::fs::write(
                self.place().join(STABLE),
                format!("{} 2026-12-22\n", stable.version),
            )
            .expect("written");
            crate::snapshot::stamped(crate::snapshot::Kind::Toolchain, &self.place(), "listed")
                .expect("stamped");
        }

        fn refused(&self) -> String {
            atomos_error::said(&refresh(&self.place(), &self.sources()).expect_err("refused"))
        }

        fn recorded(&self) -> Option<Release> {
            super::candidate(&self.place())
        }

        /// The candidate stage's word that the tree passed under `release`.
        fn gated(&self, release: &Release) {
            std::fs::write(self.place().join(GATED), format!("{}\n", release.digest))
                .expect("written");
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
        let said = refresh(&fixture.place(), &fixture.sources()).expect("refreshed");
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
                 the release's own build before its day: cargo xtask ci candidate runs the tree \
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
                 the one before does not count; cargo xtask ci candidate runs the tree under this one"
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
    /// candidate counts for the release, and its record goes with it.
    #[test]
    fn a_release_that_is_its_candidate_s_bytes_counts_and_one_without_a_candidate_is_said() {
        let fixture = Fixture::new();
        let read = |name: &str| std::fs::read_to_string(fixture.place().join(name)).ok();
        let respun = release("1.101.0", 'c');
        fixture.publish(STABLE_AT, &release("1.100.1", 's'), true);
        fixture.publish(NEXT_AT, &respun, true);
        fixture.refreshed();
        fixture.gated(&respun);
        // The release, the candidate's bytes, under which the tree passed:
        // what ran under it counts.
        fixture.publish(STABLE_AT, &respun, true);
        let said = fixture.refreshed();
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
            fixture.recorded().is_none() && !fixture.place().join(GATED).exists(),
            "the candidate's record goes with its release, and the stage's word on it"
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
    /// release unsigned, unpublished, of no version, out of reach, answered
    /// with a server's error, said as no record; the verifier and curl not
    /// there; a candidate out of reach, a record that does not read, a
    /// train at its end. Oracle: specification -- the stable release fails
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
        assert_eq!(
            fixture.refused(),
            "a release's manifest could not be fetched: curl: (6) Could not resolve host"
        );
        let nowhere = Sources {
            fetch: Program::new(fixture.path("none")),
            ..fixture.sources()
        };
        let refused = refresh(&fixture.place(), &nowhere).expect_err("no curl");
        assert!(
            matches!(
                refused,
                Error::Fetched {
                    what: "a release's manifest",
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
        assert_eq!(
            said[2],
            format!(
                "{ATTENTION} the candidate of Rust 1.101.0 is not taken: a release's manifest could \
                 not be fetched: curl: (6) Could not resolve host; none is recorded"
            )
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
        assert_eq!(said[0], NO_POINT, "the stable release, 1.100.1, believed");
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
        assert_eq!(said.first().map(String::as_str), Some(NO_POINT), "{said:?}");
    }
}
