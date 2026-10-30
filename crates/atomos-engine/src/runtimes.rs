// SPDX-License-Identifier: Apache-2.0

//! The runtimes an app is built and run on, fetched by atomos (Q-168, Q-206).
//!
//! Each is its project's own release, checked before anything of it is used
//! against the project's signing keys, whose fingerprints atomos carries --
//! here, and in [decision 0043](../../../docs/decisions/0043-runtime-signing-keys.md)
//! -- so that a key that changed stops the build rather than being trusted
//! because a release said so. What a project calls its newest release is
//! asked once and pinned in the project's lock file ([`crate::lock`]); a
//! build that finds a pin fetches that release and holds it to the digest
//! the pin names as well as to the signature (§13).
//!
//! A runtime is a tree, by path below its own root, its program under `bin/`
//! -- what an environment puts under `/usr/local`, and the image under
//! `/usr/lib/atomos/runtimes/<runtime>/`:
//!
//! - **Bun** (Q-140, Q-206): its release on GitHub, `bun-linux-x64.zip`, held
//!   to the `SHASUMS256.txt.asc` its maintainers' release key, "Robobun",
//!   signs; the one program inside it is `bin/bun`.
//! - **Node** (Q-206): its newest LTS, as `dist/index.json` says,
//!   `node-v<version>-linux-x64.tar.xz` held to the `SHASUMS256.txt.asc` one
//!   of its releasers' keys signs; its `bin/` and `lib/` -- the program, npm
//!   beside it -- and nothing else of it.

use std::io::Read as _;
use std::time::SystemTime;

use atomos_modulekit::rootfs::{Content, Entry};

use crate::openpgp::{self, Keyring};

/// Fetching a file given where it is and how large it is at most.
pub type Fetch<'a> = dyn Fn(&str, u64) -> Result<Vec<u8>, String> + 'a;

/// What one of a project's releases is, as a pin holds it: its version, and
/// the SHA-256 of the archive it was fetched as.
pub use atomos_modulekit::material::Pinned;

/// The runtimes atomos fetches, by the word a configuration writes.
pub const FETCHED: [&str; 2] = ["bun", "node"];

/// A runtime, fetched and verified: what its pin is, and its files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetched {
    /// The release it is.
    pub pin: Pinned,
    /// Its files, by path below its own root, its program under `bin/`.
    pub files: Vec<(String, Entry)>,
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

/// A runtime's project, as atomos knows it: where its releases are, the
/// keys they are signed with, and the archive for this machine.
struct Project {
    runtime: &'static str,
    /// The key files atomos carries, as the project publishes them.
    keys: &'static [&'static [u8]],
    /// Their fingerprints, which a signature is held to as well as the key
    /// files: a key file replaced by another that also verifies is no key
    /// change atomos would notice otherwise.
    fingerprints: &'static [&'static str],
}

/// Bun's: "Robobun <robobun@oven.sh>", Ed25519, as keys.openpgp.org serves
/// it for that address (decision 0043).
const BUN: Project = Project {
    runtime: "bun",
    keys: &[include_bytes!("../keys/bun.asc")],
    fingerprints: &["F3DCC08A8572C0749B3E18888EAB4D40A7B22B59"],
};

/// Node's: the keys of its active releasers, as its release-keys repository
/// lists them (decision 0043).
const NODE: Project = Project {
    runtime: "node",
    keys: &[
        include_bytes!("../keys/node/108F52B48DB57BB0CC439B2997B01419BD92F80A.asc"),
        include_bytes!("../keys/node/5BE8A3F6C8A5C01D106C0AD820B1A390B168D356.asc"),
        include_bytes!("../keys/node/655F3B5C1FB3FA8D1A0CA6BDE4A7D232B936D2FD.asc"),
        include_bytes!("../keys/node/890C08DB8579162FEE0DF9DB8BEAB4DFCF555EF4.asc"),
        include_bytes!("../keys/node/A363A499291CBBC940DD62E41F10027AF002F8B0.asc"),
        include_bytes!("../keys/node/C82FA3AE1CBEDC6BE46B9360C43CEC45C17AB93C.asc"),
        include_bytes!("../keys/node/CC68F5A3106FF448322E48ED27F5E38D5B0A215F.asc"),
        include_bytes!("../keys/node/DD792F5973C6DE52C432CBDAC77ABFA00DDBF2B7.asc"),
    ],
    fingerprints: &[
        "108F52B48DB57BB0CC439B2997B01419BD92F80A",
        "5BE8A3F6C8A5C01D106C0AD820B1A390B168D356",
        "655F3B5C1FB3FA8D1A0CA6BDE4A7D232B936D2FD",
        "890C08DB8579162FEE0DF9DB8BEAB4DFCF555EF4",
        "A363A499291CBBC940DD62E41F10027AF002F8B0",
        "C82FA3AE1CBEDC6BE46B9360C43CEC45C17AB93C",
        "CC68F5A3106FF448322E48ED27F5E38D5B0A215F",
        "DD792F5973C6DE52C432CBDAC77ABFA00DDBF2B7",
    ],
};

/// Where Bun's releases are, and what GitHub says the newest is.
const BUN_RELEASES: &str = "https://github.com/oven-sh/bun/releases/download";
const BUN_NEWEST: &str = "https://api.github.com/repos/oven-sh/bun/releases/latest";

/// The archive of Bun for this machine, and the program in it.
const BUN_ARCHIVE: &str = "bun-linux-x64.zip";
const BUN_PROGRAM: &str = "bun-linux-x64/bun";

/// Where Node's releases are, and the list of them.
const NODE_RELEASES: &str = "https://nodejs.org/dist";

/// What of Node's archive is the runtime: the program, and npm beside it.
const NODE_KEPT: [&str; 2] = ["bin/", "lib/"];

/// The most a release's archive, its checksums, an answer about releases
/// and a release unpacked may be.
const LARGEST_ARCHIVE: u64 = 256 << 20;
const LARGEST_SUMS: u64 = 1 << 20;
const LARGEST_ANSWER: u64 = 8 << 20;
const LARGEST_UNPACKED: u64 = 1 << 30;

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

/// The project of `runtime`, where atomos fetches it.
fn project(runtime: &str) -> Result<&'static Project, Error> {
    match runtime {
        "bun" => Ok(&BUN),
        "node" => Ok(&NODE),
        _ => Err(Error::Refused {
            runtime: "atomos",
            why: format!("{runtime:?} is no runtime atomos fetches"),
        }),
    }
}

/// The version of `runtime`'s newest release: Bun's as GitHub's
/// `releases/latest` names its tag -- `bun-v1.4.4` is `1.4.4` -- and
/// Node's newest LTS, the first of `dist/index.json` it marks as one.
///
/// # Errors
///
/// [`Error`] where the project does not answer, or answers with no release.
pub fn newest(runtime: &str, fetch: &Fetch<'_>) -> Result<String, Error> {
    let project = project(runtime)?;
    let asked = if project.runtime == "bun" {
        BUN_NEWEST.to_owned()
    } else {
        format!("{NODE_RELEASES}/index.json")
    };
    let answer = fetch(&asked, LARGEST_ANSWER).map_err(|why| Error::Fetching {
        runtime: project.runtime,
        what: "which release is the newest".to_owned(),
        why,
    })?;
    let refused = |why: String| Error::Refused {
        runtime: project.runtime,
        why,
    };
    let version = if project.runtime == "bun" {
        let text = String::from_utf8_lossy(&answer);
        let tag = text
            .split("\"tag_name\"")
            .nth(1)
            .and_then(|rest| rest.split('"').nth(1))
            .ok_or_else(|| refused("GitHub names no tag for its newest release".to_owned()))?;
        tag.strip_prefix("bun-v")
            .ok_or_else(|| refused(format!("{tag:?} is no tag of a release of Bun's")))?
            .to_owned()
    } else {
        newest_lts(&answer).map_err(refused)?
    };
    if version_like(&version) {
        Ok(version)
    } else {
        Err(refused(format!("{version:?} is no version")))
    }
}

/// The newest LTS in Node's list of releases: the first it marks as one.
fn newest_lts(index: &[u8]) -> Result<String, String> {
    let releases: Vec<serde_json::Value> = serde_json::from_slice(index)
        .map_err(|error| format!("its list of releases does not read: {error}"))?;
    releases
        .iter()
        .find(|release| release.get("lts").is_some_and(serde_json::Value::is_string))
        .and_then(|release| release.get("version")?.as_str())
        .and_then(|version| version.strip_prefix('v'))
        .map(str::to_owned)
        .ok_or_else(|| "its list of releases names no LTS".to_owned())
}

/// Where a release's checksums and archive are, and the archive's name.
fn release_files(project: &Project, version: &str) -> (String, String) {
    if project.runtime == "bun" {
        (
            format!("{BUN_RELEASES}/bun-v{version}"),
            BUN_ARCHIVE.to_owned(),
        )
    } else {
        (
            format!("{NODE_RELEASES}/v{version}"),
            format!("node-v{version}-linux-x64.tar.xz"),
        )
    }
}

/// What `runtime`'s release `version` is pinned as, from its checksums
/// alone -- verified at `now` against its project's keys -- without fetching
/// its archive: what a build that finds no pin writes into the lock file.
///
/// # Errors
///
/// [`Error`] where the checksums cannot be fetched, are not signed by one of
/// the project's keys, or name no archive for this machine.
pub fn pin(
    runtime: &str,
    version: &str,
    fetch: &Fetch<'_>,
    now: SystemTime,
) -> Result<Pinned, Error> {
    let project = project(runtime)?;
    let refused = |why: String| Error::Refused {
        runtime: project.runtime,
        why,
    };
    if !version_like(version) {
        return Err(refused(format!("{version:?} is no version")));
    }
    let (at, archive) = release_files(project, version);
    let sums = fetch(&format!("{at}/SHASUMS256.txt.asc"), LARGEST_SUMS).map_err(|why| {
        Error::Fetching {
            runtime: project.runtime,
            what: format!("the checksums of {version}"),
            why,
        }
    })?;
    let mut keyring = Keyring::default();
    for key in project.keys {
        keyring
            .read(key)
            .map_err(|error| refused(format!("a key, as atomos carries it: {error}")))?;
    }
    let verified = openpgp::verify(&keyring, &sums, now)
        .map_err(|error| refused(format!("the checksums of {version}: {error}")))?;
    if !verified.signers.iter().any(|signer| {
        project
            .fingerprints
            .iter()
            .any(|fingerprint| signer.eq_ignore_ascii_case(fingerprint))
    }) {
        return Err(refused(format!(
            "the checksums of {version} are signed by {}, which is no key atomos carries for it",
            verified.signers.join(", ")
        )));
    }
    let digest = summed(&verified.text, &archive).ok_or_else(|| {
        refused(format!(
            "the signed checksums of {version} name no {archive}"
        ))
    })?;
    Ok(Pinned {
        version: version.to_owned(),
        digest,
    })
}

/// `runtime`'s release `version`, fetched and verified at `now` -- and,
/// where a pin names the digest it was fetched with before, held to that too
/// -- as its files.
///
/// # Errors
///
/// [`Error`] where it cannot be fetched, its checksums are not signed by one
/// of its project's keys, its archive is not the one they name -- or not the
/// one the pin names -- or does not hold the runtime.
pub fn release(
    runtime: &str,
    version: &str,
    pinned: Option<&str>,
    fetch: &Fetch<'_>,
    now: SystemTime,
) -> Result<Fetched, Error> {
    let project = project(runtime)?;
    let refused = |why: String| Error::Refused {
        runtime: project.runtime,
        why,
    };
    let signed = pin(runtime, version, fetch, now)?;
    let (at, archive) = release_files(project, version);
    if let Some(pinned) = pinned.filter(|pinned| !pinned.eq_ignore_ascii_case(&signed.digest)) {
        return Err(refused(format!(
            "{version}'s {archive} is signed as {}, and the lock file pins {pinned}: the \
             release was replaced since it was pinned",
            signed.digest
        )));
    }
    let bytes =
        fetch(&format!("{at}/{archive}"), LARGEST_ARCHIVE).map_err(|why| Error::Fetching {
            runtime: project.runtime,
            what: format!("{archive} of {version}"),
            why,
        })?;
    let digest = sha256(&bytes).map_err(refused)?;
    if digest != signed.digest {
        return Err(refused(format!(
            "{archive} of {version} is {digest}, and its signed checksum {}",
            signed.digest
        )));
    }
    let files = if project.runtime == "bun" {
        bun_files(&bytes)
    } else {
        node_files(&bytes, version)
    }
    .map_err(|why| refused(format!("{archive} of {version}: {why}")))?;
    Ok(Fetched { pin: signed, files })
}

/// Bun's files, out of its zip: the one program, as `bin/bun`.
fn bun_files(archive: &[u8]) -> Result<Vec<(String, Entry)>, String> {
    let program = crate::zip::entries(archive)
        .map_err(|error| error.to_string())?
        .into_iter()
        .find(|entry| entry.path == BUN_PROGRAM && entry.executable)
        .ok_or_else(|| format!("it holds no {BUN_PROGRAM}"))?
        .contents;
    Ok(vec![
        ("bin".to_owned(), Entry::directory(0o755)),
        ("bin/bun".to_owned(), Entry::file(program, 0o755)),
    ])
}

/// Node's files, out of its tarball: what is under `bin/` and `lib/` below
/// the folder the archive is of, files, folders and links -- each at most
/// what [`LARGEST_UNPACKED`] leaves of all of them together.
fn node_files(archive: &[u8], version: &str) -> Result<Vec<(String, Entry)>, String> {
    use atomos_oci::tar::Kind;

    let top = format!("node-v{version}-linux-x64/");
    let mut tar =
        atomos_oci::tar::Reader::new(liblzma::read::XzDecoder::new(archive).take(LARGEST_UNPACKED));
    let mut out = Vec::new();
    let mut left = LARGEST_UNPACKED;
    while let Some(member) = tar
        .next_member()
        .map_err(|error| format!("it does not read: {error}"))?
    {
        let name = String::from_utf8(member.name.clone())
            .map_err(|_| "a name in it is not UTF-8".to_owned())?;
        let Some(path) = name
            .strip_prefix(&top)
            .map(|path| path.trim_end_matches('/'))
        else {
            return Err(format!("{name} is outside {top}"));
        };
        if !NODE_KEPT
            .iter()
            .any(|kept| path == kept.trim_end_matches('/') || path.starts_with(kept))
        {
            continue;
        }
        if path.split('/').any(|part| part == ".." || part.is_empty()) {
            return Err(format!("{name} is no path below {top}"));
        }
        let mode = member.mode & 0o777;
        let entry = match member.kind {
            Kind::Directory => Entry::directory(mode),
            Kind::Regular => {
                let contents = tar
                    .contents(left)
                    .map_err(|error| format!("{name} does not read: {error}"))?;
                left = left
                    .checked_sub(contents.len() as u64)
                    .filter(|_| contents.len() as u64 == member.size)
                    .ok_or_else(|| {
                        format!("it is larger unpacked than {LARGEST_UNPACKED} bytes")
                    })?;
                Entry::file(contents, mode)
            }
            Kind::Symlink => {
                let target = String::from_utf8(member.link.clone())
                    .map_err(|_| format!("the link {name} points at no UTF-8 name"))?;
                Entry {
                    content: Content::Symlink(target),
                    ..Entry::file("", 0o777)
                }
            }
            _ => return Err(format!("{name} is no file, folder or link")),
        };
        out.push((path.to_owned(), entry));
    }
    if !out.iter().any(|(path, _)| path == "bin/node") {
        return Err("it holds no bin/node".to_owned());
    }
    // By path, as the cache gives them back: a release is the same files
    // fetched or kept.
    out.sort_by(|(one, _), (other, _)| one.cmp(other));
    Ok(out)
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
    use super::{BUN, NODE, newest, newest_lts, node_files, project, summed, version_like};

    #[test]
    fn the_keys_atomos_carries_are_the_ones_it_names() {
        for project in [&BUN, &NODE] {
            let mut keyring = crate::openpgp::Keyring::default();
            for key in project.keys {
                keyring.read(key).expect("the key reads");
            }
            let mut read = keyring.fingerprints();
            read.sort();
            let mut named: Vec<String> = project
                .fingerprints
                .iter()
                .map(|fingerprint| (*fingerprint).to_owned())
                .collect();
            named.sort();
            assert_eq!(read, named, "{}", project.runtime);
        }
        assert!(project("deno").is_err());
    }

    #[test]
    fn the_newest_release_is_the_tag_github_names_or_node_s_first_lts() {
        let answered = |body: &'static str| move |_: &str, _: u64| Ok(body.as_bytes().to_vec());
        assert_eq!(
            newest(
                "bun",
                &answered(r#"{"url":"x","tag_name":"bun-v1.4.4","name":"Bun v1.4.4"}"#)
            )
            .expect("a version"),
            "1.4.4"
        );
        for body in [
            r#"{"tag_name":"v1.4.4"}"#,
            r#"{"tag_name":"bun-v1.4.4; rm"}"#,
            "{}",
        ] {
            assert!(newest("bun", &answered(body)).is_err(), "{body}");
        }
        assert!(newest("bun", &|_: &str, _: u64| Err("offline".to_owned())).is_err());
        let index = concat!(
            r#"[{"version":"v27.0.0","lts":false},{"version":"v26.13.0","lts":"Lithium"},"#,
            r#"{"version":"v26.12.0","lts":"Lithium"}]"#
        );
        assert_eq!(newest("node", &answered(index)).expect("an LTS"), "26.13.0");
        assert!(newest_lts(br#"[{"version":"v27.0.0","lts":false}]"#).is_err());
        assert!(newest_lts(b"not json").is_err());
        assert!(newest("deno", &answered("{}")).is_err());
    }

    #[test]
    fn node_s_tarball_is_its_bin_and_its_lib_and_nothing_outside_it() {
        // A tarball as Node's is written: its folder, the program and npm's
        // link, npm under lib/, and what is not the runtime beside them.
        let tarball = |names: &[(&str, &[u8], Option<&str>)]| {
            let mut tar = tar::Builder::new(Vec::new());
            for (name, contents, link) in names {
                let mut header = tar::Header::new_gnu();
                if let Some(link) = link {
                    header.set_entry_type(tar::EntryType::Symlink);
                    header.set_size(0);
                    header.set_mode(0o777);
                    tar.append_link(&mut header, name, link).expect("a link");
                } else if name.ends_with('/') {
                    header.set_entry_type(tar::EntryType::Directory);
                    header.set_size(0);
                    header.set_mode(0o755);
                    tar.append_data(&mut header, name, &[][..])
                        .expect("a folder");
                } else {
                    header.set_size(contents.len() as u64);
                    header.set_mode(0o755);
                    tar.append_data(&mut header, name, *contents)
                        .expect("a file");
                }
            }
            let tar = tar.into_inner().expect("written");
            let mut xz = liblzma::write::XzEncoder::new(Vec::new(), 1);
            std::io::Write::write_all(&mut xz, &tar).expect("packed");
            xz.finish().expect("packed")
        };
        let read = node_files(
            &tarball(&[
                ("node-v26.13.0-linux-x64/", b"", None),
                // Out of order, as an archive may be: read back by path.
                (
                    "node-v26.13.0-linux-x64/lib/node_modules/npm/bin/npm-cli.js",
                    b"js",
                    None,
                ),
                ("node-v26.13.0-linux-x64/bin/", b"", None),
                ("node-v26.13.0-linux-x64/bin/node", b"\x7fELF", None),
                (
                    "node-v26.13.0-linux-x64/bin/npm",
                    b"",
                    Some("../lib/node_modules/npm/bin/npm-cli.js"),
                ),
                ("node-v26.13.0-linux-x64/include/node/node.h", b"h", None),
                ("node-v26.13.0-linux-x64/README.md", b"read", None),
            ]),
            "26.13.0",
        )
        .expect("read");
        let paths: Vec<&str> = read.iter().map(|(path, _)| path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "bin",
                "bin/node",
                "bin/npm",
                "lib/node_modules/npm/bin/npm-cli.js"
            ]
        );
        // Outside its folder, and without its program: refused.
        assert!(
            node_files(&tarball(&[("elsewhere/bin/node", b"", None)]), "26.13.0")
                .is_err_and(|why| why.contains("outside"))
        );
        assert!(
            node_files(
                &tarball(&[("node-v26.13.0-linux-x64/lib/x", b"", None)]),
                "26.13.0"
            )
            .is_err_and(|why| why.contains("no bin/node"))
        );
        assert!(node_files(b"not xz", "26.13.0").is_err());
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
