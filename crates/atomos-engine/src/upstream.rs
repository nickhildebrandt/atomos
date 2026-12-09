// SPDX-License-Identifier: Apache-2.0

//! Asking what the outside a build installs from looks like now (Q-079).
//!
//! The modules say what they install from and what it looks like
//! ([`atomos_modulekit::upstream`]); this decides what a build does with the
//! answers. Three outcomes, and only one of them is quiet:
//!
//! - **Answered.** The results of every step from the first one that installs
//!   packages are kept under the answer as well as their key. When Debian
//!   publishes a security update, the answer changes, those steps run again,
//!   and apt — which then decides everything else (§13) — installs it.
//! - **Not answered, but answered before.** The build uses the last checked
//!   answer and **says so, loudly** (Q-082): the packages in this image are as of
//!   that answer, and a person has to know that.
//! - **Never answered.** Those steps neither come from the cache nor go into
//!   it, and none of them can run: apt reaches no network (§15.5), and there
//!   is no verified index to fetch its packages from.
//!
//! Asked only when a step installs packages: a build that installs nothing
//! makes no request at all.

use std::fmt::Write as _;
use std::path::Path;
use std::time::SystemTime;

use atomos_config::warnings::{self, Warning};
use atomos_modulekit::upstream::{Archive, Release};
use atomos_modulekit::{Registry, Rootfs};
use openssl::sha::Sha256;

use crate::index::Index;
use crate::openpgp::{Keyring, verify};
use crate::store::{Cache, Remembered, Unstored};

/// How a build fetches a file the archive publishes: the network for a real
/// one, a fixture for a test. Answers the bytes, or why there are none.
pub type Fetch<'a> = &'a dyn Fn(&str) -> Result<Vec<u8>, String>;

/// What a build found out about the outside it installs from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// Nothing was asked: no step installs packages, or no module installs from
    /// an outside it can describe.
    Nothing,
    /// Asked, and answered with something that was checked.
    Answered {
        /// What was asked, in words.
        source: String,
        /// The state it is in.
        state: [u8; 32],
        /// The moment its release files date it, in seconds since the epoch:
        /// the build's `SOURCE_DATE_EPOCH` (Q-277), as [`Asked::epoch`] says.
        epoch: u64,
    },
    /// Not answered; the last checked answer stands in for it.
    Remembered {
        /// What was asked, in words.
        source: String,
        /// The state it was in when it was last answered.
        state: [u8; 32],
        /// The newest date its release files carried then (Q-277).
        epoch: u64,
        /// When that was.
        since: SystemTime,
        /// Why this build got no answer.
        why: String,
    },
    /// Not answered, and never answered before on this machine.
    Unknown {
        /// What was asked, in words.
        source: String,
        /// Why there is no answer.
        why: String,
    },
}

impl Asked {
    /// What the cache keeps results under: `None` when nothing is known.
    ///
    /// Only meaningful when something was asked; [`Asked::Nothing`] leaves the
    /// cache as it is.
    #[must_use]
    pub fn state(&self) -> Option<[u8; 32]> {
        match self {
            Self::Answered { state, .. } | Self::Remembered { state, .. } => Some(*state),
            Self::Nothing | Self::Unknown { .. } => None,
        }
    }

    /// The moment a build stamps for now (Q-277), which its state holds, so
    /// that one state is one moment -- `SOURCE_DATE_EPOCH` for every program
    /// a step runs, as Debian's own reproducible builds give it. `None` when
    /// nothing is known.
    ///
    /// The newest date of the release files that carry no `Valid-Until`:
    /// those are signed again only when what they name changes, so their
    /// date is the archive's own. One that does carry it is signed again to
    /// stay valid whether anything changed or not -- trixie-security's was,
    /// at 01:22 UTC on 2026-12-09, naming every index as it had at 20:24 the
    /// evening before -- and its date, in the state, would make a build that
    /// installs anything start again from its first package step after every
    /// such signature. Only where every release file carries one is the
    /// newest of their dates the moment.
    #[must_use]
    pub fn epoch(&self) -> Option<u64> {
        match self {
            Self::Answered { epoch, .. } | Self::Remembered { epoch, .. } => Some(*epoch),
            Self::Nothing | Self::Unknown { .. } => None,
        }
    }

    /// What a person has to be told about it, if anything.
    ///
    /// Nothing for an answer and for a build that asked nothing; a warning for
    /// both of the others, because a build that quietly used yesterday's
    /// archive is the pin §13 rules out (§6a).
    #[must_use]
    pub fn warning(&self) -> Option<Warning> {
        match self {
            Self::Nothing | Self::Answered { .. } => None,
            Self::Remembered {
                source, since, why, ..
            } => Some(Warning::new(
                &warnings::ARCHIVE_NOT_ASKED,
                format!(
                    "{source} could not be asked ({why}). Steps that install packages were taken \
                     from the cache as of its last answer, {}: security updates published since \
                     then are not in this image",
                    crate::moment::readable(*since)
                ),
            )),
            Self::Unknown { source, why } => Some(Warning::new(
                &warnings::ARCHIVE_NEVER_ANSWERED,
                format!(
                    "{source} could not be asked ({why}), and has never been answered on this \
                     machine: no step that installs packages can be taken from the cache, nor run \
                     -- apt reaches no network, and there is no verified index to fetch its \
                     packages from"
                ),
            )),
        }
    }
}

/// What a build heard about the outside it installs from.
#[derive(Debug)]
pub struct Heard {
    /// What it found out.
    pub asked: Asked,
    /// An answer the cache could not keep for a later build, if any.
    pub unkept: Option<Unstored>,
    /// The package indexes the verified release files name, which say each
    /// package's checksum (Q-084): this answer's, or the remembered one's;
    /// none when there is neither.
    pub indexes: Vec<Index>,
    /// The state this build established by asking, with what was asked: what
    /// the package indexes apt keeps are held to (Q-117). None unless the
    /// archive answered this build.
    pub established: Option<Established>,
}

/// The state of the archive a build established by asking it, and what it
/// asked.
///
/// A package step refreshes apt's indexes so that it installs from the archive
/// as it is. Once one step of a build has, a later one need not do it again:
/// the indexes apt keeps say what state they are of in the same signed release
/// files this build asked about, and when those hash to the state the build
/// established, they are that state -- found out once rather than at every
/// step (Q-117). A file that does not verify, or says another state, is not.
#[derive(Debug, Clone)]
pub struct Established {
    upstreams: Vec<atomos_modulekit::upstream::Upstream>,
    state: [u8; 32],
    /// When it was verified: what the kept files are verified as of, being
    /// the same files when they say the same state.
    at: SystemTime,
    /// The release files as fetched, each verified: what apt is given to read
    /// in place of fetching them itself.
    files: Vec<(String, Vec<u8>)>,
}

impl Established {
    /// Whether the release files apt keeps in `lists`, named as apt names
    /// them, say the archive is in this state.
    #[must_use]
    pub fn held_by(&self, lists: &std::path::Path) -> bool {
        let fetch = |url: &str| {
            std::fs::read(lists.join(kept_as(url))).map_err(|error| format!("{url}: {error}"))
        };
        digest(&self.upstreams, &fetch, self.at).is_ok_and(|(state, _)| state == self.state)
    }

    /// Puts into `lists` what apt reads in place of asking the archive itself
    /// (§15.5): each release file this build verified, and each index it names
    /// in the xz form it names, under the names apt gives them. An index there
    /// already with the bytes named is not fetched again; another form of it
    /// is taken away, so that the one apt reads is this one.
    ///
    /// apt trusts what it finds there as it would trust what it had fetched
    /// and verified itself: every byte of it was verified here first.
    ///
    /// # Errors
    ///
    /// Why a file could not be fetched, was not the one named, or could not
    /// be written.
    pub fn keep(&self, lists: &Path, indexes: &[Index], fetch: Fetch<'_>) -> Result<(), String> {
        std::fs::create_dir_all(lists).map_err(|error| format!("{}: {error}", lists.display()))?;
        for (url, bytes) in &self.files {
            // Not written again when it is there as it is: apt keeps what it
            // read of the indexes until a file of them changes, and a file
            // written anew is one that changed.
            let name = kept_as(url);
            if std::fs::read(lists.join(&name)).is_ok_and(|kept| kept == *bytes) {
                continue;
            }
            put(lists, &name, bytes)?;
        }
        for index in indexes {
            let name = kept_as(&format!("{}/{}.xz", index.dists, index.path));
            let held =
                std::fs::read(lists.join(&name)).is_ok_and(|kept| index.is_compressed(&kept));
            if !held {
                put(lists, &name, &crate::index::compressed(index, fetch)?)?;
            }
            let stem = kept_as(&format!("{}/{}", index.dists, index.path));
            for other in OTHER_FORMS {
                let path = lists.join(format!("{stem}{other}"));
                match std::fs::remove_file(&path) {
                    Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                        return Err(format!("{}: {error}", path.display()));
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

/// The forms of an index apt may have kept besides the xz one: unpacked, and
/// each compression it knows.
const OTHER_FORMS: &[&str] = &["", ".lz4", ".gz", ".bz2", ".lzma", ".zst"];

/// Writes `bytes` as `name` in `lists`, whole or not at all: to a file beside
/// it, then over it.
fn put(lists: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    let path = lists.join(name);
    let fresh = lists.join(format!(".{name}.atomos"));
    std::fs::write(&fresh, bytes)
        .and_then(|()| std::fs::rename(&fresh, &path))
        .map_err(|error| format!("{}: {error}", path.display()))
}

/// The name apt keeps a fetched file under in its lists: the address without
/// its scheme, every character apt quotes quoted as `%xx`, and the slashes
/// turned into underscores -- apt's own `URItoFileName`.
fn kept_as(url: &str) -> String {
    let address = url.split_once("://").map_or(url, |(_, rest)| rest);
    let mut name = String::with_capacity(address.len());
    for character in address.chars() {
        match character {
            '/' => name.push('_'),
            character
                if "\\|{}[]<>\"^~_=!@#$%&*".contains(character)
                    || !character.is_ascii_graphic() =>
            {
                let mut bytes = [0u8; 4];
                for byte in character.encode_utf8(&mut bytes).bytes() {
                    let _ = write!(name, "%{byte:02x}");
                }
            }
            character => name.push(character),
        }
    }
    name
}

/// What release files said: the lines the archive's state is the digest of,
/// the indexes they name, and the files themselves as fetched -- each one
/// verified before anything was read of it.
#[derive(Debug, Default)]
struct Said {
    lines: Vec<String>,
    indexes: Vec<Index>,
    files: Vec<(String, Vec<u8>)>,
    /// The newest date of a release file signed again only when it changes
    /// -- one with no `Valid-Until` -- in seconds since the epoch; zero for
    /// none.
    newest: u64,
    /// The newest date of one signed again to stay valid; zero for none.
    signed: u64,
}

impl Said {
    fn add(&mut self, other: Self) {
        self.lines.extend(other.lines);
        self.indexes.extend(other.indexes);
        self.files.extend(other.files);
        self.newest = self.newest.max(other.newest);
        self.signed = self.signed.max(other.signed);
    }
}

/// The state every upstream is in, from the release files `fetch` gives: the
/// digest of what each says, in the order the modules run -- and what they
/// said -- or why one of them could not be read.
fn digest(
    upstreams: &[atomos_modulekit::upstream::Upstream],
    fetch: Fetch<'_>,
    now: SystemTime,
) -> Result<([u8; 32], Said), Vec<String>> {
    let mut hasher = Sha256::new();
    let mut refused = Vec::new();
    let mut said = Said::default();
    for upstream in upstreams {
        let heard = upstream
            .asking
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|archive| state_of(archive, fetch, now));
        match heard {
            Ok(one) => {
                for line in &one.lines {
                    hasher.update(&(line.len() as u64).to_le_bytes());
                    hasher.update(line.as_bytes());
                }
                said.add(one);
            }
            Err(why) => refused.push(why),
        }
    }
    if !refused.is_empty() {
        return Err(refused);
    }
    // Where every release file is signed again to stay valid, the newest of
    // their dates is the moment, and is in the state with it.
    if said.newest == 0 {
        said.newest = said.signed;
        let line = format!("signed {}", said.signed);
        hasher.update(&(line.len() as u64).to_le_bytes());
        hasher.update(line.as_bytes());
    }
    Ok((hasher.finish(), said))
}

/// Ask every module what it installs from, and work out what that means for
/// this build.
///
/// `installs` is whether any step of the plan installs packages: when none
/// does, nothing is asked at all. Each archive's signed release files are
/// fetched with `fetch` and checked against the keys the base image trusts, as
/// of `now`; a state is made only from files that verified (§13). Answers as
/// well what could not be kept for a later build -- an answer the cache
/// refused to remember -- which costs that later build its fallback and is
/// said rather than swallowed (§6a).
#[must_use]
pub fn ask(
    registry: &Registry,
    base: &Rootfs,
    cache: &Cache,
    installs: bool,
    fetch: Fetch<'_>,
    now: SystemTime,
) -> Heard {
    let nothing = || Heard {
        asked: Asked::Nothing,
        unkept: None,
        indexes: Vec::new(),
        established: None,
    };
    if !installs {
        return nothing();
    }
    // In the order the modules run in, so that the same registry gives the same
    // digest. A registry that cannot be ordered has already refused to plan.
    let upstreams: Vec<_> = registry
        .ordered()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|module| module.upstream(base))
        .collect();
    if upstreams.is_empty() {
        return nothing();
    }

    let source = upstreams
        .iter()
        .map(|upstream| upstream.source.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    let refused = match digest(&upstreams, fetch, now) {
        Ok((
            state,
            Said {
                indexes,
                files,
                newest: epoch,
                ..
            },
        )) => {
            // Kept for a later build that cannot ask; a cache that cannot keep it
            // costs that later build its fallback, not this one anything.
            let unkept = cache
                .remember(
                    &source,
                    &Remembered {
                        state,
                        epoch,
                        since: SystemTime::now(),
                        indexes: indexes.clone(),
                    },
                )
                .err()
                .map(|why| Unstored {
                    summary: format!("the answer of {source}, for a build that cannot ask"),
                    why,
                });
            return Heard {
                asked: Asked::Answered {
                    source,
                    state,
                    epoch,
                },
                unkept,
                indexes,
                established: Some(Established {
                    upstreams,
                    state,
                    at: now,
                    files,
                }),
            };
        }
        Err(refused) => refused,
    };

    let why = refused.join("; ");
    match cache.remembered(&source) {
        // With the indexes that answer named: what was read of them is in the
        // store, and says the same now as it did then.
        Some(Remembered {
            state,
            epoch,
            since,
            indexes,
        }) => Heard {
            asked: Asked::Remembered {
                source,
                state,
                epoch,
                since,
                why,
            },
            unkept: None,
            indexes,
            established: None,
        },
        None => Heard {
            asked: Asked::Unknown { source, why },
            unkept: None,
            indexes: Vec::new(),
            established: None,
        },
    }
}

/// The largest release file fetched: Debian's are a few hundred kilobytes.
pub const LARGEST_RELEASE: u64 = 16 << 20;

/// The archive's state, as lines to digest: each release file's address and,
/// for each index that counts, its hash and size as the verified file names
/// them -- or that it names none. And those indexes, to read later, and the
/// files, to keep where apt reads them.
fn state_of(archive: &Archive, fetch: Fetch<'_>, now: SystemTime) -> Result<Said, String> {
    let mut keyring = Keyring::default();
    keyring
        .read(&archive.keyring)
        .map_err(|error| format!("the keys the base image trusts could not be read: {error}"))?;
    // One after another, over one kept connection: measured, three at once
    // stalled one of them for five seconds in the name lookup, where in turn
    // they take a tenth of a second together.
    let mut said = Said::default();
    for release in &archive.releases {
        said.add(one(release, &keyring, fetch, now)?);
    }
    Ok(said)
}

/// One release file: fetched, verified, held to its own dates, and read.
fn one(
    release: &Release,
    keyring: &Keyring,
    fetch: Fetch<'_>,
    now: SystemTime,
) -> Result<Said, String> {
    let url = &release.url;
    let bytes = fetch(url)?;
    if bytes.len() as u64 > LARGEST_RELEASE {
        return Err(format!(
            "{url} is {} bytes, past what a release file is",
            bytes.len()
        ));
    }
    let verified = verify(keyring, &bytes, now).map_err(|error| format!("{url}: {error}"))?;
    let field = |name: &str| {
        verified
            .text
            .lines()
            .take_while(|line| !line.is_empty())
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
            .map(str::trim)
    };

    // A file the archive said would be good until a moment that has passed is
    // one a mirror kept serving after it should have stopped -- how an update
    // is kept from a machine without a signature being touched (§13).
    let skew = std::time::Duration::from_secs(u64::from(crate::openpgp::SKEW));
    let date = field("Date")
        .and_then(crate::moment::of_release)
        .ok_or_else(|| format!("{url} has no date that reads as one"))?;
    let seconds = date
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    if date > now + skew {
        return Err(format!(
            "{url} is dated {}, which has not come yet",
            crate::moment::readable(date)
        ));
    }
    let lasting = field("Valid-Until").is_none();
    if let Some(until) = field("Valid-Until") {
        let until = crate::moment::of_release(until)
            .ok_or_else(|| format!("{url} says it is good until a date that does not read"))?;
        if until <= now {
            return Err(format!(
                "{url} was good until {} and is served still: a mirror that stopped \
                 following the archive",
                crate::moment::readable(until)
            ));
        }
    }

    // The SHA256 section: an indented line each, hash, size, path.
    let hashes: Vec<(&str, &str, &str)> = verified
        .text
        .lines()
        .skip_while(|line| *line != "SHA256:")
        .skip(1)
        .take_while(|line| line.starts_with(' '))
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            Some((fields.next()?, fields.next()?, fields.next()?))
        })
        .collect();
    let named = |path: &str| hashes.iter().find(|(_, _, named)| *named == path);
    let lines = release
        .indexes
        .iter()
        .map(|index| {
            named(index).map_or_else(
                || format!("{url} {index} absent"),
                |(hash, size, _)| format!("{url} {index} {hash} {size}"),
            )
        })
        // And its date, where it is the archive's own -- a file with no
        // Valid-Until, signed again only when it changes: the moment the build
        // stamps (Q-277) is part of the state, so that a step kept from one
        // state never stands for a step stamped with another.
        .chain(lasting.then(|| format!("{url} Date {seconds}")))
        .collect();
    // Each index in its xz form as well, which is the one fetched: the only
    // form every suite offers.
    let dists = url.strip_suffix("/InRelease").unwrap_or(url);
    let archive = dists
        .rsplit_once("/dists/")
        .map_or(dists, |(archive, _)| archive);
    let indexes = release
        .indexes
        .iter()
        .filter_map(|index| {
            let (sha256, size, _) = named(index)?;
            let (xz_sha256, xz_size, _) = named(&format!("{index}.xz"))?;
            Some(Index {
                archive: archive.to_owned(),
                dists: dists.to_owned(),
                path: index.clone(),
                sha256: (*sha256).to_owned(),
                size: size.parse().ok()?,
                xz_sha256: (*xz_sha256).to_owned(),
                xz_size: xz_size.parse().ok()?,
            })
        })
        .collect();
    Ok(Said {
        lines,
        indexes,
        files: vec![(url.clone(), bytes)],
        newest: if lasting { seconds } else { 0 },
        signed: if lasting { 0 } else { seconds },
    })
}

#[cfg(test)]
mod tests {
    use super::kept_as;

    #[test]
    fn a_release_file_is_kept_under_the_name_apt_gives_it() {
        // apt's URItoFileName: no scheme, `_` and the other characters it
        // quotes as `%xx`, slashes as underscores.
        assert_eq!(
            kept_as("http://deb.debian.org/debian/dists/trixie/InRelease"),
            "deb.debian.org_debian_dists_trixie_InRelease"
        );
        assert_eq!(
            kept_as("http://deb.debian.org/debian-security/dists/trixie-security/InRelease"),
            "deb.debian.org_debian-security_dists_trixie-security_InRelease"
        );
        assert_eq!(
            kept_as("http://mirror.example/a_b/~c/InRelease"),
            "mirror.example_a%5fb_%7ec_InRelease"
        );
    }
}
